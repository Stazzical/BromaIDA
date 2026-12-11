import dbm
import json
import os
import re
import shelve
import warnings
from copy import deepcopy
from pathlib import Path
from typing import Any

from broma_ida.data.settings import (
    DEFINED_BY_KEY, RENAMED_KEYS, SettingDefinition
)


# bump + add a _MIGRATIONS entry on every breaking change
FORMAT = 2

# hard limits
MAX_OPTION_BYTES = 4 * 1024
MAX_DATA_VALUE_BYTES = 256 * 1024
MAX_FILE_BYTES = 4 * 1024 * 1024

_KEY_RE = re.compile(r"[a-z][a-z0-9_.]{0,63}")

# pre-JSON shelf's file name
_LEGACY_SHELF_NAME = "shelf"
# non-option keys that older versions kept in the shelf
_LEGACY_DATA_KEYS = frozenset({"snapshot_prompt_seen"})

# format N -> N+1, applied in order to the raw JSON dict
_MIGRATIONS: dict[int, Any] = {}

# dummy const used to signal deletion to _commit
_DELETE = object()


class DataManagerError(Exception): ...
class UnknownOptionError(DataManagerError, KeyError): ...
class RemovedOptionError(DataManagerError, KeyError): ...
class InvalidValueError(DataManagerError, ValueError): ...
class NotInitializedError(DataManagerError, RuntimeError): ...
class _Unusable(Exception): ...


def _warn(msg: str) -> None:
    print(f"[!] BromaIDA.DataManager: {msg}")


def _fresh() -> dict[str, Any]:
    """Fresh data store schema: {__meta__, options, data}"""
    return {"__meta__": {"format": FORMAT}, "options": {}, "data": {}}


def _check_key(key: Any) -> None:
    if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
        raise InvalidValueError(f"invalid key {key!r} (want {_KEY_RE.pattern})")


def _encode(value: Any, limit: int, what: str) -> Any:
    """Plain-JSON check + size cap. Returns a normalized deep copy."""
    try:
        text = json.dumps(value, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError) as e:
        raise InvalidValueError(f"{what}: not plain JSON data ({e})") from None

    if len(text.encode("utf-8")) > limit:
        raise InvalidValueError(f"{what}: larger than {limit} bytes")
    return json.loads(text)


def _validate_option(opt: SettingDefinition, value: Any) -> Any:
    """Validates the value of an option."""
    t = opt.value_type

    if t is float and type(value) is int:
        value = float(value)

    if type(value) is not t:
        raise InvalidValueError(
            f"option '{opt.key}' expects {t.__name__}, got {type(value).__name__}"
        )

    value = _encode(value, MAX_OPTION_BYTES, f"option '{opt.key}'")

    if opt.validate is not None and not opt.validate(value):
        raise InvalidValueError(f"option '{opt.key}': {value!r} rejected by validator")

    return value


def _sanitize_options(options: dict[str, Any]) -> dict[str, Any]:
    """Applies renames, drops unknown/invalid entries. Used on every load."""
    out: dict[str, Any] = {}
    dropped: list[str] = []

    for key, value in options.items():
        new_key = RENAMED_KEYS.get(key, key)
        # both present: the new name wins
        if new_key != key and new_key in options:
            continue

        opt = DEFINED_BY_KEY.get(new_key)
        if opt is None:
            dropped.append(key)
            continue

        try:
            out[new_key] = _validate_option(opt, value)
        except InvalidValueError:
            dropped.append(key)

    if dropped:
        _warn(f"ignored obsolete/invalid saved options: {', '.join(sorted(dropped))}")
    return out


class DataManager:
    """
    Saved plugin data. This class is a singleton.

    Keeps three separate sets of data:
    - __meta__: stores information like the format version.
    - options:  populated from data/settings.py, typed, strict (unknown keys raise).
    - data:     free-form, but plain JSON only and size-capped.

    Initialize the instance with `init(filepath | None)` and close it with `close()`.
    - init(path) persists to '<path>.json';
    - init(None) is a throwaway in-memory instance that never touches disk.
    """

    FORMAT = FORMAT
    _instance: "DataManager" = None # type: ignore
    _ready: bool = False
    _file: Path | None = None
    _state: dict[str, Any] = None   # type: ignore

    def __new__(cls) -> "DataManager":
        if cls._instance is None:
            inst = super().__new__(cls)
            inst._ready = False
            inst._file = None
            inst._state = None  # type: ignore
            cls._instance = inst
        return cls._instance

    def init(self, filepath: str | os.PathLike[str] | None) -> None:
        """
        Initializes the DataManager instance.

        Args:
            filepath (Path | None): Path to the JSON data file,
                minus the `.json` suffix. Using `None` will skip storing
                any data and keep everything in memory.
        """
        target = None if filepath is None else Path(os.fspath(filepath)).absolute()
        if self._ready:
            if target != self._target:
                raise DataManagerError(f"already initialized with {self._target}; call close() first")
            return
        self._target = target

        self._ready = True
        self._file: Path | None = None
        self._state: dict[str, Any] = _fresh()

        # in-memory settings, skip using file
        if filepath is None:
            return

        file = Path(os.fspath(filepath)).absolute()
        try:
            file.parent.mkdir(parents=True, exist_ok=True)
            # read json file if exists, otherwise start fresh and migrate any old shelf data
            if file.exists():
                state = self._load_json(file)
            else:
                state = self._import_legacy_shelf(file.with_name(_LEGACY_SHELF_NAME))
                self._write(file, state)
        except OSError as e:
            _warn(f"cannot use {file} ({e}); settings will not persist")
            return
        except _Unusable as e:
            _warn(str(e))
            return

        self._state, self._file = state, file

    def refresh(self) -> None:
        """
        Re-reads the data store file.
        Useful if you have something externally modifying it.
        """
        # NOTE: Run this before get_* calls since other IDA instances can change the file
        self._require()
        if self._file is not None:
            try:
                self._state = self._load_json(self._file)
            except (OSError, _Unusable):
                pass

    def close(self) -> None:
        """Closes the DataManager instance."""
        self._ready, self._file, self._state = False, None, None    # type: ignore

    # ---- options ----

    def get_option(self, key: str) -> Any:
        """
        Gets the value of an option from the data store.

        Args:
            key (str): The key name.

        Returns:
            Any: The value of the option if set, or its
                default value if not set.
        """
        self._require()
        opt = self._option(key)
        return deepcopy(self._state["options"].get(key, opt.default))

    def set_option(self, key: str, value: Any) -> None:
        """
        Sets the value of an option.

        Args:
            key (str): The key name.
            value (Any): The value to be set.
        """
        self._require()
        self._commit("options", key, _validate_option(self._option(key), value))

    def reset_option(self, key: str) -> None:
        """
        Reset an option to its default value.

        Args:
            key (str): The key name.
        """
        self._require()
        # validate existence, don't need return value
        self._option(key)
        self._commit("options", key, _DELETE)

    # ---- data ----

    def has_data(self, key: str) -> bool:
        """
        Check if a data key's value exists in the data store.

        Args:
            key (str): The key name.

        Returns:
            bool
        """
        self._require()
        _check_key(key)
        return key in self._state["data"]

    def get_data(self, key: str, default: Any = None) -> Any:
        """
        Gets the value of a data key from the data store.
        Returns the default value if the key doesn't exist,
        but does NOT write the default to the data store.

        Args:
            key (str): The key name.
            default (Any): The default value.

        Returns:
            Any: The value of the data key.
        """
        self._require()
        _check_key(key)
        return deepcopy(self._state["data"].get(key, default))

    def set_data(self, key: str, value: Any) -> None:
        """
        Sets a data key's value in the data store.

        Args:
            key (str): The key name.
            value (Any): The value to be set.
        """
        self._require()
        _check_key(key)
        self._commit("data", key, _encode(value, MAX_DATA_VALUE_BYTES, f"data '{key}'"))

    def delete_data(self, key: str) -> None:
        """
        Deletes a data key's value from the data store.

        Args:
            key (str): The key name.
        """
        self._require()
        _check_key(key)
        self._commit("data", key, _DELETE)

    # ---- deprecated methods, will be removed soon ----

    def get(self, key: str, default: Any = None) -> Any:
        """
        DEPRECATED: Use `get_option`/`get_data`.

        Gets the value of a key from the data store.

        Args:
            key (str): The key name.
            default (Any): The default value.
        """
        warnings.warn(
            "DataManager.get is deprecated; use get_option/get_data",
            DeprecationWarning, stacklevel=2
        )
        return self.get_option(key)

    def set(self, key: str, value: Any) -> None:
        """
        DEPRECATED: Use `set_option`/`set_data`.

        Sets a key's value in the data store.

        Args:
            key (str): The key name.
            value (Any): The value to set.
        """
        warnings.warn(
            "DataManager.set is deprecated; use set_option/set_data",
            DeprecationWarning, stacklevel=2
        )
        self.set_option(key, value)

    # ---- internals ----

    def _require(self) -> None:
        """Check if DataManager was properly initialized."""
        if not self._ready:
            raise NotInitializedError("DataManager.init() was not called")

    @staticmethod
    def _option(key: str) -> SettingDefinition:
        """Gets an option by key."""
        opt = DEFINED_BY_KEY.get(key)

        if opt is not None:
            return opt

        if key in RENAMED_KEYS:
            raise RemovedOptionError(f"option '{key}' was renamed to '{RENAMED_KEYS[key]}'")
        raise UnknownOptionError(f"unknown option '{key}'")

    def _commit(self, section: str, key: str, value: Any) -> None:
        """Commits a key's value change to the data store."""
        self.refresh()
        base = self._state

        new = deepcopy(base)
        if value is _DELETE:
            new[section].pop(key, None)
        else:
            new[section][key] = value

        # raises InvalidValueError if over the file cap
        text = self._dump(new)
        self._state = new
        if self._file is not None:
            try:
                self._write_text(self._file, text)
            except OSError as e:
                _warn(f"cannot write {self._file} ({e}); settings will not persist")
                self._file = None

    @staticmethod
    def _dump(state: dict[str, Any]) -> str:
        text = json.dumps(state, indent=1, sort_keys=True)
        if len(text.encode("utf-8")) > MAX_FILE_BYTES:
            raise InvalidValueError(f"saved data would exceed {MAX_FILE_BYTES} bytes")
        return text

    @classmethod
    def _write(cls, file: Path, state: dict[str, Any]) -> None:
        cls._write_text(file, cls._dump(state))

    @staticmethod
    def _write_text(file: Path, text: str) -> None:
        # write and replace atomically so a crash never leaves a half-written file
        tmp = file.with_name(file.name + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, file)

    @classmethod
    def _load_json(cls, file: Path) -> dict[str, Any]:
        """Safely load the JSON stored data file."""
        if file.stat().st_size > MAX_FILE_BYTES:
            raise _Unusable(f"{file.name} is larger than {MAX_FILE_BYTES} bytes; using in-memory settings")

        try:
            raw = json.loads(file.read_text(encoding="utf-8"))
            fmt = raw["__meta__"]["format"]
            if not isinstance(fmt, int) or not isinstance(raw.get("options"), dict) \
                    or not isinstance(raw.get("data"), dict):
                raise ValueError("bad layout")
        except (ValueError, KeyError, TypeError):
            # keep it, never delete
            bad = file.with_name(file.name + ".corrupt")
            os.replace(file, bad)
            _warn(f"{file.name} is corrupted; moved to {bad.name}, starting fresh")
            return _fresh()

        # don't touch settings written by a newer BromaIDA
        if fmt > FORMAT:
            raise _Unusable(
                f"{file.name} is format {fmt}, newer than {FORMAT}; using in-memory settings"
            )

        while fmt < FORMAT:
            raw = _MIGRATIONS[fmt](raw)
            fmt += 1

        raw["__meta__"]["format"] = FORMAT
        raw["options"] = _sanitize_options(raw["options"])
        return raw

    @staticmethod
    def _import_legacy_shelf(filepath: Path) -> dict[str, Any]:
        """Attempts to read the old shelf format and extract the data."""
        state = _fresh()
        if not dbm.whichdb(str(filepath)):
            return state

        try:
            with shelve.open(str(filepath), flag="r") as shelf:
                raw = {k: shelf[k] for k in shelf}
        except Exception as e:
            _warn(f"could not read the old shelf ({e}); starting fresh")
            return state

        _warn("migrating old shelf data format to new JSON format...")
        for key in _LEGACY_DATA_KEYS & raw.keys():
            try:
                state["data"][key] = _encode(raw[key], MAX_DATA_VALUE_BYTES, key)
            except InvalidValueError:
                pass

        state["options"] = _sanitize_options(
            {k: v for k, v in raw.items() if k not in _LEGACY_DATA_KEYS}
        )
        return state
