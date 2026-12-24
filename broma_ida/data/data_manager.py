import dbm
import json
import os
import shelve
import warnings
from copy import deepcopy
from pathlib import Path
from typing import Any, Callable

from broma_ida.data import storage
from broma_ida.data.settings import (
    RENAMED_KEYS
)
from broma_ida.data.storage import (
    UnusableDataError,
    MAX_DATA_VALUE_BYTES, MAX_DATA_DUMP_BYTES
)


# bump + add a _MIGRATIONS entry on every breaking change
FORMAT = 2

# pre-JSON shelf's file name
_LEGACY_SHELF_NAME = "shelf"
# non-option keys that older versions kept in the shelf
_LEGACY_DATA_KEYS = frozenset({"snapshot_prompt_seen"})
# dummy const used to signal deletion to _commit
_DELETE = object()


def _migrate_0(raw: dict[str, Any]) -> dict[str, Any]:
    """Format 0: the flat pickle shelf (upstream, and this fork before JSON)."""
    raw = dict(raw)
    # a renamed option's old key is reused, unless the new key has a value
    for old, new in RENAMED_KEYS.items():
        if old in raw and new not in raw:
            raw[new] = raw.pop(old)
        else:
            raw.pop(old, None)

    state = storage.fresh(FORMAT)
    for key, value in raw.items():
        if key in _LEGACY_DATA_KEYS:
            try:
                state["data"][key] = storage.encode(value, storage.MAX_DATA_VALUE_BYTES, key)
            except storage.InvalidValueError:
                pass
        else:
            # unknown/invalid ones get dropped by _sanitize_options later
            state["options"][key] = value

    return state

# format N -> N+1, applied in order to the raw JSON dict
_MIGRATIONS: dict[int, Callable[[dict[str, Any]], dict[str, Any]]] = {0: _migrate_0}


class DataManagerError(Exception): ...
class NotInitializedError(DataManagerError, RuntimeError): ...


def _warn(msg: str) -> None:
    print(f"[!] BromaIDA.DataManager: {msg}")


class DataManager:
    """
    Saved plugin data. This class is a singleton.

    Keeps three separate sets of data:
    - __meta__: stores information like the format version.
    - options:  populated from data/settings.py, typed, strict (unknown keys raise).
    - data:     free-form, but plain JSON only and size-capped.

    Initialize the instance with `init(filepath | None)` and close it with `close()`.
    - init(path) persists encoded JSON data to '<path>';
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
            filepath (Path | None): Path to the JSON data file.
                Using `None` will skip storing any data and
                keep everything in memory.
        """
        target = None if filepath is None else Path(os.fspath(filepath)).absolute()
        if self._ready:
            if target != self._target:
                raise DataManagerError(f"already initialized with {self._target}; call close() first")
            return
        self._target = target

        self._ready = True
        self._file: Path | None = None
        self._state: dict[str, Any] = storage.fresh(FORMAT)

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
                self._write(file, storage.dump(state))
        except OSError as e:
            _warn(f"cannot use {file} ({e}); settings will not persist")
            return
        except UnusableDataError as e:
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
            except (OSError, UnusableDataError):
                pass

    def close(self) -> None:
        """Closes the DataManager instance."""
        self._ready, self._file, self._state = False, None, None    # type: ignore

    @classmethod
    def isolated(cls) -> "DataManager":
        """
        Creates an isolated instance of `DataManager`
        detached from the singleton in the running process.
        """
        # bypasses the singleton __new__
        inst = object.__new__(cls)
        inst._ready, inst._file, inst._state, inst._target = False, None, None, None # type: ignore
        inst.init(None)
        return inst

    # added these properties cause _ready and _file are mutable
    # but at least the _ at their start signals privacy :\
    @property
    def is_initialized(self) -> bool:
        return self._ready

    @property
    def filepath(self) -> Path | None:
        """
        Path instance of the file used to initialize
        DataManager, or None if in-memory/not initialized.
        """
        return self._file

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
        opt = storage.option(key)
        return deepcopy(self._state["options"].get(key, opt.default))

    def set_option(self, key: str, value: Any) -> None:
        """
        Sets the value of an option.

        Args:
            key (str): The key name.
            value (Any): The value to be set.
        """
        self._require()
        self._commit(
            "options", key, storage.validate_option(storage.option(key), value)
        )

    def reset_option(self, key: str) -> None:
        """
        Reset an option to its default value.

        Args:
            key (str): The key name.
        """
        self._require()
        # validate existence, don't need return value
        storage.option(key)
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
        storage.check_key(key)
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
        storage.check_key(key)
        return deepcopy(self._state["data"].get(key, default))

    def set_data(self, key: str, value: Any) -> None:
        """
        Sets a data key's value in the data store.

        Args:
            key (str): The key name.
            value (Any): The value to be set.
        """
        self._require()
        storage.check_key(key)
        self._commit(
            "data", key, storage.encode(value, MAX_DATA_VALUE_BYTES, f"data '{key}'")
        )

    def delete_data(self, key: str) -> None:
        """
        Deletes a data key's value from the data store.

        Args:
            key (str): The key name.
        """
        self._require()
        storage.check_key(key)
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
    def _sanitized(state: dict[str, Any]) -> dict[str, Any]:
        state["__meta__"]["format"] = FORMAT
        options, dropped = storage.sanitize_options(state["options"])
        state["options"] = options
        if dropped:
            _warn(f"ignored obsolete/invalid saved options: {', '.join(sorted(dropped))}")
        return state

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
        text = storage.dump(new)
        self._state = new
        if self._file is not None:
            try:
                self._write(self._file, text)
            except OSError as e:
                _warn(f"cannot write {self._file} ({e}); settings will not persist")
                self._file = None

    @staticmethod
    def _write(file: Path, text: str) -> None:
        # write and replace atomically so a crash never leaves a half-written file
        tmp = file.with_name(file.name + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, file)

    @classmethod
    def _load_json(cls, file: Path) -> dict[str, Any]:
        """Safely load the JSON stored data file."""
        if file.stat().st_size > MAX_DATA_DUMP_BYTES:
            raise UnusableDataError(f"{file.name} is larger than {MAX_DATA_DUMP_BYTES} bytes; using in-memory settings")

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
            return storage.fresh(FORMAT)

        if fmt < FORMAT:
            print(f"[-] BromaIDA.DataManager: Migrating '{file.name}' to new format version...")
        raw = storage.check_format(raw, fmt, FORMAT, _MIGRATIONS, file.name)
        return cls._sanitized(raw)

    @classmethod
    def _import_legacy_shelf(cls, filepath: Path) -> dict[str, Any]:
        """Attempts to read the old shelf (format 0) and migrate it."""
        if not dbm.whichdb(str(filepath)):
            return storage.fresh(FORMAT)

        try:
            with shelve.open(str(filepath), flag="r") as shelf:
                raw = {k: shelf[k] for k in shelf}
        except Exception as e:
            _warn(f"could not read the old shelf ({e}); starting fresh")
            return storage.fresh(FORMAT)

        _warn("migrating old shelf data to the new JSON format...")
        return cls._sanitized(storage.check_format(raw, 0, FORMAT, _MIGRATIONS, "Old Shelf"))
