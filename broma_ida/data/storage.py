import json
import re
from typing import Any, Callable

from broma_ida.data.settings import (
    DEFINED_BY_KEY, RENAMED_KEYS, SettingDefinition
)


# hard limits
MAX_OPTION_BYTES = 4 * 1024
MAX_DATA_VALUE_BYTES = 256 * 1024
MAX_DATA_DUMP_BYTES = 4 * 1024 * 1024

_KEY_RE = re.compile(r"[a-z][a-z0-9_.]{0,63}")


class StorageError(Exception): ...
# newer format, missing migration, over the size cap
class UnusableDataError(StorageError): ...
class UnknownOptionError(StorageError, KeyError): ...
class InvalidValueError(StorageError, ValueError): ...


def fresh(fmt: int) -> dict[str, Any]:
    """Fresh data store schema: {__meta__, options, data}"""
    return {"__meta__": {"format": fmt}, "options": {}, "data": {}}


def check_key(key: Any) -> None:
    if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
        raise InvalidValueError(f"invalid key {key!r} (want {_KEY_RE.pattern})")


def option(key: str) -> SettingDefinition:
    """Gets an option by key."""
    opt = DEFINED_BY_KEY.get(key)

    if opt is not None:
        return opt

    if key in RENAMED_KEYS:
        raise UnknownOptionError(f"option '{key}' was renamed to '{RENAMED_KEYS[key]}'")
    raise UnknownOptionError(f"unknown option '{key}'")


def encode(value: Any, limit: int, what: str) -> Any:
    """Plain-JSON check + size cap. Returns a normalized deep copy."""
    try:
        text = json.dumps(value, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError) as e:
        raise InvalidValueError(f"{what}: not plain JSON data ({e})") from None

    if len(text.encode("utf-8")) > limit:
        raise InvalidValueError(f"{what}: larger than {limit} bytes")
    return json.loads(text)


def validate_option(opt: SettingDefinition, value: Any) -> Any:
    """Validates the value of an option."""
    t = opt.value_type

    if t is float and type(value) is int:
        value = float(value)

    if type(value) is not t:
        raise InvalidValueError(
            f"option '{opt.key}' expects {t.__name__}, got {type(value).__name__}"
        )

    value = encode(value, MAX_OPTION_BYTES, f"option '{opt.key}'")

    if opt.validate is not None and not opt.validate(value):
        raise InvalidValueError(f"option '{opt.key}': {value!r} rejected by validator")

    return value


def sanitize_options(options: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """
    Applies renames, drops unknown/invalid entries.

    Returns:
        tuple[dict[str, Any], list[str]]:
            (out, dropped_keys)
    """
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
            out[new_key] = validate_option(opt, value)
        except InvalidValueError:
            dropped.append(key)

    return (out, dropped)


def dump(state: dict[str, Any], indent: int | None = None) -> str:
    text = json.dumps(
        state, indent=indent, sort_keys=True,
        separators=None if indent else (",", ":")
    )

    if len(text.encode("utf-8")) > MAX_DATA_DUMP_BYTES:
        raise InvalidValueError(f"data dump exceeds maximum of {MAX_DATA_DUMP_BYTES} bytes")
    return text


def check_format(
        raw: dict[str, Any], currentfmt: int, targetfmt: int,
        migrations: dict[int, Callable[[dict[str, Any]], dict[str, Any]]],
        name: str
    ) -> dict[str, Any]:
    """
    Checks if the format version is different between
    `raw`'s number and the target. Will automatically
    use `migrations` to migrate the format to target
    version.

    Args:
        raw (dict[str, Any]): Raw data.
        currentfmt (int): The current format version of the
            raw data store.
        targetfmt (int): The target format version.
        migrations (dict[int, Callable[[dict[str, Any]], dict[str, Any]]]):
            Callables that migrate older formats to newer versions.
        name (str): Name of the data store being checked.

    Returns:
        dict[str, Any]: The finalized data after potential
            migrations done.
    """
    if currentfmt > targetfmt:
        raise UnusableDataError(f"{name} with format {currentfmt} is newer than current format {targetfmt}")

    if currentfmt < targetfmt:
        print(f"[!] BromaIDA: Migrating '{name}' to new format version...")
        while currentfmt < targetfmt:
            migrate = migrations.get(currentfmt)
            if migrate is None:
                raise UnusableDataError(f"{name}: no migration from format {currentfmt} available")

            raw = migrate(raw)
            new_fmt = raw["__meta__"]["format"]
            if new_fmt <= currentfmt:
                raise UnusableDataError(f"{name}: migration from format {currentfmt} did not advance")

            currentfmt = new_fmt

    return raw
