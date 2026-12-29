from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence

from broma_ida.data import storage
from broma_ida.data.data_manager import DataManager


class ImportCancelled(Exception):
    """Raised by a handler when the user aborts the import."""


@dataclass(frozen=True)
class NameConflict:
    ea: int
    ida_name: str
    broma_name: str


class ImportHandler:
    """
    Everything the importer needs from its environment.

    The base class uses built-in defaults for options
    (optionally overridden by a dict) and falls back to safe defaults
    for implemented methods.
    """

    def __init__(self, options: Mapping[str, Any] | None = None):
        self._overrides = dict(options or {})

    def begin(self) -> None:
        """Called to signal for any needed preprocessing."""
        pass

    def option(self, key: str) -> Any:
        # raises on unknown keys
        definition = storage.option(key)
        return self._overrides.get(key, definition.default)

    def warn(self, message: str) -> None:
        print(f"[!] BromaImporter: {message}")

    def info(self, message: str) -> None:
        pass

    def progress(self, text: str) -> AbstractContextManager[None]:
        return nullcontext()

    def stl_mismatch(self) -> Literal["overwrite", "cancel", "delete"]:
        return "cancel"

    def confirm_types_import(self) -> Literal["import", "skip", "always_skip"]:
        return "import"

    def mark_function(self, ea: int) -> bool:
        return False

    def merge_comment(self, ea: int) -> bool:
        return bool(self.option("always_overwrite_merge_information"))

    def retry_types_import(self, problem: str) -> bool:
        return False

    def resolve_name_conflicts(self, conflicts: Sequence[NameConflict]) -> set[int]:
        """Returns the addresses whose name should be overwritten from Broma."""
        if self.option("always_overwrite_idb"):
            return {c.ea for c in conflicts}
        return set()

    def name_taken(self, ea: int, owner_ea: int, name: str) -> bool:
        return False

    def locate_enums(self, expected: Path) -> Path | Literal["skip"] | None:
        """Asked when Enums.hpp is missing. None means there is no answer."""
        return "skip"


class SimpleImportHandler(ImportHandler):
    """Simple handler for the importer implementing DataManager as its option store."""

    _store: DataManager

    def __init__(self, store: DataManager):
        super().__init__()
        self._store = store

    def option(self, key: str) -> Any:
        return self._store.get_option(key)

    def begin(self) -> None:
        self._store.refresh()
