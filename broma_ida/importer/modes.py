from dataclasses import dataclass


@dataclass(frozen=True)
class ImportMode:
    id: str
    """Saved in the IDB as `import.mode`."""
    label: str
    """Printable label for the mode."""
    gd_version: int
    """Value of the `BROMAIDA_GD_VERSION` macro in the generated header."""


IMPORT_MODES: tuple[ImportMode, ...] = (
    ImportMode("gd-2.208x", "GD 2.208x", 22080),
    ImportMode("gd-2.209x", "GD 2.209x", 22090),
)

MODES_BY_KEY: dict[str, ImportMode] = {
    m.id: m for m in IMPORT_MODES
}

DEFAULT_IMPORT_MODE = MODES_BY_KEY["gd-2.209x"]
