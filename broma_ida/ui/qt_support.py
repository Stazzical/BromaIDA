from functools import cache
from importlib.util import find_spec
from pathlib import Path
import re
import sys

from ida_kernwin import warning as ida_warning

from broma_ida.metadata import PLUGIN_NAME


@cache
def _max_python() -> tuple[int, int] | None:
    """Reads shiboken6's limit without importing it, which can crash IDA."""
    spec = find_spec("shiboken6")
    if spec is None or spec.origin is None:
        return None
    match = re.search(
        r"__maximum_python_version__\s*=\s*\((\d+),\s*(\d+)\)",
        Path(spec.origin).read_text(encoding="utf-8"),
    )
    return (int(match[1]), int(match[2])) if match else None


def qt_bindings_safe() -> bool:
    limit = _max_python()
    return limit is None or sys.version_info[:2] <= limit


# warns once per IDA session
@cache
def warn_if_qt_unsafe() -> None:
    if qt_bindings_safe():
        return

    major, minor = _max_python() # type: ignore
    message = (
        f"{PLUGIN_NAME}: this IDA's PySide6 supports Python up to "
        f"{major}.{minor}, but IDA is running "
        f"{sys.version_info.major}.{sys.version_info.minor}.\n"
        f"Qt popups are disabled to avoid a crash. To enable them, switch "
        f"to Python {major}.{minor} with idapyswitch and restart IDA.\n"
        "Note that this can also change Python for your other IDA versions."
    )
    print(message)
    ida_warning(message)
