import re
from dataclasses import dataclass, field
from enum import auto, Enum
from pathlib import Path


class HeaderMode(Enum):
    DEFAULT = auto()
    PARSE = auto()
    FILTER = auto()
    ENUMS_ONLY = auto()


@dataclass(frozen=True, slots=True)
class Declared:
    kind: str
    """class, struct, union, enum, typedef, using"""
    origin: str
    """Header file stem, e.g. 'cocos2d', 'fmod', 'Enums'"""


@dataclass(slots=True)
class HeaderContent:
    lines: list[str] = field(default_factory=list)
    declared: dict[str, Declared] = field(default_factory=dict)
    """qualified name -> Declared"""


def read_header(path: Path, mode: HeaderMode = HeaderMode.DEFAULT) -> HeaderContent:
    with open(path, encoding="utf-8-sig") as fr:
        raw = fr.readlines()

    content = HeaderContent()
    own = raw
    if mode == HeaderMode.ENUMS_ONLY:
        content.lines = own = _enums_only(raw)
    elif mode == HeaderMode.PARSE:
        content.lines = _inline_includes(raw, path.parent, content)
    elif mode == HeaderMode.FILTER:
        content.lines = _filter_includes(raw)
    else:
        content.lines = raw

    for name, kind in scan_declarations(own).items():
        content.declared.setdefault(name, Declared(kind, path.stem))
    return content


def _filter_includes(lines: list[str]) -> list[str]:
    return [f"// {l}" if l.startswith('#include "') else l for l in lines]


def _inline_includes(lines: list[str], base_dir: Path, content: HeaderContent) -> list[str]:
    out: list[str] = []

    for line in lines:
        if not line.startswith('#include "'):
            out.append(line)
            continue

        out.append(f"// {line}")
        rel = line.split('"')[1]
        full = (base_dir / rel).resolve()
        try:
            with open(full, encoding="utf-8-sig") as fr:
                nested = fr.readlines()
        except FileNotFoundError:
            print(f"[!] BromaIDA.HeaderReader: Couldn't resolve relative include '{rel}' from '{base_dir}'! Skipping...")
            continue

        for name, kind in scan_declarations(nested).items():
            content.declared.setdefault(name, Declared(kind, full.stem))

        out.extend(_inline_includes(nested, full.parent, content))
        out.append("\n\n")

    return out


def _enums_only(lines: list[str]) -> list[str]:
    out: list[str] = []
    macro_depth = enum_depth = 0
    in_enum = False

    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith(("#if", "#ifdef", "#ifndef")):
            macro_depth += 1
            continue
        if stripped.startswith("#endif"):
            macro_depth -= 1
            continue

        # ignore enums inside ifdef macro blocks
        if macro_depth or stripped.startswith("#"):
            continue

        if not in_enum:
            if not stripped.startswith("enum class "):
                continue
            in_enum = True

        out.append(line)
        enum_depth += line.count("{") - line.count("}")
        if enum_depth == 0 and ";" in line:
            in_enum = False
            out.append("\n")

    return out


_SCOPE = re.compile(r"(?:typedef\s+)?(?:template\s*<[^>]*>\s*)?(class|struct|union|enum\s+class|enum\s+struct|enum)\s+(\w+)")
_USING = re.compile(r"using\s+(\w+)\s*=")
_FNPTR_TYPEDEF = re.compile(r"typedef\b.*\(\s*[\w:]*\s*\*\s*(\w+)\s*\)")
_TYPEDEF = re.compile(r"typedef\b[^{}]*?(\w+)\s*(?:\[[^\]]*\])?\s*;")
_TYPEDEF_CLOSE = re.compile(r"\}\s*(\w+)\s*;")
_NAMESPACE = re.compile(r"(?:inline\s+)?namespace\s+(\w+)\s*(\{)?")


def scan_declarations(lines: list[str]) -> dict[str, str]:
    """Names declared at namespace scope: class/struct/union/enum/typedef/using -> kind."""
    text = re.sub(r"/\*.*?\*/", "", "".join(lines), flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)

    found: dict[str, str] = {}
    scopes: list[tuple[str, str, int]] = []
    """(kind, name, depth its body opens at)"""
    pending_ns: str | None = None
    depth = 0

    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue

        if pending_ns and s.startswith("{"):
            scopes.append(("namespace", pending_ns, depth + 1))
            pending_ns = None

        if m := _NAMESPACE.match(s):
            if m.group(2):
                scopes.append(("namespace", m.group(1), depth + 1))
            else:
                pending_ns = m.group(1)
        else:
            only_ns = all(k == "namespace" for k, _, _ in scopes)
            prefix = "::".join(n for k, n, _ in scopes if k == "namespace")
            q = lambda n: f"{prefix}::{n}" if prefix else n

            if only_ns:
                if m := _SCOPE.match(s):
                    kind = m.group(1).split()[0]
                    found[q(m.group(2))] = kind
                    if "{" in s and not s.rstrip().endswith(";"):
                        scopes.append((kind, m.group(2), depth + 1))
                elif m := _USING.match(s):
                    found[q(m.group(1))] = "using"
                elif s.startswith("typedef"):
                    if m := _FNPTR_TYPEDEF.match(s) or _TYPEDEF.match(s):
                        found[q(m.group(1))] = "typedef"

            if (m := _TYPEDEF_CLOSE.match(s)) and sum(k != "namespace" for k, _, _ in scopes) <= 1:
                found[q(m.group(1))] = "typedef"

        depth += s.count("{") - s.count("}")
        while scopes and depth < scopes[-1][2]:
            scopes.pop()

    return found
