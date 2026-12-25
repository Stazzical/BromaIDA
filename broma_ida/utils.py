from collections import Counter, defaultdict
from dataclasses import dataclass, field
from os import PathLike
from pathlib import Path
from re import sub, compile
from typing import Final, Iterator

from broma_ida.constants import CALLING_CONVENTIONS


def path_exists(path: str, ext: str = "") -> bool:
    """
    Checks if a path exists.

    Args:
        path (str)
        ext (str, optional): Extension of file. Defaults to "".

    Returns:
        bool
    """
    if path == "" or path is None:
        return False

    if ext == "":
        return Path(path).exists()
    else:
        p_path = Path(path)

        return p_path.suffix == ext and p_path.exists()


def source_key(
    source: str | PathLike[str],
    *,
    base: Path | None = None,
    external_root: str = "",
    strip_suffix: bool = False,
) -> str:
    """
    Produce a unique collision-resistant key for a source file.

    - If the file lives under `base`, return the relative path.
    - Otherwise return the full POSIX path string, or park it under
     `external_root` if provided using a sanitized absolute path
     so two different absolute locations can never collide.
    - Optionally strip the final suffix if `strip_suffix` is `True`.
    """
    p = Path(source).resolve()

    rel: Path | None = None
    if base is not None:
        try:
            rel = p.relative_to(base.resolve())
        except ValueError:
            pass

    if rel is None:
        if not external_root:
            rel = p
        else:
            parts = [external_root]
            # "C:" -> "C", r"\\server\share" -> "server_share"
            parts.append(sub(r"\W+", "_", p.drive).strip("_"))

            # body after the anchor
            body = p.relative_to(p.anchor) if p.anchor else p
            parts.extend(body.parts)
            rel = Path(*parts)

    if strip_suffix:
        rel = rel.with_suffix("")

    return rel.as_posix()


class Tally:
    """Counts events by reason and keeps the first few examples of each."""

    counts: Counter[str]
    examples: dict[str, list[str]]

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.examples: dict[str, list[str]] = defaultdict(list)

    def add(self, reason: str, example: str | None = None, n: int = 1) -> None:
        self.counts[reason] += n
        if example is not None:
            self.examples[reason].append(example)

    @property
    def total(self) -> int:
        return self.counts.total()

    def lines(self, limit: int | None = 3) -> list[str]:
        """Emit all events. `limit` set to None will emit everything."""
        width = max(5, len(str(max(self.counts.values(), default=0))))
        out = []
        for reason, count in self.counts.most_common():
            out.append(f"    {count:>{width}} x {reason}")
            shown = self.examples[reason][:limit]
            out.extend(f"          {ex}" for ex in shown)
            if limit is not None and len(self.examples[reason]) > limit:
                out.append(f"          ... {len(self.examples[reason]) - limit} more")
        return out


class CppUtils:
    """General C++ type utilities."""

    _KEYWORD_NOISE_RE: Final = compile(r"\b(class|struct|enum)\s+")
    """MSVC-only elaborated-type keywords."""

    _BAD_DECORATOR_RE: Final = compile(r"[*&]\s*<")

    _CALL_CONV_RE: Final = compile(rf"\b(?:{'|'.join(CALLING_CONVENTIONS)})\b")

    _DECL_NOISE_RE: Final = compile(
        rf"\b(?:{'|'.join((*CALLING_CONVENTIONS, '__noreturn', '__pure'))})\b"
    )
    """Everything IDA puts between the return type and the argument list."""

    @staticmethod
    def format_ptr(pt: str) -> str:
        """IDA is east pointer (ew)"""
        return sub(r"([^ ])\*", r"\1 *", pt)

    @staticmethod
    def to_ida_equivalent(t: str) -> str:
        """
        IDA always resolves references into raw pointers internally,
        so a canonical type's '&' needs to become '*' before comparing
        against anything sourced from IDA.
        """
        # as of now, the 'geode::' namespace is only for SeedValue classes
        # they're put in 'helpers.hpp'; this won't be needed when we finish
        # the sdk parser.
        return t.replace("geode::", "").replace("&", "*")

    @staticmethod
    def strip_crp(tt: str) -> str:
        """Strips const and any number of pointer/reference decorators."""
        tt = tt.strip()
        while tt and tt[-1] in ("*", "&"):
            tt = tt[:-1].rstrip()
        return tt.removeprefix("const ").removesuffix(" const").strip()

    @staticmethod
    def normalize_type(t: str) -> str:
        """
        Normalize the type string to the following standards:
        - gd:: -> std::
        - east `const` moved to west position
        - pointer/reference attached to type with no spaces
        - whitespace cleaned up with one space after each
         templated type argument

        Args:
            t (str)

        Returns:
            str
        """
        t = t.strip().replace("gd::", "std::")

        # you darn whitespaces get off my property!!
        t = sub(r"\s+", " ", t)
        t = sub(r"\s*,\s*", ", ", t)
        t = sub(r"<\s+", "<", t)
        t = sub(r"\s+>", ">", t)

        # normalize east const to west const
        t = sub(
            r"^((?:(?!const\s*[*&]).)+?)\s+const\s*([*&])$",
            r"const \1\2",
            t
        )

        # normalize east pointer/reference to west pointer/reference
        t = sub(r"\s+([*&])", r"\1", t)

        return t

    @staticmethod
    def split_top_level(arg_str: str) -> list[str]:
        """
        Splits a string of function arguments on top-level
        commas only, respecting nested <>/() depth.

        Args:
            arg_str (str)

        Returns:
            list[str]
        """
        arg_str = arg_str.strip()
        if arg_str in ("", "void"):
            return []

        args, depth, start = [], 0, 0
        for i, c in enumerate(arg_str + ","):
            if c in "<(":
                depth += 1
            elif c in ">)":
                depth -= 1
            elif c == "," and depth == 0:
                args.append(arg_str[start:i].strip())
                start = i + 1

        return args

    @staticmethod
    def split_signature(decl: str) -> tuple[str, str, str]:
        """
        Splits a function declaration as IDA prints it
        into its return type, calling convention and argument list.
        Attributes such as `__noreturn` are dropped,
        and the calling convention is empty if there is none.

        Returns:
            tuple[str, str, str]:
                'unsigned __int64 __fastcall __pure(Foo *this, int (*cb)(int))' ->
                ('unsigned __int64', '__fastcall', 'Foo *this, int (*cb)(int)')
        """
        decl = decl.strip()
        head, params = decl, ""

        end = decl.rfind(")")
        if end != -1:
            depth = 0
            for i in range(end, -1, -1):
                if decl[i] == ")":
                    depth += 1
                elif decl[i] == "(":
                    depth -= 1
                    if depth == 0:
                        head, params = decl[:i], decl[i + 1:end]
                        break

        noise = CppUtils._DECL_NOISE_RE.search(head)
        call_conv = CppUtils._CALL_CONV_RE.search(head)

        return (
            (head[:noise.start()] if noise else head).strip(),
            call_conv.group() if call_conv else "",
            params
        )

    @staticmethod
    def split_params(arg_str: str) -> tuple[list[str], bool]:
        """
        Splits a function's argument list like `split_top_level`,
        but takes a trailing '...' out and reports it separately.

        Returns:
            tuple[list[str], bool]:
                'int a, char const*, ...' -> (['int a', 'char const*'], True)
        """
        args = CppUtils.split_top_level(arg_str)
        is_variadic = bool(args) and args[-1] == "..."
        return (args[:-1] if is_variadic else args), is_variadic

    @staticmethod
    def split_qualified(name: str) -> tuple[list[str], str]:
        """
        Splits a qualified C++ method name.

        Returns:
            tuple[list[str], str]:
                'a::b::C' -> (['a', 'b'], 'C')
        """
        *namespaces, bare = name.split("::")
        return namespaces, bare

    @staticmethod
    def split_scopes(name: str) -> list[str]:
        """'a::b<c::d>::e' -> ['a', 'b<c::d>', 'e']. Splits on '::' outside <> and ()."""
        parts = []
        depth, start, i = 0, 0, 0

        while i < len(name):
            ch = name[i]

            if ch in "<(":
                depth += 1
            elif ch in ">)":
                depth -= 1
            elif depth == 0 and name.startswith("::", i):
                parts.append(name[start:i])
                i += 2
                start = i
                continue

            i += 1

        parts.append(name[start:])
        return parts

    @staticmethod
    def parent_scopes(name: str) -> Iterator[str]:
        """'a::b::c' -> 'a::b', then 'a' (nearest parent first)."""
        scopes = CppUtils.split_scopes(name)
        for i in range(len(scopes) - 1, 0, -1):
            yield "::".join(scopes[:i])

    @staticmethod
    def strip_template_args(segment: str) -> str:
        """`allocator<int>` -> `allocator`"""
        return segment.split("<", 1)[0]

    @staticmethod
    def wrap_namespaces(namespaces: list[str], body: str, inline: bool = False) -> str:
        """Wraps `body` in nested namespaces."""
        if not namespaces:
            return f"{body}"

        opening = " ".join(f"namespace {ns} {{" for ns in namespaces)
        closing = " ".join("}" for _ in namespaces)
        sep = " " if inline else "\n"
        return f"{opening}{sep}{body}{sep}{closing}"

    @staticmethod
    def looks_malformed(raw: str) -> bool:
        """Checks if there are incorrect patterns in the demangle."""
        # i don't know if this is actually needed, but some demangles in IDA looked wrong
        return bool(CppUtils._BAD_DECORATOR_RE.search(raw))

    @staticmethod
    def clean_demangled_type(raw: str) -> str:
        """Cleans demangle string from mangler extra noise."""
        cleaned = CppUtils._KEYWORD_NOISE_RE.sub("", raw)
        # cleaned = CppUtils._INLINE_NAMESPACE_RE.sub("", cleaned)
        return CppUtils.normalize_type(cleaned)


@dataclass(slots=True)
class STLNode:
    """Node dataclass type for keeping structured info of a C++ STL type."""

    const: str
    name: str
    """The actual type."""
    args: list["STLNode"] = field(default_factory=list)
    ptr: str = ""

    @classmethod
    def parse(cls, type_str: str) -> "STLNode":
        """Builds a node tree from a raw type string, normalizing it first."""
        return STLUtils.split_stl_type(CppUtils.normalize_type(type_str))

    @property
    def is_stl(self) -> bool:
        return "std::" in self.name

    @property
    def ida_sanitized(self) -> "STLNode":
        """Copy of this tree spelled the way IDA sees it (refs as pointers, no `geode::`)."""
        return STLNode(
            self.const,
            CppUtils.to_ida_equivalent(self.name),
            [a.ida_sanitized for a in self.args],
            CppUtils.to_ida_equivalent(self.ptr),
        )

    def __str__(self) -> str:
        args = f"<{', '.join(map(str, self.args))}>" if self.args else ""
        return f"{self.const} {self.name}{args}{self.ptr}".lstrip()


class STLUtils:
    """STL utilities."""

    STL_EXPANSION_MAP: Final = {
        "std::map": "std::map<{0}, {1}, std::less<{0}>, std::allocator<std::pair<const {0}, {1}>>>",  # noqa: E501
        "std::unordered_map":
            "std::unordered_map<{0}, {1}, std::hash<{0}>, std::equal_to<{0}>, std::allocator<std::pair<const {0}, {1}>>>",  # noqa: E501
        "std::vector": "std::vector<{0}, std::allocator<{0}>>",
        "std::set": "std::set<{0}, std::less<{0}>, std::allocator<{0}>>",
        "std::unordered_set": "std::unordered_set<{0}, std::hash<{0}>, std::equal_to<{0}>, std::allocator<{0}>>",  # noqa: E501
        "std::list": "std::list<{0}, std::allocator<{0}>>",
        "std::deque": "std::deque<{0}, std::allocator<{0}>>",

        # ditto
        "std::pair": "std::pair<{0}, {1}>",

        # not really a templated type, but whatever
        "std::string": "std::basic_string<char, std::char_traits<char>, std::allocator<char>>"  # noqa: E501
    }
    """Dictionary of STL types to their expanded forms."""

    STL_CORE_ARITY: Final = {
        "std::map": 2, "std::unordered_map": 2,
        "std::vector": 1, "std::set": 1, "std::unordered_set": 1,
        "std::list": 1, "std::deque": 1,
        "std::pair": 2, "std::string": 0,
    }
    """
    Dictionary of the amount of arguments each
    STL type has in its 'sugar' type,
    used to collapse them in `STLUtils.collapse_stl_type`.
    """

    @staticmethod
    def split_stl_type(stl_t: str) -> "STLNode":
        """
        Splits an STL type string into a list of STL type name
        and contained types.

        Args:
            stl_t (str): STL type string. Assumed to be
                normalized first using `CppUtils.normalize_type`.

        Returns:
            STLNode
        """  # noqa: E501
        stl_t = stl_t.strip()
        if stl_t == "":
            return STLNode("", "", ptr="")

        ptr = ""
        while stl_t and stl_t[-1] in ("*", "&"):
            ptr = stl_t[-1] + ptr
            stl_t = stl_t[:-1].rstrip()

        const = "const" if stl_t.startswith("const ") else ""
        if const:
            stl_t = stl_t[len("const "):].lstrip()

        stripped = CppUtils.strip_crp(stl_t)
        if "std::" not in stl_t or "<" not in stl_t or stripped == "std::string":
            return STLNode(const, stripped, ptr=ptr)

        # find the outermost template bracket
        template_start = stl_t.index("<")
        type_name = stl_t[:template_start].strip()
        # everything between outermost < and >
        inner = stl_t[template_start + 1:stl_t.rindex(">")]

        args: list[STLNode] = []
        depth = 0
        token_start = 0

        for i, c in enumerate(inner + ","):
            if c == "<":
                depth += 1
            elif c == ">":
                depth -= 1
            elif c == "," and depth == 0:
                args.append(
                    STLUtils.split_stl_type(inner[token_start:i].strip())
                )
                token_start = i + 1

        return STLNode(const, type_name, args, ptr)

    @staticmethod
    def expand_stl_type(stl_t: str) -> str:
        """
        Expands an STL type.

        Example:
        "std::map<int, int>" ->
        "std::map<int, int, std::less<int>, std::allocator<std::pair<const int, int>>>"

        Args:
            stl_t (str): Unexpanded STL type. Assumed to be
                normalized first using `CppUtils.normalize_type`.

        Returns:
            str
        """
        def expand_node(node: STLNode) -> str:
            if not node.is_stl:
                return f"{node.const} {node.name}{node.ptr}".lstrip()

            if node.name == "std::string":
                return f"{node.const} {STLUtils.STL_EXPANSION_MAP['std::string']}{node.ptr}".lstrip()

            expanded_args = [expand_node(arg) for arg in node.args]

            template = STLUtils.STL_EXPANSION_MAP.get(node.name)
            if template is None:
                # no known default template arguments, keep it as written
                args = f"<{', '.join(expanded_args)}>" if expanded_args else ""
                return f"{node.const} {node.name}{args}{node.ptr}".lstrip()

            return f"{node.const} {template.format(*expanded_args)}{node.ptr}".lstrip()

        return expand_node(STLUtils.split_stl_type(stl_t))

    @staticmethod
    def collapse_stl_type(node: "STLNode") -> "STLNode":
        """
        Collapse an STL type back to its 'sugar' format.

        Args:
            node (STLNode)

        Returns:
            STLNode
        """
        if not node.is_stl or node.name not in STLUtils.STL_CORE_ARITY:
            return STLNode(node.const, node.name, [], node.ptr)

        arity = STLUtils.STL_CORE_ARITY[node.name]
        core_args = [STLUtils.collapse_stl_type(a) for a in node.args[:arity]]

        return STLNode(node.const, node.name, core_args, node.ptr)

    @staticmethod
    def stl_value_types(
        raw: str
    ) -> list[tuple[str, bool]]:
        """
        Walk split_stl_type tree, yielding (bare_type, is_by_value)
        tuples in a list for every leaf type.

        Args:
            raw (str): Raw string of the type. Assumed to be
                normalized first using `CppUtils.normalize_type`.

        Returns:
            list[tuple[str, bool]]: [(stripped_leaf_type, is_by_value), ...]
        """
        results: list[tuple[str, bool]] = []

        def walk(node: "STLNode"):
            if node.args:
                for arg in node.args:
                    walk(arg)
                return

            if node.is_stl or not node.name:
                return

            bare = CppUtils.strip_crp(node.name)
            if not bare:
                return

            by_value = "*" not in node.ptr and "&" not in node.ptr
            results.append((bare, by_value))

        walk(STLUtils.split_stl_type(raw))
        return results
