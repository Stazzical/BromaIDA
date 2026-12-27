from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
# using this thing instead of Path cause of slashes!!
from pathlib import PurePosixPath
from re import fullmatch
from typing import Counter, Mapping

from ida_dirtree import (
    get_std_dirtree,
    dirtree_t as ida_dirtree_t,
    dirtree_visitor_t as ida_dirtree_visitor_t,
    DIRTREE_LOCAL_TYPES
)

from broma_ida.utils import CppUtils


ROOT_FOLDER         = "/BromaIDA"
"""Root dirtree folder for type definitions."""
HEADERS_FOLDER      = f"{ROOT_FOLDER}/_headers"
BROMAIDA_FOLDER     = f"{ROOT_FOLDER}/_bromaida"
STL_FOLDER          = f"{ROOT_FOLDER}/_stl"
VTABLES_FOLDER      = f"{ROOT_FOLDER}/_vtables"
OTHER_FOLDER        = f"{ROOT_FOLDER}/_other"
"""Types the import created that Broma doesn't explicitly define."""
NAMESPACES_FOLDER   = f"{OTHER_FOLDER}/_namespaces"
"""Leftover unclaimed classes that were grouped together under their namespace."""
FORWARD_FOLDER      = f"{ROOT_FOLDER}/_forward"
"""Forward declarations made while applying signatures."""

NAMESPACE_SKIP = 1
"""Number of leading scopes omitted from namespace-derived subpaths."""

NEST_FOLDER_MIN = 5
"""Minimum number of directly nested types before creating a parent subfolder."""

BIG_NAMESPACE = 20
"""Minimum number of leftover unclaimed namespace members required to trigger subdivision."""


def local_types_tree() -> ida_dirtree_t:
    return get_std_dirtree(DIRTREE_LOCAL_TYPES)


def _warn(message: str) -> None:
    print(f"[!] BromaIDA.Dirtree: {message}")


@dataclass(frozen=True)
class Entry:
    """A dirtree entry."""
    path: str
    is_dir: bool

    @property
    def name(self) -> str:
        return PurePosixPath(self.path).name


class _Collector(ida_dirtree_visitor_t):
    def __init__(self, tree: ida_dirtree_t) -> None:
        ida_dirtree_visitor_t.__init__(self)
        self.tree = tree
        self.entries: list[Entry] = []

    def visit(self, c, de) -> int:
        path = self.tree.get_abspath(c)

        if de.valid() and path not in ("", "/"):
            self.entries.append(Entry(path, de.isdir))

        return 0


def walk(tree: ida_dirtree_t | None = None) -> list[Entry]:
    """
    Walk every entry in `tree` at any depth and return a list
    of all of them as `Entry` dataclass instances.

    Args:
        tree (ida_dirtree_t | None, optional):
            Defaults to the Local Types subview.

    Returns:
        list[Entry]
    """
    tree = local_types_tree() if tree is None else tree

    collector = _Collector(tree)
    tree.traverse(collector)

    return collector.entries


def linked_type_paths(tree: ida_dirtree_t | None = None) -> dict[str, str]:
    """
    Every type inside `tree` returned as
    type name -> its current path.

    Args:
        tree (ida_dirtree_t | None, optional):
            Defaults to the Local Types subview.

    Returns:
        dict[str, str]
    """
    return {e.name: e.path for e in walk(tree) if not e.is_dir}


def linked_type_names(tree: ida_dirtree_t | None = None) -> set[str]:
    """
    Set of names of every linked (non-orphan) entry inside `tree`.

    Args:
        tree (ida_dirtree_t | None, optional):
            Defaults to the Local Types subview.

    Returns:
        set[str]
    """
    return set(linked_type_paths(tree))


def ensure_folder(folder: str, tree: ida_dirtree_t | None = None) -> bool:
    """Creates `folder` and any missing parents."""
    tree = local_types_tree() if tree is None else tree
    path = ""

    # parts[0] is "/"
    for part in PurePosixPath(folder).parts[1:]:
        path += f"/{part}"
        if tree.isdir(path):
            continue

        err = tree.mkdir(path)
        if err != 0:
            _warn(f"Couldn't create '{path}': {ida_dirtree_t.errstr(err)}")
            return False

    return True


@dataclass
class OrganizeReport:
    placed: Counter[str] = field(default_factory=Counter)
    moved: int = 0
    failed: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    residue: list[str] = field(default_factory=list)


class DirtreePlan:
    """Snapshot the tree once, let passes claim types, commit the minimum number of moves."""

    _before: set[str] | None = None
    _tree: ida_dirtree_t
    _dirs: set[str]
    _path: dict[str, str]
    _ours: set[str] = set()
    _nested: Counter[str] | None = None

    target: dict[str, str] = {}
    why: dict[str, str] = {}

    def __init__(
        self,
        before: set[str] | None = None,
        tree: ida_dirtree_t | None = None
    ):
        self._before = before
        self._tree = local_types_tree() if tree is None else tree

        entries = walk(self._tree)
        self._dirs = {e.path for e in entries if e.is_dir}
        self._path = {e.name: e.path for e in entries if not e.is_dir}

        self._ours: set[str] = set()
        self._nested: Counter[str] | None = None

        self.target: dict[str, str] = {}
        self.why: dict[str, str] = {}

    @property
    def names(self):
        return self._path.keys()

    def owned(self, name: str) -> bool:
        """Ours if claimed as such, already under ROOT_FOLDER, or created by this import."""
        if name in self._ours:
            return True

        path = self._path.get(name)
        if path is None:
            return False

        if path.startswith(f"{ROOT_FOLDER}/"):
            return True

        return self._before is not None and name not in self._before

    def claim(self, name: str, folder: str, why: str, *, ours: bool = False) -> bool:
        """
        Claim the name for moving to a folder.
        First claim wins.

        Args:
            name (str): Name of the type.
            folder (str): Folder to put the type inside.
            why (str): Label for what a type was claimed for.
            ours (bool, optional): Whether the current import
                defines this name (from Broma, headers or codegen).
                Defaults to False.
        """
        if name not in self._path or name in self.target:
            return False

        if ours:
            self._ours.add(name)
        elif not self.owned(name):
            return False

        self.target[name] = folder
        self.why[name] = why
        return True

    def unclaimed(self) -> list[str]:
        return [n for n in self._path if n not in self.target and self.owned(n)]

    def type_parent(self, name: str) -> str | None:
        """Nearest enclosing scope that is itself a type (a class), else None."""
        for parent in CppUtils.parent_scopes(name):
            if parent in self._path:
                return parent
        return None

    def nested_count(self, parent: str) -> int:
        if self._nested is None:
            self._nested = Counter(
                p for n in self._path if (p := self.type_parent(n)) is not None
            )
        return self._nested[parent]

    def namespace_subpath(self, name: str) -> str:
        scopes = CppUtils.split_scopes(name)[:-1]
        out = []

        for i, seg in enumerate(scopes):
            if "::".join(scopes[: i + 1]) in self._path:
                break
            if i >= NAMESPACE_SKIP:
                out.append(seg)

        return "/".join(out)

    def _mkdirs(self, folder: str) -> bool:
        if folder in self._dirs:
            return True

        if not ensure_folder(folder, self._tree):
            return False

        path = ""
        for part in PurePosixPath(folder).parts[1:]:
            path += f"/{part}"
            self._dirs.add(path)

        return True

    def commit(self) -> OrganizeReport:
        report = OrganizeReport()

        for name, folder in self.target.items():
            report.placed[folder] += 1
            if self.why[name] == "other":
                report.residue.append(name)

            src = self._path[name]
            if src.rpartition("/")[0] == folder:
                continue

            if not self._mkdirs(folder):
                report.failed.append(name)
                continue

            if (err := self._tree.rename(src, f"{folder}/{name}")) != 0:
                _warn(f"couldn't move '{src}' to '{folder}' ({err})")
                report.failed.append(name)
            else:
                report.moved += 1

        return report


def _with_subpath(base: str, sub: str) -> str:
    return f"{base}/{sub}" if sub else base


def _top(folder: str) -> str:
    """'/BromaIDA/Cocos2d/extension' -> 'Cocos2d'"""
    return folder.removeprefix(f"{ROOT_FOLDER}/").split("/")[0]


def claim_broma_classes(plan: DirtreePlan, class_folders: Mapping[str, str]) -> list[str]:
    missing = []
    for name, base in class_folders.items():
        folder = _with_subpath(base, plan.namespace_subpath(name))
        if not plan.claim(name, folder, "broma", ours=True) and name not in plan.names:
            missing.append(name)
    return missing


# declared types found by codegen
def claim_declared(plan: DirtreePlan, origins: Mapping[str, str]) -> None:
    for name, origin in origins.items():
        # plugin-emitted types
        if origin == "bromaida":
            plan.claim(name, BROMAIDA_FOLDER, "declared", ours=True)
        else:
            base = f"{HEADERS_FOLDER}/{origin}"
            plan.claim(name, _with_subpath(base, plan.namespace_subpath(name)), "declared", ours=True)


def claim_stl_primaries(plan: DirtreePlan, names: Iterable[str]) -> None:
    for name in names:
        plan.claim(name, STL_FOLDER, "stl")


# vtbl types created by the clang parser
def vtable_owner(name: str, names) -> str | None:
    base = name.removesuffix("_layout")
    if not base.endswith("_vtbl"):
        return None

    stem = base.removesuffix("_vtbl")
    if stem in names:
        return stem

    # generated secondary vftables
    owner, sep, offset = stem.rpartition("_")
    if sep and owner in names and fullmatch(r"[0-9A-Fa-f]{2,}", offset):
        return owner

    return None


def claim_vtables(plan: DirtreePlan) -> None:
    # no mind if we claim vtable types for classes we own anyway
    for name in plan.names:
        owner = vtable_owner(name, plan.names)
        if owner is None or not plan.owned(owner):
            continue

        owner_folder = plan.target.get(owner)
        folder = VTABLES_FOLDER if owner_folder is None else f"{VTABLES_FOLDER}/{_top(owner_folder)}"
        plan.claim(name, folder, "vtable", ours=True)


def claim_nested(plan: DirtreePlan) -> None:
    # sorting by string length necessarily means types deeper in scope come first
    for name in sorted(plan.unclaimed(), key=len):
        parent = plan.type_parent(name)
        # skip type with no parent scope and stl types
        if parent is None or plan.why.get(parent) == "stl":
            continue

        folder = plan.target.get(parent)
        if folder is None:
            continue

        if plan.nested_count(parent) >= NEST_FOLDER_MIN:
            folder = f"{folder}/{CppUtils.split_scopes(parent)[-1]}::"

        plan.claim(name, folder, "nested")


# groups unclaimed leftover types into namespaces
def claim_namespaces(plan: DirtreePlan) -> None:
    groups: dict[str, list[str]] = defaultdict(list)

    for name in plan.unclaimed():
        scopes = CppUtils.split_scopes(name)
        if len(scopes) > 1:
            groups[scopes[0]].append(name)

    for ns, members in groups.items():
        split = len(members) > BIG_NAMESPACE
        for name in members:
            folder = f"{NAMESPACES_FOLDER}/{ns}"

            if split:
                head = CppUtils.strip_template_args(CppUtils.split_scopes(name)[1])
                # anonymous types
                folder += f"/{'_anonymous' if head.startswith('$') else head}"

            plan.claim(name, folder, "namespace")


def claim_rest(plan: DirtreePlan) -> None:
    for name in plan.unclaimed():
        plan.claim(name, OTHER_FOLDER, "other")


def organize(
    class_folders,
    declared,
    stl_primaries,
    before = None,
    tree: ida_dirtree_t | None = None
) -> OrganizeReport:
    """Orchestrates a full organization of imported class types in `tree`'s dirtree view."""
    plan = DirtreePlan(before, tree)
    missing = claim_broma_classes(plan, class_folders)
    claim_declared(plan, declared)
    claim_stl_primaries(plan, stl_primaries)
    claim_vtables(plan)
    claim_nested(plan)
    claim_namespaces(plan)
    claim_rest(plan)
    report = plan.commit()
    report.missing = missing
    return report


def summarize(report: OrganizeReport) -> list[str]:
    tops: Counter[str] = Counter()
    for folder, n in report.placed.items():
        tops[folder.removeprefix(f"{ROOT_FOLDER}/").split("/")[0]] += n

    lines = [
        f"[+] BromaIDA.Dirtree: {sum(tops.values()):,} types organized ({report.moved:,} moved): "
        + " | ".join(f"{k} {v:,}" for k, v in tops.most_common())
    ]

    if report.missing:
        lines.append(
            f"[!] BromaIDA.Dirtree: {len(report.missing)} Broma classes have no type in this IDB "
            f"(e.g. {', '.join(report.missing[:5])})"
        )
    if report.failed:
        lines.append(
            f"[!] BromaIDA.Dirtree: {len(report.failed)} types couldn't be moved "
            f"(e.g. {', '.join(report.failed[:5])})"
        )

    direct = [n for n in report.residue]
    if direct:
        lines.append(
            f"[-] BromaIDA.Dirtree: {len(direct)} types matched no pass and sit in '_other' "
            f"(e.g. {', '.join(direct[:8])})."
        )

    return lines


def move(src: str, folder: str, tree: ida_dirtree_t | None = None) -> bool:
    """Moves the entry at `src` into `folder`, creating it if needed."""
    tree = local_types_tree() if tree is None else tree

    dst = f"{folder}/{PurePosixPath(src).name}"
    if src == dst:
        return True

    if folder == src or folder.startswith(f"{src}/"):
        # IDA reports success for this and then the whole subtree is unreachable
        _warn(f"Refusing to move '{src}' into itself")
        return False

    if not ensure_folder(folder, tree):
        return False

    err = tree.rename(src, dst)
    if err != 0:
        _warn(f"Couldn't move '{src}' to '{folder}': {ida_dirtree_t.errstr(err)}")
        return False

    return True


def adopt_orphaned_types(til_names: Iterable[str], folder: str = OTHER_FOLDER) -> int:
    """
    Links orphaned types that exist but have no dirtree entry
    in local types dirtree into `folder`.

    Args:
        folder (str):
            Defaults to `OTHER_FOLDER`.

    Returns:
        int: Count of successful links of orphaned types.
    """
    tree = local_types_tree()

    linked = linked_type_names(tree)
    orphans = [n for n in til_names if n not in linked]
    if not orphans or not ensure_folder(folder, tree):
        return 0

    return sum(tree.link(f"{folder}/{n}") == 0 for n in orphans)


def root_types(tree: ida_dirtree_t | None = None) -> list[str]:
    """
    Names of every type inside `ROOT_FOLDER`,
    i.e. everything the plugin imported, filed or created.

    Args:
        tree (ida_dirtree_t | None, optional):
            Defaults to the Local Types subview.

    Returns:
        list[str]
    """
    return [
        e.name for e in walk(tree)
        if not e.is_dir and e.path.startswith(f"{ROOT_FOLDER}/")
    ]
