from collections import Counter
from dataclasses import dataclass, field
from functools import cached_property
from typing import Container, Iterable

from pybroma import Class, Function

from broma_ida.constants import BROMA_PLATFORMS
from broma_ida.models.argtype import RetType
from broma_ida.models.binding import FunctionSignature
from broma_ida.utils import CppUtils, STLUtils


@dataclass(slots=True)
class GraphIssues:
    """Problems found while building a ClassGraph, for the caller to report."""

    cycles: list[list[str]] = field(default_factory=list)
    """Chain of cyclic class dependencies: ["A", "B", "C", "A"]"""
    redeclared: list[tuple[str, str]] = field(default_factory=list)
    """(qualified function name, Broma source file as given by pybroma)"""
    return_conflicts: list[tuple[str, FunctionSignature, FunctionSignature]] = field(default_factory=list)
    """(class, own virtual, base virtual): same parameters, but a return type C++ doesn't allow."""


@dataclass(frozen=True, slots=True)
class STLMember:
    """Member of an STL stub definition."""

    type: str
    name: str

    @property
    def expanded_type(self) -> str:
        if "std::" not in self.type:
            return self.type
        return STLUtils.expand_stl_type(self.type)

    def __str__(self) -> str:
        return f"{self.type} {self.name}"


@dataclass(slots=True)
class STLStubDefinition:
    class_name: str
    members: list[STLMember] = field(default_factory=list)

    def emit(self) -> str:
        if not self.members:
            return ""

        body = f"class {self.class_name} {{\npublic:\n"

        for m in self.members:
            body += f"\t{m};\n"

        body += "};\n"

        return body


@dataclass(slots=True)
class STLTypeDefinitions:
    ptr: STLStubDefinition
    value: STLStubDefinition


class ClassGraph:
    """Encodes the full inheritance topology of all Broma classes."""

    _classes: dict[str, Class]
    _platform: BROMA_PLATFORMS
    _info: dict[str, "ClassGraph._ClassInfo"]
    _freefunc_type_refs: dict[str, list[tuple[str, bool, bool]]]
    _bases: dict[str, list[str]]
    _namespace_only: set[str]

    class_order: list[str]
    issues: GraphIssues

    @dataclass
    class _ClassInfo:
        """All relevant info of a Broma class for ClassGraph."""

        name: str
        """Name of the class."""

        # list instead of set to keep the order for imports
        own_virtuals: list[FunctionSignature] = field(default_factory=list)
        """All of the class's own virtuals."""

        inherited_virtuals: set[FunctionSignature] = field(default_factory=set)
        """Virtual functions inherited from superclasses"""
        inherited_virtuals_by_name: dict[str, set[FunctionSignature]] = field(default_factory=dict)
        """Overriden virtuals in the inheritence chain keyed by function name"""

        type_refs: dict[str, list[tuple[str, bool, bool]]] = field(default_factory=dict)
        """normalized_type -> [(stripped_leaf_type, is_by_value, is_from_function), ...]"""


    def __init__(
        self,
        classes: dict[str, Class],
        platform: BROMA_PLATFORMS,
        functions: Iterable[Function] = ()
    ):
        self._classes = classes
        self._platform = platform

        self._info = {}
        self._freefunc_type_refs: dict[str, list[tuple[str, bool, bool]]] = {}

        # check freestanding functions for STL types
        for func in functions:
            proto = func.prototype
            for t in (proto.ret, *(arg_t for _, arg_t in proto.args)):
                self._add_type_ref(self._freefunc_type_refs, t.name, from_func=True)

        self._bases = {
            name: list(cls.superclasses_for(platform))
            for name, cls in classes.items()
        }

        self.class_order = []
        self.issues = GraphIssues()
        namespace_prefixes: set[str] = set()

        for name, cls in classes.items():
            if "::" in name:
                namespace_prefixes.add("::".join(name.split("::")[:-1]))
            self._info[name] = self._build_class_info(name, cls)

        self._namespace_only = {
            n for n in namespace_prefixes
            if (cls := classes.get(n)) is not None
            and cls.fields
            and not self._bases[n]
            and all(
                (ff := f.getAsFunctionBindField()) is not None and ff.prototype.is_static
                for f in cls.fields
            )
            and not any(n in bases for bases in self._bases.values())
        }

        # inherited_virtuals needs all _ClassInfo to already exist
        # (it recurses across classes), so it can't be folded into
        # the loop above
        for name in classes:
            self._info[name].inherited_virtuals = self.get_inherited_virtuals(name)

        for name, info in self._info.items():
            for own_sig in info.own_virtuals:
                for base_sig in info.inherited_virtuals_by_name.get(own_sig.name, ()):
                    # equality is name + parameters, so this is a true override
                    if (
                        base_sig == own_sig
                        and self._returns_conflict(own_sig.ret, base_sig.ret)
                    ):
                        self.issues.return_conflicts.append((name, own_sig, base_sig))

        self._emit_order()

    @staticmethod
    def _add_type_ref(
        type_refs: dict[str, list[tuple[str, bool, bool]]],
        raw: str,
        from_func: bool = False
    ):
        normalized = CppUtils.normalize_type(raw)
        if normalized in type_refs:
            return

        if "std::" in normalized:
            type_refs[normalized] = [
                (leaf, by_value, from_func)
                for leaf, by_value in STLUtils.stl_value_types(normalized)
            ]
        else:
            bare = CppUtils.strip_crp(normalized)
            if bare:
                by_value = "*" not in normalized and "&" not in normalized
                type_refs[normalized] = [(bare, by_value, from_func)]

    def _build_class_info(
        self,
        name: str,
        cls: Class
    ) -> "ClassGraph._ClassInfo":
        """
        Single pass over a class's fields, populating both
        own_virtuals and type_refs at once.
        """
        info = ClassGraph._ClassInfo(name=name)
        seen_sigs: set[FunctionSignature] = set()

        for f in cls.fields:
            ff = f.getAsFunctionBindField()
            mf = f.getAsMemberField()

            if ff is not None:
                self._add_type_ref(info.type_refs, ff.prototype.ret.name, from_func=True)
                for _, arg_t in ff.prototype.args:
                    self._add_type_ref(info.type_refs, arg_t.name, from_func=True)

                # lowkey don't need *all* of them
                ff_sig = FunctionSignature.from_field(name, ff, self._platform)

                if ff_sig in seen_sigs:
                    self.issues.redeclared.append((ff_sig.qualified_name, cls.source))

                seen_sigs.add(ff_sig)

                if ff.prototype.is_virtual:
                    info.own_virtuals.append(ff_sig)
            elif mf is not None:
                self._add_type_ref(info.type_refs, mf.type.name)

        return info

    def get_inherited_virtuals(self, cls_name: str) -> set[FunctionSignature]:
        info = self._info.get(cls_name)
        if info is None:
            return set()

        if info.inherited_virtuals:
            return info.inherited_virtuals

        cls = self._classes.get(cls_name)
        if cls is None:
            return set()

        # getting all virtual functions that the bases
        # (and also their bases) declare themselves
        sigs: set[FunctionSignature] = set()
        for base in self._bases.get(cls_name, []):
            base_info = self._info.get(base)
            if base_info:
                sigs |= set(base_info.own_virtuals)
            sigs |= self.get_inherited_virtuals(base)

        for sig in sigs:
            info.inherited_virtuals_by_name.setdefault(sig.name, set()).add(sig)

        return sigs

    def bases_of(self, name: str) -> list[str]:
        """Superclass names of `name` on this graph's platform, in declaration order."""
        return self._bases.get(name, [])

    def primary_base(self, name: str) -> str:
        """First superclass."""
        bases = self._bases.get(name)
        return bases[0] if bases else ""

    def secondary_bases(self, name: str) -> list[str]:
        """All superclasses beyond the first."""
        return self._bases.get(name, [])[1:]

    def is_override(
        self,
        class_name: str,
        sig: FunctionSignature
    ) -> bool:
        """
        True if the given function is an override
        from any of the bases in the inheritance chain.

        Args:
            class_name (str):
                Name of the class the function to check comes from.
            sig (FunctionSignature):
                The signature of the function to check for.

        Returns:
            bool
        """
        info = self._info.get(class_name)
        return info is not None and sig in info.inherited_virtuals

    def is_secondary_override(
        self,
        cls_name: str,
        sig: FunctionSignature
    ) -> bool:
        """
        True if the given function is an override
        from a secondary base in the inheritance chain.

        Args:
            cls_name (str):
                Name of the `Class` instance the function
                to check comes from.
            sig (FunctionSignature):
                The signature of the function to check for.

        Returns:
            bool
        """
        for base_name in self.secondary_bases(cls_name):
            base_info = self._info.get(base_name)
            if base_info is None:
                continue

            # if signature exists in either the secondary base itself
            # or in the base's own inherited functions
            if sig in base_info.own_virtuals or sig in base_info.inherited_virtuals:
                return True

        return False

    def is_namespace_only(self, name: str) -> bool:
        return name in self._namespace_only

    def get_own_virtuals(self, name: str) -> list[FunctionSignature]:
        info = self._info.get(name)
        return info.own_virtuals if info else []

    @cached_property
    def forward_declarations(self) -> list[str]:
        """
        A `list` of classes needed to be declared
        as an empty class beforehand - "forward-declared" -
        for by-reference types in other members/functions to work.

        Returns:
            list[str]
        """
        position = {name: i for i, name in enumerate(self.class_order)}
        fwd_needed: list[str] = list(self.stl_forward_declarations)
        seen: set[str] = set(self.stl_forward_declarations)

        for class_name, info in self._info.items():
            class_pos = position.get(class_name, -1)
            for entries in info.type_refs.values():
                for bare, by_value, from_func in entries:
                    if (
                        (by_value and not from_func)
                        or bare not in self._classes
                        or self.is_namespace_only(bare)
                    ):
                        continue

                    bare_pos = position.get(bare)
                    needs_fwd = (
                        bare_pos is not None
                        and bare_pos > class_pos
                        and bare not in seen
                    )
                    if needs_fwd:
                        seen.add(bare)
                        fwd_needed.append(bare)

        return fwd_needed

    @property
    def stl_forward_declarations(self) -> set[str]:
        """
        All by-pointer referenced types extracted
        from within STL types. Primarily used for
        emitting forward-declarations.

        Returns:
            set[str]
        """
        return self._stl_derived[0]

    @property
    def stl_type_definitions(self) -> "STLTypeDefinitions":
        """
        Retrieve the unexpanded STL types needed to be
        defined in two stub dummy classes under a
        `STLTypeDefinitions` instance:
        - Member/function types used by reference (__BromaSTLTypesPtr)
        - Member/function types used by value (__BromaSTLTypesValue)

        Returns:
            STLTypeDefinitions
        """
        return self._stl_derived[1]

    @cached_property
    def _stl_derived(self) -> tuple[set[str], "STLTypeDefinitions"]:
        """
        Single pass over all STL type references, computing both:
        - the forward-declaration set for by-pointer STL-referenced classes
        - the stub struct definitions (ptr/value)
        """
        stl_fwd_needed: set[str] = set()
        ptr = STLStubDefinition("__BromaSTLTypesPtr")
        value = STLStubDefinition("__BromaSTLTypesValue")
        seen_members: set[str] = set()
        idx = 0

        all_refs = [info.type_refs for info in self._info.values()]
        all_refs.append(self._freefunc_type_refs)

        for type_refs in all_refs:
            for type_str, entries in type_refs.items():
                if "std::" not in type_str:
                    continue

                for bare, by_value, from_func in entries:
                    if (by_value and not from_func) or \
                            self.is_namespace_only(bare):
                        continue

                    if bare in self._classes:
                        stl_fwd_needed.add(bare)

                stripped = CppUtils.strip_crp(type_str)
                if stripped in seen_members:
                    continue
                seen_members.add(stripped)

                member = STLMember(stripped, f"m_{idx}")
                idx += 1

                target = (
                    value
                    if any((bv and not ffunc) for _, bv, ffunc in entries)
                    else ptr
                )
                target.members.append(member)

        return stl_fwd_needed, STLTypeDefinitions(ptr, value)

    def get_broken_overrides(
        self, class_name: str
    ) -> list[tuple[FunctionSignature, set[FunctionSignature]]]:
        """
        Finds own virtuals in `class_name` that share a name with a base
        class's virtual but don't match its full signature, which
        could possibly be an error than genuinely intended.

        Returns:
            list of (own_sig, conflicting_base_sigs) pairs.
        """
        info = self._info.get(class_name)
        if info is None:
            return []

        broken: list[tuple[FunctionSignature, set[FunctionSignature]]] = []

        for own_sig in info.own_virtuals:
            same_name = info.inherited_virtuals_by_name.get(own_sig.name)
            if not same_name or own_sig in same_name:
                continue

            broken.append((own_sig, same_name))

        return broken

    @cached_property
    def _dependent_counts(self) -> Counter[str]:
        """How many classes hard-depend on each class (inherit it or embed it by value)."""
        counts: Counter[str] = Counter()
        for name in self.class_order:
            counts.update(self._get_hard_deps(name) or ())
        return counts

    def sentinels(self, k: int = 8) -> list[str]:
        """
        The `k` Broma classes that the most other classes hard-depend on.
        If one of these is broken in the IDB, a lot of others are too,
        which makes them cheap canaries for the type import as a whole.
        Deterministic: ties are broken by name.
        """
        candidates = (
            n for n in self._dependent_counts
            if n in self._classes and not self.is_namespace_only(n)
        )
        return sorted(candidates, key=lambda n: (-self._dependent_counts[n], n))[:k]

    def broken_overrides(
        self
    ) -> list[tuple[str, FunctionSignature, set[FunctionSignature]]]:
        """(class name, own signature, conflicting base signatures) for every suspicious override."""
        return [
            (name, own_sig, conflicts)
            for name in self._classes
            for own_sig, conflicts in self.get_broken_overrides(name)
        ]

    def unresolved_bases(self, declared: Container[str]) -> dict[str, list[str]]:
        """
        Base classes that are neither Broma classes nor declared by the
        bundled headers, mapped to the Broma classes inheriting them.

        Args:
            declared (Container[str]): Names of classes
                declared inside the bundled headers.
        """
        missing: dict[str, list[str]] = {}
        for name, bases in self._bases.items():
            for base in bases:
                if base not in self._classes and base not in declared:
                    missing.setdefault(base, []).append(name)
        return missing

    def _returns_conflict(self, own: RetType, base: RetType) -> bool:
        """True if `own` can't override a virtual returning `base`."""
        if own.is_unknown or base.is_unknown or own == base:
            return False

        # only a single pointer or reference may differ (covariance),
        # and the override may not add const
        ptr = own.stl_node.ptr
        if ptr != base.stl_node.ptr or ptr not in ("*", "&") \
                or (own.is_const and not base.is_const):
            return True

        if own.stripped_type == base.stripped_type:
            return False

        return self._inherits_from(own.stripped_type, base.stripped_type) is False

    def _inherits_from(self, class_name: str, base_name: str) -> bool | None:
        """
        Check whether a class inherits from another, as needed to validate
        covariant return types.

        Returns:
            bool | None: True if it does, False if it doesn't,
                or None if its inheritance chain extends
                beyond the available Broma classes.
        """
        if class_name not in self._classes:
            return None

        pending, seen, leaves_broma = list(self._bases[class_name]), set(), False
        while pending:
            base = pending.pop()
            if base in seen:
                continue
            seen.add(base)

            if base == base_name:
                return True
            if base in self._classes:
                pending.extend(self._bases[base])
            else:
                leaves_broma = True

        return None if leaves_broma else False

    def _get_hard_deps(self, class_name: str) -> list[str] | None:
        """
        Types that must be fully defined before class_name.
        Includes:
        - superclasses (inheritance)
        - by-value member types (bare structs and STL value params)

        Args:
            class_name (str)

        Returns:
            list[str]
        """
        cls = self._classes.get(class_name)
        if cls is None:
            return None

        info = self._info.get(class_name)
        if info is None:
            return None

        deps: list[str] = list(self._bases[class_name])
        seen: set[str] = set(deps)

        for entries in info.type_refs.values():
            for bare, by_value, from_func in entries:
                if (by_value and not from_func) and \
                        bare in self._classes and bare not in seen:
                    seen.add(bare)
                    deps.append(bare)

        return deps

    def _emit_order(self) -> None:
        """
        Topologically sorts the class names per inheritence
        and member types for correct order of definition.
        """
        visited: set[str] = set()
        stack: list[str] = []

        def visit(name: str) -> None:
            if name in visited:
                return

            if name in stack:
                self.issues.cycles.append(stack[stack.index(name):] + [name])
                return

            # bare namespace names and header-defined classes (cocos2d.hpp etc.) aren't Broma classes,
            # so there's nothing to order since they are emitted before the Broma ones
            hard_deps = None if self.is_namespace_only(name) else self._get_hard_deps(name)
            if hard_deps is None:
                visited.add(name)
                return

            stack.append(name)
            for dep in hard_deps:
                visit(dep)
            stack.pop()

            visited.add(name)
            self.class_order.append(name)

        for name in self._classes:
            visit(name)
