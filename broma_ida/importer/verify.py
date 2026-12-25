from collections.abc import Iterable
from dataclasses import dataclass, field

from ida_typeinf import udt_type_data_t as ida_udt_type_data_t

from broma_ida.codegen.class_graph import ClassGraph, STLTypeDefinitions
from broma_ida.ida.type_library import (
    TypeState,
    broken_types, get_type_info, get_type_state,
    struct_matches,
)


def verify_stl_structs(defs: STLTypeDefinitions, must_exist: bool = False) -> bool:
    """
    Verifies if there is a mismatch between the ClassGraph's
    STL structs and the imported type library structs.

    Args:
        defs (STLTypeDefinitions)
        must_exist (bool)

    Returns:
        bool: True on success
    """
    return struct_matches(defs.ptr.class_name, [m.type for m in defs.ptr.members], must_exist) and \
        struct_matches(defs.value.class_name, [m.type for m in defs.value.members], must_exist)


def stub_member_type_names(defs: STLTypeDefinitions) -> set[str]:
    """
    Retrieve the exact names of the members of the STL type stubs
    after an import run, from IDA's type library.

    Args:
        defs (STLTypeDefinitions)

    Returns:
        set[str]
    """
    out: set[str] = set()

    for stub in (defs.ptr.class_name, defs.value.class_name):
        tif = get_type_info(stub)

        udt = ida_udt_type_data_t()
        if tif is None or not tif.get_udt_details(udt):
            continue

        for m in udt:
            for nm in (m.type.get_type_name(), m.type.get_final_type_name()):
                if isinstance(nm, str):
                    out.add(nm)

    return out


def sentinel_names(graph: ClassGraph) -> list[str]:
    """
    The STL stubs (when they have members),
    plus the classes most others depend on.

    Args:
        graph (ClassGraph): Used to obtain sentinel
            class types from the graph.

    Returns:
        list[str]
    """
    defs = graph.stl_type_definitions
    # an empty stub is never emitted, so it must not be demanded either
    stubs = [s.class_name for s in (defs.ptr, defs.value) if s.members]
    return stubs + graph.sentinels()


def types_present(graph: ClassGraph) -> bool:
    """
    True only if the sentinel types exist and are complete.

    Args:
        graph (ClassGraph)

    Returns:
        bool
    """
    return not broken_types(sentinel_names(graph))


def verify_imported(graph: ClassGraph) -> str | None:
    """
    Checks that a type import didn't silently fail.

    Args:
        graph (ClassGraph)

    Returns:
        str | None: What is wrong with the imported types,
            or None if they are fine.
    """
    if not verify_stl_structs(graph.stl_type_definitions, must_exist=True):
        return "Faulty STL struct found when checking imported types!"

    if bad := broken_types(graph.sentinels()):
        return f"Faulty types after import: {', '.join(bad)}"

    return None


@dataclass(slots=True)
class TypeCensus:
    """State of every expected Broma class in the type library."""

    names: dict[TypeState, list[str]] = field(
        default_factory=lambda: {state: [] for state in TypeState}
    )

    def count(self, state: TypeState) -> int:
        return len(self.names[state])

    @property
    def total(self) -> int:
        return sum(len(v) for v in self.names.values())

    @property
    def healthy(self) -> bool:
        return self.count(TypeState.OK) == self.total


def take_census(names: Iterable[str]) -> TypeCensus:
    """Probes each name once with `get_type_state`."""
    census = TypeCensus()
    for name in names:
        census.names[get_type_state(name)].append(name)
    return census
