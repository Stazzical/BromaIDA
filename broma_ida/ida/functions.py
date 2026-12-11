from collections import Counter, defaultdict
from dataclasses import dataclass
from enum import IntEnum
from re import compile, fullmatch
from typing import Iterable

from ida_idaapi import BADADDR
from ida_name import (
    get_name_ea, get_ea_name, set_name,
    SN_NOWARN, GN_SHORT, GN_DEMANGLED
)
from ida_funcs import (
    func_t as ida_func_t,
    FUNC_LIB, FUNC_THUNK
)
from ida_typeinf import (
    func_type_data_t as ida_func_type_data_t,
    udt_type_data_t as ida_udt_type_data_t,
    funcarg_t as ida_funcarg_t,
    tinfo_t as ida_tinfo_t,
    apply_tinfo, print_tinfo,
    PRTYPE_1LINE,
    TINFO_DEFINITE,
    FAI_RETPTR, FAI_STRUCT,
    FTI_NORET, FTI_PURE,
    FTI_STATIC, FTI_VIRTUAL, FTI_CONST,
    CM_CC_INVALID, CM_CC_UNKNOWN, CM_CC_VOIDARG,
    CM_CC_CDECL, CM_CC_ELLIPSIS, CM_CC_STDCALL,
    CM_CC_FASTCALL, CM_CC_THISCALL, CM_CC_SPECIAL,
    CM_CC_SPECIALE, CM_CC_SPECIALP
)
from ida_nalt import (
    get_tinfo
)
from idautils import Names

from broma_ida.data.data_manager import DataManager
from broma_ida.utils import CppUtils
from broma_ida.models.abi import ClassAbi, ClassShape
from broma_ida.models.argtype import ArgType, RetType
from broma_ida.ida.env import get_binary_info
from broma_ida.ida.type_library import (
    resolve_type_tinfo, resolve_bare_type,
    same_declared_type,
    native_int_type, create_pointer
)


AUTO_NAME_RE = compile(r"[pa]\d+")
"""
Regular expression for auto-generated function parameter names.
pX is Broma auto-generated name, aX is IDA auto-generated name
"""

VARARG_CCS = (CM_CC_ELLIPSIS, CM_CC_SPECIALE)
"""Variadic calling conventions in IDA."""
SPECIAL_CCS = (CM_CC_SPECIAL, CM_CC_SPECIALE, CM_CC_SPECIALP)

TO_VARARG = {
    CM_CC_UNKNOWN: CM_CC_ELLIPSIS, CM_CC_VOIDARG: CM_CC_ELLIPSIS,
    CM_CC_CDECL: CM_CC_ELLIPSIS, CM_CC_ELLIPSIS: CM_CC_ELLIPSIS,
    CM_CC_SPECIAL: CM_CC_SPECIALE, CM_CC_SPECIALE: CM_CC_SPECIALE,
}
"""Map of common calling conventions to their variadic counterpart."""
FROM_VARARG = {CM_CC_ELLIPSIS: CM_CC_CDECL, CM_CC_SPECIALE: CM_CC_SPECIAL}
"""Reverse of variadic calling conventions to regular ones."""


class CallingConvention(IntEnum):
    # NOT A BITMASK !!
    """Calling conventions enum for IDA's `cm_t` type."""

    INVALID = CM_CC_INVALID     # = 0x00
    """Invalid calling convention"""
    UNKNOWN = CM_CC_UNKNOWN     # = 0x10
    """Unknown calling convention."""
    VOIDARG = CM_CC_VOIDARG     # = 0x20
    """
    Represents an empty function prototype 'func()'
    with a valid calling convention and 0 real arguments.
    """
    CDECL = CM_CC_CDECL         # = 0x30
    """__cdecl"""
    ELLIPSIS = CM_CC_ELLIPSIS   # = 0x40
    """
    Calling convention for variadic functions.
    Handled internally by IDA between different architectures and bitnesses.
    """
    STDCALL = CM_CC_STDCALL     # = 0x50
    """__stdcall, only relevant on 32-bit."""
    FASTCALL = CM_CC_FASTCALL   # = 0x70
    """__fastcall, only relevant on 32-bit."""
    THISCALL = CM_CC_THISCALL   # = 0x80
    """__thiscall, only relevant on 32-bit."""
    SPECIAL = CM_CC_SPECIAL     # = 0xF0
    """
    IDA's bitmask for user-defined calling conventions,
    AKA "__usercall".
    """


def _params_match(
    arg_types: list["ida_tinfo_t | None"],
    binding,
    strict: bool = False
) -> bool:
    if len(arg_types) != len(binding.parameters):
        return False

    for candidate, param in zip(arg_types, binding.parameters):
        # implicit skip for args that weren't demangled correctly from IDA
        if candidate is None:
            continue

        expected = resolve_type_tinfo(param)
        if expected is None:
            continue

        matches = (
            same_declared_type(candidate, expected) if strict
            else candidate.equals_to(expected)
        )
        if not matches:
            return False

    return True


def resolve_calling_convention(existing_cc: int, is_variadic: bool) -> int:
    # usercall arglocs belong to the old arg list, can't be carried over
    if existing_cc in SPECIAL_CCS:
        existing_cc = CM_CC_UNKNOWN

    if not is_variadic:
        # keep IDA's cc, but never carry an ellipsis cc onto a non-variadic prototype
        return FROM_VARARG.get(existing_cc, existing_cc)

    cc = TO_VARARG.get(existing_cc)
    if cc is None:
        # fastcall/thiscall/stdcall can't be combined with an ellipsis in cm_t
        return existing_cc

    return cc


# add any new flags for function parameters to this if they are implemented
_MANAGED_FAI = FAI_RETPTR | FAI_STRUCT
"""The set of funcarg flags that are applied and checked for."""


class _Unresolved(Exception):
    """A type of the binding couldn't be resolved against IDA's type library."""

    def __init__(self, kind: str, type_name: str, name: str = "") -> None:
        who = f" '{name}'" if name else ""
        super().__init__(f"{kind}{who} of type '{type_name}'")
        self.kind = kind


@dataclass
class _ProtoArg:
    name: str
    type: ida_tinfo_t
    flags: int = 0
    role: str = "param"
    """'retptr' | 'this' | 'param', picks the mismatch reason."""


@dataclass
class _Proto:
    """The complete low-level prototype a binding should have in IDA."""

    cc: int
    flags: int
    rettype: ida_tinfo_t
    args: list[_ProtoArg]


class ClassShapes:
    """Reduces IDA types to the `ClassShape` the ABI rules work with."""

    def __init__(self, known_nontrivials: Iterable[str] = ()) -> None:
        self._known = frozenset(known_nontrivials)
        self._nontrivial_cache: dict[str, bool] = {}

    def by_value(self, arg, tif: ida_tinfo_t | None) -> ClassShape | None:
        """
        Shape of `arg` when used by value.

        Args:
            arg (ArgType | RetType): The declared type.
            tif (tinfo_t | None): Its resolved type.

        Returns:
            ClassShape | None: None unless this is a complete class
                passed or returned by value.
        """
        if tif is None or arg.is_ptr_or_ref or not tif.is_udt() or tif.is_forward_decl():
            return None

        size = tif.get_size()
        return ClassShape(
            size=size,
            nontrivial=arg.is_stl or self._is_nontrivial(tif),
            hfa=size > 16 and self._is_hfa(tif),
        )

    def _is_nontrivial(self, tif: ida_tinfo_t) -> bool:
        """Aggregates that always travel through memory, regardless of size."""
        if tif is None or not tif.is_udt() or tif.is_forward_decl():
            return False

        key = tif.get_type_name()
        if isinstance(key, str) and key in self._nontrivial_cache:
            return self._nontrivial_cache[key]

        result = self._check_nontrivial(tif)
        if isinstance(key, str):
            self._nontrivial_cache[key] = result
        return result

    def _check_nontrivial(self, tif: ida_tinfo_t) -> bool:
        names = {n for n in (tif.get_type_name(), tif.get_final_type_name()) if isinstance(n, str)}

        # STL types are non-trivial
        if any(n.startswith("std::") or n in self._known for n in names):
            return True

        udt = ida_udt_type_data_t()
        if not tif.get_udt_details(udt):
            return False

        for member in udt:
            if member.is_vftable():
                return True

            mt = member.type
            while mt.is_array():
                mt = mt.get_array_element()

            if mt.is_udt() and self._is_nontrivial(mt):
                return True

        return False

    def _is_hfa(self, tif: ida_tinfo_t) -> bool:
        """Homogeneous float aggregate: 1 to 4 scalar floats, all the same size."""
        sizes: list[int] = []
        return (
            self._collect_floats(tif, sizes)
            and 1 <= len(sizes) <= 4
            and len(set(sizes)) == 1
        )

    def _collect_floats(self, tif: ida_tinfo_t, out: list[int]) -> bool:
        """
        Appends the size of every scalar leaf to `out`.
        False as soon as there is a non-float, a vtable or more than 4 leaves.
        """
        if tif.is_array():
            count = tif.get_array_nelems()
            if count > 4:
                return False

            element = tif.get_array_element()
            return all(self._collect_floats(element, out) for _ in range(count))

        if tif.is_udt():
            udt = ida_udt_type_data_t()
            if not tif.get_udt_details(udt):
                return False

            return all(
                not member.is_vftable() and self._collect_floats(member.type, out)
                for member in udt
            )

        if not tif.is_floating():
            return False

        out.append(tif.get_size())
        return len(out) <= 4


class SignatureApplier:
    """
    Used for checking functions against IDA
    and applying correct signatures.
    """

    _shapes: ClassShapes

    checked: int = 0
    applied: int = 0
    failed: int = 0
    reasons: Counter[str]
    examples: dict[str, list[str]]

    DERIVED_FTI = FTI_STATIC | FTI_VIRTUAL | FTI_CONST
    """Function flags that can be derived from Broma into IDA."""

    def __init__(self, known_nontrivials: Iterable[str] = ()) -> None:
        self._shapes = ClassShapes(known_nontrivials)

        # counter is pretty cool, it has .most_common
        self.reasons: Counter[str] = Counter()
        self.examples: dict[str, list[str]] = defaultdict(list)

    def ensure(self, ea: int, binding, context: str = "") -> bool:
        """
        Applies the binding's signature only if the IDB disagrees
        against the given `binding`.

        Args:
            ea (int)
            binding
            context (str, optional)

        Returns:
            bool
        """
        self.checked += 1
        reason = self.has_mismatch(get_function_info(ea), binding)
        if not reason:
            return True

        label = reason.split(" (", 1)[0]
        self.reasons[label] += 1
        if len(self.examples[label]) < 3:
            self.examples[label].append(f"{ea:#x} {binding.qualified_name}: {reason}")

        if self.apply(ea, binding):
            self.applied += 1
            return True

        self.failed += 1
        where = f" ({context})" if context else ""
        print(f"[!] SignatureApplier: Failed to fix signature for '{binding.qualified_name}'{where}!")
        return False

    def print_summary(self) -> None:
        matched = self.checked - self.applied - self.failed
        print(
            f"[+] SignatureApplier: {self.applied} applied, {matched} already matched, "
            f"{self.failed} failed ({self.checked} checked)."
        )

        if self.reasons and DataManager().get_option("debug_info"):
            top_item = self.reasons.most_common(1)
            max_count_val = top_item[0][1] if top_item else 0
            width = max(5, len(str(max_count_val)))

            print("[-] DEBUG SignatureApplier: Mismatched functions report:")
            for label, count in self.reasons.most_common():
                # ':>' right-aligns the spaces based on `width`
                print(f"    {count:>{width}} x {label}")
                for example in self.examples[label]:
                    print(f"          {example}")

    @staticmethod
    def derived_flags(binding) -> int:
        """Infer usable flags for a function in IDA from the binding."""
        # future reference: FTI_HIGH isn't useful for our purpose,
        # because we reconstruct a low-level prototype with explicit
        # `this` and `__return_ptr` arguments
        flags = 0

        # NOTE: these cause crashes in IDA
        # if you're a hex-rays employee seeing this please do something
        # if binding.is_ctor:
        #     flags |= FTI_CTOR
        # elif binding.is_dtor:
        #     flags |= FTI_DTOR

        if binding.is_static:
            flags |= FTI_STATIC
        if binding.is_virtual:
            flags |= FTI_VIRTUAL
        if binding.is_const:
            flags |= FTI_CONST
        return flags

    def has_mismatch(self, function, binding) -> str | None:
        """
        Checks if there is a mismatch between the IDB and a binding,
        by diffing the IDB against a canonical high-level prototype
        relevant to the current binary's platform.

        Args:
            function (ida_typeinf.func_type_data_t | None):
                The function type info container from IDA.
            binding (Binding): The binding.

        Returns:
            str | None: Reason for mismatch, or None
                if there is no mismatch.
        """
        if function is None:
            return "no type info"

        try:
            proto = self._plan(binding, function)
        except _Unresolved as e:
            return f"unresolved {e.kind} ({e})"

        return self._diff(function, proto)

    def apply(self, ea: int, binding) -> bool:
        """
        Builds the complete function signature of `binding` and
        applies it at `ea`.

        Args:
            ea (int): The function's address.
            binding (Binding): The binding instance to
                apply its info to the function.

        Returns:
            bool: True on success.
        """
        existing = get_function_info(ea)
        try:
            proto = self._plan(binding, existing)
        except _Unresolved as e:
            print(f"[!] SignatureApplier: couldn't resolve {e} for function at {ea:#x}!")
            return False

        return self._commit(ea, proto)

    @staticmethod
    def _resolve(arg, kind: str, name: str = "") -> ida_tinfo_t:
        tif = resolve_type_tinfo(arg)
        if tif is None:
            raise _Unresolved(kind, arg.type, name)
        return tif

    def _wire_param(self, arg, class_abi: ClassAbi) -> _ProtoArg:
        """
        The parameter as IDA's prototype has to spell it.
        Class that the platform passes by pointer to a
        caller-made copy become `T *` marked FAI_STRUCT,
        the same convention as the `__return_ptr` argument.
        """
        tif = self._resolve(arg, "parameter", arg.name)

        shape = self._shapes.by_value(arg, tif)
        if shape is not None and class_abi.passes_by_pointer(shape):
            return _ProtoArg(arg.name, create_pointer(tif), FAI_STRUCT)

        return _ProtoArg(arg.name, tif)

    def _plan(self, binding, existing) -> _Proto:
        """
        The single source of truth for what a binding looks like in IDA.
        Both `apply` and `has_mismatch` go through this, so they can't drift.

        Args:
            binding: The binding.
            existing (func_type_data_t | None): What IDA currently has,
                used to keep the calling convention, FTI_NORET/FTI_PURE and,
                for an unknown Broma return type, IDA's own return type.

        Raises:
            _Unresolved: A type couldn't be resolved.
        """
        binfo = get_binary_info()
        class_abi = binfo.profile.class_abi

        ret = binding.ida_rettype
        retptr: _ProtoArg | None = None

        if ret.is_unknown:
            # keep whatever IDA currently guessed, __return_ptr included
            if existing is None:
                rettype = native_int_type()
            else:
                rettype = ida_tinfo_t(existing.rettype)
                retptr = next(
                    (
                        _ProtoArg(a.name, ida_tinfo_t(a.type), a.flags, "retptr")
                        for a in existing if a.flags & FAI_RETPTR
                    ),
                    None
                )
        else:
            # process the return type, then decide if we need a __return_ptr argument applied
            rettype = self._resolve(ret, "return type")

            shape = self._shapes.by_value(ret, rettype)
            if shape is not None and class_abi.returns_via_hidden_pointer(shape):
                rettype = create_pointer(rettype)
                retptr = _ProtoArg("retstr", rettype, FAI_RETPTR | FAI_STRUCT, "retptr")

        this_arg: _ProtoArg | None = None
        if not binding.is_static and binding.class_name != "":
            this_tinfo = resolve_type_tinfo(ArgType.for_this(binding.class_name))
            if this_tinfo is None:
                raise _Unresolved("'this'", f"{binding.class_name}*")

            this_arg = _ProtoArg("this", this_tinfo, 0, "this")

        params = [self._wire_param(arg, class_abi) for arg in binding.parameters]

        # itanium: retptr then this, msvc: this then retptr
        args: list[_ProtoArg] = []
        if retptr is not None and binfo.profile.itanium_abi:
            args.append(retptr)
        if this_arg is not None:
            args.append(this_arg)
        if retptr is not None and not binfo.profile.itanium_abi:
            args.append(retptr)
        args.extend(params)

        # if there'll ever be custom calling convention definitions
        # used by bromaida, calc_arglocs might be needed (?)
        existing_cc = existing.get_cc() if existing is not None else CallingConvention.UNKNOWN

        flags = self.derived_flags(binding)
        if existing is not None:
            # can't get these from broma (?), derive from IDA itself
            flags |= existing.flags & (FTI_NORET | FTI_PURE)

        return _Proto(
            resolve_calling_convention(existing_cc, binding.is_variadic),
            flags, rettype, args
        )

    def _diff(self, function, proto: _Proto) -> str | None:
        """
        Check for differences between IDA and the canonical
        high-level signature relevant to the platform.

        Returns:
            str | None: Reason why `function` differs from `proto`,
                or None if it doesn't.
        """
        if function.get_cc() != proto.cc:
            variadic_diff = (
                proto.cc in VARARG_CCS
                or function.get_cc() in VARARG_CCS
            )
            # ':' is start of f-string format specification
            # '#' appends '0x' to int
            # 'x' prints int in hex format
            return (
                f"{'variadic ' if variadic_diff else ''}callconv "
                f"(IDA cc {function.get_cc():#x}, expected {proto.cc:#x})"
            )

        have = function.flags & self.DERIVED_FTI
        want = proto.flags & self.DERIVED_FTI
        if have != want:
            return f"flags (IDA {have:#x}, expected {want:#x})"

        if not same_declared_type(function.rettype, proto.rettype):
            return f"rettype (IDA '{function.rettype}' vs expected '{proto.rettype}')"

        actual = list(function)
        for got, expected in zip(actual, proto.args):
            if expected.role == "retptr":
                if not got.type.equals_to(expected.type) or not (got.flags & FAI_RETPTR):
                    return "retptr missing"
                continue

            if expected.role == "this":
                type_matches = got.type.equals_to(expected.type)
                # trigger mismatch if the name is auto-generated by IDA
                if not type_matches or AUTO_NAME_RE.fullmatch(got.name) is not None:
                    return f"'this' parameter ({'type' if not type_matches else 'auto name'})"
                continue

            if not same_declared_type(got.type, expected.type):
                return f"param type (IDA '{got.type}' vs expected '{expected.type}')"

            if got.flags & _MANAGED_FAI != expected.flags:
                return (
                    f"param flags ('{got.name}': IDA {got.flags & _MANAGED_FAI:#x}, "
                    f"expected {expected.flags:#x})"
                )

            # if Broma parameter name is not auto-generated and IDA parameter name mismatches
            if AUTO_NAME_RE.fullmatch(expected.name) is None and got.name != expected.name:
                return f"param name (IDA '{got.name}' vs Broma '{expected.name}')"

        if len(actual) != len(proto.args):
            return f"param count (IDA {len(actual)} vs expected {len(proto.args)})"

        return None

    def _commit(self, ea: int, proto: _Proto) -> bool:
        function_data = ida_func_type_data_t()
        function_data.flags |= proto.flags
        function_data.set_cc(proto.cc)
        function_data.rettype = proto.rettype

        for arg in proto.args:
            funcarg = ida_funcarg_t()
            funcarg.type = arg.type
            funcarg.name = arg.name
            if arg.flags != 0:
                funcarg.flags = arg.flags
            function_data.push_back(funcarg)

        func_tinfo = ida_tinfo_t()
        if not func_tinfo.create_func(function_data):
            print(
                f"[!] SignatureApplier: create_func failed at {ea:#x} "
                f"(cc {proto.cc:#x}, flags {proto.flags:#x}): "
                f"{proto.rettype} ({', '.join(str(a.type) for a in proto.args)})"
            )
            return False

        return apply_tinfo(ea, func_tinfo, TINFO_DEFINITE)


class SymbolIndex:
    """
    Every named address in the binary, grouped by demangled qualified
    name (arguments stripped) so overloads share one key.
    """

    def __init__(self) -> None:
        self._by_name: dict[str, list[int]] = defaultdict(list)
        for ea, _ in Names():
            demangled = get_ea_name(ea, GN_SHORT | GN_DEMANGLED)
            self._by_name[CppUtils.split_signature(demangled)[0]].append(ea)

    def candidates(self, name: str) -> list[int]:
        """Addresses still unclaimed under `name` (a copy)."""
        return list(self._by_name.get(name, ()))

    def claim(self, name: str, ea: int) -> None:
        """Takes `ea` out of the pool so a later overload can't match it again."""
        bucket = self._by_name.get(name)
        if bucket and ea in bucket:
            bucket.remove(ea)

    def __contains__(self, name: str) -> bool:
        return bool(self._by_name.get(name))

    def __iter__(self):
        return iter(self._by_name)

    def __len__(self) -> int:
        return len(self._by_name)


def get_function_info(
    ida_ea: int,
    force: bool = False
) -> ida_func_type_data_t | None:
    """
    Gets the info of the function at the given address.

    Args:
        ida_ea (int): The function's address.
        force (bool, optional): If the data should be forcefully
            obtained using recovery methods like decompilation.
            Defaults to False.

    Returns:
        ida_typeinf.func_type_data_t | None: The `ida_typeinf.func_type_data_t` of
            the function or `None` if unable to get function info.
    """
    tif = ida_tinfo_t()
    if get_tinfo(tif, ida_ea) and tif.is_func():
        fi = ida_func_type_data_t()
        if tif.get_func_details(fi):
            return fi

    if not force:
        return None

    try:
        from ida_hexrays import decompile
        cfunc = decompile(ida_ea)
        if cfunc is not None:
            return get_function_info(ida_ea)
    except ImportError:
        pass

    return None


def get_function_declaration(ea: int) -> str | None:
    """
    The type declaration of the function stored at `ea`,
    without a name: 'int __fastcall(Foo *this)'.

    Args:
        ea (int)

    Returns:
        str | None
    """
    tif = ida_tinfo_t()
    if not get_tinfo(tif, ea):
        return None
    return print_tinfo("", 0, 0, PRTYPE_1LINE, tif, "", "") or None


def read_function_signature(ea: int) -> tuple[RetType, list[ArgType], bool] | None:
    """
    Read a function's signature and turn it into
    standardized information.
    Removes the `__return_ptr` parameter but
    keeps the `this` parameter.

    Args:
        ea (int): Effective address of the function in IDA.

    Returns:
        tuple[RetType, list[ArgType], bool] | None:
            (return_type, list[arg_type, ...], is_variadic)
            or None if look-up failed
    """
    info = get_function_info(ea, True)

    if info is None:
        decl = get_function_declaration(ea)
        if decl is None or "(" not in decl:
            return None

        ret, _, params = CppUtils.split_signature(decl)
        args, is_variadic = ArgType.parse_params(params)
        return RetType(ret), args, is_variadic

    ret = info.rettype
    if any(a.flags & FAI_RETPTR for a in info) and ret.is_ptr():
        ret = ret.get_pointed_object()

    return (
        RetType(str(ret)),
        [
            # FAI_STRUCT marks a by-pointer class parameter; read it back as the class
            ArgType(
                str(a.type.get_pointed_object())
                if (a.flags & FAI_STRUCT) and a.type.is_ptr() else str(a.type),
                a.name
            )
            for a in info if not (a.flags & FAI_RETPTR)
        ],
        info.get_cc() in VARARG_CCS,
    )


def get_demangled_info(ea: int) -> tuple[str, list[str], bool] | None:
    """
    Fetch demangled function information of
    an address from IDA.

    Args:
        ea (int): The address to look-up.

    Returns:
        tuple[str, list[str], bool] | None:
            (function_name, list[param_type], is_variadic)
            or None if look-up failed.
    """
    # the demangler doesn't give us "foo::bar(void)" here to us for
    # functions that don't take any arguments, unlike the functions list
    demangled = get_ea_name(ea, GN_SHORT | GN_DEMANGLED)

    # i DON'T care that msvc has calling conventions too, they're too problematic
    m = fullmatch(r"(\S+)\((.*)\)", demangled)
    if m is None:
        return None

    real_args, is_variadic = CppUtils.split_params(m.group(2))

    args = [
        CppUtils.clean_demangled_type(a)
        for a in real_args
    ]
    return m.group(1), args, is_variadic


# this is for functions that have a named symbol on the binary
def resolve_overload(binding, candidates: list[int]) -> list[int]:
    """
    Resolve which overloads of a function from available
    candidates fit best based on the given Binding instance.

    Args:
        binding (Binding): The binding instance.
        candidates (list[int]): List of all candidates
            by their effective address in the binary.

    Returns:
        list[int]: List of exact matches,
            or plausible ones if no exact matches.
    """
    if len(candidates) == 1:
        return candidates

    exact: list[int] = []
    plausible: list[int] = []

    for addr in candidates:
        info = get_demangled_info(addr)
        if info is None:
            continue

        _, arg_strs, is_variadic = info
        if is_variadic != binding.is_variadic or len(arg_strs) != len(binding.parameters):
            continue

        # IDA might sometimes demangle arguments incorrectly
        # so implicitly give those back as None instead
        arg_tifs = [
            resolve_bare_type(arg)
            if not CppUtils.looks_malformed(arg)
            else None
            for arg in arg_strs
        ]
        if not _params_match(arg_tifs, binding):
            continue

        plausible.append(addr)
        if all(t is not None for t in arg_tifs):
            exact.append(addr)

    return exact or plausible


def rename_function(ea: int, name: str, max_tries: int = 10) -> bool:
    """
    Renames the function at the given address with `name`.
    Accounts for overloads by falling back to
    `name_1 .. name_{max_tries-1}` on collisions.

    Args:
        addr (int): The address to rename the function at.
        name (str): The new name of the function to rename.
        max_tries (int, optional): Maximum number of retries.
            Defaults to `10`.

    Returns:
        bool: True if the address has been renamed successfully
            after maximum tries.
    """
    return any(
        set_name(ea, name if i == 0 else f"{name}_{i}", SN_NOWARN)
        for i in range(max_tries)
    )


def name_owner(name: str, ea: int) -> int:
    """Address holding `name`, or BADADDR if it's free or already `ea`."""
    owner = get_name_ea(BADADDR, name)
    return BADADDR if owner == ea else owner


def is_library_function(func: ida_func_t | None) -> bool:
    """
    Checks if a function is a library function.

    Args:
        func (func_t | None): The function to check.

    Returns:
        bool
    """
    return func is not None and bool(func.flags & FUNC_LIB)


def is_thunk_function(func: ida_func_t | None) -> str | None:
    """
    Checks if a function is a thunk and return
    the reason as a `str`.

    Args:
        func (func_t | None): The function to check.

    Returns:
        str | None
    """
    if func is None:
        return None

    if func.flags & FUNC_THUNK:
        return "has thunk attribute"
    if func.size() in get_binary_info().profile.thunk_sizes:
        return "is the size of a thunk"

    return None
