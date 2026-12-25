from dataclasses import dataclass, field
from functools import cached_property

from ida_name import is_visible_cp

from pybroma import (
    FunctionBindField, Function,
    OffsetStatus
)

from broma_ida.models.argtype import ArgType, RetType
from broma_ida.constants import BROMA_PLATFORMS


@dataclass
class FunctionSignature:
    """
    A container for the signature of a C++ function.
    Includes the return type as a `RetType`, and arguments
    as a list of `ArgType` constructed classes.
    """

    name: str
    "Name of the function without namespaces. Use `qualified_name` for the full name."
    class_name: str
    """
    Class(es) and/or namespace(s) this function is part of.
    Empty for free functions.
    """
    ret: RetType = field(default_factory=lambda: RetType(""))
    """Return type"""
    parameters: list[ArgType] = field(default_factory=list)
    """Function arguments. Does not include variadic ellipsis."""
    is_virtual: bool = False
    is_static: bool = False
    is_const: bool = False
    is_inline: bool = False
    is_missing: bool = False
    is_ctor: bool = False
    is_dtor: bool = False
    is_variadic: bool = False

    @staticmethod
    def raw_addr(binds, platform: str) -> int:
        status = binds.status_for(platform)
        if status == OffsetStatus.Bound:
            return binds.for_platform(platform)
        return -2 if status == OffsetStatus.Inlined else -1

    @staticmethod
    def _extract_common(f: FunctionBindField | Function, platform: BROMA_PLATFORMS) -> dict:
        """
        Shared field extraction for from_field/from_freefunc classmethods.

        Args:
            f (FunctionBindField | Function)
            platform (BROMA_PLATFORMS)

        Returns:
            dict
        """
        proto = f.prototype
        # get address as an int at base of 16 (hexadecimal int)
        # here we only use it to know if the function was inlined
        # or missing on the target platform

        # -2 is explicitly inlined, -1 is not found
        raw_addr = FunctionSignature.raw_addr(f.binds, platform)

        return {
            "name": proto.name,
            "ret": RetType(proto.ret.name),
            "parameters": [
                ArgType(arg_t.name, param_name)
                for param_name, arg_t in proto.args
                if arg_t.name != "..."  # variadic ellipsis gets removed here
            ],
            "is_variadic": getattr(proto, "is_variadic", False),
            "is_virtual": getattr(proto, "is_virtual", False),
            "is_static": getattr(proto, "is_static", False),
            "is_const": getattr(proto, "is_const", False),
            "is_inline": raw_addr == -2,
            "is_missing": platform in proto.attrs.missing,
            "is_ctor": getattr(proto, "is_ctor", False),
            "is_dtor": getattr(proto, "is_dtor", False),
            "_raw_addr": raw_addr,
        }

    @classmethod
    def from_field(
        cls,
        class_name: str,
        f: FunctionBindField,
        platform: BROMA_PLATFORMS
    ) -> "FunctionSignature":
        """
        Get a FunctionSignature class instance from the
        class name and FunctionBindField instance.

        Args:
            class_name (str)
            f (FunctionBindField)
            platform (BROMA_PLATFORMS)

        Returns
            FunctionSignature
        """
        data = cls._extract_common(f, platform)
        # FunctionSignature doesn't keep address, remove
        data.pop("_raw_addr")
        return cls(class_name=class_name, **data)

    @cached_property
    def is_ctor_dtor(self) -> bool:
        return self.is_ctor or self.is_dtor

    @cached_property
    def ida_rettype(self) -> "RetType":
        """
        Returns a RetType instance of the function's
        return type relevant to IDA. This changes
        constructors' return type to their class type
        and destructors' to `void`.

        Returns:
            RetType
        """
        # ret is shared with codegen, so
        # let's not make a mess there and do
        # our IDA-specific stuff right here...
        bind_rettype = self.ret

        if self.is_ctor:
            bind_rettype = RetType.for_ctor(self.class_name)
        elif self.is_dtor:
            bind_rettype = RetType.for_dtor()

        return bind_rettype

    @cached_property
    def qualified_name(self) -> str:
        """
        The qualified name of the function.

        Returns:
            str: ClassName::MethodName or simply
                MethodName if it's a free function.
        """
        return f"{self.class_name + '::' if self.class_name != '' else ''}{self.name}"

    @cached_property
    def ida_qualified_name(self) -> str:
        """
        The IDA qualified name of the function.
        '~' replaced with 'd' if not a visible codepoint.

        Returns:
            str
        """
        return self.qualified_name.replace(
            "~", "~" if is_visible_cp(ord("~")) else "d"
        )

    def get_args_str(
        self,
        include_this_arg: bool = False,
        include_arg_names: bool = True
    ) -> str:
        """
        Gets a function's arguments signature string.

        Args:
            include_this_arg (bool, optional):
                Include the `this` parameter.
                Defaults to False.
            include_arg_names (bool, optional):
                Include parameter names.
                Defaults to True.

        Returns:
            str
        """
        args = list(self.parameters)

        has_this_arg = (
            not self.is_static
            and len(args) > 0
            and args[0].type == f"{self.class_name}*"
        )

        if include_this_arg and not self.is_static:
            if not has_this_arg:
                args.insert(0, ArgType.for_this(self.class_name))
        elif has_this_arg:
            args = args[1:]

        parts = [
            arg.type if not include_arg_names
            else str(arg)
            for arg in args
        ]

        if self.is_variadic:
            parts.append("...")

        return ", ".join(parts)

    def _comparison_key(self) -> tuple:
        return (
            self.class_name,
            self.name,
            tuple(p.type for p in self.parameters),
            self.is_const,
            self.is_variadic,
        )

    def __eq__(self, other: object) -> bool:
        if type(other) is type(self):
            return self._comparison_key() == other._comparison_key()

        return NotImplemented

    def __hash__(self) -> int:
        return hash(self._comparison_key())

    def __str__(self) -> str:
        # this does NOT use qualified_name,
        # it represents the function independently
        return (
            f"{'static ' if self.is_static else ''}"
            f"{'virtual ' if self.is_virtual else ''}"
            f"{self.ret.type + ' ' if self.ret.type and not self.is_ctor_dtor else ''}"
            f"{self.name}({self.get_args_str()})"
            f"{' const;' if self.is_const else ';'}"
        )


@dataclass
class Binding(FunctionSignature):
    """FunctionSignature extended with an address for IDA-specific use."""

    address: int = -1
    """RVA address of the function on the binary."""
    source: str = ""
    """Broma file of the declaration, relative to the entry file's folder."""
    line: int = 0
    """Line inside `source`, 0 if unknown."""

    @classmethod
    def from_field(
        cls, class_name: str, f: FunctionBindField, platform: BROMA_PLATFORMS,
        source: str = "", line: int = 0,
    ) -> "Binding":
        """
        Get a Binding class instance from the
        class name and FunctionBindField instance.

        Args:
            class_name (str)
            f (FunctionBindField)
            platform (BROMA_PLATFORMS)
            source (str, optional)
            line (int, optional)

        Returns
            Binding
        """
        data = cls._extract_common(f, platform)
        address = data.pop("_raw_addr")
        return cls(class_name=class_name, address=address, source=source, line=line, **data)

    @classmethod
    def from_freefunc(cls, f: Function, platform: BROMA_PLATFORMS, source: str = "") -> "Binding":
        """
        Get a Binding class instance of a free
        function from its Function instance.

        Args:
            f (Function)
            platform (BROMA_PLATFORMS)
            source (str, optional)

        Returns
            Binding
        """
        data = cls._extract_common(f, platform)
        address = data.pop("_raw_addr")
        return cls(
            class_name="", address=address,
            source=source, line=getattr(f, "line", 0), **data
        )

    @cached_property
    def has_address(self) -> bool:
        """True if the binding is not missing or inlined."""
        return self.address not in (-1, -2)

    @property
    def where(self) -> str:
        """Broma location as `file:line`, `file`, or `?`."""
        if not self.source:
            return "?"
        return f"{self.source}:{self.line}" if self.line else self.source

    @cached_property
    def short_info(self) -> str:
        """
        Short info about the binding.

        Returns:
            str: "[binding qualified name] @ [binding address]"
        """
        return f"{self.qualified_name} @ {hex(self.address)}"

    @property
    def signature(self) -> str:
        """C++ function signature string."""
        # IDA drops const declaration for methods
        return (
            f"{'static ' if self.is_static else ''}"
            f"{'virtual ' if self.is_virtual else ''}"
            f"{self.ret.type} "
            f"{self.ida_qualified_name}({self.get_args_str()});"
        )

    def __eq__(self, other: object) -> bool:
        if isinstance(other, int):
            return self.address == other
        elif isinstance(other, str):
            return self.qualified_name == other
        elif isinstance(other, Binding):
            return (
                self.signature == other.signature
                and self.address == other.address
            )

        return NotImplemented

    def __hash__(self) -> int:
        return hash((
            self.qualified_name,
            self.address,
            tuple(str(arg) for arg in self.parameters)
        ))

    def __str__(self) -> str:
        return (
            f"{'virtual ' if self.is_virtual else ''}"
            f"{'static ' if self.is_static else ''}"
            f"{self.ret.type} "
            f"{self.qualified_name}"
            f"({', '.join(arg.type for arg in self.parameters)})"
            f" @ {hex(self.address)}; "
            f"({self.ida_qualified_name})"
        )
