from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ClassShape:
    """What the rules need to know about a class passed or returned by value."""

    size: int
    nontrivial: bool
    """User copy ctor/dtor, a vtable, or such a member/base (or an STL type)."""
    hfa: bool = False
    """
    <= 4 floating-points of the same size.
    Only computed when size > 16, the only case it matters.
    """


# --- parameters rules for classes that aren't nontrivial ---

def _param_win(c: ClassShape) -> bool:
    return c.size not in (1, 2, 4, 8)


def _param_arm64(c: ClassShape) -> bool:
    return c.size > 16 and not c.hfa


def _param_by_value(c: ClassShape) -> bool:
    return False


# --- return rules for classes that aren't nontrivial ---

def _return_win(c: ClassShape) -> bool:
    # oddly in observed disassemblies, plain aggregates came back
    # through memory even though MSVC ABI docs they come in registers
    return True


def _return_android32(c: ClassShape) -> bool:
    return c.size > 4


def _return_imac(c: ClassShape) -> bool:
    return c.size > 16


def _return_arm64(c: ClassShape) -> bool:
    return c.size > 16 and not c.hfa


@dataclass(frozen=True, slots=True)
class ClassAbi:
    """How one platform passes and returns classes."""

    trivial_param_by_pointer: Callable[[ClassShape], bool]
    trivial_return_hidden: Callable[[ClassShape], bool]

    def passes_by_pointer(self, c: ClassShape) -> bool:
        """True if the callee receives a pointer to a caller-made copy of `c`."""
        return c.nontrivial or self.trivial_param_by_pointer(c)

    def returns_via_hidden_pointer(self, c: ClassShape) -> bool:
        """True if `clsshape` comes back through a caller-supplied pointer."""
        return c.nontrivial or self.trivial_return_hidden(c)


ABI_WIN = ClassAbi(_param_win, _return_win)
ABI_IMAC = ClassAbi(_param_by_value, _return_imac)
# m1 and ios: Apple's arm64 ABI. Class pass/return rules are identical to AAPCS64
ABI_APPLE_ARM64 = ClassAbi(_param_arm64, _return_arm64)
ABI_ANDROID32 = ClassAbi(_param_by_value, _return_android32)
ABI_ANDROID64 = ClassAbi(_param_arm64, _return_arm64)
