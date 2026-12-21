from dataclasses import dataclass
from re import sub

from ida_idaapi import BADADDR
from ida_name import set_name, SN_NOWARN

from broma_ida.importer.handler import ImportHandler, NameConflict
from broma_ida.ida.functions import (
    is_generic_name, name_owner, rename_function
)


@dataclass
class _Pending:
    ea: int
    ida_name: str
    name: str
    # pending -> active -> done
    state: str = "pending"


class RenamePlan:
    """
    Collects function renames during an import and commits them at the end
    in the order they were added.
    """

    def __init__(self, handler: ImportHandler):
        self._handler = handler
        self._bound: dict[int, str] = {}
        self._pending: dict[int, _Pending] = {}

    def add(self, ea: int, ida_name: str, name: str) -> None:
        self._bound[ea] = name

        # already named for this binding, overload suffix is fine
        if ida_name == name or sub(r"_[0-9]+$", "", ida_name) == name:
            return

        self._pending[ea] = _Pending(ea, ida_name, name)

    def commit(self) -> None:
        conflicts = [
            NameConflict(p.ea, p.ida_name, p.name)
            for p in self._pending.values()
            if not is_generic_name(p.ida_name)
        ]
        overwrite = (
            self._handler.resolve_name_conflicts(conflicts)
            if conflicts else set()
        )

        # whatever the user chose to keep is not renamed
        self._pending = {
            ea: p for ea, p in self._pending.items()
            if is_generic_name(p.ida_name) or ea in overwrite
        }

        for p in list(self._pending.values()):
            self._apply(p)

        self._pending.clear()
        self._bound.clear()

    def _apply(self, p: _Pending) -> None:
        if p.state != "pending":
            return
        p.state = "active"

        if self._free_name(p) and not rename_function(p.ea, p.name):
            print(
                f"[!] BromaImporter: Couldn't rename {hex(p.ea)} "
                f"({p.ida_name}) to '{p.name}'!"
            )

        p.state = "done"

    def _free_name(self, p: _Pending) -> bool:
        """
        Makes sure nothing blocks `p.name` from being set for `p.ea`.
        Returns False if the name can't be freed or the user wants
        to keep the current name instead.
        """
        owner = name_owner(p.name, p.ea)
        if owner == BADADDR:
            return True

        blocker = self._pending.get(owner)
        if blocker is not None and blocker.state == "pending":
            # that address is about to be renamed anyway, so do it first
            self._apply(blocker)
            # it may have been kept or failed, so look again with fresh state
            return self._free_name(p)

        if blocker is not None and blocker.state == "active":
            # two renames waiting on each other (swapped addresses)
            return self._release(owner, p)

        if self._bound.get(owner) == p.name:
            # bound to this same name in this import, so a numbered
            # overload suffix is expected
            return True

        # held by an address that isn't bound to this name in this import
        if self._handler.name_taken(p.ea, owner, p.name):
            return self._release(owner, p)

        return False

    def _release(self, owner: int, p: _Pending) -> bool:
        """Clears `owner`'s name and verifies `p.name` is actually free."""
        set_name(owner, "", SN_NOWARN)

        if name_owner(p.name, p.ea) == BADADDR:
            return True

        print(
            f"[!] BromaImporter: Couldn't free '{p.name}' from "
            f"{hex(owner)} to rename {hex(p.ea)}!"
        )
        return False
