from typing import Sequence

from broma_ida.ida.env import to_rva
from broma_ida.importer.handler import ImportCancelled, NameConflict
from broma_ida.ui.import_handler import IDAImportHandler
from broma_ida.ui.batch_popup import BatchPopup
from broma_ida.ui.choice_list import ChoiceList, ChoiceRow


class QtImportHandler(IDAImportHandler):
    """Replaces native prompts with Qt ones. Only import if Qt is safe."""

    def resolve_name_conflicts(self, conflicts: Sequence[NameConflict]) -> set[int]:
        if self.option("always_overwrite_idb"):
            return super().resolve_name_conflicts(conflicts)

        overwrite: set[int] = set()

        for i, c in enumerate(conflicts):
            rest = conflicts[i + 1:]

            while True:
                popup = BatchPopup(
                    f"Conflict {i + 1} of {len(conflicts)}\n\n"
                    f"{hex(to_rva(c.ea))}: mismatch between "
                    f"Broma ({c.broma_name}) and IDB ({c.ida_name})!\n"
                    "Overwrite from Broma or keep current name?",
                    first="Overwrite", second="Keep",
                    remaining=len(rest), noun="conflict"
                )
                decision = popup.ask()

                if decision == "cancel":
                    if self._confirm_cancel():
                        raise ImportCancelled
                elif decision == "individual":
                    chosen = self._choose_conflicts(conflicts[i:])
                    if chosen is not None:
                        return overwrite | chosen
                else:
                    break

            if decision == "second":
                overwrite.add(c.ea)

            if popup.apply_to_rest:
                if decision == "second":
                    overwrite.update(r.ea for r in rest)
                break

        return overwrite

    @staticmethod
    def _choose_conflicts(conflicts: Sequence[NameConflict]) -> set[int] | None:
        return ChoiceList(
            [
                ChoiceRow(c.ea, (hex(to_rva(c.ea)), c.ida_name, c.broma_name))
                for c in conflicts
            ],
            columns=("Address", "Current name (IDB)", "Name from Broma"),
            intro=(
                f"{len(conflicts)} function(s) already have a name in the "
                "IDB that differ from the pending Broma file import.\n"
                "Select which symbol to keep:"
            ),
            first="Keep", second="Overwrite"
        ).ask()
