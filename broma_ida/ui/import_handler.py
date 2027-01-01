from pathlib import Path
from typing import Literal, Sequence

from ida_kernwin import (
    warning as ida_warning, ask_file,
    ASKBTN_BTN1, ASKBTN_BTN2, ASKBTN_BTN3,
)

from broma_ida.importer.handler import (
    ImportCancelled,
    NameConflict, SimpleImportHandler
)

from broma_ida.ida.env import to_rva

from broma_ida.metadata import PLUGIN_NAME

from broma_ida.ui.temp_jump_to_address import TempJumpToAddress
from broma_ida.ui.ask_popup import AskPopup
from broma_ida.ui.simple_popup import SimplePopup
from broma_ida.ui.wait_box import WaitBox


class IDAImportHandler(SimpleImportHandler):
    """
    Importer module handler for the plugin.
    Provides all the UI prompts and forms.
    """

    def warn(self, message: str) -> None:
        ida_warning(message)

    def info(self, message: str) -> None:
        SimplePopup(
            message,
            "OK"
        ).show()

    def progress(self, text: str) -> WaitBox:
        return WaitBox(text)

    def stl_mismatch(self) -> Literal["overwrite", "cancel", "delete"]:
        choice = AskPopup(
            "Mismatch from previously imported STL types!\n\n"
            "Overwrite the previous types, cancel the import, or delete\n"
            "every type in the 'BromaIDA' dirtree folder first?",
            "Overwrite", "Cancel", "Delete and Import",
            icon="WARNING"
        ).show()

        if choice == ASKBTN_BTN1:
            return "overwrite"
        if choice == ASKBTN_BTN3:
            return "delete"
        return "cancel"

    def confirm_types_import(self) -> Literal["import", "skip", "always_skip"]:
        choice = AskPopup(
            "Importing Types...\n"
            "This can possibly freeze IDA for up to minutes.\n" # or crash it :))
            "Click on 'OK' to confirm.",
            "OK", "Skip This Time", "Always Skip"
        ).show()

        if choice == ASKBTN_BTN2:
            return "skip"
        if choice == ASKBTN_BTN3:
            self._store.set_option("import_types", False)
            return "always_skip"
        return "import"

    def mark_function(self, ea: int) -> bool:
        with TempJumpToAddress(ea):
            return AskPopup(
                f"{hex(ea)} is not marked as a function by IDA.\n"
                "Would you like to mark it as a function now?",
                "Yes", "No",
                icon="INFO"
            ).show() == ASKBTN_BTN1

    def merge_comment(self, ea: int) -> bool:
        # always_overwrite_merge_information option check
        if super().merge_comment(ea):
            return True

        # shall i separate the "you can enable..." bit into a separate one-time prompt?
        return AskPopup(
            f"{hex(to_rva(ea))} already has a comment! "
            "Would you like to overwrite it with "
            "merge information or keep the current comment?\n"
            "This prompt may show up again in future imports "
            "if the comment is kept.\n\n"
            "You can enable 'Always Overwrite Function "
            "Comments With Merge Information' in settings "
            "to automatically overwrite comments on future imports.",
            "Overwrite", "Keep"
        ).show() == ASKBTN_BTN1

    def retry_types_import(self, problem: str) -> bool:
        return AskPopup(
            f"{problem}\n\n"
            "Would you like to delete every type in the\n"
            "'BromaIDA' dirtree folder from this IDB\n"
            "and try to import types again?",
            "Delete and Re-import", "Keep",
            icon="WARNING"
        ).show() == ASKBTN_BTN1

    def resolve_name_conflicts(self, conflicts: Sequence[NameConflict]) -> set[int]:
        if self.option("always_overwrite_idb"):
            return super().resolve_name_conflicts(conflicts)

        if len(conflicts) > 1:
            choice = AskPopup(
                f"{len(conflicts)} function names differ between Broma and the IDB.",
                "Overwrite All", "Keep All", "Ask Each",
                icon="WARNING", default=ASKBTN_BTN2
            ).show()
            if choice == ASKBTN_BTN1:
                return {c.ea for c in conflicts}
            if choice == ASKBTN_BTN2:
                return set()

        overwrite: set[int] = set()

        for i, c in enumerate(conflicts):
            while True:
                choice = AskPopup(
                    f"Conflict {i + 1} of {len(conflicts)}\n\n"
                    f"{hex(to_rva(c.ea))}: mismatch between "
                    f"Broma ({c.broma_name}) and IDB ({c.ida_name})!\n"
                    "Overwrite from Broma or keep current name?",
                    "Overwrite", "Keep", "Cancel Import",
                    icon="WARNING", default=ASKBTN_BTN2
                ).show()
                if choice != ASKBTN_BTN3:
                    break
                if self._confirm_cancel():
                    raise ImportCancelled

            if choice == ASKBTN_BTN1:
                overwrite.add(c.ea)

        return overwrite

    @staticmethod
    def _confirm_cancel() -> bool:
        return AskPopup(
            "Closing this window will cancel the import.\n"
            "Partial import of type information and comments will stay as is.\n\n"
            "Cancel the import?",
            "Cancel Import", "Go Back",
            icon="WARNING", default=0
        ).show() == ASKBTN_BTN1

    def name_taken(self, ea: int, owner_ea: int, name: str) -> bool:
        return AskPopup(
            f"{name} is held by {hex(to_rva(owner_ea))}, which isn't "
            f"bound to that name in this import, while trying to "
            f"rename {hex(ea)}.\n"
            "Overwrite or keep current name?\n"
            "(Previous location will be renamed to "
            f"sub_{hex(owner_ea)[2:].upper()})",
            "Overwrite", "Keep",
            icon="WARNING"
        ).show() == ASKBTN_BTN1

    def locate_enums(self, expected: Path) -> Path | Literal["skip"]:
        while True:
            choice = AskPopup(
                f"Couldn't find Geode's Enums.hpp at:\n{expected}\n\n"
                "Would you like to locate the file?",
                "Browse", "Skip Enums", "Cancel Import",
                icon="WARNING"
            ).show()

            if choice == ASKBTN_BTN2:
                return "skip"
            if choice != ASKBTN_BTN1:
                self.warn(
                    f"{PLUGIN_NAME} was unable to locate Enums.hpp at:\n"
                    f"{expected}\n\n"
                    "Aborting..."
                )
                raise ImportCancelled

            # closing the file picker goes back to the popup
            if picked := ask_file(False, "*.hpp", "Select Geode's Enums.hpp"):
                return Path(picked)
