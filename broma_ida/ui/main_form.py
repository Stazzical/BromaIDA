from typing import Callable

from ida_kernwin import Form

from broma_ida.metadata import __version__, PLUGIN_NAME, PLUGIN_DESCRIPTION

from broma_ida.data.idb_state import IDBState

from broma_ida.importer.modes import (
    IMPORT_MODES,
    DEFAULT_IMPORT_MODE
)

from broma_ida.ui.types.dynamic_form import DynamicForm
from broma_ida.ui.settings_form import SettingsForm


class MainForm(DynamicForm):
    """Main plugin form."""

    version: str
    on_import_button: Callable[["MainForm", int], None]
    on_export_button: Callable[["MainForm", int], None]

    def __init__(
        self,
        binary_info: str,
        on_import_button: Callable[["MainForm", int], None],
        on_export_button: Callable[["MainForm", int], None]
    ):
        self.on_import_button = on_import_button
        self.on_export_button = on_export_button

        self._modes = list(IMPORT_MODES)
        mode_id = IDBState().get_data("import.mode", DEFAULT_IMPORT_MODE.id)
        selected = next(
            (i for i, m in enumerate(self._modes) if m.id == mode_id),
            self._modes.index(DEFAULT_IMPORT_MODE)
        )

        super().__init__(f"""STARTITEM 0
BUTTON YES NONE
BUTTON NO NONE
BUTTON CANCEL Cancel
{PLUGIN_NAME}

{{cMainLabel}}
{{cPlatformLabel}}

<Import Mode:{{cMode}}>

Select Module:
<##~Import:{{iImportButton}}><##~Export:{{iExportButton}}>

<~Settings:{{iSettingsButton}}>
""", {
            "cMainLabel": Form.StringLabel(
                f"{PLUGIN_NAME} v{__version__}.\n{PLUGIN_DESCRIPTION}"
            ),
            "cPlatformLabel": Form.StringLabel(binary_info),
            "cMode": Form.DropdownListControl(
                items=[m.label for m in self._modes],
                readonly=True, selval=selected
            ),
            "iImportButton": Form.ButtonInput(self.onImportButton),
            "iExportButton": Form.ButtonInput(self.onExportButton),
            "iSettingsButton": Form.ButtonInput(
                self.onSettingsButton, swidth="27"
            )
        })

    def onImportButton(self, code: int = 0):
        try:
            self.on_import_button(self, code)
        except SystemExit:
            pass

    def onExportButton(self, code: int = 0):
        try:
            self.on_export_button(self, code)
        except SystemExit:
            pass

    def onSettingsButton(self, code: int = 0):
        SettingsForm().show()

    def onFormChange(self, fid: int) -> int:
        super().onFormChange(fid)

        if fid == self.cMode.id: # type: ignore
            index: int = self.GetControlValue(self.cMode)  # type: ignore
            IDBState().set_data("import.mode", self._modes[index].id)

        return 1
