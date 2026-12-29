from dataclasses import dataclass, replace
from typing import Any, Callable

from broma_ida.ida.parser import new_clang_is_optional


_PLAIN_TYPES = (bool, int, float, str, list, dict)
"""Plain JSON types"""


@dataclass(frozen=True, slots=True)
class SettingDefinition:
    key: str            # DataManager shelf key
    control_name: str   # settings form control name key
    default: Any
    label: str          # settings form option name
    tooltip: str = ""   # settings form tooltip that shows when you hover over the option
    available: bool = True
    value_type: type = bool
    validate: Callable[[Any], bool] | None = None
    renamed_from: tuple[str, ...] = ()

    def __post_init__(self):
        if self.value_type not in _PLAIN_TYPES:
            raise TypeError(f"{self.key}: value_type must be one of {_PLAIN_TYPES}")
        if type(self.default) is not self.value_type:
            raise TypeError(f"{self.key}: default is not a {self.value_type.__name__}")


@dataclass(frozen=True, slots=True)
class SettingsGroup:
    title: str
    control_name: str   # form ChkGroupControl name key
    settings: tuple[SettingDefinition, ...]


# this dynamically populates SettingsForm and DataManager
_GROUPS: tuple[SettingsGroup, ...] = (
    SettingsGroup(
        title="General Settings",
        control_name="cGeneralSettingsGroup",
        settings=(
            # TODO: in the future, we might have support for applying
            # Broma 'docs' attribute, update relative to future changes
            SettingDefinition(
                "always_overwrite_merge_information",
                "rAlwaysOverwriteMergeInformation",
                False,
                "Always Overwrite Function Comments",
                "Do not prompt when there is a mismatch in merge information "
                "stored in function comments.",
            ),
            SettingDefinition(
                "always_overwrite_idb",
                "rAlwaysOverwriteIDB",
                False,
                "Always Overwrite IDB",
                "Do not prompt when there is a mismatch between IDB and "
                "the Broma files.\nBromaIDA will silently overwrite the IDB.",
            ),
            SettingDefinition(
                "disable_input_hash_check",
                "rDisableInputHashCheck",
                False,
                "Disable Input File Hashes Check",
                "Skips the input files hash check that determines if types should "
                "be imported.\nThe Broma files' hashes are saved "
                "upon a successful import relative to the current\n"
                "binary's target platform, and compared to any previously "
                "saved file hashes;\nif identical, BromaIDA will "
                "skip importing types.",
                renamed_from=("disable_broma_hash_check",),
            ),
            SettingDefinition(
                "snapshot_before_import",
                "rSnapshotBeforeImport",
                False,
                "Take Database Snapshot Before Import",
                "Takes an IDA database snapshot before BromaIDA changes the IDB,\nso the "
                "import can be rolled back from the Database Snapshot Manager.\n\n"
                "Taken automatically on the first import into an IDB;\nfor IDBs BromaIDA "
                "has already imported into before, you are prompted each time.\n\n"
                "Snapshots take disk space, which can add up on large IDBs.",
            ),
            SettingDefinition(
                "export_return_types",
                "rExportReturnTypes",
                False,
                "Export Return Types",
                "If return types should be exported.\nIf enabled, only "
                "types that aren't 'TodoReturn' are exported.\nBecause of "
                "that, it is only recommended to enable this if types are "
                "already imported beforehand.",
            ),
            SettingDefinition(
                "export_args_names",
                "rExportFunctionArgumentsNames",
                False,
                "Export Function Argument Names",
                "If function argument names should be exported.\nIf "
                "enabled, only names that don't match \"a[0-9]+\" and "
                "\"p[0-9]+\" are exported.",
            ),
            SettingDefinition(
                "ignore_unmarked_functions",
                "rIgnoreUnmarkedFunctions",
                True,
                "Ignore Unmarked Functions",
                "Ignore addresses that IDA has not marked as a function.\n"
                "If enabled, BromaIDA will automatically skip applying the "
                "binding and will not mark the address as a function.",
                renamed_from=("skip_missing_function_prompts",),
            ),
            SettingDefinition(
                "debug_info",
                "rEnableDebugInfo",
                False,
                "Enable Debug Information",
                "Enable debug information logging.",
            ),
        ),
    ),
    SettingsGroup(
        title="Type Import Settings",
        control_name="cImportTypesSettingsGroup",
        settings=(
            SettingDefinition(
                "import_types",
                "rImportTypes",
                True,
                "Import Types",
                "Enables importing of the defined classes from the input "
                "Broma file,\nalongside some pre-made headers for "
                "Cocos2d-x and other components.\n\nWill yield VTables and "
                "members for IDA to digest and resolve in psuedocodes.",
            ),
            SettingDefinition(
                "set_default_parser_args",
                "rSetDefaultParserArguments",
                True,
                "Set Default Parser Arguments",
                "Sets the type parser's arguments to automatically suit "
                "the current binary's platform.",
            ),
            SettingDefinition(
                "ignore_mismatched_structs",
                "rIgnoreMismatchedStructs",
                False,
                "Ignore Mismatched Structs",
                "Disable checking if BromaIDA's structs match from a "
                "previous import. (NOT RECOMMENDED)\n\nIf enabled, no "
                "warning will be issued for\nimporting types over "
                "mismatch with previously imported types.\n"
                "Overwriting types may potentially silently fail.",
            ),
            SettingDefinition(
                "use_gd_headers",
                "rUseGDHeaders",
                True,
                "Use Bundled Geometry Dash Headers",
                "Include the bundled Cocos2d-x, FMOD and helper headers.\n"
                "Turn off for targets other than Geometry Dash.",
            ),
            SettingDefinition(
                "include_gd_enums",
                "rIncludeGDEnums",
                True,
                "Include Geode Enums.hpp",
                "Include the enums from Geode's Enums.hpp in imported types.\n"
                "Turn off if your Broma files don't use them.",
            ),
            SettingDefinition(
                "use_new_clang",
                "rUseNewClang",
                False,
                "Use New Clang Parser (Experimental)",
                "Imports types with IDA's new LibTooling-based Clang parser "
                "instead of IDAClang.\nParse errors are reported without "
                "crashing IDA,\nwhich helps with debugging bad headers.\n\n"
                "IDAClang is removed in IDA 9.5, where this parser is always used.",
                available=new_clang_is_optional(),
            ),
        ),
    ),
)

SETTINGS_GROUPS = tuple(
    replace(g, settings=tuple(s for s in g.settings if s.available))
    for g in _GROUPS
)
ALL_SETTINGS: tuple[SettingDefinition, ...] = tuple(
    s for g in SETTINGS_GROUPS for s in g.settings
)
SETTINGS_BY_KEY: dict[str, SettingDefinition] = {
    s.key: s for s in ALL_SETTINGS
}

# includes options hidden by `available=False` (e.g. use_new_clang on IDA 9.5+),
# so get_option() returns their default instead of raising
ALL_DEFINED: tuple[SettingDefinition, ...] = tuple(
    s for g in _GROUPS for s in g.settings
)
DEFINED_BY_KEY: dict[str, SettingDefinition] = {
    s.key: s for s in ALL_DEFINED
}

RENAMED_KEYS: dict[str, str] = {old: s.key for s in ALL_DEFINED for old in s.renamed_from}
assert not RENAMED_KEYS.keys() & DEFINED_BY_KEY.keys(), "a retired option name was reused"
