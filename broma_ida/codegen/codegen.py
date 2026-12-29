from io import TextIOWrapper
from pathlib import Path
from platformdirs import PlatformDirs

from pybroma import Class

from broma_ida.codegen.class_builder import ClassBuilder
from broma_ida.codegen.class_graph import ClassGraph
from broma_ida.codegen.header_reader import HeaderMode, read_header
from broma_ida.codegen.macros import emit_macros

from broma_ida.metadata import __version__, PLUGIN_NAME
from broma_ida.utils import CppUtils

from broma_ida.ida.env import BinaryInfo


DIRS = PlatformDirs(appname=PLUGIN_NAME, appauthor=False)


class BromaCodegen:
    """Header file writer codegen for BromaIDA."""

    declared_types: dict[str, str] = {}
    """
    Names of any class types not declared from Broma.
    name of class type -> source header file origin
    """

    _classes: dict[str, Class]
    _binary: BinaryInfo
    _headers_path: Path
    _broma_path: Path
    _gd_version: int

    _graph: ClassGraph
    _defined_classes: set[str]
    _enums_count: int
    _header_classes_count: int
    _output_path: Path

    def _emit_class(
        self, f: TextIOWrapper,
        cls: Class | None
    ):
        if cls is None or cls.name in self._defined_classes:
            return

        f.write(
            ClassBuilder(
                self._binary.platform,
                cls,
                self._graph
            ).get_str()
        )

        self._defined_classes.add(cls.name)

    @staticmethod
    def _build_fwd_decl(name: str) -> str:
        namespaces, bare = CppUtils.split_qualified(name)
        fwddec = CppUtils.wrap_namespaces(namespaces, f"class {bare};", inline=True)
        return f"{fwddec}\n"

    def __init__(
        self,
        binfo: BinaryInfo,
        broma_classes: dict[str, Class],
        graph: ClassGraph,
        headers_path: Path,
        broma_path: Path,
        gd_version: int
    ):
        self._enums_count: int = 0
        self._header_classes_count: int = 0

        self._binary = binfo
        self._classes = broma_classes
        self._graph = graph
        self._headers_path = headers_path
        self._broma_path = broma_path
        self._gd_version = gd_version

        self._output_path = DIRS.user_cache_path / "codegen"
        self._output_path.mkdir(parents=True, exist_ok=True)

    def write(self, gd_headers: bool = True, enums_path: Path | None = None) -> Path:
        """
        Dumps processed classes, structs and enums
        to the `PlatformDirs.user_cache_path` as a '.hpp' file
        named after the target platform, architecture and binary name.

        Returns:
            Path: Path to the generated file.
        """
        self._defined_classes = set()
        self.declared_types = {}
        self._enums_count = 0
        self._header_classes_count = 0
        stl_defs = self._graph.stl_type_definitions

        binary_name = self._binary.stem
        # TODO: make header files platform-agnostic using macros to gate pieces of content
        self._file_path = (
            self._output_path
            / f"{self._binary.platform}-{self._binary.arch.key}-{binary_name}.hpp"
        )

        with open(
            self._file_path,
            "w",
            encoding="utf-8",
            buffering = 10 * 1024 * 1024
        ) as f:
            # write custom macros
            f.write(emit_macros(self._binary, self._gd_version))

            # Set up ready-made definitions for the header parser
            # _copy also populates _defined_classes from these files

            # STL includes and PAD, needed by every target
            self._copy(f, "core.hpp", HeaderMode.PARSE)

            if gd_headers:
                # Geode's "SeedValue" classes
                self._copy(f, "helpers.hpp")

            if enums_path is not None:
                f.write("// Geode/Enums.hpp\n")
                self._copy(f, str(enums_path), HeaderMode.ENUMS_ONLY, comment=False)
                if not self._enums_count:
                    raise ValueError(f"No 'enum class' declarations found in '{enums_path}'")

            if gd_headers:
                self._copy(f, "cocos2d.hpp", HeaderMode.PARSE)
                self._copy(f, "fmod.hpp")

            f.write("// typedefs\n")
            f.write("enum class TodoReturn {}; // Geode placeholder for unknown return types\n\n")
            self.declared_types["TodoReturn"] = "bromaida"

            # some classes from member/function-argument/return-types
            # need to be forward-declared for them to work without issues
            f.write("// Broma class forward-declarations\n")
            for class_name in self._graph.forward_declarations:
                f.write(self._build_fwd_decl(class_name))
            f.write("\n")

            f.flush()

            f.write("// STL type definitions part 1: Class types by pointer\n")
            # __BromaSTLTypesPtr
            f.write(stl_defs.ptr.emit())
            f.write("\n")

            f.flush()
            self.declared_types[stl_defs.ptr.class_name] = "bromaida"

            f.write("// Broma class definitions (in order of hard dependencies)\n")
            # get the right order of inheritance for importing classes
            # by-value member/function argument/return types come before their use
            for class_name in self._graph.class_order:
                cls = self._classes.get(class_name)
                self._emit_class(f, cls)
            f.write("\n")

            f.flush()

            f.write("// STL type definitions part 2: Class types by value\n")
            # __BromaSTLTypesValue
            f.write(stl_defs.value.emit())
            self.declared_types[stl_defs.value.class_name] = "bromaida"

        print(
            "[+] BromaCodegen: Wrote type definitions from "
            f"{self._enums_count} enums from 'Enums.hpp', "
            f"{self._header_classes_count} "
            "classes found from headers and "
            f"{len(self._classes)} Broma classes to "
            f"{self._file_path}"
        )
        return self._file_path

    def _copy(
        self, f: TextIOWrapper, fname: str,
        mode: HeaderMode = HeaderMode.DEFAULT,
        comment: bool = True
    ) -> None:
        """
        Copies the given file into the `TextIOWrapper`.
        Also ensures content of the copied file are
        scanned for type declarations.

        Args:
            f (TextIOWrapper): Target file to copy content into.
            fname (str): File name to copy content from.
            mode (HeaderMode, optional):
                Defaults to `HeaderMode.DEFAULT`.
            comment (bool, optional):
                Whether to comment down the name of the
                copied file in the target file.
                Defaults to False.
        """
        path = Path(fname)
        # detect if we have already passed an absolute path for the file
        if not path.is_absolute():
            path = (self._headers_path / fname).resolve()

        content = read_header(path, mode)
        if comment:
            f.write(f"// {fname}\n")
        f.writelines(content.lines)
        f.write("\n\n")
        f.flush()

        for name, decl in content.declared.items():
            self.declared_types.setdefault(name, decl.origin)
            # only class/struct names suppress a Broma class of the same name
            if decl.kind in ("class", "struct") and name not in self._defined_classes:
                self._defined_classes.add(name)
                self._header_classes_count += 1

        if mode == HeaderMode.ENUMS_ONLY:
            self._enums_count = len(content.declared)
