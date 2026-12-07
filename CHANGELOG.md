# Changelog

All notable changes to BromaIDA are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions after 7.3.1 (inherited from the upstream project) were never published or tagged.
8.4.0 is the first release of this fork.

## Versioning policy

- **Major**: dropping a supported IDA, Python or PyBroma version; renaming or removing
  persisted settings or IDB state in a way that loses saved data; changing the hotkey or
  the install layout.
- **Minor**: new features, newly supported versions, deprecations.
- **Patch**: bug fixes only.
- Python modules under `broma_ida` all count as internal as of now.
  Public modules may get introduced over time.
- Prereleases (`X.Y.Z-rc.N`) are tagged from master without changing `metadata.py`;
  only the release zip carries the prerelease version.

## [Unreleased]

## [8.4.0] - 2026-12-07

This is the first proper release done on this fork since its creation.

### Added

- Tagged releases and automatic nightly builds are now published on GitHub Releases.
- `__init__.py` files inside `broma_ida` and most child folders under it
  (these will be used in the future to declare usable public APIs)
- New information on the main plugin form: Binary file name, platform target,
  the binary's ABI, the image base, count of previous imports, IDA and PyBroma versions.
- Debug logs: SignatureApplier will now emit a job report of successes and failures,
  with up to 3 examples included for each reason of mismatch between Broma data and IDB.
- IDA 9.2 through 9.4: Option to use the new Clang parser for importing types instead of
  IDAClang. It is the only usable parser on 9.5 for BromaIDA as IDAClang is removed.
- Option to automatically take a snapshot on every import into the IDB. Imports beyond
  the first time will prompt the user first.
- The `BromaIDA` dirtree folder is now filled smarter and more organized.
  Types found directly inside the imported Broma will go under a folder
  keyed by its source file name.
- The importer will now apply flags for `virtual`, `static` and `const` to functions
  in the IDB.

### Changed

- **Breaking:** The `broma_ida/types` folder has been renamed to `broma_ida/headers`.
  `broma_ida/types/c++stl` is also now `broma_ida/headers/cxx-stl`.
- Implemented PyBroma v0.5.1 changes (new Superclass type)
- `IDAUtils` class along with other utilities in the codebase were split appropriately;
  IDA-interacting utilities were moved into 5 new modules under `broma_ida/ida`.
- The importer now adheres to the binary's ABI appropriately when applying type information
  to functions. This restores and fixes many wrong or otherwise failing signatures.
- General clean-ups of headers under `broma_ida/headers`.

### Deprecated

- DataManager will soon undergo a refactor which would disallow setting or fetching
  unregistered data keys. This will ensure downstream projects setting any option's key
  wouldn't fail silently and immediately become aware of an issue.

### Removed

- Removed IDAUtils. The utilities were split into modules under `broma_ida/ida`.

### Fixed

- Plugin failed to load on Python 3.10 due to `typing.Self` imports and newline characters in f-strings.
- Clang parser in IDA warned when hitting `__stdcall` from `fmod.hpp`.
- IDA's type library would have the wrong size for `cocos2d::SEL_*` types on MSVC.
- Many smaller warnings were emitted by the new Clang parser.
- IDAClang was removed on IDA 9.5. This denied the plugin from working.
- The plugin version was being hashed along with the codegen header every time.

[Unreleased]: https://github.com/Stazzical/BromaIDA/compare/v8.4.0...HEAD
[8.4.0]: https://github.com/Stazzical/BromaIDA/releases/tag/v8.4.0
