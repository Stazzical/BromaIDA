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

### Added

- Tagged releases and automatic nightly builds are now published on GitHub Releases.

### Fixed

- Plugin failed to load on Python 3.10 due to `typing.Self` imports and newline characters in f-strings.

[Unreleased]: https://github.com/Stazzical/BromaIDA/commits/master
