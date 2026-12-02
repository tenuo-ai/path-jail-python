# Changelog

## 0.4.1 - 2026-12-02

- Deliver the 0.4.0 guarded filesystem APIs to PyPI after its artifact upload failure.
- Update PyO3 to 0.30.1 and require Maturin 1.16 for builds.
- Declare Rust 1.85 as the source-build minimum and test Python 3.9–3.15.
- Refresh pinned release actions and test native wheels on all five platforms before publication.
- Validate release versions and distribution metadata, and test installation from the source archive.

## 0.4.0 - 2026-11-10

- Add `FdJail` guarded file operations, policy options, capabilities, and attestations.
- Add guarded directory mutations on supported Linux platforms.
- Add `Jail.join_segments()` for independently validated path components.
- Upgrade the `path_jail` Rust core to 0.6.0.
- Upgrade PyO3 to 0.30.
- Add Python 3.14 to the tested and advertised version range.

