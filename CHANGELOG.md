# Changelog

## 0.1.0

Initial public release.

### Added
- POSIX virtual tree builder (`linpkg.vfs`) with CRLF → LF conversion and automatic `+x` bit restoration.
- Pure-Python ELF32/64 inspector & in-place `PT_INTERP`/`RPATH` patcher (`linpkg.elfpatch`).
- Debian `.deb` (`ar` + `control.tar.gz` + `data.tar.gz` + `md5sums`) writer and verifier (`linpkg.deb`).
- RPM v3.0 (Lead + Signature/Main Headers + `070701` CPIO) writer and verifier (`linpkg.rpm`).
- Pure-Python SquashFS 4.0 (`hsqs`) writer/verifier and Type-2 AppImage bundler (`linpkg.squashfs`, `linpkg.appimage`).
- CLI (`linpkg`) and unit tests (`tests/test_linpkg.py`).
