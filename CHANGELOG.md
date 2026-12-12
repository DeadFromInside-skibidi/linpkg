# Changelog

## 0.2.0

### Fixed
- **SquashFS 4.0 spec compliance (`linpkg.squashfs`)**: Fixed directory inode `file_size` (`dir_bytes + 3`), `nlink` calculation (`2 + subdir_count`), continuous multi-block 8 KiB metadata streaming for large directories, signed int16 inode delta boundary splitting, and exact `id_lookup_start` bounds in `verify_squashfs()`.
- **Single-file CLI destination (`linpkg.vfs`, `linpkg.__main__`)**: Fixed `linpkg deb <file>` / `linpkg rpm <file>` default `--dest` so single files install under `usr/local/bin/<filename>` instead of overwriting `usr/local/bin`.
- **Dotfile path handling (`linpkg.deb`, `linpkg.appimage`)**: Replaced `lstrip("./")` with `removeprefix("./")` so dotfiles like `.hiddenrc` are preserved intact.
- **VFS script hygiene (`linpkg.vfs`)**: Stripped UTF-8 BOMs alongside CRLF on `#!` scripts, blocked `..` path traversal, added default exclude globs (`__pycache__`, `*.pyc`, `.DS_Store`, `Thumbs.db`, `.git`), and added symlink collection support.
- **AppImage `.desktop` & runtime checks (`linpkg.appimage`)**: Check for root `.desktop` specifically, validate `exec_relpath` exists, and warn clearly when building with the structural stub ELF instead of a real Type-2 runtime.

### Added
- **Desktop Tkinter GUI (`linpkg.gui`)**: Added `linpkg gui` / `linpkg-gui` tabbed Windows 10-style dialog tool for building packages, inspecting/verifying archives, and patching ELFs.
- **Enhanced `.deb` & `.rpm` metadata**: Debian Policy validation, `conffiles`, `recommends`/`conflicts`/`replaces`/`provides`, RPM FHS system-directory exclusion, SHA-256 `FILEDIGESTS` + `RPMSIGTAG_SHA256`, scriptlets (`prein`/`postin`/`preun`/`postun`), and full `package.toml` wiring (`[[symlink]]`, `[scripts]`, `[appimage]`, `[elf]`).
- **Enhanced ELF & inspection (`linpkg.elfpatch`, `linpkg.inspector`)**: Added slot byte reporting, `--to-runpath`, `--clear-rpath`, `--replace-needed OLD=NEW`, and `linpkg inspect --json` / `verify --json`.

## 0.1.0

Initial public release.

### Added
- POSIX virtual tree builder (`linpkg.vfs`) with CRLF → LF conversion and automatic `+x` bit restoration.
- Pure-Python ELF32/64 inspector & in-place `PT_INTERP`/`RPATH` patcher (`linpkg.elfpatch`).
- Debian `.deb` (`ar` + `control.tar.gz` + `data.tar.gz` + `md5sums`) writer and verifier (`linpkg.deb`).
- RPM v3.0 (Lead + Signature/Main Headers + `070701` CPIO) writer and verifier (`linpkg.rpm`).
- Pure-Python SquashFS 4.0 (`hsqs`) writer/verifier and Type-2 AppImage bundler (`linpkg.squashfs`, `linpkg.appimage`).
- CLI (`linpkg`) and unit tests (`tests/test_linpkg.py`).
