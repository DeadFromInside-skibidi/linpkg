# Contributing to LinPkg

Thanks for helping improve **LinPkg**! Contributions should keep `.deb`, `.rpm`, `.AppImage`, and ELF patching fast, deterministic, and rootless across Windows, Linux, and macOS.

## Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/linpkg
cd linpkg
pip install -e .
python -m unittest discover -s tests -v
```

## Codebase Map

| Module | Role |
|---|---|
| `linpkg/vfs.py` | POSIX normalization, CRLF → LF cleanup & executable mode detection |
| `linpkg/elfpatch.py` | ELF32/64 inspection & in-place `PT_INTERP`/`RPATH` slot patching |
| `linpkg/deb.py` | GNU `ar` + `control.tar.gz` + `data.tar.gz` + `md5sums` builder/verifier |
| `linpkg/rpm.py` | RPM v3.0 Lead, SHA-1/MD5 Headers & gzipped `070701` CPIO builder/verifier |
| `linpkg/squashfs.py` | SquashFS 4.0 (`hsqs`) writer & reader |
| `linpkg/appimage.py` | Type-2 AppImage ELF stub/runtime + SquashFS assembler |
| `linpkg/inspector.py` | Shared `.deb`/`.rpm`/`.AppImage`/ELF inspection helper |
| `linpkg/gui.py` | Desktop Tkinter GUI multitool (`linpkg gui`) |
| `linpkg/__main__.py` | `linpkg` CLI entrypoint |
