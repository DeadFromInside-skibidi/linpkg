<div align="center">

# 🐧 LinPkg

### Rootless Pure-Python `.deb`, `.rpm`, Type-2 `.AppImage` & ELF Patcher

*Build valid Debian `.deb`, RPM v3.0 `.rpm`, and SquashFS 4.0 `.AppImage` Linux releases cleanly on Windows, macOS, or Linux — without Docker, WSL2, or `root`*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Dependencies: Stdlib](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## 💡 What Problem Does LinPkg Solve?

Cross-compiling a Go, Rust, Zig, or Electron binary for Linux on Windows still hits a packaging wall: creating a `.deb`, `.rpm`, or `.AppImage` normally pushes you into WSL2 or Docker because Windows strips POSIX `+x` bits, saves scripts with CRLF (`\r\n`), and lacks `dpkg-deb`, `rpmbuild`, and `mksquashfs`.

**LinPkg** writes these formats directly in pure Python:
- **`.deb`**: GNU `ar` archive with `debian-binary`, `control.tar.gz` (`control`, generated `md5sums`, maintainer scripts), and deterministic `data.tar.gz`.
- **`.rpm`**: RPM v3.0 96-byte Lead, immutable SHA-1 + MD5 Signature Header, Metadata Header, and gzip-compressed SVR4 `070701` CPIO payload.
- **Type-2 `.AppImage`**: ELF runtime stub + zlib-compressed **SquashFS 4.0 (`hsqs`)** filesystem with `AppRun`, `.desktop`, and icon.
- **ELF Patcher**: inspects & rewrites `PT_INTERP` and `DT_RPATH`/`DT_RUNPATH` in place within existing binary slots.

## ⚡ Quick Start

```powershell
pip install -e .
linpkg init demo
linpkg build demo\package.toml
linpkg verify demo\out\myapp_1.0.0_amd64.deb
linpkg verify demo\out\myapp-1.0.0-1.x86_64.rpm
linpkg verify demo\out\myapp-1.0.0-x86_64.AppImage
```

## 🧪 Testing

```powershell
python -m unittest discover -s tests -v
```

*(Note: Package formats are verified offline with `linpkg`'s own `.deb`, `.rpm`, SquashFS 4.0, and ELF parsers.)*
