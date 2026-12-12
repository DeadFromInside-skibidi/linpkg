<div align="center">

# 🐧 LinPkg

### Rootless Pure-Python `.deb`, `.rpm`, Type-2 `.AppImage` & ELF Patcher

*Build valid Debian `.deb`, RPM v3.0 `.rpm`, and SquashFS 4.0 `.AppImage` Linux installers natively on Windows, macOS, or Linux — without Docker, WSL2, `dpkg-deb`, or `root`*

[![CI](https://github.com/DeadFromInside-skibidi/linpkg/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/linpkg/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Linux Packaging](https://img.shields.io/badge/Domain-DEB%20%7C%20RPM%20%7C%20AppImage-FCC624?logo=linux&logoColor=black)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Stdlib%20%2F%20Pure%20Python-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why LinPkg?](#-why-linpkg) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [CLI & TOML](#-cli--packagetoml-reference) · [CI Recipe](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 🌍 Plain-English Guide

Think of Linux installer packages (`.deb`, `.rpm`, `.AppImage`) like sealed flat-pack shipping boxes with strict customs labels. Normally, if you write code on Windows or macOS, people tell you to boot up **Docker, WSL2, or a Linux VM** just to assemble that shipping box — because Windows strips Linux's `"runnable" (+x)` permission flag, adds invisible `\r` line-ending characters that crash Linux `/bin/sh` scripts, and doesn't ship `dpkg-deb`, `rpmbuild`, or `mksquashfs`.

**LinPkg** replaces all of those Linux-only tools in pure Python. It reads your compiled binaries and scripts, repairs CRLF line endings and `+x` bits automatically in RAM, patches ELF `RPATH`/`PT_INTERP` paths cleanly if needed, and packs genuine `.deb`, `.rpm`, and Type-2 `.AppImage` files ready to ship.

---

## 💡 Why LinPkg?

| Traditional Linux Packaging | LinPkg |
|---|---|
| Needs WSL2, Docker, `dpkg-deb`, `rpmbuild`, & `mksquashfs` | Single `pip install` pure-Python tool (`tomli` only on Python 3.10) |
| Windows NTFS copy loses `chmod +x` and introduces `\r\n` crashes | Auto-normalizes `\r\n` → `\n` on scripts/desktop files and sets `0755` on `#!` / ELF files |
| Separate scripts for Debian, RedHat/Fedora, and portable AppImage | One `package.toml` emits `.deb`, `.rpm`, and `.AppImage` together |
| Silent corruption in archive headers | Built-in `linpkg verify` checks `ar`/`md5sums`, RPM `SHA1`+`MD5`+`CPIO`, and SquashFS 4.0 `hsqs` trees |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    SRC["dist/ Binaries &amp; Scripts<br/>+ package.toml"] --> VFS["linpkg.vfs<br/>POSIX Paths, CRLF→LF,<br/>Auto +x on #! / ELF"]
    VFS -->|patch-elf| ELF["linpkg.elfpatch<br/>ELF32/64 DT_RPATH /<br/>PT_INTERP Slot Rewriter"]
    VFS -->|deb| DEB["linpkg.deb<br/>ar + control.tar.gz +<br/>md5sums + data.tar.gz"]
    VFS -->|rpm| RPM["linpkg.rpm<br/>Lead + Sig/Main Header<br/>+ gzip 070701 CPIO"]
    VFS -->|appimage| SQ["linpkg.squashfs + appimage<br/>ELF64 Stub + SquashFS 4.0<br/>hsqs + AppRun/.desktop"]
```

| Module | Responsibility |
|---|---|
| `linpkg/vfs.py` | Normalizes host files into deterministic POSIX `VfsEntry` trees with UTF-8 BOM + `\r\n` → `\n` cleanup, `#!` / `\x7fELF` mode restoration (`0755`), symlinks, and exclude globs |
| `linpkg/elfpatch.py` | Pure-Python ELF32/ELF64 parser (`PT_INTERP`, `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, `DT_RUNPATH` + slot capacities) & safe in-place rewriter (`--to-runpath`, `--replace-needed`, `--clear-rpath`) |
| `linpkg/deb.py` | GNU `ar` `.deb` builder & verifier with Debian Policy validation, `conffiles`, maintainer scripts, and `md5sums` checking |
| `linpkg/rpm.py` | RPM v3.0 builder & verifier (96B Lead, `SHA256`+`SHA1`+`MD5` Signature Header, SHA-256 `FILEDIGESTS`, FHS directory hygiene, scriptlets, and gzipped `070701` CPIO) |
| `linpkg/squashfs.py` | Little-endian SquashFS 4.0 (`hsqs`) writer & reader (zlib-compressed 128 KiB file blocks, multi-block streamed 8 KiB metadata tables, spec-compliant `i_size + 3` directory inodes) |
| `linpkg/appimage.py` | Wraps `AppDir` (`AppRun`, root `.desktop`, SVG/PNG icon) inside SquashFS 4.0 appended to a Type-2 ELF runtime (or structural stub with warning) |
| `linpkg/inspector.py` | Unified `.deb`, `.rpm`, `.AppImage`, and ELF verification/inspection helper |
| `linpkg/gui.py` | Desktop Tkinter (`ttk`) GUI multitool (`linpkg gui` / `linpkg-gui`) for building, inspecting, and patching |
| `linpkg/__main__.py` | CLI entrypoint (`init`, `build`, `deb`, `rpm`, `appimage`, `patch-elf`, `inspect`, `verify`, `gui`) |

---

## ⚙️ Core Logic Explained

1. **GNU `ar` + MD5 Verification (`linpkg.deb`)**: Emits even-byte padded `ar` members (`debian-binary`, `control.tar.gz`, `data.tar.gz`), calculates total `Installed-Size` in KiB, computes `md5sums` over every file payload inside `data.tar.gz`, and checks all hashes back in `verify_deb()`.
2. **RPM Immutable Header Tag Packing (`linpkg.rpm`)**: Serializes tags strictly sorted by tag ID (`1000..1126`) with proper `INT16` (2-byte) and `INT32` (4-byte) heap alignment, computes `RPMSIGTAG_SHA1` over the raw Main Header and `RPMSIGTAG_MD5` over `Main Header + payload_gz`, and packs files into a gzipped SVR4 `newc` (`070701`) CPIO payload.
3. **Multi-Pass SquashFS 4.0 Metadata Convergence (`linpkg.squashfs`)**: Because SquashFS directory records reference compressed inode chunk offsets while directory inodes reference compressed directory chunk offsets, `build_squashfs()` converges chunk boundaries cleanly over iterative passes and verifies every decompressed file block back in `verify_squashfs()`.
4. **Non-Destructive ELF String Slot Patching (`linpkg.elfpatch`)**: Locates `.dynstr` via `DT_STRTAB` (`PT_LOAD` virtual-to-file mapping) or section headers and overwrites `PT_INTERP` / `DT_RPATH` / `DT_RUNPATH` NUL-padded in place — never corrupting program offsets or section alignments.

> [!IMPORTANT]
> Cross-packaging correctness on Windows is checked via `linpkg`'s own spec-based `.deb`, `.rpm`, SquashFS 4.0, and ELF parsers; when releasing production builds, test-install on a target Debian/Fedora/Ubuntu VM or container.

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/linpkg

# 1. Scaffold a starter project (creates package.toml + sample script)
linpkg init demo

# 2. Build .deb, .rpm, and Type-2 .AppImage together
linpkg build demo\package.toml

# 3. Verify & inspect outputs
linpkg verify demo\out\myapp_1.0.0_amd64.deb
linpkg verify demo\out\myapp-1.0.0-1.x86_64.rpm
linpkg verify demo\out\myapp-1.0.0-x86_64.AppImage

# 4. Patch an ELF binary's RPATH in place (or convert DT_RPATH -> DT_RUNPATH)
linpkg patch-elf .\myapp --rpath '$ORIGIN/../lib' --to-runpath -o .\myapp.patched

# 5. Launch the optional desktop GUI multitool
linpkg gui
```

<details>
<summary>📋 Sample Output (<code>linpkg build</code> &amp; <code>linpkg verify</code>)</summary>

```text
Created demo\package.toml
Built demo\out\myapp_1.0.0_amd64.deb
Built demo\out\myapp-1.0.0-1.x86_64.rpm
Built demo\out\myapp-1.0.0-x86_64.AppImage
DEB myapp 1.0.0 (1 files)
RPM myapp-1.0.0-1.x86_64 (3 entries)
AppImage Type-2 (sqfs@120, 4 files)
```

</details>

---

## 📖 CLI & `package.toml` Reference

| Command | Options | Purpose |
|---|---|---|
| `linpkg init <dir>` | — | Scaffold `<dir>/package.toml` & sample `dist/myapp` |
| `linpkg build <package.toml>` | — | Build `.deb`, `.rpm`, and/or `.AppImage` formats configured in TOML |
| `linpkg deb <source>` | `-o <out.deb>` *(req)*, `--name` *(req)*, `--version`, `--arch`, `--dest`, `--depends`, `--homepage`, `--exclude` | Build standalone Debian `.deb` |
| `linpkg rpm <source>` | `-o <out.rpm>` *(req)*, `--name` *(req)*, `--version`, `--release`, `--arch`, `--dest`, `--license`, `--require`, `--exclude` | Build standalone RPM v3.0 `.rpm` |
| `linpkg appimage <source>` | `-o <out.AppImage>` *(req)*, `--name` *(req)*, `--exec` *(req)*, `--runtime`, `--icon`, `--categories`, `--terminal` | Build standalone Type-2 `.AppImage` |
| `linpkg patch-elf <binary>` | `--rpath <path>`, `--interp <loader>`, `--to-runpath`, `--clear-rpath`, `--replace-needed OLD=NEW`, `-o <out>` | Rewrite ELF `PT_INTERP` / `DT_RPATH` / `DT_RUNPATH` / `DT_NEEDED` within existing slot |
| `linpkg inspect / verify <file>` | `--json` | Inspect file tree / ELF slots or verify `.deb`, `.rpm`, `.AppImage` integrity |
| `linpkg gui` | — | Launch the Windows/macOS/Linux Tkinter GUI multitool |

```toml
name        = "myapp"
version     = "1.0.0"
release     = "1"
arch        = "amd64"
maintainer  = "Developer <dev@example.com>"
license     = "MIT"
description = "Cross-packaged Linux application built with linpkg"
exec        = "usr/bin/myapp"
formats     = ["deb", "rpm", "appimage"]
output_dir  = "out"

[[copy]]
src  = "dist/myapp"
dest = "usr/bin/myapp"
```

---

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Package & verify Linux installers from Windows
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/linpkg
    linpkg build package.toml
    linpkg verify out/myapp_1.0.0_amd64.deb
    linpkg verify out/myapp-1.0.0-1.x86_64.rpm
    linpkg verify out/myapp-1.0.0-x86_64.AppImage
```

---

## 🛠️ Troubleshooting & FAQ

<details>
<summary><strong>Why did <code>linpkg</code> warn about a structural ELF stub on my <code>.AppImage</code>?</strong></summary>

Pure-Python builds without a downloaded AppImage Type-2 binary use a minimal 120-byte ELF64 header so SquashFS inspection/packaging works cross-platform with zero external binaries. To produce a directly executable `.AppImage` on Linux, pass `--runtime path/to/runtime-x86_64` (or set `[appimage] runtime = "..."` in `package.toml`).

</details>

<details>
<summary><strong>Why did <code>patch-elf</code> refuse a longer RPATH?</strong></summary>

`linpkg.elfpatch` modifies existing string slots inside `.dynstr` or `.interp` without shifting section offsets or virtual memory layout (`p_vaddr`), guaranteeing ELF structural integrity. Ensure build toolchains embed a padded placeholder `RPATH` if long custom paths are needed later.

</details>

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/linpkg
cd linpkg
pip install -e .
python -m unittest discover -s tests -v
```

## 📄 License

[MIT](LICENSE)
