"""
linpkg.appimage — Type-2 AppImage Builder & Verifier
====================================================
Wraps an ``AppDir`` (with auto-generated ``AppRun``, ``.desktop``, and SVG
icon if missing) inside a SquashFS 4.0 filesystem appended to an ELF Type-2
runtime binary (or structural ELF64 Type-2 stub when no runtime is provided).
"""

from __future__ import annotations

import os
import struct
from typing import Dict, List, Optional

from .squashfs import SQFS_MAGIC, build_squashfs, verify_squashfs
from .vfs import VfsEntry, canonicalize_entries, norm_posix_rel


def _minimal_elf64_stub() -> bytes:
    """Emit a minimal structural ELF64 Type-2 header + ``AI\\x02`` marker."""
    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF\x02\x01\x01\x00AI\x02\x00\x00\x00\x00\x00"  # AppImage Type-2 ident bytes at e_ident[8:11]
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, 0x3E, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 4096)
    return bytes(ehdr + phdr)


def _is_stub_only_elf(data: bytes, sq_off: int) -> bool:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return False
    is_64 = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    entry = struct.unpack_from(f"{end}Q" if is_64 else f"{end}I", data, 24)[0]
    return entry == 0 and sq_off <= 256


def build_appimage(
    entries: List[VfsEntry],
    app_name: str,
    exec_relpath: str,
    *,
    runtime_elf: Optional[bytes] = None,
    version: str = "",
    categories: str = "Utility;",
    terminal: bool = False,
    icon_bytes: Optional[bytes] = None,
    icon_ext: str = "svg",
    output_path: Optional[str] = None,
    epoch: int = 1700000000,
) -> bytes:
    """Build a Type-2 AppImage from *entries* and return its raw bytes."""
    stub = runtime_elf if runtime_elf is not None else _minimal_elf64_stub()
    if len(stub) < 64 or stub[:4] != b"\x7fELF":
        raise ValueError("AppImage runtime must be a valid ELF binary")

    norm = canonicalize_entries(entries, mtime=epoch)
    paths = {e.path for e in norm}
    slug = "".join(c if c.isalnum() or c in "-_" else "-" for c in app_name.lower()).strip("-") or "app"
    erel = norm_posix_rel(exec_relpath.removeprefix("./"))

    if not erel:
        raise ValueError("AppImage exec_relpath cannot be empty")
    if erel not in paths and "AppRun" not in paths:
        raise ValueError(f"AppImage entrypoint {erel!r} was not found in packaged entries")

    if "AppRun" not in paths:
        apprun = f'#!/bin/sh\nHERE="$(dirname "$(readlink -f "$0")")"\nexec "$HERE/{erel}" "$@"\n'.encode("utf-8")
        norm.append(VfsEntry(path="AppRun", kind="file", data=apprun, mode=0o755, mtime=epoch))
    else:
        for e in norm:
            if e.path == "AppRun" and e.kind == "file":
                e.mode = 0o755

    if not any("/" not in p and p.endswith(".desktop") for p in paths):
        lines = [
            "[Desktop Entry]",
            "Type=Application",
            f"Name={app_name}",
            f"Exec={slug}",
            f"Icon={slug}",
            f"Categories={categories}",
            f"Terminal={'true' if terminal else 'false'}",
        ]
        if version:
            lines.append(f"X-AppImage-Version={version}")
        desktop = ("\n".join(lines) + "\n").encode("utf-8")
        norm.append(VfsEntry(path=f"{slug}.desktop", kind="file", data=desktop, mode=0o644, mtime=epoch))

    if icon_bytes is not None:
        ext = icon_ext.lstrip(".") or "png"
        norm = [e for e in norm if e.path != f"{slug}.{ext}"]
        norm.append(VfsEntry(path=f"{slug}.{ext}", kind="file", data=icon_bytes, mode=0o644, mtime=epoch))
    elif not any("/" not in p and p.endswith((".svg", ".png")) for p in paths):
        svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="12" fill="#2563eb"/></svg>\n'
        norm.append(VfsEntry(path=f"{slug}.svg", kind="file", data=svg, mode=0o644, mtime=epoch))

    sqfs = build_squashfs(canonicalize_entries(norm, mtime=epoch), epoch=epoch)
    pad = b"\x00" * ((-len(stub)) % 8)
    blob = stub + pad + sqfs
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)) or ".", exist_ok=True)
        with open(output_path, "wb") as fh:
            fh.write(blob)
    return blob


def _find_sqfs_offset(data: bytes) -> int:
    pos = 64
    while True:
        idx = data.find(SQFS_MAGIC, pos)
        if idx == -1:
            raise ValueError("Embedded SquashFS 4.0 ('hsqs') image not found in AppImage")
        if idx + 96 <= len(data):
            maj, minv = struct.unpack_from("<HH", data, idx + 28)
            if (maj, minv) == (4, 0):
                return idx
        pos = idx + 4


def verify_appimage(data: bytes) -> Dict[str, object]:
    """Verify an AppImage's ELF header, embedded SquashFS 4.0, AppRun, and .desktop."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Invalid AppImage: missing ELF header")
    sq_off = _find_sqfs_offset(data)
    sq_info = verify_squashfs(data[sq_off:])
    files: Dict[str, bytes] = sq_info["files"]  # type: ignore[assignment]
    modes: Dict[str, int] = sq_info.get("modes", {})  # type: ignore[assignment]
    if "AppRun" not in files:
        raise ValueError("AppImage SquashFS missing root 'AppRun'")
    if "AppRun" in modes and not (modes["AppRun"] & 0o111):
        raise ValueError("AppImage 'AppRun' is not marked executable (+x)")
    if not any("/" not in k and k.endswith(".desktop") for k in files):
        raise ValueError("AppImage SquashFS missing root '.desktop' entry")

    warnings: List[str] = []
    stub_only = _is_stub_only_elf(data, sq_off)
    if stub_only:
        warnings.append(
            "ELF header is a structural stub (e_entry=0); pass --runtime <type2-runtime> to produce a directly executable AppImage"
        )
    return {
        "sqfs_offset": sq_off,
        "is_stub_only": stub_only,
        "warnings": warnings,
        **sq_info,
    }
