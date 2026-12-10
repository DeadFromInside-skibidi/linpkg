"""
linpkg.appimage — Type-2 AppImage Builder & Verifier
====================================================
Wraps an ``AppDir`` (with auto-generated ``AppRun``, ``.desktop``, and SVG
icon if missing) inside a SquashFS 4.0 filesystem appended to an ELF Type-2
runtime stub (or user-provided runtime ELF binary).
"""

from __future__ import annotations

import os
import struct
from typing import Dict, List, Optional

from .squashfs import SQFS_MAGIC, build_squashfs, verify_squashfs
from .vfs import VfsEntry, canonicalize_entries


def _minimal_elf64_stub() -> bytes:
    """Emit a tiny valid ELF64 header + Type-2 ``AI\\x02`` marker."""
    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF\x02\x01\x01\x00AI\x02\x00\x00\x00\x00\x00"  # AppImage Type-2 ident bytes at e_ident[8:11]
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, 0x3E, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 4096)
    return bytes(ehdr + phdr)


def build_appimage(
    entries: List[VfsEntry],
    app_name: str,
    exec_relpath: str,
    *,
    runtime_elf: Optional[bytes] = None,
    output_path: Optional[str] = None,
    epoch: int = 1700000000,
) -> bytes:
    stub = runtime_elf if runtime_elf is not None else _minimal_elf64_stub()
    if len(stub) < 64 or stub[:4] != b"\x7fELF":
        raise ValueError("AppImage runtime must be a valid ELF binary")

    norm = list(entries)
    paths = {e.path for e in norm}
    slug = "".join(c if c.isalnum() or c in "-_" else "-" for c in app_name.lower()).strip("-") or "app"
    erel = exec_relpath.lstrip("./")

    if "AppRun" not in paths:
        apprun = f'#!/bin/sh\nHERE="$(dirname "$(readlink -f "$0")")"\nexec "$HERE/{erel}" "$@"\n'.encode("utf-8")
        norm.append(VfsEntry(path="AppRun", kind="file", data=apprun, mode=0o755, mtime=epoch))
    if not any(p.endswith(".desktop") for p in paths):
        desktop = (
            "[Desktop Entry]\n"
            "Type=Application\n"
            f"Name={app_name}\n"
            f"Exec={slug}\n"
            f"Icon={slug}\n"
            "Categories=Utility;\n"
        ).encode("utf-8")
        norm.append(VfsEntry(path=f"{slug}.desktop", kind="file", data=desktop, mode=0o644, mtime=epoch))
    if not any(p.endswith((".svg", ".png")) and "/" not in p for p in paths):
        svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="12" fill="#2563eb"/></svg>\n'
        norm.append(VfsEntry(path=f"{slug}.svg", kind="file", data=svg, mode=0o644, mtime=epoch))

    sqfs = build_squashfs(canonicalize_entries(norm, mtime=epoch), epoch=epoch)
    # Pad stub to 4-byte boundary cleanly if needed; keep offset discoverable
    pad = b"\x00" * ((-len(stub)) % 8)
    blob = stub + pad + sqfs
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)) or ".", exist_ok=True)
        with open(output_path, "wb") as fh:
            fh.write(blob)
    return blob


def _find_sqfs_offset(data: bytes) -> int:
    # Search past minimum ELF header (64B) for valid SquashFS 4.0 superblock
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
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Invalid AppImage: missing ELF header")
    sq_off = _find_sqfs_offset(data)
    sq_info = verify_squashfs(data[sq_off:])
    files: Dict[str, bytes] = sq_info["files"]  # type: ignore[assignment]
    if "AppRun" not in files:
        raise ValueError("AppImage SquashFS missing root 'AppRun'")
    if not any(k.endswith(".desktop") for k in files):
        raise ValueError("AppImage SquashFS missing '.desktop' entry")
    return {"sqfs_offset": sq_off, **sq_info}
