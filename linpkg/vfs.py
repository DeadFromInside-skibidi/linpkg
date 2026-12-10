"""
linpkg.vfs — Windows-Safe In-Memory POSIX File Tree
==================================================
Collects host files into POSIX-normalized entries, fixes Windows CRLF line
endings on scripts/text, and restores executable bits on ``#!`` & ELF binaries.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict, List, Optional

TEXT_EXTENSIONS = {
    "sh", "bash", "zsh", "py", "pl", "rb", "desktop", "service", "socket",
    "conf", "cfg", "ini", "toml", "json", "yaml", "yml", "txt", "md", "rules",
}


def is_text_blob(filename: str, data: bytes) -> bool:
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else filename.lower()
    if data[:2] == b"#!":
        return True
    if ext in TEXT_EXTENSIONS:
        return b"\x00" not in data[:8192]
    return False


def is_executable_blob(data: bytes) -> bool:
    return data[:2] == b"#!" or data[:4] == b"\x7fELF"


@dataclass
class VfsEntry:
    path: str          # POSIX relative path without leading slash, e.g. "usr/bin/app"
    kind: str          # "dir" | "file" | "symlink"
    data: bytes = b""
    link_target: str = ""
    mode: int = 0o644
    uid: int = 0
    gid: int = 0
    mtime: int = 1700000000


def norm_posix_rel(path: str) -> str:
    return "/".join(p for p in path.replace("\\", "/").split("/") if p and p != ".")


def collect_tree(
    src_path: str,
    dest_path: str,
    *,
    mode_override: Optional[int] = None,
    mtime: int = 1700000000,
    crlf_fix: bool = True,
) -> List[VfsEntry]:
    dest = norm_posix_rel(dest_path)
    out: List[VfsEntry] = []

    if os.path.isfile(src_path):
        with open(src_path, "rb") as fh:
            raw = fh.read()
        fn = os.path.basename(src_path)
        if crlf_fix and is_text_blob(fn, raw):
            raw = raw.replace(b"\r\n", b"\n")
        m = mode_override if mode_override is not None else (0o755 if is_executable_blob(raw) else 0o644)
        out.append(VfsEntry(path=dest or fn, kind="file", data=raw, mode=m, mtime=mtime))
        return out

    if not os.path.isdir(src_path):
        raise FileNotFoundError(f"Source path not found: {src_path}")

    base = os.path.normpath(src_path)
    if dest:
        out.append(VfsEntry(path=dest, kind="dir", mode=0o755, mtime=mtime))
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        rel_dir = os.path.relpath(dirpath, base).replace("\\", "/")
        if rel_dir != ".":
            pdir = f"{dest}/{rel_dir}".strip("/")
            out.append(VfsEntry(path=pdir, kind="dir", mode=0o755, mtime=mtime))
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel_f = fn if rel_dir == "." else f"{rel_dir}/{fn}"
            pfile = f"{dest}/{rel_f}".strip("/")
            with open(full, "rb") as fh:
                raw = fh.read()
            if crlf_fix and is_text_blob(fn, raw):
                raw = raw.replace(b"\r\n", b"\n")
            m = mode_override if mode_override is not None else (0o755 if is_executable_blob(raw) else 0o644)
            out.append(VfsEntry(path=pfile, kind="file", data=raw, mode=m, mtime=mtime))
    return out


def canonicalize_entries(entries: List[VfsEntry], mtime: int = 1700000000) -> List[VfsEntry]:
    by_path: Dict[str, VfsEntry] = {}
    for e in entries:
        p = norm_posix_rel(e.path)
        if not p:
            continue
        parts = p.split("/")
        for i in range(1, len(parts)):
            d = "/".join(parts[:i])
            if d not in by_path:
                by_path[d] = VfsEntry(path=d, kind="dir", mode=0o755, mtime=mtime)
        by_path[p] = VfsEntry(
            path=p,
            kind=e.kind,
            data=e.data,
            link_target=e.link_target,
            mode=e.mode,
            uid=e.uid,
            gid=e.gid,
            mtime=e.mtime or mtime,
        )
    return [by_path[k] for k in sorted(by_path)]
