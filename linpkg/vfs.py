"""
linpkg.vfs — Windows-Safe In-Memory POSIX File Tree
==================================================
Collects host files into POSIX-normalized entries, strips UTF-8 BOMs and
Windows CRLF line endings on scripts/text, preserves or restores executable
bits on ``#!`` & ELF binaries, and supports symlinks and exclude globs.
"""

from __future__ import annotations

import fnmatch
import os
import stat
from dataclasses import dataclass
from typing import Iterable, List, Optional

TEXT_EXTENSIONS = {
    "sh", "bash", "zsh", "py", "pl", "rb", "awk", "sed",
    "desktop", "service", "socket", "timer", "target", "path",
    "conf", "cfg", "ini", "toml", "json", "yaml", "yml", "xml",
    "svg", "txt", "md", "rules", "env",
}

DEFAULT_EXCLUDES = (
    "__pycache__",
    "*.pyc",
    "*.pyo",
    ".DS_Store",
    "Thumbs.db",
    ".git",
)

_UTF8_BOM = b"\xef\xbb\xbf"


def is_text_blob(filename: str, data: bytes) -> bool:
    """Return True if *filename*/*data* appears to be a text or script file."""
    probe = data[3:] if data.startswith(_UTF8_BOM) else data
    if probe[:2] == b"#!":
        return True
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else filename.lower()
    if ext in TEXT_EXTENSIONS:
        return b"\x00" not in data[:8192]
    return False


def is_executable_blob(data: bytes) -> bool:
    """Return True if *data* is a shebang script or ELF binary."""
    probe = data[3:] if data.startswith(_UTF8_BOM) else data
    return probe[:2] == b"#!" or data[:4] == b"\x7fELF"


def sanitize_text_bytes(data: bytes) -> bytes:
    """Strip UTF-8 BOM before shebangs/text and convert CRLF -> LF."""
    if data.startswith(_UTF8_BOM):
        data = data[3:]
    return data.replace(b"\r\n", b"\n")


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
    """Normalize a path into a clean relative POSIX path without ``..`` traversal."""
    parts = [p for p in path.replace("\\", "/").split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise ValueError(f"Path traversal ('..') is not allowed in package path: {path!r}")
    return "/".join(parts)


def _is_excluded(rel_path: str, name: str, patterns: Iterable[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_path, pat):
            return True
    return False


def _detect_mode(full_path: str, raw: bytes, mode_override: Optional[int]) -> int:
    if mode_override is not None:
        return mode_override
    if is_executable_blob(raw):
        return 0o755
    if os.name == "posix":
        try:
            st = os.lstat(full_path)
            if st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
                return 0o755
        except OSError:
            pass
    return 0o644


def collect_tree(
    src_path: str,
    dest_path: str,
    *,
    mode_override: Optional[int] = None,
    mtime: int = 1700000000,
    crlf_fix: bool = True,
    excludes: Optional[Iterable[str]] = DEFAULT_EXCLUDES,
) -> List[VfsEntry]:
    """Collect a file or directory tree from *src_path* mapped to *dest_path*."""
    trailing_dir = dest_path.endswith(("/", "\\"))
    dest = norm_posix_rel(dest_path)
    excl = tuple(excludes) if excludes is not None else ()
    out: List[VfsEntry] = []

    if os.path.islink(src_path):
        fn = os.path.basename(os.path.normpath(src_path))
        target_path = f"{dest}/{fn}".strip("/") if (trailing_dir or not dest) else dest
        out.append(VfsEntry(path=target_path, kind="symlink", link_target=os.readlink(src_path), mode=0o777, mtime=mtime))
        return out

    if os.path.isfile(src_path):
        with open(src_path, "rb") as fh:
            raw = fh.read()
        fn = os.path.basename(src_path)
        if crlf_fix and is_text_blob(fn, raw):
            raw = sanitize_text_bytes(raw)
        m = _detect_mode(src_path, raw, mode_override)
        target_path = f"{dest}/{fn}".strip("/") if (trailing_dir or not dest) else dest
        out.append(VfsEntry(path=target_path, kind="file", data=raw, mode=m, mtime=mtime))
        return out

    if not os.path.isdir(src_path):
        raise FileNotFoundError(f"Source path not found: {src_path}")

    base = os.path.normpath(src_path)
    if dest:
        out.append(VfsEntry(path=dest, kind="dir", mode=0o755, mtime=mtime))
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        rel_dir = os.path.relpath(dirpath, base).replace("\\", "/")
        kept_dirs: List[str] = []
        for dn in sorted(dirnames):
            rel_sub = dn if rel_dir == "." else f"{rel_dir}/{dn}"
            if _is_excluded(rel_sub, dn, excl):
                continue
            full_sub = os.path.join(dirpath, dn)
            if os.path.islink(full_sub):
                p_link = f"{dest}/{rel_sub}".strip("/")
                out.append(VfsEntry(path=p_link, kind="symlink", link_target=os.readlink(full_sub), mode=0o777, mtime=mtime))
            else:
                kept_dirs.append(dn)
        dirnames[:] = kept_dirs

        if rel_dir != ".":
            pdir = f"{dest}/{rel_dir}".strip("/")
            out.append(VfsEntry(path=pdir, kind="dir", mode=0o755, mtime=mtime))

        for fn in sorted(filenames):
            rel_f = fn if rel_dir == "." else f"{rel_dir}/{fn}"
            if _is_excluded(rel_f, fn, excl):
                continue
            full = os.path.join(dirpath, fn)
            pfile = f"{dest}/{rel_f}".strip("/")
            if os.path.islink(full):
                out.append(VfsEntry(path=pfile, kind="symlink", link_target=os.readlink(full), mode=0o777, mtime=mtime))
                continue
            with open(full, "rb") as fh:
                raw = fh.read()
            if crlf_fix and is_text_blob(fn, raw):
                raw = sanitize_text_bytes(raw)
            m = _detect_mode(full, raw, mode_override)
            out.append(VfsEntry(path=pfile, kind="file", data=raw, mode=m, mtime=mtime))
    return out


def canonicalize_entries(entries: List[VfsEntry], mtime: int = 1700000000) -> List[VfsEntry]:
    """Ensure deterministic sorted entries with synthesized parent directories."""
    by_path: dict[str, VfsEntry] = {}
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
