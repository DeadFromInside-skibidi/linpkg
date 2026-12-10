"""
linpkg.deb — Pure-Python Debian ``.deb`` Package Writer & Verifier
==================================================================
Assembles valid GNU ``ar`` ``.deb`` archives (``debian-binary``,
``control.tar.gz``, and ``data.tar.gz``) with deterministic permissions,
generated ``md5sums``, and full structural + hash verification.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import tarfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .vfs import VfsEntry, canonicalize_entries

AR_MAGIC = b"!<arch>\n"


@dataclass
class DebMeta:
    package: str
    version: str
    architecture: str = "amd64"
    maintainer: str = "Developer <dev@example.com>"
    description: str = "Packaged with linpkg"
    section: str = "utils"
    priority: str = "optional"
    depends: str = ""
    homepage: str = ""
    scripts: Dict[str, bytes] = field(default_factory=dict)  # postinst, prerm, ...


def _ar_member(name: str, payload: bytes, mode: int = 0o100644, mtime: int = 1700000000) -> bytes:
    if len(name) > 16:
        raise ValueError(f"ar member name too long: {name!r}")
    hdr = (
        f"{name:<16}"
        f"{mtime:<12d}"
        f"{0:<6d}"
        f"{0:<6d}"
        f"{mode:<8o}"
        f"{len(payload):<10d}"
        "`\n"
    ).encode("ascii")
    assert len(hdr) == 60
    pad = b"\n" if len(payload) % 2 == 1 else b""
    return hdr + payload + pad


def _build_tar_gz(items: List[Tuple[str, str, bytes, str, int, int]]) -> bytes:
    """items: [(tar_path, kind, data, link_target, mode, mtime), ...]"""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for tpath, kind, data, link_target, mode, mtime in items:
            ti = tarfile.TarInfo(tpath)
            ti.mtime = mtime
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                ti.mode = mode or 0o755
                tf.addfile(ti)
            elif kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = link_target
                ti.mode = 0o777
                tf.addfile(ti)
            else:
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                ti.mode = mode
                tf.addfile(ti, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", compresslevel=6, mtime=0) as gz:
        gz.write(tar_buf.getvalue())
    return out.getvalue()


def build_deb(
    entries: List[VfsEntry],
    meta: DebMeta,
    output_path: Optional[str] = None,
    epoch: int = 1700000000,
) -> bytes:
    norm = canonicalize_entries(entries, mtime=epoch)

    # Data tarball (./ prefix standard in .deb)
    data_items: List[Tuple[str, str, bytes, str, int, int]] = [("./", "dir", b"", "", 0o755, epoch)]
    md5_lines: List[str] = []
    total_bytes = 0
    for e in norm:
        tp = "./" + e.path
        if e.kind == "dir":
            data_items.append((tp + "/", "dir", b"", "", e.mode or 0o755, e.mtime))
        elif e.kind == "symlink":
            data_items.append((tp, "symlink", b"", e.link_target, 0o777, e.mtime))
        else:
            data_items.append((tp, "file", e.data, "", e.mode, e.mtime))
            total_bytes += len(e.data)
            md5 = hashlib.md5(e.data).hexdigest()
            md5_lines.append(f"{md5}  {e.path}\n")

    data_tgz = _build_tar_gz(data_items)
    installed_kb = max(1, (total_bytes + 1023) // 1024)

    ctrl_lines = [
        f"Package: {meta.package}",
        f"Version: {meta.version}",
        f"Section: {meta.section}",
        f"Priority: {meta.priority}",
        f"Architecture: {meta.architecture}",
        f"Installed-Size: {installed_kb}",
        f"Maintainer: {meta.maintainer}",
    ]
    if meta.depends:
        ctrl_lines.append(f"Depends: {meta.depends}")
    if meta.homepage:
        ctrl_lines.append(f"Homepage: {meta.homepage}")
    desc_lines = [ln.strip() or "." for ln in meta.description.strip().splitlines()]
    ctrl_lines.append(f"Description: {desc_lines[0]}")
    for extra in desc_lines[1:]:
        ctrl_lines.append(f" {extra}")
    control_bytes = ("\n".join(ctrl_lines) + "\n").encode("utf-8")
    md5_bytes = "".join(md5_lines).encode("utf-8")

    ctrl_items: List[Tuple[str, str, bytes, str, int, int]] = [
        ("./", "dir", b"", "", 0o755, epoch),
        ("./control", "file", control_bytes, "", 0o644, epoch),
        ("./md5sums", "file", md5_bytes, "", 0o644, epoch),
    ]
    for sname in sorted(meta.scripts):
        raw_scr = meta.scripts[sname].replace(b"\r\n", b"\n")
        ctrl_items.append((f"./{sname}", "file", raw_scr, "", 0o755, epoch))

    ctrl_tgz = _build_tar_gz(ctrl_items)

    deb_bytes = (
        AR_MAGIC
        + _ar_member("debian-binary", b"2.0\n", 0o100644, epoch)
        + _ar_member("control.tar.gz", ctrl_tgz, 0o100644, epoch)
        + _ar_member("data.tar.gz", data_tgz, 0o100644, epoch)
    )
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)) or ".", exist_ok=True)
        with open(output_path, "wb") as fh:
            fh.write(deb_bytes)
    return deb_bytes


def verify_deb(deb_bytes: bytes) -> Dict[str, object]:
    """Parse and cryptographically verify a ``.deb`` archive."""
    if not deb_bytes.startswith(AR_MAGIC):
        raise ValueError("Invalid .deb: missing '!<arch>\\n' header")
    pos = len(AR_MAGIC)
    members: Dict[str, bytes] = {}
    order: List[str] = []
    while pos < len(deb_bytes):
        if pos + 60 > len(deb_bytes):
            raise ValueError("Truncated ar member header")
        hdr = deb_bytes[pos: pos + 60].decode("ascii")
        if hdr[58:60] != "`\n":
            raise ValueError("Corrupt ar member trailer")
        name = hdr[:16].strip().rstrip("/")
        size = int(hdr[48:58].strip())
        pos += 60
        payload = deb_bytes[pos: pos + size]
        if len(payload) != size:
            raise ValueError(f"Truncated ar member {name!r}")
        members[name] = payload
        order.append(name)
        pos += size + (size % 2)

    if len(order) < 3 or order[0] != "debian-binary":
        raise ValueError(f"Invalid .deb member order: {order}")
    if members["debian-binary"] != b"2.0\n":
        raise ValueError(f"Unexpected debian-binary content: {members['debian-binary']!r}")
    if "control.tar.gz" not in members or "data.tar.gz" not in members:
        raise ValueError("Missing control.tar.gz or data.tar.gz in .deb")

    ctrl_files: Dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(members["control.tar.gz"])), mode="r:") as tf:
        for m in tf.getmembers():
            if m.isfile():
                ctrl_files[m.name.lstrip("./")] = tf.extractfile(m).read()  # type: ignore[union-attr]
    if "control" not in ctrl_files:
        raise ValueError("control.tar.gz missing './control'")

    ctrl_meta: Dict[str, str] = {}
    for line in ctrl_files["control"].decode("utf-8").splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            ctrl_meta[k.strip()] = v.strip()

    data_files: Dict[str, Tuple[int, bytes]] = {}
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(members["data.tar.gz"])), mode="r:") as tf:
        for m in tf.getmembers():
            if m.isfile():
                data_files[m.name.lstrip("./")] = (m.mode, tf.extractfile(m).read())  # type: ignore[union-attr]

    if "md5sums" in ctrl_files:
        for line in ctrl_files["md5sums"].decode("utf-8").splitlines():
            if not line.strip():
                continue
            digest, fpath = line.split(None, 1)
            fpath = fpath.lstrip("./")
            if fpath not in data_files:
                raise ValueError(f"md5sums references missing file {fpath!r}")
            actual = hashlib.md5(data_files[fpath][1]).hexdigest()
            if actual != digest:
                raise ValueError(f"MD5 mismatch in .deb for {fpath!r}: expected {digest}, got {actual}")

    return {"control": ctrl_meta, "files": {k: (m, len(b)) for k, (m, b) in data_files.items()}}
