"""
linpkg.deb — Pure-Python Debian ``.deb`` Package Writer & Verifier
==================================================================
Assembles valid GNU ``ar`` ``.deb`` archives (``debian-binary``,
``control.tar.gz``, and ``data.tar.gz``) with Debian Policy metadata checks,
``conffiles``, maintainer scripts, generated ``md5sums``, and full structural
+ hash verification.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import re
import tarfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .vfs import VfsEntry, canonicalize_entries, norm_posix_rel, sanitize_text_bytes

AR_MAGIC = b"!<arch>\n"

_DEB_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
_DEB_VER_RE = re.compile(r"^(?:[0-9]+:)?[0-9][A-Za-z0-9.+:~-]*$")

DEB_ARCH_ALIASES = {
    "x86_64": "amd64",
    "x64": "amd64",
    "aarch64": "arm64",
    "noarch": "all",
    "armv7hl": "armhf",
    "i686": "i386",
}

VALID_DEB_SCRIPTS = {"preinst", "postinst", "prerm", "postrm"}


def normalize_deb_arch(arch: str) -> str:
    return DEB_ARCH_ALIASES.get(arch.strip(), arch.strip())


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
    recommends: str = ""
    conflicts: str = ""
    replaces: str = ""
    provides: str = ""
    homepage: str = ""
    conffiles: List[str] = field(default_factory=list)
    scripts: Dict[str, bytes] = field(default_factory=dict)  # preinst, postinst, prerm, postrm


def validate_deb_meta(meta: DebMeta) -> None:
    """Validate Debian Policy constraints on package name, version, and fields."""
    if not _DEB_PKG_RE.match(meta.package):
        raise ValueError(
            f"Invalid Debian Package name {meta.package!r}: must be >=2 chars, lowercase [a-z0-9+.-], starting with [a-z0-9]"
        )
    if not _DEB_VER_RE.match(meta.version):
        raise ValueError(
            f"Invalid Debian Version {meta.version!r}: must start with a digit and use [A-Za-z0-9.+:~-]"
        )
    if not meta.architecture.strip():
        raise ValueError("Debian Architecture cannot be empty")
    if not meta.maintainer.strip():
        raise ValueError("Debian Maintainer cannot be empty")
    if not meta.description.strip():
        raise ValueError("Debian Description cannot be empty")
    for sname in meta.scripts:
        if sname not in VALID_DEB_SCRIPTS:
            raise ValueError(f"Unsupported Debian maintainer script {sname!r}; expected one of {sorted(VALID_DEB_SCRIPTS)}")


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
    """Build a Debian ``.deb`` archive from *entries* and *meta*."""
    validate_deb_meta(meta)
    norm = canonicalize_entries(entries, mtime=epoch)

    data_items: List[Tuple[str, str, bytes, str, int, int]] = [("./", "dir", b"", "", 0o755, epoch)]
    md5_lines: List[str] = []
    total_bytes = 0
    file_paths = set()
    for e in norm:
        tp = "./" + e.path
        if e.kind == "dir":
            data_items.append((tp + "/", "dir", b"", "", e.mode or 0o755, e.mtime))
        elif e.kind == "symlink":
            data_items.append((tp, "symlink", b"", e.link_target, 0o777, e.mtime))
        else:
            file_paths.add(e.path)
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
    for hdr_name, val in (
        ("Depends", meta.depends),
        ("Recommends", meta.recommends),
        ("Provides", meta.provides),
        ("Conflicts", meta.conflicts),
        ("Replaces", meta.replaces),
        ("Homepage", meta.homepage),
    ):
        if val:
            ctrl_lines.append(f"{hdr_name}: {val}")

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
    if meta.conffiles:
        conf_lines: List[str] = []
        for cf in meta.conffiles:
            rel = norm_posix_rel(cf)
            if rel not in file_paths:
                raise ValueError(f"conffile {cf!r} not found in packaged files")
            conf_lines.append("/" + rel + "\n")
        ctrl_items.append(("./conffiles", "file", "".join(conf_lines).encode("utf-8"), "", 0o644, epoch))

    for sname in sorted(meta.scripts):
        raw_scr = sanitize_text_bytes(meta.scripts[sname])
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
    ctrl_modes: Dict[str, int] = {}
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(members["control.tar.gz"])), mode="r:") as tf:
        for m in tf.getmembers():
            if m.isfile():
                cname = m.name.removeprefix("./")
                ctrl_files[cname] = tf.extractfile(m).read()  # type: ignore[union-attr]
                ctrl_modes[cname] = m.mode
    if "control" not in ctrl_files:
        raise ValueError("control.tar.gz missing './control'")

    for sname in VALID_DEB_SCRIPTS:
        if sname in ctrl_modes and not (ctrl_modes[sname] & 0o111):
            raise ValueError(f"Maintainer script {sname!r} in control.tar.gz is not executable (+x)")

    ctrl_meta: Dict[str, str] = {}
    for line in ctrl_files["control"].decode("utf-8").splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            ctrl_meta[k.strip()] = v.strip()

    for req in ("Package", "Version", "Architecture", "Maintainer", "Description"):
        if not ctrl_meta.get(req):
            raise ValueError(f"control file missing required field {req!r}")
    if not _DEB_PKG_RE.match(ctrl_meta["Package"]):
        raise ValueError(f"Invalid Debian Package name in control: {ctrl_meta['Package']!r}")
    if not _DEB_VER_RE.match(ctrl_meta["Version"]):
        raise ValueError(f"Invalid Debian Version in control: {ctrl_meta['Version']!r}")

    data_files: Dict[str, Tuple[int, bytes]] = {}
    symlinks: Dict[str, str] = {}
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(members["data.tar.gz"])), mode="r:") as tf:
        for m in tf.getmembers():
            rel = m.name.removeprefix("./")
            if m.isfile():
                data_files[rel] = (m.mode, tf.extractfile(m).read())  # type: ignore[union-attr]
            elif m.issym():
                symlinks[rel] = m.linkname

    if "md5sums" in ctrl_files:
        for line in ctrl_files["md5sums"].decode("utf-8").splitlines():
            if not line.strip():
                continue
            digest, fpath = line.split(None, 1)
            fpath = fpath.removeprefix("./")
            if fpath not in data_files:
                raise ValueError(f"md5sums references missing file {fpath!r}")
            actual = hashlib.md5(data_files[fpath][1]).hexdigest()
            if actual != digest:
                raise ValueError(f"MD5 mismatch in .deb for {fpath!r}: expected {digest}, got {actual}")

    if "conffiles" in ctrl_files:
        for line in ctrl_files["conffiles"].decode("utf-8").splitlines():
            cpath = line.strip().lstrip("/")
            if cpath and cpath not in data_files:
                raise ValueError(f"conffiles references missing file /{cpath}")

    return {
        "control": ctrl_meta,
        "files": {k: (m, len(b)) for k, (m, b) in data_files.items()},
        "symlinks": symlinks,
        "scripts": sorted(k for k in ctrl_files if k in VALID_DEB_SCRIPTS),
    }
