"""
linpkg.rpm — Pure-Python RPM v3.0 Package Writer & Verifier
=============================================================
Builds valid RPM binary packages (96-byte Lead, immutable SHA-256 / SHA-1 +
MD5 Signature Header, Main Metadata Header with SHA-256 file digests, and
gzip-compressed SVR4 ``070701`` CPIO payload) without ``rpmbuild``.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .vfs import VfsEntry, canonicalize_entries, sanitize_text_bytes

RPM_LEAD_MAGIC = b"\xed\xab\xee\xdb"
RPM_HDR_MAGIC = b"\x8e\xad\xe8\x01\x00\x00\x00\x00"

TYPE_INT16 = 3
TYPE_INT32 = 4
TYPE_STRING = 6
TYPE_BIN = 7
TYPE_STRING_ARRAY = 8
TYPE_I18NSTRING = 9

RPM_ARCH_ALIASES = {
    "amd64": "x86_64",
    "x64": "x86_64",
    "arm64": "aarch64",
    "all": "noarch",
    "armhf": "armv7hl",
    "i386": "i686",
}

# Standard FHS directories owned by the OS 'filesystem' package — RPM packages
# should not claim ownership of them unless explicitly requested.
SYSTEM_FHS_DIRS = {
    "bin", "boot", "dev", "etc", "etc/systemd", "etc/systemd/system",
    "home", "lib", "lib64", "media", "mnt", "opt", "proc", "root",
    "run", "sbin", "srv", "sys", "tmp",
    "usr", "usr/bin", "usr/include", "usr/lib", "usr/lib64",
    "usr/local", "usr/local/bin", "usr/local/lib", "usr/local/share",
    "usr/sbin", "usr/share", "usr/share/applications", "usr/share/doc",
    "usr/share/icons", "usr/share/icons/hicolor", "usr/share/man",
    "usr/share/man/man1", "usr/share/pixmaps",
    "var", "var/cache", "var/lib", "var/log", "var/run",
}

# Scriptlet tag mapping: script_name -> (body_tag, prog_tag)
_RPM_SCRIPT_TAGS = {
    "prein": (1023, 1085),
    "postin": (1024, 1086),
    "preun": (1025, 1087),
    "postun": (1026, 1088),
}


def normalize_rpm_arch(arch: str) -> str:
    return RPM_ARCH_ALIASES.get(arch.strip(), arch.strip())


@dataclass
class RpmMeta:
    name: str
    version: str
    release: str = "1"
    arch: str = "x86_64"
    summary: str = "Packaged with linpkg"
    description: str = "Packaged with linpkg"
    license: str = "MIT"
    os_name: str = "linux"
    url: str = ""
    vendor: str = ""
    group: str = "Applications/System"
    requires: List[str] = field(default_factory=list)
    provides: List[str] = field(default_factory=list)
    scripts: Dict[str, bytes] = field(default_factory=dict)  # prein, postin, preun, postun


def _pack_newc_cpio(entries: List[VfsEntry], epoch: int) -> bytes:
    buf = bytearray()
    ino = 1
    for e in entries:
        mode = (0o040000 | (e.mode & 0o7777)) if e.kind == "dir" else (0o120777 if e.kind == "symlink" else (0o100000 | (e.mode & 0o7777)))
        payload = e.link_target.encode("utf-8") if e.kind == "symlink" else (b"" if e.kind == "dir" else e.data)
        if len(payload) > 0xFFFFFFFF:
            raise ValueError(f"File {e.path!r} exceeds 4 GiB SVR4 CPIO limit")
        name_b = ("./" + e.path).encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{ino:08X}{mode:08X}{0:08X}{0:08X}"
            f"{1:08X}{e.mtime or epoch:08X}{len(payload):08X}"
            f"{0:08X}{0:08X}{0:08X}{0:08X}"
            f"{len(name_b):08X}{0:08X}"
        ).encode("ascii")
        buf.extend(hdr)
        buf.extend(name_b)
        while len(buf) % 4:
            buf.append(0)
        buf.extend(payload)
        while len(buf) % 4:
            buf.append(0)
        ino += 1
    tr_name = b"TRAILER!!!\x00"
    buf.extend(f"070701{0:08X}{0:08X}{0:08X}{0:08X}{1:08X}{0:08X}{0:08X}{0:08X}{0:08X}{0:08X}{0:08X}{len(tr_name):08X}{0:08X}".encode("ascii"))
    buf.extend(tr_name)
    while len(buf) % 4:
        buf.append(0)
    return bytes(buf)


def _unpack_newc_cpio(data: bytes) -> Dict[str, Tuple[int, bytes]]:
    pos = 0
    files: Dict[str, Tuple[int, bytes]] = {}
    while pos + 110 <= len(data):
        if data[pos: pos + 6] != b"070701":
            raise ValueError("Invalid SVR4 newc CPIO magic in RPM payload")
        hdr = data[pos: pos + 110].decode("ascii")
        mode = int(hdr[14:22], 16)
        filesize = int(hdr[54:62], 16)
        namesize = int(hdr[94:102], 16)
        pos += 110
        if pos + namesize > len(data):
            raise ValueError("Truncated CPIO entry name")
        name = data[pos: pos + namesize - 1].decode("utf-8")
        pos += namesize
        pos = (pos + 3) & ~3
        if pos + filesize > len(data):
            raise ValueError(f"Truncated CPIO payload for {name!r}")
        payload = data[pos: pos + filesize]
        pos += filesize
        pos = (pos + 3) & ~3
        if name == "TRAILER!!!":
            break
        files[name] = (mode, payload)
    return files


def _build_header(records: List[Tuple[int, int, Any]]) -> bytes:
    """Build an RPM header section from sorted ``(tag, rpm_type, value)`` records."""
    records = sorted(records, key=lambda r: r[0])
    index_entries: List[Tuple[int, int, int, int]] = []
    store = bytearray()
    for tag, rtype, val in records:
        if rtype == TYPE_INT32:
            while len(store) % 4:
                store.append(0)
            vals = list(val) if isinstance(val, (list, tuple)) else [int(val)]
            off = len(store)
            for v in vals:
                store.extend(struct.pack(">I", v & 0xFFFFFFFF))
            cnt = len(vals)
        elif rtype == TYPE_INT16:
            while len(store) % 2:
                store.append(0)
            vals = list(val) if isinstance(val, (list, tuple)) else [int(val)]
            off = len(store)
            for v in vals:
                store.extend(struct.pack(">H", v & 0xFFFF))
            cnt = len(vals)
        elif rtype in (TYPE_STRING, TYPE_I18NSTRING):
            off = len(store)
            store.extend(str(val).encode("utf-8") + b"\x00")
            cnt = 1
        elif rtype == TYPE_STRING_ARRAY:
            off = len(store)
            vals = [str(v) for v in val]
            for s in vals:
                store.extend(s.encode("utf-8") + b"\x00")
            cnt = len(vals)
        elif rtype == TYPE_BIN:
            off = len(store)
            b = bytes(val)
            store.extend(b)
            cnt = len(b)
        else:
            raise ValueError(f"Unsupported RPM tag type {rtype}")
        index_entries.append((tag, rtype, off, cnt))

    buf = bytearray(RPM_HDR_MAGIC)
    buf.extend(struct.pack(">II", len(index_entries), len(store)))
    for tag, rtype, off, cnt in index_entries:
        buf.extend(struct.pack(">IIII", tag, rtype, off, cnt))
    buf.extend(store)
    return bytes(buf)


def _parse_header(data: bytes, offset: int) -> Tuple[Dict[int, Any], int]:
    if offset + 16 > len(data) or data[offset: offset + 8] != RPM_HDR_MAGIC:
        raise ValueError(f"Invalid RPM header magic at {offset}")
    nindex, hsize = struct.unpack_from(">II", data, offset + 8)
    idx_start = offset + 16
    store_start = idx_start + nindex * 16
    if store_start + hsize > len(data):
        raise ValueError("Truncated RPM header store")
    store = data[store_start: store_start + hsize]
    out: Dict[int, Any] = {}
    for i in range(nindex):
        tag, rtype, off, cnt = struct.unpack_from(">IIII", data, idx_start + i * 16)
        if rtype == TYPE_INT32:
            vals = [struct.unpack_from(">I", store, off + j * 4)[0] for j in range(cnt)]
            out[tag] = vals[0] if cnt == 1 else vals
        elif rtype == TYPE_INT16:
            vals = [struct.unpack_from(">H", store, off + j * 2)[0] for j in range(cnt)]
            out[tag] = vals[0] if cnt == 1 else vals
        elif rtype in (TYPE_STRING, TYPE_I18NSTRING):
            end = store.find(b"\x00", off)
            out[tag] = store[off:end].decode("utf-8", "replace")
        elif rtype == TYPE_STRING_ARRAY:
            arr: List[str] = []
            cur = off
            for _ in range(cnt):
                end = store.find(b"\x00", cur)
                arr.append(store[cur:end].decode("utf-8", "replace"))
                cur = end + 1
            out[tag] = arr
        elif rtype == TYPE_BIN:
            out[tag] = store[off: off + cnt]
    return out, store_start + hsize


def build_rpm(
    entries: List[VfsEntry],
    meta: RpmMeta,
    output_path: Optional[str] = None,
    epoch: int = 1700000000,
    *,
    include_system_dirs: bool = False,
    digest_algo: str = "sha256",
) -> bytes:
    """Build an RPM v3.0 binary package from *entries* and *meta*."""
    if not meta.name.strip() or not meta.version.strip():
        raise ValueError("RPM name and version cannot be empty")
    if digest_algo not in ("sha256", "md5"):
        raise ValueError(f"Unsupported RPM file digest algorithm {digest_algo!r}")

    norm_all = canonicalize_entries(entries, mtime=epoch)
    if include_system_dirs:
        norm = norm_all
    else:
        norm = [e for e in norm_all if not (e.kind == "dir" and e.path in SYSTEM_FHS_DIRS)]

    cpio_raw = _pack_newc_cpio(norm, epoch)
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb", compresslevel=9, mtime=0) as gz:
        gz.write(cpio_raw)
    payload_gz = gz_buf.getvalue()

    dirnames: List[str] = []
    dir_idx_map: Dict[str, int] = {}
    basenames: List[str] = []
    dirindexes: List[int] = []
    filemodes: List[int] = []
    filesizes: List[int] = []
    filemtimes: List[int] = []
    fileflags: List[int] = []
    filedigests: List[str] = []
    filelinks: List[str] = []
    usernames: List[str] = []
    groupnames: List[str] = []
    filelangs: List[str] = []
    total_size = 0

    for e in norm:
        full_p = "/" + e.path
        dname = full_p.rsplit("/", 1)[0] + "/"
        bname = full_p.rsplit("/", 1)[-1]
        if dname not in dir_idx_map:
            dir_idx_map[dname] = len(dirnames)
            dirnames.append(dname)
        dirindexes.append(dir_idx_map[dname])
        basenames.append(bname)
        filemtimes.append(e.mtime or epoch)
        fileflags.append(0)
        filelangs.append("")
        if e.kind == "dir":
            filemodes.append(0o040000 | (e.mode & 0o7777))
            filesizes.append(0)
            filedigests.append("")
            filelinks.append("")
        elif e.kind == "symlink":
            filemodes.append(0o120777)
            filesizes.append(len(e.link_target.encode("utf-8")))
            filedigests.append("")
            filelinks.append(e.link_target)
        else:
            filemodes.append(0o100000 | (e.mode & 0o7777))
            filesizes.append(len(e.data))
            total_size += len(e.data)
            h = hashlib.sha256(e.data).hexdigest() if digest_algo == "sha256" else hashlib.md5(e.data).hexdigest()
            filedigests.append(h)
            filelinks.append("")
        usernames.append("root")
        groupnames.append("root")

    records: List[Tuple[int, int, Any]] = [
        (1000, TYPE_STRING, meta.name),
        (1001, TYPE_STRING, meta.version),
        (1002, TYPE_STRING, meta.release),
        (1004, TYPE_I18NSTRING, meta.summary),
        (1005, TYPE_I18NSTRING, meta.description),
        (1009, TYPE_INT32, total_size),
        (1014, TYPE_STRING, meta.license),
        (1016, TYPE_I18NSTRING, meta.group),
        (1021, TYPE_STRING, meta.os_name),
        (1022, TYPE_STRING, meta.arch),
        (1124, TYPE_STRING, "cpio"),
        (1125, TYPE_STRING, "gzip"),
        (1126, TYPE_STRING, "9"),
        (5062, TYPE_STRING, "utf-8"),
    ]
    if meta.vendor:
        records.append((1011, TYPE_STRING, meta.vendor))
    if meta.url:
        records.append((1020, TYPE_STRING, meta.url))
    if meta.provides:
        records.append((1047, TYPE_STRING_ARRAY, meta.provides))
        records.append((1112, TYPE_INT32, [0] * len(meta.provides)))
        records.append((1113, TYPE_STRING_ARRAY, [""] * len(meta.provides)))
    if meta.requires:
        records.append((1049, TYPE_STRING_ARRAY, meta.requires))
        records.append((1048, TYPE_INT32, [0] * len(meta.requires)))
        records.append((1050, TYPE_STRING_ARRAY, [""] * len(meta.requires)))
    for sname, sbytes in sorted(meta.scripts.items()):
        if sname not in _RPM_SCRIPT_TAGS:
            raise ValueError(f"Unsupported RPM scriptlet {sname!r}; expected one of {sorted(_RPM_SCRIPT_TAGS)}")
        body_tag, prog_tag = _RPM_SCRIPT_TAGS[sname]
        records.append((body_tag, TYPE_STRING, sanitize_text_bytes(sbytes).decode("utf-8")))
        records.append((prog_tag, TYPE_STRING, "/bin/sh"))

    if norm:
        records.extend([
            (1028, TYPE_INT32, filesizes),
            (1030, TYPE_INT16, filemodes),
            (1034, TYPE_INT32, filemtimes),
            (1035, TYPE_STRING_ARRAY, filedigests),
            (1036, TYPE_STRING_ARRAY, filelinks),
            (1037, TYPE_INT32, fileflags),
            (1039, TYPE_STRING_ARRAY, usernames),
            (1040, TYPE_STRING_ARRAY, groupnames),
            (1097, TYPE_STRING_ARRAY, filelangs),
            (1116, TYPE_INT32, dirindexes),
            (1117, TYPE_STRING_ARRAY, basenames),
            (1118, TYPE_STRING_ARRAY, dirnames),
            (5011, TYPE_INT32, 8 if digest_algo == "sha256" else 1),
        ])

    main_hdr = _build_header(records)

    hdr_sha1 = hashlib.sha1(main_hdr).hexdigest()
    hdr_sha256 = hashlib.sha256(main_hdr).hexdigest()
    hdr_payload_md5 = hashlib.md5(main_hdr + payload_gz).digest()
    sig_hdr = _build_header([
        (269, TYPE_STRING, hdr_sha1),
        (273, TYPE_STRING, hdr_sha256),
        (1000, TYPE_INT32, len(main_hdr) + len(payload_gz)),
        (1004, TYPE_BIN, hdr_payload_md5),
        (1007, TYPE_INT32, len(cpio_raw)),
    ])
    sig_pad = b"\x00" * ((-len(sig_hdr)) % 8)

    nv = f"{meta.name}-{meta.version}-{meta.release}".encode("utf-8")[:65].ljust(66, b"\x00")
    lead = struct.pack(">4sBBHH66sHH16x", RPM_LEAD_MAGIC, 3, 0, 0, 1, nv, 1, 5)
    assert len(lead) == 96

    rpm_bytes = lead + sig_hdr + sig_pad + main_hdr + payload_gz
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)) or ".", exist_ok=True)
        with open(output_path, "wb") as fh:
            fh.write(rpm_bytes)
    return rpm_bytes


def verify_rpm(rpm_bytes: bytes) -> Dict[str, object]:
    """Verify an RPM v3.0 package's Lead, Signature digests, Main Header, and CPIO payload."""
    if len(rpm_bytes) < 112 or rpm_bytes[:4] != RPM_LEAD_MAGIC:
        raise ValueError("Invalid RPM: missing 0xEDABEADB lead")
    sig_tags, pos = _parse_header(rpm_bytes, 96)
    pos += (pos - 96) % 8 and (8 - ((pos - 96) % 8)) or 0
    hdr_start = pos
    main_tags, payload_start = _parse_header(rpm_bytes, hdr_start)
    main_hdr_raw = rpm_bytes[hdr_start:payload_start]
    payload_gz = rpm_bytes[payload_start:]

    if 269 in sig_tags:
        got_sha1 = hashlib.sha1(main_hdr_raw).hexdigest()
        if got_sha1 != sig_tags[269]:
            raise ValueError(f"RPM header SHA-1 mismatch: expected {sig_tags[269]}, got {got_sha1}")
    if 273 in sig_tags:
        got_sha256 = hashlib.sha256(main_hdr_raw).hexdigest()
        if got_sha256 != sig_tags[273]:
            raise ValueError(f"RPM header SHA-256 mismatch: expected {sig_tags[273]}, got {got_sha256}")
    if 1004 in sig_tags:
        got_md5 = hashlib.md5(main_hdr_raw + payload_gz).digest()
        if got_md5 != sig_tags[1004]:
            raise ValueError("RPM header+payload MD5 mismatch")
    if 1000 in sig_tags and sig_tags[1000] != len(main_hdr_raw) + len(payload_gz):
        raise ValueError("RPM RPMSIGTAG_SIZE mismatch")

    cpio_raw = gzip.decompress(payload_gz)
    if 1007 in sig_tags and len(cpio_raw) != sig_tags[1007]:
        raise ValueError(f"RPM payload size mismatch: {len(cpio_raw)} != {sig_tags[1007]}")
    files = _unpack_newc_cpio(cpio_raw)

    # Verify header file index & per-file digests against unpacked CPIO entries
    basenames = main_tags.get(1117, [])
    dirnames = main_tags.get(1118, [])
    dirindexes = main_tags.get(1116, [])
    if isinstance(dirindexes, int):
        dirindexes = [dirindexes]
    filesizes = main_tags.get(1028, [])
    if isinstance(filesizes, int):
        filesizes = [filesizes]
    filemodes = main_tags.get(1030, [])
    if isinstance(filemodes, int):
        filemodes = [filemodes]
    filedigests = main_tags.get(1035, [])
    algo = main_tags.get(5011, 1)

    for idx, bname in enumerate(basenames):
        didx = dirindexes[idx]
        cpio_key = "." + dirnames[didx] + bname
        if cpio_key not in files:
            raise ValueError(f"RPM header references missing CPIO entry {cpio_key!r}")
        mode, payload = files[cpio_key]
        if filemodes and (mode & 0o170000) == 0o100000:
            if filesizes and len(payload) != filesizes[idx]:
                raise ValueError(f"RPM file size mismatch for {cpio_key!r}")
            if filedigests and filedigests[idx]:
                actual = hashlib.sha256(payload).hexdigest() if algo == 8 else hashlib.md5(payload).hexdigest()
                if actual != filedigests[idx]:
                    raise ValueError(f"RPM file digest mismatch for {cpio_key!r}")

    return {
        "name": main_tags.get(1000),
        "version": main_tags.get(1001),
        "release": main_tags.get(1002),
        "arch": main_tags.get(1022),
        "summary": main_tags.get(1004),
        "license": main_tags.get(1014),
        "url": main_tags.get(1020, ""),
        "requires": main_tags.get(1049, []),
        "entries": len(files),
        "files": {k: (m, len(b)) for k, (m, b) in files.items()},
    }
