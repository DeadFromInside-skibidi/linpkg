"""
linpkg.squashfs — Minimal Pure-Python SquashFS 4.0 Writer & Verifier
===================================================================
Writes little-endian SquashFS 4.0 (``hsqs``) images with zlib-compressed
data blocks and metadata tables (directories, regular files, symlinks, IDs)
plus a pure-Python reader/verifier for offline & cross-OS checks.
"""

from __future__ import annotations

import struct
import zlib
from typing import Dict, List, Tuple

from .vfs import VfsEntry, canonicalize_entries

SQFS_MAGIC = b"hsqs"
SQFS_BLOCK_SIZE = 131072
SQFS_BLOCK_LOG = 17
SQFS_META_SIZE = 8192
SQFS_NO_FRAG = 0xFFFFFFFF
SQFS_NO_XATTR = 0xFFFFFFFF

INODE_DIR = 1
INODE_REG = 2
INODE_SYM = 3
INODE_LDIR = 8


def _pack_meta_stream(raw: bytes) -> Tuple[bytes, List[int]]:
    """Compress *raw* into 8 KiB SquashFS metadata blocks, returning (bytes, block_offsets)."""
    out = bytearray()
    offsets: List[int] = []
    if not raw:
        offsets.append(0)
        out.extend(struct.pack("<H", 0x8000))
        return bytes(out), offsets
    for off in range(0, len(raw), SQFS_META_SIZE):
        offsets.append(len(out))
        chunk = raw[off: off + SQFS_META_SIZE]
        comp = zlib.compress(chunk, 6)
        if len(comp) < len(chunk):
            out.extend(struct.pack("<H", len(comp)))
            out.extend(comp)
        else:
            out.extend(struct.pack("<H", len(chunk) | 0x8000))
            out.extend(chunk)
    return bytes(out), offsets


def _unpack_meta_block(img: bytes, pos: int) -> Tuple[bytes, int]:
    if pos + 2 > len(img):
        raise ValueError("Truncated SquashFS metadata block header")
    hdr = struct.unpack_from("<H", img, pos)[0]
    uncompressed = bool(hdr & 0x8000)
    sz = hdr & 0x7FFF
    if pos + 2 + sz > len(img):
        raise ValueError("Truncated SquashFS metadata block payload")
    raw = img[pos + 2: pos + 2 + sz]
    return (raw if uncompressed else zlib.decompress(raw)), pos + 2 + sz


def build_squashfs(entries: List[VfsEntry], epoch: int = 1700000000) -> bytes:
    """Create a valid SquashFS 4.0 filesystem image from *entries*."""
    norm = canonicalize_entries(entries, mtime=epoch)

    # Build directory tree
    children: Dict[str, List[str]] = {"": []}
    by_path: Dict[str, VfsEntry] = {"": VfsEntry("", "dir", mode=0o755, mtime=epoch)}
    for e in norm:
        by_path[e.path] = e
        children.setdefault(e.path, [])
        parent = e.path.rsplit("/", 1)[0] if "/" in e.path else ""
        children.setdefault(parent, []).append(e.path)

    all_paths = [""] + [e.path for e in norm]
    inodes_num = {p: idx + 1 for idx, p in enumerate(all_paths)}

    # Block 0 starts at offset 96 (superblock size)
    data_buf = bytearray()
    file_blocks: Dict[str, Tuple[int, List[int]]] = {}  # path -> (start_block_off, [block_sizes])
    for p in all_paths:
        e = by_path[p]
        if e.kind != "file":
            continue
        start_off = 96 + len(data_buf)
        blks: List[int] = []
        for off in range(0, len(e.data), SQFS_BLOCK_SIZE):
            chunk = e.data[off: off + SQFS_BLOCK_SIZE]
            comp = zlib.compress(chunk, 6)
            if len(comp) < len(chunk):
                data_buf.extend(comp)
                blks.append(len(comp))
            else:
                data_buf.extend(chunk)
                blks.append(len(chunk) | (1 << 24))
        file_blocks[p] = (start_off, blks)

    # dir_locs maps dir_path -> (start_block_off, offset_in_block, raw_dir_bytes_len)
    dir_locs: Dict[str, Tuple[int, int, int]] = {p: (0, 0, 0) for p in all_paths if by_path[p].kind == "dir"}
    inode_locs: Dict[str, Tuple[int, int]] = {}

    def pack_inodes_and_dirs() -> Tuple[bytes, bytes, Dict[str, Tuple[int, int]], Dict[str, Tuple[int, int, int]]]:
        new_ilocs: Dict[str, Tuple[int, int]] = {}
        inode_chunks: List[bytearray] = [bytearray()]
        for p in all_paths:
            e = by_path[p]
            if e.kind == "dir":
                parent = p.rsplit("/", 1)[0] if "/" in p else ""
                p_ino = inodes_num[""] if p == "" else inodes_num[parent]
                subdir_cnt = sum(1 for kp in children.get(p, []) if by_path[kp].kind == "dir")
                nlink = 2 + subdir_cnt
                d_sb, d_off, d_raw_sz = dir_locs[p]
                # SquashFS 4.0 spec: dir inode file_size = dir_bytes + 3 (for '.' and '..')
                sqfs_dir_sz = d_raw_sz + 3
                if sqfs_dir_sz <= 0xFFFF:
                    rec = struct.pack(
                        "<HHHHIIIIHHI",
                        INODE_DIR, e.mode & 0o7777, 0, 0, epoch, inodes_num[p],
                        d_sb, nlink, sqfs_dir_sz, d_off, p_ino,
                    )
                else:
                    rec = struct.pack(
                        "<HHHHIIIIIIIHHI",
                        INODE_LDIR, e.mode & 0o7777, 0, 0, epoch, inodes_num[p],
                        nlink, sqfs_dir_sz, d_sb, p_ino, 0, d_off, SQFS_NO_XATTR,
                    )
            elif e.kind == "symlink":
                targ = e.link_target.encode("utf-8")
                rec = struct.pack(
                    "<HHHHIIII",
                    INODE_SYM, 0o777, 0, 0, epoch, inodes_num[p], 1, len(targ),
                ) + targ
            else:
                sb, blks = file_blocks[p]
                rec = struct.pack(
                    "<HHHHIIIIII",
                    INODE_REG, e.mode & 0o7777, 0, 0, epoch, inodes_num[p],
                    sb if blks else 0, SQFS_NO_FRAG, 0, len(e.data),
                ) + b"".join(struct.pack("<I", b) for b in blks)

            if len(inode_chunks[-1]) + len(rec) > SQFS_META_SIZE and inode_chunks[-1]:
                inode_chunks.append(bytearray())
            chunk_idx = len(inode_chunks) - 1
            in_off = len(inode_chunks[-1])
            inode_chunks[-1].extend(rec)
            new_ilocs[p] = (chunk_idx, in_off)

        comp_inode_chunks = []
        chunk_comp_off: List[int] = []
        cur = 0
        for ch in inode_chunks:
            chunk_comp_off.append(cur)
            comp = zlib.compress(bytes(ch), 6)
            blk = (struct.pack("<H", len(comp)) + comp) if len(comp) < len(ch) else (struct.pack("<H", len(ch) | 0x8000) + bytes(ch))
            comp_inode_chunks.append(blk)
            cur += len(blk)

        final_ilocs = {p: (chunk_comp_off[ci], off) for p, (ci, off) in new_ilocs.items()}

        # Stream directory entries continuously across 8 KiB metadata blocks
        dir_stream = bytearray()
        raw_dlocs: Dict[str, Tuple[int, int]] = {}  # path -> (stream_offset, raw_len)
        for p in all_paths:
            if by_path[p].kind != "dir":
                continue
            kids = [by_path[kp] for kp in sorted(children.get(p, []))]
            dir_bytes = bytearray()
            if kids:
                i = 0
                while i < len(kids):
                    first_k = kids[i]
                    sb_first, _ = final_ilocs[first_k.path]
                    base_ino = inodes_num[first_k.path]
                    run: List[VfsEntry] = []
                    while (
                        i < len(kids)
                        and len(run) < 256
                        and final_ilocs[kids[i].path][0] == sb_first
                        and -32768 <= (inodes_num[kids[i].path] - base_ino) <= 32767
                    ):
                        run.append(kids[i])
                        i += 1
                    dir_bytes.extend(struct.pack("<III", len(run) - 1, sb_first, base_ino))
                    for ke in run:
                        _, k_off = final_ilocs[ke.path]
                        kname = ke.path.rsplit("/", 1)[-1].encode("utf-8")
                        etype = INODE_DIR if ke.kind == "dir" else (INODE_SYM if ke.kind == "symlink" else INODE_REG)
                        delta = inodes_num[ke.path] - base_ino
                        dir_bytes.extend(struct.pack("<HhHH", k_off, delta, etype, len(kname) - 1))
                        dir_bytes.extend(kname)
            raw_dlocs[p] = (len(dir_stream), len(dir_bytes))
            dir_stream.extend(dir_bytes)

        dir_tbl_bytes, dir_comp_off = _pack_meta_stream(bytes(dir_stream))
        final_dlocs: Dict[str, Tuple[int, int, int]] = {}
        for p, (stream_off, sz) in raw_dlocs.items():
            ci = stream_off // SQFS_META_SIZE
            in_blk_off = stream_off % SQFS_META_SIZE
            final_dlocs[p] = (dir_comp_off[ci], in_blk_off, sz)

        return b"".join(comp_inode_chunks), dir_tbl_bytes, final_ilocs, final_dlocs

    inode_tbl, dir_tbl = b"", b""
    for _ in range(5):
        prev_dlocs = dir_locs
        inode_tbl, dir_tbl, inode_locs, dir_locs = pack_inodes_and_dirs()
        if dir_locs == prev_dlocs:
            break

    inode_start = 96 + len(data_buf)
    dir_start = inode_start + len(inode_tbl)

    # ID table (1 entry: uid/gid 0)
    id_meta, _ = _pack_meta_stream(struct.pack("<I", 0))
    id_meta_start = dir_start + len(dir_tbl)
    id_lookup_start = id_meta_start + len(id_meta)
    id_lookup = struct.pack("<Q", id_meta_start)

    body = bytes(data_buf) + inode_tbl + dir_tbl + id_meta + id_lookup
    bytes_used = 96 + len(body)
    pad = b"\x00" * ((-bytes_used) % 4096)

    root_ref = (inode_locs[""][0] << 16) | inode_locs[""][1]
    sb = struct.pack(
        "<IIIIIHHHHHHQQQQQQQQ",
        int.from_bytes(SQFS_MAGIC, "little"),
        len(all_paths),
        epoch,
        SQFS_BLOCK_SIZE,
        0,              # fragment_entry_count
        1,              # zlib compression
        SQFS_BLOCK_LOG,
        0x00C0,         # no_fragments | no_xattrs
        1,              # id_count
        4,              # s_major
        0,              # s_minor
        root_ref,
        bytes_used,
        id_lookup_start,
        0xFFFFFFFFFFFFFFFF,  # xattr_id_table_start
        inode_start,
        dir_start,
        0xFFFFFFFFFFFFFFFF,  # fragment_table_start
        0xFFFFFFFFFFFFFFFF,  # export_table_start
    )
    assert len(sb) == 96
    return sb + body + pad


def verify_squashfs(img: bytes) -> Dict[str, object]:
    """Parse and verify a SquashFS 4.0 image, returning metadata and file payloads."""
    if len(img) < 96 or img[:4] != SQFS_MAGIC:
        raise ValueError("Invalid SquashFS superblock magic")
    (
        _mag, inode_cnt, _mtime, bsz, _fcnt, comp_id, _blog, _flags,
        _idcnt, maj, minv, root_ref, bytes_used, id_lu, _xattr,
        inode_start, dir_start, _frag_tbl, _exp_tbl,
    ) = struct.unpack_from("<IIIIIHHHHHHQQQQQQQQ", img, 0)
    if (maj, minv) != (4, 0) or comp_id != 1:
        raise ValueError(f"Unsupported SquashFS version {maj}.{minv} comp={comp_id}")
    if bytes_used > len(img):
        raise ValueError("SquashFS bytes_used exceeds image size")
    if id_lu + 8 > bytes_used:
        raise ValueError("Invalid SquashFS id_lookup_start")
    id_meta_start = struct.unpack_from("<Q", img, id_lu)[0]
    if not (inode_start < dir_start <= id_meta_start < bytes_used):
        raise ValueError("Invalid SquashFS table layout offsets")

    def read_meta_blocks(start: int, stop: int) -> Dict[int, bytes]:
        out: Dict[int, bytes] = {}
        pos = start
        while pos < stop:
            rel = pos - start
            dec, pos = _unpack_meta_block(img, pos)
            out[rel] = dec
        return out

    inodes_blocks = read_meta_blocks(inode_start, dir_start)
    # Validate all dir metadata blocks up to id_meta_start
    _ = read_meta_blocks(dir_start, id_meta_start)

    rb_off = (root_ref >> 16) & 0xFFFFFFFF
    ri_off = root_ref & 0xFFFF
    if rb_off not in inodes_blocks:
        raise ValueError("SquashFS root inode block missing")
    r_raw = inodes_blocks[rb_off]
    rtype = struct.unpack_from("<H", r_raw, ri_off)[0]
    if rtype not in (INODE_DIR, INODE_LDIR):
        raise ValueError("SquashFS root inode is not a directory")

    found_files: Dict[str, bytes] = {}
    found_modes: Dict[str, int] = {}
    found_symlinks: Dict[str, str] = {}

    def read_dir_stream(d_raw_sb: int, d_off: int, raw_len: int) -> bytes:
        if raw_len <= 0:
            return b""
        out = bytearray()
        pos = dir_start + d_raw_sb
        first = True
        while len(out) < raw_len:
            blk, pos = _unpack_meta_block(img, pos)
            chunk = blk[d_off:] if first else blk
            first = False
            out.extend(chunk)
        return bytes(out[:raw_len])

    def unpack_dir_inode(buf: bytes, off: int) -> Tuple[int, int, int, int]:
        itype, mode = struct.unpack_from("<HH", buf, off)
        if itype == INODE_DIR:
            _, _, _, _, _, _, c_sb, _, c_sz, c_off, _ = struct.unpack_from("<HHHHIIIIHHI", buf, off)
        elif itype == INODE_LDIR:
            _, _, _, _, _, _, _, c_sz, c_sb, _, _, c_off, _ = struct.unpack_from("<HHHHIIIIIIIHHI", buf, off)
        else:
            raise ValueError(f"Expected directory inode, got type {itype}")
        if c_sz < 3:
            raise ValueError(f"Invalid SquashFS directory inode file_size {c_sz} (< 3)")
        return mode, c_sb, c_off, c_sz - 3

    def walk_dir(d_raw_sb: int, d_off: int, raw_len: int, prefix: str) -> None:
        if raw_len == 0:
            return
        d_stream = read_dir_stream(d_raw_sb, d_off, raw_len)
        pos = 0
        end = len(d_stream)
        while pos < end:
            cnt, start_blk, _base_ino = struct.unpack_from("<III", d_stream, pos)
            pos += 12
            if start_blk not in inodes_blocks:
                raise ValueError(f"Directory entry references missing inode block {start_blk}")
            iblk = inodes_blocks[start_blk]
            for _ in range(cnt + 1):
                koff, _delta, etype, nsz = struct.unpack_from("<HhHH", d_stream, pos)
                pos += 8
                nm = d_stream[pos: pos + nsz + 1].decode("utf-8")
                pos += nsz + 1
                relp = f"{prefix}/{nm}".strip("/")
                if etype in (INODE_DIR, INODE_LDIR):
                    d_mode, c_sb, c_off, c_len = unpack_dir_inode(iblk, koff)
                    found_modes[relp] = d_mode
                    walk_dir(c_sb, c_off, c_len, relp)
                elif etype == INODE_SYM:
                    s_mode = struct.unpack_from("<H", iblk, koff + 2)[0]
                    sz = struct.unpack_from("<I", iblk, koff + 20)[0]
                    targ = iblk[koff + 24: koff + 24 + sz].decode("utf-8")
                    found_files[relp] = targ.encode("utf-8")
                    found_symlinks[relp] = targ
                    found_modes[relp] = s_mode
                elif etype == INODE_REG:
                    _, f_mode, _, _, _, _, f_sb, _, _, f_sz = struct.unpack_from("<HHHHIIIIII", iblk, koff)
                    nblks = (f_sz + bsz - 1) // bsz if f_sz else 0
                    data_out = bytearray()
                    fptr = f_sb
                    for bi in range(nblks):
                        blk_len_raw = struct.unpack_from("<I", iblk, koff + 32 + bi * 4)[0]
                        is_unc = bool(blk_len_raw & (1 << 24))
                        blen = blk_len_raw & 0xFFFFFF
                        chunk = img[fptr: fptr + blen]
                        if len(chunk) != blen:
                            raise ValueError(f"Truncated SquashFS file block for {relp!r}")
                        data_out.extend(chunk if is_unc else zlib.decompress(chunk))
                        fptr += blen
                    found_files[relp] = bytes(data_out[:f_sz])
                    found_modes[relp] = f_mode

    _, r_sb, r_off, r_len = unpack_dir_inode(r_raw, ri_off)
    walk_dir(r_sb, r_off, r_len, "")
    return {
        "inode_count": inode_cnt,
        "bytes_used": bytes_used,
        "files": found_files,
        "modes": found_modes,
        "symlinks": found_symlinks,
    }
