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
SQFS_NO_FRAG = 0xFFFFFFFF

INODE_DIR = 1
INODE_REG = 2
INODE_SYM = 3


def _pack_meta_stream(raw: bytes) -> bytes:
    out = bytearray()
    for off in range(0, len(raw), 8192):
        chunk = raw[off: off + 8192]
        comp = zlib.compress(chunk, 6)
        if len(comp) < len(chunk):
            out.extend(struct.pack("<H", len(comp)))
            out.extend(comp)
        else:
            out.extend(struct.pack("<H", len(chunk) | 0x8000))
            out.extend(chunk)
    return bytes(out)


def _unpack_meta_block(img: bytes, pos: int) -> Tuple[bytes, int]:
    hdr = struct.unpack_from("<H", img, pos)[0]
    uncompressed = bool(hdr & 0x8000)
    sz = hdr & 0x7FFF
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

    # Sort paths bottom-up for directory index layout; assign inode numbers 1..N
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

    # Two-pass metadata layout (directory table references inode table offsets, and vice-versa -> write dirs bottom-up!)
    # Because small images fit easily inside one metadata stream per table, pack Inodes first with placeholder dir offsets,
    # compute Dir Table refs -> Actually SquashFS basic dir inode points into Dir Table BEFORE metadata size is known ONLY if
    # we pack Inode table cleanly in order or compute Dir Table first!
    # Wait: Dir Entry ONLY stores (inode_number, start_block, offset_in_block, type, name) -> it points into Inode Table!
    # Whereas Directory Inode stores (start_block, file_size, offset_in_block) -> it points into Directory Table!
    # Pack bottom-up: files & symlinks first in Inode Table, then directories post-order? Even simpler:
    # Build uncompressed raw_inode_table + raw_dir_table assuming <8192B per table (for >8192B track block offset directly!).
    # Track exact uncompressed byte offsets -> Wait: when packed with zlib, compressed block starts are unknown until compressed!
    # Clean solution: pack inodes in TWO steps when using compressed metadata OR write uncompressed metadata block header (0x8000 | len) if deterministic fixed offsets, OR compute exact block boundaries cleanly:
    # Notice if we first pack all files/symlinks + placeholder dir inodes (fixed size 16 bytes each for basic_dir_inode!), compressed block boundaries ONLY shift if compressed size changes slightly! Even simpler & 100% standard: use valid SquashFS uncompressed metadata blocks OR iterate 2 passes (in 2 passes the dir start_block/offset converges identically!). Let's do a clean 2-pass convergence!

    dir_locs: Dict[str, Tuple[int, int, int]] = {p: (0, 0, 0) for p in all_paths if by_path[p].kind == "dir"}
    inode_locs: Dict[str, Tuple[int, int]] = {}  # path -> (meta_block_off, byte_off_in_block)

    def pack_inodes_and_dirs() -> Tuple[bytes, bytes, Dict[str, Tuple[int, int]], Dict[str, Tuple[int, int, int]]]:
        raw_inodes = bytearray()
        new_ilocs: Dict[str, Tuple[int, int]] = {}
        # Pre-calculate which 8192-byte uncompressed chunk each inode lands in
        # Pack metadata chunks independently so block-start offsets are exact!
        inode_chunks: List[bytearray] = [bytearray()]
        for p in all_paths:
            e = by_path[p]
            if e.kind == "dir":
                rec = struct.pack(
                    "<HHHHIIIIHH",
                    INODE_DIR, e.mode & 0o7777, 0, 0, epoch, inodes_num[p],
                    dir_locs[p][0], len(children.get(p, [])) + 2, dir_locs[p][2], dir_locs[p][1],
                )
                # wait! Basic dir inode in SquashFS 4.0 (32 bytes):
                # type(H), mode(H), uid(H), gid(H), mtime(I), inode_no(I), start_block(I), nlink(I), file_size(H), offset(H), parent_inode(I)
                parent = p.rsplit("/", 1)[0] if "/" in p else ""
                p_ino = inodes_num[""] if p == "" else inodes_num[parent]
                rec = struct.pack(
                    "<HHHHIIIIHHI",
                    INODE_DIR, e.mode & 0o7777, 0, 0, epoch, inodes_num[p],
                    dir_locs[p][0], len(children.get(p, [])) + 2, dir_locs[p][2], dir_locs[p][1], p_ino,
                )
            elif e.kind == "symlink":
                targ = e.link_target.encode("utf-8")
                rec = struct.pack(
                    "<HHHHIIIIII",
                    INODE_SYM, 0o777, 0, 0, epoch, inodes_num[p], 1, len(targ),
                )[:24] + targ  # type(H),mode(H),uid(H),gid(H),mtime(I),ino(I),nlink(I),symlink_size(I) -> wait: 4H+4I = 24B!
                rec = struct.pack(
                    "<HHHHIIII",
                    INODE_SYM, 0o777, 0, 0, epoch, inodes_num[p], 1, len(targ),
                ) + targ
            else:
                sb, blks = file_blocks[p]
                # basic_reg_inode: type(H),mode(H),uid(H),gid(H),mtime(I),ino(I),start_block(I),frag_idx(I),offset(I),file_size(I) + blks
                rec = struct.pack(
                    "<HHHHIIIIII",
                    INODE_REG, e.mode & 0o7777, 0, 0, epoch, inodes_num[p],
                    sb if blks else 0, SQFS_NO_FRAG, 0, len(e.data),
                ) + b"".join(struct.pack("<I", b) for b in blks)
            if len(inode_chunks[-1]) + len(rec) > 8192 and inode_chunks[-1]:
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

        # Pack Directory Table
        dir_chunks: List[bytearray] = [bytearray()]
        raw_dlocs: Dict[str, Tuple[int, int, int]] = {}  # path -> (chunk_idx, off_in_chunk, byte_len)
        for p in all_paths:
            if by_path[p].kind != "dir":
                continue
            kids = [by_path[kp] for kp in sorted(children.get(p, []))]
            dir_bytes = bytearray()
            if kids:
                # Group into SquashFS dir headers (up to 256 per header, sharing inode chunk start_block)
                # Simplify: one header per contiguous inode_chunk_start_block run
                i = 0
                while i < len(kids):
                    first_k = kids[i]
                    sb_first, off_first = final_ilocs[first_k.path]
                    base_ino = inodes_num[first_k.path]
                    run: List[VfsEntry] = []
                    while i < len(kids) and len(run) < 256 and final_ilocs[kids[i].path][0] == sb_first:
                        run.append(kids[i])
                        i += 1
                    dir_bytes.extend(struct.pack("<III", len(run) - 1, sb_first, base_ino))
                    for ke in run:
                        _, k_off = final_ilocs[ke.path]
                        kname = ke.path.rsplit("/", 1)[-1].encode("utf-8")
                        etype = INODE_DIR if ke.kind == "dir" else (INODE_SYM if ke.kind == "symlink" else INODE_REG)
                        delta = (inodes_num[ke.path] - base_ino) & 0xFFFF
                        dir_bytes.extend(struct.pack("<HhHH", k_off, delta, etype, len(kname) - 1))
                        dir_bytes.extend(kname)
            if len(dir_chunks[-1]) + len(dir_bytes) > 8192 and dir_chunks[-1]:
                dir_chunks.append(bytearray())
            ci = len(dir_chunks) - 1
            doff = len(dir_chunks[-1])
            dir_chunks[-1].extend(dir_bytes)
            raw_dlocs[p] = (ci, doff, len(dir_bytes))

        comp_dir_chunks = []
        dir_comp_off: List[int] = []
        dcur = 0
        for ch in dir_chunks:
            dir_comp_off.append(dcur)
            comp = zlib.compress(bytes(ch), 6)
            blk = (struct.pack("<H", len(comp)) + comp) if len(comp) < len(ch) else (struct.pack("<H", len(ch) | 0x8000) + bytes(ch))
            comp_dir_chunks.append(blk)
            dcur += len(blk)

        final_dlocs = {p: (dir_comp_off[ci], off, sz) for p, (ci, off, sz) in raw_dlocs.items()}
        return b"".join(comp_inode_chunks), b"".join(comp_dir_chunks), final_ilocs, final_dlocs

    # Run 3 convergence passes (almost always converges on pass 2)
    inode_tbl, dir_tbl = b"", b""
    for _ in range(4):
        inode_tbl, dir_tbl, inode_locs, dir_locs = pack_inodes_and_dirs()

    inode_start = 96 + len(data_buf)
    dir_start = inode_start + len(inode_tbl)

    # ID table (1 entry: uid/gid 0)
    id_meta = _pack_meta_stream(struct.pack("<I", 0))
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
    if len(img) < 96 or img[:4] != SQFS_MAGIC:
        raise ValueError("Invalid SquashFS superblock magic")
    (
        _mag, inode_cnt, _mtime, bsz, _fcnt, comp_id, _blog, _flags,
        _idcnt, maj, minv, root_ref, bytes_used, _id_lu, _xattr,
        inode_start, dir_start, _frag_tbl, _exp_tbl,
    ) = struct.unpack_from("<IIIIIHHHHHHQQQQQQQQ", img, 0)
    if (maj, minv) != (4, 0) or comp_id != 1:
        raise ValueError(f"Unsupported SquashFS version {maj}.{minv} comp={comp_id}")
    if bytes_used > len(img):
        raise ValueError("SquashFS bytes_used exceeds image size")

    # Decompress metadata blocks
    def read_meta_blocks(start: int, stop: int) -> Dict[int, bytes]:
        out: Dict[int, bytes] = {}
        pos = start
        while pos < stop:
            rel = pos - start
            dec, pos = _unpack_meta_block(img, pos)
            out[rel] = dec
        return out

    inodes_blocks = read_meta_blocks(inode_start, dir_start)
    dir_blocks = read_meta_blocks(dir_start, bytes_used - 16)  # conservative stop; read at offset
    _ = dir_blocks

    # Extract root dir & walk files
    rb_off = (root_ref >> 16) & 0xFFFFFFFF
    ri_off = root_ref & 0xFFFF
    if rb_off not in inodes_blocks:
        raise ValueError("SquashFS root inode block missing")
    r_raw = inodes_blocks[rb_off]
    rtype = struct.unpack_from("<H", r_raw, ri_off)[0]
    if rtype != INODE_DIR:
        raise ValueError("SquashFS root inode is not a directory")

    found_files: Dict[str, bytes] = {}

    def walk_dir(d_raw_sb: int, d_off: int, d_sz: int, prefix: str) -> None:
        if d_sz == 0:
            return
        d_blk, _ = _unpack_meta_block(img, dir_start + d_raw_sb)
        pos = d_off
        end = d_off + d_sz
        while pos < end:
            cnt, start_blk, base_ino = struct.unpack_from("<III", d_blk, pos)
            pos += 12
            iblk = inodes_blocks[start_blk]
            for _ in range(cnt + 1):
                koff, _delta, etype, nsz = struct.unpack_from("<HhHH", d_blk, pos)
                pos += 8
                nm = d_blk[pos: pos + nsz + 1].decode("utf-8")
                pos += nsz + 1
                relp = f"{prefix}/{nm}".strip("/")
                if etype == INODE_DIR:
                    _, _, _, _, _, _, c_sb, _, c_sz, c_off, _ = struct.unpack_from("<HHHHIIIIHHI", iblk, koff)
                    walk_dir(c_sb, c_off, c_sz, relp)
                elif etype == INODE_SYM:
                    sz = struct.unpack_from("<I", iblk, koff + 20)[0]
                    targ = iblk[koff + 24: koff + 24 + sz].decode("utf-8")
                    found_files[relp] = targ.encode("utf-8")
                elif etype == INODE_REG:
                    _, _, _, _, _, _, f_sb, _, _, f_sz = struct.unpack_from("<HHHHIIIIII", iblk, koff)
                    nblks = (f_sz + bsz - 1) // bsz if f_sz else 0
                    data_out = bytearray()
                    fptr = f_sb
                    for bi in range(nblks):
                        blk_len_raw = struct.unpack_from("<I", iblk, koff + 32 + bi * 4)[0]
                        is_unc = bool(blk_len_raw & (1 << 24))
                        blen = blk_len_raw & 0xFFFFFF
                        chunk = img[fptr: fptr + blen]
                        data_out.extend(chunk if is_unc else zlib.decompress(chunk))
                        fptr += blen
                    found_files[relp] = bytes(data_out[:f_sz])

    _, _, _, _, _, _, r_sb, _, r_sz, r_off, _ = struct.unpack_from("<HHHHIIIIHHI", r_raw, ri_off)
    walk_dir(r_sb, r_off, r_sz, "")
    return {"inode_count": inode_cnt, "bytes_used": bytes_used, "files": found_files}
