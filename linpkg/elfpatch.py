"""
linpkg.elfpatch — Pure-Python ELF Inspector & PT_INTERP / RPATH Patcher
========================================================================
Inspects ELF32 / ELF64 ``PT_INTERP``, ``DT_NEEDED``, ``DT_SONAME``, ``DT_RPATH``,
and ``DT_RUNPATH`` entries and rewrites interpreter, runpath, or needed library
strings in place within existing string slots (preserving section layout).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_RUNPATH = 29

SHT_STRTAB = 3

ELF_TYPES = {
    1: "REL",
    2: "EXEC",
    3: "DYN",
    4: "CORE",
}

MACHINE_TO_ARCH = {
    0x03: ("i386", "i386"),
    0x3E: ("amd64", "x86_64"),
    0xB7: ("arm64", "aarch64"),
    0x28: ("armhf", "armv7hl"),
    0xF3: ("riscv64", "riscv64"),
    0x15: ("ppc64el", "ppc64le"),
    0x16: ("s390x", "s390x"),
}


class ElfPatchError(ValueError):
    pass


@dataclass
class ElfInfo:
    is_64bit: bool
    endian: str
    machine: int
    arch_deb: str
    arch_rpm: str
    elf_type: str = "UNKNOWN"
    interp: Optional[str] = None
    interp_slot_bytes: int = 0
    soname: Optional[str] = None
    needed: List[str] = field(default_factory=list)
    rpath: Optional[str] = None
    rpath_slot_bytes: int = 0
    runpath: Optional[str] = None
    runpath_slot_bytes: int = 0


def _vaddr_to_offset(phdrs: List[Tuple[int, int, int, int]], vaddr: int) -> Optional[int]:
    for p_type, p_offset, p_vaddr, p_filesz in phdrs:
        if p_type == PT_LOAD and p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def _read_cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end == -1:
        end = len(buf)
    return buf[off:end].decode("utf-8", errors="replace")


def _cstr_slot_len(buf: bytes, off: int) -> int:
    if off < 0 or off >= len(buf):
        return 0
    end = buf.find(b"\x00", off)
    if end == -1:
        return 0
    return (end - off) + 1


def _parse_layout(data: bytes):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ElfPatchError("Not a valid ELF binary")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ElfPatchError("Unsupported ELF class or endianness")
    is_64 = ei_class == 2
    end = "<" if ei_data == 1 else ">"

    if is_64:
        e_type, machine, _ver, _entry, e_phoff, e_shoff, _flags, _ehsz, e_phentsz, e_phnum, e_shentsz, e_shnum, e_shstrndx = struct.unpack_from(
            f"{end}HHIQQQIHHHHHH", data, 16
        )
        min_phsz, min_shsz = 56, 64
    else:
        e_type, machine, _ver, _entry, e_phoff, e_shoff, _flags, _ehsz, e_phentsz, e_phnum, e_shentsz, e_shnum, e_shstrndx = struct.unpack_from(
            f"{end}HHIIIIIHHHHHH", data, 16
        )
        min_phsz, min_shsz = 32, 40

    if e_phnum > 0 and (e_phentsz < min_phsz or e_phoff + e_phnum * e_phentsz > len(data)):
        raise ElfPatchError("Corrupt or truncated ELF program header table")

    phdrs: List[Tuple[int, int, int, int]] = []  # (type, offset, vaddr, filesz)
    interp_span: Optional[Tuple[int, int]] = None
    dyn_span: Optional[Tuple[int, int]] = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsz
        if is_64:
            p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(f"{end}IIQQQQQQ", data, off)
        else:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_flags, _p_align = struct.unpack_from(f"{end}IIIIIIII", data, off)
        phdrs.append((p_type, p_offset, p_vaddr, p_filesz))
        if p_type == PT_INTERP:
            if p_offset + p_filesz > len(data):
                raise ElfPatchError("Truncated PT_INTERP segment")
            interp_span = (p_offset, p_filesz)
        elif p_type == PT_DYNAMIC:
            if p_offset + p_filesz > len(data):
                raise ElfPatchError("Truncated PT_DYNAMIC segment")
            dyn_span = (p_offset, p_filesz)

    strtab_off: Optional[int] = None
    if dyn_span is not None:
        doff, dsz = dyn_span
        step = 16 if is_64 else 8
        fmt = f"{end}QQ" if is_64 else f"{end}II"
        for pos in range(doff, doff + dsz, step):
            if pos + step > len(data):
                break
            d_tag, d_val = struct.unpack_from(fmt, data, pos)
            if d_tag == DT_NULL:
                break
            if d_tag == DT_STRTAB:
                strtab_off = _vaddr_to_offset(phdrs, d_val)
                if strtab_off is None and d_val < len(data):
                    strtab_off = d_val

    if strtab_off is None and e_shnum and e_shentsz >= min_shsz:
        if e_shoff + e_shnum * e_shentsz > len(data):
            raise ElfPatchError("Corrupt or truncated ELF section header table")
        sh_name_tbl_off = e_shoff + e_shstrndx * e_shentsz
        if e_shstrndx < e_shnum and sh_name_tbl_off + e_shentsz <= len(data):
            shstr_file = struct.unpack_from(f"{end}Q" if is_64 else f"{end}I", data, sh_name_tbl_off + (24 if is_64 else 16))[0]
            for i in range(e_shnum):
                so = e_shoff + i * e_shentsz
                nm_idx = struct.unpack_from(f"{end}I", data, so)[0]
                sh_type = struct.unpack_from(f"{end}I", data, so + 4)[0]
                if sh_type == SHT_STRTAB and _read_cstr(data, shstr_file + nm_idx) == ".dynstr":
                    strtab_off = struct.unpack_from(f"{end}Q" if is_64 else f"{end}I", data, so + (24 if is_64 else 16))[0]
                    break

    return is_64, end, e_type, machine, interp_span, dyn_span, strtab_off


def inspect_elf(data: bytes) -> ElfInfo:
    is_64, end, e_type, machine, interp_span, dyn_span, strtab_off = _parse_layout(data)
    adeb, arpm = MACHINE_TO_ARCH.get(machine, ("all", "noarch"))
    interp = _read_cstr(data, interp_span[0]) if interp_span else None
    interp_slot = interp_span[1] if interp_span else 0
    needed: List[str] = []
    soname: Optional[str] = None
    rpath: Optional[str] = None
    rpath_slot = 0
    runpath: Optional[str] = None
    runpath_slot = 0

    if dyn_span and strtab_off is not None:
        doff, dsz = dyn_span
        step = 16 if is_64 else 8
        fmt = f"{end}QQ" if is_64 else f"{end}II"
        for pos in range(doff, doff + dsz, step):
            if pos + step > len(data):
                break
            d_tag, d_val = struct.unpack_from(fmt, data, pos)
            if d_tag == DT_NULL:
                break
            if d_tag == DT_NEEDED:
                needed.append(_read_cstr(data, strtab_off + d_val))
            elif d_tag == DT_SONAME:
                soname = _read_cstr(data, strtab_off + d_val)
            elif d_tag == DT_RPATH:
                rpath = _read_cstr(data, strtab_off + d_val)
                rpath_slot = _cstr_slot_len(data, strtab_off + d_val)
            elif d_tag == DT_RUNPATH:
                runpath = _read_cstr(data, strtab_off + d_val)
                runpath_slot = _cstr_slot_len(data, strtab_off + d_val)

    return ElfInfo(
        is_64bit=is_64,
        endian=end,
        machine=machine,
        arch_deb=adeb,
        arch_rpm=arpm,
        elf_type=ELF_TYPES.get(e_type, f"0x{e_type:x}"),
        interp=interp,
        interp_slot_bytes=interp_slot,
        soname=soname,
        needed=needed,
        rpath=rpath,
        rpath_slot_bytes=rpath_slot,
        runpath=runpath,
        runpath_slot_bytes=runpath_slot,
    )


def patch_elf_bytes(
    data: bytes,
    *,
    new_interp: Optional[str] = None,
    new_rpath: Optional[str] = None,
    convert_rpath_to_runpath: bool = False,
    clear_rpath: bool = False,
    replace_needed: Optional[Dict[str, str]] = None,
) -> bytes:
    """Rewrite ``PT_INTERP``, ``DT_RPATH``/``DT_RUNPATH``, or ``DT_NEEDED`` within existing slots."""
    is_64, end, _e_type, _machine, interp_span, dyn_span, strtab_off = _parse_layout(data)
    buf = bytearray(data)

    if new_interp is not None:
        if interp_span is None:
            raise ElfPatchError("ELF has no PT_INTERP program header")
        ioff, isz = interp_span
        enc = new_interp.encode("utf-8") + b"\x00"
        if len(enc) > isz:
            raise ElfPatchError(f"New PT_INTERP ({len(enc)} B) exceeds existing slot ({isz} B)")
        buf[ioff: ioff + isz] = enc + b"\x00" * (isz - len(enc))

    need_dyn = (new_rpath is not None) or convert_rpath_to_runpath or clear_rpath or bool(replace_needed)
    if need_dyn:
        if dyn_span is None or strtab_off is None:
            raise ElfPatchError("ELF has no PT_DYNAMIC / .dynstr section")
        doff, dsz = dyn_span
        step = 16 if is_64 else 8
        fmt = f"{end}QQ" if is_64 else f"{end}II"

        # Collect all dynamic string references to avoid corrupting suffix-merged .dynstr entries
        str_offsets: List[Tuple[int, int, int]] = []  # (dyn_pos, d_tag, d_val)
        for pos in range(doff, doff + dsz, step):
            if pos + step > len(buf):
                break
            d_tag, d_val = struct.unpack_from(fmt, buf, pos)
            if d_tag == DT_NULL:
                break
            if d_tag in (DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH):
                str_offsets.append((pos, d_tag, d_val))

        if new_rpath is not None or convert_rpath_to_runpath or clear_rpath:
            patched_rpath = False
            enc_rpath = ("" if clear_rpath else (new_rpath or "")).encode("utf-8") + b"\x00"
            for pos, d_tag, d_val in str_offsets:
                if d_tag not in (DT_RPATH, DT_RUNPATH):
                    continue
                if new_rpath is not None or clear_rpath:
                    soff = strtab_off + d_val
                    nul = buf.find(b"\x00", soff)
                    if nul == -1:
                        raise ElfPatchError("Unterminated RPATH/RUNPATH string in .dynstr")
                    slot_len = (nul - soff) + 1
                    if len(enc_rpath) > slot_len:
                        raise ElfPatchError(f"New RPATH ({len(enc_rpath)} B) exceeds existing .dynstr slot ({slot_len} B)")
                    buf[soff: soff + slot_len] = enc_rpath + b"\x00" * (slot_len - len(enc_rpath))
                if convert_rpath_to_runpath and d_tag == DT_RPATH:
                    struct.pack_into(fmt, buf, pos, DT_RUNPATH, d_val)
                patched_rpath = True
            if not patched_rpath:
                raise ElfPatchError("ELF contains no existing DT_RPATH or DT_RUNPATH entry to patch in place")

        if replace_needed:
            unmatched = set(replace_needed.keys())
            for _pos, d_tag, d_val in str_offsets:
                if d_tag != DT_NEEDED:
                    continue
                soff = strtab_off + d_val
                cur_name = _read_cstr(bytes(buf), soff)
                if cur_name not in replace_needed:
                    continue
                unmatched.discard(cur_name)
                target_name = replace_needed[cur_name]
                nul = buf.find(b"\x00", soff)
                if nul == -1:
                    raise ElfPatchError(f"Unterminated DT_NEEDED string {cur_name!r} in .dynstr")
                slot_len = (nul - soff) + 1
                # Ensure no other string entry shares a suffix inside [d_val + 1, d_val + slot_len)
                for other_pos, _otag, oval in str_offsets:
                    if other_pos != _pos and d_val < oval < d_val + slot_len:
                        raise ElfPatchError(
                            f"Cannot safely overwrite DT_NEEDED {cur_name!r}: .dynstr slot shares suffix with another entry"
                        )
                enc_need = target_name.encode("utf-8") + b"\x00"
                if len(enc_need) > slot_len:
                    raise ElfPatchError(
                        f"Replacement DT_NEEDED {target_name!r} ({len(enc_need)} B) exceeds slot ({slot_len} B) for {cur_name!r}"
                    )
                buf[soff: soff + slot_len] = enc_need + b"\x00" * (slot_len - len(enc_need))
            if unmatched:
                raise ElfPatchError(f"DT_NEEDED entries not found in ELF: {', '.join(sorted(unmatched))}")

    return bytes(buf)
