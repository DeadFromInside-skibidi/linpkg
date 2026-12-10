"""Offline tests for linpkg (.deb, .rpm, SquashFS AppImage, ELF patcher)."""

from __future__ import annotations

import os
import shutil
import struct
import tempfile
import unittest

from linpkg.appimage import build_appimage, verify_appimage
from linpkg.deb import DebMeta, build_deb, verify_deb
from linpkg.elfpatch import ElfPatchError, inspect_elf, patch_elf_bytes
from linpkg.rpm import RpmMeta, build_rpm, verify_rpm
from linpkg.vfs import VfsEntry, collect_tree


def _synthetic_elf64(interp: str = "/lib64/ld-linux-x86-64.so.2", runpath: str = "/usr/local/lib/placeholder") -> bytes:
    # Build minimal ELF64 with PT_LOAD, PT_INTERP, PT_DYNAMIC and .dynstr
    hdr_sz = 64
    ph_cnt = 3
    ph_sz = ph_cnt * 56
    interp_off = hdr_sz + ph_sz
    interp_b = interp.encode() + b"\x00"
    dynstr_off = interp_off + len(interp_b)
    s_need = b"libc.so.6\x00"
    s_rpath = runpath.encode() + b"\x00"
    dynstr = b"\x00" + s_need + s_rpath
    dyn_off = (dynstr_off + len(dynstr) + 7) & ~7
    dyn = b"".join([
        struct.pack("<QQ", 5, 0x400000 + dynstr_off),        # DT_STRTAB
        struct.pack("<QQ", 1, 1),                             # DT_NEEDED ("libc.so.6")
        struct.pack("<QQ", 29, 1 + len(s_need)),              # DT_RUNPATH
        struct.pack("<QQ", 0, 0),                             # DT_NULL
    ])
    total = dyn_off + len(dyn)
    buf = bytearray(total)
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 2, 0x3E, 1, 0x400000, hdr_sz, 0, 0, 64, 56, ph_cnt, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", buf, hdr_sz + 0 * 56, 1, 5, 0, 0x400000, 0x400000, total, total, 4096)
    struct.pack_into("<IIQQQQQQ", buf, hdr_sz + 1 * 56, 3, 4, interp_off, 0x400000 + interp_off, 0x400000 + interp_off, len(interp_b), len(interp_b), 1)
    struct.pack_into("<IIQQQQQQ", buf, hdr_sz + 2 * 56, 2, 6, dyn_off, 0x400000 + dyn_off, 0x400000 + dyn_off, len(dyn), len(dyn), 8)
    buf[interp_off: interp_off + len(interp_b)] = interp_b
    buf[dynstr_off: dynstr_off + len(dynstr)] = dynstr
    buf[dyn_off: dyn_off + len(dyn)] = dyn
    return bytes(buf)


class TestLinPkg(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="linpkg_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_elf_inspect_and_patch(self):
        elf = _synthetic_elf64()
        info = inspect_elf(elf)
        self.assertEqual(info.arch_deb, "amd64")
        self.assertEqual(info.needed, ["libc.so.6"])
        self.assertEqual(info.runpath, "/usr/local/lib/placeholder")

        patched = patch_elf_bytes(elf, new_interp="/lib/ld-musl.so.1", new_rpath="$ORIGIN/../lib")
        pinfo = inspect_elf(patched)
        self.assertEqual(pinfo.interp, "/lib/ld-musl.so.1")
        self.assertEqual(pinfo.runpath, "$ORIGIN/../lib")

        with self.assertRaises(ElfPatchError):
            patch_elf_bytes(elf, new_rpath="/way/too/long/replacement/path/to/fit/in/placeholder")

    def test_deb_rpm_appimage_roundtrips(self):
        stage = os.path.join(self.tmp, "stage")
        os.makedirs(stage)
        script_path = os.path.join(stage, "run.sh")
        with open(script_path, "wb") as fh:
            fh.write(b"#!/bin/sh\r\necho hello\r\n")
        elf_path = os.path.join(stage, "mybin")
        with open(elf_path, "wb") as fh:
            fh.write(_synthetic_elf64())

        entries = collect_tree(stage, "usr/local/bin")
        # Ensure Windows CRLF fixed and executable bit applied
        script_e = next(e for e in entries if e.path == "usr/local/bin/run.sh")
        self.assertEqual(script_e.data, b"#!/bin/sh\necho hello\n")
        self.assertEqual(script_e.mode & 0o777, 0o755)

        deb_bytes = build_deb(entries, DebMeta(package="mytool", version="1.2.3", architecture="amd64"))
        dinfo = verify_deb(deb_bytes)
        self.assertEqual(dinfo["control"]["Package"], "mytool")
        self.assertIn("usr/local/bin/mybin", dinfo["files"])

        rpm_bytes = build_rpm(entries, RpmMeta(name="mytool", version="1.2.3", arch="x86_64"))
        rinfo = verify_rpm(rpm_bytes)
        self.assertEqual(rinfo["name"], "mytool")
        self.assertIn("./usr/local/bin/mybin", rinfo["files"])

        # Corrupt RPM SHA1 and ensure verify fails
        bad_rpm = bytearray(rpm_bytes)
        bad_rpm[-10] ^= 0xFF
        with self.assertRaises(ValueError):
            verify_rpm(bytes(bad_rpm))

        app_bytes = build_appimage(entries, "MyTool", "usr/local/bin/run.sh")
        ainfo = verify_appimage(app_bytes)
        self.assertEqual(ainfo["files"]["usr/local/bin/run.sh"], b"#!/bin/sh\necho hello\n")


if __name__ == "__main__":
    unittest.main()
