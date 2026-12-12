"""Offline tests for linpkg (.deb, .rpm, SquashFS AppImage, ELF patcher, CLI, GUI)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import struct
import tempfile
import unittest

from linpkg.__main__ import main as cli_main
from linpkg.appimage import build_appimage, verify_appimage
from linpkg.deb import DebMeta, build_deb, verify_deb
from linpkg.elfpatch import ElfPatchError, inspect_elf, patch_elf_bytes
from linpkg.inspector import inspect_target
from linpkg.rpm import RpmMeta, build_rpm, verify_rpm
from linpkg.squashfs import build_squashfs, verify_squashfs
from linpkg.vfs import VfsEntry, collect_tree


def _synthetic_elf64(
    interp: str = "/lib64/ld-linux-x86-64.so.2",
    runpath: str = "/usr/local/lib/placeholder",
    *,
    use_rpath: bool = False,
    entry: int = 0x400000,
) -> bytes:
    """Build minimal ELF64 with PT_LOAD, PT_INTERP, PT_DYNAMIC and .dynstr."""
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
    rpath_tag = 15 if use_rpath else 29
    dyn = b"".join([
        struct.pack("<QQ", 5, 0x400000 + dynstr_off),        # DT_STRTAB
        struct.pack("<QQ", 1, 1),                             # DT_NEEDED ("libc.so.6")
        struct.pack("<QQ", rpath_tag, 1 + len(s_need)),       # DT_RPATH / DT_RUNPATH
        struct.pack("<QQ", 0, 0),                             # DT_NULL
    ])
    total = dyn_off + len(dyn)
    buf = bytearray(total)
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 2, 0x3E, 1, entry, hdr_sz, 0, 0, 64, 56, ph_cnt, 64, 0, 0)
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
        elf = _synthetic_elf64(use_rpath=True)
        info = inspect_elf(elf)
        self.assertEqual(info.arch_deb, "amd64")
        self.assertEqual(info.elf_type, "EXEC")
        self.assertEqual(info.needed, ["libc.so.6"])
        self.assertEqual(info.rpath, "/usr/local/lib/placeholder")
        self.assertEqual(info.rpath_slot_bytes, 27)
        self.assertEqual(info.interp_slot_bytes, 28)

        patched = patch_elf_bytes(
            elf,
            new_interp="/lib/ld-musl.so.1",
            new_rpath="$ORIGIN/../lib",
            convert_rpath_to_runpath=True,
            replace_needed={"libc.so.6": "libc.so.7"},
        )
        pinfo = inspect_elf(patched)
        self.assertEqual(pinfo.interp, "/lib/ld-musl.so.1")
        self.assertIsNone(pinfo.rpath)
        self.assertEqual(pinfo.runpath, "$ORIGIN/../lib")
        self.assertEqual(pinfo.needed, ["libc.so.7"])

        cleared = patch_elf_bytes(patched, clear_rpath=True)
        self.assertEqual(inspect_elf(cleared).runpath, "")

        with self.assertRaises(ElfPatchError):
            patch_elf_bytes(elf, new_rpath="/way/too/long/replacement/path/to/fit/in/placeholder")

        with self.assertRaises(ElfPatchError):
            patch_elf_bytes(elf[:40])

    def test_vfs_bom_trailing_slash_and_excludes(self):
        stage = os.path.join(self.tmp, "stage")
        os.makedirs(os.path.join(stage, "__pycache__"))
        with open(os.path.join(stage, "__pycache__", "mod.cpython-312.pyc"), "wb") as fh:
            fh.write(b"\x00pyc")
        sh = os.path.join(stage, "launch.sh")
        with open(sh, "wb") as fh:
            fh.write(b"\xef\xbb\xbf#!/bin/sh\r\necho hi\r\n")

        # Single file with trailing slash destination installs inside directory
        single = collect_tree(sh, "usr/local/bin/")
        self.assertEqual(single[0].path, "usr/local/bin/launch.sh")
        self.assertEqual(single[0].data, b"#!/bin/sh\necho hi\n")
        self.assertEqual(single[0].mode, 0o755)

        # Tree collection excludes __pycache__ / *.pyc by default
        tree = collect_tree(stage, "opt/app")
        paths = {e.path for e in tree}
        self.assertIn("opt/app/launch.sh", paths)
        self.assertFalse(any("__pycache__" in p or p.endswith(".pyc") for p in paths))

        with self.assertRaises(ValueError):
            collect_tree(sh, "../etc/passwd")

    def test_deb_rpm_appimage_roundtrips(self):
        stage = os.path.join(self.tmp, "stage")
        os.makedirs(stage)
        script_path = os.path.join(stage, "run.sh")
        with open(script_path, "wb") as fh:
            fh.write(b"#!/bin/sh\r\necho hello\r\n")
        elf_path = os.path.join(stage, "mybin")
        with open(elf_path, "wb") as fh:
            fh.write(_synthetic_elf64())
        conf_path = os.path.join(stage, ".hiddenrc")
        with open(conf_path, "wb") as fh:
            fh.write(b"key=val\r\n")

        entries = collect_tree(stage, "usr/local/bin")
        entries.append(VfsEntry(path="opt/mytool/cfg.ini", kind="file", data=b"a=1\n", mode=0o644))
        entries.append(VfsEntry(path="usr/local/bin/mytool-link", kind="symlink", link_target="mybin", mode=0o777))

        deb_bytes = build_deb(
            entries,
            DebMeta(
                package="mytool",
                version="1.2.3",
                architecture="amd64",
                depends="libc6 (>= 2.31)",
                conffiles=["opt/mytool/cfg.ini"],
                scripts={"postinst": b"#!/bin/sh\r\necho installed\r\n"},
            ),
        )
        dinfo = verify_deb(deb_bytes)
        self.assertEqual(dinfo["control"]["Package"], "mytool")
        self.assertIn("usr/local/bin/mybin", dinfo["files"])
        # Dotfile path must not have leading dot stripped
        self.assertIn("usr/local/bin/.hiddenrc", dinfo["files"])
        self.assertEqual(dinfo["symlinks"]["usr/local/bin/mytool-link"], "mybin")
        self.assertEqual(dinfo["scripts"], ["postinst"])

        with self.assertRaises(ValueError):
            build_deb(entries, DebMeta(package="Invalid_Name", version="1.2.3"))

        rpm_bytes = build_rpm(
            entries,
            RpmMeta(
                name="mytool",
                version="1.2.3",
                arch="x86_64",
                requires=["glibc >= 2.31"],
                scripts={"postin": b"echo rpm-installed\r\n"},
            ),
        )
        rinfo = verify_rpm(rpm_bytes)
        self.assertEqual(rinfo["name"], "mytool")
        self.assertIn("./usr/local/bin/mybin", rinfo["files"])
        # Standard FHS dir /usr/local/bin should NOT be owned by RPM package, but app dir /opt/mytool IS
        self.assertNotIn("./usr/local/bin", rinfo["files"])
        self.assertIn("./opt/mytool", rinfo["files"])

        bad_rpm = bytearray(rpm_bytes)
        bad_rpm[-10] ^= 0xFF
        with self.assertRaises(ValueError):
            verify_rpm(bytes(bad_rpm))

        # AppImage with nested .desktop still generates root .desktop and warns on stub ELF
        entries_with_nested = entries + [
            VfsEntry(path="usr/share/applications/mytool.desktop", kind="file", data=b"[Desktop Entry]\nName=MyTool\n")
        ]
        app_bytes = build_appimage(entries_with_nested, "MyTool", "usr/local/bin/run.sh", version="1.2.3")
        ainfo = verify_appimage(app_bytes)
        self.assertEqual(ainfo["files"]["usr/local/bin/run.sh"], b"#!/bin/sh\necho hello\n")
        self.assertIn("mytool.desktop", ainfo["files"])
        self.assertTrue(ainfo["is_stub_only"])
        self.assertTrue(ainfo["warnings"])

        # AppImage with a real runtime ELF (e_entry != 0) reports is_stub_only=False
        app_real = build_appimage(entries, "MyTool", "usr/local/bin/run.sh", runtime_elf=_synthetic_elf64(entry=0x401000))
        self.assertFalse(verify_appimage(app_real)["is_stub_only"])

        # Missing exec entrypoint raises ValueError
        with self.assertRaises(ValueError):
            build_appimage(entries, "MyTool", "usr/bin/nonexistent")

    def test_squashfs_large_directory_multi_metablock(self):
        # > 400 files in one folder forces directory stream > 8192 bytes across multiple metadata blocks
        entries = [
            VfsEntry(path=f"data/file_{i:04d}_with_long_name_padding.txt", kind="file", data=f"v{i}".encode(), mode=0o644)
            for i in range(420)
        ]
        entries.append(VfsEntry(path="data/latest", kind="symlink", link_target="file_0000_with_long_name_padding.txt", mode=0o777))
        sq = build_squashfs(entries)
        info = verify_squashfs(sq)
        self.assertEqual(info["files"]["data/file_0419_with_long_name_padding.txt"], b"v419")
        self.assertEqual(info["symlinks"]["data/latest"], "file_0000_with_long_name_padding.txt")

    def test_cli_init_build_inspect_json_and_gui_import(self):
        proj = os.path.join(self.tmp, "demo")
        buf = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            cli_main(["init", proj])
            cli_main(["build", os.path.join(proj, "package.toml")])
        self.assertIn("runtime", err.getvalue().lower())

        # Verify single-file CLI deb installs to usr/local/bin/<filename>
        single_deb = os.path.join(self.tmp, "single.deb")
        with contextlib.redirect_stdout(buf):
            cli_main(["deb", os.path.join(proj, "dist", "myapp"), "-o", single_deb, "--name", "myapp"])
        self.assertIn("usr/local/bin/myapp", inspect_target(single_deb)["files"])

        deb_out = os.path.join(proj, "out", "myapp_1.0.0_amd64.deb")
        self.assertTrue(os.path.isfile(deb_out))

        jbuf = io.StringIO()
        with contextlib.redirect_stdout(jbuf):
            cli_main(["inspect", deb_out, "--json"])
        parsed = json.loads(jbuf.getvalue())
        self.assertEqual(parsed["kind"], "deb")
        self.assertEqual(parsed["control"]["Package"], "myapp")
        self.assertEqual(inspect_target(deb_out)["control"]["Package"], "myapp")

        # Verify GUI module imports cleanly without opening a display
        import linpkg.gui  # noqa: F401


if __name__ == "__main__":
    unittest.main()
