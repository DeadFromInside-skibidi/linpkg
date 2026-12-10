"""
linpkg.__main__ — Command-Line Interface
========================================
    linpkg init DIR
    linpkg build package.toml
    linpkg deb SOURCE -o out.deb --name app --version 1.0.0
    linpkg rpm SOURCE -o out.rpm --name app --version 1.0.0
    linpkg appimage SOURCE -o out.AppImage --name App --exec usr/bin/app
    linpkg patch-elf BINARY [--rpath ...] [--interp ...]
    linpkg inspect FILE
    linpkg verify FILE
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Dict, List

from . import __version__
from .appimage import build_appimage, verify_appimage
from .deb import DebMeta, build_deb, verify_deb
from .elfpatch import ElfPatchError, inspect_elf, patch_elf_bytes
from .rpm import RpmMeta, build_rpm, verify_rpm
from .vfs import VfsEntry, collect_tree

_STARTER_TOML = """name        = "myapp"
version     = "1.0.0"
release     = "1"
arch        = "amd64"       # deb: amd64/arm64, rpm mapped automatically
maintainer  = "Developer <dev@example.com>"
license     = "MIT"
description = "Cross-packaged Linux application built with linpkg"
exec        = "usr/bin/myapp"
formats     = ["deb", "rpm", "appimage"]
output_dir  = "out"

[[copy]]
src  = "dist/myapp"
dest = "usr/bin/myapp"
"""


def _load_toml(path: str) -> Dict[str, Any]:
    try:
        import tomllib
    except ImportError:  # pragma: no cover
        import tomli as tomllib  # type: ignore[no-redef]
    with open(path, "rb") as fh:
        return tomllib.loads(fh.read().decode("utf-8-sig"))


def _build_from_toml(manifest: str) -> List[str]:
    abs_m = os.path.abspath(manifest)
    base_dir = os.path.dirname(abs_m)
    d = _load_toml(abs_m)
    name = str(d["name"])
    ver = str(d.get("version", "1.0.0"))
    rel = str(d.get("release", "1"))
    arch = str(d.get("arch", "amd64"))
    rpm_arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(arch, arch)
    out_dir = os.path.join(base_dir, str(d.get("output_dir", "out")))
    entries: List[VfsEntry] = []
    for cp in d.get("copy", []):
        src = os.path.join(base_dir, str(cp["src"]))
        mode = int(str(cp["mode"]), 8) if "mode" in cp else None
        entries.extend(collect_tree(src, str(cp["dest"]), mode_override=mode))

    written: List[str] = []
    fmts = [str(f).lower() for f in d.get("formats", ["deb", "rpm", "appimage"])]
    if "deb" in fmts:
        p = os.path.join(out_dir, f"{name}_{ver}_{arch}.deb")
        build_deb(entries, DebMeta(package=name, version=ver, architecture=arch, maintainer=str(d.get("maintainer", "Dev <dev@example.com>")), description=str(d.get("description", name))), output_path=p)
        written.append(p)
    if "rpm" in fmts:
        p = os.path.join(out_dir, f"{name}-{ver}-{rel}.{rpm_arch}.rpm")
        build_rpm(entries, RpmMeta(name=name, version=ver, release=rel, arch=rpm_arch, summary=str(d.get("description", name)), description=str(d.get("description", name)), license=str(d.get("license", "MIT"))), output_path=p)
        written.append(p)
    if "appimage" in fmts:
        p = os.path.join(out_dir, f"{name}-{ver}-{rpm_arch}.AppImage")
        build_appimage(entries, name, str(d.get("exec", f"usr/bin/{name}")), output_path=p)
        written.append(p)
    return written


def main(argv: List[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="linpkg", description="Rootless pure-Python .deb, .rpm, AppImage & ELF builder")
    parser.add_argument("--version", action="version", version=f"linpkg {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("init", help="scaffold a starter package.toml")
    pi.add_argument("dir")

    pb = sub.add_parser("build", help="build packages defined in package.toml")
    pb.add_argument("manifest")

    pd = sub.add_parser("deb", help="build a .deb archive from a directory or binary")
    pd.add_argument("source")
    pd.add_argument("-o", "--output", required=True)
    pd.add_argument("--name", required=True)
    pd.add_argument("--version", dest="pkg_ver", default="1.0.0")
    pd.add_argument("--arch", default="amd64")
    pd.add_argument("--dest", default="usr/local/bin")

    pr = sub.add_parser("rpm", help="build an .rpm archive from a directory or binary")
    pr.add_argument("source")
    pr.add_argument("-o", "--output", required=True)
    pr.add_argument("--name", required=True)
    pr.add_argument("--version", dest="pkg_ver", default="1.0.0")
    pr.add_argument("--arch", default="x86_64")
    pr.add_argument("--dest", default="usr/local/bin")

    pa = sub.add_parser("appimage", help="build a Type-2 AppImage from a directory")
    pa.add_argument("source")
    pa.add_argument("-o", "--output", required=True)
    pa.add_argument("--name", required=True)
    pa.add_argument("--exec", dest="exec_rel", required=True)

    pe = sub.add_parser("patch-elf", help="patch PT_INTERP or DT_RPATH/DT_RUNPATH in place")
    pe.add_argument("binary")
    pe.add_argument("--rpath")
    pe.add_argument("--interp")
    pe.add_argument("-o", "--output")

    pins = sub.add_parser("inspect", help="inspect .deb, .rpm, .AppImage, or ELF binary")
    pins.add_argument("target")

    pv = sub.add_parser("verify", help="verify .deb, .rpm, or .AppImage integrity")
    pv.add_argument("target")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "init":
            os.makedirs(os.path.join(args.dir, "dist"), exist_ok=True)
            mp = os.path.join(args.dir, "package.toml")
            with open(mp, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(_STARTER_TOML)
            with open(os.path.join(args.dir, "dist", "myapp"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write("#!/bin/sh\necho 'Hello from linpkg!'\n")
            print(f"Created {mp}")
        elif args.cmd == "build":
            for out in _build_from_toml(args.manifest):
                print(f"Built {out}")
        elif args.cmd == "deb":
            entries = collect_tree(args.source, args.dest)
            build_deb(entries, DebMeta(package=args.name, version=args.pkg_ver, architecture=args.arch), output_path=args.output)
            print(f"Built {args.output}")
        elif args.cmd == "rpm":
            entries = collect_tree(args.source, args.dest)
            build_rpm(entries, RpmMeta(name=args.name, version=args.pkg_ver, arch=args.arch), output_path=args.output)
            print(f"Built {args.output}")
        elif args.cmd == "appimage":
            entries = collect_tree(args.source, "")
            build_appimage(entries, args.name, args.exec_rel, output_path=args.output)
            print(f"Built {args.output}")
        elif args.cmd == "patch-elf":
            with open(args.binary, "rb") as fh:
                raw = fh.read()
            patched = patch_elf_bytes(raw, new_interp=args.interp, new_rpath=args.rpath)
            out = args.output or args.binary
            with open(out, "wb") as fh:
                fh.write(patched)
            print(f"Patched ELF -> {out}")
        elif args.cmd in ("inspect", "verify"):
            with open(args.target, "rb") as fh:
                raw = fh.read()
            low = args.target.lower()
            if low.endswith(".deb"):
                info = verify_deb(raw)
                print(f"DEB {info['control'].get('Package')} {info['control'].get('Version')} ({len(info['files'])} files)")
            elif low.endswith(".rpm"):
                info = verify_rpm(raw)
                print(f"RPM {info['name']}-{info['version']}-{info['release']}.{info['arch']} ({info['entries']} entries)")
            elif low.endswith(".appimage"):
                info = verify_appimage(raw)
                print(f"AppImage Type-2 (sqfs@{info['sqfs_offset']}, {len(info['files'])} files)")
            elif raw[:4] == b"\x7fELF":
                ei = inspect_elf(raw)
                print(f"ELF {'64' if ei.is_64bit else '32'}-bit {ei.arch_rpm} interp={ei.interp} rpath={ei.rpath} runpath={ei.runpath} needed={ei.needed}")
            else:
                raise ValueError(f"Unsupported file type: {args.target}")
    except (OSError, ValueError, ElfPatchError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
