"""
linpkg.__main__ — Command-Line Interface
========================================
    linpkg init DIR
    linpkg build package.toml
    linpkg deb SOURCE -o out.deb --name app --version 1.0.0
    linpkg rpm SOURCE -o out.rpm --name app --version 1.0.0
    linpkg appimage SOURCE -o out.AppImage --name App --exec usr/bin/app
    linpkg patch-elf BINARY [--rpath ...] [--interp ...]
    linpkg inspect FILE [--json]
    linpkg verify FILE [--json]
    linpkg gui
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .appimage import build_appimage, verify_appimage
from .deb import DebMeta, build_deb, normalize_deb_arch
from .elfpatch import ElfPatchError, patch_elf_bytes
from .inspector import inspect_target
from .rpm import RpmMeta, build_rpm, normalize_rpm_arch
from .vfs import DEFAULT_EXCLUDES, VfsEntry, collect_tree, norm_posix_rel

_STARTER_TOML = """name        = "myapp"
version     = "1.0.0"
release     = "1"
arch        = "amd64"       # deb: amd64/arm64, rpm mapped automatically
maintainer  = "Developer <dev@example.com>"
license     = "MIT"
description = "Cross-packaged Linux application built with linpkg"
homepage    = "https://example.com"
exec        = "usr/bin/myapp"
formats     = ["deb", "rpm", "appimage"]
output_dir  = "out"
exclude     = ["__pycache__", "*.pyc", ".DS_Store", "Thumbs.db"]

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


def _read_optional_file(base_dir: str, rel_or_abs: str) -> bytes:
    p = rel_or_abs if os.path.isabs(rel_or_abs) else os.path.join(base_dir, rel_or_abs)
    with open(p, "rb") as fh:
        return fh.read()


def _parse_needed_pairs(pairs: Optional[List[str]]) -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    for item in pairs or []:
        if "=" not in item:
            raise ValueError(f"Expected OLD=NEW format for --replace-needed, got {item!r}")
        old, new = item.split("=", 1)
        mapping[old] = new
    return mapping


def build_from_toml(manifest: str) -> Dict[str, Any]:
    """Build all configured targets from a ``package.toml`` manifest."""
    abs_m = os.path.abspath(manifest)
    base_dir = os.path.dirname(abs_m)
    d = _load_toml(abs_m)

    name = str(d["name"])
    ver = str(d.get("version", "1.0.0"))
    rel = str(d.get("release", "1"))
    raw_arch = str(d.get("arch", "amd64"))
    deb_arch = normalize_deb_arch(raw_arch)
    rpm_arch = normalize_rpm_arch(raw_arch)
    out_dir = os.path.join(base_dir, str(d.get("output_dir", "out")))
    excludes = list(d.get("exclude", DEFAULT_EXCLUDES))

    entries: List[VfsEntry] = []
    for cp in d.get("copy", []):
        src = cp["src"] if os.path.isabs(str(cp["src"])) else os.path.join(base_dir, str(cp["src"]))
        mode = int(str(cp["mode"]), 8) if "mode" in cp else None
        crlf_fix = bool(cp.get("crlf_fix", True))
        cp_excl = list(cp.get("exclude", excludes))
        entries.extend(collect_tree(src, str(cp["dest"]), mode_override=mode, crlf_fix=crlf_fix, excludes=cp_excl))

    for sym in d.get("symlink", []):
        entries.append(
            VfsEntry(
                path=norm_posix_rel(str(sym["path"])),
                kind="symlink",
                link_target=str(sym["target"]),
                mode=0o777,
            )
        )

    elf_cfg = d.get("elf", {})
    if isinstance(elf_cfg, dict) and elf_cfg:
        rpath = elf_cfg.get("rpath")
        interp = elf_cfg.get("interp")
        to_runpath = bool(elf_cfg.get("to_runpath", False))
        rep_needed = elf_cfg.get("replace_needed") or None
        for e in entries:
            if e.kind == "file" and e.data[:4] == b"\x7fELF":
                e.data = patch_elf_bytes(
                    e.data,
                    new_interp=str(interp) if interp is not None else None,
                    new_rpath=str(rpath) if rpath is not None else None,
                    convert_rpath_to_runpath=to_runpath,
                    replace_needed={str(k): str(v) for k, v in rep_needed.items()} if rep_needed else None,
                )

    raw_depends = d.get("depends", "")
    deb_depends = ", ".join(str(x) for x in raw_depends) if isinstance(raw_depends, list) else str(raw_depends)
    rpm_requires = [str(x) for x in d.get("requires", [])]
    if not rpm_requires and isinstance(raw_depends, list):
        rpm_requires = [str(x) for x in raw_depends]
    homepage = str(d.get("homepage", d.get("url", "")))
    maintainer = str(d.get("maintainer", "Developer <dev@example.com>"))
    desc = str(d.get("description", name))
    summary = str(d.get("summary", desc.splitlines()[0] if desc else name))
    lic = str(d.get("license", "MIT"))

    scripts_cfg = d.get("scripts", {})
    deb_scripts: Dict[str, bytes] = {}
    rpm_scripts: Dict[str, bytes] = {}
    deb_to_rpm = {"preinst": "prein", "postinst": "postin", "prerm": "preun", "postrm": "postun"}
    if isinstance(scripts_cfg, dict):
        for sname, spath in scripts_cfg.items():
            sbytes = _read_optional_file(base_dir, str(spath))
            if sname in deb_to_rpm:
                deb_scripts[sname] = sbytes
                rpm_scripts[deb_to_rpm[sname]] = sbytes
            elif sname in ("prein", "postin", "preun", "postun"):
                rpm_scripts[sname] = sbytes

    written: List[str] = []
    warnings: List[str] = []
    fmts = [str(f).lower() for f in d.get("formats", ["deb", "rpm", "appimage"])]

    if "deb" in fmts:
        p = os.path.join(out_dir, f"{name}_{ver}_{deb_arch}.deb")
        build_deb(
            entries,
            DebMeta(
                package=name,
                version=ver,
                architecture=deb_arch,
                maintainer=maintainer,
                description=desc,
                section=str(d.get("section", "utils")),
                priority=str(d.get("priority", "optional")),
                depends=deb_depends,
                recommends=str(d.get("recommends", "")),
                conflicts=str(d.get("conflicts", "")),
                replaces=str(d.get("replaces", "")),
                provides=str(d.get("provides", "")),
                homepage=homepage,
                conffiles=[str(c) for c in d.get("conffiles", [])],
                scripts=deb_scripts,
            ),
            output_path=p,
        )
        written.append(p)

    if "rpm" in fmts:
        p = os.path.join(out_dir, f"{name}-{ver}-{rel}.{rpm_arch}.rpm")
        build_rpm(
            entries,
            RpmMeta(
                name=name,
                version=ver,
                release=rel,
                arch=rpm_arch,
                summary=summary,
                description=desc,
                license=lic,
                url=homepage,
                vendor=str(d.get("vendor", "")),
                group=str(d.get("group", "Applications/System")),
                requires=rpm_requires,
                scripts=rpm_scripts,
            ),
            output_path=p,
        )
        written.append(p)

    if "appimage" in fmts:
        ai_cfg = d.get("appimage", {}) if isinstance(d.get("appimage"), dict) else {}
        runtime_path = ai_cfg.get("runtime", d.get("runtime"))
        runtime_elf = _read_optional_file(base_dir, str(runtime_path)) if runtime_path else None
        icon_path = ai_cfg.get("icon", d.get("icon"))
        icon_bytes = _read_optional_file(base_dir, str(icon_path)) if icon_path else None
        icon_ext = os.path.splitext(str(icon_path))[1].lstrip(".") if icon_path else "svg"
        p = os.path.join(out_dir, f"{name}-{ver}-{rpm_arch}.AppImage")
        blob = build_appimage(
            entries,
            name,
            str(d.get("exec", f"usr/bin/{name}")),
            runtime_elf=runtime_elf,
            version=ver,
            categories=str(ai_cfg.get("categories", "Utility;")),
            terminal=bool(ai_cfg.get("terminal", False)),
            icon_bytes=icon_bytes,
            icon_ext=icon_ext,
            output_path=p,
        )
        written.append(p)
        warnings.extend(verify_appimage(blob).get("warnings", []))  # type: ignore[arg-type]

    return {"outputs": written, "warnings": warnings}


def _format_inspect(info: Dict[str, Any], *, detailed: bool) -> str:
    kind = info["kind"]
    lines: List[str] = []
    if kind == "deb":
        ctrl = info["control"]
        lines.append(f"DEB {ctrl.get('Package')} {ctrl.get('Version')} [{ctrl.get('Architecture')}] ({len(info['files'])} files)")
        if detailed:
            for k in ("Section", "Priority", "Installed-Size", "Maintainer", "Depends", "Homepage", "Description"):
                if k in ctrl:
                    lines.append(f"  {k}: {ctrl[k]}")
            if info.get("scripts"):
                lines.append(f"  Scripts: {', '.join(info['scripts'])}")
    elif kind == "rpm":
        lines.append(f"RPM {info['name']}-{info['version']}-{info['release']}.{info['arch']} ({info['entries']} entries)")
        if detailed:
            for label, key in (("Summary", "summary"), ("License", "license"), ("URL", "url")):
                if info.get(key):
                    lines.append(f"  {label}: {info[key]}")
            if info.get("requires"):
                lines.append(f"  Requires: {', '.join(info['requires'])}")
    elif kind == "appimage":
        stub_tag = " [STUB ELF]" if info.get("is_stub_only") else " [RUNNABLE ELF]"
        lines.append(f"AppImage Type-2{stub_tag} (sqfs@{info['sqfs_offset']}, {len(info['files'])} files)")
    elif kind == "elf":
        ei = info["elf"]
        bits = "64" if ei["is_64bit"] else "32"
        lines.append(
            f"ELF {bits}-bit {ei['elf_type']} {ei['arch_rpm']} ({ei['arch_deb']}) "
            f"interp={ei['interp']} rpath={ei['rpath']} runpath={ei['runpath']} needed={ei['needed']}"
        )
        if detailed:
            lines.append(
                f"  Slots: interp={ei['interp_slot_bytes']}B rpath={ei['rpath_slot_bytes']}B runpath={ei['runpath_slot_bytes']}B"
            )
            if ei.get("soname"):
                lines.append(f"  SONAME: {ei['soname']}")

    if detailed and "files" in info:
        lines.append("  Files:")
        for fpath, (mode, fsz) in sorted(info["files"].items()):
            lines.append(f"    {mode & 0o7777:04o}  {fsz:>9d} B  {fpath}")
        for spath, starget in sorted(info.get("symlinks", {}).items()):
            lines.append(f"    0777  -> {starget}  {spath}")

    for w in info.get("warnings", []):
        lines.append(f"WARNING: {w}")
    return "\n".join(lines)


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
    pd.add_argument("--dest", default="usr/local/bin/")
    pd.add_argument("--maintainer", default="Developer <dev@example.com>")
    pd.add_argument("--description", default="Packaged with linpkg")
    pd.add_argument("--depends", default="")
    pd.add_argument("--homepage", default="")
    pd.add_argument("--exclude", action="append", default=None)

    pr = sub.add_parser("rpm", help="build an .rpm archive from a directory or binary")
    pr.add_argument("source")
    pr.add_argument("-o", "--output", required=True)
    pr.add_argument("--name", required=True)
    pr.add_argument("--version", dest="pkg_ver", default="1.0.0")
    pr.add_argument("--release", default="1")
    pr.add_argument("--arch", default="x86_64")
    pr.add_argument("--dest", default="usr/local/bin/")
    pr.add_argument("--description", default="Packaged with linpkg")
    pr.add_argument("--license", dest="pkg_license", default="MIT")
    pr.add_argument("--homepage", default="")
    pr.add_argument("--require", action="append", default=[])
    pr.add_argument("--exclude", action="append", default=None)

    pa = sub.add_parser("appimage", help="build a Type-2 AppImage from a directory")
    pa.add_argument("source")
    pa.add_argument("-o", "--output", required=True)
    pa.add_argument("--name", required=True)
    pa.add_argument("--exec", dest="exec_rel", required=True)
    pa.add_argument("--version", dest="pkg_ver", default="")
    pa.add_argument("--runtime", help="path to real AppImage Type-2 runtime ELF binary")
    pa.add_argument("--icon", help="path to .svg or .png icon file")
    pa.add_argument("--categories", default="Utility;")
    pa.add_argument("--terminal", action="store_true")

    pe = sub.add_parser("patch-elf", help="patch PT_INTERP, DT_RPATH/DT_RUNPATH, or DT_NEEDED in place")
    pe.add_argument("binary")
    pe.add_argument("--rpath")
    pe.add_argument("--interp")
    pe.add_argument("--to-runpath", action="store_true", help="convert legacy DT_RPATH tag to DT_RUNPATH")
    pe.add_argument("--clear-rpath", action="store_true", help="overwrite RPATH/RUNPATH string with empty string")
    pe.add_argument("--replace-needed", action="append", metavar="OLD=NEW", help="rename DT_NEEDED entry within existing slot")
    pe.add_argument("-o", "--output")

    pins = sub.add_parser("inspect", help="inspect .deb, .rpm, .AppImage, or ELF binary")
    pins.add_argument("target")
    pins.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pv = sub.add_parser("verify", help="verify .deb, .rpm, or .AppImage integrity")
    pv.add_argument("target")
    pv.add_argument("--json", action="store_true", help="output machine-readable JSON")

    sub.add_parser("gui", help="launch the desktop Tkinter GUI multitool")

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
            res = build_from_toml(args.manifest)
            for out in res["outputs"]:
                print(f"Built {out}")
            for w in res["warnings"]:
                print(f"WARNING: {w}", file=sys.stderr)
        elif args.cmd == "deb":
            excl = args.exclude if args.exclude is not None else DEFAULT_EXCLUDES
            entries = collect_tree(args.source, args.dest, excludes=excl)
            build_deb(
                entries,
                DebMeta(
                    package=args.name,
                    version=args.pkg_ver,
                    architecture=normalize_deb_arch(args.arch),
                    maintainer=args.maintainer,
                    description=args.description,
                    depends=args.depends,
                    homepage=args.homepage,
                ),
                output_path=args.output,
            )
            print(f"Built {args.output}")
        elif args.cmd == "rpm":
            excl = args.exclude if args.exclude is not None else DEFAULT_EXCLUDES
            entries = collect_tree(args.source, args.dest, excludes=excl)
            build_rpm(
                entries,
                RpmMeta(
                    name=args.name,
                    version=args.pkg_ver,
                    release=args.release,
                    arch=normalize_rpm_arch(args.arch),
                    summary=args.description.splitlines()[0] if args.description else args.name,
                    description=args.description,
                    license=args.pkg_license,
                    url=args.homepage,
                    requires=args.require,
                ),
                output_path=args.output,
            )
            print(f"Built {args.output}")
        elif args.cmd == "appimage":
            entries = collect_tree(args.source, "")
            runtime_elf = open(args.runtime, "rb").read() if args.runtime else None
            icon_bytes = open(args.icon, "rb").read() if args.icon else None
            icon_ext = os.path.splitext(args.icon)[1].lstrip(".") if args.icon else "svg"
            blob = build_appimage(
                entries,
                args.name,
                args.exec_rel,
                runtime_elf=runtime_elf,
                version=args.pkg_ver,
                categories=args.categories,
                terminal=args.terminal,
                icon_bytes=icon_bytes,
                icon_ext=icon_ext,
                output_path=args.output,
            )
            print(f"Built {args.output}")
            for w in verify_appimage(blob).get("warnings", []):
                print(f"WARNING: {w}", file=sys.stderr)
        elif args.cmd == "patch-elf":
            with open(args.binary, "rb") as fh:
                raw = fh.read()
            rep_needed = _parse_needed_pairs(args.replace_needed) if args.replace_needed else None
            patched = patch_elf_bytes(
                raw,
                new_interp=args.interp,
                new_rpath=args.rpath,
                convert_rpath_to_runpath=args.to_runpath,
                clear_rpath=args.clear_rpath,
                replace_needed=rep_needed,
            )
            out = args.output or args.binary
            with open(out, "wb") as fh:
                fh.write(patched)
            print(f"Patched ELF -> {out}")
        elif args.cmd in ("inspect", "verify"):
            info = inspect_target(args.target)
            if args.json:
                print(json.dumps(info, indent=2))
            else:
                print(_format_inspect(info, detailed=(args.cmd == "inspect")))
        elif args.cmd == "gui":
            from .gui import launch_gui
            launch_gui()
    except (OSError, ValueError, ElfPatchError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
