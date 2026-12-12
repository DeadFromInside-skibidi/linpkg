"""
linpkg.gui — Lightweight Desktop Tkinter Multitool
====================================================
Provides a clean, Windows-10-style tabbed dialog UI (``ttk``) for:
1. Building ``.deb``, ``.rpm``, and ``.AppImage`` packages (from ``package.toml`` or quick inputs)
2. Inspecting & verifying ``.deb``, ``.rpm``, ``.AppImage``, and ELF binaries
3. Patching ELF ``PT_INTERP`` and ``DT_RPATH`` / ``DT_RUNPATH`` slots safely
"""

from __future__ import annotations

import os
import sys
import traceback
from typing import Any, Dict, List

from . import __version__
from .appimage import build_appimage, verify_appimage
from .deb import DebMeta, build_deb, normalize_deb_arch
from .elfpatch import ElfPatchError, inspect_elf, patch_elf_bytes
from .inspector import inspect_target
from .rpm import RpmMeta, build_rpm, normalize_rpm_arch
from .vfs import collect_tree


def _load_build_from_toml():
    from .__main__ import build_from_toml
    return build_from_toml


def launch_gui() -> None:
    """Launch the Tkinter desktop GUI for LinPkg."""
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "Tkinter is not available in this Python installation; use the CLI commands instead."
        ) from exc

    root = tk.Tk()
    root.title(f"LinPkg {__version__} — Rootless Linux Packager & ELF Tool")
    root.geometry("820x600")
    root.minsize(720, 520)

    style = ttk.Style(root)
    for theme in ("vista", "xpnative", "clam"):
        if theme in style.theme_names():
            style.theme_use(theme)
            break

    status_var = tk.StringVar(value="Ready")
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=10, pady=(10, 4))

    # ------------------------------------------------------------------ #
    # Tab 1: Build Packages
    # ------------------------------------------------------------------ #
    tab_build = ttk.Frame(nb, padding=10)
    nb.add(tab_build, text="Build Packages")

    manifest_var = tk.StringVar()
    src_var = tk.StringVar()
    out_dir_var = tk.StringVar(value="out")
    name_var = tk.StringVar(value="myapp")
    ver_var = tk.StringVar(value="1.0.0")
    arch_var = tk.StringVar(value="amd64")
    maint_var = tk.StringVar(value="Developer <dev@example.com>")
    desc_var = tk.StringVar(value="Cross-packaged Linux application")
    dest_var = tk.StringVar(value="usr/local/bin/")
    exec_var = tk.StringVar(value="usr/local/bin/myapp")
    runtime_var = tk.StringVar()

    fmt_deb = tk.BooleanVar(value=True)
    fmt_rpm = tk.BooleanVar(value=True)
    fmt_app = tk.BooleanVar(value=True)

    def _log_build(msg: str) -> None:
        build_log.configure(state="normal")
        build_log.insert("end", msg + "\n")
        build_log.see("end")
        build_log.configure(state="disabled")

    # Manifest row
    mf_frame = ttk.LabelFrame(tab_build, text="Option A: Build from package.toml", padding=8)
    mf_frame.pack(fill="x", pady=(0, 8))
    ttk.Entry(mf_frame, textvariable=manifest_var).pack(side="left", fill="x", expand=True, padx=(0, 6))

    def _pick_manifest() -> None:
        p = filedialog.askopenfilename(title="Select package.toml", filetypes=[("TOML manifest", "*.toml"), ("All files", "*.*")])
        if p:
            manifest_var.set(p)

    def _run_manifest_build() -> None:
        mp = manifest_var.get().strip()
        if not mp:
            messagebox.showwarning("Missing Manifest", "Choose a package.toml file first.")
            return
        try:
            res = _load_build_from_toml()(mp)
            for o in res["outputs"]:
                _log_build(f"[OK] Built {o}")
            for w in res["warnings"]:
                _log_build(f"[WARN] {w}")
            status_var.set(f"Built {len(res['outputs'])} package(s) from manifest")
        except Exception as exc:
            _log_build(f"[ERROR] {exc}")
            messagebox.showerror("Build Failed", str(exc))

    ttk.Button(mf_frame, text="Browse...", command=_pick_manifest).pack(side="left", padx=(0, 4))
    ttk.Button(mf_frame, text="Build Manifest", command=_run_manifest_build).pack(side="left")

    # Quick build row
    qf = ttk.LabelFrame(tab_build, text="Option B: Quick Package from File or Directory", padding=8)
    qf.pack(fill="x", pady=(0, 8))
    qf.columnconfigure(1, weight=1)
    qf.columnconfigure(3, weight=1)

    def _pick_src_dir() -> None:
        p = filedialog.askdirectory(title="Select Source Directory")
        if p:
            src_var.set(p)

    def _pick_src_file() -> None:
        p = filedialog.askopenfilename(title="Select Source Binary / Script")
        if p:
            src_var.set(p)
            bn = os.path.basename(p)
            name_var.set(bn.lower().replace("_", "-"))
            dest_var.set("usr/local/bin/")
            exec_var.set(f"usr/local/bin/{bn}")

    ttk.Label(qf, text="Source:").grid(row=0, column=0, sticky="w", pady=2)
    src_row = ttk.Frame(qf)
    src_row.grid(row=0, column=1, columnspan=3, sticky="ew", pady=2)
    ttk.Entry(src_row, textvariable=src_var).pack(side="left", fill="x", expand=True, padx=(0, 4))
    ttk.Button(src_row, text="File...", command=_pick_src_file).pack(side="left", padx=(0, 4))
    ttk.Button(src_row, text="Folder...", command=_pick_src_dir).pack(side="left")

    fields = [
        ("Name:", name_var, "Version:", ver_var),
        ("Arch:", arch_var, "Maintainer:", maint_var),
        ("Install Dest:", dest_var, "AppImage Exec:", exec_var),
        ("Description:", desc_var, "Output Dir:", out_dir_var),
    ]
    for r, (l1, v1, l2, v2) in enumerate(fields, start=1):
        ttk.Label(qf, text=l1).grid(row=r, column=0, sticky="w", padx=(0, 6), pady=2)
        ttk.Entry(qf, textvariable=v1).grid(row=r, column=1, sticky="ew", padx=(0, 12), pady=2)
        ttk.Label(qf, text=l2).grid(row=r, column=2, sticky="w", padx=(0, 6), pady=2)
        ttk.Entry(qf, textvariable=v2).grid(row=r, column=3, sticky="ew", pady=2)

    ttk.Label(qf, text="AppImage Runtime:").grid(row=5, column=0, sticky="w", padx=(0, 6), pady=2)
    rt_row = ttk.Frame(qf)
    rt_row.grid(row=5, column=1, columnspan=3, sticky="ew", pady=2)
    ttk.Entry(rt_row, textvariable=runtime_var).pack(side="left", fill="x", expand=True, padx=(0, 4))
    ttk.Button(
        rt_row,
        text="Browse...",
        command=lambda: runtime_var.set(filedialog.askopenfilename(title="Select Type-2 Runtime ELF") or runtime_var.get()),
    ).pack(side="left")

    fmt_row = ttk.Frame(qf)
    fmt_row.grid(row=6, column=0, columnspan=4, sticky="w", pady=(6, 2))
    ttk.Checkbutton(fmt_row, text=".deb (Debian/Ubuntu)", variable=fmt_deb).pack(side="left", padx=(0, 12))
    ttk.Checkbutton(fmt_row, text=".rpm (Fedora/RHEL)", variable=fmt_rpm).pack(side="left", padx=(0, 12))
    ttk.Checkbutton(fmt_row, text=".AppImage (Type-2)", variable=fmt_app).pack(side="left", padx=(0, 12))

    def _run_quick_build() -> None:
        src = src_var.get().strip()
        if not src:
            messagebox.showwarning("Missing Source", "Select a source file or directory first.")
            return
        if not any((fmt_deb.get(), fmt_rpm.get(), fmt_app.get())):
            messagebox.showwarning("No Formats", "Select at least one output format.")
            return
        try:
            name = name_var.get().strip()
            ver = ver_var.get().strip()
            arch_raw = arch_var.get().strip()
            deb_arch = normalize_deb_arch(arch_raw)
            rpm_arch = normalize_rpm_arch(arch_raw)
            out_dir = out_dir_var.get().strip() or "out"
            entries = collect_tree(src, dest_var.get().strip() or "usr/local/bin/")

            built: List[str] = []
            if fmt_deb.get():
                p = os.path.join(out_dir, f"{name}_{ver}_{deb_arch}.deb")
                build_deb(
                    entries,
                    DebMeta(package=name, version=ver, architecture=deb_arch, maintainer=maint_var.get().strip(), description=desc_var.get().strip()),
                    output_path=p,
                )
                built.append(p)
                _log_build(f"[OK] Built {p}")
            if fmt_rpm.get():
                p = os.path.join(out_dir, f"{name}-{ver}-1.{rpm_arch}.rpm")
                build_rpm(
                    entries,
                    RpmMeta(name=name, version=ver, arch=rpm_arch, summary=desc_var.get().strip(), description=desc_var.get().strip()),
                    output_path=p,
                )
                built.append(p)
                _log_build(f"[OK] Built {p}")
            if fmt_app.get():
                rt_path = runtime_var.get().strip()
                rt_bytes = open(rt_path, "rb").read() if rt_path else None
                p = os.path.join(out_dir, f"{name}-{ver}-{rpm_arch}.AppImage")
                blob = build_appimage(entries, name, exec_var.get().strip(), runtime_elf=rt_bytes, version=ver, output_path=p)
                built.append(p)
                _log_build(f"[OK] Built {p}")
                for w in verify_appimage(blob).get("warnings", []):  # type: ignore[union-attr]
                    _log_build(f"[WARN] {w}")
            status_var.set(f"Built {len(built)} package(s)")
        except Exception as exc:
            _log_build(f"[ERROR] {exc}\n{traceback.format_exc(limit=2)}")
            messagebox.showerror("Build Failed", str(exc))

    ttk.Button(fmt_row, text="Build Packages", command=_run_quick_build).pack(side="right")

    build_log = tk.Text(tab_build, height=10, wrap="word", state="disabled", font=("Consolas", 9))
    build_log.pack(fill="both", expand=True)

    # ------------------------------------------------------------------ #
    # Tab 2: Inspect & Verify
    # ------------------------------------------------------------------ #
    tab_ins = ttk.Frame(nb, padding=10)
    nb.add(tab_ins, text="Inspect & Verify")

    ins_path_var = tk.StringVar()
    ins_top = ttk.Frame(tab_ins)
    ins_top.pack(fill="x", pady=(0, 8))
    ttk.Entry(ins_top, textvariable=ins_path_var).pack(side="left", fill="x", expand=True, padx=(0, 6))

    ins_summary = tk.Text(tab_ins, height=8, wrap="word", state="disabled", font=("Consolas", 9))
    ins_summary.pack(fill="x", pady=(0, 8))

    tree_frame = ttk.Frame(tab_ins)
    tree_frame.pack(fill="both", expand=True)
    tree = ttk.Treeview(tree_frame, columns=("mode", "size", "note"), show="tree headings")
    tree.heading("#0", text="Entry / Path")
    tree.heading("mode", text="Mode")
    tree.heading("size", text="Size")
    tree.heading("note", text="Details")
    tree.column("#0", width=380)
    tree.column("mode", width=70, anchor="center")
    tree.column("size", width=100, anchor="e")
    tree.column("note", width=200)
    vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=vsb.set)
    tree.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    def _inspect_file(path: str | None = None) -> None:
        target = (path or ins_path_var.get()).strip()
        if not target:
            return
        ins_path_var.set(target)
        for item in tree.get_children():
            tree.delete(item)
        try:
            info = inspect_target(target)
            lines: List[str] = [f"File: {target} ({info['size']:,} bytes)", f"Type: {info['kind'].upper()} [VERIFIED OK]"]
            if info["kind"] == "deb":
                for k, v in info["control"].items():
                    lines.append(f"{k}: {v}")
            elif info["kind"] == "rpm":
                for k in ("name", "version", "release", "arch", "summary", "license", "url"):
                    if info.get(k):
                        lines.append(f"{k.title()}: {info[k]}")
            elif info["kind"] == "appimage":
                lines.append(f"SquashFS Offset: {info['sqfs_offset']} | Inodes: {info['inode_count']} | Stub Only: {info['is_stub_only']}")
            elif info["kind"] == "elf":
                ei = info["elf"]
                lines.append(f"Arch: {ei['arch_rpm']} ({ei['arch_deb']}) | Type: {ei['elf_type']} | {'64-bit' if ei['is_64bit'] else '32-bit'}")
                lines.append(f"PT_INTERP ({ei['interp_slot_bytes']} B slot): {ei['interp']}")
                lines.append(f"DT_RPATH  ({ei['rpath_slot_bytes']} B slot): {ei['rpath']}")
                lines.append(f"DT_RUNPATH({ei['runpath_slot_bytes']} B slot): {ei['runpath']}")
                for dep in ei["needed"]:
                    tree.insert("", "end", text=dep, values=("DT_NEEDED", "-", "Shared library"))

            for w in info.get("warnings", []):
                lines.append(f"WARNING: {w}")

            if "files" in info:
                for fp, (mode, sz) in sorted(info["files"].items()):
                    tree.insert("", "end", text=fp, values=(f"{mode & 0o7777:04o}", f"{sz:,} B", "File"))
                for sp, targ in sorted(info.get("symlinks", {}).items()):
                    tree.insert("", "end", text=sp, values=("0777", "-", f"-> {targ}"))

            ins_summary.configure(state="normal")
            ins_summary.delete("1.0", "end")
            ins_summary.insert("1.0", "\n".join(lines))
            ins_summary.configure(state="disabled")
            status_var.set(f"Verified {os.path.basename(target)}")
        except Exception as exc:
            messagebox.showerror("Inspection / Verification Failed", str(exc))
            status_var.set("Verification failed")

    ttk.Button(
        ins_top,
        text="Open File...",
        command=lambda: _inspect_file(
            filedialog.askopenfilename(
                title="Inspect Package or ELF",
                filetypes=[("Linux packages & ELF", "*.deb *.rpm *.AppImage *"), ("All files", "*.*")],
            )
        ),
    ).pack(side="left", padx=(0, 4))
    ttk.Button(ins_top, text="Verify & Refresh", command=_inspect_file).pack(side="left")

    # ------------------------------------------------------------------ #
    # Tab 3: Patch ELF
    # ------------------------------------------------------------------ #
    tab_elf = ttk.Frame(nb, padding=10)
    nb.add(tab_elf, text="Patch ELF")
    tab_elf.columnconfigure(1, weight=1)

    elf_in_var = tk.StringVar()
    elf_out_var = tk.StringVar()
    elf_info_var = tk.StringVar(value="Select an ELF binary to view PT_INTERP / RPATH slot sizes.")
    elf_interp_var = tk.StringVar()
    elf_rpath_var = tk.StringVar()
    elf_torunpath_var = tk.BooleanVar(value=False)
    elf_clear_rpath_var = tk.BooleanVar(value=False)

    def _load_elf(path: str | None = None) -> None:
        target = (path or elf_in_var.get()).strip()
        if not target:
            return
        elf_in_var.set(target)
        if not elf_out_var.get().strip():
            elf_out_var.set(target + ".patched")
        try:
            with open(target, "rb") as fh:
                ei = inspect_elf(fh.read())
            elf_info_var.set(
                f"{'64' if ei.is_64bit else '32'}-bit {ei.elf_type} {ei.arch_rpm} | "
                f"INTERP slot={ei.interp_slot_bytes}B | RPATH slot={ei.rpath_slot_bytes}B | RUNPATH slot={ei.runpath_slot_bytes}B"
            )
            elf_interp_var.set(ei.interp or "")
            elf_rpath_var.set(ei.runpath if ei.runpath is not None else (ei.rpath or ""))
            status_var.set(f"Loaded ELF {os.path.basename(target)}")
        except (OSError, ElfPatchError) as exc:
            messagebox.showerror("Invalid ELF", str(exc))

    def _apply_elf_patch() -> None:
        src = elf_in_var.get().strip()
        dst = elf_out_var.get().strip() or src
        if not src:
            messagebox.showwarning("Missing ELF", "Select an input ELF binary first.")
            return
        try:
            with open(src, "rb") as fh:
                raw = fh.read()
            ei = inspect_elf(raw)
            new_interp = elf_interp_var.get() if (ei.interp is not None and elf_interp_var.get() != ei.interp) else None
            cur_rp = ei.runpath if ei.runpath is not None else ei.rpath
            new_rp = elf_rpath_var.get() if (cur_rp is not None and elf_rpath_var.get() != cur_rp and not elf_clear_rpath_var.get()) else None
            patched = patch_elf_bytes(
                raw,
                new_interp=new_interp,
                new_rpath=new_rp,
                convert_rpath_to_runpath=elf_torunpath_var.get(),
                clear_rpath=elf_clear_rpath_var.get(),
            )
            with open(dst, "wb") as fh:
                fh.write(patched)
            _load_elf(dst)
            messagebox.showinfo("Patched", f"Saved patched ELF to:\n{dst}")
        except (OSError, ElfPatchError) as exc:
            messagebox.showerror("ELF Patch Failed", str(exc))

    ttk.Label(tab_elf, text="Input ELF:").grid(row=0, column=0, sticky="w", pady=4)
    ein_row = ttk.Frame(tab_elf)
    ein_row.grid(row=0, column=1, sticky="ew", pady=4)
    ttk.Entry(ein_row, textvariable=elf_in_var).pack(side="left", fill="x", expand=True, padx=(0, 4))
    ttk.Button(
        ein_row,
        text="Browse...",
        command=lambda: _load_elf(filedialog.askopenfilename(title="Select ELF Binary")),
    ).pack(side="left")

    ttk.Label(tab_elf, textvariable=elf_info_var, foreground="#1f4e79").grid(row=1, column=0, columnspan=2, sticky="w", pady=(2, 10))
    ttk.Label(tab_elf, text="New PT_INTERP:").grid(row=2, column=0, sticky="w", pady=4)
    ttk.Entry(tab_elf, textvariable=elf_interp_var).grid(row=2, column=1, sticky="ew", pady=4)
    ttk.Label(tab_elf, text="New RPATH/RUNPATH:").grid(row=3, column=0, sticky="w", pady=4)
    ttk.Entry(tab_elf, textvariable=elf_rpath_var).grid(row=3, column=1, sticky="ew", pady=4)

    opt_row = ttk.Frame(tab_elf)
    opt_row.grid(row=4, column=1, sticky="w", pady=6)
    ttk.Checkbutton(opt_row, text="Convert DT_RPATH -> DT_RUNPATH", variable=elf_torunpath_var).pack(side="left", padx=(0, 14))
    ttk.Checkbutton(opt_row, text="Clear RPATH/RUNPATH", variable=elf_clear_rpath_var).pack(side="left")

    ttk.Label(tab_elf, text="Output ELF:").grid(row=5, column=0, sticky="w", pady=4)
    eout_row = ttk.Frame(tab_elf)
    eout_row.grid(row=5, column=1, sticky="ew", pady=4)
    ttk.Entry(eout_row, textvariable=elf_out_var).pack(side="left", fill="x", expand=True, padx=(0, 4))
    ttk.Button(
        eout_row,
        text="Save As...",
        command=lambda: elf_out_var.set(filedialog.asksaveasfilename(title="Save Patched ELF") or elf_out_var.get()),
    ).pack(side="left")

    ttk.Button(tab_elf, text="Apply ELF Patch", command=_apply_elf_patch).grid(row=6, column=1, sticky="e", pady=12)

    # Bottom status bar
    status_bar = ttk.Label(root, textvariable=status_var, relief="sunken", anchor="w", padding=(8, 3))
    status_bar.pack(fill="x", side="bottom")

    root.mainloop()


if __name__ == "__main__":  # pragma: no cover
    try:
        launch_gui()
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
