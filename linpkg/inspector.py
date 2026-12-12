"""
linpkg.inspector — Unified Package & ELF Inspection Helper
=========================================================
Shared inspection/verification logic for CLI (``linpkg inspect`` /
``linpkg verify``) and GUI (``linpkg gui``).
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Dict

from .appimage import verify_appimage
from .deb import verify_deb
from .elfpatch import inspect_elf
from .rpm import verify_rpm


def inspect_target(path: str) -> Dict[str, Any]:
    """Inspect and verify a ``.deb``, ``.rpm``, ``.AppImage``, or ELF binary."""
    with open(path, "rb") as fh:
        raw = fh.read()
    low = path.lower()
    if low.endswith(".deb"):
        info = verify_deb(raw)
        return {"kind": "deb", "path": path, "size": len(raw), "warnings": [], **info}
    if low.endswith(".rpm"):
        info = verify_rpm(raw)
        return {"kind": "rpm", "path": path, "size": len(raw), "warnings": [], **info}
    if low.endswith(".appimage"):
        info = verify_appimage(raw)
        # Omit raw file byte payloads from JSON/summary by keeping sizes & modes
        files_bytes: Dict[str, bytes] = info.pop("files")  # type: ignore[assignment]
        modes: Dict[str, int] = info.get("modes", {})  # type: ignore[assignment]
        files_summary = {k: (modes.get(k, 0o644), len(v)) for k, v in files_bytes.items()}
        return {"kind": "appimage", "path": path, "size": len(raw), "files": files_summary, **info}
    if raw[:4] == b"\x7fELF":
        ei = inspect_elf(raw)
        return {"kind": "elf", "path": path, "size": len(raw), "warnings": [], "elf": asdict(ei)}
    raise ValueError(f"Unsupported file type: {path}")
