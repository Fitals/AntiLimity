#!/usr/bin/env python3
"""AntiLimity v0.1.3 — Standalone Plugin Admin-Only MCP Launcher Shim.

Launches `ace_mcp.py --admin-only` (strictly 0 eager tools; exposes only `admin`
and app-only `admin_ui_action` plus `ui://antilimity/admin-panel.html`) when the
AntiLimity plugin is installed standalone without the global `ace` MCP server.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _find_ace_mcp() -> Path | None:
    candidates: list[Path] = []

    env_dir = str(os.environ.get("ANTILIMITY_SCRIPTS_DIR") or "").strip()
    if env_dir:
        candidates.append(Path(env_dir) / "ace_mcp.py")

    here = Path(__file__).resolve()
    # Repo layout: payload/plugin/scripts/admin_mcp_shim.py -> payload/scripts/ace_mcp.py
    if len(here.parents) >= 3:
        candidates.append(here.parents[2] / "scripts" / "ace_mcp.py")

    # Global installed layout: ~/.gemini/config/scripts/ace_mcp.py (or GEMINI_HOME)
    gemini_home = str(os.environ.get("GEMINI_HOME") or "").strip()
    if gemini_home:
        candidates.append(Path(gemini_home) / "config" / "scripts" / "ace_mcp.py")
    candidates.append(Path.home() / ".gemini" / "config" / "scripts" / "ace_mcp.py")

    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def main(argv: list[str] | None = None) -> int:
    mcp_path = _find_ace_mcp()
    if mcp_path is None:
        sys.stderr.write(
            "[antilimity-admin-shim] ERROR: ace_mcp.py not found. "
            "Set ANTILIMITY_SCRIPTS_DIR or install AntiLimity v0.1.3.\n"
        )
        sys.stderr.flush()
        return 1

    scripts_dir = str(mcp_path.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)

    import ace_mcp

    extra = list(sys.argv[1:] if argv is None else argv)
    if "--admin-only" not in extra:
        extra.insert(0, "--admin-only")
    return int(ace_mcp.main(extra))


if __name__ == "__main__":
    raise SystemExit(main())
