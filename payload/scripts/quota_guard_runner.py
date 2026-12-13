#!/usr/bin/env python3
"""
Deadlock-proof fail-open launcher for AntiLimity v0.1.4 (QuotaGuard + Admin Mode + UltraCode) hooks.
Catches ALL BaseException (including SyntaxError / ImportError / re.error)
so a bug in quota_guard.py can NEVER block or lock out Antigravity tools.
Compatible with `python.exe -S -B` (skips site-packages & .pyc writes).
"""
import os
import sys
import tempfile
import time
import traceback


def _fail_open(mode: str, exc: BaseException) -> None:
    try:
        err_dir = os.path.join(tempfile.gettempdir(), "agy_quota_guard")
        os.makedirs(err_dir, exist_ok=True)
        with open(os.path.join(err_dir, "errors.log"), "a", encoding="utf-8") as f:
            f.write(f"--- {int(time.time())} runner({mode}) {type(exc).__name__}: {exc}\n")
            f.write(traceback.format_exc() + "\n")
    except Exception:
        pass
    out = b'{"decision":"allow"}' if mode in ("pre_tool", "pre_tool_edit", "PreToolUse") else b"{}"
    try:
        sys.stdout.buffer.write(out)
        sys.stdout.buffer.flush()
    except Exception:
        pass


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        if script_dir not in sys.path:
            sys.path.insert(0, script_dir)
        import quota_guard  # noqa: E402
        quota_guard.main()
    except BaseException as exc:
        if isinstance(exc, SystemExit) and exc.code in (None, 0):
            return
        _fail_open(mode, exc)


if __name__ == "__main__":
    main()
