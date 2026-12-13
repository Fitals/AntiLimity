r"""AntiLimity v0.1.4 (ACE) Dual-Mode `run_workflow` Branch-and-Merge Runner.

Invoked via Antigravity's official `run_workflow`:
  run_workflow(
      ScriptPath=r"<USERPROFILE>\.gemini\config\scripts\ace_branch_runner.py",
      Args={"mode": "implement", "goal": "...", "verify_cmd": "..."}
  )

Works 100% unconditionally whether `enable-customization-kind-flow` is ON (native
`import ace_branch` via `_LibraryFinder`) or OFF (direct filesystem load of
`workflows/ace_branch/__init__.py` + `bind(globals())`).

Runs inside Antigravity's embedded workflow Python runtime (compiled with
`ast.PyCF_ALLOW_TOP_LEVEL_AWAIT`), using `args`, `CONVERSATION_ID`, `WORKSPACES`,
`phase`, `log`, `parallel`, `with_budget`, `tokens_used`, and `BudgetExceeded`.
"""

import importlib.util
import json
import os
import sys
from pathlib import Path


def _load_ace_branch_workflow():
    # Mode 1: Native library workflow via Antigravity _LibraryFinder
    try:
        import ace_branch as _native_wf  # type: ignore[import-not-found]
        if hasattr(_native_wf, "dispatch") and hasattr(_native_wf, "bind"):
            return _native_wf
    except ModuleNotFoundError:
        pass

    # Mode 2: Unconditional filesystem fallback (immune to feature flags & module name collision)
    gemini_home = Path(os.environ.get("GEMINI_HOME") or (Path.home() / ".gemini"))
    candidates = [
        gemini_home / "config" / "workflows" / "ace_branch" / "__init__.py",
        Path(os.path.expanduser("~")) / ".gemini" / "config" / "workflows" / "ace_branch" / "__init__.py",
    ]
    this_file = globals().get("__file__")
    if isinstance(this_file, str) and os.path.isabs(this_file):
        p = Path(this_file).resolve()
        if len(p.parents) >= 2:
            candidates.insert(0, p.parents[1] / "workflows" / "ace_branch" / "__init__.py")
    for init_py in candidates:
        if init_py.is_file():
            spec = importlib.util.spec_from_file_location("_ace_branch_wf_lib", str(init_py))
            if spec is not None and spec.loader is not None:
                mod = importlib.util.module_from_spec(spec)
                sys.modules["_ace_branch_wf_lib"] = mod
                spec.loader.exec_module(mod)
                return mod
    raise FileNotFoundError("Could not locate AntiLimity v0.1.4 workflows/ace_branch/__init__.py")


_wf_lib = _load_ace_branch_workflow()
_wf_lib.bind({
    "agent": agent,                  # noqa: F821
    "parallel": parallel,            # noqa: F821
    "pipeline": pipeline,            # noqa: F821
    "with_budget": with_budget,      # noqa: F821
    "tokens_used": tokens_used,      # noqa: F821
    "BudgetExceeded": BudgetExceeded,  # noqa: F821
    "log": log,                      # noqa: F821
    "phase": phase,                  # noqa: F821
    "WORKSPACES": WORKSPACES,        # noqa: F821
    "CONVERSATION_ID": CONVERSATION_ID,  # noqa: F821
    "args": args,                    # noqa: F821
})

phase("ace_branch_dispatch")  # noqa: F821
_wf_result = await _wf_lib.dispatch(args)  # noqa: F704, F821

_compact_json = json.dumps(_wf_result, ensure_ascii=False, indent=2)
if len(_compact_json) > 4800:
    _compact_json = _compact_json[:4720] + "\n... [clamped at 4800 chars; use mcp_ace_branch(action='inspect'|'diff') for full details]"
log(_compact_json)  # noqa: F821
None
