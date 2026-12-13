"""AntiLimity v0.1.1 (ACE) Branch-and-Merge Native Saved Library Workflow (`workflows/ace_branch`).

Works identically in BOTH modes:
  1. Native Antigravity Library Workflow (`import ace_branch` via `_LibraryFinder`
     when `enable-customization-kind-flow` is enabled — runtime primitives are
     automatically injected into module globals).
  2. Dual-mode fallback from `scripts/ace_branch_runner.py` via `bind(globals())`.

Mandatory Invariants Enforced:
  - Places `[ACE_BRANCH_JAIL:<branch_id>]` at BYTE 0 (line 1) of BOTH
    `standing_instructions` AND `turn1_prompt` on every branch agent.
  - Uses FIXED cumulative `with_budget` (1,500,000 for investigate/implement;
    4,000,000 for compete) and ALWAYS constructs agents via `scope.agent(...)`.
  - NEVER hardcodes unregistered or MCP-less agent types:
    reads `type_name = str(opts.get("type_name") or "self")`.
  - Deterministically captures `patch_diff` + `verify_rc` inside `try ... finally`
    even if a child hits `TimeoutError` or `BudgetExceeded`.
  - Injects compact Tier-0 `world_brief` (<= 1,500 tok) ONLY when repo has
    >= 10 code files and `include_map=True`, reusing validated `repo_world_snapshots`.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

# Runtime primitive bindings (auto-populated by Antigravity _LibraryFinder or via bind())
_RT: dict[str, Any] = {}
_ENGINE_MOD: Any = None
_GRAPH_MOD: Any = None

DEFAULT_BUDGET_SINGLE = 1_500_000
DEFAULT_BUDGET_COMPETE = 4_000_000
DEFAULT_TIMEOUT_SINGLE = 600.0
DEFAULT_TIMEOUT_COMPETE = 900.0
WORLD_BRIEF_MIN_CODE_FILES = 10
WORLD_BRIEF_MAX_CHARS = 5_800  # <= ~1,500 tokens

CODE_EXTS = {
    ".py", ".pyw", ".java", ".kt", ".kts", ".c", ".cc", ".cpp", ".cxx",
    ".h", ".hh", ".hpp", ".hxx", ".inl", ".cs", ".rs", ".go", ".ts",
    ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".lua", ".glsl", ".vsh",
    ".fsh", ".vert", ".frag", ".comp", ".geom", ".wgsl", ".hlsl",
    ".ps1", ".sh", ".bat", ".cmake", ".gradle",
}

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", ".venv_ace", "venv", "env",
    "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache",
    "build", "dist", "target", ".gradle", ".idea", ".vscode", ".vs",
    "bin", "obj", "out", "logs", "ace_cache",
}

MANIFEST_NAMES = {
    "pyproject.toml", "setup.py", "requirements.txt", "CMakeLists.txt",
    "Cargo.toml", "build.gradle", "build.gradle.kts", "settings.gradle",
    "pom.xml", "package.json", "Makefile", "go.mod", "Directory.Build.props",
}

INVESTIGATE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["confirmed", "refuted", "inconclusive"]},
        "summary": {"type": "string"},
        "evidence": {"type": "array", "items": {"type": "string"}},
        "recommended_files": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "summary"],
}

IMPLEMENT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "status": {"type": "string", "enum": ["done", "partial", "blocked"]},
        "summary": {"type": "string"},
        "files_touched": {"type": "array", "items": {"type": "string"}},
        "evidence": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["status", "summary"],
}

CRITIC_JUDGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "winner_branch_id": {"type": "string"},
        "ranking": {"type": "array", "items": {"type": "string"}},
        "rationale": {"type": "string"},
        "risks": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["winner_branch_id", "rationale"],
}


# -------------------- Runtime Binding & Engine Loading --------------------

def bind(env: dict[str, Any]) -> None:
    """Bind Antigravity run_workflow primitives from caller globals."""
    keys = (
        "agent",
        "parallel",
        "pipeline",
        "with_budget",
        "tokens_used",
        "BudgetExceeded",
        "log",
        "phase",
        "WORKSPACES",
        "CONVERSATION_ID",
        "STEP_INDEX",
        "args",
        "trajectory",
    )
    for k in keys:
        if k in env:
            _RT[k] = env[k]


def _rt(name: str, default: Any = None) -> Any:
    if name in _RT:
        return _RT[name]
    g = globals()
    if name in g:
        return g[name]
    return default


def _log(msg: str) -> None:
    fn = _rt("log")
    if callable(fn):
        fn(msg)


def _phase(name: str) -> None:
    fn = _rt("phase")
    if callable(fn):
        fn(name)


def _budget_exc_type() -> type[BaseException]:
    bt = _rt("BudgetExceeded")
    if isinstance(bt, type) and issubclass(bt, BaseException):
        return bt
    return RuntimeError


def _tokens_snapshot(target: Any = None) -> dict[str, int]:
    fn = _rt("tokens_used")
    if callable(fn):
        try:
            res = fn(target) if target is not None else fn()
            if isinstance(res, dict):
                return {str(k): int(v) for k, v in res.items()}
        except Exception:
            pass
    return {"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "total_tokens": 0}


def _find_scripts_dir() -> Path:
    gemini_home = Path(os.environ.get("GEMINI_HOME") or (Path.home() / ".gemini"))
    candidates: list[Path] = [
        gemini_home / "config" / "scripts",
        Path(os.path.expanduser("~")) / ".gemini" / "config" / "scripts",
    ]
    this_file = globals().get("__file__")
    if isinstance(this_file, str) and os.path.isabs(this_file):
        p = Path(this_file).resolve()
        if len(p.parents) >= 3:
            candidates.insert(0, p.parents[2] / "scripts")
    for c in candidates:
        if (c / "ace_branch.py").is_file():
            return c
    return candidates[0]


def _load_engine() -> Any:
    """Load scripts/ace_branch.py under a unique module name to avoid colliding with workflows/ace_branch."""
    global _ENGINE_MOD
    if _ENGINE_MOD is not None:
        return _ENGINE_MOD
    scripts_dir = _find_scripts_dir()
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    engine_path = scripts_dir / "ace_branch.py"
    spec = importlib.util.spec_from_file_location("_ace_branch_engine", str(engine_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load ACE branch engine from {engine_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_ace_branch_engine"] = mod
    spec.loader.exec_module(mod)
    _ENGINE_MOD = mod
    return mod


def _try_load_graph_module() -> Any:
    global _GRAPH_MOD
    if _GRAPH_MOD is not None:
        return _GRAPH_MOD
    scripts_dir = _find_scripts_dir()
    gp = scripts_dir / "ace_graph.py"
    if not gp.is_file():
        return None
    try:
        if str(scripts_dir) not in sys.path:
            sys.path.insert(0, str(scripts_dir))
        spec = importlib.util.spec_from_file_location("_ace_graph_mod", str(gp))
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        sys.modules["_ace_graph_mod"] = mod
        spec.loader.exec_module(mod)
        _GRAPH_MOD = mod
        return mod
    except Exception:
        return None


# -------------------- Tier-0 Compact World Brief (<= 1,500 tok) --------------------

def _is_link_or_junction(path: str) -> bool:
    try:
        engine = _load_engine()
        return bool(engine.is_reparse_or_link(path))
    except Exception:
        return True


def _should_skip_dir_wf(dir_name: str, rel_parts_lower: tuple[str, ...]) -> bool:
    try:
        engine = _load_engine()
        return bool(engine.should_skip_dir(dir_name, rel_parts_lower))
    except Exception:
        return dir_name.lower() in SKIP_DIRS


def _count_code_files_capped(repo_root: str, stop_at: int = WORLD_BRIEF_MIN_CODE_FILES) -> int:
    count = 0
    for cur_root, dirs, files in os.walk(repo_root, topdown=True, followlinks=False):
        rel_dp = os.path.relpath(cur_root, repo_root)
        dp_parts_low = () if rel_dp in (".", "") else tuple(p.lower() for p in rel_dp.replace("\\", "/").split("/"))
        dirs[:] = [
            d for d in dirs
            if not _should_skip_dir_wf(d, dp_parts_low) and not _is_link_or_junction(os.path.join(cur_root, d))
        ]
        for fn in files:
            ext = os.path.splitext(fn)[1].lower()
            if ext in CODE_EXTS:
                count += 1
                if count >= stop_at:
                    return count
    return count


def build_world_brief(repo_root: str, query: str = "", max_tokens: int = 1500) -> str:
    """Build compact Tier-0 repo map (<= max_tokens) ONLY when repo has >= 10 code files."""
    if not repo_root or not os.path.isdir(repo_root):
        return ""
    if _count_code_files_capped(repo_root, WORLD_BRIEF_MIN_CODE_FILES) < WORLD_BRIEF_MIN_CODE_FILES:
        return ""

    char_cap = min(WORLD_BRIEF_MAX_CHARS, max(800, int(max_tokens) * 4))

    # Fast-path: check validated cached repo_world_snapshots in ace_state.db first (<15 ms)
    engine = _load_engine()
    repo_id, _ = engine.ace_repo_id(repo_root)
    try:
        cur_head = engine.ace_common.read_git_head_fast(repo_root)
        cur_fp, _ = engine.ace_common.compute_repo_fingerprint(repo_root)
        con_ws = engine.open_sqlite_wal(engine._resolve_state_db(), init_wal=False, timeout=3.0)
        try:
            row_ws = con_ws.execute(
                "SELECT git_head, repo_fp, summary_md FROM repo_world_snapshots WHERE repo_id=?",
                (repo_id,),
            ).fetchone()
            if row_ws and str(row_ws[2] or "").strip():
                snap_head, snap_fp, snap_md = str(row_ws[0] or ""), str(row_ws[1] or ""), str(row_ws[2] or "")
                if snap_fp == cur_fp and (not cur_head or not snap_head or snap_head == cur_head):
                    return snap_md[:char_cap]
        finally:
            con_ws.close()
    except Exception:
        pass

    # Prefer `ace_graph.py` Layer-1 map when available
    gmod = _try_load_graph_module()
    if gmod is not None and hasattr(gmod, "handle_graph_tool"):
        try:
            g_out = gmod.handle_graph_tool(
                {"action": "map", "path": repo_root, "query": query, "max_tokens": max_tokens},
                {"workspace_paths": [repo_root]},
            )
            if isinstance(g_out, str) and g_out.strip() and not g_out.startswith("ERROR:"):
                return g_out[:char_cap]
        except Exception:
            pass

    # Fallback zero-dependency Tier-0 brief (manifests + top dirs + repo_knowledge + recent branches)
    has_head, head_sha = engine._git_has_head(repo_root)
    top_dirs: list[str] = []
    manifests: list[str] = []
    try:
        for entry in sorted(os.scandir(repo_root), key=lambda e: e.name.lower()):
            if _should_skip_dir_wf(entry.name, ()) or _is_link_or_junction(entry.path):
                continue
            if entry.is_dir(follow_symlinks=False):
                top_dirs.append(entry.name + "/")
            elif entry.name in MANIFEST_NAMES or entry.name.endswith((".sln", ".csproj", ".vcxproj")):
                manifests.append(entry.name)
    except OSError:
        pass

    parts = [
        f"=== REPO WORLD BRIEF (repo_id={repo_id}, vcs={'git@' + head_sha[:10] if has_head else 'non-git'}) ===",
        f"root: {repo_root}",
        f"manifests: {', '.join(manifests[:12]) if manifests else '(none)'}",
        f"top_dirs: {', '.join(top_dirs[:20]) if top_dirs else '(flat)'}",
    ]

    # Pull top fresh Layer-2 repo_knowledge entries if table exists
    try:
        con = engine.open_sqlite_wal(engine._resolve_state_db(), init_wal=False, timeout=5.0)
        try:
            rk_rows = con.execute(
                "SELECT kind, key, value FROM repo_knowledge WHERE repo_id=? "
                "ORDER BY verified_at DESC LIMIT 6",
                (repo_id,),
            ).fetchall()
            if rk_rows:
                parts.append("repo_knowledge:")
                for knd, ky, val in rk_rows:
                    parts.append(f"  - [{knd}] {ky}: {str(val).replace(chr(10), ' ')[:200]}")
            br_rows = con.execute(
                "SELECT branch_id, status, goal, reasoning_summary FROM ace_branches "
                "WHERE repo_id=? AND status IN ('merged','rejected','abandoned','conflict') "
                "ORDER BY updated_at DESC LIMIT 4",
                (repo_id,),
            ).fetchall()
            if br_rows:
                parts.append("recent_branches:")
                for bid, st, gl, rs in br_rows:
                    parts.append(f"  - {bid} [{st}] {str(gl)[:80]} -> {str(rs)[:120]}")
        finally:
            con.close()
    except sqlite3.OperationalError:
        pass
    except Exception:
        pass

    text = "\n".join(parts)
    return text[:char_cap]


# -------------------- Prompt Builders (Strict Byte-0 Jail Tag!) --------------------

def _make_jail_tag(branch_id: str) -> str:
    return f"[ACE_BRANCH_JAIL:{branch_id}]"


def _build_investigate_prompts(
    branch_id: str,
    repo_root: str,
    goal: str,
    hypothesis: str,
    world_brief: str,
) -> tuple[str, str]:
    tag = _make_jail_tag(branch_id)
    standing = (
        f"{tag}\n"
        f"You are an isolated READ-ONLY investigation branch ({branch_id}) for AntiLimity v0.1.1 (ACE).\n"
        f"RULES:\n"
        f"1. Primary repo (READ-ONLY): {repo_root}\n"
        f"2. NEVER edit, write, or delete any file. Any write attempt is blocked by Path-Jail.\n"
        f"3. Prefer compact surgical tools (mcp_ace_graph, mcp_ace_grep, mcp_ace_read).\n"
        f"4. Return concrete file:line evidence verifying or refuting your hypothesis.\n"
    )
    brief_block = f"\n{world_brief}\n" if world_brief else ""
    turn1 = (
        f"{tag}\n"
        f"OVERALL GOAL: {goal}\n"
        f"HYPOTHESIS TO INVESTIGATE: {hypothesis}\n"
        f"REPO ROOT (READ-ONLY): {repo_root}\n"
        f"{brief_block}"
        f"Investigate rigorously using surgical reads/greps and return your structured verdict with exact file:line evidence."
    )
    assert standing.startswith(tag + "\n")
    assert turn1.startswith(tag + "\n")
    return standing, turn1


def _build_implement_prompts(
    branch_id: str,
    repo_root: str,
    jail_root: str,
    isolation_kind: str,
    goal: str,
    strategy: str,
    verify_cmd: str,
    target_files: list[str] | None,
    world_brief: str,
) -> tuple[str, str]:
    tag = _make_jail_tag(branch_id)
    if isolation_kind == "git_worktree":
        iso_rule = (
            f"2. Isolation: Git worktree at `{jail_root}`.\n"
            f"   ALL reads of modified state, ALL edits, ALL writes, and ALL test commands MUST target `{jail_root}`.\n"
            f"   NEVER write directly into primary `{repo_root}` (blocked by PreToolUse Path-Jail)."
        )
    else:
        iso_rule = (
            f"2. Isolation: Zero-Bloat Copy-on-Write (CoW) staging at `{jail_root}`.\n"
            f"   - Read unmodified repo files READ-ONLY from `{repo_root}`.\n"
            f"   - Write/edit ONLY inside `{jail_root}` (mirroring the exact relative path from repo_root).\n"
            f"   - If you need to edit a file not yet in `{jail_root}`, stage it first or target its staged copy inside `{jail_root}`.\n"
            f"   - NEVER write directly into primary `{repo_root}` (blocked by PreToolUse Path-Jail)."
        )

    standing = (
        f"{tag}\n"
        f"You are an isolated implementation branch ({branch_id}) managed by AntiLimity v0.1.1 (ACE).\n"
        f"MANDATORY RULES:\n"
        f"1. Primary repo (DO NOT MODIFY DIRECTLY): {repo_root}\n"
        f"{iso_rule}\n"
        f"3. Prefer surgical ACE tools (mcp_ace_graph, mcp_ace_grep, mcp_ace_read, mcp_ace_exec) and batch independent calls.\n"
        f"4. Verify your changes thoroughly before finishing; never fabricate paths, outputs, or test passes.\n"
    )
    strat_block = f"ASSIGNED STRATEGY: {strategy}\n" if strategy else ""
    targets_block = f"PRE-STAGED TARGET FILES: {', '.join(target_files)}\n" if target_files else ""
    verify_block = f"VERIFICATION COMMAND (will also be re-run deterministically): {verify_cmd}\n" if verify_cmd else ""
    brief_block = f"\n{world_brief}\n" if world_brief else ""
    turn1 = (
        f"{tag}\n"
        f"GOAL: {goal}\n"
        f"{strat_block}"
        f"JAIL ROOT (WRITE HERE ONLY): {jail_root}\n"
        f"PRIMARY REPO ROOT (READ-ONLY): {repo_root}\n"
        f"{targets_block}"
        f"{verify_block}"
        f"{brief_block}"
        f"Implement the solution cleanly inside `{jail_root}` and return your structured completion summary with concrete evidence."
    )
    assert standing.startswith(tag + "\n")
    assert turn1.startswith(tag + "\n")
    return standing, turn1


def _build_critic_prompts(
    judge_branch_id: str,
    repo_root: str,
    goal: str,
    candidates: list[dict[str, Any]],
) -> tuple[str, str]:
    tag = _make_jail_tag(judge_branch_id)
    standing = (
        f"{tag}\n"
        f"You are an adversarial Critic Judge ({judge_branch_id}) selecting the best verified candidate branch.\n"
        f"RULES:\n"
        f"1. Strictly READ-ONLY: NEVER modify any file in `{repo_root}`.\n"
        f"2. Judge strictly on correctness, safety, minimal blast radius, verification pass (`verify_rc == 0`), and maintainability.\n"
        f"3. Never reward unverified claims; inspect the actual unified diffs and verification outputs below.\n"
    )
    blocks: list[str] = []
    for c in candidates:
        diff_preview = (c.get("patch_diff") or "")[:3200]
        ver_preview = (c.get("verify_output") or "")[-1000:]
        blocks.append(
            f"--- CANDIDATE {c['branch_id']} (strategy: {c.get('strategy', '')}) ---\n"
            f"diff_stat: {c.get('diff_stat', '')}  verify_rc={c.get('verify_rc')}\n"
            f"worker_summary: {str(c.get('worker_summary', ''))[:500]}\n"
            f"verify_output_tail:\n{ver_preview}\n"
            f"patch_diff_preview:\n{diff_preview}\n"
        )
    turn1 = (
        f"{tag}\n"
        f"GOAL: {goal}\n"
        f"CANDIDATES ({len(candidates)}):\n\n"
        + "\n".join(blocks)
        + "\nPick the single best winning `winner_branch_id` (must be one of the candidate IDs above), rank all candidates, and state concise rationale + risks."
    )
    assert standing.startswith(tag + "\n")
    assert turn1.startswith(tag + "\n")
    return standing, turn1


# -------------------- Core Orchestration Modes --------------------

def _resolve_type_name(opts: dict[str, Any]) -> str:
    # NEVER hardcode unregistered or MCP-less agent types!
    tn = str(opts.get("type_name") or "self").strip()
    return tn if tn else "self"


def _resolve_model(opts: dict[str, Any]) -> str | None:
    m = str(opts.get("model") or "").strip()
    return m if m else None


def _resolve_root_and_cid(opts: dict[str, Any]) -> tuple[str, str]:
    ws = _rt("WORKSPACES", ()) or ()
    repo_root = str(opts.get("repo_root") or (ws[0] if ws else os.getcwd())).strip()
    cid = str(opts.get("parent_cid") or _rt("CONVERSATION_ID", "") or "").strip()
    return repo_root, cid


async def branch_investigate(
    goal: str,
    repo_root: str = "",
    hypotheses: list[str] | None = None,
    **opts: Any,
) -> dict[str, Any]:
    """Run N read-only investigation branches in parallel under fixed cumulative with_budget."""
    engine = _load_engine()
    if not repo_root:
        repo_root, parent_cid = _resolve_root_and_cid(opts)
    else:
        _, parent_cid = _resolve_root_and_cid(opts)

    hyps = [str(h).strip() for h in (hypotheses or []) if str(h).strip()]
    if not hyps:
        hyps = [goal]

    type_name = _resolve_type_name(opts)
    model = _resolve_model(opts)
    max_tokens = int(opts.get("max_tokens") or DEFAULT_BUDGET_SINGLE)
    max_seconds = float(opts.get("max_seconds") or DEFAULT_TIMEOUT_SINGLE)
    include_map = bool(opts.get("include_map", True))
    world_brief = build_world_brief(repo_root, query=goal, max_tokens=1500) if include_map else ""

    with_budget_fn = _rt("with_budget")
    parallel_fn = _rt("parallel")
    budget_exc = _budget_exc_type()

    _phase("investigate")
    _log(f"ace_branch[investigate]: spawning {len(hyps)} read-only branch(es), budget={max_tokens:,} tok")

    created_bids: list[str] = []

    async def _run_scoped(scope: Any) -> list[dict[str, Any]]:
        async def _run_one(hyp: str) -> dict[str, Any]:
            br = engine.create_branch(
                repo_root=repo_root,
                goal=f"{goal} | {hyp}",
                mode="investigate",
                root_cid=parent_cid,
                parent_cid=parent_cid,
            )
            bid = br["branch_id"]
            created_bids.append(bid)
            standing, turn1 = _build_investigate_prompts(bid, br["repo_root"], goal, hyp, world_brief)
            worker = None
            result_obj: Any = None
            err_msg = ""
            status = "ready"
            try:
                worker = scope.agent(
                    prompt=standing,
                    role="investigator",
                    type_name=type_name,
                    workspace="inherit",
                    model=model,
                )
                result_obj = await worker(turn1, INVESTIGATE_SCHEMA)
            except asyncio.CancelledError as exc:
                err_msg = f"CancelledError: {exc}"
                status = "abandoned"
                raise
            except (budget_exc, TimeoutError, asyncio.TimeoutError) as exc:
                err_msg = f"{type(exc).__name__}: {exc}"
                status = "abandoned"
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {exc}"
                status = "abandoned"
            finally:
                tok = _tokens_snapshot(worker) if worker is not None else _tokens_snapshot()
                if worker is not None:
                    del worker
                summary_txt = ""
                ev_list: list[Any] = []
                if isinstance(result_obj, dict):
                    summary_txt = f"[{result_obj.get('verdict', 'unknown')}] {result_obj.get('summary', '')}"
                    if isinstance(result_obj.get("evidence"), list):
                        ev_list = result_obj["evidence"]
                elif err_msg:
                    summary_txt = f"[error] {err_msg}"
                else:
                    summary_txt = str(result_obj or "")[:800]
                engine.update_branch_audit(
                    bid,
                    status=status,
                    reasoning_summary=summary_txt,
                    evidence=ev_list + [{"tokens_used": tok}],
                )
            return {
                "branch_id": bid,
                "hypothesis": hyp,
                "status": status,
                "verdict": result_obj.get("verdict") if isinstance(result_obj, dict) else "error",
                "summary": result_obj.get("summary") if isinstance(result_obj, dict) else err_msg,
                "evidence": result_obj.get("evidence", []) if isinstance(result_obj, dict) else [],
                "recommended_files": result_obj.get("recommended_files", []) if isinstance(result_obj, dict) else [],
                "error": err_msg,
            }

        if len(hyps) == 1:
            return [await _run_one(hyps[0])]
        return await parallel_fn(hyps, _run_one)

    try:
        findings = await with_budget_fn(
            _run_scoped,
            max_tokens=max_tokens,
            max_agents=max(len(hyps) + 1, 4),
            max_seconds=max_seconds,
        )
    except (budget_exc, TimeoutError, asyncio.TimeoutError) as exc:
        partial: list[dict[str, Any]] = []
        for bid in created_bids:
            row = engine.get_branch(bid)
            if row:
                partial.append({
                    "branch_id": bid,
                    "status": row["status"],
                    "summary": row["reasoning_summary"],
                })
        return {
            "mode": "investigate",
            "goal": goal,
            "repo_root": repo_root,
            "findings": partial,
            "error": f"{type(exc).__name__}: {exc}",
            "tokens_used": _tokens_snapshot(),
        }
    return {
        "mode": "investigate",
        "goal": goal,
        "repo_root": repo_root,
        "findings": findings,
        "tokens_used": _tokens_snapshot(),
    }


async def _execute_write_branch(
    scope: Any,
    engine: Any,
    *,
    repo_root: str,
    parent_cid: str,
    goal: str,
    strategy: str,
    target_files: list[str] | None,
    stage_src: bool,
    verify_cmd: str,
    type_name: str,
    model: str | None,
    world_brief: str,
    mode_label: str,
    created_bids_out: list[str] | None = None,
) -> dict[str, Any]:
    """Execute one isolated write branch with mandatory try...finally diff + verify capture."""
    budget_exc = _budget_exc_type()
    br = engine.create_branch(
        repo_root=repo_root,
        goal=f"{goal} [{strategy}]" if strategy else goal,
        mode=mode_label,
        target_files=target_files,
        stage_src=stage_src,
        verify_cmd=verify_cmd,
        root_cid=parent_cid,
        parent_cid=parent_cid,
    )
    bid = br["branch_id"]
    if created_bids_out is not None:
        created_bids_out.append(bid)
    standing, turn1 = _build_implement_prompts(
        branch_id=bid,
        repo_root=br["repo_root"],
        jail_root=br["jail_root"],
        isolation_kind=br["isolation_kind"],
        goal=goal,
        strategy=strategy,
        verify_cmd=verify_cmd,
        target_files=target_files,
        world_brief=world_brief,
    )

    worker = None
    worker_out: Any = None
    worker_err = ""
    diff_info: dict[str, Any] = {
        "changed_files": [],
        "patch_diff": "",
        "diff_stat": "0 file(s) changed (+0/-0)",
    }
    verify_info: dict[str, Any] | None = None
    branch_tokens: dict[str, int] = {}

    try:
        worker = scope.agent(
            prompt=standing,
            role="implementer",
            type_name=type_name,
            workspace="inherit",
            model=model,
        )
        worker_out = await worker(turn1, IMPLEMENT_SCHEMA)
    except asyncio.CancelledError as exc:
        worker_err = f"CancelledError: {exc}"
        raise
    except (budget_exc, TimeoutError, asyncio.TimeoutError) as exc:
        worker_err = f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        worker_err = f"{type(exc).__name__}: {exc}"
    finally:
        # ALWAYS capture diff & run deterministic verify_cmd even on TimeoutError / BudgetExceeded!
        branch_tokens = _tokens_snapshot(worker) if worker is not None else _tokens_snapshot()
        if worker is not None:
            del worker
        try:
            diff_info = engine.capture_branch_diff(bid)
        except Exception as cap_exc:
            worker_err = (worker_err + f"; capture_diff error: {cap_exc}").strip("; ")

        if verify_cmd and diff_info.get("changed_files"):
            try:
                verify_info = engine.run_branch_verify(bid, verify_cmd=verify_cmd)
            except Exception as ver_exc:
                verify_info = {"verify_rc": 125, "verify_output": f"verify error: {ver_exc}", "duration_ms": 0.0}

        has_changes = bool(diff_info.get("changed_files"))
        v_rc = verify_info["verify_rc"] if isinstance(verify_info, dict) else None
        final_status = "ready" if (has_changes and (v_rc is None or v_rc == 0) and not worker_err) else "active"
        if worker_err and not has_changes:
            final_status = "abandoned"

        w_summary = ""
        ev_list: list[Any] = []
        if isinstance(worker_out, dict):
            w_summary = str(worker_out.get("summary") or "")
            if isinstance(worker_out.get("evidence"), list):
                ev_list = list(worker_out["evidence"])
        if worker_err:
            w_summary = (w_summary + f" | ERROR: {worker_err}").strip(" |")

        engine.update_branch_audit(
            bid,
            status=final_status,
            reasoning_summary=w_summary or diff_info.get("diff_stat", ""),
            evidence=ev_list + [{"tokens_used": branch_tokens, "diff_stat": diff_info.get("diff_stat", "")}],
        )

    return {
        "branch_id": bid,
        "strategy": strategy,
        "isolation_kind": br["isolation_kind"],
        "jail_root": br["jail_root"],
        "changed_files": diff_info.get("changed_files", []),
        "diff_stat": diff_info.get("diff_stat", ""),
        "patch_diff": diff_info.get("patch_diff", ""),
        "verify_rc": verify_info["verify_rc"] if isinstance(verify_info, dict) else None,
        "verify_output": verify_info.get("verify_output", "") if isinstance(verify_info, dict) else "",
        "worker_status": worker_out.get("status") if isinstance(worker_out, dict) else "error",
        "worker_summary": worker_out.get("summary") if isinstance(worker_out, dict) else worker_err,
        "error": worker_err,
        "tokens_used": branch_tokens,
    }


async def branch_implement(
    goal: str,
    repo_root: str = "",
    target_files: list[str] | None = None,
    verify_cmd: str = "",
    **opts: Any,
) -> dict[str, Any]:
    """Run a single isolated implementation branch with deterministic diff + verify capture."""
    engine = _load_engine()
    if not repo_root:
        repo_root, parent_cid = _resolve_root_and_cid(opts)
    else:
        _, parent_cid = _resolve_root_and_cid(opts)

    type_name = _resolve_type_name(opts)
    model = _resolve_model(opts)
    max_tokens = int(opts.get("max_tokens") or DEFAULT_BUDGET_SINGLE)
    max_seconds = float(opts.get("max_seconds") or DEFAULT_TIMEOUT_SINGLE)
    include_map = bool(opts.get("include_map", True))
    stage_src = bool(opts.get("stage_src", False))
    auto_merge = bool(opts.get("auto_merge", False))
    world_brief = build_world_brief(repo_root, query=goal, max_tokens=1500) if include_map else ""

    with_budget_fn = _rt("with_budget")
    budget_exc = _budget_exc_type()
    _phase("implement")
    _log(f"ace_branch[implement]: launching isolated branch, budget={max_tokens:,} tok")

    captured_bids: list[str] = []

    async def _run_scoped(scope: Any) -> dict[str, Any]:
        return await _execute_write_branch(
            scope,
            engine,
            repo_root=repo_root,
            parent_cid=parent_cid,
            goal=goal,
            strategy="",
            target_files=target_files,
            stage_src=stage_src,
            verify_cmd=verify_cmd,
            type_name=type_name,
            model=model,
            world_brief=world_brief,
            mode_label="implement",
            created_bids_out=captured_bids,
        )

    try:
        res = await with_budget_fn(
            _run_scoped,
            max_tokens=max_tokens,
            max_agents=3,
            max_seconds=max_seconds,
        )
    except (budget_exc, TimeoutError, asyncio.TimeoutError) as exc:
        bid = captured_bids[-1] if captured_bids else ""
        row = engine.get_branch(bid) if bid else None
        adds, dels = engine._diff_stats(row["patch_diff"]) if row else (0, 0)
        return {
            "mode": "implement",
            "branch_id": bid,
            "isolation_kind": row["isolation_kind"] if row else "",
            "changed_files": [],
            "diff_stat": f"captured on budget/timeout (+{adds}/-{dels})",
            "verify_rc": row["verify_rc"] if row else None,
            "verify_output_tail": (row["verify_output"] if row else "")[-800:],
            "worker_status": "budget_exceeded",
            "summary": row["reasoning_summary"] if row else str(exc),
            "error": f"{type(exc).__name__}: {exc}",
            "merged": False,
            "merge_result": None,
            "tokens_used": _tokens_snapshot(),
        }

    merge_res: dict[str, Any] | None = None
    if auto_merge and res["changed_files"] and res["verify_rc"] in (None, 0):
        _phase("merge")
        merge_res = engine.merge_branch(res["branch_id"], verify_cmd=verify_cmd)

    return {
        "mode": "implement",
        "branch_id": res["branch_id"],
        "isolation_kind": res["isolation_kind"],
        "changed_files": res["changed_files"],
        "diff_stat": res["diff_stat"],
        "verify_rc": res["verify_rc"],
        "verify_output_tail": res["verify_output"][-800:],
        "worker_status": res["worker_status"],
        "summary": res["worker_summary"],
        "error": res["error"],
        "merged": bool(merge_res and merge_res.get("ok")),
        "merge_result": merge_res,
        "tokens_used": _tokens_snapshot(),
    }


async def branch_compete(
    goal: str,
    repo_root: str = "",
    strategies: list[str] | None = None,
    target_files: list[str] | None = None,
    verify_cmd: str = "",
    **opts: Any,
) -> dict[str, Any]:
    """Run 2-3 competing isolated branches -> deterministic verify_cmd -> adversarial Critic Judge."""
    engine = _load_engine()
    if not repo_root:
        repo_root, parent_cid = _resolve_root_and_cid(opts)
    else:
        _, parent_cid = _resolve_root_and_cid(opts)

    strats = [str(s).strip() for s in (strategies or opts.get("hypotheses") or []) if str(s).strip()]
    if len(strats) < 2:
        strats = [
            "Approach A: minimal surgical fix preserving existing abstractions",
            "Approach B: clean structural fix addressing root cause comprehensively",
        ]
    strats = strats[:3]

    type_name = _resolve_type_name(opts)
    model = _resolve_model(opts)
    max_tokens = int(opts.get("max_tokens") or DEFAULT_BUDGET_COMPETE)
    max_seconds = float(opts.get("max_seconds") or DEFAULT_TIMEOUT_COMPETE)
    include_map = bool(opts.get("include_map", True))
    stage_src = bool(opts.get("stage_src", False))
    auto_merge = bool(opts.get("auto_merge", False))
    world_brief = build_world_brief(repo_root, query=goal, max_tokens=1500) if include_map else ""

    with_budget_fn = _rt("with_budget")
    parallel_fn = _rt("parallel")
    budget_exc = _budget_exc_type()

    _phase("compete_build")
    _log(f"ace_branch[compete]: launching {len(strats)} competing branches, budget={max_tokens:,} tok")

    created_bids: list[str] = []

    async def _run_scoped(scope: Any) -> dict[str, Any]:
        async def _run_one(strat: str) -> dict[str, Any]:
            return await _execute_write_branch(
                scope,
                engine,
                repo_root=repo_root,
                parent_cid=parent_cid,
                goal=goal,
                strategy=strat,
                target_files=target_files,
                stage_src=stage_src,
                verify_cmd=verify_cmd,
                type_name=type_name,
                model=model,
                world_brief=world_brief,
                mode_label="compete",
                created_bids_out=created_bids,
            )

        candidates = await parallel_fn(strats, _run_one)
        verified = [c for c in candidates if c["changed_files"] and c["verify_rc"] in (None, 0)]
        pool = verified if verified else [c for c in candidates if c["changed_files"]]

        winner_id = ""
        judge_rationale = ""
        judge_risks: list[str] = []

        if len(pool) == 1:
            winner_id = pool[0]["branch_id"]
            judge_rationale = "Sole candidate with verified non-empty diff."
        elif len(pool) >= 2:
            _phase("compete_judge")
            judge_br = engine.create_branch(
                repo_root=repo_root,
                goal=f"Critic Judge for: {goal}",
                mode="investigate",
                root_cid=parent_cid,
                parent_cid=parent_cid,
            )
            j_bid = judge_br["branch_id"]
            j_standing, j_turn1 = _build_critic_prompts(j_bid, judge_br["repo_root"], goal, pool)
            judge_worker = None
            try:
                # Critic Judge ALWAYS inherits full primary model (model=None)!
                judge_worker = scope.agent(
                    prompt=j_standing,
                    role="critic_judge",
                    type_name=type_name,
                    workspace="inherit",
                    model=None,
                )
                verdict = await judge_worker(j_turn1, CRITIC_JUDGE_SCHEMA)
                if isinstance(verdict, dict):
                    cand_ids = {c["branch_id"] for c in pool}
                    picked = str(verdict.get("winner_branch_id") or "").strip()
                    winner_id = picked if picked in cand_ids else pool[0]["branch_id"]
                    judge_rationale = str(verdict.get("rationale") or "")
                    if isinstance(verdict.get("risks"), list):
                        judge_risks = [str(r) for r in verdict["risks"]]
            except (budget_exc, TimeoutError, asyncio.TimeoutError, Exception) as exc:
                winner_id = pool[0]["branch_id"]
                judge_rationale = f"Fallback to first verified candidate (judge error: {exc})"
            finally:
                if judge_worker is not None:
                    del judge_worker
                engine.update_branch_audit(
                    j_bid,
                    status="ready",
                    reasoning_summary=f"Winner={winner_id}: {judge_rationale}",
                )

        # Mark non-winners as rejected while preserving their diffs in SQLite audit ledger!
        for c in candidates:
            if c["branch_id"] != winner_id:
                engine.abandon_branch(
                    c["branch_id"],
                    reason=f"Compete non-winner (winner={winner_id or 'none'}): {judge_rationale[:300]}",
                    status="rejected",
                )

        return {
            "candidates": candidates,
            "winner_branch_id": winner_id,
            "rationale": judge_rationale,
            "risks": judge_risks,
        }

    try:
        comp = await with_budget_fn(
            _run_scoped,
            max_tokens=max_tokens,
            max_agents=max(len(strats) + 2, 6),
            max_seconds=max_seconds,
        )
    except (budget_exc, TimeoutError, asyncio.TimeoutError) as exc:
        partial_cands: list[dict[str, Any]] = []
        for bid in created_bids:
            row = engine.get_branch(bid)
            if row:
                adds, dels = engine._diff_stats(row["patch_diff"] or "")
                partial_cands.append({
                    "branch_id": bid,
                    "status": row["status"],
                    "diff_stat": f"+{adds}/-{dels}",
                    "verify_rc": row["verify_rc"],
                    "error": row["reasoning_summary"][:200],
                })
        return {
            "mode": "compete",
            "winner_branch_id": "",
            "rationale": f"Budget/timeout exceeded: {exc}",
            "risks": [],
            "winner_diff_stat": "",
            "winner_changed_files": [],
            "winner_patch_diff": "",
            "candidates": partial_cands,
            "merged": False,
            "merge_result": None,
            "error": f"{type(exc).__name__}: {exc}",
            "tokens_used": _tokens_snapshot(),
        }

    winner_id = comp["winner_branch_id"]
    winner_obj = next((c for c in comp["candidates"] if c["branch_id"] == winner_id), None)
    merge_res: dict[str, Any] | None = None
    if auto_merge and winner_obj and winner_obj["verify_rc"] in (None, 0):
        _phase("merge")
        merge_res = engine.merge_branch(winner_id, verify_cmd=verify_cmd)

    compact_cands = [
        {
            "branch_id": c["branch_id"],
            "strategy": c["strategy"][:80],
            "diff_stat": c["diff_stat"],
            "verify_rc": c["verify_rc"],
            "error": c["error"][:200],
        }
        for c in comp["candidates"]
    ]
    return {
        "mode": "compete",
        "winner_branch_id": winner_id,
        "rationale": comp["rationale"],
        "risks": comp["risks"],
        "winner_diff_stat": winner_obj["diff_stat"] if winner_obj else "",
        "winner_changed_files": winner_obj["changed_files"] if winner_obj else [],
        "winner_patch_diff": (winner_obj["patch_diff"] if winner_obj else "")[:4000],
        "candidates": compact_cands,
        "merged": bool(merge_res and merge_res.get("ok")),
        "merge_result": merge_res,
        "tokens_used": _tokens_snapshot(),
    }


async def dispatch(wf_args: dict[str, Any]) -> dict[str, Any]:
    """Unified workflow dispatcher for `investigate`, `implement`, and `compete`."""
    wf_args = wf_args if isinstance(wf_args, dict) else {}
    mode = str(wf_args.get("mode") or "implement").strip().lower()
    goal = str(wf_args.get("goal") or "").strip()
    if not goal:
        raise ValueError("ace_branch: 'goal' is required in workflow args")

    repo_root, _ = _resolve_root_and_cid(wf_args)
    common_opts = {
        "type_name": wf_args.get("type_name"),
        "model": wf_args.get("model"),
        "max_tokens": wf_args.get("max_tokens"),
        "max_seconds": wf_args.get("max_seconds"),
        "include_map": wf_args.get("include_map", True),
        "auto_merge": wf_args.get("auto_merge", False),
        "stage_src": wf_args.get("stage_src", False),
    }

    if mode == "investigate":
        return await branch_investigate(
            goal=goal,
            repo_root=repo_root,
            hypotheses=wf_args.get("hypotheses") if isinstance(wf_args.get("hypotheses"), list) else None,
            **common_opts,
        )
    if mode == "implement":
        return await branch_implement(
            goal=goal,
            repo_root=repo_root,
            target_files=wf_args.get("target_files") if isinstance(wf_args.get("target_files"), list) else None,
            verify_cmd=str(wf_args.get("verify_cmd") or ""),
            **common_opts,
        )
    if mode == "compete":
        strats = wf_args.get("strategies") or wf_args.get("hypotheses")
        return await branch_compete(
            goal=goal,
            repo_root=repo_root,
            strategies=strats if isinstance(strats, list) else None,
            target_files=wf_args.get("target_files") if isinstance(wf_args.get("target_files"), list) else None,
            verify_cmd=str(wf_args.get("verify_cmd") or ""),
            **common_opts,
        )
    raise ValueError(f"ace_branch: unsupported mode '{mode}' (expected investigate|implement|compete)")


__all__ = [
    "bind",
    "branch_investigate",
    "branch_implement",
    "branch_compete",
    "build_world_brief",
    "dispatch",
]
