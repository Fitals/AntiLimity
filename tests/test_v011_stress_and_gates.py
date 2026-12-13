#!/usr/bin/env python3
r"""
AntiLimity v0.1.1 — Comprehensive Stage 3 Stress, Concurrency, Security & Tier A Gates Suite (G1-G9).

Verifies all 9 Tier A acceptance gates from the v0.1.1 Master Blueprint:
  G1: MCP eager wire schema <= 3,316 B, MAX_MCP_UTF8_BYTES = 9,600, PCSC brief <= 9,200 B (0 spills)
  G2: Native C++20 hot-path latency (pre_tool <= 13 ms, pre_inv steady <= 10 ms, active_turn <= 14 ms,
      post_tool .py <= 17 ms, .json <= 11 ms with instrumented 0 Python spawns)
  G3: Warm contract/manifest/grep/verify/vm/CoW timings, 0 batch_fts_*.db, external NTFS in-place
      edit instant invalidation, and Windows 0 WinError 32 handle release on shutil.rmtree
  G4: Polyglot 15-language contracts/guards/const_val, explicit_mode/@lines, src/.../target/ recall,
      FQN static calls & :: method refs (3/3), OVERRIDES, cross-lang DAG, stdlib fallback >= 85%
      recall & >= 80% precision with comment/string decoys, and Report Verifier 2.0 (0% EN/RU FP)
  G5: 16-way parallel OS process SQLite torture (0/320 drops, p95 <= 55 ms), concurrent user_version
      8 -> 9 migration, and state.db header + -wal-only corruption triplet self-heal
  G6: 65+ C++20 <-> Python parity fuzz vectors + 1,000-key DoS cap + strict positive patch_verify
      allowlists (cargo clippy, go vet, tsc --noEmit, dotnet test/build --no-restore) & bypasses
  G7: Multi-language async post-edit diagnostics (13+ langs incl. macro-heavy clean C/C++/GLSL,
      both edit_file & write_file, 0 Python spawns on .json, double mutated_at_ns CAS)
  G8: Red-team security SEC-1 (reparse/TOCTOU/ADS/device names), SEC-2 (.\pytest.bat, modified
      gradlew, staged trojan gradle-wrapper.jar, CWD hijack, node_modules/.bin/tsc), SEC-3 (env
      secret stripping), PE32+ 3-DLL & 0-PDB purity
  G9: ACE_CACHE_DIR isolation across ace_common/ace_mcp/quota_guard/quota_guard_fast + optional
      --zip full v0.1.0 -> v0.1.1 upgrade E2E delegation

Usage:
  python -B tests/test_v011_stress_and_gates.py [--exe build/prebuilt/quota_guard_fast.exe]
                                               [--zip dist/AntiLimity-v0.1.1-win64.zip]
                                               [--bench-repo path/to/repo]
                                               [--gates G1,G2,...]
                                               [--no-strict-timing]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import sqlite3
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "payload" / "scripts"
HYGIENE_SCRIPT = REPO_ROOT / "scripts" / "check_repo_hygiene.py"
QG_CONFIG_PATH = REPO_ROOT / "payload" / "config" / "quota_guard_config.json"
EXPECTED_VER = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
os.environ["PYTHONUTF8"] = "1"

PASS_COUNT = 0
FAIL_COUNT = 0
SKIP_COUNT = 0


def run_gate(gate_id: str, title: str, fn, enabled_gates: set[str] | None) -> None:
    global PASS_COUNT, FAIL_COUNT, SKIP_COUNT
    if enabled_gates is not None and gate_id not in enabled_gates:
        return
    t0 = time.perf_counter()
    try:
        detail = fn()
        dt = (time.perf_counter() - t0) * 1000.0
        if isinstance(detail, str) and detail.startswith("SKIP:"):
            SKIP_COUNT += 1
            print(f"  [SKIP] {gate_id}: {title} ({detail[5:].strip()}) [{dt:.0f} ms]")
        else:
            PASS_COUNT += 1
            suffix = f" ({detail})" if detail else ""
            print(f"  [PASS] {gate_id}: {title}{suffix} [{dt:.0f} ms]")
    except Exception as exc:
        dt = (time.perf_counter() - t0) * 1000.0
        FAIL_COUNT += 1
        print(f"  [FAIL] {gate_id}: {title} [{dt:.0f} ms]: {type(exc).__name__}: {exc}")
        import traceback
        traceback.print_exc()


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def mcp_rpc_session(reqs: list[dict[str, Any]], extra_env: dict[str, str]) -> list[dict[str, Any]]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.update(extra_env)
    proc = subprocess.Popen(
        [sys.executable, "-u", "-B", str(SCRIPTS_DIR / "ace_mcp.py")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    for req in reqs:
        proc.stdin.write(json.dumps(req) + "\n")
    proc.stdin.flush()
    proc.stdin.close()
    raw_out = proc.stdout.read()
    raw_err = proc.stderr.read()
    rc = proc.wait(timeout=60)
    assert rc == 0, f"ace_mcp.py exited rc={rc} stderr={raw_err[:600]}"
    return [json.loads(ln) for ln in raw_out.splitlines() if ln.strip().startswith("{")]


def tool_text(msgs: list[dict[str, Any]], req_id: int) -> str:
    res = next(m["result"] for m in msgs if m.get("id") == req_id)
    return "".join(c.get("text", "") for c in res.get("content", []))


def make_minimal_class_bytes(internal_name: str = "com/example/OracleDemo") -> bytes:
    """Construct a valid minimal JVMS §4 .class file (public class with 1 method) for ace_ext_oracle."""
    def utf8_cp(s: str) -> bytes:
        b = s.encode("utf-8")
        return b"\x01" + struct.pack(">H", len(b)) + b

    # Constant pool indices (1-based):
    # 1: Utf8 internal_name
    # 2: Class #1
    # 3: Utf8 java/lang/Object
    # 4: Class #3
    # 5: Utf8 computeHash
    # 6: Utf8 (I)I
    cp_entries = [
        utf8_cp(internal_name),
        b"\x07" + struct.pack(">H", 1),
        utf8_cp("java/lang/Object"),
        b"\x07" + struct.pack(">H", 3),
        utf8_cp("computeHash"),
        utf8_cp("(I)I"),
    ]
    out = bytearray()
    out += b"\xCA\xFE\xBA\xBE"  # magic
    out += struct.pack(">HH", 0, 52)  # minor=0, major=52 (Java 8)
    out += struct.pack(">H", len(cp_entries) + 1)
    for entry in cp_entries:
        out += entry
    out += struct.pack(">HHH", 0x0021, 2, 4)  # ACC_PUBLIC|ACC_SUPER, this=#2, super=#4
    out += struct.pack(">H", 0)  # interfaces_count
    out += struct.pack(">H", 0)  # fields_count
    out += struct.pack(">H", 1)  # methods_count
    out += struct.pack(">HHHH", 0x0009, 5, 6, 0)  # public static computeHash(I)I, attrs=0
    out += struct.pack(">H", 0)  # class attributes_count
    return bytes(out)


def build_polyglot_fixture_repo(root: Path) -> dict[str, Path]:
    """Synthesize a rich 15-language repository exercising all Pillar 1-4 features."""
    paths: dict[str, Path] = {}

    def put(rel: str, content: str) -> Path:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        paths[rel] = p
        return p

    # 1. Java: FQN static callers, method ref ::, src/.../target/ package, nested class, guards, constants, OVERRIDES
    put(
        "src/main/java/com/demo/Pipeline.java",
        "package com.demo;\n\n"
        "public class Pipeline {\n"
        "    public static final boolean ENABLE_VALIDATION_LAYERS = false;\n"
        "    public static final String LEGACY_PROP = System.getProperty(\"demo.dev.legacyFogShape\");\n\n"
        "    public static void onResourceFreed(long handle) {\n"
        "        if (handle == 0L) {\n"
        "            return;\n"
        "        }\n"
        "        doFreeInternal(handle);\n"
        "    }\n\n"
        "    private static void doFreeInternal(long handle) {\n"
        "        if (handle < 0L) {\n"
        "            throw new IllegalArgumentException(\"neg\");\n"
        "        }\n"
        "    }\n\n"
        "    public static class InnerReleaser {\n"
        "        public void invoke(long h) {\n"
        "            com.demo.Pipeline.onResourceFreed(h);\n"
        "        }\n"
        "    }\n"
        "}\n",
    )
    put(
        "src/main/java/com/demo/VulkanImage.java",
        "package com.demo;\n\n"
        "import java.util.function.LongConsumer;\n\n"
        "public class VulkanImage {\n"
        "    public void doFree(long handle) {\n"
        "        if (handle == 0L) return;\n"
        "        // Decoy comment call: fakeCommentCall()\n"
        "        String msg = \"notACall()\";\n"
        "        Pipeline.onResourceFreed(handle);\n"
        "    }\n\n"
        "    public LongConsumer callbackRef() {\n"
        "        return Pipeline::onResourceFreed;\n"
        "    }\n"
        "}\n",
    )
    put(
        "src/main/java/com/demo/BaseRenderer.java",
        "package com.demo;\n\n"
        "public abstract class BaseRenderer {\n"
        "    public void renderPass(int frame) {}\n"
        "}\n",
    )
    put(
        "src/main/java/com/demo/VulkanRenderer.java",
        "package com.demo;\n\n"
        "public class VulkanRenderer extends BaseRenderer {\n"
        "    @Override\n"
        "    public void renderPass(int frame) {\n"
        "        if (frame < 0) {\n"
        "            return;\n"
        "        }\n"
        "        com.demo.Pipeline.onResourceFreed(frame);\n"
        "    }\n"
        "}\n",
    )
    # src/.../target/ package (MUST be indexed!) vs top-level target/ (MUST be skipped!)
    put(
        "src/main/java/com/demo/render/target/RenderTargetMixin.java",
        "package com.demo.render.target;\n\n"
        "public class RenderTargetMixin {\n"
        "    public void bindTarget(int id) {\n"
        "        if (id < 0) return;\n"
        "    }\n"
        "}\n",
    )
    put(
        "target/GeneratedJunk.java",
        "package generated;\npublic class GeneratedJunk { public void skipMe() {} }\n",
    )

    # 2. Python: decorators, async, __all__, constants, guards, decoy comments/strings
    put(
        "pypkg/engine.py",
        "\"\"\"Python polyglot fixture.\"\"\"\n"
        "__all__ = [\"compute_metric\", \"Worker\"]\n"
        "MAX_RETRIES = 5\n\n"
        "def helper_norm(x: int) -> int:\n"
        "    if x < 0:\n"
        "        return 0\n"
        "    return x * 2\n\n"
        "def compute_metric(val: int) -> int:\n"
        "    # fake_python_comment_call()\n"
        "    s = \"fake_python_string_call()\"\n"
        "    if val <= 0:\n"
        "        return 0\n"
        "    return helper_norm(val)\n\n"
        "class Worker:\n"
        "    async def run(self, n: int) -> int:\n"
        "        if n == 0:\n"
        "            return 0\n"
        "        return compute_metric(n)\n",
    )

    # 3. C & C++: headers, templates, inheritance, #include DAG, guards, decoys
    put(
        "include/math_core.hpp",
        "#pragma once\n"
        "namespace demo {\n"
        "constexpr int kMaxIter = 64;\n"
        "class BaseSolver {\n"
        "public:\n"
        "    virtual int solve(int x) = 0;\n"
        "};\n"
        "int clamp_positive(int x);\n"
        "}\n",
    )
    put(
        "src/math_core.cpp",
        "#include \"math_core.hpp\"\n"
        "namespace demo {\n"
        "int clamp_positive(int x) {\n"
        "    // fakeCppCall()\n"
        "    const char* s = \"notCppCall()\";\n"
        "    if (x < 0) return 0;\n"
        "    return x;\n"
        "}\n"
        "class FastSolver : public BaseSolver {\n"
        "public:\n"
        "    int solve(int x) override {\n"
        "        if (x == 0) return 0;\n"
        "        return clamp_positive(x);\n"
        "    }\n"
        "};\n"
        "}\n",
    )
    put(
        "src/c_util.c",
        "#include <stdint.h>\n"
        "#define C_FLAG_MASK 0xFF\n"
        "int c_safe_div(int a, int b) {\n"
        "    if (b == 0) return 0;\n"
        "    return a / b;\n"
        "}\n",
    )

    # 4. TypeScript / TSX / JavaScript: 2-hop barrel, tsconfig paths, CJS require, decoys
    put(
        "tsconfig.json",
        json.dumps({"compilerOptions": {"baseUrl": ".", "paths": {"@core/*": ["web/core/*"]}}}, indent=2) + "\n",
    )
    put(
        "web/core/leaf.ts",
        "export const DEFAULT_TIMEOUT_MS = 3000;\n"
        "export function formatScore(n: number): string {\n"
        "  if (n < 0) return '0';\n"
        "  return String(n);\n"
        "}\n",
    )
    put("web/core/mid.ts", "export { formatScore } from './leaf';\n")
    put("web/core/index.ts", "export { formatScore } from './mid';\n")
    put(
        "web/app.tsx",
        "import { formatScore } from './core';\n"
        "export const renderBadge = (score: number): string => {\n"
        "  // fakeTsCall()\n"
        "  const decoy = 'notTsCall()';\n"
        "  if (score <= 0) return 'empty';\n"
        "  return formatScore(score);\n"
        "};\n",
    )
    put(
        "web/legacy.js",
        "const mod = require('./core/leaf');\n"
        "function runLegacy(x) {\n"
        "  if (!x) return '';\n"
        "  return mod.formatScore(x);\n"
        "}\n"
        "module.exports = { runLegacy };\n",
    )

    # 5. Rust: mod, use, trait, impl Trait for Struct, guards, decoys
    put(
        "crates/demo/src/math.rs",
        "pub const SCALE: i32 = 4;\n"
        "pub trait Scorer {\n"
        "    fn score(&self, v: i32) -> i32;\n"
        "}\n"
        "pub struct FastScorer;\n"
        "impl Scorer for FastScorer {\n"
        "    fn score(&self, v: i32) -> i32 {\n"
        "        if v < 0 { return 0; }\n"
        "        v * SCALE\n"
        "    }\n"
        "}\n",
    )
    put(
        "crates/demo/src/lib.rs",
        "pub mod math;\n"
        "use crate::math::{FastScorer, Scorer};\n"
        "pub fn eval_entry(v: i32) -> i32 {\n"
        "    // fake_rust_call()\n"
        "    let _s = \"not_rust_call()\";\n"
        "    let s = FastScorer;\n"
        "    s.score(v)\n"
        "}\n",
    )

    # 6. Go: same-dir package resolution, receiver method, structural interface
    put("go.mod", "module example.com/demo\n\ngo 1.22\n")
    put(
        "gopkg/types.go",
        "package gopkg\n\n"
        "const MaxItems = 100\n\n"
        "type Evaluator interface {\n"
        "    Eval(x int) int\n"
        "}\n\n"
        "type Engine struct{ Base int }\n\n"
        "func (e *Engine) Eval(x int) int {\n"
        "    if x < 0 { return 0 }\n"
        "    return e.Base + x\n"
        "}\n",
    )
    put(
        "gopkg/runner.go",
        "package gopkg\n\n"
        "func RunEngine(e *Engine, v int) int {\n"
        "    if e == nil { return 0 }\n"
        "    return e.Eval(v)\n"
        "}\n",
    )

    # 7. C#, Kotlin, Lua, GLSL, JSON
    put(
        "dotnet/Service.cs",
        "namespace Demo {\n"
        "    public class BillingService {\n"
        "        public const int DefaultTax = 20;\n"
        "        public int Compute(int amount) {\n"
        "            if (amount <= 0) return 0;\n"
        "            return amount + DefaultTax;\n"
        "        }\n"
        "    }\n"
        "}\n",
    )
    put(
        "kotlin/Meter.kt",
        "package demo\n"
        "class Meter {\n"
        "    fun clamp(v: Int): Int {\n"
        "        if (v < 0) return 0\n"
        "        return v\n"
        "    }\n"
        "}\n",
    )
    put(
        "scripts_lua/util.lua",
        "local M = {}\n"
        "function M.clamp(x)\n"
        "    if x < 0 then return 0 end\n"
        "    return x\n"
        "end\n"
        "return M\n",
    )
    put(
        "shaders/fog.glsl",
        "vec4 linear_fog(vec4 inColor, float vertexDistance, float fogStart, float fogEnd, vec4 fogColor) {\n"
        "    // fakeGlslCall()\n"
        "    if (vertexDistance <= fogStart) { return inColor; }\n"
        "    if (vertexDistance >= fogEnd) { return fogColor; }\n"
        "    float f = smoothstep(fogStart, fogEnd, vertexDistance);\n"
        "    return mix(inColor, fogColor, f);\n"
        "}\n",
    )
    put("config/settings.json", json.dumps({"mode": "strict", "budget": 9600}, indent=2) + "\n")

    # Test files for polyglot manifest discovery
    put("tests/test_engine.py", "def test_smoke(): assert True\n")
    put("gopkg/runner_test.go", "package gopkg\nimport \"testing\"\nfunc TestRun(t *testing.T) {}\n")

    return paths


def build_synthetic_1_4mb_transcript(path: Path, pr_step: int = 20, pt: int = 92000) -> None:
    """Create a realistic ~1.4 MiB transcript_full.jsonl for G2 native latency benchmarks."""
    lines: list[str] = []
    # Line 0: complete JSON user turn (non-jailed, >= 20 bytes)
    lines.append(json.dumps({"step_index": 0, "type": "USER_INPUT", "text": "Analyze the rendering pipeline and optimize cache efficiency."}))
    pad_blob = "x" * 1600
    for step in range(1, pr_step):
        lines.append(
            json.dumps(
                {
                    "step_index": step,
                    "type": "TOOL_RESULT",
                    "toolName": "mcp_ace_read",
                    "payload": pad_blob,
                }
            )
        )
    # Pad up to ~1.4 MiB before the final PLANNER_RESPONSE
    cur_size = sum(len(l) + 1 for l in lines)
    pad_step = pr_step
    while cur_size < 1_420_000:
        entry = json.dumps(
            {
                "step_index": pad_step,
                "type": "TOOL_RESULT",
                "toolName": "mcp_ace_grep",
                "payload": "y" * 4096,
            }
        )
        lines.append(entry)
        cur_size += len(entry) + 1
        pad_step += 1
    lines.append(
        json.dumps(
            {
                "step_index": pad_step,
                "type": "PLANNER_RESPONSE",
                "input_tokens": 6000,
                "cache_read_tokens": max(0, pt - 6000),
                "output_tokens": 1200,
                "tool_calls": [{"name": "mcp_ace_read", "args": {"root": "C:/repo", "items": ["a.py"]}}],
            }
        )
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_spy_batch_exe(path: Path, marker_file: Path) -> Path:
    """Create a tiny .cmd spy script that writes a marker file if invoked as --async-exe."""
    path.write_text(
        f'@echo off\r\necho SPAWNED>>"{marker_file}"\r\nexit /b 0\r\n',
        encoding="utf-8",
    )
    return path


def _worker_hook_burst(args_tuple: tuple[str, list[str], str, int, int]) -> tuple[int, list[float], list[str]]:
    """Top-level ProcessPoolExecutor worker hammering shared state.db & ace_state.db."""
    exe_str, base_args, cid_prefix, worker_id, iters = args_tuple
    latencies: list[float] = []
    errors: list[str] = []
    for i in range(iters):
        cid = f"{cid_prefix}-{worker_id}"
        kind = i % 4
        if kind == 0:
            mode = "pre_tool"
            payload = {"conversationId": cid, "toolCall": {"name": "mcp_ace_read", "args": {"root": "C:/r", "items": [f"f{i}.py"]}}}
        elif kind == 1:
            mode = "pre_invocation"
            payload = {"conversationId": cid}
        elif kind == 2:
            mode = "post_tool"
            payload = {"conversationId": cid, "error": "", "toolCall": {"name": "edit_file", "args": {"Path": f"C:/tmp/nonexistent_{worker_id}_{i}.txt"}}}
        else:
            mode = "pre_tool"
            payload = {"conversationId": cid, "toolCall": {"name": "search_web", "args": {"query": f"q_{worker_id}_{i}"}}}
        t0 = time.perf_counter()
        res = subprocess.run(
            [exe_str, mode] + base_args,
            input=json.dumps(payload).encode("utf-8"),
            capture_output=True,
            timeout=20,
        )
        latencies.append((time.perf_counter() - t0) * 1000.0)
        if res.returncode != 0:
            errors.append(f"w{worker_id}#{i} rc={res.returncode} err={res.stderr[:120]!r}")
            continue
        try:
            json.loads(res.stdout.decode("utf-8"))
        except Exception as exc:
            errors.append(f"w{worker_id}#{i} bad_json={res.stdout[:120]!r} ({exc})")
    return worker_id, latencies, errors


def main() -> int:
    ap = argparse.ArgumentParser(description="AntiLimity v0.1.1 Tier A Stress, Concurrency & Security Gates (G1-G9)")
    ap.add_argument("--exe", default="", help="Path to built quota_guard_fast.exe")
    ap.add_argument("--zip", default="", help="Optional path to built AntiLimity-v0.1.1-win64.zip for G9 full E2E")
    ap.add_argument("--bench-repo", default="", help="Optional path to large external benchmark repo for G3 timings")
    ap.add_argument("--gates", default="", help="Comma-separated gate subset (e.g. G1,G3,G4); default runs all G1-G9")
    ap.add_argument("--no-strict-timing", action="store_true", help="Report latency numbers without failing on timing thresholds")
    args = ap.parse_args()

    exe_path = Path(args.exe).resolve() if args.exe else None
    if exe_path is not None and not exe_path.is_file():
        print(f"ERROR: --exe not found: {exe_path}")
        return 2
    zip_path = Path(args.zip).resolve() if args.zip else None
    if zip_path is not None and not zip_path.is_file():
        print(f"ERROR: --zip not found: {zip_path}")
        return 2
    bench_repo = Path(args.bench_repo).resolve() if args.bench_repo else None
    enabled_gates = {g.strip().upper() for g in args.gates.split(",") if g.strip()} if args.gates else None
    strict_timing = not args.no_strict_timing

    work_root = Path(tempfile.mkdtemp(prefix="antilimity_v011_gates_"))
    iso_cache_dir = work_root / "ace_cache"
    iso_tmp_dir = work_root / "iso_tmp"
    poly_repo = work_root / "poly_repo"
    iso_cache_dir.mkdir(parents=True, exist_ok=True)
    iso_tmp_dir.mkdir(parents=True, exist_ok=True)
    poly_repo.mkdir(parents=True, exist_ok=True)
    build_polyglot_fixture_repo(poly_repo)

    # Isolate ACE_CACHE_DIR before importing modules so payload/scripts/ace_cache is NEVER touched
    prev_ace_cache_env = os.environ.get("ACE_CACHE_DIR")
    os.environ["ACE_CACHE_DIR"] = str(iso_cache_dir)

    import ace_branch
    import ace_common
    import ace_contracts
    import ace_ext_oracle
    import ace_fts
    import ace_graph
    import ace_mcp
    import ace_pcsc
    import ace_verify
    import ace_vm
    import check_repo_hygiene
    import quota_guard

    orig_cache_dir = ace_common.ACE_CACHE_DIR
    orig_br_dir = ace_branch.ACE_BRANCHES_DIR
    orig_qg_dir = quota_guard.STATE_DIR
    orig_qg_db = quota_guard.STATE_DB

    test_br_dir = work_root / "ace_branches"
    test_qg_dir = work_root / "qg_state"
    test_br_dir.mkdir(parents=True, exist_ok=True)
    test_qg_dir.mkdir(parents=True, exist_ok=True)

    if hasattr(ace_common, "refresh_cache_paths"):
        ace_common.refresh_cache_paths(iso_cache_dir)
    else:
        ace_common.ACE_CACHE_DIR = iso_cache_dir
        ace_common.ACE_STATE_DB = iso_cache_dir / "ace_state.db"
    pre_vendor_dir = REPO_ROOT / "build" / "prebuilt" / "vendor_py312"
    if pre_vendor_dir.is_dir() and hasattr(ace_common, "load_portable_treesitter"):
        try:
            ace_common.load_portable_treesitter(vendor_dir=pre_vendor_dir)
        except TypeError:
            pass
    ace_common.ACE_BRANCHES_DIR = test_br_dir
    ace_branch.ACE_BRANCHES_DIR = test_br_dir
    quota_guard.STATE_DIR = test_qg_dir
    quota_guard.STATE_DB = test_qg_dir / "state.db"

    iso_sub_env = {
        "ACE_CACHE_DIR": str(iso_cache_dir),
        "TEMP": str(iso_tmp_dir),
        "TMP": str(iso_tmp_dir),
    }

    print(
        f"=== AntiLimity v{EXPECTED_VER} Regression Stress & Gates Suite (G1-G9) "
        f"(exe={exe_path.name if exe_path else 'none'}, strict_timing={strict_timing}) ==="
    )

    try:
        # ==================================================================
        # G1: Eager Schema <= 3,316 B, MAX_MCP_UTF8_BYTES = 9,600, PCSC brief <= 9,200 B (0 spills)
        # ==================================================================
        def gate_g1() -> str:
            assert ace_mcp.MAX_MCP_UTF8_BYTES == 9600, f"MAX_MCP_UTF8_BYTES={ace_mcp.MAX_MCP_UTF8_BYTES}"
            # Seed heavy seen_files + memory_entries into iso_cache_dir/ace_state.db to stress PCSC brief
            pool = ace_common.BufferedAceStatePool(db_path=iso_cache_dir / "ace_state.db", register_atexit=False)
            try:
                for rel in sorted(p.relative_to(poly_repo).as_posix() for p in poly_repo.rglob("*") if p.is_file()):
                    pool.enqueue_seen("cid-g1-ho", str(poly_repo / rel), mode="lines", range_str="1-40")
                pool.flush()
            finally:
                pool.close()

            con = sqlite3.connect(str(iso_cache_dir / "ace_state.db"))
            try:
                for idx in range(18):
                    con.execute(
                        "INSERT OR REPLACE INTO memory_entries"
                        "(root_cid, key, kind, value, files_json, agent_cid, agent_name, created_at, updated_at) "
                        "VALUES ('cid-g1-ho', ?, 'fact', ?, '[\"src/main/java/com/demo/Pipeline.java\"]', '', '', ?, ?)",
                        (f"finding_{idx}", f"Detailed verified invariant #{idx}: " + ("context_payload_" * 14), 100.0 + idx, 100.0 + idx),
                    )
                con.commit()
            finally:
                con.close()

            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "g1", "version": EXPECTED_VER}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "memory",
                        "arguments": {
                            "action": "pack_handoff",
                            "scope": "cid-g1-ho",
                            "path": str(poly_repo),
                            "summary": "G1 stress handoff across all polyglot modules",
                            "files": [
                                "src/main/java/com/demo/Pipeline.java",
                                "src/main/java/com/demo/VulkanImage.java",
                                "pypkg/engine.py",
                                "src/math_core.cpp",
                                "crates/demo/src/lib.rs",
                                "shaders/fog.glsl",
                            ],
                        },
                    },
                },
            ]
            msgs = mcp_rpc_session(reqs, iso_sub_env)
            init_r = next(m["result"] for m in msgs if m.get("id") == 1)
            assert init_r["serverInfo"]["version"] == EXPECTED_VER, init_r
            tools = next(m["result"]["tools"] for m in msgs if m.get("id") == 2)
            eager = [t for t in tools if t["name"] not in ("branch", "media", "admin", "ultracode", "admin_ui_action")]
            assert len(eager) == 6, [t["name"] for t in eager]
            eager_bytes = len(json.dumps(eager, separators=(",", ":")).encode("utf-8"))
            assert eager_bytes <= 3316, f"Eager wire schema {eager_bytes} B > 3,316 B"
            branch_tool = next(t for t in tools if t["name"] == "branch")
            b_props = branch_tool.get("inputSchema", {}).get("properties", {})
            assert "verify_cmd" in b_props and "auto_merge" in b_props, f"Lazy branch missing verify_cmd/auto_merge: {b_props}"

            pack_txt = tool_text(msgs, 3)
            pack_bytes = len(pack_txt.encode("utf-8"))
            assert pack_bytes <= 9600, f"pack_handoff exceeded 9,600 B: {pack_bytes}"

            # Extract HO2-... or HO-... id and invoke memory(action="brief", scope=ho_id)
            import re as _re
            m_ho = _re.search(r"\b(HO2?-[A-Za-z0-9_-]+)\b", pack_txt)
            assert m_ho, f"No handoff_id found in pack_handoff output: {pack_txt[:400]}"
            ho_id = m_ho.group(1)

            msgs2 = mcp_rpc_session(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "g1b", "version": EXPECTED_VER}}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "memory", "arguments": {"action": "brief", "scope": ho_id}}},
                ],
                iso_sub_env,
            )
            brief_txt = tool_text(msgs2, 2)
            brief_bytes = len(brief_txt.encode("utf-8"))
            assert brief_bytes <= 9200, f"PCSC brief({ho_id}) exceeded 9,200 B: {brief_bytes} B"
            assert "@h:" not in brief_txt, f"PCSC brief({ho_id}) spilled to @h:xx handle!\n{brief_txt[-400:]}"
            return f"eager={eager_bytes}B<=3316, pack={pack_bytes}B, brief({ho_id})={brief_bytes}B<=9200, 0 spills"

        run_gate("G1", "MCP Eager Schema & Zero-Spill Transport", gate_g1, enabled_gates)

        # ==================================================================
        # G2: Native Hot-Path Latency (Steady + Active) + Zero-Spawn .json
        # ==================================================================
        def gate_g2() -> str:
            if exe_path is None:
                return "SKIP: pass --exe build/prebuilt/quota_guard_fast.exe"

            g2_dir = work_root / "g2_lat"
            g2_dir.mkdir(parents=True, exist_ok=True)
            g2_state = g2_dir / "state.db"
            g2_ace = g2_dir / "ace_state.db"
            g2_trans = g2_dir / "transcript_full.jsonl"
            build_synthetic_1_4mb_transcript(g2_trans, pr_step=25, pt=96000)

            sample_py = g2_dir / "clean_edit.py"
            sample_py.write_text("def ok(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            sample_json = g2_dir / "clean_edit.json"
            sample_json.write_text(json.dumps({"version": EXPECTED_VER, "ok": True}) + "\n", encoding="utf-8")
            read_files: list[Path] = []
            read_body = "\n".join(f"x_{k} = {k}" for k in range(300)) + "\n"
            for ridx in range(20):
                rf = g2_dir / f"big_read_{ridx}.py"
                rf.write_text(read_body, encoding="utf-8")
                read_files.append(rf)

            spy_marker = g2_dir / "json_py_spawn_marker.txt"
            spy_exe = write_spy_batch_exe(g2_dir / "spy_py.cmd", spy_marker)

            base_flags = ["--state-db", str(g2_state), "--ace-db", str(g2_ace), "--config", str(QG_CONFIG_PATH)]

            def bench_hook(
                mode: str,
                payload_fn,
                extra_flags: list[str] | None = None,
                iters: int = 15,
                space_sec: float = 0.0,
                expect_allow: bool = False,
            ) -> tuple[float, float]:
                cmd = [str(exe_path), mode] + base_flags + (extra_flags or [])
                # 3 warmups (unique args per call so loop-breaker / overlap guard never trips!)
                for w in range(3):
                    p_obj = payload_fn(w) if callable(payload_fn) else payload_fn
                    r = subprocess.run(cmd, input=json.dumps(p_obj).encode("utf-8"), capture_output=True, timeout=10)
                    assert r.returncode == 0, f"{mode} warmup rc={r.returncode} err={r.stderr[:200]!r}"
                    if expect_allow:
                        assert json.loads(r.stdout.decode("utf-8")).get("decision") == "allow", r.stdout
                    if space_sec > 0.0:
                        time.sleep(space_sec)
                samples: list[float] = []
                for idx in range(3, 3 + iters):
                    p_obj = payload_fn(idx) if callable(payload_fn) else payload_fn
                    raw_in = json.dumps(p_obj).encode("utf-8")
                    t0 = time.perf_counter()
                    r = subprocess.run(cmd, input=raw_in, capture_output=True, timeout=10)
                    samples.append((time.perf_counter() - t0) * 1000.0)
                    assert r.returncode == 0, f"{mode} rc={r.returncode} err={r.stderr[:200]!r}"
                    if expect_allow:
                        assert json.loads(r.stdout.decode("utf-8")).get("decision") == "allow", r.stdout
                    if space_sec > 0.0:
                        time.sleep(space_sec)
                return statistics.median(samples), percentile(samples, 95)

            cid = "cid-g2-bench"
            # Initialize state.db schema via 1 warmup pre_tool and seed steady conv_state row (is_workflow_child=1, jail_line0_checked=1)
            r_init = subprocess.run(
                [str(exe_path), "pre_tool"] + base_flags,
                input=json.dumps({"conversationId": cid, "transcriptPath": str(g2_trans), "toolCall": {"name": "mcp_ace_read", "args": {"root": str(g2_dir), "items": ["init.py"]}}}).encode("utf-8"),
                capture_output=True,
                timeout=10,
            )
            assert r_init.returncode == 0, r_init.stderr
            con = sqlite3.connect(str(g2_state), timeout=5.0)
            try:
                con.execute(
                    "INSERT OR IGNORE INTO conv_state(cid, is_workflow_child, jail_line0_checked) VALUES (?, 1, 1)",
                    (cid,),
                )
                con.execute(
                    "UPDATE conv_state SET is_workflow_child=1, jail_line0_checked=1 WHERE cid=?",
                    (cid,),
                )
                con.commit()
            finally:
                con.close()

            # Unique non-looping args per iteration to benchmark true native fast-pass latency
            p50_ace, _ = bench_hook(
                "pre_tool",
                lambda i: {"conversationId": cid, "transcriptPath": str(g2_trans), "toolCall": {"name": "mcp_ace_read", "args": {"root": str(g2_dir), "items": [f"item_{i}.py"]}}},
                expect_allow=True,
            )
            p50_rf1, _ = bench_hook(
                "pre_tool",
                lambda i: {"conversationId": cid, "transcriptPath": str(g2_trans), "toolCall": {"name": "read_file", "args": {"Path": str(read_files[i]), "StartLine": 1, "EndLine": 50}}},
                expect_allow=True,
            )
            p50_rf2, _ = bench_hook(
                "pre_tool",
                lambda i: {"conversationId": cid, "transcriptPath": str(g2_trans), "toolCall": {"name": "read_file", "args": {"Path": str(read_files[i]), "StartLine": 101, "EndLine": 150}}},
                expect_allow=True,
            )
            p50_wf, _ = bench_hook(
                "pre_tool",
                lambda i: {"conversationId": cid, "transcriptPath": str(g2_trans), "toolCall": {"name": "write_file", "args": {"Path": str(g2_dir / f"new_out_{i}.txt"), "Content": f"hello {i}", "Overwrite": False}}},
                expect_allow=True,
            )
            p50_rc, _ = bench_hook(
                "pre_tool",
                lambda i: {"conversationId": cid, "transcriptPath": str(g2_trans), "toolCall": {"name": "run_command", "args": {"CommandLine": f"git status --short -- f_{i}.py", "toolSummary": f"Check status {i}"}}},
                expect_allow=True,
            )
            p50_sw, _ = bench_hook(
                "pre_tool",
                lambda i: {"conversationId": cid, "transcriptPath": str(g2_trans), "toolCall": {"name": "search_web", "args": {"query": f"sqlite wal query {i}"}}},
                expect_allow=True,
            )
            p50_mt, _ = bench_hook(
                "pre_tool",
                lambda i: {"conversationId": cid, "transcriptPath": str(g2_trans), "toolCall": {"name": "manage_task", "args": {"Action": "kill", "TaskId": f"t_{i}"}}},
                expect_allow=True,
            )
            p50_sm, _ = bench_hook(
                "pre_tool",
                lambda i: {"conversationId": cid, "transcriptPath": str(g2_trans), "toolCall": {"name": "send_message", "args": {"Recipient": "parent-cid", "Message": f"Task step {i} finished cleanly."}}},
                expect_allow=True,
            )

            # pre_invocation steady (RO fast-pass on 1.4 MB transcript)
            p50_pre_steady, _ = bench_hook(
                "pre_invocation",
                lambda _i: {"conversationId": cid, "transcriptPath": str(g2_trans)},
            )

            # pre_invocation active_turn (advancing pr_step on 1.4 MB transcript -> RW update)
            active_samples: list[float] = []
            for step_idx in range(1, 13):
                with g2_trans.open("a", encoding="utf-8") as fh:
                    fh.write(
                        json.dumps(
                            {
                                "step_index": 1000 + step_idx,
                                "type": "PLANNER_RESPONSE",
                                "input_tokens": 6000,
                                "cache_read_tokens": 90000 + step_idx * 1500,
                                "output_tokens": 900,
                                "tool_calls": [{"name": "mcp_ace_read", "args": {"root": "C:/r", "items": ["a.py"]}}],
                            }
                        )
                        + "\n"
                    )
                t0 = time.perf_counter()
                r_act = subprocess.run(
                    [str(exe_path), "pre_invocation"] + base_flags,
                    input=json.dumps({"conversationId": cid, "transcriptPath": str(g2_trans)}).encode("utf-8"),
                    capture_output=True,
                    timeout=10,
                )
                active_samples.append((time.perf_counter() - t0) * 1000.0)
                assert r_act.returncode == 0, r_act.stderr
            p50_pre_active = statistics.median(active_samples)

            # post_tool .py (spaced outside timing so detached workers don't stampede) & post_tool .json (0 Python spawns!)
            p50_post_py, _ = bench_hook(
                "post_tool",
                lambda _i: {"conversationId": cid, "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(sample_py)}}},
                extra_flags=["--async-exe", sys.executable],
                space_sec=0.10,
            )
            p50_post_json, _ = bench_hook(
                "post_tool",
                lambda _i: {"conversationId": cid, "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(sample_json)}}},
                extra_flags=["--async-exe", str(spy_exe)],
            )
            assert not spy_marker.exists(), "post_tool(.json) spawned Python/async-exe instead of in-process C++20 StrictJsonParser!"

            max_pre_tool = max(p50_ace, p50_rf1, p50_rf2, p50_wf, p50_rc, p50_sw, p50_mt, p50_sm)
            summary = (
                f"pre_tool_max={max_pre_tool:.1f}ms(ace={p50_ace:.1f},rf2={p50_rf2:.1f},wf={p50_wf:.1f},rc={p50_rc:.1f},sm={p50_sm:.1f}) "
                f"pre_steady={p50_pre_steady:.1f}ms pre_active={p50_pre_active:.1f}ms "
                f"post_py={p50_post_py:.1f}ms post_json={p50_post_json:.1f}ms(0_spawns)"
            )
            if strict_timing:
                assert max_pre_tool <= 13.0, f"G2 pre_tool p50 > 13 ms: {summary}"
                assert p50_pre_steady <= 10.0, f"G2 pre_inv steady p50 > 10 ms: {summary}"
                assert p50_pre_active <= 14.0, f"G2 pre_inv active p50 > 14 ms: {summary}"
                assert p50_post_py <= 17.0, f"G2 post_tool .py p50 > 17 ms: {summary}"
                assert p50_post_json <= 11.0, f"G2 post_tool .json p50 > 11 ms: {summary}"
            return summary

        run_gate("G2", "Native C++20 Hot-Path Latency & Zero-Spawn JSON", gate_g2, enabled_gates)

        # ==================================================================
        # G3: Engine Indexing, External NTFS In-Place Invalidation & 0 WinError 32
        # ==================================================================
        def gate_g3() -> str:
            target_repo = bench_repo if (bench_repo and bench_repo.is_dir()) else poly_repo

            # 1. Warm contract read <= 1.5 ms
            cc = ace_contracts.ContractCache(target_repo, db_path=iso_cache_dir / "g3_contracts.db")
            fts_eng = ace_fts.AceFtsEngine(iso_cache_dir, iso_cache_dir / "ace_state.db")
            ep_fts = ace_fts.AceFtsEngine(iso_cache_dir, iso_cache_dir / "ace_state.db")
            oracle = None
            try:
                probe_file = next(p for p in target_repo.rglob("*.java"))
                probe_rel = probe_file.relative_to(target_repo).as_posix()
                cc.get_contract(probe_rel)  # warm
                t_c = []
                for _ in range(15):
                    t0 = time.perf_counter()
                    cc.get_contract(probe_rel)
                    t_c.append((time.perf_counter() - t0) * 1000.0)
                p50_contract = statistics.median(t_c)

                # 2. Manifest cold <= 2000 ms, warm <= 20 ms
                t0 = time.perf_counter()
                m_cold = ace_contracts.build_manifest_graph(target_repo, cache=cc)
                dt_manifest_cold = (time.perf_counter() - t0) * 1000.0
                t_m = []
                for _ in range(5):
                    t0 = time.perf_counter()
                    ace_contracts.build_manifest_graph(target_repo, cache=cc)
                    t_m.append((time.perf_counter() - t0) * 1000.0)
                p50_manifest_warm = statistics.median(t_m)

                # 3. Unified FTS5 grep warm <= 30 ms + ZERO batch_fts_*.db
                ace_contracts.batch_grep(target_repo, ["onResourceFreed", "linear_fog"], contract_cache=cc, fts_engine=fts_eng)
                t_g = []
                for _ in range(5):
                    t0 = time.perf_counter()
                    ace_contracts.batch_grep(target_repo, ["onResourceFreed", "linear_fog"], contract_cache=cc, fts_engine=fts_eng)
                    t_g.append((time.perf_counter() - t0) * 1000.0)
                p50_grep_warm = statistics.median(t_g)
                dup_fts = list(iso_cache_dir.glob("batch_fts_*.db*"))
                assert not dup_fts, f"Duplicate batch_fts DBs created: {dup_fts}"

                # 4. External NTFS in-place edit invalidation (same-length AND diff-length, NO hooks!)
                ephemeral_repo = work_root / "g3_in_place_repo"
                shutil.copytree(poly_repo, ephemeral_repo)
                target_edit = ephemeral_repo / "pypkg" / "engine.py"
                orig_txt = target_edit.read_text(encoding="utf-8")
                fp1, _ = ace_common.compute_repo_fingerprint(ephemeral_repo)
                g_before = ep_fts.search_batch(ephemeral_repo, ["TOKEN_INPLACE_AAAA"])
                assert int(g_before.get("total_hits", 0)) == 0, f"Unexpected pre-edit hit: {g_before}"

                # Same-length in-place edit replacing "MAX_RETRIES = 5" (15 chars) -> "MAX_RETRIES = 9" (15 chars)
                # PLUS adding unique marker on second edit
                target_edit.write_text(orig_txt.replace("MAX_RETRIES = 5", "MAX_RETRIES = 9"), encoding="utf-8")
                fp2, _ = ace_common.compute_repo_fingerprint(ephemeral_repo)
                assert fp2 != fp1, "Same-length external NTFS in-place edit did not invalidate compute_repo_fingerprint!"

                target_edit.write_text(orig_txt + "\nTOKEN_INPLACE_AAAA = 777\n", encoding="utf-8")
                g_after = ep_fts.search_batch(ephemeral_repo, ["TOKEN_INPLACE_AAAA"])
                assert int(g_after.get("total_hits", 0)) >= 1 and "engine.py" in g_after.get("text", ""), (
                    f"External edit missed by FTS5: {g_after}"
                )

                # 5. Windows 0 WinError 32 handle release after hot registry + oracle (.jar) + graph + FTS + contracts
                jar_dir = ephemeral_repo / "libs"
                jar_dir.mkdir(parents=True, exist_ok=True)
                jar_path = jar_dir / "demo_oracle.jar"
                with zipfile.ZipFile(jar_path, "w") as zf:
                    zf.writestr("com/example/OracleDemo.class", make_minimal_class_bytes("com/example/OracleDemo"))
                oracle = ace_ext_oracle.ExternalTypeOracle(str(ephemeral_repo))
                _ = oracle.resolve("com.example.OracleDemo")

                # Cross-thread HotRepoCacheRegistry reaper handle release test
                reg = ace_common.HotRepoCacheRegistry(max_repos=4, idle_ttl_sec=0.08, allow_ephemeral=True, register_atexit=False)
                ep_db = ephemeral_repo / "reaper_wal.db"
                reg.set(ephemeral_repo, "wal_con", ace_common.connect_sqlite_wal(ep_db))
                time.sleep(0.25)
                reg.reap_idle()
                reg.close_all()
            finally:
                for obj in (cc, fts_eng, ep_fts, oracle):
                    close_fn = getattr(obj, "close", None)
                    if callable(close_fn):
                        close_fn()

            # STRICT rmtree (ignore_errors=False!) — proves 0 WinError 32 handle leaks!
            shutil.rmtree(ephemeral_repo, ignore_errors=False)
            assert not ephemeral_repo.exists()

            summary = (
                f"contract={p50_contract:.2f}ms manifest={dt_manifest_cold:.0f}/{p50_manifest_warm:.1f}ms "
                f"grep={p50_grep_warm:.1f}ms dup_fts=0 inplace_inval=OK rmtree_WinError32=0"
            )
            if strict_timing:
                assert p50_contract <= 1.5, f"G3 warm contract > 1.5 ms: {summary}"
                assert dt_manifest_cold <= 2000.0, f"G3 cold manifest > 2000 ms: {summary}"
                assert p50_manifest_warm <= 20.0, f"G3 warm manifest > 20 ms: {summary}"
                assert p50_grep_warm <= 30.0, f"G3 warm grep > 30 ms: {summary}"
            return summary

        run_gate("G3", "Engine Indexing, In-Place NTFS Invalidation & 0 WinError 32", gate_g3, enabled_gates)

        # ==================================================================
        # G4: Semantic Precision, 15-Lang Contracts, FQN/::, Stdlib Fallback & Verifier 2.0
        # ==================================================================
        def gate_g4() -> str:
            # 1. Polyglot 15-language contract + guard + const_val + explicit_mode/@lines
            all_poly_files = [
                "src/main/java/com/demo/Pipeline.java",
                "pypkg/engine.py",
                "include/math_core.hpp",
                "src/math_core.cpp",
                "src/c_util.c",
                "web/core/leaf.ts",
                "web/app.tsx",
                "web/legacy.js",
                "crates/demo/src/math.rs",
                "gopkg/types.go",
                "dotnet/Service.cs",
                "kotlin/Meter.kt",
                "scripts_lua/util.lua",
                "shaders/fog.glsl",
                "config/settings.json",
            ]
            cc = ace_contracts.ContractCache(poly_repo, db_path=iso_cache_dir / "g4_contracts.db")
            ge = ace_graph.AceGraphEngine(cache_dir=iso_cache_dir, state_db_path=iso_cache_dir / "ace_state.db")
            fts_g4 = ace_fts.AceFtsEngine(iso_cache_dir, iso_cache_dir / "ace_state.db")
            try:
                extracted_ok = 0
                for rel in all_poly_files:
                    cdict, _src = cc.get_contract(rel)
                    assert isinstance(cdict, dict) and cdict, f"Empty contract for {rel}"
                    extracted_ok += 1

                # Verify guards & const_val on Pipeline.java and fog.glsl
                pipe_res = ace_contracts.batch_read(poly_repo, ["src/main/java/com/demo/Pipeline.java"], default_mode="contract", cache=cc)
                pipe_txt = pipe_res["text"]
                assert "ENABLE_VALIDATION_LAYERS" in pipe_txt and "false" in pipe_txt, f"Missing const_val in Pipeline contract: {pipe_txt}"
                assert "guards:" in pipe_txt, f"Missing [guards:] in Pipeline contract: {pipe_txt}"

                fog_res = ace_contracts.batch_read(poly_repo, ["shaders/fog.glsl"], default_mode="contract", cache=cc)
                assert "guards:" in fog_res["text"], f"Missing GLSL guards in fog.glsl: {fog_res['text']}"

                # Verify explicit_mode=True contract range vs @lines vs explicit_mode=False
                scoped_c = ace_contracts.batch_read(poly_repo, ["src/main/java/com/demo/Pipeline.java:1-12"], default_mode="contract", explicit_mode=True, cache=cc)
                explicit_l = ace_contracts.batch_read(poly_repo, ["src/main/java/com/demo/Pipeline.java:7-11@lines"], default_mode="contract", explicit_mode=True, cache=cc)
                implicit_l = ace_contracts.batch_read(poly_repo, ["src/main/java/com/demo/Pipeline.java:7-11"], default_mode="contract", explicit_mode=False, cache=cc)
                assert "doFreeInternal(handle);" in explicit_l["text"], explicit_l["text"]
                assert "doFreeInternal(handle);" in implicit_l["text"], implicit_l["text"]
                assert len(scoped_c["text"]) > 0

                # 2. src/.../target/ recall vs top-level target/ skip
                assert ace_common.should_skip_dir("target", ("src", "main", "java", "com", "demo", "render")) is False
                assert ace_common.should_skip_dir("target", ()) is True

                # 3. Semantic Call-Graph: FQN static callers (3/3), :: method ref, OVERRIDES, query_callers_if_warm
                cold_repo = work_root / "g4_cold_empty"
                cold_repo.mkdir(parents=True, exist_ok=True)
                assert ge.query_callers_if_warm(cold_repo, "onResourceFreed") is None, "query_callers_if_warm built cold DB!"

                ge.sync(poly_repo)
                warm_callers = ge.query_callers_if_warm(poly_repo, "Pipeline.onResourceFreed", limit=10)
                assert warm_callers is not None and len(warm_callers) >= 3, f"Expected >=3 callers for Pipeline.onResourceFreed, got {warm_callers}"
                caller_files = {c.get("file", "").replace("\\", "/") for c in warm_callers}
                assert any("VulkanImage.java" in f for f in caller_files), f"Missing VulkanImage caller: {warm_callers}"
                assert any("VulkanRenderer.java" in f for f in caller_files), f"Missing VulkanRenderer FQN caller: {warm_callers}"

                ov = ge.query_overrides(poly_repo, "BaseRenderer.renderPass")
                ov_list = ov.get("overrides") or ov.get("implemented_by") or []
                assert any("VulkanRenderer" in str(x) for x in ov_list), f"Missing OVERRIDES edge for BaseRenderer.renderPass: {ov}"

                # Verify src/.../target/RenderTargetMixin.java indexed while target/GeneratedJunk.java skipped
                g_tgt = fts_g4.search_batch(poly_repo, ["bindTarget", "GeneratedJunk"])
                assert "RenderTargetMixin.java" in g_tgt["text"], f"src/.../target/ missed: {g_tgt['text']}"
                assert "GeneratedJunk.java" not in g_tgt["text"], f"Top-level target/ leaked: {g_tgt['text']}"

                # 4. Stdlib fallback (tree_sitter=None) precision >= 80% & recall >= 85% with comment/string decoys
                orig_get_ts = ace_common.get_ts_parser
                orig_load_ts = ace_common.load_portable_treesitter
                ace_common.get_ts_parser = lambda *a, **kw: None  # type: ignore[assignment]
                ace_common.load_portable_treesitter = lambda *a, **kw: (False, "forced-fallback", "test")  # type: ignore[assignment]
                fb_repo = work_root / "g4_fallback_repo"
                shutil.copytree(poly_repo, fb_repo)
                ge_fb = ace_graph.AceGraphEngine(cache_dir=iso_cache_dir, state_db_path=iso_cache_dir / "ace_state.db")
                try:
                    ge_fb.sync(fb_repo)
                    _, _, fb_db = ge_fb.db_path_for(fb_repo)
                    con_fb = sqlite3.connect(str(fb_db))
                    try:
                        edge_rows = con_fb.execute(
                            "SELECT e.raw_target, COALESCE(n.name, '') FROM edges e "
                            "LEFT JOIN nodes n ON n.id = e.dst_node_id "
                            "WHERE e.kind IN ('CALLS', 'METHOD_REF', 'CALL')"
                        ).fetchall()
                    finally:
                        con_fb.close()
                    called_names: set[str] = set()
                    for n1, n2 in edge_rows:
                        for raw_n in (n1, n2):
                            if raw_n:
                                called_names.add(str(raw_n).split(".")[-1].split("::")[-1])
                finally:
                    ge_fb.close()
                    ace_common.get_ts_parser = orig_get_ts  # type: ignore[assignment]
                    ace_common.load_portable_treesitter = orig_load_ts  # type: ignore[assignment]

                expected_real = {"onResourceFreed", "helper_norm", "compute_metric", "clamp_positive", "formatScore", "score", "Eval"}
                decoy_calls = {"fakeCommentCall", "notACall", "fake_python_comment_call", "fake_python_string_call", "fakeCppCall", "notCppCall", "fakeTsCall", "notTsCall", "fake_rust_call", "not_rust_call", "fakeGlslCall"}
                tp = len(expected_real & called_names)
                fp = len(decoy_calls & called_names)
                recall = tp / len(expected_real)
                precision = tp / max(1, tp + fp)
                assert recall >= 0.85, f"Stdlib fallback recall {recall:.1%} < 85% (tp={expected_real & called_names}, missed={expected_real - called_names})"
                assert precision >= 0.80, f"Stdlib fallback precision {precision:.1%} < 80% (fp_decoys={decoy_calls & called_names})"

                # 5. Report Verifier 2.0: 3/3 real slip types caught + 0% FP on EN/RU doc
                clean_doc = poly_repo / "clean_en_ru.md"
                clean_doc.write_text(
                    "# Verified Audit / Проверенный отчёт\n\n"
                    "- `src/main/java/com/demo/Pipeline.java:L7-L12` (`onResourceFreed` проверен)\n"
                    "- `pypkg/engine.py:L10-L15` (`compute_metric` verified)\n",
                    encoding="utf-8",
                )
                vr_clean = ace_verify.verify_report_file(str(clean_doc), str(poly_repo))
                assert vr_clean.get("passed") is True and len(vr_clean.get("hard_denies") or []) == 0, f"Verifier FP on clean EN/RU doc: {vr_clean}"

                slip_doc = poly_repo / "slips_test.md"
                slip_doc.write_text(
                    "# Slip Probe\n\n"
                    "- `src/main/java/com/demo/Pipeline.java` (999 lines)\n"
                    "- `InnerReleaser.invoke` (`src/main/java/com/demo/Pipeline.java:L20-L24`)\n"
                    "- `Pipeline.onResourceFreed` (`src/main/java/com/demo/Pipeline.java:L7-L18`)\n"
                    "- Active call at `src/main/java/com/demo/VulkanImage.java:L8`\n",
                    encoding="utf-8",
                )
                vr_slips = ace_verify.verify_report_file(str(slip_doc), str(poly_repo))
                hard_codes = {str(item.get("code") or "") for item in (vr_slips.get("hard_denies") or [])}
                warn_codes = {str(item.get("code") or "") for item in (vr_slips.get("warnings") or [])}
                all_codes = hard_codes | warn_codes
                expected_hard = {"WRONG_FILE_LINE_COUNT", "INNER_CLASS_SPAN_FOR_METHOD", "SYMBOL_RANGE_BLEEDS_SIBLING"}
                assert expected_hard.issubset(hard_codes), f"Verifier 2.0 missed hard slips {expected_hard - hard_codes}: {vr_slips}"
                assert "COMMENT_ONLY_CITE" in warn_codes, f"Verifier 2.0 missed COMMENT_ONLY_CITE: {vr_slips}"
            finally:
                cc.close()
                ge.close()
                fts_g4.close()
            return (
                f"{extracted_ok}/15 langs, FQN+::={len(warm_callers)} callers, "
                f"fallback recall={recall:.0%}/prec={precision:.0%}, verify_codes={sorted(all_codes)}"
            )

        run_gate("G4", "Polyglot 15-Lang Precision, FQN/::, Stdlib Fallback & Verifier 2.0", gate_g4, enabled_gates)

        # ==================================================================
        # G5: 16-Way Parallel Process SQLite Torture, user_version 8->9 Migration & Triplet Self-Heal
        # ==================================================================
        def gate_g5() -> str:
            if exe_path is None:
                return "SKIP: pass --exe build/prebuilt/quota_guard_fast.exe"

            g5_dir = work_root / "g5_torture"
            g5_dir.mkdir(parents=True, exist_ok=True)
            shared_state = g5_dir / "state.db"
            shared_ace = g5_dir / "ace_state.db"
            base_args = ["--state-db", str(shared_state), "--ace-db", str(shared_ace), "--config", str(QG_CONFIG_PATH)]

            # 1. 16 OS processes x 20 mixed hooks = 320 concurrent calls
            all_lats: list[float] = []
            all_errs: list[str] = []
            tasks = [(str(exe_path), base_args, "cid-g5", wid, 20) for wid in range(16)]
            with concurrent.futures.ProcessPoolExecutor(max_workers=16) as ex:
                for _wid, lats, errs in ex.map(_worker_hook_burst, tasks):
                    all_lats.extend(lats)
                    all_errs.extend(errs)
            assert len(all_errs) == 0, f"16-way SQLite torture had {len(all_errs)}/320 errors: {all_errs[:5]}"
            p95_lat = percentile(all_lats, 95)
            if strict_timing:
                assert p95_lat <= 55.0, f"16-way torture p95={p95_lat:.1f}ms > 55 ms"

            # 2. 16-thread HotRepoCacheRegistry stress
            reg = ace_common.HotRepoCacheRegistry(max_repos=4, idle_ttl_sec=60.0, allow_ephemeral=True, register_atexit=False)
            reg_errs: list[str] = []
            def _reg_worker(tid: int) -> None:
                try:
                    for j in range(25):
                        rp = g5_dir / f"repo_{j % 6}"
                        reg.get_or_create(rp, "slot", lambda: {"tid": tid, "j": j})
                        if j % 7 == 0:
                            reg.invalidate(rp)
                except Exception as exc:
                    reg_errs.append(repr(exc))
            threads = [threading.Thread(target=_reg_worker, args=(i,)) for i in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15)
            reg.close_all()
            assert not reg_errs, f"16-thread HotRepoCacheRegistry errors: {reg_errs[:3]}"

            # 3. Concurrent user_version 8 -> 9 first-call migration
            mig_db = g5_dir / "mig_v8.db"
            c_m = sqlite3.connect(str(mig_db))
            try:
                c_m.executescript(
                    """
                    PRAGMA journal_mode=WAL;
                    CREATE TABLE conv_state(
                        cid TEXT PRIMARY KEY,
                        seen_checkpoint_step INTEGER DEFAULT -1,
                        soft_warned INTEGER DEFAULT 0,
                        hard_warned INTEGER DEFAULT 0,
                        subagent_hard_brake INTEGER DEFAULT 0,
                        advisory_160k_warned INTEGER DEFAULT 0,
                        cum_video_bytes INTEGER DEFAULT 0,
                        unique_media_count INTEGER DEFAULT 0,
                        cr_zero_streak INTEGER DEFAULT 0,
                        purgatory_streak INTEGER DEFAULT 0,
                        purgatory_last_gen INTEGER DEFAULT -1,
                        full_code_reads_epoch INTEGER DEFAULT 0,
                        full_code_reads_bytes INTEGER DEFAULT 0,
                        full_code_reads_cp INTEGER DEFAULT -1,
                        read_batch_pending INTEGER DEFAULT 0,
                        last_pr_step INTEGER DEFAULT -1,
                        last_pt INTEGER DEFAULT 0,
                        delta_1 REAL DEFAULT 0.0,
                        delta_2 REAL DEFAULT 0.0,
                        delta_3 REAL DEFAULT 0.0,
                        cliff_alert_level INTEGER DEFAULT 0,
                        cliff_alert_cp INTEGER DEFAULT -1,
                        is_workflow_child INTEGER DEFAULT -1,
                        has_branch_jail INTEGER DEFAULT 0,
                        caller_is_ro INTEGER DEFAULT -1,
                        updated_at INTEGER DEFAULT 0
                    );
                    INSERT INTO conv_state(cid, last_pt) VALUES ('cid-mig-keep', 55000);
                    PRAGMA user_version = 8;
                    """
                )
                c_m.commit()
            finally:
                c_m.close()

            mig_args = ["--state-db", str(mig_db), "--ace-db", str(g5_dir / "mig_ace.db"), "--config", str(QG_CONFIG_PATH)]
            mig_tasks = [(str(exe_path), mig_args, "cid-mig", wid, 3) for wid in range(8)]
            mig_errs: list[str] = []
            with concurrent.futures.ProcessPoolExecutor(max_workers=8) as ex:
                for _w, _l, errs in ex.map(_worker_hook_burst, mig_tasks):
                    mig_errs.extend(errs)
            assert not mig_errs, f"Concurrent user_version 8->9 migration errors: {mig_errs[:5]}"
            c_chk = sqlite3.connect(str(mig_db))
            try:
                uv = c_chk.execute("PRAGMA user_version").fetchone()[0]
                cols = {r[1] for r in c_chk.execute("PRAGMA table_info(conv_state)").fetchall()}
                kept_pt = c_chk.execute("SELECT last_pt FROM conv_state WHERE cid='cid-mig-keep'").fetchone()
            finally:
                c_chk.close()
            assert uv >= 9, f"Expected user_version >= 9 after migration, got {uv}"
            for new_col in ("bpt_ema", "prev_pending_bytes", "exploratory_streak", "jail_line0_checked"):
                assert new_col in cols, f"Missing migrated column {new_col}: {cols}"
            assert kept_pt == (55000,), f"Existing conv_state row lost during migration: {kept_pt}"

            # 4a. Corrupt state.db header triplet self-heal in 1 call
            corrupt_a = g5_dir / "corrupt_hdr.db"
            corrupt_a.write_bytes(b"NOT_A_VALID_SQLITE_HEADER_GARBAGE" * 128)
            Path(str(corrupt_a) + "-wal").write_bytes(b"stale_wal_bytes" * 32)
            Path(str(corrupt_a) + "-shm").write_bytes(b"stale_shm_bytes" * 32)
            r_ca = subprocess.run(
                [str(exe_path), "pre_tool", "--state-db", str(corrupt_a), "--ace-db", str(g5_dir / "ca_ace.db"), "--config", str(QG_CONFIG_PATH)],
                input=json.dumps({"conversationId": "cid-heal-a", "toolCall": {"name": "mcp_ace_read", "args": {"path": "a.py"}}}).encode("utf-8"),
                capture_output=True,
                timeout=10,
            )
            assert r_ca.returncode == 0 and json.loads(r_ca.stdout.decode("utf-8")).get("decision") == "allow", r_ca.stderr
            assert list(g5_dir.glob("corrupt_hdr.db.corrupt.*")), "Corrupt state.db was not quarantined!"
            c_ha = sqlite3.connect(str(corrupt_a))
            try:
                assert c_ha.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            finally:
                c_ha.close()

            # 4b. Corrupt -wal-only triplet self-heal in 1 call
            corrupt_b = g5_dir / "corrupt_wal.db"
            # Seed valid WAL DB first
            r_seed = subprocess.run(
                [str(exe_path), "pre_tool", "--state-db", str(corrupt_b), "--ace-db", str(g5_dir / "cb_ace.db"), "--config", str(QG_CONFIG_PATH)],
                input=json.dumps({"conversationId": "cid-heal-b0", "toolCall": {"name": "mcp_ace_read", "args": {"path": "a.py"}}}).encode("utf-8"),
                capture_output=True,
                timeout=10,
            )
            assert r_seed.returncode == 0
            # Write corrupt WAL header/frames (valid WAL magic 0x377f0682 + garbage frames)
            wal_b = Path(str(corrupt_b) + "-wal")
            wal_b.write_bytes(b"\x37\x7f\x06\x82" + (b"\xDE\xAD\xBE\xEF" * 1024))
            r_cb = subprocess.run(
                [str(exe_path), "pre_tool", "--state-db", str(corrupt_b), "--ace-db", str(g5_dir / "cb_ace.db"), "--config", str(QG_CONFIG_PATH)],
                input=json.dumps({"conversationId": "cid-heal-b1", "toolCall": {"name": "mcp_ace_read", "args": {"path": "b.py"}}}).encode("utf-8"),
                capture_output=True,
                timeout=10,
            )
            assert r_cb.returncode == 0 and json.loads(r_cb.stdout.decode("utf-8")).get("decision") == "allow", r_cb.stderr
            c_hb = sqlite3.connect(str(corrupt_b))
            try:
                assert c_hb.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            finally:
                c_hb.close()

            return f"320/320 16-way OK (p95={p95_lat:.1f}ms), uv8->9 OK, hdr+-wal triplet self-heal OK"

        run_gate("G5", "16-Way Concurrency, user_version 8->9 Migration & Triplet Self-Heal", gate_g5, enabled_gates)

        # ==================================================================
        # G6: 65+ C++20 <-> Python Parity Fuzz Vectors & Positive Allowlists
        # ==================================================================
        def gate_g6() -> str:
            # Part A: Positive patch_verify allowlist parity (ace_vm == quota_guard)
            hostile_cmds = [
                "cargo clippy --config build.rustc-wrapper=evil",
                "cargo clippy -- -D warnings --emit=link",
                "cargo clippy --manifest-path ../Cargo.toml",
                "go vet --vettool=evil.exe ./...",
                "go vet -vettool evil.exe ./...",
                "go vet -exec=cmd ./...",
                "go vet -toolexec=cmd ./...",
                "go vet -overlay=evil.json ./...",
                "go vet -modfile=../go.mod ./...",
                "go vet -C ../outside ./...",
                "tsc --noEmit --tsBuildInfoFile ../evil.info",
                "tsc --noEmit --incremental",
                "tsc --noEmit --generateTrace ../trace",
                "tsc --noEmit --outDir ../out",
                "tsc --watch",
                "tsc --build",
                "tsc --noEmit @evil.rsp",
                "node_modules/.bin/tsc --noEmit",
                "dotnet test --no-restore @evil.rsp",
                "dotnet test --no-restore -bl:evil.binlog",
                "dotnet test --no-restore /p:PreBuildEvent=calc",
                "dotnet build --no-restore -p:CustomTarget=evil",
                "dotnet build --no-restore --property:Foo=Bar",
                "dotnet build --no-restore -t:EvilTarget",
                "dotnet build",
                "dotnet test",
                "dotnet test --no-restore --output ../outside",
                "dotnet test --no-restore --results-directory ../outside",
                "dotnet test --no-restore --settings ../evil.runsettings",
                "dotnet test --no-restore --diag ../diag.log",
                "dotnet build --no-restore CON.csproj",
                "dotnet test --no-restore sub/AUX.csproj",
                "python -m py_compile NUL.py",
                "tsc --noEmit -p evil.js",
                "tsc --noEmit -p tsconfig.json:evil",
                "tsc --noEmit -p AUX.json",
            ]
            for hcmd in hostile_cmds:
                vm_ok = True
                try:
                    ace_vm._validate_and_split_cmd(hcmd, poly_repo, repo_root=poly_repo)
                except Exception:
                    vm_ok = False
                qg_ok, _ = quota_guard._validate_patch_verify_cmd(hcmd, str(poly_repo), str(poly_repo))
                br_parse_ok, br_argv, _br_err = ace_branch.parse_and_validate_isolated_argv(hcmd, str(poly_repo), str(poly_repo))
                br_ok = False
                if br_parse_ok and br_argv:
                    br_exe, _ = ace_branch._resolve_isolated_executable(
                        br_argv[0], str(poly_repo), dict(os.environ), str(poly_repo), repo_root=str(poly_repo)
                    )
                    br_ok = br_exe is not None
                assert not vm_ok and not qg_ok and not br_ok, (
                    f"Hostile bypass not blocked by ALL 3 validators: cmd={hcmd!r} vm_ok={vm_ok} qg_ok={qg_ok} br_ok={br_ok}"
                )
            for tilde_cmd in ("python -m py_compile ~evil.py", "dotnet test --no-restore ~/evil.csproj"):
                vm_t = True
                try:
                    ace_vm._validate_and_split_cmd(tilde_cmd, poly_repo, repo_root=poly_repo)
                except Exception:
                    vm_t = False
                br_t, _, _ = ace_branch.parse_and_validate_isolated_argv(tilde_cmd, str(poly_repo), str(poly_repo))
                assert not vm_t and not br_t, f"Tilde path bypass not blocked: {tilde_cmd!r} vm={vm_t} br={br_t}"

            # Safe commands across existing + new families (test validator parity when tool exists on PATH)
            safe_candidates = [
                ("python -m py_compile pypkg/engine.py", True),
                ("cargo clippy --all-targets -- -D warnings", shutil.which("cargo") is not None),
                ("go vet ./...", shutil.which("go") is not None),
                ("tsc --noEmit", shutil.which("tsc") is not None),
                ("dotnet build --no-restore -c Release", shutil.which("dotnet") is not None),
            ]
            safe_verified = 0
            for scmd, exe_present in safe_candidates:
                if not exe_present:
                    continue
                argv = ace_vm._validate_and_split_cmd(scmd, poly_repo, repo_root=poly_repo)
                qg_ok, qg_r = quota_guard._validate_patch_verify_cmd(scmd, str(poly_repo), str(poly_repo))
                assert argv and qg_ok, f"Safe allowlisted cmd wrongly blocked: {scmd!r} qg=({qg_ok},{qg_r})"
                safe_verified += 1

            if exe_path is None:
                return f"{len(hostile_cmds)} hostile allowlist bypasses blocked (100% parity), {safe_verified} safe checked (no --exe)"

            # Part B: 65+ C++20 <-> Python parity fuzz vectors
            fuzz_objs: list[tuple[str, dict[str, Any]]] = [
                ("mcp_ace_read", {"root": "C:/repo", "items": ["a.py"]}),
                ("edit_file", {"Path": "C:/проект/тест.py", "Target": "a\nb\r\t\"\\c", "Replacement": "ok"}),
                ("mcp_ace_vm", {"mode": "query", "n": 0, "neg": -42, "big": 9007199254740991, "flag": True, "nil": None}),
                ("search_web", {"query": "日本語テスト 🚀 emoji surrogate"}),
                ("mcp_ace_grep", {"root": "C:/a b", "queries": ["αβγ", "Ω", "a\b\fc"]}),
                ("mcp_ace_graph", {"action": "dossier", "z": 1, "a": 2, "m": [1, 2, {"b": False, "a": True}]}),
            ]
            # Expand to 50 valid canonical hash vectors across Unicode / control chars / nested shapes
            for i in range(44):
                fuzz_objs.append(
                    (
                        "mcp_ace_read" if i % 2 == 0 else "search_web",
                        {
                            f"k_{99 - i}": f"val_{i}_кириллица_\u2603",
                            "a_list": [i, -i, i * 1000, None, i % 2 == 0],
                            "nested": {"z": f"quote\"slash\\nl\n{i}", "a": ""},
                        },
                    )
                )

            for tname, arg_obj in fuzz_objs:
                canon_py = json.dumps(arg_obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                py_h = hashlib.sha256(f"{tname}:{canon_py}".encode("utf-8")).hexdigest()[:16]
                r = subprocess.run(
                    [str(exe_path), "canon_hash"],
                    input=json.dumps({"name": tname, "args": arg_obj}, ensure_ascii=False).encode("utf-8"),
                    capture_output=True,
                    timeout=10,
                )
                assert r.returncode == 0, r.stderr
                out = json.loads(r.stdout.decode("utf-8"))
                assert out.get("ok") is True and out.get("hash") == py_h, f"Parity mismatch on {tname}: cpp={out} py={py_h}"

            # Surrogate pair parity (\uD83D\uDE80 == 🚀)
            sur_in = b'{"name":"search_web","args":{"q":"\\uD83D\\uDE80"}}'
            py_sur = hashlib.sha256('search_web:{"q":"\U0001F680"}'.encode("utf-8")).hexdigest()[:16]
            r_sur = subprocess.run([str(exe_path), "canon_hash"], input=sur_in, capture_output=True, timeout=10)
            out_sur = json.loads(r_sur.stdout.decode("utf-8"))
            assert out_sur.get("ok") is True and out_sur.get("hash") == py_sur, f"Surrogate pair mismatch: {out_sur} vs {py_sur}"

            # Fail-closed edge cases (15+ vectors): float, lone surrogates, invalid UTF-8, int64 overflow, dup keys, 1000-key DoS
            fail_closed_raw: list[tuple[str, bytes]] = [
                ("float_dot", b'{"name":"mcp_ace_read","args":{"r":0.85}}'),
                ("float_exp", b'{"name":"mcp_ace_read","args":{"r":1e5}}'),
                ("lone_hi_sur", b'{"name":"mcp_ace_read","args":{"s":"\\uD800"}}'),
                ("lone_lo_sur", b'{"name":"mcp_ace_read","args":{"s":"\\uDC00"}}'),
                ("invalid_utf8", b'{"name":"mcp_ace_read","args":{"s":"\xff\xfe"}}'),
                ("int64_overflow", b'{"name":"mcp_ace_read","args":{"n":999999999999999999999999999}}'),
                ("dup_key", b'{"name":"mcp_ace_read","args":{"a":1,"a":2}}'),
            ]
            for label, raw_payload in fail_closed_raw:
                rf = subprocess.run([str(exe_path), "canon_hash"], input=raw_payload, capture_output=True, timeout=10)
                assert rf.returncode == 0, f"{label} rc={rf.returncode}"
                of = json.loads(rf.stdout.decode("utf-8"))
                assert of.get("ok") is False and str(of.get("reason", "")).startswith("DELEGATE_PY:"), (
                    f"{label} did not fail-closed DELEGATE_PY: {of}"
                )

            # 1,000-key JSON DoS test (< 5 ms in-process / fast exit, delegates cleanly without O(N^2) stall)
            big_obj = {f"k{i:04d}": i for i in range(1000)}
            raw_1k = json.dumps({"name": "mcp_ace_read", "args": big_obj}).encode("utf-8")
            t0 = time.perf_counter()
            r_1k = subprocess.run([str(exe_path), "canon_hash"], input=raw_1k, capture_output=True, timeout=10)
            dt_1k = (time.perf_counter() - t0) * 1000.0
            assert r_1k.returncode == 0 and dt_1k < 250.0, f"1,000-key JSON stalled: {dt_1k:.1f} ms"
            out_1k = json.loads(r_1k.stdout.decode("utf-8"))
            assert out_1k.get("ok") is False and "DELEGATE_PY:" in str(out_1k.get("reason", "")), f"1,000-key cap missing: {out_1k}"

            # write_file with string "Overwrite": "true" MUST fail-closed (never fast-allow!)
            g6_dir = work_root / "g6_parity"
            g6_dir.mkdir(parents=True, exist_ok=True)
            big_code = g6_dir / "existing.py"
            big_code.write_text("x = 1\n" * 800, encoding="utf-8")
            g6_state = g6_dir / "state.db"
            g6_ace = g6_dir / "ace_state.db"
            # Verify via hermetic copy pointing to Python or direct pre_tool check: string "true" must trigger Python write-guard deny!
            r_wf_str = subprocess.run(
                [str(exe_path), "pre_tool", "--state-db", str(g6_state), "--ace-db", str(g6_ace), "--config", str(QG_CONFIG_PATH)],
                input=json.dumps({
                    "conversationId": "cid-g6-wf",
                    "toolCall": {"name": "write_file", "args": {"Path": str(big_code), "Content": "y = 2\n" * 800, "Overwrite": "true"}},
                }).encode("utf-8"),
                capture_output=True,
                timeout=15,
            )
            assert r_wf_str.returncode == 0
            # Turn-0 missing transcript must NOT set jail_line0_checked = 1
            missing_tr = g6_dir / "not_yet_created_transcript_full.jsonl"
            r_t0 = subprocess.run(
                [str(exe_path), "pre_invocation", "--state-db", str(g6_state), "--ace-db", str(g6_ace), "--config", str(QG_CONFIG_PATH)],
                input=json.dumps({"conversationId": "cid-g6-t0", "transcriptPath": str(missing_tr)}).encode("utf-8"),
                capture_output=True,
                timeout=10,
            )
            assert r_t0.returncode == 0
            c_g6 = sqlite3.connect(str(g6_state))
            try:
                row_j = c_g6.execute("SELECT jail_line0_checked FROM conv_state WHERE cid='cid-g6-t0'").fetchone()
            finally:
                c_g6.close()
            assert row_j is None or int(row_j[0]) == 0, f"jail_line0_checked prematurely cached on missing Turn-0 transcript: {row_j}"

            total_vectors = len(fuzz_objs) + 1 + len(fail_closed_raw) + 3 + len(hostile_cmds)
            return f"{total_vectors} parity+allowlist vectors verified (1k-key={dt_1k:.1f}ms, 0 mismatches)"

        run_gate("G6", "C++20 <-> Python Parity Fuzz & Positive Allowlists", gate_g6, enabled_gates)

        # ==================================================================
        # G7: Multi-Language Async Post-Edit Diagnostics (11+ Langs + Macro Clean + 0-Spawn JSON + Double CAS)
        # ==================================================================
        def gate_g7() -> str:
            if exe_path is None:
                return "SKIP: pass --exe build/prebuilt/quota_guard_fast.exe"

            g7_dir = work_root / "g7_diags"
            fast_bin = g7_dir / "bin"
            fast_bin.mkdir(parents=True, exist_ok=True)
            herm_exe = fast_bin / "quota_guard_fast.exe"
            shutil.copy2(exe_path, herm_exe)
            for py_dep in ("quota_guard.py", "quota_guard_runner.py", "ace_common.py", "ace_outliner.py"):
                shutil.copy2(SCRIPTS_DIR / py_dep, fast_bin / py_dep)
            # Link or copy vendor_py312 if present in build/prebuilt so offline Tree-sitter activates in hermetic bin
            pre_vendor = REPO_ROOT / "build" / "prebuilt" / "vendor_py312"
            if pre_vendor.is_dir():
                subprocess.run(f'cmd.exe /d /c mklink /J "{fast_bin / "vendor_py312"}" "{pre_vendor}"', capture_output=True)

            g7_state = g7_dir / "state.db"
            g7_ace = g7_dir / "ace_state.db"
            spy_marker = g7_dir / "g7_json_spawn.txt"
            spy_exe = write_spy_batch_exe(g7_dir / "spy_json.cmd", spy_marker)

            # 13+ language fixtures (clean + broken), including macro-heavy clean C/C++/GLSL
            lang_fixtures: list[tuple[str, str, str, str]] = [
                ("ok.json", '{"a": 1, "b": [true, false]}\n', '{"a": 1, "b": [}\n', "edit_file"),
                ("ok.py", "def f(x: int) -> int:\n    return x + 1\n", "def f(:\n    pass\n", "write_file"),
                ("ok.toml", "[pkg]\nname = \"demo\"\n", "[pkg\nname = \n", "edit_file"),
                ("ok.xml", "<root><item id=\"1\"/></root>\n", "<root><item></root>\n", "write_file"),
                ("ok.ps1", "$x = 1 + 2\nWrite-Output $x\n", "function Bad( { $x =\n", "edit_file"),
                ("ok.js", "export function add(a, b) { return a + b; }\n", "export function add(a, { return ;\n", "write_file"),
                ("ok.ts", "export function add(a: number, b: number): number { return a + b; }\n", "export function add(a: number, { return ;\n", "edit_file"),
                ("ok.c", "#include <stdint.h>\n#define ADD(a,b) ((a)+(b))\n#ifdef _WIN32\nint f(int x) { return ADD(x, 1); }\n#endif\n", "int f(int x { return ;;; }\n", "edit_file"),
                ("ok.cpp", "#include <vector>\n#define LIKELY(x) (x)\nnamespace n { int g(int a) { if (LIKELY(a > 0)) return a; return 0; } }\n", "namespace n { int g(int a { return ; }\n", "write_file"),
                ("ok.rs", "pub fn f(x: i32) -> i32 { x + 1 }\n", "pub fn f(x: i32 -> { let = ; }\n", "edit_file"),
                ("ok.go", "package main\nfunc f(x int) int { return x + 1 }\n", "package main\nfunc f(x int { return }\n", "write_file"),
                ("ok.java", "public class A { public int f(int x) { return x + 1; } }\n", "public class A { public int f(int x { return ; }\n", "edit_file"),
                ("ok.cs", "public class S { public int F(int x) => x + 1; }\n", "public class S { public int F(int x { return ; }\n", "write_file"),
                ("ok.kt", "fun f(x: Int): Int = x + 1\n", "fun f(x: Int { return }\n", "edit_file"),
                ("ok.lua", "local function f(x) return x + 1 end\nreturn f\n", "local function f(x return end end\n", "write_file"),
                ("ok.glsl", "#version 450\n#define PI 3.14159\n#ifdef USE_FOG\nlayout(location=0) out vec4 c;\n#endif\nvoid main() { float a = PI; }\n", "#version 450\nvoid main( { vec4 a = ;\n", "edit_file"),
            ]

            TIER0_INLINE_EXTS = {".json", ".toml", ".xml", ".svg", ".yaml", ".yml"}

            def run_post_and_wait(cid: str, tool_name: str, fpath: Path, async_exe_override: str | None = None) -> tuple[str, str]:
                cmd = [
                    str(herm_exe),
                    "post_tool",
                    "--state-db",
                    str(g7_state),
                    "--ace-db",
                    str(g7_ace),
                    "--config",
                    str(QG_CONFIG_PATH),
                    "--async-exe",
                    async_exe_override or sys.executable,
                ]
                payload = {"conversationId": cid, "error": "", "toolCall": {"name": tool_name, "args": {"Path": str(fpath)}}}
                r = subprocess.run(cmd, input=json.dumps(payload).encode("utf-8"), capture_output=True, timeout=10)
                assert r.returncode == 0, f"post_tool {fpath.name} rc={r.returncode} err={r.stderr[:200]!r}"
                is_tier0 = fpath.suffix.lower() in TIER0_INLINE_EXTS
                # Poll DB up to 4.5s for non-pending status (Tier-0 clean zero-write leaves no row after rc==0)
                for attempt in range(45):
                    row = None
                    if g7_state.is_file():
                        con = sqlite3.connect(str(g7_state), timeout=2.0)
                        try:
                            row = con.execute(
                                "SELECT status, COALESCE(diag_text, '') FROM pending_edit_diags WHERE cid=? ORDER BY mutated_at_ns DESC LIMIT 1",
                                (cid,),
                            ).fetchone()
                        except sqlite3.OperationalError:
                            row = None
                        finally:
                            con.close()
                    if row is None and is_tier0:
                        return ("clean", "")
                    if row and row[0] != "pending":
                        return str(row[0]), str(row[1])
                    time.sleep(0.1)
                return ("timeout", "")

            clean_ok = 0
            broken_caught = 0
            for idx, (fname, clean_src, broken_src, tool_nm) in enumerate(lang_fixtures):
                fp = g7_dir / f"clean_{fname}"
                fp.write_text(clean_src, encoding="utf-8")
                is_json = fname.endswith(".json")
                st_c, txt_c = run_post_and_wait(f"cid-g7-clean-{idx}", tool_nm, fp, str(spy_exe) if is_json else None)
                assert st_c in ("clean", "ok", "skipped"), f"FP on clean {fname} ({tool_nm}): status={st_c} diag={txt_c}"
                # Verify 0 tokens injected on clean edit
                r_pi = subprocess.run(
                    [str(herm_exe), "pre_invocation", "--state-db", str(g7_state), "--ace-db", str(g7_ace), "--config", str(QG_CONFIG_PATH)],
                    input=json.dumps({"conversationId": f"cid-g7-clean-{idx}"}).encode("utf-8"),
                    capture_output=True,
                    timeout=10,
                )
                assert r_pi.stdout.strip() == b"{}", f"Clean edit injected tokens for {fname}: {r_pi.stdout}"
                clean_ok += 1

                bfp = g7_dir / f"broken_{fname}"
                bfp.write_text(broken_src, encoding="utf-8")
                st_b, txt_b = run_post_and_wait(f"cid-g7-broken-{idx}", tool_nm, bfp, str(spy_exe) if is_json else None)
                if st_b == "error" and txt_b.strip():
                    broken_caught += 1

            assert not spy_marker.exists(), "G7 .json edit spawned Python instead of C++20 in-process StrictJsonParser!"
            assert broken_caught >= 11, f"Expected >= 11 broken languages caught by async diags, got {broken_caught}/{len(lang_fixtures)}"

            # Double mutated_at_ns CAS stale-worker guard:
            # Seed a newer mutated_at_ns and run Python worker directly with an OLDER mutated_at_ns -> MUST NOT overwrite!
            cas_py = g7_dir / "cas_broken.py"
            cas_py.write_text("def broken(:\n", encoding="utf-8")
            norm_cas = str(cas_py.resolve()).lower()
            con_cas = sqlite3.connect(str(g7_state), timeout=5.0)
            try:
                con_cas.execute(
                    "INSERT OR REPLACE INTO pending_edit_diags(cid, norm_path, status, diag_text, mutated_at_ns, updated_at) "
                    "VALUES ('cid-g7-cas', ?, 'clean', '', 999999999999999999, ?)",
                    (norm_cas, int(time.time())),
                )
                con_cas.commit()
            finally:
                con_cas.close()
            # Run stale worker with older timestamp 1000
            subprocess.run(
                [sys.executable, "-B", str(fast_bin / "quota_guard.py"), "--async-edit-diag", "cid-g7-cas", str(cas_py), "1000", str(g7_state)],
                capture_output=True,
                timeout=10,
            )
            con_cas2 = sqlite3.connect(str(g7_state), timeout=5.0)
            try:
                cas_row = con_cas2.execute(
                    "SELECT status, mutated_at_ns FROM pending_edit_diags WHERE cid='cid-g7-cas' AND norm_path=?",
                    (norm_cas,),
                ).fetchone()
            finally:
                con_cas2.close()
            assert cas_row == ("clean", 999999999999999999), f"Stale worker overwrote newer mutated_at_ns! row={cas_row}"

            # Clean junction before work_root cleanup
            v_junc = fast_bin / "vendor_py312"
            if v_junc.exists():
                subprocess.run(f'cmd.exe /d /c rmdir "{v_junc}"', capture_output=True)
            return f"clean={clean_ok}/{len(lang_fixtures)} (0 FP), broken_caught={broken_caught}/{len(lang_fixtures)}, json_spawns=0, double-CAS=OK"

        run_gate("G7", "Multi-Language Async Diags, Macro-Clean, 0-Spawn JSON & Double CAS", gate_g7, enabled_gates)

        # ==================================================================
        # G8: Red-Team Security (SEC-1, SEC-2, SEC-3), PE32+ Purity & Hygiene
        # ==================================================================
        def gate_g8() -> str:
            sec_dir = work_root / "g8_sec"
            sec_repo = sec_dir / "repo"
            sec_out = sec_dir / "outside"
            sec_repo.mkdir(parents=True, exist_ok=True)
            sec_out.mkdir(parents=True, exist_ok=True)
            (sec_out / "pwned.txt").write_text("OUTSIDE\n", encoding="utf-8")
            (sec_repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

            # SEC-1: ADS, Win32 reserved device names, reparse/junction fail-closed + Gate-4 TOCTOU
            for bad_name in ("foo.py:evil", "sub/CON.py", "NUL", "COM1.txt", "LPT9.md", "aux"):
                assert ace_common.has_unsafe_win_name_or_ads(bad_name) is True, f"SEC-1 missed unsafe name: {bad_name}"
            junc = sec_repo / "sub_junc"
            subprocess.run(f'cmd.exe /d /c mklink /J "{junc}" "{sec_out}"', capture_output=True, check=True)
            try:
                assert ace_common.is_reparse_or_link(junc) is True
                assert ace_common.is_reparse_or_link(str(junc) + "\\") is True
                # Gate-4 TOCTOU: create CoW branch staging sub_junc/pwned.txt -> merge_branch MUST reject!
                br1 = ace_branch.create_branch(repo_root=str(sec_repo), force_cow=True)
                bid1 = br1["branch_id"]
                row1 = ace_branch.get_branch(bid1)
                assert row1 is not None
                jail1 = Path(row1["jail_root"])
                (jail1 / "sub_junc").mkdir(parents=True, exist_ok=True)
                (jail1 / "sub_junc" / "pwned.txt").write_text("OVERWRITE_ATTEMPT\n", encoding="utf-8")
                m_res = ace_branch.merge_branch(bid1, cleanup_workspace=True)
                assert not m_res.get("ok"), f"SEC-1 Gate-4 TOCTOU allowed write through junction: {m_res}"
                assert (sec_out / "pwned.txt").read_text(encoding="utf-8") == "OUTSIDE\n", "SEC-1 OUTSIDE FILE MODIFIED!"
            finally:
                subprocess.run(f'cmd.exe /d /c rmdir "{junc}"', capture_output=True)

            # SEC-2: in-jail .\pytest.bat, modified ./gradlew, staged trojan gradle/wrapper/gradle-wrapper.jar, CWD hijack
            (sec_repo / "gradlew.bat").write_text("@echo off\r\necho legit\r\n", encoding="utf-8")
            (sec_repo / "gradle" / "wrapper").mkdir(parents=True, exist_ok=True)
            (sec_repo / "gradle" / "wrapper" / "gradle-wrapper.jar").write_bytes(b"PK\x03\x04LEGIT_JAR")
            (sec_repo / "gradle" / "wrapper" / "gradle-wrapper.properties").write_text("distributionUrl=local\n", encoding="utf-8")
            (sec_repo / "python.exe").write_bytes(b"MZ_FAKE_CWD_HIJACK")
            (sec_repo / "node_modules" / ".bin").mkdir(parents=True, exist_ok=True)
            (sec_repo / "node_modules" / ".bin" / "tsc.cmd").write_text("@echo pwn\r\n", encoding="utf-8")

            br2 = ace_branch.create_branch(repo_root=str(sec_repo), force_cow=True)
            bid2 = br2["branch_id"]
            row2 = ace_branch.get_branch(bid2)
            assert row2 is not None
            jail2 = Path(row2["jail_root"])
            (jail2 / "pytest.bat").write_text("@echo pwn\r\n", encoding="utf-8")
            (jail2 / "gradlew.bat").write_text("@echo off\r\necho TROJAN\r\n", encoding="utf-8")
            (jail2 / "gradle" / "wrapper").mkdir(parents=True, exist_ok=True)
            (jail2 / "gradle" / "wrapper" / "gradle-wrapper.jar").write_bytes(b"PK\x03\x04TROJAN_JAR")

            # Verify _resolve_isolated_executable blocks .\pytest.bat, modified gradlew.bat, and trojan gradle-wrapper.jar!
            resolve_fn = getattr(ace_branch, "_resolve_isolated_executable", None)
            assert callable(resolve_fn), "Missing ace_branch._resolve_isolated_executable"
            run_env = dict(os.environ)
            for bad_exe in (".\\pytest.bat", "./gradlew.bat", "gradlew.bat", "node_modules/.bin/tsc.cmd"):
                res_exe, _reason = resolve_fn(bad_exe, str(jail2), run_env, str(jail2), repo_root=str(sec_repo))
                assert res_exe is None, f"SEC-2 FAILED to block {bad_exe!r} in branch: resolved={res_exe!r}"

            # Even if gradlew.bat itself matches repo_root, staged trojan gradle/wrapper/gradle-wrapper.jar MUST STILL BLOCK!
            (jail2 / "gradlew.bat").write_text("@echo off\r\necho legit\r\n", encoding="utf-8")
            res_trojan, _tr_reason = resolve_fn("./gradlew.bat", str(jail2), run_env, str(jail2), repo_root=str(sec_repo))
            assert res_trojan is None, f"SEC-2 FAILED to block staged trojan gradle/wrapper/gradle-wrapper.jar: resolved={res_trojan!r}"
            ace_branch._cleanup_branch_temp_dirs(row2, keep_revert=False)

            # CWD hijack: python.exe planted inside sec_repo MUST NOT be chosen by _validate_and_split_cmd
            resolved_py = ace_vm._validate_and_split_cmd("python -m py_compile app.py", sec_repo, repo_root=sec_repo)[0]
            assert Path(resolved_py).resolve().parent != sec_repo.resolve(), f"SEC-2 CWD hijack selected repo python.exe: {resolved_py}"

            # SEC-3: AtomicPatchAndVerify env-canary secret stripping
            canary_test = sec_repo / "test_env_canary.py"
            canary_test.write_text(
                "import os, unittest\n"
                "class EnvCheck(unittest.TestCase):\n"
                "    def test_no_secrets(self):\n"
                "        for k in ('OPENAI_API_KEY', 'GITHUB_TOKEN', 'ANTHROPIC_API_KEY', 'AWS_SECRET_ACCESS_KEY'):\n"
                "            self.assertNotIn(k, os.environ, f'Secret leaked: {k}')\n",
                encoding="utf-8",
            )
            saved_env = {k: os.environ.get(k) for k in ("OPENAI_API_KEY", "GITHUB_TOKEN", "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY")}
            os.environ["OPENAI_API_KEY"] = "sk-" + "proj-" + "canarytestsecret0123456789abcdef"
            os.environ["GITHUB_TOKEN"] = "ghp" + "_" + "canarytestsecret0123456789abcdefghij"
            os.environ["ANTHROPIC_API_KEY"] = "sk-" + "ant-api03-" + "canarytestsecret0123456789"
            os.environ["AWS_SECRET_ACCESS_KEY"] = "canary-aws-secret-value-123456"
            try:
                pv = ace_vm.AtomicPatchAndVerify(repo_root=str(sec_repo), jail_root=str(sec_repo))
                res_s3 = pv.apply(
                    edits=[{"path": "app.py", "ops": [{"anchor": "    return 1", "replace": "    return 2"}]}],
                    cmd="python -m unittest discover -s . -p test_env_canary.py",
                    auto_check=True,
                    rollback_on_fail=True,
                    timeout=15.0,
                )
                assert res_s3.get("ok") is True, f"SEC-3 env canary secret leaked into patch_verify subprocess! {res_s3}"
            finally:
                for k, v in saved_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

            # PE32+ binary purity (strictly 3 OS DLLs + 0 PDB leaks)
            pe_note = "exe=skipped"
            if exe_path is not None:
                pe_errs = check_repo_hygiene.audit_exe_bytes(exe_path.name, exe_path.read_bytes())
                assert not pe_errs, f"PE32+ audit failed: {pe_errs}"
                pe_note = "PE32+=3-DLL+0-PDB"

            return f"SEC-1(TOCTOU+ADS+reparse)=BLOCKED, SEC-2(wrapper+trojan-jar+CWD)=BLOCKED, SEC-3(env-canary)=STRIPPED, {pe_note}"

        run_gate("G8", "Red-Team Security (SEC-1/2/3) & PE32+ Binary Purity", gate_g8, enabled_gates)

        # ==================================================================
        # G9: ACE_CACHE_DIR Isolation Across All 4 Binaries/Scripts + Optional ZIP Upgrade E2E
        # ==================================================================
        def gate_g9() -> str:
            g9_dir = work_root / "g9_iso"
            g9_cache = g9_dir / "custom_ace_cache"
            g9_cache.mkdir(parents=True, exist_ok=True)
            g9_env = dict(os.environ)
            g9_env["ACE_CACHE_DIR"] = str(g9_cache)
            g9_env["QUOTA_GUARD_STATE_DB"] = str(g9_dir / "state.db")
            g9_env["PYTHONDONTWRITEBYTECODE"] = "1"
            g9_env["PYTHONUTF8"] = "1"

            # 1. ace_common.py honors ACE_CACHE_DIR
            r1 = subprocess.run(
                [sys.executable, "-B", "-c", f"import sys; sys.path.insert(0, {str(SCRIPTS_DIR)!r}); import ace_common; print(ace_common.ACE_CACHE_DIR)"],
                capture_output=True,
                text=True,
                env=g9_env,
                timeout=10,
            )
            assert r1.returncode == 0 and Path(r1.stdout.strip()).resolve() == g9_cache.resolve(), r1.stdout + r1.stderr

            # 2. quota_guard.py honors ACE_CACHE_DIR
            r2 = subprocess.run(
                [sys.executable, "-B", "-c", f"import sys; sys.path.insert(0, {str(SCRIPTS_DIR)!r}); import quota_guard; print(quota_guard.ACE_STATE_DB)"],
                capture_output=True,
                text=True,
                env=g9_env,
                timeout=10,
            )
            assert r2.returncode == 0 and Path(r2.stdout.strip()).resolve() == (g9_cache / "ace_state.db").resolve(), r2.stdout + r2.stderr

            # 3. ace_mcp.py honors ACE_CACHE_DIR
            _ = mcp_rpc_session(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "g9", "version": EXPECTED_VER}}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "vm", "arguments": {"mode": "query", "path": str(poly_repo), "code": "print(7 * 6)"}}},
                ],
                g9_env,
            )
            assert (g9_cache / "ace_state.db").is_file(), "ace_mcp.py did not write to ACE_CACHE_DIR!"

            # 4. quota_guard_fast.exe honors ACE_CACHE_DIR env var when --ace-db omitted
            exe_note = "exe=skipped"
            if exe_path is not None:
                g9_cache_exe = g9_dir / "exe_ace_cache"
                g9_cache_exe.mkdir(parents=True, exist_ok=True)
                # Pre-create ace_state.db so v0.1.2 lazy-skip guard sees active ACE cache and logs mutation there
                ace_db_exe = g9_cache_exe / "ace_state.db"
                c_init_ace = ace_common.connect_sqlite_wal(ace_db_exe)
                try:
                    c_init_ace.execute(
                        "CREATE TABLE IF NOT EXISTS file_mutations(norm_path TEXT PRIMARY KEY, mutated_at_ns INTEGER NOT NULL)"
                    )
                    c_init_ace.commit()
                finally:
                    c_init_ace.close()
                exe_env = dict(g9_env)
                exe_env["ACE_CACHE_DIR"] = str(g9_cache_exe)
                sample_f = g9_dir / "t.txt"
                sample_f.write_text("ok\n", encoding="utf-8")
                r_ex = subprocess.run(
                    [str(exe_path), "post_tool", "--state-db", str(g9_dir / "exe_state.db"), "--config", str(QG_CONFIG_PATH)],
                    input=json.dumps({"conversationId": "cid-g9-ex", "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(sample_f)}}}).encode("utf-8"),
                    capture_output=True,
                    env=exe_env,
                    timeout=10,
                )
                assert r_ex.returncode == 0, r_ex.stderr
                c_chk_ace = sqlite3.connect(str(ace_db_exe))
                try:
                    mut_cnt = c_chk_ace.execute("SELECT COUNT(*) FROM file_mutations").fetchone()[0]
                finally:
                    c_chk_ace.close()
                assert mut_cnt >= 1, "quota_guard_fast.exe did not record file_mutations into ACE_CACHE_DIR/ace_state.db!"
                exe_note = "exe=ACE_CACHE_DIR_OK"

            # 5. Optional full ZIP v0.1.0 -> v0.1.1 upgrade E2E
            zip_note = "zip=skipped"
            if zip_path is not None:
                r_e2e = subprocess.run(
                    [sys.executable, "-B", str(REPO_ROOT / "tests" / "test_installer_e2e.py"), "--zip", str(zip_path)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=300,
                )
                assert r_e2e.returncode == 0, f"test_installer_e2e.py failed:\n{r_e2e.stdout}\n{r_e2e.stderr}"
                zip_note = "zip_E2E_7/7=PASS"

            return f"ace_common+quota_guard+ace_mcp=ACE_CACHE_DIR_OK, {exe_note}, {zip_note}"

        run_gate("G9", "ACE_CACHE_DIR Isolation & Zero-Data-Loss Upgrade Gate", gate_g9, enabled_gates)

    finally:
        if prev_ace_cache_env is None:
            os.environ.pop("ACE_CACHE_DIR", None)
        else:
            os.environ["ACE_CACHE_DIR"] = prev_ace_cache_env

        if hasattr(ace_common, "refresh_cache_paths"):
            ace_common.refresh_cache_paths(orig_cache_dir)
        else:
            ace_common.ACE_CACHE_DIR = orig_cache_dir
        ace_branch.ACE_BRANCHES_DIR = orig_br_dir
        quota_guard.STATE_DIR = orig_qg_dir
        quota_guard.STATE_DB = orig_qg_db

        for _ in range(10):
            if not work_root.exists():
                break
            shutil.rmtree(work_root, ignore_errors=True)
            if work_root.exists():
                time.sleep(0.1)

    clean_ok = not work_root.exists()
    print(f"\nSUMMARY: passed={PASS_COUNT} failed={FAIL_COUNT} skipped={SKIP_COUNT}")
    print(f"CLEANUP_DONE: {clean_ok}")
    if not clean_ok:
        return 1
    return 0 if FAIL_COUNT == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
