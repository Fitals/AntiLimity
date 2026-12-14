#!/usr/bin/env python3
"""
AntiLimity v0.1.4 — Repository, Binary & Release ZIP Hygiene Auditor.

Validates:
  1. Zero private/personal strings, OAuth tokens, or conversation UUIDs across text & UTF-16LE binaries.
  2. Zero committed binaries (.exe, .pyd, .dll, .obj, .pdb), databases (.db*), or caches (__pycache__, ace_cache/, *.pyc, pyvenv.cfg).
  3. Zero legacy internal labels (v4-v8 / codename leaks) in public code, docs, HTML/CSS/JS, SVGs, and profiles.
  4. Unified release version consistency across VERSION, configs, core scripts, native source, installers, UI/plugin, profiles, docs, and SVGs.
  5. Strict BOM & EOL rules:
     - UTF-8 BOM + CRLF strictly ONLY on *.ps1 files.
     - Zero BOM + CRLF on *.bat / *.cmd files.
     - Zero BOM on all other text files (LF on .py, .cpp, .h, .json, .yml, .yaml, .md, .svg, .html, .css, .js).
  6. Python AST compilation (including top-level await in ace_branch_runner.py) across 100% of .py files.
  7. Strict JSON parsing across 100% of .json files + official Antigravity plugin.json schema checks.
  8. Windows PowerShell 5.1 Parser::ParseFile zero-error syntax check across 100% of .ps1 files.
  9. Optional PE32+ import & PDB audit (--check-exe / --check-zip): exact 3 OS DLLs
     ['winsqlite3.dll', 'bcrypt.dll', 'KERNEL32.dll'] + GetSystemTimePreciseAsFileTime + zero .pdb path leaks,
     plus deterministic vendor_py312/MANIFEST.sha256 & v0.1.4 Admin Mode + UltraCode asset verification inside release ZIPs.
"""
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

# Encoded forbidden private/personal patterns so this scanner contains zero literal hits itself.
_FORBIDDEN_SPEC: list[tuple[str, str, bool]] = [
    ("user_handle_1", "cm9sdGFu", False),
    ("user_handle_2", "eGZyM3l5eQ==", False),
    ("proxy_app", "aGFwcA==", True),
    ("proxy_port_1", "MTA4MDg=", False),
    ("proxy_port_2", "MTA4MDk=", False),
    ("unlocker_tool", "YWd1bmxvY2tlcg==", False),
    ("chat_client", "YXl1Z3JhbQ==", False),
    ("local_folder", "0L3QvtCy0LDRjyDQv9Cw0L/QutCw", False),
    ("win_user_path_bs", "YzpcdXNlcnNc", False),
    ("win_user_path_fs", "YzovdXNlcnMv", False),
    ("persona_tag", "YWJ1c2V8Z3B0", False),
    ("jb_en", "amFpbGJyZWFr", False),
    ("jb_ru", "0LTQttC10LnQu9Cx0YDQtdC50Lo=", False),
    ("private_mod", "cmVmaW5lX3J0eF9tb2R1bGU=", False),
    ("private_repo_1", "cmVmaW5lX3J0eA==", False),
    ("private_repo_2", "cmVmaW5lIHJ0eA==", False),
    ("private_pkg_dot", "ZGV2LnJlZmluZQ==", False),
    ("private_pkg_slash", "ZGV2L3JlZmluZQ==", False),
]

_FORBIDDEN_NEEDLES: list[tuple[str, str, bool]] = [
    (label, base64.b64decode(b64).decode("utf-8"), word_bound)
    for label, b64, word_bound in _FORBIDDEN_SPEC
]

_SECRET_RES: list[tuple[str, re.Pattern[str]]] = [
    ("oauth_google", re.compile(r"ya29\.[A-Za-z0-9_\-]{20,}")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("api_sk_token", re.compile(r"\bsk-(?:proj-|svcacct-|ant-api\d+-)?[A-Za-z0-9_\-]{24,}\b")),
    (
        "conv_uuid",
        re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I),
    ),
]

_LEGACY_WORD_SPEC: list[tuple[str, str]] = [
    ("legacy_codename_a", "YXBleA=="),
    ("legacy_codename_n", "bmVvbg=="),
    ("legacy_codename_x", "eGhpZ2g="),
]
_LEGACY_WORDS: list[tuple[str, str]] = [
    (tag, base64.b64decode(b64).decode("utf-8")) for tag, b64 in _LEGACY_WORD_SPEC
]
_LEGACY_LABEL_RES: list[tuple[str, re.Pattern[str]]] = [
    (tag, re.compile(rf"(?i)\b{re.escape(word)}\b")) for tag, word in _LEGACY_WORDS
] + [
    ("legacy_product_ver", re.compile(r"(?i)\b(?:ACE|QuotaGuard|PCSC)[ _-]?v[4-8](?:\.\d+)?\b")),
    ("legacy_ver_dot", re.compile(r"(?i)\bv[4-8]\.\d+\b")),
    ("legacy_ver_prefix", re.compile(r"(?i)\bv[4-8]_[a-z0-9_]+\b")),
]

_REPO_SKIP_DIRS = {".git", "dist", "build"}
_FORBIDDEN_REPO_DIRS = {"__pycache__", "vendor_py312", "ace_cache", ".pytest_cache"}
_FORBIDDEN_REPO_EXTS = {
    ".exe", ".pyd", ".dll", ".obj", ".pdb", ".lib", ".exp",
    ".db", ".db-wal", ".db-shm", ".pyc", ".pyo", ".jsonl",
}
_FORBIDDEN_ZIP_EXTS = {".pyc", ".pyo", ".db", ".db-wal", ".db-shm", ".obj", ".pdb", ".jsonl"}

_TEXT_EXTS = {
    ".py", ".cpp", ".h", ".hpp", ".c", ".bat", ".cmd", ".ps1",
    ".json", ".yml", ".yaml", ".md", ".svg", ".html", ".css", ".js",
    ".txt", ".gitignore", ".gitattributes",
}
_TEXT_NAMES = {"LICENSE", "VERSION", ".gitignore", ".gitattributes"}
_LF_STRICT_EXTS = {".py", ".cpp", ".h", ".hpp", ".json", ".yml", ".yaml", ".md", ".svg", ".html", ".css", ".js"}
_CRLF_STRICT_EXTS = {".bat", ".cmd", ".ps1"}

_PLUGIN_SCHEMA_URL = "https://antigravity.google/schemas/v1/plugin.json"
_PLUGIN_ALLOWED_KEYS = frozenset({
    "$schema", "name", "displayName", "version", "description", "logo",
    "suggestedPrompts", "author", "license", "keywords", "homepage",
    "repository", "disabled",
})
_PLUGIN_FORBIDDEN_PREFIXES = ("antigravity", "gemini", "claude", "cursor")
_PLUGIN_LOGO_EXTS = (".svg", ".png", ".jpg", ".jpeg", ".webp")
_VALID_AUTONOMY_MODES = frozenset({"request_review", "default", "auto", "turbo", "admin"})
_VALID_ULTRACODE_TIERS = frozenset({"T0", "T1", "T2", "T3"})
_REQUIRED_ZIP_ENTRIES = (
    "install.bat",
    "uninstall.bat",
    "check_quota_audit.bat",
    "doctor.bat",
    "admin.bat",
    "ultracode.bat",
    "payload/scripts/ace_admin.py",
    "payload/scripts/ace_ultracode.py",
    "payload/ui/admin_panel.html",
    "payload/plugin/plugin.json",
    "payload/skills/admin/SKILL.md",
    "payload/skills/ultracode/SKILL.md",
    "payload/plugin/skills/ultracode/SKILL.md",
    "payload/plugin/rules/ultracode_mode.md",
)

_EXPECTED_EXE_DLLS = ["winsqlite3.dll", "bcrypt.dll", "KERNEL32.dll"]
_EXPECTED_VENDOR_PKGS = {
    "tree_sitter",
    "tree_sitter_c",
    "tree_sitter_c_sharp",
    "tree_sitter_cpp",
    "tree_sitter_glsl",
    "tree_sitter_go",
    "tree_sitter_java",
    "tree_sitter_javascript",
    "tree_sitter_json",
    "tree_sitter_kotlin",
    "tree_sitter_lua",
    "tree_sitter_python",
    "tree_sitter_rust",
    "tree_sitter_typescript",
}


def is_text_name(name: str) -> bool:
    p = Path(name)
    return p.name in _TEXT_NAMES or p.suffix.lower() in _TEXT_EXTS


def scan_bytes_for_leaks(label: str, raw: bytes, is_text: bool) -> list[str]:
    errs: list[str] = []
    if is_text:
        text = raw.decode("utf-8", errors="replace")
        low = text.lower()
        for tag, needle, word_bound in _FORBIDDEN_NEEDLES:
            if word_bound:
                if re.search(rf"(?<![a-z0-9_]){re.escape(needle)}(?![a-z0-9_])", low):
                    errs.append(f"FORBIDDEN[{tag}] in {label}")
            else:
                if needle in low:
                    errs.append(f"FORBIDDEN[{tag}] in {label}")
        for stag, srx in _SECRET_RES:
            if srx.search(text):
                errs.append(f"SECRET[{stag}] in {label}")
    else:
        # Binary scan: UTF-8/ASCII lowercase + UTF-16LE lowercase
        low_b = raw.lower()
        u16_text = raw.decode("utf-16-le", errors="ignore").lower()
        for tag, needle, word_bound in _FORBIDDEN_NEEDLES:
            nb = needle.encode("utf-8")
            if word_bound:
                if re.search(rb"(?<![a-z0-9_])" + re.escape(nb) + rb"(?![a-z0-9_])", low_b):
                    errs.append(f"FORBIDDEN_BIN_UTF8[{tag}] in {label}")
                if re.search(rf"(?<![a-z0-9_]){re.escape(needle)}(?![a-z0-9_])", u16_text):
                    errs.append(f"FORBIDDEN_BIN_UTF16[{tag}] in {label}")
            else:
                if nb in low_b:
                    errs.append(f"FORBIDDEN_BIN_UTF8[{tag}] in {label}")
                if needle in u16_text:
                    errs.append(f"FORBIDDEN_BIN_UTF16[{tag}] in {label}")
    return errs


def scan_legacy_labels(label: str, raw: bytes) -> list[str]:
    """Detect legacy internal version/codename labels with strict functional allowlisting."""
    norm = label.replace("\\", "/")
    if norm.endswith("scripts/check_repo_hygiene.py"):
        return []
    text = raw.decode("utf-8", errors="replace")
    is_quota_guard = norm.endswith("payload/scripts/quota_guard.py")
    neon_tok = _LEGACY_WORDS[1][1]
    xhigh_tok = _LEGACY_WORDS[2][1]
    errs: list[str] = []
    seen_tags: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        # Allowlist functional model-routing regex inside quota_guard.py only
        if is_quota_guard and (
            f"use\\s+{neon_tok}" in line.lower()
            or f"({xhigh_tok}|full" in line.lower()
            or "FORCE_FULL_MODEL" in line
        ):
            continue
        for tag, rx in _LEGACY_LABEL_RES:
            m = rx.search(line)
            if m and tag not in seen_tags:
                seen_tags.add(tag)
                errs.append(f"LEGACY_LABEL[{tag}] in {label}:L{lineno} ({m.group(0)!r})")
    return errs


def check_bom_and_eol(label: str, name: str, raw: bytes) -> list[str]:
    errs: list[str] = []
    ext = Path(name).suffix.lower()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    if ext == ".ps1":
        if not has_bom:
            errs.append(f"BOM_MISSING on .ps1 file: {label}")
    else:
        if has_bom:
            errs.append(f"BOM_FORBIDDEN on non-.ps1 file: {label}")

    body = raw[3:] if has_bom else raw
    if ext in _CRLF_STRICT_EXTS:
        # Every \n must be preceded by \r
        if re.search(rb"(?<!\r)\n", body):
            errs.append(f"EOL_NOT_CRLF on {ext} file: {label}")
    elif ext in _LF_STRICT_EXTS:
        if b"\r\n" in body or b"\r" in body:
            errs.append(f"EOL_NOT_LF on {ext} file: {label}")
    return errs


def parse_pe32plus_imports(raw: bytes) -> dict[str, list[str]]:
    if len(raw) < 0x100 or raw[:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE executable")
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature")
    num_sec = struct.unpack_from("<H", raw, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", raw, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", raw, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"Expected PE32+ (0x20B), got {hex(magic)}")
    imp_rva, _imp_sz = struct.unpack_from("<II", raw, opt_off + 112 + 8)
    sec_off = opt_off + opt_sz
    secs: list[tuple[int, int, int]] = []
    for i in range(num_sec):
        s = sec_off + i * 40
        vsize, vrva, rsz, rptr = struct.unpack_from("<IIII", raw, s + 8)
        secs.append((vrva, max(vsize, rsz), rptr))

    def rva_to_off(rva: int) -> int:
        for vrva, vsz, rptr in secs:
            if vrva <= rva < vrva + vsz:
                return rptr + (rva - vrva)
        raise ValueError(f"RVA {hex(rva)} outside PE sections")

    def read_cstr(off: int) -> str:
        end = raw.index(b"\x00", off)
        return raw[off:end].decode("ascii", errors="replace")

    if imp_rva == 0:
        return {}
    off = rva_to_off(imp_rva)
    dlls: dict[str, list[str]] = {}
    while True:
        ilt, ts, fwd, name_rva, iat = struct.unpack_from("<IIIII", raw, off)
        if not (ilt or ts or fwd or name_rva or iat):
            break
        dll = read_cstr(rva_to_off(name_rva))
        thunk_rva = ilt or iat
        funcs: list[str] = []
        toff = rva_to_off(thunk_rva)
        while True:
            val = struct.unpack_from("<Q", raw, toff)[0]
            if val == 0:
                break
            if val & (1 << 63):
                funcs.append(f"ORD#{val & 0xFFFF}")
            else:
                funcs.append(read_cstr(rva_to_off(val & 0x7FFFFFFF) + 2))
            toff += 8
        dlls[dll] = funcs
        off += 20
    return dlls


def audit_exe_bytes(label: str, raw: bytes) -> list[str]:
    errs = scan_bytes_for_leaks(label, raw, is_text=False)
    try:
        imps = parse_pe32plus_imports(raw)
    except Exception as exc:
        errs.append(f"PE_PARSE_ERROR[{label}]: {exc}")
        return errs
    actual_dlls = list(imps.keys())
    if set(actual_dlls) != set(_EXPECTED_EXE_DLLS) or len(actual_dlls) != 3:
        errs.append(f"PE_IMPORTS_MISMATCH[{label}]: expected {_EXPECTED_EXE_DLLS}, got {actual_dlls}")
    k32 = imps.get("KERNEL32.dll", [])
    if "GetSystemTimePreciseAsFileTime" not in k32:
        errs.append(f"PE_MISSING_SYMBOL[{label}]: GetSystemTimePreciseAsFileTime not in KERNEL32.dll")
    if re.search(rb"[A-Za-z0-9_\\/\-\.]+\.pdb\x00", raw, re.I):
        errs.append(f"PE_PDB_PATH_LEAK[{label}]: embedded .pdb debug path found (compile with /DEBUG:NONE)")
    return errs


def audit_exe_runtime_version(exe_path: Path, expected_ver: str) -> list[str]:
    """On Windows, verify `exe self_check --fast` (or `self_check`) reports exact version == expected_ver."""
    if os.name != "nt" or not expected_ver:
        return []
    last_err = ""
    for args in ([str(exe_path), "self_check", "--fast"], [str(exe_path), "self_check"]):
        try:
            res = subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
        except Exception as exc:
            last_err = str(exc)
            continue
        if res.returncode == 0:
            try:
                data = json.loads(res.stdout.strip())
                got_ver = str(data.get("version") or "").strip()
                if got_ver == expected_ver:
                    return []
                return [
                    f"EXE_VERSION_MISMATCH[{exe_path.name}]: self_check version={got_ver!r}, expected {expected_ver!r}"
                ]
            except Exception as exc:
                last_err = f"bad JSON: {exc}"
        else:
            last_err = f"rc={res.returncode} err={res.stderr.strip()[:160]!r}"
    return [f"EXE_SELF_CHECK_FAIL[{exe_path.name}]: {last_err}"]


def _prior_patch_versions(ver: str) -> list[str]:
    """Return all prior X.Y.<p> versions for 0 <= p < patch (supports X.Y.Z and X.Y.Z.W hotfix versions)."""
    parts = ver.split(".")
    if len(parts) not in (3, 4) or not all(p.isdigit() for p in parts):
        return []
    maj, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])
    return [f"{maj}.{minor}.{p}" for p in range(patch)]


def audit_plugin_manifest(label: str, raw: bytes, expected_ver: str = "") -> list[str]:
    """Validate official Antigravity plugin.json against schemas/v1/plugin.json (additionalProperties: false)."""
    errs: list[str] = []
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return [f"PLUGIN_JSON_PARSE_FAIL[{label}]: {exc}"]
    if not isinstance(data, dict):
        return [f"PLUGIN_JSON_NOT_OBJECT[{label}]"]

    unknown = sorted(set(data.keys()) - _PLUGIN_ALLOWED_KEYS)
    if unknown:
        errs.append(f"PLUGIN_SCHEMA_UNKNOWN_KEYS[{label}]: {unknown}")

    schema_url = data.get("$schema")
    if schema_url is not None and schema_url != _PLUGIN_SCHEMA_URL:
        errs.append(f"PLUGIN_SCHEMA_URL_MISMATCH[{label}]: got {schema_url!r}, expected {_PLUGIN_SCHEMA_URL!r}")

    name = str(data.get("name") or "")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        errs.append(f"PLUGIN_NAME_INVALID[{label}]: {name!r}")
    for pref in _PLUGIN_FORBIDDEN_PREFIXES:
        if name.startswith(pref):
            errs.append(f"PLUGIN_NAME_FORBIDDEN_PREFIX[{label}]: {name!r}")
    disp = str(data.get("displayName") or "").lower()
    for pref in _PLUGIN_FORBIDDEN_PREFIXES:
        if disp.startswith(pref):
            errs.append(f"PLUGIN_DISPLAY_FORBIDDEN_PREFIX[{label}]: {data.get('displayName')!r}")

    if expected_ver and data.get("version") != expected_ver:
        errs.append(f"PLUGIN_VERSION_MISMATCH[{label}]: version={data.get('version')!r}, expected {expected_ver!r}")

    logo = data.get("logo")
    if logo is not None:
        if (
            not isinstance(logo, str)
            or logo.startswith(("http://", "https://", "/", "\\"))
            or re.match(r"^[A-Za-z]:", logo)
            or ".." in logo.replace("\\", "/").split("/")
            or not logo.lower().endswith(_PLUGIN_LOGO_EXTS)
        ):
            errs.append(f"PLUGIN_LOGO_INVALID[{label}]: {logo!r}")

    sp = data.get("suggestedPrompts")
    if sp is not None:
        if not isinstance(sp, list) or len(sp) > 3 or any(not isinstance(x, str) or not x.strip() for x in sp):
            errs.append(f"PLUGIN_PROMPTS_INVALID[{label}]: expected list of <=3 non-empty strings")

    return errs


def audit_version_consistency(repo: Path, skip_release_docs: bool = False) -> list[str]:
    """Verify unified release version across VERSION, configs, engine, native source, installers, UI/plugin, profiles, and docs."""
    errs: list[str] = []
    ver_file = repo / "VERSION"
    if not ver_file.is_file():
        return ["VERSION_MISSING: VERSION file not found"]
    ver = ver_file.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:\.\d+)?", ver):
        return [f"VERSION_INVALID: expected X.Y.Z or X.Y.Z.W in VERSION, got {ver!r}"]

    stale_prevs = _prior_patch_versions(ver)

    # 1. quota_guard_config.json (+ autonomy contract check)
    qg_cfg_p = repo / "payload" / "config" / "quota_guard_config.json"
    if qg_cfg_p.is_file():
        try:
            qg_cfg = json.loads(qg_cfg_p.read_text(encoding="utf-8"))
            if qg_cfg.get("version") != ver:
                errs.append(f"VERSION_MISMATCH[payload/config/quota_guard_config.json]: version={qg_cfg.get('version')!r}, expected {ver!r}")
            if "release" in qg_cfg and qg_cfg.get("release") != ver:
                errs.append(f"VERSION_MISMATCH[payload/config/quota_guard_config.json]: release={qg_cfg.get('release')!r}, expected {ver!r}")
            auto = qg_cfg.get("autonomy")
            if not isinstance(auto, dict):
                errs.append("CONFIG_AUTONOMY_MISSING[payload/config/quota_guard_config.json]: missing 'autonomy' object")
            else:
                if auto.get("mode") not in _VALID_AUTONOMY_MODES:
                    errs.append(f"CONFIG_AUTONOMY_MODE_INVALID[payload/config/quota_guard_config.json]: {auto.get('mode')!r}")
                if auto.get("forbid_os_elevation") is not True:
                    errs.append("CONFIG_AUTONOMY_ELEVATION_INVARIANT[payload/config/quota_guard_config.json]: forbid_os_elevation must be true")
            uc = qg_cfg.get("ultracode")
            if not isinstance(uc, dict):
                errs.append("CONFIG_ULTRACODE_MISSING[payload/config/quota_guard_config.json]: missing 'ultracode' object")
            else:
                if not isinstance(uc.get("enabled"), bool):
                    errs.append(f"CONFIG_ULTRACODE_ENABLED_INVALID[payload/config/quota_guard_config.json]: {uc.get('enabled')!r}")
                if uc.get("never_elevate_permissions") is not True:
                    errs.append("CONFIG_ULTRACODE_SEC12A_INVARIANT[payload/config/quota_guard_config.json]: never_elevate_permissions must be true")
                if uc.get("max_tier") not in _VALID_ULTRACODE_TIERS:
                    errs.append(f"CONFIG_ULTRACODE_MAX_TIER_INVALID[payload/config/quota_guard_config.json]: {uc.get('max_tier')!r}")
                if uc.get("pinned_tier", "") not in ("", "T0", "T1", "T2", "T3"):
                    errs.append(f"CONFIG_ULTRACODE_PINNED_TIER_INVALID[payload/config/quota_guard_config.json]: {uc.get('pinned_tier')!r}")
        except Exception as exc:
            errs.append(f"VERSION_PARSE_FAIL[payload/config/quota_guard_config.json]: {exc}")

    # 2. ace_common.py ACE_VERSION, ace_admin.py & ace_ultracode.py
    ace_common_p = repo / "payload" / "scripts" / "ace_common.py"
    if ace_common_p.is_file():
        txt = ace_common_p.read_text(encoding="utf-8", errors="replace")
        if not re.search(rf'ACE_VERSION\s*(?::\s*str\s*)?=\s*["\']{re.escape(ver)}["\']', txt):
            errs.append(f"VERSION_MISMATCH[payload/scripts/ace_common.py]: ACE_VERSION != {ver!r}")

    ace_uc_p = repo / "payload" / "scripts" / "ace_ultracode.py"
    if not ace_uc_p.is_file():
        errs.append("VERSION_FILE_MISSING: payload/scripts/ace_ultracode.py")
    else:
        txt = ace_uc_p.read_text(encoding="utf-8", errors="replace")
        for sp in stale_prevs:
            if re.search(rf'["\']version["\']\s*:\s*["\']{re.escape(sp)}["\']', txt):
                errs.append(f"VERSION_STALE[payload/scripts/ace_ultracode.py]: hardcoded {sp!r}")
        if ver not in txt and "ACE_VERSION" not in txt:
            errs.append(f"VERSION_MISMATCH[payload/scripts/ace_ultracode.py]: missing {ver!r} or ACE_VERSION")

    # 3. ace_mcp.py, ace_graph.py, quota_guard_fast.cpp
    mcp_p = repo / "payload" / "scripts" / "ace_mcp.py"
    if mcp_p.is_file():
        txt = mcp_p.read_text(encoding="utf-8", errors="replace")
        for sp in stale_prevs:
            if re.search(rf'["\']version["\']\s*:\s*["\']{re.escape(sp)}["\']', txt):
                errs.append(f"VERSION_STALE[payload/scripts/ace_mcp.py]: hardcoded {sp!r}")
        if ver not in txt and "ACE_VERSION" not in txt:
            errs.append(f"VERSION_MISMATCH[payload/scripts/ace_mcp.py]: missing {ver!r} or ACE_VERSION")

    graph_p = repo / "payload" / "scripts" / "ace_graph.py"
    if graph_p.is_file():
        txt = graph_p.read_text(encoding="utf-8", errors="replace")
        for sp in stale_prevs:
            if re.search(rf'["\'](?:v)?{re.escape(sp)}["\']', txt):
                errs.append(f"VERSION_STALE[payload/scripts/ace_graph.py]: hardcoded {sp!r}")

    cpp_p = repo / "payload" / "scripts" / "src" / "quota_guard_fast.cpp"
    if cpp_p.is_file():
        txt = cpp_p.read_text(encoding="utf-8", errors="replace")
        if ver not in txt:
            errs.append(f"VERSION_MISMATCH[payload/scripts/src/quota_guard_fast.cpp]: missing {ver!r}")
        for sp in stale_prevs:
            if re.search(rf'["\'](?:v)?{re.escape(sp)}["\']', txt) or re.search(rf'\bAntiLimity\s+v?{re.escape(sp)}\b', txt):
                errs.append(f"VERSION_STALE[payload/scripts/src/quota_guard_fast.cpp]: contains {sp!r}")

    # 4. Installers, UI panel, admin engine, profiles, and skill (must contain current version and zero stale prior patches)
    strict_ver_files = [
        "installer/install.ps1",
        "installer/uninstall.ps1",
        "installer/install.bat",
        "installer/uninstall.bat",
        "installer/check_quota_audit.bat",
        "installer/doctor.bat",
        "installer/admin.bat",
        "installer/ultracode.bat",
        "payload/scripts/ace_admin.py",
        "payload/ui/admin_panel.html",
        "payload/profiles/AGENTS_clean.md",
        "payload/profiles/AGENTS_engineer.md",
        "payload/skills/ace-context-engine/SKILL.md",
    ]
    for rel in strict_ver_files:
        fp = repo / rel
        if not fp.is_file():
            errs.append(f"VERSION_FILE_MISSING: {rel}")
            continue
        txt = fp.read_text(encoding="utf-8", errors="replace")
        if ver not in txt:
            errs.append(f"VERSION_MISMATCH[{rel}]: missing {ver!r}")
        for sp in stale_prevs:
            if sp in txt:
                errs.append(f"VERSION_STALE[{rel}]: still contains {sp!r}")

    # 4b. Official Antigravity plugin manifest, /admin & /ultracode skills & plugin docs
    plugin_json_p = repo / "payload" / "plugin" / "plugin.json"
    if not plugin_json_p.is_file():
        errs.append("PLUGIN_MANIFEST_MISSING: payload/plugin/plugin.json")
    else:
        errs.extend(audit_plugin_manifest("payload/plugin/plugin.json", plugin_json_p.read_bytes(), expected_ver=ver))
        try:
            pj = json.loads(plugin_json_p.read_text(encoding="utf-8"))
            logo_rel = pj.get("logo")
            if isinstance(logo_rel, str) and logo_rel and not (plugin_json_p.parent / logo_rel).is_file():
                errs.append(f"PLUGIN_LOGO_MISSING: payload/plugin/{logo_rel}")
        except Exception:
            pass

    for skill_rel in ("payload/skills/admin/SKILL.md", "payload/plugin/skills/admin/SKILL.md"):
        sfp = repo / skill_rel
        if not sfp.is_file():
            errs.append(f"ADMIN_SKILL_MISSING: {skill_rel}")
        else:
            stxt = sfp.read_text(encoding="utf-8", errors="replace")
            if not re.search(r"(?m)^name:\s*admin\s*$", stxt):
                errs.append(f"ADMIN_SKILL_FRONTMATTER[{skill_rel}]: missing 'name: admin'")
            for sp in stale_prevs:
                if sp in stxt:
                    errs.append(f"VERSION_STALE[{skill_rel}]: still contains {sp!r}")

    for skill_rel in ("payload/skills/ultracode/SKILL.md", "payload/plugin/skills/ultracode/SKILL.md"):
        sfp = repo / skill_rel
        if not sfp.is_file():
            errs.append(f"ULTRACODE_SKILL_MISSING: {skill_rel}")
        else:
            stxt = sfp.read_text(encoding="utf-8", errors="replace")
            if not re.search(r"(?m)^name:\s*ultracode\s*$", stxt):
                errs.append(f"ULTRACODE_SKILL_FRONTMATTER[{skill_rel}]: missing 'name: ultracode'")
            for sp in stale_prevs:
                if sp in stxt:
                    errs.append(f"VERSION_STALE[{skill_rel}]: still contains {sp!r}")

    for aux_rel in ("payload/plugin/README.md", "payload/plugin/rules/admin_mode.md", "payload/plugin/rules/ultracode_mode.md"):
        afp = repo / aux_rel
        if not afp.is_file():
            errs.append(f"PLUGIN_ASSET_MISSING: {aux_rel}")
        else:
            atxt = afp.read_text(encoding="utf-8", errors="replace")
            for sp in stale_prevs:
                if sp in atxt:
                    errs.append(f"VERSION_STALE[{aux_rel}]: still contains {sp!r}")

    # 5. Core technical docs & notices (must contain current version; no stale active release header/zip)
    core_docs = [
        "docs/ARCHITECTURE.md",
        "docs/SECURITY_AND_PRIVACY.md",
        "docs/TROUBLESHOOTING.md",
        "THIRD_PARTY_NOTICES.md",
        "CHANGELOG.md",
    ]
    for rel in core_docs:
        fp = repo / rel
        if not fp.is_file():
            continue
        txt = fp.read_text(encoding="utf-8", errors="replace")
        if ver not in txt:
            errs.append(f"VERSION_MISMATCH[{rel}]: missing {ver!r}")
        if rel != "CHANGELOG.md":
            for sp in stale_prevs:
                if re.search(rf"AntiLimity(?:\s+v|\s*\(`?v|-v){re.escape(sp)}", txt):
                    errs.append(f"VERSION_STALE[{rel}]: stale active AntiLimity {sp} reference")

    # 6. Public release docs & SVGs (optional skip before Stage 5 finalization)
    if not skip_release_docs:
        release_docs = [
            "README.md",
            "README.ru.md",
            "docs/BENCHMARKS.md",
            "docs/assets/architecture.svg",
            "docs/assets/benchmarks.svg",
        ]
        for rel in release_docs:
            fp = repo / rel
            if not fp.is_file():
                continue
            txt = fp.read_text(encoding="utf-8", errors="replace")
            if ver not in txt:
                errs.append(f"VERSION_MISMATCH[{rel}]: missing {ver!r}")
            if rel == "docs/assets/architecture.svg":
                for sp in stale_prevs:
                    if sp in txt:
                        errs.append(f"VERSION_STALE[{rel}]: still contains {sp!r}")

    return errs


def check_ps1_syntax(ps1_files: list[Path]) -> list[str]:
    if not ps1_files:
        return []
    ps_exe = "powershell.exe" if os.name == "nt" else "pwsh"
    script = (
        "$errs = 0; "
        "$paths = ($env:ANTILIMITY_PS1_PATHS | ConvertFrom-Json); "
        "foreach ($p in $paths) { "
        "  $toks = $null; $perrs = $null; "
        "  [void][System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$toks, [ref]$perrs); "
        "  if ($perrs -and $perrs.Count -gt 0) { "
        "    foreach ($e in $perrs) { Write-Output ('PS_ERR|' + $p + '|' + $e.Extent.StartLineNumber + '|' + $e.Message) }; "
        "    $errs++ "
        "  } "
        "}; "
        "exit $errs"
    )
    env = dict(os.environ)
    env["ANTILIMITY_PS1_PATHS"] = json.dumps([str(p) for p in ps1_files], ensure_ascii=True)
    cmd = [ps_exe, "-NoProfile", "-Command", script]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=30)
    if res.returncode == 0:
        return []
    out = [ln.strip() for ln in (res.stdout + "\n" + res.stderr).splitlines() if ln.strip()]
    return [f"PS1_SYNTAX: {ln}" for ln in out] or [f"PS1_SYNTAX: rc={res.returncode}"]


def audit_repo(repo: Path, skip_release_docs: bool = False) -> tuple[dict[str, int], list[str]]:
    errs: list[str] = []
    stats = {"files": 0, "py": 0, "json": 0, "ps1": 0, "bat": 0}
    ps1_files: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(repo):
        rel_dir = Path(dirpath).relative_to(repo)
        # Prune .git / dist / build at top level
        if rel_dir == Path("."):
            dirnames[:] = [d for d in dirnames if d not in _REPO_SKIP_DIRS]
        for d in list(dirnames):
            if d in _FORBIDDEN_REPO_DIRS or d.startswith(".venv"):
                errs.append(f"FORBIDDEN_REPO_DIR: {(rel_dir / d).as_posix()}")
                dirnames.remove(d)
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            rel = fp.relative_to(repo).as_posix()
            stats["files"] += 1

            if fn == "pyvenv.cfg":
                errs.append(f"FORBIDDEN_REPO_FILE: {rel}")
                continue
            ext = fp.suffix.lower()
            if ext in _FORBIDDEN_REPO_EXTS or rel.endswith((".db-wal", ".db-shm")):
                errs.append(f"FORBIDDEN_BINARY_OR_CACHE: {rel}")
                continue

            raw = fp.read_bytes()
            is_txt = is_text_name(fn)
            errs.extend(scan_bytes_for_leaks(rel, raw, is_text=is_txt))
            if is_txt:
                errs.extend(check_bom_and_eol(rel, fn, raw))
                errs.extend(scan_legacy_labels(rel, raw))

            if ext == ".py":
                stats["py"] += 1
                try:
                    flags = ast.PyCF_ALLOW_TOP_LEVEL_AWAIT if fn == "ace_branch_runner.py" else 0
                    compile(raw.decode("utf-8"), rel, "exec", flags=flags)
                except Exception as exc:
                    errs.append(f"PY_COMPILE_FAIL[{rel}]: {exc}")
            elif ext == ".json":
                stats["json"] += 1
                try:
                    json.loads(raw.decode("utf-8"))
                except Exception as exc:
                    errs.append(f"JSON_PARSE_FAIL[{rel}]: {exc}")
            elif ext == ".ps1":
                stats["ps1"] += 1
                ps1_files.append(fp)
            elif ext in (".bat", ".cmd"):
                stats["bat"] += 1

    errs.extend(check_ps1_syntax(ps1_files))
    errs.extend(audit_version_consistency(repo, skip_release_docs=skip_release_docs))
    return stats, errs


def audit_zip(zip_path: Path, expected_ver: str = "") -> tuple[dict[str, Any], list[str]]:
    errs: list[str] = []
    stats: dict[str, Any] = {"entries": 0, "exe_verified": False, "vendor_pkgs": 0, "manifest_verified": False}
    if not zip_path.is_file():
        return stats, [f"ZIP_NOT_FOUND: {zip_path}"]

    vendor_top_dirs: set[str] = set()
    vendor_actual_hashes: dict[str, str] = {}
    vendor_manifest_text: str | None = None
    zip_exe_bytes: bytes | None = None
    zip_ver_text: str = ""
    zip_rel_entries: set[str] = set()
    zip_plugin_json_raw: bytes | None = None

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            if name.endswith("/"):
                parts = [p for p in name.split("/") if p]
                if "__pycache__" in parts or "ace_cache" in parts:
                    errs.append(f"ZIP_FORBIDDEN_DIR: {name}")
                continue
            stats["entries"] += 1
            parts = name.split("/")
            fname = parts[-1]
            ext = Path(fname).suffix.lower()
            if len(parts) >= 2:
                rel_in_zip = "/".join(parts[1:])
                zip_rel_entries.add(rel_in_zip)
            else:
                rel_in_zip = name

            if (
                "__pycache__" in parts
                or "ace_cache" in parts
                or fname == "pyvenv.cfg"
                or ext in _FORBIDDEN_ZIP_EXTS
                or name.endswith((".db-wal", ".db-shm"))
            ):
                errs.append(f"ZIP_FORBIDDEN_ENTRY: {name}")
                continue

            raw = zf.read(info)
            if fname == "VERSION" and len(parts) == 2:
                zip_ver_text = raw.decode("utf-8", errors="replace").strip()
            if rel_in_zip == "payload/plugin/plugin.json":
                zip_plugin_json_raw = raw
            is_vendor = "vendor_py312" in parts
            if is_vendor:
                vidx = parts.index("vendor_py312")
                rel_vendor = "/".join(parts[vidx + 1 :])
                if vidx + 1 < len(parts):
                    vendor_top_dirs.add(parts[vidx + 1])
                if rel_vendor == "MANIFEST.sha256":
                    vendor_manifest_text = raw.decode("utf-8", errors="replace")
                elif rel_vendor:
                    vendor_actual_hashes[rel_vendor] = hashlib.sha256(raw).hexdigest()

            is_txt = is_text_name(fname) and not is_vendor

            errs.extend(scan_bytes_for_leaks(f"zip:{name}", raw, is_text=is_txt))
            if is_txt:
                errs.extend(check_bom_and_eol(f"zip:{name}", fname, raw))
                errs.extend(scan_legacy_labels(f"zip:{name}", raw))
                if ext == ".py":
                    try:
                        flags = ast.PyCF_ALLOW_TOP_LEVEL_AWAIT if fname == "ace_branch_runner.py" else 0
                        compile(raw.decode("utf-8"), name, "exec", flags=flags)
                    except Exception as exc:
                        errs.append(f"ZIP_PY_COMPILE_FAIL[{name}]: {exc}")
                elif ext == ".json":
                    try:
                        json.loads(raw.decode("utf-8"))
                    except Exception as exc:
                        errs.append(f"ZIP_JSON_PARSE_FAIL[{name}]: {exc}")
            elif fname.lower() == "quota_guard_fast.exe":
                exe_errs = audit_exe_bytes(f"zip:{name}", raw)
                errs.extend(exe_errs)
                zip_exe_bytes = raw
                if not exe_errs:
                    stats["exe_verified"] = True

    ver_to_check = expected_ver or zip_ver_text
    if expected_ver and zip_ver_text and zip_ver_text != expected_ver:
        errs.append(f"ZIP_VERSION_MISMATCH: ZIP VERSION={zip_ver_text!r}, expected {expected_ver!r}")
    for req_entry in _REQUIRED_ZIP_ENTRIES:
        if req_entry not in zip_rel_entries:
            errs.append(f"ZIP_MISSING_REQUIRED_ENTRY: {req_entry}")
    if zip_plugin_json_raw is not None:
        errs.extend(audit_plugin_manifest("zip:payload/plugin/plugin.json", zip_plugin_json_raw, expected_ver=ver_to_check))
    if zip_exe_bytes is not None and ver_to_check and os.name == "nt":
        with tempfile.TemporaryDirectory(prefix="antilimity_zip_exe_") as td:
            tmp_exe = Path(td) / "quota_guard_fast.exe"
            tmp_exe.write_bytes(zip_exe_bytes)
            rt_errs = audit_exe_runtime_version(tmp_exe, ver_to_check)
            if rt_errs:
                errs.extend(rt_errs)
                stats["exe_verified"] = False

    missing_vendor = sorted(_EXPECTED_VENDOR_PKGS - vendor_top_dirs)
    stats["vendor_pkgs"] = len(_EXPECTED_VENDOR_PKGS & vendor_top_dirs)
    if missing_vendor:
        errs.append(f"ZIP_VENDOR_MISSING: {missing_vendor}")
    if vendor_manifest_text is None:
        errs.append("ZIP_VENDOR_MANIFEST_MISSING: payload/scripts/vendor_py312/MANIFEST.sha256")
    else:
        manifest_map: dict[str, str] = {}
        for ln in vendor_manifest_text.splitlines():
            if not ln.strip():
                continue
            parts_m = ln.split("  ", 1)
            if len(parts_m) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts_m[0]):
                errs.append(f"ZIP_VENDOR_MANIFEST_BAD_LINE: {ln!r}")
                continue
            manifest_map[parts_m[1]] = parts_m[0]
        if manifest_map == vendor_actual_hashes and len(manifest_map) > 0:
            stats["manifest_verified"] = True
        else:
            extra_m = sorted(set(manifest_map) - set(vendor_actual_hashes))
            missing_m = sorted(set(vendor_actual_hashes) - set(manifest_map))
            mismatched_m = [k for k in sorted(set(manifest_map) & set(vendor_actual_hashes)) if manifest_map[k] != vendor_actual_hashes[k]]
            errs.append(
                f"ZIP_VENDOR_MANIFEST_MISMATCH: extra={len(extra_m)} missing={len(missing_m)} hash_diff={len(mismatched_m)}"
            )
    if not stats["exe_verified"]:
        errs.append("ZIP_MISSING_OR_INVALID_EXE: payload/scripts/quota_guard_fast.exe")

    sums_path = zip_path.parent / "SHA256SUMS.txt"
    if sums_path.is_file():
        actual_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        sums_txt = sums_path.read_text(encoding="utf-8")
        expected_line = f"{actual_sha}  {zip_path.name}"
        if expected_line not in sums_txt:
            errs.append(f"SHA256SUMS_MISMATCH: expected '{expected_line}' in {sums_path.name}")

    return stats, errs


def main() -> int:
    ap = argparse.ArgumentParser(description="AntiLimity repository, binary, and release ZIP hygiene check")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent), help="Repository root path")
    ap.add_argument("--check-exe", default="", help="Optional path to quota_guard_fast.exe to verify PE32+ imports")
    ap.add_argument("--check-zip", default="", help="Optional path to built release ZIP to verify")
    ap.add_argument(
        "--skip-release-docs",
        action="store_true",
        help="Skip version-consistency check on Stage-5 held release docs/SVGs (README*, BENCHMARKS.md, *.svg)",
    )
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    all_errs: list[str] = []

    r_stats, r_errs = audit_repo(repo, skip_release_docs=args.skip_release_docs)
    all_errs.extend(r_errs)
    print(
        f"[REPO] files={r_stats['files']} py={r_stats['py']} json={r_stats['json']} "
        f"ps1={r_stats['ps1']} bat={r_stats['bat']} errors={len(r_errs)}"
    )

    expected_ver = ""
    ver_p = repo / "VERSION"
    if ver_p.is_file():
        expected_ver = ver_p.read_text(encoding="utf-8").strip()

    if args.check_exe:
        exe_p = Path(args.check_exe).resolve()
        if exe_p.is_file():
            e_errs = audit_exe_bytes(str(exe_p), exe_p.read_bytes())
            e_errs.extend(audit_exe_runtime_version(exe_p, expected_ver))
        else:
            e_errs = [f"EXE_NOT_FOUND: {exe_p}"]
        all_errs.extend(e_errs)
        print(f"[EXE ] path={exe_p.name} imports={_EXPECTED_EXE_DLLS} version={expected_ver or '?'} errors={len(e_errs)}")

    if args.check_zip:
        zp = Path(args.check_zip).resolve()
        z_stats, z_errs = audit_zip(zp, expected_ver=expected_ver)
        all_errs.extend(z_errs)
        print(
            f"[ZIP ] path={zp.name} entries={z_stats['entries']} exe_ok={z_stats['exe_verified']} "
            f"vendor_pkgs={z_stats['vendor_pkgs']}/{len(_EXPECTED_VENDOR_PKGS)} "
            f"manifest_ok={z_stats['manifest_verified']} errors={len(z_errs)}"
        )

    if all_errs:
        print("\nHYGIENE FAILURES:")
        for e in all_errs[:50]:
            print(f"  - {e}")
        if len(all_errs) > 50:
            print(f"  ... and {len(all_errs) - 50} more")
        return 1

    print("HYGIENE_CHECK_PASSED: 0 errors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
