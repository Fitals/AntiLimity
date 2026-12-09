#!/usr/bin/env python3
"""
AntiLimity v0.1.0 — Repository, Binary & Release ZIP Hygiene Auditor.

Validates:
  1. Zero private/personal strings, OAuth tokens, or conversation UUIDs across text & UTF-16LE binaries.
  2. Zero committed binaries (.exe, .pyd, .dll, .obj, .pdb), databases (.db*), or caches (__pycache__, *.pyc, pyvenv.cfg).
  3. Strict BOM & EOL rules:
     - UTF-8 BOM + CRLF strictly ONLY on *.ps1 files.
     - Zero BOM + CRLF on *.bat / *.cmd files.
     - Zero BOM on all other text files (LF on .py, .cpp, .h, .json, .yml, .yaml, .md).
  4. Python AST compilation (including top-level await in ace_branch_runner.py) across 100% of .py files.
  5. Strict JSON parsing across 100% of .json files.
  6. Windows PowerShell 5.1 Parser::ParseFile zero-error syntax check across 100% of .ps1 files.
  7. Optional PE32+ import audit (--check-exe / --check-zip): exact 3 OS DLLs
     ['winsqlite3.dll', 'bcrypt.dll', 'KERNEL32.dll'] + GetSystemTimePreciseAsFileTime.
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

_REPO_SKIP_DIRS = {".git", "dist", "build"}
_FORBIDDEN_REPO_DIRS = {"__pycache__", "vendor_py312", "ace_cache", ".pytest_cache"}
_FORBIDDEN_REPO_EXTS = {
    ".exe", ".pyd", ".dll", ".obj", ".pdb", ".lib", ".exp",
    ".db", ".db-wal", ".db-shm", ".pyc", ".pyo",
}
_FORBIDDEN_ZIP_EXTS = {".pyc", ".pyo", ".db", ".db-wal", ".db-shm", ".obj", ".pdb"}

_TEXT_EXTS = {
    ".py", ".cpp", ".h", ".hpp", ".c", ".bat", ".cmd", ".ps1",
    ".json", ".yml", ".yaml", ".md", ".txt", ".gitignore", ".gitattributes",
}
_TEXT_NAMES = {"LICENSE", "VERSION", ".gitignore", ".gitattributes"}
_LF_STRICT_EXTS = {".py", ".cpp", ".h", ".hpp", ".json", ".yml", ".yaml", ".md"}
_CRLF_STRICT_EXTS = {".bat", ".cmd", ".ps1"}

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


def audit_repo(repo: Path) -> tuple[dict[str, int], list[str]]:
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
    return stats, errs


def audit_zip(zip_path: Path) -> tuple[dict[str, Any], list[str]]:
    errs: list[str] = []
    stats: dict[str, Any] = {"entries": 0, "exe_verified": False, "vendor_pkgs": 0}
    if not zip_path.is_file():
        return stats, [f"ZIP_NOT_FOUND: {zip_path}"]

    vendor_top_dirs: set[str] = set()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            if name.endswith("/"):
                parts = [p for p in name.split("/") if p]
                if "__pycache__" in parts:
                    errs.append(f"ZIP_FORBIDDEN_DIR: {name}")
                continue
            stats["entries"] += 1
            parts = name.split("/")
            fname = parts[-1]
            ext = Path(fname).suffix.lower()

            if "__pycache__" in parts or fname == "pyvenv.cfg" or ext in _FORBIDDEN_ZIP_EXTS or name.endswith((".db-wal", ".db-shm")):
                errs.append(f"ZIP_FORBIDDEN_ENTRY: {name}")
                continue

            if "vendor_py312" in parts:
                vidx = parts.index("vendor_py312")
                if vidx + 1 < len(parts):
                    vendor_top_dirs.add(parts[vidx + 1])

            raw = zf.read(info)
            is_vendor = "vendor_py312" in parts
            is_txt = is_text_name(fname) and not is_vendor

            errs.extend(scan_bytes_for_leaks(f"zip:{name}", raw, is_text=is_txt))
            if is_txt:
                errs.extend(check_bom_and_eol(f"zip:{name}", fname, raw))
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
                if not exe_errs:
                    stats["exe_verified"] = True

    missing_vendor = sorted(_EXPECTED_VENDOR_PKGS - vendor_top_dirs)
    stats["vendor_pkgs"] = len(_EXPECTED_VENDOR_PKGS & vendor_top_dirs)
    if missing_vendor:
        errs.append(f"ZIP_VENDOR_MISSING: {missing_vendor}")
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
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    all_errs: list[str] = []

    r_stats, r_errs = audit_repo(repo)
    all_errs.extend(r_errs)
    print(
        f"[REPO] files={r_stats['files']} py={r_stats['py']} json={r_stats['json']} "
        f"ps1={r_stats['ps1']} bat={r_stats['bat']} errors={len(r_errs)}"
    )

    if args.check_exe:
        exe_p = Path(args.check_exe).resolve()
        e_errs = audit_exe_bytes(str(exe_p), exe_p.read_bytes()) if exe_p.is_file() else [f"EXE_NOT_FOUND: {exe_p}"]
        all_errs.extend(e_errs)
        print(f"[EXE ] path={exe_p.name} imports={_EXPECTED_EXE_DLLS} errors={len(e_errs)}")

    if args.check_zip:
        zp = Path(args.check_zip).resolve()
        z_stats, z_errs = audit_zip(zp)
        all_errs.extend(z_errs)
        print(
            f"[ZIP ] path={zp.name} entries={z_stats['entries']} exe_ok={z_stats['exe_verified']} "
            f"vendor_pkgs={z_stats['vendor_pkgs']}/{len(_EXPECTED_VENDOR_PKGS)} errors={len(z_errs)}"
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
