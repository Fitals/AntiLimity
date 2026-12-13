#!/usr/bin/env python3
"""
AntiLimity v0.1.1 — Reproducible Windows Release Packager.

Builds:
  - dist/AntiLimity-v<VERSION>-win64.zip
  - dist/SHA256SUMS.txt

Resolves quota_guard_fast.exe & vendor_py312/ from:
  1. --prebuilt-dir <dir> (if supplied), or
  2. <repo>/build/prebuilt/, or
  3. <USERPROFILE>/.gemini/config/scripts/ (auto-detected).
If quota_guard_fast.exe is not found in any prebuilt directory, compiles it directly from
payload/scripts/src/quota_guard_fast.cpp via payload/scripts/src/build_fast.bat.

Generates a deterministic sorted `vendor_py312/MANIFEST.sha256` inside the release bundle
(and updates `<repo>/build/prebuilt/vendor_py312/MANIFEST.sha256` when packaging from build/),
strips __pycache__/, *.pyc, *.pyo, pyvenv.cfg, and *.db* from the archive, and immediately
validates the built ZIP using scripts/check_repo_hygiene.py --check-zip.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT_INSTALL_BAT = (
    "@echo off\r\n"
    "chcp 65001 >nul\r\n"
    "title AntiLimity v{ver} - Installer\r\n"
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%~dp0installer\\install.ps1\" %*\r\n"
    "set \"RC=%ERRORLEVEL%\"\r\n"
    "echo.\r\n"
    "if not \"%RC%\"==\"0\" (\r\n"
    "    echo [!] Installation exited with code %RC%. Check the message above.\r\n"
    ")\r\n"
    "if \"%ANTILIMITY_NO_PAUSE%\"==\"\" pause\r\n"
    "exit /b %RC%\r\n"
)

ROOT_UNINSTALL_BAT = (
    "@echo off\r\n"
    "chcp 65001 >nul\r\n"
    "title AntiLimity v{ver} - Uninstaller\r\n"
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%~dp0installer\\uninstall.ps1\" %*\r\n"
    "set \"RC=%ERRORLEVEL%\"\r\n"
    "echo.\r\n"
    "if \"%ANTILIMITY_NO_PAUSE%\"==\"\" pause\r\n"
    "exit /b %RC%\r\n"
)

ROOT_AUDIT_BAT = (
    "@echo off\r\n"
    "call \"%~dp0installer\\check_quota_audit.bat\" %*\r\n"
    "exit /b %ERRORLEVEL%\r\n"
)

ROOT_DOCTOR_BAT = (
    "@echo off\r\n"
    "call \"%~dp0installer\\doctor.bat\" %*\r\n"
    "exit /b %ERRORLEVEL%\r\n"
)

SKIP_VENDOR_DIRS = {"__pycache__"}
SKIP_VENDOR_EXTS = {".pyc", ".pyo", ".pdb", ".tmp"}
SKIP_VENDOR_FILES = {"pyvenv.cfg", "MANIFEST.sha256"}


def resolve_prebuilt_exe(repo: Path, prebuilt_dirs: list[Path], tmp_dir: Path) -> Path:
    for d in prebuilt_dirs:
        cand = d / "quota_guard_fast.exe"
        if cand.is_file():
            return cand
    build_bat = repo / "payload" / "scripts" / "src" / "build_fast.bat"
    if not build_bat.is_file():
        raise FileNotFoundError(f"Missing build script: {build_bat}")
    out_exe = tmp_dir / "quota_guard_fast.exe"
    print(f"[build_release] Compiling quota_guard_fast.exe via {build_bat.name}...")
    res = subprocess.run(
        ["cmd.exe", "/d", "/c", f'"{build_bat}" "{out_exe}"'],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    if res.returncode != 0 or not out_exe.is_file():
        raise RuntimeError(f"MSVC build failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}")
    return out_exe


def resolve_prebuilt_vendor(prebuilt_dirs: list[Path]) -> Path:
    for d in prebuilt_dirs:
        cand = d / "vendor_py312"
        if cand.is_dir() and (cand / "tree_sitter").is_dir():
            return cand
    raise FileNotFoundError(
        "Could not locate vendor_py312/ in --prebuilt-dir, build/prebuilt/, or ~/.gemini/config/scripts/. "
        "Supply --prebuilt-dir <path> or install tree-sitter wheels into build/prebuilt/vendor_py312."
    )


def add_file_to_zip(zf: zipfile.ZipFile, src: Path, arcname: str) -> None:
    zi = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o100644 << 16
    zf.writestr(zi, src.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def add_bytes_to_zip(zf: zipfile.ZipFile, data: bytes, arcname: str) -> None:
    zi = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o100644 << 16
    zf.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def build_release(repo: Path, prebuilt_dir: str, output_dir: Path, run_hygiene: bool) -> int:
    ver = (repo / "VERSION").read_text(encoding="utf-8").strip()
    archive_stem = f"AntiLimity-v{ver}-win64"
    output_dir.mkdir(parents=True, exist_ok=True)
    zip_path = output_dir / f"{archive_stem}.zip"
    sums_path = output_dir / "SHA256SUMS.txt"

    prebuilt_dirs: list[Path] = []
    if prebuilt_dir:
        prebuilt_dirs.append(Path(prebuilt_dir).resolve())
    prebuilt_dirs.append((repo / "build" / "prebuilt").resolve())
    prebuilt_dirs.append((Path.home() / ".gemini" / "config" / "scripts").resolve())

    with tempfile.TemporaryDirectory(prefix="antilimity_rel_") as td:
        tmp_dir = Path(td)
        exe_path = resolve_prebuilt_exe(repo, prebuilt_dirs, tmp_dir)
        vendor_dir = resolve_prebuilt_vendor(prebuilt_dirs)

        file_count = 0
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            # 1. Root 1-click convenience launchers (CRLF, 0 BOM)
            add_bytes_to_zip(zf, ROOT_INSTALL_BAT.format(ver=ver).encode("utf-8"), f"{archive_stem}/install.bat")
            add_bytes_to_zip(zf, ROOT_UNINSTALL_BAT.format(ver=ver).encode("utf-8"), f"{archive_stem}/uninstall.bat")
            add_bytes_to_zip(zf, ROOT_AUDIT_BAT.encode("utf-8"), f"{archive_stem}/check_quota_audit.bat")
            add_bytes_to_zip(zf, ROOT_DOCTOR_BAT.encode("utf-8"), f"{archive_stem}/doctor.bat")
            file_count += 4

            # 2. Root docs & legal metadata (include README/CHANGELOG if present)
            for doc in ("VERSION", "LICENSE", "THIRD_PARTY_NOTICES.md", "README.md", "README.ru.md", "CHANGELOG.md"):
                p = repo / doc
                if p.is_file():
                    add_file_to_zip(zf, p, f"{archive_stem}/{doc}")
                    file_count += 1

            # 3. installer/ directory
            inst_dir = repo / "installer"
            for f in sorted(inst_dir.rglob("*")):
                if f.is_file():
                    rel = f.relative_to(repo).as_posix()
                    add_file_to_zip(zf, f, f"{archive_stem}/{rel}")
                    file_count += 1

            # 4. payload/ source tree (excluding any accidental caches/binaries)
            payload_dir = repo / "payload"
            for f in sorted(payload_dir.rglob("*")):
                if not f.is_file():
                    continue
                rel_parts = f.relative_to(payload_dir).parts
                if any(pt in {"__pycache__", "ace_cache", "vendor_py312"} or pt.startswith(".venv") for pt in rel_parts):
                    continue
                if f.suffix.lower() in {".pyc", ".pyo", ".exe", ".db", ".db-wal", ".db-shm"} or f.name == "pyvenv.cfg":
                    continue
                rel = f.relative_to(repo).as_posix()
                add_file_to_zip(zf, f, f"{archive_stem}/{rel}")
                file_count += 1

            # 5. Prebuilt native C++20 accelerator
            add_file_to_zip(zf, exe_path, f"{archive_stem}/payload/scripts/quota_guard_fast.exe")
            file_count += 1

            # 6. Clean offline vendor_py312/ (zero __pycache__, *.pyc, pyvenv.cfg) + deterministic MANIFEST.sha256
            vendor_count = 0
            manifest_entries: list[tuple[str, str]] = []
            for dirpath, dirnames, filenames in os.walk(vendor_dir):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_VENDOR_DIRS)
                for fn in sorted(filenames):
                    if fn in SKIP_VENDOR_FILES or Path(fn).suffix.lower() in SKIP_VENDOR_EXTS:
                        continue
                    fp = Path(dirpath) / fn
                    rel_v = fp.relative_to(vendor_dir).as_posix()
                    raw_v = fp.read_bytes()
                    digest = hashlib.sha256(raw_v).hexdigest()
                    manifest_entries.append((rel_v, digest))
                    add_bytes_to_zip(zf, raw_v, f"{archive_stem}/payload/scripts/vendor_py312/{rel_v}")
                    vendor_count += 1
                    file_count += 1

            manifest_entries.sort(key=lambda pair: pair[0])
            manifest_bytes = "".join(f"{dg}  {rp}\n" for rp, dg in manifest_entries).encode("utf-8")
            add_bytes_to_zip(zf, manifest_bytes, f"{archive_stem}/payload/scripts/vendor_py312/MANIFEST.sha256")
            file_count += 1

            # Also persist deterministic MANIFEST.sha256 into <repo>/build/prebuilt/vendor_py312/ when local
            try:
                build_dir = (repo / "build").resolve()
                vendor_resolved = vendor_dir.resolve()
                if build_dir in vendor_resolved.parents:
                    (vendor_resolved / "MANIFEST.sha256").write_bytes(manifest_bytes)
            except OSError:
                pass

    sha256 = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sums_path.write_bytes(f"{sha256}  {zip_path.name}\n".encode("utf-8"))

    size_bytes = zip_path.stat().st_size
    print(f"[build_release] Built {zip_path} ({size_bytes:,} bytes, {file_count} files, {vendor_count} vendor files)")
    print(f"[build_release] SHA256: {sha256}")
    print(f"[build_release] Wrote {sums_path}")

    if run_hygiene:
        hygiene = repo / "scripts" / "check_repo_hygiene.py"
        res = subprocess.run(
            [sys.executable, "-B", str(hygiene), "--repo", str(repo), "--check-zip", str(zip_path)],
            timeout=60,
        )
        if res.returncode != 0:
            return res.returncode
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Build AntiLimity Windows release ZIP & SHA256SUMS.txt")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent), help="Repository root path")
    ap.add_argument("--prebuilt-dir", default="", help="Directory containing quota_guard_fast.exe & vendor_py312/")
    ap.add_argument("--output-dir", default="", help="Output directory (defaults to <repo>/dist)")
    ap.add_argument("--skip-hygiene", action="store_true", help="Skip automatic hygiene verification")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    out_dir = Path(args.output_dir).resolve() if args.output_dir else (repo / "dist")
    return build_release(repo, args.prebuilt_dir, out_dir, run_hygiene=not args.skip_hygiene)


if __name__ == "__main__":
    raise SystemExit(main())
