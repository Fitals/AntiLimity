#!/usr/bin/env python3
"""
AntiLimity v0.1.2 (QuotaGuard) — Crash-Proof `ffmpeg` HD Contact-Sheet Engine.

Lazy-imported ONLY on >8 MB raw video reads or >=6 same-folder image bursts
(0 ms import cost on normal hook calls).
Handles Windows Cyrillic/spaces/parentheses paths cleanly, pins explicit
Windows fontfile (`C:/Windows/Fonts/consola.ttf` with plain-tile fallback to
avoid Windows Fontconfig 0xC0000005 segfaults), uses -ss fast seek for long
videos (>45s or >100 MB), and normalizes mixed-resolution PNG folders via
scale+pad+setsar=1 before concat+tile.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

def _resolve_sheets_dir() -> Path:
    env_db = os.environ.get("QUOTA_GUARD_STATE_DB", "").strip()
    if env_db:
        return Path(env_db).parent / "sheets"
    return Path(tempfile.gettempdir()) / "agy_quota_guard" / "sheets"


_DEFAULT_SHEETS_DIR = _resolve_sheets_dir()
SHEETS_DIR = _DEFAULT_SHEETS_DIR


def _active_sheets_dir() -> Path:
    if SHEETS_DIR != _DEFAULT_SHEETS_DIR:
        return SHEETS_DIR
    return _resolve_sheets_dir()
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}
WIN_FONTS = [
    r"C:\Windows\Fonts\consola.ttf",
    r"C:\Windows\Fonts\arial.ttf",
    r"C:\Windows\Fonts\segoeui.ttf",
]


def _ffmpeg_font_path() -> str:
    for fp in WIN_FONTS:
        if os.path.exists(fp):
            return fp.replace("\\", "/").replace(":", "\\:")
    return ""


def _ffmpeg_font_filter() -> str:
    esc = _ffmpeg_font_path()
    if not esc:
        return ""
    return (
        f"drawtext=fontfile='{esc}':"
        f"text='%{{pts\\:hms}}':x=6:y=6:fontsize=18:"
        f"fontcolor=white:box=1:boxcolor=black@0.65:boxborderw=3"
    )


_IMAGE2_SINGLE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff"}


def _safe_abs_path(p: str) -> str:
    """Resolve absolute path and guarantee it never begins with '-' (prevents ffmpeg/ffprobe flag injection)."""
    try:
        import ace_common  # type: ignore[import-not-found]
        if hasattr(ace_common, "safe_abs_path_no_leading_dash"):
            return str(ace_common.safe_abs_path_no_leading_dash(p))
    except ImportError:
        pass
    raw = str(p or "")
    if not raw.strip():
        raise ValueError("Empty media path")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("Control character in media path")
    abs_p = os.path.abspath(raw)
    if abs_p.startswith("-"):
        abs_p = os.path.join(".", abs_p)
    return abs_p


def _img_input_args(p: str) -> list[str]:
    """Use -f image2 -pattern_type none for non-GIF static images to prevent %02d sequence hijack without breaking .gif."""
    abs_p = _safe_abs_path(p)
    ext = os.path.splitext(abs_p)[1].lower()
    if ext in _IMAGE2_SINGLE_EXTS:
        return ["-f", "image2", "-pattern_type", "none", "-i", abs_p]
    return ["-i", abs_p]


def _atomic_replace_or_reuse(tmp_out: Path, out_path: Path, min_bytes: int = 512) -> bool:
    """Replace out_path atomically; on Windows WinError 5 when a concurrent reader holds out_path open, reuse valid out_path."""
    try:
        os.replace(tmp_out, out_path)
        return True
    except PermissionError:
        try:
            if out_path.exists() and out_path.stat().st_size >= min_bytes:
                tmp_out.unlink(missing_ok=True)
                return True
        except OSError:
            pass
        return False


def _probe_duration(video_path: str) -> float:
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return 0.0
    try:
        p = subprocess.run(
            [
                ffprobe,
                "-v",
                "error",
                "-show_entries",
                "format=duration",
                "-of",
                "json",
                _safe_abs_path(video_path),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=2.5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if p.returncode != 0:
            return 0.0
        data = json.loads(p.stdout.decode("utf-8", errors="replace"))
        dur = float((data.get("format") or {}).get("duration") or 0.0)
        return max(0.0, dur)
    except Exception:
        return 0.0


def _tmp_tag() -> str:
    return f"{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:6]}"


def _prune_old_sheets(max_files: int = 80, sheets_dir: Path | None = None) -> None:
    try:
        sdir = sheets_dir if sheets_dir is not None else _active_sheets_dir()
        if not sdir.exists():
            return
        now = time.time()
        kept: list[tuple[float, Path]] = []
        for p in sdir.glob("*.jpg"):
            try:
                mt = p.stat().st_mtime
            except OSError:
                continue
            # Clean orphaned .tmp./.src. artifacts older than 10 minutes while never touching active workers
            if ".tmp." in p.name or ".src." in p.name:
                if (now - mt) > 600.0:
                    try:
                        p.unlink(missing_ok=True)
                    except Exception:
                        pass
                continue
            kept.append((mt, p))
        kept.sort(key=lambda x: x[0], reverse=True)
        for _, old in kept[max_files:]:
            try:
                old.unlink(missing_ok=True)
            except Exception:
                pass
    except Exception:
        pass


def _enforce_jpeg_budget(img_path: Path, max_bytes: int = 350_000) -> Path:
    """Thread-safe monotonic JPEG budget enforcer from clean source (never regresses size, never steals stdin)."""
    try:
        if not img_path.exists() or img_path.stat().st_size <= max_bytes:
            return img_path
        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            return img_path
        cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        tag = _tmp_tag()
        src_copy = img_path.with_suffix(f".src.{tag}.jpg")
        try:
            shutil.copy2(img_path, src_copy)
            best_size = img_path.stat().st_size
            # Step 1: single-generation quality ladder from clean source
            for qv in (6, 10, 15, 22, 30):
                tmp = img_path.with_suffix(f".q{qv}.{tag}.tmp.jpg")
                try:
                    p = subprocess.run(
                        [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-i", str(src_copy), "-frames:v", "1", "-q:v", str(qv), str(tmp)],
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=4.0, creationflags=cflags,
                    )
                    if p.returncode == 0 and tmp.exists():
                        csz = tmp.stat().st_size
                        if csz >= 512 and csz < best_size:
                            os.replace(tmp, img_path)
                            best_size = csz
                            if best_size <= max_bytes:
                                return img_path
                finally:
                    tmp.unlink(missing_ok=True)
            # Step 2: high-entropy fallback — progressive downscale (strictly even dims, monotonic best_size)
            for scale_f, qv in ((0.75, 12), (0.60, 16), (0.45, 20), (0.35, 26), (0.25, 28)):
                tmp = img_path.with_suffix(f".sc{int(scale_f*100)}.{tag}.tmp.jpg")
                vf = f"scale='max(2,trunc(iw*{scale_f}/2)*2)':'max(2,trunc(ih*{scale_f}/2)*2)',setsar=1"
                try:
                    p = subprocess.run(
                        [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-i", str(src_copy), "-vf", vf, "-frames:v", "1", "-q:v", str(qv), str(tmp)],
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=4.0, creationflags=cflags,
                    )
                    if p.returncode == 0 and tmp.exists():
                        csz = tmp.stat().st_size
                        if csz >= 512 and csz < best_size:
                            os.replace(tmp, img_path)
                            best_size = csz
                            if best_size <= max_bytes:
                                return img_path
                finally:
                    tmp.unlink(missing_ok=True)
        finally:
            src_copy.unlink(missing_ok=True)
    except Exception:
        pass
    return img_path


def _probe_image_dims(img_path: str) -> tuple[int, int]:
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return (0, 0)
    try:
        abs_p = _safe_abs_path(img_path)
        ext = os.path.splitext(abs_p)[1].lower()
        cmd = [ffprobe, "-v", "error"]
        if ext in _IMAGE2_SINGLE_EXTS:
            cmd += ["-f", "image2", "-pattern_type", "none"]
        cmd += ["-select_streams", "v:0", "-show_entries", "stream=width,height", "-of", "json", abs_p]
        p = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=2.5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if p.returncode != 0:
            return (0, 0)
        data = json.loads(p.stdout.decode("utf-8", errors="replace"))
        streams = data.get("streams") or []
        if not streams:
            return (0, 0)
        return (int(streams[0].get("width") or 0), int(streams[0].get("height") or 0))
    except Exception:
        return (0, 0)


def generate_video_contact_sheet(
    video_path: str,
    fsize: int,
    sig: str,
    cols: int = 4,
    rows: int = 3,
    start_sec: float | None = None,
    end_sec: float | None = None,
    max_bytes: int = 350_000,
) -> dict[str, Any] | None:
    """
    Generate (or return cached) timestamped HD JPEG contact sheet (default 4x3 = 12 frames).
    Supports optional start_sec/end_sec sub-range and adaptive <=max_bytes JPEG cap.
    Returns {"path": str, "kb": float, "duration": float, "range": str, "cached": bool} or None.
    """
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        return None
    try:
        video_path = _safe_abs_path(video_path)
        cols = max(1, min(int(cols), 6))
        rows = max(1, min(int(rows), 5))
        n_frames = cols * rows
        sdir = _active_sheets_dir()
        sdir.mkdir(parents=True, exist_ok=True)
        norm_p = os.path.normcase(video_path)
        dur = _probe_duration(video_path)
        t_start = max(0.0, float(start_sec)) if start_sec is not None else 0.0
        t_end = float(end_sec) if end_sec is not None else dur
        if dur > 0.0:
            t_start = min(t_start, max(0.0, dur - 0.1))
            t_end = min(max(t_start + 0.1, t_end), dur)
        span = max(0.1, t_end - t_start) if (t_end > t_start) else max(0.1, dur)
        range_tag = f"{t_start:.2f}-{t_end:.2f}" if (start_sec is not None or end_sec is not None) else "full"

        key = hashlib.sha256(
            f"vid:{norm_p}:{sig}:{cols}x{rows}:{range_tag}:mb{max_bytes}".encode("utf-8", errors="replace")
        ).hexdigest()[:16]
        out_path = sdir / f"vid_{key}.jpg"
        if out_path.exists() and out_path.stat().st_size > 1024:
            return {
                "path": str(out_path),
                "kb": round(out_path.stat().st_size / 1024.0, 1),
                "duration": round(dur, 1),
                "range": range_tag,
                "frames": n_frames,
                "cached": True,
            }

        tmp_out = sdir / f"vid_{key}.{_tmp_tag()}.tmp.jpg"
        draw = _ffmpeg_font_filter()
        font_esc = _ffmpeg_font_path()
        cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        # Use strictly EVEN height (400x224) so yuv420p pad filter NEVER fails with rc=-22!
        use_fast_seek = (
            (dur > 45.0 or fsize > 100 * 1024 * 1024 or start_sec is not None or end_sec is not None)
            and span > 0.2
            and dur > 0.2
        )
        replaced = False
        try:
            if use_fast_seek:
                def _build_seek_cmd(with_text: bool) -> list[str]:
                    c = [ffmpeg, "-y", "-hide_banner", "-loglevel", "error"]
                    for i in range(n_frames):
                        ts = max(0.0, t_start + (span * (i + 0.5)) / float(n_frames))
                        c += ["-ss", f"{ts:.3f}", "-i", video_path]
                    fc_parts = []
                    for i in range(n_frames):
                        ts = max(0.0, t_start + (span * (i + 0.5)) / float(n_frames))
                        mm = int(ts // 60)
                        ss = ts - mm * 60
                        ts_lbl = f"{mm:02d}\\:{ss:04.1f}"
                        chain = (
                            f"[{i}:v]trim=end_frame=1,setpts=PTS-STARTPTS,"
                            f"scale=400:224:force_original_aspect_ratio=decrease,"
                            f"pad=400:224:(ow-iw)/2:(oh-ih)/2,setsar=1"
                        )
                        if with_text and font_esc:
                            chain += (
                                f",drawtext=fontfile='{font_esc}':text='{ts_lbl}':"
                                f"x=6:y=6:fontsize=18:fontcolor=white:box=1:boxcolor=black@0.65:boxborderw=3"
                            )
                        fc_parts.append(f"{chain}[v{i}]")
                    inputs = "".join(f"[v{i}]" for i in range(n_frames))
                    fc_parts.append(f"{inputs}concat=n={n_frames}:v=1:a=0,tile={cols}x{rows}:padding=4:margin=4:color=black[out]")
                    c += [
                        "-filter_complex",
                        ";".join(fc_parts),
                        "-map",
                        "[out]",
                        "-frames:v",
                        "1",
                        "-q:v",
                        "4",
                        str(tmp_out),
                    ]
                    return c

                try:
                    p = subprocess.run(_build_seek_cmd(bool(font_esc)), stdin=subprocess.DEVNULL, capture_output=True, timeout=8.0, creationflags=cflags)
                    ok_run = (p.returncode == 0 and tmp_out.exists() and tmp_out.stat().st_size >= 1024)
                except subprocess.TimeoutExpired:
                    ok_run = False
                if not ok_run and font_esc:
                    tmp_out.unlink(missing_ok=True)
                    p = subprocess.run(_build_seek_cmd(False), stdin=subprocess.DEVNULL, capture_output=True, timeout=7.0, creationflags=cflags)
            else:
                fps_val = (float(n_frames) / max(0.05, dur)) if dur > 0.05 else 2.0
                vf_chain = [
                    f"fps={fps_val:.4f}",
                    "scale=400:224:force_original_aspect_ratio=decrease",
                    "pad=400:224:(ow-iw)/2:(oh-ih)/2",
                    "setsar=1",
                ]
                if draw:
                    vf_chain.append(draw)
                vf_chain.append(f"tile={cols}x{rows}:padding=4:margin=4:color=black")
                cmd = [
                    ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                    "-i", video_path, "-vf", ",".join(vf_chain), "-frames:v", "1", "-q:v", "4", str(tmp_out),
                ]
                try:
                    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=8.0, creationflags=cflags)
                    ok_run = (p.returncode == 0 and tmp_out.exists() and tmp_out.stat().st_size >= 1024)
                except subprocess.TimeoutExpired:
                    ok_run = False
                if not ok_run and draw:
                    tmp_out.unlink(missing_ok=True)
                    vf_plain = (
                        f"fps={fps_val:.4f},scale=400:224:force_original_aspect_ratio=decrease,"
                        f"pad=400:224:(ow-iw)/2:(oh-ih)/2,setsar=1,tile={cols}x{rows}:padding=4:margin=4:color=black"
                    )
                    cmd_plain = [
                        ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                        "-i", video_path, "-vf", vf_plain, "-frames:v", "1", "-q:v", "4", str(tmp_out),
                    ]
                    p = subprocess.run(cmd_plain, stdin=subprocess.DEVNULL, capture_output=True, timeout=7.0, creationflags=cflags)

            if p.returncode == 0 and tmp_out.exists() and tmp_out.stat().st_size >= 1024:
                _enforce_jpeg_budget(tmp_out, max_bytes=max_bytes)
                if _atomic_replace_or_reuse(tmp_out, out_path, min_bytes=1024):
                    replaced = True
                    _prune_old_sheets(sheets_dir=sdir)
                    return {
                        "path": str(out_path),
                        "kb": round(out_path.stat().st_size / 1024.0, 1),
                        "duration": round(dur, 1),
                        "range": range_tag,
                        "frames": n_frames,
                        "cached": False,
                    }
        finally:
            if not replaced:
                try:
                    tmp_out.unlink(missing_ok=True)
                except Exception:
                    pass
    except Exception:
        pass
    return None


def generate_folder_contact_sheet(
    dir_path: str,
    max_images: int = 16,
    cols: int = 4,
    rows: int | None = None,
    min_images: int = 4,
    max_bytes: int = 350_000,
) -> dict[str, Any] | None:
    """
    Tile up to max_images sorted images in `dir_path` into a cached HD JPEG contact sheet.
    Handles mixed resolutions & Cyrillic/spaces/parentheses paths via scale+pad+setsar=1.
    Returns {"path": str, "kb": float, "count": int, "total_in_dir": int, "files": list[str], "cached": bool} or None.
    """
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        return None
    try:
        dir_path = _safe_abs_path(dir_path)
        cols = max(1, min(int(cols), 6))
        if rows is not None:
            rows = max(1, min(int(rows), 5))
            max_images = min(max_images, cols * rows)
        d = Path(dir_path)
        if not d.is_dir():
            return None
        imgs = sorted(
            [p for p in d.iterdir() if p.is_file() and p.suffix.lower() in IMAGE_EXTS],
            key=lambda p: p.name.lower(),
        )
        total_in_dir = len(imgs)
        if total_in_dir < min_images:
            return None
        if total_in_dir > max_images:
            step = (total_in_dir - 1) / float(max(1, max_images - 1))
            picked = [imgs[int(round(i * step))] for i in range(max_images)]
        else:
            picked = imgs
        n = len(picked)
        picked_names = [p.name for p in picked]
        sig_parts = [f"{p.name}:{p.stat().st_mtime_ns}:{p.stat().st_size}" for p in picked]
        norm_d = os.path.normcase(os.path.abspath(dir_path))
        eff_rows = rows if rows is not None else ((n + cols - 1) // cols)
        key = hashlib.sha256(
            f"dir:{norm_d}:{cols}x{eff_rows}:mb{max_bytes}:{'|'.join(sig_parts)}".encode("utf-8", errors="replace")
        ).hexdigest()[:16]

        sdir = _active_sheets_dir()
        sdir.mkdir(parents=True, exist_ok=True)
        out_path = sdir / f"dir_{key}.jpg"
        if out_path.exists() and out_path.stat().st_size >= 1024:
            return {
                "path": str(out_path),
                "kb": round(out_path.stat().st_size / 1024.0, 1),
                "count": n,
                "total_in_dir": total_in_dir,
                "files": picked_names,
                "cached": True,
            }

        tmp_out = sdir / f"dir_{key}.{_tmp_tag()}.tmp.jpg"
        cmd = [ffmpeg, "-y", "-hide_banner", "-loglevel", "error"]
        for p in picked:
            cmd += _img_input_args(str(p))
        fc_parts = []
        for i in range(n):
            fc_parts.append(
                f"[{i}:v]scale=400:260:force_original_aspect_ratio=decrease,"
                f"pad=400:260:(ow-iw)/2:(oh-ih)/2,setsar=1[v{i}]"
            )
        inputs = "".join(f"[v{i}]" for i in range(n))
        fc_parts.append(
            f"{inputs}concat=n={n}:v=1:a=0,tile={cols}x{eff_rows}:padding=4:margin=4:color=black[out]"
        )
        cmd += [
            "-filter_complex", ";".join(fc_parts),
            "-map", "[out]", "-frames:v", "1", "-q:v", "4", str(tmp_out),
        ]
        cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        replaced = False
        try:
            res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=8.0, creationflags=cflags)
            if res.returncode == 0 and tmp_out.exists() and tmp_out.stat().st_size >= 1024:
                _enforce_jpeg_budget(tmp_out, max_bytes=max_bytes)
                if _atomic_replace_or_reuse(tmp_out, out_path, min_bytes=1024):
                    replaced = True
                    _prune_old_sheets(sheets_dir=sdir)
                    return {
                        "path": str(out_path),
                        "kb": round(out_path.stat().st_size / 1024.0, 1),
                        "count": n,
                        "total_in_dir": total_in_dir,
                        "files": picked_names,
                        "cached": False,
                    }
        finally:
            if not replaced:
                try:
                    tmp_out.unlink(missing_ok=True)
                except Exception:
                    pass
    except Exception:
        pass
    return None


def generate_image_crop(
    img_path: str,
    box: str | None = None,
    max_dim: int = 1280,
    max_bytes: int = 350_000,
) -> dict[str, Any] | None:
    """Crop region box='x1,y1,x2,y2' (<=1.0 normalized OR >1.0 pixels) + resize <=max_dim + <=max_bytes JPEG."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        return None
    try:
        img_path = _safe_abs_path(img_path)
        if not os.path.isfile(img_path):
            return None
        w, h = _probe_image_dims(img_path)
        if w <= 0 or h <= 0:
            return None

        x1, y1, x2, y2 = 0, 0, w, h
        if box and box.strip():
            parts = [float(p.strip()) for p in box.split(",")]
            if len(parts) != 4:
                return None
            fx1, fy1, fx2, fy2 = parts
            if max(abs(fx1), abs(fy1), abs(fx2), abs(fy2)) <= 1.0:
                x1, y1 = int(round(fx1 * w)), int(round(fy1 * h))
                x2, y2 = int(round(fx2 * w)), int(round(fy2 * h))
            else:
                x1, y1, x2, y2 = int(round(fx1)), int(round(fy1)), int(round(fx2)), int(round(fy2))
            x1 = max(0, min(x1, w - 2))
            y1 = max(0, min(y1, h - 2))
            x2 = max(x1 + 2, min(x2, w))
            y2 = max(y1 + 2, min(y2, h))

        cw = max(2, (x2 - x1) & ~1)
        ch = max(2, (y2 - y1) & ~1)
        if x1 + cw > w:
            cw = max(2, (w - x1) & ~1)
        if y1 + ch > h:
            ch = max(2, (h - y1) & ~1)

        st = os.stat(img_path)
        norm_p = os.path.normcase(os.path.abspath(img_path))
        key = hashlib.sha256(
            f"crop:{norm_p}:{st.st_mtime_ns}:{st.st_size}:{x1},{y1},{cw},{ch}:{max_dim}:mb{max_bytes}".encode("utf-8", errors="replace")
        ).hexdigest()[:16]
        sdir = _active_sheets_dir()
        sdir.mkdir(parents=True, exist_ok=True)
        out_path = sdir / f"crop_{key}.jpg"
        if out_path.exists() and out_path.stat().st_size >= 128:
            return {
                "path": str(out_path),
                "kb": round(out_path.stat().st_size / 1024.0, 1),
                "orig": f"{w}x{h}",
                "crop": f"{x1},{y1},{cw}x{ch}",
                "cached": True,
            }

        vf = (
            f"crop={cw}:{ch}:{x1}:{y1},"
            f"scale='if(gt(iw,ih),min({max_dim},iw),-2)':'if(gt(iw,ih),-2,min({max_dim},ih))',"
            f"setsar=1"
        )
        tmp_out = sdir / f"crop_{key}.{_tmp_tag()}.tmp.jpg"
        cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        replaced = False
        try:
            res = subprocess.run(
                [ffmpeg, "-y", "-hide_banner", "-loglevel", "error"] + _img_input_args(img_path) + ["-vf", vf, "-frames:v", "1", "-q:v", "4", str(tmp_out)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=6.0,
                creationflags=cflags,
            )
            if res.returncode == 0 and tmp_out.exists() and tmp_out.stat().st_size >= 128:
                _enforce_jpeg_budget(tmp_out, max_bytes=max_bytes)
                if _atomic_replace_or_reuse(tmp_out, out_path, min_bytes=128):
                    replaced = True
                    _prune_old_sheets(sheets_dir=sdir)
                    return {
                        "path": str(out_path),
                        "kb": round(out_path.stat().st_size / 1024.0, 1),
                        "orig": f"{w}x{h}",
                        "crop": f"{x1},{y1},{cw}x{ch}",
                        "cached": False,
                    }
        finally:
            if not replaced:
                tmp_out.unlink(missing_ok=True)
    except Exception:
        pass
    return None
