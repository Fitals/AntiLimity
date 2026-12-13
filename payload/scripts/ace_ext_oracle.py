#!/usr/bin/env python3
"""AntiLimity v0.1.4 (ACE) Hardened Multi-Ecosystem External-Type Oracle 2.0.

Supports:
  - JVM bytecode (.class / .jar / .jmod): pure-Python stdlib JVMS §4 binary parser
    (annotations, Record components, InnerClasses, ConstantValue, MethodParameters, Exceptions,
    Signature) + JDK jmods, project-local jars, ForgeGradle/NeoGradle caches, Gradle & Maven caches.
  - Python external stubs & wheels (.whl / .pyi / .py): strictly stdlib ast.parse()
    (zero imports, zero code execution) across .venv/venv/site-packages, wheels, and typings.
  - TypeScript declarations (.d.ts): node_modules/@types, package.json types/typings/exports,
    parsed via vendored Tree-sitter TypeScript with zero-crash stdlib regex fallback.

Security & Handle-Safety Invariants:
  - Zip-bomb, path-traversal, and JVMS bounds hardening (MAX_ARCHIVE_ENTRIES, MAX_ENTRY_BYTES,
    MAX_COMPRESSION_RATIO; zero crashes on hostile fuzz bytes).
  - Strictly ephemeral `with zipfile.ZipFile(...)` reads — zero persistent archive locks
    (`0 WinError 32` on Windows unlink while open).
  - Releases DB lock during filesystem/ZIP scans so cold discovery never blocks warm lookups.
  - Persists decoded contracts in SQLite `ext_types` cache (<= 1 ms warm) with ref-counted
    HotRepoCacheRegistry checkout on non-ephemeral repositories.
"""

from __future__ import annotations

import argparse
import ast
import collections
import json
import os
import re
import shutil
import sqlite3
import struct
import sys
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ace_common

SCHEMA_VERSION: str = "0.1.4"
GRAPH_SCHEMA_VERSION: str = "0.1.4"
_MEM_CACHE_MAX: int = 512

# Zip-bomb, archive traversal & parser hardening ceilings
MAX_ARCHIVE_ENTRIES: int = 200_000
MAX_ENTRY_BYTES: int = 4 * 1024 * 1024  # 4 MiB per archive member / .pyi / .d.ts
MAX_COMPRESSION_RATIO: int = 100
_MAX_ANN_DEPTH: int = 16
_MAX_ANN_COUNT: int = 512

_CLASS_ACC = [
    (0x0001, "public"),
    (0x0010, "final"),
    (0x0400, "abstract"),
    (0x0200, "interface"),
    (0x2000, "@interface"),
    (0x4000, "enum"),
]
_FIELD_ACC = [
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0040, "volatile"),
    (0x0080, "transient"),
]
_METHOD_ACC = [
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0020, "synchronized"),
    (0x0100, "native"),
    (0x0400, "abstract"),
]
_INNER_ACC = [
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0200, "interface"),
    (0x0400, "abstract"),
    (0x2000, "@interface"),
    (0x4000, "enum"),
]

_PRIM_MAP = {
    "B": "byte", "C": "char", "D": "double", "F": "float",
    "I": "int", "J": "long", "S": "short", "Z": "boolean", "V": "void",
}

_WIN_JDK_VENDORS = (
    "Java", "Eclipse Adoptium", "AdoptOpenJDK", "Microsoft", "Zulu",
    "Amazon Corretto", "BellSoft", "OpenJDK", "Semeru", "JetBrains", "SapMachine",
)

_JVM_PKG_PREFIXES = ("java.", "javax.", "jdk.", "sun.", "com.", "org.", "net.", "io.")


def _active_cache_dir() -> Path:
    """Resolve active ACE cache dir honoring monkeypatched ace_common.ACE_CACHE_DIR and ACE_CACHE_DIR env."""
    default_dir = ace_common.SCRIPTS_DIR / "ace_cache"
    cur = Path(ace_common.ACE_CACHE_DIR)
    if cur != default_dir:
        return cur
    env_raw = str(os.environ.get("ACE_CACHE_DIR", "") or "").strip()
    if env_raw:
        return Path(os.path.abspath(os.path.expanduser(env_raw)))
    return cur


def default_ext_oracle_db_path(repo_root: str | Path | None = None) -> Path:
    cdir = _active_cache_dir()
    if repo_root is not None:
        rid, _ = ace_common.ace_repo_id(str(repo_root))
        return cdir / f"ext_oracle_{rid}.db"
    return cdir / "ext_oracle_global.db"


# -------------------- Archive Security & Bounded Readers --------------------
def _is_safe_archive_member(name: str) -> bool:
    """Reject traversal ('..'), absolute paths, drive prefixes/ADS (':'), and control chars."""
    if not isinstance(name, str) or not name:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        return False
    if name.startswith(("/", "\\")):
        return False
    if ":" in name:
        return False
    for seg in re.split(r"[\\/]+", name):
        if seg == "..":
            return False
    return True


def _is_safe_zip_info(
    zinfo: zipfile.ZipInfo,
    max_bytes: int = MAX_ENTRY_BYTES,
    max_ratio: int = MAX_COMPRESSION_RATIO,
) -> bool:
    """Validate zip member path, uncompressed ceiling, and zip-bomb compression ratio."""
    if not _is_safe_archive_member(zinfo.filename):
        return False
    fsize = int(getattr(zinfo, "file_size", 0) or 0)
    csize = int(getattr(zinfo, "compress_size", 0) or 0)
    if fsize < 0 or csize < 0 or fsize > max_bytes:
        return False
    if csize > 0:
        if (fsize / csize) > max_ratio:
            return False
    elif fsize > 0:
        # Claimed non-zero uncompressed data with 0 compressed bytes -> suspicious
        return False
    return True


def _read_zip_member_bounded(
    zf: zipfile.ZipFile,
    member_name: str,
    max_bytes: int = MAX_ENTRY_BYTES,
    max_ratio: int = MAX_COMPRESSION_RATIO,
) -> bytes | None:
    """Read a single ZIP member safely with path, ratio, and strict byte-count caps."""
    if not _is_safe_archive_member(member_name):
        return None
    try:
        zinfo = zf.getinfo(member_name)
    except KeyError:
        return None
    if not _is_safe_zip_info(zinfo, max_bytes=max_bytes, max_ratio=max_ratio):
        return None
    try:
        with zf.open(zinfo, "r") as fp:
            raw = fp.read(max_bytes + 1)
    except Exception:
        return None
    if len(raw) > max_bytes:
        return None
    return raw


def _read_text_file_bounded(path: Path, max_bytes: int = MAX_ENTRY_BYTES) -> str | None:
    """Read a UTF-8 text file safely up to max_bytes (refuses reparse points / oversized files)."""
    try:
        if ace_common.is_reparse_or_link(path):
            return None
        st = path.stat()
        if st.st_size < 0 or st.st_size > max_bytes:
            return None
        with open(path, "rb") as fp:
            raw = fp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


# -------------------- Hardened JVMS §4 Classfile Binary Parser --------------------
def _decode_flags(flags: int, table: list[tuple[int, str]]) -> list[str]:
    return [name for bit, name in table if flags & bit]


def _decode_type_desc(desc: str, pos: int = 0) -> tuple[str, int]:
    n = len(desc)
    arr = 0
    while pos < n and desc[pos] == "[" and arr < 255:
        arr += 1
        pos += 1
    if pos >= n:
        return "?", pos
    ch = desc[pos]
    if ch in _PRIM_MAP:
        base = _PRIM_MAP[ch]
        pos += 1
    elif ch == "L":
        semi = desc.find(";", pos + 1)
        if semi == -1:
            return "?", n
        raw = desc[pos + 1:semi].replace("/", ".").replace("$", ".")
        base = raw.split(".")[-1] or "?"
        pos = semi + 1
    else:
        base = ch
        pos += 1
    return base + ("[]" * arr), pos


def _decode_method_desc(desc: str) -> tuple[str, list[str]]:
    if not desc.startswith("("):
        return "?", []
    n = len(desc)
    pos = 1
    params: list[str] = []
    while pos < n and desc[pos] != ")" and len(params) < 256:
        prev = pos
        t, pos = _decode_type_desc(desc, pos)
        params.append(t)
        if pos <= prev:
            break
    if pos >= n or desc[pos] != ")":
        return "?", params
    ret, _ = _decode_type_desc(desc, pos + 1)
    return ret, params


def _skip_element_value(buf: bytes, off: int, depth: int = 0) -> int | None:
    """Skip a JVMS §4.7.16.1 element_value with strict bounds and recursion depth caps."""
    n = len(buf)
    if depth > _MAX_ANN_DEPTH or off >= n:
        return None
    tag = chr(buf[off])
    off += 1
    if tag in ("B", "C", "D", "F", "I", "J", "S", "Z", "s", "c"):
        return off + 2 if off + 2 <= n else None
    if tag == "e":
        return off + 4 if off + 4 <= n else None
    if tag == "@":
        res = _parse_single_annotation(buf, off, None, depth + 1)
        return res[1] if res is not None else None
    if tag == "[":
        if off + 2 > n:
            return None
        cnt = struct.unpack_from(">H", buf, off)[0]
        off += 2
        if cnt > _MAX_ANN_COUNT:
            return None
        for _ in range(cnt):
            nxt = _skip_element_value(buf, off, depth + 1)
            if nxt is None or nxt <= off:
                return None
            off = nxt
        return off
    return None


def _parse_single_annotation(
    buf: bytes,
    off: int,
    utf8_fn: Any,
    depth: int = 0,
) -> tuple[str, int] | None:
    """Parse one JVMS §4.7.16 annotation entry returning ('@SimpleName', next_off) or None."""
    n = len(buf)
    if depth > _MAX_ANN_DEPTH or off + 4 > n:
        return None
    type_idx, num_pairs = struct.unpack_from(">HH", buf, off)
    off += 4
    if num_pairs > _MAX_ANN_COUNT:
        return None
    ann_name = ""
    if callable(utf8_fn):
        raw_desc = utf8_fn(type_idx)
        if raw_desc:
            simple, _ = _decode_type_desc(raw_desc, 0)
            if simple and simple != "?":
                ann_name = f"@{simple}"
    for _ in range(num_pairs):
        if off + 2 > n:
            return None
        off += 2  # element_name_index
        nxt = _skip_element_value(buf, off, depth + 1)
        if nxt is None or nxt <= off:
            return None
        off = nxt
    return ann_name, off


def _parse_annotations_attr(buf: bytes, utf8_fn: Any) -> list[str]:
    """Parse RuntimeVisibleAnnotations / RuntimeInvisibleAnnotations safely (never crashes)."""
    n = len(buf)
    if n < 2:
        return []
    cnt = struct.unpack_from(">H", buf, 0)[0]
    if cnt > _MAX_ANN_COUNT:
        cnt = _MAX_ANN_COUNT
    off = 2
    out: list[str] = []
    seen: set[str] = set()
    for _ in range(cnt):
        parsed = _parse_single_annotation(buf, off, utf8_fn, 0)
        if parsed is None:
            break
        ann_name, nxt = parsed
        if ann_name and ann_name not in seen:
            seen.add(ann_name)
            out.append(ann_name)
        if nxt <= off:
            break
        off = nxt
    return out


def _collect_annotations(attrs: dict[str, bytes], utf8_fn: Any) -> list[str]:
    anns: list[str] = []
    seen: set[str] = set()
    for key in ("RuntimeVisibleAnnotations", "RuntimeInvisibleAnnotations"):
        buf = attrs.get(key)
        if buf:
            for a in _parse_annotations_attr(buf, utf8_fn):
                if a not in seen:
                    seen.add(a)
                    anns.append(a)
    if "Deprecated" in attrs and "@Deprecated" not in seen:
        anns.append("@Deprecated")
    return anns


def parse_classfile_bytes(raw: bytes) -> dict[str, Any]:
    """Hardened pure-Python stdlib JVMS §4 classfile binary parser (zero javap, zero third-party deps).

    Enforces strict bounds on constant-pool count, entries, attributes, descriptors, and nested
    annotations so hostile/truncated inputs raise ValueError cleanly (never IndexError/struct.error/OOM).
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError("Classfile input must be bytes")
    buf = bytes(raw)
    n = len(buf)
    if n < 10 or n > MAX_ENTRY_BYTES:
        raise ValueError(f"Invalid classfile length: {n}")

    magic, _minor, major, cp_count = struct.unpack_from(">IHHH", buf, 0)
    if magic != 0xCAFEBABE:
        raise ValueError(f"Invalid JVM magic: {magic:#x}")
    if cp_count < 1 or cp_count > n + 2:
        raise ValueError(f"Invalid constant pool count {cp_count} for {n}-byte classfile")

    off = 10
    cp: list[Any] = [None] * cp_count
    idx = 1
    while idx < cp_count:
        if off >= n:
            raise ValueError(f"Truncated constant pool at idx={idx}, off={off}")
        tag = buf[off]
        off += 1
        if tag == 1:  # CONSTANT_Utf8
            if off + 2 > n:
                raise ValueError(f"Truncated CONSTANT_Utf8 length at idx={idx}")
            ln = struct.unpack_from(">H", buf, off)[0]
            off += 2
            if off + ln > n:
                raise ValueError(f"Truncated CONSTANT_Utf8 bytes at idx={idx}")
            cp[idx] = ("utf8", buf[off:off + ln].decode("utf-8", errors="replace"))
            off += ln
        elif tag == 3:  # CONSTANT_Integer
            if off + 4 > n:
                raise ValueError(f"Truncated CONSTANT_Integer at idx={idx}")
            cp[idx] = ("int", struct.unpack_from(">i", buf, off)[0])
            off += 4
        elif tag == 4:  # CONSTANT_Float
            if off + 4 > n:
                raise ValueError(f"Truncated CONSTANT_Float at idx={idx}")
            cp[idx] = ("float", struct.unpack_from(">f", buf, off)[0])
            off += 4
        elif tag == 5:  # CONSTANT_Long (2 slots)
            if off + 8 > n or idx + 1 >= cp_count:
                raise ValueError(f"Truncated CONSTANT_Long at idx={idx}")
            cp[idx] = ("long", struct.unpack_from(">q", buf, off)[0])
            off += 8
            idx += 1
        elif tag == 6:  # CONSTANT_Double (2 slots)
            if off + 8 > n or idx + 1 >= cp_count:
                raise ValueError(f"Truncated CONSTANT_Double at idx={idx}")
            cp[idx] = ("double", struct.unpack_from(">d", buf, off)[0])
            off += 8
            idx += 1
        elif tag in (7, 8, 16, 19, 20):  # Class, String, MethodType, Module, Package
            if off + 2 > n:
                raise ValueError(f"Truncated CP tag {tag} at idx={idx}")
            cp[idx] = (tag, struct.unpack_from(">H", buf, off)[0])
            off += 2
        elif tag in (9, 10, 11, 12, 17, 18):  # Refs, NameAndType, Dynamic, InvokeDynamic
            if off + 4 > n:
                raise ValueError(f"Truncated CP tag {tag} at idx={idx}")
            cp[idx] = (tag, struct.unpack_from(">HH", buf, off))
            off += 4
        elif tag == 15:  # MethodHandle
            if off + 3 > n:
                raise ValueError(f"Truncated CONSTANT_MethodHandle at idx={idx}")
            cp[idx] = (tag, buf[off], struct.unpack_from(">H", buf, off + 1)[0])
            off += 3
        else:
            raise ValueError(f"Unknown constant pool tag {tag} at idx={idx}, off={off - 1}")
        idx += 1

    def utf8(i: int) -> str:
        if 0 < i < cp_count and cp[i] and cp[i][0] == "utf8":
            return cp[i][1]
        return ""

    def cls_name(i: int) -> str:
        if 0 < i < cp_count and cp[i] and cp[i][0] == 7:
            return utf8(cp[i][1]).replace("/", ".")
        return ""

    def const_val(i: int, desc_hint: str = "") -> Any:
        if 0 < i < cp_count and cp[i]:
            t = cp[i][0]
            if t == "int":
                v = cp[i][1]
                if desc_hint == "Z":
                    return bool(v)
                if desc_hint == "C" and 0 <= v <= 0x10FFFF:
                    return chr(v)
                return v
            if t in ("float", "long", "double"):
                return cp[i][1]
            if t == 8:
                return utf8(cp[i][1])
        return None

    def read_attrs_from(src_buf: bytes, cur_off: int) -> tuple[dict[str, bytes], int]:
        src_n = len(src_buf)
        if cur_off + 2 > src_n:
            raise ValueError(f"Truncated attribute count at off={cur_off}")
        acnt = struct.unpack_from(">H", src_buf, cur_off)[0]
        cur_off += 2
        if acnt * 6 > (src_n - cur_off):
            raise ValueError(f"Invalid attribute count {acnt} at off={cur_off}")
        attrs: dict[str, bytes] = {}
        for _ in range(acnt):
            if cur_off + 6 > src_n:
                raise ValueError(f"Truncated attribute header at off={cur_off}")
            aname_i, alen = struct.unpack_from(">HI", src_buf, cur_off)
            cur_off += 6
            if alen > (src_n - cur_off):
                raise ValueError(f"Truncated attribute payload (len={alen}) at off={cur_off}")
            attrs[utf8(aname_i)] = src_buf[cur_off:cur_off + alen]
            cur_off += alen
        return attrs, cur_off

    if off + 8 > n:
        raise ValueError("Truncated class header")
    acc_flags, this_idx, super_idx, iface_cnt = struct.unpack_from(">HHHH", buf, off)
    off += 8
    if iface_cnt * 2 > (n - off):
        raise ValueError(f"Invalid interface count {iface_cnt}")
    interfaces: list[str] = []
    for _ in range(iface_cnt):
        ii = struct.unpack_from(">H", buf, off)[0]
        off += 2
        iname = cls_name(ii)
        if iname:
            interfaces.append(iname)

    if off + 2 > n:
        raise ValueError("Truncated field count")
    field_cnt = struct.unpack_from(">H", buf, off)[0]
    off += 2
    if field_cnt * 8 > (n - off):
        raise ValueError(f"Invalid field count {field_cnt}")
    fields: list[dict[str, Any]] = []
    for _ in range(field_cnt):
        if off + 6 > n:
            raise ValueError("Truncated field entry")
        fa, fn_i, fd_i = struct.unpack_from(">HHH", buf, off)
        off += 6
        fattrs, off = read_attrs_from(buf, off)
        if fa & 0x1000:  # ACC_SYNTHETIC
            continue
        desc = utf8(fd_i)
        ftype, _ = _decode_type_desc(desc)
        fobj: dict[str, Any] = {
            "name": utf8(fn_i),
            "type": ftype,
            "descriptor": desc,
            "modifiers": _decode_flags(fa, _FIELD_ACC),
        }
        if "ConstantValue" in fattrs and len(fattrs["ConstantValue"]) == 2:
            cv_i = struct.unpack_from(">H", fattrs["ConstantValue"], 0)[0]
            fobj["constant"] = const_val(cv_i, desc)
        if "Signature" in fattrs and len(fattrs["Signature"]) == 2:
            fobj["generic_sig"] = utf8(struct.unpack_from(">H", fattrs["Signature"], 0)[0])
        if "Deprecated" in fattrs:
            fobj["deprecated"] = True
        fanns = _collect_annotations(fattrs, utf8)
        if fanns:
            fobj["annotations"] = fanns
        fields.append(fobj)

    if off + 2 > n:
        raise ValueError("Truncated method count")
    method_cnt = struct.unpack_from(">H", buf, off)[0]
    off += 2
    if method_cnt * 8 > (n - off):
        raise ValueError(f"Invalid method count {method_cnt}")
    methods: list[dict[str, Any]] = []
    for _ in range(method_cnt):
        if off + 6 > n:
            raise ValueError("Truncated method entry")
        ma, mn_i, md_i = struct.unpack_from(">HHH", buf, off)
        off += 6
        mattrs, off = read_attrs_from(buf, off)
        if (ma & 0x1000) or (ma & 0x0040):  # ACC_SYNTHETIC | ACC_BRIDGE
            continue
        mname = utf8(mn_i)
        if mname == "<clinit>":
            continue
        desc = utf8(md_i)
        ret_t, param_ts = _decode_method_desc(desc)
        param_names: list[str] = []
        if "MethodParameters" in mattrs and len(mattrs["MethodParameters"]) >= 1:
            mpb = mattrs["MethodParameters"]
            pcnt = mpb[0]
            poff = 1
            for _ in range(pcnt):
                if poff + 4 > len(mpb):
                    break
                pni, _pacc = struct.unpack_from(">HH", mpb, poff)
                poff += 4
                param_names.append(utf8(pni) if pni else "")
        throws_list: list[str] = []
        if "Exceptions" in mattrs and len(mattrs["Exceptions"]) >= 2:
            eb = mattrs["Exceptions"]
            ecnt = struct.unpack_from(">H", eb, 0)[0]
            for ei in range(min(ecnt, 64)):
                if 2 + 2 * (ei + 1) <= len(eb):
                    ci = struct.unpack_from(">H", eb, 2 + 2 * ei)[0]
                    cnm = cls_name(ci).split(".")[-1]
                    if cnm:
                        throws_list.append(cnm)
        mobj: dict[str, Any] = {
            "name": mname,
            "return_type": ret_t,
            "params": param_ts,
            "param_names": param_names,
            "descriptor": desc,
            "modifiers": _decode_flags(ma, _METHOD_ACC),
        }
        if throws_list:
            mobj["throws"] = throws_list
        if "Signature" in mattrs and len(mattrs["Signature"]) == 2:
            mobj["generic_sig"] = utf8(struct.unpack_from(">H", mattrs["Signature"], 0)[0])
        if "Deprecated" in mattrs:
            mobj["deprecated"] = True
        manns = _collect_annotations(mattrs, utf8)
        if manns:
            mobj["annotations"] = manns
        methods.append(mobj)

    cattrs, off = read_attrs_from(buf, off)
    class_sig = (
        utf8(struct.unpack_from(">H", cattrs["Signature"], 0)[0])
        if ("Signature" in cattrs and len(cattrs["Signature"]) == 2)
        else None
    )
    class_anns = _collect_annotations(cattrs, utf8)

    # JVMS §4.7.30 Record components
    record_components: list[dict[str, Any]] = []
    if "Record" in cattrs and len(cattrs["Record"]) >= 2:
        rb = cattrs["Record"]
        rcnt = struct.unpack_from(">H", rb, 0)[0]
        roff = 2
        for _ in range(min(rcnt, 256)):
            if roff + 6 > len(rb):
                break
            rni, rdi = struct.unpack_from(">HH", rb, roff)
            roff += 4
            try:
                rattrs, roff = read_attrs_from(rb, roff)
            except ValueError:
                break
            rdesc = utf8(rdi)
            rtype, _ = _decode_type_desc(rdesc)
            rc_obj: dict[str, Any] = {
                "name": utf8(rni),
                "type": rtype,
                "descriptor": rdesc,
            }
            if "Signature" in rattrs and len(rattrs["Signature"]) == 2:
                rc_obj["generic_sig"] = utf8(struct.unpack_from(">H", rattrs["Signature"], 0)[0])
            ranns = _collect_annotations(rattrs, utf8)
            if ranns:
                rc_obj["annotations"] = ranns
            record_components.append(rc_obj)

    # JVMS §4.7.6 InnerClasses
    inner_classes: list[dict[str, Any]] = []
    if "InnerClasses" in cattrs and len(cattrs["InnerClasses"]) >= 2:
        ib = cattrs["InnerClasses"]
        icnt = struct.unpack_from(">H", ib, 0)[0]
        ioff = 2
        for _ in range(min(icnt, 256)):
            if ioff + 8 > len(ib):
                break
            ic_i, oc_i, in_i, iacc = struct.unpack_from(">HHHH", ib, ioff)
            ioff += 8
            ic_fqcn = cls_name(ic_i) if ic_i else ""
            oc_fqcn = cls_name(oc_i) if oc_i else ""
            in_simple = utf8(in_i) if in_i else ""
            if ic_fqcn and in_simple:
                inner_classes.append({
                    "fqcn": ic_fqcn,
                    "outer": oc_fqcn,
                    "inner_name": in_simple,
                    "modifiers": _decode_flags(iacc, _INNER_ACC),
                })

    fqcn = cls_name(this_idx)
    if not fqcn:
        raise ValueError("Missing class name in constant pool")
    super_cls = cls_name(super_idx) if super_idx else ""
    kind = "class"
    if acc_flags & 0x2000:
        kind = "@interface"
    elif acc_flags & 0x0200:
        kind = "interface"
    elif acc_flags & 0x4000:
        kind = "enum"
    elif "Record" in cattrs:
        kind = "record"

    mods = [m for m in _decode_flags(acc_flags, _CLASS_ACC) if m not in ("interface", "@interface", "enum")]
    out: dict[str, Any] = {
        "ecosystem": "jvm",
        "fqcn": fqcn,
        "simple_name": fqcn.split(".")[-1],
        "major_version": major,
        "kind": kind,
        "modifiers": mods,
        "super": super_cls,
        "interfaces": interfaces,
        "generic_sig": class_sig,
        "annotations": class_anns,
        "fields": fields,
        "methods": methods,
    }
    if record_components:
        out["record_components"] = record_components
    if inner_classes:
        out["inner_classes"] = inner_classes
    if "Deprecated" in cattrs:
        out["deprecated"] = True
    return out


def parse_classfile_safe(raw: bytes) -> dict[str, Any] | None:
    """Bounds-safe wrapper around parse_classfile_bytes returning None on malformed bytes."""
    try:
        return parse_classfile_bytes(raw)
    except (ValueError, struct.error, IndexError, TypeError):
        return None


def format_ext_type_card(parsed: dict[str, Any], source_jar: str, max_members: int = 40) -> str:
    """Format a parsed JVM classfile into an ultra-compact external-type contract card."""
    mods = " ".join(parsed.get("modifiers") or [])
    anns_hdr = " ".join(parsed.get("annotations") or [])
    ann_prefix = f"{anns_hdr} " if anns_hdr else ""
    rec_comps = parsed.get("record_components") or []
    rec_sig = ""
    if rec_comps:
        rec_sig = "(" + ", ".join(
            f"{(' '.join(rc.get('annotations') or []) + ' ') if rc.get('annotations') else ''}{rc['type']} {rc['name']}"
            for rc in rec_comps[:16]
        ) + ")"
    sup = (
        f" extends {parsed['super'].split('.')[-1]}"
        if parsed.get("super") and parsed["super"] not in ("java.lang.Object", "java.lang.Record")
        else ""
    )
    ifaces = (
        f" implements {', '.join(i.split('.')[-1] for i in parsed['interfaces'])}"
        if parsed.get("interfaces")
        else ""
    )
    lines = [
        f"=== EXT {ann_prefix}{mods + ' ' if mods else ''}{parsed['kind']} {parsed['fqcn']}{rec_sig}{sup}{ifaces} (from {source_jar}, JVMS v{parsed['major_version']}) ==="
    ]

    if rec_comps:
        for rc in rec_comps[:max_members]:
            ra = " ".join(rc.get("annotations") or [])
            lines.append(f"  R {ra + ' ' if ra else ''}{rc['type']} {rc['name']}")

    all_fields = parsed.get("fields") or []
    pub_fields = [f for f in all_fields if "public" in f["modifiers"] or "protected" in f["modifiers"]]
    priv_fields = [f for f in all_fields if f not in pub_fields]
    show_fields = (pub_fields + priv_fields)[:max_members]
    for f in show_fields:
        fa = " ".join(f.get("annotations") or [])
        fm = " ".join(f["modifiers"])
        cv = f" = {f['constant']!r}" if "constant" in f and f["constant"] is not None else ""
        lines.append(f"  F {fa + ' ' if fa else ''}{fm + ' ' if fm else ''}{f['type']} {f['name']}{cv}")
    if len(all_fields) > len(show_fields):
        lines.append(f"  ... (+{len(all_fields) - len(show_fields)} more fields)")

    all_methods = parsed.get("methods") or []
    pub_methods = [m for m in all_methods if "public" in m["modifiers"] or "protected" in m["modifiers"]]
    other_methods = [m for m in all_methods if m not in pub_methods]
    show_methods = (pub_methods + other_methods)[:max_members]
    for m in show_methods:
        ma = " ".join(m.get("annotations") or [])
        mm = " ".join(m["modifiers"])
        pnames = m.get("param_names") or []
        p_parts = []
        for idx, pt in enumerate(m["params"]):
            pn = pnames[idx] if idx < len(pnames) and pnames[idx] else ""
            p_parts.append(f"{pt} {pn}".strip())
        thr = f" throws {','.join(m['throws'])}" if m.get("throws") else ""
        ret = "" if m["name"] == "<init>" else (m["return_type"] + " ")
        lines.append(f"  M {ma + ' ' if ma else ''}{mm + ' ' if mm else ''}{ret}{m['name']}({', '.join(p_parts)}){thr}")
    if len(all_methods) > len(show_methods):
        lines.append(f"  ... (+{len(all_methods) - len(show_methods)} more methods)")

    inners = [
        ic for ic in (parsed.get("inner_classes") or [])
        if ic.get("fqcn") != parsed.get("fqcn") and ic.get("inner_name")
    ]
    if inners:
        show_inners = inners[:8]
        inner_str = ", ".join(
            f"{(' '.join(ic.get('modifiers') or []) + ' ') if ic.get('modifiers') else ''}{ic['inner_name']}"
            for ic in show_inners
        )
        more_s = f" (+{len(inners) - len(show_inners)} more)" if len(inners) > len(show_inners) else ""
        lines.append(f"  INNER: {inner_str}{more_s}")

    return "\n".join(lines)


# -------------------- Polyglot Python AST Stub / Wheel Parser (ZERO import/exec) --------------------
def _py_unparse(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return re.sub(r"\s+", " ", ast.unparse(node)).strip()
    except Exception:
        return ""


def _py_format_args(args: ast.arguments) -> str:
    parts: list[str] = []
    posonly = list(args.posonlyargs)
    regular = list(args.args)
    all_pos = posonly + regular
    defaults = list(args.defaults)
    def_offset = len(all_pos) - len(defaults)

    def _fmt_arg(a: ast.arg, dval: ast.AST | None) -> str:
        s = a.arg
        if a.annotation is not None:
            s += f": {_py_unparse(a.annotation)}"
        if dval is not None:
            dv = _py_unparse(dval)
            if len(dv) > 28:
                dv = dv[:25] + "..."
            s += f" = {dv}"
        return s

    for i, a in enumerate(all_pos):
        dv = defaults[i - def_offset] if i >= def_offset else None
        parts.append(_fmt_arg(a, dv))
        if posonly and i == len(posonly) - 1:
            parts.append("/")
    if args.vararg is not None:
        va = f"*{args.vararg.arg}"
        if args.vararg.annotation is not None:
            va += f": {_py_unparse(args.vararg.annotation)}"
        parts.append(va)
    elif args.kwonlyargs:
        parts.append("*")
    for a, dv in zip(args.kwonlyargs, args.kw_defaults):
        parts.append(_fmt_arg(a, dv))
    if args.kwarg is not None:
        ka = f"**{args.kwarg.arg}"
        if args.kwarg.annotation is not None:
            ka += f": {_py_unparse(args.kwarg.annotation)}"
        parts.append(ka)
    return ", ".join(parts)


def parse_python_stub_source(
    source_text: str,
    module_name: str,
    symbol_name: str = "",
    source_label: str = "",
) -> dict[str, Any] | None:
    """Parse Python .pyi/.py source strictly via stdlib ast.parse() (ZERO imports, ZERO exec)."""
    if not source_text or len(source_text.encode("utf-8", errors="replace")) > MAX_ENTRY_BYTES:
        return None
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return None

    def _dec_list(decs: list[ast.expr]) -> list[str]:
        out: list[str] = []
        for d in decs[:6]:
            ds = _py_unparse(d)
            if ds:
                out.append(f"@{ds}")
        return out

    def _doc_line(node: ast.AST) -> str:
        doc = ast.get_docstring(node) or ""
        first = doc.strip().splitlines()[0].strip() if doc.strip() else ""
        return first[:140]

    def _extract_class(cls_node: ast.ClassDef, full_sym: str) -> dict[str, Any]:
        bases = [_py_unparse(b) for b in cls_node.bases if _py_unparse(b)]
        decs = _dec_list(cls_node.decorator_list)
        fields: list[dict[str, Any]] = []
        methods: list[dict[str, Any]] = []
        for stmt in cls_node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                f_entry: dict[str, Any] = {
                    "name": stmt.target.id,
                    "type": _py_unparse(stmt.annotation) or "Any",
                    "modifiers": [],
                }
                if stmt.value is not None:
                    dv = _py_unparse(stmt.value)
                    if dv and dv != "...":
                        f_entry["constant"] = dv[:64]
                fields.append(f_entry)
            elif isinstance(stmt, ast.Assign):
                val_s = _py_unparse(stmt.value)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name) and not tgt.id.startswith("__"):
                        f_entry = {"name": tgt.id, "type": "", "modifiers": []}
                        if val_s and val_s != "...":
                            f_entry["constant"] = val_s[:64]
                        fields.append(f_entry)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                is_async = isinstance(stmt, ast.AsyncFunctionDef)
                ret = _py_unparse(stmt.returns) or ""
                methods.append({
                    "name": stmt.name,
                    "async": is_async,
                    "params_str": _py_format_args(stmt.args),
                    "return_type": ret,
                    "decorators": _dec_list(stmt.decorator_list),
                })
        return {
            "ecosystem": "py",
            "fqcn": full_sym,
            "module": module_name,
            "simple_name": cls_node.name,
            "kind": "class",
            "bases": bases,
            "annotations": decs,
            "doc": _doc_line(cls_node),
            "fields": fields,
            "methods": methods,
            "source": source_label,
        }

    def _extract_func(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, full_sym: str) -> dict[str, Any]:
        return {
            "ecosystem": "py",
            "fqcn": full_sym,
            "module": module_name,
            "simple_name": fn_node.name,
            "kind": "async def" if isinstance(fn_node, ast.AsyncFunctionDef) else "def",
            "annotations": _dec_list(fn_node.decorator_list),
            "params_str": _py_format_args(fn_node.args),
            "return_type": _py_unparse(fn_node.returns) or "",
            "doc": _doc_line(fn_node),
            "fields": [],
            "methods": [],
            "source": source_label,
        }

    if symbol_name:
        parts = [p for p in symbol_name.split(".") if p]
        cur_body: list[ast.stmt] = list(tree.body)
        target_node: ast.AST | None = None
        for idx_p, part in enumerate(parts):
            found_n: ast.AST | None = None
            for stmt in cur_body:
                if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name == part:
                    found_n = stmt
                    break
                if idx_p == len(parts) - 1:
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == part:
                        found_n = stmt
                        break
                    if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == part for t in stmt.targets):
                        found_n = stmt
                        break
            if found_n is None:
                return None
            target_node = found_n
            if idx_p < len(parts) - 1:
                if isinstance(found_n, ast.ClassDef):
                    cur_body = list(found_n.body)
                else:
                    return None
        full_sym = f"{module_name}.{symbol_name}" if module_name else symbol_name
        if isinstance(target_node, ast.ClassDef):
            return _extract_class(target_node, full_sym)
        if isinstance(target_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return _extract_func(target_node, full_sym)
        if isinstance(target_node, ast.AnnAssign):
            return {
                "ecosystem": "py",
                "fqcn": full_sym,
                "module": module_name,
                "simple_name": parts[-1],
                "kind": "const",
                "type": _py_unparse(target_node.annotation),
                "constant": _py_unparse(target_node.value)[:80] if target_node.value is not None else "",
                "annotations": [],
                "fields": [],
                "methods": [],
                "source": source_label,
            }
        if isinstance(target_node, ast.Assign):
            return {
                "ecosystem": "py",
                "fqcn": full_sym,
                "module": module_name,
                "simple_name": parts[-1],
                "kind": "const",
                "type": "",
                "constant": _py_unparse(target_node.value)[:80],
                "annotations": [],
                "fields": [],
                "methods": [],
                "source": source_label,
            }
        return None

    # Module-level summary
    classes: list[str] = []
    funcs: list[dict[str, Any]] = []
    consts: list[dict[str, Any]] = []
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef):
            bases_s = f"({', '.join(_py_unparse(b) for b in stmt.bases)})" if stmt.bases else ""
            classes.append(f"{stmt.name}{bases_s}")
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs.append({
                "name": stmt.name,
                "async": isinstance(stmt, ast.AsyncFunctionDef),
                "params_str": _py_format_args(stmt.args),
                "return_type": _py_unparse(stmt.returns) or "",
                "decorators": _dec_list(stmt.decorator_list),
            })
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            consts.append({
                "name": stmt.target.id,
                "type": _py_unparse(stmt.annotation),
                "constant": _py_unparse(stmt.value)[:48] if stmt.value is not None else "",
            })
        elif isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name) and t.id.isupper():
                    consts.append({"name": t.id, "type": "", "constant": _py_unparse(stmt.value)[:48]})
    return {
        "ecosystem": "py",
        "fqcn": module_name,
        "module": module_name,
        "simple_name": module_name.split(".")[-1],
        "kind": "module",
        "annotations": [],
        "doc": _doc_line(tree),
        "classes": classes,
        "fields": consts,
        "methods": funcs,
        "source": source_label,
    }


def format_py_ext_card(parsed: dict[str, Any], source_label: str, max_members: int = 40) -> str:
    """Format a Python AST-extracted symbol/module contract card."""
    fq = parsed["fqcn"]
    kind = parsed["kind"]
    anns = " ".join(parsed.get("annotations") or [])
    ann_p = f"{anns} " if anns else ""
    bases = f"({', '.join(parsed['bases'])})" if parsed.get("bases") else ""
    lines = [f"=== EXT py {fq} [{ann_p}{kind}{bases}] (from {source_label}) ==="]
    if parsed.get("doc"):
        lines.append(f"  doc: {parsed['doc']}")
    if kind in ("def", "async def"):
        ret_s = f" -> {parsed['return_type']}" if parsed.get("return_type") else ""
        lines.append(f"  M {ann_p}{kind} {parsed['simple_name']}({parsed.get('params_str', '')}){ret_s}")
        return "\n".join(lines)
    if kind == "const":
        tp = f": {parsed['type']}" if parsed.get("type") else ""
        cv = f" = {parsed['constant']}" if parsed.get("constant") else ""
        lines.append(f"  F {parsed['simple_name']}{tp}{cv}")
        return "\n".join(lines)
    for cname in (parsed.get("classes") or [])[:max_members]:
        lines.append(f"  C class {cname}")
    flds = parsed.get("fields") or []
    for f in flds[:max_members]:
        tp = f": {f['type']}" if f.get("type") else ""
        cv = f" = {f['constant']}" if f.get("constant") else ""
        lines.append(f"  F {f['name']}{tp}{cv}")
    if len(flds) > max_members:
        lines.append(f"  ... (+{len(flds) - max_members} more fields)")
    meths = parsed.get("methods") or []
    for m in meths[:max_members]:
        decs = " ".join(m.get("decorators") or [])
        ap = "async " if m.get("async") else ""
        ret_s = f" -> {m['return_type']}" if m.get("return_type") else ""
        lines.append(f"  M {decs + ' ' if decs else ''}{ap}def {m['name']}({m.get('params_str', '')}){ret_s}")
    if len(meths) > max_members:
        lines.append(f"  ... (+{len(meths) - max_members} more methods)")
    return "\n".join(lines)


# -------------------- Polyglot TypeScript .d.ts Parser (Tree-sitter + Regex Fallback) --------------------
_TS_EXPORT_DECL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:declare\s+)?(?:default\s+)?"
    r"(interface|type|class|abstract\s+class|enum|function|const|let|var)\s+"
    r"([A-Za-z_$][A-Za-z0-9_$]*)",
    re.MULTILINE,
)


def _ts_extract_brace_block(text: str, open_pos: int, max_chars: int = 8000) -> str:
    """Extract balanced `{ ... }` block starting at open_pos."""
    n = len(text)
    end_lim = min(n, open_pos + max_chars)
    depth = 0
    in_q = ""
    i = open_pos
    while i < end_lim:
        ch = text[i]
        if in_q:
            if ch == "\\" and i + 1 < end_lim:
                i += 2
                continue
            if ch == in_q:
                in_q = ""
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_q = ch
            i += 1
            continue
        if ch == "/" and i + 1 < end_lim:
            nxt = text[i + 1]
            if nxt == "/":
                nl = text.find("\n", i)
                i = end_lim if nl == -1 else nl + 1
                continue
            if nxt == "*":
                ce = text.find("*/", i + 2)
                i = end_lim if ce == -1 else ce + 2
                continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_pos:i + 1]
        i += 1
    return text[open_pos:end_lim]


def _ts_parse_members_from_body(body: str, max_members: int = 40) -> list[str]:
    inner = body.strip()
    if inner.startswith("{"):
        inner = inner[1:]
    if inner.endswith("}"):
        inner = inner[:-1]
    out: list[str] = []
    for raw_ln in inner.splitlines():
        ln = re.sub(r"//.*$", "", raw_ln).strip()
        if not ln or ln.startswith(("/*", "*", "*/", "}")):
            continue
        ln = ln.rstrip(";,").strip()
        if ln:
            out.append(re.sub(r"\s+", " ", ln)[:160])
            if len(out) >= max_members:
                break
    return out


def parse_ts_dts_source(
    source_text: str,
    pkg_name: str,
    symbol_name: str = "",
    source_label: str = "",
) -> dict[str, Any] | None:
    """Parse TypeScript .d.ts declarations via vendored Tree-sitter TS (regex fallback)."""
    if not source_text or len(source_text.encode("utf-8", errors="replace")) > MAX_ENTRY_BYTES:
        return None

    decls: list[dict[str, Any]] = []
    ts_parser = ace_common.get_ts_parser("typescript")
    if ts_parser is not None:
        try:
            raw_b = source_text.encode("utf-8", errors="replace")
            tree = ts_parser.parse(raw_b)

            def _txt(node: Any) -> str:
                return raw_b[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

            def _visit_ts(node: Any, depth: int = 0) -> None:
                if depth > 6 or len(decls) >= 400:
                    return
                nt = node.type
                if nt in ("export_statement", "ambient_declaration", "module", "internal_module", "statement_block"):
                    for ch in node.children:
                        _visit_ts(ch, depth + 1)
                    return
                if nt in (
                    "interface_declaration",
                    "type_alias_declaration",
                    "class_declaration",
                    "abstract_class_declaration",
                    "enum_declaration",
                    "function_signature",
                    "function_declaration",
                ):
                    nm_n = node.child_by_field_name("name")
                    nm = _txt(nm_n).strip() if nm_n else ""
                    if not nm:
                        return
                    kind_map = {
                        "interface_declaration": "interface",
                        "type_alias_declaration": "type",
                        "class_declaration": "class",
                        "abstract_class_declaration": "abstract class",
                        "enum_declaration": "enum",
                        "function_signature": "function",
                        "function_declaration": "function",
                    }
                    kind = kind_map.get(nt, nt)
                    full_txt = _txt(node).strip()
                    first_ln = re.sub(r"\s+", " ", full_txt.split("{", 1)[0]).strip()[:180]
                    members: list[str] = []
                    body_n = node.child_by_field_name("body")
                    if body_n is not None:
                        for ch in body_n.children:
                            if ch.is_named and ch.type not in ("comment",):
                                m_s = re.sub(r"\s+", " ", _txt(ch)).strip().rstrip(";,")
                                if m_s:
                                    members.append(m_s[:160])
                                    if len(members) >= 40:
                                        break
                    elif nt == "type_alias_declaration":
                        members.append(re.sub(r"\s+", " ", full_txt).rstrip(";")[:220])
                    decls.append({
                        "name": nm,
                        "kind": kind,
                        "header": first_ln,
                        "members": members,
                    })
                    return
                if nt == "lexical_declaration":
                    for ch in node.children:
                        if ch.type == "variable_declarator":
                            nm_n = ch.child_by_field_name("name")
                            nm = _txt(nm_n).strip() if nm_n else ""
                            if nm:
                                decls.append({
                                    "name": nm,
                                    "kind": "const",
                                    "header": re.sub(r"\s+", " ", _txt(ch)).strip().rstrip(";")[:180],
                                    "members": [],
                                })
                    return
                if nt == "program":
                    for ch in node.children:
                        _visit_ts(ch, depth + 1)

            _visit_ts(tree.root_node)
        except Exception:
            decls = []

    if not decls:
        # Clean stdlib regex fallback
        for m in _TS_EXPORT_DECL_RE.finditer(source_text):
            kind = re.sub(r"\s+", " ", m.group(1)).strip()
            nm = m.group(2).strip()
            pos = m.end()
            nl_end = source_text.find("\n", pos)
            if nl_end == -1:
                nl_end = len(source_text)
            line_tail = source_text[m.start():nl_end].strip()
            members: list[str] = []
            if kind in ("interface", "class", "abstract class", "enum"):
                brace_i = source_text.find("{", pos, min(len(source_text), pos + 400))
                if brace_i != -1:
                    blk = _ts_extract_brace_block(source_text, brace_i)
                    members = _ts_parse_members_from_body(blk)
                    header = re.sub(r"\s+", " ", source_text[m.start():brace_i]).strip()[:180]
                else:
                    header = re.sub(r"\s+", " ", line_tail).rstrip(";")[:180]
            elif kind == "type":
                semi = source_text.find(";", pos, min(len(source_text), pos + 600))
                stmt_s = source_text[m.start():semi if semi != -1 else nl_end]
                header = re.sub(r"\s+", " ", stmt_s).strip()[:200]
                members = [header]
            else:
                semi = source_text.find(";", pos, min(len(source_text), pos + 400))
                stmt_s = source_text[m.start():semi if semi != -1 else nl_end]
                header = re.sub(r"\s+", " ", stmt_s).strip()[:200]
            decls.append({"name": nm, "kind": kind, "header": header, "members": members})

    if not decls:
        return None

    if symbol_name:
        sym_l = symbol_name.lower()
        exact = [d for d in decls if d["name"] == symbol_name]
        if not exact:
            exact = [d for d in decls if d["name"].lower() == sym_l]
        if not exact:
            return None
        hit = exact[0]
        full_key = f"{pkg_name}.{hit['name']}" if pkg_name else hit["name"]
        return {
            "ecosystem": "ts",
            "fqcn": full_key,
            "package": pkg_name,
            "simple_name": hit["name"],
            "kind": hit["kind"],
            "header": hit["header"],
            "members": hit["members"],
            "source": source_label,
        }

    # Package-level summary
    return {
        "ecosystem": "ts",
        "fqcn": pkg_name,
        "package": pkg_name,
        "simple_name": pkg_name.split("/")[-1],
        "kind": "module",
        "header": f"module {pkg_name}",
        "members": [f"{d['kind']} {d['name']}" for d in decls[:40]],
        "declarations": decls[:40],
        "source": source_label,
    }


def format_ts_ext_card(parsed: dict[str, Any], source_label: str, max_members: int = 40) -> str:
    """Format a TypeScript .d.ts symbol/module contract card."""
    fq = parsed["fqcn"]
    kind = parsed["kind"]
    lines = [f"=== EXT ts {fq} [{kind}] (from {source_label}) ==="]
    hdr = str(parsed.get("header") or "").strip()
    if hdr and kind != "module":
        lines.append(f"  D {hdr}")
    members = parsed.get("members") or []
    for mem in members[:max_members]:
        if mem != hdr:
            lines.append(f"  M {mem}")
    if len(members) > max_members:
        lines.append(f"  ... (+{len(members) - max_members} more members)")
    return "\n".join(lines)


# -------------------- Unified Multi-Ecosystem ExternalTypeOracle 2.0 --------------------
class ExternalTypeOracle:
    """Hardened Multi-Ecosystem External-Type Oracle (JVM .class/.jar/.jmod, Python .whl/.pyi, TS .d.ts).

    Never holds persistent open `ZipFile` handles across calls: every archive read uses
    an ephemeral `with zipfile.ZipFile(...)` context manager so Windows never hits `WinError 32`.
    Releases DB lock during filesystem/ZIP scans so cold indexing never stalls warm lookups.
    """

    def __init__(self, repo_root: str | Path | None = None, db_path: str | Path | None = None):
        self.repo_root = Path(repo_root).resolve() if repo_root else None
        self.db_path = Path(db_path) if db_path is not None else default_ext_oracle_db_path(self.repo_root)
        self._lock = threading.RLock()
        self._scan_lock = threading.Lock()
        self._closed = False
        self._con = self._open_oracle_db(self.db_path)
        self._mem_cache: collections.OrderedDict[tuple[str, int, str], dict[str, Any]] = collections.OrderedDict()
        self._indexed_groups: set[str] = set()
        self._bootstrapped_local = False
        self._eco_cache: tuple[float, tuple[bool, bool, bool]] | None = None

    @staticmethod
    def _open_oracle_db(db_path: Path) -> sqlite3.Connection:
        p = Path(db_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(p), timeout=10.0, isolation_level=None, check_same_thread=False)
        ddl = (
            """CREATE TABLE IF NOT EXISTS oracle_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS indexed_archives (
                jar_path TEXT PRIMARY KEY,
                mtime_ns INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                priority INTEGER NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS class_locations (
                fqcn TEXT NOT NULL,
                simple_name TEXT NOT NULL,
                alt_name TEXT NOT NULL DEFAULT '',
                jar_path TEXT NOT NULL,
                entry_name TEXT NOT NULL,
                priority INTEGER NOT NULL,
                PRIMARY KEY (fqcn, jar_path)
            )""",
            "CREATE INDEX IF NOT EXISTS idx_cl_simple ON class_locations(simple_name)",
            """CREATE TABLE IF NOT EXISTS ext_types (
                jar_path TEXT NOT NULL,
                mtime_ns INTEGER NOT NULL,
                class_name TEXT NOT NULL,
                contract_json TEXT NOT NULL,
                contract_card TEXT NOT NULL,
                PRIMARY KEY (jar_path, mtime_ns, class_name)
            )""",
        )
        try:
            con.execute("PRAGMA busy_timeout=10000")
            con.execute("PRAGMA foreign_keys=ON")
            con.execute("PRAGMA synchronous=NORMAL")
            _key, lk = ace_common.get_sqlite_path_lock(p)
            with lk:
                for attempt in range(25):
                    try:
                        cur = con.execute("PRAGMA journal_mode").fetchone()
                        if not cur or str(cur[0]).lower() != "wal":
                            con.execute("PRAGMA journal_mode=WAL")
                        for stmt in ddl:
                            con.execute(stmt)
                        # Idempotent schema upgrade from older oracle DBs
                        cl_cols = {r[1] for r in con.execute("PRAGMA table_info(class_locations)").fetchall()}
                        if "alt_name" not in cl_cols:
                            con.execute("ALTER TABLE class_locations ADD COLUMN alt_name TEXT NOT NULL DEFAULT ''")
                        con.execute("CREATE INDEX IF NOT EXISTS idx_cl_alt ON class_locations(alt_name)")
                        prev_sv = con.execute(
                            "SELECT value FROM oracle_meta WHERE key='schema_version'"
                        ).fetchone()
                        if prev_sv is None or str(prev_sv[0]) != SCHEMA_VERSION:
                            # Clear stale cached JVM cards so annotations/Record/InnerClasses re-decode cleanly
                            con.execute("DELETE FROM ext_types")
                            con.execute("DELETE FROM indexed_archives")
                            con.execute(
                                "INSERT OR REPLACE INTO oracle_meta(key, value) VALUES ('schema_version', ?)",
                                (SCHEMA_VERSION,),
                            )
                        break
                    except sqlite3.OperationalError as exc:
                        if ace_common._is_sqlite_busy_error(exc) and attempt < 24:
                            ace_common._sqlite_busy_sleep(attempt)
                            continue
                        raise
            return con
        except Exception:
            try:
                con.close()
            except Exception:
                pass
            raise

    def __enter__(self) -> "ExternalTypeOracle":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._mem_cache.clear()
            try:
                self._con.close()
            except Exception:
                pass

    def _discover_jmod_dirs(self) -> list[Path]:
        """Discover JDK `jmods` via JAVA_HOME, PATH `java`, ProgramFiles standard JDK vendors, and user JDK caches."""
        dirs: list[Path] = []
        seen: set[str] = set()
        cands: list[Path] = []

        jh = os.environ.get("JAVA_HOME")
        if jh:
            cands.append(Path(jh) / "jmods")
        jbin = shutil.which("java")
        if jbin:
            cands.append(Path(jbin).resolve().parent.parent / "jmods")

        for env_k in ("ProgramFiles", "ProgramFiles(x86)"):
            pf = os.environ.get(env_k)
            if not pf:
                continue
            pf_p = Path(pf)
            for vendor in _WIN_JDK_VENDORS:
                vdir = pf_p / vendor
                if vdir.is_dir():
                    try:
                        for sub in sorted(vdir.iterdir(), reverse=True):
                            if sub.is_dir():
                                cands.append(sub / "jmods")
                    except OSError:
                        pass

        home = Path.home()
        for base in (home / ".gradle" / "jdks", home / ".jdks"):
            if base.is_dir():
                try:
                    for sub in sorted(base.iterdir(), reverse=True):
                        if sub.is_dir():
                            cands.append(sub / "jmods")
                except OSError:
                    pass

        for d in cands:
            try:
                rd = str(d.resolve())
            except Exception:
                continue
            if rd not in seen and d.is_dir():
                seen.add(rd)
                dirs.append(d)
        return dirs

    def _index_archive(self, archive_path: Path, priority: int) -> int:
        """Index class locations inside a .jar/.jmod with zip-bomb/traversal hardening and ephemeral ZipFile."""
        try:
            ap_str = str(archive_path.resolve())
            st = archive_path.stat()
        except OSError:
            return 0
        with self._lock:
            if self._closed:
                return 0
            row = self._con.execute(
                "SELECT mtime_ns, size_bytes FROM indexed_archives WHERE jar_path=?",
                (ap_str,),
            ).fetchone()
        if row is not None and row[0] == st.st_mtime_ns and row[1] == st.st_size:
            return 0

        # Scan archive strictly OUTSIDE self._lock using ephemeral ZipFile context manager
        rows: list[tuple[str, str, str, str, str, int]] = []
        try:
            with zipfile.ZipFile(ap_str, "r") as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ARCHIVE_ENTRIES:
                    infos = infos[:MAX_ARCHIVE_ENTRIES]
                for zinfo in infos:
                    nm = zinfo.filename
                    if not nm.endswith(".class") or nm.endswith("module-info.class") or nm.endswith("package-info.class"):
                        continue
                    if not _is_safe_zip_info(zinfo):
                        continue
                    if "$" in nm and re.search(r"\$\d+\.class$", nm):
                        continue
                    cls_rel = nm[8:] if nm.startswith("classes/") else nm
                    fqcn = cls_rel[:-6].replace("/", ".")
                    simple = fqcn.split(".")[-1]
                    alt_name = simple.rsplit("$", 1)[-1] if "$" in simple else ""
                    rows.append((fqcn, simple, alt_name, ap_str, nm, priority))
        except Exception:
            return 0

        def _write_idx() -> None:
            self._con.execute("DELETE FROM class_locations WHERE jar_path=?", (ap_str,))
            if rows:
                self._con.executemany(
                    "INSERT OR REPLACE INTO class_locations"
                    "(fqcn, simple_name, alt_name, jar_path, entry_name, priority) VALUES (?,?,?,?,?,?)",
                    rows,
                )
            self._con.execute(
                "INSERT OR REPLACE INTO indexed_archives(jar_path, mtime_ns, size_bytes, priority) VALUES (?,?,?,?)",
                (ap_str, st.st_mtime_ns, st.st_size, priority),
            )

        with self._lock:
            if self._closed:
                return 0
            ace_common.sqlite_write_immediate(self._con, self.db_path, _write_idx)
        return len(rows)

    @staticmethod
    def _is_binary_jar(p: Path) -> bool:
        n = p.name.lower()
        return n.endswith(".jar") and not any(bad in n for bad in ("-sources.jar", "-javadoc.jar", "-natives-"))

    def _bootstrap_local_and_base_jmod(self) -> None:
        """Scan project-local jars + java.base.jmod strictly OUTSIDE DB lock."""
        with self._scan_lock:
            if self._bootstrapped_local:
                return
            self._bootstrapped_local = True
            if self.repo_root is not None:
                for sub in (
                    self.repo_root / ".gradle" / "loom-cache",
                    self.repo_root / ".gradle" / "forge_gradle",
                    self.repo_root / "build" / "fg_cache",
                    self.repo_root / "build" / "jarjar",
                    self.repo_root / "libs",
                ):
                    if sub.is_dir():
                        try:
                            for jp in sub.rglob("*.jar"):
                                if self._is_binary_jar(jp):
                                    self._index_archive(jp, priority=0)
                        except OSError:
                            pass
            for jd in self._discover_jmod_dirs():
                jb = jd / "java.base.jmod"
                if jb.is_file():
                    self._index_archive(jb, priority=2)
                    break

    def _index_archives_batch(
        self,
        archive_paths: list[Path],
        priority: int,
        *,
        time_budget_sec: float = 1.5,
    ) -> int:
        """Index multiple .jar/.jmod archives in ONE batched SQLite transaction with a strict time cap."""
        if not archive_paths:
            return 0
        t_start = time.monotonic()
        pending_meta: list[tuple[str, int, int]] = []
        with self._lock:
            if self._closed:
                return 0
            for ap in archive_paths:
                try:
                    ap_str = str(ap.resolve())
                    st = ap.stat()
                except OSError:
                    continue
                row = self._con.execute(
                    "SELECT mtime_ns, size_bytes FROM indexed_archives WHERE jar_path=?",
                    (ap_str,),
                ).fetchone()
                if row is not None and row[0] == st.st_mtime_ns and row[1] == st.st_size:
                    continue
                pending_meta.append((ap_str, st.st_mtime_ns, st.st_size))

        if not pending_meta:
            return 0

        # Scan archives strictly OUTSIDE self._lock with strict time budget
        batched_rows: list[tuple[str, str, str, str, str, int]] = []
        batched_archives: list[tuple[str, int, int, int]] = []
        for ap_str, mtime_ns, size_b in pending_meta:
            if (time.monotonic() - t_start) > time_budget_sec:
                break
            jar_rows: list[tuple[str, str, str, str, str, int]] = []
            try:
                with zipfile.ZipFile(ap_str, "r") as zf:
                    infos = zf.infolist()
                    if len(infos) > MAX_ARCHIVE_ENTRIES:
                        infos = infos[:MAX_ARCHIVE_ENTRIES]
                    for zinfo in infos:
                        nm = zinfo.filename
                        if not nm.endswith(".class") or nm.endswith("module-info.class") or nm.endswith("package-info.class"):
                            continue
                        if not _is_safe_zip_info(zinfo):
                            continue
                        if "$" in nm and re.search(r"\$\d+\.class$", nm):
                            continue
                        cls_rel = nm[8:] if nm.startswith("classes/") else nm
                        fqcn = cls_rel[:-6].replace("/", ".")
                        simple = fqcn.split(".")[-1]
                        alt_name = simple.rsplit("$", 1)[-1] if "$" in simple else ""
                        jar_rows.append((fqcn, simple, alt_name, ap_str, nm, priority))
            except Exception:
                continue
            batched_rows.extend(jar_rows)
            batched_archives.append((ap_str, mtime_ns, size_b, priority))

        if not batched_archives:
            return 0

        def _write_batch() -> None:
            for ap_str, _mt, _sz, _pr in batched_archives:
                self._con.execute("DELETE FROM class_locations WHERE jar_path=?", (ap_str,))
            if batched_rows:
                self._con.executemany(
                    "INSERT OR REPLACE INTO class_locations"
                    "(fqcn, simple_name, alt_name, jar_path, entry_name, priority) VALUES (?,?,?,?,?,?)",
                    batched_rows,
                )
            self._con.executemany(
                "INSERT OR REPLACE INTO indexed_archives(jar_path, mtime_ns, size_bytes, priority) VALUES (?,?,?,?)",
                batched_archives,
            )

        with self._lock:
            if self._closed:
                return 0
            ace_common.sqlite_write_immediate(self._con, self.db_path, _write_batch)
        return len(batched_rows)

    def _should_scan_forge_neo(self, q: str) -> bool:
        """Only scan ForgeGradle/NeoGradle user caches for Gradle projects or MC/Forge/Neo namespaces."""
        if q.startswith(("net.minecraft.", "net.minecraftforge.", "net.neoforged.", "com.mojang.", "cpw.mods.")):
            return True
        if self.repo_root is not None:
            if (self.repo_root / "build.gradle").is_file() or (self.repo_root / "build.gradle.kts").is_file():
                return True
        return False

    def _index_forge_neo_caches(self) -> None:
        """Discover ForgeGradle / NeoGradle mapped user-repo JARs strictly outside DB lock (bounded & batched)."""
        with self._scan_lock:
            if "forge_neo_caches" in self._indexed_groups:
                return
            self._indexed_groups.add("forge_neo_caches")
            home = Path.home()
            fg_roots = (
                home / ".gradle" / "caches" / "forge_gradle" / "minecraft_user_repo",
                home / ".gradle" / "caches" / "neoformruntime",
            )
            jar_budget = 6
            cands: list[tuple[float, Path]] = []
            for root in fg_roots:
                if not root.is_dir():
                    continue
                try:
                    for jp in root.rglob("*.jar"):
                        if self._is_binary_jar(jp):
                            try:
                                cands.append((jp.stat().st_mtime, jp))
                            except OSError:
                                pass
                except OSError:
                    pass
            if not cands:
                return
            cands.sort(key=lambda x: x[0], reverse=True)
            chosen = [jp for _mt, jp in cands[:jar_budget]]
            self._index_archives_batch(chosen, priority=0, time_budget_sec=1.0)

    def _index_maven_group_for(self, fqcn: str) -> None:
        """Fast Maven-group-guided indexing inside ~/.gradle/caches & ~/.m2/repository (outside DB lock)."""
        with self._scan_lock:
            parts = fqcn.split(".")
            prefixes = [".".join(parts[:k]) for k in range(min(4, len(parts) - 1), 1, -1)]

            gradle_m2 = Path.home() / ".gradle" / "caches" / "modules-2" / "files-2.1"
            if gradle_m2.is_dir():
                for grp in prefixes:
                    key = f"gradle:{grp}"
                    if key in self._indexed_groups:
                        continue
                    gdir = gradle_m2 / grp
                    if gdir.is_dir():
                        self._indexed_groups.add(key)
                        try:
                            for art_dir in gdir.iterdir():
                                if not art_dir.is_dir():
                                    continue
                                ver_dirs = sorted([d for d in art_dir.iterdir() if d.is_dir()], reverse=True)
                                for vd in ver_dirs[:2]:
                                    for jp in vd.rglob("*.jar"):
                                        if self._is_binary_jar(jp):
                                            self._index_archive(jp, priority=1)
                        except OSError:
                            pass

            m2_repo = Path.home() / ".m2" / "repository"
            if m2_repo.is_dir():
                for grp in prefixes:
                    key = f"m2:{grp}"
                    if key in self._indexed_groups:
                        continue
                    gdir = m2_repo.joinpath(*grp.split("."))
                    if gdir.is_dir():
                        self._indexed_groups.add(key)
                        try:
                            for art_dir in gdir.iterdir():
                                if not art_dir.is_dir():
                                    continue
                                ver_dirs = sorted([d for d in art_dir.iterdir() if d.is_dir()], reverse=True)
                                for vd in ver_dirs[:2]:
                                    for jp in vd.glob("*.jar"):
                                        if self._is_binary_jar(jp):
                                            self._index_archive(jp, priority=1)
                        except OSError:
                            pass

    def _index_extra_jmods(self, fqcn: str) -> None:
        if not fqcn.startswith(("java.", "javax.", "jdk.")):
            return
        with self._scan_lock:
            if "jmods_all" in self._indexed_groups:
                return
            self._indexed_groups.add("jmods_all")
            for jd in self._discover_jmod_dirs():
                try:
                    for jm in jd.glob("*.jmod"):
                        self._index_archive(jm, priority=2)
                except OSError:
                    pass
                break

    def _mem_get(self, key: tuple[str, int, str]) -> dict[str, Any] | None:
        item = self._mem_cache.get(key)
        if item is not None:
            self._mem_cache.move_to_end(key)
            return dict(item)
        return None

    def _mem_put(self, key: tuple[str, int, str], val: dict[str, Any]) -> None:
        self._mem_cache[key] = dict(val)
        self._mem_cache.move_to_end(key)
        while len(self._mem_cache) > _MEM_CACHE_MAX:
            self._mem_cache.popitem(last=False)

    def _cache_lookup(self, src_path: str, mtime_ns: int, cache_key: str, eco: str) -> dict[str, Any] | None:
        mkey = (src_path, mtime_ns, cache_key)
        with self._lock:
            if self._closed:
                return None
            mhit = self._mem_get(mkey)
            if mhit is not None:
                mhit["cache_hit"] = True
                return mhit
            cached = self._con.execute(
                "SELECT contract_json, contract_card FROM ext_types WHERE jar_path=? AND mtime_ns=? AND class_name=?",
                (src_path, mtime_ns, cache_key),
            ).fetchone()
            if cached is not None:
                parsed_obj = json.loads(cached[0])
                res_obj = {
                    "ecosystem": parsed_obj.get("ecosystem", eco),
                    "fqcn": parsed_obj.get("fqcn", cache_key),
                    "jar": os.path.basename(src_path),
                    "jar_path": src_path,
                    "source": src_path,
                    "cache_hit": True,
                    "contract": parsed_obj,
                    "card": cached[1],
                }
                self._mem_put(mkey, res_obj)
                return res_obj
        return None

    def _cache_store(
        self,
        src_path: str,
        mtime_ns: int,
        cache_key: str,
        parsed: dict[str, Any],
        card: str,
        eco: str,
    ) -> dict[str, Any]:
        parsed_json = json.dumps(parsed, separators=(",", ":"))
        res_obj = {
            "ecosystem": eco,
            "fqcn": parsed.get("fqcn", cache_key),
            "jar": os.path.basename(src_path),
            "jar_path": src_path,
            "source": src_path,
            "cache_hit": False,
            "contract": parsed,
            "card": card,
        }
        mkey = (src_path, mtime_ns, cache_key)
        with self._lock:
            if not self._closed:
                ace_common.sqlite_write_immediate(
                    self._con,
                    self.db_path,
                    lambda: self._con.execute(
                        "INSERT OR REPLACE INTO ext_types(jar_path, mtime_ns, class_name, contract_json, contract_card) VALUES (?,?,?,?,?)",
                        (src_path, mtime_ns, cache_key, parsed_json, card),
                    ),
                )
                self._mem_put(mkey, res_obj)
        return res_obj

    def _find_jvm_loc(self, q: str) -> tuple[str, str, str] | None:
        is_fqcn = "." in q
        with self._lock:
            if self._closed:
                return None
            if is_fqcn:
                row = self._con.execute(
                    "SELECT fqcn, jar_path, entry_name FROM class_locations WHERE fqcn=? ORDER BY priority ASC LIMIT 1",
                    (q,),
                ).fetchone()
                if row is None and "$" not in q:
                    # Support Outer.Inner -> Outer$Inner lookup
                    segs = q.split(".")
                    for split_i in range(len(segs) - 1, 0, -1):
                        cand_fq = ".".join(segs[:split_i]) + "$" + "$".join(segs[split_i:])
                        row = self._con.execute(
                            "SELECT fqcn, jar_path, entry_name FROM class_locations WHERE fqcn=? ORDER BY priority ASC LIMIT 1",
                            (cand_fq,),
                        ).fetchone()
                        if row is not None:
                            break
                        if split_i == 1:
                            cand_s = "$".join(segs)
                            row = self._con.execute(
                                "SELECT fqcn, jar_path, entry_name FROM class_locations WHERE simple_name=? ORDER BY priority ASC LIMIT 1",
                                (cand_s,),
                            ).fetchone()
                            if row is not None:
                                break
            else:
                row = self._con.execute(
                    "SELECT fqcn, jar_path, entry_name FROM class_locations WHERE simple_name=? ORDER BY priority ASC LIMIT 1",
                    (q,),
                ).fetchone()
                if row is None:
                    row = self._con.execute(
                        "SELECT fqcn, jar_path, entry_name FROM class_locations WHERE alt_name=? ORDER BY priority ASC LIMIT 1",
                        (q,),
                    ).fetchone()
            return (str(row[0]), str(row[1]), str(row[2])) if row else None

    def _resolve_jvm(self, q: str, *, allow_global_caches: bool = True) -> dict[str, Any] | None:
        is_fqcn = "." in q
        loc = self._find_jvm_loc(q)
        if loc is None:
            self._bootstrap_local_and_base_jmod()
            loc = self._find_jvm_loc(q)
        if loc is None and allow_global_caches:
            if is_fqcn:
                self._index_maven_group_for(q)
                loc = self._find_jvm_loc(q)
            if loc is None and is_fqcn:
                self._index_extra_jmods(q)
                loc = self._find_jvm_loc(q)
            if loc is None and self._should_scan_forge_neo(q):
                self._index_forge_neo_caches()
                loc = self._find_jvm_loc(q)
        if loc is None:
            return None

        fqcn, jar_path, entry_name = loc
        jp_obj = Path(jar_path)
        try:
            if not jp_obj.is_file():
                return None
            st = jp_obj.stat()
        except OSError:
            return None
        mtime_ns = st.st_mtime_ns

        hit = self._cache_lookup(jar_path, mtime_ns, fqcn, "jvm")
        if hit is not None:
            return hit

        # Ephemeral per-read bounded ZipFile strictly outside DB lock -> 0 WinError 32
        raw: bytes | None = None
        try:
            with zipfile.ZipFile(jar_path, "r") as zf:
                raw = _read_zip_member_bounded(zf, entry_name)
        except Exception:
            return None
        if raw is None:
            return None

        try:
            parsed = parse_classfile_bytes(raw)
        except (ValueError, struct.error, IndexError, TypeError):
            return None

        card = format_ext_type_card(parsed, os.path.basename(jar_path))
        return self._cache_store(jar_path, mtime_ns, fqcn, parsed, card, "jvm")

    # -------------------- Polyglot Python Discovery & Resolution --------------------
    def _discover_python_roots_and_wheels(self) -> tuple[list[Path], list[Path]]:
        """Discover Python site-packages/stub dirs and .whl archives safely (zero import)."""
        dirs: list[Path] = []
        wheels: list[Path] = []
        seen_d: set[str] = set()
        seen_w: set[str] = set()

        def _add_dir(p: Path) -> None:
            if not p.is_dir():
                return
            try:
                rp = str(p.resolve())
            except OSError:
                return
            k = os.path.normcase(rp)
            if k not in seen_d:
                seen_d.add(k)
                dirs.append(p)

        def _add_wheel(p: Path) -> None:
            if not p.is_file() or not p.name.lower().endswith(".whl"):
                return
            try:
                rp = str(p.resolve())
            except OSError:
                return
            k = os.path.normcase(rp)
            if k not in seen_w:
                seen_w.add(k)
                wheels.append(p)

        if self.repo_root is not None:
            rr = self.repo_root
            for venv_nm in (".venv", "venv", ".venv_ace"):
                vdir = rr / venv_nm
                if vdir.is_dir():
                    _add_dir(vdir / "Lib" / "site-packages")
                    lib_dir = vdir / "lib"
                    if lib_dir.is_dir():
                        try:
                            for sub in lib_dir.iterdir():
                                if sub.is_dir() and sub.name.startswith("python"):
                                    _add_dir(sub / "site-packages")
                        except OSError:
                            pass
            for sub_nm in ("typings", "stubs", "site-packages", "libs", "wheels", "dist", "vendor"):
                sp = rr / sub_nm
                if sp.is_dir():
                    _add_dir(sp)
                    try:
                        for wp in sp.rglob("*.whl"):
                            _add_wheel(wp)
                            if len(wheels) >= 64:
                                break
                    except OSError:
                        pass
            try:
                for wp in rr.glob("*.whl"):
                    _add_wheel(wp)
            except OSError:
                pass
            _add_dir(rr)

        # Active interpreter site-packages (lower priority than project-local stubs/wheels)
        for sp_str in sys.path:
            if not sp_str:
                continue
            sp_p = Path(sp_str)
            if sp_p.is_dir() and ("site-packages" in sp_str.lower() or "dist-packages" in sp_str.lower()):
                _add_dir(sp_p)

        return dirs, wheels

    def _resolve_python(self, query: str) -> dict[str, Any] | None:
        """Resolve Python external module/class/function from .pyi/.py/.whl via ast.parse()."""
        q = query.strip().replace("::", ".")
        if not q:
            return None
        parts = [p for p in q.split(".") if p]
        if not parts:
            return None

        # Candidate splits: (module_parts, symbol_parts) — prefer deeper module first, then symbol lookup
        splits: list[tuple[list[str], str]] = []
        for k in range(len(parts), 0, -1):
            splits.append((parts[:k], ".".join(parts[k:])))

        roots, wheels = self._discover_python_roots_and_wheels()

        # 1. Direct filesystem lookup (.pyi preferred over .py; PEP 561 -stubs supported)
        for rdir in roots:
            for mod_parts, sym_name in splits:
                mod_name = ".".join(mod_parts)
                top = mod_parts[0]
                tail = mod_parts[1:]
                cands: list[Path] = []
                stubs_base = rdir / f"{top}-stubs"
                if stubs_base.is_dir():
                    sub_p = stubs_base.joinpath(*tail) if tail else stubs_base
                    cands.extend([sub_p.with_suffix(".pyi"), sub_p / "__init__.pyi"])
                base_p = rdir.joinpath(*mod_parts)
                cands.extend([
                    base_p.with_suffix(".pyi"),
                    base_p / "__init__.pyi",
                    base_p.with_suffix(".py"),
                    base_p / "__init__.py",
                ])
                for cand in cands:
                    if not cand.is_file():
                        continue
                    try:
                        c_str = str(cand.resolve())
                        st = cand.stat()
                    except OSError:
                        continue
                    cache_key = f"py:{q}"
                    hit = self._cache_lookup(c_str, st.st_mtime_ns, cache_key, "py")
                    if hit is not None:
                        return hit
                    txt = _read_text_file_bounded(cand)
                    if txt is None:
                        continue
                    parsed = parse_python_stub_source(txt, mod_name, sym_name, cand.name)
                    if parsed is not None:
                        card = format_py_ext_card(parsed, cand.name)
                        return self._cache_store(c_str, st.st_mtime_ns, cache_key, parsed, card, "py")

        # 2. Wheel (.whl) lookup via strictly ephemeral bounded ZipFile
        for whl in wheels:
            try:
                w_str = str(whl.resolve())
                st = whl.stat()
            except OSError:
                continue
            cache_key = f"py:{q}"
            hit = self._cache_lookup(w_str, st.st_mtime_ns, cache_key, "py")
            if hit is not None:
                return hit
            try:
                with zipfile.ZipFile(w_str, "r") as zf:
                    names = set(zf.namelist()[:MAX_ARCHIVE_ENTRIES])
                    for mod_parts, sym_name in splits:
                        mod_name = ".".join(mod_parts)
                        rel_base = "/".join(mod_parts)
                        stub_rel = "/".join([f"{mod_parts[0]}-stubs"] + mod_parts[1:])
                        entry_cands = [
                            f"{stub_rel}.pyi",
                            f"{stub_rel}/__init__.pyi",
                            f"{rel_base}.pyi",
                            f"{rel_base}/__init__.pyi",
                            f"{rel_base}.py",
                            f"{rel_base}/__init__.py",
                        ]
                        for ent in entry_cands:
                            if ent not in names:
                                continue
                            raw = _read_zip_member_bounded(zf, ent)
                            if raw is None:
                                continue
                            txt = raw.decode("utf-8", errors="replace")
                            parsed = parse_python_stub_source(txt, mod_name, sym_name, f"{whl.name}!/{ent}")
                            if parsed is not None:
                                card = format_py_ext_card(parsed, f"{whl.name}!/{ent}")
                                return self._cache_store(w_str, st.st_mtime_ns, cache_key, parsed, card, "py")
            except Exception:
                continue

        return None

    # -------------------- Polyglot TypeScript .d.ts Discovery & Resolution --------------------
    def _ts_pkg_dts_entries(self, pkg_dir: Path) -> list[Path]:
        """Find primary .d.ts files for a node_modules package directory."""
        out: list[Path] = []
        seen: set[str] = set()

        def _push(p: Path) -> None:
            try:
                if not p.is_file() or ace_common.is_reparse_or_link(p):
                    return
                rp = str(p.resolve())
                p_norm = ace_common.norm_path_key(rp)
                d_norm = ace_common.norm_path_key(pkg_dir.resolve())
                if not (p_norm == d_norm or p_norm.startswith(d_norm + os.sep)):
                    return
                if p_norm not in seen:
                    seen.add(p_norm)
                    out.append(p)
            except OSError:
                pass

        pkg_json = pkg_dir / "package.json"
        if pkg_json.is_file():
            raw_j = _read_text_file_bounded(pkg_json, max_bytes=256 * 1024)
            if raw_j:
                try:
                    data = json.loads(raw_j)
                except Exception:
                    data = {}
                if isinstance(data, dict):
                    for key in ("types", "typings"):
                        v = data.get(key)
                        if isinstance(v, str) and v.strip():
                            _push(pkg_dir / v.strip().lstrip("./"))
                    exports = data.get("exports")
                    if isinstance(exports, dict):
                        dot_exp = exports.get(".")
                        for cand_obj in (dot_exp, exports):
                            if isinstance(cand_obj, dict):
                                tv = cand_obj.get("types")
                                if isinstance(tv, str) and tv.strip():
                                    _push(pkg_dir / tv.strip().lstrip("./"))
                                elif isinstance(tv, dict):
                                    for sub_v in tv.values():
                                        if isinstance(sub_v, str) and sub_v.strip():
                                            _push(pkg_dir / sub_v.strip().lstrip("./"))
        for fallback in ("index.d.ts", "dist/index.d.ts", "types/index.d.ts", "lib/index.d.ts"):
            _push(pkg_dir / fallback)
        if not out:
            try:
                for p in sorted(pkg_dir.glob("*.d.ts"))[:8]:
                    _push(p)
            except OSError:
                pass
        return out

    def _resolve_typescript(self, query: str) -> dict[str, Any] | None:
        """Resolve TypeScript .d.ts external declarations from node_modules / @types / types."""
        q = query.strip()
        if not q or self.repo_root is None:
            return None

        pkg_name = ""
        sym_name = ""
        if "::" in q:
            pkg_name, sym_name = [x.strip() for x in q.split("::", 1)]
        elif q.startswith("@") and "/" in q:
            scope_rest = q.split("/", 1)
            if "." in scope_rest[1]:
                p_part, sym_name = scope_rest[1].split(".", 1)
                pkg_name = f"{scope_rest[0]}/{p_part}"
            else:
                pkg_name = q
        elif "." in q:
            pkg_name, sym_name = q.split(".", 1)
        else:
            sym_name = q

        nm_dir = self.repo_root / "node_modules"
        candidate_files: list[tuple[str, Path]] = []

        if pkg_name:
            if nm_dir.is_dir():
                if pkg_name.startswith("@") and "/" in pkg_name:
                    sc, pn = pkg_name.split("/", 1)
                    pkg_dir = nm_dir / sc / pn
                    at_types_dir = nm_dir / "@types" / f"{sc[1:]}__{pn}"
                else:
                    pkg_dir = nm_dir / pkg_name
                    at_types_dir = nm_dir / "@types" / pkg_name
                if pkg_dir.is_dir():
                    for df in self._ts_pkg_dts_entries(pkg_dir):
                        candidate_files.append((pkg_name, df))
                if at_types_dir.is_dir():
                    for df in self._ts_pkg_dts_entries(at_types_dir):
                        candidate_files.append((pkg_name, df))
            for loc_base in (self.repo_root / "types", self.repo_root / "@types"):
                if loc_base.is_dir():
                    direct = loc_base / f"{pkg_name}.d.ts"
                    if direct.is_file():
                        candidate_files.append((pkg_name, direct))
                    sub_d = loc_base / pkg_name
                    if sub_d.is_dir():
                        for df in self._ts_pkg_dts_entries(sub_d):
                            candidate_files.append((pkg_name, df))
        else:
            if nm_dir.is_dir():
                at_types = nm_dir / "@types"
                if at_types.is_dir():
                    try:
                        for sub in sorted(at_types.iterdir())[:40]:
                            if sub.is_dir():
                                for df in self._ts_pkg_dts_entries(sub)[:2]:
                                    candidate_files.append((sub.name, df))
                    except OSError:
                        pass
                try:
                    for sub in sorted(nm_dir.iterdir())[:40]:
                        if sub.is_dir() and not sub.name.startswith(".") and sub.name != "@types":
                            if sub.name.startswith("@"):
                                for sc_sub in sorted(sub.iterdir())[:10]:
                                    if sc_sub.is_dir():
                                        for df in self._ts_pkg_dts_entries(sc_sub)[:2]:
                                            candidate_files.append((f"{sub.name}/{sc_sub.name}", df))
                            else:
                                for df in self._ts_pkg_dts_entries(sub)[:2]:
                                    candidate_files.append((sub.name, df))
                except OSError:
                    pass
            for loc_base in (self.repo_root / "types", self.repo_root / "@types"):
                if loc_base.is_dir():
                    try:
                        for df in sorted(loc_base.rglob("*.d.ts"))[:20]:
                            candidate_files.append((df.stem.replace(".d", ""), df))
                    except OSError:
                        pass

        cache_key = f"ts:{q}"
        for p_label, dts_file in candidate_files:
            try:
                f_str = str(dts_file.resolve())
                st = dts_file.stat()
            except OSError:
                continue
            hit = self._cache_lookup(f_str, st.st_mtime_ns, cache_key, "ts")
            if hit is not None:
                return hit
            txt = _read_text_file_bounded(dts_file)
            if txt is None:
                continue
            if sym_name and sym_name not in txt and sym_name.lower() not in txt.lower():
                continue
            try:
                rel_lbl = os.path.relpath(f_str, str(self.repo_root)).replace("\\", "/")
            except ValueError:
                rel_lbl = dts_file.name
            parsed = parse_ts_dts_source(txt, p_label, sym_name, rel_lbl)
            if parsed is not None:
                card = format_ts_ext_card(parsed, rel_lbl)
                return self._cache_store(f_str, st.st_mtime_ns, cache_key, parsed, card, "ts")
        return None

    def _detect_repo_ecosystems(self) -> tuple[bool, bool, bool]:
        """Detect (has_jvm, has_py, has_ts) markers in repo_root (TTL-cached for <0.1 ms warm resolve)."""
        if self.repo_root is None:
            return True, False, False
        now_m = time.monotonic()
        cached = self._eco_cache
        if cached is not None and (now_m - cached[0]) < 30.0:
            return cached[1]
        if not self.repo_root.is_dir():
            return True, False, False
        rr = self.repo_root
        has_jvm = any(
            (rr / marker).exists()
            for marker in ("build.gradle", "build.gradle.kts", "pom.xml", ".gradle", "libs")
        )
        has_py = any(
            (rr / marker).exists()
            for marker in ("pyproject.toml", "setup.py", "requirements.txt", ".venv", "venv", "typings", "stubs", "wheels")
        ) or any(rr.glob("*.whl")) or any(rr.glob("*.pyi"))
        has_ts = any(
            (rr / marker).exists()
            for marker in ("package.json", "tsconfig.json", "node_modules", "types")
        )
        res = (has_jvm, has_py, has_ts)
        self._eco_cache = (now_m, res)
        return res

    @staticmethod
    def _is_safe_type_query(q: str, eco: str = "") -> bool:
        """Reject path-traversal, control-char, drive/ADS, and absolute-path query payloads before any FS scan."""
        if not q or len(q) > 260:
            return False
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in q):
            return False
        if ".." in q or "\\" in q:
            return False
        if eco == "ts":
            # Allow scoped package `@scope/pkg.Sym` or `pkg::Sym` only
            cleaned = q.replace("::", ".")
            if ":" in cleaned:
                return False
            if cleaned.startswith("/"):
                return False
            if "/" in cleaned and not cleaned.startswith("@"):
                return False
            return True
        if "/" in q:
            return False
        if ":" in q.replace("::", ""):
            return False
        return True

    def resolve(self, type_query: str) -> dict[str, Any] | None:
        """Resolve an external type across JVM (.class/.jar/.jmod), Python (.whl/.pyi), and TS (.d.ts)."""
        q = str(type_query or "").strip()
        if not q:
            return None
        with self._lock:
            if self._closed:
                return None

        low = q.lower()
        # Explicit ecosystem prefix routing (with fail-closed query validation before any FS scan)
        if low.startswith(("py:", "python:")):
            sub_q = q.split(":", 1)[1].strip()
            if not self._is_safe_type_query(sub_q, eco="py"):
                return None
            return self._resolve_python(sub_q)
        if low.startswith(("ts:", "typescript:")):
            sub_q = q.split(":", 1)[1].strip()
            if not self._is_safe_type_query(sub_q, eco="ts"):
                return None
            return self._resolve_typescript(sub_q)
        if low.startswith(("jvm:", "java:")):
            sub_q = q.split(":", 1)[1].strip()
            if not self._is_safe_type_query(sub_q, eco="jvm"):
                return None
            return self._resolve_jvm(sub_q, allow_global_caches=True)

        if not self._is_safe_type_query(q, eco="ts" if q.startswith("@") else "jvm"):
            return None

        # Auto-routed resolution based on query shape + repo ecosystem markers
        has_jvm, has_py, has_ts = self._detect_repo_ecosystems()
        looks_jvm = q.startswith(_JVM_PKG_PREFIXES) or "$" in q

        if looks_jvm or has_jvm:
            res = self._resolve_jvm(q, allow_global_caches=True)
            if res is not None:
                return res
            if has_py:
                res = self._resolve_python(q)
                if res is not None:
                    return res
            if has_ts:
                res = self._resolve_typescript(q)
                if res is not None:
                    return res
            return None

        # Non-JVM repos: try detected ecosystems before global JDK/Maven scans
        if has_ts and (q.startswith("@") or "::" in q or not has_py):
            res = self._resolve_typescript(q)
            if res is not None:
                return res
        if has_py:
            res = self._resolve_python(q)
            if res is not None:
                return res
        if has_ts:
            res = self._resolve_typescript(q)
            if res is not None:
                return res
        return self._resolve_jvm(q, allow_global_caches=True)


def resolve_ext_type(
    type_query: str,
    repo_root: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Convenience one-shot helper for MCP tools to resolve an external type (JVM / Python / TS)."""
    if db_path is None and repo_root is not None:
        resolved_db = default_ext_oracle_db_path(repo_root)
        if not ace_common.is_ephemeral_repo_path(repo_root) and not ace_common.is_ephemeral_repo_path(resolved_db):
            slot_key = f"{ace_common.SLOT_EXT_ORACLE}:{ace_common.norm_path_key(resolved_db)}"
            reg = ace_common.get_hot_repo_registry()
            reg.get_or_create(
                repo_root,
                slot_key,
                lambda: ExternalTypeOracle(repo_root=repo_root, db_path=resolved_db),
            )
            with reg.checkout(repo_root, slot_key) as oracle:
                if oracle is not None:
                    return oracle.resolve(type_query)
    with ExternalTypeOracle(repo_root=repo_root, db_path=db_path) as oracle:
        return oracle.resolve(type_query)


def format_ext_type_result(res: dict[str, Any] | None, query: str) -> str:
    if res is None:
        return (
            f"EXT_TYPE NOT FOUND: '{query}' "
            "(searched JVM jars/jmods/ForgeGradle/Gradle/Maven, Python .venv/.whl/.pyi, and TS node_modules/.d.ts)."
        )
    hit_s = "cache_hit" if res.get("cache_hit") else "decoded"
    eco = res.get("ecosystem", "jvm")
    return f"[ace_ext_oracle {hit_s} eco={eco} jar={res['jar']}]\n{res['card']}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="AntiLimity v0.1.4 (ACE) Multi-Ecosystem External-Type Oracle (.class/.jar/.jmod, .whl/.pyi, .d.ts)"
    )
    ap.add_argument("type_query", help="FQCN, simple name, py:<mod.Sym>, ts:<pkg.Sym>, or jvm:<FQN>")
    ap.add_argument("--repo", type=Path, default=None, help="Optional repo root for project-local jars/stubs/node_modules")
    ap.add_argument("--db", type=Path, default=None, help="Optional isolated SQLite cache DB path")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    ns = ap.parse_args(argv)

    res = resolve_ext_type(ns.type_query, repo_root=ns.repo, db_path=ns.db)
    if ns.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(format_ext_type_result(res, ns.type_query))
    return 0 if res is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())
