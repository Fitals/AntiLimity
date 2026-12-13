#!/usr/bin/env python3
"""AntiLimity v0.1.1 (ACE) Pure-Python Stdlib JVMS §4 External-Type Oracle (.class / .jar / .jmod).

Zero `javap`, zero LSP daemons, zero third-party dependencies, zero hardcoded user paths.
Auto-discovers:
  - JDK jmods via JAVA_HOME, PATH (`java`), %ProgramFiles% standard JDK vendors, ~/.gradle/jdks, ~/.jdks
  - Project-local mapped jars (.gradle/loom-cache, build/jarjar, libs)
  - Gradle cache (~/.gradle/caches/modules-2/files-2.1) & Maven local repo (~/.m2/repository)
Persists decoded type contracts in SQLite `ext_types` cache (<= 1 ms warm) using strictly
ephemeral per-read `ZipFile` handles so Windows never encounters `WinError 32` locks on JARs/JMODs.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import shutil
import sqlite3
import struct
import sys
import threading
import zipfile
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ace_common

SCHEMA_VERSION: str = "0.1.1"
_MEM_CACHE_MAX: int = 512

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

_PRIM_MAP = {
    "B": "byte", "C": "char", "D": "double", "F": "float",
    "I": "int", "J": "long", "S": "short", "Z": "boolean", "V": "void",
}

_WIN_JDK_VENDORS = (
    "Java", "Eclipse Adoptium", "AdoptOpenJDK", "Microsoft", "Zulu",
    "Amazon Corretto", "BellSoft", "OpenJDK", "Semeru", "JetBrains", "SapMachine",
)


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


def _decode_flags(flags: int, table: list[tuple[int, str]]) -> list[str]:
    return [name for bit, name in table if flags & bit]


def _decode_type_desc(desc: str, pos: int = 0) -> tuple[str, int]:
    arr = 0
    while pos < len(desc) and desc[pos] == "[":
        arr += 1
        pos += 1
    if pos >= len(desc):
        return "?", pos
    ch = desc[pos]
    if ch in _PRIM_MAP:
        base = _PRIM_MAP[ch]
        pos += 1
    elif ch == "L":
        semi = desc.index(";", pos)
        raw = desc[pos + 1:semi].replace("/", ".").replace("$", ".")
        base = raw.split(".")[-1]
        pos = semi + 1
    else:
        base = ch
        pos += 1
    return base + ("[]" * arr), pos


def _decode_method_desc(desc: str) -> tuple[str, list[str]]:
    if not desc.startswith("("):
        return "?", []
    pos = 1
    params: list[str] = []
    while pos < len(desc) and desc[pos] != ")":
        t, pos = _decode_type_desc(desc, pos)
        params.append(t)
    ret, _ = _decode_type_desc(desc, pos + 1)
    return ret, params


def parse_classfile_bytes(raw: bytes) -> dict[str, Any]:
    """Pure-Python stdlib JVMS §4 classfile binary parser (zero javap, zero third-party deps)."""
    if len(raw) < 10:
        raise ValueError("Truncated classfile")
    magic, _minor, major, cp_count = struct.unpack_from(">IHHH", raw, 0)
    if magic != 0xCAFEBABE:
        raise ValueError(f"Invalid JVM magic: {magic:#x}")

    off = 10
    cp: list[Any] = [None] * cp_count
    idx = 1
    while idx < cp_count:
        tag = raw[off]
        off += 1
        if tag == 1:  # CONSTANT_Utf8
            ln = struct.unpack_from(">H", raw, off)[0]
            off += 2
            cp[idx] = ("utf8", raw[off:off + ln].decode("utf-8", errors="replace"))
            off += ln
        elif tag == 3:  # CONSTANT_Integer
            cp[idx] = ("int", struct.unpack_from(">i", raw, off)[0])
            off += 4
        elif tag == 4:  # CONSTANT_Float
            cp[idx] = ("float", struct.unpack_from(">f", raw, off)[0])
            off += 4
        elif tag == 5:  # CONSTANT_Long (2 slots)
            cp[idx] = ("long", struct.unpack_from(">q", raw, off)[0])
            off += 8
            idx += 1
        elif tag == 6:  # CONSTANT_Double (2 slots)
            cp[idx] = ("double", struct.unpack_from(">d", raw, off)[0])
            off += 8
            idx += 1
        elif tag in (7, 8, 16, 19, 20):  # Class, String, MethodType, Module, Package
            cp[idx] = (tag, struct.unpack_from(">H", raw, off)[0])
            off += 2
        elif tag in (9, 10, 11, 12, 17, 18):  # Refs, NameAndType, Dynamic, InvokeDynamic
            cp[idx] = (tag, struct.unpack_from(">HH", raw, off))
            off += 4
        elif tag == 15:  # MethodHandle
            cp[idx] = (tag, raw[off], struct.unpack_from(">H", raw, off + 1)[0])
            off += 3
        else:
            raise ValueError(f"Unknown constant pool tag {tag} at idx={idx}, off={off-1}")
        idx += 1

    def utf8(i: int) -> str:
        if 0 < i < cp_count and cp[i] and cp[i][0] == "utf8":
            return cp[i][1]
        return ""

    def cls_name(i: int) -> str:
        if 0 < i < cp_count and cp[i] and cp[i][0] == 7:
            return utf8(cp[i][1]).replace("/", ".")
        return ""

    def const_val(i: int) -> Any:
        if 0 < i < cp_count and cp[i]:
            t = cp[i][0]
            if t in ("int", "float", "long", "double"):
                return cp[i][1]
            if t == 8:
                return utf8(cp[i][1])
        return None

    acc_flags, this_idx, super_idx, iface_cnt = struct.unpack_from(">HHHH", raw, off)
    off += 8
    interfaces = []
    for _ in range(iface_cnt):
        ii = struct.unpack_from(">H", raw, off)[0]
        off += 2
        interfaces.append(cls_name(ii))

    def read_attrs(cur_off: int) -> tuple[dict[str, bytes], int]:
        acnt = struct.unpack_from(">H", raw, cur_off)[0]
        cur_off += 2
        attrs: dict[str, bytes] = {}
        for _ in range(acnt):
            aname_i, alen = struct.unpack_from(">HI", raw, cur_off)
            cur_off += 6
            attrs[utf8(aname_i)] = raw[cur_off:cur_off + alen]
            cur_off += alen
        return attrs, cur_off

    field_cnt = struct.unpack_from(">H", raw, off)[0]
    off += 2
    fields: list[dict[str, Any]] = []
    for _ in range(field_cnt):
        fa, fn_i, fd_i = struct.unpack_from(">HHH", raw, off)
        off += 6
        fattrs, off = read_attrs(off)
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
            fobj["constant"] = const_val(cv_i)
        if "Signature" in fattrs and len(fattrs["Signature"]) == 2:
            fobj["generic_sig"] = utf8(struct.unpack_from(">H", fattrs["Signature"], 0)[0])
        if "Deprecated" in fattrs:
            fobj["deprecated"] = True
        fields.append(fobj)

    method_cnt = struct.unpack_from(">H", raw, off)[0]
    off += 2
    methods: list[dict[str, Any]] = []
    for _ in range(method_cnt):
        ma, mn_i, md_i = struct.unpack_from(">HHH", raw, off)
        off += 6
        mattrs, off = read_attrs(off)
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
            for ei in range(ecnt):
                if 2 + 2 * (ei + 1) <= len(eb):
                    ci = struct.unpack_from(">H", eb, 2 + 2 * ei)[0]
                    throws_list.append(cls_name(ci).split(".")[-1])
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
        methods.append(mobj)

    cattrs, off = read_attrs(off)
    class_sig = (
        utf8(struct.unpack_from(">H", cattrs["Signature"], 0)[0])
        if ("Signature" in cattrs and len(cattrs["Signature"]) == 2)
        else None
    )

    fqcn = cls_name(this_idx)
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
    return {
        "fqcn": fqcn,
        "simple_name": fqcn.split(".")[-1],
        "major_version": major,
        "kind": kind,
        "modifiers": mods,
        "super": super_cls,
        "interfaces": interfaces,
        "generic_sig": class_sig,
        "fields": fields,
        "methods": methods,
    }


def format_ext_type_card(parsed: dict[str, Any], source_jar: str, max_members: int = 40) -> str:
    """Format a parsed JVM classfile into an ultra-compact external-type contract card."""
    mods = " ".join(parsed["modifiers"])
    sup = f" extends {parsed['super'].split('.')[-1]}" if parsed["super"] and parsed["super"] != "java.lang.Object" else ""
    ifaces = f" implements {', '.join(i.split('.')[-1] for i in parsed['interfaces'])}" if parsed["interfaces"] else ""
    lines = [
        f"=== EXT {mods + ' ' if mods else ''}{parsed['kind']} {parsed['fqcn']}{sup}{ifaces} (from {source_jar}, JVMS v{parsed['major_version']}) ==="
    ]
    pub_fields = [f for f in parsed["fields"] if "public" in f["modifiers"] or "protected" in f["modifiers"]]
    priv_fields = [f for f in parsed["fields"] if f not in pub_fields]
    show_fields = (pub_fields + priv_fields)[:max_members]
    for f in show_fields:
        fm = " ".join(f["modifiers"])
        cv = f" = {f['constant']!r}" if "constant" in f and f["constant"] is not None else ""
        lines.append(f"  F {fm + ' ' if fm else ''}{f['type']} {f['name']}{cv}")
    if len(parsed["fields"]) > len(show_fields):
        lines.append(f"  ... (+{len(parsed['fields']) - len(show_fields)} more fields)")

    pub_methods = [m for m in parsed["methods"] if "public" in m["modifiers"] or "protected" in m["modifiers"]]
    other_methods = [m for m in parsed["methods"] if m not in pub_methods]
    show_methods = (pub_methods + other_methods)[:max_members]
    for m in show_methods:
        mm = " ".join(m["modifiers"])
        pnames = m.get("param_names") or []
        p_parts = []
        for idx, pt in enumerate(m["params"]):
            pn = pnames[idx] if idx < len(pnames) and pnames[idx] else ""
            p_parts.append(f"{pt} {pn}".strip())
        thr = f" throws {','.join(m['throws'])}" if m.get("throws") else ""
        ret = "" if m["name"] == "<init>" else (m["return_type"] + " ")
        lines.append(f"  M {mm + ' ' if mm else ''}{ret}{m['name']}({', '.join(p_parts)}){thr}")
    if len(parsed["methods"]) > len(show_methods):
        lines.append(f"  ... (+{len(parsed['methods']) - len(show_methods)} more methods)")
    return "\n".join(lines)


class ExternalTypeOracle:
    """Pure-Python stdlib .class/.jar/.jmod External-Type Oracle with SQLite `ext_types` cache.

    Never holds persistent open `ZipFile` handles across calls: every `.jar`/`.jmod` read uses
    an ephemeral `with zipfile.ZipFile(...)` context manager so Windows never hits `WinError 32`.
    """

    def __init__(self, repo_root: str | Path | None = None, db_path: str | Path | None = None):
        self.repo_root = Path(repo_root).resolve() if repo_root else None
        self.db_path = Path(db_path) if db_path is not None else default_ext_oracle_db_path(self.repo_root)
        self._lock = threading.RLock()
        self._closed = False
        self._con = self._open_oracle_db(self.db_path)
        self._mem_cache: collections.OrderedDict[tuple[str, int, str], dict[str, Any]] = collections.OrderedDict()
        self._indexed_groups: set[str] = set()
        self._bootstrapped_local = False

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

        # Portable standard Windows JDK directories via ProgramFiles / ProgramFiles(x86)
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

        # User-local Gradle / IntelliJ JDK directories via Path.home()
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
        ap_str = str(archive_path.resolve())
        try:
            st = archive_path.stat()
        except OSError:
            return 0
        with self._lock:
            row = self._con.execute(
                "SELECT mtime_ns, size_bytes FROM indexed_archives WHERE jar_path=?",
                (ap_str,),
            ).fetchone()
        if row is not None and row[0] == st.st_mtime_ns and row[1] == st.st_size:
            return 0
        rows: list[tuple[str, str, str, str, int]] = []
        try:
            with zipfile.ZipFile(ap_str, "r") as zf:
                for nm in zf.namelist():
                    if not nm.endswith(".class") or nm.endswith("module-info.class") or nm.endswith("package-info.class"):
                        continue
                    if "$" in nm and re.search(r"\$\d+\.class$", nm):
                        continue
                    cls_rel = nm[8:] if nm.startswith("classes/") else nm
                    fqcn = cls_rel[:-6].replace("/", ".")
                    simple = fqcn.split(".")[-1]
                    rows.append((fqcn, simple, ap_str, nm, priority))
        except Exception:
            return 0

        def _write_idx() -> None:
            self._con.execute("DELETE FROM class_locations WHERE jar_path=?", (ap_str,))
            self._con.executemany(
                "INSERT OR REPLACE INTO class_locations(fqcn, simple_name, jar_path, entry_name, priority) VALUES (?,?,?,?,?)",
                rows,
            )
            self._con.execute(
                "INSERT OR REPLACE INTO indexed_archives(jar_path, mtime_ns, size_bytes, priority) VALUES (?,?,?,?)",
                (ap_str, st.st_mtime_ns, st.st_size, priority),
            )

        with self._lock:
            ace_common.sqlite_write_immediate(self._con, self.db_path, _write_idx)
        return len(rows)

    @staticmethod
    def _is_binary_jar(p: Path) -> bool:
        n = p.name.lower()
        return n.endswith(".jar") and not any(bad in n for bad in ("-sources.jar", "-javadoc.jar", "-natives-"))

    def _bootstrap_local_and_base_jmod(self) -> None:
        if self._bootstrapped_local:
            return
        self._bootstrapped_local = True
        if self.repo_root is not None:
            for sub in (
                self.repo_root / ".gradle" / "loom-cache",
                self.repo_root / "build" / "jarjar",
                self.repo_root / "libs",
            ):
                if sub.is_dir():
                    for jp in sub.rglob("*.jar"):
                        if self._is_binary_jar(jp):
                            self._index_archive(jp, priority=0)
        for jd in self._discover_jmod_dirs():
            jb = jd / "java.base.jmod"
            if jb.is_file():
                self._index_archive(jb, priority=2)
                break

    def _index_maven_group_for(self, fqcn: str) -> None:
        """Fast Maven-group-guided indexing inside ~/.gradle/caches & ~/.m2/repository."""
        parts = fqcn.split(".")
        prefixes = [".".join(parts[:k]) for k in range(min(4, len(parts) - 1), 1, -1)]

        # 1. Gradle cache (~/.gradle/caches/modules-2/files-2.1/<group>/<artifact>/<version>/<hash>/*.jar)
        gradle_m2 = Path.home() / ".gradle" / "caches" / "modules-2" / "files-2.1"
        if gradle_m2.is_dir():
            for grp in prefixes:
                key = f"gradle:{grp}"
                if key in self._indexed_groups:
                    continue
                gdir = gradle_m2 / grp
                if gdir.is_dir():
                    self._indexed_groups.add(key)
                    for art_dir in gdir.iterdir():
                        if not art_dir.is_dir():
                            continue
                        ver_dirs = sorted([d for d in art_dir.iterdir() if d.is_dir()], reverse=True)
                        for vd in ver_dirs[:2]:
                            for jp in vd.rglob("*.jar"):
                                if self._is_binary_jar(jp):
                                    self._index_archive(jp, priority=1)

        # 2. Local Maven repository (~/.m2/repository/<group/path>/<artifact>/<version>/*.jar)
        m2_repo = Path.home() / ".m2" / "repository"
        if m2_repo.is_dir():
            for grp in prefixes:
                key = f"m2:{grp}"
                if key in self._indexed_groups:
                    continue
                gdir = m2_repo.joinpath(*grp.split("."))
                if gdir.is_dir():
                    self._indexed_groups.add(key)
                    for art_dir in gdir.iterdir():
                        if not art_dir.is_dir():
                            continue
                        ver_dirs = sorted([d for d in art_dir.iterdir() if d.is_dir()], reverse=True)
                        for vd in ver_dirs[:2]:
                            for jp in vd.glob("*.jar"):
                                if self._is_binary_jar(jp):
                                    self._index_archive(jp, priority=1)

    def _index_extra_jmods(self, fqcn: str) -> None:
        if not fqcn.startswith(("java.", "javax.", "jdk.")):
            return
        if "jmods_all" in self._indexed_groups:
            return
        self._indexed_groups.add("jmods_all")
        for jd in self._discover_jmod_dirs():
            for jm in jd.glob("*.jmod"):
                self._index_archive(jm, priority=2)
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

    def resolve(self, type_query: str) -> dict[str, Any] | None:
        """Resolve an external JVM type (FQCN or simple name) -> decoded contract + card."""
        q = str(type_query or "").strip()
        if not q:
            return None
        is_fqcn = "." in q

        with self._lock:
            if self._closed:
                return None

            def find_loc() -> tuple[str, str, str] | None:
                if is_fqcn:
                    row = self._con.execute(
                        "SELECT fqcn, jar_path, entry_name FROM class_locations WHERE fqcn=? ORDER BY priority ASC LIMIT 1",
                        (q,),
                    ).fetchone()
                else:
                    row = self._con.execute(
                        "SELECT fqcn, jar_path, entry_name FROM class_locations WHERE simple_name=? ORDER BY priority ASC LIMIT 1",
                        (q,),
                    ).fetchone()
                return (row[0], row[1], row[2]) if row else None

            loc = find_loc()
            if loc is None:
                self._bootstrap_local_and_base_jmod()
                loc = find_loc()
            if loc is None and is_fqcn:
                self._index_maven_group_for(q)
                loc = find_loc()
            if loc is None and is_fqcn:
                self._index_extra_jmods(q)
                loc = find_loc()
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

            mkey = (jar_path, mtime_ns, fqcn)
            mhit = self._mem_get(mkey)
            if mhit is not None:
                mhit["cache_hit"] = True
                return mhit

            cached = self._con.execute(
                "SELECT contract_json, contract_card FROM ext_types WHERE jar_path=? AND mtime_ns=? AND class_name=?",
                (jar_path, mtime_ns, fqcn),
            ).fetchone()
            if cached is not None:
                res_obj = {
                    "fqcn": fqcn,
                    "jar": os.path.basename(jar_path),
                    "jar_path": jar_path,
                    "cache_hit": True,
                    "contract": json.loads(cached[0]),
                    "card": cached[1],
                }
                self._mem_put(mkey, res_obj)
                return res_obj

        # Ephemeral per-read ZipFile handle strictly outside DB lock — released immediately on exit!
        try:
            with zipfile.ZipFile(jar_path, "r") as zf:
                raw = zf.read(entry_name)
        except Exception:
            return None

        parsed = parse_classfile_bytes(raw)
        card = format_ext_type_card(parsed, os.path.basename(jar_path))
        parsed_json = json.dumps(parsed, separators=(",", ":"))
        res_obj = {
            "fqcn": fqcn,
            "jar": os.path.basename(jar_path),
            "jar_path": jar_path,
            "cache_hit": False,
            "contract": parsed,
            "card": card,
        }
        with self._lock:
            if not self._closed:
                ace_common.sqlite_write_immediate(
                    self._con,
                    self.db_path,
                    lambda: self._con.execute(
                        "INSERT OR REPLACE INTO ext_types(jar_path, mtime_ns, class_name, contract_json, contract_card) VALUES (?,?,?,?,?)",
                        (jar_path, mtime_ns, fqcn, parsed_json, card),
                    ),
                )
                self._mem_put(mkey, res_obj)
        return res_obj


def resolve_ext_type(
    type_query: str,
    repo_root: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Convenience one-shot helper for MCP tools to resolve an external JVM type."""
    if db_path is None and repo_root is not None:
        resolved_db = default_ext_oracle_db_path(repo_root)
        if not ace_common.is_ephemeral_repo_path(repo_root) and not ace_common.is_ephemeral_repo_path(resolved_db):
            slot_key = f"ext_oracle:{ace_common.norm_path_key(resolved_db)}"
            oracle = ace_common.get_hot_repo_registry().get_or_create(
                repo_root,
                slot_key,
                lambda: ExternalTypeOracle(repo_root=repo_root, db_path=resolved_db),
            )
            return oracle.resolve(type_query)
    with ExternalTypeOracle(repo_root=repo_root, db_path=db_path) as oracle:
        return oracle.resolve(type_query)


def format_ext_type_result(res: dict[str, Any] | None, query: str) -> str:
    if res is None:
        return f"EXT_TYPE NOT FOUND: '{query}' (searched project jars, JDK jmods, ~/.gradle/caches, ~/.m2/repository)."
    hit_s = "cache_hit" if res.get("cache_hit") else "decoded"
    return f"[ace_ext_oracle {hit_s} jar={res['jar']}]\n{res['card']}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="AntiLimity v0.1.1 (ACE) External-Type Oracle (.class/.jar/.jmod)")
    ap.add_argument("type_query", help="FQCN or simple class name (e.g. org.joml.Matrix4f)")
    ap.add_argument("--repo", type=Path, default=None, help="Optional repo root for project-local jars")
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
