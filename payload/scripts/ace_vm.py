#!/usr/bin/env python3
"""ACE-VM (AntiLimity v0.1.4) — Neuro-Symbolic Code-World Execution Engine.

Architecture:
  1. Bounded 4-worker warm persistent CPython pool (`sys.executable -I -B -X utf8 ace_vm.py --worker`)
     with `BoundedSemaphore(4)` concurrency cap, 192 MiB working-set recycle, async pre-warming,
     180 s idle TTL reaper, OS-level Win32 Job Object isolation
     (`KILL_ON_JOB_CLOSE | ACTIVE_PROCESS=1 | PROCESS_MEMORY=256 MiB`), stripped secret-free
     environment, and hard wall-clock timeouts.
  2. Zero-ms AST pre-flight validator + restricted worker builtins + pre-injected sealed
     stdlib (`collections` incl. `Counter`/`defaultdict`/`deque`/`OrderedDict`, `re`, `json`,
     `math`, `itertools`, `functools`) + fail-informative fuzzy API suggestions + lossless
     crash/timeout `C` evidence salvage.
  3. Pure-data newline-delimited UTF-8 JSON-RPC broker exposing native Python `Sym` / `SymSet`
     and 5 neuro-symbolic guest modules (`G`, `S`, `P`, `C`, `H`) over `ace_graph`, `ace_fts`,
     `ace_outliner`, `ace_branch`, and `ace_state.db`.
  4. Proof-carrying `C` compiler with live disk citation checks, `[AST_SPAN_WARNING]` mid-method
     chop detection, mandatory `outside_scope` anti-blind-spot reporting, scratch/temp-jailed
     artifact writer/auditor, and mathematically enforced `<= 9,500`-byte UTF-8 ceiling with
     `@h:xx` SQLite spill handles.
"""

from __future__ import annotations

import builtins as _py_builtins
import io
import json
import sys
import traceback
import types
from typing import Any

# ============================================================================
# SHARED SANDBOX CONSTANTS & NATIVE DATA TYPES (Safe for Worker & Host)
# ============================================================================

SAFE_IMPORTS: frozenset[str] = frozenset({
    "re",
    "json",
    "math",
    "collections",
    "itertools",
    "functools",
    "fnmatch",
    "difflib",
    "hashlib",
    "statistics",
    "textwrap",
    "bisect",
    "heapq",
    "datetime",
})

SAFE_COLLECTIONS_EXPORTS: frozenset[str] = frozenset({
    "Counter",
    "defaultdict",
    "deque",
    "OrderedDict",
})

SAFE_FUNCTOOLS_EXPORTS: frozenset[str] = frozenset({
    "lru_cache",
    "cache",
    "partial",
    "reduce",
    "cmp_to_key",
    "total_ordering",
})

SAFE_STATISTICS_EXPORTS: frozenset[str] = frozenset({
    "NormalDist",
    "StatisticsError",
    "LinearRegression",
    "correlation",
    "covariance",
    "fmean",
    "geometric_mean",
    "harmonic_mean",
    "linear_regression",
    "mean",
    "median",
    "median_grouped",
    "median_high",
    "median_low",
    "mode",
    "multimode",
    "pstdev",
    "pvariance",
    "quantiles",
    "stdev",
    "variance",
})

SAFE_JSON_EXPORTS: frozenset[str] = frozenset({
    "dumps",
    "loads",
    "dump",
    "load",
    "JSONEncoder",
    "JSONDecoder",
    "JSONDecodeError",
})

SAFE_RE_EXPORTS: frozenset[str] = frozenset({
    "compile", "search", "match", "fullmatch", "split", "findall", "finditer",
    "sub", "subn", "escape", "purge", "error", "Pattern", "Match",
    "A", "ASCII", "I", "IGNORECASE", "L", "LOCALE", "M", "MULTILINE",
    "S", "DOTALL", "U", "UNICODE", "X", "VERBOSE", "NOFLAG",
})

_SAFE_MODULE_EXPORTS: dict[str, frozenset[str]] = {
    "collections": SAFE_COLLECTIONS_EXPORTS,
    "functools": SAFE_FUNCTOOLS_EXPORTS,
    "statistics": SAFE_STATISTICS_EXPORTS,
    "json": SAFE_JSON_EXPORTS,
    "re": SAFE_RE_EXPORTS,
}

FORBIDDEN_IMPORTS: frozenset[str] = frozenset({
    "os",
    "sys",
    "subprocess",
    "socket",
    "urllib",
    "http",
    "ctypes",
    "importlib",
    "shutil",
    "pathlib",
    "io",
    "builtins",
    "signal",
    "threading",
    "multiprocessing",
    "pickle",
    "marshal",
    "gc",
    "inspect",
    "posix",
    "nt",
    "winreg",
    "msvcrt",
    "tempfile",
    "glob",
    "code",
    "codeop",
    "pty",
    "fcntl",
    "resource",
    "webbrowser",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
    "asyncio",
    "concurrent",
    "sqlite3",
    "runpy",
    "pkgutil",
    "zipimport",
    "linecache",
    "traceback",
    "pdb",
    "bdb",
    "faulthandler",
    "tracemalloc",
    "dis",
    "types",
    "codecs",
    "locale",
    "platform",
    "getpass",
    "venv",
    "site",
    "sysconfig",
    "operator",
    "string",
    "dataclasses",
    "typing",
    "_io",
    "_os",
    "_thread",
    "_imp",
    "_winapi",
    "_frozen_importlib",
})


class SecurityError(PermissionError):
    """Raised when ACE-VM guest code violates sandbox security boundaries."""

FORBIDDEN_BUILTINS: frozenset[str] = frozenset({
    "open",
    "eval",
    "exec",
    "compile",
    "__import__",
    "breakpoint",
    "input",
    "globals",
    "locals",
    "vars",
    "dir",
    "memoryview",
    "__builtins__",
    "__build_class__",
    "__loader__",
    "__spec__",
    "__file__",
    "__package__",
    "__cached__",
    "__ace_chk__",
})

FORBIDDEN_DUNDERS: frozenset[str] = frozenset({
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__code__",
    "__class__",
    "__bases__",
    "__mro__",
    "__dict__",
    "__loader__",
    "__spec__",
    "__import__",
    "__closure__",
    "__func__",
    "__self__",
    "__module__",
    "__qualname__",
    "__annotations__",
    "__reduce__",
    "__reduce_ex__",
    "__getattribute__",
    "__setattr__",
    "__delattr__",
    "__init_subclass__",
    "__set_name__",
    "__prepare__",
    "__slots__",
    "__weakref__",
    "__orig_bases__",
    "__parameters__",
    "__args__",
    "__frame__",
    "__traceback__",
    "__cause__",
    "__context__",
    "f_globals",
    "f_locals",
    "f_builtins",
    "f_back",
    "f_code",
    "gi_frame",
    "gi_code",
    "cr_frame",
    "cr_code",
    "ag_frame",
    "ag_code",
    "tb_frame",
    "_value2member_map_",
    "_member_map_",
    "_member_names_",
    "_unhashable_values_",
    "_field_defaults",
    "_all_bits_",
    "_flag_mask_",
    "_singles_mask_",
    "tb_next",
})

API_METHODS_CATALOG: dict[str, list[str]] = {
    "G": [
        "find", "callers", "callees", "impact", "path", "mixins", "mixin_audit", "mixin_map",
        "shaders", "json_configs", "field_writes", "field_refs", "field_access", "tests_for",
        "verify_exhaustive", "enclosing", "files", "contracts", "guards",
        "overrides", "includes", "count",
    ],
    "S": ["grep", "read", "read_raw", "ast_slice", "diff", "symbol", "files", "json_load"],
    "P": [
        "hashline_edit", "symbol_replace", "batch_replace",
        "verify_and_diagnose", "falsify",
    ],
    "C": [
        "add", "table", "cite", "prove_zero",
        "write_artifact", "audit_artifact", "emit",
    ],
    "H": ["put", "get", "keys"],
    "Sym": [
        "file", "rel_path", "line", "start_line", "end_line",
        "name", "qualname", "kind", "signature", "return_type", "lang", "get",
    ],
    "SymSet": ["files", "filter", "unique", "limit", "names", "by_file"],
}

SELF_HEALING_API_CARD: str = (
    "API CARD (pre-injected host-broker proxies & sealed stdlib — NO os/pathlib/open/dir needed):\n"
    "  Pre-injected: G, S, P, C, H, Sym, SymSet, collections (Counter, defaultdict, deque, OrderedDict), re, json, math, itertools, functools\n"
    "  G: find(query,kind,lang,path,limit), callers(target,depth), callees(target,depth), impact(target,depth), "
    "path(src,dst,max_depth=6,kinds=None), mixins(target='',limit=100), mixin_audit(target=''), mixin_map(target=''), "
    "shaders(target,limit), json_configs(target,key), field_writes(target), field_refs(target,kind), "
    "field_access(target,kind='all',limit=100), tests_for(target), verify_exhaustive(target,scope), enclosing(path,line), "
    "files(glob=None,limit=500), contracts(paths=None,glob=None), guards(rel_or_sym), overrides(sym,limit=25), "
    "includes(target='',glob=None), count(pat,glob=None,regex=False,per_file=False)\n"
    "  S: read(path,start=1,end=None,hashline=True,numbered=True) [.raw for unprefixed text], "
    "read_raw(path,start=1,end=None), ast_slice(path,start=1,end=None,max_bytes=8000), "
    "diff(path='',ref='HEAD',max_bytes=8000), grep(pat,path=None,regex=False,limit=80), symbol(path,name), files(glob=None), json_load(path)\n"
    "  P/C/H: P.hashline_edit/symbol_replace/batch_replace/verify_and_diagnose(cmd)/falsify | "
    "C.add/table/cite/prove_zero/write_artifact/audit_artifact/emit | H.put/get/keys\n"
    "  Safe stdlib imports: " + ", ".join(sorted(SAFE_IMPORTS))
)

FORBIDDEN_DEF_NAMES: frozenset[str] = frozenset({
    "__del__",
    "__getattribute__",
    "__getattr__",
    "__setattr__",
    "__delattr__",
    "__reduce__",
    "__reduce_ex__",
    "__init_subclass__",
    "__set_name__",
    "__class_getitem__",
    "__subclasscheck__",
    "__instancecheck__",
    "__traceback__",
    "__prepare__",
    "__ace_chk__",
})

_PY_TYPE = type
_PY_ISINSTANCE = isinstance
_PY_ISSUBCLASS = issubclass
_TYPE_GETATTR = type.__getattribute__
_FUNCTION_TYPE = types.FunctionType
_FUNC_MODULE_GET = types.FunctionType.__dict__["__module__"].__get__
_STR_FORMAT = str.format
_STR_FORMAT_MAP = str.format_map
_BUILTIN_METHOD_TYPE = type("".format)
_BUILTIN_METHOD_NAME_GET = _BUILTIN_METHOD_TYPE.__dict__["__name__"].__get__
_BUILTIN_METHOD_SELF_GET = _BUILTIN_METHOD_TYPE.__dict__["__self__"].__get__


def _make_sealed_meta() -> tuple[type, Any]:
    """Create read-only metaclass preventing cross-invocation class attribute poisoning."""
    _on_viol: list[Any] = [None]

    def _set_handler(fn: Any) -> None:
        _on_viol[0] = fn

    class _SealedMeta(type):
        def __setattr__(cls, name: str, value: Any) -> None:
            msg = f"ACE-VM Sandbox: class '{cls.__name__}' is read-only and cannot be mutated."
            cb = _on_viol[0]
            if cb is not None:
                cb(msg)
            raise SecurityError(msg)

        def __delattr__(cls, name: str) -> None:
            msg = f"ACE-VM Sandbox: class '{cls.__name__}' is read-only and cannot be mutated."
            cb = _on_viol[0]
            if cb is not None:
                cb(msg)
            raise SecurityError(msg)

    return _SealedMeta, _set_handler


_SealedMeta, _set_sealed_violation_handler = _make_sealed_meta()

HARD_MAX_UTF8_BYTES = 9_500
DEFAULT_EMIT_BUDGET = 9_400
MAX_WORKER_STDOUT_CHARS = 524_288


class Sym(dict, metaclass=_SealedMeta):
    """Ergonomic plain-Python dict subclass with dot-access for symbols/hits."""

    def __getattr__(self, key: str) -> Any:
        if key.startswith("__") and key.endswith("__"):
            raise AttributeError(key)
        if key == "file":
            if "file" in self:
                return self["file"]
            return self.get("rel_path", "")
        if key == "rel_path":
            if "rel_path" in self:
                return self["rel_path"]
            return self.get("file", "")
        if key == "line":
            if "line" in self:
                return self["line"]
            return self.get("start_line", 0)
        if key == "start_line":
            if "start_line" in self:
                return self["start_line"]
            return self.get("line", 0)
        if key == "end_line":
            if "end_line" in self:
                return self["end_line"]
            if "line" in self:
                return self["line"]
            return self.get("start_line", 0)
        if key == "name":
            return self.get("name", "")
        if key == "qualname":
            return self.get("qualname") or self.get("name") or ""
        if key == "kind":
            return self.get("kind", "")
        if key in self:
            return self[key]
        raise AttributeError(f"'Sym' object has no attribute '{key}'")

    def __repr__(self) -> str:
        f = self.file
        ln = self.line
        eln = self.end_line
        span = f"L{ln}-{eln}" if eln and eln != ln else f"L{ln}"
        k = self.kind
        qn = self.qualname or self.name
        return f"Sym({f}:{span} [{k}] {qn})"


class SymSet(list, metaclass=_SealedMeta):
    """Native Python list subclass of `Sym` objects with chainable helpers."""

    def __init__(self, items: Any = ()) -> None:
        wrapped = [
            it if isinstance(it, Sym) else (Sym(it) if isinstance(it, dict) else it)
            for it in (items or ())
        ]
        super().__init__(wrapped)

    def __getitem__(self, idx: Any) -> Any:
        res = super().__getitem__(idx)
        if isinstance(idx, slice):
            return SymSet(res)
        return res

    def files(self) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for s in self:
            fp = s.file if isinstance(s, Sym) else (s.get("file") or s.get("rel_path") or "" if isinstance(s, dict) else "")
            if fp and fp not in seen:
                seen.add(fp)
                out.append(fp)
        return sorted(out)

    def names(self) -> list[str]:
        out: list[str] = []
        for s in self:
            if isinstance(s, Sym):
                out.append(s.qualname or s.name)
            elif isinstance(s, dict):
                out.append(str(s.get("qualname") or s.get("name") or ""))
        return out

    def filter(self, fn: Any = None, **kwargs: Any) -> SymSet:
        res: list[Any] = []
        for s in self:
            if fn is not None and not fn(s):
                continue
            ok = True
            for k, expected in kwargs.items():
                val = s.get(k) if isinstance(s, dict) else None
                if val is None and k == "file" and isinstance(s, Sym):
                    val = s.file
                elif val is None and k == "path" and isinstance(s, Sym):
                    val = s.file
                elif val is None and k == "line" and isinstance(s, Sym):
                    val = s.line
                if callable(expected):
                    if not expected(val):
                        ok = False
                        break
                elif isinstance(expected, str) and isinstance(val, str):
                    if k in ("kind", "lang"):
                        if val.lower() != expected.lower():
                            ok = False
                            break
                    else:
                        if expected.lower() not in val.lower():
                            ok = False
                            break
                else:
                    if val != expected:
                        ok = False
                        break
            if ok:
                res.append(s)
        return SymSet(res)

    def unique(self, key: Any = None) -> SymSet:
        seen: set[Any] = set()
        out: list[Any] = []
        for s in self:
            if key is not None:
                k = key(s)
            elif isinstance(s, Sym):
                k = (s.file, s.line, s.qualname, s.kind)
            elif isinstance(s, dict):
                k = (s.get("file") or s.get("rel_path"), s.get("line") or s.get("start_line"), s.get("qualname") or s.get("name"), s.get("kind"))
            else:
                k = s
            if k not in seen:
                seen.add(k)
                out.append(s)
        return SymSet(out)

    def limit(self, n: int) -> SymSet:
        return SymSet(self[: max(0, int(n))])

    def by_file(self) -> dict[str, SymSet]:
        grouped: dict[str, SymSet] = {}
        for s in self:
            fp = s.file if isinstance(s, Sym) else ""
            grouped.setdefault(fp, SymSet()).append(s)
        return grouped


def _wrap_sym_dict(data: Any, symset_keys: tuple[str, ...] = ()) -> Any:
    if isinstance(data, list):
        return SymSet(data)
    if isinstance(data, dict):
        out = dict(data)
        for k in symset_keys:
            if k in out and isinstance(out[k], list):
                out[k] = SymSet(out[k])
        return out
    return data


# ============================================================================
# SANDBOXED WORKER ENTRYPOINT (Runs BEFORE importing any host/OS modules!)
# ============================================================================

def _build_sealed_collections_overrides(collections_mod: Any) -> dict[str, Any]:
    """Seal mutable Python-backed collections types (e.g. Counter) with _SealedMeta so warm workers cannot be poisoned."""
    overrides: dict[str, Any] = {}
    raw_counter = _py_builtins.getattr(collections_mod, "Counter", None)
    if raw_counter is not None:
        class Counter(raw_counter, metaclass=_SealedMeta):  # type: ignore[misc,valid-type]
            def __add__(self, other: Any) -> Any:
                r = raw_counter.__add__(self, other)
                return Counter(r) if r is not NotImplemented else NotImplemented

            def __sub__(self, other: Any) -> Any:
                r = raw_counter.__sub__(self, other)
                return Counter(r) if r is not NotImplemented else NotImplemented

            def __or__(self, other: Any) -> Any:
                r = raw_counter.__or__(self, other)
                return Counter(r) if r is not NotImplemented else NotImplemented

            def __and__(self, other: Any) -> Any:
                r = raw_counter.__and__(self, other)
                return Counter(r) if r is not NotImplemented else NotImplemented

            def __pos__(self) -> Any:
                return Counter(raw_counter.__pos__(self))

            def __neg__(self) -> Any:
                return Counter(raw_counter.__neg__(self))

            def copy(self) -> Any:
                return Counter(self)

        overrides["Counter"] = Counter

    raw_od = _py_builtins.getattr(collections_mod, "OrderedDict", None)
    if raw_od is not None:
        try:
            _py_builtins.setattr(raw_od, "_ace_seal_probe", 1)
            _py_builtins.delattr(raw_od, "_ace_seal_probe")
            od_mutable = True
        except TypeError:
            od_mutable = False
        if od_mutable:
            class OrderedDict(raw_od, metaclass=_SealedMeta):  # type: ignore[misc,valid-type]
                def copy(self) -> Any:
                    return OrderedDict(self)

            overrides["OrderedDict"] = OrderedDict
    return overrides


def _make_safe_module_cls() -> tuple[type, Any]:
    """Build zero-slot _SafeModule class backed solely by a closure-private state dict."""
    _state: dict[int, tuple[Any, str, frozenset[str] | None, Any, Any, Any, dict[str, dict[str, Any]] | None]] = {}
    _obj_new = object.__new__
    _py_id = id
    _py_isinstance = isinstance
    _py_str = str
    _default_getattr = _py_builtins.getattr
    _default_mod_type = types.ModuleType

    class _SafeModule(metaclass=_SealedMeta):
        """Read-only zero-slot proxy blocking private/dunder attrs and leaked dangerous submodules."""

        __slots__ = ()

        def __new__(
            cls,
            mod: Any,
            allowed_attrs: frozenset[str] | None = None,
            getattr_fn: Any = None,
            mod_type: Any = None,
            on_violation: Any = None,
            mod_overrides: dict[str, dict[str, Any]] | None = None,
        ) -> _SafeModule:
            inst = _obj_new(cls)
            g_fn = getattr_fn if getattr_fn is not None else _default_getattr
            m_ty = mod_type if mod_type is not None else _default_mod_type
            mod_name = _py_str(g_fn(mod, "__name__", ""))
            _state[_py_id(inst)] = (mod, mod_name, allowed_attrs, g_fn, m_ty, on_violation, mod_overrides)
            return inst

        def __init__(
            self,
            mod: Any,
            allowed_attrs: frozenset[str] | None = None,
            getattr_fn: Any = None,
            mod_type: Any = None,
            on_violation: Any = None,
            mod_overrides: dict[str, dict[str, Any]] | None = None,
        ) -> None:
            pass

        def __del__(self) -> None:
            _state.pop(_py_id(self), None)

        def __getattribute__(self, item: str) -> Any:
            st = _state.get(_py_id(self))
            if st is None:
                raise SecurityError("ACE-VM Sandbox: expired module proxy.")
            mod, name, allowed, g_fn, m_ty, on_viol, mod_overrides = st
            if not _py_isinstance(item, _py_str) or item.startswith("_") or item in FORBIDDEN_DUNDERS:
                msg = f"ACE-VM Sandbox: attribute '{item}' on module '{name}' is blocked."
                if on_viol is not None:
                    on_viol(msg)
                raise SecurityError(msg)
            if allowed is not None and item not in allowed:
                msg = f"ACE-VM Sandbox: attribute '{item}' on module '{name}' is blocked."
                if on_viol is not None:
                    on_viol(msg)
                raise SecurityError(msg)
            overrides = mod_overrides.get(name) if mod_overrides is not None else None
            if overrides is not None and item in overrides:
                return overrides[item]
            val = g_fn(mod, item)
            if _py_isinstance(val, m_ty):
                sub_name = _py_str(g_fn(val, "__name__", "") or "")
                top = sub_name.split(".", 1)[0]
                if top not in SAFE_IMPORTS or top in FORBIDDEN_IMPORTS or (sub_name != top and top in _SAFE_MODULE_EXPORTS):
                    msg = f"ACE-VM Sandbox: access to submodule '{sub_name}' via '{name}.{item}' is blocked."
                    if on_viol is not None:
                        on_viol(msg)
                    raise SecurityError(msg)
                sub_allowed = _SAFE_MODULE_EXPORTS.get(sub_name) or _SAFE_MODULE_EXPORTS.get(top)
                return _SafeModule(
                    val,
                    allowed_attrs=sub_allowed,
                    getattr_fn=g_fn,
                    mod_type=m_ty,
                    on_violation=on_viol,
                    mod_overrides=mod_overrides,
                )
            return val

        def __setattr__(self, key: str, value: Any) -> None:
            st = _state.get(_py_id(self))
            on_viol = st[5] if st is not None else None
            msg = "ACE-VM Sandbox: modules are read-only."
            if on_viol is not None:
                on_viol(msg)
            raise SecurityError(msg)

        def __delattr__(self, key: str) -> None:
            st = _state.get(_py_id(self))
            on_viol = st[5] if st is not None else None
            msg = "ACE-VM Sandbox: modules are read-only."
            if on_viol is not None:
                on_viol(msg)
            raise SecurityError(msg)

        def __repr__(self) -> str:
            st = _state.get(_py_id(self))
            name = st[1] if st is not None else "expired"
            return f"<safe-module '{name}'>"

    def _has_attr(obj: Any, item: str) -> bool:
        st = _state.get(_py_id(obj))
        if st is None or not _py_isinstance(item, _py_str) or item.startswith("_") or item in FORBIDDEN_DUNDERS:
            return False
        mod, name, allowed, g_fn, m_ty, _on_viol, mod_overrides = st
        if allowed is not None and item not in allowed:
            return False
        overrides = mod_overrides.get(name) if mod_overrides is not None else None
        if overrides is not None and item in overrides:
            return True
        try:
            val = g_fn(mod, item)
        except AttributeError:
            return False
        if _py_isinstance(val, m_ty):
            sub_name = _py_str(g_fn(val, "__name__", "") or "")
            top = sub_name.split(".", 1)[0]
            if top not in SAFE_IMPORTS or top in FORBIDDEN_IMPORTS or (sub_name != top and top in _SAFE_MODULE_EXPORTS):
                return False
        return True

    return _SafeModule, _has_attr


_SafeModule, _safe_module_has_attr = _make_safe_module_cls()


class _BoundedWriter:
    """Bounded pure-Python in-memory text writer capturing guest print() output safely (zero io dependency)."""

    __slots__ = ("_cap", "_chunks", "_len", "_truncated")

    def __init__(self, cap: int = MAX_WORKER_STDOUT_CHARS) -> None:
        self._cap = cap
        self._chunks: list[str] = []
        self._len = 0
        self._truncated = False

    def write(self, s: str) -> int:
        if not isinstance(s, str):
            s = str(s)
        if not s:
            return 0
        rem = self._cap - self._len
        if rem <= 0:
            self._truncated = True
            return len(s)
        if len(s) > rem:
            self._chunks.append(s[:rem])
            self._len = self._cap
            self._truncated = True
        else:
            self._chunks.append(s)
            self._len += len(s)
        return len(s)

    def flush(self) -> None:
        pass

    def getvalue(self) -> str:
        txt = "".join(self._chunks)
        if self._truncated:
            txt += "\n... [worker stdout capped at 512 KiB]"
        return txt


_SAFE_BUILTIN_NAMES: tuple[str, ...] = (
    "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes",
    "callable", "chr", "classmethod", "complex", "dict", "divmod",
    "enumerate", "filter", "float", "format", "frozenset", "hash", "hex",
    "id", "int", "isinstance", "issubclass", "iter", "len", "list", "map",
    "max", "min", "next", "object", "oct", "ord", "pow", "property",
    "range", "repr", "reversed", "round", "set", "slice", "sorted",
    "staticmethod", "str", "sum", "super", "tuple", "zip",
    "True", "False", "None", "NotImplemented", "Ellipsis",
    "BaseException", "Exception", "ArithmeticError", "AssertionError",
    "AttributeError", "EOFError", "IndexError", "KeyError", "LookupError",
    "MemoryError", "NameError", "NotImplementedError", "OverflowError",
    "RecursionError", "RuntimeError", "StopIteration", "SyntaxError",
    "TypeError", "ValueError", "ZeroDivisionError", "ImportError",
    "Warning", "UserWarning",
)


def _build_worker_builtins(
    writer: _BoundedWriter,
    *,
    preloaded_mods: dict[str, Any] | None = None,
    mod_overrides: dict[str, dict[str, Any]] | None = None,
    safe_builtins_template: dict[str, Any] | None = None,
    real_getattr: Any = None,
    real_hasattr: Any = None,
    real_setattr: Any = None,
    real_delattr: Any = None,
    real_type: Any = None,
    real_isinstance: Any = None,
    real_issubclass: Any = None,
    real_build_class: Any = None,
    mod_type: Any = None,
    on_violation: Any = None,
) -> dict[str, Any]:
    g_fn = real_getattr if real_getattr is not None else _py_builtins.getattr
    h_fn = real_hasattr if real_hasattr is not None else _py_builtins.hasattr
    s_fn = real_setattr if real_setattr is not None else _py_builtins.setattr
    d_fn = real_delattr if real_delattr is not None else _py_builtins.delattr
    t_fn = real_type if real_type is not None else _PY_TYPE
    isinst_fn = real_isinstance if real_isinstance is not None else (
        (safe_builtins_template or {}).get("isinstance") or _PY_ISINSTANCE
    )
    issub_fn = real_issubclass if real_issubclass is not None else (
        (safe_builtins_template or {}).get("issubclass") or _PY_ISSUBCLASS
    )
    bc_fn = real_build_class if real_build_class is not None else _py_builtins.__build_class__
    m_ty = mod_type if mod_type is not None else types.ModuleType
    mods_map = preloaded_mods if preloaded_mods is not None else {
        nm: _py_builtins.__import__(nm, {}, {}, (), 0) for nm in SAFE_IMPORTS
    }
    eff_overrides = mod_overrides if mod_overrides is not None else (
        {"collections": _build_sealed_collections_overrides(mods_map["collections"])}
        if "collections" in mods_map else {}
    )

    def _deny(msg: str) -> None:
        if on_violation is not None:
            on_violation(msg)
        raise SecurityError(msg)

    def _assert_mutable_target(target: Any) -> Any:
        if isinst_fn(target, t_fn):
            try:
                mod_name = _TYPE_GETATTR(target, "__module__")
            except Exception:
                mod_name = ""
            if mod_name != "__ace_vm__":
                try:
                    cname = _TYPE_GETATTR(target, "__name__")
                except Exception:
                    cname = "unknown"
                _deny(f"ACE-VM Sandbox: mutating non-guest class '{cname}' is forbidden.")
        elif isinst_fn(target, _FUNCTION_TYPE):
            try:
                fmod = _FUNC_MODULE_GET(target)
            except Exception:
                fmod = ""
            if fmod != "__ace_vm__":
                _deny("ACE-VM Sandbox: mutating non-guest function is forbidden.")
        return target

    def _safe_import(
        name: str,
        globs: Any = None,
        locs: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        if level != 0:
            _deny("ACE-VM Sandbox: relative imports are forbidden.")
        name_s = str(name or "")
        parts = name_s.split(".")
        top = parts[0]
        if top not in SAFE_IMPORTS or top in FORBIDDEN_IMPORTS or top not in mods_map:
            _deny(
                f"ACE-VM Sandbox: import '{name_s}' is forbidden. Allowed stdlib: {', '.join(sorted(SAFE_IMPORTS))}"
            )
        mod = mods_map[top]
        for sub in parts[1:]:
            if top in _SAFE_MODULE_EXPORTS or sub.startswith("_") or sub in FORBIDDEN_DUNDERS or sub in FORBIDDEN_IMPORTS:
                _deny(f"ACE-VM Sandbox: import '{name_s}' is forbidden.")
            if not h_fn(mod, sub):
                _deny(f"ACE-VM Sandbox: submodule '{name_s}' is not available.")
            cand = g_fn(mod, sub)
            if not isinst_fn(cand, m_ty):
                _deny(f"ACE-VM Sandbox: '{name_s}' is not a safe module.")
            c_top = (g_fn(cand, "__name__", "") or "").split(".", 1)[0]
            if c_top not in SAFE_IMPORTS or c_top in FORBIDDEN_IMPORTS:
                _deny(f"ACE-VM Sandbox: importing leaked module '{g_fn(cand, '__name__', '')}' is forbidden.")
            mod = cand

        allowed_attrs = _SAFE_MODULE_EXPORTS.get(top)
        if fromlist:
            for item in fromlist:
                if item == "*":
                    _deny("ACE-VM Sandbox: wildcard 'from ... import *' is forbidden.")
                s_item = str(item)
                if s_item.startswith("_") or s_item in FORBIDDEN_DUNDERS or s_item in FORBIDDEN_IMPORTS:
                    _deny(f"ACE-VM Sandbox: importing '{s_item}' from '{name_s}' is forbidden.")
                if allowed_attrs is not None and s_item not in allowed_attrs:
                    _deny(f"ACE-VM Sandbox: importing '{s_item}' from '{name_s}' is forbidden.")
                if h_fn(mod, s_item):
                    v = g_fn(mod, s_item)
                    if isinst_fn(v, m_ty):
                        v_name = str(g_fn(v, "__name__", "") or "")
                        v_top = v_name.split(".", 1)[0]
                        if v_top not in SAFE_IMPORTS or v_top in FORBIDDEN_IMPORTS or (v_name != v_top and v_top in _SAFE_MODULE_EXPORTS):
                            _deny(f"ACE-VM Sandbox: importing leaked module '{v_name}' is forbidden.")
        return _SafeModule(
            mod,
            allowed_attrs=allowed_attrs,
            getattr_fn=g_fn,
            mod_type=m_ty,
            on_violation=on_violation,
            mod_overrides=eff_overrides,
        )

    def _is_forbidden_attr(attr: Any) -> bool:
        if not isinst_fn(attr, str):
            raise TypeError("attribute name must be string")
        return attr in FORBIDDEN_DUNDERS or (attr.startswith("__") and attr.endswith("__"))

    def _check_attr_name(attr: Any) -> str:
        if _is_forbidden_attr(attr):
            _deny(f"ACE-VM Sandbox: access to dunder attribute '{attr}' is forbidden.")
        return str(attr)

    def _safe_getattr(obj: Any, attr: str, *default: Any) -> Any:
        _check_attr_name(attr)
        obj_t = t_fn(obj)
        if attr in ("format", "format_map") and (
            obj is str
            or issub_fn(obj_t, str)
            or (issub_fn(obj_t, t_fn) and issub_fn(obj, str))
        ):
            _deny(f"ACE-VM Sandbox: dynamic getattr(..., '{attr}') on str is forbidden.")
        if len(default) > 1:
            raise TypeError("getattr expected at most 3 arguments")
        if default:
            val = g_fn(obj, attr, default[0])
        else:
            val = g_fn(obj, attr)
        if (
            val is _STR_FORMAT
            or val is _STR_FORMAT_MAP
            or (
                t_fn(val) is _BUILTIN_METHOD_TYPE
                and _BUILTIN_METHOD_NAME_GET(val) in ("format", "format_map")
                and isinst_fn(_BUILTIN_METHOD_SELF_GET(val), str)
            )
        ):
            _deny(f"ACE-VM Sandbox: dynamic access to str.{attr} is forbidden.")
        return val

    def _safe_hasattr(obj: Any, attr: str) -> bool:
        if _is_forbidden_attr(attr):
            return False
        obj_t = t_fn(obj)
        if obj_t is _SafeModule:
            return _safe_module_has_attr(obj, attr)
        if issub_fn(obj_t, _GuestProxyBase):
            if attr.startswith("_"):
                return False
            try:
                g_fn(obj, attr)
                return True
            except (AttributeError, SecurityError):
                return False
        return h_fn(obj, attr)

    def _safe_isinstance(obj: Any, classinfo: Any) -> bool:
        obj_t = t_fn(obj)
        if obj_t is _SafeModule or issub_fn(obj_t, _GuestProxyBase):
            return issub_fn(obj_t, classinfo)
        return isinst_fn(obj, classinfo)

    def _safe_setattr(obj: Any, attr: str, val: Any) -> None:
        _check_attr_name(attr)
        _assert_mutable_target(obj)
        s_fn(obj, attr, val)

    def _safe_delattr(obj: Any, attr: str) -> None:
        _check_attr_name(attr)
        _assert_mutable_target(obj)
        d_fn(obj, attr)

    def _safe_type(*args: Any) -> Any:
        if len(args) != 1:
            _deny("ACE-VM Sandbox: 3-argument dynamic type() creation is forbidden.")
        return t_fn(args[0])

    def _safe_print(*args: Any, sep: str = " ", end: str = "\n", file: Any = None, flush: bool = False) -> None:
        out = sep.join(str(a) for a in args) + end
        writer.write(out)

    if safe_builtins_template is not None:
        bdict: dict[str, Any] = dict(safe_builtins_template)
    else:
        bdict = {nm: g_fn(_py_builtins, nm) for nm in _SAFE_BUILTIN_NAMES}
    bdict["__import__"] = _safe_import
    bdict["__build_class__"] = bc_fn
    bdict["__ace_chk__"] = _assert_mutable_target
    bdict["getattr"] = _safe_getattr
    bdict["hasattr"] = _safe_hasattr
    bdict["setattr"] = _safe_setattr
    bdict["delattr"] = _safe_delattr
    bdict["isinstance"] = _safe_isinstance
    bdict["type"] = _safe_type
    bdict["print"] = _safe_print
    return bdict


class _WorkerRpcError(RuntimeError):
    pass


class _WorkerRpcBridge:
    __slots__ = ("_readline", "_write", "_flush", "_json_decode", "_json_encode")

    def __init__(
        self,
        readline_fn: Any,
        write_fn: Any,
        flush_fn: Any,
        json_decode_fn: Any = None,
        json_encode_fn: Any = None,
    ) -> None:
        self._readline = readline_fn
        self._write = write_fn
        self._flush = flush_fn
        self._json_decode = json_decode_fn if json_decode_fn is not None else json.loads
        self._json_encode = (
            json_encode_fn
            if json_encode_fn is not None
            else (lambda obj: json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
        )

    def call(self, method: str, args: dict[str, Any]) -> Any:
        payload = (self._json_encode({"rpc": method, "args": args}) + "\n").encode("utf-8")
        self._write(payload)
        self._flush()
        raw_line = self._readline()
        if not raw_line:
            raise _WorkerRpcError("Host broker closed RPC pipe unexpectedly.")
        resp = self._json_decode(raw_line.decode("utf-8"))
        if not resp.get("ok"):
            raise _WorkerRpcError(str(resp.get("error") or f"RPC '{method}' failed"))
        return resp.get("result")


class ReadResult(Sym, metaclass=_SealedMeta):
    """Ergonomic dict+string wrapper returned by S.read / S.read_raw / S.symbol.

    Use `.raw` (or `S.read_raw(...)` / `S.read(..., numbered=False)`) for unprefixed
    raw source text free of `L:hh|` line-number/hashline prefixes!
    """

    @property
    def raw(self) -> str:
        rt = self.get("raw_text")
        if isinstance(rt, str):
            return rt
        rl = self.get("raw_lines")
        if isinstance(rl, list):
            return "\n".join(str(x) for x in rl)
        return str(self.get("text") or "")

    def __str__(self) -> str:
        return str(self.get("text") or "")

    def splitlines(self, keepends: bool = False) -> list[str]:
        return str(self.get("text") or "").splitlines(keepends)

    def split(self, sep: str | None = None, maxsplit: int = -1) -> list[str]:
        return str(self.get("text") or "").split(sep, maxsplit)

    def strip(self, chars: str | None = None) -> str:
        return str(self.get("text") or "").strip(chars)


class GrepResult(Sym, metaclass=_SealedMeta):
    """Ergonomic dict+iterable wrapper returned by S.grep so both r['matches'] and `for h in S.grep(...)` work."""

    def __iter__(self) -> Any:
        return iter(self.get("matches") or [])

    def __len__(self) -> int:
        return len(self.get("matches") or [])

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, (int, slice)):
            return (self.get("matches") or [])[key]
        return super().__getitem__(key)


class FileSet(list, metaclass=_SealedMeta):
    """Ergonomic list wrapper returned by S.files so both `for f in S.files()` and `S.files().get('files')` work."""

    def get(self, key: str, default: Any = None) -> Any:
        if key in ("files", "paths", "items"):
            return list(self)
        return default


def _make_guest_proxy_classes() -> tuple[type, type, type, type, type, type]:
    """Build zero-slot _Guest* proxies storing RPC bridge strictly in a closure-private dict."""
    _rpc_state: dict[int, tuple[_WorkerRpcBridge, Any]] = {}
    _obj_new = object.__new__
    _obj_getattribute = object.__getattribute__
    _py_id = id
    _py_isinstance = isinstance
    _py_str = str
    _py_type = type

    def _call_rpc(inst: Any, method: str, args: dict[str, Any]) -> Any:
        st = _rpc_state.get(_py_id(inst))
        if st is None:
            raise SecurityError("ACE-VM Sandbox: expired guest proxy.")
        return st[0].call(method, args)

    class _GuestProxyBase(metaclass=_SealedMeta):
        __slots__ = ()

        def __new__(cls, rpc: _WorkerRpcBridge, on_violation: Any = None) -> Any:
            inst = _obj_new(cls)
            _rpc_state[_py_id(inst)] = (rpc, on_violation)
            return inst

        def __init__(self, rpc: _WorkerRpcBridge, on_violation: Any = None) -> None:
            pass

        def __del__(self) -> None:
            _rpc_state.pop(_py_id(self), None)

        def __getattribute__(self, name: str) -> Any:
            if not _py_isinstance(name, _py_str) or name.startswith("_") or name in FORBIDDEN_DUNDERS:
                st = _rpc_state.get(_py_id(self))
                on_viol = st[1] if st is not None else None
                msg = f"ACE-VM Sandbox: private/dunder attribute '{name}' on guest proxy is blocked."
                if on_viol is not None:
                    on_viol(msg)
                raise SecurityError(msg)
            return _obj_getattribute(self, name)

        def __setattr__(self, name: str, value: Any) -> None:
            st = _rpc_state.get(_py_id(self))
            on_viol = st[1] if st is not None else None
            msg = "ACE-VM Sandbox: guest proxies are read-only."
            if on_viol is not None:
                on_viol(msg)
            raise SecurityError(msg)

        def __delattr__(self, name: str) -> None:
            st = _rpc_state.get(_py_id(self))
            on_viol = st[1] if st is not None else None
            msg = "ACE-VM Sandbox: guest proxies are read-only."
            if on_viol is not None:
                on_viol(msg)
            raise SecurityError(msg)

        def __repr__(self) -> str:
            return f"<ace-vm-proxy '{_py_type(self).__name__}'>"

    class _GuestG(_GuestProxyBase):
        """Guest Semantic Graph v2 proxy (`G`)."""

        __slots__ = ()

        def find(self, query: str = "", kind: str = "", lang: str = "", path: str = "", limit: int = 80) -> SymSet:
            res = _call_rpc(self, "g_find", {"query": query, "kind": kind, "lang": lang, "path": path, "limit": limit})
            return SymSet(res)

        def callers(self, target: str, depth: int = 1, limit: int = 100) -> dict[str, Any]:
            res = _call_rpc(self, "g_callers", {"target": target, "depth": depth, "limit": limit})
            return _wrap_sym_dict(res, ("nodes", "resolved"))

        def callees(self, target: str, depth: int = 1, limit: int = 100) -> dict[str, Any]:
            res = _call_rpc(self, "g_callees", {"target": target, "depth": depth, "limit": limit})
            return _wrap_sym_dict(res, ("nodes", "resolved"))

        def impact(self, target: str, depth: int = 2, limit: int = 120) -> dict[str, Any]:
            res = _call_rpc(self, "g_impact", {"target": target, "depth": depth, "limit": limit})
            return _wrap_sym_dict(res, ("direct_callers", "transitive_callers", "affected_tests", "resolved"))

        def path(
            self,
            src: str,
            dst: str,
            max_depth: int = 6,
            kinds: list[str] | None = None,
        ) -> dict[str, Any]:
            return _call_rpc(
                self,
                "g_path",
                {
                    "src": str(src),
                    "dst": str(dst),
                    "max_depth": int(max_depth),
                    "kinds": list(kinds) if kinds is not None else None,
                },
            )

        def mixins(self, target: str = "", limit: int = 100) -> SymSet:
            res = _call_rpc(self, "g_mixins", {"target": target, "limit": limit})
            return SymSet(res)

        def mixin_map(self, target: str = "") -> dict[str, Any]:
            return _call_rpc(self, "g_mixin_map", {"target": str(target)})

        def shaders(self, target: str = "", limit: int = 150) -> dict[str, Any]:
            res = _call_rpc(self, "g_shaders", {"target": target, "limit": limit})
            return _wrap_sym_dict(res, ("bindings",))

        def json_configs(self, target: str = "", key: str = "", limit: int = 120) -> SymSet:
            res = _call_rpc(self, "g_json_configs", {"target": target, "key": key, "limit": limit})
            return SymSet(res)

        def field_writes(self, target: str, limit: int = 100) -> dict[str, Any]:
            res = _call_rpc(self, "g_field_writes", {"target": target, "limit": limit})
            return _wrap_sym_dict(res, ("writes",))

        def field_refs(self, target: str, kind: str = "all", limit: int = 100) -> dict[str, Any]:
            res = _call_rpc(self, "g_field_refs", {"target": target, "kind": kind, "limit": limit})
            return _wrap_sym_dict(res, ("refs", "reads", "writes", "resets"))

        def field_access(
            self,
            target: str = "",
            kind: str = "all",
            limit: int = 100,
            *,
            field: str = "",
        ) -> dict[str, Any]:
            eff_target = str(target or field)
            res = _call_rpc(
                self,
                "g_field_access",
                {"target": eff_target, "kind": str(kind), "limit": int(limit)},
            )
            return _wrap_sym_dict(res, ("field_nodes", "reads", "writes", "resets", "refs"))

        def tests_for(self, target: str) -> SymSet:
            res = _call_rpc(self, "g_tests_for", {"target": target})
            return SymSet(res)

        def verify_exhaustive(self, target: str, scope: str | None = None, limit: int = 120) -> dict[str, Any]:
            res = _call_rpc(self, "g_verify_exhaustive", {"target": target, "scope": scope, "limit": limit})
            return _wrap_sym_dict(res, ("ast_hits", "fts_hits", "fts_only_hits", "in_scope_hits", "outside_scope_hits"))

        def enclosing(self, path: str, line: int) -> Sym | None:
            res = _call_rpc(self, "g_enclosing", {"path": path, "line": int(line)})
            return Sym(res) if isinstance(res, dict) else None

        def mixin_audit(self, target: str = "") -> dict[str, Any]:
            return _call_rpc(self, "g_mixin_audit", {"target": target})

        def files(self, glob: str | None = None, limit: int = 500) -> list[str]:
            res = _call_rpc(self, "g_files", {"glob": glob, "limit": limit})
            return list(res) if isinstance(res, list) else []

        def contracts(self, paths: list[str] | None = None, glob: str | None = None, limit: int = 60) -> list[dict[str, Any]]:
            res = _call_rpc(self, "g_contracts", {"paths": paths, "glob": glob, "limit": limit})
            return list(res) if isinstance(res, list) else []

        def guards(self, target: str) -> dict[str, Any]:
            return _call_rpc(self, "g_guards", {"target": str(target)})

        def overrides(self, target: str, limit: int = 25) -> dict[str, Any]:
            return _call_rpc(self, "g_overrides", {"target": str(target), "limit": int(limit)})

        def includes(self, target: str = "", glob: str | None = None) -> dict[str, Any]:
            return _call_rpc(self, "g_includes", {"target": target, "glob": glob})

        def count(self, pattern: str, glob: str | None = None, regex: bool = False, per_file: bool = False) -> dict[str, Any]:
            return _call_rpc(
                self,
                "g_count",
                {"pattern": pattern, "glob": glob, "regex": bool(regex), "per_file": bool(per_file)},
            )

    class _GuestS(_GuestProxyBase):
        """Guest Structural Search + AST-Snapped Hashline Reader proxy (`S`)."""

        __slots__ = ()

        def grep(
            self,
            pattern: str,
            path: str | None = None,
            regex: bool = False,
            limit: int = 80,
            snap_ast: bool = True,
        ) -> dict[str, Any]:
            res = _call_rpc(
                self,
                "s_grep",
                {"pattern": pattern, "path": path, "regex": bool(regex), "limit": limit, "snap_ast": bool(snap_ast)},
            )
            wrapped = _wrap_sym_dict(res, ("matches", "outside_scope_sample"))
            for m in wrapped.get("matches") or []:
                if isinstance(m, dict):
                    if "file" in m and "path" not in m:
                        m["path"] = m["file"]
                    elif "path" in m and "file" not in m:
                        m["file"] = m["path"]
                    if "snippet" in m and "text" not in m:
                        m["text"] = m["snippet"]
                    elif "text" in m and "snippet" not in m:
                        m["snippet"] = m["text"]
            return GrepResult(wrapped)

        def read(
            self,
            path: str,
            start: int = 1,
            end: int | None = None,
            hashline: bool = True,
            numbered: bool = True,
        ) -> ReadResult:
            res = _call_rpc(
                self,
                "s_read",
                {
                    "path": path,
                    "start": start,
                    "end": end,
                    "hashline": bool(hashline) if numbered else False,
                    "numbered": bool(numbered),
                },
            )
            return ReadResult(res) if isinstance(res, dict) else ReadResult({"text": str(res or ""), "lines": []})

        def read_raw(self, path: str, start: int = 1, end: int | None = None) -> ReadResult:
            res = _call_rpc(
                self,
                "s_read",
                {"path": path, "start": start, "end": end, "hashline": False, "numbered": False},
            )
            return ReadResult(res) if isinstance(res, dict) else ReadResult({"text": str(res or ""), "lines": []})

        def ast_slice(
            self,
            path: str,
            start: int | str = 1,
            end: int | None = None,
            max_bytes: int = 8000,
        ) -> ReadResult:
            res = _call_rpc(
                self,
                "s_ast_slice",
                {
                    "path": str(path),
                    "start": start,
                    "end": int(end) if end is not None else None,
                    "max_bytes": int(max_bytes),
                },
            )
            return ReadResult(res) if isinstance(res, dict) else ReadResult({"text": str(res or ""), "lines": []})

        def diff(
            self,
            path: str = "",
            ref: str = "HEAD",
            max_bytes: int = 8000,
        ) -> str:
            res = _call_rpc(
                self,
                "s_diff",
                {"path": str(path), "ref": str(ref), "max_bytes": int(max_bytes)},
            )
            return str(res or "")

        def symbol(self, path: str, sym_name: str, hashline: bool = True, numbered: bool = True) -> ReadResult:
            res = _call_rpc(
                self,
                "s_symbol",
                {
                    "path": path,
                    "sym_name": sym_name,
                    "hashline": bool(hashline) if numbered else False,
                    "numbered": bool(numbered),
                },
            )
            return ReadResult(res) if isinstance(res, dict) else ReadResult({"text": str(res or ""), "lines": []})

        def files(self, glob: str | None = None, limit: int = 500) -> FileSet:
            res = _call_rpc(self, "s_files", {"glob": glob, "limit": limit})
            return FileSet(res if isinstance(res, list) else [])

        def json_load(self, path: str) -> Any:
            return _call_rpc(self, "s_json_load", {"path": path})

    class _GuestP(_GuestProxyBase):
        """Guest Symbolic Patcher + Auto-Diagnose + Parallel Falsifier proxy (`P`)."""

        __slots__ = ()

        def hashline_edit(self, path: str, ops: list[dict[str, Any]]) -> dict[str, Any]:
            return _call_rpc(self, "p_hashline_edit", {"path": path, "ops": ops})

        def symbol_replace(self, path: str, sym_name: str, new_code: str) -> dict[str, Any]:
            return _call_rpc(self, "p_symbol_replace", {"path": path, "sym_name": sym_name, "new_code": new_code})

        def batch_replace(self, edits: list[dict[str, Any]]) -> dict[str, Any]:
            return _call_rpc(self, "p_batch_replace", {"edits": edits})

        def verify_and_diagnose(self, cmd: str, timeout: float = 60.0) -> dict[str, Any]:
            return _call_rpc(self, "p_verify_and_diagnose", {"cmd": cmd, "timeout": float(timeout)})

        def falsify(self, probes: list[Any], timeout: float = 20.0) -> dict[str, Any]:
            return _call_rpc(self, "p_falsify", {"probes": probes, "timeout": float(timeout)})

    class _GuestC(_GuestProxyBase):
        """Guest Proof-Carrying Evidence Compiler proxy (`C`)."""

        __slots__ = ()

        def add(self, title: str, text: Any) -> dict[str, Any]:
            return _call_rpc(self, "c_add", {"title": str(title), "text": str(text)})

        def table(self, title: str, headers: list[Any], rows: list[list[Any]]) -> dict[str, Any]:
            return _call_rpc(
                self,
                "c_table",
                {
                    "title": str(title),
                    "headers": [str(h) for h in headers],
                    "rows": [[str(cell) for cell in r] for r in rows],
                },
            )

        def cite(self, path: str, start: int, end: int | None = None, label: str = "") -> dict[str, Any]:
            return _call_rpc(self, "c_cite", {"path": str(path), "start": int(start), "end": int(end) if end is not None else None, "label": str(label)})

        def prove_zero(self, pattern: str, scope: str | None = None, regex: bool = False) -> dict[str, Any]:
            return _call_rpc(self, "c_prove_zero", {"pattern": str(pattern), "scope": scope, "regex": bool(regex)})

        def write_artifact(self, abs_path: str, content: str) -> dict[str, Any]:
            return _call_rpc(self, "c_write_artifact", {"abs_path": str(abs_path), "content": str(content)})

        def audit_artifact(self, abs_path: str) -> dict[str, Any]:
            return _call_rpc(self, "c_audit_artifact", {"abs_path": str(abs_path)})

        def emit(self, budget_bytes: int = DEFAULT_EMIT_BUDGET) -> str:
            res = _call_rpc(self, "c_emit", {"budget_bytes": int(budget_bytes)})
            return str(res.get("text") or "") if isinstance(res, dict) else str(res or "")

    class _GuestH(_GuestProxyBase):
        """Guest Persistent Session Heap proxy (`H`)."""

        __slots__ = ()

        def put(self, key: str, val: Any) -> dict[str, Any]:
            return _call_rpc(self, "h_put", {"key": str(key), "val": val})

        def get(self, key: str, default: Any = None) -> Any:
            res = _call_rpc(self, "h_get", {"key": str(key), "has_default": True})
            if isinstance(res, dict) and res.get("found"):
                return res.get("val")
            return default

        def keys(self) -> list[str]:
            return _call_rpc(self, "h_keys", {})

    return _GuestProxyBase, _GuestG, _GuestS, _GuestP, _GuestC, _GuestH


_GuestProxyBase, _GuestG, _GuestS, _GuestP, _GuestC, _GuestH = _make_guest_proxy_classes()

_BASE_EXC_ARGS_GET = BaseException.args.__get__
_BASE_EXC_TB_GET = BaseException.__traceback__.__get__
_SYNTAX_ERR_MSG_GET = SyntaxError.msg.__get__
_SYNTAX_ERR_LINENO_GET = SyntaxError.lineno.__get__
_TB_TYPE = types.TracebackType
_FRAME_TYPE = types.FrameType
_PRIM_REPR_FUNCS: dict[type, Any] = {
    str: str.__repr__,
    int: int.__repr__,
    float: float.__repr__,
    bool: bool.__repr__,
    bytes: bytes.__repr__,
}
_NONE_TYPE = type(None)


def _safe_prim_repr(val: Any, depth: int = 0) -> str:
    """Format primitive values at C level without EVER invoking guest __str__ or __repr__."""
    vt = _PY_TYPE(val)
    if vt is _NONE_TYPE:
        return "None"
    fn = _PRIM_REPR_FUNCS.get(vt)
    if fn is not None:
        s = fn(val)
        return s[:400] + "..." if len(s) > 400 else s
    if depth < 2:
        if vt is tuple:
            items = [_safe_prim_repr(x, depth + 1) for x in val[:8]]
            if len(val) > 8:
                items.append("...")
            return "(" + ", ".join(items) + ("," if len(val) == 1 else "") + ")"
        if vt is list:
            items = [_safe_prim_repr(x, depth + 1) for x in val[:8]]
            if len(val) > 8:
                items.append("...")
            return "[" + ", ".join(items) + "]"
        if vt is dict:
            pairs = [f"{_safe_prim_repr(k, depth + 1)}: {_safe_prim_repr(v, depth + 1)}" for k, v in list(val.items())[:8]]
            if len(val) > 8:
                pairs.append("...")
            return "{" + ", ".join(pairs) + "}"
    return f"<{vt.__name__}>"


def _safe_format_exc_msg(exc: BaseException) -> str:
    """Extract exception message strictly via C-level descriptors/primitives (NEVER calling guest __str__/__repr__)."""
    et = _PY_TYPE(exc)
    if et is SyntaxError:
        raw_msg = _SYNTAX_ERR_MSG_GET(exc)
        raw_ln = _SYNTAX_ERR_LINENO_GET(exc)
        msg_s = raw_msg if _PY_TYPE(raw_msg) is str else _safe_prim_repr(raw_msg)
        return f"{msg_s} (line {raw_ln})" if _PY_TYPE(raw_ln) is int else msg_s
    try:
        args = _BASE_EXC_ARGS_GET(exc)
    except Exception:
        return ""
    if _PY_TYPE(args) is not tuple or len(args) == 0:
        return ""
    if len(args) == 1:
        a0 = args[0]
        if et is KeyError:
            return _safe_prim_repr(a0)
        if _PY_TYPE(a0) is str:
            return a0[:1200]
        return _safe_prim_repr(a0)
    return "(" + ", ".join(_safe_prim_repr(x) for x in args[:8]) + (")" if len(args) <= 8 else ", ...)")


def _format_worker_exception_info(
    exc: BaseException,
    code: str,
    reading_tb_flag: list[bool] | None = None,
) -> tuple[str, str, str]:
    """Pure C-descriptor worker exception formatter (ZERO difflib/re/stdlib calls inside worker!)."""
    guest_lineno: int | None = None
    guest_frames: list[tuple[int, str]] = []
    if reading_tb_flag is not None:
        reading_tb_flag[0] = True
    try:
        tb = _BASE_EXC_TB_GET(exc)
        while _PY_ISINSTANCE(tb, _TB_TYPE):
            frame = tb.tb_frame
            if _PY_ISINSTANCE(frame, _FRAME_TYPE) and frame.f_code.co_filename == "<ace_vm>":
                guest_lineno = tb.tb_lineno
                guest_frames.append((tb.tb_lineno, frame.f_code.co_name))
            tb = tb.tb_next
    except Exception:
        pass
    finally:
        if reading_tb_flag is not None:
            reading_tb_flag[0] = False

    src_lines = code.splitlines()
    exc_msg = _safe_format_exc_msg(exc)
    exc_name = _PY_TYPE(exc).__name__
    parts = [f"RUNTIME_ERROR ({exc_name}): {exc_msg}"]
    if guest_lineno is not None and 1 <= guest_lineno <= len(src_lines):
        offending = src_lines[guest_lineno - 1]
        parts.append(f"  at <ace_vm> line {guest_lineno}: {offending}")
    elif _PY_TYPE(exc) is SyntaxError:
        ln = _SYNTAX_ERR_LINENO_GET(exc)
        if _PY_TYPE(ln) is int and 1 <= ln <= len(src_lines):
            parts.append(f"  at <ace_vm> line {ln}: {src_lines[ln - 1]}")
    if len(guest_frames) > 1:
        trace_s = " -> ".join(f"L{ln}({fn})" for ln, fn in guest_frames[-5:])
        parts.append(f"  guest call stack: {trace_s}")
    return "\n".join(parts), exc_name, exc_msg


def _format_worker_exception(
    exc: BaseException,
    code: str,
    reading_tb_flag: list[bool] | None = None,
) -> str:
    txt, _, _ = _format_worker_exception_info(exc, code, reading_tb_flag=reading_tb_flag)
    return txt


def _run_worker_main() -> int:
    """Isolated lightweight CPython worker loop with PERMANENTLY armed PEP 578 audit hook & scrubbed globals."""
    # 1. Capture minimal bound closures BEFORE pre-loading, audit hook, and global scrubbing
    stdin_readline = sys.stdin.buffer.readline
    stdout_write = sys.stdout.buffer.write
    stdout_flush = sys.stdout.buffer.flush
    py_compile = _py_builtins.compile
    py_exec = _py_builtins.exec
    py_import = _py_builtins.__import__
    py_getattr = _py_builtins.getattr
    py_hasattr = _py_builtins.hasattr
    py_setattr = _py_builtins.setattr
    py_delattr = _py_builtins.delattr
    py_type = _py_builtins.type
    py_isinstance = _py_builtins.isinstance
    py_issubclass = _py_builtins.issubclass
    py_build_class = _py_builtins.__build_class__
    mod_type = types.ModuleType
    tb_type = _TB_TYPE
    frame_type = _FRAME_TYPE
    add_audit_hook = sys.addaudithook
    safe_builtins_template: dict[str, Any] = {nm: py_getattr(_py_builtins, nm) for nm in _SAFE_BUILTIN_NAMES}

    _sys_ref = sys

    def _swap_streams(new_out: Any, new_err: Any) -> tuple[Any, Any]:
        old_o, old_e = _sys_ref.stdout, _sys_ref.stderr
        _sys_ref.stdout = new_out
        _sys_ref.stderr = new_err
        return old_o, old_e

    # 2. Pre-import ALL SAFE_IMPORTS + private AST/C-JSON framing BEFORE arming audit hook
    preloaded_mods: dict[str, Any] = {}
    for _mod_name in sorted(SAFE_IMPORTS):
        preloaded_mods[_mod_name] = py_import(_mod_name, {}, {}, (), 0)
    try:
        preloaded_mods["datetime"].datetime.strptime("2026-01-01", "%Y-%m-%d")
    except Exception:
        pass

    # 2a. Private sealed JSON-RPC framing backed by C-level _json encoder & sealed _PrivJsonDec scanner
    _raw_json_mod = preloaded_mods["json"]

    class _PrivJsonEnc(_raw_json_mod.JSONEncoder, metaclass=_SealedMeta):  # type: ignore[misc]
        pass

    class _PrivJsonDec(_raw_json_mod.JSONDecoder, metaclass=_SealedMeta):  # type: ignore[misc]
        pass

    _priv_enc_inst = _PrivJsonEnc(ensure_ascii=False, separators=(",", ":"))
    _priv_dec_inst = _PrivJsonDec()
    _c_json_mod = py_import("_json", {}, {}, (), 0)
    _c_make_encoder = _c_json_mod.make_encoder
    _c_encode_basestring = _c_json_mod.encode_basestring
    _c_scan_once = _priv_dec_inst.scan_once
    _str_join = "".join
    _str_strip = str.strip

    def _priv_json_default(o: Any) -> Any:
        raise TypeError(f"Object of type {py_type(o).__name__} is not JSON serializable")

    def _priv_json_encode(obj: Any) -> str:
        chunks = _c_make_encoder(
            {},
            _priv_json_default,
            _c_encode_basestring,
            None,
            ":",
            ",",
            False,
            False,
            True,
        )(obj, 0)
        return _str_join(chunks)

    def _priv_json_decode(s: str) -> Any:
        s_clean = _str_strip(s)
        obj, end = _c_scan_once(s_clean, 0)
        if end != len(s_clean):
            raise ValueError(f"Extra JSON data at char {end}")
        return obj

    del _raw_json_mod, _priv_enc_inst, _priv_dec_inst, _c_json_mod

    # 2b. Closure-private AST guard transformer (wraps every Store/Del Attribute.value with __ace_chk__)
    _priv_ast = py_import("ast", {}, {}, (), 0)
    _ast_parse = _priv_ast.parse
    _ast_walk = _priv_ast.walk
    _ast_NodeTransformer = _priv_ast.NodeTransformer
    _ast_Attribute = _priv_ast.Attribute
    _ast_Store = _priv_ast.Store
    _ast_Del = _priv_ast.Del
    _ast_Call = _priv_ast.Call
    _ast_Name = _priv_ast.Name
    _ast_Load = _priv_ast.Load
    _ast_copy_location = _priv_ast.copy_location
    _ast_fix_missing_locations = _priv_ast.fix_missing_locations
    _ast_FunctionDef = _priv_ast.FunctionDef
    _ast_AsyncFunctionDef = _priv_ast.AsyncFunctionDef
    _ast_ClassDef = _priv_ast.ClassDef
    _ast_arg = _priv_ast.arg
    _ast_alias = _priv_ast.alias
    _ast_ExceptHandler = _priv_ast.ExceptHandler
    _ast_Global = _priv_ast.Global
    _ast_Nonlocal = _priv_ast.Nonlocal
    _ast_MatchAs = py_getattr(_priv_ast, "MatchAs", ())
    _ast_MatchStar = py_getattr(_priv_ast, "MatchStar", ())
    _ast_MatchMapping = py_getattr(_priv_ast, "MatchMapping", ())
    del _priv_ast

    class _GuardAttrMutation(_ast_NodeTransformer):  # type: ignore[misc]
        def visit_Attribute(self, node: Any) -> Any:
            self.generic_visit(node)
            if py_isinstance(node.ctx, (_ast_Store, _ast_Del)):
                wrapped = _ast_Call(
                    func=_ast_Name(id="__ace_chk__", ctx=_ast_Load()),
                    args=[node.value],
                    keywords=[],
                )
                _ast_copy_location(wrapped, node.value)
                node.value = wrapped
            return node

    _guard_transformer = _GuardAttrMutation()

    def _has_reserved_guard_ident(tree: Any) -> bool:
        for nd in _ast_walk(tree):
            if py_isinstance(nd, _ast_Name) and nd.id == "__ace_chk__":
                return True
            if py_isinstance(nd, (_ast_FunctionDef, _ast_AsyncFunctionDef, _ast_ClassDef)) and nd.name == "__ace_chk__":
                return True
            if py_isinstance(nd, _ast_arg) and nd.arg == "__ace_chk__":
                return True
            if py_isinstance(nd, _ast_alias) and (nd.name == "__ace_chk__" or nd.asname == "__ace_chk__"):
                return True
            if py_isinstance(nd, _ast_ExceptHandler) and nd.name == "__ace_chk__":
                return True
            if py_isinstance(nd, (_ast_Global, _ast_Nonlocal)) and "__ace_chk__" in nd.names:
                return True
            if _ast_MatchAs and py_isinstance(nd, _ast_MatchAs) and nd.name == "__ace_chk__":
                return True
            if _ast_MatchStar and py_isinstance(nd, _ast_MatchStar) and nd.name == "__ace_chk__":
                return True
            if _ast_MatchMapping and py_isinstance(nd, _ast_MatchMapping) and nd.rest == "__ace_chk__":
                return True
            if getattr(nd, "name", None) == "__ace_chk__" and type(nd).__name__ in ("TypeVar", "ParamSpec", "TypeVarTuple"):
                return True
        return False

    # 3. Install PERMANENTLY armed PEP 578 audit hook (ZERO disarm windows around GC/__del__/exc formatting!)
    _armed = [False]
    _allow_host_compile = [False]
    _allowed_compile_ast: list[Any] = [None]
    _allowed_exec_code: list[Any] = [None]
    _reading_exc_tb = [False]
    _sandbox_violated = [False]
    _sandbox_violation_msg = [""]

    def _mark_violation(msg: str) -> None:
        _sandbox_violated[0] = True
        if not _sandbox_violation_msg[0]:
            _sandbox_violation_msg[0] = msg

    _set_sealed_violation_handler(_mark_violation)

    _sealed_collections = _build_sealed_collections_overrides(preloaded_mods["collections"])
    _raw_total_ordering = preloaded_mods["functools"].total_ordering

    def _safe_total_ordering(cls: Any) -> Any:
        if py_isinstance(cls, py_type):
            try:
                mod_name = _TYPE_GETATTR(cls, "__module__")
            except Exception:
                mod_name = ""
            if mod_name != "__ace_vm__":
                msg = "ACE-VM Sandbox: mutating non-guest class via functools.total_ordering is forbidden."
                _mark_violation(msg)
                raise SecurityError(msg)
        return _raw_total_ordering(cls)

    # Freeze mutable stdlib class containers in-place before guest code executes (zero warm-worker poisoning!)
    _mp_type = types.MappingProxyType
    try:
        _tw_cls = preloaded_mods["textwrap"].TextWrapper
        if py_isinstance(getattr(_tw_cls, "unicode_whitespace_trans", None), dict):
            _tw_cls.unicode_whitespace_trans = _mp_type(dict(_tw_cls.unicode_whitespace_trans))
    except Exception:
        pass
    for _mod_k, _cls_k in (("difflib", "Match"), ("statistics", "LinearRegression")):
        try:
            _nt_cls = getattr(preloaded_mods[_mod_k], _cls_k, None)
            if _nt_cls is not None and py_isinstance(getattr(_nt_cls, "_field_defaults", None), dict):
                _nt_cls._field_defaults = _mp_type(dict(_nt_cls._field_defaults))
        except Exception:
            pass

    mod_overrides: dict[str, dict[str, Any]] = {
        "collections": _sealed_collections,
        "statistics": {"Counter": _sealed_collections["Counter"]} if "Counter" in _sealed_collections else {},
        "functools": {"total_ordering": _safe_total_ordering},
        "hashlib": {
            "algorithms_available": frozenset(preloaded_mods["hashlib"].algorithms_available),
            "algorithms_guaranteed": frozenset(preloaded_mods["hashlib"].algorithms_guaranteed),
        },
    }

    _audit_deny_exact = frozenset({
        "open",
        "io.open",
        "sys.addaudithook",
        "sys.settrace",
        "sys.setprofile",
        "sys.modules",
        "sys._getframe",
        "sys._current_frames",
        "sys._current_exceptions",
        "sys._getframemodulename",
        "compile",
        "exec",
        "code.__new__",
    })
    _audit_deny_prefixes = (
        "os.",
        "subprocess.",
        "socket.",
        "ctypes.",
        "winreg.",
        "shutil.",
        "msvcrt.",
        "tempfile.",
        "pathlib.",
        "sqlite3.",
        "webbrowser.",
        "urllib.",
        "http.",
        "ftplib.",
        "smtplib.",
        "ssl.",
        "signal.",
        "gc.",
        "marshal.",
        "pickle.",
        "cpython.",
        "_winapi.",
        "_io.",
        "_thread.",
        "_imp.",
        "mmap.",
        "glob.",
        "fcntl.",
        "pty.",
        "resource.",
        "importlib.",
    )
    _audit_attr_events = frozenset({"object.__getattr__", "object.__setattr__", "object.__delattr__"})

    def _worker_audit_hook(event: str, args: tuple[Any, ...]) -> None:
        if not _armed[0]:
            return
        if event == "compile":
            if _allow_host_compile[0] and len(args) >= 2 and args[1] == "<ace_vm>":
                _allow_host_compile[0] = False
                return
            if _allowed_compile_ast[0] is not None and args and args[0] is _allowed_compile_ast[0]:
                _allowed_compile_ast[0] = None
                return
            msg = "SANDBOX_AUDIT_DENY: event 'compile' is forbidden in ACE-VM sandbox."
            _mark_violation(msg)
            raise PermissionError(msg)
        if event == "exec":
            if _allowed_exec_code[0] is not None and args and args[0] is _allowed_exec_code[0]:
                _allowed_exec_code[0] = None
                return
            msg = "SANDBOX_AUDIT_DENY: event 'exec' is forbidden in ACE-VM sandbox."
            _mark_violation(msg)
            raise PermissionError(msg)
        if event == "import":
            mod_arg = str(args[0]) if args else ""
            top_mod = mod_arg.split(".", 1)[0]
            if top_mod not in SAFE_IMPORTS or top_mod in FORBIDDEN_IMPORTS:
                msg = f"SANDBOX_AUDIT_DENY: event 'import' for '{mod_arg}' is forbidden in ACE-VM sandbox."
                _mark_violation(msg)
                raise PermissionError(msg)
            return
        if event in _audit_deny_exact or event.startswith(_audit_deny_prefixes):
            msg = f"SANDBOX_AUDIT_DENY: event '{event}' is forbidden in ACE-VM sandbox."
            _mark_violation(msg)
            raise PermissionError(msg)
        if event in _audit_attr_events and len(args) >= 2:
            if event in ("object.__setattr__", "object.__delattr__"):
                target = args[0]
                if py_isinstance(target, py_type):
                    try:
                        t_mod = _TYPE_GETATTR(target, "__module__")
                    except Exception:
                        t_mod = ""
                    if t_mod != "__ace_vm__":
                        msg = "ACE-VM Sandbox: mutating non-guest class is forbidden."
                        _mark_violation(msg)
                        raise SecurityError(msg)
            attr_name = args[1]
            if (
                _reading_exc_tb[0]
                and event == "object.__getattr__"
                and attr_name in ("tb_frame", "f_code")
                and (py_isinstance(args[0], tb_type) or py_isinstance(args[0], frame_type))
            ):
                return
            if py_isinstance(attr_name, str) and attr_name in FORBIDDEN_DUNDERS:
                msg = f"SANDBOX_AUDIT_DENY: event '{event}' on forbidden attribute '{attr_name}' is forbidden in ACE-VM sandbox."
                _mark_violation(msg)
                raise PermissionError(msg)

    add_audit_hook(_worker_audit_hook)
    _armed[0] = True  # PERMANENTLY ARMED — NEVER DISARMED FOR WORKER LIFETIME!

    # 4. Scrub unrestricted builtins/sys/os/io/types/traceback/json/factory hooks from module globals()
    _mod_g = globals()
    for _k in (
        "_py_builtins",
        "sys",
        "os",
        "io",
        "json",
        "types",
        "traceback",
        "Any",
        "_set_sealed_violation_handler",
        "_build_sealed_collections_overrides",
        "_make_sealed_meta",
        "_make_safe_module_cls",
        "_make_guest_proxy_classes",
    ):
        _mod_g.pop(_k, None)
    _mod_g["__builtins__"] = dict(safe_builtins_template)
    del _mod_g, add_audit_hook, py_import

    def _send(obj: dict[str, Any]) -> None:
        raw = (_priv_json_encode(obj) + "\n").encode("utf-8")
        stdout_write(raw)
        stdout_flush()

    _send({"ready": True})

    rpc = _WorkerRpcBridge(stdin_readline, stdout_write, stdout_flush, _priv_json_decode, _priv_json_encode)
    while True:
        raw_line = stdin_readline()
        if not raw_line:
            break
        try:
            req = _priv_json_decode(raw_line.decode("utf-8"))
        except Exception:
            break
        op = req.get("op")
        if op == "shutdown":
            break
        if op != "exec":
            _send({"done": True, "id": req.get("id"), "ok": False, "stdout": "", "error": f"Unknown worker op: {op}"})
            continue

        req_id = req.get("id")
        code = str(req.get("code") or "")
        writer = _BoundedWriter()
        old_stdout, old_stderr = _swap_streams(writer, writer)

        _sandbox_violated[0] = False
        _sandbox_violation_msg[0] = ""

        worker_builtins = _build_worker_builtins(
            writer,
            preloaded_mods=preloaded_mods,
            mod_overrides=mod_overrides,
            safe_builtins_template=safe_builtins_template,
            real_getattr=py_getattr,
            real_hasattr=py_hasattr,
            real_setattr=py_setattr,
            real_delattr=py_delattr,
            real_type=py_type,
            real_isinstance=py_isinstance,
            real_issubclass=py_issubclass,
            real_build_class=py_build_class,
            mod_type=mod_type,
            on_violation=_mark_violation,
        )
        _guest_safe_imp = worker_builtins["__import__"]
        _safe_collections = _guest_safe_imp("collections")
        guest_globals: dict[str, Any] = {
            "__builtins__": worker_builtins,
            "__name__": "__ace_vm__",
            "G": _GuestG(rpc, _mark_violation),
            "S": _GuestS(rpc, _mark_violation),
            "P": _GuestP(rpc, _mark_violation),
            "C": _GuestC(rpc, _mark_violation),
            "H": _GuestH(rpc, _mark_violation),
            "Sym": Sym,
            "SymSet": SymSet,
            # Pre-injected sealed safe stdlib helpers (eliminates Task B NameError friction)
            "collections": _safe_collections,
            "re": _guest_safe_imp("re"),
            "json": _guest_safe_imp("json"),
            "math": _guest_safe_imp("math"),
            "itertools": _guest_safe_imp("itertools"),
            "functools": _guest_safe_imp("functools"),
            "Counter": py_getattr(_safe_collections, "Counter"),
            "defaultdict": py_getattr(_safe_collections, "defaultdict"),
            "OrderedDict": py_getattr(_safe_collections, "OrderedDict"),
            "deque": py_getattr(_safe_collections, "deque"),
        }

        ok = True
        err_text = ""
        err_type = ""
        err_raw_msg = ""
        try:
            _allow_host_compile[0] = True
            try:
                tree = _ast_parse(code, "<ace_vm>", "exec")
            finally:
                _allow_host_compile[0] = False
            if _has_reserved_guard_ident(tree):
                msg_res = "ACE-VM Sandbox: reserved guard identifier '__ace_chk__' is forbidden."
                _mark_violation(msg_res)
                raise SecurityError(msg_res)
            tree = _guard_transformer.visit(tree)
            _ast_fix_missing_locations(tree)
            _allowed_compile_ast[0] = tree
            try:
                compiled = py_compile(tree, "<ace_vm>", "exec")
            finally:
                _allowed_compile_ast[0] = None
            _allowed_exec_code[0] = compiled
            try:
                py_exec(compiled, guest_globals, guest_globals)
            finally:
                _allowed_exec_code[0] = None
        except BaseException as exc:
            _allow_host_compile[0] = False
            _allowed_compile_ast[0] = None
            _allowed_exec_code[0] = None
            ok = False
            err_text, err_type, err_raw_msg = _format_worker_exception_info(
                exc,
                code,
                reading_tb_flag=_reading_exc_tb,
            )
        finally:
            _swap_streams(old_stdout, old_stderr)
            guest_globals.clear()

        sec_violated = bool(_sandbox_violated[0])
        if sec_violated and ok:
            ok = False
            err_type = "SecurityError"
            err_raw_msg = _sandbox_violation_msg[0] or "SANDBOX_AUDIT_DENY: security violation suppressed by guest."
            err_text = f"RUNTIME_ERROR (SecurityError): {err_raw_msg}"

        _send({
            "done": True,
            "id": req_id,
            "ok": ok,
            "security_violation": sec_violated,
            "stdout": writer.getvalue(),
            "error": err_text,
            "error_type": err_type,
            "error_msg": err_raw_msg,
        })
        if sec_violated:
            # Self-terminate immediately so a security-violating worker is NEVER reused
            break
    return 0


# Fast early exit for sandboxed worker process BEFORE importing any host/OS/DB libraries!
if __name__ == "__main__" and "--worker" in sys.argv:
    raise SystemExit(_run_worker_main())


# ============================================================================
# HOST-ONLY IMPORTS (Never executed inside `--worker` subprocess!)
# ============================================================================

import argparse  # noqa: E402
import ast  # noqa: E402
import atexit  # noqa: E402
import collections  # noqa: E402
import concurrent.futures  # noqa: E402
import ctypes  # noqa: E402
import difflib  # noqa: E402
import fnmatch  # noqa: E402
import hashlib  # noqa: E402
import inspect  # noqa: E402
import os  # noqa: E402
import queue  # noqa: E402
import re  # noqa: E402
import shlex  # noqa: E402
import sqlite3  # noqa: E402
import stat  # noqa: E402
import string  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import uuid  # noqa: E402
from pathlib import Path  # noqa: E402
from urllib.parse import unquote  # noqa: E402

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ace_branch  # noqa: E402
import ace_common  # noqa: E402
import ace_contracts  # noqa: E402
import ace_fts  # noqa: E402
import ace_graph  # noqa: E402
import ace_outliner  # noqa: E402

def _resolve_worker_pool_max() -> int:
    raw = str(os.environ.get("ACE_VM_POOL_MAX", "4") or "4").strip()
    try:
        val = int(raw)
    except ValueError:
        val = 4
    return min(4, max(2, val))


CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
WORKER_MEMORY_LIMIT_BYTES = 256 * 1024 * 1024  # 256 MiB JobObject hard ceiling per worker
WORKER_RECYCLE_RSS_BYTES = 192 * 1024 * 1024   # 192 MiB soft working-set recycle ceiling
WORKER_MAX_EXECS = 500
WORKER_IDLE_TTL_SEC = 180.0
WORKER_POOL_MAX_ACTIVE = _resolve_worker_pool_max()
WORKER_POOL_MAX_IDLE = WORKER_POOL_MAX_ACTIVE
HANDLE_MAX_SPILL_ROWS = 200
HANDLE_MAX_SPILL_BYTES = 50 * 1024 * 1024
HEAP_MAX_VALUE_BYTES = 4 * 1024 * 1024
ARTIFACT_MAX_BYTES = 2 * 1024 * 1024

_FTS_SINGLETON: ace_fts.AceFtsEngine | None = None
_FTS_CACHE_KEY: tuple[str, str] | None = None
_FTS_LOCK = threading.Lock()


def _get_fts_engine() -> ace_fts.AceFtsEngine:
    global _FTS_SINGLETON, _FTS_CACHE_KEY
    cache_dir = ace_common.resolve_ace_cache_dir()
    state_db = cache_dir / "ace_state.db"
    key = (str(cache_dir), str(state_db))
    if _FTS_SINGLETON is None or _FTS_CACHE_KEY != key:
        with _FTS_LOCK:
            if _FTS_SINGLETON is None or _FTS_CACHE_KEY != key:
                _FTS_SINGLETON = ace_fts.AceFtsEngine(key[0], key[1])
                _FTS_CACHE_KEY = key
    return _FTS_SINGLETON


# ============================================================================
# UTF-8 BYTE-EXACT HELPERS & HASHLINE UTILITIES
# ============================================================================

def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _utf8_truncate_head(text: str, max_bytes: int) -> str:
    """Truncate string cleanly on UTF-8 codepoint boundary so len(out.encode('utf-8')) <= max_bytes."""
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    cut = raw[:max_bytes]
    # Back off any incomplete UTF-8 multi-byte trailing sequence
    return cut.decode("utf-8", errors="ignore")


def compute_line_hash(line_text: str) -> str:
    """Deterministic 2-hex-char content hash for a single line (ignoring trailing CR/LF)."""
    clean = line_text.rstrip("\r\n")
    return hashlib.sha1(clean.encode("utf-8", errors="replace")).hexdigest()[:2]


def format_hashline(line_no: int, line_text: str) -> str:
    return f"{line_no}:{compute_line_hash(line_text)}| {line_text}"


def _decode_bytes_safe(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("cp1251")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace")


def _clean_path_arg(raw_path: str) -> str:
    p = str(raw_path or "").strip()
    if p.startswith("file:///"):
        p = unquote(p[8:]).replace("/", os.sep)
    return os.path.abspath(p) if p else ""


def _parse_line_hash_spec(spec: Any) -> tuple[int, str] | None:
    """Parse '10:a3' or ('10', 'a3') into (line_int, hash_hex2)."""
    if isinstance(spec, str):
        s = spec.strip()
        if ":" in s:
            left, right = s.split(":", 1)
            left = left.strip().lstrip("L")
            right = right.strip().lower()
            if left.isdigit() and len(right) == 2 and all(c in "0123456789abcdef" for c in right):
                return int(left), right
    return None


# ============================================================================
# AST PRE-FLIGHT VALIDATOR (0 ms, Fail-Informative)
# ============================================================================

_STRING_FORMATTER = string.Formatter()


def _check_format_literal(fmt_str: str, depth: int = 0) -> tuple[bool, str]:
    """Validate static str.format()/format_map() literal has zero attribute ('.') or index ('[') traversal."""
    if depth > 4:
        return False, "excessively nested format specification"
    try:
        parsed = list(_STRING_FORMATTER.parse(fmt_str))
    except ValueError as exc:
        return False, f"invalid format string: {exc}"
    for _lit, field_name, format_spec, _conv in parsed:
        if field_name is not None:
            if "." in field_name or "[" in field_name or "]" in field_name:
                return False, f"format field '{{{field_name}}}' uses forbidden attribute/index traversal"
            if field_name.startswith("_"):
                return False, f"format field '{{{field_name}}}' uses forbidden private/dunder identifier"
        if format_spec and ("{" in format_spec or "}" in format_spec):
            ok_nested, why_nested = _check_format_literal(format_spec, depth + 1)
            if not ok_nested:
                return False, why_nested
    return True, ""


def validate_guest_ast(code: str) -> tuple[bool, str]:
    """Validate guest script AST before dispatching to sandboxed worker."""
    if not isinstance(code, str) or not code.strip():
        return False, "AST_ERROR: empty guest script."
    if len(code.encode("utf-8")) > 256 * 1024:
        return False, "AST_ERROR: guest script exceeds 256 KiB limit."

    try:
        tree = ast.parse(code, filename="<ace_vm>")
    except SyntaxError as exc:
        src_lines = code.splitlines()
        ln = exc.lineno or 1
        col = exc.offset or 1
        snippet = src_lines[ln - 1] if 1 <= ln <= len(src_lines) else ""
        caret = (" " * max(0, col - 1)) + "^"
        return False, (
            f"SYNTAX_ERROR at line {ln}, col {col}: {exc.msg}\n"
            f"  {ln}: {snippet}\n"
            f"  {' ' * len(str(ln))}  {caret}"
        )

    src_lines = code.splitlines()

    def _err(node: ast.AST, reason: str, hint: str = "") -> tuple[bool, str]:
        ln = getattr(node, "lineno", 1)
        snippet = src_lines[ln - 1] if 1 <= ln <= len(src_lines) else ""
        msg = f"SANDBOX_AST_BLOCKED (SecurityError) at line {ln}: {reason}\n  {ln}: {snippet}"
        if hint:
            msg += f"\n  HINT: {hint}"
        msg += f"\n{SELF_HEALING_API_CARD}"
        return False, msg

    call_func_attr_ids = {
        id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                raw_name = alias.name or ""
                parts = raw_name.split(".")
                top = parts[0]
                if top not in SAFE_IMPORTS or top in FORBIDDEN_IMPORTS:
                    return _err(
                        node,
                        f"forbidden import '{alias.name}'",
                        f"Use G/S/P/C/H APIs for workspace access. Allowed pure stdlib imports: {', '.join(sorted(SAFE_IMPORTS))}",
                    )
                if len(parts) > 1 and top in _SAFE_MODULE_EXPORTS:
                    return _err(node, f"forbidden submodule import '{alias.name}'")
                if alias.asname == "__ace_chk__":
                    return _err(node, "forbidden reserved identifier '__ace_chk__'")
        elif isinstance(node, ast.ImportFrom):
            if (node.level or 0) > 0:
                return _err(node, "relative imports are forbidden")
            mod = node.module or ""
            parts = mod.split(".")
            top = parts[0]
            if top not in SAFE_IMPORTS or top in FORBIDDEN_IMPORTS:
                return _err(
                    node,
                    f"forbidden import from '{mod}'",
                    f"Allowed pure stdlib imports: {', '.join(sorted(SAFE_IMPORTS))}",
                )
            if len(parts) > 1 and top in _SAFE_MODULE_EXPORTS:
                return _err(node, f"forbidden submodule import from '{mod}'")
            mod_allow = _SAFE_MODULE_EXPORTS.get(top)
            for alias in node.names:
                if alias.name == "*":
                    return _err(node, f"wildcard import 'from {mod} import *' is forbidden")
                if alias.asname == "__ace_chk__" or alias.name == "__ace_chk__":
                    return _err(node, "forbidden reserved identifier '__ace_chk__'")
                if alias.name.startswith("_") or alias.name in FORBIDDEN_IMPORTS or alias.name in FORBIDDEN_DUNDERS:
                    return _err(node, f"forbidden symbol import '{alias.name}' from '{mod}'")
                if mod_allow is not None and alias.name not in mod_allow:
                    return _err(
                        node,
                        f"forbidden symbol import '{alias.name}' from '{top}'",
                        f"Allowed from {top}: {', '.join(sorted(mod_allow))}",
                    )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in FORBIDDEN_DEF_NAMES:
                return _err(
                    node,
                    f"defining forbidden dunder hook '{node.name}' is blocked",
                    "Lifecycle/descriptor/reflection hooks are disabled in ACE-VM sandbox.",
                )
        elif isinstance(node, ast.ClassDef):
            if node.name in FORBIDDEN_BUILTINS or node.name in FORBIDDEN_DEF_NAMES:
                return _err(node, f"forbidden class name '{node.name}'")
        elif isinstance(node, ast.arg):
            if node.arg == "__ace_chk__":
                return _err(node, "forbidden reserved identifier '__ace_chk__'")
        elif isinstance(node, ast.ExceptHandler):
            if node.name == "__ace_chk__":
                return _err(node, "forbidden reserved identifier '__ace_chk__'")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            if "__ace_chk__" in node.names:
                return _err(node, "forbidden reserved identifier '__ace_chk__'")
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and getattr(node, "name", None) == "__ace_chk__":
            return _err(node, "forbidden reserved identifier '__ace_chk__'")
        elif isinstance(node, ast.MatchMapping) and getattr(node, "rest", None) == "__ace_chk__":
            return _err(node, "forbidden reserved identifier '__ace_chk__'")
        elif type(node).__name__ in ("TypeVar", "ParamSpec", "TypeVarTuple") and getattr(node, "name", None) == "__ace_chk__":
            return _err(node, "forbidden reserved identifier '__ace_chk__'")
        elif isinstance(node, ast.Name):
            if node.id in FORBIDDEN_BUILTINS or node.id in FORBIDDEN_DEF_NAMES:
                hint = "Use S.read() / S.json_load() instead of open()." if node.id == "open" else "Dangerous builtin/hook disabled in ACE-VM sandbox."
                return _err(node, f"forbidden builtin/identifier '{node.id}'", hint)
        elif isinstance(node, ast.Attribute):
            attr = node.attr
            if attr in FORBIDDEN_DUNDERS or attr in ("_value2member_map_", "_member_map_", "_member_names_", "_field_defaults") or (attr.startswith("__") and attr.endswith("__") and attr != "__init__"):
                return _err(
                    node,
                    f"forbidden dunder/frame attribute escape '.{attr}'",
                    "Use standard Python builtins (len, isinstance, dict methods) and Sym/SymSet helpers.",
                )
            if attr in ("format", "format_map"):
                if id(node) not in call_func_attr_ids:
                    return _err(
                        node,
                        f"indirect reference to '.{attr}' is forbidden",
                        "Use f-strings or direct literal '...'.format(...) with simple placeholders only.",
                    )
                if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
                    return _err(
                        node,
                        f"dynamic '.{attr}()' on non-literal format string is forbidden",
                        "Use f-strings or a string literal receiver with simple placeholders (no '.' or '[' traversal).",
                    )
                ok_fmt, why_fmt = _check_format_literal(node.value.value)
                if not ok_fmt:
                    return _err(
                        node,
                        f"unsafe '.{attr}()' literal: {why_fmt}",
                        "Attribute/index traversal inside format strings is blocked; use f-strings instead.",
                    )
        elif isinstance(node, ast.Call):
            # Catch static getattr(x, "__class__") and getattr(x, "format") attempts early
            if isinstance(node.func, ast.Name) and node.func.id in ("getattr", "setattr", "delattr", "hasattr"):
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    a_val = node.args[1].value
                    if (
                        a_val in FORBIDDEN_DUNDERS
                        or (a_val.startswith("__") and a_val.endswith("__"))
                        or a_val in ("format", "format_map")
                    ):
                        return _err(node, f"forbidden dynamic attribute access '{a_val}' via {node.func.id}()")
    return True, ""


# ============================================================================
# OS-LEVEL WIN32 JOB OBJECT SANDBOX (ctypes.windll.kernel32)
# ============================================================================

if sys.platform == "win32":
    import ctypes.wintypes as _wt

    _JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    _JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
    _JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS = 9
    _PROCESS_SET_QUOTA = 0x0100
    _PROCESS_TERMINATE = 0x0001
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", _wt.DWORD),
            ("PageFaultCount", _wt.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", _wt.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", _wt.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", _wt.DWORD),
            ("SchedulingClass", _wt.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _K32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _K32.CreateJobObjectW.argtypes = [ctypes.c_void_p, _wt.LPCWSTR]
    _K32.CreateJobObjectW.restype = _wt.HANDLE
    _K32.SetInformationJobObject.argtypes = [_wt.HANDLE, ctypes.c_int, ctypes.c_void_p, _wt.DWORD]
    _K32.SetInformationJobObject.restype = _wt.BOOL
    _K32.OpenProcess.argtypes = [_wt.DWORD, _wt.BOOL, _wt.DWORD]
    _K32.OpenProcess.restype = _wt.HANDLE
    _K32.AssignProcessToJobObject.argtypes = [_wt.HANDLE, _wt.HANDLE]
    _K32.AssignProcessToJobObject.restype = _wt.BOOL
    _K32.TerminateJobObject.argtypes = [_wt.HANDLE, _wt.UINT]
    _K32.TerminateJobObject.restype = _wt.BOOL
    _K32.CloseHandle.argtypes = [_wt.HANDLE]
    _K32.CloseHandle.restype = _wt.BOOL
    _GET_PROC_MEM_INFO: Any = getattr(_K32, "K32GetProcessMemoryInfo", None)
    if _GET_PROC_MEM_INFO is None:
        try:
            _psapi = ctypes.WinDLL("psapi", use_last_error=True)
            _GET_PROC_MEM_INFO = getattr(_psapi, "GetProcessMemoryInfo", None)
        except Exception:
            _GET_PROC_MEM_INFO = None
    if _GET_PROC_MEM_INFO is not None:
        _GET_PROC_MEM_INFO.argtypes = [_wt.HANDLE, ctypes.POINTER(_PROCESS_MEMORY_COUNTERS), _wt.DWORD]
        _GET_PROC_MEM_INFO.restype = _wt.BOOL
else:
    _K32 = None
    _GET_PROC_MEM_INFO = None


def _get_process_working_set_bytes(pid: int) -> int:
    """Query Win32 WorkingSetSize for `pid` with guaranteed CloseHandle() (0 handle leaks)."""
    if _K32 is None or _GET_PROC_MEM_INFO is None or pid <= 0:
        return 0
    hproc = _K32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not hproc:
        return 0
    try:
        pmc = _PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        if _GET_PROC_MEM_INFO(hproc, ctypes.byref(pmc), pmc.cb):
            return int(pmc.WorkingSetSize)
    except Exception:
        return 0
    finally:
        try:
            _K32.CloseHandle(hproc)
        except Exception:
            pass
    return 0


class _Win32JobSandbox:
    """Kernel-enforced Win32 Job Object isolating a single ACE-VM worker process."""

    def __init__(self, memory_limit_bytes: int = WORKER_MEMORY_LIMIT_BYTES, active_proc_limit: int = 1) -> None:
        self._handle: Any = None
        self._closed = False
        if _K32 is None:
            return
        hjob = _K32.CreateJobObjectW(None, None)
        if not hjob:
            raise OSError(f"CreateJobObjectW failed (err={ctypes.get_last_error()})")
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = (
            _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | _JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | _JOB_OBJECT_LIMIT_JOB_MEMORY
        )
        info.BasicLimitInformation.ActiveProcessLimit = int(active_proc_limit)
        info.ProcessMemoryLimit = int(memory_limit_bytes)
        info.JobMemoryLimit = int(memory_limit_bytes)
        ok = _K32.SetInformationJobObject(
            hjob,
            _JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            err = ctypes.get_last_error()
            _K32.CloseHandle(hjob)
            raise OSError(f"SetInformationJobObject failed (err={err})")
        self._handle = hjob

    def assign_pid(self, pid: int) -> None:
        if _K32 is None or not self._handle:
            return
        hproc = _K32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, int(pid))
        if not hproc:
            raise OSError(f"OpenProcess(pid={pid}) failed (err={ctypes.get_last_error()})")
        try:
            ok = _K32.AssignProcessToJobObject(self._handle, hproc)
            if not ok:
                raise OSError(f"AssignProcessToJobObject(pid={pid}) failed (err={ctypes.get_last_error()})")
        finally:
            _K32.CloseHandle(hproc)

    def terminate_and_close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if _K32 is not None and self._handle:
            try:
                _K32.TerminateJobObject(self._handle, 1)
            except Exception:
                pass
            try:
                _K32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


def _build_stripped_worker_env(worker_tmp_dir: str) -> dict[str, str]:
    """Minimal secret-free environment (ZERO OAuth/API keys/tokens/proxy vars/USERPROFILE)."""
    sysroot = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
    windir = os.environ.get("WINDIR") or sysroot
    py_dir = os.path.dirname(os.path.abspath(sys.executable))
    min_path = f"{py_dir};{os.path.join(sysroot, 'System32')};{sysroot}"
    return {
        "SYSTEMROOT": sysroot,
        "WINDIR": windir,
        "COMSPEC": os.path.join(sysroot, "System32", "cmd.exe"),
        "PATH": min_path,
        "TEMP": worker_tmp_dir,
        "TMP": worker_tmp_dir,
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


# ============================================================================
# WARM PERSISTENT WORKER POOL
# ============================================================================

class _VmWorker:
    """Single warm persistent CPython worker isolated inside a Win32 Job Object."""

    def __init__(self) -> None:
        self.created_at = time.time()
        self.last_used_at = self.created_at
        self.exec_count = 0
        self.dead = False
        self._rx_queue: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._stderr_tail: list[str] = []

        tmp_root = Path(tempfile.gettempdir()) / "ace_vm_worker_tmp"
        tmp_root.mkdir(parents=True, exist_ok=True)
        env = _build_stripped_worker_env(str(tmp_root))
        self._job = _Win32JobSandbox(memory_limit_bytes=WORKER_MEMORY_LIMIT_BYTES, active_proc_limit=1)

        try:
            self.proc = subprocess.Popen(
                [sys.executable, "-I", "-B", "-X", "utf8", os.path.abspath(__file__), "--worker"],
                cwd=str(tmp_root),
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=CREATE_NO_WINDOW,
            )
            self._job.assign_pid(self.proc.pid)
        except Exception:
            self.terminate()
            raise

        self._reader_thread = threading.Thread(target=self._stdout_loop, name=f"ace_vm_rx_{self.proc.pid}", daemon=True)
        self._stderr_thread = threading.Thread(target=self._stderr_loop, name=f"ace_vm_err_{self.proc.pid}", daemon=True)
        self._reader_thread.start()
        self._stderr_thread.start()

        # Wait for worker ready handshake
        try:
            hello = self._rx_queue.get(timeout=5.0)
            if not isinstance(hello, dict) or not hello.get("ready"):
                self.terminate()
                raise RuntimeError(f"ACE-VM worker failed handshake: {hello!r}; stderr={self.stderr_summary()}")
        except queue.Empty:
            self.terminate()
            raise RuntimeError(f"ACE-VM worker timed out during startup; stderr={self.stderr_summary()}")

    def _stdout_loop(self) -> None:
        pipe = self.proc.stdout
        if pipe is None:
            self._rx_queue.put(None)
            return
        try:
            while True:
                line = pipe.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line.decode("utf-8"))
                    if isinstance(msg, dict):
                        self._rx_queue.put(msg)
                except Exception:
                    continue
        except Exception:
            pass
        finally:
            self._rx_queue.put(None)

    def _stderr_loop(self) -> None:
        pipe = self.proc.stderr
        if pipe is None:
            return
        try:
            while True:
                line = pipe.readline()
                if not line:
                    break
                txt = _decode_bytes_safe(line).rstrip("\r\n")
                if txt:
                    self._stderr_tail.append(txt[:240])
                    if len(self._stderr_tail) > 20:
                        self._stderr_tail.pop(0)
        except Exception:
            pass

    def stderr_summary(self) -> str:
        return " | ".join(self._stderr_tail[-5:])

    def send_json(self, obj: dict[str, Any]) -> None:
        if self.dead or self.proc.stdin is None:
            raise BrokenPipeError("Worker stdin unavailable")
        raw = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        self.proc.stdin.write(raw)
        self.proc.stdin.flush()

    def recv_json(self, timeout: float) -> dict[str, Any] | None:
        return self._rx_queue.get(timeout=max(0.001, timeout))

    def working_set_bytes(self) -> int:
        if self.dead or self.proc.poll() is not None:
            return 0
        return _get_process_working_set_bytes(self.proc.pid)

    def is_healthy(self) -> bool:
        if self.dead:
            return False
        if self.proc.poll() is not None:
            return False
        if self.exec_count >= WORKER_MAX_EXECS:
            return False
        if (time.time() - self.last_used_at) > WORKER_IDLE_TTL_SEC:
            return False
        return True

    def terminate(self) -> None:
        self.dead = True
        try:
            self._job.terminate_and_close()
        except Exception:
            pass
        proc = getattr(self, "proc", None)
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                proc.wait(timeout=1.0)
            except Exception:
                pass


class _VmWorkerPool:
    def __init__(
        self,
        max_idle: int = WORKER_POOL_MAX_IDLE,
        idle_ttl_sec: float = WORKER_IDLE_TTL_SEC,
        max_active: int = WORKER_POOL_MAX_ACTIVE,
        recycle_rss_bytes: int = WORKER_RECYCLE_RSS_BYTES,
    ) -> None:
        self._lock = threading.Lock()
        self._idle: list[_VmWorker] = []
        self._active_workers: set[_VmWorker] = set()
        self._max_active = max(1, int(max_active))
        self._max_idle = max(1, min(int(max_idle), self._max_active))
        self._idle_ttl_sec = max(0.05, float(idle_ttl_sec))
        self._recycle_rss_bytes = max(32 * 1024 * 1024, int(recycle_rss_bytes))
        self._active_sem = threading.BoundedSemaphore(self._max_active)
        self._shutdown = False
        self._stop_ev = threading.Event()
        self._reaper_thread: threading.Thread | None = None
        self._prewarm_started = False
        self._recycled_rss = 0
        self._recycled_execs = 0

    def _ensure_reaper_started_locked(self) -> None:
        if self._reaper_thread is not None and self._reaper_thread.is_alive():
            return
        self._stop_ev.clear()
        t = threading.Thread(target=self._reaper_loop, name="ace_vm_idle_reaper", daemon=True)
        self._reaper_thread = t
        t.start()

    def _reaper_loop(self) -> None:
        poll = min(15.0, max(0.05, self._idle_ttl_sec * 0.5))
        while not self._stop_ev.wait(poll):
            try:
                self.reap_idle()
            except Exception:
                pass

    def reap_idle(self) -> int:
        now = time.time()
        to_kill: list[_VmWorker] = []
        with self._lock:
            kept: list[_VmWorker] = []
            for w in self._idle:
                if (now - w.last_used_at) > self._idle_ttl_sec or not w.is_healthy():
                    to_kill.append(w)
                else:
                    kept.append(w)
            self._idle = kept
        for w in to_kill:
            w.terminate()
        return len(to_kill)

    def prewarm_async(self, delay_sec: float = 1.0) -> bool:
        """Spawn 1 idle warm worker asynchronously on a daemon thread after `delay_sec` settle."""
        with self._lock:
            if self._shutdown or self._idle or self._prewarm_started:
                return False
            self._prewarm_started = True

        def _bg_spawn() -> None:
            try:
                if delay_sec > 0 and self._stop_ev.wait(float(delay_sec)):
                    return
                with self._lock:
                    if self._shutdown or self._idle:
                        return
                w = _VmWorker()
                with self._lock:
                    if self._shutdown or len(self._idle) >= self._max_idle:
                        w.terminate()
                        return
                    self._idle.append(w)
                    self._ensure_reaper_started_locked()
            except Exception:
                pass
            finally:
                with self._lock:
                    self._prewarm_started = False

        t = threading.Thread(target=_bg_spawn, name="ace_vm_prewarm", daemon=True)
        t.start()
        return True

    def acquire(self, timeout: float | None = None) -> tuple[_VmWorker, bool]:
        """Acquire a bounded worker slot (`BoundedSemaphore(max_active)`). Returns (worker, was_warm)."""
        if timeout is None:
            got_slot = self._active_sem.acquire()
        else:
            got_slot = self._active_sem.acquire(timeout=max(0.05, float(timeout)))
        if not got_slot:
            raise TimeoutError(
                f"ACE-VM worker pool saturated (max_active={self._max_active}); "
                f"timed out after {float(timeout or 0.0):.2f}s waiting for a slot."
            )

        to_kill: list[_VmWorker] = []
        chosen: _VmWorker | None = None
        try:
            now = time.time()
            with self._lock:
                if self._shutdown:
                    raise RuntimeError("ACE-VM worker pool is shut down")
                while self._idle:
                    w = self._idle.pop()
                    if (now - w.last_used_at) <= self._idle_ttl_sec and w.is_healthy():
                        chosen = w
                        self._active_workers.add(chosen)
                        break
                    to_kill.append(w)
            for w in to_kill:
                w.terminate()
            if chosen is not None:
                return chosen, True

            fresh = _VmWorker()
            with self._lock:
                if self._shutdown:
                    fresh.terminate()
                    raise RuntimeError("ACE-VM worker pool is shut down")
                self._active_workers.add(fresh)
            return fresh, False
        except Exception:
            for w in to_kill:
                w.terminate()
            self._active_sem.release()
            raise

    def release(self, worker: _VmWorker, *, keep: bool = True) -> None:
        """Return healthy worker to idle pool (recycling if exec_count >= limit or RSS > 192 MiB) and release slot."""
        worker.last_used_at = time.time()
        should_terminate = not keep
        if not should_terminate:
            if worker.exec_count >= WORKER_MAX_EXECS:
                should_terminate = True
                with self._lock:
                    self._recycled_execs += 1
            elif not worker.is_healthy():
                should_terminate = True
            else:
                rss = worker.working_set_bytes()
                if rss > self._recycle_rss_bytes:
                    should_terminate = True
                    with self._lock:
                        self._recycled_rss += 1

        was_active = False
        try:
            with self._lock:
                was_active = worker in self._active_workers
                self._active_workers.discard(worker)
                if should_terminate or self._shutdown or len(self._idle) >= self._max_idle:
                    should_terminate = True
                else:
                    self._idle.append(worker)
                    self._ensure_reaper_started_locked()
            if should_terminate:
                worker.terminate()
        finally:
            if was_active:
                self._active_sem.release()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "max_active": self._max_active,
                "max_idle": self._max_idle,
                "active": len(self._active_workers),
                "idle": len(self._idle),
                "idle_ttl_sec": self._idle_ttl_sec,
                "recycle_rss_bytes": self._recycle_rss_bytes,
                "recycled_rss": self._recycled_rss,
                "recycled_execs": self._recycled_execs,
                "shutdown": self._shutdown,
            }

    def shutdown_all(self) -> None:
        self._stop_ev.set()
        with self._lock:
            self._shutdown = True
            idle_workers = list(self._idle)
            self._idle.clear()
            active_workers = list(self._active_workers)
            reaper = self._reaper_thread
        for w in idle_workers:
            w.terminate()
        for w in active_workers:
            w.terminate()
        if reaper is not None and reaper.is_alive() and threading.current_thread() is not reaper:
            try:
                reaper.join(timeout=1.0)
            except Exception:
                pass


_WORKER_POOL = _VmWorkerPool()
atexit.register(_WORKER_POOL.shutdown_all)


def prewarm_worker_async(delay_sec: float = 1.0) -> bool:
    """Public entrypoint for ace_mcp.py to pre-warm 1 idle VM worker after initialize."""
    return _WORKER_POOL.prewarm_async(delay_sec=delay_sec)


# ============================================================================
# SQLITE HANDLE & HEAP STORE (`ace_state.db:ace_handles`)
# ============================================================================

class _HandleStore:
    """Canonical SQLite WAL store for `H` session heap (`vm_heap`) & `@h:xx` spills via `ace_common.ace_handles`."""

    def __init__(self, state_db_path: Path | None = None) -> None:
        self.db_path = Path(state_db_path) if state_db_path else ace_common.ACE_STATE_DB

    def _open(self, init_schema: bool = False) -> sqlite3.Connection:
        db_key = ace_common.norm_path_key(str(self.db_path))
        already_ready = False
        if init_schema and hasattr(ace_common, "_HANDLES_SCHEMA_READY"):
            with ace_common._HANDLES_SCHEMA_LOCK:
                already_ready = db_key in ace_common._HANDLES_SCHEMA_READY
        con = ace_common.open_sqlite_wal(self.db_path, init_wal=(init_schema and not already_ready), timeout=10.0)
        try:
            if init_schema:
                if hasattr(ace_common, "_ensure_handles_table"):
                    ace_common._ensure_handles_table(con)
                else:
                    con.execute(
                        """
                        CREATE TABLE IF NOT EXISTS ace_handles (
                            handle_id TEXT PRIMARY KEY,
                            root_cid TEXT NOT NULL DEFAULT '',
                            kind TEXT NOT NULL DEFAULT 'spill',
                            label TEXT NOT NULL DEFAULT '',
                            content TEXT NOT NULL,
                            byte_len INTEGER NOT NULL DEFAULT 0,
                            line_count INTEGER NOT NULL DEFAULT 0,
                            sha1 TEXT NOT NULL DEFAULT '',
                            created_at REAL NOT NULL,
                            last_used_at REAL NOT NULL
                        )
                        """
                    )
            return con
        except Exception:
            con.close()
            raise

    def heap_put(self, root_cid: str, key: str, val: Any) -> dict[str, Any]:
        raw = json.dumps(val, ensure_ascii=False, default=str)
        sz = len(raw.encode("utf-8"))
        if sz > HEAP_MAX_VALUE_BYTES:
            raise ValueError(f"H.put value exceeds {HEAP_MAX_VALUE_BYTES} B cap ({sz} B).")
        hid = f"vm_heap:{root_cid}:{key}"
        con = self._open(init_schema=True)
        try:
            if hasattr(ace_common, "store_handle"):
                ace_common.store_handle(con, root_cid=root_cid, content=raw, kind="vm_heap", label=key, handle_id=hid)
            else:
                now = time.time()
                sha1 = hashlib.sha1(raw.encode("utf-8")).hexdigest()
                con.execute("BEGIN IMMEDIATE")
                con.execute(
                    "INSERT INTO ace_handles(handle_id, root_cid, kind, label, content, byte_len, line_count, sha1, created_at, last_used_at) "
                    "VALUES (?, ?, 'vm_heap', ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(handle_id) DO UPDATE SET "
                    "label=excluded.label, content=excluded.content, byte_len=excluded.byte_len, "
                    "line_count=excluded.line_count, sha1=excluded.sha1, last_used_at=excluded.last_used_at",
                    (hid, root_cid, key, raw, sz, len(raw.splitlines()), sha1, now, now),
                )
                con.execute("COMMIT")
            return {"ok": True, "key": key, "size_bytes": sz}
        finally:
            con.close()

    def heap_get(self, root_cid: str, key: str) -> tuple[bool, Any]:
        if not self.db_path.is_file():
            return False, None
        con = self._open(init_schema=False)
        try:
            try:
                if key.startswith("@h:"):
                    row = con.execute(
                        "SELECT kind, content FROM ace_handles WHERE handle_id=?",
                        (key,),
                    ).fetchone()
                    if not row:
                        return False, None
                    kind, content = row
                    try:
                        con.execute("BEGIN IMMEDIATE")
                        con.execute("UPDATE ace_handles SET last_used_at=? WHERE handle_id=?", (time.time(), key))
                        con.execute("COMMIT")
                    except Exception:
                        try:
                            con.execute("ROLLBACK")
                        except Exception:
                            pass
                    if kind == "vm_heap":
                        try:
                            return True, json.loads(content)
                        except Exception:
                            return True, content
                    return True, str(content)

                hid = f"vm_heap:{root_cid}:{key}"
                row = con.execute(
                    "SELECT content FROM ace_handles WHERE handle_id=? AND kind='vm_heap'",
                    (hid,),
                ).fetchone()
                if not row:
                    return False, None
                return True, json.loads(row[0])
            except sqlite3.OperationalError:
                return False, None
        finally:
            con.close()

    def heap_keys(self, root_cid: str) -> list[str]:
        if not self.db_path.is_file():
            return []
        con = self._open(init_schema=False)
        try:
            try:
                rows = con.execute(
                    "SELECT label, handle_id FROM ace_handles WHERE root_cid=? AND kind='vm_heap' ORDER BY label",
                    (root_cid,),
                ).fetchall()
            except sqlite3.OperationalError:
                return []
            prefix = f"vm_heap:{root_cid}:"
            out: list[str] = []
            for lbl, hid in rows:
                k = str(lbl or "")
                if not k and str(hid).startswith(prefix):
                    k = str(hid)[len(prefix):]
                if k:
                    out.append(k)
            return out
        finally:
            con.close()

    def spill_put(self, root_cid: str, text: str, label: str = "ace_vm_spill") -> str:
        con = self._open(init_schema=True)
        try:
            if hasattr(ace_common, "store_handle"):
                res = ace_common.store_handle(con, root_cid=root_cid, content=text, kind="spill", label=label)
                return str(res["handle_id"])
            hid = f"@h:{uuid.uuid4().hex[:6]}"
            raw_b = text.encode("utf-8", errors="replace")
            now = time.time()
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                "INSERT INTO ace_handles(handle_id, root_cid, kind, label, content, byte_len, line_count, sha1, created_at, last_used_at) "
                "VALUES (?, ?, 'spill', ?, ?, ?, ?, ?, ?, ?)",
                (hid, root_cid, label, text, len(raw_b), len(text.splitlines()), hashlib.sha1(raw_b).hexdigest(), now, now),
            )
            con.execute("COMMIT")
            return hid
        finally:
            con.close()

    def read_handle_text(self, handle_id: str, start: int = 1, end: int = 120, pattern: str = "") -> str:
        if not self.db_path.is_file():
            return f"ERROR: handle '{handle_id}' not found."
        con = self._open(init_schema=False)
        try:
            if not pattern and hasattr(ace_common, "read_handle_slice"):
                sl = ace_common.read_handle_slice(con, handle_id, start=start, end=end, max_utf8_bytes=HARD_MAX_UTF8_BYTES - 180)
                if sl is None:
                    return f"ERROR: handle '{handle_id}' not found."
                hdr = (
                    f"HANDLE {sl['handle_id']} ({sl['kind']}, {sl['total_bytes']}B, "
                    f"L{sl['start']}-{sl['end']} of {sl['total_lines']})"
                )
                more = f"\n... (continue with start={sl['next_start']})" if sl.get("has_more") and sl.get("next_start") else ""
                return _utf8_truncate_head(f"{hdr}\n{sl['text']}{more}", HARD_MAX_UTF8_BYTES)

            try:
                row = con.execute(
                    "SELECT kind, content, byte_len FROM ace_handles WHERE handle_id=?",
                    (handle_id,),
                ).fetchone()
            except sqlite3.OperationalError:
                row = None
        finally:
            con.close()

        if not row:
            return f"ERROR: handle '{handle_id}' not found."
        kind, raw_val, sz = row
        text = str(raw_val)
        if kind == "vm_heap":
            try:
                text = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
            except Exception:
                pass
        lines = text.splitlines()
        if pattern:
            try:
                rx = re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                return f"ERROR: invalid regex: {exc}"
            hits = [f"{i}: {ln[:260]}" for i, ln in enumerate(lines, 1) if rx.search(ln)][:80]
            out = f"HANDLE {handle_id} ({kind}, {sz}B, {len(lines)}L) grep /{pattern}/ hits={len(hits)}\n" + (
                "\n".join(hits) if hits else "(no matches)"
            )
            return _utf8_truncate_head(out, HARD_MAX_UTF8_BYTES)
        lo = max(1, int(start))
        hi = min(len(lines), max(lo, int(end)))
        hdr = f"HANDLE {handle_id} ({kind}, {sz}B, L{lo}-{hi} of {len(lines)})"
        buf = [hdr]
        for ln_no in range(lo, hi + 1):
            cand = f"{ln_no}: {lines[ln_no - 1]}"
            if _utf8_len("\n".join(buf) + "\n" + cand) > HARD_MAX_UTF8_BYTES - 80:
                buf.append(f"... (continue with start={ln_no})")
                break
            buf.append(cand)
        return _utf8_truncate_head("\n".join(buf), HARD_MAX_UTF8_BYTES)


_HANDLE_STORE = _HandleStore()


# ============================================================================
# PROOF-CARRYING EVIDENCE COMPILER (Host-Side for Crash/Timeout Salvage!)
# ============================================================================

class _EvidenceCompiler:
    """Host-side compiler for `C` module; survives guest crash/timeout intact."""

    def __init__(self, broker: _VmBroker) -> None:
        self._broker = broker
        self._items: list[dict[str, Any]] = []
        self._last_emit_count: int = -1
        self._last_emit_text: str | None = None
        self._last_emit_handle: str = ""
        self.explicit_emitted: bool = False
        self.explicit_budget: int | None = None

    def has_items(self) -> bool:
        return bool(self._items)

    def add(self, title: str, text: str) -> dict[str, Any]:
        self._items.append({
            "kind": "section",
            "priority": 2,
            "title": title.strip() or "Note",
            "text": text,
        })
        return {"ok": True, "count": len(self._items)}

    def table(self, title: str, headers: list[str], rows: list[list[str]]) -> dict[str, Any]:
        hdr_clean = [h.replace("|", "\\|").replace("\n", " ") for h in headers]
        lines = [
            "| " + " | ".join(hdr_clean) + " |",
            "| " + " | ".join("---" for _ in hdr_clean) + " |",
        ]
        for row in rows:
            cells = [str(c).replace("|", "\\|").replace("\n", " ") for c in row]
            while len(cells) < len(hdr_clean):
                cells.append("")
            lines.append("| " + " | ".join(cells[: len(hdr_clean)]) + " |")
        self._items.append({
            "kind": "table",
            "priority": 2,
            "title": title.strip() or "Table",
            "text": "\n".join(lines),
        })
        return {"ok": True, "rows": len(rows), "count": len(self._items)}

    def cite(self, path: str, start: int, end: int | None = None, label: str = "") -> dict[str, Any]:
        end_ln = start if end is None else end
        resolved = self._broker._resolve_read_file(path)
        if resolved is None:
            entry = {
                "ok": False,
                "status": "MISSING_FILE",
                "file": path,
                "start": start,
                "end": end_ln,
                "label": label,
                "ast_span_warning": "",
                "error": f"[MISSING_FILE] '{path}' does not exist inside repo_root",
            }
            self._items.append({
                "kind": "cite",
                "priority": 1,
                "title": f"CITE {path}:L{start}-{end_ln}",
                "text": f"- [MISSING_FILE] `{path}:L{start}-{end_ln}`" + (f" — {label}" if label else ""),
            })
            return entry

        rel_path, abs_path, source_tag = resolved
        lines = self._broker._read_lines_cached(abs_path)
        total = len(lines)
        if start < 1 or end_ln < start or end_ln > total:
            err = f"[OOB_LINE_ERROR] requested L{start}-L{end_ln}, file has {total} lines"
            self._items.append({
                "kind": "cite",
                "priority": 1,
                "title": f"CITE {rel_path}:L{start}-{end_ln}",
                "text": f"- {err} `{rel_path}:L{start}-{end_ln}`" + (f" — {label}" if label else ""),
            })
            return {
                "ok": False,
                "status": "OOB_ERROR",
                "file": rel_path,
                "start": start,
                "end": end_ln,
                "total_lines": total,
                "label": label,
                "ast_span_warning": "",
                "error": err,
            }

        # Check AST span at end_ln for mid-method chop!
        ast_warn = self._broker._check_ast_span_chop(rel_path, abs_path, start, end_ln)
        span_str = f"L{start}-L{end_ln}" if end_ln != start else f"L{start}"
        preview = lines[start - 1].strip()[:120] if lines else ""
        warn_tag = f" {ast_warn}" if ast_warn else ""
        lbl_tag = f" — {label}" if label else ""
        self._items.append({
            "kind": "cite",
            "priority": 1,
            "title": f"CITE {rel_path}:{span_str}",
            "text": f"- `{rel_path}:{span_str}`{lbl_tag}{warn_tag} (`{preview}`)",
        })
        return {
            "ok": True,
            "status": "VERIFIED_WITH_WARNING" if ast_warn else "VERIFIED",
            "file": rel_path,
            "start": start,
            "end": end_ln,
            "total_lines": total,
            "source": source_tag,
            "label": label,
            "ast_span_warning": ast_warn,
            "preview": preview,
        }

    def prove_zero(self, pattern: str, scope: str | None = None, regex: bool = False) -> dict[str, Any]:
        gres = self._broker._s_grep(pattern=pattern, path=scope, regex=regex, limit=25, snap_ast=False)
        in_cnt = int(gres["total_in_scope"])
        out_cnt = int(gres["outside_scope_count"])
        if in_cnt == 0 and out_cnt == 0:
            status = "PROVED_ZERO"
            summary = f"PROVED_ZERO: `{pattern}` has 0 occurrences repo-wide" + (f" (checked scope=`{scope}` + entire repo)" if scope else "")
        elif in_cnt == 0 and out_cnt > 0:
            status = "OUTSIDE_SCOPE"
            sample_s = ", ".join(f"{h['file']}:L{h['line']}" for h in gres["outside_scope_sample"][:8])
            summary = (
                f"OUTSIDE_SCOPE: `{pattern}` has 0 hits in `{scope}`, "
                f"BUT {out_cnt} hit(s) outside scope [{sample_s}]"
            )
        else:
            status = "FOUND"
            sample_s = ", ".join(f"{h['file']}:L{h['line']}" for h in gres["matches"][:8])
            out_note = f" (+{out_cnt} outside scope)" if out_cnt else ""
            summary = f"FOUND: `{pattern}` has {in_cnt} hit(s){out_note} [{sample_s}]"

        self._items.append({
            "kind": "proof",
            "priority": 1,
            "title": f"PROVE_ZERO {pattern}",
            "text": f"- {summary}",
        })
        return {
            "status": status,
            "pattern": pattern,
            "scope": scope,
            "in_scope_count": in_cnt,
            "outside_scope_count": out_cnt,
            "in_scope_hits": gres["matches"][:20],
            "outside_scope_hits": gres["outside_scope_sample"][:20],
            "outside_scope_files": gres["outside_scope_files"],
            "summary": summary,
        }

    def write_artifact(self, abs_path: str, content: str) -> dict[str, Any]:
        raw_s = str(abs_path or "")
        if not raw_s.strip():
            raise ValueError("C.write_artifact: empty path.")
        raw_check = unquote(raw_s[8:]) if raw_s.startswith("file:///") else raw_s
        if raw_s != raw_s.strip() or raw_check != raw_check.strip():
            raise PermissionError(
                f"C.write_artifact BLOCKED: unsafe filename '{raw_s!r}' (leading/trailing whitespace forbidden)."
            )
        for ch in raw_s:
            if ord(ch) < 32 or ch == "\x7f":
                raise PermissionError(
                    f"C.write_artifact BLOCKED: unsafe control character (0x{ord(ch):02x}) in path."
                )
        for ch in raw_check:
            if ord(ch) < 32 or ch == "\x7f":
                raise PermissionError(
                    f"C.write_artifact BLOCKED: unsafe decoded control character (0x{ord(ch):02x}) in path."
                )
        if raw_check[-1].isspace() or raw_check[-1] == ".":
            raise PermissionError(
                f"C.write_artifact BLOCKED: unsafe filename '{raw_s!r}' (trailing whitespace/dot forbidden)."
            )
        tail_after_drive = (
            raw_check[2:]
            if (len(raw_check) >= 2 and raw_check[0].isalpha() and raw_check[1] == ":")
            else raw_check
        )
        for seg in re.split(r"[\\/]+", tail_after_drive):
            if not seg:
                continue
            if ":" in seg:
                raise PermissionError(
                    f"C.write_artifact BLOCKED: unsafe path segment '{seg}' (NTFS ADS colon ':' forbidden)."
                )
            if seg != seg.strip() or (seg not in (".", "..") and (seg[-1].isspace() or seg[-1] == ".")):
                raise PermissionError(
                    f"C.write_artifact BLOCKED: unsafe path segment '{seg!r}' (whitespace/trailing dot forbidden)."
                )

        target_abs = _clean_path_arg(abs_path)
        if not target_abs:
            raise ValueError("C.write_artifact: empty path.")
        raw = content.encode("utf-8")
        if len(raw) > ARTIFACT_MAX_BYTES:
            raise ValueError(f"C.write_artifact: content ({len(raw)} B) exceeds {ARTIFACT_MAX_BYTES} B limit.")

        # Strict non-executable artifact extension allowlist (blocks .py, .ps1, .bat, .cmd, .exe, .dll, .vbs, .js, .sh, .db, etc.)
        allowed_exts = {".md", ".txt", ".json", ".csv"}
        base_name = os.path.basename(target_abs)
        if ":" in base_name or target_abs.endswith((" ", ".")):
            raise PermissionError(
                f"C.write_artifact BLOCKED: unsafe filename '{base_name}' (ADS or trailing dot/space forbidden)."
            )
        ext = os.path.splitext(base_name)[1].lower()
        if ext not in allowed_exts:
            raise PermissionError(
                f"C.write_artifact BLOCKED: extension '{ext or '(none)'}' is forbidden. "
                f"Only non-executable extensions are allowed: {', '.join(sorted(allowed_exts))}."
            )

        if ace_branch._is_reparse_or_link(target_abs):
            raise PermissionError(f"C.write_artifact BLOCKED: target '{target_abs}' is a symlink/junction.")

        # Walk to deepest existing ancestor to defeat symlink/junction escapes and compute full realpath
        probe = target_abs
        while not os.path.exists(probe):
            parent = os.path.dirname(probe)
            if parent == probe:
                break
            probe = parent
        if os.path.exists(probe):
            real_probe_raw = os.path.realpath(probe)
            rel_tail = os.path.relpath(target_abs, probe)
            real_target_full = (
                real_probe_raw
                if rel_tail in (".", "")
                else os.path.abspath(os.path.join(real_probe_raw, rel_tail))
            )
        else:
            real_probe_raw = probe
            real_target_full = target_abs

        target_norm = ace_common.norm_path_key(target_abs)
        real_probe = ace_common.norm_path_key(real_probe_raw)
        real_target_norm = ace_common.norm_path_key(real_target_full)

        temp_raw = os.path.abspath(tempfile.gettempdir())
        temp_real = os.path.realpath(temp_raw)

        # Explicit DENY roots (checked on both lexical and resolved realpath)
        deny_roots: list[tuple[str, str]] = [
            ("repo_root", self._broker.repo_root),
            ("repo_root(real)", os.path.realpath(self._broker.repo_root)),
            ("agy_quota_guard", os.path.join(temp_raw, "agy_quota_guard")),
            ("agy_quota_guard(real)", os.path.join(temp_real, "agy_quota_guard")),
            ("ace_branches", os.path.join(temp_raw, "ace_branches")),
            ("ace_branches(real)", os.path.join(temp_real, "ace_branches")),
            ("ace_vm_worker_tmp", os.path.join(temp_raw, "ace_vm_worker_tmp")),
            ("ace_vm_worker_tmp(real)", os.path.join(temp_real, "ace_vm_worker_tmp")),
        ]
        jail_info = self._broker._active_branch_jail()
        if jail_info and jail_info[1]:
            deny_roots.append(("branch_jail", jail_info[1]))
            deny_roots.append(("branch_jail(real)", os.path.realpath(jail_info[1])))

        for label_d, droot in deny_roots:
            dnorm = ace_common.norm_path_key(droot)
            if (
                ace_branch._is_subpath(target_norm, dnorm)
                or ace_branch._is_subpath(real_target_norm, dnorm)
                or (os.path.exists(probe) and ace_branch._is_subpath(real_probe, dnorm) and dnorm != ace_common.norm_path_key(temp_real))
            ):
                raise PermissionError(
                    f"C.write_artifact BLOCKED: refusing to write inside protected directory '{label_d}' ({droot})."
                )

        # Strict ALLOWLIST:
        # 1. Caller's OWN brain/<self._broker.cid>/scratch/ (ONLY when cid is non-empty and matches parts[0] after realpath)
        # 2. Dedicated %TEMP%\ace_vm_artifacts\ subdirectory
        is_allowed = False

        own_cid = str(self._broker.cid or "").strip()
        if own_cid and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", own_cid) and own_cid not in (".", ".."):
            brain_root_real = os.path.realpath(os.path.join(os.path.expanduser("~"), ".gemini", "antigravity", "brain"))
            brain_root_norm = ace_common.norm_path_key(brain_root_real)
            own_scratch_norm = ace_common.norm_path_key(os.path.join(brain_root_real, own_cid, "scratch"))
            if (
                ace_branch._is_subpath(real_target_norm, brain_root_norm)
                and ace_branch._is_subpath(real_probe, brain_root_norm)
                and ace_branch._is_subpath(real_target_norm, own_scratch_norm)
                and real_target_norm != own_scratch_norm
            ):
                rel_from_brain = os.path.relpath(real_target_full, brain_root_real).replace("\\", "/")
                parts = rel_from_brain.split("/")
                if (
                    len(parts) >= 3
                    and ".." not in parts
                    and parts[0].lower() == own_cid.lower()
                    and parts[1].lower() == "scratch"
                ):
                    is_allowed = True

        if not is_allowed:
            vm_art_real = os.path.abspath(os.path.join(temp_real, "ace_vm_artifacts"))
            vm_art_norm = ace_common.norm_path_key(vm_art_real)
            temp_real_norm = ace_common.norm_path_key(temp_real)
            if (
                ace_branch._is_subpath(real_target_norm, vm_art_norm)
                and real_target_norm != vm_art_norm
                and ace_branch._is_subpath(real_probe, temp_real_norm)
            ):
                rel_from_art = os.path.relpath(real_target_full, vm_art_real).replace("\\", "/")
                art_parts = rel_from_art.split("/")
                if rel_from_art and rel_from_art not in (".", "..") and not any(p in ("", ".", "..") for p in art_parts):
                    is_allowed = True

        if not is_allowed:
            raise PermissionError(
                f"C.write_artifact BLOCKED: path '{target_abs}' is outside allowed "
                f"brain/<own_cid>/scratch/ and %TEMP%\\ace_vm_artifacts\\."
            )

        ace_branch._atomic_write_bytes(real_target_full, raw)
        return {
            "ok": True,
            "path": real_target_full,
            "bytes": len(raw),
            "lines": len(content.splitlines()),
        }

    def audit_artifact(self, abs_path: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        raw_s = str(abs_path or "").strip()
        if not raw_s:
            raise ValueError("C.audit_artifact: empty path.")
        if raw_s.startswith("file:///") or os.path.isabs(raw_s):
            target_abs = _clean_path_arg(raw_s)
        else:
            target_abs = os.path.abspath(os.path.join(self._broker.repo_root, raw_s))
        if not target_abs:
            raise ValueError("C.audit_artifact: empty path.")

        # Strict path containment BEFORE probing filesystem (blocks C:\Windows\win.ini and all external paths!)
        probe = target_abs
        while not os.path.exists(probe):
            parent = os.path.dirname(probe)
            if parent == probe:
                break
            probe = parent
        if os.path.exists(probe):
            real_probe_raw = os.path.realpath(probe)
            rel_tail = os.path.relpath(target_abs, probe)
            real_target_full = (
                real_probe_raw
                if rel_tail in (".", "")
                else os.path.abspath(os.path.join(real_probe_raw, rel_tail))
            )
        else:
            real_target_full = target_abs

        target_norm = ace_common.norm_path_key(target_abs)
        real_target_norm = ace_common.norm_path_key(real_target_full)

        def _within_root_pair(raw_root: str) -> bool:
            if not raw_root:
                return False
            r_raw = ace_common.norm_path_key(os.path.abspath(raw_root))
            r_real = ace_common.norm_path_key(os.path.realpath(raw_root))
            lex_ok = (ace_branch._is_subpath(target_norm, r_raw) and target_norm != r_raw) or (
                ace_branch._is_subpath(target_norm, r_real) and target_norm != r_real
            )
            real_ok = ace_branch._is_subpath(real_target_norm, r_real) and real_target_norm != r_real
            return lex_ok and real_ok

        is_allowed = _within_root_pair(self._broker.repo_root)
        if not is_allowed:
            jail_info = self._broker._active_branch_jail()
            if jail_info and jail_info[1]:
                is_allowed = _within_root_pair(jail_info[1])
        if not is_allowed:
            own_cid = str(self._broker.cid or "").strip()
            if own_cid and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", own_cid) and own_cid not in (".", ".."):
                brain_root_real = os.path.realpath(os.path.join(os.path.expanduser("~"), ".gemini", "antigravity", "brain"))
                own_scratch = os.path.join(brain_root_real, own_cid, "scratch")
                if _within_root_pair(own_scratch):
                    is_allowed = True
        if not is_allowed:
            temp_real = os.path.realpath(os.path.abspath(tempfile.gettempdir()))
            vm_art_dir = os.path.abspath(os.path.join(temp_real, "ace_vm_artifacts"))
            if _within_root_pair(vm_art_dir):
                is_allowed = True

        if not is_allowed:
            raise PermissionError(
                f"C.audit_artifact BLOCKED: path '{target_abs}' is outside allowed roots "
                f"(repo_root, active branch_jail, brain/<own_cid>/scratch/, %TEMP%\\ace_vm_artifacts\\)."
            )

        if not os.path.isfile(real_target_full):
            return {
                "ok": False,
                "path": target_abs,
                "error": f"artifact file not found: {target_abs}",
                "total_citations": 0,
                "verified_count": 0,
                "oob_errors": [],
                "missing_files": [],
                "ast_span_warnings": [],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        st = os.stat(real_target_full)
        if st.st_size > 4 * 1024 * 1024:
            return {"ok": False, "path": target_abs, "error": "artifact exceeds 4 MiB audit cap"}

        text = _decode_bytes_safe(Path(real_target_full).read_bytes())

        # Extract unique (raw_path, start_line, end_line) citations from markdown/code text
        found_cites: list[tuple[str, int, int]] = []
        seen_cites: set[tuple[str, int, int]] = set()

        def _add_cite(raw_p: str, s_str: str, e_str: str | None) -> None:
            p = raw_p.strip().strip("`'\"()[]")
            if not p or p.startswith(("http://", "https://")):
                return
            # Reject pure numeric tokens like 1.2:34
            base = os.path.basename(p.replace("\\", "/"))
            stem = base.rsplit(".", 1)[0] if "." in base else base
            if not stem or stem.isdigit():
                return
            try:
                s_ln = int(s_str)
                e_ln = int(e_str) if e_str else s_ln
            except ValueError:
                return
            key = (p, s_ln, e_ln)
            if key not in seen_cites:
                seen_cites.add(key)
                found_cites.append(key)

        # Pattern 1: file:///...#L123-L145
        for m in re.finditer(r"file:///([^\s\)\]#\"']+?)#L(\d+)(?:-L?(\d+))?", text):
            _add_cite(unquote(m.group(1)), m.group(2), m.group(3))

        # Pattern 2: rel/path.ext:L123-L145 or rel/path.ext:L123
        for m in re.finditer(r"(?<![A-Za-z0-9_/:\\])([A-Za-z0-9_./\\-]+\.[A-Za-z][A-Za-z0-9_]{0,9}):L(\d+)(?:-L?(\d+))?\b", text):
            _add_cite(m.group(1), m.group(2), m.group(3))

        # Pattern 3: rel/path.ext:123-145 or rel/path.ext:123 (must contain path sep or known code ext)
        code_exts = {
            "py", "java", "kt", "c", "h", "cc", "cpp", "hpp", "rs", "go", "js", "ts", "tsx", "jsx",
            "cs", "lua", "glsl", "vert", "frag", "comp", "geom", "hlsl", "wgsl", "json", "toml",
            "yaml", "yml", "xml", "gradle", "md", "txt", "sh", "ps1", "sql", "cfg", "ini",
        }
        for m in re.finditer(r"(?<![A-Za-z0-9_/:\\])([A-Za-z0-9_./\\-]+\.([A-Za-z][A-Za-z0-9_]{0,9})):(\d+)(?:-(\d+))?\b", text):
            raw_p, ext = m.group(1), m.group(2).lower()
            if ext in code_exts:
                _add_cite(raw_p, m.group(3), m.group(4))

        verified_count = 0
        oob_errors: list[dict[str, Any]] = []
        missing_files: list[str] = []
        missing_set: set[str] = set()
        ast_span_warnings: list[dict[str, Any]] = []

        for raw_p, s_ln, e_ln in found_cites:
            resolved = self._broker._resolve_read_file(raw_p)
            if resolved is None:
                if raw_p not in missing_set:
                    missing_set.add(raw_p)
                    missing_files.append(raw_p)
                continue
            rel_path, abs_p, _src = resolved
            lines = self._broker._read_lines_cached(abs_p)
            total = len(lines)
            if s_ln < 1 or e_ln < s_ln or e_ln > total:
                oob_errors.append({
                    "file": rel_path,
                    "start": s_ln,
                    "end": e_ln,
                    "total_lines": total,
                    "error": f"L{s_ln}-L{e_ln} out of bounds (file has {total} lines)",
                })
                continue
            verified_count += 1
            warn = self._broker._check_ast_span_chop(rel_path, abs_p, s_ln, e_ln)
            if warn:
                ast_span_warnings.append({
                    "file": rel_path,
                    "start": s_ln,
                    "end": e_ln,
                    "warning": warn,
                })

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        ok_flag = (len(oob_errors) == 0 and len(missing_files) == 0)
        self._items.append({
            "kind": "audit",
            "priority": 1,
            "title": f"AUDIT {os.path.basename(target_abs)}",
            "text": (
                f"- Artifact `{os.path.basename(target_abs)}`: verified={verified_count}/{len(found_cites)}, "
                f"oob={len(oob_errors)}, missing={len(missing_files)}, ast_span_warnings={len(ast_span_warnings)} ({elapsed_ms}ms)"
            ),
        })
        return {
            "ok": ok_flag,
            "path": target_abs,
            "total_citations": len(found_cites),
            "verified_count": verified_count,
            "oob_errors": oob_errors,
            "missing_files": missing_files,
            "ast_span_warnings": ast_span_warnings,
            "elapsed_ms": elapsed_ms,
        }

    def emit(self, budget_bytes: int = DEFAULT_EMIT_BUDGET, mark_explicit: bool = False) -> dict[str, Any]:
        budget = max(512, min(int(budget_bytes), DEFAULT_EMIT_BUDGET))
        if mark_explicit:
            self.explicit_emitted = True
            self.explicit_budget = budget

        # Reuse cached spill if nothing changed since explicit emit with same/larger budget
        if (
            self._last_emit_count == len(self._items)
            and self._last_emit_text is not None
            and _utf8_len(self._last_emit_text) <= budget
        ):
            return {
                "text": self._last_emit_text,
                "bytes": _utf8_len(self._last_emit_text),
                "spilled": bool(self._last_emit_handle),
                "handle": self._last_emit_handle,
            }

        # Group/order by priority (1: proof/cite/audit first; 2: sections/tables in insertion order)
        prio1 = [it for it in self._items if it["priority"] == 1]
        prio2 = [it for it in self._items if it["priority"] != 1]

        blocks: list[str] = []
        if prio1:
            p1_lines = ["## Verified Citations & Proofs"]
            for it in prio1:
                p1_lines.append(it["text"])
            blocks.append("\n".join(p1_lines))
        for it in prio2:
            blocks.append(f"## {it['title']}\n{it['text']}")

        full_text = "\n\n".join(blocks).strip()
        full_bytes = _utf8_len(full_text)

        if full_bytes <= budget:
            self._last_emit_count = len(self._items)
            self._last_emit_text = full_text
            self._last_emit_handle = ""
            return {"text": full_text, "bytes": full_bytes, "spilled": False, "handle": ""}

        # Spill FULL verbatim evidence to ace_handles -> @h:xx
        handle_id = _HANDLE_STORE.spill_put(self._broker.root_cid, full_text)
        footer = f"\n\n... [SPILLED {full_bytes}B -> {handle_id}; retrieve via H.get('{handle_id}') or ace_vm --read-handle {handle_id}]"
        footer_bytes = _utf8_len(footer)
        avail = max(128, budget - footer_bytes)

        # Head-preserving priority assembly up to `avail` UTF-8 bytes
        out_parts: list[str] = []
        used = 0
        for blk in blocks:
            sep = "\n\n" if out_parts else ""
            cand = sep + blk
            cand_b = _utf8_len(cand)
            if used + cand_b <= avail:
                out_parts.append(cand)
                used += cand_b
            else:
                rem = avail - used - _utf8_len(sep)
                if rem > 64:
                    sliced = _utf8_truncate_head(blk, rem)
                    # Prefer clean newline boundary if it keeps >= 70% of slice
                    nl = sliced.rfind("\n")
                    if nl > int(len(sliced) * 0.7):
                        sliced = sliced[:nl]
                    out_parts.append(sep + sliced)
                break

        result = "".join(out_parts) + footer
        # Mathematical hard guarantee: len(result.encode("utf-8")) <= budget
        if _utf8_len(result) > budget:
            head_max = max(0, budget - footer_bytes)
            result = _utf8_truncate_head("".join(out_parts), head_max) + footer
            if _utf8_len(result) > budget:
                result = _utf8_truncate_head(result, budget)

        self._last_emit_count = len(self._items)
        self._last_emit_text = result
        self._last_emit_handle = handle_id
        return {"text": result, "bytes": _utf8_len(result), "spilled": True, "handle": handle_id}


# ============================================================================
# MULTI-LANGUAGE CONTEXT-WINDOW ERROR PARSER FOR P.verify_and_diagnose
# ============================================================================

_ERR_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # Python pytest FAILED summary: FAILED tests/test_a.py::TestCls::test_fn - AssertionError: ...
    ("pytest_failed", re.compile(r"^\s*FAILED\s+([^\s:]+?\.py)(?:::([^\s]+))?(?:\s+-\s+(.+))?")),
    # Python traceback: File "path.py", line 123, in fn
    ("python_tb", re.compile(r'File\s+"([^"]+)",\s+line\s+(\d+)(?:,\s+in\s+([^\s]+))?')),
    # TypeScript paren: src/a.ts(123,4): error TS2345: ... (MUST precede MSVC regex!)
    ("ts_paren", re.compile(r"([^\s:()]+?\.[tj]sx?)\((\d+),\d+\):\s*error\s+(TS\d+:.*)")),
    # TypeScript colon: src/a.ts:123:4 - error TS2345: ...
    ("ts_colon", re.compile(r"([^\s:()]+?\.[tj]sx?):(\d+):\d+\s*-\s*error\s+(TS\d+:.*)")),
    # MSVC: path\file.cpp(123): error C2065: ... or file.cpp(123,4): error ...
    ("msvc", re.compile(r"([A-Za-z]:\\[^(\r\n]+|[^\s:()]+?\.[A-Za-z0-9_]+)\((\d+)(?:,\d+)?\)\s*:\s*(?:fatal\s+)?error\b(.*)", re.IGNORECASE)),
    # Rust: --> src/lib.rs:123:10
    ("rust", re.compile(r"-->\s+([^\s:]+):(\d+):(\d+)")),
    # Java stacktrace: at pkg.Cls.meth(File.java:123)
    ("java_stack", re.compile(r"\bat\s+[A-Za-z0-9_.$]+\(([^():\s]+\.java):(\d+)\)")),
    # Generic GCC/Clang/Java/Gradle/pytest/Go/TS colon: path/file.ext:123[:col]: error/AssertionError/...
    ("colon_diag", re.compile(
        r"(?:^|\s)([A-Za-z]:\\[^\s:]+|[^\s:]+?\.(?:py|java|kt|kts|c|h|cc|cpp|cxx|hpp|rs|go|ts|tsx|js|jsx|cs|lua|glsl|vert|frag|comp)):(\d+)(?::\d+)?:\s*(.+)"
    )),
]

_RUST_ERR_HDR_RE = re.compile(r"^\s*(error(?:\[E\d+\])?|warning(?:\[[^\]]+\])?):\s+(.+)")
_RUST_HELP_RE = re.compile(r"^\s*(?:=\s*)?(help|note):\s+(.+)")
_JAVA_CTX_RE = re.compile(r"^\s*(symbol|location)\s*:\s*(.+)")
_GO_FAIL_TEST_RE = re.compile(r"^\s*---\s*FAIL:\s+([^\s(]+)")
_STDLIB_FRAME_RE = re.compile(r"(?i)(?:site-packages|dist-packages|\\lib\\python|/lib/python|unittest[/\\]|_pytest[/\\]|pluggy[/\\])")

_BLOCK_HDR_RE = re.compile(
    r"^\s*(?:case\s+.+:|default\s*:|switch\s*\(|if\s*[\(\s]|elif\s+|else\s*[:{]|for\s*[\(\s]|while\s*[\(\s]|match\s+|catch\s*\(|except\b|try\s*[:{]|def\s+|class\s+)"
)


def _extract_error_sites(output_text: str) -> list[tuple[str, int, str]]:
    """Extract unique (raw_path, line_no, detail) error sites with multi-language context-window enrichment.

    Supports Python/pytest (repo-local frames prioritized over site-packages/stdlib),
    Rust/cargo (`error[E####]` above `-->` + `help:`/`note:` below), Java/javac/gradle
    (`symbol:`/`location:` below), C/C++ MSVC/clang/gcc, TypeScript (`TS####` paren/colon +
    indented continuation), and Go (`--- FAIL: TestName` + `file_test.go:N:`).
    """
    repo_sites: list[tuple[str, int, str]] = []
    ext_sites: list[tuple[str, int, str]] = []
    seen: set[tuple[str, int]] = set()
    lines = output_text.splitlines()
    active_go_test = ""

    for idx, ln in enumerate(lines):
        m_go = _GO_FAIL_TEST_RE.match(ln)
        if m_go:
            active_go_test = m_go.group(1).strip()
            continue

        for tag, rx in _ERR_PATTERNS:
            m = rx.search(ln)
            if not m:
                continue

            if tag == "pytest_failed":
                raw_p = m.group(1).strip()
                node_s = (m.group(2) or "").strip()
                reason_s = (m.group(3) or "").strip()
                # Check if already captured with exact line number; else emit line 1 placeholder with full test info
                if any(k[0] == raw_p.replace("\\", "/").lower() for k in seen):
                    break
                detail = f"FAILED {raw_p}" + (f"::{node_s}" if node_s else "") + (f" - {reason_s}" if reason_s else "")
                key = (raw_p.replace("\\", "/").lower(), 1)
                seen.add(key)
                repo_sites.append((raw_p, 1, detail[:280]))
                break

            raw_p = m.group(1).strip()
            try:
                line_no = int(m.group(2))
            except ValueError:
                continue
            detail = ln.strip()[:220]

            if tag == "rust":
                hdr_msg = ""
                for back in range(1, 4):
                    if idx - back >= 0:
                        mh = _RUST_ERR_HDR_RE.match(lines[idx - back])
                        if mh:
                            hdr_msg = f"{mh.group(1)}: {mh.group(2).strip()}"
                            break
                notes: list[str] = []
                for fwd in range(1, 6):
                    if idx + fwd < len(lines):
                        fl = lines[idx + fwd]
                        if _RUST_ERR_HDR_RE.match(fl) or "-->" in fl:
                            break
                        mn = _RUST_HELP_RE.match(fl)
                        if mn:
                            notes.append(f"{mn.group(1)}: {mn.group(2).strip()[:100]}")
                            if len(notes) >= 2:
                                break
                parts_r = [p for p in (hdr_msg, f"@ {raw_p}:{line_no}:{m.group(3)}", "; ".join(notes)) if p]
                detail = " | ".join(parts_r)[:320]
            elif tag in ("ts_paren", "ts_colon"):
                cont: list[str] = []
                for fwd in range(1, 4):
                    if idx + fwd < len(lines):
                        fl = lines[idx + fwd]
                        if fl.startswith(("  ", "\t")) and fl.strip():
                            cont.append(fl.strip()[:120])
                        else:
                            break
                if cont:
                    detail = f"{detail} | {' '.join(cont)}"[:320]
            elif tag == "python_tb":
                ctx_bits: list[str] = []
                if idx + 1 < len(lines) and lines[idx + 1].strip():
                    ctx_bits.append(lines[idx + 1].strip()[:140])
                # Look forward up to 6 lines for final Exception line if this is the innermost frame
                if idx + 2 < len(lines):
                    nxt2 = lines[idx + 2].strip()
                    if nxt2 and not nxt2.startswith("File ") and ":" in nxt2 and not nxt2.startswith("^"):
                        ctx_bits.append(nxt2[:140])
                if ctx_bits:
                    detail = f"{detail} | {' | '.join(ctx_bits)}"[:320]
            elif tag == "colon_diag":
                if raw_p.lower().endswith(".java"):
                    j_bits: list[str] = []
                    for fwd in range(1, 5):
                        if idx + fwd < len(lines):
                            mj = _JAVA_CTX_RE.match(lines[idx + fwd])
                            if mj:
                                j_bits.append(f"{mj.group(1)}: {mj.group(2).strip()[:100]}")
                    if j_bits:
                        detail = f"{detail} | {'; '.join(j_bits)}"[:320]
                elif raw_p.lower().endswith(".go") and active_go_test:
                    detail = f"[{active_go_test}] {detail}"[:320]
                elif raw_p.lower().endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hpp")):
                    for fwd in range(1, 3):
                        if idx + fwd < len(lines) and "note:" in lines[idx + fwd]:
                            detail = f"{detail} | {lines[idx + fwd].strip()[:120]}"[:320]
                            break

            key = (raw_p.replace("\\", "/").lower(), line_no)
            if key not in seen:
                seen.add(key)
                if tag == "python_tb" and _STDLIB_FRAME_RE.search(raw_p):
                    ext_sites.append((raw_p, line_no, detail))
                else:
                    repo_sites.append((raw_p, line_no, detail))
            break

    return repo_sites + ext_sites


# ============================================================================
# AntiLimity v0.1.4 HARDENED PATH-JAIL, ATOMIC PATCH+VERIFY & SAFE READ-ONLY GUEST `G`
# ============================================================================

_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_WIN_RESERVED_NAMES = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})
_FORBIDDEN_SHELL_EXES = frozenset({
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "bash", "bash.exe", "sh", "sh.exe", "zsh", "wsl", "wsl.exe",
    "wscript", "wscript.exe", "cscript", "cscript.exe", "mshta", "mshta.exe",
    "rundll32", "rundll32.exe", "reg", "reg.exe", "schtasks", "schtasks.exe",
    "certutil", "certutil.exe", "bitsadmin", "bitsadmin.exe",
})
_SHELL_META_RE = re.compile(r"(&&|\|\||[;|&><`\r\n]|\$\()")

_ALLOWED_PYTHON_EXES = frozenset({"python", "python3", "python.exe"})
_ALLOWED_PYTHON_MODULES = frozenset({"unittest", "pytest", "py_compile"})
_ALLOWED_JAVAC_EXES = frozenset({"javac", "javac.exe"})
_ALLOWED_CARGO_EXES = frozenset({"cargo", "cargo.exe"})
_ALLOWED_GO_EXES = frozenset({"go", "go.exe"})
_ALLOWED_NPM_EXES = frozenset({"npm", "npm.cmd"})
_ALLOWED_TSC_EXES = frozenset({"tsc", "tsc.cmd", "tsc.exe"})
_ALLOWED_DOTNET_EXES = frozenset({"dotnet", "dotnet.exe"})

_UNITTEST_BOOL_FLAGS = frozenset({"-v", "--verbose", "-f", "--failfast", "-b", "--buffer", "-c", "--catch"})
_UNITTEST_PATH_FLAGS = frozenset({"-s", "-t", "--start-directory", "--top-level-directory"})
_UNITTEST_PATTERN_FLAGS = frozenset({"-k", "-p", "--pattern"})

_PYTEST_BOOL_FLAGS = frozenset({"-q", "-v", "-vv", "-x", "--no-header", "--color=no"})
_PYTEST_TB_MODES = frozenset({"--tb=auto", "--tb=long", "--tb=short", "--tb=line", "--tb=native", "--tb=no"})

_GO_TEST_BOOL_FLAGS = frozenset({"-v", "-short", "-race"})
_GO_VET_BOOL_FLAGS = frozenset({"-v", "-n", "-x", "-json", "-race", "-all"})
_GO_TAGS_RE = re.compile(r"^[A-Za-z0-9_,.-]+$")
_CARGO_SAFE_FLAGS = frozenset({
    "--quiet", "-q", "--verbose", "-v", "--locked", "--offline", "--frozen",
    "--workspace", "--all-targets", "--all-features", "--no-default-features",
    "--lib", "--bins", "--tests", "--examples", "--no-fail-fast",
    "--message-format=short", "--message-format=human", "--message-format=json",
})
_CARGO_PKG_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_CARGO_FEAT_RE = re.compile(r"^[A-Za-z0-9_.,:-]+$")
_CARGO_CLIPPY_LINT_RE = re.compile(r"^[A-Za-z0-9_:-]+$")
_TSC_SAFE_FLAGS = frozenset({
    "--noEmit", "--pretty", "--strict", "--skipLibCheck",
    "--noUnusedLocals", "--noUnusedParameters",
})
_DOTNET_BOOL_FLAGS = frozenset({"--no-restore", "--no-build", "--nologo", "--blame"})
_DOTNET_CONFIGS = frozenset({"Debug", "Release"})
_DOTNET_VERBOSITIES = frozenset({"q", "quiet", "m", "minimal", "n", "normal", "d", "detailed"})
_DOTNET_FILTER_RE = re.compile(r"^[A-Za-z0-9_.=~-]+$")

_NPM_SCRIPT_RE = re.compile(r"^[A-Za-z0-9:_-]+$")
_CARGO_TEST_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_:.-]*$")
_GO_TIMEOUT_RE = re.compile(r"^(?:0|\d+(?:ns|us|\u00b5s|ms|s|m|h)(?:\d+(?:ns|us|\u00b5s|ms|s|m|h))*)$")
_BATCH_META_CHARS = ("%", "!", "^")


def _is_reparse_or_link(path: str | Path) -> bool:
    """Delegate to Track F0 canonical fail-closed ace_common.is_reparse_or_link."""
    return ace_common.is_reparse_or_link(path)


def _is_subpath_norm(child: str, parent: str) -> bool:
    c = os.path.normcase(os.path.abspath(child)).rstrip("\\/")
    p = os.path.normcase(os.path.abspath(parent)).rstrip("\\/")
    if not c or not p:
        return False
    return c == p or c.startswith(p + os.sep) or c.startswith(p + "/")


def _is_realpath_under(path: str | Path, real_root: str) -> bool:
    try:
        rp = os.path.normcase(os.path.realpath(str(path))).rstrip("\\/")
        rr = os.path.normcase(real_root).rstrip("\\/")
        if not rp or not rr:
            return False
        return rp == rr or rp.startswith(rr + os.sep) or rp.startswith(rr + "/")
    except OSError:
        return False


def _norm_tombstone_key(rel: str) -> str:
    """Normalize tombstone relative path; case-folded and Win32 trailing dots/spaces stripped on Windows NTFS."""
    s = str(rel).replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    s = s.lstrip("/")
    if os.name == "nt":
        parts: list[str] = []
        for p in s.split("/"):
            if not p or p == ".":
                continue
            if p == "..":
                parts.append(p)
            else:
                cleaned = p.rstrip(". ")
                if cleaned:
                    parts.append(cleaned)
        return "/".join(parts).lower()
    return s


def _validate_jailed_path(raw_path: str, active_root: Path, *, allow_root: bool = False) -> tuple[Path, str]:
    """Validate path strictly inside active_root; reject trailing slash on file paths, tilde, drive-relative, ADS, '..', reserved names, symlinks & junctions."""
    s = str(raw_path or "").strip()
    ok_safe, safe_reason = ace_common.validate_safe_rel_or_abs_path(s, allow_abs=True, reject_tilde=True)
    if not ok_safe:
        raise PermissionError(f"PATH_JAIL_VIOLATION: {safe_reason} rejected: {raw_path!r}")
    if not allow_root and s.endswith(("/", "\\")):
        raise PermissionError(f"PATH_JAIL_VIOLATION: trailing slash rejected for file path: {raw_path!r}")

    if len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        if len(s) == 2 or s[2] not in ("\\", "/"):
            raise PermissionError(f"PATH_JAIL_VIOLATION: drive-relative path rejected: {raw_path!r}")
        remainder = s[2:]
    else:
        remainder = s

    if ":" in remainder:
        raise PermissionError(f"PATH_JAIL_VIOLATION: NTFS ADS rejected: {raw_path!r}")

    segs = [seg for seg in re.split(r"[\\/]+", remainder) if seg]
    for seg in segs:
        if seg == "..":
            raise PermissionError(f"PATH_JAIL_VIOLATION: parent traversal '..' rejected: {raw_path!r}")
        stem = seg.split(".", 1)[0].rstrip(" ").lower()
        if stem in _WIN_RESERVED_NAMES:
            raise PermissionError(f"PATH_JAIL_VIOLATION: reserved device name rejected: {raw_path!r}")

    root_abs = os.path.abspath(str(active_root))
    real_root = os.path.realpath(root_abs)
    if os.path.isabs(s):
        cand_abs = os.path.abspath(s)
    else:
        cand_abs = os.path.abspath(os.path.join(root_abs, s))

    if not _is_subpath_norm(cand_abs, root_abs):
        raise PermissionError(f"PATH_JAIL_VIOLATION: '{raw_path}' escapes jail '{active_root}'")

    rel_native = os.path.relpath(cand_abs, root_abs)
    if rel_native in (".", ""):
        if not allow_root:
            raise PermissionError(f"PATH_JAIL_VIOLATION: cannot target jail root directly: {raw_path!r}")
        return Path(cand_abs), "."

    rel_posix = rel_native.replace("\\", "/")
    rel_parts = rel_posix.split("/")
    if any(part in ("", ".", "..") for part in rel_parts):
        raise PermissionError(f"PATH_JAIL_VIOLATION: invalid relative path '{rel_posix}'")

    cur = root_abs
    for part in rel_parts:
        cur = os.path.join(cur, part)
        if _is_reparse_or_link(cur):
            raise PermissionError(f"PATH_JAIL_VIOLATION: symlink/junction/reparse rejected: '{raw_path}'")

    if not _is_realpath_under(cand_abs, real_root):
        raise PermissionError(f"PATH_JAIL_VIOLATION: realpath of '{raw_path}' escapes '{real_root}'")

    return Path(cand_abs), rel_posix


def _split_lines_exact(text: str) -> list[tuple[str, str]]:
    """Split strictly on '\\r\\n' and '\\n' ONLY (NEVER splits \\x0c, \\v, \\u2028, \\u2029)."""
    if text == "":
        return []
    parts: list[tuple[str, str]] = []
    pos = 0
    n = len(text)
    while pos < n:
        nl = text.find("\n", pos)
        if nl == -1:
            parts.append((text[pos:], ""))
            break
        if nl > pos and text[nl - 1] == "\r":
            parts.append((text[pos : nl - 1], "\r\n"))
        else:
            parts.append((text[pos:nl], "\n"))
        pos = nl + 1
    return parts


def _split_replacement_lines(repl: str) -> list[str]:
    """Split replacement text strictly on '\\r\\n' / '\\n'; replace='' yields [''] (1 blank line)."""
    if repl == "":
        return [""]
    body = repl
    if body.endswith("\r\n"):
        body = body[:-2]
    elif body.endswith("\n"):
        body = body[:-1]
    if body == "":
        return [""]
    return re.split(r"\r\n|\n", body)


def _atomic_write_bytes(fp: Path, data: bytes) -> None:
    """Write bytes atomically via same-directory temp file + fsync + os.replace()."""
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(fp.parent),
            prefix=f".{fp.name}.",
            suffix=".ace_tmp",
            delete=False,
        ) as fh:
            tmp_path = fh.name
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, str(fp))
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _check_path_ancestors_in_jail(
    cand_abs: str,
    root_abs: str,
    real_root: str,
    orig_tok: str,
) -> None:
    """Verify cand_abs stays inside root_abs AND check _is_reparse_or_link + realpath on EVERY existing ancestor."""
    if not _is_subpath_norm(cand_abs, root_abs):
        raise PermissionError(f"CMD_JAIL_VIOLATION: path escapes jail in arg {orig_tok!r}")
    rel_native = os.path.relpath(cand_abs, root_abs)
    if rel_native in (".", ""):
        return
    cur = root_abs
    for part in rel_native.replace("\\", "/").split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            raise PermissionError(f"CMD_JAIL_VIOLATION: parent traversal '..' in arg {orig_tok!r}")
        cur = os.path.join(cur, part)
        if os.path.lexists(cur):
            if _is_reparse_or_link(cur) or not _is_realpath_under(cur, real_root):
                raise PermissionError(
                    f"CMD_JAIL_VIOLATION: symlink/junction/reparse ancestor rejected in arg {orig_tok!r}"
                )
    if os.path.lexists(cand_abs) and not _is_realpath_under(cand_abs, real_root):
        raise PermissionError(f"CMD_JAIL_VIOLATION: realpath escapes jail in arg {orig_tok!r}")


def _is_inside_any_root(
    path_str: str,
    root_abs: str,
    real_root: str,
    repo_abs: str | None = None,
    real_repo: str | None = None,
) -> bool:
    if _is_subpath_norm(path_str, root_abs) or _is_realpath_under(path_str, real_root):
        return True
    if repo_abs and real_repo:
        if _is_subpath_norm(path_str, repo_abs) or _is_realpath_under(path_str, real_repo):
            return True
    return False


def _resolve_bare_exe_on_path(
    exe_low: str,
    root_abs: str,
    real_root: str,
    repo_abs: str | None = None,
    real_repo: str | None = None,
) -> str | None:
    """Resolve bare allowlisted executable strictly against absolute system PATH dirs outside active_root/repo_root."""
    raw_path = os.environ.get("PATH", "")
    if not raw_path:
        return None
    if os.name == "nt":
        if exe_low.endswith((".exe", ".cmd", ".bat")):
            cand_names: tuple[str, ...] = (exe_low,)
        elif exe_low in ("npm", "tsc"):
            cand_names = (exe_low + ".exe", exe_low + ".cmd")
        else:
            cand_names = (exe_low + ".exe",)
    else:
        cand_names = (exe_low,)

    for entry in raw_path.split(os.pathsep):
        d = entry.strip().strip('"')
        if not d or d in (".", "..") or not os.path.isabs(d):
            continue
        if _is_inside_any_root(d, root_abs, real_root, repo_abs, real_repo):
            continue
        if not os.path.isdir(d):
            continue
        for cname in cand_names:
            cand = os.path.join(d, cname)
            if not os.path.isfile(cand):
                continue
            if os.name != "nt" and not os.access(cand, os.X_OK):
                continue
            cand_abs = os.path.abspath(cand)
            if _is_inside_any_root(cand_abs, root_abs, real_root, repo_abs, real_repo):
                continue
            return cand_abs
    return None


def _classify_cmd_exe(
    exe_tok: str,
    root_abs: str,
    real_root: str,
    repo_abs: str | None = None,
    real_repo: str | None = None,
) -> tuple[str, str | None, str]:
    """Validate tokens[0] syntax & allowlist. Returns (family, resolved_if_sys_exe, bare_exe_low)."""
    if "\x00" in exe_tok or _SHELL_META_RE.search(exe_tok) or any(ch in exe_tok for ch in _BATCH_META_CHARS):
        raise PermissionError(f"CMD_JAIL_VIOLATION: metacharacter in executable {exe_tok!r}")
    if ".." in exe_tok:
        raise PermissionError(f"CMD_JAIL_VIOLATION: '..' in executable {exe_tok!r}")

    has_path_sep_or_drive = ("/" in exe_tok) or ("\\" in exe_tok) or (":" in exe_tok) or os.path.isabs(exe_tok)
    if has_path_sep_or_drive:
        sys_exe = sys.executable or ""
        if not sys_exe or not os.path.isfile(exe_tok):
            raise PermissionError(f"CMD_JAIL_VIOLATION: path-qualified executable rejected: {exe_tok!r}")
        real_tok = os.path.realpath(exe_tok)
        real_sys = os.path.realpath(sys_exe)
        if os.path.normcase(real_tok) != os.path.normcase(real_sys):
            raise PermissionError(
                f"CMD_JAIL_VIOLATION: path separator/drive prefix rejected in executable {exe_tok!r} (only exact sys.executable allowed)"
            )
        if _is_inside_any_root(exe_tok, root_abs, real_root, repo_abs, real_repo) or _is_inside_any_root(
            sys_exe, root_abs, real_root, repo_abs, real_repo
        ):
            raise PermissionError(f"CMD_JAIL_VIOLATION: executable inside jail/repo rejected: {exe_tok!r}")
        resolved = (
            os.path.abspath(sys_exe)
            if os.path.normcase(os.path.abspath(exe_tok)) == os.path.normcase(os.path.abspath(sys_exe))
            else real_sys
        )
        return "python", resolved, "python.exe"

    exe_low = exe_tok.lower()
    if exe_low in _FORBIDDEN_SHELL_EXES:
        raise PermissionError(f"CMD_JAIL_VIOLATION: shell interpreter '{exe_low}' is forbidden")
    if exe_low in _ALLOWED_PYTHON_EXES:
        return "python", None, exe_low
    if exe_low in _ALLOWED_JAVAC_EXES:
        return "javac", None, exe_low
    if exe_low in _ALLOWED_CARGO_EXES:
        return "cargo", None, exe_low
    if exe_low in _ALLOWED_GO_EXES:
        return "go", None, exe_low
    if exe_low in _ALLOWED_NPM_EXES:
        return "npm", None, exe_low
    if exe_low in _ALLOWED_TSC_EXES:
        return "tsc", None, exe_low
    if exe_low in _ALLOWED_DOTNET_EXES:
        return "dotnet", None, exe_low
    raise PermissionError(f"CMD_JAIL_VIOLATION: executable {exe_tok!r} is not in positive verification allowlist")


def _validate_and_split_cmd(
    cmd: list[str] | str,
    active_root: Path,
    repo_root: Path | None = None,
) -> list[str]:
    """Parse cmd with shell=False and enforce STRICT POSITIVE UNCLUSTERED ALLOWLIST + PATH-pinned exe resolution."""
    root_abs = os.path.abspath(str(active_root))
    real_root = os.path.realpath(root_abs)
    repo_abs = os.path.abspath(str(repo_root)) if repo_root is not None else None
    real_repo = os.path.realpath(repo_abs) if repo_abs is not None else None
    raw_str_input: str | None = None

    if isinstance(cmd, str):
        raw = cmd.strip()
        if not raw:
            raise ValueError("Empty cmd")
        if "\x00" in raw or _SHELL_META_RE.search(raw):
            raise PermissionError(f"CMD_JAIL_VIOLATION: shell metacharacters/redirections blocked in {raw!r}")
        raw_str_input = raw
        tokens = shlex.split(raw, posix=(os.name != "nt"))
        if os.name == "nt":
            cleaned: list[str] = []
            for t in tokens:
                if len(t) >= 2 and ((t[0] == '"' and t[-1] == '"') or (t[0] == "'" and t[-1] == "'")):
                    t = t[1:-1]
                cleaned.append(t)
            tokens = cleaned
    elif isinstance(cmd, (list, tuple)):
        tokens = [str(x) for x in cmd]
    else:
        raise ValueError("cmd must be str or list[str]")

    if not tokens or not tokens[0].strip():
        raise ValueError("Empty cmd argv")

    exe_tok = tokens[0]
    if ace_common.has_tilde_prefix(exe_tok):
        raise PermissionError(f"CMD_JAIL_VIOLATION: tilde '~' executable rejected: {exe_tok!r}")
    family, resolved_exe, bare_exe_low = _classify_cmd_exe(exe_tok, root_abs, real_root, repo_abs, real_repo)

    for tok in tokens[1:]:
        if "\x00" in tok or _SHELL_META_RE.search(tok):
            raise PermissionError(f"CMD_JAIL_VIOLATION: shell metacharacter in arg {tok!r}")
        if ace_common.has_tilde_prefix(tok):
            raise PermissionError(f"CMD_JAIL_VIOLATION: tilde '~' prefix rejected in arg {tok!r}")
        if "=" in tok:
            _, _eq_val = tok.split("=", 1)
            if ace_common.has_tilde_prefix(_eq_val):
                raise PermissionError(f"CMD_JAIL_VIOLATION: tilde '~' prefix rejected in flag value {tok!r}")

    def _check_arg_path_val(val: str, orig_tok: str) -> None:
        if not val:
            raise PermissionError(f"CMD_JAIL_VIOLATION: empty path arg in {orig_tok!r}")
        if "\x00" in val or _SHELL_META_RE.search(val):
            raise PermissionError(f"CMD_JAIL_VIOLATION: shell operator/redirection in arg {orig_tok!r}")
        if "~" in val:
            raise PermissionError(f"CMD_JAIL_VIOLATION: tilde '~' rejected in path arg {orig_tok!r}")
        if ".." in val:
            raise PermissionError(f"CMD_JAIL_VIOLATION: parent traversal '..' in arg {orig_tok!r}")
        if val.startswith("\\\\?\\") or val.startswith("\\\\.\\") or val.startswith("//?/") or val.startswith("//./"):
            raise PermissionError(f"CMD_JAIL_VIOLATION: device path rejected in arg {orig_tok!r}")
        if len(val) >= 2 and val[0].isalpha() and val[1] == ":" and (len(val) == 2 or val[2] not in ("\\", "/")):
            raise PermissionError(f"CMD_JAIL_VIOLATION: drive-relative path in arg {orig_tok!r}")
        rem_part = val[2:] if (len(val) >= 2 and val[0].isalpha() and val[1] == ":") else val
        if ":" in rem_part:
            raise PermissionError(f"CMD_JAIL_VIOLATION: ADS/colon path in arg {orig_tok!r}")
        if rem_part not in (".", "./") and ace_common.has_unsafe_win_name_or_ads(rem_part):
            raise PermissionError(f"CMD_JAIL_VIOLATION: unsafe Windows reserved name or ADS in arg {orig_tok!r}")
        if val.startswith("\\\\") or val.startswith("//"):
            _check_path_ancestors_in_jail(os.path.abspath(val), root_abs, real_root, orig_tok)
        elif (len(val) >= 3 and val[0].isalpha() and val[1] == ":" and val[2] in ("\\", "/")) or (
            val.startswith("/") and len(val) > 1
        ):
            _check_path_ancestors_in_jail(os.path.abspath(val), root_abs, real_root, orig_tok)
        else:
            cand_abs = os.path.abspath(os.path.join(root_abs, val))
            _check_path_ancestors_in_jail(cand_abs, root_abs, real_root, orig_tok)

    def _check_dotted_py_module_in_jail(mod_tok: str, orig_tok: str) -> None:
        _check_arg_path_val(mod_tok, orig_tok)
        if "/" in mod_tok or "\\" in mod_tok:
            return
        if mod_tok.startswith(".") or mod_tok.endswith("."):
            raise PermissionError(f"CMD_JAIL_VIOLATION: invalid dotted module spec {orig_tok!r}")
        parts = mod_tok.split(".")
        if any(not p or p == ".." for p in parts):
            raise PermissionError(f"CMD_JAIL_VIOLATION: invalid dotted module spec {orig_tok!r}")
        for k in range(1, len(parts) + 1):
            pref = parts[:k]
            cand_dir = os.path.abspath(os.path.join(root_abs, *pref))
            _check_path_ancestors_in_jail(cand_dir, root_abs, real_root, orig_tok)
            for ext in (".py", ".pyc", ".pyd", ".so"):
                cand_mod = os.path.abspath(os.path.join(root_abs, *pref[:-1], pref[-1] + ext))
                _check_path_ancestors_in_jail(cand_mod, root_abs, real_root, orig_tok)
            cand_init = os.path.abspath(os.path.join(root_abs, *pref, "__init__.py"))
            _check_path_ancestors_in_jail(cand_init, root_abs, real_root, orig_tok)

    def _check_filter_val(val: str, flag_tok: str, allow_spaces: bool = False) -> None:
        if not val or val.startswith("-"):
            raise PermissionError(f"CMD_JAIL_VIOLATION: invalid value {val!r} for {flag_tok!r}")
        if ".." in val or "/" in val or "\\" in val or ":" in val or any(ch in val for ch in _BATCH_META_CHARS):
            raise PermissionError(f"CMD_JAIL_VIOLATION: unsafe filter value {val!r} for {flag_tok!r}")
        if not allow_spaces and any(ch.isspace() for ch in val):
            raise PermissionError(f"CMD_JAIL_VIOLATION: whitespace rejected in value {val!r} for {flag_tok!r}")

    unittest_has_explicit_target = False
    if family == "python":
        if len(tokens) < 3 or tokens[1] != "-m" or tokens[2] not in _ALLOWED_PYTHON_MODULES:
            raise PermissionError(
                f"CMD_JAIL_VIOLATION: python verification MUST be 'python -m {{unittest,pytest,py_compile}}', got {tokens[1:3]!r}"
            )
        py_mod = tokens[2]
        args = tokens[3:]
        if py_mod == "unittest":
            unittest_is_discover = False
            i = 0
            if i < len(args) and args[i] == "discover":
                unittest_is_discover = True
                i += 1
            while i < len(args):
                tok = args[i]
                if tok in _UNITTEST_BOOL_FLAGS:
                    i += 1
                    continue
                if tok in _UNITTEST_PATH_FLAGS:
                    if i + 1 >= len(args):
                        raise PermissionError(f"CMD_JAIL_VIOLATION: missing path value for {tok!r}")
                    val = args[i + 1]
                    if val.startswith("-"):
                        raise PermissionError(f"CMD_JAIL_VIOLATION: flag-like path value {val!r} for {tok!r}")
                    _check_arg_path_val(val, val)
                    i += 2
                    continue
                if tok.startswith(("--start-directory=", "--top-level-directory=")):
                    _, val = tok.split("=", 1)
                    _check_arg_path_val(val, tok)
                    i += 1
                    continue
                if tok in _UNITTEST_PATTERN_FLAGS:
                    if i + 1 >= len(args):
                        raise PermissionError(f"CMD_JAIL_VIOLATION: missing value for {tok!r}")
                    _check_filter_val(args[i + 1], tok, allow_spaces=False)
                    i += 2
                    continue
                if tok.startswith("--pattern="):
                    _, val = tok.split("=", 1)
                    _check_filter_val(val, "--pattern", allow_spaces=False)
                    i += 1
                    continue
                if tok.startswith("-"):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: flag {tok!r} is not in unittest positive allowlist")
                _check_dotted_py_module_in_jail(tok, tok)
                if not unittest_is_discover:
                    unittest_has_explicit_target = True
                i += 1
        elif py_mod == "pytest":
            i = 0
            while i < len(args):
                tok = args[i]
                if tok in _PYTEST_BOOL_FLAGS or tok in _PYTEST_TB_MODES or re.fullmatch(r"--maxfail=\d+", tok):
                    i += 1
                    continue
                if tok == "-k":
                    if i + 1 >= len(args):
                        raise PermissionError("CMD_JAIL_VIOLATION: missing value for pytest '-k'")
                    _check_filter_val(args[i + 1], "-k", allow_spaces=True)
                    i += 2
                    continue
                if tok.startswith("-"):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: flag {tok!r} is not in pytest positive allowlist")
                file_part, sep, node_part = tok.partition("::")
                _check_dotted_py_module_in_jail(file_part, tok)
                if sep:
                    if not node_part or ".." in node_part or "/" in node_part or "\\" in node_part:
                        raise PermissionError(f"CMD_JAIL_VIOLATION: unsafe pytest node id in {tok!r}")
                    for seg in node_part.split("::"):
                        if not seg or not re.fullmatch(r"[A-Za-z0-9_.\[\]\-,]+", seg):
                            raise PermissionError(f"CMD_JAIL_VIOLATION: unsafe pytest node id segment in {tok!r}")
                i += 1
        elif py_mod == "py_compile":
            if not args:
                raise PermissionError("CMD_JAIL_VIOLATION: py_compile requires at least one in-jail .py file")
            for tok in args:
                if tok.startswith("-"):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: flags are forbidden in py_compile: {tok!r}")
                if not tok.lower().endswith(".py"):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: py_compile only accepts .py files: {tok!r}")
                _check_arg_path_val(tok, tok)

    elif family == "javac":
        args = tokens[1:]
        for _t in args:
            if _t.startswith("@"):
                raise PermissionError(f"CMD_JAIL_VIOLATION: javac @argfile blocked anywhere: {_t!r}")
        has_proc_none = False
        java_files = 0
        i = 0
        while i < len(args):
            tok = args[i]
            if tok.startswith("@"):
                raise PermissionError(f"CMD_JAIL_VIOLATION: javac @argfile blocked: {tok!r}")
            if tok == "-proc:none":
                has_proc_none = True
                i += 1
                continue
            if tok == "--release":
                if i + 1 >= len(args) or not re.fullmatch(r"\d+", args[i + 1]):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: javac --release requires digits, got {args[i:i+2]!r}")
                i += 2
                continue
            if tok.startswith("--release="):
                _, val = tok.split("=", 1)
                if not re.fullmatch(r"\d+", val):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: javac --release requires digits: {tok!r}")
                i += 1
                continue
            if tok == "-d":
                if i + 1 >= len(args) or args[i + 1].startswith("-"):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: javac -d requires in-jail dir: {args[i:i+2]!r}")
                _check_arg_path_val(args[i + 1], args[i + 1])
                i += 2
                continue
            if tok.startswith("-"):
                raise PermissionError(f"CMD_JAIL_VIOLATION: flag {tok!r} is not in javac positive allowlist")
            if not tok.lower().endswith(".java"):
                raise PermissionError(f"CMD_JAIL_VIOLATION: javac only accepts .java source files: {tok!r}")
            _check_arg_path_val(tok, tok)
            java_files += 1
            i += 1
        if not has_proc_none:
            raise PermissionError("CMD_JAIL_VIOLATION: javac verification MUST include '-proc:none'")
        if java_files == 0:
            raise PermissionError("CMD_JAIL_VIOLATION: javac requires at least one in-jail .java file")

    elif family == "cargo":
        if len(tokens) < 2 or tokens[1] not in ("check", "test", "clippy"):
            raise PermissionError(
                f"CMD_JAIL_VIOLATION: cargo verification MUST be 'cargo {{check,test,clippy}}', got {tokens[1:2]!r}"
            )
        cargo_sub = tokens[1]
        c_args = tokens[2:]
        seen_dd = False
        i_c = 0
        while i_c < len(c_args):
            tok = c_args[i_c]
            if ".." in tok or tok.startswith(("@", "/")):
                raise PermissionError(f"CMD_JAIL_VIOLATION: disallowed cargo arg {tok!r}")
            is_drive_rel = len(tok) >= 2 and tok[0].isalpha() and tok[1] == ":" and (len(tok) == 2 or tok[2] != ":")
            if not seen_dd:
                if tok == "--":
                    seen_dd = True
                    i_c += 1
                    continue
                if tok in _CARGO_SAFE_FLAGS:
                    i_c += 1
                    continue
                if tok == "--message-format":
                    if i_c + 1 >= len(c_args) or c_args[i_c + 1] not in ("short", "human", "json"):
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid cargo --message-format: {c_args[i_c:i_c+2]!r}")
                    i_c += 2
                    continue
                if tok in ("-p", "--package"):
                    if i_c + 1 >= len(c_args) or c_args[i_c + 1].startswith("-") or not _CARGO_PKG_RE.fullmatch(c_args[i_c + 1]) or ".." in c_args[i_c + 1]:
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid cargo {tok} value: {c_args[i_c:i_c+2]!r}")
                    i_c += 2
                    continue
                if tok.startswith("--package="):
                    val = tok.split("=", 1)[1]
                    if not val or val.startswith("-") or not _CARGO_PKG_RE.fullmatch(val) or ".." in val:
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid cargo --package value: {tok!r}")
                    i_c += 1
                    continue
                if tok == "--features":
                    if i_c + 1 >= len(c_args) or c_args[i_c + 1].startswith("-") or not _CARGO_FEAT_RE.fullmatch(c_args[i_c + 1]) or ".." in c_args[i_c + 1]:
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid cargo --features value: {c_args[i_c:i_c+2]!r}")
                    i_c += 2
                    continue
                if tok.startswith("--features="):
                    val = tok.split("=", 1)[1]
                    if not val or val.startswith("-") or not _CARGO_FEAT_RE.fullmatch(val) or ".." in val:
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid cargo --features value: {tok!r}")
                    i_c += 1
                    continue
                if tok.startswith("-"):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: flag {tok!r} is not in cargo positive allowlist")
                if cargo_sub == "clippy":
                    raise PermissionError(f"CMD_JAIL_VIOLATION: positional arg {tok!r} rejected for cargo clippy")
                if not _CARGO_TEST_NAME_RE.fullmatch(tok) or is_drive_rel:
                    raise PermissionError(f"CMD_JAIL_VIOLATION: invalid cargo filter arg {tok!r}")
                i_c += 1
            else:
                if cargo_sub == "clippy":
                    if tok in ("-D", "-W", "-A", "-F"):
                        if i_c + 1 >= len(c_args):
                            raise PermissionError(f"CMD_JAIL_VIOLATION: cargo clippy {tok!r} requires a lint name")
                        lint_nm = c_args[i_c + 1]
                        lint_dr = len(lint_nm) >= 2 and lint_nm[0].isalpha() and lint_nm[1] == ":" and (len(lint_nm) == 2 or lint_nm[2] != ":")
                        if lint_nm.startswith("-") or not _CARGO_CLIPPY_LINT_RE.fullmatch(lint_nm) or ".." in lint_nm or lint_dr:
                            raise PermissionError(f"CMD_JAIL_VIOLATION: invalid cargo clippy lint {lint_nm!r}")
                        i_c += 2
                        continue
                    raise PermissionError(f"CMD_JAIL_VIOLATION: cargo clippy post-'--' arg {tok!r} not in positive allowlist")
                if tok.startswith("-") or not _CARGO_TEST_NAME_RE.fullmatch(tok) or is_drive_rel:
                    raise PermissionError(f"CMD_JAIL_VIOLATION: invalid cargo post-'--' arg {tok!r}")
                i_c += 1

    elif family == "go":
        if len(tokens) < 2 or tokens[1] not in ("test", "vet"):
            raise PermissionError(
                f"CMD_JAIL_VIOLATION: go verification MUST be 'go {{test,vet}}', got {tokens[1:2]!r}"
            )
        go_sub = tokens[1]
        args = tokens[2:]
        i = 0
        if go_sub == "vet":
            while i < len(args):
                tok = args[i]
                if tok.startswith(("@", "/")):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: disallowed go vet arg {tok!r}")
                if tok in _GO_VET_BOOL_FLAGS:
                    i += 1
                    continue
                if tok == "-tags":
                    if i + 1 >= len(args) or args[i + 1].startswith("-") or not _GO_TAGS_RE.fullmatch(args[i + 1]) or ".." in args[i + 1]:
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid go vet -tags: {args[i:i+2]!r}")
                    i += 2
                    continue
                if tok.startswith("-tags="):
                    _, val = tok.split("=", 1)
                    if not val or val.startswith("-") or not _GO_TAGS_RE.fullmatch(val) or ".." in val:
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid go vet -tags: {tok!r}")
                    i += 1
                    continue
                if tok.startswith("-"):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: flag {tok!r} is not in go vet positive allowlist")
                if tok in ("./...", "."):
                    i += 1
                    continue
                if tok.startswith("./") and tok.endswith("/..."):
                    sub_pkg = tok[2:-4]
                    if not sub_pkg or ".." in sub_pkg:
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid go package pattern {tok!r}")
                    _check_arg_path_val(sub_pkg, tok)
                    i += 1
                    continue
                _check_arg_path_val(tok, tok)
                i += 1
        else:
            while i < len(args):
                tok = args[i]
                if tok.startswith(("@", "/")):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: disallowed go test arg {tok!r}")
                if tok in _GO_TEST_BOOL_FLAGS:
                    i += 1
                    continue
                if tok == "-run":
                    if i + 1 >= len(args):
                        raise PermissionError("CMD_JAIL_VIOLATION: missing value for go test '-run'")
                    _check_filter_val(args[i + 1], "-run", allow_spaces=False)
                    i += 2
                    continue
                if tok.startswith("-run="):
                    _, val = tok.split("=", 1)
                    _check_filter_val(val, "-run", allow_spaces=False)
                    i += 1
                    continue
                if tok == "-count":
                    if i + 1 >= len(args) or not re.fullmatch(r"\d+", args[i + 1]):
                        raise PermissionError(f"CMD_JAIL_VIOLATION: go test -count requires digits: {args[i:i+2]!r}")
                    i += 2
                    continue
                if tok.startswith("-count="):
                    _, val = tok.split("=", 1)
                    if not re.fullmatch(r"\d+", val):
                        raise PermissionError(f"CMD_JAIL_VIOLATION: go test -count requires digits: {tok!r}")
                    i += 1
                    continue
                if tok == "-timeout":
                    if i + 1 >= len(args) or not _GO_TIMEOUT_RE.fullmatch(args[i + 1]):
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid go test -timeout: {args[i:i+2]!r}")
                    i += 2
                    continue
                if tok.startswith("-timeout="):
                    _, val = tok.split("=", 1)
                    if not _GO_TIMEOUT_RE.fullmatch(val):
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid go test -timeout: {tok!r}")
                    i += 1
                    continue
                if tok.startswith("-"):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: flag {tok!r} is not in go test positive allowlist")
                if tok in ("./...", "."):
                    i += 1
                    continue
                if tok.startswith("./") and tok.endswith("/..."):
                    sub_pkg = tok[2:-4]
                    if not sub_pkg or ".." in sub_pkg:
                        raise PermissionError(f"CMD_JAIL_VIOLATION: invalid go package pattern {tok!r}")
                    _check_arg_path_val(sub_pkg, tok)
                    i += 1
                    continue
                _check_arg_path_val(tok, tok)
                i += 1

    elif family == "tsc":
        if raw_str_input is not None and any(ch in raw_str_input for ch in _BATCH_META_CHARS):
            raise PermissionError(f"CMD_JAIL_VIOLATION: batch expansion char rejected in tsc cmd {raw_str_input!r}")
        args_t = tokens[1:]
        has_no_emit = False
        i_t = 0
        while i_t < len(args_t):
            tok = args_t[i_t]
            if any(ch in tok for ch in _BATCH_META_CHARS) or tok.startswith(("@", "/")):
                raise PermissionError(f"CMD_JAIL_VIOLATION: disallowed tsc arg {tok!r}")
            if tok == "--noEmit":
                has_no_emit = True
                i_t += 1
                continue
            if tok in _TSC_SAFE_FLAGS:
                i_t += 1
                continue
            if tok in ("-p", "--project"):
                if i_t + 1 >= len(args_t):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: tsc {tok!r} requires in-jail tsconfig.json path")
                val = args_t[i_t + 1]
                if val.startswith(("-", "@", "/")) or any(ch in val for ch in _BATCH_META_CHARS):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: invalid tsc {tok!r} path {val!r}")
                _check_arg_path_val(val, val)
                if not (val.lower().endswith(".json") or val == "."):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: tsc {tok!r} target must be tsconfig .json: {val!r}")
                i_t += 2
                continue
            if tok.startswith("--project="):
                _, val = tok.split("=", 1)
                if not val or val.startswith(("-", "@", "/")) or any(ch in val for ch in _BATCH_META_CHARS):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: invalid tsc --project path {tok!r}")
                _check_arg_path_val(val, tok)
                if not (val.lower().endswith(".json") or val == "."):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: tsc --project target must be tsconfig .json: {tok!r}")
                i_t += 1
                continue
            if tok.startswith("-"):
                raise PermissionError(f"CMD_JAIL_VIOLATION: flag {tok!r} is not in tsc positive allowlist")
            if not tok.lower().endswith((".ts", ".tsx")):
                raise PermissionError(f"CMD_JAIL_VIOLATION: tsc positional arg rejected: {tok!r}")
            _check_arg_path_val(tok, tok)
            i_t += 1
        if not has_no_emit:
            raise PermissionError("CMD_JAIL_VIOLATION: tsc verification MUST include '--noEmit'")

    elif family == "dotnet":
        if len(tokens) < 2 or tokens[1] not in ("test", "build"):
            raise PermissionError(
                f"CMD_JAIL_VIOLATION: dotnet verification MUST be 'dotnet {{test,build}} --no-restore', got {tokens[1:2]!r}"
            )
        args_d = tokens[2:]
        for _t in args_d:
            if _t.startswith(("@", "/")):
                raise PermissionError(f"CMD_JAIL_VIOLATION: dotnet @responsefile or '/' switch blocked: {_t!r}")
        has_no_restore = False
        proj_count = 0
        i_d = 0
        while i_d < len(args_d):
            tok = args_d[i_d]
            if tok == "--no-restore":
                has_no_restore = True
                i_d += 1
                continue
            if tok in _DOTNET_BOOL_FLAGS:
                i_d += 1
                continue
            if tok in ("-c", "--configuration"):
                if i_d + 1 >= len(args_d) or args_d[i_d + 1] not in _DOTNET_CONFIGS:
                    raise PermissionError(f"CMD_JAIL_VIOLATION: dotnet {tok!r} must be Debug|Release")
                i_d += 2
                continue
            if tok.startswith("--configuration="):
                _, val = tok.split("=", 1)
                if val not in _DOTNET_CONFIGS:
                    raise PermissionError(f"CMD_JAIL_VIOLATION: dotnet --configuration must be Debug|Release: {tok!r}")
                i_d += 1
                continue
            if tok in ("-v", "--verbosity"):
                if i_d + 1 >= len(args_d) or args_d[i_d + 1] not in _DOTNET_VERBOSITIES:
                    raise PermissionError(f"CMD_JAIL_VIOLATION: invalid dotnet {tok!r} value")
                i_d += 2
                continue
            if tok.startswith("--verbosity="):
                _, val = tok.split("=", 1)
                if val not in _DOTNET_VERBOSITIES:
                    raise PermissionError(f"CMD_JAIL_VIOLATION: invalid dotnet --verbosity value: {tok!r}")
                i_d += 1
                continue
            if tok == "--filter":
                if i_d + 1 >= len(args_d):
                    raise PermissionError("CMD_JAIL_VIOLATION: missing value for dotnet '--filter'")
                fval = args_d[i_d + 1]
                if not fval or fval.startswith(("-", "@", "/")) or ".." in fval or not _DOTNET_FILTER_RE.fullmatch(fval):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: invalid dotnet --filter value {fval!r}")
                i_d += 2
                continue
            if tok.startswith("--filter="):
                _, fval = tok.split("=", 1)
                if not fval or fval.startswith(("-", "@", "/")) or ".." in fval or not _DOTNET_FILTER_RE.fullmatch(fval):
                    raise PermissionError(f"CMD_JAIL_VIOLATION: invalid dotnet --filter value {tok!r}")
                i_d += 1
                continue
            if tok.startswith("-"):
                raise PermissionError(f"CMD_JAIL_VIOLATION: flag {tok!r} is not in dotnet positive allowlist")
            if not tok.lower().endswith((".csproj", ".sln")) or proj_count >= 1:
                raise PermissionError(f"CMD_JAIL_VIOLATION: dotnet accepts at most one in-jail .csproj/.sln target: {tok!r}")
            _check_arg_path_val(tok, tok)
            proj_count += 1
            i_d += 1
        if not has_no_restore:
            raise PermissionError("CMD_JAIL_VIOLATION: dotnet verification MUST include '--no-restore'")

    elif family == "npm":
        if raw_str_input is not None and any(ch in raw_str_input for ch in _BATCH_META_CHARS):
            raise PermissionError(f"CMD_JAIL_VIOLATION: batch expansion char rejected in npm cmd {raw_str_input!r}")
        for tok in tokens:
            if any(ch in tok for ch in _BATCH_META_CHARS):
                raise PermissionError(f"CMD_JAIL_VIOLATION: batch expansion char rejected in npm arg {tok!r}")
        if len(tokens) == 2 and tokens[1] == "test":
            pass
        elif len(tokens) == 3 and tokens[1] == "run" and _NPM_SCRIPT_RE.fullmatch(tokens[2]):
            pass
        else:
            raise PermissionError(
                f"CMD_JAIL_VIOLATION: npm verification ONLY allows exact 'npm test' or 'npm run <name>' with zero extra args, got {tokens!r}"
            )

    def _assert_no_reparse_in_subtree(scan_root: str) -> None:
        sr_abs = os.path.abspath(scan_root)
        if _is_reparse_or_link(sr_abs):
            raise PermissionError(f"CMD_JAIL_VIOLATION: reparse point/junction at discovery root: {sr_abs!r}")
        if not os.path.isdir(sr_abs):
            return
        stack = [sr_abs]
        seen = 0
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for ent in it:
                        seen += 1
                        if seen > 25000:
                            return
                        fp = ent.path
                        if _is_reparse_or_link(fp):
                            raise PermissionError(
                                f"CMD_JAIL_VIOLATION: symlink/NTFS junction inside discovery subtree blocked: {fp!r}"
                            )
                        if ent.is_dir(follow_symlinks=False):
                            if ent.name == ".git":
                                continue
                            stack.append(fp)
            except PermissionError:
                raise
            except OSError:
                continue

    needs_subtree_scan = False
    if family == "python" and len(tokens) >= 3:
        if tokens[2] == "pytest":
            needs_subtree_scan = True
        elif tokens[2] == "unittest":
            u_args = tokens[3:]
            if not u_args or "discover" in u_args or not unittest_has_explicit_target:
                needs_subtree_scan = True
    elif family in ("go", "cargo", "npm", "tsc", "dotnet"):
        needs_subtree_scan = True
    if needs_subtree_scan:
        _assert_no_reparse_in_subtree(root_abs)

    if resolved_exe is None:
        resolved_exe = _resolve_bare_exe_on_path(bare_exe_low, root_abs, real_root, repo_abs, real_repo)
        if resolved_exe is None:
            raise PermissionError(
                f"CMD_JAIL_VIOLATION: executable {exe_tok!r} not found on system PATH outside jail/repo"
            )
    if _is_inside_any_root(resolved_exe, root_abs, real_root, repo_abs, real_repo):
        raise PermissionError(f"CMD_JAIL_VIOLATION: resolved executable inside jail/repo rejected: {resolved_exe!r}")

    return [resolved_exe] + tokens[1:]


PATCH_VERIFY_SCHEMA_HINT = (
    'Hint: edits=[{"path":"rel/file.py","ops":[{"lines":[start,end],"replace":"new code"}]}] '
    '(use "delete":true to remove lines, or "anchor":"unique text" instead of "lines").'
)


_PV_BUILD_MANIFESTS: frozenset[str] = frozenset({
    "package.json",
    "conftest.py",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "cargo.toml",
    "build.rs",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "pom.xml",
    "cmakelists.txt",
    "makefile",
    "justfile",
})


def _is_build_manifest_path(rel_or_path: str) -> bool:
    """SEC-9: Return True if path targets a build/test manifest whose edit could execute code during cmd."""
    base_low = os.path.basename(str(rel_or_path or "").replace("\\", "/").rstrip("/")).lower()
    if not base_low:
        return False
    if base_low in _PV_BUILD_MANIFESTS:
        return True
    return base_low.startswith("build.gradle")


class AtomicPatchAndVerify:
    """Zero-echo declarative multi-file transactional editor + fused compiler/test verifier (AntiLimity v0.1.4)."""

    _DIAG_RE = re.compile(
        r"(?i)(?:SyntaxError|IndentationError|TabError|AssertionError|FAILED|FAIL:|ERROR:|"
        r"error:|Traceback \(most recent call last\)|File \"[^\"]+\", line \d+|\berror\s+[A-Z]\d+|\berror\[E\d+\])"
    )
    _TS_AUTO_EXT_LANG: dict[str, str] = {
        ".java": "java",
        ".c": "c",
        ".h": "cpp",
        ".cc": "cpp",
        ".cpp": "cpp",
        ".cxx": "cpp",
        ".hpp": "cpp",
        ".cs": "c_sharp",
        ".ts": "typescript",
        ".tsx": "tsx",
        ".js": "javascript",
        ".jsx": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".rs": "rust",
        ".go": "go",
        ".kt": "kotlin",
        ".lua": "lua",
        ".glsl": "glsl",
        ".vert": "glsl",
        ".frag": "glsl",
        ".comp": "glsl",
        ".vsh": "glsl",
        ".fsh": "glsl",
        ".wgsl": "wgsl",
    }
    _PREPROC_EXTS: frozenset[str] = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".glsl", ".vert", ".frag", ".comp", ".vsh", ".fsh"})

    def __init__(
        self,
        repo_root: str | Path,
        jail_root: str | Path | None = None,
        readonly: bool = False,
        branch_id: str = "",
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.jail_root = Path(jail_root).resolve() if jail_root else self.repo_root
        self.active_root = self.jail_root
        self._has_cow = os.path.normcase(str(self.jail_root)) != os.path.normcase(str(self.repo_root))
        self.readonly = bool(readonly)
        self.branch_id = str(branch_id or "").strip()

    def _resolve_jailed(self, raw_path: str) -> tuple[Path, str]:
        return _validate_jailed_path(raw_path, self.active_root, allow_root=False)

    @staticmethod
    def _enclosing_snippet(lines: list[str], center_1idx: int, radius: int = 3) -> str:
        if not lines:
            return ""
        lo = max(1, center_1idx - radius)
        hi = min(len(lines), center_1idx + radius)
        return "\n".join(f"  L{i}: {lines[i - 1]}" for i in range(lo, hi + 1))

    @staticmethod
    def _apply_ops_to_text(rel_label: str, raw_text: str, ops: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
        pairs = _split_lines_exact(raw_text)
        lines = [ln for ln, _ in pairs]
        n_lines = len(lines)

        eol_counts = collections.Counter(e for _, e in pairs if e)
        dominant_eol = "\r\n" if eol_counts["\r\n"] > eol_counts["\n"] else "\n"

        resolved_spans: list[tuple[int, int, list[str], str]] = []
        for op_idx, op in enumerate(ops):
            if not isinstance(op, dict):
                raise ValueError(f"{rel_label} op[{op_idx}]: each op must be an object.\n{PATCH_VERIFY_SCHEMA_HINT}")
            repl = op.get("replace", "")
            if op.get("delete"):
                new_lines: list[str] = []
            else:
                new_lines = _split_replacement_lines(str(repl))

            if "lines" in op and op["lines"] is not None:
                lr = op["lines"]
                if not isinstance(lr, (list, tuple)) or len(lr) != 2:
                    raise ValueError(f"{rel_label} op[{op_idx}]: 'lines' must be [start, end]\n{PATCH_VERIFY_SCHEMA_HINT}")
                try:
                    s, e = int(lr[0]), int(lr[1])
                except (TypeError, ValueError) as exc:
                    raise ValueError(
                        f"{rel_label} op[{op_idx}]: 'lines' must contain integer [start, end] ({exc})\n{PATCH_VERIFY_SCHEMA_HINT}"
                    ) from exc
                if s < 1 or e < s or e > n_lines:
                    raise IndexError(
                        f"{rel_label} op[{op_idx}]: lines [{s}, {e}] out of range (1..{n_lines}).\n"
                        + AtomicPatchAndVerify._enclosing_snippet(lines, min(max(1, s), max(1, n_lines)))
                    )
                if "expect_hash" in op and op["expect_hash"]:
                    actual_h = hashlib.sha1(lines[s - 1].strip().encode("utf-8")).hexdigest()[:4]
                    if actual_h != str(op["expect_hash"]):
                        raise ValueError(
                            f"{rel_label} op[{op_idx}]: stale line L{s} hash mismatch "
                            f"(expected {op['expect_hash']}, got {actual_h}).\n"
                            + AtomicPatchAndVerify._enclosing_snippet(lines, s)
                        )
                resolved_spans.append((s, e, new_lines, "lines"))
            elif "anchor" in op and op["anchor"]:
                anchor = str(op["anchor"])
                anchor_lines = _split_replacement_lines(anchor)
                matches: list[int] = []
                if len(anchor_lines) == 1:
                    sub = anchor_lines[0]
                    for i, ln in enumerate(lines, 1):
                        if sub in ln:
                            matches.append(i)
                else:
                    w = len(anchor_lines)
                    for i in range(0, n_lines - w + 1):
                        if all(anchor_lines[k] in lines[i + k] for k in range(w)):
                            matches.append(i + 1)
                if len(matches) == 0:
                    raise ValueError(f"{rel_label} op[{op_idx}]: anchor not found: {anchor!r}")
                if len(matches) > 1:
                    preview = "\n".join(f"  L{m}: {lines[m - 1]}" for m in matches[:5])
                    raise ValueError(f"{rel_label} op[{op_idx}]: anchor ambiguous ({len(matches)} hits):\n{preview}")
                s = matches[0]
                e = s + len(anchor_lines) - 1
                if "end_anchor" in op and op["end_anchor"]:
                    ea = str(op["end_anchor"])
                    end_hits = [i for i in range(s, n_lines + 1) if ea in lines[i - 1]]
                    if not end_hits:
                        raise ValueError(f"{rel_label} op[{op_idx}]: end_anchor not found after L{s}: {ea!r}")
                    e = end_hits[0]
                elif "span" in op and op["span"]:
                    e = min(n_lines, s + int(op["span"]) - 1)
                resolved_spans.append((s, e, new_lines, "anchor"))
            else:
                raise ValueError(f"{rel_label} op[{op_idx}]: must supply 'lines' or 'anchor'\n{PATCH_VERIFY_SCHEMA_HINT}")

        resolved_spans.sort(key=lambda x: (x[0], x[1]))
        for i in range(1, len(resolved_spans)):
            prev_s, prev_e, _, _ = resolved_spans[i - 1]
            cur_s, cur_e, _, _ = resolved_spans[i]
            if cur_s <= prev_e:
                raise ValueError(f"{rel_label}: overlapping hunks L{prev_s}-{prev_e} and L{cur_s}-{cur_e}")

        patched_pairs: list[tuple[str, str]] = list(pairs)
        hunk_summaries: list[dict[str, Any]] = []
        for s, e, new_lines, mode in reversed(resolved_spans):
            old_slice = patched_pairs[s - 1 : e]
            old_count = e - s + 1
            if new_lines:
                span_eols = collections.Counter(ev for _, ev in old_slice if ev)
                if span_eols:
                    mid_eol = "\r\n" if span_eols["\r\n"] > span_eols["\n"] else "\n"
                else:
                    mid_eol = dominant_eol
                last_eol = old_slice[-1][1]
                replacement_pairs = [(ln, mid_eol) for ln in new_lines[:-1]] + [(new_lines[-1], last_eol)]
            else:
                replacement_pairs = []
            patched_pairs[s - 1 : e] = replacement_pairs
            hunk_summaries.append({
                "mode": mode,
                "old_span": [s, e],
                "removed": old_count,
                "added": len(new_lines),
            })
        hunk_summaries.reverse()
        out_text = "".join(f"{ln}{ev}" for ln, ev in patched_pairs)
        return out_text, hunk_summaries

    @classmethod
    def _ts_first_syntax_error(cls, raw_bytes: bytes, ext: str, rel: str) -> str | None:
        lang = cls._TS_AUTO_EXT_LANG.get(ext)
        if not lang:
            return None
        try:
            parser = ace_common.get_ts_parser(lang)
        except Exception:
            parser = None
        if parser is None:
            return None
        try:
            tree = parser.parse(raw_bytes)
        except Exception:
            return None
        root = getattr(tree, "root_node", None)
        if root is None or not getattr(root, "has_error", False):
            return None
        src_text = _decode_bytes_safe(raw_bytes)
        src_lines = [p[0] for p in _split_lines_exact(src_text)]
        # Walk for first genuine ERROR or is_missing node (with preprocessor-macro FP shield on .h/.hpp/.glsl)
        stack = [root]
        while stack:
            nd = stack.pop()
            if getattr(nd, "type", "") == "ERROR" or getattr(nd, "is_missing", False):
                ln = int(nd.start_point[0]) + 1
                col = int(nd.start_point[1]) + 1
                if ext in cls._PREPROC_EXTS:
                    line_s = src_lines[ln - 1].lstrip() if 1 <= ln <= len(src_lines) else ""
                    prev_s = src_lines[ln - 2].rstrip() if 2 <= ln <= len(src_lines) else ""
                    if line_s.startswith("#") or prev_s.endswith("\\"):
                        continue
                    parent = getattr(nd, "parent", None)
                    p_type = getattr(parent, "type", "") if parent is not None else ""
                    if "preproc" in p_type:
                        continue
                snip = cls._enclosing_snippet(src_lines, ln, radius=2)
                kind_lbl = "MISSING_TOKEN" if getattr(nd, "is_missing", False) else "SYNTAX_ERROR"
                return f"{kind_lbl} {rel}:L{ln}:C{col} ({lang} AST)\n{snip}"
            children = getattr(nd, "children", ()) or ()
            for ch in reversed(children):
                if getattr(ch, "has_error", False) or getattr(ch, "is_missing", False) or getattr(ch, "type", "") == "ERROR":
                    stack.append(ch)
        return None

    def _run_auto_check(
        self,
        touched_files: list[tuple[Path, str]],
        *,
        in_memory_bytes: dict[str, bytes] | None = None,
        run_tier2: bool = True,
    ) -> tuple[bool, list[str]]:
        """Tier-1 instant offline checks (<2 ms/file) + Tier-2 optional system-PATH checks (SEC-3 safe env)."""
        errors: list[str] = []
        safe_env: dict[str, str] | None = None

        for fp, rel in touched_files:
            ext = fp.suffix.lower()
            raw_b = in_memory_bytes[rel] if (in_memory_bytes is not None and rel in in_memory_bytes) else fp.read_bytes()
            body_b = raw_b[3:] if raw_b.startswith(b"\xef\xbb\xbf") else raw_b

            # Tier-1 instant zero-subprocess checks
            if ext in (".py", ".pyw"):
                try:
                    src = body_b.decode("utf-8")
                    compile(src, str(fp), "exec")
                except SyntaxError as exc:
                    ln = exc.lineno or 1
                    src_lines = [p[0] for p in _split_lines_exact(body_b.decode("utf-8", errors="replace"))]
                    snip = self._enclosing_snippet(src_lines, ln, radius=2)
                    errors.append(f"SYNTAX_ERROR {rel}:L{ln}:{exc.offset or 0} {exc.msg}\n{snip}")
                continue
            if ext == ".json":
                try:
                    json.loads(body_b.decode("utf-8"))
                except json.JSONDecodeError as exc:
                    errors.append(f"JSON_ERROR {rel}:L{exc.lineno}:C{exc.colno} {exc.msg}")
                continue
            if ext == ".toml":
                try:
                    import tomllib  # Python 3.11+ stdlib
                    tomllib.loads(body_b.decode("utf-8"))
                except ImportError:
                    pass
                except Exception as exc:
                    errors.append(f"TOML_ERROR {rel}: {exc}")
                continue
            if ext == ".xml":
                try:
                    import xml.etree.ElementTree as ET
                    ET.fromstring(body_b.decode("utf-8", errors="replace"))
                except Exception as exc:
                    errors.append(f"XML_ERROR {rel}: {exc}")
                continue

            ts_err = self._ts_first_syntax_error(body_b, ext, rel)
            if ts_err:
                errors.append(ts_err)
                continue

            # Tier-2 optional local toolchain checks (strictly on disk & outside jail/repo via SEC-3 safe env!)
            if not run_tier2 or in_memory_bytes is not None:
                continue
            if ext in (".js", ".mjs", ".cjs"):
                node_exe = _resolve_bare_exe_on_path(
                    "node",
                    os.path.abspath(str(self.active_root)),
                    os.path.realpath(str(self.active_root)),
                    os.path.abspath(str(self.repo_root)),
                    os.path.realpath(str(self.repo_root)),
                )
                if node_exe:
                    if safe_env is None:
                        safe_env = _build_safe_subprocess_env()
                    p = subprocess.run(
                        [node_exe, "--check", str(fp)],
                        cwd=str(self.active_root),
                        env=safe_env,
                        stdin=subprocess.DEVNULL,
                        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10,
                        creationflags=CREATE_NO_WINDOW,
                    )
                    if p.returncode != 0:
                        errors.append(f"NODE_SYNTAX_ERROR {rel}: {(p.stderr or p.stdout).strip()[:400]}")
            elif ext in (".ps1", ".psm1") and os.name == "nt":
                ps_exe = _resolve_bare_exe_on_path(
                    "powershell",
                    os.path.abspath(str(self.active_root)),
                    os.path.realpath(str(self.active_root)),
                    os.path.abspath(str(self.repo_root)),
                    os.path.realpath(str(self.repo_root)),
                )
                if ps_exe:
                    if safe_env is None:
                        safe_env = _build_safe_subprocess_env()
                    ps_env = {**safe_env, "ACE_PS_TARGET": str(fp)}
                    ps_script = (
                        "$t=$null;$e=$null;"
                        "[void][System.Management.Automation.Language.Parser]::ParseFile($env:ACE_PS_TARGET,[ref]$t,[ref]$e);"
                        "if($e -and $e.Count -gt 0){$e|ForEach-Object{Write-Output ('L'+$_.Extent.StartLineNumber+': '+$_.Message)};exit 1}"
                    )
                    try:
                        p = subprocess.run(
                            [ps_exe, "-NoProfile", "-Command", ps_script],
                            cwd=str(self.active_root),
                            env=ps_env,
                            stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5,
                            creationflags=CREATE_NO_WINDOW,
                        )
                        if p.returncode != 0:
                            errors.append(f"PS1_SYNTAX_ERROR {rel}: {(p.stdout or p.stderr).strip()[:400]}")
                    except subprocess.TimeoutExpired:
                        pass
            elif ext in (".vert", ".frag", ".comp"):
                gv_exe = _resolve_bare_exe_on_path(
                    "glslangValidator",
                    os.path.abspath(str(self.active_root)),
                    os.path.realpath(str(self.active_root)),
                    os.path.abspath(str(self.repo_root)),
                    os.path.realpath(str(self.repo_root)),
                )
                if gv_exe:
                    if safe_env is None:
                        safe_env = _build_safe_subprocess_env()
                    try:
                        p = subprocess.run(
                            [gv_exe, str(fp)],
                            cwd=str(self.active_root),
                            env=safe_env,
                            stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5,
                            creationflags=CREATE_NO_WINDOW,
                        )
                        if p.returncode != 0:
                            errors.append(f"GLSL_ERROR {rel}: {(p.stdout or p.stderr).strip()[:400]}")
                    except subprocess.TimeoutExpired:
                        pass
        return (len(errors) == 0), errors

    def _rollback_files(
        self,
        written_files: list[tuple[Path, bytes | None, list[Path]]],
    ) -> list[str]:
        rb_errors: list[str] = []
        root_norm = os.path.normcase(str(self.active_root))
        for fp, orig_b, created_dirs in reversed(written_files):
            try:
                if orig_b is None:
                    if os.path.lexists(str(fp)):
                        os.unlink(str(fp))
                    for d in reversed(created_dirs):
                        if os.path.normcase(str(d)) != root_norm and d.is_dir():
                            try:
                                d.rmdir()
                            except OSError:
                                pass
                else:
                    _atomic_write_bytes(fp, orig_b)
            except Exception as exc:
                rb_errors.append(f"ROLLBACK_ERR {fp}: {exc}")
        return rb_errors

    def _plan_missing_dirs(self, target_parent: Path) -> list[Path]:
        missing: list[Path] = []
        cur = target_parent
        root_norm = os.path.normcase(str(self.active_root))
        while os.path.normcase(str(cur)) != root_norm and not cur.exists():
            missing.append(cur)
            if cur.parent == cur:
                break
            cur = cur.parent
        missing.reverse()
        return missing

    def apply(
        self,
        edits: list[dict[str, Any]],
        cmd: list[str] | str | None = None,
        auto_check: bool = True,
        rollback_on_fail: bool = True,
        timeout: float = 30.0,
        is_ro_subagent: bool = False,
        branch_id: str = "",
        cid: str = "",
        skip_admin_checkpoint: bool = False,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        eff_branch_id = str(branch_id or self.branch_id or "").strip()
        is_dry_run = (
            (isinstance(cmd, str) and cmd.strip().lower() in ("dry_run", "--dry-run"))
            or (isinstance(cmd, (list, tuple)) and len(cmd) == 1 and str(cmd[0]).strip().lower() in ("dry_run", "--dry-run"))
        )
        if (self.readonly or is_ro_subagent) and not is_dry_run:
            return {
                "ok": False,
                "phase": "validate",
                "rolled_back": False,
                "files_touched": 0,
                "error": "PermissionError: RO_SUBAGENT_WRITE_DENIED: patch_and_verify is prohibited for read-only subagents",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        planned: list[tuple[Path, str, bytes | None, bytes, list[dict[str, Any]], str, str]] = []
        cow_staged: list[str] = []
        seen_paths: set[str] = set()
        validated_argv: list[str] | None = None
        try:
            if not isinstance(edits, list) or not edits:
                raise ValueError(f"'edits' must be a non-empty list of {{path, ops}} objects.\n{PATCH_VERIFY_SCHEMA_HINT}")
            if not is_dry_run and cmd is not None and cmd != "" and cmd != []:
                validated_argv = _validate_and_split_cmd(cmd, self.active_root, repo_root=self.repo_root)
            tombstone_keys: set[str] = set()
            if self._has_cow:
                tomb_file = self.jail_root / ".ace_tombstones.json"
                if tomb_file.is_file() and not _is_reparse_or_link(tomb_file):
                    try:
                        loaded_t = json.loads(tomb_file.read_text(encoding="utf-8"))
                        if isinstance(loaded_t, list):
                            tombstone_keys = {
                                _norm_tombstone_key(x) for x in loaded_t if str(x).strip()
                            }
                    except Exception:
                        pass
            for item in edits:
                if not isinstance(item, dict):
                    raise ValueError(f"Each edit entry must be an object with 'path' and 'ops'.\n{PATCH_VERIFY_SCHEMA_HINT}")
                raw_path = str(item.get("path") or item.get("Path") or "").strip()
                ops = item.get("ops") or []
                if not raw_path or not isinstance(ops, list) or not ops:
                    raise ValueError(f"Each edit entry requires non-empty 'path' and 'ops'.\n{PATCH_VERIFY_SCHEMA_HINT}")
                abs_p, rel = self._resolve_jailed(raw_path)
                if not is_dry_run and validated_argv is not None and (_is_build_manifest_path(raw_path) or _is_build_manifest_path(rel)):
                    raise PermissionError(
                        f"SECURITY_GATE (SEC-9): build-manifest tampering blocked when executing verify command: "
                        f"'{rel}' cannot be edited together with cmd={cmd!r} (edit separately without cmd or use dry_run)."
                    )
                norm_key = os.path.normcase(str(abs_p))
                if norm_key in seen_paths:
                    raise ValueError(f"Duplicate file in edits batch: {raw_path} (merge ops into one entry)")
                seen_paths.add(norm_key)

                orig_bytes_for_rb: bytes | None
                if abs_p.is_file():
                    raw_bytes = abs_p.read_bytes()
                    orig_bytes_for_rb = raw_bytes
                elif self._has_cow and not abs_p.exists() and _norm_tombstone_key(rel) not in tombstone_keys:
                    repo_src, _ = _validate_jailed_path(rel, self.repo_root, allow_root=False)
                    if not repo_src.is_file():
                        raise FileNotFoundError(f"File not found in jail or repo: {raw_path}")
                    raw_bytes = repo_src.read_bytes()
                    orig_bytes_for_rb = None
                    cow_staged.append(rel)
                else:
                    raise FileNotFoundError(f"File not found: {raw_path}")

                has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
                body_bytes = raw_bytes[3:] if has_bom else raw_bytes
                raw_text = body_bytes.decode("utf-8")
                new_text, hunks = self._apply_ops_to_text(rel, raw_text, ops)
                new_bytes = (b"\xef\xbb\xbf" if has_bom else b"") + new_text.encode("utf-8")
                planned.append((abs_p, rel, orig_bytes_for_rb, new_bytes, hunks, raw_text, new_text))
        except Exception as exc:
            return {
                "ok": False,
                "phase": "validate",
                "rolled_back": False,
                "files_touched": 0,
                "error": f"{type(exc).__name__}: {exc}",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        # Atomic Dry-Run Preview: 0 bytes written to disk, full Tier-1 in-memory syntax check + unified diff!
        if is_dry_run:
            in_mem = {rel: new_bytes for _ap, rel, _ob, new_bytes, _hk, _ot, _nt in planned}
            auto_ok, auto_errs = (
                self._run_auto_check([(p[0], p[1]) for p in planned], in_memory_bytes=in_mem, run_tier2=False)
                if auto_check
                else (True, [])
            )
            diff_chunks: list[str] = []
            diff_summary_dry: list[dict[str, Any]] = []
            for abs_p, rel, _ob, _nb, hunks, raw_t, new_t in planned:
                ud = list(
                    difflib.unified_diff(
                        raw_t.splitlines(keepends=True),
                        new_t.splitlines(keepends=True),
                        fromfile=f"a/{rel}",
                        tofile=f"b/{rel}",
                        n=3,
                    )
                )
                if ud:
                    diff_chunks.append("".join(ud))
                diff_summary_dry.append({
                    "path": rel,
                    "abs_path": str(abs_p),
                    "added": sum(h["added"] for h in hunks),
                    "removed": sum(h["removed"] for h in hunks),
                    "hunks": hunks,
                })
            unified_diff_txt = "\n".join(diff_chunks).strip()
            total_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return {
                "ok": auto_ok,
                "dry_run": True,
                "phase": "dry_run" if auto_ok else "auto_check",
                "rolled_back": False,
                "files_touched": 0,
                "cow_staged_files": [],
                "diffs": diff_summary_dry,
                "unified_diff": unified_diff_txt,
                "verify_rc": 0 if auto_ok else 1,
                "verify_tail": unified_diff_txt.splitlines()[:24],
                "verify_output": unified_diff_txt,
                "diagnostics": auto_errs,
                "apply_ms": total_ms,
                "verify_ms": 0.0,
                "elapsed_ms": total_ms,
            }

        admin_checkpoint_id = ""
        if not skip_admin_checkpoint and not self._has_cow:
            try:
                if ace_common.get_autonomy_mode() == "admin":
                    import ace_admin
                    rel_paths = [rel for _ap, rel, _ob, _nb, _hk, _ot, _nt in planned]
                    admin_checkpoint_id = str(
                        ace_admin.maybe_auto_checkpoint_for_edits(
                            str(self.repo_root),
                            str(cid or ""),
                            rel_paths,
                            trigger_reason="patch_verify",
                        )
                        or ""
                    )
            except Exception:
                admin_checkpoint_id = ""

        written_files: list[tuple[Path, bytes | None, list[Path]]] = []
        diff_summary: list[dict[str, Any]] = []
        try:
            for abs_p, rel, orig_bytes, new_bytes, hunks, _ot, _nt in planned:
                created_dirs: list[Path] = []
                if orig_bytes is None:
                    created_dirs = self._plan_missing_dirs(abs_p.parent)
                    if created_dirs:
                        abs_p.parent.mkdir(parents=True, exist_ok=True)
                    self._resolve_jailed(rel)
                written_files.append((abs_p, orig_bytes, created_dirs))
                _atomic_write_bytes(abs_p, new_bytes)
                added = sum(h["added"] for h in hunks)
                removed = sum(h["removed"] for h in hunks)
                diff_summary.append({"path": rel, "abs_path": str(abs_p), "added": added, "removed": removed, "hunks": hunks})
        except Exception as exc:
            rb_errs = self._rollback_files(written_files)
            write_err_res: dict[str, Any] = {
                "ok": False,
                "phase": "write",
                "rolled_back": len(rb_errs) == 0,
                "files_touched": 0,
                "error": f"{type(exc).__name__}: {exc}",
                "rollback_errors": rb_errs,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }
            if admin_checkpoint_id:
                write_err_res["admin_checkpoint_id"] = admin_checkpoint_id
            return write_err_res

        apply_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        diagnostics: list[str] = []
        auto_ok = True
        verify_rc: int | None = None
        verify_tail: list[str] = []
        verify_combined = ""
        verify_ms = 0.0
        fail_phase = "complete"
        try:
            if auto_check:
                auto_ok, auto_errs = self._run_auto_check(
                    [(p[0], p[1]) for p in planned],
                    run_tier2=(validated_argv is None),
                )
                diagnostics.extend(auto_errs)
                if not auto_ok:
                    fail_phase = "auto_check"

            if auto_ok and validated_argv is not None:
                # Seamless CoW shadow overlay execution when patching inside a CoW branch!
                verify_cwd = str(self.active_root)
                if self._has_cow:
                    br_id_for_cow = eff_branch_id
                    if not br_id_for_cow:
                        # Infer branch_id from `<ACE_BRANCHES_DIR>/<br_xxx>/stage` when caller didn't pass branch_id
                        if self.jail_root.name == "stage" and self.jail_root.parent.name.startswith("br_"):
                            br_id_for_cow = self.jail_root.parent.name
                    if br_id_for_cow:
                        try:
                            brow = ace_branch.get_branch(br_id_for_cow)
                            if brow and brow.get("isolation_kind") == "cow":
                                # Ensure newly staged CoW files are registered in staged_map before shadow sync
                                smap = ace_branch._load_staged_map(brow.get("staged_files_json") or "{}")
                                for _ap, rel, _ob, _nb, _hk, _ot, _nt in planned:
                                    if rel not in smap:
                                        smap[rel] = {
                                            "rel_path": rel,
                                            "stage_abs": str(self.jail_root / rel),
                                            "existed": (self.repo_root / rel).is_file(),
                                        }
                                verify_cwd = ace_branch._build_cow_shadow_verify_dir(
                                    br_id_for_cow,
                                    str(self.repo_root),
                                    str(self.jail_root),
                                    smap,
                                )
                        except Exception:
                            verify_cwd = str(self.active_root)

                tv0 = time.perf_counter()
                proc = subprocess.run(
                    validated_argv,
                    cwd=verify_cwd,
                    env=_build_safe_subprocess_env(),
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    creationflags=CREATE_NO_WINDOW,
                )
                verify_ms = round((time.perf_counter() - tv0) * 1000.0, 3)
                verify_rc = proc.returncode
                verify_combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
                combined = verify_combined.splitlines()
                verify_tail = combined[-12:]
                if verify_rc != 0:
                    fail_phase = "cmd"
                    parsed_sites = _extract_error_sites(verify_combined)
                    if parsed_sites:
                        diagnostics.extend(f"{p}:L{ln} {det}" for p, ln, det in parsed_sites[:15])
                    else:
                        diag_lines = [ln for ln in combined if self._DIAG_RE.search(ln)]
                        diagnostics.extend(diag_lines[:20] if diag_lines else combined[-15:])
        except subprocess.TimeoutExpired as exc:
            verify_ms = round(timeout * 1000.0, 3)
            verify_rc = -1
            fail_phase = "cmd_timeout"
            diagnostics.append(f"TimeoutExpired: command timed out after {timeout}s ({exc.cmd})")
        except OSError as exc:
            verify_rc = -1
            fail_phase = "cmd_oserror"
            diagnostics.append(f"OSError: {exc}")
        except Exception as exc:
            verify_rc = -1
            fail_phase = "verify_error"
            diagnostics.append(f"{type(exc).__name__}: {exc}")

        all_ok = auto_ok and (verify_rc is None or verify_rc == 0)
        rolled_back = False
        rb_errors: list[str] = []
        if not all_ok and rollback_on_fail:
            rb_errors = self._rollback_files(written_files)
            rolled_back = (len(rb_errors) == 0)
            diagnostics.extend(rb_errors)

        total_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        result_meta: dict[str, Any] = {
            "ok": all_ok,
            "phase": "complete" if all_ok else fail_phase,
            "rolled_back": rolled_back,
            "files_touched": 0 if rolled_back else len(written_files),
            "cow_staged_files": [] if rolled_back else cow_staged,
            "diffs": diff_summary,
            "verify_rc": verify_rc,
            "verify_tail": verify_tail,
            "verify_output": verify_combined,
            "diagnostics": diagnostics,
            "apply_ms": apply_ms,
            "verify_ms": verify_ms,
            "elapsed_ms": total_ms,
        }
        if admin_checkpoint_id:
            result_meta["admin_checkpoint_id"] = admin_checkpoint_id
        return result_meta


_REGEX_COUNT_WORKER_CODE = (
    "import json, re, sys\n"
    "req = json.loads(sys.stdin.buffer.read().decode('utf-8'))\n"
    "pat = req['pattern']\n"
    "per_file = bool(req.get('per_file'))\n"
    "max_line_len = int(req.get('max_line_len', 16384))\n"
    "try:\n"
    "    rx = re.compile(pat)\n"
    "except re.error as exc:\n"
    "    sys.stdout.write(json.dumps({'ok': False, 'error': 're_error', 'detail': str(exc)}))\n"
    "    sys.exit(0)\n"
    "total = 0\n"
    "files_matched = 0\n"
    "counts = {}\n"
    "for rel, fp in req['files']:\n"
    "    try:\n"
    "        with open(fp, 'rb') as fh:\n"
    "            raw = fh.read()\n"
    "    except OSError:\n"
    "        continue\n"
    "    txt = raw.decode('utf-8', errors='replace')\n"
    "    c = 0\n"
    "    pos = 0\n"
    "    n = len(txt)\n"
    "    while pos < n:\n"
    "        nl = txt.find('\\n', pos)\n"
    "        if nl == -1:\n"
    "            ln = txt[pos:]\n"
    "            pos = n\n"
    "        else:\n"
    "            ln = txt[pos:nl - 1] if (nl > pos and txt[nl - 1] == '\\r') else txt[pos:nl]\n"
    "            pos = nl + 1\n"
    "        if len(ln) > max_line_len:\n"
    "            ln = ln[:max_line_len]\n"
    "        c += len(rx.findall(ln))\n"
    "    if c > 0:\n"
    "        total += c\n"
    "        files_matched += 1\n"
    "        if per_file:\n"
    "            counts[rel] = c\n"
    "sys.stdout.write(json.dumps({'ok': True, 'total': total, 'files_matched': files_matched, 'per_file': counts}))\n"
)


class SafeReadOnlyGuestG:
    """Hardened, read-only, CoW-overlay, jail-enforced AntiLimity v0.1.4 `G` helpers backed by AST-exact ace_contracts."""

    _ALWAYS_SKIP_DIRS = frozenset({
        ".git", ".hg", ".svn", ".gradle", "node_modules", "__pycache__",
        ".venv", ".venv_ace", "venv", ".idea", ".vs", "ace_cache",
    })
    _BUILD_ROOT_SKIP_DIRS = frozenset({"build", "target", "dist", "out", "bin", "obj", "run", "logs"})
    _SHADER_EXTS = frozenset({".glsl", ".vsh", ".fsh", ".vert", ".frag", ".comp", ".geom", ".csh", ".wgsl"})
    _MAX_FILE_BYTES = 2 * 1024 * 1024
    _MAX_REGEX_LEN = 512
    _MAX_REGEX_LINE_LEN = 16_384
    _MAX_REGEX_WALL_SEC = 1.5
    _REDOS_NESTED_QUANT_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*?][^()]*\)\s*[+*?{]")

    _MIXIN_ANNOT_RE = re.compile(
        r"@(Overwrite|Inject|Redirect|ModifyArg|ModifyVariable|ModifyConstant|WrapOperation|Shadow|Accessor|Invoker)\b"
    )
    _INC_RE = re.compile(r'^\s*#\s*(?:include|moj_import)\s*([<"])([^">\r\n]+)[>"]')
    _CLASS_RE = re.compile(r"^\s*(?:public|private|protected|abstract|final|static|\s)*\b(class|interface|enum|record)\s+(\w+)")
    _METHOD_RE = re.compile(r"^\s*(?:public|private|protected|static|final|synchronized|abstract|native|\s)+[\w<>\[\], ?]+\s+(\w+)\s*\([^;]*\)\s*(?:throws\s+[\w., ]+)?\{")

    def __init__(
        self,
        repo_root: str | Path,
        jail_root: str | Path | None = None,
        deleted_rels: set[str] | None = None,
    ) -> None:
        self._repo_root = Path(repo_root).resolve()
        self._jail_root = Path(jail_root).resolve() if jail_root else self._repo_root
        self._has_overlay = os.path.normcase(str(self._jail_root)) != os.path.normcase(str(self._repo_root))
        self._active_root = self._jail_root
        self._root = self._active_root
        self._root_str = str(self._active_root)
        self._real_repo_root = os.path.realpath(str(self._repo_root))
        self._real_jail_root = os.path.realpath(str(self._jail_root))
        self._real_root = self._real_jail_root
        self._tombstones: set[str] = {
            _norm_tombstone_key(r) for r in (deleted_rels or ()) if str(r).strip()
        }
        tomb_file = self._jail_root / ".ace_tombstones.json"
        if self._has_overlay and tomb_file.is_file() and not _is_reparse_or_link(tomb_file):
            try:
                loaded_t = json.loads(tomb_file.read_text(encoding="utf-8"))
                if isinstance(loaded_t, list):
                    self._tombstones.update(
                        _norm_tombstone_key(x) for x in loaded_t if str(x).strip()
                    )
            except Exception:
                pass
        self._rel_cache: list[str] | None = None
        self._rel_set: set[str] = set()
        self._text_cache: dict[str, tuple[int, int, str]] = {}
        self._mixin_audit_cache: tuple[str, dict[str, Any]] | None = None

    def _safe_abs(self, rel_path: str) -> Path:
        jail_p, rel_posix = _validate_jailed_path(rel_path, self._jail_root, allow_root=False)
        if jail_p.is_file():
            return jail_p
        if self._has_overlay and _norm_tombstone_key(rel_posix) not in self._tombstones and not jail_p.exists():
            repo_p, _ = _validate_jailed_path(rel_posix, self._repo_root, allow_root=False)
            if repo_p.is_file():
                return repo_p
        return jail_p

    def _read_text_cached(self, rel: str, verify_stat: bool = True) -> str:
        fp = self._safe_abs(rel)
        fp_str = str(fp)
        cache_key = os.path.normcase(fp_str)
        st = os.stat(fp_str)
        if st.st_size > self._MAX_FILE_BYTES:
            raise ValueError(f"FILE_TOO_LARGE: '{rel}' ({st.st_size} B > {self._MAX_FILE_BYTES} B)")
        cached = self._text_cache.get(cache_key)
        if cached is not None:
            if not verify_stat or (cached[0] == st.st_mtime_ns and cached[1] == st.st_size):
                return cached[2]
        with open(fp_str, "rb") as fh:
            raw = fh.read(self._MAX_FILE_BYTES + 1)
        if len(raw) > self._MAX_FILE_BYTES:
            raise ValueError(f"FILE_TOO_LARGE: '{rel}' exceeded {self._MAX_FILE_BYTES} B during read")
        if b"\x00" in raw[:8192]:
            raise ValueError(f"BINARY_FILE: '{rel}' contains NUL bytes")
        txt = raw.decode("utf-8", errors="replace")
        self._text_cache[cache_key] = (st.st_mtime_ns, st.st_size, txt)
        return txt

    def _walk_single_root(self, root_str: str) -> list[str]:
        out: list[str] = []
        for dirpath, dirnames, filenames in os.walk(root_str, followlinks=False):
            rel_dp = os.path.relpath(dirpath, root_str)
            dp_parts = () if rel_dp in (".", "") else tuple(rel_dp.replace("\\", "/").split("/"))
            dp_parts_low = tuple(p.lower() for p in dp_parts)

            safe_dirs: list[str] = []
            for d in sorted(dirnames):
                if ace_common.should_skip_dir(d, dp_parts_low):
                    continue
                full_d = os.path.join(dirpath, d)
                if _is_reparse_or_link(full_d) or not _is_realpath_under(full_d, root_str):
                    continue
                safe_dirs.append(d)
            dirnames[:] = safe_dirs

            for fn in sorted(filenames):
                if fn == ".ace_tombstones.json" and not dp_parts:
                    continue
                full_f = os.path.join(dirpath, fn)
                if _is_reparse_or_link(full_f) or not _is_realpath_under(full_f, root_str):
                    continue
                rel = os.path.relpath(full_f, root_str).replace("\\", "/")
                out.append(rel)
        return out

    def _all_rel_files(self) -> list[str]:
        if self._rel_cache is not None:
            return self._rel_cache
        jail_rels = self._walk_single_root(self._real_jail_root)
        if self._has_overlay:
            repo_rels = self._walk_single_root(self._real_repo_root)
            jail_keys = {_norm_tombstone_key(r) for r in jail_rels}
            merged_list: list[str] = list(jail_rels)
            for rel in repo_rels:
                rk = _norm_tombstone_key(rel)
                if rk in self._tombstones or rk in jail_keys:
                    continue
                merged_list.append(rel)
            out: list[str] = []
            for rel in sorted(merged_list):
                try:
                    self._safe_abs(rel)
                except PermissionError:
                    continue
                out.append(rel)
        else:
            out = jail_rels
        self._rel_cache = out
        self._rel_set = set(out)
        return out

    @staticmethod
    def _match_glob(rel: str, glob_pat: str | None) -> bool:
        if not glob_pat:
            return True
        pats = [p.strip() for p in glob_pat.split("|") if p.strip()]
        for pat in pats:
            if fnmatch.fnmatch(rel, pat):
                return True
            if pat.startswith("**/") and fnmatch.fnmatch(rel, pat[3:]):
                return True
            if "/**/" in pat and fnmatch.fnmatch(rel, pat.replace("/**/", "/")):
                return True
        return False

    def files(self, glob: str | None = None, limit: int = 500) -> list[str]:
        lim = max(1, min(int(limit), 5000))
        res = [r for r in self._all_rel_files() if self._match_glob(r, glob)]
        return res[:lim]

    def contracts(self, paths: list[str] | None = None, glob: str | None = None, limit: int = 60) -> list[dict[str, Any]]:
        targets = list(paths) if paths is not None else self.files(glob=glob, limit=limit)
        cards: list[dict[str, Any]] = []
        for rel in targets[:limit]:
            fp = self._safe_abs(rel)
            if not fp.is_file():
                continue
            try:
                txt = self._read_text_cached(rel)
            except (OSError, ValueError):
                continue
            lines = [p[0] for p in _split_lines_exact(txt)]
            ext = fp.suffix.lower()
            if ext in ace_contracts.EXT_TO_LANG:
                try:
                    cd = ace_contracts.extract_contract(fp, self._active_root, source_bytes=txt.encode("utf-8"))
                    types_list = [f"{c.get('kind', 'class')} {c.get('qualname') or c.get('name')}" for c in (cd.get("classes") or [])[:6]]
                    meths = [m.get("name") for m in (cd.get("methods") or []) if m.get("name")]
                    if not meths:
                        meths = [f.get("name") for f in (cd.get("functions") or []) if f.get("name")]
                    annots = dict(collections.Counter(self._MIXIN_ANNOT_RE.findall(txt)))
                    cards.append({
                        "path": rel,
                        "lines": len(lines),
                        "types": types_list,
                        "fields_count": len(cd.get("fields") or []),
                        "methods_count": len(meths),
                        "methods_sample": meths[:12],
                        "mixin_annots": annots,
                    })
                    continue
                except Exception:
                    pass
            classes = [f"{m.group(1)} {m.group(2)}" for ln in lines if (m := self._CLASS_RE.match(ln))]
            methods = [m.group(1) for ln in lines if (m := self._METHOD_RE.match(ln))]
            annots = dict(collections.Counter(self._MIXIN_ANNOT_RE.findall(txt)))
            cards.append({
                "path": rel,
                "lines": len(lines),
                "types": classes[:6],
                "methods_count": len(methods),
                "methods_sample": methods[:12],
                "mixin_annots": annots,
            })
        return cards

    def mixin_audit(self, target: str = "") -> dict[str, Any]:
        """AST-exact Mixin registry & disk audit wired to ace_contracts.scan_java_mixins (112 reg / 113 AST / 1 unreg GL14M)."""
        ace_common.load_portable_treesitter()

        all_rels = self._all_rel_files()
        mixin_jsons = [r for r in all_rels if os.path.basename(r).endswith("mixins.json")]
        if not mixin_jsons:
            mixin_jsons = [r for r in all_rels if self._match_glob(r, "**/*mixin*.json")]
        java_main_rels = [r for r in all_rels if r.endswith(".java") and r.startswith("src/main/java/")]
        if not java_main_rels:
            java_main_rels = [r for r in all_rels if r.endswith(".java")]

        fp_parts: list[str] = []
        safe_java_paths: list[tuple[str, Path]] = []
        for rel in mixin_jsons + java_main_rels:
            fp = self._safe_abs(rel)
            try:
                st = os.stat(fp)
            except PermissionError:
                raise
            except OSError:
                continue
            if st.st_size > self._MAX_FILE_BYTES:
                continue
            fp_parts.append(f"{rel}:{st.st_mtime_ns}:{st.st_size}")
            if rel.endswith(".java"):
                safe_java_paths.append((rel, fp))
        fp_key = hashlib.sha1("\n".join(fp_parts).encode("utf-8")).hexdigest()

        if self._mixin_audit_cache is not None and self._mixin_audit_cache[0] == fp_key:
            base_audit = self._mixin_audit_cache[1]
        else:
            configs: list[dict[str, Any]] = []
            registered_cfg: dict[str, str] = {}
            primary_manifest = ""
            primary_pkg = ""
            primary_plugin = ""
            plugin_info: dict[str, Any] = {}

            for mrel in mixin_jsons:
                try:
                    mj = json.loads(self._read_text_cached(mrel))
                except Exception:
                    continue
                if not isinstance(mj, dict):
                    continue
                mpkg = str(mj.get("package") or "").strip(".")
                sec_counts: dict[str, int] = {}
                sec_entries: list[str] = []
                for sec in ("mixins", "client", "server"):
                    raw_list = mj.get(sec) or []
                    if not isinstance(raw_list, list):
                        raw_list = []
                    sec_counts[sec] = len(raw_list)
                    for m in raw_list:
                        ms = str(m)
                        fq = f"{mpkg}.{ms}" if (mpkg and not ms.startswith(mpkg + ".")) else ms
                        registered_cfg[fq] = mrel
                        sec_entries.append(fq)
                configs.append({
                    "config": mrel,
                    "package": mpkg,
                    "mixins_count": sec_counts["mixins"],
                    "client_count": sec_counts["client"],
                    "server_count": sec_counts["server"],
                    "total_registered": len(sec_entries),
                })
                if not primary_manifest:
                    primary_manifest = mrel
                    primary_pkg = mpkg
                    primary_plugin = str(mj.get("plugin") or "")
                    if primary_plugin:
                        plug_rel = f"src/main/java/{primary_plugin.replace('.', '/')}.java"
                        try:
                            plug_fp = self._safe_abs(plug_rel)
                            if plug_fp.is_file():
                                plug_root = (
                                    self._jail_root
                                    if _is_subpath_norm(str(plug_fp), str(self._jail_root))
                                    else self._repo_root
                                )
                                plugin_info = ace_contracts._parse_mixin_plugin(plug_fp, plug_root)
                        except (PermissionError, OSError):
                            pass

            on_disk = ace_contracts.scan_java_mixins(safe_java_paths, self._active_root)
            registered_set = set(registered_cfg.keys())
            on_disk_fqns = {x["fqn"] for x in on_disk}
            unregistered_on_disk = [x for x in on_disk if x["fqn"] not in registered_set]
            missing_on_disk = sorted(registered_set - on_disk_fqns)

            enriched: list[dict[str, Any]] = []
            for x in on_disk:
                rel_p = x["rel_path"]
                fq = x["fqn"]
                reg_cfg = registered_cfg.get(fq)
                enriched.append({
                    "fqn": fq,
                    "name": fq.split(".")[-1],
                    "file": rel_p,
                    "rel_path": rel_p,
                    "line": x["line"],
                    "targets": x.get("targets") or [],
                    "target": ", ".join(x.get("targets") or []) or "?",
                    "registered": reg_cfg is not None,
                    "config": reg_cfg or "UNREGISTERED",
                })

            base_audit = {
                "configs": configs,
                "manifest_path": primary_manifest,
                "package": primary_pkg,
                "plugin": primary_plugin,
                "registered_total": len(registered_set),
                "registered_count": len(registered_set),
                "on_disk_total": len(on_disk),
                "total_mixin_annotations": len(on_disk),
                "total_mixin_files": len({x["rel_path"] for x in on_disk}),
                "unregistered_on_disk": unregistered_on_disk,
                "unregistered": [x["rel_path"] for x in unregistered_on_disk],
                "missing_on_disk": missing_on_disk,
                "plugin_rules": plugin_info,
                "mixins": enriched,
            }
            self._mixin_audit_cache = (fp_key, base_audit)

        t_low = target.strip().lower()
        if not t_low:
            return base_audit
        filtered = [
            m for m in base_audit["mixins"]
            if t_low in m["fqn"].lower() or t_low in m["file"].lower() or t_low in m["target"].lower()
        ]
        return {**base_audit, "mixins": filtered}

    def mixins(self, target: str = "", limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 2000))
        return list(self.mixin_audit(target=target)["mixins"][:lim])

    def includes(self, target: str = "", glob: str | None = None) -> dict[str, Any]:
        """Transitive GLSL #include / #moj_import DAG over jail-hardened files."""
        eff_glob = glob or "**/*.vsh|**/*.fsh|**/*.glsl|**/*.csh|**/*.comp|**/*.vert|**/*.frag|**/*.geom|**/*.wgsl"
        shader_files = self.files(glob=eff_glob, limit=2000)
        t_low = target.strip().lower()

        shader_by_name: dict[str, list[str]] = collections.defaultdict(list)
        shader_texts: dict[str, str] = {}
        for rel in shader_files:
            try:
                shader_texts[rel] = self._read_text_cached(rel)
            except (OSError, ValueError):
                continue
            shader_by_name[os.path.basename(rel)].append(rel)

        active: list[dict[str, Any]] = []
        commented: list[dict[str, Any]] = []
        by_family: dict[str, list[str]] = collections.defaultdict(list)
        by_stage: collections.Counter[str] = collections.Counter()
        header_graph: dict[str, list[str]] = {}
        non_standard: list[dict[str, Any]] = []
        fwd_edges: dict[str, list[str]] = {}
        rev_edges: dict[str, list[str]] = collections.defaultdict(list)

        for rel, txt in shader_texts.items():
            ext = os.path.splitext(rel)[1].lower()
            lines = [p[0] for p in _split_lines_exact(txt)]
            in_block = False
            resolved_targets: list[str] = []
            for idx, line in enumerate(lines, 1):
                s = line.strip()
                started_block = "/*" in s and "*/" not in s
                if started_block:
                    in_block = True
                m = self._INC_RE.match(s)
                is_comment = in_block or s.startswith("//")
                if m and not is_comment:
                    delim, inc_path = m.group(1), m.group(2)
                    inc_clean = inc_path.strip().lstrip("/")
                    base = os.path.basename(inc_clean)
                    cands = shader_by_name.get(base, [])
                    src_prefix = "src/test/" if rel.startswith("src/test/") else "src/main/"
                    same_root = [c for c in cands if c.startswith(src_prefix)]
                    chosen = same_root[0] if same_root else (cands[0] if cands else inc_clean)
                    resolved_targets.append(chosen)
                    rev_edges[chosen].append(rel)
                    if ext == ".glsl":
                        header_graph.setdefault(rel, []).append(inc_path)
                    if not t_low or t_low in inc_path.lower() or t_low in chosen.lower():
                        rec = {"file": rel, "line": idx, "include": inc_path, "resolved": chosen, "delim": delim, "text": s}
                        active.append(rec)
                        parts = rel.split("/")
                        if "shaders" in parts:
                            si = parts.index("shaders")
                            fam = parts[si + 1] if si + 1 < len(parts) else "root"
                        else:
                            fam = parts[0]
                        by_family[fam].append(rel)
                        by_stage[ext] += 1
                        if target and (delim != '"' or inc_path != target):
                            non_standard.append(rec)
                elif is_comment and t_low and t_low in line.lower():
                    commented.append({"file": rel, "line": idx, "text": s})
                if "*/" in s:
                    in_block = False
            fwd_edges[rel] = resolved_targets

        target_nodes: list[str] = []
        if t_low:
            target_nodes = [k for k in rev_edges if t_low in k.lower()]
        trans_visited: set[str] = set()
        q: collections.deque[str] = collections.deque()
        for tn in target_nodes:
            for inc_src in rev_edges.get(tn, []):
                if inc_src not in trans_visited:
                    q.append(inc_src)
        while q:
            cur = q.popleft()
            if cur in trans_visited:
                continue
            trans_visited.add(cur)
            for nxt in rev_edges.get(cur, []):
                if nxt not in trans_visited:
                    q.append(nxt)

        fam_summary = {
            k: {
                "files": len(set(v)),
                "vsh": sum(1 for f in set(v) if f.endswith(".vsh")),
                "fsh": sum(1 for f in set(v) if f.endswith(".fsh")),
                "glsl": sum(1 for f in set(v) if f.endswith(".glsl")),
            }
            for k, v in sorted(by_family.items())
        }
        return {
            "target": target,
            "total_scanned": len(shader_texts),
            "active_count": len(active),
            "unique_active_files": len({x["file"] for x in active}),
            "transitive_includers_count": len(trans_visited),
            "transitive_includers": sorted(trans_visited),
            "commented_count": len(commented),
            "commented": commented,
            "by_family": fam_summary,
            "by_stage": dict(by_stage),
            "non_standard": non_standard,
            "header_includes": header_graph,
        }

    def count(self, pattern: str, glob: str | None = None, regex: bool = False, per_file: bool = False) -> dict[str, Any]:
        skipped_large = 0
        skipped_binary = 0

        if regex:
            if len(pattern) > self._MAX_REGEX_LEN:
                raise ValueError(f"REGEX_TOO_LONG: pattern length {len(pattern)} > {self._MAX_REGEX_LEN}")
            if self._REDOS_NESTED_QUANT_RE.search(pattern):
                raise ValueError(f"REGEX_REDOS_BLOCKED: nested quantifier pattern rejected: {pattern!r}")

            safe_file_pairs: list[list[str]] = []
            for rel in self.files(glob=glob, limit=2000):
                try:
                    fp = self._safe_abs(rel)
                    fp_str = str(fp)
                    st = os.stat(fp_str)
                    if st.st_size > self._MAX_FILE_BYTES:
                        skipped_large += 1
                        continue
                    with open(fp_str, "rb") as fh:
                        head = fh.read(8192)
                    if b"\x00" in head:
                        skipped_binary += 1
                        continue
                    safe_file_pairs.append([rel, fp_str])
                except (OSError, PermissionError, ValueError):
                    continue

            req_bytes = json.dumps(
                {
                    "pattern": pattern,
                    "per_file": bool(per_file),
                    "max_line_len": self._MAX_REGEX_LINE_LEN,
                    "files": safe_file_pairs,
                },
                ensure_ascii=False,
            ).encode("utf-8")

            try:
                proc = subprocess.run(
                    [sys.executable, "-I", "-S", "-c", _REGEX_COUNT_WORKER_CODE],
                    input=req_bytes,
                    capture_output=True,
                    timeout=self._MAX_REGEX_WALL_SEC,
                    creationflags=CREATE_NO_WINDOW,
                )
            except subprocess.TimeoutExpired:
                out_to: dict[str, Any] = {
                    "pattern": pattern,
                    "total": 0,
                    "files_matched": 0,
                    "skipped_large": skipped_large,
                    "skipped_binary": skipped_binary,
                    "truncated_timeout": True,
                    "worker_killed": True,
                    "isolated_worker": True,
                }
                if per_file:
                    out_to["per_file"] = {}
                return out_to

            if proc.returncode != 0:
                err_txt = proc.stderr.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"REGEX_WORKER_FAILED (rc={proc.returncode}): {err_txt[:300]}")
            res_obj = json.loads(proc.stdout.decode("utf-8", errors="replace"))
            if not res_obj.get("ok"):
                raise ValueError(f"REGEX_INVALID: {res_obj.get('detail', 'compile failed')}")

            out_rx: dict[str, Any] = {
                "pattern": pattern,
                "total": int(res_obj["total"]),
                "files_matched": int(res_obj["files_matched"]),
                "skipped_large": skipped_large,
                "skipped_binary": skipped_binary,
                "truncated_timeout": False,
                "worker_killed": False,
                "isolated_worker": True,
            }
            if per_file:
                counts_map = {str(k): int(v) for k, v in (res_obj.get("per_file") or {}).items()}
                out_rx["per_file"] = dict(sorted(counts_map.items(), key=lambda kv: (-kv[1], kv[0])))
            return out_rx

        total = 0
        files_matched = 0
        counts_by_file: dict[str, int] = {}
        for rel in self.files(glob=glob, limit=2000):
            try:
                txt = self._read_text_cached(rel)
            except ValueError as exc:
                msg = str(exc)
                if "FILE_TOO_LARGE" in msg:
                    skipped_large += 1
                elif "BINARY_FILE" in msg:
                    skipped_binary += 1
                continue
            except (OSError, PermissionError):
                continue

            c = txt.count(pattern)
            if c > 0:
                total += c
                files_matched += 1
                if per_file:
                    counts_by_file[rel] = c

        out: dict[str, Any] = {
            "pattern": pattern,
            "total": total,
            "files_matched": files_matched,
            "skipped_large": skipped_large,
            "skipped_binary": skipped_binary,
            "truncated_timeout": False,
        }
        if per_file:
            out["per_file"] = dict(sorted(counts_by_file.items(), key=lambda kv: (-kv[1], kv[0])))
        return out


# ============================================================================
# HOST EXECUTION BROKER (In-Process `G`, `S`, `P`, `C`, `H` Implementation)
# ============================================================================

def _acquire_hot_contract_cache(repo_root: str | Path) -> tuple[ace_contracts.ContractCache | None, bool]:
    """Return (ContractCache, should_close) via canonical ace_contracts.get_hot_contract_cache() (Fixes B2)."""
    fn = getattr(ace_contracts, "get_hot_contract_cache", None)
    if callable(fn):
        try:
            return fn(repo_root)
        except Exception:
            return None, False
    if ace_common.is_ephemeral_repo_path(repo_root):
        try:
            return ace_contracts.ContractCache(repo_root), True
        except Exception:
            return None, False
    try:
        reg = ace_common.get_hot_repo_registry()
        cc = reg.get_or_create(
            repo_root,
            ace_common.SLOT_CONTRACT_CACHE,
            lambda: ace_contracts.ContractCache(repo_root),
        )
        return cc, False
    except Exception:
        return None, False


def _local_snap_lines_to_ast_boundary(
    numbered_lines: list[tuple[int, str]],
    req_start: int,
    req_end: int,
    total_lines: int,
    budget_bytes: int,
    cdict: dict[str, Any] | None,
    rel_path: str,
) -> dict[str, Any]:
    """Resilient fallback for ace_contracts.snap_lines_to_ast_boundary() matching frozen §4.2B contract."""
    bud = max(256, int(budget_bytes or 8000))
    rendered_all = [f"{ln}: {txt}" for ln, txt in numbered_lines]
    full_text = "\n".join(rendered_all)
    if _utf8_len(full_text) <= bud:
        last_ln = numbered_lines[-1][0] if numbered_lines else req_start
        return {
            "text": full_text,
            "cut_line": last_ln,
            "truncated": False,
            "snapped": False,
            "mid_symbol": "",
            "remaining_symbols": [],
        }

    # Collect AST symbol spans (classes' methods + top-level functions + GLSL functions)
    spans: list[tuple[str, int, int, list[dict[str, Any]]]] = []
    if isinstance(cdict, dict):
        for cls in cdict.get("classes") or []:
            for m in cls.get("methods") or []:
                s_ln = int(m.get("start_line") or 0)
                e_ln = int(m.get("end_line") or s_ln)
                if s_ln > 0 and e_ln >= s_ln:
                    spans.append((str(m.get("qualname") or m.get("name") or ""), s_ln, e_ln, list(m.get("guards") or [])))
        for fn_key in ("functions", "glsl_functions"):
            for fn in cdict.get(fn_key) or []:
                s_ln = int(fn.get("start_line") or 0)
                e_ln = int(fn.get("end_line") or s_ln)
                if s_ln > 0 and e_ln >= s_ln:
                    spans.append((str(fn.get("qualname") or fn.get("name") or ""), s_ln, e_ln, list(fn.get("guards") or [])))
    spans.sort(key=lambda t: (t[1], t[2]))

    trailer_reserve = 180
    line_bud = max(80, bud - trailer_reserve)
    used = 0
    raw_idx = 0
    for idx_i, rline in enumerate(rendered_all):
        add_b = _utf8_len(rline) + (1 if idx_i > 0 else 0)
        if used + add_b > line_bud:
            break
        used += add_b
        raw_idx = idx_i + 1
    if raw_idx == 0 and rendered_all:
        raw_idx = 1

    raw_cut_ln = numbered_lines[raw_idx - 1][0] if raw_idx > 0 else req_start
    cut_ln = raw_cut_ln
    snapped = False
    mid_symbol = ""
    extra_guard_note = ""

    enclosing_cut = [sp for sp in spans if sp[1] < raw_cut_ln < sp[2]]
    if enclosing_cut:
        enclosing_cut.sort(key=lambda sp: (sp[2] - sp[1], sp[1]))
        qn, s_ln, e_ln, guards = enclosing_cut[0]
        if s_ln > req_start:
            kept_idx = sum(1 for ln, _ in numbered_lines[:raw_idx] if ln < s_ln)
            kept_bytes = _utf8_len("\n".join(rendered_all[:kept_idx])) if kept_idx > 0 else 0
            if kept_idx >= 12 or kept_bytes >= int(line_bud * 0.45):
                cut_ln = s_ln - 1
                raw_idx = kept_idx
                snapped = True
        if not snapped:
            mid_symbol = f"{qn} L{s_ln}-{e_ln}"
            rem_guards = [g for g in guards if int(g.get("line") or 0) > cut_ln]
            if rem_guards:
                g_bits = [f"L{g.get('line')}:{str(g.get('cond') or '')[:20]}" for g in rem_guards[:2]]
                extra_guard_note = f" [rem-guards:{';'.join(g_bits)}]"

    rem_syms_objs = [sp for sp in spans if sp[2] > cut_ln and sp[1] <= req_end]
    rem_syms = [f"{sp[0].split('.')[-1]}(L{sp[1]}-{sp[2]})" for sp in rem_syms_objs]
    if rem_syms:
        shown = rem_syms[:3]
        more_n = len(rem_syms) - len(shown)
        more_s = f", +{more_n} more" if more_n > 0 else ""
        first_sym = rem_syms_objs[0][0].split(".")[-1]
        kind_tag = "snapped" if snapped else (f"mid-symbol: {mid_symbol}" if mid_symbol else "budget-capped")
        trailer = (
            f"... [{kind_tag} at L{cut_ln}/{total_lines}L; remaining: {', '.join(shown)}{more_s}"
            f"{extra_guard_note} | next: {rel_path}:{cut_ln + 1}-{req_end}@lines or ::{first_sym}]"
        )
    else:
        trailer = f"... [budget-capped at L{cut_ln}/{total_lines}L; remaining: (trailing lines only)]"
    if _utf8_len(trailer) > trailer_reserve:
        trailer = _utf8_truncate_head(trailer, trailer_reserve - 2) + "]"

    body_lines = rendered_all[:raw_idx]
    out_text = ("\n".join(body_lines) + "\n" + trailer) if body_lines else trailer
    while _utf8_len(out_text) > bud and len(body_lines) > 1:
        body_lines.pop()
        cut_ln = numbered_lines[len(body_lines) - 1][0]
        out_text = "\n".join(body_lines) + "\n" + trailer
    if _utf8_len(out_text) > bud:
        out_text = _utf8_truncate_head(out_text, bud)
    return {
        "text": out_text,
        "cut_line": cut_ln,
        "truncated": True,
        "snapped": snapped,
        "mid_symbol": mid_symbol,
        "remaining_symbols": rem_syms,
    }


class _VmBroker:
    """In-process JSON-RPC host broker servicing one ACE-VM script execution."""

    def __init__(
        self,
        repo_root: str,
        mode: str = "query",
        branch_id: str = "",
        root_cid: str = "default",
        cid: str = "",
        artifacts_dir: str = "",
        deadline: float = 0.0,
        max_emit_budget: int = DEFAULT_EMIT_BUDGET,
    ) -> None:
        self.repo_root = os.path.abspath(repo_root)
        self.repo_id, self.canon_repo_root = ace_common.ace_repo_id(self.repo_root)
        self.mode = mode.strip().lower()
        if self.mode not in ("query", "patch"):
            raise ValueError(f"Invalid ACE-VM mode '{mode}' (expected 'query' or 'patch').")
        self.branch_id = branch_id.strip()
        self.root_cid = root_cid or cid or "default"
        self.cid = cid or ""
        self.artifacts_dir = artifacts_dir or ""
        self.deadline = deadline or (time.perf_counter() + 60.0)
        self.max_emit_budget = max(512, min(int(max_emit_budget), DEFAULT_EMIT_BUDGET))

        self._branch_row: dict[str, Any] | None = None
        if self.branch_id:
            self._branch_row = ace_branch.get_branch(self.branch_id)

        self._graph_engine = ace_graph._get_engine()
        self._graph_con: sqlite3.Connection | None = None
        self._graph_synced = False
        self._fts_engine = _get_fts_engine()

        self._lines_cache: dict[str, list[str]] = {}
        self._outline_cache: dict[str, ace_outliner.OutlineResult] = {}
        self._graph_file_nodes_cache: dict[str, list[dict[str, Any]]] = {}
        self._safe_guest_g: SafeReadOnlyGuestG | None = None
        self._tombstone_cache: tuple[tuple[str, int, int], set[str]] | None = None

        self.compiler = _EvidenceCompiler(self)

    def close(self) -> None:
        if self._graph_con is not None:
            try:
                self._graph_con.close()
            except Exception:
                pass
            self._graph_con = None

    def _invalidate_file_cache(self, abs_path: str) -> None:
        key = ace_common.norm_path_key(abs_path)
        self._lines_cache.pop(key, None)
        self._outline_cache.pop(key, None)

    def _ensure_graph_con(self) -> sqlite3.Connection:
        if self._graph_con is not None:
            return self._graph_con
        if not self._graph_synced:
            sync_info = self._graph_engine.sync(self.repo_root)
            self._graph_synced = True
            db_path = Path(sync_info["db_path"])
        else:
            _, _, db_path = self._graph_engine.db_path_for(self.repo_root)
        self._graph_con = self._graph_engine._open_db_ro(db_path)
        return self._graph_con

    def _try_graph_v2(self, candidate_names: tuple[str, ...], **kwargs: Any) -> tuple[bool, Any]:
        """Gracefully invoke Graph v2 structured methods on AceGraphEngine if present."""
        for name in candidate_names:
            fn = getattr(self._graph_engine, name, None)
            if not callable(fn):
                continue
            try:
                sig = inspect.signature(fn)
                params = sig.parameters
                has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
                call_kw: dict[str, Any] = {}
                if "root_dir" in params:
                    call_kw["root_dir"] = self.repo_root
                elif "repo_root" in params:
                    call_kw["repo_root"] = self.repo_root
                for k, v in kwargs.items():
                    if k in params or has_var_kw:
                        call_kw[k] = v
                res = fn(**call_kw)
                if isinstance(res, (dict, list)):
                    return True, res
            except Exception:
                continue
        return False, None

    def _active_branch_jail(self) -> tuple[str, str] | None:
        """Return (isolation_kind, jail_root) if branch_id is valid and belongs to this repo."""
        row = self._branch_row
        if not row:
            return None
        if row.get("status") not in ("active", "ready"):
            return None
        iso = str(row.get("isolation_kind") or "")
        jail = str(row.get("jail_root") or "")
        if iso not in ("cow", "git_worktree") or not jail or not os.path.isdir(jail):
            return None
        if ace_common.norm_path_key(str(row.get("repo_root") or "")) != ace_common.norm_path_key(self.repo_root):
            return None
        return iso, jail

    def _get_branch_tombstones(self) -> set[str]:
        """Load normalized tombstone keys from active branch jail's .ace_tombstones.json."""
        jail_info = self._active_branch_jail()
        if not jail_info:
            return set()
        _, jail_root = jail_info
        tomb_file = os.path.join(jail_root, ".ace_tombstones.json")
        if not os.path.isfile(tomb_file) or _is_reparse_or_link(tomb_file):
            return set()
        try:
            st = os.stat(tomb_file)
            sig = (ace_common.norm_path_key(tomb_file), st.st_mtime_ns, st.st_size)
            if self._tombstone_cache is not None and self._tombstone_cache[0] == sig:
                return self._tombstone_cache[1]
            loaded = json.loads(Path(tomb_file).read_text(encoding="utf-8"))
            keys = (
                {_norm_tombstone_key(x) for x in loaded if str(x).strip()}
                if isinstance(loaded, list)
                else set()
            )
            self._tombstone_cache = (sig, keys)
            return keys
        except Exception:
            return set()

    def _resolve_read_file(self, raw_path: str) -> tuple[str, str, str] | None:
        """Resolve a repo-relative or absolute path safely inside repo_root (with branch jail overlay & tombstones).

        Returns (rel_posix_path, actual_abs_path_to_read, source_tag) or None.
        """
        p_str = str(raw_path or "").strip()
        if not p_str:
            return None
        if p_str.startswith("file:///"):
            p_str = unquote(p_str[8:]).replace("/", os.sep)
        ok_safe, safe_reason = ace_common.validate_safe_rel_or_abs_path(p_str, allow_abs=True, reject_tilde=True)
        if not ok_safe:
            raise PermissionError(f"PATH_JAIL_VIOLATION: {safe_reason} rejected: {raw_path!r}")

        jail_info = self._active_branch_jail()
        if os.path.isabs(p_str):
            abs_cand = os.path.abspath(p_str)
            # Check if path is inside active branch jail_root first
            if jail_info:
                _, jail_root = jail_info
                rel_j = ace_branch._safe_relpath_posix(abs_cand, jail_root)
                if rel_j and os.path.isfile(abs_cand) and not _is_reparse_or_link(abs_cand):
                    if _norm_tombstone_key(rel_j) == ".ace_tombstones.json":
                        return None
                    return rel_j, abs_cand, "branch_jail"
            rel = ace_branch._safe_relpath_posix(abs_cand, self.repo_root)
        else:
            if jail_info:
                _, jail_root = jail_info
                jail_cand = os.path.abspath(os.path.join(jail_root, p_str))
                rel_j = ace_branch._safe_relpath_posix(jail_cand, jail_root)
                if rel_j is None and _is_subpath_norm(jail_cand, jail_root):
                    # Reparse/junction escape inside jail_root -> fail closed!
                    return None
                if rel_j:
                    if _norm_tombstone_key(rel_j) == ".ace_tombstones.json":
                        return None
                    if os.path.isfile(jail_cand) and not _is_reparse_or_link(jail_cand):
                        return rel_j, jail_cand, "branch_jail"
            abs_cand = os.path.abspath(os.path.join(self.repo_root, p_str))
            rel = ace_branch._safe_relpath_posix(abs_cand, self.repo_root)

        if not rel:
            return None

        # Overlay active branch jail file if present; enforce .ace_tombstones.json before repo_root fallback!
        if jail_info:
            _, jail_root = jail_info
            if _norm_tombstone_key(rel) == ".ace_tombstones.json":
                return None
            jail_abs = os.path.abspath(os.path.join(jail_root, rel.replace("/", os.sep)))
            if os.path.isfile(jail_abs) and not _is_reparse_or_link(jail_abs) and ace_branch._safe_relpath_posix(jail_abs, jail_root) == rel:
                return rel, jail_abs, "branch_jail"
            tombstones = self._get_branch_tombstones()
            if tombstones and (
                _norm_tombstone_key(rel) in tombstones
                or (not os.path.isabs(p_str) and _norm_tombstone_key(p_str) in tombstones)
            ):
                return None

        primary_abs = os.path.abspath(os.path.join(self.repo_root, rel.replace("/", os.sep)))
        if os.path.isfile(primary_abs) and not _is_reparse_or_link(primary_abs):
            return rel, primary_abs, "repo_root"
        return None

    def _read_lines_cached(self, abs_path: str) -> list[str]:
        key = ace_common.norm_path_key(abs_path)
        cached = self._lines_cache.get(key)
        if cached is not None:
            return cached
        raw = Path(abs_path).read_bytes()
        text = _decode_bytes_safe(raw)
        lines = text.splitlines()
        self._lines_cache[key] = lines
        return lines

    def _get_outline_cached(self, abs_path: str) -> ace_outliner.OutlineResult:
        key = ace_common.norm_path_key(abs_path)
        cached = self._outline_cache.get(key)
        if cached is not None:
            return cached
        res, _txt = ace_outliner.outline_file(abs_path)
        self._outline_cache[key] = res
        return res

    def _get_file_symbols(self, rel_path: str, abs_path: str) -> list[dict[str, Any]]:
        """Get AST symbols for a file (graph DB if unmodified repo file, else ace_outliner)."""
        is_repo_file = ace_common.norm_path_key(abs_path).startswith(
            ace_common.norm_path_key(self.repo_root) + os.sep
        )
        cache_key = f"{ace_common.norm_path_key(abs_path)}"
        if cache_key in self._graph_file_nodes_cache:
            return self._graph_file_nodes_cache[cache_key]

        syms: list[dict[str, Any]] = []
        if is_repo_file:
            try:
                con = self._ensure_graph_con()
                rows = con.execute(
                    "SELECT n.kind, n.name, n.qualname, n.signature, n.start_line, n.end_line, n.return_type, f.lang "
                    "FROM nodes n JOIN files f ON f.id = n.file_id "
                    "WHERE lower(f.rel_path) = lower(?) ORDER BY n.start_line",
                    (rel_path,),
                ).fetchall()
                for r in rows:
                    syms.append({
                        "file": rel_path,
                        "rel_path": rel_path,
                        "kind": r[0],
                        "name": r[1],
                        "qualname": r[2],
                        "signature": r[3],
                        "line": int(r[4]),
                        "start_line": int(r[4]),
                        "end_line": int(r[5]),
                        "return_type": r[6],
                        "lang": r[7],
                    })
            except Exception:
                syms = []

        if not syms and os.path.isfile(abs_path):
            try:
                ores = self._get_outline_cached(abs_path)
                for s in ores.symbols:
                    syms.append({
                        "file": rel_path,
                        "rel_path": rel_path,
                        "kind": s.kind,
                        "name": s.name,
                        "qualname": s.qualname,
                        "signature": s.signature,
                        "line": int(s.start_line),
                        "start_line": int(s.start_line),
                        "end_line": int(s.end_line),
                        "return_type": "",
                        "lang": ores.lang,
                    })
            except Exception:
                syms = []

        self._graph_file_nodes_cache[cache_key] = syms
        return syms

    def _enclosing_for_file_line(self, rel_path: str, abs_path: str, line: int) -> dict[str, Any] | None:
        syms = self._get_file_symbols(rel_path, abs_path)
        cands = [s for s in syms if s["start_line"] <= line <= s["end_line"]]
        if not cands:
            return None
        # Prefer innermost symbol (smallest span; tie-break non-class/method/function over container)
        def _rank(s: dict[str, Any]) -> tuple[int, int]:
            span = max(0, s["end_line"] - s["start_line"])
            is_container = 1 if s["kind"] in ("class", "interface", "struct", "namespace", "module") else 0
            return (span, is_container)

        return min(cands, key=_rank)

    def _check_ast_span_chop(self, rel_path: str, abs_path: str, start: int, end: int) -> str:
        """Return `[AST_SPAN_WARNING]` if `end` cuts mid-method/function before its closing line."""
        syms = self._get_file_symbols(rel_path, abs_path)
        callable_kinds = {"function", "method", "constructor", "def", "fn", "func", "arrow_function"}
        cands = [
            s for s in syms
            if s["kind"].lower() in callable_kinds and s["start_line"] <= end < s["end_line"]
        ]
        if not cands:
            return ""
        innermost = min(cands, key=lambda s: max(0, s["end_line"] - s["start_line"]))
        return (
            f"[AST_SPAN_WARNING] L{start}-L{end} cuts mid-{innermost['kind']} "
            f"'{innermost['qualname']}' (L{innermost['start_line']}-L{innermost['end_line']})"
        )

    # -------------------- RPC Dispatcher --------------------
    def dispatch(self, method: str, args: dict[str, Any]) -> Any:
        handlers: dict[str, Any] = {
            "g_find": lambda a: self._g_find(**a),
            "g_callers": lambda a: self._g_callers(**a),
            "g_callees": lambda a: self._g_callees(**a),
            "g_impact": lambda a: self._g_impact(**a),
            "g_path": lambda a: self._g_path(**a),
            "g_mixins": lambda a: self._g_mixins(**a),
            "g_mixin_audit": lambda a: self._g_mixin_audit(**a),
            "g_mixin_map": lambda a: self._g_mixin_map(**a),
            "g_shaders": lambda a: self._g_shaders(**a),
            "g_json_configs": lambda a: self._g_json_configs(**a),
            "g_field_writes": lambda a: self._g_field_writes(**a),
            "g_field_refs": lambda a: self._g_field_refs(**a),
            "g_field_access": lambda a: self._g_field_access(**a),
            "g_tests_for": lambda a: self._g_tests_for(**a),
            "g_verify_exhaustive": lambda a: self._g_verify_exhaustive(**a),
            "g_enclosing": lambda a: self._g_enclosing(**a),
            "g_files": lambda a: self._g_files(**a),
            "g_contracts": lambda a: self._g_contracts(**a),
            "g_guards": lambda a: self._g_guards(**a),
            "g_overrides": lambda a: self._g_overrides(**a),
            "g_includes": lambda a: self._g_includes(**a),
            "g_count": lambda a: self._g_count(**a),
            "s_grep": lambda a: self._s_grep(**a),
            "s_read": lambda a: self._s_read(**a),
            "s_ast_slice": lambda a: self._s_ast_slice(**a),
            "s_diff": lambda a: self._s_diff(**a),
            "s_symbol": lambda a: self._s_symbol(**a),
            "s_files": lambda a: self._s_files(**a),
            "s_json_load": lambda a: self._s_json_load(**a),
            "p_hashline_edit": lambda a: self._p_hashline_edit(**a),
            "p_symbol_replace": lambda a: self._p_symbol_replace(**a),
            "p_batch_replace": lambda a: self._p_batch_replace(**a),
            "p_verify_and_diagnose": lambda a: self._p_verify_and_diagnose(**a),
            "p_falsify": lambda a: self._p_falsify(**a),
            "c_add": lambda a: self.compiler.add(a["title"], a["text"]),
            "c_table": lambda a: self.compiler.table(a["title"], a["headers"], a["rows"]),
            "c_cite": lambda a: self.compiler.cite(a["path"], a["start"], a.get("end"), a.get("label", "")),
            "c_prove_zero": lambda a: self.compiler.prove_zero(a["pattern"], a.get("scope"), bool(a.get("regex", False))),
            "c_write_artifact": lambda a: self.compiler.write_artifact(a["abs_path"], a["content"]),
            "c_audit_artifact": lambda a: self.compiler.audit_artifact(a["abs_path"]),
            "c_emit": lambda a: self.compiler.emit(
                min(int(a.get("budget_bytes", DEFAULT_EMIT_BUDGET)), self.max_emit_budget),
                mark_explicit=True,
            ),
            "h_put": lambda a: _HANDLE_STORE.heap_put(self.root_cid, a["key"], a["val"]),
            "h_get": lambda a: self._h_get(a["key"]),
            "h_keys": lambda a: _HANDLE_STORE.heap_keys(self.root_cid),
        }
        fn = handlers.get(method)
        if fn is None:
            raise ValueError(f"Unknown RPC method: {method}")
        return fn(args)

    def _h_get(self, key: str) -> dict[str, Any]:
        found, val = _HANDLE_STORE.heap_get(self.root_cid, key)
        return {"found": found, "val": val}

    # -------------------- G: Semantic Graph v2 + Fallbacks --------------------

    @staticmethod
    def _node_row_to_dict(r: tuple[Any, ...]) -> dict[str, Any]:
        # Standard columns: id, file_id, kind, name, qualname, signature, return_type, modifiers, start_line, end_line, rel_path, lang, is_test
        return {
            "id": int(r[0]),
            "file": r[10],
            "rel_path": r[10],
            "line": int(r[8]),
            "start_line": int(r[8]),
            "end_line": int(r[9]),
            "name": r[3],
            "qualname": r[4],
            "kind": r[2],
            "signature": r[5],
            "return_type": r[6],
            "modifiers": r[7],
            "lang": r[11],
            "is_test": bool(r[12]) if len(r) > 12 else False,
        }

    def _g_find(self, query: str = "", kind: str = "", lang: str = "", path: str = "", limit: int = 80) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        ok_v2, res_v2 = self._try_graph_v2(
            ("find_structured", "find_symbols_structured", "find_symbols"),
            query=query, kind=kind, lang=lang, path=path, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, list):
            return res_v2[:limit]

        con = self._ensure_graph_con()
        conds: list[str] = []
        params: list[Any] = []
        if kind:
            conds.append("lower(n.kind) = lower(?)")
            params.append(kind.strip())
        if lang:
            conds.append("lower(f.lang) = lower(?)")
            params.append(lang.strip())
        if path:
            conds.append("lower(f.rel_path) LIKE lower(?)")
            params.append("%" + path.replace("\\", "/").strip() + "%")

        cols = "n.id, n.file_id, n.kind, n.name, n.qualname, n.signature, n.return_type, n.modifiers, n.start_line, n.end_line, f.rel_path, f.lang, f.is_test"
        where_extra = (" AND " + " AND ".join(conds)) if conds else ""

        rows: list[tuple[Any, ...]] = []
        seen_ids: set[int] = set()
        q = (query or "").strip()
        if q:
            # 1. Exact/substring LIKE match first (catches camelCase substrings & dotted qualnames)
            like_rows = con.execute(
                f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id "
                f"WHERE (lower(n.name) LIKE lower(?) OR lower(n.qualname) LIKE lower(?)){where_extra} "
                f"ORDER BY (lower(n.name) = lower(?)) DESC, (lower(n.qualname) = lower(?)) DESC, f.rel_path, n.start_line LIMIT ?",
                [f"%{q}%", f"%{q}%"] + params + [q, q, limit],
            ).fetchall()
            for r in like_rows:
                if r[0] not in seen_ids:
                    seen_ids.add(r[0])
                    rows.append(r)

            # 2. FTS5 token match if more room remains
            if len(rows) < limit:
                toks = re.findall(r"[A-Za-z0-9_]+", q)
                if toks:
                    fts_q = " ".join(f'"{t}"*' for t in toks[:5])
                    try:
                        fts_rows = con.execute(
                            f"SELECT {cols} FROM nodes_fts nf JOIN nodes n ON n.id = nf.rowid JOIN files f ON f.id = n.file_id "
                            f"WHERE nodes_fts MATCH ?{where_extra} LIMIT ?",
                            [fts_q] + params + [limit],
                        ).fetchall()
                        for r in fts_rows:
                            if r[0] not in seen_ids and len(rows) < limit:
                                seen_ids.add(r[0])
                                rows.append(r)
                    except sqlite3.OperationalError:
                        pass
        else:
            where_sql = (" WHERE " + " AND ".join(conds)) if conds else ""
            rows = con.execute(
                f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id{where_sql} ORDER BY f.rel_path, n.start_line LIMIT ?",
                params + [limit],
            ).fetchall()

        return [self._node_row_to_dict(r) for r in rows]

    def _g_callers(self, target: str, depth: int = 1, limit: int = 100) -> dict[str, Any]:
        depth = max(1, min(int(depth), 4))
        limit = max(1, min(int(limit), 500))
        ok_v2, res_v2 = self._try_graph_v2(
            ("callers_structured", "get_callers_structured", "get_callers"),
            target=target, depth=depth, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, dict) and "nodes" in res_v2:
            res_v2.setdefault("resolution_mode", "static_ast_only")
            return res_v2

        con = self._ensure_graph_con()
        matched, _ = self._graph_engine._resolve_target_nodes(con, target, "", self.repo_root)
        if not matched:
            return {
                "target": target,
                "resolved": [],
                "nodes": [],
                "edges": [],
                "depth": depth,
                "resolution_mode": "static_ast_only",
            }
        _, partners = self._graph_engine._expand_cpp_decl_def_partners(con, matched)
        resolved_dicts = [
            {
                "id": int(r[0]), "file": r[12], "rel_path": r[12], "line": int(r[8]),
                "start_line": int(r[8]), "end_line": int(r[9]), "name": r[3],
                "qualname": r[4], "kind": r[2], "lang": r[14],
            }
            for r in partners
        ]

        frontier = {int(r[0]) for r in partners}
        visited_ids = set(frontier)
        nodes_out: list[dict[str, Any]] = []
        edges_out: list[dict[str, Any]] = []
        seen_node_keys: set[tuple[Any, ...]] = set()

        for hop in range(1, depth + 1):
            if not frontier or len(edges_out) >= limit:
                break
            qm = ",".join("?" for _ in frontier)
            rows = con.execute(
                f"SELECT DISTINCT e.src_node_id, sf.rel_path, e.line, COALESCE(sn.name, '<file>'), "
                f"COALESCE(sn.qualname, '<file>'), COALESCE(sn.kind, 'file'), COALESCE(sn.start_line, e.line), "
                f"COALESCE(sn.end_line, e.line), e.dst_node_id, e.kind, e.resolution_mode, e.confidence, sf.lang "
                f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                f"WHERE e.dst_node_id IN ({qm}) ORDER BY e.confidence DESC LIMIT ?",
                list(frontier) + [limit],
            ).fetchall()
            next_frontier: set[int] = set()
            for r in rows:
                if len(edges_out) >= limit:
                    break
                snid, srel, eln, sname, sqn, skind, ssl, sel, dnid, ekind, rmode, conf, slang = r
                edges_out.append({
                    "from_id": snid,
                    "from_qualname": sqn,
                    "from_file": srel,
                    "line": int(eln),
                    "to_id": dnid,
                    "kind": ekind,
                    "hop": hop,
                    "confidence": float(conf),
                    "resolution_mode": rmode,
                })
                nkey = (snid, srel, sqn, int(ssl))
                if nkey not in seen_node_keys:
                    seen_node_keys.add(nkey)
                    nodes_out.append({
                        "id": snid,
                        "file": srel,
                        "rel_path": srel,
                        "line": int(ssl),
                        "start_line": int(ssl),
                        "end_line": int(sel),
                        "call_line": int(eln),
                        "name": sname,
                        "qualname": sqn,
                        "kind": skind,
                        "lang": slang,
                        "hop": hop,
                    })
                if snid is not None and int(snid) not in visited_ids:
                    visited_ids.add(int(snid))
                    next_frontier.add(int(snid))
            frontier = next_frontier

        return {
            "target": target,
            "resolved": resolved_dicts,
            "nodes": nodes_out,
            "edges": edges_out,
            "depth": depth,
            "resolution_mode": "static_ast_only",
        }

    def _g_callees(self, target: str, depth: int = 1, limit: int = 100) -> dict[str, Any]:
        depth = max(1, min(int(depth), 4))
        limit = max(1, min(int(limit), 500))
        ok_v2, res_v2 = self._try_graph_v2(
            ("callees_structured", "get_callees_structured", "get_callees"),
            target=target, depth=depth, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, dict) and "nodes" in res_v2:
            res_v2.setdefault("resolution_mode", "static_ast_only")
            return res_v2

        con = self._ensure_graph_con()
        matched, _ = self._graph_engine._resolve_target_nodes(con, target, "", self.repo_root)
        if not matched:
            return {
                "target": target,
                "resolved": [],
                "nodes": [],
                "edges": [],
                "depth": depth,
                "resolution_mode": "static_ast_only",
            }
        _, partners = self._graph_engine._expand_cpp_decl_def_partners(con, matched)
        resolved_dicts = [
            {
                "id": int(r[0]), "file": r[12], "rel_path": r[12], "line": int(r[8]),
                "start_line": int(r[8]), "end_line": int(r[9]), "name": r[3],
                "qualname": r[4], "kind": r[2], "lang": r[14],
            }
            for r in partners
        ]

        frontier = {int(r[0]) for r in partners}
        visited_ids = set(frontier)
        nodes_out: list[dict[str, Any]] = []
        edges_out: list[dict[str, Any]] = []
        seen_node_keys: set[tuple[Any, ...]] = set()

        for hop in range(1, depth + 1):
            if not frontier or len(edges_out) >= limit:
                break
            qm = ",".join("?" for _ in frontier)
            rows = con.execute(
                f"SELECT DISTINCT e.src_node_id, e.dst_node_id, COALESCE(df.rel_path, '<external>'), "
                f"COALESCE(dn.name, e.raw_target), COALESCE(dn.qualname, e.raw_target), "
                f"COALESCE(dn.kind, 'external'), COALESCE(dn.start_line, 0), COALESCE(dn.end_line, 0), "
                f"e.line, e.kind, e.resolution_mode, e.confidence, COALESCE(df.lang, '') "
                f"FROM edges e LEFT JOIN nodes dn ON dn.id = e.dst_node_id LEFT JOIN files df ON df.id = e.dst_file_id "
                f"WHERE e.src_node_id IN ({qm}) ORDER BY e.confidence DESC LIMIT ?",
                list(frontier) + [limit],
            ).fetchall()
            next_frontier: set[int] = set()
            for r in rows:
                if len(edges_out) >= limit:
                    break
                snid, dnid, drel, dname, dqn, dkind, dsl, deln, eln, ekind, rmode, conf, dlang = r
                edges_out.append({
                    "from_id": snid,
                    "to_id": dnid,
                    "to_qualname": dqn,
                    "to_file": drel,
                    "line": int(eln),
                    "kind": ekind,
                    "hop": hop,
                    "confidence": float(conf),
                    "resolution_mode": rmode,
                })
                nkey = (dnid, drel, dqn, int(dsl))
                if nkey not in seen_node_keys:
                    seen_node_keys.add(nkey)
                    nodes_out.append({
                        "id": dnid,
                        "file": drel,
                        "rel_path": drel,
                        "line": int(dsl),
                        "start_line": int(dsl),
                        "end_line": int(deln),
                        "call_line": int(eln),
                        "name": dname,
                        "qualname": dqn,
                        "kind": dkind,
                        "lang": dlang,
                        "hop": hop,
                    })
                if dnid is not None and int(dnid) not in visited_ids:
                    visited_ids.add(int(dnid))
                    next_frontier.add(int(dnid))
            frontier = next_frontier

        return {
            "target": target,
            "resolved": resolved_dicts,
            "nodes": nodes_out,
            "edges": edges_out,
            "depth": depth,
            "resolution_mode": "static_ast_only",
        }

    def _g_impact(self, target: str, depth: int = 2, limit: int = 120) -> dict[str, Any]:
        depth = max(1, min(int(depth), 4))
        limit = max(1, min(int(limit), 500))
        ok_v2, res_v2 = self._try_graph_v2(
            ("impact_structured", "get_impact_structured"),
            target=target, depth=depth, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, dict):
            res_v2.setdefault("resolution_mode", "static_ast_only")
            return res_v2

        callers_res = self._g_callers(target=target, depth=depth, limit=limit)
        direct = [n for n in callers_res["nodes"] if n.get("hop") == 1]
        transitive = [n for n in callers_res["nodes"] if n.get("hop", 1) > 1]
        affected_files = sorted({
            str(n.get("file") or "")
            for n in (callers_res["resolved"] + callers_res["nodes"])
            if n.get("file") and n.get("file") != "<external>"
        })
        tests = self._g_tests_for(target)
        return {
            "target": target,
            "resolved": callers_res["resolved"],
            "direct_callers": direct,
            "transitive_callers": transitive,
            "affected_files": affected_files,
            "affected_tests": tests,
            "edges": callers_res["edges"],
            "depth": depth,
            "resolution_mode": "static_ast_only",
        }

    def _g_path(
        self,
        src: str,
        dst: str,
        max_depth: int = 6,
        kinds: list[str] | None = None,
    ) -> dict[str, Any]:
        """Shortest call/edge path via ace_graph.query_path() with local bidirectional BFS fallback."""
        src_s = str(src or "").strip()
        dst_s = str(dst or "").strip()
        depth_lim = max(1, min(int(max_depth or 6), 8))
        eff_kinds = tuple(
            str(k).strip().upper() for k in (kinds or ("CALLS", "OVERRIDES", "MIXIN_TARGETS", "WRITES_FIELD", "READS_FIELD"))
            if str(k).strip()
        ) or ("CALLS", "OVERRIDES", "MIXIN_TARGETS", "WRITES_FIELD", "READS_FIELD")

        ok_v2, res_v2 = self._try_graph_v2(
            ("query_path",),
            src=src_s,
            dst=dst_s,
            max_depth=depth_lim,
            kinds=list(eff_kinds),
        )
        if ok_v2 and isinstance(res_v2, dict) and "paths" in res_v2:
            return res_v2

        if not src_s or not dst_s:
            return {
                "src": src_s,
                "dst": dst_s,
                "found": False,
                "depth_searched": 0,
                "paths": [],
                "rendered": f"PATH {src_s} -> {dst_s}: not found (empty endpoint)",
            }

        con = self._ensure_graph_con()
        src_matched, _ = self._graph_engine._resolve_target_nodes(con, src_s, "", self.repo_root)
        dst_matched, _ = self._graph_engine._resolve_target_nodes(con, dst_s, "", self.repo_root)
        src_ids = {int(r[0]) for r in (src_matched or ())}
        dst_ids = {int(r[0]) for r in (dst_matched or ())}
        if not src_ids or not dst_ids:
            return {
                "src": src_s,
                "dst": dst_s,
                "found": False,
                "depth_searched": 0,
                "paths": [],
                "rendered": f"PATH {src_s} -> {dst_s}: endpoint unresolved (src={len(src_ids)}, dst={len(dst_ids)})",
            }

        def _fetch_node_meta(nids: set[int]) -> dict[int, tuple[str, str, int]]:
            if not nids:
                return {}
            qm_n = ",".join("?" for _ in nids)
            out_m: dict[int, tuple[str, str, int]] = {}
            for r in con.execute(
                f"SELECT n.id, n.qualname, f.rel_path, n.start_line FROM nodes n JOIN files f ON f.id = n.file_id "
                f"WHERE n.id IN ({qm_n})",
                list(nids),
            ).fetchall():
                out_m[int(r[0])] = (str(r[1]), str(r[2]), int(r[3] or 0))
            return out_m

        # Direct overlap (0-hop)
        common_0 = sorted(src_ids & dst_ids)
        if common_0:
            meta0 = _fetch_node_meta(set(common_0[:3]))
            p0 = [
                [{"node_id": nid, "qualname": meta0[nid][0], "rel_path": meta0[nid][1], "line": meta0[nid][2], "edge_kind": "SELF"}]
                for nid in common_0[:3]
                if nid in meta0
            ]
            rendered0 = f"PATH {src_s} -> {dst_s} (0 hops): " + (p0[0][0]["qualname"] if p0 else src_s)
            return {
                "src": src_s,
                "dst": dst_s,
                "found": bool(p0),
                "depth_searched": 0,
                "paths": p0,
                "rendered": rendered0,
            }

        # Bidirectional BFS with visited cap 2,000
        qm_k = ",".join("?" for _ in eff_kinds)
        fwd_parent: dict[int, tuple[int, str, int]] = {nid: (-1, "", 0) for nid in src_ids}
        bwd_parent: dict[int, tuple[int, str, int]] = {nid: (-1, "", 0) for nid in dst_ids}
        fwd_front: set[int] = set(src_ids)
        bwd_front: set[int] = set(dst_ids)
        meets: list[int] = []
        depth_searched = 0
        max_visited = 2_000

        for step in range(1, depth_lim + 1):
            if not fwd_front or not bwd_front or (len(fwd_parent) + len(bwd_parent)) >= max_visited:
                break
            depth_searched = step
            expand_fwd = len(fwd_front) <= len(bwd_front)
            if expand_fwd:
                qm_f = ",".join("?" for _ in fwd_front)
                rows_f = con.execute(
                    f"SELECT src_node_id, dst_node_id, kind, line FROM edges "
                    f"WHERE src_node_id IN ({qm_f}) AND dst_node_id IS NOT NULL AND kind IN ({qm_k})",
                    list(fwd_front) + list(eff_kinds),
                ).fetchall()
                nxt_f: set[int] = set()
                for sn, dn, ek, eln in rows_f:
                    sn_i, dn_i = int(sn), int(dn)
                    if dn_i not in fwd_parent:
                        fwd_parent[dn_i] = (sn_i, str(ek), int(eln or 0))
                        nxt_f.add(dn_i)
                        if dn_i in bwd_parent:
                            meets.append(dn_i)
                    if len(fwd_parent) + len(bwd_parent) >= max_visited:
                        break
                fwd_front = nxt_f
            else:
                qm_b = ",".join("?" for _ in bwd_front)
                rows_b = con.execute(
                    f"SELECT src_node_id, dst_node_id, kind, line FROM edges "
                    f"WHERE dst_node_id IN ({qm_b}) AND src_node_id IS NOT NULL AND kind IN ({qm_k})",
                    list(bwd_front) + list(eff_kinds),
                ).fetchall()
                nxt_b: set[int] = set()
                for sn, dn, ek, eln in rows_b:
                    sn_i, dn_i = int(sn), int(dn)
                    if sn_i not in bwd_parent:
                        bwd_parent[sn_i] = (dn_i, str(ek), int(eln or 0))
                        nxt_b.add(sn_i)
                        if sn_i in fwd_parent:
                            meets.append(sn_i)
                    if len(fwd_parent) + len(bwd_parent) >= max_visited:
                        break
                bwd_front = nxt_b
            if meets:
                break

        raw_paths: list[list[tuple[int, str]]] = []
        seen_sigs: set[tuple[int, ...]] = set()
        for mid in meets:
            # Reconstruct src -> ... -> mid
            left: list[tuple[int, str]] = []
            cur = mid
            guard = 0
            while cur != -1 and guard <= depth_lim + 2:
                prev, ek, _eln = fwd_parent.get(cur, (-1, "", 0))
                left.append((cur, ek))
                cur = prev
                guard += 1
            left.reverse()
            # Reconstruct mid -> ... -> dst
            right: list[tuple[int, str]] = []
            cur = mid
            guard = 0
            while guard <= depth_lim + 2:
                nxt, ek, _eln = bwd_parent.get(cur, (-1, "", 0))
                if nxt == -1:
                    break
                right.append((nxt, ek))
                cur = nxt
                guard += 1
            full = left + right
            if len(full) - 1 > depth_lim:
                continue
            sig = tuple(n for n, _ in full)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                raw_paths.append(full)
            if len(raw_paths) >= 3:
                break

        all_nids = {nid for p in raw_paths for nid, _ in p}
        nmeta = _fetch_node_meta(all_nids)
        paths_out: list[list[dict[str, Any]]] = []
        rendered_lines: list[str] = []
        for idx_p, rp in enumerate(raw_paths, 1):
            p_dicts: list[dict[str, Any]] = []
            segs: list[str] = []
            for nid, ek in rp:
                qn, rel_p, sln = nmeta.get(nid, (f"node#{nid}", "", 0))
                p_dicts.append({
                    "node_id": nid,
                    "qualname": qn,
                    "rel_path": rel_p,
                    "line": sln,
                    "edge_kind": ek or "START",
                })
                segs.append(f"{qn}({rel_p}:L{sln})" if not ek else f"-[{ek}]-> {qn}({rel_p}:L{sln})")
            paths_out.append(p_dicts)
            rendered_lines.append(f"  #{idx_p} ({len(rp) - 1} hops): " + " ".join(segs))

        if paths_out:
            rendered = f"PATH {src_s} -> {dst_s} ({len(paths_out)} path(s), depth={depth_searched}):\n" + "\n".join(rendered_lines)
        else:
            rendered = f"PATH {src_s} -> {dst_s}: no path found within max_depth={depth_lim}"
        return {
            "src": src_s,
            "dst": dst_s,
            "found": bool(paths_out),
            "depth_searched": depth_searched,
            "paths": paths_out,
            "rendered": rendered,
        }

    def _g_mixin_map(self, target: str = "") -> dict[str, Any]:
        """Return Manifest 2.5 mixins map (`registered_total`, `unregistered`, `plugin_rules`, `hook_summary`, `by_target`)."""
        t_low = str(target or "").strip().lower()
        mixins_data: dict[str, Any] = {}
        try:
            if hasattr(ace_contracts, "build_manifest_graph"):
                mdata = ace_contracts.build_manifest_graph(self.repo_root)
                if isinstance(mdata, dict) and isinstance(mdata.get("mixins"), dict):
                    mixins_data = dict(mdata["mixins"])
        except Exception:
            mixins_data = {}

        audit = self._g_mixin_audit(target=target)
        by_target = dict(mixins_data.get("by_target") or {})
        hook_summary = dict(mixins_data.get("hook_summary") or {})
        unregistered = list(mixins_data.get("unregistered") or audit.get("unregistered") or [])
        plugin_rules = mixins_data.get("plugin_rules")
        if plugin_rules is None:
            plugin_rules = mixins_data.get("plugin") or []
        reg_total = int(mixins_data.get("registered_total") or audit.get("registered_count") or 0)

        # Backfill by_target / hook_summary from SafeReadOnlyGuestG mixin_audit if Track E1 not yet landed
        if not by_target and isinstance(audit.get("mixins"), list):
            for mx in audit["mixins"]:
                m_name = str(mx.get("name") or "")
                m_rel = str(mx.get("rel_path") or mx.get("file") or "")
                for tgt in (mx.get("targets") or []):
                    by_target.setdefault(str(tgt), []).append(m_name)
                if m_name and m_name not in hook_summary:
                    ann = mx.get("annotations") or {}
                    hook_summary[m_name] = {
                        "rel_path": m_rel,
                        "targets": list(mx.get("targets") or []),
                        "Shadow_fields": int(ann.get("Shadow", 0)),
                        "Shadow_methods": 0,
                        "Overwrite": int(ann.get("Overwrite", 0)),
                        "Inject": int(ann.get("Inject", 0)),
                        "Redirect": int(ann.get("Redirect", 0)),
                        "Override": 0,
                        "other_hooks": sum(
                            int(v) for k, v in ann.items()
                            if k not in ("Shadow", "Overwrite", "Inject", "Redirect")
                        ),
                        "total_hooks": sum(int(v) for v in ann.values()),
                        "methods": {},
                    }

        if t_low:
            by_target = {
                k: v for k, v in by_target.items()
                if t_low in str(k).lower() or any(t_low in str(x).lower() for x in (v if isinstance(v, list) else [v]))
            }
            hook_summary = {
                k: v for k, v in hook_summary.items()
                if t_low in str(k).lower()
                or t_low in str((v or {}).get("rel_path") or "").lower()
                or any(t_low in str(tg).lower() for tg in ((v or {}).get("targets") or []))
            }
            unregistered = [u for u in unregistered if t_low in str(u).lower()]

        return {
            "target": str(target or ""),
            "registered_total": reg_total,
            "unregistered": unregistered,
            "plugin_rules": plugin_rules,
            "hook_summary": hook_summary,
            "by_target": by_target,
        }

    def _g_mixins(self, target: str = "", limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        ok_v2, res_v2 = self._try_graph_v2(
            ("query_mixins", "mixins_structured", "get_mixins_structured", "get_mixins"),
            target=target, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, list):
            return res_v2[:limit]

        con = self._ensure_graph_con()
        if target:
            rows = con.execute(
                "SELECT sf.rel_path, e.line, COALESCE(sn.name, '<file>'), COALESCE(sn.qualname, '<file>'), "
                "e.receiver, e.raw_target, e.meta_json, e.kind "
                "FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                "WHERE e.kind IN ('MIXIN_TARGETS', 'MIXIN_REGISTERS') AND ("
                "  lower(e.raw_target) LIKE lower(?) OR lower(e.receiver) LIKE lower(?) "
                "  OR lower(COALESCE(sn.qualname,'')) LIKE lower(?) OR lower(sf.rel_path) LIKE lower(?)"
                ") ORDER BY sf.rel_path, e.line LIMIT ?",
                (f"%{target}%", f"%{target}%", f"%{target}%", f"%{target}%", limit),
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT sf.rel_path, e.line, COALESCE(sn.name, '<file>'), COALESCE(sn.qualname, '<file>'), "
                "e.receiver, e.raw_target, e.meta_json, e.kind "
                "FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                "WHERE e.kind IN ('MIXIN_TARGETS', 'MIXIN_REGISTERS') ORDER BY sf.rel_path, e.line LIMIT ?",
                (limit,),
            ).fetchall()

        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                meta_d = json.loads(r[6] or "{}")
            except Exception:
                meta_d = {}
            ek = str(r[7] or "MIXIN_TARGETS")
            out.append({
                "file": r[0],
                "rel_path": r[0],
                "line": int(r[1]),
                "start_line": int(r[1]),
                "end_line": int(r[1]),
                "name": r[2],
                "qualname": r[3],
                "kind": "mixin_register" if ek == "MIXIN_REGISTERS" else "mixin_target",
                "edge_kind": ek,
                "receiver": r[4],
                "raw_target": r[5],
                "meta": meta_d,
            })
        return out

    def _g_shaders(self, target: str = "", limit: int = 150) -> dict[str, Any]:
        limit = max(1, min(int(limit), 500))
        ok_v2, res_v2 = self._try_graph_v2(
            ("query_shaders", "shaders_structured", "get_shaders_structured", "get_shaders"),
            target=target, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, dict):
            return res_v2

        con = self._ensure_graph_con()
        shader_edge_kinds = "('SHADER_BINDS','JSON_CONFIGURES_SHADER','SHADER_INCLUDE','SHADER_STAGE')"
        if target:
            rows = con.execute(
                f"SELECT sf.rel_path, e.line, e.raw_target, COALESCE(df.rel_path, ''), e.resolution_mode, e.meta_json, e.kind "
                f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN files df ON df.id = e.dst_file_id "
                f"WHERE e.kind IN {shader_edge_kinds} AND ("
                f"  lower(sf.rel_path) LIKE lower(?) OR lower(COALESCE(df.rel_path,'')) LIKE lower(?) OR lower(e.raw_target) LIKE lower(?)"
                f") ORDER BY sf.rel_path, e.line LIMIT ?",
                (f"%{target}%", f"%{target}%", f"%{target}%", limit),
            ).fetchall()
            shader_files = [
                r[0] for r in con.execute(
                    "SELECT rel_path FROM files WHERE (lang IN ('glsl','hlsl','wgsl','shader') "
                    "OR lower(rel_path) LIKE '%.glsl' OR lower(rel_path) LIKE '%.vert' OR lower(rel_path) LIKE '%.frag' "
                    "OR lower(rel_path) LIKE '%.comp' OR lower(rel_path) LIKE '%.vsh' OR lower(rel_path) LIKE '%.fsh') "
                    "AND lower(rel_path) LIKE lower(?) ORDER BY rel_path LIMIT ?",
                    (f"%{target}%", limit),
                ).fetchall()
            ]
        else:
            rows = con.execute(
                f"SELECT sf.rel_path, e.line, e.raw_target, COALESCE(df.rel_path, ''), e.resolution_mode, e.meta_json, e.kind "
                f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN files df ON df.id = e.dst_file_id "
                f"WHERE e.kind IN {shader_edge_kinds} ORDER BY sf.rel_path, e.line LIMIT ?",
                (limit,),
            ).fetchall()
            shader_files = [
                r[0] for r in con.execute(
                    "SELECT rel_path FROM files WHERE lang IN ('glsl','hlsl','wgsl','shader') "
                    "OR lower(rel_path) LIKE '%.glsl' OR lower(rel_path) LIKE '%.vert' OR lower(rel_path) LIKE '%.frag' "
                    "OR lower(rel_path) LIKE '%.comp' OR lower(rel_path) LIKE '%.vsh' OR lower(rel_path) LIKE '%.fsh' "
                    "ORDER BY rel_path LIMIT ?",
                    (limit,),
                ).fetchall()
            ]

        bindings: list[dict[str, Any]] = []
        for r in rows:
            try:
                meta_d = json.loads(r[5] or "{}")
            except Exception:
                meta_d = {}
            bindings.append({
                "file": r[0],
                "rel_path": r[0],
                "line": int(r[1]),
                "start_line": int(r[1]),
                "end_line": int(r[1]),
                "name": r[2],
                "qualname": r[2],
                "kind": "json_shader_config" if r[6] == "JSON_CONFIGURES_SHADER" else "shader_binding",
                "edge_kind": r[6],
                "target_file": r[3],
                "resolution_mode": r[4],
                "meta": meta_d,
            })
        return {
            "target": target,
            "bindings": bindings,
            "files": shader_files,
            "count": len(bindings),
        }

    def _g_json_configs(self, target: str = "", key: str = "", limit: int = 120) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        ok_v2, res_v2 = self._try_graph_v2(
            ("query_json_configs", "json_configs_structured", "get_json_configs", "json_configs"),
            target=target, key_filter=key, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, list):
            return res_v2[:limit]

        # 1. Check Graph v2 7.0 JSON nodes (`files.lang='json'`, `nodes.kind='key'`) & semantic JSON edges first!
        tgt_low = (target or "").strip().lower()
        key_low = (key or "").strip().lower()
        try:
            con = self._ensure_graph_con()
            json_f_cnt = int(con.execute("SELECT COUNT(*) FROM files WHERE lang='json'").fetchone()[0])
            if json_f_cnt > 0:
                conds = ["f.lang = 'json'"]
                params: list[Any] = []
                if key_low:
                    conds.append("(lower(n.name) LIKE lower(?) OR lower(n.qualname) LIKE lower(?))")
                    params.extend([f"%{key_low}%", f"%{key_low}%"])
                if tgt_low:
                    conds.append("(lower(f.rel_path) LIKE lower(?) OR lower(n.signature) LIKE lower(?) OR lower(n.qualname) LIKE lower(?))")
                    params.extend([f"%{tgt_low}%", f"%{tgt_low}%", f"%{tgt_low}%"])
                rows = con.execute(
                    f"SELECT f.rel_path, n.start_line, n.end_line, n.name, n.qualname, n.signature "
                    f"FROM nodes n JOIN files f ON f.id = n.file_id "
                    f"WHERE {' AND '.join(conds)} ORDER BY f.rel_path, n.start_line LIMIT ?",
                    params + [limit],
                ).fetchall()
                if rows:
                    return [
                        {
                            "file": r[0],
                            "rel_path": r[0],
                            "line": int(r[1]),
                            "start_line": int(r[1]),
                            "end_line": int(r[2]),
                            "name": r[3],
                            "qualname": r[4],
                            "kind": "json_config",
                            "key": r[3],
                            "value_preview": r[5][:180],
                        }
                        for r in rows
                    ]
        except Exception:
            pass

        # 2. Direct zero-dependency repo JSON config scanner fallback
        json_files = self._s_files(glob="*.json", limit=1000)
        results: list[dict[str, Any]] = []

        def _walk_json(obj: Any, prefix: str, out_hits: list[tuple[str, Any]]) -> None:
            if len(out_hits) >= 12:
                return
            if isinstance(obj, dict):
                for k_s, v in obj.items():
                    full_k = f"{prefix}.{k_s}" if prefix else str(k_s)
                    if key_low and (key_low in str(k_s).lower() or key_low in full_k.lower()):
                        out_hits.append((full_k, v))
                    elif tgt_low and not key_low and tgt_low in str(v).lower():
                        out_hits.append((full_k, v))
                    if isinstance(v, (dict, list)):
                        _walk_json(v, full_k, out_hits)
            elif isinstance(obj, list):
                for idx, v in enumerate(obj[:50]):
                    if isinstance(v, (dict, list)):
                        _walk_json(v, f"{prefix}[{idx}]", out_hits)
                    elif tgt_low and not key_low and tgt_low in str(v).lower():
                        out_hits.append((f"{prefix}[{idx}]", v))

        for rel in json_files:
            if len(results) >= limit:
                break
            resolved = self._resolve_read_file(rel)
            if not resolved:
                continue
            _, abs_p, _ = resolved
            try:
                if os.path.getsize(abs_p) > 2 * 1024 * 1024:
                    continue
                data = json.loads(Path(abs_p).read_bytes().decode("utf-8-sig"))
            except Exception:
                continue

            path_match = (not tgt_low) or (tgt_low in rel.lower())
            hits: list[tuple[str, Any]] = []
            if key_low or (tgt_low and not path_match):
                _walk_json(data, "", hits)
                if not hits:
                    continue
                for fk, fv in hits:
                    if len(results) >= limit:
                        break
                    prev = json.dumps(fv, ensure_ascii=False)[:180]
                    results.append({
                        "file": rel,
                        "rel_path": rel,
                        "line": 1,
                        "start_line": 1,
                        "end_line": 1,
                        "name": fk,
                        "qualname": f"{rel}::{fk}",
                        "kind": "json_config",
                        "key": fk,
                        "value_preview": prev,
                    })
            else:
                top_keys = list(data.keys())[:20] if isinstance(data, dict) else [f"list[{len(data)}]"]
                results.append({
                    "file": rel,
                    "rel_path": rel,
                    "line": 1,
                    "start_line": 1,
                    "end_line": 1,
                    "name": os.path.basename(rel),
                    "qualname": rel,
                    "kind": "json_config",
                    "key": "",
                    "top_keys": top_keys,
                })
        return results

    def _g_field_refs(self, target: str, kind: str = "all", limit: int = 100) -> dict[str, Any]:
        limit = max(1, min(int(limit), 500))
        kind_norm = (kind or "all").strip().lower()
        ok_v2, res_v2 = self._try_graph_v2(
            ("query_field_access", "field_refs_structured", "get_field_refs", "field_refs"),
            target=target, kind=kind_norm, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, dict):
            if "refs" in res_v2 and (res_v2.get("refs") or res_v2.get("field_nodes")):
                return res_v2
            if any(k in res_v2 for k in ("writes", "resets", "reads")):
                w_list = res_v2.get("writes") or []
                rs_list = res_v2.get("resets") or []
                rd_list = res_v2.get("reads") or []
                if w_list or rs_list or rd_list or res_v2.get("field_nodes"):
                    # Expose BOTH Graph v2 native keys (writes/resets/reads) AND unified refs list!
                    merged_refs: list[dict[str, Any]] = []
                    for bucket, k_label in (("writes", "write"), ("resets", "reset"), ("reads", "read")):
                        for item in (res_v2.get(bucket) or []):
                            if isinstance(item, dict):
                                cp = dict(item)
                                cp.setdefault("kind", k_label)
                                if "rel_path" in cp and "file" not in cp:
                                    cp["file"] = cp["rel_path"]
                                merged_refs.append(cp)
                    out_v2 = dict(res_v2)
                    out_v2["refs"] = merged_refs
                    out_v2.setdefault("writes_count", len(w_list) + len(rs_list))
                    out_v2.setdefault("reads_count", len(rd_list))
                    return out_v2

        # Check Graph v2 7.0 field write/reset edges first (WRITES_FIELD / RESETS_FIELD!)
        con = self._ensure_graph_con()
        short = re.split(r"(?:::|\.|->)", target.strip())[-1]
        write_edge_kinds = ("WRITES_FIELD", "RESETS_FIELD", "FIELD_WRITE", "WRITES")
        if kind_norm == "write" and short:
            qm = ",".join("?" for _ in write_edge_kinds)
            db_rows = con.execute(
                f"SELECT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.kind, e.raw_target, e.meta_json "
                f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                f"WHERE e.kind IN ({qm}) AND (lower(e.raw_target) = lower(?) OR lower(e.raw_target) LIKE lower(?)) "
                f"ORDER BY sf.rel_path, e.line LIMIT ?",
                list(write_edge_kinds) + [short, f"%.{short}", limit],
            ).fetchall()
            if db_rows:
                refs = []
                for r in db_rows:
                    try:
                        md = json.loads(r[5] or "{}")
                    except Exception:
                        md = {}
                    refs.append({
                        "file": r[0], "rel_path": r[0], "line": int(r[1]), "start_line": int(r[1]),
                        "end_line": int(r[1]), "name": r[4], "qualname": r[2],
                        "kind": "reset" if str(r[3]).upper() == "RESETS_FIELD" else "write",
                        "edge_kind": r[3],
                        "meta": md,
                    })
                return {
                    "target": target,
                    "kind": kind_norm,
                    "refs": refs,
                    "writes_count": len(refs),
                    "reads_count": 0,
                    "resolution_mode": "static_ast_v2",
                }

        # Hybrid Graph v2 writes + FTS5 syntactic read/write classifier (Graph v2 intentionally omits READS_FIELD bloat!)
        if not short:
            return {"target": target, "kind": kind_norm, "refs": [], "writes_count": 0, "reads_count": 0, "resolution_mode": "ast_fts_hybrid"}
        # Pull authoritative write/reset coords from Graph v2 7.0
        qm_w = ",".join("?" for _ in write_edge_kinds)
        ast_write_coords: set[tuple[str, int]] = {
            (str(r[0]).lower(), int(r[1]))
            for r in con.execute(
                f"SELECT sf.rel_path, e.line FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                f"WHERE e.kind IN ({qm_w}) AND (lower(e.raw_target) = lower(?) OR lower(e.raw_target) LIKE lower(?))",
                list(write_edge_kinds) + [short, f"%.{short}"],
            ).fetchall()
        }
        pat = rf"\b{re.escape(short)}\b"
        gres = self._s_grep(pattern=pat, path=None, regex=True, limit=min(limit * 2, 250), snap_ast=True)
        write_rx = re.compile(
            rf"(?:\b{re.escape(short)}\b\s*(?:=(?!=)|[+\-*/%&|^]=|<<=|>>=|\+\+|--)|(?:\+\+|--)\s*\b{re.escape(short)}\b)"
        )
        refs_out: list[dict[str, Any]] = []
        w_cnt = 0
        r_cnt = 0
        for m in gres["matches"]:
            line_txt = m["text"]
            stripped = line_txt.lstrip()
            if stripped.startswith(("//", "#", "/*", "*")):
                continue
            is_write = ((m["file"].lower(), int(m["line"])) in ast_write_coords) or bool(write_rx.search(line_txt))
            if is_write:
                w_cnt += 1
            else:
                r_cnt += 1
            if kind_norm == "write" and not is_write:
                continue
            if kind_norm == "read" and is_write:
                continue
            enc = m.get("enclosing") or {}
            refs_out.append({
                "file": m["file"],
                "rel_path": m["file"],
                "line": m["line"],
                "start_line": m["line"],
                "end_line": m["line"],
                "name": short,
                "qualname": enc.get("qualname") or m["file"],
                "kind": "write" if is_write else "read",
                "text": line_txt,
                "hashline": m["hashline"],
            })
            if len(refs_out) >= limit:
                break
        return {
            "target": target,
            "kind": kind_norm,
            "refs": refs_out,
            "writes_count": w_cnt,
            "reads_count": r_cnt,
            "resolution_mode": "ast_fts_hybrid",
        }

    def _g_field_access(self, target: str, kind: str = "all", limit: int = 100) -> dict[str, Any]:
        """Structured field read/write/reset access via ace_graph.query_field_access() with hybrid fallback."""
        limit = max(1, min(int(limit or 100), 500))
        kind_norm = (kind or "all").strip().lower()
        ok_v2, res_v2 = self._try_graph_v2(
            ("query_field_access", "field_refs"),
            target=target, kind=kind_norm, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, dict) and any(k in res_v2 for k in ("reads", "writes", "resets")):
            reads = list(res_v2.get("reads") or [])
            writes = list(res_v2.get("writes") or [])
            resets = list(res_v2.get("resets") or [])
            if reads or writes or resets or res_v2.get("field_nodes"):
                out_v2 = dict(res_v2)
                out_v2.setdefault("target", target)
                out_v2.setdefault("field_nodes", [])
                out_v2["reads"] = reads
                out_v2["writes"] = writes
                out_v2["resets"] = resets
                out_v2.setdefault("counts", {"reads": len(reads), "writes": len(writes), "resets": len(resets)})
                if "refs" not in out_v2:
                    merged: list[dict[str, Any]] = []
                    for bucket, lbl in ((writes, "write"), (resets, "reset"), (reads, "read")):
                        for it in bucket:
                            if isinstance(it, dict):
                                cp = dict(it)
                                cp.setdefault("kind", lbl)
                                if "rel_path" in cp and "file" not in cp:
                                    cp["file"] = cp["rel_path"]
                                merged.append(cp)
                    out_v2["refs"] = merged
                return out_v2

        ref_res = self._g_field_refs(target=target, kind=kind_norm, limit=limit)
        refs = list(ref_res.get("refs") or [])
        reads = [r for r in refs if str(r.get("kind") or "").lower() == "read"]
        writes = [r for r in refs if str(r.get("kind") or "").lower() == "write"]
        resets = [r for r in refs if str(r.get("kind") or "").lower() == "reset"]
        field_nodes: list[dict[str, Any]] = []
        try:
            short = re.split(r"(?:::|\.|->)", str(target or "").strip())[-1]
            if short:
                con = self._ensure_graph_con()
                frows = con.execute(
                    "SELECT n.id, f.rel_path, n.start_line, n.end_line, n.name, n.qualname, n.kind, f.lang "
                    "FROM nodes n JOIN files f ON f.id = n.file_id "
                    "WHERE n.kind IN ('field', 'constant') AND (lower(n.name) = lower(?) OR lower(n.qualname) = lower(?)) "
                    "LIMIT 10",
                    (short, str(target or "").strip()),
                ).fetchall()
                for fr in frows:
                    field_nodes.append({
                        "id": int(fr[0]),
                        "file": str(fr[1]),
                        "rel_path": str(fr[1]),
                        "line": int(fr[2] or 0),
                        "start_line": int(fr[2] or 0),
                        "end_line": int(fr[3] or 0),
                        "name": str(fr[4]),
                        "qualname": str(fr[5]),
                        "kind": str(fr[6]),
                        "lang": str(fr[7]),
                    })
        except Exception:
            field_nodes = []
        return {
            "target": target,
            "field_nodes": field_nodes,
            "reads": reads,
            "writes": writes,
            "resets": resets,
            "counts": {"reads": len(reads), "writes": len(writes), "resets": len(resets)},
            "refs": refs,
            "writes_count": len(writes) + len(resets),
            "reads_count": len(reads),
            "resolution_mode": ref_res.get("resolution_mode", "ast_fts_hybrid"),
        }

    def _g_field_writes(self, target: str, limit: int = 100) -> dict[str, Any]:
        ok_v2, res_v2 = self._try_graph_v2(
            ("field_writes_structured", "get_field_writes", "field_writes"),
            target=target, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, dict) and "writes" in res_v2:
            return res_v2
        res = self._g_field_refs(target=target, kind="write", limit=limit)
        return {
            "target": target,
            "writes": res["refs"],
            "count": len(res["refs"]),
            "resolution_mode": res["resolution_mode"],
        }

    def _g_tests_for(self, target: str) -> list[dict[str, Any]]:
        ok_v2, res_v2 = self._try_graph_v2(
            ("tests_for_structured", "get_tests_for", "tests_for"),
            target=target,
        )
        if ok_v2 and isinstance(res_v2, list):
            return res_v2

        con = self._ensure_graph_con()
        out: list[dict[str, Any]] = []
        seen_files: set[str] = set()
        if target:
            matched, file_row = self._graph_engine._resolve_target_nodes(con, target, "", self.repo_root)
            fids = list({int(r[1]) for r in matched}) if matched else ([int(file_row[0])] if file_row else [])
            if fids:
                qm = ",".join("?" for _ in fids)
                rows = con.execute(
                    f"SELECT DISTINCT sf.rel_path, sf.lang FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    f"WHERE e.dst_file_id IN ({qm}) AND (e.kind='TESTS' OR sf.is_test=1) ORDER BY sf.rel_path LIMIT 60",
                    fids,
                ).fetchall()
                for rel, lang in rows:
                    seen_files.add(rel)
                    out.append({
                        "file": rel, "rel_path": rel, "line": 1, "start_line": 1, "end_line": 1,
                        "name": os.path.basename(rel), "qualname": rel, "kind": "test_file", "lang": lang,
                    })
            # Also catch test files mentioning short symbol name via FTS5
            short = re.split(r"(?:::|\.|/)", target.strip())[-1]
            if len(short) >= 3:
                test_rels = {r[0] for r in con.execute("SELECT rel_path FROM files WHERE is_test=1").fetchall()}
                if test_rels:
                    gres = self._s_grep(pattern=short, path=None, regex=False, limit=120, snap_ast=False)
                    for m in gres["matches"]:
                        fp = m["file"]
                        if fp in test_rels and fp not in seen_files:
                            seen_files.add(fp)
                            out.append({
                                "file": fp, "rel_path": fp, "line": m["line"], "start_line": m["line"],
                                "end_line": m["line"], "name": os.path.basename(fp), "qualname": fp,
                                "kind": "test_mention",
                            })
        else:
            for rel, lang in con.execute("SELECT rel_path, lang FROM files WHERE is_test=1 ORDER BY rel_path LIMIT 100"):
                out.append({
                    "file": rel, "rel_path": rel, "line": 1, "start_line": 1, "end_line": 1,
                    "name": os.path.basename(rel), "qualname": rel, "kind": "test_file", "lang": lang,
                })
        return out

    def _g_verify_exhaustive(self, target: str, scope: str | None = None, limit: int = 120) -> dict[str, Any]:
        limit = max(1, min(int(limit), 500))
        ok_v2, res_v2 = self._try_graph_v2(
            ("verify_exhaustive_structured", "verify_exhaustive"),
            target=target, scope=scope, limit=limit,
        )
        if ok_v2 and isinstance(res_v2, dict) and "outside_scope_count" in res_v2:
            return res_v2

        # 1. AST graph hits (definitions + callers)
        ast_nodes = self._g_find(query=target, limit=limit)
        callers = self._g_callers(target=target, depth=1, limit=limit)
        ast_hits: list[dict[str, Any]] = []
        ast_coords: set[tuple[str, int]] = set()
        for n in ast_nodes:
            ast_hits.append(n)
            ast_coords.add((n["file"].lower(), int(n["line"])))
        for e in callers["edges"]:
            ast_coords.add((str(e["from_file"]).lower(), int(e["line"])))
            ast_hits.append({
                "file": e["from_file"], "rel_path": e["from_file"], "line": int(e["line"]),
                "start_line": int(e["line"]), "end_line": int(e["line"]),
                "name": e["from_qualname"], "qualname": e["from_qualname"], "kind": f"edge:{e['kind']}",
            })

        # 2. Repo-wide FTS5 literal search with mandatory outside_scope accounting!
        short = re.split(r"(?:::|\.)", target.strip())[-1] if "::" in target or "." in target else target.strip()
        fts_res = self._s_grep(pattern=short or target, path=scope, regex=False, limit=limit, snap_ast=True)
        in_scope_hits = fts_res["matches"]
        outside_hits = fts_res["outside_scope_sample"]
        outside_count = int(fts_res["outside_scope_count"])

        # AST Delta FTS5: hits found by FTS5 not present in static AST nodes/edges
        fts_only = [
            h for h in in_scope_hits
            if (h["file"].lower(), int(h["line"])) not in ast_coords
        ]
        return {
            "target": target,
            "scope": scope,
            "ast_count": len(ast_hits),
            "fts_in_scope_count": int(fts_res["total_in_scope"]),
            "fts_only_count": len(fts_only),
            "outside_scope_count": outside_count,
            "outside_scope_files": fts_res["outside_scope_files"],
            "outside_scope_hits": outside_hits,
            "ast_hits": ast_hits[:limit],
            "fts_hits": in_scope_hits[:limit],
            "fts_only_hits": fts_only[:limit],
            "resolution_mode": "ast_delta_fts5",
        }

    def _g_enclosing(self, path: str, line: int) -> dict[str, Any] | None:
        ok_v2, res_v2 = self._try_graph_v2(
            ("enclosing_symbol", "enclosing"),
            path=path, line=int(line),
        )
        if ok_v2 and isinstance(res_v2, dict):
            return res_v2
        resolved = self._resolve_read_file(path)
        if not resolved:
            return None
        rel_path, abs_path, _ = resolved
        return self._enclosing_for_file_line(rel_path, abs_path, int(line))

    def _get_safe_guest_g(self) -> SafeReadOnlyGuestG:
        if self._safe_guest_g is None:
            jail_info = self._active_branch_jail()
            jail_root = jail_info[1] if jail_info else self.repo_root
            self._safe_guest_g = SafeReadOnlyGuestG(repo_root=self.repo_root, jail_root=jail_root)
        return self._safe_guest_g

    def _g_mixin_audit(self, target: str = "") -> dict[str, Any]:
        return self._get_safe_guest_g().mixin_audit(target=target)

    def _g_files(self, glob: str | None = None, limit: int = 500) -> list[str]:
        return self._get_safe_guest_g().files(glob=glob, limit=limit)

    def _g_contracts(self, paths: list[str] | None = None, glob: str | None = None, limit: int = 60) -> list[dict[str, Any]]:
        return self._get_safe_guest_g().contracts(paths=paths, glob=glob, limit=limit)

    def _get_hot_contract_cache(self) -> tuple[ace_contracts.ContractCache | None, bool]:
        """Return (ContractCache, should_close) via canonical get_hot_contract_cache() (Fixes B2)."""
        return _acquire_hot_contract_cache(self.repo_root)

    def _g_guards(self, target: str) -> dict[str, Any]:
        """Return AST-extracted control-flow guards & literal/flag constants for a file or symbol."""
        t = str(target or "").strip()
        if not t:
            return {"target": t, "file": "", "guards": [], "constants": []}

        def _extract_from_cdict(cd: dict[str, Any], rel_p: str, sym_filter: str = "") -> dict[str, Any]:
            sf = sym_filter.lower()
            guards_out: list[dict[str, Any]] = []
            consts_out: list[dict[str, Any]] = []
            for cls in (cd.get("classes") or []):
                for f in (cls.get("fields") or []):
                    cv = str(f.get("const_val") or "")
                    if cv:
                        consts_out.append({
                            "name": f"{cls.get('qualname') or cls.get('name')}.{f.get('name')}",
                            "line": int(f.get("line") or 0),
                            "const_val": cv,
                        })
                for m in (cls.get("methods") or []):
                    qn = str(m.get("qualname") or m.get("name") or "")
                    if sf and sf not in qn.lower() and sf != str(m.get("name") or "").lower():
                        continue
                    gs = m.get("guards") or []
                    if gs:
                        guards_out.append({
                            "symbol": qn,
                            "start_line": int(m.get("start_line") or 0),
                            "end_line": int(m.get("end_line") or 0),
                            "guards": gs,
                        })
            for fn in (cd.get("functions") or []):
                qn = str(fn.get("qualname") or fn.get("name") or "")
                if sf and sf not in qn.lower() and sf != str(fn.get("name") or "").lower():
                    continue
                gs = fn.get("guards") or []
                if gs:
                    guards_out.append({
                        "symbol": qn,
                        "start_line": int(fn.get("start_line") or 0),
                        "end_line": int(fn.get("end_line") or 0),
                        "guards": gs,
                    })
            glsl = cd.get("glsl") or {}
            if isinstance(glsl, dict):
                for fn in (glsl.get("functions") or []):
                    qn = str(fn.get("name") or "")
                    if sf and sf not in qn.lower():
                        continue
                    gs = fn.get("guards") or []
                    if gs:
                        guards_out.append({
                            "symbol": qn,
                            "start_line": int(fn.get("start_line") or 0),
                            "end_line": int(fn.get("end_line") or 0),
                            "guards": gs,
                        })
            for c_item in (cd.get("constants") or []):
                cv = str(c_item.get("const_val") or "")
                if cv:
                    consts_out.append({
                        "name": str(c_item.get("name") or ""),
                        "line": int(c_item.get("line") or 0),
                        "const_val": cv,
                    })
            return {"target": t, "file": rel_p, "guards": guards_out, "constants": consts_out}

        resolved = None
        if "::" not in t:
            try:
                resolved = self._resolve_read_file(t)
            except PermissionError:
                resolved = None
        if resolved:
            rel_p, abs_p, src_tag = resolved
            if src_tag == "repo_root":
                cc, should_close = self._get_hot_contract_cache()
                try:
                    if cc is not None:
                        cd, _ = cc.get_contract(rel_p)
                    else:
                        cd = ace_contracts.extract_contract(Path(abs_p), Path(self.repo_root))
                finally:
                    if should_close and cc is not None:
                        cc.close()
            else:
                cd = ace_contracts.extract_contract(Path(abs_p), Path(self.repo_root))
            return _extract_from_cdict(cd, rel_p)

        # Fallback: locate symbol via graph find and inspect its defining file
        hits = self._g_find(query=t, limit=5)
        for h in hits:
            rel_h = str(h.get("file") or h.get("rel_path") or "")
            if not rel_h:
                continue
            res_h = self._resolve_read_file(rel_h)
            if not res_h:
                continue
            cd = ace_contracts.extract_contract(Path(res_h[1]), Path(self.repo_root))
            sym_leaf = t.split(".")[-1].split("::")[-1]
            return _extract_from_cdict(cd, res_h[0], sym_filter=sym_leaf)
        return {"target": t, "file": "", "guards": [], "constants": []}

    def _g_overrides(self, target: str, limit: int = 25) -> dict[str, Any]:
        """Query method/type OVERRIDES & implementations via AceGraphEngine.query_overrides (Section 4.5)."""
        ok_v2, res_v2 = self._try_graph_v2(("query_overrides",), symbol=target, limit=int(limit))
        if ok_v2 and isinstance(res_v2, dict):
            return res_v2
        return {"symbol": target, "overrides": [], "implemented_by": []}

    def _g_includes(self, target: str = "", glob: str | None = None) -> dict[str, Any]:
        return self._get_safe_guest_g().includes(target=target, glob=glob)

    def _g_count(self, pattern: str, glob: str | None = None, regex: bool = False, per_file: bool = False) -> dict[str, Any]:
        return self._get_safe_guest_g().count(pattern=pattern, glob=glob, regex=bool(regex), per_file=bool(per_file))

    # -------------------- S: Structural Search + AST-Snapped Hashline Reader --------------------

    @staticmethod
    def _matches_scope(rel_posix: str, scope_norm: str) -> bool:
        rl = rel_posix.lower()
        sc = scope_norm.lower().strip("/")
        if not sc:
            return True
        if any(ch in sc for ch in ("*", "?", "[")):
            return fnmatch.fnmatch(rl, sc) or fnmatch.fnmatch(os.path.basename(rl), sc)
        return rl == sc or rl.startswith(sc + "/")

    def _collect_fts_candidates(self, pattern: str, is_regex: bool) -> tuple[list[tuple[str, str]], str]:
        """Repo-wide zero-staleness FTS5 candidate retrieval with active branch jail overlay."""
        if is_regex:
            anchor = ace_fts._extract_regex_anchor(pattern)
        else:
            anchor = pattern if len(pattern) >= 3 else None

        con, _stats = self._fts_engine.sync(self.repo_root)
        try:
            candidates_map: dict[str, str] = {}
            plan = "direct_scan"
            if anchor is not None:
                plan = "fts5_trigram"
                q_fts = ace_fts._fts_quote_trigram(anchor)
                try:
                    rows = con.execute(
                        "SELECT f.rel_path, ft.content FROM files_fts ft JOIN files f ON f.id = ft.rowid WHERE files_fts MATCH ?",
                        (q_fts,),
                    ).fetchall()
                    for rel, content in rows:
                        candidates_map[rel] = content
                except sqlite3.OperationalError:
                    plan = "direct_scan_fallback"
                    anchor = None

            if anchor is None:
                rows = con.execute(
                    "SELECT f.rel_path, ft.content FROM files_fts ft JOIN files f ON f.id = ft.rowid"
                ).fetchall()
                for rel, content in rows:
                    candidates_map[rel] = content
        finally:
            con.close()

        # Overlay modified/added files from active branch jail and honor .ace_tombstones.json!
        jail_info = self._active_branch_jail()
        if jail_info:
            _, jail_root = jail_info
            tombstones = self._get_branch_tombstones()
            if tombstones:
                candidates_map = {
                    rel: txt
                    for rel, txt in candidates_map.items()
                    if _norm_tombstone_key(rel) not in tombstones
                }
            norm_to_rel: dict[str, str] = {_norm_tombstone_key(r): r for r in candidates_map}
            for cur_root, dirs, files in os.walk(jail_root, topdown=True, followlinks=False):
                rel_dp = os.path.relpath(cur_root, jail_root)
                dp_parts_low = () if rel_dp in (".", "") else tuple(p.lower() for p in rel_dp.replace("\\", "/").split("/"))
                safe_dirs: list[str] = []
                for d in dirs:
                    if ace_common.should_skip_dir(d, dp_parts_low):
                        continue
                    dp = os.path.join(cur_root, d)
                    if _is_reparse_or_link(dp):
                        continue
                    safe_dirs.append(d)
                dirs[:] = safe_dirs
                for fn in files:
                    fp = os.path.join(cur_root, fn)
                    if _is_reparse_or_link(fp):
                        continue
                    rel = ace_branch._safe_relpath_posix(fp, jail_root)
                    if not rel or _norm_tombstone_key(rel) == ".ace_tombstones.json":
                        continue
                    try:
                        raw = Path(fp).read_bytes()
                        if len(raw) <= ace_fts.MAX_FILE_BYTES and b"\x00" not in raw[:8192]:
                            rk = _norm_tombstone_key(rel)
                            old_rel = norm_to_rel.get(rk)
                            if old_rel is not None and old_rel != rel:
                                candidates_map.pop(old_rel, None)
                            candidates_map[rel] = _decode_bytes_safe(raw)
                            norm_to_rel[rk] = rel
                    except OSError:
                        continue

        return sorted(candidates_map.items(), key=lambda x: x[0]), plan

    def _s_grep(
        self,
        pattern: str,
        path: str | None = None,
        regex: bool = False,
        limit: int = 80,
        snap_ast: bool = True,
    ) -> dict[str, Any]:
        if not pattern:
            raise ValueError("S.grep: empty pattern.")
        limit = max(1, min(int(limit), 300))
        try:
            rx = re.compile(pattern, re.IGNORECASE) if regex else re.compile(re.escape(pattern), re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"S.grep: invalid regex '{pattern}': {exc}") from exc

        scope_norm = ""
        if path:
            raw_p = str(path).strip()
            if os.path.isabs(raw_p):
                rel_sc = ace_branch._safe_relpath_posix(raw_p.rstrip("/\\") or raw_p, self.repo_root)
                scope_norm = rel_sc or raw_p.replace("\\", "/")
            else:
                scope_norm = raw_p.replace("\\", "/").lstrip("./").rstrip("/")

        candidates, plan = self._collect_fts_candidates(pattern, is_regex=bool(regex))

        in_matches: list[dict[str, Any]] = []
        total_in_scope = 0
        files_hit_in_scope: set[str] = set()
        outside_count = 0
        outside_files: dict[str, int] = {}
        outside_sample: list[dict[str, Any]] = []

        for rel, text in candidates:
            lines = text.splitlines()
            hit_indices = [idx for idx, ln in enumerate(lines) if rx.search(ln)]
            if not hit_indices:
                continue

            is_in = self._matches_scope(rel, scope_norm) if scope_norm else True
            if not is_in:
                outside_count += len(hit_indices)
                outside_files[rel] = len(hit_indices)
                for h_idx in hit_indices:
                    if len(outside_sample) >= 25:
                        break
                    ln_no = h_idx + 1
                    ln_txt = lines[h_idx]
                    outside_sample.append({
                        "file": rel,
                        "rel_path": rel,
                        "line": ln_no,
                        "start_line": ln_no,
                        "end_line": ln_no,
                        "name": os.path.basename(rel),
                        "qualname": f"{rel}:L{ln_no}",
                        "kind": "outside_scope_hit",
                        "text": ln_txt[:240],
                    })
                continue

            files_hit_in_scope.add(rel)
            total_in_scope += len(hit_indices)

            if len(in_matches) >= limit:
                continue

            abs_for_ast = ""
            if snap_ast:
                res_f = self._resolve_read_file(rel)
                abs_for_ast = res_f[1] if res_f else os.path.join(self.repo_root, rel.replace("/", os.sep))

            for h_idx in hit_indices:
                if len(in_matches) >= limit:
                    break
                ln_no = h_idx + 1
                ln_txt = lines[h_idx]
                h2 = compute_line_hash(ln_txt)
                entry: dict[str, Any] = {
                    "file": rel,
                    "rel_path": rel,
                    "line": ln_no,
                    "start_line": ln_no,
                    "end_line": ln_no,
                    "hash": h2,
                    "name": os.path.basename(rel),
                    "qualname": f"{rel}:L{ln_no}",
                    "kind": "grep_hit",
                    "text": ln_txt[:300],
                    "hashline": format_hashline(ln_no, ln_txt[:300]),
                }
                if snap_ast:
                    enc = self._enclosing_for_file_line(rel, abs_for_ast, ln_no)
                    entry["enclosing"] = enc
                    # Find nearest structural block header (e.g., case "#moj_import":) above hit_line
                    floor_ln = max(1, enc["start_line"] if enc else ln_no - 15, ln_no - 15)
                    block_hdr = ""
                    for scan_ln in range(ln_no, floor_ln - 1, -1):
                        cand_l = lines[scan_ln - 1]
                        if _BLOCK_HDR_RE.match(cand_l):
                            block_hdr = f"L{scan_ln}: {cand_l.strip()[:160]}"
                            break
                    entry["block_header"] = block_hdr

                    # Full enclosing method if <= 20 lines (kills context=1 truncation!); else AST-bounded +-3 lines
                    if enc and (enc["end_line"] - enc["start_line"] + 1) <= 20:
                        lo = max(1, enc["start_line"])
                        hi = min(len(lines), enc["end_line"])
                        entry["snapped_full_symbol"] = True
                    else:
                        sym_lo = enc["start_line"] if enc else 1
                        sym_hi = enc["end_line"] if enc else len(lines)
                        lo = max(1, sym_lo, ln_no - 3)
                        hi = min(len(lines), sym_hi, ln_no + 3)
                        entry["snapped_full_symbol"] = False
                    entry["snippet_span"] = [lo, hi]
                    entry["snippet"] = "\n".join(format_hashline(j, lines[j - 1][:260]) for j in range(lo, hi + 1))
                in_matches.append(entry)

        top_out_files = dict(sorted(outside_files.items(), key=lambda kv: (-kv[1], kv[0]))[:30])
        return {
            "pattern": pattern,
            "path": path,
            "plan": plan,
            "matches": in_matches,
            "shown": len(in_matches),
            "total_in_scope": total_in_scope,
            "files_hit": len(files_hit_in_scope),
            "outside_scope_count": outside_count,
            "outside_scope_files": top_out_files,
            "outside_scope_sample": outside_sample,
        }

    def _s_read(
        self,
        path: str,
        start: int = 1,
        end: int | None = None,
        hashline: bool = True,
        numbered: bool = True,
    ) -> dict[str, Any]:
        resolved = self._resolve_read_file(path)
        if not resolved:
            raise FileNotFoundError(f"S.read: file not found inside repo_root: '{path}'")
        rel_path, abs_path, src_tag = resolved
        all_lines = self._read_lines_cached(abs_path)
        total = len(all_lines)
        lo = max(1, int(start or 1))
        if end is None:
            hi = min(total, lo + 199)
        else:
            hi = min(total, max(lo, int(end)))
        truncated = False
        if (hi - lo + 1) > 500:
            hi = lo + 499
            truncated = True

        out_lines: list[str] = []
        raw_slice: list[str] = []
        if total > 0 and lo <= total:
            for ln_no in range(lo, hi + 1):
                txt = all_lines[ln_no - 1]
                raw_slice.append(txt)
                if not numbered:
                    out_lines.append(txt)
                else:
                    out_lines.append(format_hashline(ln_no, txt) if hashline else f"{ln_no}: {txt}")

        # Warn if slice chops mid-method at either start or end
        warnings_list: list[str] = []
        if total > 0 and lo <= total:
            end_warn = self._check_ast_span_chop(rel_path, abs_path, lo, hi)
            if end_warn:
                warnings_list.append(end_warn)
            enc_start = self._enclosing_for_file_line(rel_path, abs_path, lo)
            if enc_start and enc_start["kind"].lower() in ("function", "method", "constructor") and lo > enc_start["start_line"]:
                warnings_list.append(
                    f"[AST_SPAN_WARNING] start L{lo} begins mid-{enc_start['kind']} "
                    f"'{enc_start['qualname']}' (starts at L{enc_start['start_line']})"
                )

        return {
            "file": rel_path,
            "source": src_tag,
            "start": lo,
            "end": hi if total > 0 else 0,
            "total_lines": total,
            "truncated": truncated,
            "numbered": bool(numbered),
            "lines": out_lines,
            "raw_lines": raw_slice,
            "raw_text": "\n".join(raw_slice),
            "text": "\n".join(out_lines),
            "enclosing_warning": " | ".join(warnings_list),
        }

    def _s_ast_slice(
        self,
        path: str,
        start: int | str = 1,
        end: int | None = None,
        max_bytes: int = 8000,
    ) -> dict[str, Any]:
        """Jailed AST-boundary-snapped slice (`S.ast_slice(path, start=1, end=None, max_bytes=8000)` or `S.ast_slice(file, sym)`)."""
        bud = max(256, min(int(max_bytes or 8000), HARD_MAX_UTF8_BYTES))
        resolved = self._resolve_read_file(path)
        if not resolved:
            raise FileNotFoundError(f"S.ast_slice: file not found inside repo_root: '{path}'")
        rel_path, abs_path, src_tag = resolved
        all_lines = self._read_lines_cached(abs_path)
        total = len(all_lines)

        cdict: dict[str, Any] | None = None
        if Path(abs_path).suffix.lower() in ace_contracts.EXT_TO_LANG:
            if src_tag == "repo_root":
                cc, should_close = self._get_hot_contract_cache()
                try:
                    if cc is not None:
                        cdict, _ = cc.get_contract(rel_path)
                    else:
                        cdict = ace_contracts.extract_contract(Path(abs_path), Path(self.repo_root))
                except Exception:
                    cdict = None
                finally:
                    if should_close and cc is not None:
                        cc.close()
            else:
                try:
                    cdict = ace_contracts.extract_contract(Path(abs_path), Path(self.repo_root))
                except Exception:
                    cdict = None

        sym_resolved_name = ""
        if isinstance(start, str):
            sym_query = start.strip()
            if not sym_query:
                raise ValueError("S.ast_slice: empty symbol name")
            sym_res = self._s_symbol(path, sym_query, hashline=False, numbered=True)
            if sym_res.get("found") is False:
                return sym_res
            lo = int(sym_res.get("start_line") or sym_res.get("start") or 1)
            hi = int(sym_res.get("end_line") or sym_res.get("end") or lo)
            sym_resolved_name = str(sym_res.get("qualname") or sym_res.get("symbol") or sym_query)
        else:
            lo = max(1, int(start or 1))
            hi = total if end is None else min(total, max(lo, int(end)))

        numbered_lines: list[tuple[int, str]] = (
            [(ln_no, all_lines[ln_no - 1]) for ln_no in range(lo, min(hi, total) + 1)]
            if total > 0 and lo <= total
            else []
        )

        snap_fn = getattr(ace_contracts, "snap_lines_to_ast_boundary", None)
        if callable(snap_fn):
            try:
                snapped_res = snap_fn(numbered_lines, lo, hi, total, bud, cdict, rel_path)
            except Exception:
                snapped_res = _local_snap_lines_to_ast_boundary(numbered_lines, lo, hi, total, bud, cdict, rel_path)
        else:
            snapped_res = _local_snap_lines_to_ast_boundary(numbered_lines, lo, hi, total, bud, cdict, rel_path)

        cut_ln = int(snapped_res.get("cut_line") or hi)
        raw_slice = [all_lines[ln_no - 1] for ln_no in range(lo, min(cut_ln, total) + 1)] if total > 0 and lo <= total else []
        out_text = str(snapped_res.get("text") or "")
        return {
            "file": rel_path,
            "source": src_tag,
            "symbol": sym_resolved_name,
            "start": lo,
            "end": cut_ln if total > 0 else 0,
            "cut_line": cut_ln,
            "total_lines": total,
            "truncated": bool(snapped_res.get("truncated")),
            "snapped": bool(snapped_res.get("snapped")),
            "mid_symbol": str(snapped_res.get("mid_symbol") or ""),
            "remaining_symbols": list(snapped_res.get("remaining_symbols") or []),
            "numbered": True,
            "lines": out_text.splitlines(),
            "raw_lines": raw_slice,
            "raw_text": "\n".join(raw_slice),
            "text": out_text,
            "enclosing_warning": "",
        }

    def _s_diff(
        self,
        path: str = "",
        ref: str = "HEAD",
        max_bytes: int = 8000,
    ) -> str:
        """Read-only jailed unified diff (`S.diff(path='', ref='HEAD', max_bytes=8000)` or `S.diff(text_or_file_a, text_or_file_b)`)."""
        bud = max(256, min(int(max_bytes or 8000), HARD_MAX_UTF8_BYTES))
        p_raw = str(path or "")
        r_raw = str(ref if ref is not None else "HEAD")

        def _clamp_diff(text: str) -> str:
            if _utf8_len(text) <= bud:
                return text
            suffix = "\n... [diff truncated at max_bytes]"
            avail = max(64, bud - _utf8_len(suffix))
            return _utf8_truncate_head(text, avail) + suffix

        # In-memory text-to-text diff when multiline text is passed directly
        if "\n" in p_raw or "\n" in r_raw:
            ud = list(
                difflib.unified_diff(
                    p_raw.splitlines(keepends=True),
                    r_raw.splitlines(keepends=True),
                    fromfile="a",
                    tofile="b",
                    n=3,
                )
            )
            return _clamp_diff("".join(ud))

        p_str = p_raw.strip()
        r_str = r_raw.strip() or "HEAD"

        # Two jailed files diff: S.diff("file_a.py", "file_b.py") when ref != "HEAD"
        if p_str and r_str != "HEAD":
            is_git_ref_like = bool(re.fullmatch(r"(?:HEAD(?:[~^]\d*)*|[0-9a-fA-F]{7,40}|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", r_str))
            if r_str.startswith("-"):
                raise PermissionError(f"SECURITY_GATE: git diff ref cannot start with '-': {r_str!r}")
            # Validate p_str first (must still block tilde/ADS/traversal attacks!)
            ok_p, why_p = ace_common.validate_safe_rel_or_abs_path(p_str, allow_abs=True, reject_tilde=True)
            if not ok_p:
                raise PermissionError(f"PATH_JAIL_VIOLATION: {why_p} rejected: {p_raw!r}")
            res_a = self._resolve_read_file(p_str)
            res_b = None
            if not is_git_ref_like:
                ok_r, _why_r = ace_common.validate_safe_rel_or_abs_path(r_str, allow_abs=True, reject_tilde=True)
                if ok_r:
                    res_b = self._resolve_read_file(r_str)
            if res_a is not None and res_b is not None:
                raw_a = Path(res_a[1]).read_bytes()
                raw_b = Path(res_b[1]).read_bytes()
                return _clamp_diff(ace_branch._make_unified_diff(f"{res_a[0]} -> {res_b[0]}", raw_a, raw_b))
            if res_a is None and not is_git_ref_like:
                # Two short inline strings like S.diff("foo", "bar")
                ud = list(
                    difflib.unified_diff(
                        (p_raw + "\n").splitlines(keepends=True),
                        (r_raw + "\n").splitlines(keepends=True),
                        fromfile="a",
                        tofile="b",
                        n=3,
                    )
                )
                return _clamp_diff("".join(ud))

        if r_str.startswith("-") or any(ord(ch) < 32 for ch in r_str) or not re.fullmatch(r"[A-Za-z0-9_./~^@{}:\-]+", r_str):
            raise PermissionError(f"SECURITY_GATE: invalid git diff ref {r_str!r}")

        target_rel = ""
        if p_str:
            ok_p, why_p = ace_common.validate_safe_rel_or_abs_path(p_str, allow_abs=True, reject_tilde=True)
            if not ok_p:
                raise PermissionError(f"PATH_JAIL_VIOLATION: {why_p} rejected: {p_raw!r}")
            resolved = self._resolve_read_file(p_str)
            if resolved is not None:
                target_rel = resolved[0]
            else:
                abs_cand = os.path.abspath(p_str) if os.path.isabs(p_str) else os.path.abspath(os.path.join(self.repo_root, p_str))
                rel_chk = ace_branch._safe_relpath_posix(abs_cand, self.repo_root)
                if not rel_chk:
                    raise PermissionError(f"PATH_JAIL_VIOLATION: path escapes repo_root: {p_raw!r}")
                target_rel = rel_chk

        # Priority 1: Active isolated branch diff vs base_dir (zero git dep for CoW!)
        jail_info = self._active_branch_jail()
        if jail_info and self._branch_row is not None:
            iso, jail_root = jail_info
            if iso == "cow" and target_rel:
                base_dir = str(self._branch_row.get("base_dir") or "")
                staged_map = ace_branch._load_staged_map(self._branch_row.get("staged_files_json") or "{}")
                meta_f = staged_map.get(target_rel) or {}
                base_abs = str(meta_f.get("base_abs") or os.path.join(base_dir, target_rel.replace("/", os.sep)))
                stage_abs = str(meta_f.get("stage_abs") or os.path.join(jail_root, target_rel.replace("/", os.sep)))
                prim_abs = os.path.join(self.repo_root, target_rel.replace("/", os.sep))
                old_b = Path(base_abs).read_bytes() if os.path.isfile(base_abs) else (Path(prim_abs).read_bytes() if os.path.isfile(prim_abs) else None)
                new_b = Path(stage_abs).read_bytes() if os.path.isfile(stage_abs) else old_b
                return _clamp_diff(ace_branch._make_unified_diff(target_rel, old_b, new_b))
            try:
                diff_info = ace_branch.capture_branch_diff(self.branch_id)
                patch_txt = str(diff_info.get("patch_diff") or "")
                if target_rel and patch_txt:
                    marker = f"diff --git a/{target_rel} b/{target_rel}"
                    idx_m = patch_txt.find(marker)
                    if idx_m >= 0:
                        nxt_m = patch_txt.find("\ndiff --git ", idx_m + len(marker))
                        patch_txt = patch_txt[idx_m:nxt_m] if nxt_m >= 0 else patch_txt[idx_m:]
                    else:
                        patch_txt = ""
                return _clamp_diff(patch_txt)
            except Exception:
                pass

        # Priority 2: Read-only git diff against ref
        git_top = ace_common.find_git_root_fast(self.repo_root)
        if not git_top:
            return ""
        cmd_args = ["git", "-C", self.repo_root, "-c", "core.quotepath=false", "diff", "--no-ext-diff", "--no-textconv", r_str, "--"]
        if target_rel:
            cmd_args.append(target_rel)
        try:
            proc = subprocess.run(
                cmd_args,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=10.0,
                creationflags=CREATE_NO_WINDOW,
            )
            if proc.returncode != 0:
                return ""
            return _clamp_diff(_decode_bytes_safe(proc.stdout))
        except Exception:
            return ""

    def _s_symbol(
        self,
        path: str,
        sym_name: str,
        hashline: bool = True,
        numbered: bool = True,
    ) -> dict[str, Any]:
        resolved = self._resolve_read_file(path)
        if not resolved:
            raise FileNotFoundError(f"S.symbol: file not found inside repo_root: '{path}'")
        rel_path, abs_path, src_tag = resolved
        all_lines = self._read_lines_cached(abs_path)
        ores = self._get_outline_cached(abs_path)
        matches = ace_outliner.find_symbols(ores, sym_name)

        selected: dict[str, Any] | None = None
        ambiguous_list: list[dict[str, Any]] = []
        if len(matches) == 1:
            m = matches[0]
            selected = {
                "name": m.name, "qualname": m.qualname, "kind": m.kind,
                "start_line": m.start_line, "end_line": m.end_line, "signature": m.signature,
            }
        elif len(matches) > 1:
            exact = [m for m in matches if m.qualname == sym_name or m.name == sym_name]
            if len(exact) == 1:
                m = exact[0]
                selected = {
                    "name": m.name, "qualname": m.qualname, "kind": m.kind,
                    "start_line": m.start_line, "end_line": m.end_line, "signature": m.signature,
                }
            else:
                ambiguous_list = [
                    {"name": m.name, "qualname": m.qualname, "kind": m.kind, "start_line": m.start_line, "end_line": m.end_line, "signature": m.signature}
                    for m in matches[:20]
                ]
        else:
            # Fallback to graph symbols (Tree-sitter covers languages/constructs outliner might miss)
            gsyms = self._get_file_symbols(rel_path, abs_path)
            q_low = sym_name.strip().lower()
            gm = [s for s in gsyms if s["qualname"].lower() == q_low or s["name"].lower() == q_low]
            if not gm:
                gm = [s for s in gsyms if q_low in s["qualname"].lower()]
            if len(gm) == 1:
                selected = gm[0]
            elif len(gm) > 1:
                ambiguous_list = gm[:20]

        if ambiguous_list:
            return {
                "found": True,
                "ambiguous": True,
                "file": rel_path,
                "source": src_tag,
                "query": sym_name,
                "matches": ambiguous_list,
                "error": f"Ambiguous symbol '{sym_name}' in '{rel_path}' ({len(ambiguous_list)} candidates). Disambiguate with full qualname.",
            }

        if selected is None:
            all_names = sorted({s.qualname for s in ores.symbols} | {s.name for s in ores.symbols})
            sugg = difflib.get_close_matches(sym_name, all_names, n=5, cutoff=0.45)
            return {
                "found": False,
                "file": rel_path,
                "source": src_tag,
                "query": sym_name,
                "suggestions": sugg,
                "available_count": len(ores.symbols),
                "error": f"Symbol '{sym_name}' not found in '{rel_path}'." + (f" Did you mean: {', '.join(sugg)}?" if sugg else ""),
            }

        lo = max(1, int(selected["start_line"]))
        hi = min(len(all_lines), int(selected["end_line"]))
        raw_slice = [all_lines[ln_no - 1] for ln_no in range(lo, hi + 1)]
        if not numbered:
            out_lines = list(raw_slice)
        else:
            out_lines = [
                format_hashline(ln_no, all_lines[ln_no - 1]) if hashline else f"{ln_no}: {all_lines[ln_no - 1]}"
                for ln_no in range(lo, hi + 1)
            ]
        return {
            "found": True,
            "ambiguous": False,
            "file": rel_path,
            "source": src_tag,
            "name": selected["name"],
            "qualname": selected["qualname"],
            "kind": selected["kind"],
            "signature": selected.get("signature", ""),
            "start_line": lo,
            "end_line": hi,
            "total_lines": len(all_lines),
            "numbered": bool(numbered),
            "lines": out_lines,
            "raw_lines": raw_slice,
            "raw_text": "\n".join(raw_slice),
            "text": "\n".join(out_lines),
        }

    def _s_files(self, glob: str | None = None, limit: int = 500) -> list[str]:
        limit = max(1, min(int(limit), 5000))
        gl_low = glob.strip().lower() if glob else ""

        def _walk_root_rels(root_dir: str, *, skip_tomb_meta: bool = False) -> list[str]:
            rels: list[str] = []
            visited_dirs: set[tuple[int, int]] = set()
            try:
                rst = os.stat(root_dir)
                if rst.st_ino != 0:
                    visited_dirs.add((rst.st_dev, rst.st_ino))
            except OSError:
                pass
            stack: list[tuple[str, tuple[str, ...]]] = [(root_dir, ())]
            while stack:
                cur, rel_parts_low = stack.pop()
                try:
                    with os.scandir(cur) as it:
                        for entry in it:
                            try:
                                if _is_reparse_or_link(entry.path):
                                    continue
                                if entry.is_dir(follow_symlinks=False):
                                    if not ace_common.should_skip_dir(entry.name, rel_parts_low):
                                        dst = os.stat(entry.path)
                                        dk = (dst.st_dev, dst.st_ino)
                                        if dst.st_ino == 0 or dk not in visited_dirs:
                                            if dst.st_ino != 0:
                                                visited_dirs.add(dk)
                                            stack.append((entry.path, rel_parts_low + (entry.name.lower(),)))
                                    continue
                                if not entry.is_file(follow_symlinks=False):
                                    continue
                            except OSError:
                                continue
                            rel = os.path.relpath(entry.path, root_dir).replace("\\", "/")
                            if skip_tomb_meta and _norm_tombstone_key(rel) == ".ace_tombstones.json":
                                continue
                            rels.append(rel)
                except OSError:
                    continue
            return rels

        jail_info = self._active_branch_jail()
        if jail_info:
            _, jail_root = jail_info
            jail_rels = _walk_root_rels(jail_root, skip_tomb_meta=True)
            jail_keys = {_norm_tombstone_key(r) for r in jail_rels}
            tombstones = self._get_branch_tombstones()
            repo_rels = _walk_root_rels(self.repo_root, skip_tomb_meta=False)
            all_rels = list(jail_rels)
            for rel in repo_rels:
                rk = _norm_tombstone_key(rel)
                if rk in tombstones or rk in jail_keys:
                    continue
                all_rels.append(rel)
        else:
            all_rels = _walk_root_rels(self.repo_root, skip_tomb_meta=False)

        if gl_low:
            found = [
                rel
                for rel in all_rels
                if fnmatch.fnmatch(rel.lower(), gl_low) or fnmatch.fnmatch(os.path.basename(rel).lower(), gl_low)
            ]
        else:
            found = all_rels
        found.sort()
        return found[:limit]

    def _s_json_load(self, path: str) -> Any:
        resolved = self._resolve_read_file(path)
        if not resolved:
            raise FileNotFoundError(f"S.json_load: file not found inside repo_root: '{path}'")
        _, abs_path, _ = resolved
        if os.path.getsize(abs_path) > 5 * 1024 * 1024:
            raise ValueError(f"S.json_load: file exceeds 5 MiB limit: '{path}'")
        raw = Path(abs_path).read_bytes()
        return json.loads(raw.decode("utf-8-sig"))

    # -------------------- P: Symbolic Patcher + Auto-Diagnose + Parallel Falsifier --------------------

    def _require_patch_gate(self) -> tuple[str, str, str]:
        """STRICT SECURITY GATE: verify mode=='patch' + active CoW/worktree branch_id for this repo."""
        if self.mode != "patch":
            raise PermissionError(
                f"SECURITY_GATE: P write operations are blocked in mode='{self.mode}'. "
                f"Re-run with mode='patch' and an active isolated branch_id."
            )
        if not self.branch_id:
            raise PermissionError("SECURITY_GATE: P write operations require a non-empty active branch_id.")
        row = ace_branch.get_branch(self.branch_id)
        if not row:
            raise PermissionError(f"SECURITY_GATE: branch_id '{self.branch_id}' not found in ace_branches.")
        if row["status"] not in ("active", "ready"):
            raise PermissionError(f"SECURITY_GATE: branch '{self.branch_id}' status='{row['status']}' is not writable.")
        iso = str(row["isolation_kind"] or "")
        jail = str(row["jail_root"] or "")
        if iso not in ("cow", "git_worktree") or not jail or not os.path.isdir(jail):
            raise PermissionError(
                f"SECURITY_GATE: branch '{self.branch_id}' has isolation_kind='{iso}' (must be 'cow' or 'git_worktree' with valid jail_root)."
            )
        if ace_common.norm_path_key(str(row["repo_root"])) != ace_common.norm_path_key(self.repo_root):
            raise PermissionError(
                f"SECURITY_GATE: branch '{self.branch_id}' belongs to repo '{row['repo_root']}', not '{self.repo_root}'."
            )
        self._branch_row = row
        return self.branch_id, iso, jail

    def _stage_and_verify_jail_target(self, raw_path: str) -> tuple[str, str, str]:
        """Validate path inside repo_root, auto-stage into jail_root, and verify strict isolation.

        Returns (rel_posix, staged_abs, primary_abs). Primary repo_root is NEVER mutated!
        """
        bid, _iso, jail_root = self._require_patch_gate()
        p_str = str(raw_path or "").strip()
        if not p_str:
            raise ValueError("Empty target file path.")
        if p_str.startswith("file:///"):
            p_str = unquote(p_str[8:]).replace("/", os.sep)
        ok_safe, safe_reason = ace_common.validate_safe_rel_or_abs_path(p_str, allow_abs=True, reject_tilde=True)
        if not ok_safe:
            raise PermissionError(f"SECURITY_GATE: unsafe path ({safe_reason}) rejected: {raw_path!r}")

        primary_abs = os.path.abspath(p_str) if os.path.isabs(p_str) else os.path.abspath(os.path.join(self.repo_root, p_str))
        # Allow callers passing a path already inside jail_root as well
        rel = ace_branch._safe_relpath_posix(primary_abs, self.repo_root)
        if not rel:
            rel = ace_branch._safe_relpath_posix(primary_abs, jail_root)
            if rel:
                primary_abs = os.path.abspath(os.path.join(self.repo_root, rel.replace("/", os.sep)))
        if not rel:
            raise PermissionError(f"SECURITY_GATE: path '{raw_path}' escapes repo_root '{self.repo_root}'.")

        ok, staged_abs, msg = ace_branch.auto_stage_cow_file(bid, primary_abs)
        if not ok or not staged_abs:
            raise PermissionError(f"SECURITY_GATE: auto_stage_cow_file failed for '{rel}': {msg}")

        # Double-verify staged_abs resolves strictly inside jail_root and NEVER equals primary_abs!
        staged_abs = os.path.abspath(staged_abs)
        if ace_common.norm_path_key(staged_abs) == ace_common.norm_path_key(primary_abs):
            raise PermissionError(f"SECURITY_GATE: refusing direct mutation of primary repo file '{primary_abs}'.")
        if ace_branch._safe_relpath_posix(staged_abs, jail_root) != rel:
            raise PermissionError(f"SECURITY_GATE: staged path '{staged_abs}' escapes jail_root '{jail_root}'.")

        return rel, staged_abs, primary_abs

    def _record_mutations_db(self, abs_paths: list[str]) -> None:
        if not abs_paths:
            return
        con = ace_common.open_sqlite_wal(ace_common.ACE_STATE_DB, init_wal=False, timeout=10.0)
        try:
            con.execute("BEGIN IMMEDIATE")
            ace_branch._record_file_mutations(con, abs_paths, cid=self.cid)
            con.execute("COMMIT")
        except Exception:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
        finally:
            con.close()

    @staticmethod
    def _split_preserve_eol(raw_bytes: bytes) -> tuple[list[str], str, bool]:
        text = _decode_bytes_safe(raw_bytes)
        eol = "\r\n" if "\r\n" in text else "\n"
        had_trailing_nl = text.endswith("\n") or text.endswith("\r")
        lines = text.splitlines()
        return lines, eol, had_trailing_nl

    @staticmethod
    def _join_preserve_eol(lines: list[str], eol: str, had_trailing_nl: bool) -> bytes:
        body = eol.join(lines)
        if had_trailing_nl and lines:
            body += eol
        elif had_trailing_nl and not lines:
            body = ""
        return body.encode("utf-8")

    def _p_hashline_edit(self, path: str, ops: list[dict[str, Any]]) -> dict[str, Any]:
        if not isinstance(ops, list) or not ops:
            raise ValueError("P.hashline_edit: 'ops' must be a non-empty list.")
        rel, staged_abs, _primary_abs = self._stage_and_verify_jail_target(path)
        if not os.path.isfile(staged_abs):
            raise FileNotFoundError(f"P.hashline_edit: staged file does not exist: '{rel}'")

        old_bytes = Path(staged_abs).read_bytes()
        lines, eol, had_nl = self._split_preserve_eol(old_bytes)
        total = len(lines)

        # Phase 1: Parse & verify ALL hashes BEFORE mutating anything!
        parsed_ops: list[tuple[int, int, str, list[str]]] = []  # (start_1b, end_1b, kind, replacement_lines)
        mismatches: list[dict[str, Any]] = []

        for idx, op in enumerate(ops):
            if not isinstance(op, dict):
                raise ValueError(f"P.hashline_edit: op[{idx}] must be a dict.")
            if "after" in op or "after_line" in op:
                if "after" in op:
                    spec = _parse_line_hash_spec(op["after"])
                    if not spec:
                        raise ValueError(f"P.hashline_edit: op[{idx}] invalid 'after' spec '{op['after']}' (expected 'LINE:HH').")
                    ln, exp_h = spec
                else:
                    ln = int(op["after_line"])
                    exp_h = str(op.get("after_hash") or "").strip().lower()
                ins_text = str(op.get("insert") if "insert" in op else op.get("replace", ""))
                ins_lines = ins_text.splitlines() if ins_text != "" else [""]
                if ln < 1 or ln > total:
                    mismatches.append({"op_index": idx, "line": ln, "error": f"line {ln} out of bounds (1..{total})"})
                    continue
                actual_h = compute_line_hash(lines[ln - 1])
                if actual_h != exp_h:
                    mismatches.append({
                        "op_index": idx, "line": ln, "expected_hash": exp_h, "actual_hash": actual_h,
                        "actual_line": format_hashline(ln, lines[ln - 1]),
                    })
                    continue
                parsed_ops.append((ln, ln, "after", ins_lines))
            elif "start" in op or "start_line" in op:
                if "start" in op and "end" in op:
                    s_spec = _parse_line_hash_spec(op["start"])
                    e_spec = _parse_line_hash_spec(op["end"])
                    if not s_spec or not e_spec:
                        raise ValueError(f"P.hashline_edit: op[{idx}] invalid 'start'/'end' spec (expected 'LINE:HH').")
                    s_ln, s_h = s_spec
                    e_ln, e_h = e_spec
                else:
                    s_ln, s_h = int(op["start_line"]), str(op.get("start_hash") or "").strip().lower()
                    e_ln, e_h = int(op["end_line"]), str(op.get("end_hash") or "").strip().lower()
                if s_ln < 1 or e_ln < s_ln or e_ln > total:
                    mismatches.append({"op_index": idx, "line": s_ln, "error": f"range {s_ln}..{e_ln} out of bounds (1..{total})"})
                    continue
                act_s = compute_line_hash(lines[s_ln - 1])
                act_e = compute_line_hash(lines[e_ln - 1])
                if act_s != s_h or act_e != e_h:
                    mismatches.append({
                        "op_index": idx, "start": s_ln, "end": e_ln,
                        "expected_hashes": [s_h, e_h], "actual_hashes": [act_s, act_e],
                    })
                    continue
                if op.get("delete"):
                    rep_lines: list[str] = []
                else:
                    rep_s = str(op.get("replace", ""))
                    rep_lines = rep_s.splitlines() if rep_s != "" else []
                parsed_ops.append((s_ln, e_ln, "replace", rep_lines))
            elif "line" in op or "at" in op:
                if "at" in op:
                    spec = _parse_line_hash_spec(op["at"])
                    if not spec:
                        raise ValueError(f"P.hashline_edit: op[{idx}] invalid 'at' spec '{op['at']}' (expected 'LINE:HH').")
                    ln, exp_h = spec
                else:
                    ln = int(op["line"])
                    exp_h = str(op.get("hash") or "").strip().lower()
                if ln < 1 or ln > total:
                    mismatches.append({"op_index": idx, "line": ln, "error": f"line {ln} out of bounds (1..{total})"})
                    continue
                actual_h = compute_line_hash(lines[ln - 1])
                if actual_h != exp_h:
                    mismatches.append({
                        "op_index": idx, "line": ln, "expected_hash": exp_h, "actual_hash": actual_h,
                        "actual_line": format_hashline(ln, lines[ln - 1]),
                    })
                    continue
                if op.get("delete"):
                    rep_lines = []
                else:
                    rep_s = str(op.get("replace", ""))
                    rep_lines = rep_s.splitlines() if rep_s != "" else [""]
                parsed_ops.append((ln, ln, "replace", rep_lines))
            else:
                raise ValueError(
                    f"P.hashline_edit: op[{idx}] missing anchor ('line'+'hash', 'start'+'end', or 'after')."
                )

        if mismatches:
            # Return exact fresh hashline window around every mismatched line; ZERO writes!
            windows: list[str] = []
            for mm in mismatches[:6]:
                center = int(mm.get("line") or mm.get("start") or 1)
                lo = max(1, center - 5)
                hi = min(total, center + 5)
                w_lines = [format_hashline(i, lines[i - 1]) for i in range(lo, hi + 1)]
                windows.append(f"--- {rel} L{lo}-{hi} ---\n" + "\n".join(w_lines))
            return {
                "ok": False,
                "error": "HASH_MISMATCH",
                "file": rel,
                "mismatches": mismatches,
                "fresh_window": "\n".join(windows),
            }

        # Check for overlapping replace ranges
        rep_ranges = sorted((s, e) for s, e, k, _ in parsed_ops if k == "replace")
        for i in range(1, len(rep_ranges)):
            if rep_ranges[i][0] <= rep_ranges[i - 1][1]:
                return {
                    "ok": False,
                    "error": "OVERLAPPING_OPS",
                    "file": rel,
                    "detail": f"Overlapping edit spans {rep_ranges[i - 1]} and {rep_ranges[i]}",
                }

        # Apply ops bottom-to-top (sort descending by end_line; 'after' runs before 'replace' at same line)
        parsed_ops.sort(key=lambda item: (item[1], 1 if item[2] == "after" else 0), reverse=True)
        new_lines = list(lines)
        for s_ln, e_ln, kind, rep_lines in parsed_ops:
            if kind == "after":
                new_lines[e_ln:e_ln] = rep_lines
            else:
                new_lines[s_ln - 1 : e_ln] = rep_lines

        new_bytes = self._join_preserve_eol(new_lines, eol, had_nl)
        ace_branch._atomic_write_bytes(staged_abs, new_bytes)
        self._invalidate_file_cache(staged_abs)
        self._record_mutations_db([staged_abs])

        udiff = ace_branch._make_unified_diff(rel, old_bytes, new_bytes)
        return {
            "ok": True,
            "file": rel,
            "staged_path": staged_abs,
            "ops_applied": len(parsed_ops),
            "old_total_lines": total,
            "new_total_lines": len(new_lines),
            "diff": udiff,
        }

    def _p_symbol_replace(self, path: str, sym_name: str, new_code: str) -> dict[str, Any]:
        rel, staged_abs, _primary_abs = self._stage_and_verify_jail_target(path)
        if not os.path.isfile(staged_abs):
            raise FileNotFoundError(f"P.symbol_replace: staged file does not exist: '{rel}'")

        old_bytes = Path(staged_abs).read_bytes()
        lines, eol, had_nl = self._split_preserve_eol(old_bytes)
        ores, _ = ace_outliner.outline_file(staged_abs)
        matches = ace_outliner.find_symbols(ores, sym_name)
        target_sym = None
        if len(matches) == 1:
            target_sym = matches[0]
        elif len(matches) > 1:
            exact = [m for m in matches if m.qualname == sym_name or m.name == sym_name]
            if len(exact) == 1:
                target_sym = exact[0]
            else:
                return {
                    "ok": False,
                    "error": "AMBIGUOUS_SYMBOL",
                    "file": rel,
                    "candidates": [
                        {"qualname": m.qualname, "kind": m.kind, "start_line": m.start_line, "end_line": m.end_line}
                        for m in matches[:15]
                    ],
                }
        else:
            all_names = sorted({s.qualname for s in ores.symbols} | {s.name for s in ores.symbols})
            return {
                "ok": False,
                "error": "SYMBOL_NOT_FOUND",
                "file": rel,
                "symbol": sym_name,
                "suggestions": difflib.get_close_matches(sym_name, all_names, n=5, cutoff=0.45),
            }

        lo = max(1, target_sym.start_line)
        hi = min(len(lines), target_sym.end_line)
        rep_lines = new_code.splitlines()
        new_lines = list(lines)
        new_lines[lo - 1 : hi] = rep_lines

        new_bytes = self._join_preserve_eol(new_lines, eol, had_nl)
        ace_branch._atomic_write_bytes(staged_abs, new_bytes)
        self._invalidate_file_cache(staged_abs)
        self._record_mutations_db([staged_abs])

        udiff = ace_branch._make_unified_diff(rel, old_bytes, new_bytes)
        return {
            "ok": True,
            "file": rel,
            "symbol": target_sym.qualname,
            "old_span": [lo, hi],
            "new_span": [lo, lo + len(rep_lines) - 1],
            "staged_path": staged_abs,
            "diff": udiff,
        }

    def _p_batch_replace(self, edits: list[dict[str, Any]]) -> dict[str, Any]:
        if not isinstance(edits, list) or not edits:
            raise ValueError("P.batch_replace: 'edits' must be a non-empty list.")
        self._require_patch_gate()

        # Phase 1: Stage & validate ALL edits in memory before touching disk!
        file_states: dict[str, dict[str, Any]] = {}
        errors: list[str] = []

        for idx, ed in enumerate(edits):
            if not isinstance(ed, dict):
                errors.append(f"edit[{idx}]: must be dict")
                continue
            raw_p = str(ed.get("path") or "").strip()
            old_s = ed.get("old")
            new_s = ed.get("new")
            count = int(ed.get("count", 1))
            if not raw_p or not isinstance(old_s, str) or not old_s or not isinstance(new_s, str):
                errors.append(f"edit[{idx}]: requires non-empty 'path', 'old' (str), and 'new' (str)")
                continue
            try:
                rel, staged_abs, _ = self._stage_and_verify_jail_target(raw_p)
            except Exception as exc:
                errors.append(f"edit[{idx}] ({raw_p}): {exc}")
                continue
            if rel not in file_states:
                if not os.path.isfile(staged_abs):
                    errors.append(f"edit[{idx}] ({rel}): file does not exist")
                    continue
                raw_b = Path(staged_abs).read_bytes()
                txt = _decode_bytes_safe(raw_b)
                file_states[rel] = {
                    "staged_abs": staged_abs,
                    "orig_bytes": raw_b,
                    "text": txt,
                    "eol": "\r\n" if "\r\n" in txt else "\n",
                }
            st = file_states[rel]
            # Normalize CRLF/LF mismatch gracefully if caller used \n on a \r\n file
            needle = old_s
            repl = new_s
            if needle not in st["text"] and "\r\n" in st["text"] and "\r\n" not in needle:
                cand_needle = needle.replace("\n", "\r\n")
                if cand_needle in st["text"]:
                    needle = cand_needle
                    repl = repl.replace("\r\n", "\n").replace("\n", "\r\n")
            occ = st["text"].count(needle)
            if occ == 0:
                errors.append(f"edit[{idx}] ({rel}): target substring not found")
                continue
            if count == 1 and occ > 1:
                errors.append(f"edit[{idx}] ({rel}): target substring matched {occ} times (ambiguous; pass count=0 to replace all or provide more context)")
                continue
            if count <= 0:
                st["text"] = st["text"].replace(needle, repl)
            else:
                st["text"] = st["text"].replace(needle, repl, count)

        if errors:
            return {"ok": False, "error": "BATCH_VALIDATION_FAILED", "errors": errors}

        # Phase 2: Atomic writes across all validated staged files
        diffs: dict[str, str] = {}
        mutated_abs: list[str] = []
        for rel, st in file_states.items():
            new_b = st["text"].encode("utf-8")
            if new_b == st["orig_bytes"]:
                continue
            ace_branch._atomic_write_bytes(st["staged_abs"], new_b)
            self._invalidate_file_cache(st["staged_abs"])
            mutated_abs.append(st["staged_abs"])
            diffs[rel] = ace_branch._make_unified_diff(rel, st["orig_bytes"], new_b)

        self._record_mutations_db(mutated_abs)
        return {
            "ok": True,
            "files_changed": sorted(diffs.keys()),
            "edits_applied": len(edits),
            "diffs": diffs,
            "diff": "".join(diffs[k] for k in sorted(diffs.keys())),
        }

    def _p_verify_and_diagnose(self, cmd: str, timeout: float = 60.0) -> dict[str, Any]:
        bid, _iso, jail_root = self._require_patch_gate()
        if not cmd or not str(cmd).strip():
            raise ValueError("P.verify_and_diagnose: 'cmd' is required.")
        cmd_s = str(cmd).strip()
        blocked, why = _validate_isolated_cmd(cmd_s, self.repo_root, jail_root, jail_root=jail_root)
        if blocked:
            raise PermissionError(f"SECURITY_GATE: P.verify_and_diagnose blocked: {why}")

        eff_timeout = max(1.0, min(float(timeout), max(5.0, self.deadline - time.perf_counter() - 0.5)))
        vres = ace_branch.run_branch_verify(
            bid,
            verify_cmd=cmd_s,
            timeout=eff_timeout,
            persist_verify=False,
            allow_repo_root_placeholder=False,
        )
        rc = int(vres.get("verify_rc", -1))
        out_text = str(vres.get("verify_output") or "")
        verify_cwd = str(vres.get("verify_cwd") or jail_root)

        diff_info = ace_branch.capture_branch_diff(bid)
        branch_diff = str(diff_info.get("patch_diff") or "")

        # Parse & auto-enrich unique error sites when verification fails
        enriched_sites: list[dict[str, Any]] = []
        if rc != 0 and out_text:
            raw_sites = _extract_error_sites(out_text)
            roots_try = [r for r in (verify_cwd, jail_root, self.repo_root) if r and os.path.isdir(r)]
            seen_rel_ln: set[tuple[str, int]] = set()
            for raw_p, ln_no, detail in raw_sites:
                if len(enriched_sites) >= 8:
                    break
                rel_found: str | None = None
                file_abs: str | None = None
                cand_abs = os.path.abspath(raw_p) if os.path.isabs(raw_p) else None
                for rt in roots_try:
                    test_abs = cand_abs if cand_abs else os.path.abspath(os.path.join(rt, raw_p))
                    rel_try = ace_branch._safe_relpath_posix(test_abs, rt)
                    if rel_try and os.path.isfile(test_abs):
                        rel_found = rel_try
                        file_abs = test_abs
                        break
                if not rel_found and not os.path.isabs(raw_p):
                    # Try matching basename inside repo if Java stacktrace gave File.java:123
                    base_matches = self._s_files(glob=os.path.basename(raw_p), limit=3)
                    if len(base_matches) == 1:
                        res_f = self._resolve_read_file(base_matches[0])
                        if res_f:
                            rel_found, file_abs, _ = res_f
                if not rel_found or not file_abs:
                    continue
                if (rel_found.lower(), ln_no) in seen_rel_ln:
                    continue
                seen_rel_ln.add((rel_found.lower(), ln_no))

                # Prefer staged file if present in jail_root
                if jail_root:
                    j_cand = os.path.join(jail_root, rel_found.replace("/", os.sep))
                    if os.path.isfile(j_cand):
                        file_abs = j_cand

                flines = self._read_lines_cached(file_abs)
                lo = max(1, ln_no - 10)
                hi = min(len(flines), ln_no + 10)
                window_lines = []
                for i in range(lo, hi + 1):
                    mark = ">>" if i == ln_no else "  "
                    window_lines.append(f"{mark} {format_hashline(i, flines[i - 1])}")

                enc = self._enclosing_for_file_line(rel_found, file_abs, ln_no)
                callers_list: list[dict[str, Any]] = []
                if enc and enc.get("qualname"):
                    try:
                        c_res = self._g_callers(enc["qualname"], depth=1, limit=8)
                        callers_list = c_res.get("nodes", [])[:8]
                    except Exception:
                        callers_list = []

                enriched_sites.append({
                    "file": rel_found,
                    "line": ln_no,
                    "detail": detail,
                    "enclosing": enc,
                    "hashline_window": "\n".join(window_lines),
                    "callers": callers_list,
                })

        out_lines = out_text.splitlines()
        out_tail = "\n".join(out_lines[-60:]) if len(out_lines) > 60 else out_text
        return {
            "ok": rc == 0,
            "rc": rc,
            "duration_ms": vres.get("duration_ms", 0.0),
            "verify_cwd": verify_cwd,
            "output_tail": out_tail[-4000:],
            "error_sites": enriched_sites,
            "branch_diff_stat": diff_info.get("diff_stat", ""),
            "branch_diff": branch_diff[:3000],
        }

    def _p_falsify(self, probes: list[Any], timeout: float = 20.0) -> dict[str, Any]:
        bid, iso, jail_root = self._require_patch_gate()
        if not isinstance(probes, list) or not probes:
            raise ValueError("P.falsify: 'probes' must be a non-empty list (max 8).")
        probes_capped = probes[:8]
        per_timeout = max(1.0, min(float(timeout), 60.0))

        # Strictly isolated cwd: worktree jail or CoW shadow dir (NEVER primary repo_root!)
        if iso == "git_worktree":
            run_cwd = jail_root
        elif iso == "cow":
            staged_map = ace_branch._load_staged_map(str((self._branch_row or {}).get("staged_files_json") or "{}"))
            run_cwd = ace_branch._build_cow_shadow_verify_dir(
                bid, self.repo_root, jail_root, staged_map
            )
        else:
            raise PermissionError(f"SECURITY_GATE: unsupported branch isolation_kind '{iso}' for P.falsify.")

        if ace_common.norm_path_key(os.path.realpath(run_cwd)) == ace_common.norm_path_key(os.path.realpath(self.repo_root)):
            raise PermissionError("SECURITY_GATE: refusing to execute P.falsify in primary repo_root.")

        run_env = _build_safe_subprocess_env()

        # Pre-validate ALL probe commands (strict shell=False direct argv only; zero PowerShell/cmd!)
        parsed_specs: list[tuple[str, list[str], int, str, str]] = []
        for idx, spec in enumerate(probes_capped):
            if isinstance(spec, str):
                name = f"probe_{idx + 1}"
                cmd_s = spec.strip()
                expect_rc = 0
                expect_in = ""
                forbid_in = ""
                shell_kind = ""
            elif isinstance(spec, dict):
                name = str(spec.get("name") or f"probe_{idx + 1}")
                cmd_s = str(spec.get("cmd") or "").strip()
                expect_rc = int(spec.get("expect_rc", 0))
                expect_in = str(spec.get("expect_in") or "")
                forbid_in = str(spec.get("forbid_in") or "")
                shell_kind = str(spec.get("shell") or "").strip().lower()
            else:
                raise ValueError(f"P.falsify: probe[{idx}] invalid spec (expected str or dict).")

            if shell_kind not in ("", "argv"):
                raise PermissionError(
                    "SECURITY_GATE: P.falsify executes direct argv only (shell=False); PowerShell/cmd shells are forbidden."
                )
            if not cmd_s:
                raise ValueError(f"P.falsify: probe '{name}' has empty cmd.")
            ok_argv, argv_list, why = ace_branch.parse_and_validate_isolated_argv(
                cmd_s, self.repo_root, jail_root=jail_root, allowed_cwd=run_cwd
            )
            if not ok_argv:
                raise PermissionError(f"SECURITY_GATE: P.falsify probe '{name}' blocked: {why}")
            resolved_exe, why_exe = ace_branch._resolve_isolated_executable(
                argv_list[0], run_cwd, run_env, jail_root=jail_root, repo_root=self.repo_root
            )
            if not resolved_exe:
                raise PermissionError(f"SECURITY_GATE: P.falsify probe '{name}' blocked: {why_exe}")
            parsed_specs.append((name, [resolved_exe, *argv_list[1:]], expect_rc, expect_in, forbid_in))

        def _run_one(item: tuple[str, list[str], int, str, str]) -> dict[str, Any]:
            name, resolved_argv, expect_rc, expect_in, forbid_in = item
            t0 = time.perf_counter()
            proc = subprocess.Popen(
                resolved_argv,
                shell=False,
                cwd=run_cwd,
                env=run_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=CREATE_NO_WINDOW,
            )
            timed_out = False
            try:
                out_b, err_b = proc.communicate(timeout=per_timeout)
                rc = int(proc.returncode)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    subprocess.run(
                        ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=5.0, creationflags=CREATE_NO_WINDOW,
                    )
                except Exception:
                    proc.kill()
                try:
                    out_b, err_b = proc.communicate(timeout=2.0)
                except Exception:
                    out_b, err_b = b"", b""
                rc = 124
            dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            stdout_s = ace_branch._redact_secrets(_decode_bytes_safe(out_b or b"").strip())
            stderr_s = ace_branch._redact_secrets(_decode_bytes_safe(err_b or b"").strip())
            combined = stdout_s + ("\n" + stderr_s if stderr_s else "")

            reasons: list[str] = []
            if timed_out:
                reasons.append(f"timeout>{per_timeout}s")
            elif rc != expect_rc:
                reasons.append(f"rc={rc} != expect_rc={expect_rc}")
            if expect_in and expect_in not in combined:
                reasons.append(f"missing '{expect_in}'")
            if forbid_in and forbid_in in combined:
                reasons.append(f"forbidden '{forbid_in}' found")

            return {
                "name": name,
                "passed": len(reasons) == 0,
                "rc": rc,
                "duration_ms": dur_ms,
                "stdout_tail": stdout_s[-400:],
                "stderr_tail": stderr_s[-400:],
                "failure_reason": "; ".join(reasons),
            }

        results: list[dict[str, Any]] = [{}] * len(parsed_specs)
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(parsed_specs))) as ex:
            fut_map = {ex.submit(_run_one, sp): i for i, sp in enumerate(parsed_specs)}
            for fut in concurrent.futures.as_completed(fut_map):
                i = fut_map[fut]
                try:
                    results[i] = fut.result()
                except Exception as exc:
                    results[i] = {"name": parsed_specs[i][0], "passed": False, "rc": -1, "duration_ms": 0.0, "failure_reason": str(exc)}

        passed = sum(1 for r in results if r.get("passed"))
        return {
            "total": len(results),
            "passed": passed,
            "failed": len(results) - passed,
            "cwd": run_cwd,
            "results": results,
        }


_SAFE_SUBPROC_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
    "TEMP",
    "TMP",
    "LOCALAPPDATA",
    "APPDATA",
    "USERPROFILE",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
    "PYTHONDONTWRITEBYTECODE",
    "JAVA_HOME",
    "GRADLE_USER_HOME",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "GOPATH",
    "GOROOT",
    "GOCACHE",
    "DOTNET_ROOT",
)


def _build_safe_subprocess_env() -> dict[str, str]:
    """SEC-3 minimal secret-free environment for AtomicPatchAndVerify / diagnostic / falsification subprocesses."""
    env: dict[str, str] = {}
    for k in _SAFE_SUBPROC_ENV_KEYS:
        val = os.environ.get(k)
        if val is not None:
            env[k] = val
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def _validate_isolated_cmd(
    cmd: str,
    repo_root: str,
    allowed_cwd: str = "",
    jail_root: str = "",
) -> tuple[bool, str]:
    """Unconditionally validate isolated branch commands via canonical ace_branch.validate_isolated_cmd."""
    return ace_branch.validate_isolated_cmd(cmd, repo_root, allowed_cwd, jail_root=jail_root)


# ============================================================================
# TOP-LEVEL TOOL ENTRYPOINT `handle_vm_tool(args, meta)`
# ============================================================================

_VM_CHEAT_HINT: str = (
    "Pre-injected: G/S/P/C/H + collections(Counter,defaultdict,deque,OrderedDict), re, json, math, itertools, functools; "
    "use S.read_raw()/S.ast_slice()/S.diff(), G.path()/G.field_access()/G.mixin_map()/G.guards()/G.overrides(); no dir()/open()/os."
)


def _suggest_for_guest_error_host(exc_type: str, exc_msg: str) -> str:
    """Host-side fuzzy API hint generator (runs strictly OUTSIDE the worker process!)."""
    if not exc_msg:
        return ""
    if exc_type == "AttributeError":
        type_map = {
            "_GuestG": "G",
            "_GuestS": "S",
            "_GuestP": "P",
            "_GuestC": "C",
            "_GuestH": "H",
            "Sym": "Sym",
            "SymSet": "SymSet",
        }
        m = re.search(r"'([^']+)' object has no attribute '([^']+)'", exc_msg)
        if m:
            tname, bad_attr = m.group(1), m.group(2)
            api_key = type_map.get(tname)
            if api_key and api_key in API_METHODS_CATALOG:
                avail = API_METHODS_CATALOG[api_key]
                close = difflib.get_close_matches(bad_attr, avail, n=3, cutoff=0.4)
                hint = f"Did you mean: {', '.join(f'{api_key}.{c}' for c in close)}?" if close else ""
                return f"{hint} Available on {api_key}: {', '.join(avail)}".strip()
    elif exc_type == "NameError":
        m = re.search(r"name '([^']+)' is not defined", exc_msg)
        if m:
            bad = m.group(1)
            all_methods: dict[str, str] = {}
            for mod_name in ("G", "S", "P", "C", "H"):
                for fn_name in API_METHODS_CATALOG[mod_name]:
                    all_methods.setdefault(fn_name, f"{mod_name}.{fn_name}")
            if bad in all_methods:
                return f"Did you mean `{all_methods[bad]}(...)`? {_VM_CHEAT_HINT}"
            candidates = list(all_methods.keys()) + [
                "G", "S", "P", "C", "H", "Sym", "SymSet",
                "collections", "Counter", "defaultdict", "deque", "OrderedDict",
                "re", "json", "math", "itertools", "functools",
            ]
            close = difflib.get_close_matches(bad, candidates, n=3, cutoff=0.5)
            if close:
                mapped = [all_methods.get(c, c) for c in close]
                return f"Did you mean: {', '.join(mapped)}? {_VM_CHEAT_HINT}"
        return _VM_CHEAT_HINT
    elif exc_type in ("SecurityError", "PermissionError"):
        return _VM_CHEAT_HINT
    return ""


def _resolve_repo_root(args: dict[str, Any], meta: dict[str, Any]) -> str:
    ws_paths = meta.get("workspace_paths") or []
    ws_root = str(ws_paths[0]) if ws_paths else os.getcwd()
    raw_p = str(args.get("path") or args.get("repo") or "").strip()
    if not raw_p:
        return os.path.abspath(ws_root)
    cleaned = _clean_path_arg(raw_p) if os.path.isabs(raw_p) or raw_p.startswith("file:///") else os.path.abspath(os.path.join(ws_root, raw_p))
    if os.path.isfile(cleaned):
        cleaned = os.path.dirname(cleaned)
    return cleaned


def _finalize_bounded_response(
    header: str,
    body: str,
    root_cid: str,
    max_bytes: int = HARD_MAX_UTF8_BYTES,
) -> str:
    """Strictly enforce `len(out.encode('utf-8')) <= min(max_bytes, HARD_MAX_UTF8_BYTES)`, spilling to @h:xx."""
    limit = max(256, min(int(max_bytes), HARD_MAX_UTF8_BYTES))
    combined = f"{header}\n{body}" if body else header
    if _utf8_len(combined) <= limit:
        return combined

    handle_id = _HANDLE_STORE.spill_put(root_cid, body)
    # Inject handle into header if not already present
    if "handle=" not in header and header.endswith("]"):
        header = header[:-1] + f", handle={handle_id}]"
    footer = f"\n... [SPILLED {_utf8_len(body)}B -> {handle_id}; retrieve via H.get('{handle_id}') or ace_vm --read-handle {handle_id}]"
    overhead = _utf8_len(header) + 1 + _utf8_len(footer)
    avail = max(64, limit - overhead)
    sliced = _utf8_truncate_head(body, avail)
    nl = sliced.rfind("\n")
    if nl > int(len(sliced) * 0.7):
        sliced = sliced[:nl]
    final = f"{header}\n{sliced}{footer}"
    if _utf8_len(final) > limit:
        final = _utf8_truncate_head(final, limit)
    return final


def handle_vm_tool(args: dict[str, Any], meta: dict[str, Any] | None = None) -> str:
    """Top-level MCP / Python entrypoint for `ace_vm`. Strictly returns <= 9,500 UTF-8 bytes."""
    t0 = time.perf_counter()
    meta_d = meta if isinstance(meta, dict) else {}
    root_cid = str(meta_d.get("root_cid") or meta_d.get("cid") or args.get("root_cid") or "default")
    cid = str(meta_d.get("cid") or "")
    artifacts_dir = str(meta_d.get("artifacts_dir") or "")

    # Optional handle retrieval shortcut
    action = str(args.get("action") or "").strip().lower()
    if action == "read_handle" or (not args.get("code") and args.get("handle_id")):
        hid = str(args.get("handle_id") or "").strip()
        if not hid:
            return "ERROR: 'handle_id' is required for action='read_handle'."
        txt_h = _HANDLE_STORE.read_handle_text(
            hid,
            start=int(args.get("start") or 1),
            end=int(args.get("end") or 120),
            pattern=str(args.get("pattern") or ""),
        )
        raw_mb_h = args.get("max_bytes")
        if raw_mb_h is not None:
            lim_h = max(256, min(int(raw_mb_h), HARD_MAX_UTF8_BYTES))
            if _utf8_len(txt_h) > lim_h:
                return _utf8_truncate_head(txt_h, lim_h)
        return txt_h

    code = str(args.get("code") or "")
    mode = str(args.get("mode") or "query").strip().lower()
    if mode not in ("query", "patch"):
        return f"ERROR: invalid mode '{mode}' (expected 'query' or 'patch')."
    default_timeout = 10.0 if mode == "query" else 60.0
    timeout_sec = max(0.2, min(float(args.get("timeout") if args.get("timeout") is not None else default_timeout), 180.0))
    branch_id = str(args.get("branch_id") or "").strip()
    repo_root = _resolve_repo_root(args, meta_d)
    if not os.path.isdir(repo_root):
        return f"ERROR: repo directory not found: {repo_root}"

    raw_max_bytes = args.get("max_bytes")
    eff_max_bytes = (
        max(256, min(int(raw_max_bytes), HARD_MAX_UTF8_BYTES))
        if raw_max_bytes is not None
        else HARD_MAX_UTF8_BYTES
    )
    eff_emit_budget = max(512, min(DEFAULT_EMIT_BUDGET, eff_max_bytes - 160))

    # 1. Zero-ms AST pre-flight check
    ast_ok, ast_err = validate_guest_ast(code)
    if not ast_ok:
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _finalize_bounded_response(
            f"[ace_vm vm_ms={ms}, mode={mode}, status=ast_rejected]",
            ast_err,
            root_cid,
            max_bytes=eff_max_bytes,
        )

    # 2. Acquire warm persistent worker + run broker loop
    deadline = time.perf_counter() + timeout_sec
    broker = _VmBroker(
        repo_root=repo_root,
        mode=mode,
        branch_id=branch_id,
        root_cid=root_cid,
        cid=cid,
        artifacts_dir=artifacts_dir,
        deadline=deadline,
        max_emit_budget=eff_emit_budget,
    )

    worker: _VmWorker | None = None
    was_warm = False
    status = "ok"
    err_msg = ""
    stdout_text = ""
    rpc_count = 0
    keep_worker = False

    try:
        acq_timeout = min(15.0, max(1.0, timeout_sec * 0.5))
        worker, was_warm = _WORKER_POOL.acquire(timeout=acq_timeout)
        req_id = uuid.uuid4().hex[:8]
        worker.send_json({"op": "exec", "id": req_id, "code": code, "mode": mode})

        while True:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                status = "timeout"
                err_msg = f"TIMEOUT: ACE-VM script exceeded wall-clock limit ({timeout_sec}s); Win32 Job Object terminated cleanly."
                worker.terminate()
                break

            try:
                msg = worker.recv_json(timeout=rem)
            except queue.Empty:
                status = "timeout"
                err_msg = f"TIMEOUT: ACE-VM script exceeded wall-clock limit ({timeout_sec}s); Win32 Job Object terminated cleanly."
                worker.terminate()
                break

            if msg is None:
                status = "worker_crashed"
                sd = worker.stderr_summary()
                err_msg = (
                    "WORKER_TERMINATED: ACE-VM worker exited unexpectedly "
                    "(possible 256 MiB Job Object memory limit or fatal crash)."
                    + (f" stderr: {sd}" if sd else "")
                )
                worker.terminate()
                break

            if "rpc" in msg:
                rpc_count += 1
                rpc_method = str(msg.get("rpc") or "")
                rpc_args = msg.get("args") if isinstance(msg.get("args"), dict) else {}
                try:
                    res = broker.dispatch(rpc_method, rpc_args)
                    worker.send_json({"ok": True, "result": res})
                except Exception as exc:
                    try:
                        worker.send_json({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
                    except Exception:
                        status = "worker_crashed"
                        err_msg = f"IPC_ERROR sending RPC error back to worker: {exc}"
                        worker.terminate()
                        break
                continue

            if msg.get("done"):
                worker.exec_count += 1
                stdout_text = str(msg.get("stdout") or "")
                sec_viol = bool(msg.get("security_violation"))
                if not msg.get("ok"):
                    status = "error"
                    err_msg = str(msg.get("error") or "Unknown guest error")
                    is_sec_err = sec_viol or any(
                        tok in err_msg
                        for tok in (
                            "SecurityError",
                            "SANDBOX_AUDIT_DENY",
                            "ACE-VM Sandbox",
                            "SECURITY_GATE",
                            "PermissionError",
                        )
                    )
                    if "  HINT:" not in err_msg:
                        if is_sec_err:
                            if "API CARD" not in err_msg:
                                err_msg = f"{err_msg}\n  HINT: {_VM_CHEAT_HINT}"
                        else:
                            hint_s = _suggest_for_guest_error_host(
                                str(msg.get("error_type") or ""),
                                str(msg.get("error_msg") or ""),
                            )
                            if hint_s:
                                err_msg = f"{err_msg}\n  HINT: {hint_s}"
                    keep_worker = not is_sec_err
                else:
                    keep_worker = not sec_viol
                break
    except Exception as exc:
        status = "error"
        err_msg = f"HOST_ERROR ({type(exc).__name__}): {exc}"
        if worker is not None:
            worker.terminate()
            keep_worker = False
    finally:
        if worker is not None:
            _WORKER_POOL.release(worker, keep=keep_worker)

        # Compile body (including lossless C evidence salvage on error/timeout!) BEFORE closing broker
        body_parts: list[str] = []
        handle_tag = ""
        if status == "ok":
            if broker.compiler.has_items():
                emit_cap = min(broker.compiler.explicit_budget or DEFAULT_EMIT_BUDGET, eff_emit_budget)
                em = broker.compiler.emit(budget_bytes=emit_cap)
                if em.get("handle"):
                    handle_tag = f", handle={em['handle']}"
                body_parts.append(str(em.get("text") or ""))
                # Append unique stdout only if concise and not duplicating emitted text
                s_clean = stdout_text.strip()
                if s_clean and s_clean != str(em.get("text") or "").strip():
                    body_parts.append("--- stdout ---\n" + s_clean)
            else:
                body_parts.append(stdout_text.rstrip("\n") if stdout_text.strip() else "(no output)")
        else:
            body_parts.append(err_msg)
            if stdout_text.strip():
                body_parts.append("--- stdout before error ---\n" + stdout_text.strip()[:1500])
            if broker.compiler.has_items():
                salvaged = broker.compiler.emit(budget_bytes=min(5_500, eff_emit_budget))
                if salvaged.get("handle"):
                    handle_tag = f", handle={salvaged['handle']}"
                body_parts.append("--- SALVAGED C EVIDENCE (collected before error) ---\n" + str(salvaged.get("text") or ""))

        broker.close()

    ms = round((time.perf_counter() - t0) * 1000.0, 2)
    warm_tag = "warm" if was_warm else "cold"
    hdr = f"[ace_vm vm_ms={ms}, pool={warm_tag}, mode={mode}, rpc={rpc_count}, status={status}{handle_tag}]"
    return _finalize_bounded_response(hdr, "\n\n".join(p for p in body_parts if p), root_cid, max_bytes=eff_max_bytes)


def run_verify_diagnose(
    repo_root: str,
    cmd: str,
    branch_id: str = "",
    timeout: float = 60.0,
    root_cid: str = "cli",
    max_bytes: int = 9200,
) -> str:
    """Zero-boilerplate single-turn test/build verifier + AST-enriched numbered source context for every failing site.
    Runs inside isolated branch shadow/worktree when branch_id is provided, or directly in repo_root otherwise.
    """
    t0 = time.perf_counter()
    repo_abs = os.path.abspath(repo_root)
    cmd_s = str(cmd or "").strip()
    if not cmd_s:
        return "ERROR: verify_diagnose requires a non-empty command."

    jail_root = ""
    verify_cwd = repo_abs
    if branch_id:
        row = ace_branch.get_branch(branch_id)
        if not row:
            return f"ERROR: SECURITY_GATE: branch_id '{branch_id}' not found."
        if str(row.get("isolation_kind") or "") == "readonly":
            return f"ERROR: SECURITY_GATE: branch_id '{branch_id}' is readonly and cannot run verify_diagnose."
        if str(row.get("status") or "") not in ("active", "ready"):
            return (
                f"ERROR: SECURITY_GATE: branch_id '{branch_id}' has status='{row.get('status')}' "
                f"(must be 'active' or 'ready')."
            )
        row_repo_root = os.path.abspath(str(row.get("repo_root") or ""))
        row_jail_root = os.path.abspath(str(row.get("jail_root") or "")) if row.get("jail_root") else ""
        repo_norm = ace_common.norm_path_key(repo_abs)
        row_repo_norm = ace_common.norm_path_key(row_repo_root)
        row_jail_norm = ace_common.norm_path_key(row_jail_root) if row_jail_root else ""
        if row_jail_norm and (
            ace_branch._is_subpath(repo_norm, row_jail_norm)
            or ace_branch._is_subpath(
                ace_common.norm_path_key(os.path.realpath(repo_abs)),
                ace_common.norm_path_key(os.path.realpath(row_jail_root)),
            )
        ):
            repo_abs = row_repo_root
            repo_norm = row_repo_norm
        if row_repo_norm != repo_norm:
            return f"ERROR: SECURITY_GATE: branch_id '{branch_id}' does not belong to repo '{repo_abs}'."
        blocked_cmd, why_cmd = _validate_isolated_cmd(cmd_s, repo_abs, row_jail_root, jail_root=row_jail_root)
        if blocked_cmd:
            return f"ERROR: SECURITY_GATE: verify_diagnose blocked: {why_cmd}"
        vres = ace_branch.run_branch_verify(
            branch_id,
            verify_cmd=cmd_s,
            timeout=float(timeout),
            persist_verify=False,
            allow_repo_root_placeholder=False,
        )
        rc = int(vres.get("verify_rc", -1))
        out_text = str(vres.get("verify_output") or "")
        verify_cwd = str(vres.get("verify_cwd") or repo_abs)
        jail_root = row_jail_root
    else:
        run_env = _build_safe_subprocess_env()
        proc = subprocess.Popen(
            cmd_s,
            cwd=repo_abs,
            shell=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=run_env,
            creationflags=CREATE_NO_WINDOW,
        )
        try:
            out_b, err_b = proc.communicate(timeout=float(timeout))
            rc = int(proc.returncode)
            out_text = (_decode_bytes_safe(out_b or b"") + ("\n" + _decode_bytes_safe(err_b) if err_b else "")).strip()
        except subprocess.TimeoutExpired:
            try:
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5.0,
                    creationflags=CREATE_NO_WINDOW,
                )
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                out_b, err_b = proc.communicate(timeout=2.0)
            except Exception:
                out_b, err_b = b"", b""
            rc = 124
            out_text = f"TIMEOUT after {timeout}s\n{_decode_bytes_safe(out_b or b'')}\n{_decode_bytes_safe(err_b or b'')}"

    if hasattr(ace_branch, "_redact_secrets"):
        out_text = ace_branch._redact_secrets(out_text)

    ms = round((time.perf_counter() - t0) * 1000.0, 1)
    hdr = f"[ace_diagnose rc={rc} ok={rc == 0} ms={ms} branch={branch_id or 'none'} cwd={verify_cwd}]"
    parts: list[str] = []

    out_lines = out_text.splitlines()
    if rc == 0:
        tail = "\n".join(out_lines[-30:]) if len(out_lines) > 30 else out_text
        parts.append("### PASS OUTPUT\n" + tail[-2500:])
        body_pass = "\n\n".join(parts)
        if hasattr(ace_branch, "_redact_secrets"):
            body_pass = ace_branch._redact_secrets(body_pass)
        return _finalize_bounded_response(hdr, body_pass, root_cid, max_bytes=max_bytes)

    # Extract ultra-compact failure lines (drop boilerplate ==== / ---- / Traceback lines to avoid redundant tokens!)
    compact_err = [
        ln for ln in out_lines
        if ln.strip()
        and not set(ln.strip()) <= {"=", "-"}
        and not ln.strip().startswith("Traceback (most recent call last)")
    ]
    tail = "\n".join(compact_err[-32:]) if len(compact_err) > 32 else "\n".join(compact_err)
    parts.append("### TEST/BUILD FAILURE SUMMARY\n" + tail[-1500:])

    # Parse unique failing files & AST-snapped enclosing functions (production files first, then test files!)
    raw_sites = _extract_error_sites(out_text)
    roots_try = [r for r in (verify_cwd, jail_root, repo_abs) if r and os.path.isdir(r)]
    graph_eng = ace_graph._get_engine()
    try:
        graph_eng.sync(repo_abs, force_sync=False)
    except Exception:
        pass

    resolved_sites: list[tuple[int, str, str, int, str]] = []
    seen_fl: set[tuple[str, int]] = set()
    for raw_p, ln_no, detail in raw_sites:
        rel_found: str | None = None
        file_abs: str | None = None
        cand_abs = os.path.abspath(raw_p) if os.path.isabs(raw_p) else None
        for rt in roots_try:
            test_abs = cand_abs if cand_abs else os.path.abspath(os.path.join(rt, raw_p))
            rel_try = ace_branch._safe_relpath_posix(test_abs, rt)
            if rel_try and os.path.isfile(test_abs):
                rel_found = rel_try
                file_abs = test_abs
                break
        if not rel_found or not file_abs:
            continue
        # Prefer staged file in jail_root if present
        if jail_root:
            j_cand = os.path.join(jail_root, rel_found.replace("/", os.sep))
            if os.path.isfile(j_cand):
                file_abs = j_cand
        k = (rel_found.lower(), ln_no)
        if k in seen_fl:
            continue
        seen_fl.add(k)
        is_test = 1 if ("/test" in ("/" + rel_found.lower()) or rel_found.lower().startswith("test")) else 0
        resolved_sites.append((is_test, rel_found, file_abs, ln_no, detail))

    # Sort: production code files FIRST, then test files; keep up to 10 distinct sites
    resolved_sites.sort(key=lambda t: (t[0], t[1], t[3]))
    # Collapse sites in the same file within 18 lines to avoid duplicate code blocks
    emitted_ranges: dict[str, list[tuple[int, int]]] = {}
    site_blocks: list[str] = []
    per_site_callees: list[list[tuple[str, int, str]]] = []

    def _read_active_lines(rel_f: str, fallback_abs: str = "") -> list[str] | None:
        if jail_root:
            jc = os.path.join(jail_root, rel_f.replace("/", os.sep))
            if os.path.isfile(jc):
                try:
                    return Path(jc).read_text(encoding="utf-8", errors="replace").splitlines()
                except Exception:
                    pass
        ap = fallback_abs or os.path.join(repo_abs, rel_f.replace("/", os.sep))
        if os.path.isfile(ap):
            try:
                return Path(ap).read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                pass
        return None

    # Optional hot ContractCache for fast enclosing symbol + guard enrichment in diagnose (Fixes B2)
    diag_ccache, diag_ccache_close = _acquire_hot_contract_cache(repo_abs)

    try:
        for _is_t, rel_found, file_abs, ln_no, detail in resolved_sites:
            if len(site_blocks) >= 10:
                break
            prev = emitted_ranges.get(rel_found.lower(), [])
            if any(a <= ln_no <= b for a, b in prev):
                continue
            flines = _read_active_lines(rel_found, file_abs)
            if flines is None:
                continue
            enc = None
            guard_note = ""
            try:
                enc = graph_eng.enclosing_symbol(repo_abs, rel_found, ln_no)
            except Exception:
                enc = None
            cd_fb: dict[str, Any] | None = None
            try:
                if Path(file_abs).suffix.lower() in ace_contracts.EXT_TO_LANG:
                    if diag_ccache is not None and not jail_root and not rel_found.startswith(".."):
                        cd_fb, _ = diag_ccache.get_contract(rel_found)
                    else:
                        cd_fb = ace_contracts.extract_contract(Path(file_abs), Path(jail_root or repo_abs))
            except Exception:
                cd_fb = None
            if (not enc or not enc.get("start_line") or not enc.get("end_line")) and cd_fb is not None:
                try:
                    c_syms = ace_contracts.enclosing_symbols_for_range(cd_fb, ln_no, ln_no)
                    if c_syms:
                        cs0 = c_syms[0]
                        enc = {
                            "qualname": cs0.get("qualname") or cs0.get("name") or "",
                            "start_line": int(cs0.get("start_line") or 0),
                            "end_line": int(cs0.get("end_line") or 0),
                        }
                except Exception:
                    pass
            if cd_fb is not None and enc and enc.get("start_line"):
                # Surface any AST guards attached to the enclosing method/function
                e_s, e_e = int(enc["start_line"]), int(enc.get("end_line") or enc["start_line"])
                g_entries: list[dict[str, Any]] = []
                for cls in (cd_fb.get("classes") or []):
                    for m in (cls.get("methods") or []):
                        if int(m.get("start_line") or 0) <= ln_no <= int(m.get("end_line") or 0):
                            g_entries = m.get("guards") or []
                            break
                if not g_entries:
                    for fn in (cd_fb.get("functions") or []):
                        if int(fn.get("start_line") or 0) <= ln_no <= int(fn.get("end_line") or 0):
                            g_entries = fn.get("guards") or []
                            break
                if g_entries:
                    g_fmt = "; ".join(f"L{g.get('line')}:{g.get('cond')}->{g.get('action')}" for g in g_entries[:3])
                    guard_note = f" [guards: {g_fmt}]"
            if enc and enc.get("start_line") and enc.get("end_line"):
                s_ln = int(enc["start_line"])
                e_ln = int(enc["end_line"])
                if e_ln - s_ln + 1 > 34:
                    s_ln = max(s_ln, ln_no - 12)
                    e_ln = min(e_ln, ln_no + 14)
            else:
                s_ln = max(1, ln_no - 10)
                e_ln = min(len(flines), ln_no + 12)
            s_ln = max(1, s_ln)
            e_ln = min(len(flines), e_ln)
            emitted_ranges.setdefault(rel_found.lower(), []).append((s_ln, e_ln))
            sym_lbl = f" [{enc.get('qualname')}]" if enc and enc.get("qualname") else ""
            snippet = "\n".join(
                f"{'>>' if i == ln_no else '  '} {i}: {flines[i - 1]}" for i in range(s_ln, e_ln + 1)
            )
            site_blocks.append(f"### DIAG {rel_found}:L{ln_no}{sym_lbl}{guard_note} (L{s_ln}-L{e_ln})\n{snippet}")

            # AST-trace production callees directly invoked by failing test functions (general-purpose, zero hardcoding!)
            if _is_t == 1 and enc and enc.get("qualname"):
                site_callees: list[tuple[str, int, str]] = []
                # Prioritize symbols referenced directly on the failing assertion line & lines immediately before it
                focus_lines = "\n".join(flines[max(s_ln - 1, ln_no - 4):min(e_ln, ln_no + 1)])
                body_txt = "\n".join(flines[s_ln - 1:e_ln])
                skip_names = {"self", "len", "range", "list", "dict", "set", "str", "int", "float", "bool", "print", "sorted", "sum", "min", "max"}
                focus_names = [m for m in re.findall(r"\b([A-Za-z_]\w*)\s*\(", focus_lines) if m not in skip_names and not m.startswith("assert")]
                other_names = [m for m in re.findall(r"\b([A-Za-z_]\w*)\s*\(", body_txt) if m not in skip_names and not m.startswith("assert") and m not in focus_names]
                ordered_names: list[str] = []
                for nm in focus_names + other_names:
                    if nm not in ordered_names:
                        ordered_names.append(nm)
                for cname in ordered_names[:10]:
                    try:
                        cnds = graph_eng.query_nodes(repo_abs, target=cname, limit=3)
                        fn_cnds = [n for n in cnds if str(n.get("kind") or "") in ("function", "method")]
                        for nd in (fn_cnds or cnds[:1]):
                            if str(nd.get("kind") or "") == "class":
                                continue
                            nf = str(nd.get("file") or "")
                            nln = int(nd.get("start_line") or 0)
                            nq = str(nd.get("qualname") or cname)
                            if nf and nln > 0 and not ("/test" in ("/" + nf.lower()) or nf.lower().startswith("test")):
                                site_callees.append((nf, nln, nq))
                    except Exception:
                        pass
                try:
                    kc = graph_eng.query_callees(repo_abs, str(enc["qualname"]), depth=1, limit=10)
                    for ce in (kc.get("callees") or []):
                        df = str(ce.get("dst_file") or "")
                        dln = int(ce.get("dst_line") or 0)
                        dsym = str(ce.get("dst_symbol") or "")
                        if df and df not in ("<external>", "<unresolved>") and dln > 0 and not ("/test" in ("/" + df.lower()) or df.lower().startswith("test")):
                            site_callees.append((df, dln, dsym))
                except Exception:
                    pass
                if site_callees:
                    per_site_callees.append(site_callees)
    finally:
        if diag_ccache_close and diag_ccache is not None:
            try:
                diag_ccache.close()
            except Exception:
                pass

    # Round-robin across failing tests so EVERY failing test gets its production callees included!
    failing_test_callees: list[tuple[str, int, str]] = []
    max_len = max((len(sc) for sc in per_site_callees), default=0)
    for idx_rr in range(max_len):
        for sc in per_site_callees:
            if idx_rr < len(sc):
                failing_test_callees.append(sc[idx_rr])

    # Append deduplicated production callee bodies (up to 6 compact functions/methods via round-robin!)
    prod_blocks: list[str] = []
    for df, dln, dsym in failing_test_callees:
        if len(prod_blocks) >= 6:
            break
        prev = emitted_ranges.get(df.lower(), [])
        if any(a <= dln <= b for a, b in prev):
            continue
        flines = _read_active_lines(df)
        if flines is None:
            continue
        enc_p = None
        try:
            enc_p = graph_eng.enclosing_symbol(repo_abs, df, dln)
        except Exception:
            enc_p = None
        if enc_p and enc_p.get("start_line") and enc_p.get("end_line"):
            ps, pe = int(enc_p["start_line"]), int(enc_p["end_line"])
            if pe - ps + 1 > 34:
                pe = ps + 33
        else:
            ps = max(1, dln)
            pe = min(len(flines), dln + 24)
        ps = max(1, ps)
        pe = min(len(flines), pe)
        if any(not (pe < a or ps > b) for a, b in prev):
            continue
        emitted_ranges.setdefault(df.lower(), []).append((ps, pe))
        snip = "\n".join(f"   {i}: {flines[i - 1]}" for i in range(ps, pe + 1))
        prod_blocks.append(f"### PROD_CALLEE {df}:L{ps}-L{pe} [{dsym}]\n{snip}")

    if prod_blocks:
        parts.append("\n\n".join(prod_blocks))
    if site_blocks:
        parts.append("\n\n".join(site_blocks))
    body_fail = "\n\n".join(parts)
    if hasattr(ace_branch, "_redact_secrets"):
        body_fail = ace_branch._redact_secrets(body_fail)
    return _finalize_bounded_response(hdr, body_fail, root_cid, max_bytes=max_bytes)


# ============================================================================
# STANDALONE CLI ENTRYPOINT (Zero PowerShell Quoting via --code-file)
# ============================================================================

def main(argv: list[str] | None = None) -> int:
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(description="ACE-VM Neuro-Symbolic Code-World Engine CLI")
    parser.add_argument("--repo", "--cwd", dest="repo", default=os.getcwd(), help="Target repository root directory")
    parser.add_argument("--mode", default="query", choices=["query", "patch"], help="Execution mode ('query' or 'patch')")
    parser.add_argument("--branch-id", default="", help="Active isolated branch_id (required for P writes/verify)")
    parser.add_argument("--timeout", type=float, default=None, help="Wall-clock timeout in seconds")
    parser.add_argument("--code-file", default="", help="Path to Python guest script file")
    parser.add_argument("--code", default="", help="Inline Python guest script")
    parser.add_argument("--root-cid", default="cli", help="Session root_cid for H heap / spill handles")
    parser.add_argument("--read-handle", default="", help="Read spilled @h:xx handle")
    parser.add_argument("--diagnose", default="", help="Run single-turn verify_and_diagnose command without writing Python script")
    parser.add_argument("--max-bytes", type=int, default=9200, help="Maximum UTF-8 response byte budget (capped at 9500)")
    parser.add_argument("--start", type=int, default=1, help="Start line for --read-handle")
    parser.add_argument("--end", type=int, default=120, help="End line for --read-handle")
    parser.add_argument("--pattern", default="", help="Regex filter for --read-handle")
    ns = parser.parse_args(argv)

    cli_max_bytes = max(256, min(int(ns.max_bytes), HARD_MAX_UTF8_BYTES))
    # Reserve 2 bytes for CLI print() newline on Windows (\r\n) so total stdout stays <= --max-bytes
    eff_cli_max_bytes = max(256, cli_max_bytes - 2) if cli_max_bytes > 258 else cli_max_bytes

    if ns.diagnose:
        print(run_verify_diagnose(
            repo_root=ns.repo,
            cmd=ns.diagnose,
            branch_id=ns.branch_id,
            timeout=ns.timeout or 60.0,
            root_cid=ns.root_cid,
            max_bytes=eff_cli_max_bytes,
        ))
        return 0

    if ns.read_handle:
        print(handle_vm_tool({
            "action": "read_handle",
            "handle_id": ns.read_handle,
            "start": ns.start,
            "end": ns.end,
            "pattern": ns.pattern,
            "max_bytes": eff_cli_max_bytes,
        }, {"root_cid": ns.root_cid}))
        return 0

    code_src = ns.code
    if ns.code_file:
        code_src = Path(ns.code_file).read_text(encoding="utf-8-sig")
    elif not code_src and not sys.stdin.isatty():
        code_src = sys.stdin.read()
    code_src = code_src.lstrip("\ufeff")

    if not code_src.strip():
        print("ERROR: provide --code-file <script.py> or --code '...' or stdin.")
        return 2

    out = handle_vm_tool(
        {
            "code": code_src,
            "mode": ns.mode,
            "path": ns.repo,
            "branch_id": ns.branch_id,
            "timeout": ns.timeout,
            "max_bytes": eff_cli_max_bytes,
        },
        {"workspace_paths": [os.path.abspath(ns.repo)], "root_cid": ns.root_cid},
    )
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
