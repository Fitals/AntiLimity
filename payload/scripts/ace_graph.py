#!/usr/bin/env python3
"""AntiLimity v0.1.4 (ACE) Hybrid Semantic Code Graph 2.5, Compound Query Engine & Repo World Model 2.0.

Pillar A + Self-Validating Repo World Model 2.0 implementation:
- Zero-SPOF lazy portable Tree-sitter loader (14 grammars: java, python, c, cpp, c_sharp,
  typescript/tsx, javascript, glsl, kotlin, rust, go, lua, json) with high-recall/high-precision
  stdlib AST & comment-stripped lexical fallback on Python 3.10-3.14.
- Persistent per-repo SQLite WAL graph (graph_<repo_id>.db under ACE_CACHE_DIR) with
  pooled thread-local RO connections via HotRepoCacheRegistry.checkout(), Win32 watcher
  O(k) delta sync (<5 ms warm), auto_vacuum=INCREMENTAL, foreign_keys=ON, external-content
  nodes_fts triggers, nullable edges.src_node_id, compact unresolved_refs, and composite indexes.
- Graph 2.5 deep semantics: bidirectional shortest call-path (query_path / action='path' / bundle op='path'),
  selective AST READS_FIELD + WRITES_FIELD/RESETS_FIELD + query_field_access(), multi-hop
  dossier(depth=1..3), fuzzy FQN resolution, and Repo World Model 2.0 seeding (tests_for, modules).
- Fully-qualified static call resolution (`ast_fqn_exact`), Java `::` method references,
  method-level `OVERRIDES` + polymorphic expansion, TS/JS barrel `REEXPORTS` + `tsconfig.json`
  paths, Rust `mod`/`use`/`impl Trait`, Go same-dir packages + structural interfaces,
  C/C++ `#include` root discovery & transitive depth-3 DAG.
- Strict 3-Rule Receiver Guard + 2-Pass Field/Return-Type Chain Propagation.
- Domain semantics: Java/Forge Mixins (@Mixin/@Overwrite/@Shadow/@Inject/@Redirect/@At),
  GLSL/Vulkan (.vsh/.fsh/.glsl/.comp/.wgsl, pack-root-relative #include "/lib/...",
  layout(binding=...) SHADER_BINDS), C/C++ .h<->.cpp decl-def unification + virtual
  overrides + function-like #define macros, Python self.attr + callbacks + constants.
- Compound actions: dossier, impact, path, query, bundle, manifest, ext_type, verify, map, status
  + mandatory provenance tag (resolution_mode=static_ast_only | lsp_enriched) + opt-in clangd.
"""

from __future__ import annotations

import ast
import atexit
import collections
import concurrent.futures
import contextlib
import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import warnings
import weakref
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional
from urllib.parse import unquote

import ace_common
import ace_outliner

SCHEMA_VERSION = "0.1.4"
GRAPH_SCHEMA_VERSION = "0.1.4"
MAX_FILE_BYTES = 1_048_576  # 1 MiB
MAX_JSON_BYTES = 65_536     # 64 KiB cap for config/manifest JSON
FULL_SCAN_TTL_SEC = 30.0    # Non-Git full os.scandir TTL
GIT_STATUS_TTL_SEC = 2.0    # Short burst cache for repeated hot calls on Git repos
MAX_REVIVE_FILES = 25       # Bounded unresolved_refs revival cap
MAX_CASCADE_FILES = 25      # Bounded return_type diff cascade cap
MAX_READS_FIELD_PER_FILE = 24  # Cap materialized READS_FIELD edges per file (DB growth < 15%)
MAX_PATH_DEPTH = 8          # Bidirectional shortest-path max hop clamp
MAX_PATH_VISITED = 2_000    # Bidirectional shortest-path visited node cap
MAX_BFS_NODES = 250
MAX_BFS_DEPTH = 4
DOSSIER_BODY_MAX_LINES = 80
QUERY_MAX_OPS = 10
QUERY_MAX_ROWS_PER_OP = 50
QUERY_MAX_CHARS = 12_000
QUERY_OP_TIMEOUT_SEC = 0.50
QUERY_BATCH_TIMEOUT_SEC = 1.50

PROVENANCE_NOTE = (
    "Static AST graph — virtual/interface/event-bus/reflection/dynamic callers may exist; "
    "verify critical call chains with mcp_ace_grep."
)

_EXTRA_GRAPH_SKIP_DIRS = frozenset({"crash-reports", "saves", "screenshots"})
ALWAYS_SKIP_DIRS = ace_common.ALWAYS_SKIP_DIRS
# Only skipped OUTSIDE source trees (preserves src/.../render/target/*!)
BUILD_ROOT_SKIP_DIRS = ace_common.BUILD_ROOT_SKIP_DIRS
SKIP_DIRS = ALWAYS_SKIP_DIRS | BUILD_ROOT_SKIP_DIRS


def _graph_skip_dir(dir_name: str, rel_parts_lower: tuple[str, ...] = ()) -> bool:
    """Unified directory skip filter matching ace_common.should_skip_dir (eliminates B4 WORLD_DRIFT)."""
    return ace_common.should_skip_dir(dir_name, rel_parts_lower)


def _active_cache_dir() -> Path:
    """Resolve active ACE cache directory honoring monkeypatched ace_common.ACE_CACHE_DIR and ACE_CACHE_DIR env."""
    default_dir = ace_common.SCRIPTS_DIR / "ace_cache"
    cur = Path(ace_common.ACE_CACHE_DIR)
    if cur != default_dir:
        return cur
    env_raw = str(os.environ.get("ACE_CACHE_DIR", "") or "").strip()
    if env_raw:
        return Path(os.path.abspath(os.path.expanduser(env_raw)))
    return cur


def _active_state_db() -> Path:
    """Resolve active ace_state.db path honoring monkeypatched ace_common.ACE_STATE_DB and ACE_CACHE_DIR env."""
    default_db = ace_common.SCRIPTS_DIR / "ace_cache" / "ace_state.db"
    cur = Path(ace_common.ACE_STATE_DB)
    if cur != default_db:
        return cur
    return _active_cache_dir() / "ace_state.db"

EXT_TO_LANG: dict[str, str] = {
    ".java": "java",
    ".py": "python",
    ".pyw": "python",
    ".pyi": "python",
    ".c": "c",
    ".h": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".inl": "cpp",
    ".mm": "cpp",
    ".cs": "c_sharp",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".glsl": "glsl",
    ".vsh": "glsl",
    ".fsh": "glsl",
    ".vert": "glsl",
    ".frag": "glsl",
    ".comp": "glsl",
    ".geom": "glsl",
    ".tesc": "glsl",
    ".tese": "glsl",
    ".rgen": "glsl",
    ".rchit": "glsl",
    ".rmiss": "glsl",
    ".rahit": "glsl",
    ".hlsl": "glsl",
    ".fx": "glsl",
    ".wgsl": "glsl",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".rs": "rust",
    ".go": "go",
    ".lua": "lua",
    ".json": "json",
}

SHADER_EXTS = frozenset({
    ".glsl", ".vsh", ".fsh", ".vert", ".frag", ".comp", ".geom",
    ".tesc", ".tese", ".rgen", ".rchit", ".rmiss", ".rahit", ".hlsl", ".fx", ".wgsl",
})

CPP_HEADER_EXTS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl"})
CPP_SOURCE_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx", ".mm"})

JSON_ASSET_DIR_SKIP = frozenset({
    "models", "blockstates", "lang", "textures", "sounds", "loot_tables",
    "recipes", "advancements", "tags", "worldgen", "structures", "font",
    "atlases", "particles", "shaders_cache",
})
JSON_SKIP_NAMES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.json", "compile_commands.json",
    "composer.lock", "cargo.lock",
})

# Strict Receiver Guard external noise sets (NEVER stored in unresolved_refs)
EXTERNAL_COMMON_RECEIVERS = frozenset({
    "os", "sys", "re", "json", "time", "math", "pathlib", "Path", "sqlite3",
    "logging", "threading", "subprocess", "shutil", "tempfile", "hashlib",
    "collections", "itertools", "functools", "typing", "datetime", "io",
    "warnings", "site", "argparse", "traceback", "urllib", "http", "socket",
    "struct", "copy", "enum", "dataclasses", "abc", "inspect", "ast", "bisect",
    "fnmatch", "glob", "random", "uuid", "base64", "zlib", "gzip", "csv",
    "xml", "html", "asyncio", "concurrent", "unittest", "pytest", "numpy",
    "np", "torch", "pd", "plt", "cv2", "System", "Math", "Arrays", "Collections",
    "Objects", "Optional", "Stream", "Files", "Paths", "Thread", "String",
    "Integer", "Long", "Float", "Double", "Boolean", "Character", "Byte",
    "Short", "Number", "Class", "Enum", "Runtime", "Process", "Logger",
    "LOGGER", "LogManager", "GL11", "GL15", "GL20", "GL30", "GL45", "VK10",
    "VK11", "VK12", "MemoryStack", "MemoryUtil", "Minecraft", "RenderSystem",
    "GlStateManager", "BufferBuilder", "Tesselator", "PoseStack", "Mth",
    "Vec3", "BlockPos", "ResourceLocation", "Component", "TagKey",
    "BuiltInRegistries", "ForgeRegistries", "ModLoadingContext", "MinecraftForge",
    "std", "fmt", "console", "window", "document", "Object", "Array", "Promise",
    "JSON", "Date", "RegExp", "Error", "Map", "Set", "Buffer", "process", "fs",
    "path", "crypto", "util", "url", "assert", "expect", "describe", "it",
    "test", "string", "table", "coroutine", "debug", "utf8", "strings", "bytes",
    "context", "errors", "sync", "net", "bufio", "strconv", "sort", "slices",
})

EXTERNAL_COMMON_TYPES = frozenset({
    "str", "int", "float", "bool", "bytes", "bytearray", "list", "dict", "set",
    "tuple", "frozenset", "object", "Exception", "BaseException", "Path", "Any",
    "String", "StringBuilder", "StringBuffer", "CharSequence", "Object", "Class",
    "List", "ArrayList", "LinkedList", "Map", "HashMap", "ConcurrentHashMap",
    "TreeMap", "LinkedHashMap", "Set", "HashSet", "LinkedHashSet", "Queue",
    "Deque", "ArrayDeque", "Collection", "Iterator", "Iterable", "Stream",
    "Optional", "CompletableFuture", "Future", "Executor", "ExecutorService",
    "File", "InputStream", "OutputStream", "Reader", "Writer", "BufferedReader",
    "BufferedWriter", "PrintStream", "PrintWriter", "ByteBuffer", "IntBuffer",
    "FloatBuffer", "LongBuffer", "UUID", "Pattern", "Matcher", "AtomicInteger",
    "AtomicBoolean", "AtomicReference", "ReentrantLock", "Logger", "Level",
    "ClientLevel", "ServerLevel", "Entity", "Player", "LocalPlayer", "ServerPlayer",
    "LivingEntity", "BlockState", "Block", "Item", "ItemStack", "AABB", "Vec3",
    "Vector3f", "Vector4f", "Matrix3f", "Matrix4f", "Quaternionf", "BlockPos",
    "ChunkPos", "Direction", "CompoundTag", "FriendlyByteBuf", "PoseStack",
    "ResourceLocation", "Component", "MutableComponent", "Screen", "GuiGraphics",
    "Minecraft", "Camera", "Frustum", "BufferBuilder", "VertexConsumer",
    "string", "vector", "map", "unordered_map", "set", "unordered_set", "deque",
    "array", "shared_ptr", "unique_ptr", "weak_ptr", "optional", "variant",
    "function", "thread", "mutex", "atomic", "FILE", "size_t", "ssize_t",
    "ptrdiff_t", "intptr_t", "uintptr_t", "uint8_t", "uint16_t", "uint32_t",
    "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t", "void", "char",
    "short", "long", "double", "boolean", "byte", "number", "unknown", "never",
    "vec2", "vec3", "vec4", "ivec2", "ivec3", "ivec4", "uvec2", "uvec3", "uvec4",
    "bvec2", "bvec3", "bvec4", "mat2", "mat3", "mat4", "sampler2D", "sampler3D",
    "samplerCube", "sampler2DShadow", "isampler2D", "usampler2D", "image2D",
    "uimage2D", "iimage2D", "i32", "i64", "u32", "u64", "usize", "isize", "f32",
    "f64", "Vec", "Option", "Result", "Box", "Rc", "Arc", "HashMap", "BTreeMap",
})

EXTERNAL_BUILTIN_FUNCS = frozenset({
    "len", "str", "int", "float", "bool", "list", "dict", "set", "tuple", "range",
    "enumerate", "zip", "map", "filter", "sorted", "reversed", "sum", "min", "max",
    "abs", "round", "any", "all", "isinstance", "issubclass", "hasattr", "getattr",
    "setattr", "delattr", "type", "id", "repr", "print", "open", "super", "next",
    "iter", "format", "chr", "ord", "hex", "bin", "oct", "pow", "divmod", "hash",
    "callable", "vars", "dir", "globals", "locals", "bytes", "bytearray", "slice",
    "frozenset", "memoryview", "object", "property", "classmethod", "staticmethod",
    "append", "extend", "pop", "remove", "clear", "copy", "keys", "values", "items",
    "get", "setdefault", "update", "strip", "lstrip", "rstrip", "split", "rsplit",
    "splitlines", "join", "replace", "startswith", "endswith", "lower", "upper",
    "find", "rfind", "index", "count", "encode", "decode", "read", "readline",
    "readlines", "write", "writelines", "close", "flush", "seek", "tell", "add",
    "put", "putIfAbsent", "computeIfAbsent", "contains", "containsKey", "containsValue",
    "size", "isEmpty", "length", "charAt", "substring", "equals", "equalsIgnoreCase",
    "hashCode", "toString", "compareTo", "valueOf", "ordinal", "name", "of", "empty",
    "orElse", "orElseGet", "orElseThrow", "isPresent", "isEmpty", "ifPresent",
    "stream", "collect", "forEach", "flatMap", "filter", "toArray", "toList",
    "push_back", "emplace_back", "pop_back", "begin", "end", "cbegin", "cend",
    "c_str", "data", "resize", "reserve", "capacity", "shrink_to_fit", "front", "back",
    "push", "shift", "unshift", "splice", "concat", "includes", "indexOf", "lastIndexOf",
    "trim", "match", "exec", "search", "sub", "compile", "group", "groups", "span",
    "clamp", "mix", "dot", "cross", "normalize", "length", "distance", "reflect",
    "refract", "smoothstep", "step", "fract", "floor", "ceil", "trunc", "sin", "cos",
    "tan", "asin", "acos", "atan", "exp", "exp2", "log", "log2", "sqrt", "inversesqrt",
    "sign", "mod", "fwidth", "dFdx", "dFdy", "texture", "textureLod", "textureGrad",
    "textureSize", "texelFetch", "imageLoad", "imageStore", "barrier", "memoryBarrier",
    "printf", "fprintf", "sprintf", "snprintf", "vsnprintf", "puts", "putchar",
    "malloc", "calloc", "realloc", "free", "memcpy", "memset", "memmove", "memcmp",
    "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat", "strchr", "strstr",
    "assert", "exit", "abort", "sizeof", "offsetof", "static_cast", "dynamic_cast",
    "reinterpret_cast", "const_cast", "std::move", "std::forward", "make_shared",
    "make_unique", "make_pair", "make_tuple", "require", "info", "warn", "error",
    "debug", "trace", "log", "println", "printStackTrace", "getMessage",
})

# Regex helpers for Mixins, GLSL, shaders, and fallback
_MIXIN_CLASS_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.$]*)\.class")
_MIXIN_TARGETS_RE = re.compile(r'targets\s*=\s*(?:\{([^}]*)\}|"([^"]+)")')
_QUOTED_STR_RE = re.compile(r'"([^"]+)"')
_MIXIN_METHOD_ATTR_RE = re.compile(r'method\s*=\s*(?:\{([^}]*)\}|"([^"]+)")')
_MIXIN_VALUE_ATTR_RE = re.compile(r'value\s*=\s*"([^"]+)"')
_AT_TARGET_RE = re.compile(r'@At\s*\([^)]*target\s*=\s*"([^"]+)"')
_JVM_DESC_RE = re.compile(r"L([A-Za-z0-9_/$]+);([A-Za-z0-9_<>]+)")
_MIXIN_HOOK_ANNOS = frozenset({
    "Overwrite", "Inject", "Redirect", "Accessor", "Invoker",
    "ModifyArg", "ModifyArgs", "ModifyVariable", "ModifyConstant",
    "ModifyReturnValue", "ModifyExpressionValue", "WrapOperation",
    "WrapWithCondition",
})

_GLSL_INCLUDE_RE = re.compile(r'^[ \t]*#\s*(?:include|moj_import)\s*(["<])\s*([^">\r\n]+?)\s*[">]', re.MULTILINE)
_C_COMMENT_OR_STR_RE = re.compile(
    r'"""[\s\S]*?"""|r#+"[\s\S]*?"#+|"(?:\\.|[^"\\])*"|\'(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\}|\\.|[^\'\\\r\n])\'|`(?:\\.|[^`\\])*`|//[^\r\n]*|/\*[\s\S]*?\*/'
)
_JS_COMMENT_OR_STR_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`|//[^\r\n]*|/\*[\s\S]*?\*/'
)
_PY_COMMENT_OR_STR_RE = re.compile(
    r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|#[^\r\n]*'
)
_LUA_COMMENT_OR_STR_RE = re.compile(
    r'--\[\[[\s\S]*?\]\]|--[^\r\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
)
_RESET_SENTINELS = frozenset({
    "null", "nullptr", "NULL", "None", "nil", "undefined", "NaN",
    "0", "0L", "0l", "0u", "0U", "0UL", "0ULL", "0ul", "0ull",
    "0.0", "0.0f", "0.0F", "0.0d", "0.0D", "0f", "0F", "0d", "0D",
    "0x0", "0X0", "0x0L", "0X0L",
    "-1", "-1L", "-1l", "-1.0", "-1.0f", "-1.0F", "-1f", "-1F",
    "false", "False", '""', "''",
})
_COLLECTION_RESET_METHODS = frozenset({"clear", "Clear"})
_COLLECTION_MUTATE_METHODS = frozenset({"remove", "removeAll", "Remove", "RemoveAll", "delete", "erase"})
_GLSL_LAYOUT_RE = re.compile(r"layout\s*\(([^)]*)\)")
_GLSL_BINDING_RE = re.compile(r"\bbinding\s*=\s*(\d+)")
_GLSL_SET_RE = re.compile(r"\bset\s*=\s*(\d+)")
_GLSL_LOC_RE = re.compile(r"\blocation\s*=\s*(\d+)")
_GLSL_BLOCK_RE = re.compile(r"\b(uniform|buffer)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
_GLSL_UNIFORM_VAR_RE = re.compile(r"\buniform\s+([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)")
_GLSL_IO_RE = re.compile(r"\b(in|out)\s+(?:flat\s+|smooth\s+|noperspective\s+)?([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)")

_SHADER_REF_LIT_RE = re.compile(
    r'["\']([A-Za-z0-9_./\\-]+\.(?:glsl|vsh|fsh|vert|frag|comp|geom|tesc|tese|wgsl|hlsl|spv)|(?:assets/[A-Za-z0-9_./-]+/)?shaders/[A-Za-z0-9_./-]+)["\']'
)
_PY_UPPER_CONST_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,}$")
_TEST_PATH_RE = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|specs|test_[^/]+|[^/]+(?:Test|Tests|Spec)\.[A-Za-z]+)(?:/|$)", re.IGNORECASE)


# -------------------- Thread Safety & DB Locks --------------------
_DB_LOCKS_GUARD = threading.Lock()
_DB_LOCKS: dict[str, threading.Lock] = {}


def _get_db_lock(db_path: str | Path) -> threading.Lock:
    key = os.path.normcase(os.path.abspath(str(db_path)))
    with _DB_LOCKS_GUARD:
        lk = _DB_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _DB_LOCKS[key] = lk
        return lk


# -------------------- Zero-SPOF Lazy Tree-sitter Registry --------------------
_TS_REGISTRY_LOCK = threading.Lock()
_TS_LANGS: dict[str, Any] = {}
_TS_QUERIES: dict[str, Any] = {}
_TS_FAILED: dict[str, str] = {}
_TS_TLS = threading.local()

_TS_MODULE_SPECS: dict[str, tuple[str, str]] = {
    "java": ("tree_sitter_java", "language"),
    "python": ("tree_sitter_python", "language"),
    "c": ("tree_sitter_c", "language"),
    "cpp": ("tree_sitter_cpp", "language"),
    "c_sharp": ("tree_sitter_c_sharp", "language"),
    "typescript": ("tree_sitter_typescript", "language_typescript"),
    "tsx": ("tree_sitter_typescript", "language_tsx"),
    "javascript": ("tree_sitter_javascript", "language"),
    "glsl": ("tree_sitter_glsl", "language"),
    "kotlin": ("tree_sitter_kotlin", "language"),
    "rust": ("tree_sitter_rust", "language"),
    "go": ("tree_sitter_go", "language"),
    "lua": ("tree_sitter_lua", "language"),
    "json": ("tree_sitter_json", "language"),
}

_TS_QUERY_STRINGS: dict[str, str] = {
    "java": """
        (package_declaration) @pkg
        (import_declaration) @imp
        (class_declaration) @type_def
        (interface_declaration) @type_def
        (enum_declaration) @type_def
        (record_declaration) @type_def
        (annotation_type_declaration) @type_def
        (method_declaration) @fn_def
        (constructor_declaration) @ctor_def
        (field_declaration) @field_def
        (local_variable_declaration) @local_var
        (formal_parameter) @param_var
        (enhanced_for_statement) @for_var
        (assignment_expression) @assign
        (update_expression) @upd
        (field_access) @fld_acc
        (method_invocation) @call
        (object_creation_expression) @new_call
        (method_reference) @mref
    """,
    "python": """
        (import_statement) @imp
        (import_from_statement) @imp
        (class_definition) @type_def
        (function_definition) @fn_def
        (decorated_definition) @dec_def
        (assignment) @assign
        (augmented_assignment) @assign
        (attribute) @fld_acc
        (call) @call
        (dictionary) @dict_lit
        (typed_parameter) @param_var
        (typed_default_parameter) @param_var
    """,
    "c": """
        (preproc_include) @imp
        (preproc_function_def) @macro_def
        (struct_specifier) @type_def
        (union_specifier) @type_def
        (enum_specifier) @type_def
        (function_definition) @fn_def
        (declaration) @decl
        (field_declaration) @field_def
        (parameter_declaration) @param_var
        (assignment_expression) @assign
        (update_expression) @upd
        (field_expression) @fld_acc
        (call_expression) @call
    """,
    "cpp": """
        (preproc_include) @imp
        (preproc_function_def) @macro_def
        (namespace_definition) @ns_def
        (class_specifier) @type_def
        (struct_specifier) @type_def
        (union_specifier) @type_def
        (enum_specifier) @type_def
        (function_definition) @fn_def
        (declaration) @decl
        (field_declaration) @field_def
        (parameter_declaration) @param_var
        (assignment_expression) @assign
        (update_expression) @upd
        (field_expression) @fld_acc
        (call_expression) @call
    """,
    "c_sharp": """
        (using_directive) @imp
        (namespace_declaration) @ns_def
        (file_scoped_namespace_declaration) @ns_def
        (class_declaration) @type_def
        (struct_declaration) @type_def
        (interface_declaration) @type_def
        (enum_declaration) @type_def
        (record_declaration) @type_def
        (method_declaration) @fn_def
        (constructor_declaration) @ctor_def
        (property_declaration) @field_def
        (field_declaration) @field_def
        (local_declaration_statement) @local_var
        (parameter) @param_var
        (assignment_expression) @assign
        (postfix_unary_expression) @upd
        (prefix_unary_expression) @upd
        (member_access_expression) @fld_acc
        (invocation_expression) @call
        (object_creation_expression) @new_call
    """,
    "typescript": """
        (import_statement) @imp
        (export_statement) @exp
        (class_declaration) @type_def
        (abstract_class_declaration) @type_def
        (interface_declaration) @type_def
        (type_alias_declaration) @type_def
        (enum_declaration) @type_def
        (function_declaration) @fn_def
        (method_definition) @fn_def
        (method_signature) @fn_def
        (public_field_definition) @field_def
        (variable_declarator) @var_decl
        (required_parameter) @param_var
        (optional_parameter) @param_var
        (assignment_expression) @assign
        (augmented_assignment_expression) @assign
        (update_expression) @upd
        (member_expression) @fld_acc
        (call_expression) @call
        (new_expression) @new_call
    """,
    "tsx": """
        (import_statement) @imp
        (export_statement) @exp
        (class_declaration) @type_def
        (abstract_class_declaration) @type_def
        (interface_declaration) @type_def
        (type_alias_declaration) @type_def
        (enum_declaration) @type_def
        (function_declaration) @fn_def
        (method_definition) @fn_def
        (method_signature) @fn_def
        (public_field_definition) @field_def
        (variable_declarator) @var_decl
        (required_parameter) @param_var
        (optional_parameter) @param_var
        (assignment_expression) @assign
        (augmented_assignment_expression) @assign
        (update_expression) @upd
        (member_expression) @fld_acc
        (call_expression) @call
        (new_expression) @new_call
    """,
    "javascript": """
        (import_statement) @imp
        (export_statement) @exp
        (class_declaration) @type_def
        (function_declaration) @fn_def
        (method_definition) @fn_def
        (field_definition) @field_def
        (variable_declarator) @var_decl
        (assignment_expression) @assign
        (augmented_assignment_expression) @assign
        (update_expression) @upd
        (member_expression) @fld_acc
        (call_expression) @call
        (new_expression) @new_call
    """,
    "glsl": """
        (preproc_include) @imp
        (preproc_call) @preproc
        (preproc_function_def) @macro_def
        (struct_specifier) @type_def
        (function_definition) @fn_def
        (declaration) @decl
        (call_expression) @call
    """,
    "kotlin": """
        (package_header) @pkg
        (import) @imp
        (class_declaration) @type_def
        (object_declaration) @type_def
        (function_declaration) @fn_def
        (property_declaration) @field_def
        (assignment) @assign
        (call_expression) @call
    """,
    "rust": """
        (use_declaration) @imp
        (mod_item) @mod_def
        (struct_item) @type_def
        (enum_item) @type_def
        (trait_item) @type_def
        (impl_item) @impl_def
        (field_declaration) @field_def
        (function_item) @fn_def
        (function_signature_item) @fn_def
        (macro_definition) @macro_def
        (parameter) @param_var
        (let_declaration) @local_var
        (assignment_expression) @assign
        (compound_assignment_expr) @assign
        (field_expression) @fld_acc
        (call_expression) @call
    """,
    "go": """
        (package_clause) @pkg
        (import_spec) @imp
        (type_spec) @type_def
        (field_declaration) @field_def
        (method_elem) @iface_m
        (function_declaration) @fn_def
        (method_declaration) @fn_def
        (parameter_declaration) @param_var
        (short_var_declaration) @local_var
        (assignment_statement) @assign
        (inc_statement) @upd
        (dec_statement) @upd
        (selector_expression) @fld_acc
        (call_expression) @call
    """,
    "lua": """
        (function_declaration) @fn_def
        (function_call) @call
    """,
    "json": """
        (pair) @pair
    """,
}


def reset_treesitter_cache() -> None:
    """Clear compiled Tree-sitter Language/Query caches (useful when testing stdlib fallback)."""
    with _TS_REGISTRY_LOCK:
        _TS_LANGS.clear()
        _TS_QUERIES.clear()
        _TS_FAILED.clear()
    if hasattr(_TS_TLS, "parsers"):
        _TS_TLS.parsers = {}


def _get_ts_lang_and_query(lang: str) -> tuple[Any, Any]:
    """Lazily load and cache compiled tree-sitter Language & Query; returns (None, None) on fallback."""
    if "tree_sitter" in sys.modules and sys.modules["tree_sitter"] is None:
        return None, None
    if lang in _TS_LANGS:
        return _TS_LANGS[lang], _TS_QUERIES.get(lang)
    if lang in _TS_FAILED or lang not in _TS_MODULE_SPECS:
        return None, None
    with _TS_REGISTRY_LOCK:
        if "tree_sitter" in sys.modules and sys.modules["tree_sitter"] is None:
            return None, None
        if lang in _TS_LANGS:
            return _TS_LANGS[lang], _TS_QUERIES.get(lang)
        if lang in _TS_FAILED:
            return None, None
        ok, err = ace_common.load_venv_treesitter()
        if not ok:
            _TS_FAILED[lang] = err or "tree_sitter unavailable"
            return None, None
        mod_name, attr = _TS_MODULE_SPECS[lang]
        try:
            import tree_sitter as ts
            mod = __import__(mod_name)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                ts_lang = ts.Language(getattr(mod, attr)())
                ts_query = ts.Query(ts_lang, _TS_QUERY_STRINGS[lang])
            _TS_LANGS[lang] = ts_lang
            _TS_QUERIES[lang] = ts_query
            return ts_lang, ts_query
        except Exception as exc:
            _TS_FAILED[lang] = str(exc)
            return None, None


def _get_ts_parser(lang: str, ts_lang: Any) -> Any:
    """Thread-local tree_sitter.Parser per language."""
    parsers = getattr(_TS_TLS, "parsers", None)
    if parsers is None:
        parsers = {}
        _TS_TLS.parsers = parsers
    p = parsers.get(lang)
    if p is None:
        import tree_sitter as ts
        p = ts.Parser(ts_lang)
        parsers[lang] = p
    return p


def list_available_grammars() -> list[str]:
    if "tree_sitter" in sys.modules and sys.modules["tree_sitter"] is None:
        return []
    ok, _ = ace_common.load_venv_treesitter()
    if not ok:
        return []
    avail: list[str] = []
    for k in _TS_MODULE_SPECS:
        l_obj, _ = _get_ts_lang_and_query(k)
        if l_obj is not None:
            avail.append(k)
    return avail


# -------------------- Extracted Intermediate Structures --------------------
@dataclass
class RawNode:
    temp_idx: int
    kind: str
    name: str
    qualname: str
    parent_idx: Optional[int]
    signature: str
    return_type: str
    modifiers: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    body_sha1: str
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class RawImport:
    raw_import: str
    imported_name: str
    alias: str
    is_wildcard: int
    is_static: int
    line: int


@dataclass
class RawEdge:
    src_node_idx: Optional[int]
    kind: str
    raw_target: str
    receiver: str
    receiver_type_hint: str
    line: int
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedFile:
    abs_path: str
    rel_path: str
    norm_path: str
    lang: str
    mtime_ns: int
    size_bytes: int
    content_sha1: str
    package_or_ns: str
    is_test: int
    parse_ms: float
    error_count: int
    nodes: list[RawNode]
    imports: list[RawImport]
    raw_edges: list[RawEdge]


# -------------------- Helper Utilities --------------------
def _decode_bytes(raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            return raw.decode("cp1251")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace").lstrip("\ufeff")


def _clean_ws(s: str, max_len: int = 180) -> str:
    out = " ".join(s.split())
    return out[:max_len]


def _normalize_type_name(raw_type: str) -> str:
    """Normalize a type annotation into its primary simple type identifier."""
    if not raw_type:
        return ""
    t = raw_type.strip()
    # Strip qualifiers / annotations / Rust lifetimes & refs / Optional / pointers / arrays / generics
    t = re.sub(r"@[A-Za-z0-9_$.]+(?:\([^)]*\))?\s*", "", t)
    t = re.sub(r"^[&*]+\s*", "", t)
    t = re.sub(r"^'[A-Za-z_][A-Za-z0-9_]*\s+", "", t)
    for _ in range(4):
        prev_t = t
        t = t.lstrip("&* ").strip()
        t = re.sub(r"^'[A-Za-z_][A-Za-z0-9_]*\s+", "", t)
        for kw in ("const ", "static ", "final ", "volatile ", "mutable ", "mut ", "dyn ", "impl ", "ref ", "struct ", "class ", "enum ", "typename ", "unsigned ", "signed ", "virtual ", "inline ", "extern ", "public ", "private ", "protected ", "readonly ", "export "):
            while t.startswith(kw):
                t = t[len(kw):].lstrip()
        if t == prev_t:
            break
    # Python Optional[Foo] or Foo | None
    m_opt = re.match(r"^(?:Optional|List|Sequence|Set|Iterable)\s*\[\s*([A-Za-z0-9_.]+)", t)
    if m_opt and t.startswith("Optional"):
        t = m_opt.group(1)
    if "|" in t:
        parts = [p.strip() for p in t.split("|") if p.strip() not in ("None", "null", "undefined")]
        if parts:
            t = parts[0]
    # Strip generics <...> and [...]
    t = re.sub(r"<.*>", "", t)
    t = re.sub(r"\[.*\]", "", t)
    t = t.strip(" *&?!")
    # Take last segment after :: or .
    if "::" in t:
        t = t.split("::")[-1]
    elif "." in t:
        t = t.split(".")[-1]
    t = t.strip()
    if not t or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", t):
        return ""
    return t


def _is_test_file(rel_path: str, text_head: str = "") -> int:
    rp = rel_path.replace("\\", "/")
    if _TEST_PATH_RE.search(rp):
        return 1
    base = os.path.basename(rp).lower()
    if base.startswith("test_") or base.endswith("_test.py") or base.endswith("_test.go") or base.endswith("_test.rs"):
        return 1
    if base.endswith("test.java") or base.endswith("tests.java") or base.endswith(".test.ts") or base.endswith(".spec.ts") or base.endswith(".test.js") or base.endswith(".spec.js"):
        return 1
    if "@Test" in text_head or "def test_" in text_head or "TEST(" in text_head or "TEST_F(" in text_head:
        return 1
    return 0


def _should_index_file(rel_path: str, size_bytes: int) -> Optional[str]:
    parts_low = [p.lower() for p in rel_path.replace("\\", "/").split("/") if p]
    if any(p in _EXTRA_GRAPH_SKIP_DIRS for p in parts_low[:-1]):
        return None
    ext = os.path.splitext(rel_path)[1].lower()
    lang = EXT_TO_LANG.get(ext)
    if not lang:
        return None
    if size_bytes > MAX_FILE_BYTES:
        return None
    if lang == "json":
        if size_bytes > MAX_JSON_BYTES:
            return None
        base = os.path.basename(rel_path).lower()
        if base in JSON_SKIP_NAMES:
            return None
        if any(p in JSON_ASSET_DIR_SKIP for p in parts_low):
            return None
        # Keep manifests/configs/mixins/shaders json; skip deep data/assets jsons unless mixin or shader
        if ("assets" in parts_low or "data" in parts_low) and "mixin" not in base and "shaders" not in parts_low:
            return None
    return lang


def _strip_c_comments_preserve_lines(text: str) -> str:
    """Strip C/C++/Java/GLSL/JS/Rust/Go/Kotlin // and /* */ comments preserving exact line numbers."""
    def _repl(m: re.Match[str]) -> str:
        s = m.group(0)
        if not (s.startswith("//") or s.startswith("/*")):
            return s
        return "".join("\n" if ch == "\n" else " " for ch in s)

    return _C_COMMENT_OR_STR_RE.sub(_repl, text)


def _strip_comments_and_strings_preserve_lines(text: str, ext: str, keep_strings: bool = False) -> str:
    """Strip comments (and optionally string literals) preserving exact line numbers."""
    ext_l = (ext or "").lower()
    if ext_l == ".json":
        return text

    def _blank(s: str) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in s)

    if ext_l in (".py", ".pyw", ".pyi"):
        def _py_repl(m: re.Match[str]) -> str:
            s = m.group(0)
            if s.startswith("#"):
                return _blank(s)
            return s if keep_strings else _blank(s)
        return _PY_COMMENT_OR_STR_RE.sub(_py_repl, text)

    if ext_l == ".lua":
        def _lua_repl(m: re.Match[str]) -> str:
            s = m.group(0)
            if s.startswith("--"):
                return _blank(s)
            return s if keep_strings else _blank(s)
        return _LUA_COMMENT_OR_STR_RE.sub(_lua_repl, text)

    if ext_l in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"):
        def _js_repl(m: re.Match[str]) -> str:
            s = m.group(0)
            if s.startswith("//") or s.startswith("/*"):
                return _blank(s)
            return s if keep_strings else _blank(s)
        return _JS_COMMENT_OR_STR_RE.sub(_js_repl, text)

    def _c_repl(m: re.Match[str]) -> str:
        s = m.group(0)
        if s.startswith("//") or s.startswith("/*"):
            return _blank(s)
        return s if keep_strings else _blank(s)

    return _C_COMMENT_OR_STR_RE.sub(_c_repl, text)


def _is_reset_rhs(rhs_text: str, op_text: str = "=") -> bool:
    """Return True if an assignment RHS is a reset sentinel (null/nullptr/None/0/0L/-1/-1L/false/False/"")."""
    if op_text and op_text.strip() != "=":
        return False
    t = (rhs_text or "").strip().rstrip(";").strip()
    if not t:
        return False
    # Strip outer parens and leading C/Java casts like `(Pipeline) null` or `(long) 0L`
    for _ in range(4):
        if len(t) >= 2 and t[0] == "(" and t[-1] == ")":
            t = t[1:-1].strip()
            continue
        m_cast = re.match(r"^\(\s*[A-Za-z_][A-Za-z0-9_$.<>\[\]\s*&]*\s*\)\s*(.+)$", t)
        if m_cast:
            t = m_cast.group(1).strip()
            continue
        break
    return t in _RESET_SENTINELS


def _extract_collection_field_mutation(
    callee: str,
    recv: str,
    enc_idx: Optional[int],
    cls_idx: Optional[int],
    cls_field_names: set[str],
    local_var_names: set[str],
    local_types: dict[str, str],
    cls_field_types: dict[str, str],
    line: int,
    raw_edges: list[RawEdge],
) -> None:
    """Emit RESETS_FIELD (.clear()/.Clear()) or WRITES_FIELD (.remove(...) etc.) on collection fields."""
    if callee not in _COLLECTION_RESET_METHODS and callee not in _COLLECTION_MUTATE_METHODS:
        return
    if not recv:
        return
    edge_kind = "RESETS_FIELD" if callee in _COLLECTION_RESET_METHODS else "WRITES_FIELD"
    rhs_prev = f".{callee}()" if callee in _COLLECTION_RESET_METHODS else f".{callee}(...)"
    r = recv.strip()
    fname = ""
    f_recv = ""
    f_hint = ""
    if re.match(r"^(?:this|self)(?:\.|->)([A-Za-z_][A-Za-z0-9_]*)$", r):
        fname = re.split(r"(?:\.|->)", r, maxsplit=1)[1]
        f_recv = "this" if r.startswith("this") else "self"
    elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", r) and r in cls_field_names and r not in local_var_names:
        fname = r
        f_recv = "this"
    else:
        m_qual = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\.|->|::)([A-Za-z_][A-Za-z0-9_]*)$", r)
        if m_qual:
            base, fld = m_qual.group(1), m_qual.group(2)
            if base not in EXTERNAL_COMMON_RECEIVERS:
                f_recv = base
                fname = fld
                f_hint = local_types.get(base, "") or cls_field_types.get(base, "")
    if fname:
        raw_edges.append(RawEdge(
            src_node_idx=enc_idx,
            kind=edge_kind,
            raw_target=fname,
            receiver=f_recv,
            receiver_type_hint=f_hint,
            line=line,
            meta={"rhs_preview": rhs_prev, "lhs": r},
        ))


def _node_text(src: bytes, node: Any) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _extract_body_sha1(src: bytes, start_byte: int, end_byte: int) -> str:
    txt = src[start_byte:end_byte].decode("utf-8", errors="replace")
    return ace_common.sha1_text_normalized(txt)


def _find_enclosing_node(nodes: list[RawNode], byte_pos: int, container_only: bool = False) -> Optional[RawNode]:
    """Find innermost node containing byte_pos."""
    best: Optional[RawNode] = None
    best_span = 1 << 60
    container_kinds = {"class", "interface", "enum", "record", "struct", "trait", "namespace", "mixin", "object", "impl"}
    for n in nodes:
        if n.start_byte <= byte_pos <= n.end_byte:
            if container_only and n.kind not in container_kinds:
                continue
            span = n.end_byte - n.start_byte
            if span < best_span:
                best_span = span
                best = n
    return best


def _extract_shader_lit_refs(text: str, nodes: list[RawNode], raw_edges: list[RawEdge]) -> None:
    """Fast O(1)-prechecked scan for shader file references inside Java/C++/Python/TS code."""
    if not any(tok in text for tok in (".vsh", ".fsh", ".glsl", ".comp", ".vert", ".frag", ".spv", "shaders/")):
        return
    # Map line starts for byte->line lookup
    for m in _SHADER_REF_LIT_RE.finditer(text):
        lit = m.group(1)
        pos = m.start()
        line = text.count("\n", 0, pos) + 1
        enc = _find_enclosing_node(nodes, pos)
        raw_edges.append(RawEdge(
            src_node_idx=enc.temp_idx if enc else None,
            kind="SHADER_BINDS",
            raw_target=lit.replace("\\", "/"),
            receiver="",
            receiver_type_hint="",
            line=line,
            meta={"role": "ref"},
        ))


# -------------------- Language-Specific Tree-sitter Extractors --------------------
def _parse_java_annotations(src: bytes, mod_node: Any) -> list[tuple[str, str]]:
    """Return list of (anno_simple_name, full_anno_text) from a Java modifiers node."""
    if mod_node is None:
        return []
    annos: list[tuple[str, str]] = []
    for ch in mod_node.children:
        if ch.type in ("annotation", "marker_annotation"):
            txt = _node_text(src, ch)
            nm_node = ch.child_by_field_name("name")
            nm = _node_text(src, nm_node) if nm_node else txt.lstrip("@").split("(")[0].strip()
            if "." in nm:
                nm = nm.split(".")[-1]
            annos.append((nm, txt))
    return annos


_JAVA_MOD_KEYWORDS = frozenset({
    "public", "private", "protected", "static", "final", "volatile",
    "abstract", "synchronized", "transient", "native", "default",
    "strictfp", "sealed", "non-sealed",
})


def _parse_java_modifiers_str(src: bytes, mod_node: Any, anno_names: list[str]) -> str:
    """Return combined Java modifier string retaining keyword modifiers alongside @Annotations."""
    parts: list[str] = [f"@{a}" for a in anno_names]
    if mod_node is not None:
        for ch in mod_node.children:
            if ch.type in ("annotation", "marker_annotation"):
                continue
            tok = _node_text(src, ch).strip()
            if tok in _JAVA_MOD_KEYWORDS:
                parts.append(tok)
    return " ".join(parts)


def _extract_java(src: bytes, text: str, root: Any, matches: list[Any], nodes: list[RawNode], imports: list[RawImport], raw_edges: list[RawEdge]) -> str:
    pkg = ""
    local_types: dict[int, dict[str, str]] = {}  # enclosing_node_idx -> {var: Type}
    local_var_names: dict[int, set[str]] = collections.defaultdict(set)
    class_field_types: dict[int, dict[str, str]] = {}  # class_node_idx -> {field: Type}
    class_field_names: dict[int, set[str]] = collections.defaultdict(set)
    mixin_class_targets: dict[int, list[str]] = {}  # class_node_idx -> [target_simple_names]

    type_nodes_by_ts: dict[int, RawNode] = {}
    all_caps: dict[str, list[Any]] = collections.defaultdict(list)
    for _, cap_map in matches:
        for cname, nlist in cap_map.items():
            all_caps[cname].extend(nlist)

    for pn in all_caps["pkg"]:
        txt = _node_text(src, pn).strip()
        m = re.search(r"package\s+([A-Za-z0-9_.$]+)", txt)
        if m:
            pkg = m.group(1)

    for in_node in all_caps["imp"]:
        txt = _node_text(src, in_node).strip().rstrip(";").strip()
        line = in_node.start_point[0] + 1
        is_static = 1 if " static " in txt else 0
        raw_imp = re.sub(r"^import\s+(?:static\s+)?", "", txt).strip()
        is_wc = 1 if raw_imp.endswith(".*") else 0
        imp_name = raw_imp[:-2].split(".")[-1] if is_wc else raw_imp.split(".")[-1]
        imports.append(RawImport(raw_imp, imp_name, "", is_wc, is_static, line))

    # 1. Types (sort by start_byte so outer types precede nested types)
    type_ts = sorted(all_caps["type_def"], key=lambda n: n.start_byte)
    for tn in type_ts:
        nm_node = tn.child_by_field_name("name")
        if not nm_node:
            continue
        name = _node_text(src, nm_node)
        parent = _find_enclosing_node(nodes, tn.start_byte, container_only=True)
        qual = f"{parent.qualname}.{name}" if parent else (f"{pkg}.{name}" if pkg else name)
        mod_node = next((c for c in tn.children if c.type == "modifiers"), None)
        annos = _parse_java_annotations(src, mod_node)
        anno_names = [a[0] for a in annos]
        kind_map = {
            "class_declaration": "class",
            "interface_declaration": "interface",
            "enum_declaration": "enum",
            "record_declaration": "record",
            "annotation_type_declaration": "interface",
        }
        kind = kind_map.get(tn.type, "class")
        meta: dict[str, Any] = {}
        mixin_targets: list[str] = []
        for aname, atxt in annos:
            if aname == "Mixin":
                kind = "mixin"
                for cm in _MIXIN_CLASS_RE.finditer(atxt):
                    tgt = cm.group(1)
                    simple = tgt.split(".")[-1].split("$")[-1]
                    if simple not in mixin_targets:
                        mixin_targets.append(simple)
                for tm in _MIXIN_TARGETS_RE.finditer(atxt):
                    blob = tm.group(1) or f'"{tm.group(2)}"'
                    for qm in _QUOTED_STR_RE.finditer(blob):
                        fqn = qm.group(1).replace("/", ".")
                        simple = fqn.split(".")[-1].split("$")[-1]
                        if simple not in mixin_targets:
                            mixin_targets.append(simple)
        if mixin_targets:
            meta["mixin_targets"] = mixin_targets

        header_end = tn.start_byte
        body_node = tn.child_by_field_name("body")
        header_txt = _clean_ws(src[tn.start_byte:(body_node.start_byte if body_node else tn.end_byte)].decode("utf-8", errors="replace"))
        rn = RawNode(
            temp_idx=len(nodes),
            kind=kind,
            name=name,
            qualname=qual,
            parent_idx=parent.temp_idx if parent else None,
            signature=header_txt,
            return_type=name,
            modifiers=_parse_java_modifiers_str(src, mod_node, anno_names),
            start_line=tn.start_point[0] + 1,
            end_line=tn.end_point[0] + 1,
            start_byte=tn.start_byte,
            end_byte=tn.end_byte,
            body_sha1=_extract_body_sha1(src, tn.start_byte, tn.end_byte),
            meta=meta,
        )
        nodes.append(rn)
        type_nodes_by_ts[tn.start_byte] = rn
        if mixin_targets:
            mixin_class_targets[rn.temp_idx] = mixin_targets
            for mt in mixin_targets:
                raw_edges.append(RawEdge(
                    src_node_idx=rn.temp_idx,
                    kind="MIXIN_TARGETS",
                    raw_target=mt,
                    receiver="",
                    receiver_type_hint="",
                    line=rn.start_line,
                    meta={"hook": "Mixin", "target_class": mt},
                ))

        # Inheritance & Interfaces
        sup = tn.child_by_field_name("superclass")
        if sup:
            sup_txt = re.sub(r"^extends\s+", "", _node_text(src, sup).strip()).strip()
            sup_simple = _normalize_type_name(sup_txt)
            if sup_simple:
                raw_edges.append(RawEdge(rn.temp_idx, "INHERITS", sup_simple, "", "", sup.start_point[0] + 1))
        ifaces = tn.child_by_field_name("interfaces")
        if ifaces:
            iface_txt = re.sub(r"^(?:implements|extends)\s+", "", _node_text(src, ifaces).strip())
            for part in re.split(r",(?![^<>]*>)", iface_txt):
                inm = _normalize_type_name(part)
                if inm:
                    raw_edges.append(RawEdge(rn.temp_idx, "IMPLEMENTS", inm, "", "", ifaces.start_point[0] + 1))

    # 2. Fields (record type in return_type for 2-pass chained call propagation!)
    for fn in all_caps["field_def"]:
        parent = _find_enclosing_node(nodes, fn.start_byte, container_only=True)
        type_node = fn.child_by_field_name("type")
        ftype = _normalize_type_name(_node_text(src, type_node)) if type_node else ""
        mod_node = next((c for c in fn.children if c.type == "modifiers"), None)
        annos = _parse_java_annotations(src, mod_node)
        anno_names = [a[0] for a in annos]
        is_shadow = "Shadow" in anno_names
        for ch in fn.children:
            if ch.type == "variable_declarator":
                vnm = ch.child_by_field_name("name")
                if not vnm:
                    continue
                fname = _node_text(src, vnm)
                qual = f"{parent.qualname}.{fname}" if parent else fname
                meta_f: dict[str, Any] = {}
                if is_shadow:
                    meta_f["shadow"] = True
                rn = RawNode(
                    temp_idx=len(nodes),
                    kind="field",
                    name=fname,
                    qualname=qual,
                    parent_idx=parent.temp_idx if parent else None,
                    signature=_clean_ws(_node_text(src, fn)),
                    return_type=ftype,
                    modifiers=_parse_java_modifiers_str(src, mod_node, anno_names),
                    start_line=fn.start_point[0] + 1,
                    end_line=fn.end_point[0] + 1,
                    start_byte=fn.start_byte,
                    end_byte=fn.end_byte,
                    body_sha1=_extract_body_sha1(src, fn.start_byte, fn.end_byte),
                    meta=meta_f,
                )
                nodes.append(rn)
                if parent:
                    class_field_names[parent.temp_idx].add(fname)
                    if ftype:
                        class_field_types.setdefault(parent.temp_idx, {})[fname] = ftype

    # 3. Methods & Constructors
    for mn in sorted(all_caps["fn_def"] + all_caps["ctor_def"], key=lambda n: n.start_byte):
        nm_node = mn.child_by_field_name("name")
        if not nm_node:
            continue
        name = _node_text(src, nm_node)
        is_ctor = mn.type == "constructor_declaration"
        parent = _find_enclosing_node(nodes, mn.start_byte, container_only=True)
        qual = f"{parent.qualname}.{name}" if parent else name
        ret_node = mn.child_by_field_name("type")
        ret_type = name if is_ctor else (_normalize_type_name(_node_text(src, ret_node)) if ret_node else "")
        mod_node = next((c for c in mn.children if c.type == "modifiers"), None)
        annos = _parse_java_annotations(src, mod_node)
        anno_names = [a[0] for a in annos]
        body_node = mn.child_by_field_name("body")
        sig_end = body_node.start_byte if body_node else mn.end_byte
        sig = _clean_ws(src[mn.start_byte:sig_end].decode("utf-8", errors="replace"))
        meta_m: dict[str, Any] = {}
        if "Shadow" in anno_names:
            meta_m["shadow"] = True
        if "Override" in anno_names:
            meta_m["override"] = True
        rn = RawNode(
            temp_idx=len(nodes),
            kind="constructor" if is_ctor else "method",
            name=name,
            qualname=qual,
            parent_idx=parent.temp_idx if parent else None,
            signature=sig,
            return_type=ret_type,
            modifiers=_parse_java_modifiers_str(src, mod_node, anno_names),
            start_line=mn.start_point[0] + 1,
            end_line=mn.end_point[0] + 1,
            start_byte=mn.start_byte,
            end_byte=mn.end_byte,
            body_sha1=_extract_body_sha1(src, mn.start_byte, mn.end_byte),
            meta=meta_m,
        )
        nodes.append(rn)

        # Mixin method hooks (@Overwrite, @Inject, @Redirect, @Accessor, @Invoker, @Modify*, @At(target=...))
        parent_targets = mixin_class_targets.get(parent.temp_idx, []) if parent else []
        for aname, atxt in annos:
            if aname in _MIXIN_HOOK_ANNOS:
                meta_m["mixin_hook"] = aname
                hook_methods: list[str] = []
                if aname == "Overwrite":
                    hook_methods.append(name)
                else:
                    for mm in _MIXIN_METHOD_ATTR_RE.finditer(atxt):
                        blob = mm.group(1) or f'"{mm.group(2)}"'
                        for qm in _QUOTED_STR_RE.finditer(blob):
                            raw_m = qm.group(1)
                            # Strip JVM descriptor e.g. "render(Lcom/foo;)V" -> "render"
                            clean_m = raw_m.split("(")[0].split(";")[-1].strip()
                            if clean_m and clean_m not in hook_methods:
                                hook_methods.append(clean_m)
                    if not hook_methods and aname in ("Accessor", "Invoker"):
                        vm = _MIXIN_VALUE_ATTR_RE.search(atxt)
                        if vm:
                            hook_methods.append(vm.group(1))
                        else:
                            # Derive from method name e.g. invokeFoo / getFoo / setFoo
                            derived = re.sub(r"^(?:invoke|call|get|set|is)", "", name)
                            if derived:
                                hook_methods.append(derived[0].lower() + derived[1:])
                for tgt_cls in (parent_targets or [""]):
                    for hm in (hook_methods or [name]):
                        raw_edges.append(RawEdge(
                            src_node_idx=rn.temp_idx,
                            kind="MIXIN_TARGETS",
                            raw_target=hm,
                            receiver=tgt_cls,
                            receiver_type_hint=tgt_cls,
                            line=rn.start_line,
                            meta={"hook": aname, "target_class": tgt_cls, "target_method": hm, "require_zero": bool(re.search(r"\brequire\s*=\s*0\b", atxt))},
                        ))
                # Parse @At(target="Lpkg/Cls;mem(...)V")
                for atm in _AT_TARGET_RE.finditer(atxt):
                    t_str = atm.group(1)
                    jm = _JVM_DESC_RE.search(t_str)
                    if jm:
                        cls_simple = jm.group(1).split("/")[-1].split("$")[-1]
                        mem_name = jm.group(2)
                        raw_edges.append(RawEdge(
                            src_node_idx=rn.temp_idx,
                            kind="MIXIN_TARGETS",
                            raw_target=mem_name,
                            receiver=cls_simple,
                            receiver_type_hint=cls_simple,
                            line=rn.start_line,
                            meta={"hook": f"{aname}@At", "target_class": cls_simple, "target_method": mem_name},
                        ))

    # 4. Local variables & parameters -> receiver type hints
    for pn in all_caps["param_var"]:
        enc = _find_enclosing_node(nodes, pn.start_byte)
        if not enc:
            continue
        tn = pn.child_by_field_name("type")
        vn = pn.child_by_field_name("name")
        if vn:
            vnm = _node_text(src, vn)
            local_var_names[enc.temp_idx].add(vnm)
            if tn:
                tname = _normalize_type_name(_node_text(src, tn))
                if tname:
                    local_types.setdefault(enc.temp_idx, {})[vnm] = tname

    for lv in all_caps["local_var"]:
        enc = _find_enclosing_node(nodes, lv.start_byte)
        if not enc:
            continue
        tn = lv.child_by_field_name("type")
        tname = _normalize_type_name(_node_text(src, tn)) if tn else ""
        if tname == "var":
            tname = ""
        for ch in lv.children:
            if ch.type == "variable_declarator":
                vn = ch.child_by_field_name("name")
                if not vn:
                    continue
                vname = _node_text(src, vn)
                local_var_names[enc.temp_idx].add(vname)
                inferred = tname
                if not inferred:
                    val = ch.child_by_field_name("value")
                    if val and val.type == "object_creation_expression":
                        ct = val.child_by_field_name("type")
                        if ct:
                            inferred = _normalize_type_name(_node_text(src, ct))
                if inferred:
                    local_types.setdefault(enc.temp_idx, {})[vname] = inferred

    for fv in all_caps["for_var"]:
        enc = _find_enclosing_node(nodes, fv.start_byte)
        if not enc:
            continue
        tn = fv.child_by_field_name("type")
        vn = fv.child_by_field_name("name")
        if vn:
            vnm = _node_text(src, vn)
            local_var_names[enc.temp_idx].add(vnm)
            if tn:
                tname = _normalize_type_name(_node_text(src, tn))
                if tname and tname != "var":
                    local_types.setdefault(enc.temp_idx, {})[vnm] = tname

    # 4b. Field Writes, Updates & Resets (WRITES_FIELD / RESETS_FIELD) + span tracking for selective READS_FIELD
    written_spans: set[tuple[int, int]] = set()
    for an in all_caps["assign"]:
        left = an.child_by_field_name("left")
        right = an.child_by_field_name("right")
        op_n = an.child_by_field_name("operator")
        if not left:
            continue
        written_spans.add((left.start_byte, left.end_byte))
        enc = _find_enclosing_node(nodes, an.start_byte)
        if enc is None:
            continue
        enc_idx = enc.temp_idx
        cls_idx = enc.parent_idx if enc.kind in ("method", "constructor") else (enc_idx if enc.kind in ("class", "mixin", "enum", "record") else None)
        op_txt = _node_text(src, op_n).strip() if op_n else "="
        lhs_txt = _clean_ws(_node_text(src, left), 120)
        rhs_txt = _clean_ws(_node_text(src, right), 120) if right else ""
        fname = ""
        recv = ""
        hint = ""
        if left.type == "field_access":
            obj_n = left.child_by_field_name("object")
            fld_n = left.child_by_field_name("field")
            if obj_n and fld_n:
                recv = _clean_ws(_node_text(src, obj_n), 100)
                fname = _node_text(src, fld_n).strip()
                base = recv.split(".")[0].strip()
                if base == "this" and "." in recv and cls_idx is not None:
                    hint = class_field_types.get(cls_idx, {}).get(recv.split(".", 1)[1].split(".")[0], "")
                elif base not in ("this", "super") and "(" not in recv and "." not in recv:
                    hint = local_types.get(enc_idx, {}).get(base, "")
                    if not hint and cls_idx is not None:
                        hint = class_field_types.get(cls_idx, {}).get(base, "")
        elif left.type == "identifier":
            cand = _node_text(src, left).strip()
            if cls_idx is not None and cand in class_field_names.get(cls_idx, set()) and cand not in local_var_names.get(enc_idx, set()):
                fname = cand
                recv = "this"
        if fname:
            ekind = "RESETS_FIELD" if _is_reset_rhs(rhs_txt, op_txt) else "WRITES_FIELD"
            raw_edges.append(RawEdge(
                src_node_idx=enc_idx,
                kind=ekind,
                raw_target=fname,
                receiver=recv,
                receiver_type_hint=hint,
                line=an.start_point[0] + 1,
                meta={"rhs_preview": rhs_txt, "lhs": lhs_txt},
            ))

    # 4c. Unary ++ / -- field updates (WRITES_FIELD)
    for un in all_caps["upd"]:
        u_txt = _clean_ws(_node_text(src, un), 120)
        op_s = "++" if "++" in u_txt else ("--" if "--" in u_txt else "")
        if not op_s:
            continue
        tgt_n = next((c for c in un.children if c.is_named), None)
        if tgt_n is None:
            continue
        written_spans.add((tgt_n.start_byte, tgt_n.end_byte))
        enc = _find_enclosing_node(nodes, un.start_byte)
        if enc is None:
            continue
        enc_idx = enc.temp_idx
        cls_idx = enc.parent_idx if enc.kind in ("method", "constructor") else (enc_idx if enc.kind in ("class", "mixin", "enum", "record") else None)
        fname = ""
        recv = ""
        hint = ""
        if tgt_n.type == "field_access":
            obj_n = tgt_n.child_by_field_name("object")
            fld_n = tgt_n.child_by_field_name("field")
            if obj_n and fld_n:
                recv = _clean_ws(_node_text(src, obj_n), 100)
                fname = _node_text(src, fld_n).strip()
                base = recv.split(".")[0].strip()
                if base == "this" and "." in recv and cls_idx is not None:
                    hint = class_field_types.get(cls_idx, {}).get(recv.split(".", 1)[1].split(".")[0], "")
                elif base not in ("this", "super") and "(" not in recv and "." not in recv:
                    hint = local_types.get(enc_idx, {}).get(base, "") or (class_field_types.get(cls_idx, {}).get(base, "") if cls_idx is not None else "")
        elif tgt_n.type == "identifier":
            cand = _node_text(src, tgt_n).strip()
            if cls_idx is not None and cand in class_field_names.get(cls_idx, set()) and cand not in local_var_names.get(enc_idx, set()):
                fname = cand
                recv = "this"
        if fname:
            raw_edges.append(RawEdge(
                src_node_idx=enc_idx,
                kind="WRITES_FIELD",
                raw_target=fname,
                receiver=recv,
                receiver_type_hint=hint,
                line=un.start_point[0] + 1,
                meta={"rhs_preview": op_s, "lhs": _clean_ws(_node_text(src, tgt_n), 120)},
            ))

    # 5. Calls, constructors & method references
    for cn in all_caps["call"]:
        nm = cn.child_by_field_name("name")
        if not nm:
            continue
        callee = _node_text(src, nm)
        obj = cn.child_by_field_name("object")
        recv = _clean_ws(_node_text(src, obj), 120) if obj else ""
        enc = _find_enclosing_node(nodes, cn.start_byte)
        enc_idx = enc.temp_idx if enc else None
        cls_idx = enc.parent_idx if (enc and enc.kind in ("method", "constructor")) else enc_idx
        if recv and (callee in _COLLECTION_RESET_METHODS or callee in _COLLECTION_MUTATE_METHODS):
            if obj is not None:
                written_spans.add((obj.start_byte, obj.end_byte))
            _extract_collection_field_mutation(
                callee, recv, enc_idx, cls_idx,
                class_field_names.get(cls_idx, set()) if cls_idx is not None else set(),
                local_var_names.get(enc_idx, set()) if enc_idx is not None else set(),
                local_types.get(enc_idx, {}) if enc_idx is not None else {},
                class_field_types.get(cls_idx, {}) if cls_idx is not None else {},
                cn.start_point[0] + 1, raw_edges,
            )
        hint = ""
        if recv:
            base = recv.split(".")[0].strip()
            if base == "this" and "." in recv:
                fld = recv.split(".", 1)[1].split(".")[0]
                if cls_idx is not None:
                    hint = class_field_types.get(cls_idx, {}).get(fld, "")
            elif base not in ("this", "super") and "(" not in recv and "." not in recv:
                if enc_idx is not None:
                    hint = local_types.get(enc_idx, {}).get(base, "")
                if not hint and cls_idx is not None:
                    hint = class_field_types.get(cls_idx, {}).get(base, "")
        raw_edges.append(RawEdge(
            src_node_idx=enc_idx,
            kind="CALLS",
            raw_target=callee,
            receiver=recv,
            receiver_type_hint=hint,
            line=cn.start_point[0] + 1,
        ))

    for nc in all_caps["new_call"]:
        tn = nc.child_by_field_name("type")
        if not tn:
            continue
        tname = _normalize_type_name(_node_text(src, tn))
        if not tname:
            continue
        enc = _find_enclosing_node(nodes, nc.start_byte)
        raw_edges.append(RawEdge(
            src_node_idx=enc.temp_idx if enc else None,
            kind="CALLS",
            raw_target=tname,
            receiver="",
            receiver_type_hint="",
            line=nc.start_point[0] + 1,
            meta={"is_new": True},
        ))

    for mr in all_caps["mref"]:
        txt = _clean_ws(_node_text(src, mr), 160)
        if "::" in txt:
            left, right = txt.split("::", 1)
            left = left.strip()
            right = re.sub(r"^<[^>]*>\s*", "", right.strip()).strip()
            if not right:
                continue
            enc = _find_enclosing_node(nodes, mr.start_byte)
            enc_idx = enc.temp_idx if enc else None
            cls_idx = enc.parent_idx if (enc and enc.kind in ("method", "constructor")) else enc_idx
            if right == "new":
                tname = _normalize_type_name(left)
                if tname:
                    raw_edges.append(RawEdge(
                        src_node_idx=enc_idx,
                        kind="CALLS",
                        raw_target=tname,
                        receiver="",
                        receiver_type_hint="",
                        line=mr.start_point[0] + 1,
                        meta={"ref_kind": "method_ref", "is_new": True},
                    ))
                continue
            m_hint = ""
            if left:
                base = left.split(".")[0].strip()
                if base == "this" and "." in left and cls_idx is not None:
                    fld = left.split(".", 1)[1].split(".")[0]
                    m_hint = class_field_types.get(cls_idx, {}).get(fld, "")
                elif base not in ("this", "super") and "(" not in left and "." not in left:
                    if enc_idx is not None:
                        m_hint = local_types.get(enc_idx, {}).get(base, "")
                    if not m_hint and cls_idx is not None:
                        m_hint = class_field_types.get(cls_idx, {}).get(base, "")
            raw_edges.append(RawEdge(
                src_node_idx=enc_idx,
                kind="CALLS",
                raw_target=right,
                receiver=left,
                receiver_type_hint=m_hint,
                line=mr.start_point[0] + 1,
                meta={"ref_kind": "method_ref"},
            ))

    # 5b. Selective AST READS_FIELD (explicit member accesses excluding LHS writes/updates/collection-mutates)
    seen_reads: set[tuple[Optional[int], str, str, int]] = set()
    for fa in all_caps["fld_acc"]:
        if len(seen_reads) >= MAX_READS_FIELD_PER_FILE * 2:
            break
        if (fa.start_byte, fa.end_byte) in written_spans:
            continue
        obj_n = fa.child_by_field_name("object")
        fld_n = fa.child_by_field_name("field")
        if not obj_n or not fld_n:
            continue
        fname = _node_text(src, fld_n).strip()
        recv = _clean_ws(_node_text(src, obj_n), 100)
        if not fname or not recv or fname in ("length", "class") or recv in EXTERNAL_COMMON_RECEIVERS:
            continue
        enc = _find_enclosing_node(nodes, fa.start_byte)
        if enc is None:
            continue
        enc_idx = enc.temp_idx
        cls_idx = enc.parent_idx if enc.kind in ("method", "constructor") else (enc_idx if enc.kind in ("class", "mixin", "enum", "record") else None)
        ln = fa.start_point[0] + 1
        rk = (enc_idx, fname, recv, ln)
        if rk in seen_reads:
            continue
        seen_reads.add(rk)
        hint = ""
        base = recv.split(".")[0].strip()
        if base == "this" and "." in recv and cls_idx is not None:
            hint = class_field_types.get(cls_idx, {}).get(recv.split(".", 1)[1].split(".")[0], "")
        elif base not in ("this", "super") and "(" not in recv and "." not in recv:
            hint = local_types.get(enc_idx, {}).get(base, "") or (class_field_types.get(cls_idx, {}).get(base, "") if cls_idx is not None else "")
        raw_edges.append(RawEdge(
            src_node_idx=enc_idx,
            kind="READS_FIELD",
            raw_target=fname,
            receiver=recv,
            receiver_type_hint=hint,
            line=ln,
            meta={"expr": f"{recv}.{fname}"[:120]},
        ))

    _extract_shader_lit_refs(text, nodes, raw_edges)
    return pkg


def _extract_python(src: bytes, text: str, root: Any, matches: list[Any], nodes: list[RawNode], imports: list[RawImport], raw_edges: list[RawEdge]) -> str:
    all_caps: dict[str, list[Any]] = collections.defaultdict(list)
    for _, cap_map in matches:
        for cname, nlist in cap_map.items():
            all_caps[cname].extend(nlist)

    # Decorated definition start-line map (include decorators in span!)
    dec_span_by_inner: dict[int, tuple[int, int]] = {}
    for dn in all_caps["dec_def"]:
        inner = dn.child_by_field_name("definition")
        if inner:
            dec_span_by_inner[inner.start_byte] = (dn.start_point[0] + 1, dn.start_byte)

    # 1. Imports
    for in_node in all_caps["imp"]:
        line = in_node.start_point[0] + 1
        if in_node.type == "import_statement":
            for ch in in_node.children:
                if ch.type == "dotted_name":
                    nm = _node_text(src, ch)
                    imports.append(RawImport(nm, nm.split(".")[-1], nm.split(".")[0], 0, 0, line))
                elif ch.type == "aliased_import":
                    nm_n = ch.child_by_field_name("name")
                    al_n = ch.child_by_field_name("alias")
                    nm = _node_text(src, nm_n) if nm_n else ""
                    al = _node_text(src, al_n) if al_n else ""
                    if nm:
                        imports.append(RawImport(nm, nm.split(".")[-1], al, 0, 0, line))
        else:
            mod_n = in_node.child_by_field_name("module_name")
            mod_txt = _node_text(src, mod_n) if mod_n else ""
            saw_wc = any(c.type == "wildcard_import" for c in in_node.children)
            if saw_wc:
                imports.append(RawImport(mod_txt, "*", "", 1, 0, line))
            else:
                for ch in in_node.children:
                    if ch == mod_n:
                        continue
                    if ch.type == "dotted_name":
                        nm = _node_text(src, ch)
                        imports.append(RawImport(f"{mod_txt}.{nm}" if mod_txt else nm, nm, "", 0, 0, line))
                    elif ch.type == "aliased_import":
                        nm_n = ch.child_by_field_name("name")
                        al_n = ch.child_by_field_name("alias")
                        nm = _node_text(src, nm_n) if nm_n else ""
                        al = _node_text(src, al_n) if al_n else ""
                        if nm:
                            imports.append(RawImport(f"{mod_txt}.{nm}" if mod_txt else nm, nm, al, 0, 0, line))

    # 2. Classes
    for cn in sorted(all_caps["type_def"], key=lambda n: n.start_byte):
        nm_n = cn.child_by_field_name("name")
        if not nm_n:
            continue
        name = _node_text(src, nm_n)
        parent = _find_enclosing_node(nodes, cn.start_byte, container_only=True)
        qual = f"{parent.qualname}.{name}" if parent else name
        st_line, st_byte = dec_span_by_inner.get(cn.start_byte, (cn.start_point[0] + 1, cn.start_byte))
        body_n = cn.child_by_field_name("body")
        sig = _clean_ws(src[cn.start_byte:(body_n.start_byte if body_n else cn.end_byte)].decode("utf-8", errors="replace")).rstrip(":")
        rn = RawNode(
            temp_idx=len(nodes),
            kind="class",
            name=name,
            qualname=qual,
            parent_idx=parent.temp_idx if parent else None,
            signature=sig,
            return_type=name,
            modifiers="",
            start_line=st_line,
            end_line=cn.end_point[0] + 1,
            start_byte=st_byte,
            end_byte=cn.end_byte,
            body_sha1=_extract_body_sha1(src, st_byte, cn.end_byte),
        )
        nodes.append(rn)
        sup_n = cn.child_by_field_name("superclasses")
        if sup_n:
            for ch in sup_n.children:
                if ch.type in ("identifier", "attribute"):
                    base = _normalize_type_name(_node_text(src, ch))
                    if base and base not in ("object", "ABC", "Enum", "IntEnum", "Protocol"):
                        raw_edges.append(RawEdge(rn.temp_idx, "INHERITS", base, "", "", ch.start_point[0] + 1))

    # 3. Functions & Methods
    for fn in sorted(all_caps["fn_def"], key=lambda n: n.start_byte):
        nm_n = fn.child_by_field_name("name")
        if not nm_n:
            continue
        name = _node_text(src, nm_n)
        parent = _find_enclosing_node(nodes, fn.start_byte)
        is_method = parent is not None and parent.kind == "class"
        qual = f"{parent.qualname}.{name}" if parent else name
        st_line, st_byte = dec_span_by_inner.get(fn.start_byte, (fn.start_point[0] + 1, fn.start_byte))
        ret_n = fn.child_by_field_name("return_type")
        ret_type = _normalize_type_name(_node_text(src, ret_n)) if ret_n else ""
        body_n = fn.child_by_field_name("body")
        sig = _clean_ws(src[fn.start_byte:(body_n.start_byte if body_n else fn.end_byte)].decode("utf-8", errors="replace")).rstrip(":")
        rn = RawNode(
            temp_idx=len(nodes),
            kind="method" if is_method else "function",
            name=name,
            qualname=qual,
            parent_idx=parent.temp_idx if parent else None,
            signature=sig,
            return_type=ret_type,
            modifiers="",
            start_line=st_line,
            end_line=fn.end_point[0] + 1,
            start_byte=st_byte,
            end_byte=fn.end_byte,
            body_sha1=_extract_body_sha1(src, st_byte, fn.end_byte),
        )
        nodes.append(rn)

    # 4. Assignments: Top-level UPPER_CASE constants + self.<attr> fields + WRITES_FIELD / RESETS_FIELD + local type inference
    local_types: dict[int, dict[str, str]] = {}
    class_field_types: dict[int, dict[str, str]] = {}
    class_field_nodes: dict[int, set[str]] = collections.defaultdict(set)
    local_var_names: dict[int, set[str]] = collections.defaultdict(set)

    for pn in all_caps["param_var"]:
        enc = _find_enclosing_node(nodes, pn.start_byte)
        if not enc:
            continue
        txt = _node_text(src, pn)
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^=]+)", txt)
        if m:
            vnm = m.group(1)
            tnm = _normalize_type_name(m.group(2))
            local_var_names[enc.temp_idx].add(vnm)
            if tnm:
                local_types.setdefault(enc.temp_idx, {})[vnm] = tnm

    for an in all_caps["assign"]:
        left = an.child_by_field_name("left")
        right = an.child_by_field_name("right")
        typ = an.child_by_field_name("type")
        if not left:
            continue
        ltxt = _node_text(src, left).strip()
        rhs_txt = _clean_ws(_node_text(src, right), 120) if right else ""
        is_aug = an.type == "augmented_assignment"
        op_txt = "+=" if is_aug else "="
        enc = _find_enclosing_node(nodes, an.start_byte)

        # Infer RHS type from annotation or ClassName(...) constructor call
        inferred = _normalize_type_name(_node_text(src, typ)) if typ else ""
        if not inferred and right and right.type == "call":
            rfn = right.child_by_field_name("function")
            if rfn:
                rftxt = _node_text(src, rfn).strip()
                last_seg = rftxt.split(".")[-1]
                if last_seg and last_seg[0].isupper() and last_seg not in EXTERNAL_COMMON_TYPES:
                    inferred = last_seg

        # Top-level UPPER_CASE constant
        if enc is None and not is_aug and left.type == "identifier" and _PY_UPPER_CONST_RE.match(ltxt):
            nodes.append(RawNode(
                temp_idx=len(nodes),
                kind="constant",
                name=ltxt,
                qualname=ltxt,
                parent_idx=None,
                signature=_clean_ws(_node_text(src, an), 120),
                return_type=inferred,
                modifiers="",
                start_line=an.start_point[0] + 1,
                end_line=an.end_point[0] + 1,
                start_byte=an.start_byte,
                end_byte=an.end_byte,
                body_sha1=_extract_body_sha1(src, an.start_byte, an.end_byte),
            ))
        elif enc is not None:
            if enc.kind == "class" and not is_aug and left.type == "identifier":
                # Class-body attribute declaration
                if ltxt not in class_field_nodes[enc.temp_idx]:
                    class_field_nodes[enc.temp_idx].add(ltxt)
                    if inferred:
                        class_field_types.setdefault(enc.temp_idx, {})[ltxt] = inferred
                    nodes.append(RawNode(
                        temp_idx=len(nodes),
                        kind="field",
                        name=ltxt,
                        qualname=f"{enc.qualname}.{ltxt}",
                        parent_idx=enc.temp_idx,
                        signature=_clean_ws(_node_text(src, an), 120),
                        return_type=inferred,
                        modifiers="",
                        start_line=an.start_point[0] + 1,
                        end_line=an.end_point[0] + 1,
                        start_byte=an.start_byte,
                        end_byte=an.end_byte,
                        body_sha1=_extract_body_sha1(src, an.start_byte, an.end_byte),
                    ))
            elif (ltxt.startswith("self.") or ltxt.startswith("cls.")) and ltxt.count(".") == 1:
                recv_kw, attr = ltxt.split(".", 1)
                cls_node = nodes[enc.parent_idx] if (enc.parent_idx is not None and nodes[enc.parent_idx].kind == "class") else None
                if cls_node:
                    if inferred and attr not in class_field_types.get(cls_node.temp_idx, {}):
                        class_field_types.setdefault(cls_node.temp_idx, {})[attr] = inferred
                    if attr not in class_field_nodes[cls_node.temp_idx]:
                        class_field_nodes[cls_node.temp_idx].add(attr)
                        nodes.append(RawNode(
                            temp_idx=len(nodes),
                            kind="field",
                            name=attr,
                            qualname=f"{cls_node.qualname}.{attr}",
                            parent_idx=cls_node.temp_idx,
                            signature=_clean_ws(_node_text(src, an), 120),
                            return_type=inferred,
                            modifiers="",
                            start_line=an.start_point[0] + 1,
                            end_line=an.end_point[0] + 1,
                            start_byte=an.start_byte,
                            end_byte=an.end_byte,
                            body_sha1=_extract_body_sha1(src, an.start_byte, an.end_byte),
                        ))
                if right is not None:
                    ekind = "RESETS_FIELD" if _is_reset_rhs(rhs_txt, op_txt) else "WRITES_FIELD"
                    raw_edges.append(RawEdge(
                        src_node_idx=enc.temp_idx,
                        kind=ekind,
                        raw_target=attr,
                        receiver=recv_kw,
                        receiver_type_hint="",
                        line=an.start_point[0] + 1,
                        meta={"rhs_preview": rhs_txt, "lhs": ltxt},
                    ))
            elif left.type == "attribute" and right is not None:
                obj_n = left.child_by_field_name("object")
                attr_n = left.child_by_field_name("attribute")
                if obj_n and attr_n:
                    r_txt = _clean_ws(_node_text(src, obj_n), 80)
                    a_txt = _node_text(src, attr_n).strip()
                    if r_txt and a_txt and "." not in r_txt and "(" not in r_txt and r_txt not in EXTERNAL_COMMON_RECEIVERS:
                        hint = local_types.get(enc.temp_idx, {}).get(r_txt, "")
                        ekind = "RESETS_FIELD" if _is_reset_rhs(rhs_txt, op_txt) else "WRITES_FIELD"
                        raw_edges.append(RawEdge(
                            src_node_idx=enc.temp_idx,
                            kind=ekind,
                            raw_target=a_txt,
                            receiver=r_txt,
                            receiver_type_hint=hint,
                            line=an.start_point[0] + 1,
                            meta={"rhs_preview": rhs_txt, "lhs": ltxt},
                        ))
            elif left.type == "identifier" and not is_aug:
                local_var_names[enc.temp_idx].add(ltxt)
                if inferred:
                    local_types.setdefault(enc.temp_idx, {})[ltxt] = inferred

    # 5. Calls + Callback argument references
    for cn in all_caps["call"]:
        fn_n = cn.child_by_field_name("function")
        if not fn_n:
            continue
        enc = _find_enclosing_node(nodes, cn.start_byte)
        enc_idx = enc.temp_idx if enc else None
        cls_idx = enc.parent_idx if (enc and enc.kind == "method") else None
        ftxt = _clean_ws(_node_text(src, fn_n), 140)
        if fn_n.type == "attribute":
            attr_n = fn_n.child_by_field_name("attribute")
            obj_n = fn_n.child_by_field_name("object")
            callee = _node_text(src, attr_n) if attr_n else ftxt.split(".")[-1]
            recv = _clean_ws(_node_text(src, obj_n), 120) if obj_n else ""
        elif fn_n.type == "identifier":
            callee = ftxt
            recv = ""
        else:
            continue
        if recv and (callee in _COLLECTION_RESET_METHODS or callee in _COLLECTION_MUTATE_METHODS):
            _extract_collection_field_mutation(
                callee, recv, enc_idx, cls_idx,
                class_field_nodes.get(cls_idx, set()) if cls_idx is not None else set(),
                local_var_names.get(enc_idx, set()) if enc_idx is not None else set(),
                local_types.get(enc_idx, {}) if enc_idx is not None else {},
                class_field_types.get(cls_idx, {}) if cls_idx is not None else {},
                cn.start_point[0] + 1, raw_edges,
            )
        hint = ""
        if recv:
            if recv.startswith("self.") and recv.count(".") == 1 and cls_idx is not None:
                fld = recv.split(".", 1)[1]
                hint = class_field_types.get(cls_idx, {}).get(fld, "")
            elif "." not in recv and "(" not in recv and recv not in ("self", "cls", "super"):
                if enc_idx is not None:
                    hint = local_types.get(enc_idx, {}).get(recv, "")
        raw_edges.append(RawEdge(
            src_node_idx=enc_idx,
            kind="CALLS",
            raw_target=callee,
            receiver=recv,
            receiver_type_hint=hint,
            line=cn.start_point[0] + 1,
        ))

        # Callback arguments (e.g., executor.submit(worker_fn), register(self.handler))
        args_n = cn.child_by_field_name("arguments")
        if args_n:
            lvars = local_var_names.get(enc_idx, set()) if enc_idx is not None else set()
            for arg in args_n.children:
                cand_val = arg.child_by_field_name("value") if arg.type == "keyword_argument" else arg
                if not cand_val:
                    continue
                if cand_val.type == "identifier":
                    anm = _node_text(src, cand_val)
                    if len(anm) >= 3 and anm not in lvars and anm not in EXTERNAL_BUILTIN_FUNCS and anm not in EXTERNAL_COMMON_RECEIVERS and anm not in ("self", "cls", "True", "False", "None"):
                        raw_edges.append(RawEdge(
                            src_node_idx=enc_idx,
                            kind="CALLS",
                            raw_target=anm,
                            receiver="",
                            receiver_type_hint="",
                            line=cand_val.start_point[0] + 1,
                            meta={"ref_kind": "callback_ref"},
                        ))
                elif cand_val.type == "attribute":
                    an = cand_val.child_by_field_name("attribute")
                    on = cand_val.child_by_field_name("object")
                    if an and on:
                        a_recv = _clean_ws(_node_text(src, on), 80)
                        a_name = _node_text(src, an).strip()
                        if a_name and len(a_name) >= 3 and a_name not in EXTERNAL_BUILTIN_FUNCS:
                            a_hint = ""
                            if a_recv.startswith("self.") and a_recv.count(".") == 1 and cls_idx is not None:
                                a_hint = class_field_types.get(cls_idx, {}).get(a_recv.split(".", 1)[1], "")
                            elif "." not in a_recv and "(" not in a_recv and a_recv not in ("self", "cls", "super") and enc_idx is not None:
                                a_hint = local_types.get(enc_idx, {}).get(a_recv, "")
                            raw_edges.append(RawEdge(
                                src_node_idx=enc_idx,
                                kind="CALLS",
                                raw_target=a_name,
                                receiver=a_recv,
                                receiver_type_hint=a_hint,
                                line=cand_val.start_point[0] + 1,
                                meta={"ref_kind": "callback_ref"},
                            ))

    # 6. Dispatch-table dict values (e.g. HANDLERS = {"k": fn, "k2": self.method})
    for dn in all_caps["dict_lit"]:
        enc = _find_enclosing_node(nodes, dn.start_byte)
        enc_idx = enc.temp_idx if enc else None
        lvars = local_var_names.get(enc_idx, set()) if enc_idx is not None else set()
        for ch in dn.children:
            if ch.type == "pair":
                val = ch.child_by_field_name("value")
                if not val:
                    continue
                if val.type == "identifier":
                    vnm = _node_text(src, val)
                    if len(vnm) >= 3 and vnm not in lvars and vnm not in EXTERNAL_BUILTIN_FUNCS and vnm not in EXTERNAL_COMMON_RECEIVERS and vnm not in ("True", "False", "None", "self", "cls"):
                        raw_edges.append(RawEdge(
                            src_node_idx=enc_idx,
                            kind="CALLS",
                            raw_target=vnm,
                            receiver="",
                            receiver_type_hint="",
                            line=val.start_point[0] + 1,
                            meta={"ref_kind": "dispatch"},
                        ))
                elif val.type == "attribute":
                    an = val.child_by_field_name("attribute")
                    on = val.child_by_field_name("object")
                    if an and on:
                        raw_edges.append(RawEdge(
                            src_node_idx=enc_idx,
                            kind="CALLS",
                            raw_target=_node_text(src, an),
                            receiver=_clean_ws(_node_text(src, on), 80),
                            receiver_type_hint="",
                            line=val.start_point[0] + 1,
                            meta={"ref_kind": "dispatch"},
                        ))

    # 7. Selective AST READS_FIELD (explicit member accesses excluding LHS writes, call targets, and collection mutates)
    py_skip_spans: set[tuple[int, int]] = set()
    for an in all_caps["assign"]:
        l_n = an.child_by_field_name("left")
        if l_n is not None:
            py_skip_spans.add((l_n.start_byte, l_n.end_byte))
    for cn in all_caps["call"]:
        fn_n = cn.child_by_field_name("function")
        if fn_n is not None:
            py_skip_spans.add((fn_n.start_byte, fn_n.end_byte))
            if fn_n.type == "attribute":
                at_n = fn_n.child_by_field_name("attribute")
                ob_n = fn_n.child_by_field_name("object")
                if at_n and ob_n and _node_text(src, at_n) in (_COLLECTION_RESET_METHODS | _COLLECTION_MUTATE_METHODS):
                    py_skip_spans.add((ob_n.start_byte, ob_n.end_byte))
    seen_py_reads: set[tuple[Optional[int], str, str, int]] = set()
    for fa in all_caps["fld_acc"]:
        if len(seen_py_reads) >= MAX_READS_FIELD_PER_FILE * 2:
            break
        if (fa.start_byte, fa.end_byte) in py_skip_spans:
            continue
        p_t = fa.parent.type if fa.parent is not None else ""
        if p_t in ("decorator", "type", "import_from_statement", "dotted_name"):
            continue
        obj_n = fa.child_by_field_name("object")
        attr_n = fa.child_by_field_name("attribute")
        if not obj_n or not attr_n:
            continue
        recv = _clean_ws(_node_text(src, obj_n), 100)
        fname = _node_text(src, attr_n).strip()
        if not fname or not recv or fname.startswith("__") or recv in EXTERNAL_COMMON_RECEIVERS or "(" in recv:
            continue
        enc = _find_enclosing_node(nodes, fa.start_byte)
        if enc is None:
            continue
        enc_idx = enc.temp_idx
        cls_idx = enc.parent_idx if enc.kind == "method" else (enc_idx if enc.kind == "class" else None)
        ln = fa.start_point[0] + 1
        rk = (enc_idx, fname, recv, ln)
        if rk in seen_py_reads:
            continue
        seen_py_reads.add(rk)
        hint = ""
        if recv.startswith("self.") and recv.count(".") == 1 and cls_idx is not None:
            hint = class_field_types.get(cls_idx, {}).get(recv.split(".", 1)[1], "")
        elif "." not in recv and recv not in ("self", "cls", "super"):
            hint = local_types.get(enc_idx, {}).get(recv, "")
        raw_edges.append(RawEdge(
            src_node_idx=enc_idx,
            kind="READS_FIELD",
            raw_target=fname,
            receiver=recv,
            receiver_type_hint=hint,
            line=ln,
            meta={"expr": f"{recv}.{fname}"[:120]},
        ))

    _extract_shader_lit_refs(text, nodes, raw_edges)
    return ""


def _cpp_extract_func_name(src: bytes, decl_node: Any) -> tuple[str, str]:
    """Return (simple_name, full_qualname) from a C/C++ declarator tree."""
    cur = decl_node
    for _ in range(12):
        if cur is None:
            return "", ""
        if cur.type in ("identifier", "field_identifier", "destructor_name", "operator_name"):
            nm = _node_text(src, cur).strip()
            return nm, nm
        if cur.type == "qualified_identifier":
            full = _clean_ws(_node_text(src, cur), 140)
            simple = full.split("::")[-1].strip()
            return simple, full
        nxt = cur.child_by_field_name("declarator")
        if nxt is not None:
            cur = nxt
            continue
        # Handle template_function / reference_declarator / pointer_declarator
        found = None
        for ch in cur.children:
            if ch.type in ("function_declarator", "pointer_declarator", "reference_declarator", "qualified_identifier", "identifier", "field_identifier", "destructor_name", "operator_name"):
                found = ch
                break
        if found is None:
            return "", ""
        cur = found
    return "", ""


def _has_func_declarator(node: Any) -> bool:
    stack = [node]
    steps = 0
    while stack and steps < 25:
        cur = stack.pop()
        steps += 1
        if cur.type == "function_declarator":
            return True
        for ch in cur.children:
            if ch.type in ("function_declarator", "pointer_declarator", "reference_declarator", "init_declarator", "attributed_declarator"):
                stack.append(ch)
    return False


def _extract_c_cpp(src: bytes, text: str, lang: str, root: Any, matches: list[Any], nodes: list[RawNode], imports: list[RawImport], raw_edges: list[RawEdge]) -> str:
    all_caps: dict[str, list[Any]] = collections.defaultdict(list)
    for _, cap_map in matches:
        for cname, nlist in cap_map.items():
            all_caps[cname].extend(nlist)

    local_types: dict[int, dict[str, str]] = {}
    local_var_names: dict[int, set[str]] = collections.defaultdict(set)
    class_field_types: dict[int, dict[str, str]] = {}
    class_field_names: dict[int, set[str]] = collections.defaultdict(set)
    class_field_names_by_cls: dict[str, set[str]] = collections.defaultdict(set)

    # 1. #include
    for inc in all_caps["imp"]:
        pn = inc.child_by_field_name("path")
        if pn:
            raw_p = _node_text(src, pn).strip().strip('"<>')
            if raw_p:
                imports.append(RawImport(raw_p, os.path.basename(raw_p), "", 0, 0, inc.start_point[0] + 1))

    # 2. Function-like #define macros
    for md in all_caps["macro_def"]:
        nm_n = md.child_by_field_name("name")
        if not nm_n:
            continue
        nm = _node_text(src, nm_n)
        nodes.append(RawNode(
            temp_idx=len(nodes),
            kind="macro",
            name=nm,
            qualname=nm,
            parent_idx=None,
            signature=_clean_ws(_node_text(src, md), 140),
            return_type="",
            modifiers="#define",
            start_line=md.start_point[0] + 1,
            end_line=md.end_point[0] + 1,
            start_byte=md.start_byte,
            end_byte=md.end_byte,
            body_sha1=_extract_body_sha1(src, md.start_byte, md.end_byte),
        ))

    # 3. Namespaces & Types (only definitions with body, skip forward decls)
    containers = sorted(all_caps["ns_def"] + all_caps["type_def"], key=lambda n: n.start_byte)
    for tn in containers:
        body_n = tn.child_by_field_name("body")
        if body_n is None:
            continue
        nm_n = tn.child_by_field_name("name")
        if not nm_n:
            continue
        name = _node_text(src, nm_n).strip()
        if not name:
            continue
        parent = _find_enclosing_node(nodes, tn.start_byte, container_only=True)
        qual = f"{parent.qualname}::{name}" if parent else name
        kind_map = {
            "namespace_definition": "namespace",
            "class_specifier": "class",
            "struct_specifier": "struct",
            "union_specifier": "struct",
            "enum_specifier": "enum",
        }
        kind = kind_map.get(tn.type, "struct")
        sig = _clean_ws(src[tn.start_byte:body_n.start_byte].decode("utf-8", errors="replace"))
        rn = RawNode(
            temp_idx=len(nodes),
            kind=kind,
            name=name,
            qualname=qual,
            parent_idx=parent.temp_idx if parent else None,
            signature=sig,
            return_type=name,
            modifiers="",
            start_line=tn.start_point[0] + 1,
            end_line=tn.end_point[0] + 1,
            start_byte=tn.start_byte,
            end_byte=tn.end_byte,
            body_sha1=_extract_body_sha1(src, tn.start_byte, tn.end_byte),
        )
        nodes.append(rn)

        # Base classes (C++ inheritance)
        for ch in tn.children:
            if ch.type == "base_class_clause":
                btxt = _node_text(src, ch).lstrip(":").strip()
                for part in re.split(r",(?![^<>]*>)", btxt):
                    bnm = _normalize_type_name(re.sub(r"\b(public|private|protected|virtual)\b", "", part))
                    if bnm:
                        raw_edges.append(RawEdge(rn.temp_idx, "INHERITS", bnm, "", "", ch.start_point[0] + 1))

    # 4. Function definitions
    for fn in sorted(all_caps["fn_def"], key=lambda n: n.start_byte):
        decl = fn.child_by_field_name("declarator")
        if not decl:
            continue
        simple, full_q = _cpp_extract_func_name(src, decl)
        if not simple:
            continue
        parent = _find_enclosing_node(nodes, fn.start_byte, container_only=True)
        if "::" in full_q:
            qual = f"{parent.qualname}::{full_q}" if (parent and not full_q.startswith(parent.qualname + "::")) else full_q
        elif parent:
            qual = f"{parent.qualname}::{simple}"
        else:
            qual = simple
        type_n = fn.child_by_field_name("type")
        ret_type = _normalize_type_name(_node_text(src, type_n)) if type_n else ""
        body_n = fn.child_by_field_name("body")
        sig = _clean_ws(src[fn.start_byte:(body_n.start_byte if body_n else fn.end_byte)].decode("utf-8", errors="replace"))
        is_override = "override" in sig
        is_virtual = "virtual" in sig
        mods = " ".join(m for m, flag in (("virtual", is_virtual), ("override", is_override)) if flag)
        kind = "method" if (parent and parent.kind in ("class", "struct")) or "::" in full_q else "function"
        nodes.append(RawNode(
            temp_idx=len(nodes),
            kind=kind,
            name=simple,
            qualname=qual,
            parent_idx=parent.temp_idx if parent else None,
            signature=sig,
            return_type=ret_type,
            modifiers=mods,
            start_line=fn.start_point[0] + 1,
            end_line=fn.end_point[0] + 1,
            start_byte=fn.start_byte,
            end_byte=fn.end_byte,
            body_sha1=_extract_body_sha1(src, fn.start_byte, fn.end_byte),
            meta={"is_decl": False, "override": is_override, "virtual": is_virtual},
        ))

    # 5. Declarations: header function prototypes (is_decl=True) + local vars + class fields
    for dn in all_caps["decl"] + all_caps["field_def"]:
        type_n = dn.child_by_field_name("type")
        tnm = _normalize_type_name(_node_text(src, type_n)) if type_n else ""
        decl = dn.child_by_field_name("declarator")
        if decl and _has_func_declarator(decl):
            simple, full_q = _cpp_extract_func_name(src, decl)
            if not simple:
                continue
            parent = _find_enclosing_node(nodes, dn.start_byte, container_only=True)
            # Skip local function-like declarations inside function bodies (e.g. `Foo bar(x);` constructor init)
            enc_any = _find_enclosing_node(nodes, dn.start_byte, container_only=False)
            if enc_any and enc_any.kind in ("function", "method"):
                continue
            qual = f"{parent.qualname}::{full_q}" if (parent and "::" not in full_q) else full_q
            sig = _clean_ws(_node_text(src, dn), 180)
            is_override = "override" in sig
            is_virtual = "virtual" in sig
            mods = " ".join(m for m, flag in (("virtual", is_virtual), ("override", is_override)) if flag)
            kind = "method" if (parent and parent.kind in ("class", "struct")) or "::" in full_q else "function"
            nodes.append(RawNode(
                temp_idx=len(nodes),
                kind=kind,
                name=simple,
                qualname=qual,
                parent_idx=parent.temp_idx if parent else None,
                signature=sig,
                return_type=tnm,
                modifiers=mods,
                start_line=dn.start_point[0] + 1,
                end_line=dn.end_point[0] + 1,
                start_byte=dn.start_byte,
                end_byte=dn.end_byte,
                body_sha1=_extract_body_sha1(src, dn.start_byte, dn.end_byte),
                meta={"is_decl": True, "override": is_override, "virtual": is_virtual},
            ))
        elif decl:
            # Field or local variable type hint
            vname, _ = _cpp_extract_func_name(src, decl)
            if vname:
                if dn.type == "field_declaration":
                    parent = _find_enclosing_node(nodes, dn.start_byte, container_only=True)
                    if parent:
                        class_field_names[parent.temp_idx].add(vname)
                        class_field_names_by_cls[parent.name].add(vname)
                        if tnm:
                            class_field_types.setdefault(parent.temp_idx, {})[vname] = tnm
                        nodes.append(RawNode(
                            temp_idx=len(nodes),
                            kind="field",
                            name=vname,
                            qualname=f"{parent.qualname}::{vname}",
                            parent_idx=parent.temp_idx,
                            signature=_clean_ws(_node_text(src, dn), 120),
                            return_type=tnm,
                            modifiers="",
                            start_line=dn.start_point[0] + 1,
                            end_line=dn.end_point[0] + 1,
                            start_byte=dn.start_byte,
                            end_byte=dn.end_byte,
                            body_sha1=_extract_body_sha1(src, dn.start_byte, dn.end_byte),
                        ))
                else:
                    enc = _find_enclosing_node(nodes, dn.start_byte)
                    if enc and enc.kind in ("function", "method"):
                        local_var_names[enc.temp_idx].add(vname)
                        if tnm:
                            local_types.setdefault(enc.temp_idx, {})[vname] = tnm

    for pn in all_caps["param_var"]:
        enc = _find_enclosing_node(nodes, pn.start_byte)
        if not enc or enc.kind not in ("function", "method"):
            continue
        type_n = pn.child_by_field_name("type")
        decl = pn.child_by_field_name("declarator")
        if decl:
            vname, _ = _cpp_extract_func_name(src, decl)
            if vname:
                local_var_names[enc.temp_idx].add(vname)
                if type_n:
                    tnm = _normalize_type_name(_node_text(src, type_n))
                    if tnm:
                        local_types.setdefault(enc.temp_idx, {})[vname] = tnm

    # 5b. Field Writes & Resets (WRITES_FIELD / RESETS_FIELD)
    for an in all_caps["assign"]:
        left = an.child_by_field_name("left")
        right = an.child_by_field_name("right")
        op_n = an.child_by_field_name("operator")
        if not left:
            continue
        enc = _find_enclosing_node(nodes, an.start_byte)
        if enc is None:
            continue
        enc_idx = enc.temp_idx
        cls_idx = enc.parent_idx if enc.kind == "method" else None
        cls_nm = nodes[cls_idx].name if cls_idx is not None else (enc.qualname.rsplit("::", 1)[0].split("::")[-1] if "::" in enc.qualname else "")
        op_txt = _node_text(src, op_n).strip() if op_n else "="
        lhs_txt = _clean_ws(_node_text(src, left), 120)
        rhs_txt = _clean_ws(_node_text(src, right), 120) if right else ""
        fname = ""
        recv = ""
        hint = ""
        if left.type == "field_expression":
            arg_n = left.child_by_field_name("argument")
            fld_n = left.child_by_field_name("field")
            if arg_n and fld_n:
                recv = _clean_ws(_node_text(src, arg_n), 100)
                fname = _node_text(src, fld_n).strip()
                base = re.split(r"(?:->|\.|::)", recv)[0].strip("*&() ")
                if base == "this" and ("->" in recv or "." in recv) and cls_idx is not None:
                    sub = re.split(r"(?:->|\.)", recv, maxsplit=1)[1]
                    if "->" not in sub and "." not in sub:
                        hint = class_field_types.get(cls_idx, {}).get(sub, "")
                elif base not in ("this",) and "->" not in recv and "." not in recv and "::" not in recv:
                    hint = local_types.get(enc_idx, {}).get(base, "")
                    if not hint and cls_idx is not None:
                        hint = class_field_types.get(cls_idx, {}).get(base, "")
        elif left.type == "qualified_identifier":
            parts_q = lhs_txt.rsplit("::", 1)
            if len(parts_q) == 2:
                recv, fname = parts_q[0].strip(), parts_q[1].strip()
        elif left.type == "identifier":
            cand = _node_text(src, left).strip()
            known_flds = class_field_names.get(cls_idx, set()) if cls_idx is not None else class_field_names_by_cls.get(cls_nm, set())
            if cand in known_flds and cand not in local_var_names.get(enc_idx, set()):
                fname = cand
                recv = "this"
                if cls_nm and cls_idx is None:
                    hint = cls_nm
        if fname:
            ekind = "RESETS_FIELD" if _is_reset_rhs(rhs_txt, op_txt) else "WRITES_FIELD"
            raw_edges.append(RawEdge(
                src_node_idx=enc_idx,
                kind=ekind,
                raw_target=fname,
                receiver=recv,
                receiver_type_hint=hint,
                line=an.start_point[0] + 1,
                meta={"rhs_preview": rhs_txt, "lhs": lhs_txt},
            ))

    # 6. Calls
    for cn in all_caps["call"]:
        fn_n = cn.child_by_field_name("function")
        if not fn_n:
            continue
        enc = _find_enclosing_node(nodes, cn.start_byte)
        enc_idx = enc.temp_idx if enc else None
        cls_idx = enc.parent_idx if (enc and enc.kind == "method") else None
        ftxt = _clean_ws(_node_text(src, fn_n), 140)
        recv = ""
        callee = ""
        if fn_n.type == "field_expression":
            arg_n = fn_n.child_by_field_name("argument")
            fld_n = fn_n.child_by_field_name("field")
            recv = _clean_ws(_node_text(src, arg_n), 100) if arg_n else ""
            callee = _node_text(src, fld_n) if fld_n else ""
        elif fn_n.type == "qualified_identifier":
            parts = ftxt.rsplit("::", 1)
            recv = parts[0].strip() if len(parts) == 2 else ""
            callee = parts[-1].strip()
        elif fn_n.type == "identifier":
            callee = ftxt
        else:
            continue
        if not callee:
            continue
        if recv and (callee in _COLLECTION_RESET_METHODS or callee in _COLLECTION_MUTATE_METHODS):
            cls_nm = nodes[cls_idx].name if cls_idx is not None else (enc.qualname.rsplit("::", 1)[0].split("::")[-1] if (enc and "::" in enc.qualname) else "")
            known_flds = class_field_names.get(cls_idx, set()) if cls_idx is not None else class_field_names_by_cls.get(cls_nm, set())
            _extract_collection_field_mutation(
                callee, recv, enc_idx, cls_idx,
                known_flds,
                local_var_names.get(enc_idx, set()) if enc_idx is not None else set(),
                local_types.get(enc_idx, {}) if enc_idx is not None else {},
                class_field_types.get(cls_idx, {}) if cls_idx is not None else {},
                cn.start_point[0] + 1, raw_edges,
            )
        hint = ""
        if recv:
            base = re.split(r"(?:->|\.|::)", recv)[0].strip("*&() ")
            if base == "this" and ("->" in recv or "." in recv):
                sub = re.split(r"(?:->|\.)", recv, maxsplit=1)[1]
                if cls_idx is not None and "->" not in sub and "." not in sub:
                    hint = class_field_types.get(cls_idx, {}).get(sub, "")
            elif base not in ("this",) and "->" not in recv and "." not in recv and "::" not in recv:
                if enc_idx is not None:
                    hint = local_types.get(enc_idx, {}).get(base, "")
                if not hint and cls_idx is not None:
                    hint = class_field_types.get(cls_idx, {}).get(base, "")
        raw_edges.append(RawEdge(
            src_node_idx=enc_idx,
            kind="CALLS",
            raw_target=callee,
            receiver=recv,
            receiver_type_hint=hint,
            line=cn.start_point[0] + 1,
        ))

    # 6b. Unary ++ / -- field updates (WRITES_FIELD) + selective AST READS_FIELD
    cpp_skip_spans: set[tuple[int, int]] = set()
    for an in all_caps["assign"]:
        ln_n = an.child_by_field_name("left")
        if ln_n is not None:
            cpp_skip_spans.add((ln_n.start_byte, ln_n.end_byte))
    for cn in all_caps["call"]:
        fn_n = cn.child_by_field_name("function")
        if fn_n is not None:
            cpp_skip_spans.add((fn_n.start_byte, fn_n.end_byte))
            if fn_n.type == "field_expression":
                fl_n = fn_n.child_by_field_name("field")
                ar_n = fn_n.child_by_field_name("argument")
                if fl_n and ar_n and _node_text(src, fl_n) in (_COLLECTION_RESET_METHODS | _COLLECTION_MUTATE_METHODS):
                    cpp_skip_spans.add((ar_n.start_byte, ar_n.end_byte))
    for un in all_caps["upd"]:
        u_txt = _clean_ws(_node_text(src, un), 120)
        op_s = "++" if "++" in u_txt else ("--" if "--" in u_txt else "")
        tgt_n = un.child_by_field_name("argument") or next((c for c in un.children if c.is_named), None)
        if not op_s or tgt_n is None:
            continue
        cpp_skip_spans.add((tgt_n.start_byte, tgt_n.end_byte))
        enc = _find_enclosing_node(nodes, un.start_byte)
        if enc is None:
            continue
        enc_idx = enc.temp_idx
        cls_idx = enc.parent_idx if enc.kind == "method" else None
        cls_nm = nodes[cls_idx].name if cls_idx is not None else (enc.qualname.rsplit("::", 1)[0].split("::")[-1] if "::" in enc.qualname else "")
        fname = ""
        recv = ""
        hint = ""
        if tgt_n.type == "field_expression":
            arg_n = tgt_n.child_by_field_name("argument")
            fld_n = tgt_n.child_by_field_name("field")
            if arg_n and fld_n:
                recv = _clean_ws(_node_text(src, arg_n), 100)
                fname = _node_text(src, fld_n).strip()
                base = re.split(r"(?:->|\.|::)", recv)[0].strip("*&() ")
                if base not in ("this",) and "->" not in recv and "." not in recv and "::" not in recv:
                    hint = local_types.get(enc_idx, {}).get(base, "") or (class_field_types.get(cls_idx, {}).get(base, "") if cls_idx is not None else "")
        elif tgt_n.type == "identifier":
            cand = _node_text(src, tgt_n).strip()
            known_flds = class_field_names.get(cls_idx, set()) if cls_idx is not None else class_field_names_by_cls.get(cls_nm, set())
            if cand in known_flds and cand not in local_var_names.get(enc_idx, set()):
                fname, recv = cand, "this"
                if cls_nm and cls_idx is None:
                    hint = cls_nm
        if fname:
            raw_edges.append(RawEdge(
                src_node_idx=enc_idx, kind="WRITES_FIELD", raw_target=fname,
                receiver=recv, receiver_type_hint=hint, line=un.start_point[0] + 1,
                meta={"rhs_preview": op_s, "lhs": _clean_ws(_node_text(src, tgt_n), 120)},
            ))

    seen_cpp_reads: set[tuple[Optional[int], str, str, int]] = set()
    for fe in all_caps["fld_acc"]:
        if len(seen_cpp_reads) >= MAX_READS_FIELD_PER_FILE * 2:
            break
        if (fe.start_byte, fe.end_byte) in cpp_skip_spans:
            continue
        arg_n = fe.child_by_field_name("argument")
        fld_n = fe.child_by_field_name("field")
        if not arg_n or not fld_n:
            continue
        recv = _clean_ws(_node_text(src, arg_n), 100)
        fname = _node_text(src, fld_n).strip()
        if not fname or not recv or recv in EXTERNAL_COMMON_RECEIVERS or "(" in recv:
            continue
        enc = _find_enclosing_node(nodes, fe.start_byte)
        if enc is None:
            continue
        enc_idx = enc.temp_idx
        cls_idx = enc.parent_idx if enc.kind == "method" else None
        ln = fe.start_point[0] + 1
        rk = (enc_idx, fname, recv, ln)
        if rk in seen_cpp_reads:
            continue
        seen_cpp_reads.add(rk)
        hint = ""
        base = re.split(r"(?:->|\.|::)", recv)[0].strip("*&() ")
        if base == "this" and ("->" in recv or "." in recv) and cls_idx is not None:
            sub = re.split(r"(?:->|\.)", recv, maxsplit=1)[1]
            if "->" not in sub and "." not in sub:
                hint = class_field_types.get(cls_idx, {}).get(sub, "")
        elif base not in ("this",) and "->" not in recv and "." not in recv and "::" not in recv:
            hint = local_types.get(enc_idx, {}).get(base, "") or (class_field_types.get(cls_idx, {}).get(base, "") if cls_idx is not None else "")
        raw_edges.append(RawEdge(
            src_node_idx=enc_idx, kind="READS_FIELD", raw_target=fname,
            receiver=recv, receiver_type_hint=hint, line=ln,
            meta={"expr": f"{recv}.{fname}"[:120]},
        ))

    _extract_shader_lit_refs(text, nodes, raw_edges)
    return ""


def _glsl_count_params(src: bytes, decl_node: Any) -> int:
    """Count parameter arity of a GLSL function declarator (handles `void` single param -> 0)."""
    cur = decl_node
    plist = None
    stack = [cur]
    steps = 0
    while stack and steps < 20:
        n = stack.pop()
        steps += 1
        if n is None:
            continue
        if n.type == "parameter_list":
            plist = n
            break
        if n.type == "function_declarator":
            p = n.child_by_field_name("parameters")
            if p is not None:
                plist = p
                break
        for ch in n.children:
            if ch.type in ("function_declarator", "parameter_list", "pointer_declarator"):
                stack.append(ch)
    if plist is None:
        return 0
    params = [ch for ch in plist.children if ch.type == "parameter_declaration"]
    if len(params) == 1 and _node_text(src, params[0]).strip() == "void":
        return 0
    return len(params)


def _glsl_count_args(call_node: Any) -> int:
    """Count argument arity of a GLSL call_expression."""
    args = call_node.child_by_field_name("arguments")
    if args is None:
        for ch in call_node.children:
            if ch.type == "argument_list":
                args = ch
                break
    if args is None:
        return 0
    return sum(1 for ch in args.children if ch.is_named and ch.type != "comment")


def _extract_glsl(src: bytes, text: str, root: Any, matches: list[Any], nodes: list[RawNode], imports: list[RawImport], raw_edges: list[RawEdge]) -> str:
    all_caps: dict[str, list[Any]] = collections.defaultdict(list)
    for _, cap_map in matches:
        for cname, nlist in cap_map.items():
            all_caps[cname].extend(nlist)

    # 1. Comment-stripped #include / #moj_import (prevents commented //#include & blank-line dupes!)
    stripped_text = _strip_c_comments_preserve_lines(text)
    stripped_lines = stripped_text.splitlines()
    seen_inc_lines: set[tuple[str, int]] = set()
    for m in _GLSL_INCLUDE_RE.finditer(stripped_text):
        delim = m.group(1)
        raw_p = m.group(2).strip()
        if not raw_p:
            continue
        delim_kind = "angle" if delim == "<" else "quote"
        ln = stripped_text.count("\n", 0, m.start()) + 1
        if (raw_p, ln) not in seen_inc_lines:
            seen_inc_lines.add((raw_p, ln))
            imports.append(RawImport(raw_p, os.path.basename(raw_p), delim_kind, 0, 0, ln))
    for inc in all_caps["imp"]:
        ln = inc.start_point[0] + 1
        # Verify the include directive is active (not inside a comment) on the comment-stripped line
        if 1 <= ln <= len(stripped_lines) and "#" not in stripped_lines[ln - 1]:
            continue
        pn = inc.child_by_field_name("path")
        pn_txt = _node_text(src, pn).strip() if pn else ""
        delim_kind = "angle" if pn_txt.startswith("<") else ("quote" if pn_txt.startswith('"') else "")
        raw_p = pn_txt.strip('"<>').strip() if pn_txt else ""
        if not raw_p or not delim_kind:
            m = _GLSL_INCLUDE_RE.search(_strip_c_comments_preserve_lines(_node_text(src, inc)))
            if m:
                if not delim_kind:
                    delim_kind = "angle" if m.group(1) == "<" else "quote"
                if not raw_p:
                    raw_p = m.group(2).strip()
        if raw_p and (raw_p, ln) not in seen_inc_lines:
            seen_inc_lines.add((raw_p, ln))
            imports.append(RawImport(raw_p, os.path.basename(raw_p), delim_kind or "quote", 0, 0, ln))

    # 2. Function-like macros
    for md in all_caps["macro_def"]:
        nm_n = md.child_by_field_name("name")
        if not nm_n:
            continue
        nm = _node_text(src, nm_n)
        nodes.append(RawNode(
            temp_idx=len(nodes),
            kind="macro",
            name=nm,
            qualname=nm,
            parent_idx=None,
            signature=_clean_ws(_node_text(src, md), 140),
            return_type="",
            modifiers="#define",
            start_line=md.start_point[0] + 1,
            end_line=md.end_point[0] + 1,
            start_byte=md.start_byte,
            end_byte=md.end_byte,
            body_sha1=_extract_body_sha1(src, md.start_byte, md.end_byte),
        ))

    # 3. Structs
    for sn in all_caps["type_def"]:
        nm_n = sn.child_by_field_name("name")
        if not nm_n:
            continue
        nm = _node_text(src, nm_n)
        nodes.append(RawNode(
            temp_idx=len(nodes),
            kind="struct",
            name=nm,
            qualname=nm,
            parent_idx=None,
            signature=f"struct {nm}",
            return_type=nm,
            modifiers="",
            start_line=sn.start_point[0] + 1,
            end_line=sn.end_point[0] + 1,
            start_byte=sn.start_byte,
            end_byte=sn.end_byte,
            body_sha1=_extract_body_sha1(src, sn.start_byte, sn.end_byte),
        ))

    # 4. Layout / Uniform / Buffer / Sampler / IO declarations -> SHADER_BINDS!
    for dn in all_caps["decl"]:
        if dn.parent and dn.parent.type != "translation_unit":
            continue
        dtxt = _node_text(src, dn)
        lm = _GLSL_LAYOUT_RE.search(dtxt)
        layout_args = lm.group(1) if lm else ""
        bm = _GLSL_BINDING_RE.search(layout_args)
        sm = _GLSL_SET_RE.search(layout_args)
        locm = _GLSL_LOC_RE.search(layout_args)
        binding = int(bm.group(1)) if bm else None
        dset = int(sm.group(1)) if sm else (0 if binding is not None else None)
        loc = int(locm.group(1)) if locm else None

        blk = _GLSL_BLOCK_RE.search(dtxt)
        if blk:
            bkind = "shader_ubo" if blk.group(1) == "uniform" else "shader_buffer"
            bname = blk.group(2)
            meta_s: dict[str, Any] = {"role": "decl"}
            if binding is not None:
                meta_s["binding"] = binding
                meta_s["set"] = dset
            rn = RawNode(
                temp_idx=len(nodes),
                kind=bkind,
                name=bname,
                qualname=bname,
                parent_idx=None,
                signature=_clean_ws(dtxt.split("{", 1)[0], 140),
                return_type=bname,
                modifiers=f"layout({layout_args})" if layout_args else blk.group(1),
                start_line=dn.start_point[0] + 1,
                end_line=dn.end_point[0] + 1,
                start_byte=dn.start_byte,
                end_byte=dn.end_byte,
                body_sha1=_extract_body_sha1(src, dn.start_byte, dn.end_byte),
                meta=meta_s,
            )
            nodes.append(rn)
            bind_tag = f"set={dset},binding={binding}:{bname}" if binding is not None else f"{blk.group(1)}:{bname}"
            raw_edges.append(RawEdge(rn.temp_idx, "SHADER_BINDS", bind_tag, "", "", rn.start_line, meta=meta_s))
            continue

        um = _GLSL_UNIFORM_VAR_RE.search(dtxt)
        if um:
            utype, uname = um.group(1), um.group(2)
            ukind = "shader_sampler" if ("sampler" in utype.lower() or "image" in utype.lower()) else "shader_uniform"
            meta_u: dict[str, Any] = {"role": "decl", "glsl_type": utype}
            if binding is not None:
                meta_u["binding"] = binding
                meta_u["set"] = dset
            rn = RawNode(
                temp_idx=len(nodes),
                kind=ukind,
                name=uname,
                qualname=uname,
                parent_idx=None,
                signature=_clean_ws(dtxt, 140),
                return_type=utype,
                modifiers=f"layout({layout_args})" if layout_args else "uniform",
                start_line=dn.start_point[0] + 1,
                end_line=dn.end_point[0] + 1,
                start_byte=dn.start_byte,
                end_byte=dn.end_byte,
                body_sha1=_extract_body_sha1(src, dn.start_byte, dn.end_byte),
                meta=meta_u,
            )
            nodes.append(rn)
            if binding is not None or ukind == "shader_sampler":
                bind_tag = f"set={dset},binding={binding}:{uname}" if binding is not None else f"uniform:{uname}"
                raw_edges.append(RawEdge(rn.temp_idx, "SHADER_BINDS", bind_tag, "", "", rn.start_line, meta=meta_u))
            continue

        if loc is not None:
            iom = _GLSL_IO_RE.search(dtxt)
            if iom:
                direction, iotype, ioname = iom.group(1), iom.group(2), iom.group(3)
                nodes.append(RawNode(
                    temp_idx=len(nodes),
                    kind="shader_io",
                    name=ioname,
                    qualname=ioname,
                    parent_idx=None,
                    signature=_clean_ws(dtxt, 140),
                    return_type=iotype,
                    modifiers=f"layout(location={loc}) {direction}",
                    start_line=dn.start_point[0] + 1,
                    end_line=dn.end_point[0] + 1,
                    start_byte=dn.start_byte,
                    end_byte=dn.end_byte,
                    body_sha1=_extract_body_sha1(src, dn.start_byte, dn.end_byte),
                    meta={"location": loc, "direction": direction},
                ))

    # 5. Functions (with parameter arity in meta_json for overload disambiguation!)
    for fn in sorted(all_caps["fn_def"], key=lambda n: n.start_byte):
        decl = fn.child_by_field_name("declarator")
        if not decl:
            continue
        simple, _ = _cpp_extract_func_name(src, decl)
        if not simple:
            continue
        arity = _glsl_count_params(src, decl)
        type_n = fn.child_by_field_name("type")
        ret_type = _normalize_type_name(_node_text(src, type_n)) if type_n else ""
        body_n = fn.child_by_field_name("body")
        sig = _clean_ws(src[fn.start_byte:(body_n.start_byte if body_n else fn.end_byte)].decode("utf-8", errors="replace"))
        nodes.append(RawNode(
            temp_idx=len(nodes),
            kind="function",
            name=simple,
            qualname=simple,
            parent_idx=None,
            signature=sig,
            return_type=ret_type,
            modifiers="",
            start_line=fn.start_point[0] + 1,
            end_line=fn.end_point[0] + 1,
            start_byte=fn.start_byte,
            end_byte=fn.end_byte,
            body_sha1=_extract_body_sha1(src, fn.start_byte, fn.end_byte),
            meta={"arity": arity},
        ))

    # 6. Calls (with call-site arity in meta_json!)
    for cn in all_caps["call"]:
        fn_n = cn.child_by_field_name("function")
        if not fn_n:
            continue
        callee = _clean_ws(_node_text(src, fn_n), 80)
        if callee in EXTERNAL_BUILTIN_FUNCS or callee in EXTERNAL_COMMON_TYPES or "." in callee:
            continue
        enc = _find_enclosing_node(nodes, cn.start_byte)
        call_arity = _glsl_count_args(cn)
        raw_edges.append(RawEdge(
            src_node_idx=enc.temp_idx if enc else None,
            kind="CALLS",
            raw_target=callee,
            receiver="",
            receiver_type_hint="",
            line=cn.start_point[0] + 1,
            meta={"arity": call_arity},
        ))
    return ""


def _extract_ts_js(src: bytes, text: str, lang: str, root: Any, matches: list[Any], nodes: list[RawNode], imports: list[RawImport], raw_edges: list[RawEdge]) -> str:
    all_caps: dict[str, list[Any]] = collections.defaultdict(list)
    for _, cap_map in matches:
        for cname, nlist in cap_map.items():
            all_caps[cname].extend(nlist)

    local_types: dict[int, dict[str, str]] = {}
    local_var_names: dict[int, set[str]] = collections.defaultdict(set)
    class_field_types: dict[int, dict[str, str]] = {}
    class_field_names: dict[int, set[str]] = collections.defaultdict(set)
    class_field_names_by_cls: dict[str, set[str]] = collections.defaultdict(set)

    # 1. Imports & Barrel Re-exports (ESM + CJS)
    for in_node in all_caps["imp"]:
        src_n = in_node.child_by_field_name("source")
        raw_src = _node_text(src, src_n).strip().strip("'\"") if src_n else ""
        if not raw_src:
            continue
        ln = in_node.start_point[0] + 1
        itxt = _node_text(src, in_node)
        al = ""
        m_as = re.search(r"\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)", itxt)
        if m_as:
            al = m_as.group(1)
        m_def = re.match(r"^import\s+(?:type\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:,|from\b)", itxt.strip())
        if m_def and not al and m_def.group(1) not in ("from", "type"):
            al = m_def.group(1)
        named_specs: list[tuple[str, str]] = []
        m_br = re.search(r"\{([^}]+)\}", itxt)
        if m_br:
            for item in m_br.group(1).split(","):
                part = re.sub(r"^\s*type\s+", "", item.strip()).strip()
                if not part:
                    continue
                if re.search(r"\s+as\s+", part):
                    orig, local_al = re.split(r"\s+as\s+", part, maxsplit=1)
                    orig, local_al = orig.strip(), local_al.strip()
                    if orig and local_al:
                        named_specs.append((orig, local_al))
                elif re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", part):
                    named_specs.append((part, part))
        if named_specs:
            if al:
                imports.append(RawImport(raw_src, os.path.basename(raw_src), al, 0, 0, ln))
            for orig, local_al in named_specs:
                imports.append(RawImport(raw_src, orig, local_al, 0, 0, ln))
        else:
            imports.append(RawImport(raw_src, os.path.basename(raw_src), al, 1 if "*" in itxt else 0, 0, ln))

    for exp_node in all_caps["exp"]:
        src_n = exp_node.child_by_field_name("source")
        if not src_n:
            continue
        raw_src = _node_text(src, src_n).strip().strip("'\"")
        if not raw_src:
            continue
        ln = exp_node.start_point[0] + 1
        etxt = _node_text(src, exp_node)
        is_wc = 1 if "*" in etxt else 0
        reexp_names: list[str] = []
        m_br = re.search(r"\{([^}]+)\}", etxt)
        if m_br:
            for item in m_br.group(1).split(","):
                part = re.sub(r"^\s*type\s+", "", item.strip()).strip()
                if not part:
                    continue
                if re.search(r"\s+as\s+", part):
                    orig, exported_as = re.split(r"\s+as\s+", part, maxsplit=1)
                    reexp_names.append(exported_as.strip() or orig.strip())
                elif re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", part):
                    reexp_names.append(part)
        if reexp_names:
            for rnm in reexp_names:
                imports.append(RawImport(raw_src, rnm, "reexport", 0, 0, ln))
            raw_edges.append(RawEdge(
                src_node_idx=None,
                kind="REEXPORTS",
                raw_target=raw_src,
                receiver=",".join(reexp_names[:16]),
                receiver_type_hint="",
                line=ln,
                meta={"wildcard": False, "names": reexp_names[:16]},
            ))
        else:
            m_ns = re.search(r"\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)", etxt)
            ns_nm = m_ns.group(1) if m_ns else "*"
            imports.append(RawImport(raw_src, ns_nm, "reexport", is_wc, 0, ln))
            raw_edges.append(RawEdge(
                src_node_idx=None,
                kind="REEXPORTS",
                raw_target=raw_src,
                receiver=ns_nm,
                receiver_type_hint="",
                line=ln,
                meta={"wildcard": bool(is_wc)},
            ))

    # 2. Types
    for tn in sorted(all_caps["type_def"], key=lambda n: n.start_byte):
        nm_n = tn.child_by_field_name("name")
        if not nm_n:
            continue
        name = _node_text(src, nm_n)
        parent = _find_enclosing_node(nodes, tn.start_byte, container_only=True)
        qual = f"{parent.qualname}.{name}" if parent else name
        kind_map = {
            "class_declaration": "class",
            "abstract_class_declaration": "class",
            "interface_declaration": "interface",
            "type_alias_declaration": "type",
            "enum_declaration": "enum",
        }
        kind = kind_map.get(tn.type, "class")
        body_n = tn.child_by_field_name("body")
        sig = _clean_ws(src[tn.start_byte:(body_n.start_byte if body_n else tn.end_byte)].decode("utf-8", errors="replace"))
        rn = RawNode(
            temp_idx=len(nodes),
            kind=kind,
            name=name,
            qualname=qual,
            parent_idx=parent.temp_idx if parent else None,
            signature=sig,
            return_type=name,
            modifiers="",
            start_line=tn.start_point[0] + 1,
            end_line=tn.end_point[0] + 1,
            start_byte=tn.start_byte,
            end_byte=tn.end_byte,
            body_sha1=_extract_body_sha1(src, tn.start_byte, tn.end_byte),
        )
        nodes.append(rn)
        for ch in tn.children:
            if ch.type == "class_heritage":
                htxt = _node_text(src, ch)
                me = re.search(r"\bextends\s+([A-Za-z0-9_.$]+)", htxt)
                if me:
                    raw_edges.append(RawEdge(rn.temp_idx, "INHERITS", _normalize_type_name(me.group(1)), "", "", ch.start_point[0] + 1))
                mi = re.search(r"\bimplements\s+([^{]+)", htxt)
                if mi:
                    for part in mi.group(1).split(","):
                        inm = _normalize_type_name(part)
                        if inm:
                            raw_edges.append(RawEdge(rn.temp_idx, "IMPLEMENTS", inm, "", "", ch.start_point[0] + 1))
            elif ch.type == "extends_type_clause":
                htxt = re.sub(r"^\s*extends\s+", "", _node_text(src, ch).strip())
                for part in re.split(r",(?![^<>]*>)", htxt):
                    bnm = _normalize_type_name(part)
                    if bnm:
                        raw_edges.append(RawEdge(rn.temp_idx, "INHERITS", bnm, "", "", ch.start_point[0] + 1))

    # 3. Functions, Methods, Interface Method Signatures & Arrow functions in variable_declarator
    for fn in sorted(all_caps["fn_def"], key=lambda n: n.start_byte):
        nm_n = fn.child_by_field_name("name")
        if not nm_n:
            continue
        name = _node_text(src, nm_n)
        parent = _find_enclosing_node(nodes, fn.start_byte, container_only=True)
        qual = f"{parent.qualname}.{name}" if parent else name
        ret_n = fn.child_by_field_name("return_type")
        ret_type = _normalize_type_name(_node_text(src, ret_n).lstrip(":")) if ret_n else ""
        body_n = fn.child_by_field_name("body")
        sig = _clean_ws(src[fn.start_byte:(body_n.start_byte if body_n else fn.end_byte)].decode("utf-8", errors="replace"))
        is_method = fn.type in ("method_definition", "method_signature") or (parent is not None and parent.kind in ("class", "interface"))
        nodes.append(RawNode(
            temp_idx=len(nodes),
            kind="method" if is_method else "function",
            name=name,
            qualname=qual,
            parent_idx=parent.temp_idx if parent else None,
            signature=sig,
            return_type=ret_type,
            modifiers="",
            start_line=fn.start_point[0] + 1,
            end_line=fn.end_point[0] + 1,
            start_byte=fn.start_byte,
            end_byte=fn.end_byte,
            body_sha1=_extract_body_sha1(src, fn.start_byte, fn.end_byte),
            meta={"is_decl": True} if fn.type == "method_signature" else {},
        ))

    for fd in all_caps["field_def"]:
        parent = _find_enclosing_node(nodes, fd.start_byte, container_only=True)
        nm_n = fd.child_by_field_name("name")
        ty_n = fd.child_by_field_name("type")
        if parent and nm_n:
            fname = _node_text(src, nm_n)
            ftype = _normalize_type_name(_node_text(src, ty_n).lstrip(":")) if ty_n else ""
            class_field_names[parent.temp_idx].add(fname)
            if ftype:
                class_field_types.setdefault(parent.temp_idx, {})[fname] = ftype
            nodes.append(RawNode(
                temp_idx=len(nodes),
                kind="field",
                name=fname,
                qualname=f"{parent.qualname}.{fname}",
                parent_idx=parent.temp_idx,
                signature=_clean_ws(_node_text(src, fd), 120),
                return_type=ftype,
                modifiers="",
                start_line=fd.start_point[0] + 1,
                end_line=fd.end_point[0] + 1,
                start_byte=fd.start_byte,
                end_byte=fd.end_byte,
                body_sha1=_extract_body_sha1(src, fd.start_byte, fd.end_byte),
            ))

    for vd in all_caps["var_decl"]:
        nm_n = vd.child_by_field_name("name")
        val_n = vd.child_by_field_name("value")
        ty_n = vd.child_by_field_name("type")
        if not nm_n or nm_n.type != "identifier":
            continue
        vname = _node_text(src, nm_n)
        if val_n and val_n.type in ("arrow_function", "function_expression", "function"):
            parent = _find_enclosing_node(nodes, vd.start_byte, container_only=True)
            qual = f"{parent.qualname}.{vname}" if parent else vname
            ret_n = val_n.child_by_field_name("return_type")
            ret_type = _normalize_type_name(_node_text(src, ret_n).lstrip(":")) if ret_n else ""
            nodes.append(RawNode(
                temp_idx=len(nodes),
                kind="function",
                name=vname,
                qualname=qual,
                parent_idx=parent.temp_idx if parent else None,
                signature=_clean_ws(_node_text(src, vd).split("{", 1)[0], 140),
                return_type=ret_type,
                modifiers="",
                start_line=vd.start_point[0] + 1,
                end_line=vd.end_point[0] + 1,
                start_byte=vd.start_byte,
                end_byte=vd.end_byte,
                body_sha1=_extract_body_sha1(src, vd.start_byte, vd.end_byte),
            ))
        else:
            enc = _find_enclosing_node(nodes, vd.start_byte)
            if enc:
                local_var_names[enc.temp_idx].add(vname)
                if ty_n:
                    tnm = _normalize_type_name(_node_text(src, ty_n).lstrip(":"))
                    if tnm:
                        local_types.setdefault(enc.temp_idx, {})[vname] = tnm
                elif val_n and val_n.type == "new_expression":
                    cn = val_n.child_by_field_name("constructor")
                    if cn:
                        tnm = _normalize_type_name(_node_text(src, cn))
                        if tnm:
                            local_types.setdefault(enc.temp_idx, {})[vname] = tnm

    for pn in all_caps["param_var"]:
        enc = _find_enclosing_node(nodes, pn.start_byte)
        pt = pn.child_by_field_name("pattern")
        ty = pn.child_by_field_name("type")
        if enc and pt and pt.type == "identifier":
            pnm = _node_text(src, pt)
            local_var_names[enc.temp_idx].add(pnm)
            if ty:
                tnm = _normalize_type_name(_node_text(src, ty).lstrip(":"))
                if tnm:
                    local_types.setdefault(enc.temp_idx, {})[pnm] = tnm

    # 3b. Field Writes & Resets (WRITES_FIELD / RESETS_FIELD)
    for an in all_caps["assign"]:
        left = an.child_by_field_name("left")
        right = an.child_by_field_name("right")
        op_n = an.child_by_field_name("operator")
        if not left or left.type != "member_expression":
            continue
        enc = _find_enclosing_node(nodes, an.start_byte)
        if enc is None:
            continue
        enc_idx = enc.temp_idx
        cls_idx = enc.parent_idx if enc.kind == "method" else (enc_idx if enc.kind == "class" else None)
        obj_n = left.child_by_field_name("object")
        prop_n = left.child_by_field_name("property")
        if not obj_n or not prop_n:
            continue
        recv = _clean_ws(_node_text(src, obj_n), 100)
        fname = _node_text(src, prop_n).strip()
        if not fname:
            continue
        op_txt = "+=" if an.type == "augmented_assignment_expression" else (_node_text(src, op_n).strip() if op_n else "=")
        lhs_txt = _clean_ws(_node_text(src, left), 120)
        rhs_txt = _clean_ws(_node_text(src, right), 120) if right else ""
        if recv == "this" and cls_idx is not None and fname not in class_field_names[cls_idx]:
            cls_node = nodes[cls_idx]
            class_field_names[cls_idx].add(fname)
            nodes.append(RawNode(
                temp_idx=len(nodes),
                kind="field",
                name=fname,
                qualname=f"{cls_node.qualname}.{fname}",
                parent_idx=cls_idx,
                signature=_clean_ws(_node_text(src, an), 120),
                return_type="",
                modifiers="",
                start_line=an.start_point[0] + 1,
                end_line=an.end_point[0] + 1,
                start_byte=an.start_byte,
                end_byte=an.end_byte,
                body_sha1=_extract_body_sha1(src, an.start_byte, an.end_byte),
            ))
        hint = ""
        if recv.startswith("this.") and recv.count(".") == 1 and cls_idx is not None:
            hint = class_field_types.get(cls_idx, {}).get(recv.split(".", 1)[1], "")
        elif "." not in recv and "(" not in recv and recv != "this":
            hint = local_types.get(enc_idx, {}).get(recv, "")
        ekind = "RESETS_FIELD" if _is_reset_rhs(rhs_txt, op_txt) else "WRITES_FIELD"
        raw_edges.append(RawEdge(
            src_node_idx=enc_idx,
            kind=ekind,
            raw_target=fname,
            receiver=recv,
            receiver_type_hint=hint,
            line=an.start_point[0] + 1,
            meta={"rhs_preview": rhs_txt, "lhs": lhs_txt},
        ))

    # 4. Calls, CJS require() & Callback argument references
    for cn in all_caps["call"]:
        fn_n = cn.child_by_field_name("function")
        if not fn_n:
            continue
        enc = _find_enclosing_node(nodes, cn.start_byte)
        enc_idx = enc.temp_idx if enc else None
        cls_idx = enc.parent_idx if (enc and enc.kind == "method") else None
        if fn_n.type == "identifier":
            callee = _node_text(src, fn_n)
            if callee == "require":
                args_n = cn.child_by_field_name("arguments")
                if args_n:
                    m = _QUOTED_STR_RE.search(_node_text(src, args_n).replace("'", '"'))
                    if m:
                        req_src = m.group(1)
                        req_al = ""
                        req_names: list[tuple[str, str]] = []
                        p_decl = cn.parent
                        if p_decl is not None and p_decl.type == "variable_declarator":
                            lhs_n = p_decl.child_by_field_name("name")
                            if lhs_n is not None:
                                if lhs_n.type == "identifier":
                                    req_al = _node_text(src, lhs_n).strip()
                                elif lhs_n.type == "object_pattern":
                                    otxt = _node_text(src, lhs_n).strip("{} ")
                                    for item in otxt.split(","):
                                        it = item.strip()
                                        if ":" in it:
                                            orig, loc = [x.strip() for x in it.split(":", 1)]
                                            if orig and loc:
                                                req_names.append((orig, loc))
                                        elif re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", it):
                                            req_names.append((it, it))
                        if req_names:
                            for orig, loc in req_names:
                                imports.append(RawImport(req_src, orig, loc, 0, 0, cn.start_point[0] + 1))
                        else:
                            imports.append(RawImport(req_src, os.path.basename(req_src), req_al, 0, 0, cn.start_point[0] + 1))
                continue
            raw_edges.append(RawEdge(enc_idx, "CALLS", callee, "", "", cn.start_point[0] + 1))
        elif fn_n.type == "member_expression":
            obj_n = fn_n.child_by_field_name("object")
            prop_n = fn_n.child_by_field_name("property")
            if obj_n and prop_n:
                recv = _clean_ws(_node_text(src, obj_n), 100)
                callee = _node_text(src, prop_n)
                if recv and (callee in _COLLECTION_RESET_METHODS or callee in _COLLECTION_MUTATE_METHODS):
                    _extract_collection_field_mutation(
                        callee, recv, enc_idx, cls_idx,
                        class_field_names.get(cls_idx, set()) if cls_idx is not None else set(),
                        local_var_names.get(enc_idx, set()) if enc_idx is not None else set(),
                        local_types.get(enc_idx, {}) if enc_idx is not None else {},
                        class_field_types.get(cls_idx, {}) if cls_idx is not None else {},
                        cn.start_point[0] + 1, raw_edges,
                    )
                hint = ""
                if recv.startswith("this.") and recv.count(".") == 1 and cls_idx is not None:
                    hint = class_field_types.get(cls_idx, {}).get(recv.split(".", 1)[1], "")
                elif "." not in recv and "(" not in recv and enc_idx is not None:
                    hint = local_types.get(enc_idx, {}).get(recv, "")
                raw_edges.append(RawEdge(enc_idx, "CALLS", callee, recv, hint, cn.start_point[0] + 1))

        # Callback arguments (`register(handler)`, `schedule(this.onTick)`)
        args_n = cn.child_by_field_name("arguments")
        if args_n:
            lvars = local_var_names.get(enc_idx, set()) if enc_idx is not None else set()
            for arg in args_n.children:
                if arg.type == "identifier":
                    anm = _node_text(src, arg).strip()
                    if len(anm) >= 3 and anm not in lvars and anm not in EXTERNAL_BUILTIN_FUNCS and anm not in EXTERNAL_COMMON_RECEIVERS and anm not in ("true", "false", "null", "undefined", "this"):
                        raw_edges.append(RawEdge(
                            enc_idx, "CALLS", anm, "", "", arg.start_point[0] + 1,
                            meta={"ref_kind": "callback_ref"},
                        ))
                elif arg.type == "member_expression":
                    a_obj = arg.child_by_field_name("object")
                    a_prop = arg.child_by_field_name("property")
                    if a_obj and a_prop:
                        a_recv = _clean_ws(_node_text(src, a_obj), 80)
                        a_nm = _node_text(src, a_prop).strip()
                        if a_nm and len(a_nm) >= 3 and a_nm not in EXTERNAL_BUILTIN_FUNCS:
                            a_hint = ""
                            if a_recv.startswith("this.") and a_recv.count(".") == 1 and cls_idx is not None:
                                a_hint = class_field_types.get(cls_idx, {}).get(a_recv.split(".", 1)[1], "")
                            elif "." not in a_recv and "(" not in a_recv and enc_idx is not None:
                                a_hint = local_types.get(enc_idx, {}).get(a_recv, "")
                            raw_edges.append(RawEdge(
                                enc_idx, "CALLS", a_nm, a_recv, a_hint, arg.start_point[0] + 1,
                                meta={"ref_kind": "callback_ref"},
                            ))

    for nc in all_caps["new_call"]:
        cn_n = nc.child_by_field_name("constructor")
        if cn_n:
            tnm = _normalize_type_name(_node_text(src, cn_n))
            if tnm:
                enc = _find_enclosing_node(nodes, nc.start_byte)
                raw_edges.append(RawEdge(enc.temp_idx if enc else None, "CALLS", tnm, "", "", nc.start_point[0] + 1, meta={"is_new": True}))

    # 4b. Unary ++ / -- updates (WRITES_FIELD) + selective AST READS_FIELD
    ts_skip_spans: set[tuple[int, int]] = set()
    for an in all_caps["assign"]:
        ln_n = an.child_by_field_name("left")
        if ln_n is not None:
            ts_skip_spans.add((ln_n.start_byte, ln_n.end_byte))
    for cn in all_caps["call"]:
        fn_n = cn.child_by_field_name("function")
        if fn_n is not None:
            ts_skip_spans.add((fn_n.start_byte, fn_n.end_byte))
            if fn_n.type == "member_expression":
                pr_n = fn_n.child_by_field_name("property")
                ob_n = fn_n.child_by_field_name("object")
                if pr_n and ob_n and _node_text(src, pr_n) in (_COLLECTION_RESET_METHODS | _COLLECTION_MUTATE_METHODS):
                    ts_skip_spans.add((ob_n.start_byte, ob_n.end_byte))
    for un in all_caps["upd"]:
        u_txt = _clean_ws(_node_text(src, un), 120)
        op_s = "++" if "++" in u_txt else ("--" if "--" in u_txt else "")
        tgt_n = un.child_by_field_name("argument") or next((c for c in un.children if c.is_named), None)
        if not op_s or tgt_n is None:
            continue
        ts_skip_spans.add((tgt_n.start_byte, tgt_n.end_byte))
        if tgt_n.type == "member_expression":
            ob_n = tgt_n.child_by_field_name("object")
            pr_n = tgt_n.child_by_field_name("property")
            if ob_n and pr_n:
                enc = _find_enclosing_node(nodes, un.start_byte)
                if enc is not None:
                    enc_idx = enc.temp_idx
                    cls_idx = enc.parent_idx if enc.kind == "method" else (enc_idx if enc.kind == "class" else None)
                    recv = _clean_ws(_node_text(src, ob_n), 100)
                    fname = _node_text(src, pr_n).strip()
                    hint = ""
                    if recv.startswith("this.") and recv.count(".") == 1 and cls_idx is not None:
                        hint = class_field_types.get(cls_idx, {}).get(recv.split(".", 1)[1], "")
                    elif "." not in recv and "(" not in recv and recv != "this":
                        hint = local_types.get(enc_idx, {}).get(recv, "")
                    if fname:
                        raw_edges.append(RawEdge(
                            enc_idx, "WRITES_FIELD", fname, recv, hint, un.start_point[0] + 1,
                            meta={"rhs_preview": op_s, "lhs": _clean_ws(_node_text(src, tgt_n), 120)},
                        ))

    seen_ts_reads: set[tuple[Optional[int], str, str, int]] = set()
    for me in all_caps["fld_acc"]:
        if len(seen_ts_reads) >= MAX_READS_FIELD_PER_FILE * 2:
            break
        if (me.start_byte, me.end_byte) in ts_skip_spans:
            continue
        ob_n = me.child_by_field_name("object")
        pr_n = me.child_by_field_name("property")
        if not ob_n or not pr_n:
            continue
        recv = _clean_ws(_node_text(src, ob_n), 100)
        fname = _node_text(src, pr_n).strip()
        if not fname or not recv or fname in ("length", "prototype") or recv in EXTERNAL_COMMON_RECEIVERS or "(" in recv:
            continue
        enc = _find_enclosing_node(nodes, me.start_byte)
        if enc is None:
            continue
        enc_idx = enc.temp_idx
        cls_idx = enc.parent_idx if enc.kind == "method" else (enc_idx if enc.kind == "class" else None)
        ln = me.start_point[0] + 1
        rk = (enc_idx, fname, recv, ln)
        if rk in seen_ts_reads:
            continue
        seen_ts_reads.add(rk)
        hint = ""
        if recv.startswith("this.") and recv.count(".") == 1 and cls_idx is not None:
            hint = class_field_types.get(cls_idx, {}).get(recv.split(".", 1)[1], "")
        elif "." not in recv and recv != "this":
            hint = local_types.get(enc_idx, {}).get(recv, "")
        raw_edges.append(RawEdge(
            enc_idx, "READS_FIELD", fname, recv, hint, ln,
            meta={"expr": f"{recv}.{fname}"[:120]},
        ))

    _extract_shader_lit_refs(text, nodes, raw_edges)
    return ""


def _extract_json_semantic_edges(text: str, rel_path: str, key_lines: dict[str, int], raw_edges: list[RawEdge]) -> None:
    """Extract JSON_CONFIGURES_SHADER and MIXIN_REGISTERS edges from shader / mixin JSON configs."""
    try:
        data = json.loads(text)
    except Exception:
        return
    if not isinstance(data, dict):
        return

    rp_norm = (rel_path or "").replace("\\", "/")
    base_low = os.path.basename(rp_norm).lower()
    parts_low = [p.lower() for p in rp_norm.split("/") if p]

    # 1. Mixin config JSON (*mixins*.json with "package" and "client"/"mixins"/"server" lists)
    is_mixin_cfg = (
        ("mixin" in base_low)
        or (isinstance(data.get("package"), str) and any(isinstance(data.get(k), list) for k in ("mixins", "client", "server")))
    )
    if is_mixin_cfg:
        pkg_prefix = str(data.get("package") or "").strip().rstrip(".")
        for sec in ("mixins", "client", "server"):
            items = data.get(sec)
            if not isinstance(items, list):
                continue
            sec_line = key_lines.get(sec, 1)
            for item in items:
                if not isinstance(item, str) or not item.strip():
                    continue
                entry = item.strip()
                fqn = f"{pkg_prefix}.{entry}" if pkg_prefix else entry
                dot_fqn = fqn.replace("$", ".")
                simple = dot_fqn.split(".")[-1]
                raw_edges.append(RawEdge(
                    src_node_idx=None,
                    kind="MIXIN_REGISTERS",
                    raw_target=dot_fqn,
                    receiver=simple,
                    receiver_type_hint=pkg_prefix,
                    line=sec_line,
                    meta={"section": sec, "package": pkg_prefix, "entry": entry, "fqn": fqn},
                ))

    # 2. Shader program JSON ("vertex"/"fragment"/"compute" OR implicit same-dir shader config under shaders/)
    has_push_constants = any(k.lower() in ("pushconstants", "push_constants") and bool(data.get(k)) for k in data)
    has_manual_ubos = any(k.lower() in ("manualubos", "manual_ubos") and bool(data.get(k)) for k in data)
    explicit_stages = [
        (st, data[st].strip())
        for st in ("vertex", "fragment", "compute")
        if isinstance(data.get(st), str) and data[st].strip()
    ]
    if explicit_stages:
        for st, val in explicit_stages:
            raw_edges.append(RawEdge(
                src_node_idx=None,
                kind="JSON_CONFIGURES_SHADER",
                raw_target=val,
                receiver=st,
                receiver_type_hint="",
                line=key_lines.get(st, 1),
                meta={
                    "stage": st,
                    "raw_ref": val,
                    "has_push_constants": has_push_constants,
                    "has_manual_ubos": has_manual_ubos,
                },
            ))
    elif "shaders" in parts_low and any(
        k in data for k in ("samplers", "UBOs", "uniforms", "PushConstants", "ManualUBOs", "attributes", "blend", "defines")
    ):
        # Implicit same-dir shader config (e.g. basic/blit/blit.json -> blit.vsh, blit.fsh)
        stem = os.path.splitext(os.path.basename(rp_norm))[0]
        if stem:
            for st in ("vertex", "fragment", "compute"):
                raw_edges.append(RawEdge(
                    src_node_idx=None,
                    kind="JSON_CONFIGURES_SHADER",
                    raw_target=stem,
                    receiver=st,
                    receiver_type_hint="",
                    line=1,
                    meta={
                        "stage": st,
                        "raw_ref": stem,
                        "implicit": True,
                        "has_push_constants": has_push_constants,
                        "has_manual_ubos": has_manual_ubos,
                    },
                ))


def _flatten_rust_use(raw_use_text: str) -> list[tuple[str, str, int]]:
    """Flatten nested Rust `use` trees (e.g. `use crate::net::{Client, proto::{Frame as F, *}};`).
    Returns list of (full_path, alias, is_wildcard).
    """
    body = re.sub(r"^(?:pub(?:\([^)]*\))?\s+)?use\s+", "", raw_use_text.strip()).rstrip(";").strip()
    if not body:
        return []

    def _split_top_commas(s: str) -> list[str]:
        parts: list[str] = []
        depth = 0
        start = 0
        for idx, ch in enumerate(s):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                seg = s[start:idx].strip()
                if seg:
                    parts.append(seg)
                start = idx + 1
        tail = s[start:].strip()
        if tail:
            parts.append(tail)
        return parts

    def _expand(expr: str, prefix: str) -> list[tuple[str, str, int]]:
        expr = expr.strip()
        if not expr:
            return []
        brace_i = expr.find("{")
        if brace_i != -1 and expr.endswith("}"):
            sub_pref = expr[:brace_i].strip().rstrip(":").strip()
            inner = expr[brace_i + 1 : -1].strip()
            full_pref = f"{prefix}::{sub_pref}" if (prefix and sub_pref) else (sub_pref or prefix)
            out: list[tuple[str, str, int]] = []
            for item in _split_top_commas(inner):
                out.extend(_expand(item, full_pref))
            return out
        al = ""
        m_as = re.match(r"^(.+?)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)$", expr)
        if m_as:
            expr = m_as.group(1).strip()
            al = m_as.group(2).strip()
        if expr == "self":
            full = prefix
        elif expr == "*":
            full = f"{prefix}::*" if prefix else "*"
            return [(full, "", 1)]
        else:
            full = f"{prefix}::{expr}" if prefix else expr
        if not full:
            return []
        is_wc = 1 if full.endswith("::*") or full == "*" else 0
        return [(full, al, is_wc)]

    return _expand(body, "")


def _extract_generic_ts(src: bytes, text: str, lang: str, root: Any, matches: list[Any], nodes: list[RawNode], imports: list[RawImport], raw_edges: list[RawEdge], rel_path: str = "") -> str:
    """Extractor for C#, Kotlin, Rust, Go, Lua, JSON."""
    all_caps: dict[str, list[Any]] = collections.defaultdict(list)
    for _, cap_map in matches:
        for cname, nlist in cap_map.items():
            all_caps[cname].extend(nlist)

    pkg = ""
    if lang == "json":
        # Extract top-level keys + Shader JSON_CONFIGURES_SHADER & Mixin MIXIN_REGISTERS edges
        key_lines: dict[str, int] = {}
        for pn in all_caps["pair"]:
            if pn.parent and pn.parent.parent and pn.parent.parent.type == "document":
                kn = pn.child_by_field_name("key")
                if not kn:
                    continue
                kname = _node_text(src, kn).strip().strip('"')
                ln = pn.start_point[0] + 1
                key_lines[kname] = ln
                nodes.append(RawNode(
                    temp_idx=len(nodes),
                    kind="key",
                    name=kname,
                    qualname=kname,
                    parent_idx=None,
                    signature=_clean_ws(_node_text(src, pn), 120),
                    return_type="",
                    modifiers="",
                    start_line=ln,
                    end_line=pn.end_point[0] + 1,
                    start_byte=pn.start_byte,
                    end_byte=pn.end_byte,
                    body_sha1=_extract_body_sha1(src, pn.start_byte, pn.end_byte),
                ))
        _extract_json_semantic_edges(text, rel_path, key_lines, raw_edges)
        return pkg

    local_types: dict[int, dict[str, str]] = {}
    local_var_names: dict[int, set[str]] = collections.defaultdict(set)
    class_field_names: dict[int, set[str]] = collections.defaultdict(set)
    class_field_names_by_cls: dict[str, set[str]] = collections.defaultdict(set)
    class_field_types: dict[int, dict[str, str]] = {}
    go_method_recv: dict[int, tuple[str, str]] = {}

    for pn in all_caps["pkg"] + all_caps["ns_def"]:
        txt = _node_text(src, pn)
        m = re.search(r"(?:package|namespace)\s+([A-Za-z0-9_.$]+)", txt)
        if m:
            pkg = m.group(1)

    if lang == "rust":
        for mn in all_caps["mod_def"]:
            # External module declaration `mod foo;` (no inline declaration_list body)
            has_body = any(ch.type == "declaration_list" for ch in mn.children)
            if not has_body:
                nm_n = mn.child_by_field_name("name")
                if nm_n:
                    m_nm = _node_text(src, nm_n).strip()
                    if m_nm:
                        imports.append(RawImport(f"mod::{m_nm}", m_nm, m_nm, 0, 0, mn.start_point[0] + 1))

    for in_node in all_caps["imp"]:
        txt = _node_text(src, in_node).strip().rstrip(";")
        ln = in_node.start_point[0] + 1
        if lang == "rust":
            for full_p, al, is_wc in _flatten_rust_use(txt):
                clean_p = full_p[:-3] if full_p.endswith("::*") else full_p
                imp_nm = clean_p.split("::")[-1] if clean_p else ""
                imports.append(RawImport(full_p, imp_nm, al, is_wc, 0, ln))
            continue
        if lang == "go":
            name_n = in_node.child_by_field_name("name")
            path_n = in_node.child_by_field_name("path")
            al = _node_text(src, name_n).strip() if name_n else ""
            if al in (".", "_"):
                al = ""
            raw_i = _node_text(src, path_n).strip().strip('"`') if path_n else re.sub(r'^import\s+', '', txt).strip().strip('"`')
            if raw_i:
                imp_nm = raw_i.rstrip("/").split("/")[-1]
                imports.append(RawImport(raw_i, imp_nm, al, 0, 0, ln))
            continue
        raw_i = re.sub(r"^(?:using|import|use)\s+", "", txt).strip().strip('"')
        if raw_i:
            imp_nm = re.split(r"[./:\\]", raw_i.rstrip("*"))[-1]
            imports.append(RawImport(raw_i, imp_nm, "", 1 if "*" in raw_i else 0, 0, ln))

    # Types & impls
    type_idx_by_name: dict[str, int] = {}
    for tn in sorted(all_caps["type_def"] + all_caps["impl_def"], key=lambda n: n.start_byte):
        if tn.type == "impl_item":
            nm_n = tn.child_by_field_name("type")
        else:
            nm_n = tn.child_by_field_name("name") or tn.child_by_field_name("type")
        if not nm_n:
            # Kotlin / C# fallback: first identifier child
            for ch in tn.children:
                if ch.type in ("identifier", "type_identifier", "simple_identifier"):
                    nm_n = ch
                    break
        if not nm_n:
            continue
        name = _normalize_type_name(_node_text(src, nm_n)) or _node_text(src, nm_n).strip()
        if not name:
            continue
        parent = _find_enclosing_node(nodes, tn.start_byte, container_only=True)
        qual = f"{parent.qualname}.{name}" if parent else (f"{pkg}.{name}" if pkg else name)
        if tn.type == "type_spec" and lang == "go":
            ty_ch = tn.child_by_field_name("type")
            if ty_ch is not None and ty_ch.type == "interface_type":
                kind = "interface"
            elif ty_ch is not None and ty_ch.type == "struct_type":
                kind = "struct"
            else:
                kind = "type"
        else:
            kind = "impl" if tn.type == "impl_item" else (
                "interface" if "interface" in tn.type else (
                    "trait" if "trait" in tn.type else (
                        "enum" if "enum" in tn.type else (
                            "struct" if "struct" in tn.type else "class"
                        )
                    )
                )
            )
        meta_t: dict[str, Any] = {}
        tr_nm = ""
        if tn.type == "impl_item":
            meta_t["impl_for"] = name
            tr_n = tn.child_by_field_name("trait")
            if tr_n:
                tr_nm = _normalize_type_name(_node_text(src, tr_n))
                if tr_nm:
                    meta_t["impl_trait"] = tr_nm
        rn = RawNode(
            temp_idx=len(nodes),
            kind=kind,
            name=name,
            qualname=qual,
            parent_idx=parent.temp_idx if parent else None,
            signature=_clean_ws(_node_text(src, tn).split("{", 1)[0], 160),
            return_type=name,
            modifiers="",
            start_line=tn.start_point[0] + 1,
            end_line=tn.end_point[0] + 1,
            start_byte=tn.start_byte,
            end_byte=tn.end_byte,
            body_sha1=_extract_body_sha1(src, tn.start_byte, tn.end_byte),
            meta=meta_t,
        )
        nodes.append(rn)
        if kind != "impl" and name not in type_idx_by_name:
            type_idx_by_name[name] = rn.temp_idx
        if tn.type == "impl_item":
            if tr_nm:
                raw_edges.append(RawEdge(rn.temp_idx, "IMPLEMENTS", tr_nm, name, "", tn.start_point[0] + 1, meta={"impl_for": name}))
                if name in type_idx_by_name:
                    raw_edges.append(RawEdge(type_idx_by_name[name], "IMPLEMENTS", tr_nm, name, "", tn.start_point[0] + 1, meta={"via_impl": True}))
        else:
            for ch in tn.children:
                if ch.type in ("base_list", "delegation_specifiers"):
                    btxt = _node_text(src, ch).lstrip(":")
                    for part in re.split(r",(?![^<>()]*[>)])", btxt):
                        bnm = _normalize_type_name(part.split("(")[0])
                        if bnm:
                            raw_edges.append(RawEdge(rn.temp_idx, "INHERITS", bnm, "", "", ch.start_point[0] + 1))

    # Go interface method specs (`method_elem`)
    if lang == "go":
        for imn in sorted(all_caps["iface_m"], key=lambda n: n.start_byte):
            parent = _find_enclosing_node(nodes, imn.start_byte, container_only=True)
            if not parent or parent.kind != "interface":
                continue
            nm_n = imn.child_by_field_name("name")
            if not nm_n:
                for ch in imn.children:
                    if ch.type in ("field_identifier", "identifier"):
                        nm_n = ch
                        break
            if not nm_n:
                continue
            mname = _node_text(src, nm_n).strip()
            if not mname:
                continue
            ret_n = imn.child_by_field_name("result")
            ret_t = _normalize_type_name(_node_text(src, ret_n)) if ret_n else ""
            nodes.append(RawNode(
                temp_idx=len(nodes),
                kind="method",
                name=mname,
                qualname=f"{parent.qualname}.{mname}",
                parent_idx=parent.temp_idx,
                signature=_clean_ws(_node_text(src, imn), 140),
                return_type=ret_t,
                modifiers="",
                start_line=imn.start_point[0] + 1,
                end_line=imn.end_point[0] + 1,
                start_byte=imn.start_byte,
                end_byte=imn.end_byte,
                body_sha1=_extract_body_sha1(src, imn.start_byte, imn.end_byte),
                meta={"is_decl": True},
            ))

    # Functions, methods, macros
    for fn in sorted(all_caps["fn_def"] + all_caps["ctor_def"] + all_caps["macro_def"], key=lambda n: n.start_byte):
        nm_n = fn.child_by_field_name("name")
        if not nm_n:
            for ch in fn.children:
                if ch.type in ("identifier", "simple_identifier", "field_identifier"):
                    nm_n = ch
                    break
        if not nm_n:
            continue
        raw_nm = _node_text(src, nm_n).strip()
        name = re.split(r"[:.]", raw_nm)[-1]
        parent = _find_enclosing_node(nodes, fn.start_byte, container_only=True)
        # Go method receiver `(a *A)`
        go_recv_var, go_recv_type = "", ""
        if lang == "go" and fn.type == "method_declaration":
            recv_n = fn.child_by_field_name("receiver")
            if recv_n:
                for pdecl in recv_n.children:
                    if pdecl.type == "parameter_declaration":
                        rn_id = pdecl.child_by_field_name("name")
                        rn_ty = pdecl.child_by_field_name("type")
                        if rn_ty:
                            go_recv_type = _normalize_type_name(_node_text(src, rn_ty))
                            if rn_id:
                                go_recv_var = _node_text(src, rn_id).strip()
                            break
        resolved_parent_idx = parent.temp_idx if parent else (type_idx_by_name.get(go_recv_type) if go_recv_type else None)
        if parent:
            qual = f"{parent.qualname}.{name}"
        elif go_recv_type:
            qual = f"{pkg}.{go_recv_type}.{name}" if pkg else f"{go_recv_type}.{name}"
        else:
            qual = (f"{pkg}.{name}" if (pkg and lang == "go") else (raw_nm if raw_nm else name))
        ret_n = fn.child_by_field_name("return_type") or fn.child_by_field_name("type") or fn.child_by_field_name("result")
        ret_type = _normalize_type_name(_node_text(src, ret_n)) if ret_n else ""
        kind = "macro" if fn.type == "macro_definition" else ("constructor" if fn.type == "constructor_declaration" else ("method" if (parent or go_recv_type or fn.type == "function_signature_item") else "function"))
        fn_meta: dict[str, Any] = {}
        if fn.type == "function_signature_item":
            fn_meta["is_decl"] = True
        if go_recv_type:
            fn_meta["go_receiver_type"] = go_recv_type
        fn_rn = RawNode(
            temp_idx=len(nodes),
            kind=kind,
            name=name,
            qualname=qual,
            parent_idx=resolved_parent_idx,
            signature=_clean_ws(_node_text(src, fn).split("{", 1)[0], 160),
            return_type=ret_type,
            modifiers="",
            start_line=fn.start_point[0] + 1,
            end_line=fn.end_point[0] + 1,
            start_byte=fn.start_byte,
            end_byte=fn.end_byte,
            body_sha1=_extract_body_sha1(src, fn.start_byte, fn.end_byte),
            meta=fn_meta,
        )
        nodes.append(fn_rn)
        if go_recv_var and go_recv_type:
            go_method_recv[fn_rn.temp_idx] = (go_recv_var, go_recv_type)
            local_types.setdefault(fn_rn.temp_idx, {})[go_recv_var] = go_recv_type

    # Fields / properties (C#, Kotlin, Rust, Go)
    for fd in all_caps["field_def"]:
        parent = _find_enclosing_node(nodes, fd.start_byte, container_only=True)
        nm_n = fd.child_by_field_name("name")
        ty_n = fd.child_by_field_name("type")
        if not nm_n:
            for ch in fd.children:
                if ch.type == "variable_declaration":
                    for vc in ch.children:
                        if vc.type == "variable_declarator":
                            nm_n = vc.child_by_field_name("name") or (vc.children[0] if vc.children else None)
                            break
                        if vc.type in ("identifier", "simple_identifier") and nm_n is None:
                            nm_n = vc
                        elif vc.type in ("user_type", "nullable_type") and ty_n is None:
                            ty_n = vc
        if parent and nm_n:
            fname = _node_text(src, nm_n).strip()
            ftype = _normalize_type_name(_node_text(src, ty_n)) if ty_n else ""
            if fname:
                class_field_names[parent.temp_idx].add(fname)
                class_field_names_by_cls[parent.name].add(fname)
                if ftype:
                    class_field_types.setdefault(parent.temp_idx, {})[fname] = ftype
                nodes.append(RawNode(
                    temp_idx=len(nodes),
                    kind="field",
                    name=fname,
                    qualname=f"{parent.qualname}.{fname}",
                    parent_idx=parent.temp_idx,
                    signature=_clean_ws(_node_text(src, fd), 120),
                    return_type=ftype,
                    modifiers="",
                    start_line=fd.start_point[0] + 1,
                    end_line=fd.end_point[0] + 1,
                    start_byte=fd.start_byte,
                    end_byte=fd.end_byte,
                    body_sha1=_extract_body_sha1(src, fd.start_byte, fd.end_byte),
                ))

    # Parameters & local vars (C#, Rust, Go)
    for pn in all_caps["param_var"]:
        enc = _find_enclosing_node(nodes, pn.start_byte)
        if not enc:
            continue
        nm_n = pn.child_by_field_name("name") or pn.child_by_field_name("pattern")
        ty_n = pn.child_by_field_name("type")
        if nm_n:
            vnm = _node_text(src, nm_n).strip().lstrip("&mut ").strip()
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", vnm):
                local_var_names[enc.temp_idx].add(vnm)
                if ty_n:
                    tnm = _normalize_type_name(_node_text(src, ty_n))
                    if tnm:
                        local_types.setdefault(enc.temp_idx, {})[vnm] = tnm

    for lv in all_caps["local_var"]:
        enc = _find_enclosing_node(nodes, lv.start_byte)
        if not enc:
            continue
        if lang == "rust" and lv.type == "let_declaration":
            pat_n = lv.child_by_field_name("pattern")
            ty_n = lv.child_by_field_name("type")
            val_n = lv.child_by_field_name("value")
            if pat_n:
                vnm = re.sub(r"^mut\s+", "", _node_text(src, pat_n).strip()).strip()
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", vnm):
                    local_var_names[enc.temp_idx].add(vnm)
                    tnm = _normalize_type_name(_node_text(src, ty_n)) if ty_n else ""
                    if not tnm and val_n:
                        vtxt = _node_text(src, val_n).strip()
                        m_ctor = re.match(r"^([A-Za-z_][A-Za-z0-9_:]*)::(?:new|default|from|create|build)\s*\(", vtxt)
                        if m_ctor:
                            tnm = _normalize_type_name(m_ctor.group(1))
                        else:
                            m_lit = re.match(r"^([A-Z][A-Za-z0-9_]*)\s*\{", vtxt)
                            if m_lit:
                                tnm = m_lit.group(1)
                    if tnm:
                        local_types.setdefault(enc.temp_idx, {})[vnm] = tnm
            continue
        if lang == "go" and lv.type == "short_var_declaration":
            left_n = lv.child_by_field_name("left")
            right_n = lv.child_by_field_name("right")
            if left_n and right_n:
                ltxt = _node_text(src, left_n).split(",")[0].strip()
                rtxt = _node_text(src, right_n).strip()
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", ltxt):
                    local_var_names[enc.temp_idx].add(ltxt)
                    m_comp = re.match(r"^&?([A-Za-z_][A-Za-z0-9_.]*)\s*\{", rtxt)
                    if m_comp:
                        tnm = _normalize_type_name(m_comp.group(1))
                        if tnm:
                            local_types.setdefault(enc.temp_idx, {})[ltxt] = tnm
            continue
        for ch in lv.children:
            if ch.type == "variable_declaration":
                ty_n = ch.child_by_field_name("type")
                tnm = _normalize_type_name(_node_text(src, ty_n)) if ty_n else ""
                for vc in ch.children:
                    if vc.type == "variable_declarator":
                        nm_n = vc.child_by_field_name("name") or (vc.children[0] if vc.children else None)
                        if nm_n:
                            vnm = _node_text(src, nm_n).strip()
                            local_var_names[enc.temp_idx].add(vnm)
                            if tnm and tnm != "var":
                                local_types.setdefault(enc.temp_idx, {})[vnm] = tnm

    # Field Writes & Resets (C#, Rust, Go, Kotlin)
    for an in all_caps["assign"]:
        enc = _find_enclosing_node(nodes, an.start_byte)
        if enc is None:
            continue
        enc_idx = enc.temp_idx
        cls_idx = enc.parent_idx if enc.kind in ("method", "constructor", "function") else (enc_idx if enc.kind in ("class", "struct", "impl") else None)
        cls_nm = nodes[cls_idx].name if cls_idx is not None else go_method_recv.get(enc_idx, ("", ""))[1]
        left = an.child_by_field_name("left")
        right = an.child_by_field_name("right")
        op_n = an.child_by_field_name("operator")
        op_txt = "+=" if an.type == "compound_assignment_expr" else (_node_text(src, op_n).strip() if op_n else "=")
        if not left:
            continue
        # Go assignment_statement wraps LHS/RHS in expression_list
        pairs: list[tuple[Any, Any]] = []
        if left.type == "expression_list":
            l_items = [c for c in left.children if c.is_named]
            r_items = [c for c in right.children if c.is_named] if (right and right.type == "expression_list") else ([right] if right else [])
            for idx_p, li in enumerate(l_items):
                ri = r_items[idx_p] if idx_p < len(r_items) else None
                pairs.append((li, ri))
        else:
            pairs.append((left, right))

        for lnode, rnode in pairs:
            lhs_txt = _clean_ws(_node_text(src, lnode), 120)
            rhs_txt = _clean_ws(_node_text(src, rnode), 120) if rnode else ""
            fname = ""
            recv = ""
            hint = ""
            if re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)$", lhs_txt):
                recv, fname = lhs_txt.split(".", 1)
                if recv in ("this", "self"):
                    if cls_nm:
                        hint = cls_nm
                elif lang == "go" and enc_idx in go_method_recv and recv == go_method_recv[enc_idx][0]:
                    hint = go_method_recv[enc_idx][1]
                else:
                    hint = local_types.get(enc_idx, {}).get(recv, "")
                    if not hint and cls_idx is not None:
                        hint = class_field_types.get(cls_idx, {}).get(recv, "")
            elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", lhs_txt):
                known_flds = class_field_names.get(cls_idx, set()) if cls_idx is not None else class_field_names_by_cls.get(cls_nm, set())
                if lhs_txt in known_flds and lhs_txt not in local_var_names.get(enc_idx, set()):
                    fname = lhs_txt
                    recv = "this"
                    if cls_nm:
                        hint = cls_nm
            if fname:
                ekind = "RESETS_FIELD" if _is_reset_rhs(rhs_txt, op_txt) else "WRITES_FIELD"
                raw_edges.append(RawEdge(
                    src_node_idx=enc_idx,
                    kind=ekind,
                    raw_target=fname,
                    receiver=recv,
                    receiver_type_hint=hint,
                    line=an.start_point[0] + 1,
                    meta={"rhs_preview": rhs_txt, "lhs": lhs_txt},
                ))

    # Calls (+ Rust scoped_identifier callbacks)
    for cn in all_caps["call"]:
        fn_n = cn.child_by_field_name("function") or cn.child_by_field_name("name") or (cn.children[0] if cn.children else None)
        if not fn_n:
            continue
        ftxt = _clean_ws(_node_text(src, fn_n), 120)
        if not ftxt:
            continue
        if lang == "lua" and ftxt == "require":
            m = _QUOTED_STR_RE.search(_node_text(src, cn).replace("'", '"'))
            if m:
                imports.append(RawImport(m.group(1), m.group(1).split(".")[-1], "", 0, 0, cn.start_point[0] + 1))
            continue
        sep_match = re.match(r"^(.+?)(?:\.|::|:)([A-Za-z_][A-Za-z0-9_]*)$", ftxt)
        if sep_match:
            recv, callee = sep_match.group(1).strip(), sep_match.group(2).strip()
        elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", ftxt):
            recv, callee = "", ftxt
        else:
            continue
        enc = _find_enclosing_node(nodes, cn.start_byte)
        enc_idx = enc.temp_idx if enc else None
        cls_idx = enc.parent_idx if (enc and enc.kind in ("method", "constructor", "function")) else None
        if recv and (callee in _COLLECTION_RESET_METHODS or callee in _COLLECTION_MUTATE_METHODS):
            cls_nm = nodes[cls_idx].name if cls_idx is not None else go_method_recv.get(enc_idx, ("", ""))[1]
            known_flds = class_field_names.get(cls_idx, set()) if cls_idx is not None else class_field_names_by_cls.get(cls_nm, set())
            _extract_collection_field_mutation(
                callee, recv, enc_idx, cls_idx,
                known_flds,
                local_var_names.get(enc_idx, set()) if enc_idx is not None else set(),
                local_types.get(enc_idx, {}) if enc_idx is not None else {},
                class_field_types.get(cls_idx, {}) if cls_idx is not None else {},
                cn.start_point[0] + 1, raw_edges,
            )
        call_hint = ""
        if recv:
            base = re.split(r"(?:\.|::)", recv)[0].strip("*&() ")
            if base in ("this", "self") and "." in recv and cls_idx is not None:
                fld = recv.split(".", 1)[1].split(".")[0]
                call_hint = class_field_types.get(cls_idx, {}).get(fld, "")
            elif base not in ("this", "self", "super") and "." not in recv and "::" not in recv and "(" not in recv:
                if enc_idx is not None:
                    call_hint = local_types.get(enc_idx, {}).get(base, "")
                if not call_hint and cls_idx is not None:
                    call_hint = class_field_types.get(cls_idx, {}).get(base, "")
        raw_edges.append(RawEdge(enc_idx, "CALLS", callee, recv, call_hint, cn.start_point[0] + 1))

        # Rust scoped_identifier callback arguments (e.g. `register(MyPass::helper)` / `spawn(net::on_frame)`)
        if lang == "rust":
            args_n = cn.child_by_field_name("arguments")
            if args_n:
                for arg in args_n.children:
                    if arg.type == "scoped_identifier":
                        atxt = _clean_ws(_node_text(src, arg), 120)
                        if "::" in atxt:
                            a_lhs, a_rhs = atxt.rsplit("::", 1)
                            a_lhs, a_rhs = a_lhs.strip(), a_rhs.strip()
                            if a_lhs and a_rhs and a_rhs not in EXTERNAL_BUILTIN_FUNCS:
                                raw_edges.append(RawEdge(
                                    enc_idx, "CALLS", a_rhs, a_lhs, "", arg.start_point[0] + 1,
                                    meta={"ref_kind": "method_ref"},
                                ))

    for nc in all_caps["new_call"]:
        ty_n = nc.child_by_field_name("type")
        if ty_n:
            tnm = _normalize_type_name(_node_text(src, ty_n))
            if tnm:
                enc = _find_enclosing_node(nodes, nc.start_byte)
                raw_edges.append(RawEdge(enc.temp_idx if enc else None, "CALLS", tnm, "", "", nc.start_point[0] + 1, meta={"is_new": True}))

    # Unary ++ / -- updates (C# / Go WRITES_FIELD) + selective AST READS_FIELD (C# / Rust / Go)
    if lang in ("c_sharp", "rust", "go"):
        gen_skip_spans: set[tuple[int, int]] = set()
        for an in all_caps["assign"]:
            ln_n = an.child_by_field_name("left") or (an.children[0] if an.children else None)
            if ln_n is not None:
                gen_skip_spans.add((ln_n.start_byte, ln_n.end_byte))
                if ln_n.type == "expression_list":
                    for ch in ln_n.children:
                        if ch.is_named:
                            gen_skip_spans.add((ch.start_byte, ch.end_byte))
        for cn in all_caps["call"]:
            fn_n = cn.child_by_field_name("function") or cn.child_by_field_name("name") or (cn.children[0] if cn.children else None)
            if fn_n is not None:
                gen_skip_spans.add((fn_n.start_byte, fn_n.end_byte))
                ftxt_c = _clean_ws(_node_text(src, fn_n), 120)
                m_mut = re.match(r"^(.+?)\.([A-Za-z_][A-Za-z0-9_]*)$", ftxt_c)
                if m_mut and m_mut.group(2) in (_COLLECTION_RESET_METHODS | _COLLECTION_MUTATE_METHODS):
                    for ch in fn_n.children:
                        if ch.is_named and ch.type in ("member_access_expression", "field_expression", "selector_expression"):
                            gen_skip_spans.add((ch.start_byte, ch.end_byte))

        for un in all_caps["upd"]:
            u_txt = _clean_ws(_node_text(src, un), 120)
            op_s = "++" if "++" in u_txt else ("--" if "--" in u_txt else "")
            if not op_s:
                continue
            tgt_n = next((c for c in un.children if c.is_named), None)
            if tgt_n is None:
                continue
            gen_skip_spans.add((tgt_n.start_byte, tgt_n.end_byte))
            enc = _find_enclosing_node(nodes, un.start_byte)
            if enc is None:
                continue
            enc_idx = enc.temp_idx
            cls_idx = enc.parent_idx if enc.kind in ("method", "constructor") else (enc_idx if enc.kind in ("class", "struct", "record") else None)
            cls_nm = nodes[cls_idx].name if cls_idx is not None else go_method_recv.get(enc_idx, ("", ""))[1]
            t_txt = _clean_ws(_node_text(src, tgt_n), 120)
            fname, recv, hint = "", "", ""
            if re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)$", t_txt):
                recv, fname = t_txt.split(".", 1)
                if recv in ("this", "self") and cls_nm:
                    hint = cls_nm
                elif lang == "go" and enc_idx in go_method_recv and recv == go_method_recv[enc_idx][0]:
                    hint = go_method_recv[enc_idx][1]
                else:
                    hint = local_types.get(enc_idx, {}).get(recv, "") or (class_field_types.get(cls_idx, {}).get(recv, "") if cls_idx is not None else "")
            elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", t_txt):
                known_flds = class_field_names.get(cls_idx, set()) if cls_idx is not None else class_field_names_by_cls.get(cls_nm, set())
                if t_txt in known_flds and t_txt not in local_var_names.get(enc_idx, set()):
                    fname, recv, hint = t_txt, "this", cls_nm
            if fname:
                raw_edges.append(RawEdge(
                    enc_idx, "WRITES_FIELD", fname, recv, hint, un.start_point[0] + 1,
                    meta={"rhs_preview": op_s, "lhs": t_txt},
                ))

        seen_gen_reads: set[tuple[Optional[int], str, str, int]] = set()
        for fa in all_caps["fld_acc"]:
            if len(seen_gen_reads) >= MAX_READS_FIELD_PER_FILE * 2:
                break
            if (fa.start_byte, fa.end_byte) in gen_skip_spans:
                continue
            ftxt = _clean_ws(_node_text(src, fa), 120)
            m_fa = re.match(r"^([A-Za-z_][A-Za-z0-9_.]*)\.([A-Za-z_][A-Za-z0-9_]*)$", ftxt)
            if not m_fa:
                continue
            recv, fname = m_fa.group(1).strip(), m_fa.group(2).strip()
            if not fname or not recv or recv in EXTERNAL_COMMON_RECEIVERS or "(" in recv:
                continue
            enc = _find_enclosing_node(nodes, fa.start_byte)
            if enc is None:
                continue
            enc_idx = enc.temp_idx
            cls_idx = enc.parent_idx if enc.kind in ("method", "constructor", "function") else (enc_idx if enc.kind in ("class", "struct", "record") else None)
            cls_nm = nodes[cls_idx].name if cls_idx is not None else go_method_recv.get(enc_idx, ("", ""))[1]
            ln = fa.start_point[0] + 1
            rk = (enc_idx, fname, recv, ln)
            if rk in seen_gen_reads:
                continue
            seen_gen_reads.add(rk)
            hint = ""
            if recv in ("this", "self") and cls_nm:
                hint = cls_nm
            elif lang == "go" and enc_idx in go_method_recv and recv == go_method_recv[enc_idx][0]:
                hint = go_method_recv[enc_idx][1]
            elif "." not in recv:
                hint = local_types.get(enc_idx, {}).get(recv, "") or (class_field_types.get(cls_idx, {}).get(recv, "") if cls_idx is not None else "")
            raw_edges.append(RawEdge(
                enc_idx, "READS_FIELD", fname, recv, hint, ln,
                meta={"expr": ftxt},
            ))

    return pkg


_FALLBACK_CALL_KEYWORDS = frozenset({
    "if", "else", "elif", "for", "foreach", "while", "do", "switch", "case", "default",
    "catch", "except", "try", "finally", "with", "synchronized", "lock", "using",
    "return", "yield", "await", "throw", "raise", "break", "continue", "goto",
    "sizeof", "typeof", "alignof", "decltype", "offsetof", "delete", "free",
    "new", "super", "this", "self", "cls", "match", "loop", "select", "defer", "go",
    "chan", "range", "make", "len", "cap", "append", "copy", "close", "delete",
    "defined", "layout", "location", "binding", "set", "std140", "std430", "push_constant",
    "class", "struct", "union", "interface", "enum", "record", "trait", "impl",
    "fn", "func", "function", "def", "lambda", "proc", "sub", "method",
    "void", "int", "uint", "long", "short", "byte", "char", "float", "double", "bool", "boolean",
    "string", "auto", "var", "let", "const", "val", "mut", "pub", "static", "final",
    "public", "private", "protected", "internal", "virtual", "override", "abstract", "sealed",
    "inline", "constexpr", "noexcept", "explicit", "extern", "friend", "template", "typename",
    "namespace", "package", "import", "export", "from", "extends", "implements", "where",
    "async", "unsafe", "operator", "require", "assert", "static_assert",
    "vec2", "vec3", "vec4", "ivec2", "ivec3", "ivec4", "uvec2", "uvec3", "uvec4",
    "bvec2", "bvec3", "bvec4", "dvec2", "dvec3", "dvec4", "mat2", "mat3", "mat4",
    "static_cast", "dynamic_cast", "reinterpret_cast", "const_cast",
})

_FALLBACK_CALL_RE = re.compile(
    r"(?<![@A-Za-z0-9_#])"
    r"((?:[A-Za-z_][A-Za-z0-9_]*(?:\s*(?:\.|->|::)\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*(?:\.|->|::)\s*)?"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
_FALLBACK_NEW_RE = re.compile(r"\bnew\s+([A-Za-z_][A-Za-z0-9_.$]*)\s*(?:<[^>()]*>)?\s*\(")
_FALLBACK_JAVA_MREF_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_.]*)\s*::\s*(?:<[^>]*>\s*)?([A-Za-z_][A-Za-z0-9_]*)\b"
)
_FALLBACK_DECL_PREFIX_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|final|abstract|virtual|override|inline|constexpr|async|export|default|pub(?:\([^)]*\))?|extern|unsafe|synchronized|native|strictfp)\s+)*"
    r"(?:fn|func|function|def|class|interface|struct|enum|trait|impl|record)\b"
)


def _ast_unparse_safe(node: Optional[ast.AST]) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _extract_python_stdlib_ast(
    text: str,
    nodes: list[RawNode],
    imports: list[RawImport],
    raw_edges: list[RawEdge],
) -> bool:
    """High-precision Python stdlib ast.parse() extractor (~99% parity with Tree-sitter on Python 3.10-3.14)."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False

    lines = text.splitlines()

    def _span_body(s_ln: int, e_ln: int) -> str:
        s_i = max(0, s_ln - 1)
        e_i = min(len(lines), max(e_ln, s_ln))
        return "\n".join(lines[s_i:e_i])

    def _line_sig(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return _clean_ws(lines[lineno - 1].rstrip(":"), 160)
        return ""

    def _infer_rhs_type(val_node: Optional[ast.AST], ann_node: Optional[ast.AST] = None) -> str:
        if ann_node is not None:
            tnm = _normalize_type_name(_ast_unparse_safe(ann_node))
            if tnm:
                return tnm
        if isinstance(val_node, ast.Call):
            ftxt = _ast_unparse_safe(val_node.func).strip()
            last_seg = ftxt.split(".")[-1]
            if last_seg and last_seg[0].isupper() and last_seg not in EXTERNAL_COMMON_TYPES:
                return last_seg
        return ""

    local_types: dict[int, dict[str, str]] = {}
    local_var_names: dict[int, set[str]] = collections.defaultdict(set)
    class_field_types: dict[int, dict[str, str]] = {}
    class_field_nodes: dict[int, set[str]] = collections.defaultdict(set)
    ast_to_idx: dict[int, int] = {}
    py_ast_skip_attr_ids: set[int] = set()
    seen_py_ast_reads: set[tuple[Optional[int], str, str, int]] = set()

    # Pass 1: Collect imports, classes, functions/methods, constants, fields, and type hints
    def _collect_defs(stmts: list[ast.stmt], parent_idx: Optional[int], parent_qual: str, parent_kind: str) -> None:
        for st in stmts:
            if isinstance(st, ast.Import):
                for alias in st.names:
                    nm = alias.name
                    al = alias.asname or nm.split(".")[0]
                    imports.append(RawImport(nm, nm.split(".")[-1], al, 0, 0, st.lineno))
            elif isinstance(st, ast.ImportFrom):
                dots = "." * int(st.level or 0)
                mod = f"{dots}{st.module or ''}"
                for alias in st.names:
                    if alias.name == "*":
                        imports.append(RawImport(mod, "*", "", 1, 0, st.lineno))
                    else:
                        full = f"{mod}.{alias.name}" if (mod and not mod.endswith(".")) else f"{mod}{alias.name}"
                        imports.append(RawImport(full, alias.name, alias.asname or "", 0, 0, st.lineno))
            elif isinstance(st, ast.ClassDef):
                dec_start = min([st.lineno] + [getattr(d, "lineno", st.lineno) for d in st.decorator_list])
                end_ln = int(getattr(st, "end_lineno", st.lineno) or st.lineno)
                qual = f"{parent_qual}.{st.name}" if parent_qual else st.name
                rn = RawNode(
                    temp_idx=len(nodes),
                    kind="class",
                    name=st.name,
                    qualname=qual,
                    parent_idx=parent_idx,
                    signature=_line_sig(st.lineno) or f"class {st.name}",
                    return_type=st.name,
                    modifiers="",
                    start_line=dec_start,
                    end_line=end_ln,
                    start_byte=0,
                    end_byte=0,
                    body_sha1=ace_common.sha1_text_normalized(_span_body(dec_start, end_ln)),
                )
                nodes.append(rn)
                ast_to_idx[id(st)] = rn.temp_idx
                for b in st.bases:
                    bnm = _normalize_type_name(_ast_unparse_safe(b))
                    if bnm and bnm not in ("object", "ABC", "Enum", "IntEnum", "Protocol"):
                        raw_edges.append(RawEdge(rn.temp_idx, "INHERITS", bnm, "", "", getattr(b, "lineno", st.lineno)))
                _collect_defs(st.body, rn.temp_idx, qual, "class")
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                dec_start = min([st.lineno] + [getattr(d, "lineno", st.lineno) for d in st.decorator_list])
                end_ln = int(getattr(st, "end_lineno", st.lineno) or st.lineno)
                is_method = parent_kind == "class"
                qual = f"{parent_qual}.{st.name}" if parent_qual else st.name
                ret_t = _normalize_type_name(_ast_unparse_safe(st.returns)) if st.returns else ""
                rn = RawNode(
                    temp_idx=len(nodes),
                    kind="method" if is_method else "function",
                    name=st.name,
                    qualname=qual,
                    parent_idx=parent_idx,
                    signature=_line_sig(st.lineno) or f"def {st.name}(...)",
                    return_type=ret_t,
                    modifiers="async" if isinstance(st, ast.AsyncFunctionDef) else "",
                    start_line=dec_start,
                    end_line=end_ln,
                    start_byte=0,
                    end_byte=0,
                    body_sha1=ace_common.sha1_text_normalized(_span_body(dec_start, end_ln)),
                )
                nodes.append(rn)
                ast_to_idx[id(st)] = rn.temp_idx
                all_args = list(st.args.posonlyargs) + list(st.args.args) + list(st.args.kwonlyargs)
                if st.args.vararg:
                    all_args.append(st.args.vararg)
                if st.args.kwarg:
                    all_args.append(st.args.kwarg)
                for a in all_args:
                    local_var_names[rn.temp_idx].add(a.arg)
                    if a.annotation is not None:
                        tnm = _normalize_type_name(_ast_unparse_safe(a.annotation))
                        if tnm:
                            local_types.setdefault(rn.temp_idx, {})[a.arg] = tnm
                _collect_defs(st.body, rn.temp_idx, qual, "function")
            elif parent_idx is None and isinstance(st, (ast.Assign, ast.AnnAssign)):
                targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                ann = st.annotation if isinstance(st, ast.AnnAssign) else None
                inferred = _infer_rhs_type(st.value, ann)
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and _PY_UPPER_CONST_RE.match(tgt.id):
                        end_ln = int(getattr(st, "end_lineno", st.lineno) or st.lineno)
                        nodes.append(RawNode(
                            temp_idx=len(nodes),
                            kind="constant",
                            name=tgt.id,
                            qualname=tgt.id,
                            parent_idx=None,
                            signature=_line_sig(st.lineno),
                            return_type=inferred,
                            modifiers="",
                            start_line=st.lineno,
                            end_line=end_ln,
                            start_byte=0,
                            end_byte=0,
                            body_sha1=ace_common.sha1_text_normalized(_span_body(st.lineno, end_ln)),
                        ))
            elif parent_kind == "class" and parent_idx is not None and isinstance(st, (ast.Assign, ast.AnnAssign)):
                targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                ann = st.annotation if isinstance(st, ast.AnnAssign) else None
                inferred = _infer_rhs_type(st.value, ann)
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in class_field_nodes[parent_idx]:
                        class_field_nodes[parent_idx].add(tgt.id)
                        if inferred:
                            class_field_types.setdefault(parent_idx, {})[tgt.id] = inferred
                        end_ln = int(getattr(st, "end_lineno", st.lineno) or st.lineno)
                        nodes.append(RawNode(
                            temp_idx=len(nodes),
                            kind="field",
                            name=tgt.id,
                            qualname=f"{parent_qual}.{tgt.id}",
                            parent_idx=parent_idx,
                            signature=_line_sig(st.lineno),
                            return_type=inferred,
                            modifiers="",
                            start_line=st.lineno,
                            end_line=end_ln,
                            start_byte=0,
                            end_byte=0,
                            body_sha1=ace_common.sha1_text_normalized(_span_body(st.lineno, end_ln)),
                        ))
            elif isinstance(st, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)):
                for attr_b in ("body", "orelse", "finalbody"):
                    sub = getattr(st, attr_b, None)
                    if isinstance(sub, list) and sub:
                        _collect_defs(sub, parent_idx, parent_qual, parent_kind)
                for h in getattr(st, "handlers", ()) or ():
                    if getattr(h, "body", None):
                        _collect_defs(h.body, parent_idx, parent_qual, parent_kind)

    _collect_defs(tree.body, None, "", "module")

    # Pass 2: Walk scopes for local types, field writes/resets, calls, callbacks, and dispatch dicts
    def _walk_scope(node: ast.AST, enc_idx: Optional[int], cls_idx: Optional[int]) -> None:
        if isinstance(node, ast.ClassDef):
            my_idx = ast_to_idx.get(id(node), enc_idx)
            for ch in node.body:
                _walk_scope(ch, my_idx, my_idx)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            my_idx = ast_to_idx.get(id(node), enc_idx)
            my_cls = cls_idx if (my_idx is not None and nodes[my_idx].kind == "method") else None
            for ch in node.body:
                _walk_scope(ch, my_idx, my_cls)
            return

        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            is_aug = isinstance(node, ast.AugAssign)
            op_txt = "+=" if is_aug else "="
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            ann = node.annotation if isinstance(node, ast.AnnAssign) else None
            val_n = node.value
            rhs_txt = _clean_ws(_ast_unparse_safe(val_n), 120) if val_n is not None else ""
            inferred = _infer_rhs_type(val_n, ann)
            for tgt in targets:
                if isinstance(tgt, ast.Name) and not is_aug and enc_idx is not None:
                    local_var_names[enc_idx].add(tgt.id)
                    if inferred:
                        local_types.setdefault(enc_idx, {})[tgt.id] = inferred
                elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name):
                    recv_nm = tgt.value.id
                    attr_nm = tgt.attr
                    if recv_nm in ("self", "cls") and cls_idx is not None:
                        if inferred and attr_nm not in class_field_types.get(cls_idx, {}):
                            class_field_types.setdefault(cls_idx, {})[attr_nm] = inferred
                        if attr_nm not in class_field_nodes[cls_idx]:
                            class_field_nodes[cls_idx].add(attr_nm)
                            end_ln = int(getattr(node, "end_lineno", node.lineno) or node.lineno)
                            nodes.append(RawNode(
                                temp_idx=len(nodes),
                                kind="field",
                                name=attr_nm,
                                qualname=f"{nodes[cls_idx].qualname}.{attr_nm}",
                                parent_idx=cls_idx,
                                signature=_line_sig(node.lineno),
                                return_type=inferred,
                                modifiers="",
                                start_line=node.lineno,
                                end_line=end_ln,
                                start_byte=0,
                                end_byte=0,
                                body_sha1=ace_common.sha1_text_normalized(_span_body(node.lineno, end_ln)),
                            ))
                        if val_n is not None:
                            ekind = "RESETS_FIELD" if _is_reset_rhs(rhs_txt, op_txt) else "WRITES_FIELD"
                            raw_edges.append(RawEdge(
                                enc_idx, ekind, attr_nm, recv_nm, "", node.lineno,
                                meta={"rhs_preview": rhs_txt, "lhs": f"{recv_nm}.{attr_nm}"},
                            ))
                    elif val_n is not None and recv_nm not in EXTERNAL_COMMON_RECEIVERS and enc_idx is not None:
                        hint = local_types.get(enc_idx, {}).get(recv_nm, "")
                        ekind = "RESETS_FIELD" if _is_reset_rhs(rhs_txt, op_txt) else "WRITES_FIELD"
                        raw_edges.append(RawEdge(
                            enc_idx, ekind, attr_nm, recv_nm, hint, node.lineno,
                            meta={"rhs_preview": rhs_txt, "lhs": f"{recv_nm}.{attr_nm}"},
                        ))
        elif isinstance(node, ast.Call):
            fn = node.func
            recv = ""
            callee = ""
            if isinstance(fn, ast.Name):
                callee = fn.id
            elif isinstance(fn, ast.Attribute):
                py_ast_skip_attr_ids.add(id(fn))
                callee = fn.attr
                recv = _clean_ws(_ast_unparse_safe(fn.value), 120)
                if callee in (_COLLECTION_RESET_METHODS | _COLLECTION_MUTATE_METHODS) and isinstance(fn.value, ast.Attribute):
                    py_ast_skip_attr_ids.add(id(fn.value))
            if callee:
                if recv and (callee in _COLLECTION_RESET_METHODS or callee in _COLLECTION_MUTATE_METHODS):
                    _extract_collection_field_mutation(
                        callee, recv, enc_idx, cls_idx,
                        class_field_nodes.get(cls_idx, set()) if cls_idx is not None else set(),
                        local_var_names.get(enc_idx, set()) if enc_idx is not None else set(),
                        local_types.get(enc_idx, {}) if enc_idx is not None else {},
                        class_field_types.get(cls_idx, {}) if cls_idx is not None else {},
                        node.lineno, raw_edges,
                    )
                hint = ""
                if recv:
                    if recv.startswith("self.") and recv.count(".") == 1 and cls_idx is not None:
                        hint = class_field_types.get(cls_idx, {}).get(recv.split(".", 1)[1], "")
                    elif "." not in recv and "(" not in recv and recv not in ("self", "cls", "super") and enc_idx is not None:
                        hint = local_types.get(enc_idx, {}).get(recv, "")
                raw_edges.append(RawEdge(enc_idx, "CALLS", callee, recv, hint, node.lineno))

                # Callback arguments (`executor.submit(worker_fn)`, `register(self.handler)`)
                lvars = local_var_names.get(enc_idx, set()) if enc_idx is not None else set()
                arg_exprs = list(node.args) + [kw.value for kw in node.keywords]
                for aex in arg_exprs:
                    if isinstance(aex, ast.Name):
                        anm = aex.id
                        if len(anm) >= 3 and anm not in lvars and anm not in EXTERNAL_BUILTIN_FUNCS and anm not in EXTERNAL_COMMON_RECEIVERS and anm not in ("self", "cls", "True", "False", "None"):
                            raw_edges.append(RawEdge(enc_idx, "CALLS", anm, "", "", aex.lineno, meta={"ref_kind": "callback_ref"}))
                    elif isinstance(aex, ast.Attribute):
                        a_recv = _clean_ws(_ast_unparse_safe(aex.value), 80)
                        a_nm = aex.attr
                        if a_nm and len(a_nm) >= 3 and a_nm not in EXTERNAL_BUILTIN_FUNCS:
                            a_hint = ""
                            if a_recv.startswith("self.") and a_recv.count(".") == 1 and cls_idx is not None:
                                a_hint = class_field_types.get(cls_idx, {}).get(a_recv.split(".", 1)[1], "")
                            elif "." not in a_recv and "(" not in a_recv and a_recv not in ("self", "cls", "super") and enc_idx is not None:
                                a_hint = local_types.get(enc_idx, {}).get(a_recv, "")
                            raw_edges.append(RawEdge(enc_idx, "CALLS", a_nm, a_recv, a_hint, aex.lineno, meta={"ref_kind": "callback_ref"}))
        elif isinstance(node, ast.Attribute) and isinstance(getattr(node, "ctx", None), ast.Load):
            if id(node) not in py_ast_skip_attr_ids and enc_idx is not None:
                r_txt = _clean_ws(_ast_unparse_safe(node.value), 100)
                a_nm = node.attr
                if r_txt and a_nm and not a_nm.startswith("__") and "(" not in r_txt and r_txt not in EXTERNAL_COMMON_RECEIVERS:
                    rk = (enc_idx, a_nm, r_txt, int(getattr(node, "lineno", 0) or 0))
                    if rk not in seen_py_ast_reads and len(seen_py_ast_reads) < MAX_READS_FIELD_PER_FILE * 2:
                        seen_py_ast_reads.add(rk)
                        hint = ""
                        if r_txt.startswith("self.") and r_txt.count(".") == 1 and cls_idx is not None:
                            hint = class_field_types.get(cls_idx, {}).get(r_txt.split(".", 1)[1], "")
                        elif "." not in r_txt and r_txt not in ("self", "cls", "super"):
                            hint = local_types.get(enc_idx, {}).get(r_txt, "")
                        raw_edges.append(RawEdge(
                            enc_idx, "READS_FIELD", a_nm, r_txt, hint, rk[3],
                            meta={"expr": f"{r_txt}.{a_nm}"[:120]},
                        ))
        elif isinstance(node, ast.Dict):
            lvars = local_var_names.get(enc_idx, set()) if enc_idx is not None else set()
            for val in node.values:
                if isinstance(val, ast.Name):
                    vnm = val.id
                    if len(vnm) >= 3 and vnm not in lvars and vnm not in EXTERNAL_BUILTIN_FUNCS and vnm not in EXTERNAL_COMMON_RECEIVERS and vnm not in ("True", "False", "None", "self", "cls"):
                        raw_edges.append(RawEdge(enc_idx, "CALLS", vnm, "", "", val.lineno, meta={"ref_kind": "dispatch"}))
                elif isinstance(val, ast.Attribute):
                    raw_edges.append(RawEdge(
                        enc_idx, "CALLS", val.attr, _clean_ws(_ast_unparse_safe(val.value), 80), "", val.lineno,
                        meta={"ref_kind": "dispatch"},
                    ))

        for ch in ast.iter_child_nodes(node):
            _walk_scope(ch, enc_idx, cls_idx)

    for top_st in tree.body:
        _walk_scope(top_st, None, None)
    return True


def _fallback_extract_return_type(sig: str, lang: str) -> str:
    """Best-effort return type extraction from a symbol signature for stdlib fallback mode."""
    s = (sig or "").strip()
    if not s:
        return ""
    if lang in ("rust", "typescript", "tsx", "kotlin"):
        m = re.search(r"(?:->|:)\s*([A-Za-z_][A-Za-z0-9_<>:&*\[\].\s]*?)\s*(?:\{|=|;|$)", s)
        if m:
            return _normalize_type_name(m.group(1))
        return ""
    if lang == "go":
        m = re.search(r"\)\s*\*?([A-Za-z_][A-Za-z0-9_.]*)\s*(?:\{|$)", s)
        if m:
            return _normalize_type_name(m.group(1))
        return ""
    if lang in ("java", "c", "cpp", "c_sharp", "glsl"):
        before_paren = s.split("(", 1)[0].strip()
        toks = before_paren.split()
        if len(toks) >= 2:
            cand = toks[-2]
            if cand not in _FALLBACK_CALL_KEYWORDS and cand not in ("class", "interface", "enum", "struct"):
                return _normalize_type_name(cand)
    return ""


def _fallback_find_block_end(code_lines: list[str], start_ln: int) -> int:
    """Find matching closing brace '}' line starting from 1-based start_ln in comment/string-stripped code."""
    depth = 0
    saw_open = False
    for ln in range(start_ln, len(code_lines) + 1):
        line_s = code_lines[ln - 1]
        for ch in line_s:
            if ch == "{":
                depth += 1
                saw_open = True
            elif ch == "}":
                depth -= 1
                if saw_open and depth <= 0:
                    return ln
        if not saw_open and ";" in line_s:
            return ln
    return min(len(code_lines), start_ln)


def _fallback_count_call_args(code_only: str, paren_open_idx: int) -> int:
    """Count top-level comma-separated arguments inside `(...)` starting at `paren_open_idx`."""
    depth = 0
    commas = 0
    has_non_ws = False
    n = len(code_only)
    i = paren_open_idx
    while i < n and i < paren_open_idx + 1200:
        ch = code_only[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth <= 0:
                return (commas + 1) if has_non_ws else 0
        elif depth == 1:
            if ch == ",":
                commas += 1
            elif not ch.isspace():
                has_non_ws = True
        i += 1
    return 0


def _extract_file_fallback(abs_path: str, rel_path: str, norm_path: str, lang: str, mtime_ns: int, size_bytes: int, raw: bytes) -> ParsedFile:
    """High-recall & high-precision zero-dependency stdlib fallback (Python 3.10-3.14 without Tree-sitter)."""
    t0 = time.perf_counter()
    text = _decode_bytes(raw)
    csha1 = hashlib.sha1(raw).hexdigest()[:16]
    nodes: list[RawNode] = []
    imports: list[RawImport] = []
    raw_edges: list[RawEdge] = []
    pkg = ""
    ext = os.path.splitext(rel_path)[1].lower()

    if lang == "json":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                lines = text.splitlines()
                key_lines: dict[str, int] = {}
                for k in data.keys():
                    pat = f'"{k}"'
                    ln = 1
                    for li, ltxt in enumerate(lines, 1):
                        if pat in ltxt:
                            ln = li
                            break
                    key_lines[str(k)] = ln
                    nodes.append(RawNode(
                        temp_idx=len(nodes), kind="key", name=str(k), qualname=str(k),
                        parent_idx=None, signature=f'"{k}"', return_type="", modifiers="",
                        start_line=ln, end_line=ln, start_byte=0, end_byte=0,
                        body_sha1=ace_common.sha1_text_normalized(str(k)),
                    ))
                _extract_json_semantic_edges(text, rel_path, key_lines, raw_edges)
        except Exception:
            pass
        return ParsedFile(
            abs_path=abs_path, rel_path=rel_path, norm_path=norm_path, lang=lang,
            mtime_ns=mtime_ns, size_bytes=size_bytes, content_sha1=csha1,
            package_or_ns="", is_test=_is_test_file(rel_path, text[:4000]),
            parse_ms=(time.perf_counter() - t0) * 1000.0, error_count=0,
            nodes=nodes, imports=imports, raw_edges=raw_edges,
        )

    # 1. Python uses built-in stdlib ast.parse() (~99% parity, zero comment/string decoys!)
    if lang == "python":
        if _extract_python_stdlib_ast(text, nodes, imports, raw_edges):
            return ParsedFile(
                abs_path=abs_path, rel_path=rel_path, norm_path=norm_path, lang=lang,
                mtime_ns=mtime_ns, size_bytes=size_bytes, content_sha1=csha1,
                package_or_ns="", is_test=_is_test_file(rel_path, text[:4000]),
                parse_ms=(time.perf_counter() - t0) * 1000.0, error_count=0,
                nodes=nodes, imports=imports, raw_edges=raw_edges,
            )

    # 2. Comment-stripped (keep_strings=True for imports) AND comment+string-stripped (code_only for calls/types)
    no_comments = _strip_comments_and_strings_preserve_lines(text, ext, keep_strings=True)
    code_only = _strip_comments_and_strings_preserve_lines(text, ext, keep_strings=False)
    lines = text.splitlines()
    code_lines = code_only.splitlines()
    nc_lines = no_comments.splitlines()

    # Package / namespace
    if lang in ("java", "kotlin", "go"):
        m_pkg = re.search(r"^\s*package\s+([A-Za-z0-9_.$]+)", code_only, re.MULTILINE)
        if m_pkg:
            pkg = m_pkg.group(1)
    elif lang in ("c_sharp", "cpp"):
        m_ns = re.search(r"^\s*namespace\s+([A-Za-z0-9_.:]+)", code_only, re.MULTILINE)
        if m_ns:
            pkg = m_ns.group(1)

    # 3. Symbol extraction via ace_outliner + language supplements
    seen_sym_keys: set[tuple[str, int]] = set()
    try:
        res, _ = ace_outliner.outline_file(abs_path)
        for sym in res.symbols:
            s_idx = max(0, sym.start_line - 1)
            e_idx = min(len(lines), max(sym.end_line, sym.start_line))
            body = "\n".join(lines[s_idx:e_idx])
            sk = (sym.name, int(sym.start_line))
            if sk in seen_sym_keys:
                continue
            seen_sym_keys.add(sk)
            kind = sym.kind
            if kind in ("fn", "func", "def"):
                kind = "function"
            elif kind == "cls":
                kind = "class"
            sig = sym.signature
            if lang == "go" and kind in ("class", "type"):
                if re.search(r"\binterface\b", sig):
                    kind = "interface"
                elif re.search(r"\bstruct\b", sig):
                    kind = "struct"
            rn_meta: dict[str, Any] = {}
            if lang == "glsl" and kind in ("function", "method"):
                m_p = re.search(r"\(([^)]*)\)", sig)
                if m_p:
                    p_str = m_p.group(1).strip()
                    rn_meta["arity"] = 0 if (not p_str or p_str == "void") else (p_str.count(",") + 1)
            nodes.append(RawNode(
                temp_idx=len(nodes),
                kind=kind,
                name=sym.name,
                qualname=sym.qualname,
                parent_idx=None,
                signature=sig,
                return_type=_fallback_extract_return_type(sig, lang),
                modifiers="",
                start_line=sym.start_line,
                end_line=sym.end_line,
                start_byte=0,
                end_byte=0,
                body_sha1=ace_common.sha1_text_normalized(body),
                meta=rn_meta,
            ))
    except Exception:
        pass

    # Language-specific symbol supplements that regex outliner may skip
    def _add_supp_node(kind: str, name: str, start_ln: int, end_ln: int, sig: str, ret_t: str = "", meta: dict[str, Any] | None = None) -> RawNode:
        sk = (name, start_ln)
        for existing in nodes:
            if existing.name == name and abs(existing.start_line - start_ln) <= 1 and existing.kind == kind:
                if meta:
                    existing.meta.update(meta)
                return existing
        seen_sym_keys.add(sk)
        body = "\n".join(lines[max(0, start_ln - 1):min(len(lines), max(end_ln, start_ln))])
        rn = RawNode(
            temp_idx=len(nodes), kind=kind, name=name, qualname=name, parent_idx=None,
            signature=_clean_ws(sig, 160), return_type=ret_t, modifiers="",
            start_line=start_ln, end_line=end_ln, start_byte=0, end_byte=0,
            body_sha1=ace_common.sha1_text_normalized(body), meta=dict(meta or {}),
        )
        nodes.append(rn)
        return rn

    if lang == "rust":
        for m in re.finditer(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?impl(?:<[^>]*>)?\s+(?:([A-Za-z_][A-Za-z0-9_:]*)(?:<[^>]*>)?\s+for\s+)?([A-Za-z_][A-Za-z0-9_:]*)", code_only, re.MULTILINE):
            ln = code_only.count("\n", 0, m.start()) + 1
            tr_nm = _normalize_type_name(m.group(1) or "")
            ty_nm = _normalize_type_name(m.group(2) or "")
            if ty_nm:
                end_ln = _fallback_find_block_end(code_lines, ln)
                meta_i: dict[str, Any] = {"impl_for": ty_nm}
                if tr_nm:
                    meta_i["impl_trait"] = tr_nm
                _add_supp_node("impl", ty_nm, ln, end_ln, code_lines[ln - 1].split("{", 1)[0], ty_nm, meta_i)
        for m in re.finditer(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\([^)]*\)(?:\s*->\s*([^;{]+))?\s*;", code_only, re.MULTILINE):
            ln = code_only.count("\n", 0, m.start()) + 1
            fnm = m.group(1)
            rt = _normalize_type_name(m.group(2) or "")
            _add_supp_node("method", fnm, ln, ln, code_lines[ln - 1], rt, {"is_decl": True})
    elif lang == "go":
        for m in re.finditer(r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(interface|struct)\s*\{", code_only, re.MULTILINE):
            ln = code_only.count("\n", 0, m.start()) + 1
            tnm, tk = m.group(1), m.group(2)
            end_ln = _fallback_find_block_end(code_lines, ln)
            rn = _add_supp_node(tk, tnm, ln, end_ln, f"type {tnm} {tk}", tnm)
            if tk == "interface":
                for iln in range(ln + 1, end_ln):
                    m_im = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)(.*)$", code_lines[iln - 1])
                    if m_im and m_im.group(1) not in _FALLBACK_CALL_KEYWORDS:
                        _add_supp_node("method", m_im.group(1), iln, iln, code_lines[iln - 1], _normalize_type_name(m_im.group(2)), {"is_decl": True})
        for m in re.finditer(r"^\s*func\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)?\s*\*?([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(", code_only, re.MULTILINE):
            ln = code_only.count("\n", 0, m.start()) + 1
            rvar, rty, mnm = m.group(1) or "", m.group(2), m.group(3)
            end_ln = _fallback_find_block_end(code_lines, ln)
            _add_supp_node("method", mnm, ln, end_ln, code_lines[ln - 1].split("{", 1)[0], _fallback_extract_return_type(code_lines[ln - 1], "go"), {"go_receiver_type": rty, "go_receiver_var": rvar})
    elif lang == "java":
        for m in re.finditer(r"^\s*(?:(?:public|private|protected|static|abstract|sealed|non-sealed)\s+)*interface\s+([A-Za-z_][A-Za-z0-9_]*)", code_only, re.MULTILINE):
            ln = code_only.count("\n", 0, m.start()) + 1
            inm = m.group(1)
            end_ln = _fallback_find_block_end(code_lines, ln)
            _add_supp_node("interface", inm, ln, end_ln, code_lines[ln - 1].split("{", 1)[0], inm)
            for iln in range(ln + 1, end_ln):
                m_jm = re.match(r"^\s*(?:(?:public|private|protected|static|default|abstract)\s+)*([A-Za-z_][A-Za-z0-9_<>\[\].]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*;", code_lines[iln - 1])
                if m_jm and m_jm.group(2) not in _FALLBACK_CALL_KEYWORDS:
                    _add_supp_node("method", m_jm.group(2), iln, iln, code_lines[iln - 1], _normalize_type_name(m_jm.group(1)), {"is_decl": True})
    elif lang in ("typescript", "tsx", "javascript"):
        for m in re.finditer(r"^\s*(?:export\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)", code_only, re.MULTILINE):
            ln = code_only.count("\n", 0, m.start()) + 1
            inm = m.group(1)
            end_ln = _fallback_find_block_end(code_lines, ln)
            _add_supp_node("interface", inm, ln, end_ln, code_lines[ln - 1].split("{", 1)[0], inm)
            if end_ln == ln and "{" in code_lines[ln - 1]:
                inner_body = code_lines[ln - 1].split("{", 1)[1].rsplit("}", 1)[0]
                for stmt_p in inner_body.split(";"):
                    m_im = re.match(r"^\s*(?:readonly\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\??\s*\([^)]*\)\s*(?::\s*([^;{]+))?", stmt_p)
                    if m_im and m_im.group(1) not in _FALLBACK_CALL_KEYWORDS:
                        _add_supp_node("method", m_im.group(1), ln, ln, stmt_p.strip(), _normalize_type_name(m_im.group(2) or ""), {"is_decl": True})
            else:
                for iln in range(ln + 1, end_ln):
                    m_im = re.match(r"^\s*(?:readonly\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\??\s*\([^)]*\)\s*(?::\s*([^;{]+))?\s*;?", code_lines[iln - 1])
                    if m_im and m_im.group(1) not in _FALLBACK_CALL_KEYWORDS:
                        _add_supp_node("method", m_im.group(1), iln, iln, code_lines[iln - 1], _normalize_type_name(m_im.group(2) or ""), {"is_decl": True})
    elif lang in ("c", "cpp"):
        # Capture header function prototypes (`void foo(int x);` / `virtual void render() = 0;`)
        for m in re.finditer(r"^\s*(?:(?:virtual|static|inline|extern|constexpr)\s+)*([A-Za-z_][A-Za-z0-9_:<>*&\s]*?)\s+([A-Za-z_~][A-Za-z0-9_:]*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:override\s*)?(?:final\s*)?(?:=\s*0\s*)?;", code_only, re.MULTILINE):
            ln = code_only.count("\n", 0, m.start()) + 1
            ret_raw, fn_raw = m.group(1).strip(), m.group(2).strip()
            simple = fn_raw.split("::")[-1]
            if simple in _FALLBACK_CALL_KEYWORDS or ret_raw.split()[0] in ("return", "typedef", "using", "friend"):
                continue
            _add_supp_node("function", simple, ln, ln, code_lines[ln - 1], _normalize_type_name(ret_raw), {"is_decl": True, "full_q": fn_raw})
    elif lang == "glsl":
        for m in re.finditer(r"^\s*(?:void|bool|int|uint|float|double|vec[234]|ivec[234]|uvec[234]|mat[234]|[A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{", code_only, re.MULTILINE):
            ln = code_only.count("\n", 0, m.start()) + 1
            fnm = m.group(1)
            if fnm in _FALLBACK_CALL_KEYWORDS:
                continue
            p_str = m.group(2).strip()
            arity = 0 if (not p_str or p_str == "void") else (p_str.count(",") + 1)
            end_ln = _fallback_find_block_end(code_lines, ln)
            _add_supp_node("function", fnm, ln, end_ln, code_lines[ln - 1].split("{", 1)[0], "", {"arity": arity})

    # 4. Reconstruct parent_idx & qualnames via nested [start_line, end_line] containment
    type_kinds = {"class", "interface", "enum", "record", "struct", "trait", "namespace", "mixin", "object", "impl"}
    nodes.sort(key=lambda n: (n.start_line, -(n.end_line - n.start_line), 0 if n.kind in type_kinds else 1))
    for i, rn in enumerate(nodes):
        rn.temp_idx = i

    type_idx_by_name: dict[str, int] = {}
    for rn in nodes:
        if rn.kind in type_kinds and rn.kind != "impl" and rn.name not in type_idx_by_name:
            type_idx_by_name[rn.name] = rn.temp_idx

    sep_q = "::" if lang in ("c", "cpp") else "."
    for rn in nodes:
        best_parent: Optional[RawNode] = None
        for cand in nodes:
            if cand.temp_idx == rn.temp_idx or cand.kind not in type_kinds:
                continue
            if cand.start_line <= rn.start_line and rn.end_line <= cand.end_line:
                if best_parent is None or (cand.end_line - cand.start_line) <= (best_parent.end_line - best_parent.start_line):
                    best_parent = cand
        if best_parent is not None:
            rn.parent_idx = best_parent.temp_idx
            if rn.kind == "function":
                rn.kind = "method"
        elif lang == "go" and rn.meta.get("go_receiver_type"):
            rty = rn.meta["go_receiver_type"]
            if rty in type_idx_by_name:
                rn.parent_idx = type_idx_by_name[rty]
            rn.kind = "method"

    for rn in nodes:
        if rn.parent_idx is not None:
            p = nodes[rn.parent_idx]
            rn.qualname = f"{p.qualname}{sep_q}{rn.name}"
        elif lang == "go" and rn.meta.get("go_receiver_type"):
            rty = rn.meta["go_receiver_type"]
            rn.qualname = f"{pkg}.{rty}.{rn.name}" if pkg else f"{rty}.{rn.name}"
        elif lang in ("c", "cpp") and rn.meta.get("full_q") and "::" in rn.meta["full_q"]:
            rn.qualname = rn.meta["full_q"]
            rn.kind = "method"
        elif pkg and lang in ("java", "kotlin", "c_sharp", "go") and not rn.qualname.startswith(pkg + "."):
            rn.qualname = f"{pkg}.{rn.name}"

    # 5. Imports & Re-exports (from comment-stripped text with strings intact)
    if lang in ("glsl", "c", "cpp"):
        for m in _GLSL_INCLUDE_RE.finditer(no_comments):
            delim_kind = "angle" if m.group(1) == "<" else "quote"
            raw_p = m.group(2).strip()
            if raw_p:
                ln = no_comments.count("\n", 0, m.start()) + 1
                imports.append(RawImport(raw_p, os.path.basename(raw_p), delim_kind, 0, 0, ln))
    elif lang in ("java", "kotlin"):
        for m in re.finditer(r"^\s*import\s+(static\s+)?([A-Za-z0-9_.$*]+)\s*;?", no_comments, re.MULTILINE):
            ln = no_comments.count("\n", 0, m.start()) + 1
            is_st = 1 if m.group(1) else 0
            raw_i = m.group(2).strip()
            is_wc = 1 if raw_i.endswith(".*") else 0
            imp_nm = raw_i[:-2].split(".")[-1] if is_wc else raw_i.split(".")[-1]
            imports.append(RawImport(raw_i, imp_nm, "", is_wc, is_st, ln))
    elif lang in ("typescript", "tsx", "javascript"):
        for m in re.finditer(r"^\s*import\s+([^;\n]+?)\s+from\s+['\"]([^'\"]+)['\"]", no_comments, re.MULTILINE):
            ln = no_comments.count("\n", 0, m.start()) + 1
            clause, raw_src = m.group(1).strip(), m.group(2).strip()
            m_br = re.search(r"\{([^}]+)\}", clause)
            m_as = re.search(r"\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)", clause)
            if m_br:
                for item in m_br.group(1).split(","):
                    part = re.sub(r"^\s*type\s+", "", item.strip()).strip()
                    if not part:
                        continue
                    if re.search(r"\s+as\s+", part):
                        orig, al = [x.strip() for x in re.split(r"\s+as\s+", part, maxsplit=1)]
                        imports.append(RawImport(raw_src, orig, al, 0, 0, ln))
                    elif re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", part):
                        imports.append(RawImport(raw_src, part, part, 0, 0, ln))
            else:
                al = m_as.group(1) if m_as else (clause if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", clause) else "")
                imports.append(RawImport(raw_src, os.path.basename(raw_src), al, 1 if "*" in clause else 0, 0, ln))
        for m in re.finditer(r"^\s*export\s+([^;\n]+?)\s+from\s+['\"]([^'\"]+)['\"]", no_comments, re.MULTILINE):
            ln = no_comments.count("\n", 0, m.start()) + 1
            clause, raw_src = m.group(1).strip(), m.group(2).strip()
            is_wc = 1 if "*" in clause else 0
            m_br = re.search(r"\{([^}]+)\}", clause)
            if m_br:
                rnames = [re.split(r"\s+as\s+", re.sub(r"^\s*type\s+", "", it.strip()))[-1].strip() for it in m_br.group(1).split(",") if it.strip()]
                for rnm in rnames:
                    imports.append(RawImport(raw_src, rnm, "reexport", 0, 0, ln))
                raw_edges.append(RawEdge(None, "REEXPORTS", raw_src, ",".join(rnames[:16]), "", ln, meta={"wildcard": False}))
            else:
                imports.append(RawImport(raw_src, "*", "reexport", is_wc, 0, ln))
                raw_edges.append(RawEdge(None, "REEXPORTS", raw_src, "*", "", ln, meta={"wildcard": bool(is_wc)}))
        for m in re.finditer(r"(?:(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*)?require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", no_comments):
            ln = no_comments.count("\n", 0, m.start()) + 1
            al, req_s = (m.group(1) or "").strip(), m.group(2).strip()
            imports.append(RawImport(req_s, os.path.basename(req_s), al, 0, 0, ln))
    elif lang == "rust":
        for m in re.finditer(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", no_comments, re.MULTILINE):
            ln = no_comments.count("\n", 0, m.start()) + 1
            mnm = m.group(1)
            imports.append(RawImport(f"mod::{mnm}", mnm, mnm, 0, 0, ln))
        for m in re.finditer(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);", no_comments, re.MULTILINE):
            ln = no_comments.count("\n", 0, m.start()) + 1
            for full_p, al, is_wc in _flatten_rust_use("use " + m.group(1)):
                clean_p = full_p[:-3] if full_p.endswith("::*") else full_p
                imp_nm = clean_p.split("::")[-1] if clean_p else ""
                imports.append(RawImport(full_p, imp_nm, al, is_wc, 0, ln))
    elif lang == "go":
        for m in re.finditer(r'^\s*import\s+(?:([A-Za-z_][A-Za-z0-9_]*)\s+)?"([^"]+)"', no_comments, re.MULTILINE):
            ln = no_comments.count("\n", 0, m.start()) + 1
            al, rp_i = (m.group(1) or "").strip(), m.group(2).strip()
            imports.append(RawImport(rp_i, rp_i.rstrip("/").split("/")[-1], al, 0, 0, ln))
        for mb in re.finditer(r"^\s*import\s*\(([^)]+)\)", no_comments, re.MULTILINE | re.DOTALL):
            base_ln = no_comments.count("\n", 0, mb.start()) + 1
            for off_i, bline in enumerate(mb.group(1).splitlines()):
                mi = re.match(r'^\s*(?:([A-Za-z_][A-Za-z0-9_]*)\s+)?"([^"]+)"', bline)
                if mi:
                    al, rp_i = (mi.group(1) or "").strip(), mi.group(2).strip()
                    imports.append(RawImport(rp_i, rp_i.rstrip("/").split("/")[-1], al, 0, 0, base_ln + off_i))
    elif lang == "c_sharp":
        for m in re.finditer(r"^\s*using\s+(?:static\s+)?([A-Za-z0-9_.]+)\s*;", no_comments, re.MULTILINE):
            ln = no_comments.count("\n", 0, m.start()) + 1
            raw_i = m.group(1).strip()
            imports.append(RawImport(raw_i, raw_i.split(".")[-1], "", 0, 0, ln))
    elif lang == "lua":
        for m in re.finditer(r"require\s*\(?\s*['\"]([^'\"]+)['\"]\s*\)?", no_comments):
            ln = no_comments.count("\n", 0, m.start()) + 1
            raw_i = m.group(1).strip()
            imports.append(RawImport(raw_i, raw_i.split(".")[-1], "", 0, 0, ln))

    # 6. Inheritance & Implements (from code_only)
    for rn in nodes:
        if rn.kind == "impl" and rn.meta.get("impl_trait"):
            tr_nm = rn.meta["impl_trait"]
            raw_edges.append(RawEdge(rn.temp_idx, "IMPLEMENTS", tr_nm, rn.name, "", rn.start_line, meta={"impl_for": rn.name}))
            if rn.name in type_idx_by_name:
                raw_edges.append(RawEdge(type_idx_by_name[rn.name], "IMPLEMENTS", tr_nm, rn.name, "", rn.start_line, meta={"via_impl": True}))
        elif rn.kind in ("class", "interface", "record", "struct", "mixin"):
            hdr = " ".join(code_lines[max(0, rn.start_line - 1):min(len(code_lines), rn.start_line + 2)]).split("{", 1)[0]
            if lang in ("java", "typescript", "tsx", "javascript"):
                me = re.search(r"\bextends\s+([^{;]+?)(?:\bimplements\b|$)", hdr)
                if me:
                    for part in re.split(r",(?![^<>]*>)", me.group(1)):
                        bnm = _normalize_type_name(part)
                        if bnm:
                            raw_edges.append(RawEdge(rn.temp_idx, "INHERITS", bnm, "", "", rn.start_line))
                mi = re.search(r"\bimplements\s+([^{;]+)", hdr)
                if mi:
                    for part in re.split(r",(?![^<>]*>)", mi.group(1)):
                        inm = _normalize_type_name(part)
                        if inm:
                            raw_edges.append(RawEdge(rn.temp_idx, "IMPLEMENTS", inm, "", "", rn.start_line))
            elif lang in ("cpp", "c_sharp", "kotlin"):
                mc = re.search(r":\s*([^{;]+)", hdr)
                if mc:
                    for part in re.split(r",(?![^<>()]*[>)])", mc.group(1)):
                        clean_p = re.sub(r"\b(?:public|private|protected|virtual)\b", "", part).split("(")[0]
                        bnm = _normalize_type_name(clean_p)
                        if bnm:
                            raw_edges.append(RawEdge(rn.temp_idx, "INHERITS", bnm, "", "", rn.start_line))

    # 7. Enclosing-node helper & local/field type hints (from code_only)
    def _enc_for_line(ln: int) -> Optional[RawNode]:
        best: Optional[RawNode] = None
        for rn in nodes:
            if rn.start_line <= ln <= rn.end_line:
                if best is None:
                    best = rn
                else:
                    rn_is_fn = rn.kind in ("method", "function", "constructor")
                    b_is_fn = best.kind in ("method", "function", "constructor")
                    if (rn_is_fn and not b_is_fn) or (
                        rn_is_fn == b_is_fn and (rn.end_line - rn.start_line) <= (best.end_line - best.start_line)
                    ):
                        best = rn
        return best

    local_types: dict[int, dict[str, str]] = {}
    class_field_types: dict[int, dict[str, str]] = {}
    for rn in nodes:
        if rn.kind == "method" and rn.meta.get("go_receiver_var") and rn.meta.get("go_receiver_type"):
            local_types.setdefault(rn.temp_idx, {})[rn.meta["go_receiver_var"]] = rn.meta["go_receiver_type"]
        if rn.kind in ("method", "function", "constructor"):
            # Extract typed parameters from signature
            m_par = re.search(r"\(([^)]*)\)", rn.signature)
            if m_par:
                for pseg in re.split(r",(?![^<>]*>)", m_par.group(1)):
                    pseg = pseg.strip()
                    if not pseg:
                        continue
                    if lang in ("typescript", "tsx", "rust", "kotlin"):
                        mp = re.match(r"^(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\??\s*:\s*(.+)$", pseg)
                        if mp:
                            tnm = _normalize_type_name(mp.group(2))
                            if tnm:
                                local_types.setdefault(rn.temp_idx, {})[mp.group(1)] = tnm
                    elif lang == "go":
                        toks = pseg.split()
                        if len(toks) >= 2:
                            tnm = _normalize_type_name(toks[-1])
                            if tnm:
                                local_types.setdefault(rn.temp_idx, {})[toks[0]] = tnm
                    else:
                        toks = re.sub(r"@[A-Za-z0-9_$.]+(?:\([^)]*\))?\s*", "", pseg).split()
                        if len(toks) >= 2:
                            vnm = toks[-1].strip("*&[]")
                            tnm = _normalize_type_name(" ".join(toks[:-1]))
                            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", vnm) and tnm:
                                local_types.setdefault(rn.temp_idx, {})[vnm] = tnm

    # Local variable declarations & constructor assignments inside code_lines
    for ln_idx, cln in enumerate(code_lines, 1):
        enc = _enc_for_line(ln_idx)
        if enc is None:
            continue
        if lang in ("java", "c_sharp", "c", "cpp"):
            m_v = re.match(r"^\s*(?:final\s+|const\s+|static\s+|private\s+|public\s+|protected\s+)*([A-Z][A-Za-z0-9_<>:.*&]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)", cln)
            if m_v:
                tnm, vnm = _normalize_type_name(m_v.group(1)), m_v.group(2)
                if tnm and vnm not in _FALLBACK_CALL_KEYWORDS:
                    if enc.kind in type_kinds:
                        class_field_types.setdefault(enc.temp_idx, {})[vnm] = tnm
                    else:
                        local_types.setdefault(enc.temp_idx, {})[vnm] = tnm
            m_vn = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*new\s+([A-Za-z_][A-Za-z0-9_.$]*)\s*(?:<[^>]*>)?\s*\(", cln)
            if m_vn:
                tnm = _normalize_type_name(m_vn.group(2))
                if tnm:
                    local_types.setdefault(enc.temp_idx, {})[m_vn.group(1)] = tnm
        elif lang in ("typescript", "tsx", "javascript"):
            m_ts = re.match(r"^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*([A-Za-z_][A-Za-z0-9_<>.]*))?\s*(?:=\s*new\s+([A-Za-z_][A-Za-z0-9_.]*))?", cln)
            if m_ts:
                tnm = _normalize_type_name(m_ts.group(2) or m_ts.group(3) or "")
                if tnm:
                    local_types.setdefault(enc.temp_idx, {})[m_ts.group(1)] = tnm
        elif lang == "rust":
            m_rs = re.match(r"^\s*let\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([^=]+))?\s*=\s*(.+)", cln)
            if m_rs:
                tnm = _normalize_type_name(m_rs.group(2) or "")
                if not tnm:
                    m_c = re.match(r"^([A-Za-z_][A-Za-z0-9_:]*)::(?:new|default|from|build)\s*\(", m_rs.group(3).strip())
                    if m_c:
                        tnm = _normalize_type_name(m_c.group(1))
                if tnm:
                    local_types.setdefault(enc.temp_idx, {})[m_rs.group(1)] = tnm
        elif lang == "go":
            m_go = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:=\s*&?([A-Za-z_][A-Za-z0-9_.]*)\s*\{", cln)
            if m_go:
                tnm = _normalize_type_name(m_go.group(2))
                if tnm:
                    local_types.setdefault(enc.temp_idx, {})[m_go.group(1)] = tnm

    # 8. Build declaration-header guard map so declaration lines NEVER emit self-calls!
    decl_line_names: dict[int, set[str]] = collections.defaultdict(set)
    for rn in nodes:
        decl_line_names[rn.start_line].add(rn.name)
        if rn.kind not in type_kinds and rn.start_line + 1 <= rn.end_line:
            decl_line_names[rn.start_line + 1].add(rn.name)

    # 9. Calls, constructors & method references (strictly from code_only -> 0 comment/string decoys!)
    # 9a. `new Type(...)`
    if lang in ("java", "c_sharp", "typescript", "tsx", "javascript", "cpp"):
        for m in _FALLBACK_NEW_RE.finditer(code_only):
            ln = code_only.count("\n", 0, m.start()) + 1
            tnm = _normalize_type_name(m.group(1))
            if tnm and tnm not in _FALLBACK_CALL_KEYWORDS:
                enc = _enc_for_line(ln)
                raw_edges.append(RawEdge(enc.temp_idx if enc else None, "CALLS", tnm, "", "", ln, meta={"is_new": True}))

    # 9b. Java `::` method references
    if lang == "java":
        for m in _FALLBACK_JAVA_MREF_RE.finditer(code_only):
            ln = code_only.count("\n", 0, m.start()) + 1
            left, right = m.group(1).strip(), m.group(2).strip()
            enc = _enc_for_line(ln)
            enc_idx = enc.temp_idx if enc else None
            cls_idx = enc.parent_idx if (enc and enc.kind in ("method", "constructor")) else enc_idx
            if right == "new":
                tnm = _normalize_type_name(left)
                if tnm:
                    raw_edges.append(RawEdge(enc_idx, "CALLS", tnm, "", "", ln, meta={"ref_kind": "method_ref", "is_new": True}))
                continue
            m_hint = ""
            if "." not in left and left not in ("this", "super"):
                if enc_idx is not None:
                    m_hint = local_types.get(enc_idx, {}).get(left, "")
                if not m_hint and cls_idx is not None:
                    m_hint = class_field_types.get(cls_idx, {}).get(left, "")
            raw_edges.append(RawEdge(enc_idx, "CALLS", right, left, m_hint, ln, meta={"ref_kind": "method_ref"}))

    # 9c. Regular & receiver-qualified calls (line-by-line on code_only for strict header/preproc filtering)
    line_offsets: list[int] = []
    pos_acc = 0
    for cln in code_only.splitlines(keepends=True):
        line_offsets.append(pos_acc)
        pos_acc += len(cln)

    for ln_no, cln in enumerate(code_lines, 1):
        s_line = cln.strip()
        if not s_line:
            continue
        if s_line.startswith("#") or s_line.startswith("@"):
            continue
        if _FALLBACK_DECL_PREFIX_RE.match(cln):
            continue
        # Skip C/Java/GLSL/C# return-type function/method declarations with empty body or header-only line
        if lang in ("java", "c", "cpp", "c_sharp", "glsl") and re.match(
            r"^\s*(?:(?:public|private|protected|static|final|abstract|virtual|override|inline|constexpr|synchronized|native|extern)\s+)*"
            r"[A-Za-z_][A-Za-z0-9_<>:*&\[\].]*\s+[A-Za-z_~][A-Za-z0-9_:]*\s*\([^;]*\)\s*(?:throws\s+[^{;]+)?(?:const\s*)?(?:override\s*)?(?:\{\s*\}|\{|;)\s*$",
            cln,
        ):
            # Only skip if it's actually a declaration line (not a standalone call like `return foo();`)
            first_tok = s_line.split()[0]
            if first_tok not in ("return", "throw", "yield", "await", "case"):
                if ln_no in decl_line_names or "{" in cln:
                    continue

        enc = _enc_for_line(ln_no)
        enc_idx = enc.temp_idx if enc else None
        cls_idx = enc.parent_idx if (enc and enc.kind in ("method", "constructor")) else (enc_idx if (enc and enc.kind in type_kinds) else None)
        base_off = line_offsets[ln_no - 1] if ln_no - 1 < len(line_offsets) else 0

        for m in _FALLBACK_CALL_RE.finditer(cln):
            raw_recv = (m.group(1) or "").strip()
            callee = m.group(2).strip()
            if not callee or callee in _FALLBACK_CALL_KEYWORDS:
                continue
            # Clean trailing `.` / `->` / `::` off receiver
            recv = re.sub(r"\s*(?:\.|->|::)\s*$", "", raw_recv).strip() if raw_recv else ""
            # Skip `new Foo(` (handled by 9a)
            prefix_before = cln[:m.start()].rstrip()
            if not recv and prefix_before.endswith("new") and (len(prefix_before) == 3 or not prefix_before[-4].isalnum()):
                continue
            # Skip Java/Rust annotations/attributes
            if prefix_before.endswith("@") or prefix_before.endswith("#["):
                continue
            # Skip declaration header self-match
            if callee in decl_line_names.get(ln_no, ()):
                if not recv or (enc is not None and enc.parent_idx is not None and recv == nodes[enc.parent_idx].name):
                    continue
                if lang in ("c", "cpp") and "::" in raw_recv and ("{" in cln or cln.rstrip().endswith(";")):
                    continue
            # Skip bare type-cast `(MyType) expr` or function-pointer syntax
            hint = ""
            if recv:
                base = re.split(r"(?:->|\.|::)", recv)[0].strip("*&() ")
                if base in ("this", "self") and ("." in recv or "->" in recv) and cls_idx is not None:
                    sub = re.split(r"(?:->|\.)", recv, maxsplit=1)[1].split(".")[0]
                    hint = class_field_types.get(cls_idx, {}).get(sub, "")
                elif base not in ("this", "self", "super") and "." not in recv and "->" not in recv and "::" not in recv:
                    if enc_idx is not None:
                        hint = local_types.get(enc_idx, {}).get(base, "")
                    if not hint and cls_idx is not None:
                        hint = class_field_types.get(cls_idx, {}).get(base, "")
            call_meta: dict[str, Any] = {}
            if lang == "glsl":
                paren_pos = base_off + m.end() - 1
                call_meta["arity"] = _fallback_count_call_args(code_only, paren_pos)
            raw_edges.append(RawEdge(enc_idx, "CALLS", callee, recv, hint, ln_no, meta=call_meta))

        # Rust scoped_identifier callback arguments in fallback mode (e.g. `register(MyPass::helper)`)
        if lang == "rust":
            for mc in re.finditer(r"\(([^()]+)\)", cln):
                for sc in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_:]*)::([A-Za-z_][A-Za-z0-9_]*)\b(?!\s*\()", mc.group(1)):
                    a_lhs, a_rhs = sc.group(1), sc.group(2)
                    if a_rhs not in _FALLBACK_CALL_KEYWORDS and a_rhs not in EXTERNAL_BUILTIN_FUNCS:
                        raw_edges.append(RawEdge(enc_idx, "CALLS", a_rhs, a_lhs, "", ln_no, meta={"ref_kind": "method_ref"}))

        # 9d. Fallback WRITES_FIELD / RESETS_FIELD + selective READS_FIELD (when tree_sitter=None)
        if enc is not None and enc.kind in ("method", "function", "constructor") and lang != "glsl":
            fb_written_cols: set[tuple[int, int]] = set()
            for m_w in re.finditer(
                r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\.|->)\s*([A-Za-z_][A-Za-z0-9_]*)\s*"
                r"(?:(\+\+|--)|([+\-*/%&|^]?=)(?![=>])\s*([^;,\n]+))",
                cln,
            ):
                fb_recv, fb_fld = m_w.group(1), m_w.group(2)
                if fb_recv in EXTERNAL_COMMON_RECEIVERS or fb_fld in _FALLBACK_CALL_KEYWORDS:
                    continue
                fb_written_cols.add((m_w.start(1), m_w.end(2)))
                u_op, a_op, rhs_s = m_w.group(3) or "", m_w.group(4) or "", (m_w.group(5) or "").strip()
                op_s = u_op or a_op
                ek = "RESETS_FIELD" if (a_op == "=" and _is_reset_rhs(rhs_s, a_op)) else "WRITES_FIELD"
                h_t = local_types.get(enc_idx, {}).get(fb_recv, "") if (enc_idx is not None and fb_recv not in ("this", "self")) else ""
                raw_edges.append(RawEdge(
                    enc_idx, ek, fb_fld, fb_recv, h_t, ln_no,
                    meta={"rhs_preview": (u_op or rhs_s)[:120], "lhs": f"{fb_recv}.{fb_fld}"},
                ))
            for m_cm in re.finditer(
                r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\.|->)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                cln,
            ):
                fb_recv, fb_fld, cm_fn = m_cm.group(1), m_cm.group(2), m_cm.group(3)
                if cm_fn in (_COLLECTION_RESET_METHODS | _COLLECTION_MUTATE_METHODS):
                    fb_written_cols.add((m_cm.start(1), m_cm.end(2)))
                    ek = "RESETS_FIELD" if cm_fn in _COLLECTION_RESET_METHODS else "WRITES_FIELD"
                    h_t = local_types.get(enc_idx, {}).get(fb_recv, "") if (enc_idx is not None and fb_recv not in ("this", "self")) else ""
                    raw_edges.append(RawEdge(
                        enc_idx, ek, fb_fld, fb_recv, h_t, ln_no,
                        meta={"rhs_preview": f".{cm_fn}(...)", "lhs": f"{fb_recv}.{fb_fld}"},
                    ))
            for m_rd in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\.|->)\s*([A-Za-z_][A-Za-z0-9_]*)\b(?!\s*\()", cln):
                if (m_rd.start(1), m_rd.end(2)) in fb_written_cols:
                    continue
                fb_recv, fb_fld = m_rd.group(1), m_rd.group(2)
                if fb_recv in EXTERNAL_COMMON_RECEIVERS or fb_fld in _FALLBACK_CALL_KEYWORDS or fb_fld in ("length", "class", "prototype"):
                    continue
                h_t = local_types.get(enc_idx, {}).get(fb_recv, "") if (enc_idx is not None and fb_recv not in ("this", "self")) else ""
                raw_edges.append(RawEdge(
                    enc_idx, "READS_FIELD", fb_fld, fb_recv, h_t, ln_no,
                    meta={"expr": f"{fb_recv}.{fb_fld}"[:120]},
                ))

    _extract_shader_lit_refs(text, nodes, raw_edges)
    return ParsedFile(
        abs_path=abs_path,
        rel_path=rel_path,
        norm_path=norm_path,
        lang=lang,
        mtime_ns=mtime_ns,
        size_bytes=size_bytes,
        content_sha1=csha1,
        package_or_ns=pkg,
        is_test=_is_test_file(rel_path, text[:4000]),
        parse_ms=(time.perf_counter() - t0) * 1000.0,
        error_count=0,
        nodes=nodes,
        imports=imports,
        raw_edges=raw_edges,
    )


def parse_file_to_graph(abs_path: str, rel_path: str, norm_path: str, lang: str, mtime_ns: int, size_bytes: int) -> Optional[ParsedFile]:
    """Parse one source file using C-level Tree-sitter QueryCursor, degrading smoothly to ace_outliner."""
    try:
        with open(abs_path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_FILE_BYTES or b"\x00" in raw[:4096]:
        return None

    ts_lang, ts_query = _get_ts_lang_and_query(lang)
    if ts_lang is None or ts_query is None:
        return _extract_file_fallback(abs_path, rel_path, norm_path, lang, mtime_ns, size_bytes, raw)

    t0 = time.perf_counter()
    text = _decode_bytes(raw)
    src = text.encode("utf-8", errors="replace")
    csha1 = hashlib.sha1(raw).hexdigest()[:16]
    import tree_sitter as ts
    parser = _get_ts_parser(lang, ts_lang)
    tree = parser.parse(src)
    root = tree.root_node
    err_cnt = 1 if root.has_error else 0

    cur = ts.QueryCursor(ts_query)
    matches = cur.matches(root)

    nodes: list[RawNode] = []
    imports: list[RawImport] = []
    raw_edges: list[RawEdge] = []
    pkg = ""

    if lang == "java":
        pkg = _extract_java(src, text, root, matches, nodes, imports, raw_edges)
    elif lang == "python":
        pkg = _extract_python(src, text, root, matches, nodes, imports, raw_edges)
    elif lang in ("c", "cpp"):
        pkg = _extract_c_cpp(src, text, lang, root, matches, nodes, imports, raw_edges)
    elif lang == "glsl":
        pkg = _extract_glsl(src, text, root, matches, nodes, imports, raw_edges)
    elif lang in ("typescript", "tsx", "javascript"):
        pkg = _extract_ts_js(src, text, lang, root, matches, nodes, imports, raw_edges)
    else:
        pkg = _extract_generic_ts(src, text, lang, root, matches, nodes, imports, raw_edges, rel_path=rel_path)

    return ParsedFile(
        abs_path=abs_path,
        rel_path=rel_path,
        norm_path=norm_path,
        lang=lang,
        mtime_ns=mtime_ns,
        size_bytes=size_bytes,
        content_sha1=csha1,
        package_or_ns=pkg,
        is_test=_is_test_file(rel_path, text[:4000]),
        parse_ms=(time.perf_counter() - t0) * 1000.0,
        error_count=err_cnt,
        nodes=nodes,
        imports=imports,
        raw_edges=raw_edges,
    )


# -------------------- Layer-2 Opt-In clangd Bridge --------------------
class _ClangdBridge:
    """Strictly opt-in, zero-pollution clangd JSON-RPC bridge (--background-index=0, 90s idle kill)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._cc_dir: str = ""
        self._req_id = 0
        self._last_used = 0.0
        self._opened_uris: set[str] = set()
        self._reaper_started = False
        atexit.register(self.close)

    @staticmethod
    def find_clangd_bin() -> Optional[str]:
        found = shutil.which("clangd")
        if found:
            return found
        serena_dir = Path.home() / ".serena" / "language_servers" / "static" / "ClangdLanguageServer"
        if serena_dir.is_dir():
            for p in serena_dir.rglob("clangd.exe"):
                return str(p)
        return None

    @staticmethod
    def find_compile_commands_dir(repo_root: str) -> Optional[str]:
        root_p = Path(repo_root)
        if (root_p / "compile_commands.json").is_file():
            return str(root_p)
        try:
            for entry in os.scandir(repo_root):
                if entry.is_dir(follow_symlinks=False):
                    nm = entry.name.lower()
                    if nm.startswith("build") or nm.startswith("cmake-build") or nm == "out":
                        cc = Path(entry.path) / "compile_commands.json"
                        if cc.is_file():
                            return entry.path
        except OSError:
            pass
        return None

    def _start_reaper(self) -> None:
        if self._reaper_started:
            return
        self._reaper_started = True

        def _loop() -> None:
            while True:
                time.sleep(15.0)
                with self._lock:
                    if self._proc is not None and (time.time() - self._last_used) > 90.0:
                        self._close_unlocked()

        th = threading.Thread(target=_loop, name="ace-clangd-reaper", daemon=True)
        th.start()

    def _send(self, payload: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        body = json.dumps(payload).encode("utf-8")
        hdr = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        self._proc.stdin.write(hdr + body)
        self._proc.stdin.flush()

    def _recv_until(self, target_id: int, timeout_s: float = 6.0) -> Optional[dict[str, Any]]:
        assert self._proc is not None and self._proc.stdout is not None
        deadline = time.time() + timeout_s
        out: list[Optional[dict[str, Any]]] = [None]

        def _reader() -> None:
            assert self._proc is not None and self._proc.stdout is not None
            stdout = self._proc.stdout
            while time.time() < deadline:
                clen = 0
                while True:
                    line = stdout.readline()
                    if not line:
                        return
                    if line in (b"\r\n", b"\n"):
                        break
                    if line.lower().startswith(b"content-length:"):
                        try:
                            clen = int(line.split(b":", 1)[1].strip())
                        except ValueError:
                            clen = 0
                if clen <= 0:
                    continue
                body = stdout.read(clen)
                if not body:
                    return
                try:
                    msg = json.loads(body.decode("utf-8", errors="replace"))
                except Exception:
                    continue
                if msg.get("id") == target_id:
                    out[0] = msg
                    return

        th = threading.Thread(target=_reader, daemon=True)
        th.start()
        th.join(timeout=timeout_s)
        return out[0]

    def _ensure_started(self, clangd_bin: str, cc_dir: str) -> bool:
        if self._proc is not None and self._proc.poll() is None and self._cc_dir == cc_dir:
            self._last_used = time.time()
            return True
        self._close_unlocked()
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        try:
            self._proc = subprocess.Popen(
                [
                    clangd_bin,
                    "--background-index=0",
                    "--pch-storage=memory",
                    f"--compile-commands-dir={cc_dir}",
                    "--log=error",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
            self._cc_dir = cc_dir
            self._opened_uris.clear()
            self._req_id += 1
            init_id = self._req_id
            self._send({
                "jsonrpc": "2.0",
                "id": init_id,
                "method": "initialize",
                "params": {
                    "processId": os.getpid(),
                    "rootUri": Path(cc_dir).resolve().as_uri(),
                    "capabilities": {},
                },
            })
            resp = self._recv_until(init_id, timeout_s=6.0)
            if not resp:
                self._close_unlocked()
                return False
            self._send({"jsonrpc": "2.0", "method": "initialized", "params": {}})
            self._last_used = time.time()
            self._start_reaper()
            return True
        except Exception:
            self._close_unlocked()
            return False

    def _close_unlocked(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.poll() is None:
                    self._proc.terminate()
                    try:
                        self._proc.wait(timeout=1.5)
                    except subprocess.TimeoutExpired:
                        self._proc.kill()
            except Exception:
                pass
            self._proc = None
            self._cc_dir = ""
            self._opened_uris.clear()

    def close(self) -> None:
        with self._lock:
            self._close_unlocked()

    def enrich_symbol(self, repo_root: str, file_path: str, line_1: int, symbol_name: str) -> tuple[Optional[dict[str, Any]], str]:
        cc_dir = self.find_compile_commands_dir(repo_root)
        if not cc_dir:
            return None, "clangd skipped: no compile_commands.json"
        cbin = self.find_clangd_bin()
        if not cbin:
            return None, "clangd skipped: clangd binary not found"
        if not os.path.isfile(file_path):
            return None, "clangd skipped: file missing"

        try:
            text = _decode_bytes(Path(file_path).read_bytes())
        except OSError as exc:
            return None, f"clangd skipped: {exc}"

        lines = text.splitlines()
        ln_idx = max(0, min(line_1 - 1, len(lines) - 1)) if lines else 0
        col = lines[ln_idx].find(symbol_name) if lines else 0
        if col < 0:
            col = 0
        uri = Path(file_path).resolve().as_uri()

        with self._lock:
            if not self._ensure_started(cbin, cc_dir):
                return None, "clangd skipped: initialize failed"
            try:
                if uri not in self._opened_uris:
                    self._send({
                        "jsonrpc": "2.0",
                        "method": "textDocument/didOpen",
                        "params": {
                            "textDocument": {
                                "uri": uri,
                                "languageId": "cpp",
                                "version": 1,
                                "text": text,
                            }
                        },
                    })
                    self._opened_uris.add(uri)

                self._req_id += 1
                hov_id = self._req_id
                self._send({
                    "jsonrpc": "2.0",
                    "id": hov_id,
                    "method": "textDocument/hover",
                    "params": {
                        "textDocument": {"uri": uri},
                        "position": {"line": ln_idx, "character": col},
                    },
                })
                hov_resp = self._recv_until(hov_id, timeout_s=6.0)

                self._req_id += 1
                def_id = self._req_id
                self._send({
                    "jsonrpc": "2.0",
                    "id": def_id,
                    "method": "textDocument/definition",
                    "params": {
                        "textDocument": {"uri": uri},
                        "position": {"line": ln_idx, "character": col},
                    },
                })
                def_resp = self._recv_until(def_id, timeout_s=6.0)
                self._last_used = time.time()

                info: dict[str, Any] = {}
                if hov_resp and isinstance(hov_resp.get("result"), dict):
                    contents = hov_resp["result"].get("contents")
                    if isinstance(contents, dict) and contents.get("value"):
                        info["hover"] = str(contents["value"])[:600]
                    elif isinstance(contents, str):
                        info["hover"] = contents[:600]
                if def_resp and def_resp.get("result"):
                    res = def_resp["result"]
                    locs = res if isinstance(res, list) else [res]
                    parsed_locs: list[str] = []
                    for loc in locs[:4]:
                        if isinstance(loc, dict) and loc.get("uri"):
                            u = unquote(loc["uri"].replace("file:///", ""))
                            rng = loc.get("range", {}).get("start", {})
                            parsed_locs.append(f"{u}:L{int(rng.get('line', 0)) + 1}")
                    if parsed_locs:
                        info["definitions"] = parsed_locs
                if info:
                    return info, f"clangd enriched via {cc_dir}"
                return None, "clangd returned no hover/definition for symbol"
            except Exception as exc:
                self._close_unlocked()
                return None, f"clangd skipped: {exc}"


_CLANGD_BRIDGE = _ClangdBridge()


def _atexit_close_graph_engine(eng_ref: "weakref.ReferenceType[AceGraphEngine]") -> None:
    eng = eng_ref()
    if eng is not None:
        try:
            eng.close()
        except Exception:
            pass


class _GraphRoPoolHandle:
    """Thread-safe pooled thread-local RO SQLite handle stored in HotRepoCacheRegistry (SLOT_GRAPH_RO).

    Every thread gets its own RO WAL connection protected by a per-conn RLock; dead threads are
    pruned automatically when count > 32, and close() acquires each per-conn RLock before closing
    (`0` cross-thread sqlite3_close SIGSEGV, `0 WinError 32` when evicted via ref-counted checkout).
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._conns: dict[int, tuple[sqlite3.Connection, threading.RLock]] = {}
        self._closed = False

    def _make_ro_conn(self) -> sqlite3.Connection:
        uri = self.db_path.resolve().as_uri() + "?mode=ro"
        con = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None, check_same_thread=False)
        con.execute("PRAGMA busy_timeout=5000")
        con.execute("PRAGMA query_only=ON")
        con.execute("PRAGMA temp_store=MEMORY")
        con.execute("PRAGMA mmap_size=33554432")
        return con

    def _prune_dead_locked(self) -> list[tuple[sqlite3.Connection, threading.RLock]]:
        if len(self._conns) <= 32:
            return []
        live_tids = {t.ident for t in threading.enumerate() if t.ident is not None}
        dead = [tid for tid in self._conns if tid not in live_tids]
        out: list[tuple[sqlite3.Connection, threading.RLock]] = []
        for tid in dead:
            pair = self._conns.pop(tid, None)
            if pair is not None:
                out.append(pair)
        return out

    def acquire(self) -> tuple[sqlite3.Connection, threading.RLock] | None:
        tid = threading.get_ident()
        with self._lock:
            if self._closed:
                return None
            existing = self._conns.get(tid)
            if existing is not None:
                return existing
        con = self._make_ro_conn()
        rlk = threading.RLock()
        pair = (con, rlk)
        to_close: list[tuple[sqlite3.Connection, threading.RLock]] = []
        with self._lock:
            if self._closed:
                to_close.append(pair)
                pair = None  # type: ignore[assignment]
            else:
                old = self._conns.get(tid)
                if old is not None:
                    to_close.append(old)
                self._conns[tid] = pair
                to_close.extend(self._prune_dead_locked())
        for c, lk in to_close:
            with lk:
                try:
                    c.close()
                except Exception:
                    pass
        return pair

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            pairs = list(self._conns.values())
            self._conns.clear()
        for c, lk in pairs:
            with lk:
                try:
                    c.close()
                except Exception:
                    pass


# -------------------- Core Graph Engine --------------------
class AceGraphEngine:
    """Persistent Tree-sitter + SQLite WAL Semantic Code Graph Engine 2.5 (AntiLimity v0.1.4)."""

    def __init__(
        self,
        cache_dir: str | Path | None = None,
        state_db_path: str | Path | None = None,
    ) -> None:
        self._explicit_cache_dir: Path | None = Path(cache_dir) if cache_dir is not None else None
        self._explicit_state_db_path: Path | None = Path(state_db_path) if state_db_path is not None else None
        self._watch_lock = threading.Lock()
        self._mem_watch_state: dict[str, dict[str, Any]] = {}
        self._ro_lock = threading.Lock()
        self._ro_conns: dict[tuple[str, int], tuple[sqlite3.Connection, threading.RLock]] = {}
        self._registered_ro_slots: set[tuple[str, str]] = set()
        self._field_read_lock = threading.Lock()
        self._field_read_lru: collections.OrderedDict[tuple[Any, ...], list[dict[str, Any]]] = collections.OrderedDict()
        self._ephemeral_sdb_cache: dict[str, tuple[tuple[int, int, int, int], dict[str, int]]] = {}
        self._ephemeral_rk_empty_cache: dict[tuple[str, str], tuple[int, int, int, int]] = {}
        self._repo_id_cache: dict[tuple[str, str], tuple[str, str, Path]] = {}
        self._ephemeral_path_cache: dict[tuple[int, str], bool] = {}
        self._tls = threading.local()
        self._closed = False
        atexit.register(_atexit_close_graph_engine, weakref.ref(self))

    @property
    def cache_dir(self) -> Path:
        if self._explicit_cache_dir is not None:
            return self._explicit_cache_dir
        return _active_cache_dir()

    @property
    def state_db_path(self) -> Path:
        if self._explicit_state_db_path is not None:
            return self._explicit_state_db_path
        return _active_state_db()

    def close(self) -> None:
        self._closed = True
        with self._watch_lock:
            self._mem_watch_state.clear()
            self._repo_id_cache.clear()
            self._ephemeral_path_cache.clear()
        with self._field_read_lock:
            self._field_read_lru.clear()
        with self._ro_lock:
            pairs = list(self._ro_conns.values())
            self._ro_conns.clear()
            reg_slots = list(self._registered_ro_slots)
            self._registered_ro_slots.clear()
        if reg_slots:
            reg = ace_common.get_hot_repo_registry()
            for rr, sl in reg_slots:
                try:
                    reg.invalidate(rr, slot=sl)
                except Exception:
                    pass
        for c, rlk in pairs:
            with rlk:
                try:
                    c.close()
                except Exception:
                    pass

    def _is_ephemeral_fast(self, path: str | Path) -> bool:
        """0-syscall memoized wrapper for ace_common.is_ephemeral_repo_path (respects test monkeypatching)."""
        fn = ace_common.is_ephemeral_repo_path
        key = (id(fn), ace_common.norm_path_key(path))
        cached = self._ephemeral_path_cache.get(key)
        if cached is not None:
            return cached
        val = bool(fn(path))
        if len(self._ephemeral_path_cache) > 256:
            self._ephemeral_path_cache.clear()
        self._ephemeral_path_cache[key] = val
        return val

    def db_path_for(self, root_dir: str | Path) -> tuple[str, str, Path]:
        cdir = self.cache_dir
        ck = (ace_common.norm_path_key(root_dir), ace_common.norm_path_key(cdir))
        cached = self._repo_id_cache.get(ck)
        if cached is not None:
            return cached
        repo_id, canon_root = ace_common.ace_repo_id(str(root_dir))
        res = (repo_id, canon_root, cdir / f"graph_{repo_id}.db")
        if len(self._repo_id_cache) > 128:
            self._repo_id_cache.clear()
        self._repo_id_cache[ck] = res
        return res

    def _open_db(self, db_path: Path, *, fast_existing: bool = False) -> sqlite3.Connection:
        con = ace_common.open_sqlite_wal(db_path, init_wal=(not fast_existing), timeout=10.0)
        try:
            con.execute("PRAGMA temp_store=MEMORY")
            con.execute("PRAGMA cache_size=-4096")
            if fast_existing:
                return con
            con.execute("CREATE TABLE IF NOT EXISTS repo_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            row = con.execute("SELECT value FROM repo_meta WHERE key='schema_version'").fetchone()
            grow = con.execute("SELECT value FROM repo_meta WHERE key='graph_schema_version'").fetchone()
            if not row or row[0] != SCHEMA_VERSION or not grow or grow[0] != GRAPH_SCHEMA_VERSION:
                con.execute("BEGIN IMMEDIATE")
                try:
                    row2 = con.execute("SELECT value FROM repo_meta WHERE key='schema_version'").fetchone()
                    grow2 = con.execute("SELECT value FROM repo_meta WHERE key='graph_schema_version'").fetchone()
                    if not row2 or row2[0] != SCHEMA_VERSION or not grow2 or grow2[0] != GRAPH_SCHEMA_VERSION:
                        self._create_schema(con)
                    con.execute("COMMIT")
                except Exception:
                    try:
                        con.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise
            return con
        except Exception:
            con.close()
            raise

    def _open_db_ro(self, db_path: Path) -> sqlite3.Connection:
        uri = db_path.resolve().as_uri() + "?mode=ro"
        con = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None, check_same_thread=False)
        con.execute("PRAGMA busy_timeout=5000")
        con.execute("PRAGMA query_only=ON")
        con.execute("PRAGMA temp_store=MEMORY")
        return con

    def _can_pool_ro(self, repo_root: str | Path, db_path: Path) -> bool:
        return (
            not self._is_ephemeral_fast(repo_root)
            and not self._is_ephemeral_fast(db_path)
        )

    @contextlib.contextmanager
    def _ro_session(self, repo_root: str | Path, db_path: Path) -> Iterator[sqlite3.Connection]:
        """Yield a thread-safe RO SQLite connection (pooled via SLOT_GRAPH_RO + checkout for non-ephemeral repos,
        strictly ephemeral open/close for temp/branch DBs -> 0 WinError 32, 0 cross-thread SIGSEGV).
        """
        if not self._closed and self._can_pool_ro(repo_root, db_path):
            reg = ace_common.get_hot_repo_registry()
            ro_slot = f"{ace_common.SLOT_GRAPH_RO}:{ace_common.norm_path_key(db_path)}"
            reg.get_or_create(repo_root, ro_slot, lambda: _GraphRoPoolHandle(db_path))
            rkey = (str(repo_root), ro_slot)
            if rkey not in self._registered_ro_slots:
                with self._ro_lock:
                    self._registered_ro_slots.add(rkey)
            with reg.checkout(repo_root, ro_slot) as handle:
                if isinstance(handle, _GraphRoPoolHandle):
                    pair = handle.acquire()
                    if pair is not None:
                        con, rlk = pair
                        with rlk:
                            if not handle._closed:
                                yield con
                                return
        con = self._open_db_ro(db_path)
        try:
            yield con
        finally:
            try:
                con.close()
            except Exception:
                pass

    @staticmethod
    def _db_stat_sig(db_path: Path) -> tuple[int, int, int, int]:
        """Fast stat signature of (db mtime_ns, db size, wal mtime_ns, wal size) with 0 open handles."""
        try:
            st = os.stat(db_path)
            dm, ds = int(st.st_mtime_ns), int(st.st_size)
        except OSError:
            return (0, -1, 0, -1)
        wal_p = Path(str(db_path) + "-wal")
        try:
            wst = os.stat(wal_p)
            wm, ws = int(wst.st_mtime_ns), int(wst.st_size)
            if ws == 0:
                wm = 0
        except OSError:
            wm, ws = 0, 0
        return (dm, ds, wm, ws)

    @staticmethod
    def _create_schema(con: sqlite3.Connection) -> None:
        # Drop triggers & tables cleanly if migrating schema
        for stmt in (
            "DROP TRIGGER IF EXISTS nodes_ai",
            "DROP TRIGGER IF EXISTS nodes_ad",
            "DROP TRIGGER IF EXISTS nodes_au",
            "DROP TABLE IF EXISTS nodes_fts",
            "DROP TABLE IF EXISTS file_metrics",
            "DROP TABLE IF EXISTS unresolved_refs",
            "DROP TABLE IF EXISTS edges",
            "DROP TABLE IF EXISTS imports",
            "DROP TABLE IF EXISTS nodes",
            "DROP TABLE IF EXISTS files",
        ):
            con.execute(stmt)

        ddl_stmts = [
            """CREATE TABLE files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rel_path TEXT UNIQUE NOT NULL,
                norm_path TEXT UNIQUE NOT NULL,
                lang TEXT NOT NULL,
                mtime_ns INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                content_sha1 TEXT NOT NULL DEFAULT '',
                indexed_at_ns INTEGER NOT NULL DEFAULT 0,
                package_or_ns TEXT NOT NULL DEFAULT '',
                is_test INTEGER NOT NULL DEFAULT 0,
                parse_ms REAL NOT NULL DEFAULT 0.0,
                error_count INTEGER NOT NULL DEFAULT 0
            )""",
            """CREATE TABLE nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                qualname TEXT NOT NULL,
                parent_node_id INTEGER,
                signature TEXT NOT NULL DEFAULT '',
                return_type TEXT NOT NULL DEFAULT '',
                modifiers TEXT NOT NULL DEFAULT '',
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                body_sha1 TEXT NOT NULL DEFAULT '',
                meta_json TEXT NOT NULL DEFAULT '{}'
            )""",
            """CREATE VIRTUAL TABLE nodes_fts USING fts5(
                name, qualname, signature,
                content='nodes', content_rowid='id', tokenize='unicode61'
            )""",
            """CREATE TRIGGER nodes_ai AFTER INSERT ON nodes BEGIN
                INSERT INTO nodes_fts(rowid, name, qualname, signature)
                VALUES (new.id, new.name, new.qualname, new.signature);
            END""",
            """CREATE TRIGGER nodes_ad AFTER DELETE ON nodes BEGIN
                INSERT INTO nodes_fts(nodes_fts, rowid, name, qualname, signature)
                VALUES ('delete', old.id, old.name, old.qualname, old.signature);
            END""",
            """CREATE TRIGGER nodes_au AFTER UPDATE ON nodes BEGIN
                INSERT INTO nodes_fts(nodes_fts, rowid, name, qualname, signature)
                VALUES ('delete', old.id, old.name, old.qualname, old.signature);
                INSERT INTO nodes_fts(rowid, name, qualname, signature)
                VALUES (new.id, new.name, new.qualname, new.signature);
            END""",
            """CREATE TABLE edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_node_id INTEGER REFERENCES nodes(id) ON DELETE CASCADE,
                src_file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
                dst_node_id INTEGER REFERENCES nodes(id) ON DELETE SET NULL,
                dst_file_id INTEGER REFERENCES files(id) ON DELETE SET NULL,
                kind TEXT NOT NULL,
                raw_target TEXT NOT NULL,
                receiver TEXT NOT NULL DEFAULT '',
                receiver_type_hint TEXT NOT NULL DEFAULT '',
                line INTEGER NOT NULL DEFAULT 0,
                confidence REAL NOT NULL DEFAULT 0.0,
                resolution_mode TEXT NOT NULL DEFAULT 'static_ast_only',
                meta_json TEXT NOT NULL DEFAULT '{}'
            )""",
            """CREATE TABLE imports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
                raw_import TEXT NOT NULL,
                imported_name TEXT NOT NULL DEFAULT '',
                alias TEXT NOT NULL DEFAULT '',
                is_wildcard INTEGER NOT NULL DEFAULT 0,
                is_static INTEGER NOT NULL DEFAULT 0,
                resolved_file_id INTEGER REFERENCES files(id) ON DELETE SET NULL,
                line INTEGER NOT NULL DEFAULT 0
            )""",
            """CREATE TABLE unresolved_refs (
                src_file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
                raw_target TEXT NOT NULL,
                PRIMARY KEY (src_file_id, raw_target)
            )""",
            """CREATE TABLE file_metrics (
                file_id INTEGER PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
                pagerank REAL NOT NULL DEFAULT 0.0,
                in_deg INTEGER NOT NULL DEFAULT 0,
                out_deg INTEGER NOT NULL DEFAULT 0,
                churn_30d INTEGER NOT NULL DEFAULT 0
            )""",
            "CREATE INDEX idx_nodes_name ON nodes(name)",
            "CREATE INDEX idx_nodes_name_lower ON nodes(lower(name))",
            "CREATE INDEX idx_nodes_qualname ON nodes(qualname)",
            "CREATE INDEX idx_nodes_qualname_lower ON nodes(lower(qualname))",
            "CREATE INDEX idx_nodes_file ON nodes(file_id)",
            "CREATE INDEX idx_nodes_parent ON nodes(parent_node_id)",
            "CREATE INDEX idx_edges_src ON edges(src_node_id)",
            "CREATE INDEX idx_edges_src_file ON edges(src_file_id)",
            "CREATE INDEX idx_edges_dst_file ON edges(dst_file_id)",
            "CREATE INDEX idx_edges_kind_dst_file ON edges(kind, dst_file_id)",
            "CREATE INDEX idx_edges_dst_node_conf ON edges(dst_node_id, confidence)",
            "CREATE INDEX idx_edges_kind_raw ON edges(kind, raw_target)",
            "CREATE INDEX idx_imports_file ON imports(file_id)",
            "CREATE INDEX idx_imports_resolved ON imports(resolved_file_id)",
            "CREATE INDEX idx_unresolved_target ON unresolved_refs(raw_target)",
        ]
        for stmt in ddl_stmts:
            con.execute(stmt)
        con.execute("INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('schema_version', ?)", (SCHEMA_VERSION,))
        con.execute("INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('graph_schema_version', ?)", (GRAPH_SCHEMA_VERSION,))
        con.execute("INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('cold_built', '0')")

    # -------------------- Dirty Discovery & Scanning --------------------
    def _load_recent_mutations(self, since_ns: int, repo_root_norm: str) -> list[str]:
        sdb = self.state_db_path
        if not sdb.is_file():
            return []
        prefix = repo_root_norm + os.sep
        since_i = int(since_ns)
        # Fast lock-free BufferedAceStatePool snapshot for non-ephemeral state DBs (< 0.05 ms!)
        if not ace_common.is_ephemeral_repo_path(sdb):
            try:
                muts = ace_common.get_state_pool(sdb).get_mutations_snapshot()
                out: list[str] = []
                for np, ts_ns in muts.items():
                    if int(ts_ns) > since_i:
                        npl = ace_common.norm_path_key(np)
                        if npl == repo_root_norm or npl.startswith(prefix):
                            out.append(npl)
                return out
            except Exception:
                pass
        # Stat-signature cached read for ephemeral state_db_path (0 SQLite opens when unchanged, 0 held handles!)
        sdb_key = ace_common.norm_path_key(sdb)
        cur_sig = self._db_stat_sig(sdb)
        cached = self._ephemeral_sdb_cache.get(sdb_key)
        if cached is not None and cached[0] == cur_sig:
            muts_map = cached[1]
        else:
            muts_map = {}
            try:
                uri = sdb.resolve().as_uri() + "?mode=ro"
                con = sqlite3.connect(uri, uri=True, timeout=2.0)
                try:
                    for np, ts_ns in con.execute("SELECT norm_path, mutated_at_ns FROM file_mutations").fetchall():
                        muts_map[ace_common.norm_path_key(np)] = int(ts_ns)
                except sqlite3.OperationalError:
                    muts_map = {}
                finally:
                    con.close()
                self._ephemeral_sdb_cache[sdb_key] = (cur_sig, muts_map)
            except Exception:
                return []
        return [npl for npl, ts_ns in muts_map.items() if ts_ns > since_i and (npl == repo_root_norm or npl.startswith(prefix))]

    @staticmethod
    def _scan_workspace_files(
        repo_root: str,
        walked_files: list[tuple[str, int, int]] | None = None,
    ) -> dict[str, tuple[str, str, str, int, int]]:
        """Filtered workspace scan via ace_common.get_fast_repo_fingerprint (source-aware, junction/cycle-safe).
        Returns {norm_path: (abs_path, rel_path, lang, mtime_ns, size_bytes)}.
        """
        found: dict[str, tuple[str, str, str, int, int]] = {}
        if walked_files is None:
            _, walked_files = ace_common.get_fast_repo_fingerprint(repo_root, skip_fn=ace_common.should_skip_dir)
        root_abs = os.path.abspath(repo_root)
        for rel_posix, mtime_ns, size_bytes in walked_files:
            lang = _should_index_file(rel_posix, size_bytes)
            if not lang:
                continue
            abs_p = os.path.join(root_abs, rel_posix.replace("/", os.sep))
            np = ace_common.norm_path_key(abs_p)
            found[np] = (abs_p, rel_posix, lang, int(mtime_ns), int(size_bytes))
        return found

    @staticmethod
    def _git_status_dirty(repo_root: str) -> Optional[list[str]]:
        """Run `git status --porcelain -uall` safely without blocking or window popups."""
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        try:
            proc = subprocess.run(
                ["git", "-C", repo_root, "status", "--porcelain", "-uall", "-z"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
                creationflags=flags,
            )
            if proc.returncode != 0:
                return None
            raw = proc.stdout.decode("utf-8", errors="replace")
            paths: list[str] = []
            parts = raw.split("\x00")
            i = 0
            while i < len(parts):
                item = parts[i]
                i += 1
                if len(item) < 4:
                    continue
                status = item[:2]
                rel = item[3:]
                paths.append(os.path.abspath(os.path.join(repo_root, rel)))
                if status[0] in ("R", "C") and i < len(parts):
                    old_rel = parts[i]
                    i += 1
                    paths.append(os.path.abspath(os.path.join(repo_root, old_rel)))
            return paths
        except Exception:
            return None

    @staticmethod
    def _git_head_sha(repo_root: str) -> str:
        return ace_common.read_git_head_fast(repo_root, short=True)

    @staticmethod
    def _git_diff_files(repo_root: str, old_sha: str, new_sha: str) -> Optional[list[str]]:
        if not old_sha or not new_sha or old_sha == new_sha:
            return []
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        try:
            proc = subprocess.run(
                ["git", "-C", repo_root, "diff", "--name-only", old_sha, new_sha],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=4.0,
                creationflags=flags,
            )
            if proc.returncode != 0:
                return None
            out = [
                os.path.abspath(os.path.join(repo_root, ln.strip()))
                for ln in proc.stdout.decode("utf-8", errors="replace").splitlines()
                if ln.strip()
            ]
            return out
        except Exception:
            return None

    # -------------------- Resolution Engine (Strict 3-Rule Guard + 2-Pass Chained) --------------------
    @staticmethod
    def _load_ts_paths(repo_root: str | None) -> tuple[str, dict[str, list[str]]]:
        """Parse tsconfig.json / jsconfig.json compilerOptions.baseUrl and paths (JSONC-safe)."""
        if not repo_root:
            return "", {}
        root_p = Path(repo_root)
        for cfg_name in ("tsconfig.json", "jsconfig.json"):
            cfg_p = root_p / cfg_name
            if not cfg_p.is_file():
                continue
            try:
                raw = cfg_p.read_text(encoding="utf-8", errors="replace")
                clean = _strip_c_comments_preserve_lines(raw)
                clean = re.sub(r",\s*([}\]])", r"\1", clean)
                data = json.loads(clean)
                if not isinstance(data, dict):
                    continue
                co = data.get("compilerOptions")
                if not isinstance(co, dict):
                    continue
                base_url = str(co.get("baseUrl") or "").strip().replace("\\", "/").strip("./")
                raw_paths = co.get("paths")
                paths_map: dict[str, list[str]] = {}
                if isinstance(raw_paths, dict):
                    for k, v in raw_paths.items():
                        if isinstance(v, list):
                            vals = [str(x).strip().replace("\\", "/").lstrip("./") for x in v if isinstance(x, str) and x.strip()]
                            if vals:
                                paths_map[str(k)] = vals
                return base_url, paths_map
            except Exception:
                continue
        return "", {}

    @staticmethod
    def _discover_cpp_include_roots(repo_root: str | None, by_rel_lower: dict[str, int]) -> list[str]:
        """Discover C/C++ #include roots (standard dirs, repo include/ dirs, and CMakeLists.txt)."""
        roots: list[str] = ["include/", "inc/", "src/", "ggml/include/", "ggml/src/", "common/"]
        seen: set[str] = set(roots)

        def _add_root(r: str) -> None:
            rn = r.replace("\\", "/").strip("./").lower()
            if not rn:
                return
            rn = rn.rstrip("/") + "/"
            if rn not in seen:
                seen.add(rn)
                roots.append(rn)

        for rel_l in by_rel_lower:
            parts = rel_l.split("/")
            for i, seg in enumerate(parts[:-1]):
                if seg in ("include", "inc"):
                    _add_root("/".join(parts[: i + 1]))

        if repo_root:
            root_p = Path(repo_root)
            cmake_files: list[Path] = []
            top_cm = root_p / "CMakeLists.txt"
            if top_cm.is_file():
                cmake_files.append(top_cm)
            try:
                for ent in os.scandir(repo_root):
                    if ent.is_dir(follow_symlinks=False) and not _graph_skip_dir(ent.name, ()):
                        sub_cm = Path(ent.path) / "CMakeLists.txt"
                        if sub_cm.is_file():
                            cmake_files.append(sub_cm)
            except OSError:
                pass
            for cm in cmake_files[:12]:
                try:
                    txt = cm.read_text(encoding="utf-8", errors="replace")
                    rel_base = os.path.relpath(str(cm.parent), repo_root).replace("\\", "/")
                    if rel_base == ".":
                        rel_base = ""
                    for m in re.finditer(r"(?:target_include_directories|include_directories)\s*\(([^)]+)\)", txt, re.IGNORECASE):
                        for tok in re.split(r"\s+", m.group(1)):
                            t = tok.strip('"\'')
                            if not t or t.upper() in ("PUBLIC", "PRIVATE", "INTERFACE", "SYSTEM", "BEFORE", "AFTER"):
                                continue
                            t = re.sub(r"\$\{(?:CMAKE_CURRENT_SOURCE_DIR|CMAKE_SOURCE_DIR|PROJECT_SOURCE_DIR)\}/?", "", t)
                            t = t.strip("/")
                            if not t or "$" in t:
                                continue
                            full = f"{rel_base}/{t}" if rel_base else t
                            _add_root(full)
                except OSError:
                    continue
        return roots

    @staticmethod
    def _build_file_lookup_indexes(con: sqlite3.Connection, repo_root: str | None = None) -> dict[str, Any]:
        """Lightweight file-path index (1 row per file, NOT per node — stays O(F) small & fast)."""
        rows = con.execute("SELECT id, rel_path, norm_path, lang, package_or_ns, is_test FROM files").fetchall()
        by_id: dict[int, tuple[str, str, str, str, int]] = {}
        by_rel_lower: dict[str, int] = {}
        by_basename_lower: dict[str, list[int]] = collections.defaultdict(list)
        by_stem_lower: dict[str, list[int]] = collections.defaultdict(list)
        by_pkg: dict[str, list[int]] = collections.defaultdict(list)
        by_pkg_lower: dict[str, list[int]] = collections.defaultdict(list)
        by_dir: dict[str, list[int]] = collections.defaultdict(list)
        shader_files: dict[int, str] = {}
        for fid, rel, np, lang, pkg, is_t in rows:
            by_id[fid] = (rel, np, lang, pkg, is_t)
            rl = rel.lower()
            by_rel_lower[rl] = fid
            base = os.path.basename(rl)
            by_basename_lower[base].append(fid)
            stem = os.path.splitext(base)[0]
            by_stem_lower[stem].append(fid)
            drel = os.path.dirname(rl)
            by_dir[drel].append(fid)
            if pkg:
                by_pkg[pkg].append(fid)
                by_pkg_lower[pkg.lower()].append(fid)
            if lang == "glsl":
                shader_files[fid] = rel
        ts_base_url, ts_paths = AceGraphEngine._load_ts_paths(repo_root)
        cpp_include_roots = AceGraphEngine._discover_cpp_include_roots(repo_root, by_rel_lower)
        return {
            "by_id": by_id,
            "by_rel_lower": by_rel_lower,
            "by_basename_lower": by_basename_lower,
            "by_stem_lower": by_stem_lower,
            "by_pkg": by_pkg,
            "by_pkg_lower": by_pkg_lower,
            "by_dir": by_dir,
            "shader_files": shader_files,
            "ts_base_url": ts_base_url,
            "ts_paths": ts_paths,
            "cpp_include_roots": cpp_include_roots,
        }

    @staticmethod
    def _resolve_single_import(
        src_rel: str,
        src_lang: str,
        raw_imp: str,
        fidx: dict[str, Any],
    ) -> Optional[int]:
        """Resolve an import/include statement to a workspace file_id."""
        by_rel = fidx["by_rel_lower"]
        by_base = fidx["by_basename_lower"]
        by_stem = fidx["by_stem_lower"]
        by_dir = fidx.get("by_dir", {})
        src_dir = os.path.dirname(src_rel).replace("\\", "/")
        ri = raw_imp.strip().replace("\\", "/")
        if not ri:
            return None

        # 1. GLSL pack-root-relative `#include "/lib/..."` (nearest shaders/ ancestor -> file-rel -> repo root)
        if src_lang == "glsl":
            if ri.startswith("/"):
                sub = ri.lstrip("/").lower()
                parts = src_dir.split("/") if src_dir else []
                for idx in range(len(parts) - 1, -1, -1):
                    if parts[idx].lower() == "shaders":
                        cand = "/".join(parts[: idx + 1]).lower() + "/" + sub
                        if cand in by_rel:
                            return by_rel[cand]
                for idx in range(len(parts), 0, -1):
                    cand = "/".join(parts[:idx]).lower() + "/" + sub
                    if cand in by_rel:
                        return by_rel[cand]
                if sub in by_rel:
                    return by_rel[sub]
            else:
                joined = os.path.normpath(os.path.join(src_dir, ri)).replace("\\", "/").lstrip("./").lower()
                if joined in by_rel:
                    return by_rel[joined]
                parts = src_dir.split("/") if src_dir else []
                for idx in range(len(parts) - 1, -1, -1):
                    if parts[idx].lower() == "shaders":
                        s_base = "/".join(parts[: idx + 1]).lower()
                        for cand in (s_base + "/" + ri.lower(), s_base + "/include/" + ri.lower()):
                            if cand in by_rel:
                                return by_rel[cand]
            ri_low = "/" + ri.lstrip("/").lower()
            top = src_rel.split("/", 1)[0].lower() if "/" in src_rel else ""
            cands = [fid for fid, srel in fidx["shader_files"].items() if ("/" + srel.lower()).endswith(ri_low)]
            if len(cands) == 1:
                return cands[0]
            if cands and top:
                same_pack = [fid for fid in cands if fidx["shader_files"][fid].lower().startswith(top + "/")]
                if same_pack:
                    return same_pack[0]
            return None

        # 2. C / C++ `#include` (relative, repo root, auto-discovered include roots + CMakeLists.txt)
        if src_lang in ("c", "cpp"):
            joined = os.path.normpath(os.path.join(src_dir, ri)).replace("\\", "/").lstrip("./").lower()
            if joined in by_rel:
                return by_rel[joined]
            ri_l = ri.lower()
            if ri_l in by_rel:
                return by_rel[ri_l]
            for prefix in fidx.get("cpp_include_roots", ("include/", "inc/", "src/", "ggml/include/", "ggml/src/", "common/")):
                if (prefix + ri_l) in by_rel:
                    return by_rel[prefix + ri_l]
            base = os.path.basename(ri_l)
            cands = by_base.get(base, [])
            if len(cands) == 1:
                return cands[0]
            if cands:
                suf = "/" + ri_l
                suf_hits = [fid for fid in cands if ("/" + fidx["by_id"][fid][0].lower()).endswith(suf)]
                if len(suf_hits) == 1:
                    return suf_hits[0]
            return None

        # 3. Java / Kotlin
        if src_lang in ("java", "kotlin"):
            clean = ri[:-2] if ri.endswith(".*") else ri
            parts = clean.split(".")
            for trim in (0, 1):
                if len(parts) - trim < 1:
                    continue
                sub = "/".join(parts[: len(parts) - trim]).lower()
                for ext in (".java", ".kt"):
                    suf = "/" + sub + ext
                    stem = parts[len(parts) - trim - 1].lower()
                    for fid in by_stem.get(stem, []):
                        rlow = "/" + fidx["by_id"][fid][0].lower()
                        if rlow.endswith(suf):
                            return fid
            return None

        # 4. Python
        if src_lang == "python":
            dots = len(ri) - len(ri.lstrip("."))
            mod_part = ri.lstrip(".")
            if dots > 0:
                base_dir = src_dir
                for _ in range(dots - 1):
                    base_dir = os.path.dirname(base_dir)
                segs = mod_part.split(".") if mod_part else []
                for trim in (0, 1):
                    if trim and not segs:
                        continue
                    rel_try = "/".join([base_dir] + segs[: len(segs) - trim]).strip("/").lower()
                    for cand in (rel_try + ".py", rel_try + "/__init__.py"):
                        if cand in by_rel:
                            return by_rel[cand]
                return None
            segs = mod_part.split(".")
            for trim in (0, 1):
                if len(segs) - trim < 1:
                    continue
                sub = "/".join(segs[: len(segs) - trim]).lower()
                for cand in (sub + ".py", sub + "/__init__.py"):
                    if cand in by_rel:
                        return by_rel[cand]
                stem = segs[len(segs) - trim - 1].lower()
                for fid in by_stem.get(stem, []):
                    rl = "/" + fidx["by_id"][fid][0].lower()
                    if rl.endswith("/" + sub + ".py") or rl.endswith("/" + sub + "/__init__.py"):
                        return fid
            return None

        # 5. TypeScript / JavaScript (relative + tsconfig.json paths + baseUrl + index barrels)
        if src_lang in ("typescript", "tsx", "javascript"):
            def _probe_ts_base(base_p: str) -> Optional[int]:
                b_low = base_p.replace("\\", "/").lstrip("./").lower()
                b_no_ext = re.sub(r"\.(?:js|mjs|cjs|jsx|ts|tsx|mts|cts)$", "", b_low)
                for b in (b_low, b_no_ext):
                    if b in by_rel:
                        return by_rel[b]
                    for ext in (".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mts", "/index.mjs"):
                        if (b + ext) in by_rel:
                            return by_rel[b + ext]
                return None

            if ri.startswith("."):
                joined = os.path.normpath(os.path.join(src_dir, ri)).replace("\\", "/")
                hit = _probe_ts_base(joined)
                if hit is not None:
                    return hit
            # tsconfig.json / jsconfig.json compilerOptions.paths
            ts_paths: dict[str, list[str]] = fidx.get("ts_paths") or {}
            ts_base: str = fidx.get("ts_base_url") or ""
            for pat, targets in ts_paths.items():
                if "*" in pat:
                    p_pre, p_suf = pat.split("*", 1)
                    if ri.startswith(p_pre) and ri.endswith(p_suf):
                        mid = ri[len(p_pre): len(ri) - len(p_suf) if p_suf else len(ri)]
                        for tgt in targets:
                            mapped = tgt.replace("*", mid)
                            if ts_base and not mapped.startswith(ts_base + "/"):
                                hit = _probe_ts_base(f"{ts_base}/{mapped}")
                                if hit is not None:
                                    return hit
                            hit = _probe_ts_base(mapped)
                            if hit is not None:
                                return hit
                elif ri == pat:
                    for tgt in targets:
                        if ts_base:
                            hit = _probe_ts_base(f"{ts_base}/{tgt}")
                            if hit is not None:
                                return hit
                        hit = _probe_ts_base(tgt)
                        if hit is not None:
                            return hit
            if ts_base:
                hit = _probe_ts_base(f"{ts_base}/{ri}")
                if hit is not None:
                    return hit
            return _probe_ts_base(ri)

        # 6. Rust (`mod::foo`, `crate::...`, `super::...`, `self::...`)
        if src_lang == "rust":
            src_stem = os.path.splitext(os.path.basename(src_rel))[0].lower()
            is_mod_root = src_stem in ("mod", "lib", "main")
            src_parts = [p for p in src_dir.split("/") if p]
            # Locate nearest crate src/ root
            crate_src_dir = ""
            for i in range(len(src_parts) - 1, -1, -1):
                if src_parts[i].lower() == "src":
                    crate_src_dir = "/".join(src_parts[: i + 1]).lower()
                    break

            def _probe_rs(base_dir_l: str, segs: list[str]) -> Optional[int]:
                for trim in (0, 1):
                    if len(segs) - trim < 1:
                        continue
                    sub = "/".join(segs[: len(segs) - trim]).lower()
                    pref = f"{base_dir_l}/{sub}" if base_dir_l else sub
                    for cand in (pref + ".rs", pref + "/mod.rs"):
                        if cand in by_rel:
                            return by_rel[cand]
                if base_dir_l:
                    for cand in (base_dir_l + "/lib.rs", base_dir_l + "/mod.rs"):
                        if cand in by_rel:
                            return by_rel[cand]
                return None

            if ri.startswith("mod::"):
                mnm = ri[5:].strip().lower()
                cands_dir = [src_dir.lower()]
                if not is_mod_root:
                    cands_dir.append(f"{src_dir.lower()}/{src_stem}" if src_dir else src_stem)
                for d in cands_dir:
                    pref = f"{d}/{mnm}" if d else mnm
                    for cand in (pref + ".rs", pref + "/mod.rs"):
                        if cand in by_rel:
                            return by_rel[cand]
                return None

            clean_rs = ri[:-3] if ri.endswith("::*") else ri
            parts_rs = [p for p in clean_rs.split("::") if p]
            if not parts_rs:
                return None
            if parts_rs[0] == "crate":
                rest = parts_rs[1:]
                hit = _probe_rs(crate_src_dir, rest)
                if hit is not None:
                    return hit
                if crate_src_dir != "":
                    hit = _probe_rs("", rest)
                    if hit is not None:
                        return hit
                return None
            if parts_rs[0] == "self":
                cur_base = src_dir.lower() if is_mod_root else (f"{src_dir.lower()}/{src_stem}" if src_dir else src_stem)
                return _probe_rs(cur_base, parts_rs[1:])
            if parts_rs[0] == "super":
                up_cnt = 0
                while up_cnt < len(parts_rs) and parts_rs[up_cnt] == "super":
                    up_cnt += 1
                rest = parts_rs[up_cnt:]
                cur_d = src_dir.lower()
                steps = up_cnt if is_mod_root else max(0, up_cnt - 1)
                for _ in range(steps):
                    cur_d = os.path.dirname(cur_d)
                return _probe_rs(cur_d, rest)
            # External or bare crate module path
            hit = _probe_rs(crate_src_dir, parts_rs)
            if hit is not None:
                return hit
            return _probe_rs("", parts_rs)

        # 7. Go package imports -> match package directory in `by_dir`
        if src_lang == "go":
            ri_l = ri.strip("/").lower()
            if ri_l in by_dir:
                go_fids = [fid for fid in by_dir[ri_l] if fidx["by_id"][fid][2] == "go" and not fidx["by_id"][fid][4]]
                if go_fids:
                    return go_fids[0]
            # Suffix match for module-prefixed paths (e.g. `example.com/app/pkg/render` -> `pkg/render`)
            segs = [s for s in ri_l.split("/") if s]
            for start_i in range(1, len(segs)):
                sub_dir = "/".join(segs[start_i:])
                if sub_dir in by_dir:
                    go_fids = [fid for fid in by_dir[sub_dir] if fidx["by_id"][fid][2] == "go" and not fidx["by_id"][fid][4]]
                    if go_fids:
                        return go_fids[0]
            return None

        # 8. Generic suffix match (C#, Lua)
        clean = ri.replace("::", "/").replace(".", "/").lower()
        stem = os.path.basename(clean)
        for fid in by_stem.get(stem, []):
            rl = fidx["by_id"][fid][0].lower()
            if clean in rl:
                return fid
        return None

    @staticmethod
    def _fetch_nodes_by_names(con: sqlite3.Connection, names: set[str]) -> dict[str, list[tuple[int, int, str, str, str, Optional[int], str, str]]]:
        """O(k) SQLite-indexed fetch via idx_nodes_name (NEVER SELECT * FROM nodes!)."""
        out: dict[str, list[tuple[int, int, str, str, str, Optional[int], str, str]]] = collections.defaultdict(list)
        if not names:
            return out
        name_list = list(names)
        for i in range(0, len(name_list), 500):
            chunk = name_list[i: i + 500]
            qmarks = ",".join("?" for _ in chunk)
            rows = con.execute(
                f"SELECT id, file_id, kind, name, qualname, parent_node_id, return_type, meta_json "
                f"FROM nodes WHERE name IN ({qmarks})",
                chunk,
            ).fetchall()
            for r in rows:
                out[r[3]].append(r)
        return out

    @staticmethod
    def _resolve_files_edges(
        con: sqlite3.Connection,
        parsed_by_fid: dict[int, tuple[ParsedFile, dict[int, int]]],
        fidx: dict[str, Any],
    ) -> None:
        """O(k) edge resolver with Strict 3-Rule Receiver Guard + 2-Pass Chained Propagation."""
        if not parsed_by_fid:
            return

        # 1. Resolve imports for these files first
        imp_info_by_fid: dict[int, dict[str, Any]] = {}
        # Pass 1a: Resolve direct import rows for all files in parsed_by_fid FIRST so barrel re-exports are populated!
        raw_imp_rows_by_fid: dict[int, list[tuple[Any, ...]]] = {}
        for fid, (pf, _) in parsed_by_fid.items():
            imp_rows = con.execute(
                "SELECT id, raw_import, imported_name, alias, is_wildcard, is_static FROM imports WHERE file_id=?",
                (fid,),
            ).fetchall()
            raw_imp_rows_by_fid[fid] = imp_rows
            updates: list[tuple[Optional[int], int]] = []
            for imp_id, raw_imp, _imp_nm, _alias, _is_wc, _is_st in imp_rows:
                rfid = AceGraphEngine._resolve_single_import(pf.rel_path, pf.lang, raw_imp, fidx)
                updates.append((rfid, imp_id))
            if updates:
                con.executemany("UPDATE imports SET resolved_file_id=? WHERE id=?", updates)

        # Pass 1b: Build per-file resolved_fids, alias_to_fid, external_names + barrel/transitive/Go-dir expansion
        by_dir = fidx.get("by_dir", {})
        for fid, (pf, _) in parsed_by_fid.items():
            resolved_fids: set[int] = set()
            external_names: set[str] = set()
            alias_to_fid: dict[str, int] = {}
            imp_rows = con.execute(
                "SELECT id, raw_import, imported_name, alias, is_wildcard, is_static, resolved_file_id FROM imports WHERE file_id=?",
                (fid,),
            ).fetchall()
            for _imp_id, raw_imp, imp_nm, alias, _is_wc, _is_st, rfid in imp_rows:
                if rfid is not None:
                    resolved_fids.add(rfid)
                    if alias and alias != "reexport" and pf.lang not in ("glsl", "c", "cpp"):
                        alias_to_fid[alias] = rfid
                    if imp_nm and imp_nm != "*":
                        alias_to_fid[imp_nm] = rfid
                    base_stem = os.path.splitext(os.path.basename(fidx["by_id"][rfid][0]))[0]
                    alias_to_fid[base_stem] = rfid
                    # Go package import: include ALL non-test sibling .go files in that package directory!
                    if pf.lang == "go":
                        rdir = os.path.dirname(fidx["by_id"][rfid][0]).lower()
                        for sfid in by_dir.get(rdir, ()):
                            sinfo = fidx["by_id"].get(sfid)
                            if sinfo and sinfo[2] == "go" and not sinfo[4]:
                                resolved_fids.add(sfid)
                else:
                    if alias and alias != "reexport" and pf.lang not in ("glsl", "c", "cpp"):
                        external_names.add(alias)
                    if imp_nm and imp_nm != "*":
                        external_names.add(imp_nm)
                    first_seg = raw_imp.split(".")[0].split("/")[0]
                    if first_seg:
                        external_names.add(first_seg)

            # Go same-dir package resolution: sibling .go files in same package directory are always visible!
            if pf.lang == "go":
                my_dir = os.path.dirname(pf.rel_path).lower()
                for sfid in by_dir.get(my_dir, ()):
                    if sfid == fid:
                        continue
                    sinfo = fidx["by_id"].get(sfid)
                    if sinfo and sinfo[2] == "go":
                        if (not sinfo[4] or pf.is_test) and (not pf.package_or_ns or not sinfo[3] or sinfo[3] == pf.package_or_ns):
                            resolved_fids.add(sfid)

            # TS/JS 2-hop barrel forwarding (`export { Foo } from './Foo'` / `export * from './sub'`)
            if pf.lang in ("typescript", "tsx", "javascript") and resolved_fids:
                frontier_b = set(resolved_fids)
                for _hop in range(2):
                    if not frontier_b:
                        break
                    qm_b = ",".join("?" for _ in frontier_b)
                    b_rows = con.execute(
                        f"SELECT file_id, imported_name, resolved_file_id FROM imports "
                        f"WHERE file_id IN ({qm_b}) AND alias='reexport' AND resolved_file_id IS NOT NULL",
                        list(frontier_b),
                    ).fetchall()
                    next_b: set[int] = set()
                    for b_src, b_imp_nm, b_dst in b_rows:
                        if b_dst not in resolved_fids:
                            resolved_fids.add(b_dst)
                            next_b.add(b_dst)
                        if b_imp_nm and b_imp_nm != "*":
                            alias_to_fid[b_imp_nm] = b_dst
                        else:
                            # Forward namespace alias if pointing to barrel
                            for a_k, a_v in list(alias_to_fid.items()):
                                if a_v == b_src and a_k == b_imp_nm:
                                    alias_to_fid[a_k] = b_dst
                    frontier_b = next_b

            # Transitive #include depth-3 for C/C++/GLSL
            if pf.lang in ("c", "cpp", "glsl") and resolved_fids:
                frontier_inc = set(resolved_fids)
                for _hop in range(2):
                    if not frontier_inc:
                        break
                    qmarks = ",".join("?" for _ in frontier_inc)
                    t_rows = con.execute(
                        f"SELECT DISTINCT resolved_file_id FROM imports WHERE file_id IN ({qmarks}) AND resolved_file_id IS NOT NULL",
                        list(frontier_inc),
                    ).fetchall()
                    next_inc: set[int] = set()
                    for (tfid,) in t_rows:
                        if tfid not in resolved_fids:
                            resolved_fids.add(tfid)
                            next_inc.add(tfid)
                    frontier_inc = next_inc

            imp_info_by_fid[fid] = {
                "resolved_fids": resolved_fids,
                "external_names": external_names,
                "alias_to_fid": alias_to_fid,
            }

        # 2. Collect ALL candidate target symbol names needed for O(k) indexed lookup
        needed_names: set[str] = set()
        for fid, (pf, _) in parsed_by_fid.items():
            for rn in pf.nodes:
                needed_names.add(rn.name)
                if rn.return_type:
                    needed_names.add(rn.return_type)
                for mt in rn.meta.get("mixin_targets", []):
                    needed_names.add(mt)
            for re_edge in pf.raw_edges:
                needed_names.add(re_edge.raw_target)
                if re_edge.kind == "MIXIN_REGISTERS" and "." in re_edge.raw_target:
                    needed_names.add(re_edge.raw_target.split(".")[-1])
                if re_edge.receiver_type_hint:
                    needed_names.add(re_edge.receiver_type_hint)
                if re_edge.receiver:
                    # Extract chain tokens (e.g. Initializer.CONFIG -> Initializer, CONFIG; getLookHelper() -> getLookHelper)
                    for seg in re.split(r"(?:->|\.|::)", re_edge.receiver):
                        clean_seg = seg.split("(")[0].strip("*& ")
                        if clean_seg and clean_seg not in ("this", "self", "super", "cls"):
                            needed_names.add(clean_seg)

        # Fetch indexed nodes for Pass 1
        nodes_by_name = AceGraphEngine._fetch_nodes_by_names(con, needed_names)

        # Pass 2: collect return_type targets discovered from Pass 1 nodes (for 2-pass chained propagation!)
        pass2_types: set[str] = set()
        for nlist in nodes_by_name.values():
            for r in nlist:
                rt = r[6]
                if rt and rt not in needed_names and rt not in EXTERNAL_COMMON_TYPES:
                    pass2_types.add(rt)
        if pass2_types:
            extra_nodes = AceGraphEngine._fetch_nodes_by_names(con, pass2_types)
            for k, v in extra_nodes.items():
                nodes_by_name[k].extend(v)

        # Build fast lookup maps from fetched candidate nodes
        type_kinds = {"class", "interface", "enum", "record", "struct", "trait", "namespace", "mixin", "object", "impl"}
        # workspace_types_by_name: name -> list[(node_id, file_id, qualname)]
        ws_types: dict[str, list[tuple[int, int, str]]] = collections.defaultdict(list)
        # FQN indexes for `ast_fqn_exact` static call / nested type resolution
        by_fqn_type: dict[str, list[tuple[int, int, str, str]]] = collections.defaultdict(list)
        by_pkg_type: dict[tuple[str, str], list[tuple[int, int, str]]] = collections.defaultdict(list)
        # Also fetch parent-name mapping for members already loaded!
        parent_ids_needed: set[int] = set()
        for nlist in nodes_by_name.values():
            for r in nlist:
                if r[2] in type_kinds:
                    ws_types[r[3]].append((r[0], r[1], r[4]))
                    fq_dot = r[4].replace("::", ".").lower()
                    by_fqn_type[fq_dot].append((r[0], r[1], r[3], r[4]))
                    f_pkg = fidx["by_id"].get(r[1], ("", "", "", "", 0))[3]
                    if f_pkg:
                        by_pkg_type[(f_pkg.lower(), r[3])].append((r[0], r[1], r[4]))
                if r[5] is not None:
                    parent_ids_needed.add(r[5])

        # Load parent type names & INHERITS edges for referenced classes (O(k)!)
        type_id_to_name: dict[int, str] = {}
        type_id_to_file: dict[int, int] = {}
        for tname, tlist in ws_types.items():
            for tid, tfid, _ in tlist:
                type_id_to_name[tid] = tname
                type_id_to_file[tid] = tfid
        missing_pids = [pid for pid in parent_ids_needed if pid not in type_id_to_name]
        for i in range(0, len(missing_pids), 500):
            chunk = missing_pids[i: i + 500]
            qm = ",".join("?" for _ in chunk)
            for tid, tfid, tnm in con.execute(f"SELECT id, file_id, name FROM nodes WHERE id IN ({qm})", chunk):
                type_id_to_name[tid] = tnm
                type_id_to_file[tid] = tfid

        # Map (class_name, member_name) -> list[node_row]
        members_by_cls: dict[tuple[str, str], list[tuple[int, int, str, str, str, Optional[int], str, str]]] = collections.defaultdict(list)
        for nm, nlist in nodes_by_name.items():
            for r in nlist:
                pid = r[5]
                if pid is not None and pid in type_id_to_name:
                    members_by_cls[(type_id_to_name[pid], nm)].append(r)
                elif "::" in r[4]:
                    cls_part = r[4].rsplit("::", 1)[0].split("::")[-1]
                    members_by_cls[(cls_part, nm)].append(r)
                elif '"go_receiver_type"' in r[7]:
                    m_gr = re.search(r'"go_receiver_type"\s*:\s*"([^"]+)"', r[7])
                    if m_gr:
                        members_by_cls[(m_gr.group(1), nm)].append(r)

        # Build local inheritance map from current parsed files + DB for super/inherited resolution
        inherits_by_cls: dict[str, set[str]] = collections.defaultdict(set)
        for fid, (pf, _) in parsed_by_fid.items():
            for re_e in pf.raw_edges:
                if re_e.kind in ("INHERITS", "IMPLEMENTS") and re_e.src_node_idx is not None:
                    inherits_by_cls[pf.nodes[re_e.src_node_idx].name].add(re_e.raw_target)
        # Also pull existing DB INHERITS for any type names in ws_types
        all_tids = list(type_id_to_name.keys())
        for i in range(0, len(all_tids), 500):
            chunk = all_tids[i: i + 500]
            qm = ",".join("?" for _ in chunk)
            for snid, rtgt in con.execute(
                f"SELECT src_node_id, raw_target FROM edges WHERE src_node_id IN ({qm}) AND kind IN ('INHERITS','IMPLEMENTS')",
                chunk,
            ):
                cnm = type_id_to_name.get(snid)
                if cnm:
                    inherits_by_cls[cnm].add(rtgt)

        # Sibling mixins targeting same target class (for @Shadow resolution!)
        mixins_by_target: dict[str, set[str]] = collections.defaultdict(set)
        for fid, (pf, _) in parsed_by_fid.items():
            for rn in pf.nodes:
                for mt in rn.meta.get("mixin_targets", []):
                    mixins_by_target[mt].add(rn.name)

        def _is_shadow(node_row: tuple[Any, ...]) -> bool:
            return '"shadow": true' in node_row[7]

        def _is_decl(node_row: tuple[Any, ...]) -> bool:
            return '"is_decl": true' in node_row[7]

        def _pick_best(
            cands: list[tuple[Any, ...]],
            prefer_fids: set[int],
            src_pkg: str,
            call_arity: Optional[int] = None,
            prefer_field: bool = False,
        ) -> tuple[Any, ...]:
            if len(cands) == 1:
                return cands[0]

            arity_needle = f'"arity": {call_arity}' if call_arity is not None else ""

            def _score(r: tuple[Any, ...]) -> tuple[int, int, int, int, int, int]:
                # Prefer matching arity (GLSL overloads), field kind if requested, non-shadow, non-decl, imported/same file, same package
                ar_hit = 1 if (arity_needle and arity_needle in r[7]) else 0
                fld_hit = 1 if (prefer_field and r[2] == "field") else 0
                ns = 0 if _is_shadow(r) else 1
                nd = 0 if _is_decl(r) else 1
                pf_hit = 1 if r[1] in prefer_fids else 0
                pkg_hit = 1 if (src_pkg and fidx["by_id"].get(r[1], ("", "", "", "", 0))[3] == src_pkg) else 0
                return (ar_hit, fld_hit, ns, nd, pf_hit, pkg_hit)

            return max(cands, key=_score)

        def _find_member_in_hierarchy(
            cls_name: str,
            mem_name: str,
            include_self: bool,
            prefer_fids: set[int],
            src_pkg: str,
            prefer_field: bool = False,
        ) -> Optional[tuple[Any, ...]]:
            visited: set[str] = set()
            q: collections.deque[str] = collections.deque()
            if include_self:
                q.append(cls_name)
            else:
                for b in inherits_by_cls.get(cls_name, ()):
                    q.append(b)
            while q:
                cur = q.popleft()
                if cur in visited:
                    continue
                visited.add(cur)
                hits = [r for r in members_by_cls.get((cur, mem_name), []) if not _is_shadow(r)]
                if prefer_field:
                    fld_only = [r for r in hits if r[2] == "field"]
                    if fld_only:
                        return _pick_best(fld_only, prefer_fids, src_pkg, prefer_field=True)
                if hits:
                    return _pick_best(hits, prefer_fids, src_pkg, prefer_field=prefer_field)
                for b in inherits_by_cls.get(cur, ()):
                    if b not in visited:
                        q.append(b)
            return None

        # Precompute fast shader path lookup for JSON_CONFIGURES_SHADER resolution
        shader_by_rel_lower: dict[str, int] = {srel.lower(): sfid for sfid, srel in fidx["shader_files"].items()}
        stage_exts_map: dict[str, tuple[str, ...]] = {
            "vertex": (".vsh", ".vert", ".glsl"),
            "fragment": (".fsh", ".frag", ".glsl"),
            "compute": (".comp", ".glsl"),
        }

        def _resolve_json_shader_file(json_rel: str, stage: str, raw_ref: str, implicit: bool) -> Optional[int]:
            clean = raw_ref.split(":", 1)[-1].strip().replace("\\", "/").lstrip("/")
            if not clean:
                return None
            exts = stage_exts_map.get(stage, (".vsh", ".fsh", ".comp", ".glsl"))
            jdir = os.path.dirname(json_rel).replace("\\", "/")
            jdir_l = jdir.lower()
            clean_l = clean.lower()
            base_l = os.path.basename(clean_l)
            has_ext = os.path.splitext(base_l)[1] in SHADER_EXTS

            if implicit:
                for ext in exts:
                    cand = f"{jdir_l}/{clean_l}{ext}" if jdir_l else f"{clean_l}{ext}"
                    if cand in shader_by_rel_lower:
                        return shader_by_rel_lower[cand]
                return None

            # Locate nearest shaders/ ancestor
            parts = jdir.split("/") if jdir else []
            sroot_l = ""
            for idx_p in range(len(parts) - 1, -1, -1):
                if parts[idx_p].lower() == "shaders":
                    sroot_l = "/".join(parts[: idx_p + 1]).lower()
                    break

            cands: list[str] = []
            if has_ext:
                if jdir_l:
                    cands.append(f"{jdir_l}/{clean_l}")
                if sroot_l:
                    cands.append(f"{sroot_l}/{clean_l}")
                cands.append(clean_l)
            else:
                for ext in exts:
                    if jdir_l:
                        cands.append(f"{jdir_l}/{clean_l}{ext}")
                        cands.append(f"{jdir_l}/{base_l}{ext}")
                    if sroot_l:
                        cands.append(f"{sroot_l}/{clean_l}{ext}")
                        cands.append(f"{sroot_l}/{clean_l}/{base_l}{ext}")
                        cands.append(f"{sroot_l}/core/{clean_l}/{base_l}{ext}")
                        cands.append(f"{sroot_l}/basic/{clean_l}/{base_l}{ext}")
                        cands.append(f"{sroot_l}/core/{base_l}/{base_l}{ext}")
                        cands.append(f"{sroot_l}/basic/{base_l}/{base_l}{ext}")
                        cands.append(f"{sroot_l}/include/{clean_l}{ext}")

            for c in cands:
                if c in shader_by_rel_lower:
                    return shader_by_rel_lower[c]

            # Suffix fallback among workspace shader files
            suffixes = [f"/{clean_l}"] if has_ext else [f"/{clean_l}{e}" for e in exts] + [f"/{base_l}{e}" for e in exts]
            for suf in suffixes:
                hits = [sfid for srl, sfid in shader_by_rel_lower.items() if ("/" + srl).endswith(suf)]
                if len(hits) == 1:
                    return hits[0]
                if hits and sroot_l:
                    in_root = [sfid for sfid in hits if fidx["shader_files"][sfid].lower().startswith(sroot_l + "/")]
                    if in_root:
                        return in_root[0]
                if hits:
                    return hits[0]
            return None

        # 3. Resolve edges for each file and batch-insert
        edges_to_insert: list[tuple[Any, ...]] = []
        unresolved_to_insert: list[tuple[int, str]] = []

        for fid, (pf, idx_to_nid) in parsed_by_fid.items():
            reads_emitted_in_file = 0
            seen_resolved_reads: set[tuple[Optional[int], int]] = set()
            imp_info = imp_info_by_fid[fid]
            resolved_fids: set[int] = imp_info["resolved_fids"]
            ext_names: set[str] = imp_info["external_names"]
            alias_to_fid: dict[str, int] = imp_info["alias_to_fid"]
            prefer_fids = resolved_fids | {fid}
            pkg_fids = set(fidx["by_pkg"].get(pf.package_or_ns, [])) if pf.package_or_ns else set()

            # Build per-file map of class temp_idx -> (class_name, mixin_targets)
            cls_info_local: dict[int, tuple[str, list[str]]] = {}
            for rn in pf.nodes:
                if rn.kind in type_kinds:
                    cls_info_local[rn.temp_idx] = (rn.name, list(rn.meta.get("mixin_targets", [])))

            # Map C/C++ header decl <-> cpp def partners (`DECL_DEF`)
            if pf.lang in ("c", "cpp"):
                for rn in pf.nodes:
                    if rn.kind in ("function", "method") and not rn.meta.get("is_decl", False):
                        snid = idx_to_nid.get(rn.temp_idx)
                        has_scope = "::" in rn.qualname
                        for cand in nodes_by_name.get(rn.name, []):
                            if cand[1] != fid and _is_decl(cand):
                                if has_scope:
                                    match_ok = (cand[4] == rn.qualname)
                                else:
                                    match_ok = ("::" not in cand[4] and cand[3] == rn.name)
                                if match_ok:
                                    edges_to_insert.append((
                                        snid, fid, cand[0], cand[1], "DECL_DEF", rn.qualname, "", "",
                                        rn.start_line, 0.99, "ast_decl_def", "{}",
                                    ))

            # Link test files (`TESTS` edges to imported/called non-test files)
            test_linked_fids: set[int] = set()
            if pf.is_test:
                for rfid in resolved_fids:
                    info = fidx["by_id"].get(rfid)
                    if info and not info[4]:
                        test_linked_fids.add(rfid)

            for re_e in pf.raw_edges:
                snid = idx_to_nid.get(re_e.src_node_idx) if re_e.src_node_idx is not None else None
                kind = re_e.kind
                tgt = re_e.raw_target
                recv = re_e.receiver
                hint = re_e.receiver_type_hint
                meta_j = json.dumps(re_e.meta, ensure_ascii=False) if re_e.meta else "{}"

                # Domain edges that are ALWAYS retained (even for external targets like vanilla MC classes!)
                if kind == "MIXIN_TARGETS":
                    dst_nid, dst_fid = None, None
                    if recv and tgt:
                        # Mixin hook targeting Class.method
                        hit = _find_member_in_hierarchy(recv, tgt, True, prefer_fids, pf.package_or_ns)
                        if hit:
                            dst_nid, dst_fid = hit[0], hit[1]
                        elif recv in ws_types:
                            dst_nid, dst_fid = ws_types[recv][0][0], ws_types[recv][0][1]
                    elif tgt in ws_types:
                        dst_nid, dst_fid = ws_types[tgt][0][0], ws_types[tgt][0][1]
                    edges_to_insert.append((
                        snid, fid, dst_nid, dst_fid, "MIXIN_TARGETS", tgt, recv, hint,
                        re_e.line, 0.96 if dst_nid else 0.90, "ast_mixin_exact", meta_j,
                    ))
                    continue

                if kind == "SHADER_BINDS":
                    dst_fid = None
                    if re_e.meta.get("role") == "ref":
                        tl = tgt.lower()
                        for sfid, srel in fidx["shader_files"].items():
                            srl = srel.lower()
                            if srl.endswith(tl) or os.path.basename(srl) == os.path.basename(tl):
                                dst_fid = sfid
                                break
                        # Only keep ref edges that actually matched a workspace shader or look like shader paths
                        if dst_fid is None and not tl.endswith((".glsl", ".vsh", ".fsh", ".comp", ".vert", ".frag", ".spv")):
                            continue
                    edges_to_insert.append((
                        snid, fid, None, dst_fid, "SHADER_BINDS", tgt, recv, hint,
                        re_e.line, 0.95 if dst_fid else 0.92, "ast_shader_ref" if re_e.meta.get("role") == "ref" else "ast_shader_decl", meta_j,
                    ))
                    continue

                if kind == "JSON_CONFIGURES_SHADER":
                    stage = str(re_e.meta.get("stage") or recv or "fragment")
                    is_implicit = bool(re_e.meta.get("implicit", False))
                    dst_fid = _resolve_json_shader_file(pf.rel_path, stage, tgt, is_implicit)
                    if is_implicit and dst_fid is None:
                        continue
                    edges_to_insert.append((
                        None, fid, None, dst_fid, "JSON_CONFIGURES_SHADER", tgt, stage, "",
                        re_e.line, 0.98 if dst_fid is not None else 0.72, "ast_json_shader", meta_j,
                    ))
                    continue

                if kind == "MIXIN_REGISTERS":
                    dst_nid, dst_fid = None, None
                    simple_cls = recv or tgt.split(".")[-1]
                    dot_fqn_low = tgt.lower()
                    fqn_raw = str(re_e.meta.get("fqn") or tgt)
                    outer_rel_suf = "/" + fqn_raw.split("$")[0].replace(".", "/").lower() + ".java"
                    cands = [r for r in nodes_by_name.get(simple_cls, []) if r[2] in ("mixin", "class", "interface", "enum", "record")]
                    if cands:
                        best_m = None
                        for r in cands:
                            if r[4].lower() == dot_fqn_low:
                                best_m = r
                                break
                        if best_m is None:
                            for r in cands:
                                if r[4].lower().endswith("." + dot_fqn_low):
                                    best_m = r
                                    break
                        if best_m is None:
                            for r in cands:
                                if ("/" + fidx["by_id"].get(r[1], ("", "", "", "", 0))[0].lower()).endswith(outer_rel_suf):
                                    best_m = r
                                    break
                        if best_m is None and len(cands) == 1:
                            best_m = cands[0]
                        if best_m is not None:
                            dst_nid, dst_fid = best_m[0], best_m[1]
                    edges_to_insert.append((
                        None, fid, dst_nid, dst_fid, "MIXIN_REGISTERS", tgt, simple_cls, hint,
                        re_e.line, 0.98 if dst_nid is not None else 0.85, "ast_mixin_json", meta_j,
                    ))
                    continue

                if kind == "REEXPORTS":
                    dst_fid = AceGraphEngine._resolve_single_import(pf.rel_path, pf.lang, tgt, fidx)
                    edges_to_insert.append((
                        None, fid, None, dst_fid, "REEXPORTS", tgt, recv, hint,
                        re_e.line, 0.96 if dst_fid is not None else 0.70, "ast_reexport", meta_j,
                    ))
                    continue

                if kind in ("INHERITS", "IMPLEMENTS"):
                    dst_nid, dst_fid = None, None
                    if tgt in ws_types:
                        # Prefer imported/same-file/same-pkg non-impl type
                        best_t = max(
                            ws_types[tgt],
                            key=lambda x: (1 if x[1] in prefer_fids else 0, 1 if x[1] in pkg_fids else 0),
                        )
                        dst_nid, dst_fid = best_t[0], best_t[1]
                    edges_to_insert.append((
                        snid, fid, dst_nid, dst_fid, kind, tgt, recv, hint,
                        re_e.line, 0.97 if dst_nid else 0.85, "ast_hierarchy", meta_j,
                    ))
                    # Rust cross-file `impl Trait for Struct`: also link Struct -> Trait when Struct lives in another file
                    if kind == "IMPLEMENTS" and pf.lang == "rust" and re_e.meta.get("impl_for") and dst_nid is not None:
                        s_name = str(re_e.meta["impl_for"])
                        for st_nid, st_fid, _st_q in ws_types.get(s_name, ()):
                            if st_nid != snid and st_fid != fid:
                                edges_to_insert.append((
                                    st_nid, st_fid, dst_nid, dst_fid, "IMPLEMENTS", tgt, s_name, "",
                                    re_e.line, 0.95, "ast_rust_impl", meta_j,
                                ))
                    continue

                # ---- Enclosing class context (shared by WRITES_FIELD/RESETS_FIELD and CALLS) ----
                enc_rn = pf.nodes[re_e.src_node_idx] if re_e.src_node_idx is not None else None
                enclosing_cls_name = ""
                enclosing_mixin_targets: list[str] = []
                if enc_rn is not None:
                    if enc_rn.temp_idx in cls_info_local:
                        enclosing_cls_name, enclosing_mixin_targets = cls_info_local[enc_rn.temp_idx]
                    elif enc_rn.parent_idx is not None and enc_rn.parent_idx in cls_info_local:
                        enclosing_cls_name, enclosing_mixin_targets = cls_info_local[enc_rn.parent_idx]
                    elif enc_rn.meta.get("go_receiver_type"):
                        enclosing_cls_name = str(enc_rn.meta["go_receiver_type"])

                def _resolve_fqn_receiver_type(raw_recv_str: str) -> tuple[str, set[int], str]:
                    """Match dotted or :: qualified receiver (e.g. `com.example.vulkan.shader.Pipeline`,
                    `pkg.Outer.Inner`, `ns::Cls`, `crate::net::Client`) against workspace types.
                    Returns (leaf_type_name, matched_fids, pkg_prefix) or ("", set(), "").
                    """
                    norm_r = raw_recv_str.replace("::", ".").strip().lstrip(".")
                    if "." not in norm_r or "(" in norm_r or "->" in norm_r:
                        return "", set(), ""
                    nr_low = norm_r.lower()
                    # 1. Exact qualname match (`com.example.vulkan.shader.Pipeline`, `a.b.Outer.Inner`, `ns.Cls`)
                    exact_hits = by_fqn_type.get(nr_low)
                    if exact_hits:
                        return exact_hits[0][2], {x[1] for x in exact_hits}, norm_r.rsplit(".", 1)[0]
                    pkg_pref, leaf = norm_r.rsplit(".", 1)
                    if leaf not in ws_types:
                        return "", set(), ""
                    pkg_low = pkg_pref.lower()
                    # 2. Exact (package_or_ns, leaf_type) match
                    pk_hits = by_pkg_type.get((pkg_low, leaf))
                    if pk_hits:
                        return leaf, {x[1] for x in pk_hits}, pkg_pref
                    # 3. Qualname suffix, package suffix, or relative path match (nested types, C++, Rust, Python)
                    pkg_path = re.sub(r"^(?:crate|self|super)\.", "", pkg_low).replace(".", "/")
                    matched_fids: set[int] = set()
                    for _tid, tfid, tqual in ws_types[leaf]:
                        tqual_dot = tqual.replace("::", ".").lower()
                        f_rel, _, _f_lg, f_pkg, _ = fidx["by_id"].get(tfid, ("", "", "", "", 0))
                        f_pkg_l = f_pkg.lower()
                        if tqual_dot == nr_low or tqual_dot.endswith("." + nr_low):
                            matched_fids.add(tfid)
                        elif f_pkg_l and (f_pkg_l == pkg_low or f_pkg_l.endswith("." + pkg_low)):
                            matched_fids.add(tfid)
                        elif pkg_path:
                            f_rel_l = f_rel.lower()
                            f_noext = os.path.splitext(f_rel_l)[0]
                            if (
                                f"/{pkg_path}/" in f"/{f_rel_l}"
                                or f_noext == pkg_path
                                or f_noext.endswith("/" + pkg_path)
                            ):
                                matched_fids.add(tfid)
                    if matched_fids:
                        return leaf, matched_fids, pkg_pref
                    return "", set(), ""

                if kind in ("WRITES_FIELD", "RESETS_FIELD"):
                    f_row: Optional[tuple[Any, ...]] = None
                    own_recv = recv in ("", "this", "self", "cls", enclosing_cls_name)
                    if own_recv and enclosing_cls_name:
                        f_row = _find_member_in_hierarchy(enclosing_cls_name, tgt, True, prefer_fids, pf.package_or_ns, prefer_field=True)
                        if f_row is None and enclosing_mixin_targets:
                            for mt in enclosing_mixin_targets:
                                f_row = _find_member_in_hierarchy(mt, tgt, True, prefer_fids, pf.package_or_ns, prefer_field=True)
                                if f_row is not None:
                                    break
                    if f_row is None and hint and hint in ws_types:
                        f_row = _find_member_in_hierarchy(hint, tgt, True, prefer_fids, pf.package_or_ns, prefer_field=True)
                    if f_row is None and recv and ("." in recv or "::" in recv) and "(" not in recv:
                        fq_leaf, fq_fids, fq_pkg = _resolve_fqn_receiver_type(recv)
                        if fq_leaf:
                            exact_f = [r for r in members_by_cls.get((fq_leaf, tgt), []) if r[1] in fq_fids and not _is_shadow(r)]
                            if exact_f:
                                f_row = _pick_best(exact_f, fq_fids, fq_pkg, prefer_field=True)
                            else:
                                f_row = _find_member_in_hierarchy(fq_leaf, tgt, True, fq_fids | prefer_fids, fq_pkg, prefer_field=True)
                    if f_row is None and recv:
                        clean_r = recv.split("::")[-1].strip()
                        if clean_r in ws_types:
                            f_row = _find_member_in_hierarchy(clean_r, tgt, True, prefer_fids, pf.package_or_ns, prefer_field=True)
                        elif clean_r in alias_to_fid:
                            afid = alias_to_fid[clean_r]
                            ahits = [r for r in nodes_by_name.get(tgt, []) if r[1] == afid and r[2] in ("field", "constant")]
                            if ahits:
                                f_row = _pick_best(ahits, prefer_fids, pf.package_or_ns, prefer_field=True)
                    if f_row is not None:
                        edges_to_insert.append((
                            snid, fid, f_row[0], f_row[1], kind, tgt, recv, hint,
                            re_e.line, 0.96, "ast_field_write", meta_j,
                        ))
                    elif own_recv or (hint and hint in ws_types) or (recv and recv.split("::")[-1].strip() in ws_types):
                        # Keep self/this/workspace-typed field mutations even for inherited external/shadow fields
                        fallback_dfid = fid if own_recv else None
                        edges_to_insert.append((
                            snid, fid, None, fallback_dfid, kind, tgt, recv, hint,
                            re_e.line, 0.82, "ast_field_write_unlinked", meta_j,
                        ))
                    continue

                if kind == "READS_FIELD":
                    if reads_emitted_in_file >= MAX_READS_FIELD_PER_FILE:
                        continue
                    f_row = None
                    own_recv = recv in ("this", "self", "cls", enclosing_cls_name)
                    if own_recv and enclosing_cls_name:
                        cand_r = _find_member_in_hierarchy(enclosing_cls_name, tgt, True, prefer_fids, pf.package_or_ns, prefer_field=True)
                        if cand_r is not None and cand_r[2] in ("field", "constant"):
                            f_row = cand_r
                        elif enclosing_mixin_targets:
                            for mt in enclosing_mixin_targets:
                                cand_r = _find_member_in_hierarchy(mt, tgt, True, prefer_fids, pf.package_or_ns, prefer_field=True)
                                if cand_r is not None and cand_r[2] in ("field", "constant"):
                                    f_row = cand_r
                                    break
                    if f_row is None and hint and hint in ws_types:
                        cand_r = _find_member_in_hierarchy(hint, tgt, True, prefer_fids, pf.package_or_ns, prefer_field=True)
                        if cand_r is not None and cand_r[2] in ("field", "constant"):
                            f_row = cand_r
                    if f_row is None and recv and ("." in recv or "::" in recv) and "(" not in recv:
                        fq_leaf, fq_fids, fq_pkg = _resolve_fqn_receiver_type(recv)
                        if fq_leaf:
                            exact_f = [
                                r for r in members_by_cls.get((fq_leaf, tgt), [])
                                if r[1] in fq_fids and r[2] in ("field", "constant") and not _is_shadow(r)
                            ]
                            if exact_f:
                                f_row = _pick_best(exact_f, fq_fids, fq_pkg, prefer_field=True)
                            else:
                                cand_r = _find_member_in_hierarchy(fq_leaf, tgt, True, fq_fids | prefer_fids, fq_pkg, prefer_field=True)
                                if cand_r is not None and cand_r[2] in ("field", "constant"):
                                    f_row = cand_r
                    if f_row is None and recv:
                        clean_r = recv.split("::")[-1].strip()
                        if clean_r in ws_types:
                            cand_r = _find_member_in_hierarchy(clean_r, tgt, True, prefer_fids, pf.package_or_ns, prefer_field=True)
                            if cand_r is not None and cand_r[2] in ("field", "constant"):
                                f_row = cand_r
                        elif clean_r in alias_to_fid:
                            afid = alias_to_fid[clean_r]
                            ahits = [r for r in nodes_by_name.get(tgt, []) if r[1] == afid and r[2] in ("field", "constant")]
                            if ahits:
                                f_row = _pick_best(ahits, prefer_fids, pf.package_or_ns, prefer_field=True)
                    if f_row is None and recv:
                        # Only fall back to workspace field lookup if unambiguous (< 5 defs) AND scoped to imported/same-pkg file
                        fcands = [r for r in nodes_by_name.get(tgt, []) if r[2] in ("field", "constant") and not _is_shadow(r)]
                        if 1 <= len(fcands) < 5:
                            scoped = [r for r in fcands if r[1] in prefer_fids]
                            if len(scoped) == 1:
                                f_row = scoped[0]
                    if f_row is not None and f_row[2] in ("field", "constant"):
                        # Respect < 5 ambiguous definitions guard when not disambiguated by own_recv/typed receiver
                        if not own_recv and not hint:
                            all_fdefs = [r for r in nodes_by_name.get(tgt, []) if r[2] in ("field", "constant")]
                            if len(all_fdefs) >= 5 and recv.split("::")[-1].strip() not in ws_types:
                                continue
                        rk_pair = (snid, int(f_row[0]))
                        if rk_pair in seen_resolved_reads:
                            continue
                        seen_resolved_reads.add(rk_pair)
                        reads_emitted_in_file += 1
                        edges_to_insert.append((
                            snid, fid, f_row[0], f_row[1], "READS_FIELD", tgt, recv, hint,
                            re_e.line, 0.94, "ast_field_read", meta_j,
                        ))
                    continue

                # ---- CALLS resolution with Strict 3-Rule Receiver Guard + FQN Exact + 2-Pass Chained Propagation ----
                call_arity: Optional[int] = re_e.meta.get("arity") if (pf.lang == "glsl" and "arity" in re_e.meta) else None

                resolved_row: Optional[tuple[Any, ...]] = None
                conf = 0.0
                rmode = ""
                blocked_external = False

                # Special rule: `super` receiver MUST NEVER match enclosing class itself!
                if recv in ("super", "super()"):
                    if enclosing_cls_name:
                        resolved_row = _find_member_in_hierarchy(enclosing_cls_name, tgt, False, prefer_fids, pf.package_or_ns)
                        if resolved_row:
                            conf, rmode = 0.94, "ast_super_inherited"
                        else:
                            blocked_external = True
                    else:
                        blocked_external = True

                # Rule: Mixin @Shadow redirection + Same-class / Same-file
                if not resolved_row and not blocked_external and recv in ("", "this", "self", "cls", enclosing_cls_name):
                    # Check if calling a @Shadow method inside a @Mixin class -> redirect to target class or sibling mixin!
                    if enclosing_mixin_targets:
                        is_local_shadow = any(
                            n.name == tgt and n.meta.get("shadow")
                            for n in pf.nodes
                            if n.parent_idx == (enc_rn.parent_idx if enc_rn and enc_rn.kind in ("method", "constructor") else (enc_rn.temp_idx if enc_rn else -1))
                        )
                        is_local_real = any(
                            n.name == tgt and not n.meta.get("shadow") and n.kind in ("method", "function")
                            for n in pf.nodes
                            if n.parent_idx == (enc_rn.parent_idx if enc_rn and enc_rn.kind in ("method", "constructor") else (enc_rn.temp_idx if enc_rn else -1))
                        )
                        if is_local_shadow or not is_local_real:
                            for mt in enclosing_mixin_targets:
                                hit = _find_member_in_hierarchy(mt, tgt, True, prefer_fids, pf.package_or_ns)
                                if hit:
                                    resolved_row = hit
                                    conf, rmode = 0.95, "ast_mixin_shadow"
                                    break
                                # Check sibling mixins targeting same class
                                for sib in mixins_by_target.get(mt, ()):
                                    if sib != enclosing_cls_name:
                                        sib_hits = [r for r in members_by_cls.get((sib, tgt), []) if not _is_shadow(r)]
                                        if sib_hits:
                                            resolved_row = _pick_best(sib_hits, prefer_fids, pf.package_or_ns)
                                            conf, rmode = 0.92, "ast_mixin_sibling"
                                            break
                                if resolved_row:
                                    break

                    if not resolved_row and enclosing_cls_name:
                        hit = _find_member_in_hierarchy(enclosing_cls_name, tgt, True, prefer_fids, pf.package_or_ns)
                        if hit:
                            resolved_row = hit
                            conf = 0.98 if hit[1] == fid else 0.94
                            rmode = "ast_same_class" if hit[1] == fid else "ast_inherited"

                    if not resolved_row and recv == "":
                        # Same-file top-level symbol
                        same_f = [r for r in nodes_by_name.get(tgt, []) if r[1] == fid and not _is_shadow(r)]
                        if same_f:
                            resolved_row = _pick_best(same_f, prefer_fids, pf.package_or_ns, call_arity=call_arity)
                            conf, rmode = 0.96, "ast_same_file"

                # Guard A: Known receiver type hint
                if not resolved_row and not blocked_external and hint:
                    if hint in ws_types:
                        hit = _find_member_in_hierarchy(hint, tgt, True, prefer_fids, pf.package_or_ns)
                        if hit:
                            resolved_row = hit
                            conf, rmode = 0.95, "ast_receiver_typed"
                        else:
                            blocked_external = True
                    else:
                        # Guard A: External known type -> NEVER fall back!
                        blocked_external = True

                # P0 Fix: Fully-Qualified Static Call / Nested Type / Namespace-Module Resolver (`ast_fqn_exact`)
                # MUST run BEFORE Chained Propagation and BEFORE Guard B so `com.example.vulkan.shader.Pipeline.onResourceFreed()`
                # is never killed by an unrelated unresolved `com.*` import in `ext_names`!
                if not resolved_row and not blocked_external and recv and ("." in recv or "::" in recv) and "(" not in recv and "->" not in recv:
                    fq_leaf, fq_fids, fq_pkg = _resolve_fqn_receiver_type(recv)
                    if fq_leaf:
                        exact_m = [r for r in members_by_cls.get((fq_leaf, tgt), []) if r[1] in fq_fids and not _is_shadow(r)]
                        if exact_m:
                            resolved_row = _pick_best(exact_m, fq_fids, fq_pkg, call_arity=call_arity)
                        else:
                            resolved_row = _find_member_in_hierarchy(fq_leaf, tgt, True, fq_fids | prefer_fids, fq_pkg)
                        if resolved_row:
                            conf, rmode = 0.98, "ast_fqn_exact"
                    if not resolved_row:
                        # Module / namespace free function call (`crate::net::connect()`, `ns::helper()`, `pkg.mod.fn()`)
                        norm_mod = recv.replace("::", ".").strip().lstrip(".").lower()
                        mod_fids: set[int] = set(fidx.get("by_pkg_lower", {}).get(norm_mod, ()))
                        mod_path = re.sub(r"^(?:crate|self|super)\.", "", norm_mod).replace(".", "/")
                        if not mod_fids and mod_path:
                            for r in nodes_by_name.get(tgt, []):
                                if _is_shadow(r):
                                    continue
                                q_dot = r[4].replace("::", ".").lower()
                                f_rel_l = fidx["by_id"].get(r[1], ("", "", "", "", 0))[0].lower()
                                f_noext = os.path.splitext(f_rel_l)[0]
                                if (
                                    q_dot == f"{norm_mod}.{tgt.lower()}"
                                    or q_dot.endswith(f".{norm_mod}.{tgt.lower()}")
                                    or f_noext == mod_path
                                    or f_noext.endswith("/" + mod_path)
                                    or f_noext.endswith("/" + mod_path + "/mod")
                                    or f_noext.endswith("/" + mod_path + "/__init__")
                                ):
                                    mod_fids.add(r[1])
                        if mod_fids:
                            mod_hits = [r for r in nodes_by_name.get(tgt, []) if r[1] in mod_fids and not _is_shadow(r)]
                            if mod_hits:
                                resolved_row = _pick_best(mod_hits, mod_fids | prefer_fids, pf.package_or_ns, call_arity=call_arity)
                                conf, rmode = 0.96, "ast_fqn_exact"

                # 2-Pass Chained Receiver Propagation (`Initializer.CONFIG.writeChecked()`, `dev.pkg.Cls.get().run()`)
                if not resolved_row and not blocked_external and recv and ("." in recv or "->" in recv or "(" in recv):
                    segs = [s.strip() for s in re.split(r"(?:->|\.)", recv) if s.strip()]
                    cur_type = ""
                    seg_start = 0
                    # Check if leading dotted prefix is an FQN workspace type (`com.example.Pipeline.getInstance()`)
                    if len(segs) >= 2:
                        for k_end in range(len(segs), 1, -1):
                            if any("(" in s for s in segs[:k_end]):
                                continue
                            fq_l, _fq_f, _fq_p = _resolve_fqn_receiver_type(".".join(segs[:k_end]))
                            if fq_l:
                                cur_type = fq_l
                                seg_start = k_end
                                break
                    for seg in segs[seg_start:]:
                        if seg in ("this", "self"):
                            cur_type = enclosing_cls_name
                            continue
                        is_call_seg = "(" in seg
                        seg_nm = seg.split("(")[0].strip("*& ")
                        if not seg_nm:
                            cur_type = ""
                            break
                        if not cur_type:
                            if seg_nm in ws_types:
                                cur_type = seg_nm
                            elif seg_nm in EXTERNAL_COMMON_RECEIVERS or seg_nm in ext_names:
                                blocked_external = True
                                cur_type = ""
                                break
                            elif is_call_seg:
                                # Bare method/function call at chain start e.g. getLookHelper().readFromNBT()
                                cands = [r for r in nodes_by_name.get(seg_nm, []) if r[6] and not _is_shadow(r)]
                                if enclosing_cls_name:
                                    cls_c = [r for r in members_by_cls.get((enclosing_cls_name, seg_nm), []) if r[6]]
                                    if cls_c:
                                        cands = cls_c
                                if cands:
                                    best_c = _pick_best(cands, prefer_fids, pf.package_or_ns)
                                    cur_type = best_c[6]
                                else:
                                    cur_type = ""
                                    break
                            else:
                                cur_type = ""
                                break
                        else:
                            # Look up field/method `seg_nm` on `cur_type`
                            hit = _find_member_in_hierarchy(cur_type, seg_nm, True, prefer_fids, pf.package_or_ns)
                            if hit and hit[6]:
                                cur_type = hit[6]
                            else:
                                cur_type = ""
                                break
                    if cur_type:
                        if cur_type in ws_types:
                            hit = _find_member_in_hierarchy(cur_type, tgt, True, prefer_fids, pf.package_or_ns)
                            if hit:
                                resolved_row = hit
                                conf, rmode = 0.92, "ast_chained_typed"
                        elif cur_type in EXTERNAL_COMMON_TYPES:
                            blocked_external = True

                # Guard B: External Import / Stdlib Receiver
                if not resolved_row and not blocked_external and recv:
                    base_recv = re.split(r"(?:->|\.|::)", recv)[0].split("(")[0].strip("*& ")
                    if base_recv in EXTERNAL_COMMON_RECEIVERS or base_recv in ext_names or base_recv.endswith(("_RE", "_PATTERN", "_RX")):
                        blocked_external = True

                # Explicit static class / module / import-alias receiver (`ace_common.ace_repo_id()`, `ClassName.staticFn()`, `goPkg.Fn()`)
                if not resolved_row and not blocked_external and recv:
                    clean_recv = recv.split("::")[-1].strip()
                    if clean_recv in ws_types:
                        hit = _find_member_in_hierarchy(clean_recv, tgt, True, prefer_fids, pf.package_or_ns)
                        if hit:
                            resolved_row = hit
                            conf, rmode = 0.95, "ast_imported_exact"
                    elif clean_recv in alias_to_fid:
                        afid = alias_to_fid[clean_recv]
                        search_fids = {afid}
                        if pf.lang == "go":
                            rdir = os.path.dirname(fidx["by_id"][afid][0]).lower()
                            for sfid in by_dir.get(rdir, ()):
                                if fidx["by_id"][sfid][2] == "go" and not fidx["by_id"][sfid][4]:
                                    search_fids.add(sfid)
                        ahits = [r for r in nodes_by_name.get(tgt, []) if r[1] in search_fids and not _is_shadow(r)]
                        if ahits:
                            resolved_row = _pick_best(ahits, prefer_fids, pf.package_or_ns)
                            conf, rmode = 0.94, "ast_imported_exact"

                # Bare call (`recv == ""`): direct imports -> same package -> unique workspace match (excluding builtins!)
                if not resolved_row and not blocked_external and recv == "":
                    imp_hits = [r for r in nodes_by_name.get(tgt, []) if r[1] in resolved_fids and not _is_shadow(r)]
                    if imp_hits:
                        resolved_row = _pick_best(imp_hits, prefer_fids, pf.package_or_ns, call_arity=call_arity)
                        conf = 0.94 if not re_e.meta.get("ref_kind") else 0.82
                        rmode = "ast_imported_exact" if not re_e.meta.get("ref_kind") else f"ast_{re_e.meta['ref_kind']}_ref"
                    elif pkg_fids:
                        pkg_hits = [r for r in nodes_by_name.get(tgt, []) if r[1] in pkg_fids and not _is_shadow(r)]
                        if pkg_hits:
                            resolved_row = _pick_best(pkg_hits, prefer_fids, pf.package_or_ns, call_arity=call_arity)
                            conf = 0.88 if not re_e.meta.get("ref_kind") else 0.80
                            rmode = "ast_same_package" if not re_e.meta.get("ref_kind") else f"ast_{re_e.meta['ref_kind']}_ref"
                    if not resolved_row and tgt not in EXTERNAL_BUILTIN_FUNCS and len(tgt) >= 3:
                        # Same-language-family unique workspace symbol (crucial for C/C++ cross-header & callbacks)
                        lang_fam = {"c", "cpp"} if pf.lang in ("c", "cpp") else {pf.lang}
                        ws_cands = [
                            r for r in nodes_by_name.get(tgt, [])
                            if not _is_shadow(r)
                            and fidx["by_id"].get(r[1], ("", "", "", "", 0))[2] in lang_fam
                            and r[2] in ("function", "method", "class", "struct", "macro", "constructor", "mixin")
                        ]
                        # For C/C++, header decl + cpp def of the same qualname count as 1 logical symbol!
                        unique_quals = {r[4] for r in ws_cands}
                        if len(unique_quals) == 1 and ws_cands:
                            resolved_row = _pick_best(ws_cands, prefer_fids, pf.package_or_ns, call_arity=call_arity)
                            conf = 0.84 if not re_e.meta.get("ref_kind") else 0.78
                            rmode = "ast_unique_bare" if not re_e.meta.get("ref_kind") else f"ast_{re_e.meta['ref_kind']}_ref"

                # Guard C: Unimported cross-package non-empty untyped receiver -> BLOCK (do NOT pollute!)
                if resolved_row is not None:
                    # C/C++ decl->def promotion: if call matched a header prototype, link directly to unique .cpp definition!
                    if pf.lang in ("c", "cpp") and _is_decl(resolved_row):
                        defs = [
                            r for r in nodes_by_name.get(resolved_row[3], [])
                            if not _is_decl(r) and r[4] == resolved_row[4]
                        ]
                        if len(defs) == 1:
                            resolved_row = defs[0]
                    dst_nid, dst_fid = resolved_row[0], resolved_row[1]
                    edges_to_insert.append((
                        snid, fid, dst_nid, dst_fid, "CALLS", tgt, recv, hint,
                        re_e.line, conf, rmode, meta_j,
                    ))
                    if pf.is_test and dst_fid != fid:
                        dinfo = fidx["by_id"].get(dst_fid)
                        if dinfo and not dinfo[4]:
                            test_linked_fids.add(dst_fid)
                else:
                    # Bounded unresolved_refs insertion (Rule 2): NEVER store stdlib/common external calls!
                    if (
                        not blocked_external
                        and not re_e.meta.get("ref_kind")
                        and len(tgt) >= 3
                        and tgt not in EXTERNAL_BUILTIN_FUNCS
                        and (recv == "" or recv in ("this", "self") or recv in ws_types or recv in alias_to_fid)
                    ):
                        unresolved_to_insert.append((fid, tgt))

            # Emit TESTS edges for test files
            for tfid in test_linked_fids:
                trel = fidx["by_id"][tfid][0]
                edges_to_insert.append((
                    None, fid, None, tfid, "TESTS", trel, "", "",
                    1, 0.90, "ast_test_link", "{}",
                ))

        if edges_to_insert:
            con.executemany(
                "INSERT INTO edges(src_node_id, src_file_id, dst_node_id, dst_file_id, kind, raw_target, receiver, receiver_type_hint, line, confidence, resolution_mode, meta_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                edges_to_insert,
            )
        if unresolved_to_insert:
            con.executemany(
                "INSERT OR IGNORE INTO unresolved_refs(src_file_id, raw_target) VALUES (?, ?)",
                unresolved_to_insert,
            )

        # 4. Method-Level OVERRIDES & Go Structural Interface Resolution (after INHERITS/IMPLEMENTS are stored!)
        AceGraphEngine._emit_override_and_go_interface_edges(con, parsed_by_fid, fidx)

    @staticmethod
    def _emit_override_and_go_interface_edges(
        con: sqlite3.Connection,
        parsed_by_fid: dict[int, tuple[ParsedFile, dict[int, int]]],
        fidx: dict[str, Any],
    ) -> None:
        """Emit method-level `OVERRIDES` edges (`Sub.m -> Base.m`, `ast_override`) and Go structural
        interface `IMPLEMENTS` + `OVERRIDES` edges cleanly without duplicates.
        """
        touched_fids = list(parsed_by_fid.keys())
        if not touched_fids:
            return

        # 4a. Go structural interface matching (when any Go file is in parsed_by_fid)
        has_go = any(pf.lang == "go" for pf, _ in parsed_by_fid.values())
        go_extra_edges: list[tuple[Any, ...]] = []
        if has_go:
            go_ifaces = con.execute(
                "SELECT n.id, n.file_id, n.name FROM nodes n JOIN files f ON f.id = n.file_id "
                "WHERE f.lang = 'go' AND n.kind = 'interface'"
            ).fetchall()
            if go_ifaces:
                go_iface_methods: dict[int, dict[str, tuple[int, int, str]]] = collections.defaultdict(dict)
                for mid, mfid, mnm, pid in con.execute(
                    "SELECT n.id, n.file_id, n.name, n.parent_node_id FROM nodes n JOIN files f ON f.id = n.file_id "
                    "WHERE f.lang = 'go' AND n.kind = 'method' AND n.parent_node_id IS NOT NULL"
                ):
                    go_iface_methods[int(pid)][str(mnm)] = (int(mid), int(mfid), str(mnm))

                go_structs = con.execute(
                    "SELECT n.id, n.file_id, n.name, n.start_line FROM nodes n JOIN files f ON f.id = n.file_id "
                    "WHERE f.lang = 'go' AND n.kind = 'struct'"
                ).fetchall()
                # Map struct name -> (struct_nid, struct_fid, start_line) and collect all receiver methods (same-file or cross-file!)
                struct_by_name: dict[str, tuple[int, int, int]] = {
                    str(snm): (int(sid), int(sfid), int(sln)) for sid, sfid, snm, sln in go_structs
                }
                struct_methods: dict[str, dict[str, tuple[int, int, int]]] = collections.defaultdict(dict)
                for mid, mfid, mnm, mline, pid, mj in con.execute(
                    "SELECT n.id, n.file_id, n.name, n.start_line, n.parent_node_id, n.meta_json "
                    "FROM nodes n JOIN files f ON f.id = n.file_id "
                    "WHERE f.lang = 'go' AND n.kind = 'method'"
                ):
                    rty = ""
                    if '"go_receiver_type"' in mj:
                        mm = re.search(r'"go_receiver_type"\s*:\s*"([^"]+)"', mj)
                        if mm:
                            rty = mm.group(1)
                    if not rty and pid is not None:
                        for snm_k, (sid_v, _, _) in struct_by_name.items():
                            if sid_v == pid:
                                rty = snm_k
                                break
                    if rty:
                        struct_methods[rty][str(mnm)] = (int(mid), int(mfid), int(mline))

                existing_impls = {
                    (int(r[0]), int(r[1]))
                    for r in con.execute("SELECT src_node_id, dst_node_id FROM edges WHERE kind='IMPLEMENTS' AND src_node_id IS NOT NULL AND dst_node_id IS NOT NULL")
                }
                existing_ovs = {
                    (int(r[0]), int(r[1]))
                    for r in con.execute("SELECT src_node_id, dst_node_id FROM edges WHERE kind='OVERRIDES' AND src_node_id IS NOT NULL AND dst_node_id IS NOT NULL")
                }
                for iid, ifid, inm in go_ifaces:
                    req_methods = go_iface_methods.get(int(iid))
                    if not req_methods:
                        continue
                    req_names = set(req_methods.keys())
                    for snm, (sid, sfid, sln) in struct_by_name.items():
                        sm_map = struct_methods.get(snm)
                        if not sm_map or not req_names.issubset(sm_map.keys()):
                            continue
                        if (sid, int(iid)) not in existing_impls:
                            existing_impls.add((sid, int(iid)))
                            go_extra_edges.append((
                                sid, sfid, int(iid), int(ifid), "IMPLEMENTS", str(inm), snm, "",
                                sln, 0.90, "ast_go_structural", "{}",
                            ))
                        for mnm in req_names:
                            s_mid, s_mfid, s_mline = sm_map[mnm]
                            i_mid, i_mfid, _ = req_methods[mnm]
                            if s_mid != i_mid and (s_mid, i_mid) not in existing_ovs:
                                existing_ovs.add((s_mid, i_mid))
                                go_extra_edges.append((
                                    s_mid, s_mfid, i_mid, i_mfid, "OVERRIDES", mnm, str(inm), "",
                                    s_mline, 0.92, "ast_override", "{}",
                                ))
            if go_extra_edges:
                con.executemany(
                    "INSERT INTO edges(src_node_id, src_file_id, dst_node_id, dst_file_id, kind, raw_target, receiver, receiver_type_hint, line, confidence, resolution_mode, meta_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    go_extra_edges,
                )

        # 4b. General method-level OVERRIDES for all resolved INHERITS/IMPLEMENTS involving touched files
        qm_f = ",".join("?" for _ in touched_fids)
        hier_rows = con.execute(
            f"SELECT DISTINCT e.src_node_id, e.src_file_id, e.dst_node_id, e.dst_file_id "
            f"FROM edges e "
            f"WHERE e.kind IN ('INHERITS','IMPLEMENTS') "
            f"AND e.src_node_id IS NOT NULL AND e.dst_node_id IS NOT NULL "
            f"AND (e.src_file_id IN ({qm_f}) OR e.dst_file_id IN ({qm_f}))",
            touched_fids + touched_fids,
        ).fetchall()
        if not hier_rows:
            return

        # Build transitive type-ancestor map (bounded depth 4)
        parents_by_tid: dict[int, set[int]] = collections.defaultdict(set)
        all_involved_tids: set[int] = set()
        for stid, _sfid, dtid, _dfid in hier_rows:
            s_i, d_i = int(stid), int(dtid)
            if s_i != d_i:
                parents_by_tid[s_i].add(d_i)
                all_involved_tids.add(s_i)
                all_involved_tids.add(d_i)

        # Pull 1-2 extra ancestor hops from DB for transitive overrides (C -> B -> A)
        frontier = set(all_involved_tids)
        for _ in range(3):
            if not frontier:
                break
            fl = list(frontier)[:200]
            qmf = ",".join("?" for _ in fl)
            nxt: set[int] = set()
            for stid, dtid in con.execute(
                f"SELECT src_node_id, dst_node_id FROM edges "
                f"WHERE kind IN ('INHERITS','IMPLEMENTS') AND src_node_id IN ({qmf}) AND dst_node_id IS NOT NULL",
                fl,
            ):
                s_i, d_i = int(stid), int(dtid)
                if s_i != d_i and d_i not in parents_by_tid[s_i]:
                    parents_by_tid[s_i].add(d_i)
                if d_i not in all_involved_tids:
                    all_involved_tids.add(d_i)
                    nxt.add(d_i)
            frontier = nxt

        # Fetch type metadata & child methods for all involved type IDs
        tid_list = list(all_involved_tids)
        type_name_by_id: dict[int, str] = {}
        methods_by_tid: dict[int, list[tuple[int, int, str, int, str]]] = collections.defaultdict(list)
        for i in range(0, len(tid_list), 500):
            chunk = tid_list[i: i + 500]
            qm = ",".join("?" for _ in chunk)
            for tid, tnm in con.execute(f"SELECT id, name FROM nodes WHERE id IN ({qm})", chunk):
                type_name_by_id[int(tid)] = str(tnm)
            for mid, mfid, mnm, mline, mpid, mmeta in con.execute(
                f"SELECT id, file_id, name, start_line, parent_node_id, meta_json FROM nodes "
                f"WHERE parent_node_id IN ({qm}) AND kind IN ('method','function')",
                chunk,
            ):
                if '"shadow": true' in mmeta:
                    continue
                methods_by_tid[int(mpid)].append((int(mid), int(mfid), str(mnm), int(mline), str(mmeta)))

        # Also pull C++ out-of-line `Cls::method` definitions (parent_node_id IS NULL)
        sub_tids = list(parents_by_tid.keys())
        existing_ovs = {
            (int(r[0]), int(r[1]))
            for r in con.execute(
                f"SELECT src_node_id, dst_node_id FROM edges "
                f"WHERE kind='OVERRIDES' AND src_node_id IS NOT NULL AND dst_node_id IS NOT NULL "
                f"AND (src_file_id IN ({qm_f}) OR dst_file_id IN ({qm_f}))",
                touched_fids + touched_fids,
            )
        }

        ov_edges: list[tuple[Any, ...]] = []
        skip_ctors = {"__init__", "__new__", "<init>", "<clinit>", "constructor"}
        for sub_tid in sub_tids:
            sub_methods = methods_by_tid.get(sub_tid)
            if not sub_methods:
                continue
            sub_tname = type_name_by_id.get(sub_tid, "")
            # Collect reachable ancestor type IDs (BFS depth <= 4)
            anc_tids: list[int] = []
            seen_a: set[int] = {sub_tid}
            q_a: collections.deque[tuple[int, int]] = collections.deque((p, 1) for p in parents_by_tid.get(sub_tid, ()))
            while q_a:
                cur_a, dep = q_a.popleft()
                if cur_a in seen_a:
                    continue
                seen_a.add(cur_a)
                anc_tids.append(cur_a)
                if dep < 4:
                    for nxt_a in parents_by_tid.get(cur_a, ()):
                        if nxt_a not in seen_a:
                            q_a.append((nxt_a, dep + 1))

            for anc_tid in anc_tids:
                anc_methods = methods_by_tid.get(anc_tid)
                if not anc_methods:
                    continue
                anc_tname = type_name_by_id.get(anc_tid, "")
                anc_by_name: dict[str, list[tuple[int, int, str, int, str]]] = collections.defaultdict(list)
                for am in anc_methods:
                    anc_by_name[am[2]].append(am)
                for smid, smfid, smnm, smline, _smeta in sub_methods:
                    if smnm in skip_ctors or smnm == sub_tname or smnm == anc_tname:
                        continue
                    targets = anc_by_name.get(smnm)
                    if not targets:
                        continue
                    # Pick best base target (prefer non-decl if multiple unless only decl exists)
                    for bmid, bmfid, _bmnm, _bmline, _bmeta in targets:
                        if smid == bmid or (smid, bmid) in existing_ovs:
                            continue
                        existing_ovs.add((smid, bmid))
                        ov_edges.append((
                            smid, smfid, bmid, bmfid, "OVERRIDES", smnm, anc_tname, "",
                            smline, 0.95, "ast_override", "{}",
                        ))

        if ov_edges:
            con.executemany(
                "INSERT INTO edges(src_node_id, src_file_id, dst_node_id, dst_file_id, kind, raw_target, receiver, receiver_type_hint, line, confidence, resolution_mode, meta_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ov_edges,
            )

    @staticmethod
    def _insert_parsed_file_rows(con: sqlite3.Connection, pf: ParsedFile, now_ns: int, existing_fid: Optional[int] = None) -> tuple[int, dict[int, int]]:
        """Insert/update file metadata and insert its nodes & imports (NO INSERT OR REPLACE!)."""
        if existing_fid is not None:
            fid = existing_fid
            con.execute(
                "UPDATE files SET rel_path=?, lang=?, mtime_ns=?, size_bytes=?, content_sha1=?, indexed_at_ns=?, package_or_ns=?, is_test=?, parse_ms=?, error_count=? WHERE id=?",
                (pf.rel_path, pf.lang, pf.mtime_ns, pf.size_bytes, pf.content_sha1, now_ns, pf.package_or_ns, pf.is_test, pf.parse_ms, pf.error_count, fid),
            )
            # Delete outgoing edges, imports, unresolved_refs, and nodes (triggers update nodes_fts; incoming edges get dst_node_id=NULL while keeping dst_file_id=fid!)
            con.execute("DELETE FROM edges WHERE src_file_id=?", (fid,))
            con.execute("DELETE FROM imports WHERE file_id=?", (fid,))
            con.execute("DELETE FROM unresolved_refs WHERE src_file_id=?", (fid,))
            con.execute("DELETE FROM nodes WHERE file_id=?", (fid,))
        else:
            cur = con.execute(
                "INSERT INTO files(rel_path, norm_path, lang, mtime_ns, size_bytes, content_sha1, indexed_at_ns, package_or_ns, is_test, parse_ms, error_count) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (pf.rel_path, pf.norm_path, pf.lang, pf.mtime_ns, pf.size_bytes, pf.content_sha1, now_ns, pf.package_or_ns, pf.is_test, pf.parse_ms, pf.error_count),
            )
            fid = int(cur.lastrowid)

        idx_to_nid: dict[int, int] = {}
        for rn in pf.nodes:
            parent_nid = idx_to_nid.get(rn.parent_idx) if rn.parent_idx is not None else None
            cur = con.execute(
                "INSERT INTO nodes(file_id, kind, name, qualname, parent_node_id, signature, return_type, modifiers, start_line, end_line, body_sha1, meta_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    fid, rn.kind, rn.name, rn.qualname, parent_nid, rn.signature,
                    rn.return_type, rn.modifiers, rn.start_line, rn.end_line,
                    rn.body_sha1, json.dumps(rn.meta, ensure_ascii=False) if rn.meta else "{}",
                ),
            )
            idx_to_nid[rn.temp_idx] = int(cur.lastrowid)

        if pf.imports:
            con.executemany(
                "INSERT INTO imports(file_id, raw_import, imported_name, alias, is_wildcard, is_static, resolved_file_id, line) "
                "VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
                [(fid, im.raw_import, im.imported_name, im.alias, im.is_wildcard, im.is_static, im.line) for im in pf.imports],
            )
        return fid, idx_to_nid

    @staticmethod
    def _compute_file_metrics(con: sqlite3.Connection, repo_root: str, is_git: bool) -> None:
        """Compute file-level PageRank (15 iters), in/out degrees, and optional 30d git churn."""
        fids = [r[0] for r in con.execute("SELECT id FROM files").fetchall()]
        n = len(fids)
        if n == 0:
            return
        adj: dict[int, set[int]] = {fid: set() for fid in fids}
        in_deg: dict[int, int] = {fid: 0 for fid in fids}
        for s, d in con.execute("SELECT DISTINCT src_file_id, dst_file_id FROM edges WHERE dst_file_id IS NOT NULL AND src_file_id != dst_file_id"):
            if s in adj and d in adj:
                adj[s].add(d)
        for s, d in con.execute("SELECT DISTINCT file_id, resolved_file_id FROM imports WHERE resolved_file_id IS NOT NULL AND file_id != resolved_file_id"):
            if s in adj and d in adj:
                adj[s].add(d)
        for s, dsts in adj.items():
            for d in dsts:
                in_deg[d] += 1

        # 15-iteration damped PageRank
        damping = 0.85
        pr = {fid: 1.0 / n for fid in fids}
        for _ in range(15):
            new_pr = {fid: (1.0 - damping) / n for fid in fids}
            sink = sum(pr[fid] for fid in fids if not adj[fid])
            sink_share = damping * sink / n
            for fid in fids:
                new_pr[fid] += sink_share
            for s, dsts in adj.items():
                if dsts:
                    share = damping * pr[s] / len(dsts)
                    for d in dsts:
                        new_pr[d] += share
            pr = new_pr

        # Optional fast 30-day git churn
        churn_by_rel: dict[str, int] = collections.Counter()
        if is_git:
            flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            try:
                proc = subprocess.run(
                    ["git", "-C", repo_root, "log", "--since=30 days ago", "--name-only", "--pretty=format:"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=3.0,
                    creationflags=flags,
                )
                if proc.returncode == 0:
                    for ln in proc.stdout.decode("utf-8", errors="replace").splitlines():
                        p = ln.strip().replace("\\", "/")
                        if p:
                            churn_by_rel[p.lower()] += 1
            except Exception:
                pass

        rel_by_fid = {r[0]: r[1].lower() for r in con.execute("SELECT id, rel_path FROM files").fetchall()}
        con.execute("DELETE FROM file_metrics")
        con.executemany(
            "INSERT INTO file_metrics(file_id, pagerank, in_deg, out_deg, churn_30d) VALUES (?, ?, ?, ?, ?)",
            [(fid, round(pr[fid] * n, 4), in_deg[fid], len(adj[fid]), churn_by_rel.get(rel_by_fid.get(fid, ""), 0)) for fid in fids],
        )

    def _watch_slot_key(self, db_path: Path) -> str:
        return f"{ace_common.SLOT_GRAPH_WATCH_PREFIX}:{ace_common.norm_path_key(db_path)}"

    def _get_watch_state(self, repo_root: str, db_path: Path) -> dict[str, Any] | None:
        db_key = ace_common.norm_path_key(db_path)
        with self._watch_lock:
            val = self._mem_watch_state.get(db_key)
            if isinstance(val, dict):
                return val
        if not self._is_ephemeral_fast(repo_root):
            slot_val = ace_common.get_hot_repo_registry().get(repo_root, self._watch_slot_key(db_path))
            if isinstance(slot_val, dict):
                with self._watch_lock:
                    self._mem_watch_state[db_key] = slot_val
                return slot_val
        return None

    def _record_hot_sync_slot(
        self,
        repo_root: str,
        db_path: Path,
        repo_fp: str,
        now_ts: float,
        *,
        watch_gen: int = 0,
        head_gen: int = 0,
        last_sync_ns: int = 0,
        cold_built: bool = True,
        files_meta: dict[str, tuple[int, int]] | None = None,
    ) -> None:
        """Record pure-metadata watch sync state in HotRepoCacheRegistry (NEVER pins OS handles on temp paths)."""
        db_key = ace_common.norm_path_key(db_path)
        stat_sig = self._db_stat_sig(db_path)
        db_data_ver = -1
        ro_conn_id = 0
        if not self._closed and self._can_pool_ro(repo_root, db_path) and db_path.is_file():
            try:
                with self._ro_session(repo_root, db_path) as ro_con:
                    db_data_ver = int(ro_con.execute("PRAGMA data_version").fetchone()[0])
                    ro_conn_id = id(ro_con)
            except Exception:
                db_data_ver = -1
                ro_conn_id = 0

        state_obj: dict[str, Any] = {
            "watch_gen": int(watch_gen),
            "head_gen": int(head_gen),
            "repo_fp": str(repo_fp),
            "last_sync_ns": int(last_sync_ns),
            "last_sync_ts": float(now_ts),
            "db_data_ver": db_data_ver,
            "ro_conn_id": ro_conn_id,
            "db_stat_sig": stat_sig,
            "cold_built": bool(cold_built),
            "schema_version": SCHEMA_VERSION,
            "graph_schema_version": GRAPH_SCHEMA_VERSION,
            "files_meta": files_meta if files_meta is not None else {},
        }
        with self._watch_lock:
            self._mem_watch_state[db_key] = state_obj
        if not ace_common.is_ephemeral_repo_path(repo_root):
            ace_common.get_hot_repo_registry().set(
                repo_root,
                self._watch_slot_key(db_path),
                state_obj,
            )

    @staticmethod
    def _hash_files_meta(files_meta: dict[str, tuple[int, int]]) -> str:
        """Compute bit-exact SHA-1 matching ace_common.compute_repo_fingerprint without os.scandir."""
        h = hashlib.sha1()
        for rel in sorted(files_meta.keys()):
            mt, sz = files_meta[rel]
            h.update(f"{rel}\x00{mt}\x00{sz}\n".encode("utf-8", errors="replace"))
        return h.hexdigest()

    def _upsert_repo_world_snapshot(
        self,
        repo_id: str,
        repo_root: str,
        *,
        git_head: str = "",
        repo_fp: str = "",
        summary_md: str = "",
        top_hubs: list[dict[str, Any]] | None = None,
        recipes: list[str] | None = None,
        tests_for: dict[str, list[str]] | None = None,
        modules: list[dict[str, Any]] | None = None,
        invariants: list[dict[str, Any]] | None = None,
        source_action: str = "graph",
    ) -> bool:
        """Canonical Repo World Model 2.0 upsert delegating to ace_common.upsert_repo_world_snapshot (Fixes B4)."""
        return ace_common.upsert_repo_world_snapshot(
            repo_root,
            summary_md=summary_md,
            top_hubs=top_hubs,
            recipes=recipes,
            tests_for=tests_for,
            modules=modules,
            invariants=invariants,
            git_head=git_head,
            repo_fp=repo_fp,
            state_db_path=self.state_db_path,
            source_action=source_action,
        )

    def get_repo_world_snapshot(
        self,
        root_dir: str | Path,
        *,
        validate: bool = True,
    ) -> dict[str, Any] | None:
        """Read and optionally validate Repo World Model 2.0 snapshot via ace_common.query_world_model (Fixes B4)."""
        return ace_common.get_repo_world_snapshot(
            root_dir,
            validate=validate,
            state_db_path=self.state_db_path,
        )

    # -------------------- Watcher-Driven O(k) Incremental Sync --------------------
    def _commit_delta_updates(
        self,
        con: sqlite3.Connection,
        repo_root: str,
        is_git: bool,
        cur_repo_fp: str,
        cur_head: str,
        now_ts: float,
        now_ns: int,
        to_parse: list[tuple[str, str, str, str, int, int, Optional[int]]],
        to_delete_fids: list[int],
        *,
        did_full_scan: bool,
    ) -> tuple[int, int, int, int]:
        """Parse changed/added files, revive/cascade bounded callers, remap incoming edges, and commit."""
        parsed_updates: list[tuple[ParsedFile, Optional[int]]] = []
        if len(to_parse) >= 16:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                futs = [
                    (ex.submit(parse_file_to_graph, ap, rp, np, lg, mt, sz), efid)
                    for ap, rp, np, lg, mt, sz, efid in to_parse
                ]
                for fut, efid in futs:
                    pf = fut.result()
                    if pf is not None:
                        parsed_updates.append((pf, efid))
        else:
            for ap, rp, np, lg, mt, sz, efid in to_parse:
                pf = parse_file_to_graph(ap, rp, np, lg, mt, sz)
                if pf is not None:
                    parsed_updates.append((pf, efid))

        # Snapshot old symbols & return_types BEFORE mutating DB (for Rules 2 & 3!)
        changed_existing_fids = [efid for _, efid in parsed_updates if efid is not None]
        old_names_by_fid: dict[int, set[str]] = collections.defaultdict(set)
        old_rt_by_fid: dict[int, dict[str, tuple[int, str]]] = collections.defaultdict(dict)
        if changed_existing_fids:
            qm = ",".join("?" for _ in changed_existing_fids)
            for nid, fid, nm, qnm, rtype in con.execute(
                f"SELECT id, file_id, name, qualname, return_type FROM nodes WHERE file_id IN ({qm})",
                changed_existing_fids,
            ):
                old_names_by_fid[fid].add(nm)
                old_rt_by_fid[fid][qnm] = (nid, rtype)

        # Compute added/renamed symbol names (Rule 2) & changed return_type node IDs (Rule 3)
        added_or_renamed_names: set[str] = set()
        changed_rt_nids: set[int] = set()
        changed_pkgs: set[str] = set()
        for pf, efid in parsed_updates:
            if pf.package_or_ns:
                changed_pkgs.add(pf.package_or_ns)
            old_nms = old_names_by_fid.get(efid, set()) if efid is not None else set()
            old_rts = old_rt_by_fid.get(efid, {}) if efid is not None else {}
            for rn in pf.nodes:
                if rn.name not in old_nms and len(rn.name) >= 3 and rn.name not in EXTERNAL_BUILTIN_FUNCS:
                    added_or_renamed_names.add(rn.name)
                if efid is not None and rn.qualname in old_rts:
                    old_nid, old_rt = old_rts[rn.qualname]
                    if old_rt != rn.return_type:
                        changed_rt_nids.add(old_nid)

        # Rule 2: Bounded unresolved_refs revival (<= 25 caller files, prioritizing same-pkg/importing)
        revive_fids: list[int] = []
        if added_or_renamed_names:
            nm_list = list(added_or_renamed_names)[:200]
            qm = ",".join("?" for _ in nm_list)
            rev_rows = con.execute(
                f"SELECT DISTINCT u.src_file_id, f.package_or_ns "
                f"FROM unresolved_refs u JOIN files f ON f.id = u.src_file_id "
                f"WHERE u.raw_target IN ({qm})",
                nm_list,
            ).fetchall()
            rev_rows.sort(key=lambda r: (0 if r[1] in changed_pkgs else 1, r[0]))
            skip_fids = set(changed_existing_fids) | set(to_delete_fids)
            for sfid, _ in rev_rows:
                if sfid not in skip_fids:
                    revive_fids.append(sfid)
                    if len(revive_fids) >= MAX_REVIVE_FILES:
                        break

        # Rule 3: Return-type diff cascade (<= 25 incoming caller files)
        cascade_fids: list[int] = []
        if changed_rt_nids:
            nid_list = list(changed_rt_nids)[:200]
            qm = ",".join("?" for _ in nid_list)
            cas_rows = con.execute(
                f"SELECT DISTINCT src_file_id FROM edges WHERE dst_node_id IN ({qm}) LIMIT {MAX_CASCADE_FILES * 2}",
                nid_list,
            ).fetchall()
            skip_fids = set(changed_existing_fids) | set(to_delete_fids) | set(revive_fids)
            for (sfid,) in cas_rows:
                if sfid not in skip_fids:
                    cascade_fids.append(sfid)
                    if len(cascade_fids) >= MAX_CASCADE_FILES:
                        break

        extra_fids = revive_fids + cascade_fids
        extra_parsed: list[tuple[ParsedFile, int]] = []
        if extra_fids:
            qm = ",".join("?" for _ in extra_fids)
            for fid, rel, np, lg, mt, sz in con.execute(
                f"SELECT id, rel_path, norm_path, lang, mtime_ns, size_bytes FROM files WHERE id IN ({qm})",
                extra_fids,
            ):
                if os.path.isfile(np):
                    pf = parse_file_to_graph(np, rel, np, lg, mt, sz)
                    if pf is not None:
                        extra_parsed.append((pf, fid))

        con.execute("BEGIN IMMEDIATE")
        try:
            if to_delete_fids:
                qm = ",".join("?" for _ in to_delete_fids)
                con.execute(f"DELETE FROM files WHERE id IN ({qm})", to_delete_fids)

            pre_edit_fids = [efid for _, efid in parsed_updates if efid is not None]
            saved_incoming: dict[int, list[tuple[int, str, str, str]]] = collections.defaultdict(list)
            if pre_edit_fids:
                qm_e = ",".join("?" for _ in pre_edit_fids)
                for eid, dfid, old_qn, old_kind, old_nm in con.execute(
                    f"SELECT e.id, e.dst_file_id, n.qualname, n.kind, n.name "
                    f"FROM edges e JOIN nodes n ON e.dst_node_id = n.id "
                    f"WHERE e.dst_file_id IN ({qm_e})",
                    pre_edit_fids,
                ).fetchall():
                    saved_incoming[int(dfid)].append((int(eid), str(old_qn or ""), str(old_kind or ""), str(old_nm or "")))

            parsed_by_fid: dict[int, tuple[ParsedFile, dict[int, int]]] = {}
            edited_fids: list[int] = []
            for pf, efid in parsed_updates:
                fid, idx_map = self._insert_parsed_file_rows(con, pf, now_ns, efid)
                parsed_by_fid[fid] = (pf, idx_map)
                if efid is not None:
                    edited_fids.append(fid)
            for pf, efid in extra_parsed:
                fid, idx_map = self._insert_parsed_file_rows(con, pf, now_ns, efid)
                parsed_by_fid[fid] = (pf, idx_map)

            if edited_fids:
                for efid in edited_fids:
                    new_nodes = con.execute(
                        "SELECT id, name, qualname, kind FROM nodes WHERE file_id=?", (efid,)
                    ).fetchall()
                    by_qn_kind: dict[tuple[str, str], list[int]] = collections.defaultdict(list)
                    by_qn: dict[str, list[int]] = collections.defaultdict(list)
                    by_nm: dict[str, list[int]] = collections.defaultdict(list)
                    for nid, nm, qn, kd in new_nodes:
                        by_nm[nm].append(nid)
                        if qn:
                            by_qn[qn].append(nid)
                            by_qn_kind[(qn, kd)].append(nid)

                    remap: list[tuple[int, int]] = []
                    remapped_eids: set[int] = set()
                    for eid, old_qn, old_kind, old_nm in saved_incoming.get(efid, ()):
                        new_nid: Optional[int] = None
                        if old_qn:
                            c1 = by_qn_kind.get((old_qn, old_kind))
                            if c1 and len(c1) == 1:
                                new_nid = c1[0]
                            else:
                                c2 = by_qn.get(old_qn)
                                if c2 and len(c2) == 1:
                                    new_nid = c2[0]
                        if new_nid is None and old_nm:
                            c3 = by_nm.get(old_nm)
                            if c3 and len(c3) == 1:
                                new_nid = c3[0]
                        if new_nid is not None:
                            remap.append((new_nid, eid))
                            remapped_eids.add(eid)

                    orphan_in = con.execute(
                        "SELECT id, raw_target FROM edges WHERE dst_file_id=? AND dst_node_id IS NULL",
                        (efid,),
                    ).fetchall()
                    for eid, rtgt in orphan_in:
                        if eid in remapped_eids:
                            continue
                        cands = by_qn.get(rtgt) or by_nm.get(rtgt)
                        if cands and len(cands) == 1:
                            remap.append((cands[0], eid))
                    if remap:
                        con.executemany("UPDATE edges SET dst_node_id=? WHERE id=?", remap)

            fidx = self._build_file_lookup_indexes(con, repo_root=repo_root)
            self._resolve_files_edges(con, parsed_by_fid, fidx)

            if did_full_scan or len(parsed_updates) + len(to_delete_fids) >= 5:
                self._compute_file_metrics(con, repo_root, is_git)

            meta_updates = [("last_sync_ns", str(now_ns)), ("repo_fp", cur_repo_fp)]
            if did_full_scan:
                meta_updates.append(("last_full_scan_ts", str(now_ts)))
            if is_git:
                meta_updates.append(("last_git_check_ts", str(now_ts)))
                if cur_head:
                    meta_updates.append(("last_head_sha", cur_head))
            con.executemany("INSERT OR REPLACE INTO repo_meta(key, value) VALUES (?, ?)", meta_updates)
            con.execute("COMMIT")
        except Exception:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
            raise

        if to_delete_fids or len(changed_existing_fids) >= 5:
            ace_common.maybe_incremental_vacuum(con, 200)
        return len(parsed_updates), len(to_delete_fids), len(revive_fids), len(cascade_fids)

    def sync(self, root_dir: str | Path, force_sync: bool = False, focus_paths: list[str] | None = None) -> dict[str, Any]:
        t0 = time.perf_counter()
        repo_id, repo_root, db_path = self.db_path_for(root_dir)
        # Re-entrancy fast-path when already synced inside a single `bundle()` execution
        active_bundle_repo = getattr(self._tls, "bundle_synced_repo", None)
        if not force_sync and active_bundle_repo == repo_id and db_path.is_file():
            return {
                "mode": "hot_noop",
                "status": "hot_noop",
                "files_parsed": 0,
                "files_deleted": 0,
                "revived": 0,
                "cascaded": 0,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "db_path": str(db_path),
            }

        repo_root_norm = ace_common.norm_path_key(repo_root)
        ws = self._get_watch_state(repo_root, db_path)

        # ---- TIER 1 & TIER 2: Watcher Hot-Noop (< 0.3 ms) & O(k) Delta Sync (< 15 ms, ZERO os.scandir!) ----
        if (
            not force_sync
            and ws is not None
            and ws.get("cold_built")
            and ws.get("schema_version") == SCHEMA_VERSION
            and ws.get("graph_schema_version") == GRAPH_SCHEMA_VERSION
            and db_path.is_file()
        ):
            prev_wgen = int(ws.get("watch_gen") or 0)
            prev_hgen = int(ws.get("head_gen") or 0)
            delta = ace_common.get_dirty_paths(repo_root, prev_wgen, prev_hgen, max_dirty=32)
            if delta.watch_active:
                prev_sync_ns = int(ws.get("last_sync_ns") or 0)
                mutated = self._load_recent_mutations(prev_sync_ns, repo_root_norm)

                # TIER 1: Exact watch hot-noop (0 os.scandir, 0 RW DB open!)
                if delta.clean and not mutated:
                    db_unchanged = (self._db_stat_sig(db_path) == ws.get("db_stat_sig"))
                    if db_unchanged and self._can_pool_ro(repo_root, db_path) and ws.get("db_data_ver", -1) >= 0:
                        try:
                            with self._ro_session(repo_root, db_path) as ro_con:
                                if id(ro_con) == ws.get("ro_conn_id"):
                                    cur_dv = int(ro_con.execute("PRAGMA data_version").fetchone()[0])
                                    if cur_dv != int(ws["db_data_ver"]):
                                        db_unchanged = False
                        except Exception:
                            db_unchanged = False
                    if db_unchanged:
                        return {
                            "mode": "watch_hot_noop",
                            "status": "watch_hot_noop",
                            "files_parsed": 0,
                            "files_deleted": 0,
                            "revived": 0,
                            "cascaded": 0,
                            "repo_fp": str(ws.get("repo_fp") or ""),
                            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                            "db_path": str(db_path),
                        }

                # TIER 2: O(k) Dirty-Path Delta Sync (1 <= k <= 32, ZERO os.scandir, ZERO full `files` table scan!)
                if not delta.needs_full_rescan:
                    dirty_rel_set: set[str] = {str(r).replace("\\", "/").lstrip("./") for r in delta.dirty_rels if r}
                    for m_np in mutated:
                        try:
                            rel_m = os.path.relpath(m_np, repo_root).replace("\\", "/")
                            if rel_m and not rel_m.startswith(".."):
                                dirty_rel_set.add(rel_m)
                        except ValueError:
                            pass
                    files_meta_prev = ws.get("files_meta")
                    if len(dirty_rel_set) <= 32 and isinstance(files_meta_prev, dict):
                        watcher = ace_common.get_repo_watcher(repo_root)
                        gen_snap, hgen_snap = watcher.current_gen() if watcher is not None else (delta.gen, delta.git_head_gen)
                        is_git = ace_common.find_git_root_fast(repo_root) is not None
                        cur_head = self._git_head_sha(repo_root) if is_git else ""
                        files_meta_new = dict(files_meta_prev)
                        cand_norm_paths: list[str] = []
                        disk_delta: dict[str, tuple[str, str, str, int, int]] = {}
                        root_abs = os.path.abspath(repo_root)

                        for rel_p in sorted(dirty_rel_set):
                            # Respect canonical directory skip filter
                            segs = [s for s in rel_p.split("/") if s]
                            if not segs:
                                continue
                            skip_hit = False
                            anc_low: tuple[str, ...] = ()
                            for seg in segs[:-1]:
                                if ace_common.should_skip_dir(seg, anc_low):
                                    skip_hit = True
                                    break
                                anc_low = anc_low + (seg.lower(),)
                            if skip_hit:
                                continue
                            abs_p = os.path.join(root_abs, rel_p.replace("/", os.sep))
                            np = ace_common.norm_path_key(abs_p)
                            cand_norm_paths.append(np)
                            try:
                                if ace_common.is_reparse_or_link(abs_p):
                                    files_meta_new.pop(rel_p, None)
                                    continue
                                st = os.stat(abs_p)
                                if not os.path.isfile(abs_p):
                                    files_meta_new.pop(rel_p, None)
                                    continue
                                mt_i, sz_i = int(st.st_mtime_ns), int(st.st_size)
                                files_meta_new[rel_p] = (mt_i, sz_i)
                                lg = _should_index_file(rel_p, sz_i)
                                if lg:
                                    disk_delta[np] = (abs_p, rel_p, lg, mt_i, sz_i)
                            except OSError:
                                files_meta_new.pop(rel_p, None)

                        cur_repo_fp = self._hash_files_meta(files_meta_new)
                        with _get_db_lock(db_path):
                            delta_result: dict[str, Any]
                            now_ts = time.time()
                            now_ns = time.time_ns()
                            con = self._open_db(db_path, fast_existing=True)
                            try:
                                db_sub: dict[str, tuple[int, int, int]] = {}
                                if cand_norm_paths:
                                    qm = ",".join("?" for _ in cand_norm_paths)
                                    for fid, dnp, dmt, dsz in con.execute(
                                        f"SELECT id, norm_path, mtime_ns, size_bytes FROM files WHERE norm_path IN ({qm})",
                                        cand_norm_paths,
                                    ).fetchall():
                                        db_sub[str(dnp)] = (int(fid), int(dmt), int(dsz))
                                to_parse_k: list[tuple[str, str, str, str, int, int, Optional[int]]] = []
                                to_delete_k: list[int] = []
                                mut_set_k = set(mutated)
                                for np, (ap, rp, lg, mt, sz) in disk_delta.items():
                                    prev = db_sub.get(np)
                                    if prev is None:
                                        to_parse_k.append((ap, rp, np, lg, mt, sz, None))
                                    elif prev[1] != mt or prev[2] != sz or np in mut_set_k:
                                        to_parse_k.append((ap, rp, np, lg, mt, sz, prev[0]))
                                for np, (fid, _, _) in db_sub.items():
                                    if np not in disk_delta:
                                        to_delete_k.append(fid)

                                if not to_parse_k and not to_delete_k:
                                    meta_u = [("repo_fp", cur_repo_fp), ("last_sync_ns", str(now_ns))]
                                    if is_git and cur_head:
                                        meta_u.append(("last_head_sha", cur_head))
                                    con.executemany("INSERT OR REPLACE INTO repo_meta(key, value) VALUES (?, ?)", meta_u)
                                    delta_result = {
                                        "mode": "watch_delta_noop",
                                        "status": "watch_delta_noop",
                                        "files_parsed": 0,
                                        "files_deleted": 0,
                                        "revived": 0,
                                        "cascaded": 0,
                                        "repo_fp": cur_repo_fp,
                                    }
                                else:
                                    n_parsed, n_del, n_rev, n_cas = self._commit_delta_updates(
                                        con, repo_root, is_git, cur_repo_fp, cur_head,
                                        now_ts, now_ns, to_parse_k, to_delete_k, did_full_scan=False,
                                    )
                                    delta_result = {
                                        "mode": "watch_delta_ok",
                                        "status": "watch_delta_ok",
                                        "files_parsed": n_parsed,
                                        "files_deleted": n_del,
                                        "revived": n_rev,
                                        "cascaded": n_cas,
                                        "repo_fp": cur_repo_fp,
                                    }
                            finally:
                                con.close()
                            # Record watch slot STRICTLY AFTER con.close() so db_stat_sig matches post-close WAL state (Fixes B5/2B!)
                            self._record_hot_sync_slot(
                                repo_root, db_path, cur_repo_fp, now_ts,
                                watch_gen=gen_snap, head_gen=hgen_snap,
                                last_sync_ns=now_ns, cold_built=True,
                                files_meta=files_meta_new,
                            )
                            delta_result["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                            delta_result["db_path"] = str(db_path)
                            return delta_result

        # ---- TIER 3: Full Fingerprint Sync / Cold Build (arms watcher BEFORE scanning!) ----
        watcher = ace_common.get_repo_watcher(repo_root)
        gen_before, hgen_before = watcher.current_gen() if watcher is not None else (0, 0)
        is_git = ace_common.find_git_root_fast(repo_root) is not None
        cur_repo_fp, walked_files = ace_common.get_fast_repo_fingerprint(repo_root, skip_fn=ace_common.should_skip_dir)
        files_meta_all = {rel: (int(mt), int(sz)) for rel, mt, sz in walked_files}

        with _get_db_lock(db_path):
            sync_result: dict[str, Any]
            slot_sync_ns = 0
            slot_now_ts = time.time()
            did_cold_build = False
            con = self._open_db(db_path)
            try:
                meta_map = dict(con.execute("SELECT key, value FROM repo_meta").fetchall())
                cold_built = meta_map.get("cold_built") == "1"
                now_ts = time.time()
                now_ns = time.time_ns()
                slot_now_ts = now_ts
                slot_sync_ns = now_ns

                if not cold_built:
                    # ---- COLD BUILD (4-thread GIL-releasing Tree-sitter QueryCursor!) ----
                    disk_files = self._scan_workspace_files(repo_root, walked_files=walked_files)
                    items = list(disk_files.values())
                    parsed: list[ParsedFile] = []
                    ace_common.load_venv_treesitter()
                    if len(items) >= 16:
                        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                            futs = [
                                ex.submit(parse_file_to_graph, ap, rp, ace_common.norm_path_key(ap), lg, mt, sz)
                                for ap, rp, lg, mt, sz in items
                            ]
                            for fut in futs:
                                pf = fut.result()
                                if pf is not None:
                                    parsed.append(pf)
                    else:
                        for ap, rp, lg, mt, sz in items:
                            pf = parse_file_to_graph(ap, rp, ace_common.norm_path_key(ap), lg, mt, sz)
                            if pf is not None:
                                parsed.append(pf)

                    con.execute("BEGIN IMMEDIATE")
                    try:
                        parsed_by_fid: dict[int, tuple[ParsedFile, dict[int, int]]] = {}
                        for pf in parsed:
                            fid, idx_map = self._insert_parsed_file_rows(con, pf, now_ns, None)
                            parsed_by_fid[fid] = (pf, idx_map)
                        fidx = self._build_file_lookup_indexes(con, repo_root=repo_root)
                        self._resolve_files_edges(con, parsed_by_fid, fidx)
                        self._compute_file_metrics(con, repo_root, is_git)
                        head_sha = self._git_head_sha(repo_root) if is_git else ""
                        con.executemany(
                            "INSERT OR REPLACE INTO repo_meta(key, value) VALUES (?, ?)",
                            [
                                ("cold_built", "1"),
                                ("repo_id", repo_id),
                                ("repo_root", repo_root),
                                ("is_git", "1" if is_git else "0"),
                                ("repo_fp", cur_repo_fp),
                                ("last_sync_ns", str(now_ns)),
                                ("last_full_scan_ts", str(now_ts)),
                                ("last_git_check_ts", str(now_ts)),
                                ("last_head_sha", head_sha),
                                ("grammars", ",".join(sorted(_TS_LANGS.keys()))),
                            ],
                        )
                        con.execute("COMMIT")
                    except Exception:
                        try:
                            con.execute("ROLLBACK")
                        except Exception:
                            pass
                        raise

                    did_cold_build = True
                    sync_result = {
                        "mode": "cold_build",
                        "status": "cold_build",
                        "files_parsed": len(parsed),
                        "files_deleted": 0,
                        "revived": 0,
                        "cascaded": 0,
                        "repo_fp": cur_repo_fp,
                    }
                else:
                    stored_fp = meta_map.get("repo_fp", "")
                    last_sync_ns = int(meta_map.get("last_sync_ns", "0") or "0")
                    cur_head = self._git_head_sha(repo_root) if is_git else ""
                    stored_head = str(meta_map.get("last_head_sha", "") or "")[:12].lower()
                    mutated = self._load_recent_mutations(last_sync_ns, repo_root_norm)

                    if not force_sync and stored_fp and stored_fp == cur_repo_fp and not mutated and (not is_git or cur_head == stored_head):
                        slot_sync_ns = last_sync_ns
                        sync_result = {
                            "mode": "hot_noop",
                            "status": "hot_noop",
                            "files_parsed": 0,
                            "files_deleted": 0,
                            "revived": 0,
                            "cascaded": 0,
                            "repo_fp": cur_repo_fp,
                        }
                    else:
                        full_disk_map = self._scan_workspace_files(repo_root, walked_files=walked_files)
                        to_parse: list[tuple[str, str, str, str, int, int, Optional[int]]] = []
                        to_delete_fids: list[int] = []
                        mutated_set = set(mutated)
                        db_files = {
                            r[1]: (r[0], r[2], r[3])
                            for r in con.execute("SELECT id, norm_path, mtime_ns, size_bytes FROM files").fetchall()
                        }
                        for np, (ap, rp, lg, mt, sz) in full_disk_map.items():
                            prev = db_files.get(np)
                            if prev is None:
                                to_parse.append((ap, rp, np, lg, mt, sz, None))
                            elif prev[1] != mt or prev[2] != sz or np in mutated_set or force_sync:
                                to_parse.append((ap, rp, np, lg, mt, sz, prev[0]))
                        for np, (fid, _, _) in db_files.items():
                            if np not in full_disk_map:
                                to_delete_fids.append(fid)

                        legacy_glsl = con.execute(
                            "SELECT DISTINCT f.id, f.rel_path, f.norm_path, f.lang "
                            "FROM imports i JOIN files f ON f.id = i.file_id "
                            "WHERE f.lang='glsl' AND (i.alias IS NULL OR i.alias='')"
                        ).fetchall()
                        if legacy_glsl:
                            queued_fids = {item[6] for item in to_parse if item[6] is not None} | set(to_delete_fids)
                            for lfid, lrel, lnp, llg in legacy_glsl:
                                fid_i = int(lfid)
                                if fid_i in queued_fids:
                                    continue
                                ap_cand = os.path.join(repo_root, str(lrel).replace("/", os.sep))
                                if not os.path.isfile(ap_cand):
                                    continue
                                try:
                                    lst = os.stat(ap_cand)
                                except OSError:
                                    continue
                                to_parse.append((ap_cand, str(lrel), str(lnp), str(llg), lst.st_mtime_ns, lst.st_size, fid_i))
                                queued_fids.add(fid_i)

                        if not to_parse and not to_delete_fids:
                            con.execute("INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('repo_fp', ?)", (cur_repo_fp,))
                            con.execute("INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('last_sync_ns', ?)", (str(now_ns),))
                            con.execute("INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('last_full_scan_ts', ?)", (str(now_ts),))
                            if is_git:
                                con.execute("INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('last_git_check_ts', ?)", (str(now_ts),))
                                if cur_head:
                                    con.execute("INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('last_head_sha', ?)", (cur_head,))
                            sync_result = {
                                "mode": "hot_noop",
                                "status": "hot_noop",
                                "files_parsed": 0,
                                "files_deleted": 0,
                                "revived": 0,
                                "cascaded": 0,
                                "repo_fp": cur_repo_fp,
                            }
                        else:
                            n_parsed, n_del, n_rev, n_cas = self._commit_delta_updates(
                                con, repo_root, is_git, cur_repo_fp, cur_head,
                                now_ts, now_ns, to_parse, to_delete_fids, did_full_scan=True,
                            )
                            sync_result = {
                                "mode": "incremental_ok",
                                "status": "incremental_ok",
                                "files_parsed": n_parsed,
                                "files_deleted": n_del,
                                "revived": n_rev,
                                "cascaded": n_cas,
                                "repo_fp": cur_repo_fp,
                            }
            finally:
                con.close()

            # Record watch slot STRICTLY AFTER con.close() so db_stat_sig captures post-close WAL state (Fixes B5/2B!)
            self._record_hot_sync_slot(
                repo_root, db_path, cur_repo_fp, slot_now_ts,
                watch_gen=gen_before, head_gen=hgen_before,
                last_sync_ns=slot_sync_ns, cold_built=True,
                files_meta=files_meta_all,
            )
            if did_cold_build:
                ace_common.prune_repo_caches(cache_dir=self.cache_dir, protect_repo_ids={repo_id})
            sync_result["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            sync_result["db_path"] = str(db_path)
            return sync_result

    # -------------------- Layer-2 Repo Knowledge Cross-Join --------------------
    def _query_repo_knowledge(
        self,
        repo_id: str,
        repo_root: str,
        query: str = "",
        rel_paths: set[str] | None = None,
        symbol_names: set[str] | None = None,
        limit: int = 8,
    ) -> list[dict[str, Any]]:
        """Read fresh/stale Layer-2 anchored repo_knowledge from ace_state.db (strictly read-only!)."""
        sdb = self.state_db_path
        if not sdb.is_file():
            return []
        sdb_key = ace_common.norm_path_key(sdb)
        rk_sig = self._db_stat_sig(sdb)
        if self._ephemeral_rk_empty_cache.get((sdb_key, repo_id)) == rk_sig:
            return []
        # Fast lock-free short-circuit via BufferedAceStatePool when repo has no anchors on non-ephemeral state DB
        if not ace_common.is_ephemeral_repo_path(sdb):
            try:
                snap_inv = ace_common.get_state_pool(sdb).get_repo_invariants_snapshot(repo_id, kinds=None)
                if not snap_inv and not query:
                    return []
            except Exception:
                pass
        try:
            uri = sdb.resolve().as_uri() + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=2.0)
        except Exception:
            return []
        try:
            tbl = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='repo_knowledge'"
            ).fetchone()
            if not tbl:
                self._ephemeral_rk_empty_cache[(sdb_key, repo_id)] = rk_sig
                return []

            rows = con.execute(
                "SELECT id, key, kind, value, updated_at, verified_at FROM repo_knowledge WHERE repo_id=? ORDER BY updated_at DESC LIMIT 200",
                (repo_id,),
            ).fetchall()
            if not rows:
                self._ephemeral_rk_empty_cache[(sdb_key, repo_id)] = rk_sig
                return []

            # Fetch anchors for matched entries
            entry_ids = [r[0] for r in rows]
            qm = ",".join("?" for _ in entry_ids)
            anchors_by_eid: dict[int, list[tuple[str, str, str, str, int, int]]] = collections.defaultdict(list)
            for eid, rp, np, snm, bsha, mt, sz in con.execute(
                f"SELECT entry_id, rel_path, norm_path, symbol_name, body_sha1, file_mtime_ns, file_size FROM repo_knowledge_anchors WHERE entry_id IN ({qm})",
                entry_ids,
            ):
                anchors_by_eid[eid].append((rp, np, snm, bsha, mt, sz))

            # Optional FTS5 relevance score
            fts_rank: dict[int, float] = {}
            q_toks = re.findall(r"[A-Za-z0-9_]{2,}", query or "")
            if q_toks:
                fts_q = " OR ".join(f'"{t}"' for t in q_toks[:8])
                try:
                    for eid, bm in con.execute(
                        "SELECT k.id, bm25(repo_knowledge_fts) FROM repo_knowledge_fts f "
                        "JOIN repo_knowledge k ON k.id = f.rowid "
                        "WHERE k.repo_id=? AND repo_knowledge_fts MATCH ? LIMIT 40",
                        (repo_id, fts_q),
                    ):
                        fts_rank[eid] = max(0.1, 5.0 - float(bm))
                except Exception:
                    pass

            rp_lows = {p.replace("\\", "/").lower() for p in (rel_paths or set())}
            sym_lows = {s.lower() for s in (symbol_names or set())}
            scored: list[tuple[float, dict[str, Any]]] = []
            for eid, key, kind, val, upd, ver in rows:
                ancs = anchors_by_eid.get(eid, [])
                # Check anchor relevance & live freshness (symbol-granular body_sha1!)
                anchor_hit = False
                stale_reasons: list[str] = []
                for rp, np, snm, bsha, mt, sz in ancs:
                    rpl = rp.replace("\\", "/").lower()
                    if rpl in rp_lows or (snm and snm.lower() in sym_lows):
                        anchor_hit = True
                    # Live staleness check
                    abs_a = np if os.path.isabs(np) else os.path.join(repo_root, rp)
                    if not os.path.isfile(abs_a):
                        stale_reasons.append(f"missing:{rp}")
                    elif snm and bsha:
                        cur_sha, found = ace_outliner.compute_symbol_body_sha1(abs_a, snm)
                        if not found or cur_sha != bsha:
                            stale_reasons.append(f"changed:{rp}::{snm}")
                    else:
                        try:
                            st = os.stat(abs_a)
                            if (mt and st.st_mtime_ns != mt) or (sz >= 0 and st.st_size != sz):
                                stale_reasons.append(f"modified:{rp}")
                        except OSError:
                            stale_reasons.append(f"missing:{rp}")

                base_score = 0.0
                if anchor_hit:
                    base_score += 4.0
                if eid in fts_rank:
                    base_score += fts_rank[eid]
                if not query and not rp_lows and not sym_lows:
                    base_score = 1.0  # general map summary
                if base_score <= 0.0:
                    continue
                is_stale = bool(stale_reasons)
                mult = 0.35 if is_stale else 1.0
                scored.append((
                    base_score * mult,
                    {
                        "key": key,
                        "kind": kind,
                        "value": val,
                        "stale": is_stale,
                        "stale_reasons": stale_reasons[:2],
                        "anchors": [f"{rp}::{snm}" if snm else rp for rp, _, snm, _, _, _ in ancs[:3]],
                    },
                ))
            scored.sort(key=lambda x: x[0], reverse=True)
            return [x[1] for x in scored[:limit]]
        except Exception:
            return []
        finally:
            con.close()

    # -------------------- Symbol Target Resolver --------------------
    @staticmethod
    def _resolve_target_nodes(
        con: sqlite3.Connection,
        target: str,
        path_hint: str = "",
        repo_root: str = "",
    ) -> tuple[list[tuple[Any, ...]], Optional[tuple[int, str, str, str]]]:
        """Resolve target string (symbol, Class.method, path::sym, or rel_path) into node rows + optional file row."""
        t = (target or "").strip()
        p_hint = (path_hint or "").strip()

        # Parse `rel/path.ext::symbol`
        if "::" in t:
            left, right = t.split("::", 1)
            if "/" in left or "\\" in left or os.path.splitext(left)[1].lower() in EXT_TO_LANG:
                p_hint = left.strip()
                t = right.strip()

        # Normalize path_hint to relative lowercase suffix
        p_rel_low = ""
        if p_hint:
            if os.path.isabs(p_hint) and repo_root:
                try:
                    p_rel_low = os.path.relpath(p_hint, repo_root).replace("\\", "/").lower()
                except ValueError:
                    p_rel_low = p_hint.replace("\\", "/").lower()
            else:
                p_rel_low = p_hint.replace("\\", "/").lstrip("./").lower()

        # Check if target itself is a file path (or target is empty with path_hint)
        file_cand = p_rel_low if not t else t.replace("\\", "/").lstrip("./").lower()
        file_row = None
        if file_cand and ("/" in file_cand or os.path.splitext(file_cand)[1].lower() in EXT_TO_LANG):
            f_rows = con.execute(
                "SELECT id, rel_path, norm_path, lang FROM files WHERE lower(rel_path) = ? OR lower(rel_path) LIKE ? LIMIT 5",
                (file_cand, "%/" + file_cand),
            ).fetchall()
            if f_rows:
                file_row = f_rows[0]
                if not t or t.replace("\\", "/").lstrip("./").lower() == file_cand:
                    return [], file_row

        if not t:
            return [], file_row

        cols = "n.id, n.file_id, n.kind, n.name, n.qualname, n.signature, n.return_type, n.modifiers, n.start_line, n.end_line, n.body_sha1, n.meta_json, f.rel_path, f.norm_path, f.lang"

        def _filter_path(rows: list[tuple[Any, ...]]) -> list[tuple[Any, ...]]:
            if not p_rel_low or not rows:
                return rows
            matched = [r for r in rows if r[12].lower() == p_rel_low or r[12].lower().endswith("/" + p_rel_low) or p_rel_low in r[12].lower()]
            return matched if matched else rows

        def _rank_fqn_rows(rows: list[tuple[Any, ...]], target_raw: str) -> list[tuple[Any, ...]]:
            if len(rows) <= 1:
                return rows
            t_norm = re.sub(r"(?:::|\$|/)", ".", target_raw).strip(".").lower()
            t_segs = [s for s in t_norm.split(".") if s]

            def _score(r: tuple[Any, ...]) -> tuple[int, int, int, int, int]:
                q_norm = re.sub(r"(?:::|\$|/)", ".", str(r[4] or "")).strip(".").lower()
                is_exact = 0 if q_norm == t_norm else 1
                is_suffix = 0 if (q_norm == t_norm or q_norm.endswith("." + t_norm)) else 1
                is_shadow = 1 if '"shadow": true' in str(r[11] or "") else 0
                is_decl = 1 if '"is_decl": true' in str(r[11] or "") else 0
                q_segs = set(q_norm.split("."))
                seg_miss = len(t_segs) - sum(1 for s in t_segs if s in q_segs)
                return (is_exact, is_suffix, seg_miss, is_shadow + is_decl, len(q_norm))

            return sorted(rows, key=_score)

        # 1. Exact qualname (strictly indexed via idx_nodes_qualname -> ~0.04 ms; lower() via idx_nodes_qualname_lower!)
        rows = con.execute(f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id WHERE n.qualname = ? LIMIT 20", (t,)).fetchall()
        if rows:
            return _rank_fqn_rows(_filter_path(rows), t), file_row

        # 2. Delimiter-normalized fuzzy FQN (indexed exact n.name = ? FIRST -> ~0.05 ms; ZERO full-table scans!)
        if any(sep in t for sep in (".", "::", "$", "/")):
            t_norm_dot = re.sub(r"(?:::|\$|/)", ".", t).strip(".")
            t_segs = [s for s in t_norm_dot.split(".") if s]
            short = t_segs[-1] if t_segs else t
            t_dot_low = t_norm_dot.lower()
            t_col_low = t_dot_low.replace(".", "::")
            qual_segs = [s.lower() for s in t_segs[:-1] if s]

            # Indexed exact leaf lookup first (0.05 ms via idx_nodes_name); fallback to indexed lower(name) ONLY on miss!
            cand_leaf = con.execute(
                f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id WHERE n.name = ? LIMIT 60",
                (short,),
            ).fetchall()
            if not cand_leaf:
                cand_leaf = con.execute(
                    f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id WHERE lower(n.name) = lower(?) LIMIT 60",
                    (short,),
                ).fetchall()
            if cand_leaf:
                exact_suffix: list[tuple[Any, ...]] = []
                fuzzy_seg: list[tuple[Any, ...]] = []
                for r in cand_leaf:
                    ql = str(r[4] or "").lower()
                    q_dot = re.sub(r"(?:::|\$|/)", ".", ql)
                    if (
                        ql == t_dot_low
                        or ql == t_col_low
                        or q_dot == t_dot_low
                        or q_dot.endswith("." + t_dot_low)
                        or ql.endswith("::" + t_col_low)
                    ):
                        exact_suffix.append(r)
                    elif qual_segs:
                        hay = q_dot + "." + str(r[12] or "").replace("/", ".").lower()
                        if all(qs in hay for qs in qual_segs):
                            fuzzy_seg.append(r)
                if exact_suffix:
                    return _rank_fqn_rows(_filter_path(exact_suffix), t), file_row
                if fuzzy_seg:
                    return _rank_fqn_rows(_filter_path(fuzzy_seg), t), file_row

        # Case-insensitive exact qualname (indexed via idx_nodes_qualname_lower -> ~0.04 ms)
        rows = con.execute(f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id WHERE lower(n.qualname) = lower(?) LIMIT 20", (t,)).fetchall()
        if rows:
            return _rank_fqn_rows(_filter_path(rows), t), file_row

        rows = con.execute(f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id WHERE n.name = ? LIMIT 30", (t,)).fetchall()
        if not rows:
            rows = con.execute(f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id WHERE lower(n.name) = lower(?) LIMIT 30", (t,)).fetchall()
        if rows:
            return _rank_fqn_rows(_filter_path(rows), t), file_row

        # 3. FTS5 search fallback (ranked by FQN segment overlap)
        fts_toks = re.findall(r"[A-Za-z0-9_]+", t)
        if fts_toks:
            fts_q = " ".join(f'"{tok}"*' for tok in fts_toks[:5])
            try:
                rows = con.execute(
                    f"SELECT {cols} FROM nodes_fts nf JOIN nodes n ON n.id = nf.rowid JOIN files f ON f.id = n.file_id "
                    f"WHERE nodes_fts MATCH ? LIMIT 25",
                    (fts_q,),
                ).fetchall()
                if rows:
                    return _rank_fqn_rows(_filter_path(rows), t), file_row
            except sqlite3.OperationalError:
                pass
        return [], file_row

    @staticmethod
    def _expand_cpp_decl_def_partners(con: sqlite3.Connection, primary_nodes: list[tuple[Any, ...]]) -> tuple[tuple[Any, ...], list[tuple[Any, ...]]]:
        """Unify C/C++ .h declaration and .cpp definition so dossier/impact show definition + ALL callers!"""
        cols = "n.id, n.file_id, n.kind, n.name, n.qualname, n.signature, n.return_type, n.modifiers, n.start_line, n.end_line, n.body_sha1, n.meta_json, f.rel_path, f.norm_path, f.lang"

        def _rank_primary(r: tuple[Any, ...]) -> tuple[int, int, int]:
            is_decl = '"is_decl": true' in r[11]
            is_shadow = '"shadow": true' in r[11]
            span = max(0, int(r[9]) - int(r[8]))
            return (0 if is_shadow else 1, 0 if is_decl else 1, span)

        primary = max(primary_nodes, key=_rank_primary)
        partners_by_id: dict[int, tuple[Any, ...]] = {r[0]: r for r in primary_nodes}

        if primary[14] in ("c", "cpp") and primary[2] in ("function", "method", "constructor"):
            # Pull matching .h decl / .cpp def with same qualname or name
            extra = con.execute(
                f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id "
                f"WHERE n.name = ? AND f.lang IN ('c','cpp') AND n.kind IN ('function','method','constructor') LIMIT 20",
                (primary[3],),
            ).fetchall()
            has_scope = "::" in str(primary[4] or "")
            for r in extra:
                if has_scope:
                    if r[4] == primary[4]:
                        partners_by_id[r[0]] = r
                elif "::" not in str(r[4] or "") and r[3] == primary[3]:
                    partners_by_id[r[0]] = r
            # Re-select primary favoring .cpp definition over .h prototype!
            primary = max(partners_by_id.values(), key=_rank_primary)
        return primary, list(partners_by_id.values())

    # -------------------- ACTION 1: dossier (depth=1..3 + Field State Mutations) --------------------
    def dossier(
        self,
        root_dir: str,
        target: str = "",
        path: Optional[str] = None,
        lsp: bool = False,
        limit: int = 25,
        force_sync: bool = False,
        depth: int = 1,
    ) -> str:
        t0 = time.perf_counter()
        limit = max(1, min(int(limit), 50))
        depth = max(1, min(int(depth or 1), 3))
        focus = [path] if path else None
        sync_stats = self.sync(root_dir, force_sync=force_sync, focus_paths=focus)
        repo_id, repo_root, db_path = self.db_path_for(root_dir)

        with self._ro_session(repo_root, db_path) as con:
            matched_nodes, file_row = self._resolve_target_nodes(con, target, path or "", repo_root)

            # File-level dossier when targeting a file directly
            if not matched_nodes and file_row is not None:
                fid, rel, norm_p, lang = file_row
                out = self._build_file_dossier(con, repo_id, repo_root, fid, rel, norm_p, lang, limit, sync_stats, t0)
                return out

            if not matched_nodes:
                return (
                    f"NOT FOUND: target='{target}' (path='{path or ''}') in {repo_root}\n"
                    f"resolution_mode=static_ast_only | {PROVENANCE_NOTE}\n"
                    f"Tip: try mcp_ace_graph(action='query', ops=[{{'op':'find','target':'...'}}]) or mcp_ace_grep."
                )

            primary, partners = self._expand_cpp_decl_def_partners(con, matched_nodes)
            p_id, p_fid, p_kind, p_name, p_qual, p_sig, p_ret, p_mod, p_sline, p_eline, p_sha1, p_meta_j, p_rel, p_norm, p_lang = primary
            partner_ids = [r[0] for r in partners]
            partner_fids = list({r[1] for r in partners})
            partner_rels = {r[12] for r in partners}

            # Optional Layer-2 clangd enrichment
            res_mode = "static_ast_only"
            lsp_info: Optional[dict[str, Any]] = None
            lsp_note = ""
            if lsp:
                if p_lang in ("c", "cpp"):
                    lsp_info, lsp_note = _CLANGD_BRIDGE.enrich_symbol(repo_root, p_norm, p_sline, p_name)
                    if lsp_info:
                        res_mode = "lsp_enriched"
                else:
                    lsp_note = f"lsp skipped: opt-in Layer-2 clangd only supports C/C++ (file lang={p_lang})"

            parts: list[str] = []
            parts.append(
                f"=== ACE GRAPH DOSSIER: {p_qual} [{p_kind}] ===\n"
                f"file={p_rel}:L{p_sline}-{p_eline} lang={p_lang} body_sha1={p_sha1} sync={sync_stats['mode']}({sync_stats['elapsed_ms']}ms)\n"
                f"resolution_mode={res_mode} | {PROVENANCE_NOTE}"
            )
            if lsp_note:
                parts.append(f"lsp_note={lsp_note}")
            if p_mod:
                parts.append(f"modifiers={p_mod}")
            if p_ret:
                parts.append(f"return_type={p_ret}")

            # C/C++ .h <-> .cpp partner locations (declarations/definitions unified!)
            other_partners = [r for r in partners if r[0] != p_id]
            if other_partners:
                p_strs = [
                    f"{r[12]}:L{r[8]}-{r[9]}({'decl' if '\"is_decl\": true' in r[11] else 'def'})"
                    for r in other_partners[:6]
                ]
                parts.append("partners=" + ", ".join(p_strs))

            if lsp_info:
                if lsp_info.get("definitions"):
                    parts.append("lsp_definitions=" + ", ".join(lsp_info["definitions"]))
                if lsp_info.get("hover"):
                    parts.append("lsp_hover=" + _clean_ws(lsp_info["hover"], 260))

            # Body slice (strict 80-line cap with explicit truncated=true notice!)
            abs_src = p_norm if os.path.isabs(p_norm) else os.path.join(repo_root, p_rel)
            if os.path.isfile(abs_src):
                try:
                    raw_txt = _decode_bytes(Path(abs_src).read_bytes())
                    all_lines = raw_txt.splitlines()
                    s_idx = max(0, p_sline - 1)
                    e_idx = min(len(all_lines), max(p_eline, p_sline))
                    total_span = e_idx - s_idx
                    if total_span > DOSSIER_BODY_MAX_LINES:
                        show_end = s_idx + DOSSIER_BODY_MAX_LINES
                        body_lines = [f"L{ln}: {all_lines[ln - 1]}" for ln in range(s_idx + 1, show_end + 1)]
                        trunc_banner = (
                            f"truncated=true (showing L{s_idx + 1}-{show_end} of L{p_sline}-{p_eline}; "
                            f"call mcp_ace_read(path='{p_rel}', mode='lines', start={show_end + 1}, end={min(p_eline, show_end + DOSSIER_BODY_MAX_LINES)}) for remainder)"
                        )
                    else:
                        body_lines = [f"L{ln}: {all_lines[ln - 1]}" for ln in range(s_idx + 1, e_idx + 1)]
                        trunc_banner = f"truncated=false (L{p_sline}-{p_eline}, {total_span} lines)"
                    parts.append(f"\n--- BODY ({trunc_banner}) ---\n" + "\n".join(body_lines))
                except OSError:
                    parts.append(f"\n--- SIGNATURE ---\n{p_sig}")
            else:
                parts.append(f"\n--- SIGNATURE ---\n{p_sig}")

            # Compact State Mutations section whenever target resolves to a field or constant
            qm_p = ",".join("?" for _ in partner_ids)
            if p_kind in ("field", "constant"):
                mut_rows = con.execute(
                    f"SELECT DISTINCT e.kind, sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.meta_json "
                    f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                    f"WHERE e.dst_node_id IN ({qm_p}) AND e.kind IN ('WRITES_FIELD','RESETS_FIELD','READS_FIELD') "
                    f"ORDER BY sf.rel_path, e.line LIMIT ?",
                    partner_ids + [limit * 3],
                ).fetchall()
                fw = [r for r in mut_rows if r[0] == "WRITES_FIELD"]
                fr = [r for r in mut_rows if r[0] == "RESETS_FIELD"]
                fd = [r for r in mut_rows if r[0] == "READS_FIELD"]
                parts.append(f"\n--- STATE MUTATIONS (writes={len(fw)}, resets={len(fr)}, reads={len(fd)}) ---")
                for lbl, arr in (("WRITE", fw), ("RESET", fr), ("READ", fd)):
                    for _ek, rel, ln, sq, mj in arr[: min(limit, 15)]:
                        meta_d = self._parse_meta(mj)
                        rhs = str(meta_d.get("rhs_preview") or "").strip()[:48]
                        rhs_s = f" ({rhs})" if rhs else ""
                        parts.append(f"  [{lbl}] {rel}:L{ln}  {sq}{rhs_s}")

            # Incoming Callers + Mixin Hooks + Field Writers across ALL partner IDs
            callers = con.execute(
                f"SELECT DISTINCT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.kind, e.resolution_mode, e.confidence, e.src_node_id "
                f"FROM edges e "
                f"JOIN files sf ON sf.id = e.src_file_id "
                f"LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                f"WHERE e.dst_node_id IN ({qm_p}) AND e.kind IN ('CALLS','MIXIN_TARGETS','MIXIN_REGISTERS','SHADER_BINDS','WRITES_FIELD','RESETS_FIELD','READS_FIELD') "
                f"ORDER BY e.confidence DESC, sf.rel_path, e.line LIMIT ?",
                partner_ids + [limit],
            ).fetchall()
            # Also match external-style MIXIN_TARGETS targeting this symbol via 2 indexed seeks (zero OR scan!)
            mixin_in = con.execute(
                "SELECT DISTINCT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.raw_target, e.receiver, e.meta_json "
                "FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                "WHERE e.dst_node_id IN (" + qm_p + ") AND e.kind = 'MIXIN_TARGETS' LIMIT 20",
                partner_ids,
            ).fetchall()
            if len(mixin_in) < 20:
                mixin_by_raw = con.execute(
                    "SELECT DISTINCT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.raw_target, e.receiver, e.meta_json "
                    "FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                    "WHERE e.kind = 'MIXIN_TARGETS' AND e.raw_target = ? LIMIT 20",
                    (p_name,),
                ).fetchall()
                seen_mx = set(mixin_in)
                for mr in mixin_by_raw:
                    if mr not in seen_mx and len(mixin_in) < 20:
                        seen_mx.add(mr)
                        mixin_in.append(mr)

            parts.append(f"\n--- CALLERS ({len(callers)}) ---")
            if callers:
                for rel, ln, src_q, ek, emode, econf, _snid in callers:
                    parts.append(f"  {rel}:L{ln}  {src_q}  [{ek} {emode} conf={econf:.2f}]")
            else:
                parts.append("  (none resolved in static AST graph)")

            # Multi-hop Transitive Callers (depth=2..3, cycle-free & budget-ranked)
            if depth >= 2 and callers:
                seen_c_nids: set[int] = set(partner_ids)
                c_frontier: list[int] = []
                for _r, _l, _sq, _ek, _em, _ec, snid in callers:
                    if snid is not None and int(snid) not in seen_c_nids:
                        seen_c_nids.add(int(snid))
                        c_frontier.append(int(snid))
                trans_callers: list[str] = []
                for hop_i in range(2, depth + 1):
                    if not c_frontier or len(trans_callers) >= limit:
                        break
                    fl = c_frontier[:60]
                    qm_fl = ",".join("?" for _ in fl)
                    c2_rows = con.execute(
                        f"SELECT DISTINCT e.src_node_id, sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), "
                        f"COALESCE(dn.qualname, e.raw_target), e.kind, e.confidence "
                        f"FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                        f"LEFT JOIN nodes sn ON sn.id = e.src_node_id LEFT JOIN nodes dn ON dn.id = e.dst_node_id "
                        f"WHERE e.dst_node_id IN ({qm_fl}) AND e.kind IN ('CALLS','MIXIN_TARGETS','OVERRIDES','WRITES_FIELD','RESETS_FIELD') "
                        f"ORDER BY e.confidence DESC, sf.rel_path, e.line LIMIT ?",
                        fl + [limit],
                    ).fetchall()
                    next_fr: list[int] = []
                    for snid2, rel2, ln2, sq2, dq2, ek2, conf2 in c2_rows:
                        if snid2 is not None and int(snid2) in seen_c_nids:
                            continue
                        if len(trans_callers) < limit:
                            trans_callers.append(f"  [hop={hop_i}] {rel2}:L{ln2}  {sq2} -> {dq2} [{ek2} conf={conf2:.2f}]")
                        if snid2 is not None:
                            seen_c_nids.add(int(snid2))
                            next_fr.append(int(snid2))
                    c_frontier = next_fr
                if trans_callers:
                    parts.append(f"\n--- TRANSITIVE CALLERS (hops 2..{depth}, {len(trans_callers)}) ---")
                    parts.extend(trans_callers)

            # Method-level OVERRIDES & Polymorphic Callers
            ov_bases = con.execute(
                f"SELECT DISTINCT dn.id, dn.qualname, df.rel_path, dn.start_line, dn.end_line "
                f"FROM edges e JOIN nodes dn ON dn.id = e.dst_node_id JOIN files df ON df.id = dn.file_id "
                f"WHERE e.src_node_id IN ({qm_p}) AND e.kind = 'OVERRIDES' "
                f"ORDER BY df.rel_path, dn.start_line LIMIT ?",
                partner_ids + [limit],
            ).fetchall()
            ov_impls = con.execute(
                f"SELECT DISTINCT sn.id, sn.qualname, sf.rel_path, sn.start_line, sn.end_line "
                f"FROM edges e JOIN nodes sn ON sn.id = e.src_node_id JOIN files sf ON sf.id = sn.file_id "
                f"WHERE e.dst_node_id IN ({qm_p}) AND e.kind = 'OVERRIDES' "
                f"ORDER BY sf.rel_path, sn.start_line LIMIT ?",
                partner_ids + [limit],
            ).fetchall()
            if ov_impls:
                parts.append(f"\n--- IMPLEMENTATIONS / OVERRIDES ({len(ov_impls)}) ---")
                for _oid, oq, orel, osl, oel in ov_impls:
                    parts.append(f"  {oq} ({orel}:L{osl}-L{oel})")
            if ov_bases:
                parts.append(f"\n--- OVERRIDES ({len(ov_bases)}) ---")
                for _bid, bq, brel, bsl, bel in ov_bases:
                    parts.append(f"  {bq} ({brel}:L{bsl}-L{bel})")
                base_ids = [int(r[0]) for r in ov_bases]
                base_q_by_id = {int(r[0]): str(r[1]) for r in ov_bases}
                qm_b = ",".join("?" for _ in base_ids)
                poly_callers = con.execute(
                    f"SELECT DISTINCT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.dst_node_id, e.confidence "
                    f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                    f"WHERE e.dst_node_id IN ({qm_b}) AND e.kind = 'CALLS' "
                    f"ORDER BY e.confidence DESC, sf.rel_path, e.line LIMIT ?",
                    base_ids + [limit],
                ).fetchall()
                if poly_callers:
                    first_bq = base_q_by_id.get(int(poly_callers[0][3]), ov_bases[0][1])
                    parts.append(f"\n--- POLYMORPHIC CALLERS VIA {first_bq} ({len(poly_callers)}) ---")
                    for prel, pln, psq, pbid, pconf in poly_callers:
                        via_q = base_q_by_id.get(int(pbid), first_bq)
                        parts.append(f"  {prel}:L{pln}  {psq}  [via {via_q}, ast_polymorphic conf={pconf:.2f}]")

            # Outgoing Callees
            callees = con.execute(
                f"SELECT DISTINCT COALESCE(df.rel_path, '<external>'), COALESCE(dn.start_line, 0), "
                f"COALESCE(dn.qualname, CASE WHEN e.receiver != '' THEN e.receiver || '.' || e.raw_target ELSE e.raw_target END), "
                f"e.kind, e.resolution_mode, e.confidence, e.line, e.dst_node_id "
                f"FROM edges e "
                f"LEFT JOIN nodes dn ON dn.id = e.dst_node_id "
                f"LEFT JOIN files df ON df.id = e.dst_file_id "
                f"WHERE e.src_node_id IN ({qm_p}) AND e.kind IN ('CALLS','MIXIN_TARGETS','SHADER_BINDS','WRITES_FIELD','RESETS_FIELD','READS_FIELD') "
                f"ORDER BY e.confidence DESC, e.line LIMIT ?",
                partner_ids + [limit],
            ).fetchall()
            parts.append(f"\n--- CALLEES ({len(callees)}) ---")
            if callees:
                for drel, dln, dqual, ek, emode, econf, sln, _dnid in callees:
                    loc = f"{drel}:L{dln}" if dln else drel
                    parts.append(f"  L{sln} -> {dqual}  ({loc}) [{ek} {emode} conf={econf:.2f}]")
            else:
                parts.append("  (none)")

            # Multi-hop Transitive Callees (depth=2..3, cycle-free & budget-ranked)
            if depth >= 2 and callees:
                seen_k_nids: set[int] = set(partner_ids)
                k_frontier: list[int] = []
                for _dr, _dl, _dq, _ek, _em, _ec, _sl, dnid in callees:
                    if dnid is not None and int(dnid) not in seen_k_nids:
                        seen_k_nids.add(int(dnid))
                        k_frontier.append(int(dnid))
                trans_callees: list[str] = []
                for hop_i in range(2, depth + 1):
                    if not k_frontier or len(trans_callees) >= limit:
                        break
                    fl = k_frontier[:60]
                    qm_fl = ",".join("?" for _ in fl)
                    k2_rows = con.execute(
                        f"SELECT DISTINCT e.dst_node_id, COALESCE(sn.qualname, '<file>'), e.line, "
                        f"COALESCE(df.rel_path, '<external>'), COALESCE(dn.start_line, 0), "
                        f"COALESCE(dn.qualname, e.raw_target), e.kind, e.confidence "
                        f"FROM edges e LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                        f"LEFT JOIN nodes dn ON dn.id = e.dst_node_id LEFT JOIN files df ON df.id = e.dst_file_id "
                        f"WHERE e.src_node_id IN ({qm_fl}) AND e.dst_node_id IS NOT NULL "
                        f"AND e.kind IN ('CALLS','MIXIN_TARGETS','WRITES_FIELD','RESETS_FIELD','READS_FIELD') "
                        f"ORDER BY e.confidence DESC, e.line LIMIT ?",
                        fl + [limit],
                    ).fetchall()
                    next_fr = []
                    for dnid2, sq2, sln2, drel2, dln2, dq2, ek2, conf2 in k2_rows:
                        if dnid2 is not None and int(dnid2) in seen_k_nids:
                            continue
                        if len(trans_callees) < limit:
                            loc2 = f"{drel2}:L{dln2}" if dln2 else drel2
                            trans_callees.append(f"  [hop={hop_i}] {sq2}:L{sln2} -> {dq2} ({loc2}) [{ek2} conf={conf2:.2f}]")
                        if dnid2 is not None:
                            seen_k_nids.add(int(dnid2))
                            next_fr.append(int(dnid2))
                    k_frontier = next_fr
                if trans_callees:
                    parts.append(f"\n--- TRANSITIVE CALLEES (hops 2..{depth}, {len(trans_callees)}) ---")
                    parts.extend(trans_callees)

            # Hierarchy & Members
            parents_h = con.execute(
                f"SELECT e.kind, e.raw_target, COALESCE(df.rel_path, '<external>') FROM edges e "
                f"LEFT JOIN files df ON df.id = e.dst_file_id "
                f"WHERE e.src_node_id IN ({qm_p}) AND e.kind IN ('INHERITS','IMPLEMENTS') LIMIT 15",
                partner_ids,
            ).fetchall()
            children_h = con.execute(
                f"SELECT e.kind, sn.qualname, sf.rel_path, sn.start_line FROM edges e "
                f"JOIN nodes sn ON sn.id = e.src_node_id JOIN files sf ON sf.id = e.src_file_id "
                f"WHERE (e.dst_node_id IN ({qm_p}) OR (e.dst_node_id IS NULL AND e.raw_target = ?)) "
                f"AND e.kind IN ('INHERITS','IMPLEMENTS') LIMIT 20",
                partner_ids + [p_name],
            ).fetchall()
            members = con.execute(
                "SELECT kind, name, return_type, start_line, end_line, modifiers FROM nodes WHERE parent_node_id = ? ORDER BY start_line LIMIT 30",
                (p_id,),
            ).fetchall()
            if parents_h or children_h or members:
                parts.append("\n--- HIERARCHY & MEMBERS ---")
                for ek, rt, dr in parents_h:
                    parts.append(f"  {ek}: {rt} ({dr})")
                for ek, sq, sr, sln in children_h:
                    parts.append(f"  sub-{ek}: {sq} ({sr}:L{sln})")
                for mk, mn, mrt, msl, mel, mmod in members[:20]:
                    rt_s = f" -> {mrt}" if mrt else ""
                    mod_s = f" [{mmod}]" if mmod else ""
                    parts.append(f"  member L{msl}-{mel} [{mk}] {mn}{rt_s}{mod_s}")

            # File Imports
            imps = con.execute(
                "SELECT i.raw_import, COALESCE(rf.rel_path, '') FROM imports i "
                "LEFT JOIN files rf ON rf.id = i.resolved_file_id WHERE i.file_id = ? ORDER BY i.line LIMIT 20",
                (p_fid,),
            ).fetchall()
            if imps:
                parts.append(f"\n--- IMPORTS ({len(imps)}) ---")
                for ri, rr in imps:
                    parts.append(f"  {ri}" + (f" -> {rr}" if rr else ""))

            # Mixins & Shaders
            shaders_f = con.execute(
                "SELECT e.raw_target, e.line, COALESCE(df.rel_path, ''), e.resolution_mode FROM edges e "
                "LEFT JOIN files df ON df.id = e.dst_file_id WHERE (e.src_file_id = ? OR e.dst_file_id = ?) AND e.kind = 'SHADER_BINDS' LIMIT 20",
                (p_fid, p_fid),
            ).fetchall()
            if mixin_in or shaders_f:
                parts.append("\n--- MIXINS & SHADERS ---")
                for mrel, mln, msrc, mtgt, mrecv, mmeta in mixin_in[:15]:
                    parts.append(f"  [MIXIN] {mrel}:L{mln} {msrc} -> {mrecv}.{mtgt} {mmeta}")
                for stgt, sln, sdst, smode in shaders_f[:15]:
                    parts.append(f"  [SHADER] L{sln} {stgt}" + (f" -> {sdst}" if sdst else "") + f" [{smode}]")

            # Mapped Tests
            qm_f = ",".join("?" for _ in partner_fids)
            tests = con.execute(
                f"SELECT DISTINCT tf.rel_path FROM edges e JOIN files tf ON tf.id = e.src_file_id "
                f"WHERE e.dst_file_id IN ({qm_f}) AND (e.kind = 'TESTS' OR tf.is_test = 1) LIMIT 15",
                partner_fids,
            ).fetchall()
            if tests:
                parts.append("\n--- MAPPED TESTS ---")
                for (tr,) in tests:
                    parts.append(f"  {tr}")

            # Matching Fresh Layer-2 repo_knowledge invariants from ace_state.db
            rk_entries = self._query_repo_knowledge(
                repo_id, repo_root, query=p_name, rel_paths=partner_rels, symbol_names={p_name, p_qual}, limit=6
            )
            if rk_entries:
                parts.append(f"\n--- REPO KNOWLEDGE ({len(rk_entries)}) ---")
                for rk in rk_entries:
                    tag = "[STALE] " if rk["stale"] else "[FRESH] "
                    anc_s = ", ".join(rk["anchors"])
                    parts.append(f"  {tag}[{rk['kind']}] {rk['key']}: {rk['value']} (anchors: {anc_s})")

            dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            parts.append(f"\n[dossier_ms={dur_ms}]")
            out = "\n".join(parts)
            if len(out) > 10_000:
                out = out[:9850] + "\n... [dossier output clamped at 10,000 chars; narrow with mcp_ace_read or query]"
            return out

    def _build_file_dossier(
        self,
        con: sqlite3.Connection,
        repo_id: str,
        repo_root: str,
        fid: int,
        rel: str,
        norm_p: str,
        lang: str,
        limit: int,
        sync_stats: dict[str, Any],
        t0: float,
    ) -> str:
        parts = [
            f"=== ACE GRAPH FILE DOSSIER: {rel} [lang={lang}] ===",
            f"sync={sync_stats['mode']}({sync_stats['elapsed_ms']}ms)",
            f"resolution_mode=static_ast_only | {PROVENANCE_NOTE}",
        ]
        syms = con.execute(
            "SELECT kind, qualname, start_line, end_line, return_type, modifiers FROM nodes WHERE file_id=? ORDER BY start_line LIMIT ?",
            (fid, limit),
        ).fetchall()
        parts.append(f"\n--- SYMBOLS ({len(syms)}) ---")
        for k, q, sl, el, rt, md in syms:
            rt_s = f" -> {rt}" if rt else ""
            md_s = f" [{md}]" if md else ""
            parts.append(f"  L{sl}-{el} [{k}] {q}{rt_s}{md_s}")

        imps = con.execute(
            "SELECT i.raw_import, COALESCE(rf.rel_path, '') FROM imports i LEFT JOIN files rf ON rf.id = i.resolved_file_id WHERE i.file_id=? ORDER BY i.line LIMIT 25",
            (fid,),
        ).fetchall()
        if imps:
            parts.append(f"\n--- IMPORTS / INCLUDES ({len(imps)}) ---")
            for ri, rr in imps:
                parts.append(f"  {ri}" + (f" -> {rr}" if rr else ""))

        inc_deps = con.execute(
            "SELECT DISTINCT sf.rel_path, e.kind FROM edges e JOIN files sf ON sf.id = e.src_file_id "
            "WHERE e.dst_file_id=? AND e.src_file_id != ? LIMIT 25",
            (fid, fid),
        ).fetchall()
        imp_deps = con.execute(
            "SELECT DISTINCT sf.rel_path FROM imports i JOIN files sf ON sf.id = i.file_id WHERE i.resolved_file_id=? AND i.file_id != ? LIMIT 25",
            (fid, fid),
        ).fetchall()
        if inc_deps or imp_deps:
            parts.append("\n--- DEPENDENTS ---")
            seen_d: set[str] = set()
            for r, k in inc_deps:
                seen_d.add(r)
                parts.append(f"  {r} [{k}]")
            for (r,) in imp_deps:
                if r not in seen_d:
                    parts.append(f"  {r} [IMPORTS]")

        sh = con.execute(
            "SELECT raw_target, line, resolution_mode FROM edges WHERE (src_file_id=? OR dst_file_id=?) AND kind='SHADER_BINDS' LIMIT 20",
            (fid, fid),
        ).fetchall()
        if sh:
            parts.append(f"\n--- SHADER BINDS ({len(sh)}) ---")
            for rt, ln, rm in sh:
                parts.append(f"  L{ln} {rt} [{rm}]")

        rk = self._query_repo_knowledge(repo_id, repo_root, query=os.path.basename(rel), rel_paths={rel}, limit=6)
        if rk:
            parts.append(f"\n--- REPO KNOWLEDGE ({len(rk)}) ---")
            for item in rk:
                tag = "[STALE] " if item["stale"] else "[FRESH] "
                parts.append(f"  {tag}[{item['kind']}] {item['key']}: {item['value']}")

        parts.append(f"\n[dossier_ms={round((time.perf_counter() - t0) * 1000.0, 2)}]")
        return "\n".join(parts)[:10_000]

    # -------------------- ACTION 2: impact (Pure Python Bounded Reverse-BFS) --------------------
    def impact(
        self,
        root_dir: str,
        target: str = "",
        path: Optional[str] = None,
        depth: int = 2,
        force_sync: bool = False,
    ) -> str:
        t0 = time.perf_counter()
        depth = max(1, min(int(depth), MAX_BFS_DEPTH))
        focus = [path] if path else None
        sync_stats = self.sync(root_dir, force_sync=force_sync, focus_paths=focus)
        _, repo_root, db_path = self.db_path_for(root_dir)

        with self._ro_session(repo_root, db_path) as con:
            matched_nodes, file_row = self._resolve_target_nodes(con, target, path or "", repo_root)
            seed_nids: set[int] = set()
            seed_fids: set[int] = set()
            seed_names: set[str] = set()
            label = target or (path or "")

            if matched_nodes:
                primary, partners = self._expand_cpp_decl_def_partners(con, matched_nodes)
                label = f"{primary[4]} ({primary[12]})"
                for r in partners:
                    seed_nids.add(r[0])
                    seed_fids.add(r[1])
                    seed_names.add(r[3])
            elif file_row is not None:
                fid, rel, _, _ = file_row
                label = rel
                seed_fids.add(fid)
                for (nid, nm) in con.execute("SELECT id, name FROM nodes WHERE file_id=?", (fid,)):
                    seed_nids.add(nid)
                    seed_names.add(nm)
            else:
                return (
                    f"NOT FOUND: impact target='{target}' (path='{path or ''}') in {repo_root}\n"
                    f"resolution_mode=static_ast_only | {PROVENANCE_NOTE}"
                )

            # Pure Python Bounded Reverse-BFS (NEVER WITH RECURSIVE UNION ALL!)
            visited_nodes: dict[int, tuple[int, str, str, int]] = {}  # nid -> (hop, qualname, rel_path, line)
            visited_files: dict[int, tuple[int, str, set[str]]] = {}  # fid -> (hop, rel_path, kinds)
            test_files: set[str] = set()

            frontier_nids = set(seed_nids)
            frontier_fids = set(seed_fids)
            truncated = False

            # Also seed subclasses/overrides for virtual dispatch expansion (direct OVERRIDES + INHERITS/IMPLEMENTS!)
            if seed_nids:
                qm = ",".join("?" for _ in seed_nids)
                for ov_nid, ov_fid, ov_q, ov_rel, ov_ln in con.execute(
                    f"SELECT DISTINCT sn.id, sn.file_id, sn.qualname, sf.rel_path, sn.start_line "
                    f"FROM edges e JOIN nodes sn ON sn.id = e.src_node_id JOIN files sf ON sf.id = sn.file_id "
                    f"WHERE e.dst_node_id IN ({qm}) AND e.kind = 'OVERRIDES' LIMIT 60",
                    list(seed_nids),
                ):
                    if ov_nid not in seed_nids:
                        frontier_nids.add(ov_nid)
                        visited_nodes[ov_nid] = (1, f"{ov_q} [OVERRIDES]", ov_rel, ov_ln)
                        visited_files.setdefault(ov_fid, (1, ov_rel, set()))[2].add("OVERRIDES")
                for p_nid, p_fid, p_nm in con.execute(
                    f"SELECT parent_node_id, file_id, name FROM nodes WHERE id IN ({qm}) AND parent_node_id IS NOT NULL",
                    list(seed_nids),
                ):
                    # Find subclasses of parent class that override p_nm
                    sub_cls = con.execute(
                        "SELECT src_node_id FROM edges WHERE dst_node_id=? AND kind IN ('INHERITS','IMPLEMENTS') LIMIT 40",
                        (p_nid,),
                    ).fetchall()
                    for (sub_id,) in sub_cls:
                        for ov_nid, ov_fid, ov_q, ov_rel, ov_ln in con.execute(
                            "SELECT n.id, n.file_id, n.qualname, f.rel_path, n.start_line FROM nodes n JOIN files f ON f.id = n.file_id "
                            "WHERE n.parent_node_id=? AND n.name=?",
                            (sub_id, p_nm),
                        ):
                            if ov_nid not in seed_nids and ov_nid not in visited_nodes:
                                frontier_nids.add(ov_nid)
                                visited_nodes[ov_nid] = (1, f"{ov_q} [OVERRIDES]", ov_rel, ov_ln)
                                visited_files.setdefault(ov_fid, (1, ov_rel, set()))[2].add("OVERRIDES")

            for hop in range(1, depth + 1):
                if len(visited_nodes) >= MAX_BFS_NODES or (not frontier_nids and not frontier_fids):
                    if len(visited_nodes) >= MAX_BFS_NODES:
                        truncated = True
                    break
                next_nids: set[int] = set()
                next_fids: set[int] = set()

                # 1. Node-level reverse edges: CALLS, INHERITS, IMPLEMENTS, MIXIN_TARGETS, MIXIN_REGISTERS, SHADER_BINDS, WRITES_FIELD, RESETS_FIELD
                if frontier_nids:
                    fl = list(frontier_nids)[:120]
                    qm = ",".join("?" for _ in fl)
                    rows = con.execute(
                        f"SELECT e.src_node_id, e.src_file_id, e.kind, e.line, COALESCE(sn.qualname, '<file>'), sf.rel_path, sf.is_test "
                        f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                        f"WHERE e.dst_node_id IN ({qm}) AND e.kind IN ('CALLS','OVERRIDES','INHERITS','IMPLEMENTS','MIXIN_TARGETS','MIXIN_REGISTERS','SHADER_BINDS','WRITES_FIELD','RESETS_FIELD') "
                        f"LIMIT {MAX_BFS_NODES}",
                        fl,
                    ).fetchall()
                    for snid, sfid, ek, ln, sq, srel, is_t in rows:
                        if is_t:
                            test_files.add(srel)
                        if sfid not in seed_fids:
                            entry = visited_files.setdefault(sfid, (hop, srel, set()))
                            entry[2].add(ek)
                            next_fids.add(sfid)
                        if snid is not None and snid not in seed_nids and snid not in visited_nodes:
                            visited_nodes[snid] = (hop, f"{sq} [{ek}]", srel, ln)
                            next_nids.add(snid)
                            if len(visited_nodes) >= MAX_BFS_NODES:
                                truncated = True
                                break

                # 2. Mixin hooks matched by raw target name (hop 1 — strictly indexed via idx_edges_kind_raw!)
                if hop == 1 and seed_names and not truncated:
                    snl = list(seed_names)[:20]
                    qm = ",".join("?" for _ in snl)
                    for snid, sfid, ln, sq, srel in con.execute(
                        f"SELECT e.src_node_id, e.src_file_id, e.line, COALESCE(sn.qualname, '<file>'), sf.rel_path "
                        f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                        f"WHERE e.kind='MIXIN_TARGETS' AND e.raw_target IN ({qm}) LIMIT 40",
                        snl,
                    ):
                        if sfid not in seed_fids:
                            visited_files.setdefault(sfid, (hop, srel, set()))[2].add("MIXIN_TARGETS")
                        if snid is not None and snid not in visited_nodes and snid not in seed_nids:
                            visited_nodes[snid] = (hop, f"{sq} [MIXIN_TARGETS]", srel, ln)
                            next_nids.add(snid)

                # 3. File-level reverse edges: SHADER_BINDS, JSON_CONFIGURES_SHADER, MIXIN_REGISTERS, TESTS, and GLSL/C #include imports
                if frontier_fids and not truncated:
                    fl = list(frontier_fids)[:80]
                    qm = ",".join("?" for _ in fl)
                    for snid, sfid, ek, ln, sq, srel, is_t in con.execute(
                        f"SELECT e.src_node_id, e.src_file_id, e.kind, e.line, COALESCE(sn.qualname, '<file>'), sf.rel_path, sf.is_test "
                        f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                        f"WHERE e.dst_file_id IN ({qm}) AND e.kind IN ('SHADER_BINDS','JSON_CONFIGURES_SHADER','MIXIN_REGISTERS','TESTS','MIXIN_TARGETS') LIMIT 120",
                        fl,
                    ):
                        if is_t or ek == "TESTS":
                            test_files.add(srel)
                        if sfid not in seed_fids:
                            visited_files.setdefault(sfid, (hop, srel, set()))[2].add(ek)
                            next_fids.add(sfid)
                        if snid is not None and snid not in visited_nodes and snid not in seed_nids and len(visited_nodes) < MAX_BFS_NODES:
                            visited_nodes[snid] = (hop, f"{sq} [{ek}]", srel, ln)
                            next_nids.add(snid)

                    # Reverse #include / import edges
                    for sfid, srel, is_t in con.execute(
                        f"SELECT DISTINCT f.id, f.rel_path, f.is_test FROM imports i JOIN files f ON f.id = i.file_id "
                        f"WHERE i.resolved_file_id IN ({qm}) LIMIT 100",
                        fl,
                    ):
                        if is_t:
                            test_files.add(srel)
                        if sfid not in seed_fids and sfid not in visited_files:
                            visited_files[sfid] = (hop, srel, {"IMPORTS"})
                            next_fids.add(sfid)

                frontier_nids = next_nids
                frontier_fids = next_fids

            # Collect all TESTS edges targeting ANY impacted file (seed + visited)
            all_impacted_fids = list(seed_fids | set(visited_files.keys()))[:200]
            if all_impacted_fids:
                qm = ",".join("?" for _ in all_impacted_fids)
                for (trel,) in con.execute(
                    f"SELECT DISTINCT sf.rel_path FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    f"WHERE e.dst_file_id IN ({qm}) AND (e.kind='TESTS' OR sf.is_test=1) LIMIT 40",
                    all_impacted_fids,
                ):
                    test_files.add(trel)

            parts = [
                f"=== ACE GRAPH IMPACT: {label} (depth={depth}) ===",
                f"impacted_nodes={len(visited_nodes)} impacted_files={len(visited_files)} test_targets={len(test_files)} truncated={str(truncated).lower()} sync={sync_stats['mode']}({sync_stats['elapsed_ms']}ms)",
                f"resolution_mode=static_ast_only | {PROVENANCE_NOTE}",
            ]

            for hop in range(1, depth + 1):
                hop_nodes = [(rel, ln, desc) for (h, desc, rel, ln) in visited_nodes.values() if h == hop]
                hop_files = [(rel, sorted(ks)) for (h, rel, ks) in visited_files.values() if h == hop]
                if hop_nodes or hop_files:
                    parts.append(f"\n--- HOP {hop} (nodes={len(hop_nodes)}, files={len(hop_files)}) ---")
                    for rel, ln, desc in sorted(hop_nodes)[:30]:
                        parts.append(f"  {rel}:L{ln}  {desc}")
                    if len(hop_nodes) > 30:
                        parts.append(f"  ... (+{len(hop_nodes) - 30} more nodes at hop {hop})")
                    shown_rels = {r for r, _, _ in hop_nodes[:30]}
                    extra_f = [(r, ks) for r, ks in sorted(hop_files) if r not in shown_rels][:15]
                    for rel, ks in extra_f:
                        parts.append(f"  [file] {rel} [{','.join(ks)}]")

            parts.append(f"\n--- AFFECTED TESTS ({len(test_files)}) ---")
            if test_files:
                for tr in sorted(test_files)[:25]:
                    parts.append(f"  {tr}")
            else:
                parts.append("  (none linked)")

            parts.append(f"\n[impact_ms={round((time.perf_counter() - t0) * 1000.0, 2)}]")
            out = "\n".join(parts)
            return out[:10_000]

    # -------------------- ACTION 3: query (Sandboxed Read-Only Batch DSL) --------------------
    def query(
        self,
        root_dir: str,
        ops: list[dict[str, Any]],
        force_sync: bool = False,
    ) -> str:
        t0 = time.perf_counter()
        if not isinstance(ops, list) or not ops:
            return "ERROR: 'ops' must be a non-empty list of declarative query operations."
        if len(ops) > QUERY_MAX_OPS:
            return f"ERROR: max_ops={QUERY_MAX_OPS} exceeded (got {len(ops)})."

        sync_stats = self.sync(root_dir, force_sync=force_sync)
        _, repo_root, db_path = self.db_path_for(root_dir)

        with self._ro_session(repo_root, db_path) as con:
            batch_deadline = time.perf_counter() + QUERY_BATCH_TIMEOUT_SEC
            op_deadline_ref = [batch_deadline]

            def _progress_cb() -> int:
                now = time.perf_counter()
                return 1 if (now > op_deadline_ref[0] or now > batch_deadline) else 0

            con.set_progress_handler(_progress_cb, 5000)
            try:
                parts = [
                    f"=== ACE GRAPH BATCH QUERY ({len(ops)} ops) ===",
                    f"repo={repo_root} sync={sync_stats['mode']}({sync_stats['elapsed_ms']}ms)",
                    f"resolution_mode=static_ast_only | {PROVENANCE_NOTE}",
                ]
                for idx, spec in enumerate(ops, 1):
                    if not isinstance(spec, dict):
                        parts.append(f"\n[op {idx}] ERROR: op must be an object")
                        continue
                    if time.perf_counter() > batch_deadline:
                        parts.append(f"\n[op {idx}] TIMEOUT: batch budget ({QUERY_BATCH_TIMEOUT_SEC}s) exceeded")
                        break
                    op_name = str(spec.get("op") or "").strip().lower()
                    tgt = str(spec.get("target") or spec.get("symbol") or "").strip()
                    to_tgt = str(spec.get("to") or "").strip()
                    kind_f = str(spec.get("kind") or "").strip()
                    path_f = str(spec.get("path") or "").strip()
                    lim = max(1, min(int(spec.get("limit") or 20), QUERY_MAX_ROWS_PER_OP))
                    op_deadline_ref[0] = min(batch_deadline, time.perf_counter() + QUERY_OP_TIMEOUT_SEC)
                    try:
                        res_lines = self._exec_single_query_op(con, repo_root, op_name, tgt, to_tgt, kind_f, path_f, lim, op_deadline_ref[0])
                        parts.append(f"\n--- OP {idx}: {op_name}({tgt or kind_f or '*'}) ---")
                        parts.extend(res_lines)
                    except sqlite3.OperationalError as exc:
                        if "interrupted" in str(exc).lower():
                            parts.append(f"\n--- OP {idx}: {op_name} ---\n  TIMEOUT: interrupted by 500ms progress guard")
                        else:
                            parts.append(f"\n--- OP {idx}: {op_name} ---\n  ERROR: {exc}")

                parts.append(f"\n[query_ms={round((time.perf_counter() - t0) * 1000.0, 2)}]")
                out = "\n".join(parts)
                if len(out) > QUERY_MAX_CHARS:
                    out = out[: QUERY_MAX_CHARS - 80] + f"\n... [clamped at max_chars={QUERY_MAX_CHARS}]"
                return out
            finally:
                con.set_progress_handler(None, 0)

    def _exec_single_query_op(
        self,
        con: sqlite3.Connection,
        repo_root: str,
        op_name: str,
        target: str,
        to_tgt: str,
        kind_f: str,
        path_f: str,
        limit: int,
        deadline: float,
    ) -> list[str]:
        if op_name == "find":
            if not target and not kind_f and not path_f:
                return ["  ERROR: find requires target, kind, or path"]
            conds: list[str] = []
            params: list[Any] = []
            use_fts = False
            fts_q = ""
            if target:
                toks = re.findall(r"[A-Za-z0-9_]+", target)
                if toks:
                    use_fts = True
                    fts_q = " ".join(f'"{t}"*' for t in toks[:5])
            if kind_f:
                conds.append("n.kind = ?")
                params.append(kind_f)
            if path_f:
                conds.append("lower(f.rel_path) LIKE lower(?)")
                params.append("%" + path_f.replace("\\", "/") + "%")
            where_extra = (" AND " + " AND ".join(conds)) if conds else ""
            if use_fts:
                rows = con.execute(
                    f"SELECT n.kind, n.qualname, f.rel_path, n.start_line, n.end_line, n.return_type "
                    f"FROM nodes_fts nf JOIN nodes n ON n.id = nf.rowid JOIN files f ON f.id = n.file_id "
                    f"WHERE nodes_fts MATCH ?{where_extra} LIMIT ?",
                    [fts_q] + params + [limit],
                ).fetchall()
            else:
                where_sql = (" WHERE " + " AND ".join(conds)) if conds else ""
                rows = con.execute(
                    f"SELECT n.kind, n.qualname, f.rel_path, n.start_line, n.end_line, n.return_type "
                    f"FROM nodes n JOIN files f ON f.id = n.file_id{where_sql} LIMIT ?",
                    params + [limit],
                ).fetchall()
            if not rows:
                return ["  (0 matches)"]
            return [f"  {r[2]}:L{r[3]}-{r[4]} [{r[0]}] {r[1]}" + (f" -> {r[5]}" if r[5] else "") for r in rows]

        if op_name in ("callers", "callees"):
            matched, _ = self._resolve_target_nodes(con, target, path_f, repo_root)
            if not matched:
                return [f"  (target '{target}' not found)"]
            _, partners = self._expand_cpp_decl_def_partners(con, matched)
            pids = [r[0] for r in partners]
            qm = ",".join("?" for _ in pids)
            if op_name == "callers":
                rows = con.execute(
                    f"SELECT DISTINCT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.kind, e.resolution_mode, e.confidence "
                    f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                    f"WHERE e.dst_node_id IN ({qm}) ORDER BY e.confidence DESC LIMIT ?",
                    pids + [limit],
                ).fetchall()
                return [f"  {r[0]}:L{r[1]} {r[2]} [{r[3]} {r[4]} conf={r[5]:.2f}]" for r in rows] or ["  (0 callers)"]
            rows = con.execute(
                f"SELECT DISTINCT COALESCE(df.rel_path, '<external>'), COALESCE(dn.start_line, 0), COALESCE(dn.qualname, e.raw_target), e.kind, e.resolution_mode, e.confidence, e.line "
                f"FROM edges e LEFT JOIN nodes dn ON dn.id = e.dst_node_id LEFT JOIN files df ON df.id = e.dst_file_id "
                f"WHERE e.src_node_id IN ({qm}) ORDER BY e.confidence DESC LIMIT ?",
                pids + [limit],
            ).fetchall()
            return [f"  L{r[6]} -> {r[2]} ({r[0]}:L{r[1]}) [{r[3]} {r[4]} conf={r[5]:.2f}]" for r in rows] or ["  (0 callees)"]

        if op_name == "path":
            if not target or not to_tgt:
                return ["  ERROR: path requires 'target' (source) and 'to' (destination)"]
            src_m, _ = self._resolve_target_nodes(con, target, "", repo_root)
            dst_m, _ = self._resolve_target_nodes(con, to_tgt, "", repo_root)
            if not src_m or not dst_m:
                return [f"  (could not resolve path endpoints: target='{target}' -> to='{to_tgt}')"]
            _, src_p = self._expand_cpp_decl_def_partners(con, src_m)
            _, dst_p = self._expand_cpp_decl_def_partners(con, dst_m)
            src_ids = {r[0] for r in src_p}
            dst_ids = {r[0] for r in dst_p}
            # Pure Python Bounded Forward BFS (max_depth=4, max_nodes=250)
            parent_map: dict[int, tuple[int, str, int]] = {}
            visited = set(src_ids)
            q: collections.deque[tuple[int, int]] = collections.deque((sid, 0) for sid in src_ids)
            found_id: Optional[int] = None
            while q and len(visited) < MAX_BFS_NODES and time.perf_counter() < deadline:
                cur, d = q.popleft()
                if cur in dst_ids and d > 0:
                    found_id = cur
                    break
                if d >= MAX_BFS_DEPTH:
                    continue
                for dn_id, ek, ln in con.execute(
                    "SELECT DISTINCT dst_node_id, kind, line FROM edges WHERE src_node_id=? AND dst_node_id IS NOT NULL LIMIT 40",
                    (cur,),
                ):
                    if dn_id not in visited:
                        visited.add(dn_id)
                        parent_map[dn_id] = (cur, ek, ln)
                        if dn_id in dst_ids:
                            found_id = dn_id
                            break
                        q.append((dn_id, d + 1))
                # Also hop across incoming DECL_DEF (header prototype -> .cpp definition)
                if found_id is None:
                    for (def_nid,) in con.execute(
                        "SELECT DISTINCT src_node_id FROM edges WHERE dst_node_id=? AND kind='DECL_DEF' AND src_node_id IS NOT NULL LIMIT 5",
                        (cur,),
                    ):
                        if def_nid not in visited:
                            visited.add(def_nid)
                            parent_map[def_nid] = (cur, "DECL_DEF", 0)
                            if def_nid in dst_ids:
                                found_id = def_nid
                                break
                            q.append((def_nid, d))
                if found_id is not None:
                    break
            if found_id is None:
                return [f"  (no directed path within depth<={MAX_BFS_DEPTH}, visited={len(visited)})"]
            chain: list[tuple[int, str, int]] = []
            cur = found_id
            while cur in parent_map:
                prev, ek, ln = parent_map[cur]
                chain.append((cur, ek, ln))
                cur = prev
            chain.reverse()
            all_ids = [cur] + [c[0] for c in chain]
            qm = ",".join("?" for _ in all_ids)
            info = {
                r[0]: f"{r[1]} ({r[2]}:L{r[3]})"
                for r in con.execute(f"SELECT n.id, n.qualname, f.rel_path, n.start_line FROM nodes n JOIN files f ON f.id = n.file_id WHERE n.id IN ({qm})", all_ids)
            }
            lines = [f"  START: {info.get(cur, cur)}"]
            for nid, ek, ln in chain:
                lines.append(f"    --[{ek} @L{ln}]--> {info.get(nid, nid)}")
            return lines

        if op_name == "hierarchy":
            matched, _ = self._resolve_target_nodes(con, target, path_f, repo_root)
            if not matched:
                return [f"  (type '{target}' not found)"]
            p = matched[0]
            lines = [f"  TARGET: {p[4]} [{p[2]}] ({p[12]}:L{p[8]})"]
            for ek, rt, dr in con.execute(
                "SELECT e.kind, e.raw_target, COALESCE(df.rel_path, '<external>') FROM edges e LEFT JOIN files df ON df.id=e.dst_file_id "
                "WHERE e.src_node_id=? AND e.kind IN ('INHERITS','IMPLEMENTS') LIMIT ?",
                (p[0], limit),
            ):
                lines.append(f"  UP   [{ek}] {rt} ({dr})")
            for ek, sq, sr, sln in con.execute(
                "SELECT e.kind, sn.qualname, sf.rel_path, sn.start_line FROM edges e JOIN nodes sn ON sn.id=e.src_node_id JOIN files sf ON sf.id=e.src_file_id "
                "WHERE (e.dst_node_id=? OR (e.dst_node_id IS NULL AND e.raw_target=?)) AND e.kind IN ('INHERITS','IMPLEMENTS') LIMIT ?",
                (p[0], p[3], limit),
            ):
                lines.append(f"  DOWN [{ek}] {sq} ({sr}:L{sln})")
            return lines

        if op_name == "mixins":
            if target:
                rows = con.execute(
                    "SELECT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.receiver, e.raw_target, e.meta_json "
                    "FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                    "WHERE e.kind='MIXIN_TARGETS' AND (lower(e.raw_target) LIKE lower(?) OR lower(e.receiver) LIKE lower(?) OR lower(COALESCE(sn.qualname,'')) LIKE lower(?)) "
                    "ORDER BY sf.rel_path, e.line LIMIT ?",
                    (f"%{target}%", f"%{target}%", f"%{target}%", limit),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.receiver, e.raw_target, e.meta_json "
                    "FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                    "WHERE e.kind='MIXIN_TARGETS' ORDER BY sf.rel_path, e.line LIMIT ?",
                    (limit,),
                ).fetchall()
            if not rows:
                return ["  (0 mixin targets)"]
            return [
                f"  {r[0]}:L{r[1]} {r[2]} -> {r[3] + '.' if r[3] else ''}{r[4]} {r[5]}"
                for r in rows
            ]

        if op_name == "shaders":
            if target:
                rows = con.execute(
                    "SELECT sf.rel_path, e.line, e.raw_target, COALESCE(df.rel_path, ''), e.resolution_mode "
                    "FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN files df ON df.id = e.dst_file_id "
                    "WHERE e.kind='SHADER_BINDS' AND (lower(sf.rel_path) LIKE lower(?) OR lower(COALESCE(df.rel_path,'')) LIKE lower(?) OR lower(e.raw_target) LIKE lower(?)) "
                    "ORDER BY sf.rel_path, e.line LIMIT ?",
                    (f"%{target}%", f"%{target}%", f"%{target}%", limit),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT sf.rel_path, e.line, e.raw_target, COALESCE(df.rel_path, ''), e.resolution_mode "
                    "FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN files df ON df.id = e.dst_file_id "
                    "WHERE e.kind='SHADER_BINDS' ORDER BY sf.rel_path, e.line LIMIT ?",
                    (limit,),
                ).fetchall()
            if not rows:
                return ["  (0 shader bindings)"]
            return [
                f"  {r[0]}:L{r[1]} {r[2]}" + (f" -> {r[3]}" if r[3] else "") + f" [{r[4]}]"
                for r in rows
            ]

        if op_name == "tests":
            if target:
                matched, file_row = self._resolve_target_nodes(con, target, path_f, repo_root)
                fids = list({r[1] for r in matched}) if matched else ([file_row[0]] if file_row else [])
                if not fids:
                    return [f"  (target '{target}' not found)"]
                qm = ",".join("?" for _ in fids)
                rows = con.execute(
                    f"SELECT DISTINCT sf.rel_path FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    f"WHERE e.dst_file_id IN ({qm}) AND (e.kind='TESTS' OR sf.is_test=1) LIMIT ?",
                    fids + [limit],
                ).fetchall()
                return [f"  {r[0]}" for r in rows] or ["  (0 linked tests)"]
            rows = con.execute("SELECT rel_path FROM files WHERE is_test=1 ORDER BY rel_path LIMIT ?", (limit,)).fetchall()
            return [f"  {r[0]}" for r in rows] or ["  (0 test files detected)"]

        if op_name == "invariant":
            inv = (target or kind_f or "untested_hubs").strip().lower()
            if inv == "untested_hubs":
                rows = con.execute(
                    "SELECT f.rel_path, m.pagerank, m.in_deg FROM file_metrics m JOIN files f ON f.id = m.file_id "
                    "WHERE f.is_test=0 AND m.in_deg > 0 "
                    "AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.kind='TESTS' AND e.dst_file_id = f.id) "
                    "ORDER BY m.pagerank DESC, m.in_deg DESC LIMIT ?",
                    (limit,),
                ).fetchall()
                return [f"  {r[0]} (pr={r[1]:.2f}, in_deg={r[2]})" for r in rows] or ["  (none)"]
            if inv == "duplicate_shader_bindings":
                rows = con.execute(
                    "SELECT sf.rel_path, e.raw_target, e.line, e.meta_json FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    "WHERE e.kind='SHADER_BINDS' AND e.resolution_mode='ast_shader_decl'"
                ).fetchall()
                by_file_slot: dict[tuple[str, int, int], list[tuple[int, str]]] = collections.defaultdict(list)
                for rel, rt, ln, mj in rows:
                    try:
                        m = json.loads(mj)
                    except Exception:
                        continue
                    if "binding" in m:
                        by_file_slot[(rel, int(m.get("set", 0)), int(m["binding"]))].append((ln, rt))
                dups = [(k, v) for k, v in by_file_slot.items() if len(v) > 1]
                return [
                    f"  {rel} set={s} binding={b}: " + ", ".join(f"L{ln}({rt})" for ln, rt in items)
                    for (rel, s, b), items in dups[:limit]
                ] or ["  (0 duplicate shader bindings)"]
            if inv == "mixin_conflicts":
                rows = con.execute(
                    "SELECT e.receiver, e.raw_target, COUNT(DISTINCT e.src_file_id) AS cnt, GROUP_CONCAT(DISTINCT sf.rel_path) "
                    "FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    "WHERE e.kind='MIXIN_TARGETS' AND e.receiver != '' "
                    "GROUP BY e.receiver, e.raw_target HAVING cnt > 1 ORDER BY cnt DESC LIMIT ?",
                    (limit,),
                ).fetchall()
                return [f"  {r[0]}.{r[1]} targeted by {r[2]} mixins: {r[3]}" for r in rows] or ["  (0 multi-mixin conflicts)"]
            if inv == "parse_errors":
                rows = con.execute("SELECT rel_path, lang FROM files WHERE error_count > 0 ORDER BY rel_path LIMIT ?", (limit,)).fetchall()
                return [f"  {r[0]} [{r[1]}]" for r in rows] or ["  (0 files with Tree-sitter syntax errors)"]
            if inv == "orphan_symbols":
                rows = con.execute(
                    "SELECT n.kind, n.qualname, f.rel_path, n.start_line FROM nodes n JOIN files f ON f.id = n.file_id "
                    "WHERE f.is_test=0 AND n.kind IN ('function','class') AND n.name NOT IN ('main','__init__') AND n.name NOT LIKE 'test_%' "
                    "AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.dst_node_id = n.id) LIMIT ?",
                    (limit,),
                ).fetchall()
                return [f"  {r[2]}:L{r[3]} [{r[0]}] {r[1]}" for r in rows] or ["  (0 orphan symbols)"]
            return [f"  ERROR: unknown invariant '{inv}' (supported: untested_hubs, duplicate_shader_bindings, mixin_conflicts, parse_errors, orphan_symbols)"]

        return [f"  ERROR: unknown op '{op_name}' (supported: find, callers, callees, path, hierarchy, mixins, shaders, tests, invariant)"]

    # -------------------- ACTION 4: map (Layer-1 Repo World Map + Layer-2 Repo Knowledge) --------------------
    @staticmethod
    def _detect_recipes(repo_root: str) -> list[str]:
        root_p = Path(repo_root)
        recipes: list[str] = []
        if (root_p / "gradlew.bat").is_file() or (root_p / "build.gradle").is_file() or (root_p / "build.gradle.kts").is_file():
            recipes.append("Gradle: .\\gradlew.bat build / .\\gradlew.bat test")
        if (root_p / "pom.xml").is_file():
            recipes.append("Maven: mvn test / mvn package")
        if (root_p / "CMakeLists.txt").is_file():
            cc = _ClangdBridge.find_compile_commands_dir(repo_root)
            recipes.append(f"CMake: cmake --build build" + (f" (compile_commands.json in {os.path.relpath(cc, repo_root)})" if cc else ""))
        for sln in list(root_p.glob("*.sln"))[:2]:
            recipes.append(f"MSBuild/dotnet: dotnet build {sln.name}")
        if (root_p / "package.json").is_file():
            try:
                pkg = json.loads((root_p / "package.json").read_text(encoding="utf-8", errors="replace"))
                scripts = pkg.get("scripts")
                if isinstance(scripts, dict) and scripts:
                    top_s = ", ".join(f"{k}={str(v)[:30]}" for k, v in list(scripts.items())[:5])
                    recipes.append(f"npm scripts: {top_s}")
            except Exception:
                recipes.append("Node/npm: package.json detected")
        if (root_p / "pyproject.toml").is_file() or (root_p / "pytest.ini").is_file():
            recipes.append("Python: pytest")
        if (root_p / "Cargo.toml").is_file():
            recipes.append("Rust: cargo build / cargo test")
        if (root_p / "go.mod").is_file():
            recipes.append("Go: go test ./...")
        if (root_p / "Makefile").is_file():
            recipes.append("Make: make")
        # Also detect nested build.gradle / CMakeLists.txt 1 level deep (e.g. example_module/subproject/source)
        if not recipes:
            try:
                for entry in os.scandir(repo_root):
                    if entry.is_dir(follow_symlinks=False) and not _graph_skip_dir(entry.name, ()):
                        ep = Path(entry.path)
                        if (ep / "build.gradle").is_file() or (ep / "source" / "build.gradle").is_file():
                            recipes.append(f"Gradle (subdir {entry.name}): gradlew build")
                            break
                        if (ep / "CMakeLists.txt").is_file():
                            recipes.append(f"CMake (subdir {entry.name})")
                            break
            except OSError:
                pass
        return recipes

    @staticmethod
    def _build_world_model_enrichment(
        con: sqlite3.Connection,
    ) -> tuple[dict[str, list[str]], list[dict[str, Any]]]:
        """Extract structured `tests_for` and `modules` summaries for Repo World Model 2.0 seeding."""
        tests_map_sets: dict[str, set[str]] = collections.defaultdict(set)
        # 1. Explicit graph TESTS edges & edges from test files to source files
        for trel, srel in con.execute(
            "SELECT DISTINCT sf.rel_path, df.rel_path FROM edges e "
            "JOIN files sf ON sf.id = e.src_file_id JOIN files df ON df.id = e.dst_file_id "
            "WHERE e.dst_file_id IS NOT NULL AND df.is_test = 0 AND (e.kind = 'TESTS' OR sf.is_test = 1) LIMIT 400"
        ):
            tests_map_sets[str(srel)].add(str(trel))
        # 2. Imports from test files to source files
        for trel, srel in con.execute(
            "SELECT DISTINCT sf.rel_path, df.rel_path FROM imports i "
            "JOIN files sf ON sf.id = i.file_id JOIN files df ON df.id = i.resolved_file_id "
            "WHERE i.resolved_file_id IS NOT NULL AND sf.is_test = 1 AND df.is_test = 0 LIMIT 400"
        ):
            tests_map_sets[str(srel)].add(str(trel))

        # 3. Stem matching for test files without explicit import links
        all_files = con.execute(
            "SELECT f.id, f.rel_path, f.lang, f.is_test, COALESCE(m.pagerank, 0.0), COALESCE(m.in_deg, 0) "
            "FROM files f LEFT JOIN file_metrics m ON m.file_id = f.id"
        ).fetchall()
        src_by_stem: dict[str, list[str]] = collections.defaultdict(list)
        test_rels: list[str] = []
        pr_by_rel: dict[str, float] = {}
        for _fid, rel, _lg, is_t, pr, _ind in all_files:
            rel_s = str(rel)
            pr_by_rel[rel_s] = float(pr or 0.0)
            if is_t:
                test_rels.append(rel_s)
            else:
                stem = os.path.splitext(os.path.basename(rel_s))[0].lower()
                if len(stem) >= 3:
                    src_by_stem[stem].append(rel_s)
        for trel in test_rels:
            tstem = os.path.splitext(os.path.basename(trel))[0].lower()
            cleaned = re.sub(r"^(?:test_|spec_)|(?:_test|_spec|test|tests|spec|it)$", "", tstem).strip("_.-")
            if cleaned and cleaned in src_by_stem:
                for srel in src_by_stem[cleaned][:3]:
                    tests_map_sets[srel].add(trel)

        sorted_tf = sorted(
            tests_map_sets.items(),
            key=lambda kv: (-pr_by_rel.get(kv[0], 0.0), kv[0]),
        )[:40]
        tests_for: dict[str, list[str]] = {k: sorted(v)[:5] for k, v in sorted_tf}

        # 4. Module inventory grouped by logical directory prefix with top hubs & file counts
        mod_buckets: dict[str, dict[str, Any]] = {}
        for _fid, rel, lg, is_t, pr, ind in all_files:
            if is_t:
                continue
            rel_s = str(rel)
            segs = rel_s.split("/")
            if len(segs) <= 1:
                mname = "<root>"
            elif len(segs) >= 5 and segs[0] == "src" and segs[1] in ("main", "client", "common"):
                mname = "/".join(segs[:5])
            elif len(segs) >= 3:
                mname = "/".join(segs[:2])
            else:
                mname = segs[0]
            bkt = mod_buckets.setdefault(mname, {"name": mname, "files": 0, "pr_sum": 0.0, "langs": collections.Counter(), "hubs": []})
            bkt["files"] += 1
            bkt["pr_sum"] += float(pr or 0.0)
            bkt["langs"][str(lg)] += 1
            bkt["hubs"].append((float(pr or 0.0), int(ind or 0), os.path.basename(rel_s)))

        modules: list[dict[str, Any]] = []
        for bkt in sorted(mod_buckets.values(), key=lambda b: (-b["pr_sum"], -b["files"], b["name"]))[:16]:
            top_h = [nm for _p, _i, nm in sorted(bkt["hubs"], reverse=True)[:3]]
            modules.append({
                "name": bkt["name"],
                "files": bkt["files"],
                "langs": [lg for lg, _ in bkt["langs"].most_common(3)],
                "top_hubs": top_h,
            })
        return tests_for, modules

    def repo_map(
        self,
        root_dir: str,
        query: str = "",
        max_tokens: int = 1500,
        force_sync: bool = False,
    ) -> str:
        t0 = time.perf_counter()
        max_tokens = max(200, min(int(max_tokens), 2000))
        max_chars = max_tokens * 4
        sync_stats = self.sync(root_dir, force_sync=force_sync)
        repo_id, repo_root, db_path = self.db_path_for(root_dir)

        with self._ro_session(repo_root, db_path) as con:
            meta = dict(con.execute("SELECT key, value FROM repo_meta").fetchall())
            lang_rows = con.execute(
                "SELECT lang, COUNT(*), SUM(size_bytes), SUM(is_test) FROM files GROUP BY lang ORDER BY COUNT(*) DESC"
            ).fetchall()
            total_files = sum(r[1] for r in lang_rows)
            total_tests = sum(r[3] or 0 for r in lang_rows)
            total_nodes = int(con.execute("SELECT COUNT(*) FROM nodes").fetchone()[0])
            total_edges = int(con.execute("SELECT COUNT(*) FROM edges").fetchone()[0])
            edge_kinds = con.execute("SELECT kind, COUNT(*) FROM edges GROUP BY kind ORDER BY COUNT(*) DESC").fetchall()

            parts: list[str] = []
            parts.append(
                f"=== ACE LAYER-1 REPO MAP (repo_id={repo_id}, cap<={max_tokens}tok) ===\n"
                f"root={repo_root} git={meta.get('is_git','0')} files={total_files} (tests={total_tests}) nodes={total_nodes} edges={total_edges} sync={sync_stats['mode']}({sync_stats['elapsed_ms']}ms)"
            )
            stack_str = ", ".join(f"{lg}:{cnt} ({round((sz or 0)/1024, 1)}KB)" for lg, cnt, sz, _ in lang_rows[:10])
            parts.append(f"stack=[{stack_str}]")
            if edge_kinds:
                parts.append("edges=[" + ", ".join(f"{k}:{c}" for k, c in edge_kinds[:8]) + "]")

            recipes = self._detect_recipes(repo_root)
            if recipes:
                parts.append("\n--- BUILD / TEST RECIPES ---")
                for rec in recipes[:6]:
                    parts.append(f"  {rec}")

            # Query-focused symbol/file matches if query provided
            if query:
                toks = re.findall(r"[A-Za-z0-9_]{2,}", query)
                if toks:
                    fts_q = " OR ".join(f'"{t}"*' for t in toks[:6])
                    try:
                        q_hits = con.execute(
                            "SELECT n.kind, n.qualname, f.rel_path, n.start_line, COALESCE(m.pagerank, 0) "
                            "FROM nodes_fts nf JOIN nodes n ON n.id = nf.rowid JOIN files f ON f.id = n.file_id "
                            "LEFT JOIN file_metrics m ON m.file_id = f.id "
                            "WHERE nodes_fts MATCH ? ORDER BY m.pagerank DESC LIMIT 12",
                            (fts_q,),
                        ).fetchall()
                        if q_hits:
                            parts.append(f"\n--- QUERY MATCHES ('{query[:50]}') ---")
                            for k, qn, rp, sl, pr in q_hits:
                                parts.append(f"  {rp}:L{sl} [{k}] {qn} (pr={pr:.2f})")
                    except sqlite3.OperationalError:
                        pass

            # Top PageRank Hubs
            hubs = con.execute(
                "SELECT f.id, f.rel_path, f.lang, m.pagerank, m.in_deg, m.out_deg, m.churn_30d "
                "FROM file_metrics m JOIN files f ON f.id = m.file_id "
                "WHERE f.is_test = 0 ORDER BY m.pagerank DESC, m.in_deg DESC LIMIT 15"
            ).fetchall()
            top_hubs_struct: list[dict[str, Any]] = []
            if hubs:
                parts.append("\n--- TOP PAGERANK HUBS ---")
                hub_fids = [h[0] for h in hubs]
                qm_h = ",".join("?" for _ in hub_fids)
                syms_by_fid: dict[int, list[tuple[int, str]]] = collections.defaultdict(list)
                for hfid, hnm, hspan in con.execute(
                    f"SELECT file_id, name, (end_line - start_line) FROM nodes WHERE file_id IN ({qm_h}) AND kind IN ('class','mixin','interface','struct','function')",
                    hub_fids,
                ):
                    syms_by_fid[hfid].append((hspan, hnm))
                for fid, rel, lg, pr, ind, outd, ch in hubs:
                    top_syms = [nm for _, nm in sorted(syms_by_fid.get(fid, []), reverse=True)[:4]]
                    sym_s = f" syms=[{', '.join(top_syms)}]" if top_syms else ""
                    ch_s = f" churn30d={ch}" if ch else ""
                    parts.append(f"  {rel} [{lg}] pr={pr:.2f} in={ind} out={outd}{ch_s}{sym_s}")
                    top_hubs_struct.append({
                        "file": str(rel),
                        "lang": str(lg),
                        "pagerank": round(float(pr), 3),
                        "in_deg": int(ind),
                        "out_deg": int(outd),
                        "syms": top_syms,
                    })

            # Top Module Dependency Edges (aggregated by 3-segment directory prefix via compact SQL GROUP BY)
            mod_counts: dict[tuple[str, str], int] = collections.Counter()
            for srel, drel, cnt in con.execute(
                "SELECT sf.rel_path, df.rel_path, COUNT(*) FROM edges e "
                "JOIN files sf ON sf.id = e.src_file_id JOIN files df ON df.id = e.dst_file_id "
                "WHERE e.dst_file_id IS NOT NULL AND e.src_file_id != e.dst_file_id "
                "GROUP BY e.src_file_id, e.dst_file_id ORDER BY COUNT(*) DESC LIMIT 400"
            ):
                sm = "/".join(srel.split("/")[:3]) if "/" in srel else "<root>"
                dm = "/".join(drel.split("/")[:3]) if "/" in drel else "<root>"
                if sm != dm:
                    mod_counts[(sm, dm)] += cnt
            if mod_counts:
                parts.append("\n--- TOP MODULE EDGES ---")
                for (sm, dm), cnt in mod_counts.most_common(12):
                    parts.append(f"  {sm} -> {dm} ({cnt} edges)")

            # Test Coverage Mapping
            test_cov = con.execute(
                "SELECT sf.rel_path, COUNT(DISTINCT e.dst_file_id) FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                "WHERE e.kind='TESTS' GROUP BY sf.id ORDER BY COUNT(DISTINCT e.dst_file_id) DESC LIMIT 8"
            ).fetchall()
            if test_cov:
                parts.append("\n--- TEST COVERAGE MAPPING ---")
                for trel, cov_cnt in test_cov:
                    parts.append(f"  {trel} -> covers {cov_cnt} source file(s)")

            # Matching Layer-2 Anchored repo_knowledge from ace_state.db
            rk_entries = self._query_repo_knowledge(repo_id, repo_root, query=query, limit=8)
            if rk_entries:
                parts.append(f"\n--- LAYER-2 REPO KNOWLEDGE ({len(rk_entries)}) ---")
                for rk in rk_entries:
                    tag = "[STALE] " if rk["stale"] else "[FRESH] "
                    anc_s = ", ".join(rk["anchors"])
                    parts.append(f"  {tag}[{rk['kind']}] {rk['key']}: {rk['value'][:220]} (anchors: {anc_s})")

            parts.append(f"\n[map_ms={round((time.perf_counter() - t0) * 1000.0, 2)}]")
            out = "\n".join(parts)
            # Auto-seed canonical Repo World Model 2.0 snapshot (<= 2,800 B, tests_for + modules + top_hubs)
            if not query:
                tests_for_map, modules_list = self._build_world_model_enrichment(con)
                self._upsert_repo_world_snapshot(
                    repo_id,
                    repo_root,
                    git_head=meta.get("last_head_sha", ""),
                    repo_fp=sync_stats.get("repo_fp") or meta.get("repo_fp", ""),
                    summary_md=out,
                    top_hubs=top_hubs_struct[:10],
                    recipes=recipes[:6],
                    tests_for=tests_for_map,
                    modules=modules_list,
                    source_action="map",
                )
            if len(out) > max_chars:
                out = out[: max_chars - 50] + f"\n... [capped at {max_tokens} tok / {max_chars} chars]"
            return out

    # -------------------- ACTION 5: status --------------------
    def status(self, root_dir: str, force_sync: bool = False) -> str:
        t0 = time.perf_counter()
        sync_stats = self.sync(root_dir, force_sync=force_sync)
        repo_id, repo_root, db_path = self.db_path_for(root_dir)
        with self._ro_session(repo_root, db_path) as con:
            meta = dict(con.execute("SELECT key, value FROM repo_meta").fetchall())
            n_files = int(con.execute("SELECT COUNT(*) FROM files").fetchone()[0])
            n_nodes = int(con.execute("SELECT COUNT(*) FROM nodes").fetchone()[0])
            n_edges = int(con.execute("SELECT COUNT(*) FROM edges").fetchone()[0])
            n_imps = int(con.execute("SELECT COUNT(*) FROM imports").fetchone()[0])
            n_unres = int(con.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0])
            ek_rows = con.execute("SELECT kind, COUNT(*) FROM edges GROUP BY kind ORDER BY COUNT(*) DESC").fetchall()
            lg_rows = con.execute("SELECT lang, COUNT(*) FROM files GROUP BY lang ORDER BY COUNT(*) DESC").fetchall()
            av = int(con.execute("PRAGMA auto_vacuum").fetchone()[0])
            jm = str(con.execute("PRAGMA journal_mode").fetchone()[0])

        db_bytes = 0
        for ext in ("", "-wal", "-shm"):
            p = Path(str(db_path) + ext)
            if p.is_file():
                try:
                    db_bytes += p.stat().st_size
                except OSError:
                    pass

        ts_ok, ts_err = ace_common.load_venv_treesitter()
        grammars = sorted(_TS_LANGS.keys())
        cc_dir = _ClangdBridge.find_compile_commands_dir(repo_root)
        cbin = _ClangdBridge.find_clangd_bin()
        snap = self.get_repo_world_snapshot(repo_root, validate=True)
        snap_s = "none" if snap is None else ("fresh" if snap.get("fresh") else "stale")
        rfp = str(sync_stats.get("repo_fp") or meta.get("repo_fp", ""))

        lines = [
            f"=== ACE GRAPH STATUS (repo_id={repo_id}, schema={meta.get('graph_schema_version', meta.get('schema_version', SCHEMA_VERSION))}) ===",
            f"repo_root={repo_root}",
            f"db_path={db_path} ({round(db_bytes / 1024.0, 1)} KB, journal={jm}, auto_vacuum={av})",
            f"is_git={meta.get('is_git','0')} repo_fp={rfp[:12] or 'none'} world_snapshot={snap_s} last_sync_ns={meta.get('last_sync_ns','0')} sync={sync_stats['mode']}({sync_stats['elapsed_ms']}ms)",
            f"counts: files={n_files} nodes={n_nodes} edges={n_edges} imports={n_imps} unresolved_refs={n_unres}",
            "languages: " + (", ".join(f"{l}={c}" for l, c in lg_rows) or "none"),
            "edges_by_kind: " + (", ".join(f"{k}={c}" for k, c in ek_rows) or "none"),
            f"treesitter: available={ts_ok} active_grammars={len(grammars)} [{','.join(grammars)}]" + (f" err={ts_err}" if ts_err else ""),
            f"layer2_clangd: binary={'found' if cbin else 'missing'} compile_commands={'found:' + os.path.relpath(cc_dir, repo_root) if cc_dir else 'missing'}",
            f"[status_ms={round((time.perf_counter() - t0) * 1000.0, 2)}]",
        ]
        return "\n".join(lines)

    # ==================== Graph v2 Structured Python Data APIs (for ace_vm.py) ====================
    @staticmethod
    def _parse_meta(meta_json: str) -> dict[str, Any]:
        if not meta_json or meta_json == "{}":
            return {}
        try:
            obj = json.loads(meta_json)
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    @staticmethod
    def _node_row_to_dict(row: tuple[Any, ...]) -> dict[str, Any]:
        """Convert (id, file_id, kind, name, qualname, sig, ret, mod, sl, el, sha1, meta_json, rel_path, lang, is_test) to dict."""
        return {
            "id": int(row[0]),
            "file": str(row[12]),
            "lang": str(row[13]),
            "is_test": bool(row[14]),
            "kind": str(row[2]),
            "name": str(row[3]),
            "qualname": str(row[4]),
            "signature": str(row[5]),
            "return_type": str(row[6]),
            "modifiers": str(row[7]),
            "start_line": int(row[8]),
            "end_line": int(row[9]),
            "body_sha1": str(row[10]),
            "meta": AceGraphEngine._parse_meta(row[11]),
        }

    def _query_fts_candidates(
        self,
        repo_root: str,
        token: str,
        force_fts_sync: bool = True,
    ) -> list[tuple[str, str]]:
        """Query repo-wide ace_fts trigram index returning [(rel_path, content), ...]."""
        import ace_fts

        repo_id, canon_root = ace_common.ace_repo_id(repo_root)
        fts_db = self.cache_dir / f"fts_{repo_id}.db"
        use_ro_fast = False

        if not force_fts_sync and fts_db.is_file():
            try:
                con_ro = self._open_db_ro(fts_db)
                try:
                    row_max = con_ro.execute("SELECT MAX(indexed_at_ns) FROM files").fetchone()
                    fts_max_ns = int(row_max[0] or 0) if row_max else 0
                finally:
                    con_ro.close()
                if fts_max_ns > 0:
                    muts = self._load_recent_mutations(fts_max_ns, ace_common.norm_path_key(canon_root))
                    age_s = (time.time_ns() - fts_max_ns) / 1e9
                    if not muts and age_s < FULL_SCAN_TTL_SEC:
                        use_ro_fast = True
            except Exception:
                use_ro_fast = False

        if use_ro_fast:
            con = self._open_db_ro(fts_db)
        else:
            fts_eng = ace_fts.AceFtsEngine(str(self.cache_dir), str(self.state_db_path))
            con, _ = fts_eng.sync(canon_root, None)

        try:
            tok = (token or "").strip()
            if len(tok) >= 3:
                q_fts = ace_fts._fts_quote_trigram(tok)
                try:
                    rows = con.execute(
                        "SELECT f.rel_path, ft.content FROM files_fts ft "
                        "JOIN files f ON f.id = ft.rowid "
                        "WHERE files_fts MATCH ?",
                        (q_fts,),
                    ).fetchall()
                    return [(str(r[0]), str(r[1])) for r in rows]
                except sqlite3.OperationalError:
                    pass
            rows = con.execute(
                "SELECT f.rel_path, ft.content FROM files_fts ft JOIN files f ON f.id = ft.rowid"
            ).fetchall()
            return [(str(r[0]), str(r[1])) for r in rows]
        finally:
            con.close()

    @staticmethod
    def _load_file_nodes_index(
        con: sqlite3.Connection,
        rel_paths: set[str],
    ) -> dict[str, list[tuple[int, int, str, str]]]:
        """Batch-load (start_line, end_line, kind, qualname) per rel_path_lower using files(rel_path) index."""
        out: dict[str, list[tuple[int, int, str, str]]] = collections.defaultdict(list)
        if not rel_paths:
            return out
        rp_orig = list({p.replace("\\", "/") for p in rel_paths})
        for i in range(0, len(rp_orig), 300):
            chunk = rp_orig[i: i + 300]
            qm = ",".join("?" for _ in chunk)
            for rel, sl, el, kd, qn in con.execute(
                f"SELECT f.rel_path, n.start_line, n.end_line, n.kind, n.qualname "
                f"FROM nodes n JOIN files f ON f.id = n.file_id "
                f"WHERE f.rel_path IN ({qm})",
                chunk,
            ):
                out[str(rel).lower()].append((int(sl), int(el), str(kd), str(qn)))
        # Fallback for any case-mismatched paths
        missing = [p.lower() for p in rp_orig if p.lower() not in out]
        if missing:
            for i in range(0, len(missing), 300):
                chunk = missing[i: i + 300]
                qm = ",".join("?" for _ in chunk)
                for rel, sl, el, kd, qn in con.execute(
                    f"SELECT lower(f.rel_path), n.start_line, n.end_line, n.kind, n.qualname "
                    f"FROM nodes n JOIN files f ON f.id = n.file_id "
                    f"WHERE lower(f.rel_path) IN ({qm})",
                    chunk,
                ):
                    out[str(rel)].append((int(sl), int(el), str(kd), str(qn)))
        return out

    @staticmethod
    def _enclosing_from_spans(spans: list[tuple[int, int, str, str]], line: int) -> str:
        best_q = "<file>"
        best_key = (1 << 60, 1, 0)
        exec_kinds = {"method", "function", "constructor", "macro"}
        for sl, el, kd, qn in spans:
            if sl <= line <= el:
                key = (el - sl, 0 if kd in exec_kinds else 1, -sl)
                if key < best_key:
                    best_key = key
                    best_q = qn
        return best_q

    @staticmethod
    def _line_has_field_read(stripped_line: str, field_rx: re.Pattern[str]) -> bool:
        """Return True if at least one occurrence of field_name on stripped_line is a read
        (excluding pure LHS assignments `=`, compound `+=`/`-=`, unary `++`/`--`, and collection mutates).
        """
        n = len(stripped_line)
        mut_methods = _COLLECTION_RESET_METHODS | _COLLECTION_MUTATE_METHODS
        for m in field_rx.finditer(stripped_line):
            start, end = m.start(), m.end()
            # Prefix ++/-- check (`++field`, `--field`)
            k = start - 1
            while k >= 0 and stripped_line[k] in (" ", "\t"):
                k -= 1
            if k >= 1 and stripped_line[k - 1 : k + 1] in ("++", "--"):
                continue
            # Skip horizontal whitespace after identifier
            j = end
            while j < n and stripped_line[j] in (" ", "\t"):
                j += 1
            if j < n:
                ch = stripped_line[j]
                nxt = stripped_line[j + 1] if j + 1 < n else ""
                two = stripped_line[j : j + 2]
                three = stripped_line[j : j + 3]
                # Plain assignment LHS: `field = rhs` (NOT `==` and NOT `=>`)
                if ch == "=" and nxt not in ("=", ">"):
                    continue
                # Compound assignment LHS (`+=`, `-=`, `*=`, `/=`, `%=`, `&=`, `|=`, `^=`, `<<=`, `>>=`)
                if two in ("+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "++", "--") or three in ("<<=", ">>="):
                    continue
                # Collection reset/mutate call on field: `field.clear()`, `field.put(...)`, `field.remove(...)`
                if ch == ".":
                    m_call = re.match(r"\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(", stripped_line[j:])
                    if m_call and m_call.group(1) in mut_methods:
                        continue
            return True
        return False

    def query_field_access(
        self,
        root_dir: str | Path,
        target: str,
        kind: str = "all",
        limit: int = 100,
        force_sync: bool = False,
    ) -> dict[str, Any]:
        """Graph 2.5 Field Read/Write/Reset Audit: combines materialized AST WRITES_FIELD/RESETS_FIELD/READS_FIELD
        with Tree-sitter-filtered lazy fallback & watch-gen LRU cache for ambiguous/unqualified fields.
        """
        t0 = time.perf_counter()
        kind_l = (kind or "all").strip().lower()
        limit = max(1, min(int(limit), 500))
        t_clean = (target or "").strip()
        if not t_clean:
            return {
                "target": "", "field_name": "", "field_nodes": [],
                "reads": [], "writes": [], "resets": [],
                "counts": {"reads": 0, "writes": 0, "resets": 0}, "elapsed_ms": 0.0,
            }

        sync_stats = self.sync(root_dir, force_sync=force_sync)
        _, repo_root, db_path = self.db_path_for(root_dir)
        with self._ro_session(repo_root, db_path) as con:
            cols = "n.id, n.file_id, n.kind, n.name, n.qualname, n.signature, n.return_type, n.modifiers, n.start_line, n.end_line, n.body_sha1, n.meta_json, f.rel_path, f.norm_path, f.lang"
            parts_t = re.split(r"(?:::|\.)", t_clean)
            leaf = parts_t[-1]
            cls_part = parts_t[-2] if len(parts_t) >= 2 else ""
            cand_f = con.execute(
                f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id WHERE n.name = ? AND n.kind IN ('field','constant') LIMIT 30",
                (leaf,),
            ).fetchall()
            if cand_f:
                if len(parts_t) >= 2:
                    exact_q = [r for r in cand_f if r[4] == t_clean or r[4].lower().endswith("." + t_clean.lower()) or r[4].lower().endswith("::" + t_clean.lower())]
                    if not exact_q and cls_part:
                        exact_q = [r for r in cand_f if cls_part.lower() in r[4].lower()]
                    field_rows = exact_q or cand_f
                else:
                    field_rows = cand_f
            else:
                matched, _ = self._resolve_target_nodes(con, t_clean, "", repo_root)
                field_rows = [r for r in matched if r[2] in ("field", "constant")]
                if not field_rows:
                    field_rows = con.execute(
                        f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id WHERE lower(n.name) = lower(?) AND n.kind IN ('field','constant') LIMIT 30",
                        (leaf,),
                    ).fetchall()

            field_name = field_rows[0][3] if field_rows else re.split(r"(?:::|\.)", t_clean)[-1]
            field_nids = [int(r[0]) for r in field_rows]
            field_nodes_out = [
                {
                    "id": int(r[0]),
                    "file": str(r[12]),
                    "kind": str(r[2]),
                    "name": str(r[3]),
                    "qualname": str(r[4]),
                    "signature": str(r[5]),
                    "type": str(r[6]),
                    "start_line": int(r[8]),
                    "end_line": int(r[9]),
                }
                for r in field_rows
            ]

            writes: list[dict[str, Any]] = []
            resets: list[dict[str, Any]] = []
            reads: list[dict[str, Any]] = []
            seen_read_keys: set[tuple[str, int, str]] = set()
            write_line_keys: set[tuple[str, int]] = set()

            want_kinds: list[str] = []
            if kind_l in ("all", "write", "writes"):
                want_kinds.append("WRITES_FIELD")
            if kind_l in ("all", "reset", "resets"):
                want_kinds.append("RESETS_FIELD")
            if kind_l in ("all", "read", "reads"):
                want_kinds.append("READS_FIELD")

            if want_kinds:
                qm_k = ",".join("?" for _ in want_kinds)
                if field_nids:
                    qm_n = ",".join("?" for _ in field_nids)
                    decl_fids = list({r[1] for r in field_rows})
                    qm_f = ",".join("?" for _ in decl_fids)
                    rows_linked = con.execute(
                        f"SELECT DISTINCT e.kind, sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), "
                        f"COALESCE(dn.qualname, e.raw_target), e.confidence, e.meta_json "
                        f"FROM edges e "
                        f"JOIN files sf ON sf.id = e.src_file_id "
                        f"LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                        f"LEFT JOIN nodes dn ON dn.id = e.dst_node_id "
                        f"WHERE e.dst_node_id IN ({qm_n}) AND e.kind IN ({qm_k}) "
                        f"ORDER BY sf.rel_path, e.line LIMIT ?",
                        field_nids + want_kinds + [limit * 3],
                    ).fetchall()
                    wr_only = [k for k in want_kinds if k in ("WRITES_FIELD", "RESETS_FIELD")]
                    rows_unlinked: list[tuple[Any, ...]] = []
                    if wr_only:
                        qm_wr = ",".join("?" for _ in wr_only)
                        rows_unlinked = con.execute(
                            f"SELECT DISTINCT e.kind, sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), "
                            f"e.raw_target, e.confidence, e.meta_json "
                            f"FROM edges e "
                            f"JOIN files sf ON sf.id = e.src_file_id "
                            f"LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                            f"WHERE e.kind IN ({qm_wr}) AND e.raw_target = ? AND e.dst_node_id IS NULL "
                            f"AND e.src_file_id IN ({qm_f}) "
                            f"ORDER BY sf.rel_path, e.line LIMIT ?",
                            wr_only + [field_name] + decl_fids + [limit * 2],
                        ).fetchall()
                    seen_e: set[tuple[str, str, int, str]] = set()
                    edge_rows = []
                    for r in rows_linked + rows_unlinked:
                        ekey = (str(r[0]), str(r[1]), int(r[2]), str(r[3]))
                        if ekey not in seen_e:
                            seen_e.add(ekey)
                            edge_rows.append(r)
                    edge_rows.sort(key=lambda r: (r[1], r[2]))
                else:
                    edge_rows = con.execute(
                        f"SELECT DISTINCT e.kind, sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), "
                        f"COALESCE(dn.qualname, e.raw_target), e.confidence, e.meta_json "
                        f"FROM edges e "
                        f"JOIN files sf ON sf.id = e.src_file_id "
                        f"LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                        f"LEFT JOIN nodes dn ON dn.id = e.dst_node_id "
                        f"WHERE e.kind IN ({qm_k}) AND e.raw_target = ? "
                        f"ORDER BY sf.rel_path, e.line LIMIT ?",
                        want_kinds + [field_name, limit * 3],
                    ).fetchall()

                for ek, rel, ln, sym, fld_q, conf, mj in edge_rows:
                    meta = self._parse_meta(mj)
                    if ek == "READS_FIELD":
                        rk = (str(rel), int(ln), str(sym))
                        if rk not in seen_read_keys and len(reads) < limit:
                            seen_read_keys.add(rk)
                            reads.append({
                                "kind": "READS_FIELD",
                                "file": str(rel),
                                "line": int(ln),
                                "symbol": str(sym),
                                "field": str(fld_q),
                                "snippet": str(meta.get("expr", ""))[:180],
                                "confidence": float(conf),
                            })
                        continue
                    write_line_keys.add((str(rel).replace("\\", "/").lower(), int(ln)))
                    item = {
                        "kind": str(ek),
                        "file": str(rel),
                        "line": int(ln),
                        "symbol": str(sym),
                        "field": str(fld_q),
                        "lhs": str(meta.get("lhs", "")),
                        "rhs_preview": str(meta.get("rhs_preview", "")),
                        "confidence": float(conf),
                    }
                    if ek == "RESETS_FIELD":
                        if len(resets) < limit:
                            resets.append(item)
                    else:
                        if len(writes) < limit:
                            writes.append(item)

            # Lazy fallback read scan (when no materialized READS_FIELD edges OR unqualified/ambiguous field)
            if kind_l in ("all", "read", "reads") and field_name and len(reads) < limit:
                need_lazy = (not reads) or (not field_nids) or len(field_nids) >= 5
                if need_lazy:
                    ws = self._get_watch_state(repo_root, db_path)
                    wgen_tok = (
                        int(ws.get("watch_gen") or 0)
                        if (ws and ws.get("watch_gen"))
                        else str(sync_stats.get("repo_fp") or "")
                    )
                    lru_key = (ace_common.norm_path_key(db_path), wgen_tok, tuple(field_nids), field_name, limit)
                    cached_lazy: list[dict[str, Any]] | None = None
                    with self._field_read_lock:
                        hit = self._field_read_lru.get(lru_key)
                        if hit is not None:
                            self._field_read_lru.move_to_end(lru_key)
                            cached_lazy = [dict(x) for x in hit]

                    if cached_lazy is None:
                        all_private = bool(field_rows) and all(
                            (r[14] in ("java", "c_sharp", "typescript", "tsx", "kotlin"))
                            and bool(re.search(r"\bprivate\b", str(r[5])))
                            for r in field_rows
                        )
                        candidates: list[tuple[str, str]] = []
                        if all_private:
                            seen_p: set[str] = set()
                            for r in field_rows:
                                rel_p, norm_p = str(r[12]), str(r[13])
                                if rel_p in seen_p:
                                    continue
                                seen_p.add(rel_p)
                                abs_p = norm_p if os.path.isabs(norm_p) else os.path.join(repo_root, rel_p)
                                if os.path.isfile(abs_p):
                                    try:
                                        candidates.append((rel_p, _decode_bytes(Path(abs_p).read_bytes())))
                                    except OSError:
                                        pass
                        else:
                            need_fts_sync = (sync_stats.get("files_parsed", 0) > 0 or sync_stats.get("files_deleted", 0) > 0)
                            candidates = self._query_fts_candidates(repo_root, field_name, force_fts_sync=need_fts_sync)

                        decl_spans_by_file: dict[str, list[tuple[int, int]]] = collections.defaultdict(list)
                        for r in field_rows:
                            decl_spans_by_file[str(r[12]).replace("\\", "/").lower()].append((int(r[8]), int(r[9])))

                        field_rx = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(field_name) + r"(?![A-Za-z0-9_])")
                        cand_rels = {rel for rel, _ in candidates}
                        spans_map = self._load_file_nodes_index(con, cand_rels)
                        lazy_reads: list[dict[str, Any]] = []

                        for rel, content in sorted(candidates, key=lambda x: x[0]):
                            if len(lazy_reads) >= limit:
                                break
                            rel_low = rel.replace("\\", "/").lower()
                            ext = os.path.splitext(rel)[1].lower()
                            if ext not in EXT_TO_LANG or ext == ".json":
                                continue
                            stripped = _strip_comments_and_strings_preserve_lines(content, ext, keep_strings=False)
                            orig_lines = content.splitlines()
                            str_lines = stripped.splitlines()
                            decl_spans = decl_spans_by_file.get(rel_low, ())
                            file_node_spans = spans_map.get(rel_low, [])
                            for idx_l, s_ln in enumerate(str_lines):
                                if field_name not in s_ln:
                                    continue
                                ln_no = idx_l + 1
                                if any(ds <= ln_no <= de for ds, de in decl_spans):
                                    continue
                                # Skip lines that are pure shadowed local-var/parameter declarations
                                if re.match(
                                    rf"^\s*(?:final\s+|const\s+|let\s+|var\s+|auto\s+|mut\s+)*"
                                    rf"(?:[A-Za-z_][A-Za-z0-9_<>\[\].:*&]*\s+)+{re.escape(field_name)}\s*(?:=|;|,|\))",
                                    s_ln,
                                ):
                                    continue
                                if not self._line_has_field_read(s_ln, field_rx):
                                    continue
                                # Avoid double-counting pure write lines already captured in WRITES_FIELD/RESETS_FIELD
                                if (rel_low, ln_no) in write_line_keys and len(list(field_rx.finditer(s_ln))) <= 1:
                                    continue
                                orig_txt = orig_lines[idx_l].strip()[:180] if idx_l < len(orig_lines) else s_ln.strip()[:180]
                                lazy_reads.append({
                                    "kind": "READS_FIELD",
                                    "file": rel,
                                    "line": ln_no,
                                    "symbol": self._enclosing_from_spans(file_node_spans, ln_no),
                                    "field": field_rows[0][4] if len(field_rows) == 1 else field_name,
                                    "snippet": orig_txt,
                                })
                                if len(lazy_reads) >= limit:
                                    break

                        with self._field_read_lock:
                            self._field_read_lru[lru_key] = [dict(x) for x in lazy_reads]
                            self._field_read_lru.move_to_end(lru_key)
                            while len(self._field_read_lru) > 128:
                                self._field_read_lru.popitem(last=False)
                        cached_lazy = lazy_reads

                    for item in cached_lazy:
                        rk = (str(item["file"]), int(item["line"]), str(item["symbol"]))
                        if rk not in seen_read_keys and len(reads) < limit:
                            seen_read_keys.add(rk)
                            reads.append(item)

            return {
                "target": t_clean,
                "field_name": field_name,
                "field_nodes": field_nodes_out,
                "reads": reads,
                "writes": writes,
                "resets": resets,
                "counts": {
                    "reads": len(reads),
                    "writes": len(writes),
                    "resets": len(resets),
                },
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

    def field_refs(
        self,
        root_dir: str,
        target: str,
        kind: str = "all",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Backward-compatible alias delegating to query_field_access()."""
        return self.query_field_access(root_dir, target, kind=kind, limit=limit, force_sync=False)

    # -------------------- Graph 2.5: Bidirectional Shortest Call-Path (query_path) --------------------
    def query_path(
        self,
        root_dir: str | Path,
        src: str,
        dst: str,
        *,
        max_depth: int = 6,
        kinds: list[str] | tuple[str, ...] | None = None,
        max_paths: int = 3,
        force_sync: bool = False,
    ) -> dict[str, Any]:
        """Bidirectional BFS over graph `edges` finding exact shortest call chain(s) (`< 5 ms` warm).

        Clamped depth 1..8, visited cap 2,000. Supports polymorphic OVERRIDES dispatch traversal.
        """
        t0 = time.perf_counter()
        src_s = str(src or "").strip()
        dst_s = str(dst or "").strip()
        eff_depth = max(1, min(int(max_depth or 6), MAX_PATH_DEPTH))
        eff_max_paths = max(1, min(int(max_paths or 3), 10))
        eff_kinds = tuple(
            str(k).strip().upper() for k in (
                kinds if kinds else ("CALLS", "OVERRIDES", "MIXIN_TARGETS", "WRITES_FIELD", "READS_FIELD", "RESETS_FIELD")
            ) if str(k).strip()
        )
        if not src_s or not dst_s or not eff_kinds:
            return {
                "src": src_s,
                "dst": dst_s,
                "found": False,
                "depth_searched": 0,
                "paths": [],
                "rendered": f"=== ACE GRAPH PATH: {src_s} -> {dst_s} (found=false) ===\nERROR: both src and dst are required.",
            }

        sync_stats = self.sync(root_dir, force_sync=force_sync)
        _, repo_root, db_path = self.db_path_for(root_dir)

        with self._ro_session(repo_root, db_path) as con:
            src_rows, _ = self._resolve_target_nodes(con, src_s, "", repo_root)
            dst_rows, _ = self._resolve_target_nodes(con, dst_s, "", repo_root)
            if not src_rows or not dst_rows:
                miss_msg = []
                if not src_rows:
                    miss_msg.append(f"src='{src_s}' not found")
                if not dst_rows:
                    miss_msg.append(f"dst='{dst_s}' not found")
                dur = round((time.perf_counter() - t0) * 1000.0, 2)
                return {
                    "src": src_s,
                    "dst": dst_s,
                    "found": False,
                    "depth_searched": 0,
                    "paths": [],
                    "rendered": (
                        f"=== ACE GRAPH PATH: {src_s} -> {dst_s} (found=false, ms={dur}) ===\n"
                        f"Unresolved endpoints: {', '.join(miss_msg)} (sync={sync_stats['mode']}({sync_stats['elapsed_ms']}ms))."
                    ),
                }

            _, src_partners = self._expand_cpp_decl_def_partners(con, src_rows[:4])
            _, dst_partners = self._expand_cpp_decl_def_partners(con, dst_rows[:4])
            src_ids: set[int] = {int(r[0]) for r in src_partners}
            dst_ids: set[int] = {int(r[0]) for r in dst_partners}

            def _load_node_meta(nids: set[int]) -> dict[int, tuple[str, str, int]]:
                info: dict[int, tuple[str, str, int]] = {}
                nl = list(nids)
                for i0 in range(0, len(nl), 400):
                    ch = nl[i0 : i0 + 400]
                    qm = ",".join("?" for _ in ch)
                    for nid, qn, rel, sl in con.execute(
                        f"SELECT n.id, n.qualname, f.rel_path, n.start_line FROM nodes n JOIN files f ON f.id = n.file_id WHERE n.id IN ({qm})",
                        ch,
                    ):
                        info[int(nid)] = (str(qn), str(rel), int(sl))
                return info

            overlap = src_ids & dst_ids
            if overlap:
                nid0 = sorted(overlap)[0]
                ninfo = _load_node_meta({nid0})
                qn, rel, sl = ninfo.get(nid0, (src_s, "", 0))
                step0 = [{"node_id": nid0, "qualname": qn, "rel_path": rel, "line": sl, "edge_kind": ""}]
                dur = round((time.perf_counter() - t0) * 1000.0, 2)
                return {
                    "src": src_s,
                    "dst": dst_s,
                    "found": True,
                    "depth_searched": 0,
                    "paths": [step0],
                    "rendered": (
                        f"=== ACE GRAPH PATH: {src_s} -> {dst_s} (found=true, shortest_hops=0, paths=1, ms={dur}) ===\n"
                        f"Path 1 (0 hops): {qn} ({rel}:L{sl})"
                    ),
                }

            use_overrides = "OVERRIDES" in eff_kinds
            qm_k = ",".join("?" for _ in eff_kinds)
            fwd_dist: dict[int, int] = {nid: 0 for nid in src_ids}
            bwd_dist: dict[int, int] = {nid: 0 for nid in dst_ids}
            fwd_parent: dict[int, list[tuple[int, str, int]]] = {}  # node -> [(prev, kind, edge_line)]
            bwd_child: dict[int, list[tuple[int, str, int]]] = {}   # node -> [(next, kind, edge_line)]
            fwd_frontier: set[int] = set(src_ids)
            bwd_frontier: set[int] = set(dst_ids)

            best_len: Optional[int] = None
            meetings: set[int] = set()
            depth_searched = 0

            while fwd_frontier and bwd_frontier:
                if (len(fwd_dist) + len(bwd_dist)) >= MAX_PATH_VISITED:
                    break
                cur_fwd_d = min(fwd_dist[x] for x in fwd_frontier)
                cur_bwd_d = min(bwd_dist[x] for x in bwd_frontier)
                if cur_fwd_d + cur_bwd_d >= eff_depth:
                    break
                if best_len is not None and (cur_fwd_d + cur_bwd_d) >= best_len:
                    break

                expand_fwd = len(fwd_frontier) <= len(bwd_frontier)
                depth_searched = max(depth_searched, cur_fwd_d + cur_bwd_d + 1)

                if expand_fwd:
                    fl = list(fwd_frontier)[:250]
                    qm_f = ",".join("?" for _ in fl)
                    edge_rows = con.execute(
                        f"SELECT DISTINCT src_node_id, dst_node_id, kind, line FROM edges "
                        f"WHERE src_node_id IN ({qm_f}) AND dst_node_id IS NOT NULL AND kind IN ({qm_k}) LIMIT 1500",
                        fl + list(eff_kinds),
                    ).fetchall()
                    if use_overrides:
                        ov_rows = con.execute(
                            f"SELECT DISTINCT dst_node_id, src_node_id, 'OVERRIDES', line FROM edges "
                            f"WHERE dst_node_id IN ({qm_f}) AND src_node_id IS NOT NULL AND kind = 'OVERRIDES' LIMIT 400",
                            fl,
                        ).fetchall()
                        edge_rows = list(edge_rows) + list(ov_rows)

                    next_f: set[int] = set()
                    for u_raw, v_raw, ek, ln in edge_rows:
                        u, v = int(u_raw), int(v_raw)
                        if u == v:
                            continue
                        nd = fwd_dist[u] + 1
                        if best_len is not None and nd > best_len:
                            continue
                        prev_d = fwd_dist.get(v)
                        if prev_d is None:
                            if (len(fwd_dist) + len(bwd_dist)) >= MAX_PATH_VISITED:
                                continue
                            fwd_dist[v] = nd
                            fwd_parent[v] = [(u, str(ek), int(ln or 0))]
                            next_f.add(v)
                        elif prev_d == nd and len(fwd_parent.get(v, ())) < 4:
                            fwd_parent.setdefault(v, []).append((u, str(ek), int(ln or 0)))
                        if v in bwd_dist:
                            tot_l = fwd_dist[v] + bwd_dist[v]
                            if tot_l <= eff_depth:
                                if best_len is None or tot_l < best_len:
                                    best_len = tot_l
                                    meetings = {v}
                                elif tot_l == best_len:
                                    meetings.add(v)
                    fwd_frontier = next_f
                else:
                    bl = list(bwd_frontier)[:250]
                    qm_b = ",".join("?" for _ in bl)
                    edge_rows = con.execute(
                        f"SELECT DISTINCT src_node_id, dst_node_id, kind, line FROM edges "
                        f"WHERE dst_node_id IN ({qm_b}) AND src_node_id IS NOT NULL AND kind IN ({qm_k}) LIMIT 1500",
                        bl + list(eff_kinds),
                    ).fetchall()
                    if use_overrides:
                        ov_rows = con.execute(
                            f"SELECT DISTINCT dst_node_id, src_node_id, 'OVERRIDES', line FROM edges "
                            f"WHERE src_node_id IN ({qm_b}) AND dst_node_id IS NOT NULL AND kind = 'OVERRIDES' LIMIT 400",
                            bl,
                        ).fetchall()
                        edge_rows = list(edge_rows) + list(ov_rows)

                    next_b: set[int] = set()
                    for u_raw, v_raw, ek, ln in edge_rows:
                        u, v = int(u_raw), int(v_raw)
                        if u == v:
                            continue
                        nd = bwd_dist[v] + 1
                        if best_len is not None and nd > best_len:
                            continue
                        prev_d = bwd_dist.get(u)
                        if prev_d is None:
                            if (len(fwd_dist) + len(bwd_dist)) >= MAX_PATH_VISITED:
                                continue
                            bwd_dist[u] = nd
                            bwd_child[u] = [(v, str(ek), int(ln or 0))]
                            next_b.add(u)
                        elif prev_d == nd and len(bwd_child.get(u, ())) < 4:
                            bwd_child.setdefault(u, []).append((v, str(ek), int(ln or 0)))
                        if u in fwd_dist:
                            tot_l = fwd_dist[u] + bwd_dist[u]
                            if tot_l <= eff_depth:
                                if best_len is None or tot_l < best_len:
                                    best_len = tot_l
                                    meetings = {u}
                                elif tot_l == best_len:
                                    meetings.add(u)
                    bwd_frontier = next_b

            # Reconstruct up to eff_max_paths shortest simple paths
            raw_paths: list[list[tuple[int, str, int]]] = []  # [(node_id, incoming_edge_kind, incoming_edge_line)]
            seen_seq: set[tuple[int, ...]] = set()

            def _build_fwd_chains(node: int) -> list[list[tuple[int, str, int]]]:
                if node in src_ids:
                    return [[(node, "", 0)]]
                res_c: list[list[tuple[int, str, int]]] = []
                for prev_n, ek, eln in fwd_parent.get(node, ())[:3]:
                    for chain in _build_fwd_chains(prev_n):
                        if any(x[0] == node for x in chain):
                            continue
                        res_c.append(chain + [(node, ek, eln)])
                        if len(res_c) >= eff_max_paths:
                            return res_c
                return res_c

            def _build_bwd_chains(node: int) -> list[list[tuple[int, str, int]]]:
                if node in dst_ids:
                    return [[]]
                res_c: list[list[tuple[int, str, int]]] = []
                for nxt_n, ek, eln in bwd_child.get(node, ())[:3]:
                    for tail in _build_bwd_chains(nxt_n):
                        if any(x[0] == nxt_n for x in tail):
                            continue
                        res_c.append([(nxt_n, ek, eln)] + tail)
                        if len(res_c) >= eff_max_paths:
                            return res_c
                return res_c

            for mid in sorted(meetings):
                if len(raw_paths) >= eff_max_paths:
                    break
                for fch in _build_fwd_chains(mid):
                    if len(raw_paths) >= eff_max_paths:
                        break
                    f_nids = {x[0] for x in fch}
                    for bch in _build_bwd_chains(mid):
                        if any(x[0] in f_nids for x in bch):
                            continue
                        full_p = fch + bch
                        seq_k = tuple(x[0] for x in full_p)
                        if seq_k not in seen_seq:
                            seen_seq.add(seq_k)
                            raw_paths.append(full_p)
                            if len(raw_paths) >= eff_max_paths:
                                break

            all_path_nids = {nid for p in raw_paths for nid, _, _ in p}
            nmeta = _load_node_meta(all_path_nids) if all_path_nids else {}
            paths_out: list[list[dict[str, Any]]] = []
            for rp in raw_paths:
                steps: list[dict[str, Any]] = []
                for nid, ek, eln in rp:
                    qn, rel, sl = nmeta.get(nid, ("<unknown>", "", 0))
                    steps.append({
                        "node_id": nid,
                        "qualname": qn,
                        "rel_path": rel,
                        "line": sl,
                        "edge_kind": ek,
                        "edge_line": eln,
                    })
                paths_out.append(steps)

            dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            found = bool(paths_out)
            if found:
                hops = max(0, len(paths_out[0]) - 1)
                rlines = [
                    f"=== ACE GRAPH PATH: {src_s} -> {dst_s} (found=true, shortest_hops={hops}, paths={len(paths_out)}, ms={dur_ms}) ===",
                    f"sync={sync_stats['mode']}({sync_stats['elapsed_ms']}ms) | resolution_mode=static_ast_only",
                ]
                for idx_p, steps in enumerate(paths_out, 1):
                    segs: list[str] = []
                    for i_s, st in enumerate(steps):
                        loc_s = f"{st['rel_path']}:L{st['line']}" if st["rel_path"] else f"L{st['line']}"
                        node_lbl = f"{st['qualname']} ({loc_s})"
                        if i_s == 0:
                            segs.append(node_lbl)
                        else:
                            el_s = f"@L{st['edge_line']}" if st.get("edge_line") else ""
                            segs.append(f"-[{st['edge_kind']}{el_s}]-> {node_lbl}")
                    rlines.append(f"Path {idx_p} ({max(0, len(steps) - 1)} hops): " + " ".join(segs))
                rendered = "\n".join(rlines)
            else:
                rendered = (
                    f"=== ACE GRAPH PATH: {src_s} -> {dst_s} (found=false, depth_searched={depth_searched}, ms={dur_ms}) ===\n"
                    f"No directed path found within {eff_depth} hops (src_nodes={len(src_ids)}, dst_nodes={len(dst_ids)}, "
                    f"visited={len(fwd_dist) + len(bwd_dist)}, sync={sync_stats['mode']}({sync_stats['elapsed_ms']}ms))."
                )

            return {
                "src": src_s,
                "dst": dst_s,
                "found": found,
                "depth_searched": depth_searched if not found else max(0, len(paths_out[0]) - 1),
                "paths": paths_out,
                "rendered": rendered,
            }

    def verify_exhaustive(
        self,
        root_dir: str,
        target: str,
        scope: str | None = None,
        limit: int = 120,
    ) -> dict[str, Any]:
        """Exhaustive AST-vs-FTS5 completeness reconciliation across the ENTIRE repo with mandatory outside_scope check."""
        t0 = time.perf_counter()
        limit = max(1, min(int(limit), 500))
        t_clean = (target or "").strip()
        scope_raw = (scope or "").strip()

        self.sync(root_dir)
        _, repo_root, db_path = self.db_path_for(root_dir)

        # Normalize scope relative to repo_root
        norm_scope = ""
        if scope_raw:
            sc_p = scope_raw
            if os.path.isabs(sc_p):
                try:
                    sc_p = os.path.relpath(sc_p, repo_root)
                except ValueError:
                    pass
            norm_scope = sc_p.replace("\\", "/").strip("./").strip("/").lower()

        def _in_scope(rel_path: str) -> bool:
            if not norm_scope:
                return True
            rl = rel_path.replace("\\", "/").lower()
            return rl == norm_scope or rl.startswith(norm_scope + "/")

        # Determine search token for full-repo FTS5
        is_file_like = ("/" in t_clean or os.path.splitext(t_clean)[1].lower() in EXT_TO_LANG)
        if is_file_like:
            sym_tok = os.path.basename(t_clean.replace("\\", "/"))
        else:
            sym_tok = re.split(r"(?:::|\.)", t_clean)[-1] if ("." in t_clean or "::" in t_clean) else t_clean

        con = self._open_db_ro(db_path)
        try:
            # 1. Graph AST side: nodes, edges, and imports
            matched_nodes, file_row = self._resolve_target_nodes(con, t_clean, "", repo_root)
            ast_nodes_out: list[dict[str, Any]] = []
            ast_edges_out: list[dict[str, Any]] = []
            ast_covered_locs: set[tuple[str, int]] = set()

            target_nids: set[int] = set()
            target_fids: set[int] = set()
            if matched_nodes:
                _, partners = self._expand_cpp_decl_def_partners(con, matched_nodes)
                for r in partners:
                    target_nids.add(int(r[0]))
                    target_fids.add(int(r[1]))
                    r_rel = str(r[12])
                    ast_nodes_out.append({
                        "file": r_rel,
                        "kind": str(r[2]),
                        "qualname": str(r[4]),
                        "start_line": int(r[8]),
                        "end_line": int(r[9]),
                        "in_scope": _in_scope(r_rel),
                    })
                    ast_covered_locs.add((r_rel.replace("\\", "/").lower(), int(r[8])))
            elif file_row is not None:
                target_fids.add(int(file_row[0]))

            edge_rows: list[tuple[Any, ...]] = []
            seen_eids: set[int] = set()
            if target_nids:
                qm = ",".join("?" for _ in target_nids)
                for row in con.execute(
                    f"SELECT e.id, sf.rel_path, e.line, e.kind, COALESCE(sn.qualname, '<file>'), "
                    f"COALESCE(dn.qualname, e.raw_target), e.raw_target, e.resolution_mode, e.confidence "
                    f"FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    f"LEFT JOIN nodes sn ON sn.id = e.src_node_id LEFT JOIN nodes dn ON dn.id = e.dst_node_id "
                    f"WHERE e.dst_node_id IN ({qm}) ORDER BY sf.rel_path, e.line LIMIT ?",
                    list(target_nids) + [limit * 3],
                ):
                    seen_eids.add(int(row[0]))
                    edge_rows.append(row)
            if is_file_like and target_fids:
                qm = ",".join("?" for _ in target_fids)
                for row in con.execute(
                    f"SELECT e.id, sf.rel_path, e.line, e.kind, COALESCE(sn.qualname, '<file>'), "
                    f"COALESCE(df.rel_path, e.raw_target), e.raw_target, e.resolution_mode, e.confidence "
                    f"FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    f"LEFT JOIN nodes sn ON sn.id = e.src_node_id LEFT JOIN files df ON df.id = e.dst_file_id "
                    f"WHERE e.dst_file_id IN ({qm}) AND e.kind IN ('SHADER_BINDS','JSON_CONFIGURES_SHADER','MIXIN_REGISTERS','TESTS') "
                    f"ORDER BY sf.rel_path, e.line LIMIT ?",
                    list(target_fids) + [limit * 3],
                ):
                    if int(row[0]) not in seen_eids:
                        seen_eids.add(int(row[0]))
                        edge_rows.append(row)
            # Also capture raw_target matches (e.g. external Mixin targets or unlinked field writes)
            for row in con.execute(
                "SELECT e.id, sf.rel_path, e.line, e.kind, COALESCE(sn.qualname, '<file>'), "
                "COALESCE(dn.qualname, e.raw_target), e.raw_target, e.resolution_mode, e.confidence "
                "FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                "LEFT JOIN nodes sn ON sn.id = e.src_node_id LEFT JOIN nodes dn ON dn.id = e.dst_node_id "
                "WHERE e.raw_target IN (?, ?) ORDER BY sf.rel_path, e.line LIMIT ?",
                (t_clean, sym_tok, limit * 3),
            ):
                if int(row[0]) not in seen_eids:
                    seen_eids.add(int(row[0]))
                    edge_rows.append(row)

            for _, srel, ln, ek, sq, dq, rt, rmode, conf in edge_rows:
                srel_s = str(srel)
                ln_i = int(ln)
                ast_covered_locs.add((srel_s.replace("\\", "/").lower(), ln_i))
                if len(ast_edges_out) < limit:
                    ast_edges_out.append({
                        "file": srel_s,
                        "line": ln_i,
                        "kind": str(ek),
                        "src_symbol": str(sq),
                        "dst_symbol": str(dq),
                        "raw_target": str(rt),
                        "resolution_mode": str(rmode),
                        "confidence": float(conf),
                        "in_scope": _in_scope(srel_s),
                    })

            # Imports referencing target
            if target_fids:
                qm = ",".join("?" for _ in target_fids)
                for srel, ln, ri in con.execute(
                    f"SELECT f.rel_path, i.line, i.raw_import FROM imports i JOIN files f ON f.id = i.file_id "
                    f"WHERE i.resolved_file_id IN ({qm}) LIMIT ?",
                    list(target_fids) + [limit * 3],
                ):
                    srel_s = str(srel)
                    ln_i = int(ln)
                    ast_covered_locs.add((srel_s.replace("\\", "/").lower(), ln_i))
                    if len(ast_edges_out) < limit:
                        ast_edges_out.append({
                            "file": srel_s,
                            "line": ln_i,
                            "kind": "IMPORTS",
                            "src_symbol": "<file>",
                            "dst_symbol": str(ri),
                            "raw_target": str(ri),
                            "resolution_mode": "ast_import",
                            "confidence": 0.95,
                            "in_scope": _in_scope(srel_s),
                        })
            for srel, ln, ri in con.execute(
                "SELECT f.rel_path, i.line, i.raw_import FROM imports i JOIN files f ON f.id = i.file_id "
                "WHERE i.imported_name = ? OR i.raw_import = ? LIMIT ?",
                (sym_tok, t_clean, limit * 2),
            ):
                ast_covered_locs.add((str(srel).replace("\\", "/").lower(), int(ln)))

            # 2. FULL-REPO FTS5 side (NEVER scoped — guarantees mandatory outside_scope detection!)
            candidates = self._query_fts_candidates(repo_root, sym_tok, force_fts_sync=True)
            is_ident = bool(re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", sym_tok))
            if is_ident:
                rx = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(sym_tok) + r"(?![A-Za-z0-9_])")
            else:
                rx = re.compile(re.escape(sym_tok), re.IGNORECASE)
            keep_strings = is_file_like or ("." in sym_tok) or ("/" in sym_tok)

            spans_map = self._load_file_nodes_index(con, {rel for rel, _ in candidates})

            fts_code_hits: list[dict[str, Any]] = []
            fts_comment_or_string_hits: list[dict[str, Any]] = []
            unmatched_in_ast: list[dict[str, Any]] = []
            outside_scope_hits: list[dict[str, Any]] = []
            outside_scope_count = 0
            total_repo_code_hits = 0

            for rel, content in sorted(candidates, key=lambda x: x[0]):
                rel_low = rel.replace("\\", "/").lower()
                ext = os.path.splitext(rel)[1].lower()
                orig_lines = content.splitlines()
                stripped = _strip_comments_and_strings_preserve_lines(content, ext, keep_strings=keep_strings)
                str_lines = stripped.splitlines()
                file_spans = spans_map.get(rel_low, [])
                in_sc = _in_scope(rel)

                for idx_l, orig_ln in enumerate(orig_lines):
                    if not rx.search(orig_ln):
                        continue
                    ln_no = idx_l + 1
                    s_ln = str_lines[idx_l] if idx_l < len(str_lines) else ""
                    is_code = bool(rx.search(s_ln))
                    enc_sym = self._enclosing_from_spans(file_spans, ln_no)
                    hit_obj = {
                        "file": rel,
                        "line": ln_no,
                        "symbol": enc_sym,
                        "snippet": orig_ln.strip()[:180],
                        "in_scope": in_sc,
                        "in_ast": (rel_low, ln_no) in ast_covered_locs,
                    }
                    if is_code:
                        total_repo_code_hits += 1
                        if in_sc:
                            if len(fts_code_hits) < limit:
                                fts_code_hits.append(hit_obj)
                            if (rel_low, ln_no) not in ast_covered_locs and len(unmatched_in_ast) < limit:
                                unmatched_in_ast.append(hit_obj)
                        else:
                            outside_scope_count += 1
                            if len(outside_scope_hits) < limit:
                                outside_scope_hits.append(hit_obj)
                    else:
                        if in_sc and len(fts_comment_or_string_hits) < limit:
                            fts_comment_or_string_hits.append(hit_obj)

            return {
                "mode": "ast_fts_reconciled",
                "target": t_clean,
                "scope": scope_raw,
                "ast_nodes": ast_nodes_out,
                "ast_edges": ast_edges_out,
                "fts_code_hits": fts_code_hits,
                "fts_comment_or_string_hits": fts_comment_or_string_hits,
                "unmatched_in_ast": unmatched_in_ast,
                "outside_scope_hits": outside_scope_hits,
                "outside_scope_count": outside_scope_count,
                "total_repo_code_hits": total_repo_code_hits,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        finally:
            con.close()

    def query_nodes(
        self,
        root_dir: str,
        target: str = "",
        kind: str = "",
        lang: str = "",
        path_prefix: str = "",
        limit: int = 80,
    ) -> list[dict[str, Any]]:
        """Structured node search returning plain JSON-serializable dicts."""
        limit = max(1, min(int(limit), 500))
        self.sync(root_dir)
        _, _, db_path = self.db_path_for(root_dir)
        con = self._open_db_ro(db_path)
        try:
            cols = (
                "n.id, n.file_id, n.kind, n.name, n.qualname, n.signature, n.return_type, "
                "n.modifiers, n.start_line, n.end_line, n.body_sha1, n.meta_json, "
                "f.rel_path, f.lang, f.is_test"
            )
            conds: list[str] = []
            params: list[Any] = []
            if kind:
                conds.append("n.kind = ?")
                params.append(kind.strip())
            if lang:
                conds.append("f.lang = ?")
                params.append(lang.strip().lower())
            if path_prefix:
                pp = path_prefix.replace("\\", "/").lstrip("./").lower()
                conds.append("(lower(f.rel_path) LIKE ? OR lower(f.rel_path) LIKE ?)")
                params.extend([pp + "%", "%" + pp + "%"])

            t = (target or "").strip()
            if t:
                # Prioritize exact qualname / name match first
                where_extra = (" AND " + " AND ".join(conds)) if conds else ""
                exact_rows = con.execute(
                    f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id "
                    f"WHERE (lower(n.qualname) = lower(?) OR lower(n.name) = lower(?)){where_extra} "
                    f"ORDER BY CASE WHEN n.qualname = ? THEN 0 WHEN n.name = ? THEN 1 ELSE 2 END, f.rel_path, n.start_line LIMIT ?",
                    [t, t] + params + [t, t, limit],
                ).fetchall()
                if exact_rows:
                    return [self._node_row_to_dict(r) for r in exact_rows]
                # FTS5 / substring fallback
                toks = re.findall(r"[A-Za-z0-9_]+", t)
                if toks:
                    fts_q = " ".join(f'"{tok}"*' for tok in toks[:6])
                    try:
                        rows = con.execute(
                            f"SELECT {cols} FROM nodes_fts nf JOIN nodes n ON n.id = nf.rowid JOIN files f ON f.id = n.file_id "
                            f"WHERE nodes_fts MATCH ?{where_extra} ORDER BY f.rel_path, n.start_line LIMIT ?",
                            [fts_q] + params + [limit],
                        ).fetchall()
                        if rows:
                            return [self._node_row_to_dict(r) for r in rows]
                    except sqlite3.OperationalError:
                        pass
                rows = con.execute(
                    f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id "
                    f"WHERE (lower(n.qualname) LIKE lower(?) OR lower(n.name) LIKE lower(?)){where_extra} "
                    f"ORDER BY f.rel_path, n.start_line LIMIT ?",
                    [f"%{t}%", f"%{t}%"] + params + [limit],
                ).fetchall()
                return [self._node_row_to_dict(r) for r in rows]

            where_sql = (" WHERE " + " AND ".join(conds)) if conds else ""
            rows = con.execute(
                f"SELECT {cols} FROM nodes n JOIN files f ON f.id = n.file_id{where_sql} "
                f"ORDER BY f.rel_path, n.start_line LIMIT ?",
                params + [limit],
            ).fetchall()
            return [self._node_row_to_dict(r) for r in rows]
        finally:
            con.close()

    def query_callers_if_warm(
        self,
        root_dir: str | Path,
        symbol: str,
        limit: int = 5,
    ) -> list[dict[str, Any]] | None:
        """Frozen Section 4.5 non-blocking warm caller lookup for contract/symbol read enrichment.

        Strictly checks `db_path.is_file()` + pooled RO session (NEVER creates, migrates, or builds a DB!).
        Uses watcher hot-noop fast check + get_fast_repo_fingerprint (`< 2 ms` warm).
        Returns `None` if DB is absent, unbuilt, wrong schema, or stale vs live file-level `repo_fp`;
        otherwise returns `[{"caller": str, "file": str, "line": int, "resolution_mode": str}, ...]`.
        """
        sym = str(symbol or "").strip()
        if not sym:
            return []
        limit = max(1, min(int(limit), 50))
        try:
            _repo_id, repo_root, db_path = self.db_path_for(root_dir)
            if not db_path.is_file():
                return None
            # Fast watcher validation avoiding redundant repo_meta + fingerprint work when watch is clean
            watch_verified = False
            ws = self._get_watch_state(repo_root, db_path)
            if (
                ws is not None
                and ws.get("cold_built")
                and ws.get("schema_version") == SCHEMA_VERSION
                and ws.get("graph_schema_version") == GRAPH_SCHEMA_VERSION
            ):
                delta = ace_common.get_dirty_paths(repo_root, int(ws.get("watch_gen") or 0), int(ws.get("head_gen") or 0), max_dirty=8)
                if delta.watch_active and delta.clean and self._db_stat_sig(db_path) == ws.get("db_stat_sig"):
                    muts = self._load_recent_mutations(int(ws.get("last_sync_ns") or 0), ace_common.norm_path_key(repo_root))
                    if not muts:
                        watch_verified = True

            with self._ro_session(repo_root, db_path) as con:
                if not watch_verified:
                    meta = dict(con.execute("SELECT key, value FROM repo_meta").fetchall())
                    if (
                        meta.get("cold_built") != "1"
                        or meta.get("schema_version") != SCHEMA_VERSION
                        or meta.get("graph_schema_version") != GRAPH_SCHEMA_VERSION
                    ):
                        return None
                    stored_fp = meta.get("repo_fp", "")
                    if not stored_fp:
                        return None
                    cur_fp, _ = ace_common.get_fast_repo_fingerprint(repo_root, skip_fn=ace_common.should_skip_dir)
                    if cur_fp != stored_fp:
                        return None
                    if meta.get("is_git") == "1":
                        stored_head = str(meta.get("last_head_sha", "") or "")[:12].lower()
                        cur_head = ace_common.read_git_head_fast(repo_root, short=True)
                        if stored_head and cur_head and cur_head != stored_head:
                            return None

                matched, _ = self._resolve_target_nodes(con, sym, "", repo_root)
                if not matched:
                    return []
                _, partners = self._expand_cpp_decl_def_partners(con, matched)
                pids = [int(r[0]) for r in partners]
                if not pids:
                    return []
                qm = ",".join("?" for _ in pids)
                rows = con.execute(
                    f"SELECT DISTINCT COALESCE(sn.qualname, '<file>'), sf.rel_path, e.line, e.resolution_mode, e.confidence "
                    f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                    f"WHERE e.dst_node_id IN ({qm}) "
                    f"AND e.kind IN ('CALLS','MIXIN_TARGETS','MIXIN_REGISTERS','WRITES_FIELD','RESETS_FIELD') "
                    f"ORDER BY e.confidence DESC, sf.rel_path, e.line LIMIT ?",
                    pids + [limit],
                ).fetchall()
                out: list[dict[str, Any]] = []
                seen: set[tuple[str, str, int]] = set()
                for caller_q, frel, ln, rmode, _conf in rows:
                    k = (str(caller_q), str(frel), int(ln))
                    if k in seen:
                        continue
                    seen.add(k)
                    out.append({
                        "caller": str(caller_q),
                        "file": str(frel),
                        "line": int(ln),
                        "resolution_mode": str(rmode),
                    })

                if len(out) < limit:
                    base_rows = con.execute(
                        f"SELECT DISTINCT dst_node_id FROM edges WHERE src_node_id IN ({qm}) AND kind='OVERRIDES' AND dst_node_id IS NOT NULL LIMIT 10",
                        pids,
                    ).fetchall()
                    base_ids = [int(r[0]) for r in base_rows if int(r[0]) not in set(pids)]
                    if base_ids:
                        qm_b = ",".join("?" for _ in base_ids)
                        p_rows = con.execute(
                            f"SELECT DISTINCT COALESCE(sn.qualname, '<file>'), sf.rel_path, e.line "
                            f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                            f"WHERE e.dst_node_id IN ({qm_b}) AND e.kind = 'CALLS' "
                            f"ORDER BY e.confidence DESC, sf.rel_path, e.line LIMIT ?",
                            base_ids + [limit - len(out)],
                        ).fetchall()
                        for caller_q, frel, ln in p_rows:
                            k = (str(caller_q), str(frel), int(ln))
                            if k not in seen and len(out) < limit:
                                seen.add(k)
                                out.append({
                                    "caller": str(caller_q),
                                    "file": str(frel),
                                    "line": int(ln),
                                    "resolution_mode": "ast_polymorphic",
                                })
                return out
        except Exception:
            return None

    def query_overrides(
        self,
        root_dir: str | Path,
        symbol: str,
        limit: int = 25,
    ) -> dict[str, Any]:
        """Frozen Section 4.5 structured override/implementation query.

        Returns:
          {
            "symbol": str,
            "overrides": [{"qualname": str, "file": str, "start_line": int, "end_line": int}],
            "implemented_by": [{"qualname": str, "file": str, "start_line": int, "end_line": int}],
          }
        """
        sym = str(symbol or "").strip()
        limit = max(1, min(int(limit), 200))
        if not sym:
            return {"symbol": sym, "overrides": [], "implemented_by": []}
        self.sync(root_dir)
        _, repo_root, db_path = self.db_path_for(root_dir)
        with self._ro_session(repo_root, db_path) as con:
            matched, _ = self._resolve_target_nodes(con, sym, "", repo_root)
            if not matched:
                return {"symbol": sym, "overrides": [], "implemented_by": []}
            primary, partners = self._expand_cpp_decl_def_partners(con, matched)
            pids = [int(r[0]) for r in partners]
            qm = ",".join("?" for _ in pids)
            is_type = primary[2] in ("class", "interface", "trait", "struct", "enum", "record", "mixin", "object", "impl")
            edge_kinds = "('INHERITS','IMPLEMENTS')" if is_type else "('OVERRIDES')"

            ov_rows = con.execute(
                f"SELECT DISTINCT dn.qualname, df.rel_path, dn.start_line, dn.end_line "
                f"FROM edges e JOIN nodes dn ON dn.id = e.dst_node_id JOIN files df ON df.id = dn.file_id "
                f"WHERE e.src_node_id IN ({qm}) AND e.kind IN {edge_kinds} "
                f"ORDER BY df.rel_path, dn.start_line LIMIT ?",
                pids + [limit],
            ).fetchall()
            impl_rows = con.execute(
                f"SELECT DISTINCT sn.qualname, sf.rel_path, sn.start_line, sn.end_line "
                f"FROM edges e JOIN nodes sn ON sn.id = e.src_node_id JOIN files sf ON sf.id = sn.file_id "
                f"WHERE e.dst_node_id IN ({qm}) AND e.kind IN {edge_kinds} "
                f"ORDER BY sf.rel_path, sn.start_line LIMIT ?",
                pids + [limit],
            ).fetchall()

            return {
                "symbol": str(primary[4]),
                "overrides": [
                    {"qualname": str(r[0]), "file": str(r[1]), "start_line": int(r[2]), "end_line": int(r[3])}
                    for r in ov_rows
                ],
                "implemented_by": [
                    {"qualname": str(r[0]), "file": str(r[1]), "start_line": int(r[2]), "end_line": int(r[3])}
                    for r in impl_rows
                ],
            }

    def query_callers(
        self,
        root_dir: str,
        target: str,
        depth: int = 1,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Structured reverse-caller query (depth 1..4) with polymorphic OVERRIDES expansion."""
        depth = max(1, min(int(depth), MAX_BFS_DEPTH))
        limit = max(1, min(int(limit), 500))
        self.sync(root_dir)
        _, repo_root, db_path = self.db_path_for(root_dir)
        with self._ro_session(repo_root, db_path) as con:
            matched, file_row = self._resolve_target_nodes(con, target, "", repo_root)
            resolved_out: list[dict[str, Any]] = []
            frontier_nids: set[int] = set()
            seen_nids: set[int] = set()
            callers_out: list[dict[str, Any]] = []
            seen_entries: set[tuple[str, int, str, str]] = set()
            truncated = False
            poly_base_map: dict[int, str] = {}

            if matched:
                _, partners = self._expand_cpp_decl_def_partners(con, matched)
                for r in partners:
                    nid = int(r[0])
                    frontier_nids.add(nid)
                    seen_nids.add(nid)
                    resolved_out.append({
                        "id": nid,
                        "file": str(r[12]),
                        "kind": str(r[2]),
                        "qualname": str(r[4]),
                        "start_line": int(r[8]),
                        "end_line": int(r[9]),
                    })
                # Identify base methods overridden by target for polymorphic caller expansion
                if frontier_nids:
                    qm_s = ",".join("?" for _ in frontier_nids)
                    for b_nid, b_q in con.execute(
                        f"SELECT DISTINCT dn.id, dn.qualname FROM edges e JOIN nodes dn ON dn.id = e.dst_node_id "
                        f"WHERE e.src_node_id IN ({qm_s}) AND e.kind = 'OVERRIDES' AND e.dst_node_id IS NOT NULL LIMIT 15",
                        list(frontier_nids),
                    ):
                        if int(b_nid) not in seen_nids:
                            poly_base_map[int(b_nid)] = str(b_q)
            elif file_row is not None:
                fid, rel, _, lang = file_row
                resolved_out.append({"file": str(rel), "lang": str(lang), "kind": "file"})
                for (nid,) in con.execute("SELECT id FROM nodes WHERE file_id=?", (fid,)):
                    frontier_nids.add(int(nid))
                    seen_nids.add(int(nid))
                # Also include file-level dependents (IMPORTS / JSON_CONFIGURES_SHADER / SHADER_BINDS)
                for srel, ln, ri in con.execute(
                    "SELECT f.rel_path, i.line, i.raw_import FROM imports i JOIN files f ON f.id = i.file_id "
                    "WHERE i.resolved_file_id=? ORDER BY f.rel_path, i.line LIMIT ?",
                    (fid, limit),
                ):
                    key = (str(srel), int(ln), "<file>", "IMPORTS")
                    if key not in seen_entries:
                        seen_entries.add(key)
                        callers_out.append({
                            "hop": 1, "file": str(srel), "line": int(ln), "symbol": "<file>",
                            "kind": "IMPORTS", "target_symbol": str(rel), "resolution_mode": "ast_import",
                            "confidence": 0.95, "is_test": False, "meta": {"raw_import": str(ri)},
                        })
                for srel, ln, ek, rmode, conf, mj, is_t in con.execute(
                    "SELECT sf.rel_path, e.line, e.kind, e.resolution_mode, e.confidence, e.meta_json, sf.is_test "
                    "FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    "WHERE e.dst_file_id=? AND e.kind IN ('JSON_CONFIGURES_SHADER','SHADER_BINDS','MIXIN_REGISTERS') "
                    "ORDER BY sf.rel_path, e.line LIMIT ?",
                    (fid, limit),
                ):
                    key = (str(srel), int(ln), "<file>", str(ek))
                    if key not in seen_entries and len(callers_out) < limit:
                        seen_entries.add(key)
                        callers_out.append({
                            "hop": 1, "file": str(srel), "line": int(ln), "symbol": "<file>",
                            "kind": str(ek), "target_symbol": str(rel), "resolution_mode": str(rmode),
                            "confidence": float(conf), "is_test": bool(is_t), "meta": self._parse_meta(mj),
                        })

            for hop in range(1, depth + 1):
                if not frontier_nids or len(callers_out) >= limit:
                    if frontier_nids and len(callers_out) >= limit:
                        truncated = True
                    break
                fl = list(frontier_nids)[:150]
                qm = ",".join("?" for _ in fl)
                rows = con.execute(
                    f"SELECT DISTINCT e.src_node_id, sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), "
                    f"e.kind, COALESCE(dn.qualname, e.raw_target), e.resolution_mode, e.confidence, sf.is_test, e.meta_json "
                    f"FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    f"LEFT JOIN nodes sn ON sn.id = e.src_node_id LEFT JOIN nodes dn ON dn.id = e.dst_node_id "
                    f"WHERE e.dst_node_id IN ({qm}) "
                    f"AND e.kind IN ('CALLS','MIXIN_TARGETS','MIXIN_REGISTERS','SHADER_BINDS','WRITES_FIELD','RESETS_FIELD') "
                    f"ORDER BY e.confidence DESC, sf.rel_path, e.line LIMIT ?",
                    fl + [limit + 1],
                ).fetchall()
                next_nids: set[int] = set()
                for snid, srel, ln, sq, ek, dq, rmode, conf, is_t, mj in rows:
                    key = (str(srel), int(ln), str(sq), str(ek))
                    if key in seen_entries:
                        continue
                    if len(callers_out) >= limit:
                        truncated = True
                        break
                    seen_entries.add(key)
                    callers_out.append({
                        "hop": hop,
                        "file": str(srel),
                        "line": int(ln),
                        "symbol": str(sq),
                        "kind": str(ek),
                        "target_symbol": str(dq),
                        "resolution_mode": str(rmode),
                        "confidence": float(conf),
                        "is_test": bool(is_t),
                        "meta": self._parse_meta(mj),
                    })
                    if snid is not None and int(snid) not in seen_nids:
                        seen_nids.add(int(snid))
                        next_nids.add(int(snid))
                # Polymorphic callers via overridden base method(s) at hop 1
                if hop == 1 and poly_base_map and len(callers_out) < limit:
                    b_ids = list(poly_base_map.keys())
                    qm_b = ",".join("?" for _ in b_ids)
                    p_rows = con.execute(
                        f"SELECT DISTINCT e.src_node_id, sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), "
                        f"e.dst_node_id, e.confidence, sf.is_test "
                        f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                        f"WHERE e.dst_node_id IN ({qm_b}) AND e.kind = 'CALLS' "
                        f"ORDER BY e.confidence DESC, sf.rel_path, e.line LIMIT ?",
                        b_ids + [limit - len(callers_out) + 1],
                    ).fetchall()
                    for snid, srel, ln, sq, b_dnid, conf, is_t in p_rows:
                        key = (str(srel), int(ln), str(sq), "CALLS")
                        if key in seen_entries:
                            continue
                        if len(callers_out) >= limit:
                            truncated = True
                            break
                        seen_entries.add(key)
                        via_q = poly_base_map.get(int(b_dnid), "")
                        callers_out.append({
                            "hop": 1,
                            "file": str(srel),
                            "line": int(ln),
                            "symbol": str(sq),
                            "kind": "CALLS",
                            "target_symbol": via_q,
                            "resolution_mode": "ast_polymorphic",
                            "confidence": round(min(float(conf), 0.90), 2),
                            "is_test": bool(is_t),
                            "meta": {"via_base": via_q},
                        })
                        if snid is not None and int(snid) not in seen_nids:
                            seen_nids.add(int(snid))
                            next_nids.add(int(snid))
                frontier_nids = next_nids

            return {
                "target": target,
                "resolved": resolved_out,
                "depth": depth,
                "callers": callers_out,
                "count": len(callers_out),
                "truncated": truncated,
                "resolution_mode": "static_ast_only",
            }

    def query_callees(
        self,
        root_dir: str,
        target: str,
        depth: int = 1,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Structured forward-callee query (depth 1..4) returning plain dicts."""
        depth = max(1, min(int(depth), MAX_BFS_DEPTH))
        limit = max(1, min(int(limit), 500))
        self.sync(root_dir)
        _, repo_root, db_path = self.db_path_for(root_dir)
        with self._ro_session(repo_root, db_path) as con:
            matched, file_row = self._resolve_target_nodes(con, target, "", repo_root)
            resolved_out: list[dict[str, Any]] = []
            frontier_nids: set[int] = set()
            seen_nids: set[int] = set()
            callees_out: list[dict[str, Any]] = []
            seen_entries: set[tuple[str, int, str, str]] = set()
            truncated = False

            if matched:
                _, partners = self._expand_cpp_decl_def_partners(con, matched)
                for r in partners:
                    nid = int(r[0])
                    frontier_nids.add(nid)
                    seen_nids.add(nid)
                    resolved_out.append({
                        "id": nid,
                        "file": str(r[12]),
                        "kind": str(r[2]),
                        "qualname": str(r[4]),
                        "start_line": int(r[8]),
                        "end_line": int(r[9]),
                    })
            elif file_row is not None:
                fid, rel, _, lang = file_row
                resolved_out.append({"file": str(rel), "lang": str(lang), "kind": "file"})
                for (nid,) in con.execute("SELECT id FROM nodes WHERE file_id=?", (fid,)):
                    frontier_nids.add(int(nid))
                    seen_nids.add(int(nid))
                # File-level outgoing edges (e.g. JSON_CONFIGURES_SHADER, MIXIN_REGISTERS)
                for ln, drel, ek, rt, rmode, conf, mj in con.execute(
                    "SELECT e.line, COALESCE(df.rel_path, '<unresolved>'), e.kind, e.raw_target, e.resolution_mode, e.confidence, e.meta_json "
                    "FROM edges e LEFT JOIN files df ON df.id = e.dst_file_id "
                    "WHERE e.src_file_id=? AND e.src_node_id IS NULL ORDER BY e.line LIMIT ?",
                    (fid, limit),
                ):
                    key = (str(rel), int(ln), str(rt), str(ek))
                    if key not in seen_entries:
                        seen_entries.add(key)
                        callees_out.append({
                            "hop": 1, "src_file": str(rel), "src_line": int(ln), "src_symbol": "<file>",
                            "dst_file": str(drel), "dst_line": 0, "dst_symbol": str(rt),
                            "kind": str(ek), "raw_target": str(rt), "resolution_mode": str(rmode),
                            "confidence": float(conf), "meta": self._parse_meta(mj),
                        })

            for hop in range(1, depth + 1):
                if not frontier_nids or len(callees_out) >= limit:
                    if frontier_nids and len(callees_out) >= limit:
                        truncated = True
                    break
                fl = list(frontier_nids)[:150]
                qm = ",".join("?" for _ in fl)
                rows = con.execute(
                    f"SELECT DISTINCT e.dst_node_id, sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), "
                    f"COALESCE(df.rel_path, '<external>'), COALESCE(dn.start_line, 0), "
                    f"COALESCE(dn.qualname, CASE WHEN e.receiver != '' THEN e.receiver || '.' || e.raw_target ELSE e.raw_target END), "
                    f"e.kind, e.raw_target, e.resolution_mode, e.confidence, e.meta_json "
                    f"FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    f"LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                    f"LEFT JOIN nodes dn ON dn.id = e.dst_node_id LEFT JOIN files df ON df.id = e.dst_file_id "
                    f"WHERE e.src_node_id IN ({qm}) "
                    f"AND e.kind IN ('CALLS','MIXIN_TARGETS','MIXIN_REGISTERS','SHADER_BINDS','JSON_CONFIGURES_SHADER','WRITES_FIELD','RESETS_FIELD') "
                    f"ORDER BY e.confidence DESC, sf.rel_path, e.line LIMIT ?",
                    fl + [limit + 1],
                ).fetchall()
                next_nids: set[int] = set()
                for dnid, srel, sln, sq, drel, dln, dq, ek, rt, rmode, conf, mj in rows:
                    key = (str(srel), int(sln), str(dq), str(ek))
                    if key in seen_entries:
                        continue
                    if len(callees_out) >= limit:
                        truncated = True
                        break
                    seen_entries.add(key)
                    callees_out.append({
                        "hop": hop,
                        "src_file": str(srel),
                        "src_line": int(sln),
                        "src_symbol": str(sq),
                        "dst_file": str(drel),
                        "dst_line": int(dln),
                        "dst_symbol": str(dq),
                        "kind": str(ek),
                        "raw_target": str(rt),
                        "resolution_mode": str(rmode),
                        "confidence": float(conf),
                        "meta": self._parse_meta(mj),
                    })
                    if dnid is not None and int(dnid) not in seen_nids:
                        seen_nids.add(int(dnid))
                        next_nids.add(int(dnid))
                frontier_nids = next_nids

            return {
                "target": target,
                "resolved": resolved_out,
                "depth": depth,
                "callees": callees_out,
                "count": len(callees_out),
                "truncated": truncated,
                "resolution_mode": "static_ast_only",
            }

    def query_impact(
        self,
        root_dir: str,
        target: str,
        depth: int = 2,
        limit: int = 120,
    ) -> dict[str, Any]:
        """Structured reverse-BFS blast radius analysis returning plain JSON-serializable dicts."""
        depth = max(1, min(int(depth), MAX_BFS_DEPTH))
        limit = max(1, min(int(limit), 500))
        self.sync(root_dir)
        _, repo_root, db_path = self.db_path_for(root_dir)
        con = self._open_db_ro(db_path)
        try:
            matched_nodes, file_row = self._resolve_target_nodes(con, target, "", repo_root)
            seed_nids: set[int] = set()
            seed_fids: set[int] = set()
            seed_names: set[str] = set()
            label = target

            if matched_nodes:
                primary, partners = self._expand_cpp_decl_def_partners(con, matched_nodes)
                label = f"{primary[4]} ({primary[12]})"
                for r in partners:
                    seed_nids.add(int(r[0]))
                    seed_fids.add(int(r[1]))
                    seed_names.add(str(r[3]))
            elif file_row is not None:
                fid, rel, _, _ = file_row
                label = str(rel)
                seed_fids.add(int(fid))
                for nid, nm in con.execute("SELECT id, name FROM nodes WHERE file_id=?", (fid,)):
                    seed_nids.add(int(nid))
                    seed_names.add(str(nm))
            else:
                return {
                    "target": target, "label": target, "found": False, "depth": depth,
                    "impacted_nodes": [], "impacted_files": [], "affected_tests": [],
                    "counts": {"nodes": 0, "files": 0, "tests": 0},
                    "truncated": False, "resolution_mode": "static_ast_only",
                }

            visited_nodes: dict[int, tuple[int, str, str, int, str]] = {}
            visited_files: dict[int, tuple[int, str, set[str]]] = {}
            test_files: set[str] = set()
            frontier_nids = set(seed_nids)
            frontier_fids = set(seed_fids)
            truncated = False
            bfs_cap = max(MAX_BFS_NODES, limit)

            if seed_nids:
                qm = ",".join("?" for _ in seed_nids)
                for ov_nid, ov_fid, ov_q, ov_rel, ov_ln in con.execute(
                    f"SELECT DISTINCT sn.id, sn.file_id, sn.qualname, sf.rel_path, sn.start_line "
                    f"FROM edges e JOIN nodes sn ON sn.id = e.src_node_id JOIN files sf ON sf.id = sn.file_id "
                    f"WHERE e.dst_node_id IN ({qm}) AND e.kind = 'OVERRIDES' LIMIT 60",
                    list(seed_nids),
                ):
                    if int(ov_nid) not in seed_nids:
                        frontier_nids.add(int(ov_nid))
                        visited_nodes[int(ov_nid)] = (1, str(ov_q), str(ov_rel), int(ov_ln), "OVERRIDES")
                        visited_files.setdefault(int(ov_fid), (1, str(ov_rel), set()))[2].add("OVERRIDES")
                for p_nid, _, p_nm in con.execute(
                    f"SELECT parent_node_id, file_id, name FROM nodes WHERE id IN ({qm}) AND parent_node_id IS NOT NULL",
                    list(seed_nids),
                ):
                    for (sub_id,) in con.execute(
                        "SELECT src_node_id FROM edges WHERE dst_node_id=? AND kind IN ('INHERITS','IMPLEMENTS') LIMIT 40",
                        (p_nid,),
                    ):
                        for ov_nid, ov_fid, ov_q, ov_rel, ov_ln in con.execute(
                            "SELECT n.id, n.file_id, n.qualname, f.rel_path, n.start_line FROM nodes n JOIN files f ON f.id = n.file_id "
                            "WHERE n.parent_node_id=? AND n.name=?",
                            (sub_id, p_nm),
                        ):
                            if int(ov_nid) not in seed_nids and int(ov_nid) not in visited_nodes:
                                frontier_nids.add(int(ov_nid))
                                visited_nodes[int(ov_nid)] = (1, str(ov_q), str(ov_rel), int(ov_ln), "OVERRIDES")
                                visited_files.setdefault(int(ov_fid), (1, str(ov_rel), set()))[2].add("OVERRIDES")

            for hop in range(1, depth + 1):
                if len(visited_nodes) >= bfs_cap or (not frontier_nids and not frontier_fids):
                    if len(visited_nodes) >= bfs_cap:
                        truncated = True
                    break
                next_nids: set[int] = set()
                next_fids: set[int] = set()

                if frontier_nids:
                    fl = list(frontier_nids)[:150]
                    qm = ",".join("?" for _ in fl)
                    for snid, sfid, ek, ln, sq, srel, is_t in con.execute(
                        f"SELECT e.src_node_id, e.src_file_id, e.kind, e.line, COALESCE(sn.qualname, '<file>'), sf.rel_path, sf.is_test "
                        f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                        f"WHERE e.dst_node_id IN ({qm}) "
                        f"AND e.kind IN ('CALLS','OVERRIDES','INHERITS','IMPLEMENTS','MIXIN_TARGETS','MIXIN_REGISTERS','SHADER_BINDS','WRITES_FIELD','RESETS_FIELD') "
                        f"LIMIT {bfs_cap}",
                        fl,
                    ):
                        if is_t:
                            test_files.add(str(srel))
                        if int(sfid) not in seed_fids:
                            visited_files.setdefault(int(sfid), (hop, str(srel), set()))[2].add(str(ek))
                            next_fids.add(int(sfid))
                        if snid is not None and int(snid) not in seed_nids and int(snid) not in visited_nodes:
                            visited_nodes[int(snid)] = (hop, str(sq), str(srel), int(ln), str(ek))
                            next_nids.add(int(snid))
                            if len(visited_nodes) >= bfs_cap:
                                truncated = True
                                break

                if frontier_fids and not truncated:
                    fl = list(frontier_fids)[:120]
                    qm = ",".join("?" for _ in fl)
                    for snid, sfid, ek, ln, sq, srel, is_t in con.execute(
                        f"SELECT e.src_node_id, e.src_file_id, e.kind, e.line, COALESCE(sn.qualname, '<file>'), sf.rel_path, sf.is_test "
                        f"FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                        f"WHERE e.dst_file_id IN ({qm}) AND e.kind IN ('SHADER_BINDS','JSON_CONFIGURES_SHADER','MIXIN_REGISTERS','TESTS','MIXIN_TARGETS') LIMIT {bfs_cap}",
                        fl,
                    ):
                        if is_t or ek == "TESTS":
                            test_files.add(str(srel))
                        if int(sfid) not in seed_fids:
                            visited_files.setdefault(int(sfid), (hop, str(srel), set()))[2].add(str(ek))
                            next_fids.add(int(sfid))
                        if snid is not None and int(snid) not in visited_nodes and int(snid) not in seed_nids and len(visited_nodes) < bfs_cap:
                            visited_nodes[int(snid)] = (hop, str(sq), str(srel), int(ln), str(ek))
                            next_nids.add(int(snid))

                    for sfid, srel, is_t in con.execute(
                        f"SELECT DISTINCT f.id, f.rel_path, f.is_test FROM imports i JOIN files f ON f.id = i.file_id "
                        f"WHERE i.resolved_file_id IN ({qm}) LIMIT {bfs_cap}",
                        fl,
                    ):
                        if is_t:
                            test_files.add(str(srel))
                        if int(sfid) not in seed_fids and int(sfid) not in visited_files:
                            visited_files[int(sfid)] = (hop, str(srel), {"IMPORTS"})
                            next_fids.add(int(sfid))

                frontier_nids = next_nids
                frontier_fids = next_fids

            all_fids = list(seed_fids | set(visited_files.keys()))[:250]
            if all_fids:
                qm = ",".join("?" for _ in all_fids)
                for (trel,) in con.execute(
                    f"SELECT DISTINCT sf.rel_path FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    f"WHERE e.dst_file_id IN ({qm}) AND (e.kind='TESTS' OR sf.is_test=1) LIMIT 60",
                    all_fids,
                ):
                    test_files.add(str(trel))

            imp_nodes = [
                {"hop": h, "file": rel, "line": ln, "symbol": q, "edge_kind": ek}
                for (h, q, rel, ln, ek) in sorted(visited_nodes.values(), key=lambda x: (x[0], x[2], x[3]))[:limit]
            ]
            imp_files = [
                {"hop": h, "file": rel, "edge_kinds": sorted(ks)}
                for (h, rel, ks) in sorted(visited_files.values(), key=lambda x: (x[0], x[1]))[:limit]
            ]
            return {
                "target": target,
                "label": label,
                "found": True,
                "depth": depth,
                "impacted_nodes": imp_nodes,
                "impacted_files": imp_files,
                "affected_tests": sorted(test_files)[:limit],
                "counts": {
                    "nodes": len(visited_nodes),
                    "files": len(visited_files),
                    "tests": len(test_files),
                },
                "truncated": truncated or len(visited_nodes) > limit or len(visited_files) > limit,
                "resolution_mode": "static_ast_only",
            }
        finally:
            con.close()

    def query_mixins(
        self,
        root_dir: str,
        target: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Structured Mixin hooks (MIXIN_TARGETS) & JSON registrations (MIXIN_REGISTERS)."""
        limit = max(1, min(int(limit), 500))
        self.sync(root_dir)
        _, _, db_path = self.db_path_for(root_dir)
        con = self._open_db_ro(db_path)
        try:
            t = (target or "").strip()
            if t:
                pat = f"%{t}%"
                rows = con.execute(
                    "SELECT e.kind, sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), "
                    "e.receiver, e.raw_target, COALESCE(df.rel_path, ''), COALESCE(dn.qualname, ''), e.confidence, e.meta_json "
                    "FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    "LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                    "LEFT JOIN nodes dn ON dn.id = e.dst_node_id LEFT JOIN files df ON df.id = e.dst_file_id "
                    "WHERE e.kind IN ('MIXIN_TARGETS','MIXIN_REGISTERS') "
                    "AND (lower(e.raw_target) LIKE lower(?) OR lower(e.receiver) LIKE lower(?) "
                    "  OR lower(COALESCE(sn.qualname,'')) LIKE lower(?) OR lower(sf.rel_path) LIKE lower(?) "
                    "  OR lower(COALESCE(dn.qualname,'')) LIKE lower(?) OR lower(COALESCE(df.rel_path,'')) LIKE lower(?)) "
                    "ORDER BY e.kind, sf.rel_path, e.line LIMIT ?",
                    (pat, pat, pat, pat, pat, pat, limit),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT e.kind, sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), "
                    "e.receiver, e.raw_target, COALESCE(df.rel_path, ''), COALESCE(dn.qualname, ''), e.confidence, e.meta_json "
                    "FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                    "LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                    "LEFT JOIN nodes dn ON dn.id = e.dst_node_id LEFT JOIN files df ON df.id = e.dst_file_id "
                    "WHERE e.kind IN ('MIXIN_TARGETS','MIXIN_REGISTERS') "
                    "ORDER BY e.kind, sf.rel_path, e.line LIMIT ?",
                    (limit,),
                ).fetchall()
            return [
                {
                    "kind": str(r[0]),
                    "file": str(r[1]),
                    "line": int(r[2]),
                    "src_symbol": str(r[3]),
                    "target_class": str(r[4]),
                    "target_member": str(r[5]),
                    "dst_file": str(r[6]),
                    "dst_symbol": str(r[7]),
                    "confidence": float(r[8]),
                    "meta": self._parse_meta(r[9]),
                }
                for r in rows
            ]
        finally:
            con.close()

    def query_shaders(
        self,
        root_dir: str,
        target: str = "",
        limit: int = 150,
    ) -> dict[str, Any]:
        """Structured shader dependency graph: active #include callers, GLSL call sites with arity, and JSON_CONFIGURES_SHADER links."""
        limit = max(1, min(int(limit), 500))
        self.sync(root_dir)
        _, _, db_path = self.db_path_for(root_dir)
        con = self._open_db_ro(db_path)
        try:
            t = (target or "").strip()
            t_low = t.replace("\\", "/").lower()

            matched_shader_fids: set[int] = set()
            matched_shader_files: list[str] = []
            matched_fn_ids: set[int] = set()
            functions_out: list[dict[str, Any]] = []

            if t:
                # 1. Check matching shader files (exact basename/suffix prioritized over substring)
                all_sh = con.execute("SELECT id, rel_path FROM files WHERE lang='glsl' ORDER BY rel_path").fetchall()
                exact_sh = [
                    (int(fid), str(rel))
                    for fid, rel in all_sh
                    if str(rel).lower() == t_low
                    or ("/" + str(rel).lower()).endswith("/" + t_low)
                    or os.path.basename(str(rel).lower()) == t_low
                ]
                if not exact_sh:
                    exact_sh = [(int(fid), str(rel)) for fid, rel in all_sh if t_low in str(rel).lower()]
                for fid, rel in exact_sh:
                    matched_shader_fids.add(fid)
                    matched_shader_files.append(rel)

                # 2. Check matching GLSL functions (by name OR defined in matched shader files)
                if matched_shader_fids:
                    qm = ",".join("?" for _ in matched_shader_fids)
                    fn_rows = con.execute(
                        f"SELECT n.id, f.rel_path, n.name, n.signature, n.start_line, n.end_line, n.meta_json "
                        f"FROM nodes n JOIN files f ON f.id = n.file_id "
                        f"WHERE f.lang='glsl' AND n.kind='function' AND (n.file_id IN ({qm}) OR lower(n.name)=lower(?)) "
                        f"ORDER BY f.rel_path, n.start_line LIMIT ?",
                        list(matched_shader_fids) + [t, limit],
                    ).fetchall()
                else:
                    fn_rows = con.execute(
                        "SELECT n.id, f.rel_path, n.name, n.signature, n.start_line, n.end_line, n.meta_json "
                        "FROM nodes n JOIN files f ON f.id = n.file_id "
                        "WHERE f.lang='glsl' AND n.kind='function' AND lower(n.name) LIKE lower(?) "
                        "ORDER BY f.rel_path, n.start_line LIMIT ?",
                        (f"%{t}%", limit),
                    ).fetchall()
                for nid, rel, nm, sig, sl, el, mj in fn_rows:
                    matched_fn_ids.add(int(nid))
                    meta = self._parse_meta(mj)
                    functions_out.append({
                        "file": str(rel),
                        "name": str(nm),
                        "signature": str(sig),
                        "start_line": int(sl),
                        "end_line": int(el),
                        "arity": meta.get("arity"),
                    })
                    if not matched_shader_fids:
                        # Add defining shader file for function targets like `fog_distance`
                        for (dfid,) in con.execute("SELECT file_id FROM nodes WHERE id=?", (nid,)):
                            matched_shader_fids.add(int(dfid))
                            if str(rel) not in matched_shader_files:
                                matched_shader_files.append(str(rel))

                # 3. Active #include callers (0 disk reads: delimiter stored in imports.alias!)
                includes_out: list[dict[str, Any]] = []
                includer_fids: set[int] = set()
                if matched_shader_fids:
                    qm = ",".join("?" for _ in matched_shader_fids)
                    inc_rows = con.execute(
                        f"SELECT sf.id, sf.rel_path, i.line, i.raw_import, COALESCE(rf.rel_path, ''), COALESCE(i.alias, '') "
                        f"FROM imports i JOIN files sf ON sf.id = i.file_id LEFT JOIN files rf ON rf.id = i.resolved_file_id "
                        f"WHERE sf.lang='glsl' AND (i.resolved_file_id IN ({qm}) OR i.file_id IN ({qm})) "
                        f"ORDER BY sf.rel_path, i.line",
                        list(matched_shader_fids) + list(matched_shader_fids),
                    ).fetchall()
                else:
                    inc_rows = con.execute(
                        "SELECT sf.id, sf.rel_path, i.line, i.raw_import, COALESCE(rf.rel_path, ''), COALESCE(i.alias, '') "
                        "FROM imports i JOIN files sf ON sf.id = i.file_id LEFT JOIN files rf ON rf.id = i.resolved_file_id "
                        "WHERE sf.lang='glsl' AND lower(i.raw_import) LIKE lower(?) ORDER BY sf.rel_path, i.line",
                        (f"%{t}%",),
                    ).fetchall()
                includer_only_rows = []
                for sfid, srel, ln, ri, rrel, ialias in inc_rows:
                    # When target is a file (e.g. fog.glsl), `includes` are files that include IT (sfid not in matched_shader_fids or resolved to target)
                    if not matched_shader_fids or (int(sfid) not in matched_shader_fids):
                        includer_fids.add(int(sfid))
                        includer_only_rows.append((srel, ln, ri, rrel, ialias))
                delim_counts = {"quote": 0, "angle": 0}
                angle_includes: list[str] = []
                for srel, ln, ri, rrel, ialias in includer_only_rows:
                    style = "angle" if str(ialias).strip().lower() == "angle" else "quote"
                    if style == "angle":
                        angle_includes.append(f"{srel}:L{ln}")
                    delim_counts[style] += 1
                for srel, ln, ri, rrel, ialias in includer_only_rows[:limit]:
                    style = "angle" if str(ialias).strip().lower() == "angle" else "quote"
                    includes_out.append({
                        "src_file": str(srel),
                        "line": int(ln),
                        "raw_import": str(ri),
                        "resolved_file": str(rrel),
                        "delimiter": style,
                    })

                # 4. GLSL function call sites with arity
                call_sites_out: list[dict[str, Any]] = []
                if matched_fn_ids:
                    qm = ",".join("?" for _ in matched_fn_ids)
                    cs_rows = con.execute(
                        f"SELECT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.raw_target, "
                        f"COALESCE(df.rel_path, ''), e.confidence, e.meta_json "
                        f"FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                        f"LEFT JOIN nodes sn ON sn.id = e.src_node_id LEFT JOIN files df ON df.id = e.dst_file_id "
                        f"WHERE sf.lang='glsl' AND e.kind='CALLS' AND (e.dst_node_id IN ({qm}) OR lower(e.raw_target)=lower(?)) "
                        f"ORDER BY sf.rel_path, e.line LIMIT ?",
                        list(matched_fn_ids) + [t, limit],
                    ).fetchall()
                else:
                    cs_rows = con.execute(
                        "SELECT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.raw_target, "
                        "COALESCE(df.rel_path, ''), e.confidence, e.meta_json "
                        "FROM edges e JOIN files sf ON sf.id = e.src_file_id "
                        "LEFT JOIN nodes sn ON sn.id = e.src_node_id LEFT JOIN files df ON df.id = e.dst_file_id "
                        "WHERE sf.lang='glsl' AND e.kind='CALLS' AND lower(e.raw_target) LIKE lower(?) "
                        "ORDER BY sf.rel_path, e.line LIMIT ?",
                        (f"%{t}%", limit),
                    ).fetchall()
                for srel, ln, caller, callee, drel, conf, mj in cs_rows:
                    meta = self._parse_meta(mj)
                    call_sites_out.append({
                        "file": str(srel),
                        "line": int(ln),
                        "caller": str(caller),
                        "callee": str(callee),
                        "dst_file": str(drel),
                        "arity": meta.get("arity"),
                        "confidence": float(conf),
                        "meta": meta,
                    })

                # 5. JSON_CONFIGURES_SHADER links (direct AND transitive via #include!)
                relevant_shader_fids = matched_shader_fids | includer_fids
                json_configs_out: list[dict[str, Any]] = []
                unique_jsons: set[str] = set()
                if relevant_shader_fids:
                    qm = ",".join("?" for _ in relevant_shader_fids)
                    jc_rows = con.execute(
                        f"SELECT jf.rel_path, e.line, e.receiver, e.raw_target, e.dst_file_id, COALESCE(df.rel_path, ''), e.meta_json "
                        f"FROM edges e JOIN files jf ON jf.id = e.src_file_id LEFT JOIN files df ON df.id = e.dst_file_id "
                        f"WHERE e.kind='JSON_CONFIGURES_SHADER' AND e.dst_file_id IN ({qm}) "
                        f"ORDER BY jf.rel_path, e.line",
                        list(relevant_shader_fids),
                    ).fetchall()
                else:
                    jc_rows = con.execute(
                        "SELECT jf.rel_path, e.line, e.receiver, e.raw_target, e.dst_file_id, COALESCE(df.rel_path, ''), e.meta_json "
                        "FROM edges e JOIN files jf ON jf.id = e.src_file_id LEFT JOIN files df ON df.id = e.dst_file_id "
                        "WHERE e.kind='JSON_CONFIGURES_SHADER' AND (lower(jf.rel_path) LIKE lower(?) OR lower(e.raw_target) LIKE lower(?)) "
                        "ORDER BY jf.rel_path, e.line",
                        (f"%{t}%", f"%{t}%"),
                    ).fetchall()
                for jrel, ln, stage, rref, dfid, drel, mj in jc_rows:
                    unique_jsons.add(str(jrel))
                    if len(json_configs_out) < limit:
                        meta = self._parse_meta(mj)
                        json_configs_out.append({
                            "json_file": str(jrel),
                            "line": int(ln),
                            "stage": str(meta.get("stage") or stage),
                            "raw_ref": str(meta.get("raw_ref") or rref),
                            "shader_file": str(drel),
                            "via_include": (dfid is not None and int(dfid) not in matched_shader_fids),
                            "has_push_constants": bool(meta.get("has_push_constants", False)),
                            "has_manual_ubos": bool(meta.get("has_manual_ubos", False)),
                            "meta": meta,
                        })

                # 6. SHADER_BINDS
                sb_rows = con.execute(
                    "SELECT sf.rel_path, e.line, e.raw_target, COALESCE(df.rel_path, ''), e.resolution_mode, e.meta_json "
                    "FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN files df ON df.id = e.dst_file_id "
                    "WHERE e.kind='SHADER_BINDS' AND (lower(sf.rel_path) LIKE lower(?) OR lower(COALESCE(df.rel_path,'')) LIKE lower(?) OR lower(e.raw_target) LIKE lower(?)) "
                    "ORDER BY sf.rel_path, e.line LIMIT ?",
                    (f"%{t}%", f"%{t}%", f"%{t}%", limit),
                ).fetchall()
                shader_binds_out = [
                    {"file": str(r[0]), "line": int(r[1]), "raw_target": str(r[2]), "dst_file": str(r[3]), "resolution_mode": str(r[4]), "meta": self._parse_meta(r[5])}
                    for r in sb_rows
                ]

                return {
                    "target": t,
                    "matched_shader_files": matched_shader_files,
                    "functions": functions_out,
                    "includes": includes_out,
                    "call_sites": call_sites_out,
                    "json_configs": json_configs_out,
                    "unique_json_files": sorted(unique_jsons),
                    "shader_binds": shader_binds_out,
                    "counts": {
                        "active_includes": len(includer_only_rows),
                        "unique_includers": len(includer_fids),
                        "include_delimiters": delim_counts,
                        "angle_includes": angle_includes[:15],
                        "call_sites": len(call_sites_out),
                        "json_links": len(jc_rows),
                        "unique_json_configs": len(unique_jsons),
                        "shader_binds": len(shader_binds_out),
                    },
                }

            # Repo-wide shader overview (target == "")
            inc_total = int(con.execute("SELECT COUNT(*) FROM imports i JOIN files f ON f.id=i.file_id WHERE f.lang='glsl'").fetchone()[0])
            jc_total = int(con.execute("SELECT COUNT(*) FROM edges WHERE kind='JSON_CONFIGURES_SHADER'").fetchone()[0])
            jc_unique = int(con.execute("SELECT COUNT(DISTINCT src_file_id) FROM edges WHERE kind='JSON_CONFIGURES_SHADER'").fetchone()[0])
            cs_total = int(con.execute("SELECT COUNT(*) FROM edges e JOIN files f ON f.id=e.src_file_id WHERE f.lang='glsl' AND e.kind='CALLS'").fetchone()[0])
            sb_total = int(con.execute("SELECT COUNT(*) FROM edges WHERE kind='SHADER_BINDS'").fetchone()[0])

            inc_rows = con.execute(
                "SELECT sf.rel_path, i.line, i.raw_import, COALESCE(rf.rel_path, ''), COALESCE(i.alias, '') "
                "FROM imports i JOIN files sf ON sf.id = i.file_id LEFT JOIN files rf ON rf.id = i.resolved_file_id "
                "WHERE sf.lang='glsl' ORDER BY sf.rel_path, i.line LIMIT ?",
                (limit,),
            ).fetchall()
            jc_rows = con.execute(
                "SELECT jf.rel_path, e.line, e.receiver, e.raw_target, COALESCE(df.rel_path, ''), e.meta_json "
                "FROM edges e JOIN files jf ON jf.id = e.src_file_id LEFT JOIN files df ON df.id = e.dst_file_id "
                "WHERE e.kind='JSON_CONFIGURES_SHADER' ORDER BY jf.rel_path, e.line LIMIT ?",
                (limit,),
            ).fetchall()
            cs_rows = con.execute(
                "SELECT sf.rel_path, e.line, COALESCE(sn.qualname, '<file>'), e.raw_target, COALESCE(df.rel_path, ''), e.confidence, e.meta_json "
                "FROM edges e JOIN files sf ON sf.id = e.src_file_id LEFT JOIN nodes sn ON sn.id = e.src_node_id "
                "LEFT JOIN files df ON df.id = e.dst_file_id WHERE sf.lang='glsl' AND e.kind='CALLS' "
                "ORDER BY sf.rel_path, e.line LIMIT ?",
                (limit,),
            ).fetchall()
            return {
                "target": "",
                "matched_shader_files": [r[0] for r in con.execute("SELECT rel_path FROM files WHERE lang='glsl' ORDER BY rel_path LIMIT ?", (limit,)).fetchall()],
                "includes": [
                    {
                        "src_file": str(r[0]),
                        "line": int(r[1]),
                        "raw_import": str(r[2]),
                        "resolved_file": str(r[3]),
                        "delimiter": ("angle" if str(r[4]).strip().lower() == "angle" else "quote"),
                    }
                    for r in inc_rows
                ],
                "call_sites": [
                    {
                        "file": str(r[0]), "line": int(r[1]), "caller": str(r[2]), "callee": str(r[3]),
                        "dst_file": str(r[4]), "arity": self._parse_meta(r[6]).get("arity"), "confidence": float(r[5]),
                        "meta": self._parse_meta(r[6]),
                    }
                    for r in cs_rows
                ],
                "json_configs": [
                    {
                        "json_file": str(r[0]), "line": int(r[1]), "stage": str(self._parse_meta(r[5]).get("stage") or r[2]),
                        "raw_ref": str(self._parse_meta(r[5]).get("raw_ref") or r[3]), "shader_file": str(r[4]),
                        "via_include": False,
                        "has_push_constants": bool(self._parse_meta(r[5]).get("has_push_constants", False)),
                        "has_manual_ubos": bool(self._parse_meta(r[5]).get("has_manual_ubos", False)),
                        "meta": self._parse_meta(r[5]),
                    }
                    for r in jc_rows
                ],
                "counts": {
                    "active_includes": inc_total,
                    "call_sites": cs_total,
                    "json_links": jc_total,
                    "unique_json_configs": jc_unique,
                    "shader_binds": sb_total,
                },
            }
        finally:
            con.close()

    def query_json_configs(
        self,
        root_dir: str,
        target: str = "",
        key_filter: str = "",
        limit: int = 120,
    ) -> list[dict[str, Any]]:
        """Structured query over indexed JSON configs (shader descriptors, mixin configs, manifests)."""
        limit = max(1, min(int(limit), 500))
        self.sync(root_dir)
        _, _, db_path = self.db_path_for(root_dir)
        con = self._open_db_ro(db_path)
        try:
            jfiles = con.execute("SELECT id, rel_path FROM files WHERE lang='json' ORDER BY rel_path").fetchall()
            if not jfiles:
                return []
            jfids = [int(r[0]) for r in jfiles]
            qm = ",".join("?" for _ in jfids)

            keys_by_fid: dict[int, list[str]] = collections.defaultdict(list)
            for fid, kn in con.execute(
                f"SELECT file_id, name FROM nodes WHERE file_id IN ({qm}) AND kind='key' ORDER BY start_line",
                jfids,
            ):
                keys_by_fid[int(fid)].append(str(kn))

            shader_by_fid: dict[int, list[dict[str, Any]]] = collections.defaultdict(list)
            mixin_by_fid: dict[int, list[dict[str, Any]]] = collections.defaultdict(list)
            for sfid, ek, rt, recv, drel, dsym, mj in con.execute(
                f"SELECT e.src_file_id, e.kind, e.raw_target, e.receiver, COALESCE(df.rel_path, ''), COALESCE(dn.qualname, ''), e.meta_json "
                f"FROM edges e LEFT JOIN files df ON df.id = e.dst_file_id LEFT JOIN nodes dn ON dn.id = e.dst_node_id "
                f"WHERE e.src_file_id IN ({qm}) AND e.kind IN ('JSON_CONFIGURES_SHADER','MIXIN_REGISTERS') ORDER BY e.line",
                jfids,
            ):
                meta = self._parse_meta(mj)
                if ek == "JSON_CONFIGURES_SHADER":
                    shader_by_fid[int(sfid)].append({
                        "stage": str(meta.get("stage") or recv),
                        "raw_ref": str(meta.get("raw_ref") or rt),
                        "shader_file": str(drel),
                        "has_push_constants": bool(meta.get("has_push_constants", False)),
                        "has_manual_ubos": bool(meta.get("has_manual_ubos", False)),
                    })
                else:
                    mixin_by_fid[int(sfid)].append({
                        "section": str(meta.get("section", "")),
                        "entry": str(meta.get("entry") or rt),
                        "dst_file": str(drel),
                        "dst_symbol": str(dsym),
                    })

            t_low = (target or "").strip().lower()
            kf_low = (key_filter or "").strip().lower()
            out: list[dict[str, Any]] = []
            for fid_i, rel in jfiles:
                fid = int(fid_i)
                rel_s = str(rel)
                keys = keys_by_fid.get(fid, [])
                slinks = shader_by_fid.get(fid, [])
                mlinks = mixin_by_fid.get(fid, [])
                if kf_low and not any(kf_low == k.lower() or kf_low in k.lower() for k in keys):
                    continue
                if t_low:
                    hit = (
                        t_low in rel_s.lower()
                        or any(t_low in s["raw_ref"].lower() or t_low in s["shader_file"].lower() for s in slinks)
                        or any(t_low in m["entry"].lower() or t_low in m["dst_symbol"].lower() or t_low in m["dst_file"].lower() for m in mlinks)
                    )
                    if not hit:
                        continue
                has_pc = any(s["has_push_constants"] for s in slinks) or any(k.lower() in ("pushconstants", "push_constants") for k in keys)
                has_mubo = any(s["has_manual_ubos"] for s in slinks) or any(k.lower() in ("manualubos", "manual_ubos") for k in keys)
                out.append({
                    "file": rel_s,
                    "keys": keys,
                    "shader_links": slinks,
                    "mixin_links": mlinks,
                    "has_push_constants": has_pc,
                    "has_manual_ubos": has_mubo,
                })
                if len(out) >= limit:
                    break
            return out
        finally:
            con.close()

    def enclosing_symbol(
        self,
        root_dir: str,
        rel_or_abs_path: str,
        line: int,
    ) -> dict[str, Any] | None:
        """Return exact innermost AST symbol enclosing (path, line), or None if outside any symbol."""
        raw_p = (rel_or_abs_path or "").strip()
        if not raw_p:
            return None
        line_i = int(line)
        _, repo_root, db_path = self.db_path_for(root_dir)
        abs_p = raw_p if os.path.isabs(raw_p) else os.path.join(repo_root, raw_p)
        abs_p = os.path.abspath(abs_p)
        self.sync(root_dir, focus_paths=[abs_p])

        norm_p = ace_common.norm_path_key(abs_p)
        try:
            rel_low = os.path.relpath(abs_p, repo_root).replace("\\", "/").lstrip("./").lower()
        except ValueError:
            rel_low = raw_p.replace("\\", "/").lstrip("./").lower()

        con = self._open_db_ro(db_path)
        try:
            frow = con.execute(
                "SELECT id, rel_path, lang FROM files WHERE norm_path=? OR lower(rel_path)=? OR lower(rel_path) LIKE ? LIMIT 1",
                (norm_p, rel_low, "%/" + rel_low),
            ).fetchone()
            if not frow:
                return None
            fid, frel, flang = int(frow[0]), str(frow[1]), str(frow[2])
            row = con.execute(
                "SELECT kind, name, qualname, signature, return_type, modifiers, start_line, end_line, body_sha1, meta_json "
                "FROM nodes WHERE file_id=? AND start_line <= ? AND end_line >= ? "
                "ORDER BY (end_line - start_line) ASC, "
                "CASE WHEN kind IN ('method','function','constructor','macro') THEN 0 ELSE 1 END ASC, "
                "start_line DESC LIMIT 1",
                (fid, line_i, line_i),
            ).fetchone()
            if not row:
                return None
            return {
                "file": frel,
                "lang": flang,
                "kind": str(row[0]),
                "name": str(row[1]),
                "qualname": str(row[2]),
                "signature": str(row[3]),
                "return_type": str(row[4]),
                "modifiers": str(row[5]),
                "start_line": int(row[6]),
                "end_line": int(row[7]),
                "body_sha1": str(row[8]),
                "meta": self._parse_meta(row[9]),
            }
        finally:
            con.close()


    # -------------------- ACTION 6: Declarative Compound Bundle (AntiLimity v0.1.4 — Adaptive Inline Budget <= 9,200 B!) --------------------
    def bundle(
        self,
        root_dir: str,
        specs: list[dict[str, Any]],
        max_bytes: int = 9200,
        force_sync: bool = False,
        root_cid: str = "",
        spill: bool = False,
    ) -> str:
        """Execute up to 24 declarative graph/code/verify ops in ONE in-process pass.
        Strictly water-fills per-spec budgets <= min(max_bytes, 9200) B inline (zero @h:xx spill loops!).
        """
        t0 = time.perf_counter()
        self.sync(root_dir, force_sync=force_sync)
        repo_id, repo_root, _ = self.db_path_for(root_dir)
        prev_bundle_repo = getattr(self._tls, "bundle_synced_repo", None)
        self._tls.bundle_synced_repo = repo_id
        try:
            return self._bundle_exec(t0, root_dir, repo_root, specs, max_bytes)
        finally:
            self._tls.bundle_synced_repo = prev_bundle_repo

    def _bundle_exec(
        self,
        t0: float,
        root_dir: str,
        repo_root: str,
        specs: list[dict[str, Any]],
        max_bytes: int,
    ) -> str:
        repo_abs = os.path.abspath(repo_root)
        repo_real = os.path.realpath(repo_abs)
        repo_abs_norm = os.path.normcase(repo_abs).rstrip("\\/")
        repo_real_norm = os.path.normcase(repo_real).rstrip("\\/")
        out_parts: list[str] = []

        def _is_within_root(path_val: str, base_norm: str) -> bool:
            c_norm = os.path.normcase(path_val).rstrip("\\/")
            return c_norm == base_norm or c_norm.startswith(base_norm + os.sep)

        def _wrap_items(prefix: str, items: list[str], sep: str = ", ", max_col: int = 180) -> list[str]:
            if not items:
                return []
            out_l: list[str] = []
            cur = prefix
            for i, it in enumerate(items):
                piece = it if i == 0 else sep + it
                if len(cur) + len(piece) > max_col and cur != prefix:
                    out_l.append(cur)
                    cur = "    " + it
                else:
                    cur += piece
            if cur:
                out_l.append(cur)
            return out_l

        def _read_lines_numbered(rel_or_abs: str, s_ln: int, e_ln: int, max_lines: int = 90) -> str:
            raw_p = str(rel_or_abs or "").strip()
            if not raw_p:
                return "  [MISSING FILE: <empty>]"
            if "\x00" in raw_p:
                return "  [SECURITY_DENY: path escapes repo_root]"
            p_sep = raw_p.replace("/", os.sep)
            cand = os.path.abspath(p_sep if os.path.isabs(p_sep) else os.path.join(repo_abs, p_sep))
            cand_real = os.path.realpath(cand)
            if not (_is_within_root(cand, repo_abs_norm) and _is_within_root(cand_real, repo_real_norm)):
                return "  [SECURITY_DENY: path escapes repo_root]"
            if not os.path.isfile(cand_real):
                return f"  [MISSING FILE: {rel_or_abs}]"
            all_l = Path(cand_real).read_text(encoding="utf-8", errors="replace").splitlines()
            s = max(1, int(s_ln))
            e = min(len(all_l), int(e_ln))
            if e - s + 1 > max_lines:
                e = s + max_lines - 1
                trunc_note = f"\n  ... [truncated at {max_lines}L; file ends L{len(all_l)}]"
            else:
                trunc_note = ""
            body = "\n".join(f"  {ln}: {all_l[ln - 1]}" for ln in range(s, e + 1))
            return body + trunc_note

        for idx, sp in enumerate((specs or [])[:24]):
            if not isinstance(sp, dict):
                continue
            op = str(sp.get("op") or "").strip().lower()
            tgt = str(
                sp.get("target")
                or sp.get("symbol")
                or sp.get("field")
                or sp.get("shader")
                or sp.get("pattern")
                or sp.get("query")
                or sp.get("name")
                or ""
            ).strip()
            path_arg = str(sp.get("path") or sp.get("scope") or sp.get("file") or "").strip() or None
            lim = max(1, min(int(sp.get("limit") or sp.get("max_items") or 40), 200))

            try:
                if op == "trace":
                    c_dep = int(sp.get("callers") if sp.get("callers") is not None else 1)
                    k_dep = int(sp.get("callees") if sp.get("callees") is not None else 1)
                    want_body = bool(sp.get("body", True))
                    nodes = self.query_nodes(root_dir, target=tgt, path_prefix=path_arg or "", limit=3)
                    lines = [f"### [{idx+1}] trace: {tgt}"]
                    if not nodes:
                        lines.append("  (not found in AST graph)")
                    for nd in nodes[:2]:
                        rel = nd.get("file") or nd.get("rel_path") or ""
                        sl, el = int(nd.get("start_line") or 1), int(nd.get("end_line") or 1)
                        lines.append(f"  DEF {rel}:L{sl}-L{el} [{nd.get('kind')}] {nd.get('qualname')}")
                        if want_body:
                            lines.append(_read_lines_numbered(rel, sl, el, max_lines=int(sp.get("max_lines") or 70)))
                    if c_dep > 0:
                        cr = self.query_callers(root_dir, tgt, depth=c_dep, limit=lim)
                        cedges = cr.get("callers") or cr.get("edges") or []
                        lines.append(f"  CALLERS(depth={c_dep}, n={len(cedges)}):")
                        for ce in cedges[:lim]:
                            rf = ce.get("src_file") or ce.get("from_file") or ce.get("file") or ""
                            cln = ce.get("src_line") or ce.get("line") or ce.get("call_line") or 0
                            fq = ce.get("src_symbol") or ce.get("from_qualname") or ce.get("qualname") or ""
                            lines.append(f"    {rf}:L{cln} {fq} [{ce.get('kind','CALLS')} hop={ce.get('hop',1)}]")
                    if k_dep > 0:
                        kr = self.query_callees(root_dir, tgt, depth=k_dep, limit=lim)
                        kedges = kr.get("callees") or kr.get("edges") or []
                        lines.append(f"  CALLEES(depth={k_dep}, n={len(kedges)}):")
                        for ke in kedges[:lim]:
                            tf = ke.get("dst_file") or ke.get("to_file") or ke.get("file") or ""
                            tln = ke.get("dst_line") or ke.get("to_line") or ke.get("start_line") or 0
                            cln = ke.get("src_line") or ke.get("line") or ke.get("call_line") or 0
                            tq = ke.get("dst_symbol") or ke.get("to_qualname") or ke.get("qualname") or ""
                            lines.append(f"    L{cln} -> {tq} ({tf}:L{tln}) [{ke.get('kind','CALLS')}]")
                    out_parts.append("\n".join(lines))

                elif op in ("field_refs", "field_access"):
                    fr = self.query_field_access(root_dir, tgt, kind=str(sp.get("kind") or "all"), limit=lim)
                    lines = [f"### [{idx+1}] {op}: {tgt}"]
                    for fn_nd in (fr.get("field_nodes") or [])[:4]:
                        lines.append(f"  DECL {fn_nd.get('file')}:L{fn_nd.get('start_line')} {fn_nd.get('qualname')} | {str(fn_nd.get('signature') or '')[:80]}")
                    for bkt in ("writes", "resets", "reads"):
                        arr = fr.get(bkt) or []
                        if arr:
                            items = []
                            for x in arr[:lim]:
                                sym = x.get("symbol") or x.get("enclosing") or x.get("qualname") or ""
                                rhs = str(x.get("rhs_preview") or "").strip()[:36]
                                rhs_s = f"={rhs}" if rhs else ""
                                items.append(f"{x.get('file') or x.get('rel_path')}:L{x.get('line')}({sym}{rhs_s})")
                            lines.extend(_wrap_items(f"  {bkt.upper()}({len(arr)}): ", items, sep="; "))
                    if len(lines) == 1:
                        lines.append("  (none)")
                    out_parts.append("\n".join(lines))

                elif op == "path":
                    p_src = str(sp.get("src") or "").strip()
                    p_dst = str(sp.get("dst") or "").strip()
                    if (not p_src or not p_dst) and tgt:
                        if "->" in tgt:
                            p_src, p_dst = [x.strip() for x in tgt.split("->", 1)]
                        elif "," in tgt:
                            p_src, p_dst = [x.strip() for x in tgt.split(",", 1)]
                    m_dep = int(sp.get("max_depth") if sp.get("max_depth") is not None else (sp.get("depth") if sp.get("depth") is not None else 6))
                    k_list = sp.get("kinds") if isinstance(sp.get("kinds"), (list, tuple)) else None
                    pr = self.query_path(root_dir, p_src, p_dst, max_depth=m_dep, kinds=k_list, max_paths=min(lim, 5))
                    lines = [f"### [{idx+1}] path: {p_src} -> {p_dst} (found={str(pr.get('found')).lower()})"]
                    for p_idx, steps in enumerate(pr.get("paths") or [], 1):
                        segs = []
                        for s_i, st in enumerate(steps):
                            lbl = f"{st.get('qualname')}({st.get('rel_path')}:L{st.get('line')})"
                            if s_i == 0:
                                segs.append(lbl)
                            else:
                                segs.append(f"-[{st.get('edge_kind')}]-> {lbl}")
                        lines.append(f"  P{p_idx}({max(0, len(steps)-1)}h): " + " ".join(segs))
                    if not pr.get("paths"):
                        lines.append(f"  (no path within depth={m_dep})")
                    out_parts.append("\n".join(lines))

                elif op == "verify_exhaustive":
                    vr = self.verify_exhaustive(root_dir, tgt, scope=path_arg, limit=lim)
                    lines = [
                        f"### [{idx+1}] verify_exhaustive: {tgt} (scope={path_arg or 'ALL'})",
                        f"  total_repo_code_hits={vr.get('total_repo_code_hits')} in_scope_code={len(vr.get('fts_code_hits') or [])} "
                        f"comment_or_str={len(vr.get('fts_comment_or_string_hits') or [])} outside_scope={vr.get('outside_scope_count')}",
                    ]
                    for h in (vr.get("fts_code_hits") or [])[:lim]:
                        lines.append(f"  IN_SCOPE: {h.get('rel_path') or h.get('file')}:L{h.get('line')} | {str(h.get('text') or h.get('snippet') or '').strip()[:100]}")
                    for h in (vr.get("outside_scope_hits") or [])[:25]:
                        lines.append(f"  OUTSIDE_SCOPE: {h.get('rel_path') or h.get('file')}:L{h.get('line')} | {str(h.get('text') or h.get('snippet') or '').strip()[:100]}")
                    out_parts.append("\n".join(lines))

                elif op == "shaders":
                    sr = self.query_shaders(root_dir, target=tgt, limit=max(lim, 200))
                    fn_filter = str(sp.get("fn") or "").strip()
                    cnts = sr.get("counts") or {}
                    lines = [f"### [{idx+1}] shaders: {tgt} counts={cnts}"]
                    csites = sr.get("call_sites") or []
                    if fn_filter:
                        csites = [c for c in csites if fn_filter.lower() in str(c.get("callee") or c.get("target") or c.get("name") or "").lower()]
                    def _strip_common_prefix(paths: list[str]) -> tuple[str, list[str]]:
                        if len(paths) < 2:
                            return "", paths
                        parts_l = [p.split("/") for p in paths]
                        pref: list[str] = []
                        for segs in zip(*parts_l):
                            if len(set(segs)) == 1:
                                pref.append(segs[0])
                            else:
                                break
                        if len(pref) >= 2:
                            px = "/".join(pref) + "/"
                            return px, [p[len(px):] for p in paths]
                        return "", paths
                    if csites:
                        by_fn: dict[str, list[tuple[str, int]]] = collections.defaultdict(list)
                        for c in csites:
                            fn_k = f"{c.get('callee') or c.get('target') or '?'}(arity={c.get('arity','?')})"
                            by_fn[fn_k].append((str(c.get("file") or c.get("rel_path") or ""), int(c.get("line") or 0)))
                        all_cf = [f for arr in by_fn.values() for f, _ in arr]
                        cpx, _ = _strip_common_prefix(all_cf)
                        if cpx:
                            lines.append(f"  CALL_PREFIX={cpx}")
                        for fn_k, arr in sorted(by_fn.items()):
                            short_items = [f"{(f[len(cpx):] if cpx and f.startswith(cpx) else f)}:L{ln}" for f, ln in arr[:lim]]
                            lines.extend(_wrap_items(f"  CALL {fn_k} [{len(arr)}]: ", short_items))
                    jlinks = sr.get("json_links") or sr.get("json_configs") or []
                    if jlinks:
                        jfiles = sorted({str(j.get("json_file") or j.get("file") or j.get("rel_path") or "") for j in jlinks if j})
                        jpx, jshort = _strip_common_prefix(jfiles)
                        if jpx:
                            lines.append(f"  JSON_PREFIX={jpx}")
                        lines.extend(_wrap_items(f"  LINKED_JSONS({len(jfiles)}): ", jshort[:120]))
                    incs = sr.get("includes") or sr.get("active_includes") or sr.get("includers") or []
                    if incs and not fn_filter:
                        by_dir: dict[str, int] = collections.Counter()
                        for inc in incs:
                            rp = str(inc.get("src_file") or inc.get("file") or inc.get("rel_path") or "") if isinstance(inc, dict) else str(inc)
                            parts = rp.split("/")
                            fam = "/".join(parts[-3:-1]) if len(parts) >= 3 else rp
                            by_dir[fam] += 1
                        lines.append(f"  ACTIVE_INCLUDES({len(incs)}): top_dirs=" + ", ".join(f"{k}:{v}" for k, v in by_dir.most_common(12)))
                    out_parts.append("\n".join(lines))

                elif op == "json_configs":
                    jr = self.query_json_configs(root_dir, target=tgt, key_filter=str(sp.get("key") or ""), limit=lim)
                    lines = [f"### [{idx+1}] json_configs(target={tgt}, key={sp.get('key','')}, n={len(jr)})"]
                    for j in jr[:lim]:
                        slinks = j.get("shader_links") or []
                        sl_s = ", ".join(f"{s.get('stage')}:{s.get('shader_file') or s.get('raw_ref')}" for s in slinks[:4])
                        flags = []
                        if j.get("has_push_constants"):
                            flags.append("PushConstants")
                        if j.get("has_manual_ubos"):
                            flags.append("ManualUBOs")
                        fl_s = f" [{','.join(flags)}]" if flags else ""
                        ks = ",".join((j.get("keys") or [])[:8])
                        lines.append(f"  {j.get('file')}{fl_s} keys=[{ks}] shaders=[{sl_s}]")
                    out_parts.append("\n".join(lines))

                elif op == "mixins":
                    mr = self.query_mixins(root_dir, target=tgt, limit=max(lim * 2, 120))
                    seen_m: set[tuple[Any, ...]] = set()
                    dedup_m: list[dict[str, Any]] = []
                    hook_counts: dict[str, int] = collections.Counter()
                    req0_sites: list[str] = []
                    seen_hk: set[tuple[str, int, str]] = set()
                    for m in mr:
                        mk = (m.get("kind"), m.get("file"), m.get("line"), m.get("src_symbol"), m.get("target_class"), m.get("target_member"))
                        if mk not in seen_m:
                            seen_m.add(mk)
                            dedup_m.append(m)
                        meta_m = m.get("meta") or {}
                        hk = str(meta_m.get("hook") or "")
                        if hk and "@At" not in hk:
                            hkey = (str(m.get("file") or ""), int(m.get("line") or 0), hk)
                            if hkey not in seen_hk:
                                seen_hk.add(hkey)
                                hook_counts[hk] += 1
                                if meta_m.get("require_zero"):
                                    req0_sites.append(f"{hkey[0]}:L{hkey[1]}(@{hk})")
                    lines = [f"### [{idx+1}] mixins(target={tgt}, n={len(dedup_m)})"]
                    if hook_counts:
                        hc_s = ", ".join(f"@{k}={v}" for k, v in sorted(hook_counts.items()))
                        lines.append(f"  AST_HOOKS: {hc_s}" + (f" | require=0 ({len(req0_sites)}): {', '.join(req0_sites[:12])}" if req0_sites else ""))
                    for m in dedup_m[:lim]:
                        src_s = m.get("src_symbol") or "<file>"
                        dst_s = m.get("dst_symbol") or m.get("target_member") or m.get("target_class") or ""
                        tc = m.get("target_class") or ""
                        tc_s = f"{tc}::{dst_s}" if (tc and tc not in dst_s) else dst_s
                        lines.append(f"  {m.get('file')}:L{m.get('line',1)} {src_s} -> {tc_s} [{m.get('kind','')}]")
                    out_parts.append("\n".join(lines))

                elif op == "impact":
                    dep = int(sp.get("depth") if sp.get("depth") is not None else 2)
                    ir = self.query_impact(root_dir, tgt, depth=dep, limit=lim)
                    lines = [f"### [{idx+1}] impact: {tgt} (depth={dep})"]
                    for k_lbl in ("direct_callers", "transitive_callers", "affected_tests"):
                        arr = ir.get(k_lbl) or []
                        if arr:
                            lines.append(f"  {k_lbl.upper()}({len(arr)}):")
                            for x in arr[:lim]:
                                lines.append(f"    {x.get('src_file') or x.get('file')}:L{x.get('src_line', x.get('line', x.get('start_line',0)))} {x.get('src_symbol') or x.get('qualname') or x.get('name') or ''}")
                    out_parts.append("\n".join(lines))

                elif op == "symbol":
                    nds = self.query_nodes(root_dir, target=tgt, path_prefix=path_arg or "", limit=3)
                    lines = [f"### [{idx+1}] symbol: {tgt}"]
                    for nd in nds[:2]:
                        rel = nd.get("file") or nd.get("rel_path") or ""
                        sl, el = int(nd.get("start_line") or 1), int(nd.get("end_line") or 1)
                        lines.append(f"  {rel}:L{sl}-L{el} [{nd.get('kind')}] {nd.get('qualname')}")
                        lines.append(_read_lines_numbered(rel, sl, el, max_lines=int(sp.get("max_lines") or 80)))
                    if not nds:
                        lines.append("  (not found)")
                    out_parts.append("\n".join(lines))

                elif op == "read":
                    sl = int(sp.get("start") or 1)
                    el = int(sp.get("end") or (sl + 79))
                    rel = path_arg or tgt
                    out_parts.append(f"### [{idx+1}] read: {rel}:L{sl}-L{el}\n" + _read_lines_numbered(rel, sl, el, max_lines=int(sp.get("max_lines") or 100)))

                elif op == "grep":
                    vr = self.verify_exhaustive(root_dir, tgt, scope=path_arg, limit=lim)
                    lines = [f"### [{idx+1}] grep(AST-snapped): {tgt} (scope={path_arg or 'ALL'}, in={len(vr.get('fts_code_hits') or [])}, outside={vr.get('outside_scope_count')})"]
                    for h in (vr.get("fts_code_hits") or [])[:lim]:
                        rf = h.get("file") or h.get("rel_path") or ""
                        ln = int(h.get("line") or 1)
                        enc = self.enclosing_symbol(root_dir, rf, ln)
                        enc_tag = f" [{enc.get('qualname')} L{enc.get('start_line')}-L{enc.get('end_line')}]" if enc else ""
                        lines.append(f"  {rf}:L{ln}{enc_tag} | {str(h.get('text') or h.get('snippet') or '').strip()[:100]}")
                    for h in (vr.get("outside_scope_hits") or [])[:10]:
                        lines.append(f"  OUTSIDE_SCOPE: {h.get('file') or h.get('rel_path')}:L{h.get('line')} | {str(h.get('text') or h.get('snippet') or '').strip()[:90]}")
                    out_parts.append("\n".join(lines))

                elif op == "files":
                    import fnmatch as _fnm
                    _, _, db_path = self.db_path_for(root_dir)
                    with self._ro_session(repo_root, db_path) as con:
                        rows = con.execute("SELECT rel_path, lang, size_bytes FROM files ORDER BY rel_path").fetchall()
                    pat = str(sp.get("glob") or tgt or "*").strip()
                    matched = [
                        (r[0], r[1], r[2]) for r in rows
                        if (not path_arg or str(r[0]).lower().startswith(path_arg.replace("\\", "/").lower()))
                        and (not pat or pat == "*" or _fnm.fnmatch(str(r[0]).lower(), pat.lower()) or pat.lower() in str(r[0]).lower())
                    ]
                    lines = [f"### [{idx+1}] files(pattern={pat}, scope={path_arg or 'ALL'}, total={len(matched)})"]
                    for rp, lg, sb in matched[:lim]:
                        lines.append(f"  {rp} ({lg}, {sb}B)")
                    if len(matched) > lim:
                        lines.append(f"  ... (+{len(matched)-lim} more)")
                    out_parts.append("\n".join(lines))

                elif op in ("callers", "callees"):
                    dep = int(sp.get("depth") if sp.get("depth") is not None else 1)
                    rr = self.query_callers(root_dir, tgt, depth=dep, limit=lim) if op == "callers" else self.query_callees(root_dir, tgt, depth=dep, limit=lim)
                    edges = rr.get(op) or rr.get("edges") or []
                    lines = [f"### [{idx+1}] {op}: {tgt} (depth={dep}, n={len(edges)})"]
                    for e in edges[:lim]:
                        if op == "callers":
                            lines.append(f"  {e.get('src_file') or e.get('file') or ''}:L{e.get('src_line') or e.get('line') or 0} {e.get('src_symbol') or e.get('symbol') or e.get('qualname') or ''} [{e.get('kind','CALLS')} {e.get('resolution_mode','')} hop={e.get('hop',1)}]")
                        else:
                            lines.append(f"  L{e.get('src_line') or e.get('line') or 0} -> {e.get('dst_symbol') or e.get('qualname') or ''} ({e.get('dst_file') or e.get('file') or ''}:L{e.get('dst_line') or e.get('start_line') or 0}) [{e.get('kind','CALLS')}]")
                    out_parts.append("\n".join(lines))

                elif op == "overrides":
                    ovr = self.query_overrides(root_dir, tgt, limit=lim)
                    lines = [f"### [{idx+1}] overrides: {ovr.get('symbol') or tgt}"]
                    for o in ovr.get("overrides") or []:
                        lines.append(f"  OVERRIDES: {o['qualname']} ({o['file']}:L{o['start_line']}-L{o['end_line']})")
                    for im in ovr.get("implemented_by") or []:
                        lines.append(f"  IMPLEMENTED_BY: {im['qualname']} ({im['file']}:L{im['start_line']}-L{im['end_line']})")
                    if len(lines) == 1:
                        lines.append("  (none)")
                    out_parts.append("\n".join(lines))
                else:
                    out_parts.append(f"### [{idx+1}] UNKNOWN op='{op}'")
            except Exception as exc:
                out_parts.append(f"### [{idx+1}] ERROR op={op} tgt={tgt}: {exc}")

        eff_mb = min(int(max_bytes), 9200) if (max_bytes is not None and int(max_bytes) > 0) else 9200
        eff_mb = max(512, eff_mb)
        hdr = f"[ace_bundle ops={len(specs or [])} ms={round((time.perf_counter()-t0)*1000,1)} budget={eff_mb}B mode=graph_inline]"

        def _b_len(s: str) -> int:
            return len(s.encode("utf-8", errors="replace"))

        sep = "\n\n"
        overhead = _b_len(hdr) + 1 + _b_len(sep) * max(0, len(out_parts) - 1)
        avail = max(256, eff_mb - overhead)

        if out_parts and sum(_b_len(p) for p in out_parts) > avail:
            # Strict two-pass water-filling per-spec byte budgeting (small ops keep 100%, large ops share surplus)
            n = len(out_parts)
            raw_lens = [_b_len(p) for p in out_parts]
            min_floor = min(220, avail // max(1, n))
            alloc = [0] * n
            remaining = avail
            unresolved = list(range(n))
            while unresolved and remaining > 0:
                share = max(min_floor, remaining // max(1, len(unresolved)))
                progressed = False
                next_unres: list[int] = []
                for i in unresolved:
                    if raw_lens[i] <= share:
                        alloc[i] = raw_lens[i]
                        remaining -= raw_lens[i]
                        progressed = True
                    else:
                        next_unres.append(i)
                if not progressed:
                    for j, i in enumerate(next_unres):
                        if j == len(next_unres) - 1:
                            alloc[i] = max(96, remaining)
                        else:
                            part = max(96, remaining // max(1, len(next_unres) - j))
                            alloc[i] = part
                            remaining -= part
                    break
                unresolved = next_unres

            budgeted: list[str] = []
            for i, part in enumerate(out_parts):
                b_lim = alloc[i]
                if raw_lens[i] <= b_lim:
                    budgeted.append(part)
                    continue
                lines_p = part.splitlines()
                kept = [lines_p[0]] if lines_p else []
                used = _b_len(kept[0]) if kept else 0
                footer = "  ... [budget-capped inline; narrow op/limit for full listing]"
                foot_b = _b_len("\n" + footer)
                for ln in lines_p[1:]:
                    lb = _b_len("\n" + ln)
                    if used + lb + foot_b > b_lim:
                        break
                    kept.append(ln)
                    used += lb
                kept.append(footer)
                cand = "\n".join(kept)
                if _b_len(cand) > b_lim:
                    cand = ace_common._truncate_utf8_head(cand, max(64, b_lim - 4), prefer_newline=True) + "\n..."
                budgeted.append(cand)
            out_parts = budgeted

        full = hdr + "\n" + sep.join(out_parts)
        if _b_len(full) > eff_mb:
            full = ace_common._truncate_utf8_head(full, eff_mb - 4, prefer_newline=True) + "\n..."
        return full


# -------------------- Module-Level Singleton & MCP Handler --------------------
_GRAPH_ENGINE: Optional[AceGraphEngine] = None
_GRAPH_ENGINE_LOCK = threading.Lock()


def _get_engine() -> AceGraphEngine:
    global _GRAPH_ENGINE
    if _GRAPH_ENGINE is None:
        with _GRAPH_ENGINE_LOCK:
            if _GRAPH_ENGINE is None:
                _GRAPH_ENGINE = AceGraphEngine()
    return _GRAPH_ENGINE


def _resolve_tool_root_and_path(args: dict[str, Any], meta: dict[str, Any]) -> tuple[str, Optional[str]]:
    ws_paths = meta.get("workspace_paths") or []
    ws_root = ws_paths[0] if ws_paths else os.getcwd()
    raw_path = str(args.get("path") or "").strip()
    if not raw_path:
        return ws_root, None

    p = raw_path
    if p.startswith("file:///"):
        p = unquote(p[8:]).replace("/", os.sep)
    if not os.path.isabs(p):
        p = os.path.join(ws_root, p)
    resolved = os.path.abspath(p)

    ws_norm = ace_common.norm_path_key(ws_root)
    res_norm = ace_common.norm_path_key(resolved)
    if res_norm == ws_norm or res_norm.startswith(ws_norm + os.sep):
        return ws_root, resolved
    # Path outside active workspace: anchor repo root to target directory (or file's git root/parent)
    root = os.path.dirname(resolved) if os.path.isfile(resolved) else resolved
    return root, resolved


def handle_graph_tool(args: dict[str, Any], meta: dict[str, Any]) -> str:
    """Top-level MCP tool dispatcher for mcp_ace_graph (actions: dossier|impact|path|query|bundle|manifest|ext_type|verify|map|status)."""
    action = str(args.get("action") or "status").strip().lower()
    root_dir, focus_path = _resolve_tool_root_and_path(args, meta)
    target = str(args.get("target") or args.get("symbol") or "").strip()
    force_sync = bool(args.get("force_sync", False))
    engine = _get_engine()

    if action == "dossier":
        if not target and not focus_path:
            return "ERROR: dossier requires 'target' (symbol/file) or 'path'."
        return engine.dossier(
            root_dir=root_dir,
            target=target or str(args.get("query") or "").strip(),
            path=focus_path,
            lsp=bool(args.get("lsp", False)),
            limit=int(args.get("limit") or 25),
            force_sync=force_sync,
            depth=int(args.get("depth") if args.get("depth") is not None else 1),
        )
    if action == "impact":
        if not target and not focus_path:
            return "ERROR: impact requires 'target' (symbol/file) or 'path'."
        return engine.impact(
            root_dir=root_dir,
            target=target,
            path=focus_path,
            depth=int(args.get("depth") if args.get("depth") is not None else 2),
            force_sync=force_sync,
        )
    if action == "path":
        src_t = str(args.get("src") or "").strip()
        dst_t = str(args.get("dst") or "").strip()
        if (not src_t or not dst_t) and target:
            if "->" in target:
                src_t, dst_t = [x.strip() for x in target.split("->", 1)]
            elif "," in target:
                src_t, dst_t = [x.strip() for x in target.split(",", 1)]
        if not src_t or not dst_t:
            return "ERROR: path requires 'target' as 'src -> dst' (or 'src,dst'), or explicit 'src' and 'dst'."
        max_d = int(args.get("depth") if args.get("depth") is not None else 6)
        res = engine.query_path(
            root_dir=root_dir,
            src=src_t,
            dst=dst_t,
            max_depth=max_d,
            force_sync=force_sync,
        )
        return res["rendered"]
    if action == "query":
        ops = args.get("ops") if isinstance(args.get("ops"), list) else args.get("specs")
        if not isinstance(ops, list):
            return "ERROR: query requires 'specs' (or 'ops') list of declarative graph operations."
        return engine.query(root_dir=root_dir, ops=ops, force_sync=force_sync)
    if action == "map":
        q = str(args.get("query") or target or "").strip()
        mt = int(args.get("max_tokens") if args.get("max_tokens") is not None else 1500)
        return engine.repo_map(root_dir=root_dir, query=q, max_tokens=mt, force_sync=force_sync)
    if action == "bundle":
        specs = args.get("specs") or args.get("ops")
        if not isinstance(specs, list):
            return "ERROR: bundle requires 'specs' (list of declarative bundle operations)."
        raw_mb = args.get("max_bytes")
        mb = min(int(raw_mb), 9200) if (raw_mb is not None and int(raw_mb) > 0) else 9200
        rcid = str(args.get("root_cid") or (meta.get("root_cid") if isinstance(meta, dict) else "") or "cli")
        return engine.bundle(
            root_dir=root_dir,
            specs=specs,
            max_bytes=mb,
            force_sync=force_sync,
            root_cid=rcid,
            spill=False,
        )
    if action == "manifest":
        import ace_contracts
        mdata = ace_contracts.build_manifest_graph(root_dir)
        mb = int(args.get("max_bytes") or ace_contracts.DEFAULT_MANIFEST_MAX_BYTES)
        rendered = ace_contracts.render_manifest_markdown(mdata, max_bytes=min(mb, 4500))
        try:
            _rid, rroot, _ = engine.db_path_for(root_dir)
            m_fp = str(mdata.get("repo_fp") or "") if isinstance(mdata, dict) else ""
            m_recipes = engine._detect_recipes(rroot)
            ace_common.upsert_repo_world_snapshot(
                rroot,
                summary_md=rendered,
                recipes=m_recipes[:6],
                repo_fp=m_fp,
                state_db_path=engine.state_db_path,
                source_action="manifest",
            )
        except Exception:
            pass
        return rendered
    if action == "ext_type":
        if not target:
            return "ERROR: ext_type requires 'target' (FQCN, simple name, py:<mod.Sym>, or ts:<pkg.Sym>)."
        import ace_ext_oracle
        res = ace_ext_oracle.resolve_ext_type(target, repo_root=root_dir)
        return ace_ext_oracle.format_ext_type_result(res, target)
    if action == "verify":
        import ace_verify
        ws_paths = meta.get("workspace_paths") or []
        ws_root = ws_paths[0] if ws_paths else os.getcwd()
        report_p = ""
        eff_repo = root_dir
        if target:
            cand_t = target if os.path.isabs(target) else os.path.join(root_dir, target)
            if not os.path.isfile(cand_t) and not os.path.isabs(target):
                cand_ws = os.path.join(ws_root, target)
                if os.path.isfile(cand_ws):
                    cand_t = cand_ws
            report_p = cand_t
        elif focus_path and os.path.isfile(focus_path):
            report_p = focus_path
            eff_repo = ace_common.find_git_root_fast(focus_path) or ws_root
        if not report_p:
            return "ERROR: verify requires 'target' (report .md path) and optional 'path' (repo root)."
        vres = ace_verify.verify_report_file(report_p, eff_repo, lazy=True)
        return ace_verify.format_verify_report(vres)
    if action == "status":
        return engine.status(root_dir=root_dir, force_sync=force_sync)
    return (
        f"ERROR: unknown graph action '{action}' "
        "(supported: dossier, impact, path, query, bundle, manifest, ext_type, verify, map, status)."
    )


if __name__ == "__main__":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    # Standalone CLI supporting dossier|impact|map|status AND `bundle <root> --stdin [--max-bytes N] [--root-cid CID]`
    act = sys.argv[1] if len(sys.argv) > 1 else "status"
    root = sys.argv[2] if len(sys.argv) > 2 else os.getcwd()
    if act == "bundle":
        extra = sys.argv[3:]
        use_stdin = False
        inline_spec = ""
        cli_mb: Optional[int] = None
        cli_rcid = ""
        cli_force_sync = False
        i = 0
        while i < len(extra):
            tok = extra[i]
            if tok == "--stdin":
                use_stdin = True
            elif tok == "--force-sync":
                cli_force_sync = True
            elif tok == "--max-bytes" and i + 1 < len(extra):
                cli_mb = int(extra[i + 1])
                i += 1
            elif tok.startswith("--max-bytes="):
                cli_mb = int(tok.split("=", 1)[1])
            elif tok == "--root-cid" and i + 1 < len(extra):
                cli_rcid = str(extra[i + 1]).strip()
                i += 1
            elif tok.startswith("--root-cid="):
                cli_rcid = tok.split("=", 1)[1].strip()
            elif not tok.startswith("--") and not inline_spec:
                inline_spec = tok
            i += 1
        raw_spec = sys.stdin.read().lstrip("\ufeff") if (use_stdin or not inline_spec) else inline_spec
        parsed = json.loads(raw_spec)
        mb = 9300
        rcid = cli_rcid or "cli"
        if isinstance(parsed, dict):
            specs_obj = parsed.get("specs") if isinstance(parsed.get("specs"), list) else parsed.get("ops")
            if parsed.get("max_bytes") is not None:
                mb = int(parsed["max_bytes"])
            if parsed.get("root_cid") and not cli_rcid:
                rcid = str(parsed["root_cid"]).strip()
        else:
            specs_obj = parsed
        if cli_mb is not None:
            mb = cli_mb
        print(
            handle_graph_tool(
                {
                    "action": "bundle",
                    "path": root,
                    "specs": specs_obj,
                    "max_bytes": mb,
                    "root_cid": rcid,
                    "force_sync": cli_force_sync,
                },
                {"workspace_paths": [root], "root_cid": rcid, "_cli": True},
            )
        )
    else:
        tgt = sys.argv[3] if len(sys.argv) > 3 else ""
        print(handle_graph_tool({"action": act, "path": root, "target": tgt}, {"workspace_paths": [root]}))
