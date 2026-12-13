#!/usr/bin/env python3
"""AntiLimity v0.1.2 (ACE) Production Zero-FP Polyglot Report / Citation / Mixin / Symbol Verifier 2.5.

Hardened invariants:
  - Explicit on-demand verifier ONLY (NEVER hard-denies `write_file`).
  - Polyglot AST symbol ground truth across ALL 15 languages in `ace_contracts.EXT_TO_LANG`.
  - Watcher-backed `ace_common.get_fast_repo_fingerprint` + `SLOT_VERIFY_GT` + `verify_gt_v3`
    SQLite cache (warm < 5 ms, 100% instant invalidation on NTFS in-place edits).
  - Mandatory live `os.path.isfile()` liveness check so deleted files NEVER pass via stale cache.
  - CommonMark 3+/4+ backtick, ~~~ tilde, and 4-space indented code-block masking.
  - Hierarchical section headings, bilingual EN/RU qualifiers, `GENERIC_BASENAMES`,
    table-column/row scoping, B10-safe prefix filtering (never skips real repo files),
    brace-glob `{a,b,c}` & `.ext1/.ext2` shorthand expansion, backticked path checks,
    comment-only prose symbol detection, normal + inverted `@Shadow` & Mixin hook counts,
    and Mixin method annotation verification (`@Overwrite` vs Java `@Override`).
  - Zero hardcoded user paths; standalone `--verify` CLI.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Iterable

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ace_common
import ace_contracts

ACE_VERIFY_VERSION = "0.1.2"

HARD_ERROR_CODES: tuple[str, ...] = (
    "MISSING_FILE",
    "MISSING_BACKTICK_PATH",
    "MISSING_GLOB_EXPANSION",
    "INVALID_SHORTHAND_PATH",
    "OOB_LINE",
    "UNREGISTERED_MIXIN_AS_ACTIVE",
    "NONEXISTENT_SYMBOL_AT_RANGE",
    "SYMBOL_RANGE_DISJOINT",
    "INNER_CLASS_SPAN_FOR_METHOD",
    "SYMBOL_RANGE_BLEEDS_SIBLING",
    "WRONG_FILE_LINE_COUNT",
    "SHADOW_COUNT_CONTRADICTION",
    "MIXIN_HOOK_COUNT_CONTRADICTION",
    "MIXIN_ANNOTATION_LINE_WRONG",
    "MIXIN_METHOD_ANNOTATION_MISMATCH",
)

GENERIC_BASENAMES: frozenset[str] = frozenset({
    "settings.gradle", "settings.gradle.kts",
    "build.gradle", "build.gradle.kts",
    "gradle.properties", "pom.xml",
    "package.json", "package-lock.json", "tsconfig.json",
    "cargo.toml", "cargo.lock", "pyproject.toml", "setup.py", "setup.cfg",
    "cmakelists.txt", "makefile", "dockerfile",
    "readme.md", "changelog.md", "license",
    "main.java", "main.py", "main.cpp", "main.c", "main.rs", "main.go",
    "index.js", "index.ts", "app.py", "app.ts", "__init__.py",
    "config.json", "config.yaml", "config.yml", "config.toml",
    "test.py", "utils.py", "helpers.py",
})

PROPOSED_NEW_RE = re.compile(
    r"(?:\b(?:new\s+file|create\s+(?:a\s+)?(?:new\s+)?file|created\s+file|add\s+(?:a\s+)?(?:new\s+)?file|"
    r"proposed\s+(?:file|new|test|patch|change|class)|new\s+test|hypothetical|does\s+not\s+exist|"
    r"not\s+found|missing\s+file|nonexistent|deleted|removed|to\s+be\s+created|will\s+create|"
    r"add\s+a\s+new|create\s+`|new\s+class|new\s+harness|post-patch|after\s+patch|after\s+refactor|"
    r"patched\s+file|diff\s+hunk|would\s+be|newly\s+added|target\s+file\s+to\s+create|"
    r"synthetic|example\s+file|mock\s+file|placeholder|dummy\s+file)\b|"
    r"(?:создат[ьи]\s+(?:новый\s+)?файл|создан(?:ный|ая|ое|ые|о)?\s+файл|новый\s+файл|нового\s+файла|"
    r"новом\s+файле|новые\s+файлы|добавить\s+(?:новый\s+)?файл|предлагаем\w*|будет\s+создан\w*|"
    r"не\s+существует|не\s+найден\w*|отсутствующ\w*\s+файл|удалён\w*|удален\w*|гипотетическ\w*|"
    r"после\s+(?:патча|добавления|вставки|правок|изменений|рефакторинга)|план\s+патча|будущ\w*\s+файл|"
    r"(?:^|[^\w])пример(?:ы|а|е|ом)?(?=$|[^\w])))",
    re.I,
)

POST_PATCH_OOB_RE = re.compile(
    r"(?:\b(?:post-patch|after\s+(?:the\s+)?(?:patch|adding|insert(?:ing|ion)|refactor(?:ing)?|edit|change)|"
    r"patched\s+(?:line|file|version)|new\s+line|added\s+at|shifted\s+to|will\s+be\s+at|becomes?\s+L?\d+|"
    r"hypothetical|example\b)\b|"
    r"(?:после\s+(?:патча|добавления|вставки|правок|изменений|рефакторинга)|в\s+пропатченн\w*|"
    r"новые\s+строки|добавленн\w*\s+строк|сдвин\w*\s+на|будет\s+на\s+строк|гипотетическ\w*|"
    r"(?:^|[^\w])пример(?:ы|а|е|ом)?(?=$|[^\w])))",
    re.I,
)

UNREG_QUALIFIER_RE = re.compile(
    r"(?:\b(?:unreg(?:istered)?|not\s+registered|dead|unused|not\s+in\s+`?[\w.-]+\.mixins|not\s+listed|"
    r"absent|omitted|excluded|disabled|inactive|orphan|never\s+applied|not\s+applied|"
    r"not\s+loaded|unreferenced|skipped|unlisted|missing\s+from\s+`?[\w.-]+\.mixins|"
    r"unregistered_mixin_as_active)\b|"
    r"(?:незарегистрированн\w*|не\s+зарегистрирован\w*|не\s+включ[её]н\w*|не\s+указан\w*|"
    r"не\s+применяется|не\s+загружается|не\s+используется|отсутствует\s+в|исключ[её]н\w*|"
    r"отключ[её]н\w*|неактивн\w*|м[её]ртв\w*))",
    re.I,
)

PROPOSED_SECTION_RE = re.compile(
    r"(?:\b(?:new\s+files?|files?\s+to\s+create|proposed(?:\s*/\s*new)?\s*(?:files?|changes?|patch)?|"
    r"patch\s+plan|refactor(?:ing)?\s+plan|implementation\s+plan|diff\s+plan|to\s+be\s+created)\b|"
    r"(?:новые\s+файлы|создаваемые\s+файлы|файлы\s+для\s+создания|план\s+(?:патча|изменений|реализации)|"
    r"предлагаем\w*\s+(?:файлы|изменения|план)|после\s+патча))",
    re.I,
)

UNREG_SECTION_RE = re.compile(
    r"(?:\b(?:unregistered|not\s+registered|unlisted|dead\s+mixins?|unused\s+mixins?|"
    r"inactive\s+mixins?|orphan\s+mixins?|excluded\s+mixins?)\b|"
    r"(?:незарегистрированн\w*|не\s+зарегистрирован\w*|м[её]ртв\w*\s+миксин|неактивн\w*\s+миксин))",
    re.I,
)

META_AUDIT_SECTION_RE = re.compile(
    r"(?:\b(?:defect\s+list|defect\s+ledger|audit\s+verdict|executive\s+(?:defect|kill-criterion)|"
    r"kill-criterion\s+scorecard|root-cause\s+diagnosis|blind\s+judge|known\s+defects?|"
    r"historical\s+slips?|false[- ]?deny|false[- ]?positive|verifier\s+(?:benchmark|gate|audit)|"
    r"empirical\s+benchmark\s+across|forensic\s+findings|postmortem)\b|"
    r"(?:список\s+дефектов|вердикт\s+аудита|разбор\s+ошибок|примеры\s+ошибок))",
    re.I,
)

META_DEFECT_QUOTE_RE = re.compile(
    r"(?:\b(?:OOB_LINE|MISSING_FILE|MISSING_BACKTICK_PATH|MISSING_GLOB_EXPANSION|INVALID_SHORTHAND_PATH|"
    r"UNREGISTERED_MIXIN_AS_ACTIVE|SHADOW_COUNT_CONTRADICTION|MIXIN_HOOK_COUNT_CONTRADICTION|"
    r"MIXIN_ANNOTATION_LINE_WRONG|MIXIN_METHOD_ANNOTATION_MISMATCH|NONEXISTENT_SYMBOL_AT_RANGE|"
    r"SYMBOL_RANGE_DISJOINT|INNER_CLASS_SPAN_FOR_METHOD|SYMBOL_RANGE_BLEEDS_SIBLING|"
    r"WRONG_FILE_LINE_COUNT|COMMENT_ONLY_CITE|PROSE_SYMBOL_COMMENT_ONLY|AMBIGUOUS_BASENAME_CITE|"
    r"TP\s*#?\d*\s*:|FP!|Slip\s*#\d+|Blind\s+Judge|synthetic\s+TP|hard[- ]?den(?:y|ies)|"
    r"false[- ]?den(?:y|ies)|caught\b|catch\s+`?[A-Za-z0-9_]+|fails?\s+(?:verify|check|validation|gate|with|on)|"
    r"FAIL\s*\(|hypothetical|hallucinat(?:ed|ion))\b|"
    r"(?:(?:^|[^\w])пример(?:ы|а)?\s+ошибк|пойман\w*\s+ошибк|ложноположительн\w*|гипотетическ\w*))",
    re.I,
)

CLASS_QUALIFIER_BEFORE_RE = re.compile(
    r"(?:\b(?:inner\s+class|nested\s+class|class|struct|interface|record|enum|type|trait|impl)\b|"
    r"(?:вложенн\w*\s+класс\w*|класс\w*|структур\w*|интерфейс\w*))\s*`?$",
    re.I,
)

COMMENT_QUALIFIER_RE = re.compile(
    r"(?:\b(?:comment(?:ed)?|docblock|javadoc|docstring|disabled|commented[- ]?out|note\s+comment|header\s+comment|todo|fixme|dead\s+code|unused)\b|"
    r"(?:закомментирован\w*|комментар\w*|докблок\w*|отключен\w*\s+коммент\w*))",
    re.I,
)

DELTA_OR_APPROX_COUNT_RE = re.compile(
    r"(?:[+~±≈><-]\s*$|\b(?:first|top|last|only|about|approx(?:imately)?|roughly|around|added|removed|deleted|changed|delta|plus|minus|up\s+to|at\s+least|at\s+most|over|under|next|prev(?:ious)?)\s+$|"
    r"(?:первых|последних|только|около|примерно|приблизительно|добавлен\w*|удален\w*|удалён\w*|изменен\w*|до|более|менее|свыше)\s+$)",
    re.I,
)

CALL_VERB_RE = re.compile(
    r"(?:\b(?:calls?|calling|called(?:\s+(?:by|from|in|at))?|invokes?|invoking|invoked|"
    r"triggers?|triggering|dispatches?|delegates?(?:\s+to)?|executes?|runs?|before|after|"
    r"via|from|inside|within|returns?|caller|call\s*site)"
    r"(?:\s+(?:the\s+)?(?:method|function|helper))?\s*$|"
    r"(?:вызыва(?:ет|ют|я|емый|ть|л|ла|ли)|вызов(?:е|а|ом|ах|ов)?|д[её]рга(?:ет|ют)|"
    r"запуска(?:ет|ют|ть)|делегиру(?:ет|ют)|переда[её]т|перед|после|через|из\s+метода|"
    r"внутри|возвраща(?:ет|ют)|точк[аеу]\s+вызова)"
    r"(?:\s+(?:метод(?:а|у)?|функци[юи]))?\s*$|"
    r"(?:/|&|->|→)\s*$)",
    re.I,
)

_SHADOW_GENERIC_NOUNS: frozenset[str] = frozenset({
    "field", "fields", "method", "methods", "member", "members",
    "annotation", "annotations", "hook", "hooks",
    "field/method", "fields/methods", "fields/method", "field/methods",
    "fields and methods", "field and method",
    "поле", "поля", "полей", "метод", "метода", "методов",
    "член", "члена", "членов", "аннотация", "аннотации", "аннотаций",
    "полей/методов", "поля/методы",
})

_SHADOW_CONTINUATION_WORDS: frozenset[str] = frozenset({
    "", "in", "on", "of", "at", "total", "vs", "and", "or",
    "в", "на", "всего", "итого", "и", "или",
})

SHADOW_SUBSET_BEFORE_RE = re.compile(
    r"(?:\b(?:key|main|primary|relevant|critical|important|selected|notable|core|used|"
    r"these|those|such|some|few|several|other|another|extra|additional|only|just|"
    r"at\s+least|about|roughly|approx(?:imately)?|subset|among|including|incl\.|e\.g\.|"
    r"for\s+example|fog|matrix|matrices|shader|uniform)\b|[~+±><=]\s*$|"
    r"(?:ключев\w*|основн\w*|главн\w*|важн\w*|релевантн\w*|выбранн\w*|нескольк\w*|"
    r"часть|подмножеств\w*|только|лишь|минимум|около|примерно|среди|включая|например|"
    r"эти|данные|следующ\w*))",
    re.I,
)

SHADOW_SUBSET_AFTER_RE = re.compile(
    r"(?:\b(?:of\s+the|out\s+of|of\s+\d+|of\s+its|used\s+(?:for|by|in|to)|"
    r"for\s+(?:fog|ui|shader|render|matrix|matrices|clip|blend|depth|light|chunk|lod|camera)|"
    r"that\s+|which\s+|handling\s+|controlling\s+|subset|only\b)\b|"
    r"(?:из\s+\d+|из\s+всех|из\s+этих|для\s+|отвеча\w*|использу\w*|связан\w*|управля\w*|храня\w*))",
    re.I,
)

SHADOW_TOTAL_EXPLICIT_RE = re.compile(
    r"(?:\b(?:total|all\s+\d+|exactly|has\s+all|declares?\s+all|in\s+total)\b|"
    r"(?:всего|итого|ровно|в\s+сумме|все\s+\d+))",
    re.I,
)

_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?\s*$")
_HEADING_RE = re.compile(r"^\s*(#{1,6})\s+(.+?)\s*#*\s*$")
_FENCE_OPEN_RE = re.compile(r"^\s*(?:>\s*)*(`{3,}|~{3,})(.*)$")
_LIST_ITEM_RE = re.compile(r"^\s{0,3}(?:[-*+]|\d+[.)])\s+")
_NESTED_LIST_ITEM_RE = re.compile(r"^(?: {4,}|\t+)(?:[-*+]|\d+[.)])\s+")


def strip_code_blocks_preserving_lines(txt: str) -> tuple[str, list[bool]]:
    """CommonMark-compliant fence (3+/4+ backtick & ~~~ tilde) + 4-space indented code block masker."""
    lines = txt.splitlines()
    fence_char: str | None = None
    fence_len = 0
    fence_flags: list[bool] = []
    out_lines: list[str] = []

    in_indented_code = False
    in_list = False
    prev_blank = True
    prev_was_heading = False

    for ln in lines:
        if fence_char is None:
            m = _FENCE_OPEN_RE.match(ln)
            if m:
                marker, info = m.group(1), m.group(2)
                ch = marker[0]
                if ch == "~" or "`" not in info:
                    fence_char = ch
                    fence_len = len(marker)
                    in_indented_code = False
                    in_list = False
                    prev_blank = False
                    prev_was_heading = False
                    fence_flags.append(True)
                    out_lines.append("")
                    continue

            if not ln.strip():
                prev_blank = True
                prev_was_heading = False
                fence_flags.append(in_indented_code)
                out_lines.append("")
                continue

            is_4space = ln.startswith("    ") or ln.startswith("\t")
            if is_4space:
                if _NESTED_LIST_ITEM_RE.match(ln):
                    in_indented_code = False
                    in_list = True
                    prev_blank = False
                    prev_was_heading = False
                    fence_flags.append(False)
                    out_lines.append(ln)
                    continue
                if in_indented_code:
                    prev_blank = False
                    prev_was_heading = False
                    fence_flags.append(True)
                    out_lines.append("")
                    continue
                if (prev_blank or prev_was_heading) and (not in_list or ln.startswith("        ") or ln.startswith("\t\t")):
                    in_indented_code = True
                    prev_blank = False
                    prev_was_heading = False
                    fence_flags.append(True)
                    out_lines.append("")
                    continue

            in_indented_code = False
            prev_blank = False
            if "#" in ln and _HEADING_RE.match(ln):
                in_list = False
                prev_was_heading = True
            elif _LIST_ITEM_RE.match(ln):
                in_list = True
                prev_was_heading = False
            else:
                if not ln.startswith(" "):
                    in_list = False
                prev_was_heading = False

            fence_flags.append(False)
            out_lines.append(ln)
        else:
            m_close = re.match(r"^\s*(?:>\s*)*(" + re.escape(fence_char) + r"{3,})\s*$", ln)
            if m_close and len(m_close.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
                prev_blank = True
            fence_flags.append(True)
            out_lines.append("")

    return "\n".join(out_lines), fence_flags


def _build_markdown_context(
    prose_lines: list[str],
) -> tuple[list[tuple[bool, bool, bool]], list[list[str] | None]]:
    heading_stack: list[tuple[int, str]] = []
    cur_flags: tuple[bool, bool, bool] = (False, False, False)
    flags_per_line: list[tuple[bool, bool, bool]] = []
    table_headers_per_line: list[list[str] | None] = [None] * len(prose_lines)

    cur_headers: list[str] | None = None
    n = len(prose_lines)
    for i, ln in enumerate(prose_lines):
        if "#" in ln:
            mh = _HEADING_RE.match(ln)
            if mh:
                lvl = len(mh.group(1))
                title = mh.group(2).strip()
                while heading_stack and heading_stack[-1][0] >= lvl:
                    heading_stack.pop()
                heading_stack.append((lvl, title))
                hdg_str = " | ".join(h for _, h in heading_stack)
                cur_flags = (
                    bool(META_AUDIT_SECTION_RE.search(hdg_str)),
                    bool(PROPOSED_SECTION_RE.search(hdg_str)),
                    bool(UNREG_SECTION_RE.search(hdg_str)),
                )
                cur_headers = None
        flags_per_line.append(cur_flags)

        if "|" in ln:
            if cur_headers is None and i + 1 < n and "-" in prose_lines[i + 1] and _TABLE_SEP_RE.match(prose_lines[i + 1]):
                cur_headers = [c.strip() for c in ln.strip().strip("|").split("|")]
            table_headers_per_line[i] = cur_headers
        else:
            cur_headers = None

    return flags_per_line, table_headers_per_line


_ALL_CODE_EXTS: frozenset[str] = frozenset(ace_contracts.EXT_TO_LANG.keys())
_ALL_CITE_EXT_PAT = (
    r"java|glsl|vsh|fsh|vert|frag|comp|geom|tesc|tese|wgsl|json|gradle|kts|kt|"
    r"py|pyw|pyi|c|cc|cpp|cxx|hpp|hh|hxx|h|inl|rs|go|ts|mts|cts|tsx|js|mjs|cjs|jsx|"
    r"cs|lua|toml|yaml|yml|xml|properties|ps1|sh|md"
)
_FILE_EXT_SET: frozenset[str] = frozenset(
    _ALL_CITE_EXT_PAT.split("|") + ["txt", "class", "jar", "jmod", "cfg", "ini", "bat", "cmd", "sln", "csproj"]
)


_REPORT_META_PREFIX_RE = re.compile(
    r"^(?:stage\d+_|v\d+_|blind_eval_|ace_|quota_guard|proto_)",
    re.I,
)

_CODE_KEYWORDS_SKIP: frozenset[str] = frozenset({
    "true", "false", "null", "none", "void", "return", "if", "else", "for", "while",
    "class", "struct", "enum", "interface", "uniform", "const", "static", "public",
    "private", "protected", "final", "abstract", "override", "overwrite", "shadow",
    "inject", "redirect", "int", "uint", "float", "double", "bool", "boolean", "char",
    "byte", "short", "long", "string", "vec2", "vec3", "vec4", "ivec2", "ivec3", "ivec4",
    "mat2", "mat3", "mat4", "sampler2d", "sampler3d", "layout", "in", "out", "inout",
    "def", "fn", "func", "function", "let", "var", "mut", "pub", "impl", "trait",
    "async", "await", "import", "from", "export", "default", "case", "switch", "break",
    "continue", "try", "catch", "throw", "finally", "new", "this", "self", "super",
})

_MIXIN_HOOK_ANNS: tuple[str, ...] = (
    "Overwrite", "Inject", "Redirect", "Accessor", "Invoker",
    "ModifyArg", "ModifyArgs", "ModifyVariable", "ModifyConstant",
    "ModifyExpressionValue", "WrapOperation", "WrapWithCondition",
)
_MIXIN_HOOK_ANNS_LOWER: dict[str, str] = {a.lower(): a for a in _MIXIN_HOOK_ANNS}

_TARGET_PREP_RE = re.compile(
    r"(?:\b(?:into|target(?:ing|s)?|at|on|in|for|of)\s+(?:the\s+)?(?:target\s+)?(?:method\s+)?$|"
    r"(?:в|на|для)\s+(?:метод\s+)?$)",
    re.I,
)


def _expand_brace_glob(token: str, max_exp: int = 16) -> list[str]:
    """Expand bash brace-globs like `src/nest_{a,b,c}.glsl` into candidate paths (capped at `max_exp`)."""
    if "{" not in token or "}" not in token or "," not in token:
        return []
    results = [token]
    while True:
        expanded_any = False
        next_results: list[str] = []
        for cur in results:
            m = re.search(r"\{([^{}\s]+,[^{}\s]+)\}", cur)
            if not m:
                next_results.append(cur)
                continue
            expanded_any = True
            pre = cur[:m.start()]
            post = cur[m.end():]
            opts = [o.strip() for o in m.group(1).split(",")]
            if not opts or any(not o or any(c in o for c in ("*", "?", " ", "\t")) for o in opts):
                return []
            for o in opts:
                next_results.append(f"{pre}{o}{post}")
                if len(next_results) > max_exp:
                    return next_results[:max_exp]
        results = next_results
        if not expanded_any:
            break
    if len(results) <= 1:
        return []
    return list(dict.fromkeys(results))[:max_exp]


def _expand_shorthand_exts(token: str, max_exp: int = 8) -> list[str]:
    """Expand multi-extension shorthands like `foo.vsh/.fsh` or `src/a.h/.cpp` into candidate paths."""
    if "/." not in token:
        return []
    m = re.match(r"^([A-Za-z0-9_./\\-]+?)\.([A-Za-z0-9]{1,8})((?:/\.[A-Za-z0-9]{1,8})+)$", token)
    if not m:
        return []
    stem = m.group(1)
    first_ext = m.group(2)
    rest_exts = [seg.lstrip(".") for seg in m.group(3).split("/") if seg]
    all_exts = [first_ext] + rest_exts
    if len(all_exts) < 2 or not all(e.lower() in _FILE_EXT_SET for e in all_exts):
        return []
    return [f"{stem}.{ext}" for ext in all_exts[:max_exp]]


def _split_line_code_and_comments(line: str, rel_path: str, in_block_comment: bool) -> tuple[str, str]:
    """Split `line` into `(active_code_text, comment_text)` using `ace_common._scan_line_comment_ranges`."""
    ext = os.path.splitext(rel_path)[1].lower()
    if ext in (".py", ".pyw", ".pyi", ".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".properties", ".ps1"):
        # Simple quote-aware '#' split
        in_q = ""
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if in_q:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == in_q:
                    in_q = ""
            else:
                if ch in ('"', "'"):
                    in_q = ch
                elif ch == "#":
                    return line[:i], line[i:]
            i += 1
        return line, ""
    if ext in (".lua", ".sql"):
        idx = line.find("--")
        if idx >= 0:
            return line[:idx], line[idx:]
        return line, ""

    ranges, _end_blk = ace_common._scan_line_comment_ranges(line, ext, in_block_comment=in_block_comment)
    if not ranges:
        return line, ""
    code_parts: list[str] = []
    cmt_parts: list[str] = []
    pos = 0
    for lo, hi in ranges:
        if lo > pos:
            code_parts.append(line[pos:lo])
        cmt_parts.append(line[lo:hi])
        pos = max(pos, hi)
    if pos < len(line):
        code_parts.append(line[pos:])
    return " ".join(code_parts), " ".join(cmt_parts)


def _is_line_comment_only(line: str, rel_path: str, in_block_comment: bool) -> bool:
    """Return True iff `line` is non-empty and contains ONLY comments (zero code tokens)."""
    if not line or not line.strip():
        return False
    ext = os.path.splitext(rel_path)[1].lower()
    if ext in (".md", ".markdown", ".txt", ".json"):
        return False
    st = line.lstrip()
    if ext in (".py", ".pyw", ".pyi", ".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".properties", ".ps1"):
        return st.startswith("#")
    if ext in (".lua", ".sql"):
        return st.startswith("--")
    ranges, _end_blk = ace_common._scan_line_comment_ranges(line, ext, in_block_comment=in_block_comment)
    if not ranges:
        return False
    # Check whether any non-whitespace character exists outside all comment spans
    pos = 0
    for lo, hi in ranges:
        if line[pos:lo].strip():
            return False
        pos = max(pos, hi)
    if line[pos:].strip():
        return False
    return True


class RepoGroundTruth:
    """Polyglot (15-language) file-level-fingerprinted ground truth with live `os.path.isfile()` liveness checks."""

    def __init__(
        self,
        repo_root: str | Path,
        cache: ace_contracts.ContractCache,
        lazy: bool = True,
        *,
        repo_fp: str | None = None,
        walked_files: list[tuple[str, int, int]] | None = None,
    ):
        self.repo_root = Path(repo_root).resolve()
        self.cache = cache
        self.lazy = lazy
        self.repo_fp: str = ""
        self._walked_entries: list[tuple[str, int, int]] = []
        self.all_files: set[str] = set()
        self.by_basename: dict[str, list[str]] = {}
        self.line_counts: dict[str, int] = {}
        self._line_count_sigs: dict[str, tuple[int, int]] = {}
        self._file_lines_cache: dict[str, tuple[int, int, list[str], list[bool]]] = {}
        self.all_mixins: dict[str, list[dict[str, Any]]] = {}
        self.unregistered_mixins: dict[str, list[dict[str, Any]]] = {}
        self.contracts: dict[str, dict[str, Any]] = {}
        self.java_contracts = self.contracts  # Backward-compatible alias
        self.class_to_rels: dict[str, list[str]] = {}
        self.manifest_cache_hit: bool = False
        self._unreg_mixin_re: re.Pattern[str] | None = None
        self._all_mixin_re: re.Pattern[str] | None = None
        self._repo_prefix_tokens: set[str] = {
            self.repo_root.name.lower(),
            self.repo_root.parent.name.lower(),
        }
        if repo_fp is not None and walked_files is not None:
            self.repo_fp = str(repo_fp)
            self._walked_entries = list(walked_files)
        else:
            self.repo_fp, self._walked_entries = ace_common.get_fast_repo_fingerprint(
                self.repo_root, skip_fn=ace_common.should_skip_dir
            )
        self._init_ground_truth()

    def _compile_mixin_regexes(self) -> None:
        self._unreg_mixin_re = (
            re.compile(r"\b(" + "|".join(re.escape(k) for k in sorted(self.unregistered_mixins)) + r")\b")
            if self.unregistered_mixins
            else None
        )
        self._all_mixin_re = (
            re.compile(r"\b(" + "|".join(re.escape(k) for k in sorted(self.all_mixins)) + r")\b")
            if self.all_mixins
            else None
        )

    def _try_load_manifest_cache(self) -> bool:
        payload = self.cache.get_manifest_cache(key="verify_gt_v3")
        if not payload:
            return False
        if payload.get("repo_root") != str(self.repo_root):
            return False
        # Strict file-level NTFS-safe fingerprint check: ANY edit/add/delete invalidates instantly!
        if payload.get("repo_fp") != self.repo_fp:
            return False

        all_f = payload.get("all_files") or []
        self.all_files = set(all_f)
        self.by_basename = {}
        for rel in all_f:
            self.by_basename.setdefault(os.path.basename(rel).lower(), []).append(rel)
        self.all_mixins = payload.get("all_mixins") or {}
        self.unregistered_mixins = payload.get("unregistered_mixins") or {}
        self.class_to_rels = payload.get("class_to_rels") or {}
        self._compile_mixin_regexes()
        self.manifest_cache_hit = True
        return True

    def _init_ground_truth(self) -> None:
        if self.lazy and self._try_load_manifest_cache():
            return
        self._build()

    def _build(self) -> None:
        code_rels: list[str] = []
        java_rels: list[str] = []
        for rel, _mt, _sz in self._walked_entries:
            self.all_files.add(rel)
            base = os.path.basename(rel)
            self.by_basename.setdefault(base.lower(), []).append(rel)
            ext = os.path.splitext(base)[1].lower()
            if ext in _ALL_CODE_EXTS:
                code_rels.append(rel)
                stem = os.path.splitext(base)[0]
                if stem:
                    lst = self.class_to_rels.setdefault(stem, [])
                    if rel not in lst:
                        lst.append(rel)
                if ext == ".java":
                    java_rels.append(rel)

        # Fast Mixin discovery: reuse warm Manifest 2.5 or ContractCache mem before touching raw .java bytes
        mixin_java_rels: list[str] = []
        if self.lazy and java_rels:
            manifest_key = f"manifest_graph_v4:{ace_common.norm_path_key(str(self.repo_root))}"
            cached_m = self.cache.get_manifest_cache(key=manifest_key)
            if isinstance(cached_m, dict) and cached_m.get("repo_fp") == self.repo_fp:
                on_disk = (cached_m.get("mixins") or {}).get("on_disk") or []
                mixin_java_rels = sorted({str(x.get("rel_path") or "") for x in on_disk if x.get("rel_path")})
            else:
                for rel in java_rels:
                    mem_cd = self.cache.get_cached_contract_mem(rel)
                    if mem_cd is not None:
                        if any(c.get("mixin_badge") for c in (mem_cd.get("classes") or [])):
                            mixin_java_rels.append(rel)
                        continue
                    try:
                        if b"@Mixin" in (self.repo_root / rel).read_bytes():
                            mixin_java_rels.append(rel)
                    except OSError:
                        pass

        target_rels = mixin_java_rels if self.lazy else code_rels
        batch = self.cache.get_batch_contracts(target_rels)
        for rel, (cd, _) in batch.items():
            if not self.lazy:
                self.contracts[rel] = cd
                self.line_counts[rel] = cd["total_lines"]
            for cls in cd.get("classes") or []:
                for key in {cls["name"], cls["qualname"]}:
                    if key:
                        lst = self.class_to_rels.setdefault(key, [])
                        if rel not in lst:
                            lst.append(rel)
                if cls.get("mixin_badge"):
                    tgt_name = None
                    if cls.get("mixin_target"):
                        m_tgt = re.search(r"([A-Za-z0-9_]+)\.class", cls["mixin_target"])
                        if m_tgt:
                            tgt_name = m_tgt.group(1)
                    info = {
                        "name": cls["name"],
                        "fqcn": cls["fqcn"],
                        "rel_path": rel,
                        "ann_line": cls["mixin_ann_line"],
                        "decl_line": cls["decl_line"],
                        "start_line": cls["start_line"],
                        "end_line": cls["end_line"],
                        "target_name": tgt_name,
                        "badge": cls["mixin_badge"],
                        "registered": "REGISTERED in" in cls["mixin_badge"],
                    }
                    self.all_mixins.setdefault(cls["name"], []).append(info)
                    if not info["registered"]:
                        self.unregistered_mixins.setdefault(cls["name"], []).append(info)

        self.unregistered_mixins = {
            k: v for k, v in self.unregistered_mixins.items()
            if all(not x["registered"] for x in self.all_mixins.get(k, []))
        }
        self._compile_mixin_regexes()

        self.cache.set_manifest_cache(
            {
                "repo_root": str(self.repo_root),
                "repo_fp": self.repo_fp,
                "all_files": sorted(self.all_files),
                "all_mixins": self.all_mixins,
                "unregistered_mixins": self.unregistered_mixins,
                "class_to_rels": self.class_to_rels,
            },
            key="verify_gt_v3",
        )

    def ensure_contracts_for(self, rel_paths: Iterable[str]) -> int:
        missing: list[str] = []
        seen: set[str] = set()
        for rel in rel_paths:
            r = rel.replace("\\", "/")
            ext = os.path.splitext(r)[1].lower()
            if ext not in _ALL_CODE_EXTS or r in self.contracts or r in seen:
                continue
            if os.path.isfile(self.repo_root / r):
                seen.add(r)
                missing.append(r)
        if not missing:
            return 0
        batch = self.cache.get_batch_contracts(missing)
        for rel, (cd, _) in batch.items():
            self.contracts[rel] = cd
            self.line_counts[rel] = cd["total_lines"]
            for cls in cd.get("classes") or []:
                for key in {cls["name"], cls["qualname"]}:
                    if key:
                        lst = self.class_to_rels.setdefault(key, [])
                        if rel not in lst:
                            lst.append(rel)
        return len(batch)

    def get_line_count(self, rel: str) -> int | None:
        p = self.repo_root / rel
        try:
            st = p.stat()
            if not os.path.isfile(p):
                raise FileNotFoundError
        except OSError:
            self.line_counts.pop(rel, None)
            self._line_count_sigs.pop(rel, None)
            self.all_files.discard(rel)
            return None
        sig = (int(st.st_mtime_ns), int(st.st_size))
        if rel in self.line_counts and self._line_count_sigs.get(rel) == sig:
            return self.line_counts[rel]
        if rel in self.contracts:
            # Verify contract's stored size matches live file size
            cd = self.contracts[rel]
            if int(cd.get("size_bytes", -1)) == sig[1] and rel in self.line_counts:
                self._line_count_sigs[rel] = sig
                return self.line_counts[rel]
        cnt = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
        self.line_counts[rel] = cnt
        self._line_count_sigs[rel] = sig
        return cnt

    def _load_lines_and_block_flags(self, rel: str) -> tuple[list[str], list[bool]] | None:
        p = self.repo_root / rel
        try:
            st = p.stat()
        except OSError:
            return None
        sig = (int(st.st_mtime_ns), int(st.st_size))
        cached = self._file_lines_cache.get(rel)
        if cached is not None and cached[0] == sig[0] and cached[1] == sig[1]:
            return cached[2], cached[3]
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        flines = txt.splitlines()
        blk_flags = ace_common.compute_block_comment_entry_flags(flines, rel) if "/*" in txt else [False] * len(flines)
        self._file_lines_cache[rel] = (sig[0], sig[1], flines, blk_flags)
        return flines, blk_flags

    def is_comment_only_line(self, rel: str, line_no: int) -> bool:
        """Return True iff 1-based `line_no` in `rel` is pure comment-only (block-comment aware)."""
        if line_no < 1:
            return False
        loaded = self._load_lines_and_block_flags(rel)
        if loaded is None:
            return False
        flines, blk_flags = loaded
        if line_no > len(flines):
            return False
        return _is_line_comment_only(flines[line_no - 1], rel, blk_flags[line_no - 1])

    def classify_symbol_code_vs_comment(self, rel: str, sym: str) -> tuple[int, int]:
        """Count `(active_code_hits, comment_hits)` of exact identifier `sym` in `rel`."""
        loaded = self._load_lines_and_block_flags(rel)
        if loaded is None or not sym:
            return 0, 0
        flines, blk_flags = loaded
        sym_re = re.compile(rf"\b{re.escape(sym)}\b")
        code_hits = 0
        cmt_hits = 0
        for idx, fline in enumerate(flines):
            if sym not in fline:
                continue
            code_seg, cmt_seg = _split_line_code_and_comments(fline, rel, blk_flags[idx])
            if code_seg and sym_re.search(code_seg):
                code_hits += 1
            if cmt_seg and sym_re.search(cmt_seg):
                cmt_hits += 1
        return code_hits, cmt_hits

    def _is_live_file(self, rel: str) -> bool:
        """Always verify on-disk liveness so deleted files NEVER pass via stale manifest_cache."""
        abs_path = self.repo_root / rel
        if os.path.isfile(abs_path):
            return True
        self.all_files.discard(rel)
        self.line_counts.pop(rel, None)
        self._line_count_sigs.pop(rel, None)
        base_low = os.path.basename(rel).lower()
        cands = self.by_basename.get(base_low)
        if cands and rel in cands:
            self.by_basename[base_low] = [c for c in cands if c != rel]
        return False

    def find_ambiguous_candidates(self, raw_f: str) -> list[str]:
        """Return live matching repo paths when `raw_f` is ambiguous (>= 2 non-generic candidates)."""
        f = raw_f.replace("\\", "/").strip().lstrip("./")
        base_low = os.path.basename(f).lower()
        if "/" not in f and base_low in GENERIC_BASENAMES:
            return []
        cands = [c for c in list(self.by_basename.get(base_low, [])) if self._is_live_file(c)]
        if len(cands) <= 1:
            return []
        if "/" in f:
            suff = [c for c in cands if c.endswith("/" + f) or c == f]
            return suff if len(suff) >= 2 else []
        return sorted(cands)

    def resolve_file(self, raw_f: str) -> str | None:
        orig = raw_f.replace("\\", "/").strip()
        f = orig.lstrip("./")
        is_bare = "/" not in f

        if is_bare and f.lower() in GENERIC_BASENAMES:
            return None

        if not is_bare:
            for marker in ("src/main/", "src/test/", "tools/", "tests/", "packages/", "crates/"):
                idx = f.find(marker)
                if idx > 0:
                    prefix = f[:idx].rstrip("/").lower()
                    parts = [pt for pt in prefix.split("/") if pt]
                    if parts and any(pt in self._repo_prefix_tokens for pt in parts):
                        f = f[idx:]
                    break
            else:
                parts = f.split("/")
                if len(parts) >= 2 and parts[-1].lower() in GENERIC_BASENAMES:
                    if parts[-2].lower() in self._repo_prefix_tokens:
                        f = parts[-1]
                    else:
                        return None

        if f in self.all_files:
            if self._is_live_file(f):
                return f
            return None
        if "/" in f and os.path.isfile(self.repo_root / f):
            self.all_files.add(f)
            base_low = os.path.basename(f).lower()
            self.by_basename.setdefault(base_low, [])
            if f not in self.by_basename[base_low]:
                self.by_basename[base_low].append(f)
            return f

        base_low = os.path.basename(f).lower()
        if is_bare and base_low in GENERIC_BASENAMES:
            return None
        cands = [c for c in list(self.by_basename.get(base_low, [])) if self._is_live_file(c)]
        if len(cands) == 1:
            if "/" not in f:
                return cands[0]
            if cands[0].endswith("/" + f) or cands[0] == f:
                return cands[0]
        if len(cands) > 1:
            suff = [c for c in cands if c.endswith("/" + f) or c == f]
            if len(suff) == 1:
                return suff[0]
        return None


def _collect_methods_for_contract(cd: dict[str, Any]) -> list[dict[str, Any]]:
    """Return flattened list of all methods/functions across a contract dict (polyglot + GLSL)."""
    out: list[dict[str, Any]] = []
    if cd.get("lang") == "glsl" and cd.get("glsl"):
        for fn in cd["glsl"].get("functions") or []:
            out.append(fn)
        return out
    seen_ids: set[tuple[str, int, int]] = set()
    for c in cd.get("classes") or []:
        for m in c.get("methods") or []:
            k = (m["qualname"], int(m["start_line"]), int(m["end_line"]))
            if k not in seen_ids:
                seen_ids.add(k)
                out.append(m)
    for fn in cd.get("functions") or []:
        k = (fn["qualname"], int(fn["start_line"]), int(fn["end_line"]))
        if k not in seen_ids:
            seen_ids.add(k)
            out.append(fn)
    return out


def verify_report(
    report_text: str,
    gt: RepoGroundTruth,
    report_name: str = "<draft>",
) -> dict[str, Any]:
    """Zero-FP deterministic polyglot report/citation/mixin/symbol verifier across all 10 HARD_ERROR_CODES."""
    t0 = time.perf_counter()
    prose_txt, _ = strip_code_blocks_preserving_lines(report_text)
    prose_lines = prose_txt.splitlines()
    sec_flags, table_headers = _build_markdown_context(prose_lines)

    hard_denies: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    cite_re = re.compile(
        rf"(?<![A-Za-z0-9_])([A-Za-z0-9_./\\-]+\.(?:{_ALL_CITE_EXT_PAT})):L?(\d+)(?:\s*[-–]\s*L?(\d+))?(\+)?"
    )
    # Dotted Class/Outer.Inner.method: `SPIRVUtils.ShaderReleaser.invoke(...)` (File.ext:L173-L185)
    sym_dot_re = re.compile(
        r"`([A-Z][A-Za-z0-9_]*(?:\.[A-Z][A-Za-z0-9_]*)*)\.([a-zA-Z_][A-Za-z0-9_]*)(?:\([^)]*\))?`\s*\(([^)]{2,160})\)"
    )
    # Scoped C++/Rust Ns::Cls::method or Struct::method: `Renderer::draw(...)` (file.rs:L10-L20)
    sym_scoped_re = re.compile(
        r"`([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)::([A-Za-z_][A-Za-z0-9_]*)(?:\([^)]*\))?`\s*\(([^)]{2,160})\)"
    )
    # Standalone function with parens or explicit file:range: `compute_weight(...)` (`math.glsl:L1-L7`)
    sym_standalone_re = re.compile(
        r"`([a-z_][A-Za-z0-9_]*)(?:\([^)]*\))`\s*\(([^)]{2,160})\)"
        r"|`([a-z_][A-Za-z0-9_]*)`\s*\((`?[A-Za-z0-9_./\\-]+\.(?:" + _ALL_CITE_EXT_PAT + r"):L\d+[^)]{0,80})\)"
    )
    range_re = re.compile(
        rf"(?:`?([A-Za-z0-9_./\\-]+\.(?:{_ALL_CITE_EXT_PAT})):)?L(\d+)(?:\s*[-–]\s*L?(\d+))?`?"
    )
    line_count_re = re.compile(
        rf"`?([A-Za-z0-9_./\\-]+\.(?:{_ALL_CITE_EXT_PAT}))`?(?!\s*:)"
        r"([^`\n]{0,24}?)"
        r"(?:\(\s*(?:total\s+|всего\s+)?(\d{1,6})\s*(?:L\b|lines?\b|LOC\b|строк[аи]?)\s*\)"
        r"|(?:[-—–:]\s*)(?:total\s+|всего\s+)?(\d{1,6})\s*(?:L\b|lines?\b|LOC\b|строк[аи]?))",
        re.I,
    )
    shadow_re = re.compile(
        r"(?<![A-Za-z0-9_~><+±])(\d+)\s+(?:(?:total|all|exact(?:ly)?|всего|ровно)\s+)?`?@Shadow`?(?:\*\*)?(?![A-Za-z])",
        re.I,
    )
    shadow_inv_paren_re = re.compile(
        r"`?@Shadow`?(?:\*\*)?\s*\(\s*(\d+)\s+(fields?|methods?|members?|полей|поля|методов|метода|членов)"
        r"(?:\s*[,+/]\s*(\d+)\s+(fields?|methods?|полей|поля|методов|метода))?\s*\)",
        re.I,
    )
    shadow_inv_colon_re = re.compile(
        r"`?@Shadow`?(?:\*\*)?\s*[:=—–]\s*(\d+)(?:\s+(fields?|methods?|members?|полей|поля|методов|метода|членов))?(?!\s*(?:%|ms\b|kb\b|mb\b|b\b))",
        re.I,
    )
    _hook_ann_alt = "|".join(_MIXIN_HOOK_ANNS)
    hook_combined_re = re.compile(
        rf"(?<![A-Za-z0-9_~><+±])(\d+)\s+(?:(?:total|all|exact(?:ly)?|всего|ровно)\s+)?"
        rf"(`?@(?:{_hook_ann_alt})`?(?:\s*[/,+&]\s*`?@(?:{_hook_ann_alt})`?)+)"
        rf"(?:\s+(hooks?|methods?|annotations?|хуков|методов))?",
        re.I,
    )
    hook_single_re = re.compile(
        rf"(?<![A-Za-z0-9_~><+±/])(\d+)\s+(?:(?:total|all|exact(?:ly)?|всего|ровно)\s+)?"
        rf"`?@({_hook_ann_alt})`?(?:\*\*)?(?![A-Za-z/])",
        re.I,
    )
    hook_inv_re = re.compile(
        rf"`?@({_hook_ann_alt})`?(?:\*\*)?\s*(?:\(\s*(\d+)(?:\s+(?:hooks?|methods?|annotations?|хуков|методов))?\s*\)|[:=—–]\s*(\d+)(?:\s+(?:hooks?|methods?|annotations?|хуков|методов))?)",
        re.I,
    )
    mixin_ann_trigger_re = re.compile(r"@(?:Shadow|Overwrite|Inject|Redirect|Accessor|Invoker|Modify|WrapOperation)\b")

    # PRE-PASS: lazy cited-files-only contract loading across ALL 15 languages
    cited_code_rels: set[str] = set()
    for ln in prose_lines:
        if not ln:
            continue
        if ":" in ln:
            for m in cite_re.finditer(ln):
                rel = gt.resolve_file(m.group(1))
                if rel and os.path.splitext(rel)[1].lower() in _ALL_CODE_EXTS:
                    cited_code_rels.add(rel)
        if "`" in ln and "(" in ln:
            for rx in (sym_dot_re, sym_scoped_re):
                for sm in rx.finditer(ln):
                    cls_full, paren_body = sm.group(1), sm.group(3)
                    for rm in range_re.finditer(paren_body):
                        if rm.group(1):
                            r = gt.resolve_file(rm.group(1))
                            if r and os.path.splitext(r)[1].lower() in _ALL_CODE_EXTS:
                                cited_code_rels.add(r)
                    for cls_tok in {cls_full, cls_full.split(".")[-1].split("::")[-1], cls_full.split(".")[0].split("::")[0]}:
                        for r in gt.class_to_rels.get(cls_tok, []):
                            if os.path.splitext(r)[1].lower() in _ALL_CODE_EXTS:
                                cited_code_rels.add(r)
            for sm in sym_standalone_re.finditer(ln):
                paren_body = sm.group(2) or sm.group(4) or ""
                for rm in range_re.finditer(paren_body):
                    if rm.group(1):
                        r = gt.resolve_file(rm.group(1))
                        if r and os.path.splitext(r)[1].lower() in _ALL_CODE_EXTS:
                            cited_code_rels.add(r)
        if "@" in ln and mixin_ann_trigger_re.search(ln):
            for cn in re.findall(r"\b([A-Z][A-Za-z0-9_]+(?:Mixin|M))\b", ln):
                for r in gt.class_to_rels.get(cn, []):
                    if r.endswith(".java"):
                        cited_code_rels.add(r)
            if gt._all_mixin_re is not None:
                for mn in gt._all_mixin_re.findall(ln):
                    for inf in gt.all_mixins.get(mn, []):
                        cited_code_rels.add(inf["rel_path"])

    newly_loaded = gt.ensure_contracts_for(sorted(cited_code_rels))

    # CHECK 1 & 2: File:Line citations (OOB_LINE, MISSING_FILE, AMBIGUOUS_BASENAME_CITE, COMMENT_ONLY_CITE)
    cite_count = 0
    seen_oob: set[str] = set()
    seen_missing: set[str] = set()
    seen_ambig: set[str] = set()
    seen_comment: set[str] = set()

    for ln_idx, ln in enumerate(prose_lines, 1):
        if not ln or ":" not in ln:
            continue
        in_meta_sec, in_proposed_sec, _ = sec_flags[ln_idx - 1]
        for m in cite_re.finditer(ln):
            cite_count += 1
            raw_f = m.group(1).replace("\\", "/")
            s_ln = int(m.group(2))
            e_ln = int(m.group(3)) if m.group(3) else s_ln
            has_plus = bool(m.group(4))

            base_low = os.path.basename(raw_f).lower()
            # Fix B10: skip meta report prefixes ONLY when basename is NOT an actual file in this repo!
            if _REPORT_META_PREFIX_RE.match(base_low) and base_low not in gt.by_basename:
                continue

            rel = gt.resolve_file(raw_f)
            if rel is None:
                # Check ambiguous basename (>= 2 live candidates -> AMBIGUOUS_BASENAME_CITE + OOB_LINE if > max)
                amb_cands = gt.find_ambiguous_candidates(raw_f)
                if len(amb_cands) >= 2:
                    if not (in_meta_sec or in_proposed_sec):
                        amb_key = f"{raw_f}:L{s_ln}-{e_ln}"
                        if amb_key not in seen_ambig:
                            seen_ambig.add(amb_key)
                            cand_preview = ", ".join(amb_cands[:4]) + (f" (+{len(amb_cands)-4})" if len(amb_cands) > 4 else "")
                            warnings.append({
                                "code": "AMBIGUOUS_BASENAME_CITE",
                                "report_line": ln_idx,
                                "detail": f"{raw_f}:L{s_ln}{f'-L{e_ln}' if e_ln != s_ln else ''} matches {len(amb_cands)} files: {cand_preview}",
                            })
                        cand_lens = [gt.get_line_count(c) or 0 for c in amb_cands]
                        max_l = max(cand_lens) if cand_lens else 0
                        if max_l > 0 and (s_ln < 1 or e_ln > max_l or e_ln < s_ln):
                            local_clause = ln[max(0, m.start() - 100):min(len(ln), m.end() + 100)]
                            if not (META_DEFECT_QUOTE_RE.search(local_clause) or POST_PATCH_OOB_RE.search(local_clause)):
                                oob_k = f"AMBIG:{raw_f}:L{s_ln}-{e_ln}"
                                if oob_k not in seen_oob:
                                    seen_oob.add(oob_k)
                                    hard_denies.append({
                                        "code": "OOB_LINE",
                                        "report_line": ln_idx,
                                        "detail": f"{raw_f}:L{s_ln}{f'-L{e_ln}' if e_ln != s_ln else ''} exceeds ALL {len(amb_cands)} matching files (max {max_l}L)",
                                    })
                    continue

                norm_raw = raw_f.lstrip("./")
                _repo_anchors = ("src/main/", "src/test/", "src/", "tests/", "test/", "packages/", "crates/", "lib/", "pkg/", "app/", "include/")
                for mk in _repo_anchors:
                    ix = norm_raw.find(mk)
                    if ix >= 0:
                        prefix = norm_raw[:ix].rstrip("/").lower()
                        if ix == 0 or any(pt in gt._repo_prefix_tokens for pt in prefix.split("/")):
                            norm_raw = norm_raw[ix:]
                        break
                top_seg = norm_raw.split("/", 1)[0] if "/" in norm_raw else ""
                is_anchored = norm_raw.startswith(("src/main/", "src/test/")) or (
                    norm_raw.startswith(_repo_anchors) and bool(top_seg) and (gt.repo_root / top_seg).is_dir()
                )
                if is_anchored:
                    if os.path.isfile(gt.repo_root / norm_raw):
                        continue
                    local_clause = ln[max(0, m.start() - 100):min(len(ln), m.end() + 100)]
                    ctx_block = "\n".join(prose_lines[max(0, ln_idx - 3):min(len(prose_lines), ln_idx + 2)])
                    if in_proposed_sec or in_meta_sec or META_DEFECT_QUOTE_RE.search(local_clause) or PROPOSED_NEW_RE.search(ctx_block):
                        warnings.append({
                            "code": "PROPOSED_OR_MISSING_FILE",
                            "report_line": ln_idx,
                            "detail": f"{norm_raw}:L{s_ln} (skipped hard-deny: proposed/new/meta context)",
                        })
                    else:
                        if norm_raw not in seen_missing:
                            seen_missing.add(norm_raw)
                            hard_denies.append({
                                "code": "MISSING_FILE",
                                "report_line": ln_idx,
                                "detail": f"Referenced repo file does not exist: {norm_raw} (cited at :L{s_ln})",
                            })
                continue

            total_l = gt.get_line_count(rel)
            if total_l is None:
                continue

            if s_ln < 1 or e_ln > total_l or e_ln < s_ln:
                local_clause = ln[max(0, m.start() - 100):min(len(ln), m.end() + 100)]
                if in_meta_sec or in_proposed_sec or META_DEFECT_QUOTE_RE.search(local_clause) or POST_PATCH_OOB_RE.search(local_clause):
                    warnings.append({
                        "code": "OOB_POST_PATCH_OR_META_CITE",
                        "report_line": ln_idx,
                        "detail": f"{rel}:L{s_ln}-{e_ln} > {total_l}L (post-patch/meta context)",
                    })
                else:
                    key = f"{rel}:L{s_ln}-{e_ln}"
                    if key not in seen_oob:
                        seen_oob.add(key)
                        hard_denies.append({
                            "code": "OOB_LINE",
                            "report_line": ln_idx,
                            "detail": f"{rel}:L{s_ln}{f'-L{e_ln}' if e_ln != s_ln else ''}{'+' if has_plus else ''} exceeds file length ({total_l}L)",
                        })
            else:
                if has_plus:
                    warnings.append({
                        "code": "OPEN_ENDED_PLUS_RANGE",
                        "report_line": ln_idx,
                        "detail": f"{rel}:L{s_ln}-L{e_ln}+ uses truncated '+' bound (file has {total_l}L)",
                    })
                # Advisory COMMENT_ONLY_CITE for single-line citations pointing at pure comment lines
                if s_ln == e_ln and not (in_meta_sec or in_proposed_sec):
                    if gt.is_comment_only_line(rel, s_ln):
                        win_ctx = "\n".join(prose_lines[max(0, ln_idx - 2):min(len(prose_lines), ln_idx + 1)])
                        if not COMMENT_QUALIFIER_RE.search(win_ctx):
                            ck = f"{rel}:L{s_ln}"
                            if ck not in seen_comment:
                                seen_comment.add(ck)
                                warnings.append({
                                    "code": "COMMENT_ONLY_CITE",
                                    "report_line": ln_idx,
                                    "detail": f"{rel}:L{s_ln} points to a comment-only line (no active code)",
                                })

    # CHECK 1b: Backticked non-:L paths, brace-globs `{a,b,c}`, and `.ext1/.ext2` shorthand expansion
    _repo_anchors_1b = (
        "src/main/", "src/test/", "src/", "tests/", "test/", "packages/",
        "crates/", "lib/", "pkg/", "app/", "include/", "payload/", "tools/", "scripts/", "docs/",
    )
    _plain_path_re = re.compile(rf"^[A-Za-z0-9_./\\-]+\.(?:{_ALL_CITE_EXT_PAT})$")
    _cite_ext_end_re = re.compile(rf"\.(?:{_ALL_CITE_EXT_PAT})$", re.I)
    seen_glob_err: set[str] = set()
    seen_short_err: set[str] = set()
    seen_bt_missing: set[str] = set()

    def _norm_repo_cand(raw_tok: str) -> str:
        n_tok = raw_tok.replace("\\", "/").strip().lstrip("./")
        for mk in _repo_anchors_1b:
            ix = n_tok.find(mk)
            if ix >= 0:
                pref = n_tok[:ix].rstrip("/").lower()
                if ix == 0 or any(pt in gt._repo_prefix_tokens for pt in pref.split("/")):
                    n_tok = n_tok[ix:]
                break
        return n_tok

    def _is_anchored_repo_path(norm_tok: str) -> bool:
        if "/" not in norm_tok:
            return False
        if norm_tok.startswith(("src/main/", "src/test/")):
            return True
        top_seg = norm_tok.split("/", 1)[0]
        return bool(top_seg) and (gt.repo_root / top_seg).is_dir()

    def _exists_in_repo(raw_tok: str) -> bool:
        norm_tok = _norm_repo_cand(raw_tok)
        if not norm_tok:
            return False
        if gt.resolve_file(norm_tok) is not None:
            return True
        if os.path.isfile(gt.repo_root / norm_tok):
            return True
        if len(gt.find_ambiguous_candidates(norm_tok)) >= 2:
            return True
        # Bare generic basename exists at repo root or in by_basename
        base_low = os.path.basename(norm_tok).lower()
        if "/" not in norm_tok and base_low in GENERIC_BASENAMES:
            return any(os.path.isfile(gt.repo_root / c) for c in gt.by_basename.get(base_low, []))
        return False

    for ln_idx, ln in enumerate(prose_lines, 1):
        if not ln or "`" not in ln:
            continue
        in_meta_sec, in_proposed_sec, _ = sec_flags[ln_idx - 1]
        if in_meta_sec or in_proposed_sec:
            continue
        ctx_block: str | None = None
        for bm in re.finditer(r"`([^`\n]{3,180})`", ln):
            raw_tok = bm.group(1).strip()
            if not raw_tok or any(ch in raw_tok for ch in (" ", "\t", "*", "?", "$", "<", ">", "(", ")", "=", ";", "|")):
                continue
            if "://" in raw_tok or raw_tok.startswith(("-", "@", "#")):
                continue
            # Strip trailing :L10-L20 for brace-glob / shorthand inspection
            has_line_suffix = bool(re.search(r":L?\d+", raw_tok))
            tok_no_line = re.sub(r":L?\d+(?:\s*[-–]\s*L?\d+)?\+?$", "", raw_tok).strip()
            local_clause = ln[max(0, bm.start() - 100):min(len(ln), bm.end() + 100)]

            # 1b-i: Bash brace-glob `{a,b,c}` expansion
            if "{" in tok_no_line and "}" in tok_no_line and "," in tok_no_line:
                exps = _expand_brace_glob(tok_no_line, max_exp=16)
                valid_exps = [e for e in exps if _cite_ext_end_re.search(e)]
                if valid_exps:
                    existing = [e for e in valid_exps if _exists_in_repo(e)]
                    missing = [e for e in valid_exps if e not in existing]
                    if missing and (existing or _is_anchored_repo_path(_norm_repo_cand(valid_exps[0]))):
                        if ctx_block is None:
                            ctx_block = "\n".join(prose_lines[max(0, ln_idx - 3):min(len(prose_lines), ln_idx + 2)])
                        if META_DEFECT_QUOTE_RE.search(local_clause) or PROPOSED_NEW_RE.search(ctx_block):
                            continue
                        gk = f"{tok_no_line}:{','.join(missing[:4])}"
                        if gk not in seen_glob_err:
                            seen_glob_err.add(gk)
                            hard_denies.append({
                                "code": "MISSING_GLOB_EXPANSION",
                                "report_line": ln_idx,
                                "detail": f"Brace-glob `{tok_no_line}` expands to missing file(s): {', '.join(missing[:6])}",
                            })
                continue

            # 1b-ii: Multi-extension shorthand `foo.vsh/.fsh`
            if "/." in tok_no_line:
                exps = _expand_shorthand_exts(tok_no_line, max_exp=8)
                if exps:
                    existing = [e for e in exps if _exists_in_repo(e)]
                    missing = [e for e in exps if e not in existing]
                    if missing and (existing or _is_anchored_repo_path(_norm_repo_cand(exps[0]))):
                        if ctx_block is None:
                            ctx_block = "\n".join(prose_lines[max(0, ln_idx - 3):min(len(prose_lines), ln_idx + 2)])
                        if META_DEFECT_QUOTE_RE.search(local_clause) or PROPOSED_NEW_RE.search(ctx_block):
                            continue
                        sk = f"{tok_no_line}:{','.join(missing[:4])}"
                        if sk not in seen_short_err:
                            seen_short_err.add(sk)
                            hard_denies.append({
                                "code": "INVALID_SHORTHAND_PATH",
                                "report_line": ln_idx,
                                "detail": f"Shorthand path `{tok_no_line}` expands to missing file(s): {', '.join(missing[:6])}",
                            })
                continue

            # 1b-iii: Plain backticked non-:L repo-anchored path
            if has_line_suffix or ":" in raw_tok or "/" not in raw_tok or ".." in raw_tok:
                continue
            if ln[bm.end():bm.end() + 1] == ":":
                continue
            if not _plain_path_re.match(raw_tok):
                continue
            norm_tok = _norm_repo_cand(raw_tok)
            base_low = os.path.basename(norm_tok).lower()
            if _REPORT_META_PREFIX_RE.match(base_low) and base_low not in gt.by_basename:
                continue
            if not _is_anchored_repo_path(norm_tok):
                continue
            if _exists_in_repo(norm_tok):
                continue
            if norm_tok in seen_missing or norm_tok in seen_bt_missing:
                continue
            if ctx_block is None:
                ctx_block = "\n".join(prose_lines[max(0, ln_idx - 3):min(len(prose_lines), ln_idx + 2)])
            if META_DEFECT_QUOTE_RE.search(local_clause) or PROPOSED_NEW_RE.search(ctx_block):
                continue
            seen_bt_missing.add(norm_tok)
            hard_denies.append({
                "code": "MISSING_BACKTICK_PATH",
                "report_line": ln_idx,
                "detail": f"Backticked repo path does not exist: {norm_tok}",
            })

    # CHECK 1c: PROSE_SYMBOL_COMMENT_ONLY (warning) — file.ext cited with parenthesized/backticked symbols only in comments
    _file_no_line_re = re.compile(
        rf"(?<![A-Za-z0-9_])`?([A-Za-z0-9_./\\-]+\.(?:{_ALL_CITE_EXT_PAT}))`?(?!\s*:L?\d)"
    )
    _non_comment_check_exts = frozenset({".json", ".md", ".markdown", ".txt", ".xml", ".properties"})
    seen_prose_cmt: set[str] = set()
    for ln_idx, ln in enumerate(prose_lines, 1):
        if not ln or "." not in ln:
            continue
        in_meta_sec, in_proposed_sec, _ = sec_flags[ln_idx - 1]
        if in_meta_sec or in_proposed_sec:
            continue
        win_ctx = "\n".join(prose_lines[max(0, ln_idx - 2):min(len(prose_lines), ln_idx + 1)])
        if COMMENT_QUALIFIER_RE.search(win_ctx):
            continue
        f_matches = list(_file_no_line_re.finditer(ln))
        if not f_matches:
            continue
        for fi, fm in enumerate(f_matches):
            raw_f = fm.group(1).replace("\\", "/")
            rel = gt.resolve_file(raw_f)
            if not rel:
                continue
            ext = os.path.splitext(rel)[1].lower()
            if ext not in _ALL_CODE_EXTS or ext in _non_comment_check_exts:
                continue
            local_clause = ln[max(0, fm.start() - 80):min(len(ln), fm.end() + 140)]
            if META_DEFECT_QUOTE_RE.search(local_clause):
                continue
            next_f_pos = f_matches[fi + 1].start() if fi + 1 < len(f_matches) else len(ln)
            after_seg = ln[fm.end():min(next_f_pos, fm.end() + 140)]
            if "|" in after_seg:
                after_seg = after_seg.split("|", 1)[0]
            if not after_seg.strip():
                continue

            cand_syms: list[str] = []
            # 1) Backticked identifiers in immediate right clause
            for bm in re.finditer(r"`([A-Za-z_][A-Za-z0-9_]{2,64})(?:\(\))?`", after_seg):
                sym = bm.group(1)
                if sym not in cand_syms:
                    cand_syms.append(sym)
            # 2) Parenthesized identifier list immediately following file mention: `file.glsl` (SymA, SymB)
            m_par = re.match(r"^\s*[-—–:]?\s*\(([^()\n]{3,120})\)", after_seg)
            if m_par:
                for tok in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]{2,64})\b", m_par.group(1)):
                    # Require code-like shape (underscore or mixedCase) for unbackticked tokens -> 0% prose FP
                    if ("_" in tok or (any(c.isupper() for c in tok) and any(c.islower() for c in tok))) and tok not in cand_syms:
                        cand_syms.append(tok)

            for sym in cand_syms:
                if sym.lower() in _CODE_KEYWORDS_SKIP or sym.lower() in _FILE_EXT_SET:
                    continue
                code_hits, cmt_hits = gt.classify_symbol_code_vs_comment(rel, sym)
                if code_hits == 0 and cmt_hits >= 1:
                    pk = f"{rel}:{sym}"
                    if pk not in seen_prose_cmt:
                        seen_prose_cmt.add(pk)
                        warnings.append({
                            "code": "PROSE_SYMBOL_COMMENT_ONLY",
                            "report_line": ln_idx,
                            "detail": f"Identifier `{sym}` cited with {rel} appears 0 times in active code and {cmt_hits} time(s) only in comments",
                        })

    # CHECK 2b: WRONG_FILE_LINE_COUNT (explicit total line-count assertions adjacent to resolved files)
    seen_lc_err: set[str] = set()
    for ln_idx, ln in enumerate(prose_lines, 1):
        if not ln:
            continue
        in_meta_sec, in_proposed_sec, _ = sec_flags[ln_idx - 1]
        if in_meta_sec or in_proposed_sec:
            continue
        for lm in line_count_re.finditer(ln):
            raw_f = lm.group(1).replace("\\", "/")
            between = lm.group(2) or ""
            claimed_s = lm.group(3) or lm.group(4)
            if not claimed_s:
                continue
            claimed = int(claimed_s)
            if claimed < 2:
                continue
            if DELTA_OR_APPROX_COUNT_RE.search(between):
                continue
            # Also check immediately before the number inside the matched text
            num_pos = lm.start(3) if lm.group(3) else lm.start(4)
            pre_num = ln[max(0, num_pos - 24):num_pos]
            if DELTA_OR_APPROX_COUNT_RE.search(pre_num):
                continue
            local_clause = ln[max(0, lm.start() - 80):min(len(ln), lm.end() + 80)]
            if META_DEFECT_QUOTE_RE.search(local_clause) or POST_PATCH_OOB_RE.search(local_clause) or PROPOSED_NEW_RE.search(local_clause):
                continue
            rel = gt.resolve_file(raw_f)
            if not rel:
                continue
            actual = gt.get_line_count(rel)
            if actual is None or actual < 1:
                continue
            if abs(claimed - actual) > 1:
                lc_key = f"{rel}:{claimed}!={actual}"
                if lc_key not in seen_lc_err:
                    seen_lc_err.add(lc_key)
                    hard_denies.append({
                        "code": "WRONG_FILE_LINE_COUNT",
                        "report_line": ln_idx,
                        "detail": f"{rel} claimed {claimed}L vs actual {actual}L on disk",
                    })

    # CHECK 3: Unregistered @Mixin cited as active
    if gt._unreg_mixin_re is not None:
        flagged_unreg: set[str] = set()
        for ln_idx, ln in enumerate(prose_lines, 1):
            if not ln:
                continue
            in_meta_sec, _, in_unreg_sec = sec_flags[ln_idx - 1]
            if in_unreg_sec or in_meta_sec:
                continue
            for mm in gt._unreg_mixin_re.finditer(ln):
                mname = mm.group(1)
                if mname in flagged_unreg:
                    continue
                local_clause = ln[max(0, mm.start() - 100):min(len(ln), mm.end() + 100)]
                if META_DEFECT_QUOTE_RE.search(local_clause):
                    continue
                minfo = gt.unregistered_mixins[mname][0]
                if "|" in ln:
                    win = ln
                else:
                    p_lines = [ln]
                    for delta in (-1, -2):
                        k = (ln_idx - 1) + delta
                        if k < 0 or not prose_lines[k].strip() or "|" in prose_lines[k]:
                            break
                        p_lines.insert(0, prose_lines[k])
                    for delta in (1, 2):
                        k = (ln_idx - 1) + delta
                        if k >= len(prose_lines) or not prose_lines[k].strip() or "|" in prose_lines[k]:
                            break
                        p_lines.append(prose_lines[k])
                    win = "\n".join(p_lines)
                if not UNREG_QUALIFIER_RE.search(win):
                    flagged_unreg.add(mname)
                    hard_denies.append({
                        "code": "UNREGISTERED_MIXIN_AS_ACTIVE",
                        "report_line": ln_idx,
                        "detail": f"{mname} ({minfo['rel_path']}) is @Mixin but UNREGISTERED/DEAD in *.mixins.json, cited without unregistered/dead qualifier",
                    })

    # CHECK 4: Polyglot symbol-to-line-range checks (all 15 languages):
    #   - NONEXISTENT_SYMBOL_AT_RANGE
    #   - SYMBOL_RANGE_DISJOINT
    #   - INNER_CLASS_SPAN_FOR_METHOD
    #   - SYMBOL_RANGE_BLEEDS_SIBLING
    seen_sym_err: set[str] = set()

    def _check_symbol_citation(
        ln_idx: int,
        ln: str,
        match_start: int,
        match_end: int,
        cls_n: str | None,
        mth_n: str,
        paren_body: str,
        disp_sym: str,
    ) -> None:
        if mth_n.lower() in _FILE_EXT_SET:
            return
        pb_low = paren_body.lower()
        if any(tok in pb_low for tok in ("->", "→", "called", "caller", "вызов", "из ")):
            return

        ranges = list(range_re.finditer(paren_body))
        if not ranges:
            return
        raw_before = ln[max(0, match_start - 60):match_start]
        for sep_ch in ("|", ";", "."):
            if sep_ch in raw_before:
                raw_before = raw_before.rsplit(sep_ch, 1)[-1]
        before = raw_before.strip()
        if CALL_VERB_RE.search(before):
            return

        explicit_f = ranges[0].group(1)
        rel: str | None = None
        if explicit_f:
            rel = gt.resolve_file(explicit_f)
        elif cls_n:
            cls_leaf = cls_n.split(".")[-1].split("::")[-1]
            cls_outer = cls_n.split(".")[0].split("::")[0]
            line_code_files = {
                os.path.basename(x.replace("\\", "/"))
                for x in re.findall(rf"[A-Za-z0-9_./\\-]+\.(?:{_ALL_CITE_EXT_PAT})", ln)
            }
            for cand_cls in (cls_leaf, cls_outer):
                crels = gt.class_to_rels.get(cand_cls, [])
                if len(crels) == 1:
                    if not line_code_files or os.path.basename(crels[0]) in line_code_files:
                        rel = crels[0]
                        break
        if not rel or rel not in gt.contracts:
            return
        cd = gt.contracts[rel]

        cited_ranges: list[tuple[int, int]] = []
        for rm in ranges:
            rf = rm.group(1)
            if rf and gt.resolve_file(rf) != rel:
                continue
            s0 = int(rm.group(2))
            e0 = int(rm.group(3)) if rm.group(3) else s0
            cited_ranges.append((s0, e0))
        if not cited_ranges:
            return

        is_field = False
        matching_cls: list[dict[str, Any]] = []
        matching_methods: list[tuple[dict[str, Any] | None, dict[str, Any]]] = []
        sibling_pool: list[dict[str, Any]] = []

        if cls_n:
            cls_dot = cls_n.replace("::", ".")
            cls_leaf = cls_dot.split(".")[-1]
            for c in cd.get("classes") or []:
                cq_dot = c["qualname"].replace("::", ".")
                if c["name"] == cls_n or cq_dot == cls_dot or cq_dot.endswith("." + cls_dot) or c["name"] == cls_leaf:
                    matching_cls.append(c)
            if not matching_cls:
                return
            # Prefer exact qualname match over outer/leaf collision when nested class named explicitly
            exact_q = [c for c in matching_cls if c["qualname"].replace("::", ".") == cls_dot]
            if exact_q:
                matching_cls = exact_q
            for c in matching_cls:
                for f in c.get("fields") or []:
                    if f["name"] == mth_n:
                        is_field = True
                for m in c.get("methods") or []:
                    sibling_pool.append(m)
                    if m["name"] == mth_n:
                        matching_methods.append((c, m))
            if is_field:
                return
        else:
            # Standalone function check (GLSL, Python, C/C++, TS/JS, Rust, Go, Lua, WGSL)
            all_m = _collect_methods_for_contract(cd)
            sibling_pool = all_m
            for m in all_m:
                if m["name"] == mth_n:
                    matching_methods.append((None, m))
            # Check module constants so referencing a constant isn't flagged as missing fn
            if not matching_methods and any(c["name"] == mth_n for c in (cd.get("constants") or [])):
                return

        ctx_block = "\n".join(prose_lines[max(0, ln_idx - 3):min(len(prose_lines), ln_idx + 2)])
        local_clause = ln[max(0, match_start - 100):min(len(ln), match_end + 100)]

        if not matching_methods:
            has_multiln = any(e0 > s0 for s0, e0 in cited_ranges)
            if has_multiln:
                s0, e0 = cited_ranges[0]
                enclosing_other = [
                    f"{m['name']}(L{m['start_line']}-L{m['end_line']})"
                    for m in sibling_pool
                    if m["start_line"] <= e0 and m["end_line"] >= s0
                ]
                if enclosing_other:
                    if PROPOSED_NEW_RE.search(ctx_block) or META_DEFECT_QUOTE_RE.search(local_clause):
                        return
                    key = f"NO_SYM:{rel}:{disp_sym}:L{s0}-{e0}"
                    if key not in seen_sym_err:
                        seen_sym_err.add(key)
                        hard_denies.append({
                            "code": "NONEXISTENT_SYMBOL_AT_RANGE",
                            "report_line": ln_idx,
                            "detail": f"{disp_sym} does NOT exist in {rel}; cited L{s0}-L{e0} actually lies inside {', '.join(enclosing_other[:2])}",
                        })
            return

        method_spans = [(int(m["start_line"]), int(m["end_line"])) for _c, m in matching_methods]
        any_overlap = any(
            asl <= e0 and ael >= s0
            for s0, e0 in cited_ranges
            for asl, ael in method_spans
        )
        if not any_overlap:
            s0, e0 = cited_ranges[0]
            if all(e1 == s1 for s1, e1 in cited_ranges):
                warnings.append({
                    "code": "SINGLE_LINE_OUTSIDE_DEF",
                    "report_line": ln_idx,
                    "detail": f"{disp_sym} cited at {rel}:L{s0} (AST defs: {method_spans}; possible internal call site)",
                })
            else:
                if PROPOSED_NEW_RE.search(ctx_block) or META_DEFECT_QUOTE_RE.search(local_clause):
                    return
                key = f"DISJOINT:{rel}:{disp_sym}:L{s0}-{e0}"
                if key not in seen_sym_err:
                    seen_sym_err.add(key)
                    hard_denies.append({
                        "code": "SYMBOL_RANGE_DISJOINT",
                        "report_line": ln_idx,
                        "detail": f"{disp_sym} cited at {rel}:L{s0}-L{e0} is 100% disjoint from AST span(s) {method_spans}",
                    })
            return

        # Overlapping multi-line span checks:
        # 1) INNER_CLASS_SPAN_FOR_METHOD (e.g. SPIRVUtils.ShaderReleaser.invoke cited as L173-L185 instead of L174/175-L184)
        # 2) SYMBOL_RANGE_BLEEDS_SIBLING (e.g. PipelineManager.createPipeline cited as L38-L51 bleeding into createBasicPipelines L38-L43)
        s0, e0 = cited_ranges[0]
        if e0 <= s0:
            return
        if PROPOSED_NEW_RE.search(ctx_block) or META_DEFECT_QUOTE_RE.search(local_clause):
            return

        # Find best-overlapping method definition for this span
        ov_pairs = [
            (c, m) for c, m in matching_methods
            if int(m["start_line"]) <= e0 and int(m["end_line"]) >= s0
        ]
        if not ov_pairs:
            return

        # Check INNER_CLASS_SPAN_FOR_METHOD first (only when class explicitly wraps method strictly)
        if not CLASS_QUALIFIER_BEFORE_RE.search(before):
            for owner_cls, m in ov_pairs:
                if owner_cls is None or owner_cls.get("kind") in ("module", "wgsl_module", "json"):
                    continue
                c_s = int(owner_cls["start_line"])
                c_d = int(owner_cls.get("decl_line", c_s))
                c_e = int(owner_cls["end_line"])
                m_s = int(m["start_line"])
                m_d = int(m.get("decl_line", m_s))
                m_e = int(m["end_line"])
                if not (c_s <= m_s <= m_e <= c_e and (c_s < m_s or c_e > m_e)):
                    continue
                matches_cls_bounds = (
                    (s0 in (c_s, c_d) or abs(s0 - c_s) <= 1)
                    and abs(e0 - c_e) <= 1
                )
                wider_than_method = (
                    (s0 < m_s and e0 > m_e)
                    or (s0 < m_s - 1)
                    or (e0 > m_e + 1)
                )
                # Ensure cited span is strictly wider than method and NOT exact method span [m_s..m_e] / [m_d..m_e]
                if matches_cls_bounds and wider_than_method and not (s0 in (m_s, m_d) and e0 == m_e):
                    key = f"INNER_CLS:{rel}:{disp_sym}:L{s0}-{e0}"
                    if key not in seen_sym_err:
                        seen_sym_err.add(key)
                        hard_denies.append({
                            "code": "INNER_CLASS_SPAN_FOR_METHOD",
                            "report_line": ln_idx,
                            "detail": (
                                f"{disp_sym} cited with enclosing {owner_cls['kind']} {owner_cls['name']} span "
                                f"L{s0}-L{e0} ({owner_cls['kind']}=L{c_s}-L{c_e}); actual method span is L{m_s}-L{m_e} (decl L{m_d})"
                            ),
                        })
                    return

        # Check SYMBOL_RANGE_BLEEDS_SIBLING (overlapping distinct sibling method/function not mentioned on line)
        min_ms = min(int(m["start_line"]) for _c, m in ov_pairs)
        max_me = max(int(m["end_line"]) for _c, m in ov_pairs)
        bled_siblings: list[dict[str, Any]] = []
        if s0 < min_ms - 2:
            for sib in sibling_pool:
                if sib["name"] == mth_n:
                    continue
                if int(sib["start_line"]) <= min_ms - 1 and int(sib["end_line"]) >= s0:
                    bled_siblings.append(sib)
        if e0 > max_me + 1:
            for sib in sibling_pool:
                if sib["name"] == mth_n:
                    continue
                if int(sib["start_line"]) <= e0 and int(sib["end_line"]) >= max_me + 1:
                    if sib not in bled_siblings:
                        bled_siblings.append(sib)

        if bled_siblings:
            # FP defense: skip if ANY bled sibling's name is also mentioned on the same report line (joint span)
            unmentioned = [
                sib for sib in bled_siblings
                if not re.search(rf"\b{re.escape(sib['name'])}\b", ln)
            ]
            if unmentioned:
                sib0 = unmentioned[0]
                key = f"BLEED:{rel}:{disp_sym}:L{s0}-{e0}"
                if key not in seen_sym_err:
                    seen_sym_err.add(key)
                    hard_denies.append({
                        "code": "SYMBOL_RANGE_BLEEDS_SIBLING",
                        "report_line": ln_idx,
                        "detail": (
                            f"{disp_sym} cited L{s0}-L{e0} (actual L{min_ms}-L{max_me}) bleeds into sibling "
                            f"{sib0['name']}(L{sib0['start_line']}-L{sib0['end_line']}) in {rel}"
                        ),
                    })
                return

        if all(e0 > ael + 5 for _, ael in method_spans):
            warnings.append({
                "code": "SPAN_OVERSHOOTS_AST",
                "report_line": ln_idx,
                "detail": f"{disp_sym} cited L{s0}-L{e0} extends past AST {method_spans}",
            })

    for ln_idx, ln in enumerate(prose_lines, 1):
        if not ln or "`" not in ln or "(" not in ln:
            continue
        in_meta_sec, in_proposed_sec, _ = sec_flags[ln_idx - 1]
        if in_proposed_sec or in_meta_sec:
            continue
        if "." in ln:
            for sm in sym_dot_re.finditer(ln):
                cls_n, mth_n, paren_body = sm.group(1), sm.group(2), sm.group(3)
                _check_symbol_citation(ln_idx, ln, sm.start(), sm.end(), cls_n, mth_n, paren_body, f"{cls_n}.{mth_n}")
        if "::" in ln:
            for sm in sym_scoped_re.finditer(ln):
                cls_n, mth_n, paren_body = sm.group(1), sm.group(2), sm.group(3)
                _check_symbol_citation(ln_idx, ln, sm.start(), sm.end(), cls_n, mth_n, paren_body, f"{cls_n}::{mth_n}")
        for sm in sym_standalone_re.finditer(ln):
            fn_n = sm.group(1) or sm.group(3)
            paren_body = sm.group(2) or sm.group(4) or ""
            if fn_n:
                _check_symbol_citation(ln_idx, ln, sm.start(), sm.end(), None, fn_n, paren_body, fn_n)

    # CHECK 5, 5b & 5c: Total-only @Shadow (normal + inverted) & Mixin hook count contradictions
    def _resolve_mixin_class_contract(
        ln: str,
        match_start: int,
        rest_after: str,
    ) -> tuple[str, str, dict[str, Any], dict[str, Any]] | None:
        m_in_cls = re.match(r"^\s*(?:in|of|on|for|в|у)\s+`?([A-Z][A-Za-z0-9_]+)`?\b", rest_after)
        cname: str | None = None
        if m_in_cls and m_in_cls.group(1) in gt.class_to_rels:
            cname = m_in_cls.group(1)
        if not cname:
            prefix_s = ln[:match_start]
            if gt._all_mixin_re is not None:
                mc = gt._all_mixin_re.findall(prefix_s)
                if mc:
                    cname = mc[-1]
            if not cname:
                cands = re.findall(r"\b([A-Z][A-Za-z0-9_]+(?:Mixin|M))\b", prefix_s)
                if cands:
                    cname = cands[-1]
        if not cname:
            return None
        rels = gt.class_to_rels.get(cname, [])
        if len(rels) != 1:
            return None
        rel0 = rels[0]
        cd = gt.contracts.get(rel0)
        if not cd:
            return None
        cls_obj = next((c for c in (cd.get("classes") or []) if c.get("name") == cname), None)
        ann_counts = (cls_obj.get("ann_counts") if cls_obj and cls_obj.get("ann_counts") else cd.get("ann_counts")) or {}
        return cname, rel0, cd, ann_counts

    seen_shadow_err: set[str] = set()
    seen_hook_err: set[str] = set()

    for ln_idx, ln in enumerate(prose_lines, 1):
        if "@" not in ln:
            continue
        in_meta_sec, in_proposed_sec, _ = sec_flags[ln_idx - 1]
        if in_meta_sec or in_proposed_sec:
            continue

        # CHECK 5a: Normal `N @Shadow [fields/methods]`
        if "@Shadow" in ln:
            for sm in shadow_re.finditer(ln):
                local_clause = ln[max(0, sm.start() - 100):min(len(ln), sm.end() + 100)]
                if META_DEFECT_QUOTE_RE.search(local_clause):
                    continue

                claimed = int(sm.group(1))
                after_raw = ln[sm.end():]
                m_noun = re.match(
                    r"^\s*([A-Za-zА-Яа-яЁё_]+(?:\s*/\s*[A-Za-zА-Яа-яЁё_]+|\s+and\s+[A-Za-zА-Яа-яЁё_]+)?)",
                    after_raw,
                )
                after_word_raw = m_noun.group(1) if m_noun else ""
                after_word = re.sub(r"\s+", " ", after_word_raw.lower().strip())
                qual_word = ""
                rest_after_noun = after_raw
                if after_word in _SHADOW_GENERIC_NOUNS:
                    qual_word = after_word
                    rest_after_noun = after_raw[m_noun.end():] if m_noun else after_raw
                elif after_word in _SHADOW_CONTINUATION_WORDS:
                    qual_word = ""
                    rest_after_noun = after_raw
                else:
                    continue

                before_cell = ln[:sm.start()].rsplit("|", 1)[-1]
                before_window = before_cell[-48:]
                after_cell = rest_after_noun.split("|", 1)[0]
                after_window = after_cell[:60]

                if SHADOW_SUBSET_BEFORE_RE.search(before_window) or SHADOW_SUBSET_AFTER_RE.search(after_window):
                    continue

                is_inventory_cell = (
                    "|" in ln
                    and bool(re.search(r"(?:^|[,;+])\s*(?:\*\*)?\s*$", before_cell))
                )
                m_in_cls = re.match(r"^\s*(?:in|of|в)\s+`?([A-Z][A-Za-z0-9_]+(?:Mixin|M))`?\b", rest_after_noun)
                is_explicit_total_prose = bool(
                    m_in_cls
                    or SHADOW_TOTAL_EXPLICIT_RE.search(before_window + " " + after_window)
                )
                if not is_inventory_cell and not is_explicit_total_prose:
                    continue

                resolved = _resolve_mixin_class_contract(ln, sm.start(), rest_after_noun)
                if not resolved:
                    continue
                cname, rel0, _cd, ann_counts = resolved
                sh = ann_counts.get("Shadow") or {"fields": 0, "methods": 0, "total": 0}
                f_cnt, m_cnt, t_cnt = int(sh["fields"]), int(sh["methods"]), int(sh["total"])
                if ("field" in qual_word and "method" in qual_word) or ("пол" in qual_word and "метод" in qual_word):
                    valid_counts = {t_cnt}
                elif qual_word.startswith(("field", "пол")):
                    valid_counts = {f_cnt}
                elif qual_word.startswith(("method", "метод")):
                    valid_counts = {m_cnt}
                else:
                    valid_counts = {t_cnt, f_cnt}
                if claimed not in valid_counts:
                    sk = f"{ln_idx}:{cname}:Shadow:{claimed}:{qual_word}"
                    if sk not in seen_shadow_err:
                        seen_shadow_err.add(sk)
                        matched_phrase = (sm.group(0) + (" " + after_word_raw if qual_word else "")).strip()
                        hard_denies.append({
                            "code": "SHADOW_COUNT_CONTRADICTION",
                            "report_line": ln_idx,
                            "detail": f"{cname} ({rel0}) claimed '{matched_phrase}' vs AST @Shadow total={t_cnt} ({f_cnt} fields, {m_cnt} methods)",
                        })

            # CHECK 5b: Inverted `@Shadow (N fields)` / `@Shadow: N fields`
            for inv_rx in (shadow_inv_paren_re, shadow_inv_colon_re):
                for im in inv_rx.finditer(ln):
                    local_clause = ln[max(0, im.start() - 100):min(len(ln), im.end() + 100)]
                    if META_DEFECT_QUOTE_RE.search(local_clause):
                        continue
                    before_cell = ln[:im.start()].rsplit("|", 1)[-1]
                    after_rest = ln[im.end():]
                    after_cell = after_rest.split("|", 1)[0]
                    if SHADOW_SUBSET_BEFORE_RE.search(before_cell[-48:]) or SHADOW_SUBSET_AFTER_RE.search(after_cell[:60]):
                        continue
                    resolved = _resolve_mixin_class_contract(ln, im.start(), after_rest)
                    if not resolved:
                        continue
                    cname, rel0, _cd, ann_counts = resolved
                    sh = ann_counts.get("Shadow") or {"fields": 0, "methods": 0, "total": 0}
                    f_cnt, m_cnt, t_cnt = int(sh["fields"]), int(sh["methods"]), int(sh["total"])

                    pairs_to_check: list[tuple[int, str]] = [(int(im.group(1)), (im.group(2) or "").lower())]
                    if inv_rx is shadow_inv_paren_re and im.group(3):
                        pairs_to_check.append((int(im.group(3)), (im.group(4) or "").lower()))

                    for claimed, qw in pairs_to_check:
                        if qw.startswith(("field", "пол")):
                            valid_c = {f_cnt}
                        elif qw.startswith(("method", "метод")):
                            valid_c = {m_cnt}
                        elif qw.startswith(("member", "член")):
                            valid_c = {t_cnt}
                        else:
                            valid_c = {t_cnt, f_cnt}
                        if claimed not in valid_c:
                            sk = f"{ln_idx}:{cname}:ShadowInv:{claimed}:{qw}"
                            if sk not in seen_shadow_err:
                                seen_shadow_err.add(sk)
                                hard_denies.append({
                                    "code": "SHADOW_COUNT_CONTRADICTION",
                                    "report_line": ln_idx,
                                    "detail": f"{cname} ({rel0}) claimed '{im.group(0)}' vs AST @Shadow total={t_cnt} ({f_cnt} fields, {m_cnt} methods)",
                                })

        # CHECK 5c: Mixin hook counts (`N @Overwrite`, `N @Inject/@Overwrite/@Redirect hooks`, `@Overwrite (N)`)
        if mixin_ann_trigger_re.search(ln):
            # 5c-i: Combined `@Ann1/@Ann2[/...]` counts
            combined_spans: list[tuple[int, int]] = []
            for cm in hook_combined_re.finditer(ln):
                combined_spans.append((cm.start(), cm.end()))
                local_clause = ln[max(0, cm.start() - 100):min(len(ln), cm.end() + 100)]
                if META_DEFECT_QUOTE_RE.search(local_clause):
                    continue
                before_cell = ln[:cm.start()].rsplit("|", 1)[-1]
                after_rest = ln[cm.end():]
                after_cell = after_rest.split("|", 1)[0]
                if (
                    SHADOW_SUBSET_BEFORE_RE.search(before_cell[-48:])
                    or SHADOW_SUBSET_AFTER_RE.search(after_cell[:60])
                    or DELTA_OR_APPROX_COUNT_RE.search(before_cell[-24:])
                ):
                    continue
                resolved = _resolve_mixin_class_contract(ln, cm.start(), after_rest)
                if not resolved:
                    continue
                cname, rel0, _cd, ann_counts = resolved
                listed_anns = [
                    _MIXIN_HOOK_ANNS_LOWER[a.lower()]
                    for a in re.findall(r"@([A-Za-z_]\w*)", cm.group(2))
                    if a.lower() in _MIXIN_HOOK_ANNS_LOWER
                ]
                listed_anns = list(dict.fromkeys(listed_anns))
                if not listed_anns:
                    continue
                claimed = int(cm.group(1))
                actual_sum = sum(int((ann_counts.get(a) or {}).get("total", 0)) for a in listed_anns)
                if claimed != actual_sum:
                    hk = f"{ln_idx}:{cname}:COMB:{'+'.join(listed_anns)}:{claimed}"
                    if hk not in seen_hook_err:
                        seen_hook_err.add(hk)
                        breakdown = ", ".join(f"@{a}={int((ann_counts.get(a) or {}).get('total', 0))}" for a in listed_anns)
                        hard_denies.append({
                            "code": "MIXIN_HOOK_COUNT_CONTRADICTION",
                            "report_line": ln_idx,
                            "detail": f"{cname} ({rel0}) claimed '{cm.group(0)}' vs AST sum={actual_sum} ({breakdown})",
                        })

            # 5c-ii: Single `N @Ann` and inverted `@Ann (N)` / `@Ann: N`
            for single_rx, is_inv in ((hook_single_re, False), (hook_inv_re, True)):
                for hm in single_rx.finditer(ln):
                    if any(cs <= hm.start() < ce for cs, ce in combined_spans):
                        continue
                    local_clause = ln[max(0, hm.start() - 100):min(len(ln), hm.end() + 100)]
                    if META_DEFECT_QUOTE_RE.search(local_clause):
                        continue
                    if is_inv:
                        ann_raw = hm.group(1)
                        claimed = int(hm.group(2) or hm.group(3))
                    else:
                        claimed = int(hm.group(1))
                        ann_raw = hm.group(2)
                    ann_canon = _MIXIN_HOOK_ANNS_LOWER.get(ann_raw.lower())
                    if not ann_canon:
                        continue
                    before_cell = ln[:hm.start()].rsplit("|", 1)[-1]
                    after_rest = ln[hm.end():]
                    after_cell = after_rest.split("|", 1)[0]
                    if (
                        SHADOW_SUBSET_BEFORE_RE.search(before_cell[-48:])
                        or SHADOW_SUBSET_AFTER_RE.search(after_cell[:60])
                        or DELTA_OR_APPROX_COUNT_RE.search(before_cell[-24:])
                    ):
                        continue
                    if not is_inv:
                        # Require either inventory cell, explicit total/has/declares, or `in MixinName`
                        is_inv_cell = "|" in ln and bool(re.search(r"(?:^|[,;+])\s*(?:\*\*)?\s*$", before_cell))
                        m_in_c = re.match(r"^\s*(?:hooks?|methods?|annotations?|хуков|методов)?\s*(?:in|of|в)\s+`?[A-Z][A-Za-z0-9_]+`?", after_rest, re.I)
                        has_tot_verb = bool(
                            SHADOW_TOTAL_EXPLICIT_RE.search(before_cell[-48:] + " " + after_cell[:48])
                            or re.search(r"\b(?:has|have|declares?|contains?|defines?|uses?)\s*$", before_cell[-24:], re.I)
                            or re.search(r"(?:имеет|содержит|объявляет)\s*$", before_cell[-24:], re.I)
                        )
                        if not (is_inv_cell or m_in_c or has_tot_verb):
                            continue
                    resolved = _resolve_mixin_class_contract(ln, hm.start(), after_rest)
                    if not resolved:
                        continue
                    cname, rel0, _cd, ann_counts = resolved
                    actual_cnt = int((ann_counts.get(ann_canon) or {}).get("total", 0))
                    if claimed != actual_cnt:
                        hk = f"{ln_idx}:{cname}:{ann_canon}:{claimed}"
                        if hk not in seen_hook_err:
                            seen_hook_err.add(hk)
                            extra = ""
                            if ann_canon == "Overwrite":
                                ov_cnt = int((ann_counts.get("Override") or {}).get("total", 0))
                                if ov_cnt > 0:
                                    extra = f" (note: class has {ov_cnt} Java @Override, NOT Mixin @Overwrite)"
                            hard_denies.append({
                                "code": "MIXIN_HOOK_COUNT_CONTRADICTION",
                                "report_line": ln_idx,
                                "detail": f"{cname} ({rel0}) claimed '{hm.group(0)}' vs AST @{ann_canon}={actual_cnt}{extra}",
                            })

    # CHECK 6: Universal "all mixins are registered" advisory + Table-Scoped @Mixin line check
    if gt.unregistered_mixins:
        if re.search(r"\ball\s+(?:client(?:/common)?\s+)?mixins\s+are\s+registered\b", prose_txt, re.I):
            warnings.append({
                "code": "UNREGISTERED_MIXIN_UNIVERSAL_CLAIM",
                "report_line": 0,
                "detail": f"Report claims 'all mixins are registered', but unregistered @Mixin(s) exist: {sorted(gt.unregistered_mixins.keys())}",
            })

    _PROSE_PRE_RE = re.compile(
        r"(?:\b(?:on|in|for|from|into|of|to|with|calls?|forces?|mutates?|sets?|updates?|hooks?|targets?)|"
        r"(?:на|в|из|для|к|с|вызывает))\s*`?$",
        re.I,
    )
    _exp_pat_cache: dict[str, re.Pattern[str]] = {}
    _col_pat_cache: dict[str, re.Pattern[str]] = {}

    if gt._all_mixin_re is not None:
        for ln_idx, ln in enumerate(prose_lines, 1):
            if "|" not in ln or "L" not in ln:
                continue
            in_meta_sec, in_proposed_sec, _ = sec_flags[ln_idx - 1]
            if in_meta_sec or in_proposed_sec:
                continue
            headers = table_headers[ln_idx - 1]
            mixin_col_indices = (
                {ci for ci, h in enumerate(headers) if "@mixin" in h.lower()}
                if headers
                else set()
            )
            has_inline_mixin = "@mixin" in ln.lower()
            if not mixin_col_indices and not has_inline_mixin:
                continue

            mentioned = set(gt._all_mixin_re.findall(ln))
            if not mentioned:
                continue
            raw_cells = [c.strip() for c in ln.strip().strip("|").split("|")]
            ln_slash = ln.replace("\\", "/")

            for mname in mentioned:
                infos = gt.all_mixins[mname]
                matched_infos = [
                    inf for inf in infos
                    if inf.get("ann_line") is not None and any(
                        frag in ln_slash
                        for frag in (inf["rel_path"], "/".join(inf["rel_path"].split("/")[-2:]))
                    )
                ]
                if not matched_infos:
                    matched_infos = [inf for inf in infos if inf.get("ann_line") is not None]
                if not matched_infos:
                    continue

                valid_lines: set[int] = set()
                tgt_name = None
                chosen_inf = matched_infos[0]
                for inf in matched_infos:
                    cd = gt.contracts.get(inf["rel_path"])
                    if cd:
                        cls_o = next((c for c in cd["classes"] if c["name"] == mname), None)
                        if cls_o and cls_o.get("mixin_target"):
                            m_tgt = re.search(r"([A-Za-z0-9_]+)\.class", cls_o["mixin_target"])
                            if m_tgt:
                                tgt_name = m_tgt.group(1)
                                if cls_o.get("mixin_ann_line") is not None:
                                    valid_lines.add(cls_o["mixin_ann_line"])
                                if cls_o.get("decl_line") is not None:
                                    valid_lines.add(cls_o["decl_line"])
                                continue
                    if inf.get("target_name"):
                        tgt_name = inf["target_name"]
                        if inf.get("ann_line") is not None:
                            valid_lines.add(inf["ann_line"])
                        if inf.get("decl_line") is not None:
                            valid_lines.add(inf["decl_line"])
                if not tgt_name or not valid_lines:
                    continue

                for ci, cell in enumerate(raw_cells):
                    if tgt_name not in cell:
                        continue
                    is_mixin_col = ci in mixin_col_indices
                    cited_l: int | None = None
                    if "@mixin" in cell.lower():
                        ep = _exp_pat_cache.get(tgt_name)
                        if ep is None:
                            ep = re.compile(
                                rf"@Mixin\s*(?:\(\s*\{{?\s*)?`?{re.escape(tgt_name)}(?:\.class)?`?\s*\}}?\s*\)?\s*(?:[:@]|\()\s*`?L(\d+)`?",
                                re.I,
                            )
                            _exp_pat_cache[tgt_name] = ep
                        m_exp = ep.search(cell)
                        if m_exp:
                            cited_l = int(m_exp.group(1))
                    if cited_l is None and is_mixin_col:
                        cp = _col_pat_cache.get(tgt_name)
                        if cp is None:
                            cp = re.compile(rf"\b{re.escape(tgt_name)}\b`?\s*\(`?L(\d+)`?\)")
                            _col_pat_cache[tgt_name] = cp
                        m_col = cp.search(cell)
                        if m_col:
                            pre_ctx = cell[max(0, m_col.start() - 28):m_col.start()]
                            if not _PROSE_PRE_RE.search(pre_ctx):
                                cited_l = int(m_col.group(1))
                    if cited_l is not None and all(abs(cited_l - vl) > 2 for vl in valid_lines):
                        if chosen_inf["rel_path"] not in gt.contracts:
                            newly_loaded += gt.ensure_contracts_for([chosen_inf["rel_path"]])
                            cd_live = gt.contracts.get(chosen_inf["rel_path"])
                            if cd_live:
                                cls_live = next((c for c in cd_live["classes"] if c["name"] == mname), None)
                                if cls_live:
                                    live_lines = {x for x in (cls_live.get("mixin_ann_line"), cls_live.get("decl_line")) if x is not None}
                                    if live_lines and any(abs(cited_l - vl) <= 2 for vl in live_lines):
                                        break
                        if META_DEFECT_QUOTE_RE.search(ln):
                            break
                        hard_denies.append({
                            "code": "MIXIN_ANNOTATION_LINE_WRONG",
                            "report_line": ln_idx,
                            "detail": f"{mname} ({chosen_inf['rel_path']}) @Mixin({tgt_name}.class) cited at L{cited_l}, actual @Mixin is L{chosen_inf['ann_line']} (class decl L{chosen_inf['decl_line']})",
                        })
                        break

    # CHECK 6b: MIXIN_METHOD_ANNOTATION_MISMATCH (@Overwrite/@Inject/@Redirect/@Shadow paired with method(s))
    _ann_then_syms_re = re.compile(
        r"`?@(Overwrite|Inject|Redirect|Shadow)`?(?:\*\*)?"
        r"(\s+(?:(?:method|methods|field|fields|hook|hooks|handler|handlers|on|for|into|target(?:ing)?|at|in)\s+){0,2})"
        r"(?:\(([^()\n]{2,140})\)|(`[^`\n]{2,80}`(?:\s*,\s*`[^`\n]{2,80}`){0,6}))",
        re.I,
    )
    _sym_then_ann_re = re.compile(
        r"`((?:[A-Z][A-Za-z0-9_]*\.)?[a-z_][A-Za-z0-9_]*)(?:\([^)]*\))?`"
        r"\s*(?:\(\s*`?@(Overwrite|Inject|Redirect|Shadow)`?\s*\)"
        r"|(?:is|uses|carries|has|annotated\s+with)\s+`?@(Overwrite|Inject|Redirect|Shadow)`?)",
        re.I,
    )
    _ann_canon_6b = {"overwrite": "Overwrite", "inject": "Inject", "redirect": "Redirect", "shadow": "Shadow"}
    seen_m_ann_err: set[str] = set()

    def _verify_mixin_method_ann(
        ln_idx: int,
        ln: str,
        match_start: int,
        match_end: int,
        claimed_ann: str,
        raw_sym_tok: str,
        is_target_prep: bool,
    ) -> None:
        tok = raw_sym_tok.strip().strip("`")
        tok = re.sub(r"\([^)]*\)$", "", tok).strip()
        if not tok or "/" in tok or ":" in tok or " " in tok:
            return
        cls_hint: str | None = None
        if "." in tok:
            cls_hint, sym_name = tok.rsplit(".", 1)
        else:
            sym_name = tok
        if not re.match(r"^[a-z_][A-Za-z0-9_]{1,64}$", sym_name):
            return
        if sym_name.lower() in _FILE_EXT_SET or sym_name.lower() in _CODE_KEYWORDS_SKIP:
            return

        # Resolve Mixin class (explicit Class.method OR closest preceding Mixin on line)
        cname: str | None = None
        if cls_hint and cls_hint in gt.all_mixins:
            cname = cls_hint
        elif cls_hint and cls_hint in gt.class_to_rels:
            cname = cls_hint
        else:
            prefix_s = ln[:match_start]
            if gt._all_mixin_re is not None:
                hits_pre = gt._all_mixin_re.findall(prefix_s)
                if hits_pre:
                    cname = hits_pre[-1]
                else:
                    hits_all = list(dict.fromkeys(gt._all_mixin_re.findall(ln)))
                    if len(hits_all) == 1:
                        cname = hits_all[0]
            if not cname:
                cands = re.findall(r"\b([A-Z][A-Za-z0-9_]+(?:Mixin|M))\b", prefix_s)
                if cands:
                    cname = cands[-1]
        if not cname or cname not in gt.all_mixins:
            return

        infos = gt.all_mixins[cname]
        if len(infos) != 1:
            return
        rel0 = infos[0]["rel_path"]
        if rel0 not in gt.contracts:
            gt.ensure_contracts_for([rel0])
        cd = gt.contracts.get(rel0)
        if not cd:
            return
        cls_obj = next((c for c in (cd.get("classes") or []) if c.get("name") == cname), None)
        if not cls_obj:
            return

        methods_hit = [m for m in (cls_obj.get("methods") or []) if m.get("name") == sym_name]
        fields_hit = [f for f in (cls_obj.get("fields") or []) if f.get("name") == sym_name]

        if claimed_ann == "Shadow":
            if methods_hit or fields_hit:
                has_sh = any("Shadow" in (m.get("ann_names") or []) for m in methods_hit) or any(
                    "Shadow" in (f.get("annotations") or []) for f in fields_hit
                )
                if has_sh:
                    return
                actual_anns = sorted({
                    a for m in methods_hit for a in (m.get("ann_names") or [])
                } | {
                    a for f in fields_hit for a in (f.get("annotations") or [])
                })
                mk = f"{ln_idx}:{cname}:Shadow:{sym_name}"
                if mk not in seen_m_ann_err:
                    seen_m_ann_err.add(mk)
                    hard_denies.append({
                        "code": "MIXIN_METHOD_ANNOTATION_MISMATCH",
                        "report_line": ln_idx,
                        "detail": f"{cname}.{sym_name} ({rel0}) claimed @Shadow but carries {actual_anns or ['<none>']}",
                    })
                return
            mk = f"{ln_idx}:{cname}:ShadowMissing:{sym_name}"
            if mk not in seen_m_ann_err:
                seen_m_ann_err.add(mk)
                hard_denies.append({
                    "code": "MIXIN_METHOD_ANNOTATION_MISMATCH",
                    "report_line": ln_idx,
                    "detail": f"{cname} ({rel0}) has no @Shadow field/method named `{sym_name}`",
                })
            return

        if claimed_ann == "Overwrite":
            if methods_hit:
                if any("Overwrite" in (m.get("ann_names") or []) for m in methods_hit):
                    return
                actual_anns = sorted({a for m in methods_hit for a in (m.get("ann_names") or [])})
                ov_note = " (Java @Override mistaken for Mixin @Overwrite!)" if "Override" in actual_anns else ""
                mk = f"{ln_idx}:{cname}:Overwrite:{sym_name}"
                if mk not in seen_m_ann_err:
                    seen_m_ann_err.add(mk)
                    hard_denies.append({
                        "code": "MIXIN_METHOD_ANNOTATION_MISMATCH",
                        "report_line": ln_idx,
                        "detail": f"{cname}.{sym_name} ({rel0}) claimed @Overwrite but carries {actual_anns or ['<none>']}{ov_note}",
                    })
                return
            mk = f"{ln_idx}:{cname}:OverwriteMissing:{sym_name}"
            if mk not in seen_m_ann_err:
                seen_m_ann_err.add(mk)
                hard_denies.append({
                    "code": "MIXIN_METHOD_ANNOTATION_MISMATCH",
                    "report_line": ln_idx,
                    "detail": f"{cname} ({rel0}) has no @Overwrite method named `{sym_name}`",
                })
            return

        # @Inject / @Redirect: guard against target-method citations (`@Inject into targetMethod`)
        if claimed_ann in ("Inject", "Redirect"):
            # Check if sym_name appears inside any @Inject/@Redirect annotation string on this Mixin
            is_target_in_ann = False
            for m in cls_obj.get("methods") or []:
                if claimed_ann in (m.get("ann_names") or []):
                    for atxt in m.get("annotations") or []:
                        if sym_name in atxt:
                            is_target_in_ann = True
                            break
                if is_target_in_ann:
                    break
            if methods_hit:
                if any(claimed_ann in (m.get("ann_names") or []) for m in methods_hit):
                    return
                if is_target_prep and is_target_in_ann:
                    return
                actual_anns = sorted({a for m in methods_hit for a in (m.get("ann_names") or [])})
                mk = f"{ln_idx}:{cname}:{claimed_ann}:{sym_name}"
                if mk not in seen_m_ann_err:
                    seen_m_ann_err.add(mk)
                    hard_denies.append({
                        "code": "MIXIN_METHOD_ANNOTATION_MISMATCH",
                        "report_line": ln_idx,
                        "detail": f"{cname}.{sym_name} ({rel0}) claimed @{claimed_ann} but carries {actual_anns or ['<none>']}",
                    })
                return
            if is_target_prep or is_target_in_ann:
                return
            mk = f"{ln_idx}:{cname}:{claimed_ann}Missing:{sym_name}"
            if mk not in seen_m_ann_err:
                seen_m_ann_err.add(mk)
                hard_denies.append({
                    "code": "MIXIN_METHOD_ANNOTATION_MISMATCH",
                    "report_line": ln_idx,
                    "detail": f"{cname} ({rel0}) has no @{claimed_ann} method named `{sym_name}`",
                })

    if gt._all_mixin_re is not None:
        for ln_idx, ln in enumerate(prose_lines, 1):
            if not ln or "@" not in ln or "`" not in ln:
                continue
            in_meta_sec, in_proposed_sec, _ = sec_flags[ln_idx - 1]
            if in_meta_sec or in_proposed_sec:
                continue
            if not any(tok in ln for tok in ("@Overwrite", "@Inject", "@Redirect", "@Shadow")):
                continue
            for am in _ann_then_syms_re.finditer(ln):
                local_clause = ln[max(0, am.start() - 100):min(len(ln), am.end() + 100)]
                if META_DEFECT_QUOTE_RE.search(local_clause) or PROPOSED_NEW_RE.search(local_clause):
                    continue
                ann_c = _ann_canon_6b.get(am.group(1).lower())
                if not ann_c:
                    continue
                mid_prep = am.group(2) or ""
                is_tprep = bool(_TARGET_PREP_RE.search(mid_prep))
                if am.group(3):
                    # Parenthesized list: skip numeric counts like `@Shadow(5 fields)` and annotation params like `@Inject(method=...)`
                    inner = am.group(3)
                    if "=" in inner or re.match(r"^\s*\d+", inner):
                        continue
                    bt_syms = re.findall(r"`([^`\n]{2,80})`", inner)
                    for s_tok in bt_syms:
                        _verify_mixin_method_ann(ln_idx, ln, am.start(), am.end(), ann_c, s_tok, is_tprep)
                elif am.group(4):
                    bt_syms = re.findall(r"`([^`\n]{2,80})`", am.group(4))
                    for s_tok in bt_syms:
                        _verify_mixin_method_ann(ln_idx, ln, am.start(), am.end(), ann_c, s_tok, is_tprep)

            for sm in _sym_then_ann_re.finditer(ln):
                local_clause = ln[max(0, sm.start() - 100):min(len(ln), sm.end() + 100)]
                if META_DEFECT_QUOTE_RE.search(local_clause) or PROPOSED_NEW_RE.search(local_clause):
                    continue
                ann_raw = sm.group(2) or sm.group(3) or ""
                ann_c = _ann_canon_6b.get(ann_raw.lower())
                if ann_c:
                    _verify_mixin_method_ann(ln_idx, ln, sm.start(), sm.end(), ann_c, sm.group(1), False)

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "report": report_name,
        "passed": len(hard_denies) == 0,
        "hard_denies": hard_denies,
        "warnings": warnings,
        "elapsed_ms": round(elapsed_ms, 2),
        "stats": {
            "citations_checked": cite_count,
            "hard_deny_count": len(hard_denies),
            "warning_count": len(warnings),
            "cited_code_files": len(cited_code_rels),
            "cited_java_files": sum(1 for r in cited_code_rels if r.endswith(".java")),
            "newly_loaded_contracts": newly_loaded,
            "contracts_in_memory": len(gt.contracts),
            "total_repo_files": len(gt.all_files),
            "manifest_cache_hit": gt.manifest_cache_hit,
        },
    }


def verify_report_file(
    report_path: str | Path,
    repo_root: str | Path,
    *,
    db_path: str | Path | None = None,
    lazy: bool = True,
    cache: ace_contracts.ContractCache | None = None,
) -> dict[str, Any]:
    """Verify a Markdown report file against `repo_root` using watcher-backed `SLOT_VERIFY_GT` hot caching (< 5 ms warm)."""
    t_total0 = time.perf_counter()
    rp = Path(report_path)
    if not rp.is_file():
        return {
            "report": str(rp),
            "passed": False,
            "error": f"Report file not found: {rp}",
            "hard_denies": [],
            "warnings": [],
            "elapsed_ms": 0.0,
            "stats": {},
        }
    root_p = Path(repo_root).resolve()
    can_pin = (cache is None) and (db_path is None) and (not ace_common.is_ephemeral_repo_path(root_p))
    reg = ace_common.get_hot_repo_registry() if can_pin else None

    own_cache = False
    use_checkout = False
    if cache is not None:
        eff_cache = cache
    elif db_path is not None:
        eff_cache = ace_contracts.ContractCache(root_p, db_path=db_path)
        own_cache = True
    else:
        eff_cache, own_cache = ace_contracts.get_hot_contract_cache(root_p)
        use_checkout = not own_cache

    cc_cm = (
        reg.checkout(root_p, ace_common.SLOT_CONTRACT_CACHE)
        if (reg is not None and use_checkout)
        else contextlib.nullcontext(eff_cache)
    )

    try:
      with cc_cm as pinned_cc:
        if pinned_cc is not None:
            eff_cache = pinned_cc

        t_gt0 = time.perf_counter()
        gt: RepoGroundTruth | None = None

        # Tier-0a: Watcher-validated in-process SLOT_VERIFY_GT (< 0.2 ms, 0 os.scandir!)
        if reg is not None and lazy:
            snap = reg.get(root_p, ace_common.SLOT_VERIFY_GT)
            if isinstance(snap, tuple) and len(snap) == 3 and isinstance(snap[2], RepoGroundTruth):
                c_gen, _c_fp, c_gt = snap
                delta = ace_common.get_dirty_paths(root_p, int(c_gen))
                if delta.watch_active and delta.clean:
                    gt = c_gt
                    gt.cache = eff_cache
                    gt.manifest_cache_hit = True

        if gt is None:
            cur_fp, walked = ace_common.get_fast_repo_fingerprint(root_p, skip_fn=ace_common.should_skip_dir)
            watcher = ace_common.get_repo_watcher(root_p) if reg is not None else None
            cur_watch_gen = watcher.current_gen()[0] if watcher is not None else 0
            if reg is not None and lazy:
                snap = reg.get(root_p, ace_common.SLOT_VERIFY_GT)
                if isinstance(snap, tuple) and len(snap) == 3 and snap[1] == cur_fp and isinstance(snap[2], RepoGroundTruth):
                    gt = snap[2]
                    gt.cache = eff_cache
                    gt.manifest_cache_hit = True
                    if int(snap[0]) != cur_watch_gen:
                        reg.set(root_p, ace_common.SLOT_VERIFY_GT, (cur_watch_gen, cur_fp, gt))
            if gt is None:
                gt = RepoGroundTruth(root_p, eff_cache, lazy=lazy, repo_fp=cur_fp, walked_files=walked)
                if reg is not None and lazy:
                    reg.set(root_p, ace_common.SLOT_VERIFY_GT, (cur_watch_gen, cur_fp, gt))

        gt_load_ms = (time.perf_counter() - t_gt0) * 1000.0
        txt = rp.read_text(encoding="utf-8", errors="replace")
        res = verify_report(txt, gt, rp.name)
        res["gt_load_ms"] = round(gt_load_ms, 2)
        res["total_in_proc_ms"] = round((time.perf_counter() - t_total0) * 1000.0, 2)
        res["lazy_mode"] = lazy
        return res
    finally:
        if own_cache:
            eff_cache.close()


def format_verify_report(res: dict[str, Any]) -> str:
    """Format verification JSON result into compact Markdown for MCP tool return."""
    if res.get("error"):
        return f"VERIFY ERROR: {res['error']}"
    st = "PASS" if res.get("passed") else "FAIL"
    hd = res.get("hard_denies") or []
    wr = res.get("warnings") or []
    stats = res.get("stats") or {}
    ms = res.get("total_in_proc_ms", res.get("elapsed_ms", 0.0))
    lines = [
        f"# ACE Verify: {st} (`{res.get('report', '<draft>')}`)",
        f"- citations={stats.get('citations_checked', 0)} | hard_errors={len(hd)} | warnings={len(wr)} | "
        f"cited_files={stats.get('cited_code_files', stats.get('cited_java_files', 0))} | cache_hit={stats.get('manifest_cache_hit', False)} | {ms} ms",
    ]
    if hd:
        lines.append("## HARD ERRORS")
        for item in hd[:25]:
            lines.append(f"- [{item['code']}] L{item.get('report_line', 0)}: {item['detail']}")
        if len(hd) > 25:
            lines.append(f"- ... (+{len(hd) - 25} more)")
    if wr:
        lines.append("## ADVISORIES")
        for item in wr[:15]:
            lines.append(f"- [{item['code']}] L{item.get('report_line', 0)}: {item['detail']}")
        if len(wr) > 15:
            lines.append(f"- ... (+{len(wr) - 15} more)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="AntiLimity v0.1.2 (ACE) Zero-FP Polyglot Report/Citation/Mixin Verifier CLI")
    ap.add_argument("--source", type=Path, required=True, help="Target repository root")
    ap.add_argument("--verify", type=Path, required=True, help="Markdown report file to verify")
    ap.add_argument("--db", type=Path, default=None, help="Optional isolated SQLite contracts cache DB path")
    ap.add_argument("--eager", action="store_true", help="Disable lazy mode (load all code contracts)")
    ap.add_argument("--fail-on-deny", action="store_true", help="Exit with code 2 if hard errors are found")
    ap.add_argument("--json", action="store_true", help="Emit JSON output instead of Markdown")
    ns = ap.parse_args(argv)

    res = verify_report_file(ns.verify, ns.source, db_path=ns.db, lazy=not ns.eager)
    if ns.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(format_verify_report(res))
    if ns.fail_on_deny and not res.get("passed"):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
