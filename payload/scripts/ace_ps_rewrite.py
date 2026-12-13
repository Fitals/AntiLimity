"""Safe in-place Windows PowerShell 5.1 '&&' rewriter for AntiLimity v0.1.2 (ACE & QuotaGuard).

Windows PowerShell 5.1 does not support the '&&' chain operator (syntax error).
This module strictly lexes single-line PowerShell commands and rewrites unambiguous
top-level 'A && B && C' chains into a PowerShell 5.1-correct predicate verified across:
  - native exe exit code 0 with stderr under 2>&1 ($?=False, $LASTEXITCODE=0) -> True
  - native exe exit code != 0 ($?=True or False, $LASTEXITCODE!=0)           -> False
  - PowerShell cmdlet success ($?=True, $LASTEXITCODE=$null)                 -> True
  - PowerShell cmdlet failure ($?=False, $LASTEXITCODE=$null)                -> False

Fail-open: returns None (leave command untouched) on any ambiguous or non-linear input:
  - newlines / multiline scripts
  - PowerShell here-strings (@'...'@ / @"..."@)
  - comments (# outside quotes)
  - unbalanced quotes or (), {}, []
  - top-level '||'
  - mixed top-level ';' and '&&'
  - outer invocations of cmd /c, bash -c, sh -c, wsl, pwsh
"""

from __future__ import annotations

import re
from typing import Optional

_FOREIGN_SHELL_RE = re.compile(
    r"^\s*(?:&\s*)?(?:['\"])?(?:cmd(?:\.exe)?|bash(?:\.exe)?|sh(?:\.exe)?|wsl(?:\.exe)?|pwsh(?:\.exe)?)(?:['\"])?(?:\s+|$)",
    re.IGNORECASE,
)

_PS51_OK_EXPR = "(($null -ne $LASTEXITCODE -and $LASTEXITCODE -eq 0) -or ($null -eq $LASTEXITCODE -and $?))"


def rewrite_ps51_and_chain(cmd: str) -> Optional[str]:
    """Return rewritten PowerShell 5.1 command if clean top-level '&&' exists, else None."""
    if not cmd or "&&" not in cmd:
        return None
    if "\n" in cmd or "\r" in cmd:
        return None
    if _FOREIGN_SHELL_RE.match(cmd):
        return None

    n = len(cmd)
    i = 0
    in_single = False
    in_double = False
    paren = 0
    brace = 0
    bracket = 0
    split_spans: list[tuple[int, int]] = []
    has_top_semi = False

    while i < n:
        ch = cmd[i]

        if in_single:
            if ch == "'":
                if i + 1 < n and cmd[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if in_double:
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                return None  # nested $(...) subexpression inside "..." may hold inner quotes -> fail-open
            if ch == '"':
                in_double = False
            i += 1
            continue

        # Outside quotes:
        if ch == "`" and i + 1 < n:
            i += 2
            continue

        if ch == "@" and i + 1 < n and cmd[i + 1] in ("'", '"'):
            return None  # here-string

        if ch == "'":
            in_single = True
            i += 1
            continue

        if ch == '"':
            in_double = True
            i += 1
            continue

        if ch == "#":
            # '#' starts a PS comment at start or after whitespace/statement delimiters
            if i == 0 or cmd[i - 1] in " \t;({[|&":
                return None
            i += 1
            continue

        if ch == "(":
            paren += 1
            i += 1
            continue
        if ch == ")":
            paren -= 1
            if paren < 0:
                return None
            i += 1
            continue
        if ch == "{":
            brace += 1
            i += 1
            continue
        if ch == "}":
            brace -= 1
            if brace < 0:
                return None
            i += 1
            continue
        if ch == "[":
            bracket += 1
            i += 1
            continue
        if ch == "]":
            bracket -= 1
            if bracket < 0:
                return None
            i += 1
            continue

        if paren == 0 and brace == 0 and bracket == 0:
            if ch == "|" and i + 1 < n and cmd[i + 1] == "|":
                return None  # top-level || is not safely rewritten here
            if ch == ";":
                has_top_semi = True
                i += 1
                continue
            if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
                # Reject '&&&'
                if i + 2 < n and cmd[i + 2] == "&":
                    return None
                split_spans.append((i, i + 2))
                i += 2
                continue

        i += 1

    if in_single or in_double or paren != 0 or brace != 0 or bracket != 0:
        return None
    if not split_spans or has_top_semi:
        return None

    parts: list[str] = []
    prev = 0
    for s, e in split_spans:
        seg = cmd[prev:s].strip()
        if not seg:
            return None
        if _FOREIGN_SHELL_RE.match(seg):
            return None
        parts.append(seg)
        prev = e
    tail = cmd[prev:].strip()
    if not tail:
        return None
    if _FOREIGN_SHELL_RE.match(tail):
        return None
    parts.append(tail)

    if len(parts) < 2:
        return None

    acc = f"$global:LASTEXITCODE = $null; {parts[-1]}"
    for part in reversed(parts[:-1]):
        acc = (
            f"$global:LASTEXITCODE = $null; {part}; "
            f"if ({_PS51_OK_EXPR}) {{ {acc} }}"
        )
    return acc
