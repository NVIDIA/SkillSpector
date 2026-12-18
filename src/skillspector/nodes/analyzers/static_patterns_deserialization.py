# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Static patterns: insecure deserialization across languages (DS1–DS4).

Python deserialization is detected with AST/taint precision by ``behavioral_ast``
(AST10) and ``behavioral_taint_tracking`` (TT6). This module provides *breadth* for
the non-Python scripts a skill may bundle (PHP, Ruby, and JavaScript/TypeScript) via
language-gated regex signatures. Matching is anchored to each language's dangerous
deserializer so a signature only runs against files of that language, keeping false
positives low. Node and analyze() live in one module.
"""

from __future__ import annotations

import re
import sys

from skillspector.logging_config import get_logger
from skillspector.models import AnalyzerFinding, Location, Severity
from skillspector.state import AnalyzerNodeResponse, SkillspectorState

from . import static_runner
from .common import get_context, get_line_number
from .pattern_defaults import PatternCategory

logger = get_logger(__name__)

ANALYZER_ID = "static_patterns_deserialization"

# File extension -> language. Python is intentionally excluded: it is covered with
# AST/taint precision by behavioral_ast (AST10) and behavioral_taint_tracking (TT6),
# so scanning it here too would only produce duplicate, lower-quality findings.
_LANG_BY_EXT: dict[str, str] = {
    ".php": "php",
    ".php3": "php",
    ".php4": "php",
    ".php5": "php",
    ".phtml": "php",
    ".rb": "ruby",
    ".rake": "ruby",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
}

# language -> [(rule_id, message, severity, [(regex, confidence), ...]), ...]
_LANG_RULES: dict[str, list[tuple[str, str, Severity, list[tuple[str, float]]]]] = {
    "php": [
        (
            "DS1",
            "PHP object injection via unserialize()",
            Severity.HIGH,
            [(r"\bunserialize\s*\(", 0.8)],
        ),
    ],
    "ruby": [
        (
            "DS2",
            "Ruby Marshal deserialization of untrusted data",
            Severity.HIGH,
            [(r"\bMarshal\s*\.\s*(?:load|restore)\b", 0.85)],
        ),
        (
            "DS3",
            "Unsafe Ruby YAML/Oj deserialization",
            Severity.MEDIUM,
            [
                (r"\b(?:YAML|Psych)\s*\.\s*load\s*\(", 0.65),
                (r"\bOj\s*\.\s*load\s*\(", 0.6),
                # An invocation: an opening parenthesis or an argument follows the
                # method name (Ruby allows `YAML.unsafe_load text`), or the method
                # is sent by symbol or by a string name.  `defined?(YAML.unsafe_load)`, a bare mention
                # and a comment do not call it.
                (
                    r"\b(?:YAML|Psych)\s*(?:\.|::)\s*(?:unsafe_load(?:_file)?\b"
                    r"(?:[ \t]*\(|[ \t]+(?!(?:and|or|not|if|unless|then|do|end|rescue|while|until"
                    r"|ensure|else|elsif)\b)(?:[\w\"'\[{@$*&\-!~(]|::?\w))"
                    r"|(?:__send__|public_send|send)\s*\(?\s*(?::unsafe_load(?:_file)?\b"
                    r"|(?P<q>[\"'])unsafe_load(?:_file)?(?P=q)))",
                    0.8,
                ),
            ],
        ),
    ],
    "javascript": [
        (
            "DS4",
            "Unsafe JavaScript deserialization (node-serialize/funcster)",
            Severity.HIGH,
            [
                (r"""require\(\s*['"]node-serialize['"]\s*\)""", 0.75),
                (r"""require\(\s*['"]serialize-to-js['"]\s*\)""", 0.7),
                (r"\bfuncster\b", 0.6),
                (r"\.unserialize\s*\(", 0.6),
            ],
        ),
    ],
}

# Pre-compiled: language -> [(rule_id, message, severity, compiled_regex, confidence), ...]
_COMPILED: dict[str, list[tuple[str, str, Severity, re.Pattern[str], float]]] = {
    language: [
        (rule_id, message, severity, re.compile(pattern, re.IGNORECASE), confidence)
        for rule_id, message, severity, patterns in rules
        for pattern, confidence in patterns
    ]
    for language, rules in _LANG_RULES.items()
}


_DEFINED_BEFORE_RE = re.compile(r"\bdefined\?[ \t]*[(\s]*(?:::)?[ \t]*$")

# A ``send`` whose method name is the string literal that follows.
_SEND_BEFORE_RE = re.compile(
    r"\b(?:YAML|Psych)\s*(?:\.|::)\s*(?:__send__|public_send|send)\s*\(?\s*$", re.IGNORECASE
)
_UNSAFE_NAME_RE = re.compile(r"unsafe_load(?:_file)?", re.IGNORECASE)
# Words after which a ``/`` or ``%`` starts a literal rather than dividing.
_LITERAL_KEYWORDS = frozenset(
    "when if unless elsif while until and or not return then else do in puts print p"
    " raise yield case".split()
)
_CLOSERS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_MAX_LITERAL_LINES = 200


def _literal_context(content: str, i: int, spaced_ok: bool) -> bool:
    """True when the ``/`` or ``%`` at ``i`` begins a literal, not an operator."""
    j = i - 1
    while j >= 0 and content[j] in " \t":
        j -= 1
    gap = j < i - 1
    if j < 0 or content[j] in "\n\r":
        return True
    p = content[j]
    if p in "(,=~!<>|&+-*^?:;{[":
        return True
    if p.isalnum() or p == "_":
        k = j
        while k >= 0 and (content[k].isalnum() or content[k] == "_"):
            k -= 1
        if k >= 0 and content[k] in "@$.:":
            return False
        word = content[k + 1 : j + 1]
        if word in _LITERAL_KEYWORDS:
            return True
        # `name /re/`: a space before and none after reads as an argument.
        return gap and spaced_ok and not word[0].isdigit()
    return False


def _ruby_code_only(content: str) -> str:
    """Blank Ruby comments and the text of literals, keeping offsets.

    ``=begin``/``=end`` blocks, ``#`` comments, text after ``__END__`` and the
    body of single-quoted, double-quoted and backtick strings, ``/regex/``
    literals and ``%``-literals (``%r{}``, ``%q()``, ``%w[]``, ...) become
    spaces, so a rule that scans the result sees only code.  The code inside
    a ``#{...}`` interpolation stays.  A quoted string or regex is closed at
    the end of its line, and a ``%`` literal that never closes is left as
    code, so a stray quote, a division sign or a modulo cannot hide later
    code.  A ``/`` or ``%`` starts a literal only where an operand is
    expected (after an operator, ``(``, ``,``, a keyword such as ``when``, or
    at the start of a line), not where it would divide.  A string that is
    exactly ``"unsafe_load"`` passed to ``YAML.send`` is kept so the rule can
    see it.
    """
    out = list(content)
    n = len(content)
    i = 0
    at_line_start = True
    # Open literal: [close, open, nest depth, interpolates, multiline, start,
    # lines used, restore on failure, interpolated]; open interpolation: [depth].
    stack: list[list] = []
    failed: set[str] = set()

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    def fail(idx: int) -> int:
        start = stack[idx][5]
        if content[start] == "%":
            failed.add(stack[idx][1])
        del stack[idx:]
        for k in range(start, min(i, n)):
            out[k] = content[k]
        return start + 1

    def open_literal(close: str, op: str, interp: bool, multi: bool, start: int, restore: bool):
        stack.append([close, op, 0, interp, multi, start, 0, restore, False])

    while True:
        if i >= n:
            idx = next((k for k, f in enumerate(stack) if len(f) == 9 and f[7]), None)
            if idx is None:
                break
            i = fail(idx)
            continue
        ch = content[i]
        top = stack[-1] if stack else None
        if top is not None and len(top) == 9:
            close, op, depth, interp, multi, start, lines, restore, _ = top
            if ch == "\\":
                blank(i, min(i + 2, n))
                i += 2
                continue
            if ch == "\n":
                if not multi:
                    if restore:
                        i = fail(len(stack) - 1)
                        at_line_start = False
                        continue
                    stack.pop()
                    i += 1
                    at_line_start = True
                    continue
                top[6] = lines + 1
                if lines + 1 > _MAX_LITERAL_LINES:
                    i = fail(len(stack) - 1)
                    continue
                i += 1
                continue
            if op != close and ch == op:
                top[2] = depth + 1
            elif ch == close:
                if depth > 0:
                    top[2] = depth - 1
                else:
                    stack.pop()
                    if (
                        not top[8]
                        and close in "'\""
                        and _UNSAFE_NAME_RE.fullmatch(content, start + 1, i)
                        and _SEND_BEFORE_RE.search(content[max(0, start - 60) : start])
                    ):
                        for k in range(start + 1, i):
                            out[k] = content[k]
                    i += 1
                    continue
            elif interp and ch == "#" and content[i + 1 : i + 2] == "{":
                top[8] = True
                stack.append([1])
                i += 2
                continue
            out[i] = " "
            i += 1
            continue
        if top is None:
            if at_line_start:
                if content.startswith("=begin", i):
                    end = content.find("\n=end", i)
                    stop = n
                    if end != -1:
                        eol = content.find("\n", end + 1)
                        stop = n if eol == -1 else eol
                    blank(i, stop)
                    i = stop
                    continue
                if content.startswith("__END__", i) and content[i + 7 : i + 8] in (
                    "",
                    "\n",
                    "\r",
                ):
                    blank(i, n)
                    break
            at_line_start = ch == "\n"
            if ch == "#":
                end = content.find("\n", i)
                end = n if end == -1 else end
                blank(i, end)
                i = end
                continue
        else:
            at_line_start = False
            if ch == "{":
                top[0] += 1
            elif ch == "}":
                top[0] -= 1
                if top[0] == 0:
                    stack.pop()
                    i += 1
                    continue
        if ch in "'\"`":
            open_literal(ch, ch, ch != "'", False, i, False)
            i += 1
            continue
        if ch == "/" and _literal_context(content, i, content[i + 1 : i + 2] not in " \t=\n"):
            open_literal("/", "/", True, False, i, True)
            i += 1
            continue
        if ch == "%":
            kind = content[i + 1 : i + 2]
            j = i + 2 if kind and kind in "rqQwWiIsx" else i + 1
            delim = content[j : j + 1]
            if (
                delim
                and not delim.isalnum()
                and delim not in " \t\r\n=_\\"
                and delim not in failed
                and _literal_context(content, i, True)
            ):
                interp = j == i + 1 or kind in "rQWIx"
                open_literal(_CLOSERS.get(delim, delim), delim, interp, True, i, True)
                i = j + 1
                continue
        i += 1
    return "".join(out)


def _is_defined_check(content: str, start: int) -> bool:
    line_start = content.rfind("\n", 0, start) + 1
    return _DEFINED_BEFORE_RE.search(content[line_start:start]) is not None


def _language_for(file_path: str) -> str | None:
    """Map a file path to a supported language by extension, or None."""
    idx = file_path.rfind(".")
    if idx < 0:
        return None
    return _LANG_BY_EXT.get(file_path[idx:].lower())


def analyze(content: str, file_path: str, file_type: str) -> list[AnalyzerFinding]:
    """Detect insecure deserialization signatures in non-Python skill scripts (DS1–DS4)."""
    language = _language_for(file_path)
    if language is None:
        return []
    tag = [PatternCategory.DESERIALIZATION.value]
    findings: list[AnalyzerFinding] = []
    scanned = _ruby_code_only(content) if language == "ruby" else content
    for rule_id, message, severity, regex, confidence in _COMPILED[language]:
        for match in regex.finditer(scanned):
            if language == "ruby" and _is_defined_check(scanned, match.start()):
                continue
            line_num = get_line_number(content, match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id=rule_id,
                    message=message,
                    severity=severity,
                    location=Location(file=file_path, start_line=line_num),
                    confidence=confidence,
                    tags=tag,
                    context=get_context(content, match.start()),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    return findings


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run multi-language deserialization patterns and return findings."""
    response = static_runner.run_static_patterns_with_ledger(state, [sys.modules[__name__]])
    logger.info("%s: %d findings", ANALYZER_ID, len(response["findings"]))
    return response
