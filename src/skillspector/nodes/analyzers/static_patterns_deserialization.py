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
                # is sent by symbol.  `defined?(YAML.unsafe_load)`, a bare mention
                # and a comment do not call it.
                (
                    r"\b(?:YAML|Psych)\s*(?:\.|::)\s*(?:unsafe_load(?:_file)?\b"
                    r"(?:[ \t]*\(|[ \t]+(?!(?:and|or|not|if|unless|then|do|end|rescue|while|until"
                    r"|ensure|else|elsif)\b)(?:[\w\"'\[{@$*&\-!~(]|::?\w))"
                    r"|(?:public_)?send\s*\(?\s*:unsafe_load(?:_file)?\b)",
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


def _ruby_code_only(content: str) -> str:
    """Blank Ruby comments and the text of plain string literals, keeping offsets.

    ``=begin``/``=end`` blocks, ``#`` comments, text after ``__END__`` and the
    body of single-quoted, double-quoted and backtick strings become spaces, so
    a rule that scans the result sees only code.  The code inside a ``#{...}``
    interpolation stays.  A string is closed at the end of its line so a stray
    quote (a heredoc, a regular expression, ``?'``) cannot hide later code.
    """
    out = list(content)
    n = len(content)
    i = 0
    at_line_start = True
    stack: list[tuple[str, int]] = []  # (quote, brace depth) of an open interpolation

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        ch = content[i]
        if at_line_start and not stack:
            if content.startswith("=begin", i):
                end = content.find("\n=end", i)
                stop = n
                if end != -1:
                    eol = content.find("\n", end + 1)
                    stop = n if eol == -1 else eol
                blank(i, stop)
                i = stop
                continue
            if content.startswith("__END__", i) and content[i + 7 : i + 8] in ("", "\n", "\r"):
                blank(i, n)
                break
        at_line_start = ch == "\n"
        if ch == "#" and not stack:
            end = content.find("\n", i)
            end = n if end == -1 else end
            blank(i, end)
            i = end
            continue
        if ch in "'\"`" and not stack:
            j = i + 1
            interpolated = False
            while j < n and content[j] != "\n":
                c = content[j]
                if c == "\\":
                    j += 2
                    continue
                if c == ch:
                    break
                if ch != "'" and c == "#" and content[j + 1 : j + 2] == "{":
                    interpolated = True
                    break
                j += 1
            if interpolated:
                blank(i + 1, j)
                stack.append((ch, 1))
                i = j + 2
                continue
            blank(i + 1, min(j, n))
            i = j + 1
            continue
        if stack:
            quote, depth = stack[-1]
            if ch == "{":
                stack[-1] = (quote, depth + 1)
            elif ch == "}":
                if depth == 1:
                    stack.pop()
                    # Resume the string body after the interpolation.
                    j = i + 1
                    interpolated = False
                    while j < n and content[j] != "\n":
                        c = content[j]
                        if c == "\\":
                            j += 2
                            continue
                        if c == quote:
                            break
                        if c == "#" and content[j + 1 : j + 2] == "{":
                            interpolated = True
                            break
                        j += 1
                    blank(i + 1, min(j, n))
                    if interpolated:
                        stack.append((quote, 1))
                        i = j + 2
                    else:
                        i = j + 1
                    continue
                stack[-1] = (quote, depth - 1)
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
