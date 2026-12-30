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

"""Shared runner for static pattern nodes: file-type inference, conversion, run_static_patterns."""

from __future__ import annotations

import functools
import inspect
import json
import math
import operator
import os
import re
import sys
import threading
import time
import unicodedata
from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from inspect import getattr_static
from itertools import chain, islice
from types import MappingProxyType
from typing import cast

import regex  # type: ignore[import-untyped]

from skillspector.artifacts import (
    ArtifactDisposition,
    ContentKind,
    SecurityTextView,
    _contains_default_ignorable,
    binary_instruction_view,
    is_default_ignorable,
    security_text_views,
)
from skillspector.image_text import (
    MAX_IMAGE_TEXT_CHARS,
    has_image_magic,
)
from skillspector.inspection_ledger import (
    MAX_FINDING_OUTPUT_RECORDS,
    UNSUPPORTED_PROSE_COMMAND_NOTICE,
    UNSUPPORTED_PROSE_COMMAND_PATTERN,
    InspectionLedgerEvent,
    LedgerOutcome,
    LedgerReason,
    LedgerRecordType,
    ParserCause,
    ParserCheck,
    ParserDiagnostic,
    ParserUncheckedScope,
    StaticParserDiagnostic,
    analyzer_status_for_events,
    ledger_event,
)
from skillspector.json_tokens import (
    JSONSourceOwnership,
    prepare_decoded_json_source,
    prepare_json_source,
)
from skillspector.logging_config import get_logger
from skillspector.models import (
    AnalyzerFinding,
    Finding,
    Severity,
    compute_match_fingerprint,
    observe_analyzer_findings,
)
from skillspector.nodes.deduplicate import classification_metadata_key
from skillspector.oms import project_oms_content
from skillspector.python_ast import (
    MAX_PYTHON_AST_SOURCE_CHARS,
    ParsedPythonFile,
    PythonSourceClassification,
    get_python_ast,
    may_be_python_source,
    resolve_python_source_classification,
)
from skillspector.python_import_bounds import PythonImportBounds
from skillspector.python_tokens import PythonStringClosers
from skillspector.security_reconstruction import (
    _MAX_JSON_QUOTE_CONTAINER_CHARS,
    MAX_DECLARED_MARKER_RIGHT_CONTEXT_CHARS,
    MAX_MARKER_LOOKAHEAD_CHARS,
    StructuredStringClosers,
    build_declared_marker_views,
    json_quote_capacity_limit,
)
from skillspector.shell_tokens import ShellStringClosers
from skillspector.state import AnalyzerNodeResponse, SkillspectorState, transitive_remaining_seconds
from skillspector.surface import COMMENTS, infer_surface

from .common import (
    LINE_BREAK_CHARS,
    LOGICAL_LINE_BREAK,
    MARKDOWN_FENCE_CLOSE,
    MARKDOWN_FENCE_OPEN,
    logical_line_starts,
)
from .pattern_defaults import get_category, get_explanation, get_pattern_name, get_remediation

logger = get_logger(__name__)

_ANALYZER_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}

# Extension -> file type (match v1 InventoryBuilder.FILE_TYPES)
FILE_TYPES: dict[str, str] = {
    ".md": "markdown",
    ".mdc": "markdown",
    ".markdown": "markdown",
    ".py": "python",
    ".pyw": "python",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".psd1": "powershell",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".txt": "text",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".rb": "ruby",
    ".pl": "perl",
    ".go": "go",
    ".rs": "rust",
}

MAX_FILE_CHARS = MAX_PYTHON_AST_SOURCE_CHARS
SECURITY_VIEW_WINDOW_CHARS = 256_000
_WINDOW_OVERLAP_CHARS = 8192
_RAW_WINDOW_OWNED_CHARS = SECURITY_VIEW_WINDOW_CHARS - 2 * _WINDOW_OVERLAP_CHARS
_VIEW_START_EVIDENCE = "_security_view_start"
_VIEW_ANCHOR_EVIDENCE = "_security_view_anchor"
_VIEW_ALTERNATE_START_EVIDENCE = "_security_view_alternate_start"
_VIEW_REACH_END_EVIDENCE = "_security_view_reach_end"
_VIEW_REPLACEMENT_START_LIMIT_EVIDENCE = "_security_view_replacement_start_limit"
_SOURCE_START_EVIDENCE = "_security_source_start"
_SOURCE_END_EVIDENCE = "_security_source_end"
_SOURCE_ANCHOR_EVIDENCE = "_security_source_anchor"
_SOURCE_ALTERNATE_START_EVIDENCE = "_security_source_alternate_start"
_SOURCE_REACH_END_EVIDENCE = "_security_source_reach_end"
_SOURCE_REPLACEMENT_START_LIMIT_EVIDENCE = "_security_source_replacement_start_limit"
_SOURCE_REPLACEMENT_RECOVERY_START_EVIDENCE = "_security_source_replacement_recovery_start"
_PRESERVE_SOURCE_START_EVIDENCE = "_security_preserve_source_start"
_ABSOLUTE_START_EVIDENCE = "_security_absolute_start"
_ABSOLUTE_ANCHOR_EVIDENCE = "_security_absolute_anchor"
_ABSOLUTE_ALTERNATE_START_EVIDENCE = "_security_absolute_alternate_start"
_ABSOLUTE_REACH_END_EVIDENCE = "_security_absolute_reach_end"
_ABSOLUTE_REPLACEMENT_START_LIMIT_EVIDENCE = "_security_absolute_replacement_start_limit"
_ABSOLUTE_REPLACEMENT_RECOVERY_START_EVIDENCE = "_security_absolute_replacement_recovery_start"
_ALTERNATE_MATCHED_TEXT_EVIDENCE = "_security_alternate_matched_text"
_VIEW_ORIGIN_TAGS = frozenset({"normalized-view", "declared-marker-view"})
_IMAGE_TEXT_LAYER_TAG = "image-text-layer"
_CONTEXTUAL_TRIAGE_TAG = "contextual-triage"
_ActiveSecurityView = tuple[SecurityTextView, str]
_ACTIVE_SECURITY_VIEW: ContextVar[_ActiveSecurityView | None] = ContextVar(
    "static_runner_active_security_view", default=None
)
_ViewFindingKey = tuple[
    str,
    str,
    int,
    int | None,
    int | None,
    int | None,
    str | None,
    tuple[object, ...],
]
_ViewScopeKey = tuple[str, str, int, int | None, int | None, int | None, str | None]
assert _RAW_WINDOW_OWNED_CHARS > 0
DECLARED_MARKER_LEFT_CONTEXT_CHARS = MAX_MARKER_LOOKAHEAD_CHARS
DECLARED_MARKER_RIGHT_CONTEXT_CHARS = MAX_DECLARED_MARKER_RIGHT_CONTEXT_CHARS
DECLARED_MARKER_OWNED_CHARS = (
    SECURITY_VIEW_WINDOW_CHARS
    - DECLARED_MARKER_LEFT_CONTEXT_CHARS
    - DECLARED_MARKER_RIGHT_CONTEXT_CHARS
)
assert DECLARED_MARKER_OWNED_CHARS > 0
# The continuity projection keeps enough of an attacker-controlled separator
# that bounded-gap expressions cannot be turned into matches.  Only expressions
# which already accept an unbounded separator (for example ``\s+``) can bridge
# it.  Each auxiliary view is therefore still substantially smaller than the
# ordinary module-input ceiling.
_CONTINUITY_SEPARATOR_CHARS = _WINDOW_OVERLAP_CHARS
_CONTINUITY_CONTEXT_CHARS = 2048
_CONTINUITY_RIGHT_CONTEXT_CHARS = _WINDOW_OVERLAP_CHARS
_CONTINUITY_MAX_CHAIN_RUNS = 24
MAX_FINDINGS_PER_ARTIFACT = 10_000
MAX_FINDINGS_PER_ANALYZER = 10_000
DEFAULT_MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT = 300.0


def _static_max_seconds_from_environment(value: str | None) -> float:
    """Read the static artifact allowance using the workflow setting's convention."""
    if value is None:
        return DEFAULT_MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT
    try:
        seconds = float(value)
    except ValueError:
        seconds = 0.0
    if not math.isfinite(seconds) or seconds <= 0:
        logger.warning(
            "SKILLSPECTOR_MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT=%r must be finite "
            "and positive, using default %.1fs",
            value,
            DEFAULT_MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT,
        )
        return DEFAULT_MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT
    return seconds


MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT = _static_max_seconds_from_environment(
    os.environ.get("SKILLSPECTOR_MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT")
)

_LICENSE_FILE_TYPES = frozenset({"markdown", "text", "other"})
# SIL Open Font License files are conventionally named ``OFL.txt`` or
# ``<FontName>-OFL.txt``.
_LICENSE_BASENAME = re.compile(
    r"^(?:license|licenses|copying|notice|notices|(?:[^/]*[._-])?ofl)(?:[._-].*)?$"
)


def _analyzer_representative_key(finding: AnalyzerFinding) -> tuple[object, ...]:
    """Rank exact analyzer duplicates by severity, confidence, and stable semantics."""
    return (
        _ANALYZER_SEVERITY_ORDER.get(finding.severity, 4),
        -finding.confidence,
        finding.location.file,
        finding.location.start_line,
        finding.location.end_line is not None,
        finding.location.end_line or 0,
        finding.location.start_column is not None,
        finding.location.start_column or 0,
        finding.location.end_column is not None,
        finding.location.end_column or 0,
        finding.rule_id,
        finding.message,
        finding.remediation or "",
        tuple(finding.tags),
        finding.context or "",
        finding.matched_text or "",
        json.dumps(
            finding.evidence,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ),
    )


def deduplicate_analyzer_findings(
    findings: list[AnalyzerFinding],
) -> list[AnalyzerFinding]:
    """Compact only exact same-location matches before graph-state conversion."""
    groups: dict[
        tuple[str, int, int | None, int | None, int | None, str, str],
        list[AnalyzerFinding],
    ] = {}
    identities: list[tuple[str, int, int | None, int | None, int | None, str, str] | None] = []
    for finding in findings:
        fingerprint = finding.match_fingerprint
        if fingerprint is None and finding.matched_text:
            fingerprint = compute_match_fingerprint(finding.rule_id, finding.matched_text)
        identity = (
            (
                finding.location.file,
                finding.location.start_line,
                finding.location.end_line,
                finding.location.start_column,
                finding.location.end_column,
                finding.rule_id,
                fingerprint,
            )
            if fingerprint is not None
            else None
        )
        identities.append(identity)
        if identity is not None:
            groups.setdefault(identity, []).append(finding)

    compacted: list[AnalyzerFinding] = []
    emitted: set[tuple[str, int, int | None, int | None, int | None, str, str]] = set()
    for finding, identity in zip(findings, identities, strict=True):
        if identity is None:
            compacted.append(finding)
        elif identity not in emitted:
            compacted.append(min(groups[identity], key=_analyzer_representative_key))
            emitted.add(identity)
    return compacted


_LICENSE_OTHER_SUFFIXES = frozenset({".lesser"})
_ASCII_CONTINUITY_SEPARATOR_RUN = re.compile(r"[\s\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")
_RETAINED_CONTINUITY_NON_ASCII_WHITESPACE = re.compile(r"(?=[^\x00-\x7f])[^\S\x00-\x1f\x7f-\x9f]")
_RETAINED_CONTINUITY_ASCII_WHITESPACE = re.compile(r"[ \t]")
_RETAINED_CONTINUITY_REPLACEMENT = re.compile("\ufffd")
_RETAINED_CONTINUITY_LINE_BREAK = re.compile(r"\r\n|[\r\n\u2028\u2029]")
_ASCII_NON_NEWLINE_WHITESPACE = re.compile(r"[ \t\r\f\v]")
_PARAGRAPH_BOUNDARY = re.compile(
    rf"(?>{LOGICAL_LINE_BREAK.pattern})[ \t]*(?>{LOGICAL_LINE_BREAK.pattern})"
)
_PARAGRAPH_RANGE_CACHE: dict[int, tuple[str, tuple[tuple[int, int], ...]]] = {}
_PARAGRAPH_RANGE_CACHE_SIZE = 2
_PARAGRAPH_RANGE_CACHE_MAX_CONTENT_CHARS = 1_000_000
_PARAGRAPH_RANGE_CACHE_MAX_RANGES = 4_096


def _paragraph_ranges(content: str) -> tuple[tuple[int, int], ...]:
    cache_key = id(content)
    cached = _PARAGRAPH_RANGE_CACHE.get(cache_key)
    if cached is not None and cached[0] is content:
        return cached[1]

    start = 0
    ranges: list[tuple[int, int]] = []
    for boundary in _PARAGRAPH_BOUNDARY.finditer(content):
        ranges.append((start, boundary.start()))
        start = boundary.end()
    if not ranges:
        result = ()
    else:
        ranges.append((start, len(content)))
        result = tuple(ranges)

    if (
        len(content) <= _PARAGRAPH_RANGE_CACHE_MAX_CONTENT_CHARS
        and len(result) <= _PARAGRAPH_RANGE_CACHE_MAX_RANGES
    ):
        if len(_PARAGRAPH_RANGE_CACHE) >= _PARAGRAPH_RANGE_CACHE_SIZE:
            _PARAGRAPH_RANGE_CACHE.clear()
        _PARAGRAPH_RANGE_CACHE[cache_key] = (content, result)
    return result


_STATIC_PATTERN_SECONDS = 0.25
_ACTIVE_FINDING_BUDGET: ContextVar[_FindingBudget | None] = ContextVar(
    "static_pattern_finding_budget", default=None
)
_DEFERRED_PATTERN_LIMITS: ContextVar[list[_StaticResourceLimitError] | None] = ContextVar(
    "static_pattern_deferred_limits", default=None
)


def defer_pattern_limit(error: _StaticResourceLimitError) -> None:
    """Retain one local matcher limit without suppressing the artifact deadline."""
    budget = _ACTIVE_FINDING_BUDGET.get()
    if budget is not None:
        budget.check_runtime()
    limits = _DEFERRED_PATTERN_LIMITS.get()
    if limits is None:
        raise error
    if not limits:
        limits.append(error)


_CATEGORY_LOCK = threading.Lock()


def _python_categories(ascii_only: bool, ascii_content: bool) -> dict[str, str]:
    # lru_cache alone permits duplicate builds when analyzer threads miss together.
    with _CATEGORY_LOCK:
        return _cached_python_categories(ascii_only, ascii_content)


@functools.lru_cache(maxsize=4)
def _cached_python_categories(ascii_only: bool, ascii_content: bool) -> dict[str, str]:
    """Use native properties with small corrections for Python's Unicode version."""
    ascii_alphabet = ascii_only or ascii_content
    alphabet = "".join(map(chr, range(128 if ascii_alphabet else sys.maxunicode + 1)))
    native_classes = {"w": r"\p{L}\p{N}_", "s": r"\p{White_Space}", "d": r"\p{Nd}"}
    result: dict[str, str] = {}
    budget = _ACTIVE_FINDING_BUDGET.get()

    def ranges_text(ranges: list[tuple[int, int]]) -> str:
        return "".join(
            rf"\U{start:08x}" if start == end else rf"\U{start:08x}-\U{end:08x}"
            for start, end in ranges
        )

    for category, native_class in native_classes.items():
        # These single-character classes scan the finite Unicode alphabet once,
        # never attacker input. Preserve Python's membership, including its
        # Unicode version and the extra ASCII whitespace separators.
        native_members = bytearray(len(alphabet))
        if not ascii_alphabet:
            for match in regex.finditer(f"[{native_class}]+", alphabet):
                native_members[match.start() : match.end()] = b"\1" * len(match.group())
        additions: list[tuple[int, int]] = []
        removals: list[tuple[int, int]] = []
        for value, character in enumerate(alphabet):
            if budget is not None and value % 4096 == 0:
                budget.check_runtime()
            expected = (
                character.isalnum() or character == "_"
                if category == "w"
                else character.isspace()
                if category == "s"
                else character.isdecimal()
            )
            if ascii_only and category == "s":
                expected = character in " \t\n\r\f\v"
            if expected == bool(native_members[value]):
                continue
            ranges = additions if expected else removals
            if ranges and ranges[-1][1] == value - 1:
                ranges[-1] = (ranges[-1][0], value)
            else:
                ranges.append((value, value))
        added, removed = ranges_text(additions), ranges_text(removals)
        if ascii_alphabet:
            result[category] = f"(?-i:[{added}])"
            result[category.upper()] = f"(?-i:[^{added}])"
            continue
        for key, negation, include, exclude in (
            (category, "", added, removed),
            (category.upper(), "^", removed, added),
        ):
            atom = f"[{negation}{native_class}]"
            if include:
                atom = f"(?:{atom}|[{include}])"
            if exclude:
                atom = f"(?![{exclude}]){atom}"
            result[key] = f"(?-i:{atom})"
    return result


def _requires_leading_word(source: str) -> bool:
    """Prove a leading word atom for the small trusted static-pattern grammar."""
    if not source:
        return False
    if source[0].isascii() and (source[0].isalnum() or source[0] == "_"):
        return len(source) == 1 or source[1] not in "?*{"
    if not source.startswith("(?:"):
        return False
    branches = []
    branch_start = 3
    depth = 1
    cursor = 3
    in_class = False
    while cursor < len(source):
        char = source[cursor]
        if char == "\\":
            cursor += 2
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif not in_class:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    branches.append(source[branch_start:cursor])
                    if not all(_requires_leading_word(branch) for branch in branches):
                        return False
                    following = source[cursor + 1 :]
                    if following.startswith("?"):
                        return _requires_leading_word(following[1:])
                    return not following or following[0] not in "*{"
            elif char == "|" and depth == 1:
                branches.append(source[branch_start:cursor])
                branch_start = cursor + 1
        cursor += 1
    return False


@functools.lru_cache(maxsize=1024)
def _timed_pattern(source: str, flags: int, ascii_content: bool = False) -> regex.Pattern[str]:
    """Translate the static-rule grammar while retaining original match offsets.

    Only scoped disable-ignorecase is supported. Reject other scoped flags,
    comments, and verbose rules rather than changing their semantics.
    """
    if flags & re.VERBOSE:
        raise _StaticResourceLimitError(LedgerReason.RULES_UNAVAILABLE, {})
    timed_flags = regex.VERSION0
    for name in ("ASCII", "IGNORECASE", "MULTILINE", "DOTALL", "VERBOSE"):
        if flags & getattr(re, name):
            timed_flags |= getattr(regex, name)

    def literal_class(token: str) -> str:
        if flags & re.IGNORECASE and not flags & re.ASCII:
            for alias in ("ı", "İ"):
                if bool(re.fullmatch(token, alias, flags)) != bool(
                    regex.fullmatch(token, alias, timed_flags)
                ):
                    insert = 2 if token.startswith("[^") else 1
                    token = token[:insert] + alias + token[insert:]
        return token

    # ASCII input needs only ASCII category members. Keep the original flags:
    # Unicode \s includes ASCII control separators, and Unicode literals can
    # still fold to ASCII letters under IGNORECASE.
    categories = _python_categories(bool(flags & re.ASCII), ascii_content)
    word = categories["w"]
    parts: list[str] = []
    group_flags: list[int] = []
    cursor = 0
    while cursor < len(source):
        # Group names are syntax, never case-insensitive literals.
        if source.startswith(("(?P<", "(?P="), cursor):
            if source.startswith("(?P=", cursor) and flags & re.IGNORECASE and not ascii_content:
                raise _StaticResourceLimitError(LedgerReason.RULES_UNAVAILABLE, {})
            end = source.index(">" if source.startswith("(?P<", cursor) else ")", cursor) + 1
            if source.startswith("(?P<", cursor):
                group_flags.append(flags)
            parts.append(source[cursor:end])
            cursor = end
            continue
        flag_group = re.match(r"\(\?[aiLmsux-]+([:)])", source[cursor:])
        if flag_group is not None:
            if flag_group.group(1) == ":":
                if flag_group.group(0) != "(?-i:":
                    raise _StaticResourceLimitError(LedgerReason.RULES_UNAVAILABLE, {})
                group_flags.append(flags)
                flags &= ~re.IGNORECASE
            parts.append(flag_group.group(0))
            cursor += len(flag_group.group(0))
            continue
        char = source[cursor]
        if source.startswith("(?#", cursor):
            raise _StaticResourceLimitError(LedgerReason.RULES_UNAVAILABLE, {})
        if char == "(":
            group_flags.append(flags)
        elif char == ")":
            if not group_flags:
                raise _StaticResourceLimitError(LedgerReason.RULES_UNAVAILABLE, {})
            flags = group_flags.pop()
        if char == "\\" and cursor + 1 < len(source):
            code = source[cursor + 1]
            if code in "123456789" and flags & re.IGNORECASE and not ascii_content:
                raise _StaticResourceLimitError(LedgerReason.RULES_UNAVAILABLE, {})
            if code in "xuU":
                end = cursor + {"x": 4, "u": 6, "U": 10}[code]
                value = chr(int(source[cursor + 2 : end], 16))
                parts.append(
                    "[iIİı]"
                    if value in "iI" and flags & re.IGNORECASE and not flags & re.ASCII
                    else source[cursor:end]
                )
                cursor = end
                continue
            if code in "NB":
                raise _StaticResourceLimitError(LedgerReason.RULES_UNAVAILABLE, {})
            if code in categories:
                parts.append(categories[code])
            elif code == "b":
                following = source[cursor + 2 :]
                required_word = _requires_leading_word(following)
                previous_word = bool(
                    parts
                    and len(parts[-1]) == 1
                    and re.fullmatch(r"\w", parts[-1], flags & re.ASCII)
                )
                if required_word:
                    parts.append(rf"(?<!{word})")
                elif previous_word:
                    parts.append(rf"(?!{word})")
                else:
                    parts.append(rf"(?:(?<!{word})(?={word})|(?<={word})(?!{word}))")
            else:
                parts.append(source[cursor : cursor + 2])
            cursor += 2
            continue
        if char == "[":
            end = cursor + 1
            if end < len(source) and source[end] == "^":
                end += 1
            if end < len(source) and source[end] == "]":
                end += 1
            while end < len(source) and source[end] != "]":
                end += 2 if source[end] == "\\" else 1
            token = source[cursor : end + 1]
            negated = token.startswith("[^")
            inner = token[2 if negated else 1 : -1]
            atoms: list[str] = []
            literals: list[str] = []
            for part in re.findall(r"\\.|.", inner, re.DOTALL):
                if len(part) == 2 and part.startswith("\\") and part[1] in categories:
                    # Word/space membership never inherits IGNORECASE. The
                    # regex package may know case pairs newer than this Python.
                    atoms.append(categories[part[1]])
                else:
                    literals.append(part)
            if not atoms:
                # Keep native character-class scanning for ordinary wildcards.
                parts.append(literal_class(token))
                cursor = end + 1
                continue
            if literals:
                literal_text = "".join(literals)
                if literal_text.startswith("^"):
                    literal_text = "\\" + literal_text
                atoms.append(literal_class("[" + literal_text + "]"))
            union = "(?:" + "|".join(atoms) + ")"
            rewritten = "(?:(?!" + union + r")[\s\S])" if negated else union
            parts.append(rewritten)
            cursor = end + 1
            continue
        if char in "iI" and flags & re.IGNORECASE and not flags & re.ASCII:
            parts.append("[iIİı]")
        else:
            parts.append(char)
        cursor += 1
    return regex.compile("".join(parts), timed_flags)


# Only these audited shapes use the linear command path. Prefixes and suffixes
# have no overlapping unbounded repeats. Keep
# this registry explicit so a new catalog shape gets reviewed before bypassing
# the interruptible engine.
_LINEAR_HIDDEN_DIRECTORY_PATTERN = (
    rf"(?:create|write|mkdir)(?:[ \t]|\\\r?\n)+(?:[^|&;{LINE_BREAK_CHARS}]|\\\r?\n)*"
    r"(?:~/|/home/|/tmp/)\.(?!git|ssh|aws)[a-z_-]+"
)
_LINEAR_COMMAND_PATTERNS = frozenset(
    {
        _LINEAR_HIDDEN_DIRECTORY_PATTERN,
        r"curl\s+[^|]*-k\b",
        r"curl\s+[^|]*--insecure\b",
        r"wget\s+[^|]*--no-check-certificate",
        r"(?:chmod|chown)\s+[^|]*a\+rwx",
        r"git\s+push\s+[^|]*--force",
        r"\bgit\s+(?:am|commit|merge|push)\b[^\n|]*--no-verify\b",
        r"kubectl\s+run\b[^\n]*--privileged",
        r"--set\b[^\n]*privileged\s*=\s*true",
        r"curl\s+[^|]*(?:-d|--data|--data-raw|--data-binary)\s+",
        r"wget\s+[^|]*--post-(?:data|file)",
        r"curl\s+[^|]*\|\s*(?:sudo\s+)?(?:ba)?sh",
        r"wget\s+[^|]*\|\s*(?:sudo\s+)?(?:ba)?sh",
        r"curl\s+[^|]*\|\s*(?:sudo\s+)?(?:python|python3|node|ruby|perl)",
        r"wget\s+[^|]*\|\s*(?:sudo\s+)?(?:python|python3|node|ruby|perl)",
        r"(?:&&|;)\s*(?:curl|wget)\s+[^|]*\|\s*(?:ba)?sh",
        r"curl\s+[^&]*-o\s+\S+\s*&&\s*(?:sudo\s+)?(?:ba)?sh",
        r"wget\s+[^&]*-O\s+\S+\s*&&\s*(?:sudo\s+)?(?:ba)?sh",
    }
)


@functools.lru_cache(maxsize=128)
def _linear_command_parts(
    source: str, flags: int
) -> tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
    if source == _LINEAR_HIDDEN_DIRECTORY_PATTERN:
        wildcard = rf"(?:[^|&;{LINE_BREAK_CHARS}]|\\\r?\n)*"
        # Backslash-LF and backslash-CRLF continue a shell logical line. Other
        # command separators and line breaks end the rule's wildcard span.
        other_breaks = re.escape(LINE_BREAK_CHARS.replace("\r", "").replace("\n", ""))
        separator = rf"[|&;{other_breaks}]|(?<!\\)\r|\r(?!\n)|(?<!\\)(?<!\\\r)\n"
    else:
        wildcard, separator = next(
            (wildcard, separator)
            for wildcard, separator in (
                (r"[^\n|]*", r"[\n|]"),
                (r"[^\n]*", r"\n"),
                ("[^|]*", r"\|"),
                ("[^&]*", "&"),
            )
            if wildcard in source
        )
    prefix, suffix = source.split(wildcard, 1)
    # Lookahead retains overlapping suffix starts. The original anchored match
    # below chooses the same greedy span as the complete Python pattern.
    return re.compile(prefix, flags), re.compile(f"(?={suffix})", flags), re.compile(separator)


def _linear_command_matches(
    original: re.Pattern[str], content: str, start: int, end: int
) -> Iterator[re.Match[str]]:
    """Preserve greedy matches while visiting each delimiter-free segment once.

    The wildcard chooses the rightmost possible suffix. If an earlier command
    precedes it, the original pattern can match at that command in one anchored
    pass. Without such a pair, skip the segment without retrying every command.
    Audited suffixes may consume delimiters, as in a download followed by && sh.
    Prefixes may themselves contain a wildcard delimiter. Keep their iterator
    separate from segment boundaries, but never reuse a prefix inside a match
    already returned. Each successful match consumes its segment's last suffix;
    the total prefix, suffix and anchored scanning is linear in the window length.
    """
    start, end = max(0, start), min(len(content), max(0, end))
    prefix, suffix, separator = _linear_command_parts(original.pattern, original.flags)
    prefixes = prefix.finditer(content, start, end)
    command = next(prefixes, None)
    match_floor = start
    suffixes = suffix.finditer(content, start, end)
    candidate = next(suffixes, None)
    budget = _ACTIVE_FINDING_BUDGET.get()
    while start < end:
        if budget is not None:
            budget.check_runtime()
        delimiter = separator.search(content, start, end)
        stop = end if delimiter is None else delimiter.start()
        last_suffix = None
        while candidate is not None and candidate.start() <= stop:
            if candidate.start() >= start:
                last_suffix = candidate
            candidate = next(suffixes, None)
        while command is not None and (command.end() < start or command.start() < match_floor):
            if budget is not None:
                budget.check_runtime()
            command = next(prefixes, None)
        if last_suffix is not None and command is not None and command.end() <= last_suffix.start():
            match = original.match(content, command.start(), end)
            if match is None:
                raise _StaticResourceLimitError(LedgerReason.RULES_UNAVAILABLE, {})
            match_floor = match.end()
            start = max(stop + 1, match.end())
            yield match
            continue
        start = stop + 1


@dataclass(frozen=True)
class _LazyGapRule:
    head: str
    steps: tuple[tuple[str | None, str], ...]


# Audited catalog rules shaped as a head followed by lazy gaps, each ending at a
# required anchor. Python backtracks such rules once per head, anchor and gap
# choice, which is cubic or worse on short crafted lines. Register a rule only
# when its head ends at one position for a given start, no later anchor or
# stopper can begin inside an earlier anchor, no anchor contains a stopper, and
# no head or anchor uses a numbered backreference (matching wraps each in a new
# group). Every stopper of a later gap must also stop each earlier gap, which
# lazy_gap_pattern() enforces. Then the first occurrence of each anchor decides
# whether the native rule can match at a head, and that native match never has
# to backtrack.
_LAZY_GAP_RULES: dict[str, _LazyGapRule] = {}


def lazy_gap_pattern(head: str, *steps: str | tuple[str, str]) -> str:
    """Return and register ``head`` followed by lazy gaps and anchors.

    A plain anchor follows ``.*?``. A ``(stopper, anchor)`` pair follows
    ``(?:(?!stopper).)*?``, so its gap cannot cross a stopper. The registered
    source is matched linearly by the static runner with native spans.
    """
    normalized: list[tuple[str | None, str]] = []
    parts = [head]
    for step in steps:
        stopper, anchor = (None, step) if isinstance(step, str) else step
        # An earlier gap that may cross this stopper could reach a later anchor
        # occurrence, so the first occurrence would no longer decide the match.
        if stopper is not None and any(earlier != stopper for earlier, _ in normalized):
            raise ValueError("a lazy-gap stopper must also stop every earlier gap")
        parts.append(".*?" if stopper is None else f"(?:(?!{stopper}).)*?")
        parts.append(anchor)
        normalized.append((stopper, anchor))
    pattern = "".join(parts)
    _LAZY_GAP_RULES[pattern] = _LazyGapRule(head, tuple(normalized))
    return pattern


@functools.lru_cache(maxsize=128)
def _lazy_gap_parts(
    source: str, flags: int
) -> tuple[re.Pattern[str], tuple[tuple[re.Pattern[str] | None, re.Pattern[str]], ...]]:
    """Compile lookahead finders that capture each head and anchor's native span."""
    rule = _LAZY_GAP_RULES[source]
    steps = []
    for stopper, anchor in rule.steps:
        # Without DOTALL a gap's "." also stops at a line feed.
        boundaries = [] if stopper is None else [stopper]
        if not flags & re.DOTALL:
            boundaries.append(r"\n")
        stop = re.compile("(?=" + "|".join(f"(?:{item})" for item in boundaries) + ")", flags)
        steps.append((stop if boundaries else None, re.compile(f"(?=({anchor}))", flags)))
    return re.compile(f"(?=({rule.head}))", flags), tuple(steps)


# Paragraphs up to this size share one matching timer (see iter_paragraph_matches);
# a longer range also checks its allowance after each step.
_LAZY_GAP_BATCH_CHARS = 4_096
# Up to this many heads, each is checked with direct searches (see _lazy_gap_matches).
_LAZY_GAP_DIRECT_HEADS = 8
# The matcher checks its allowance after collecting or walking this many positions.
_LAZY_GAP_CHECK_ITEMS = 1_024
_MATCH_START = operator.methodcaller("start")
_CAPTURED_SPAN = operator.methodcaller("span", 1)
_SPAN_START = operator.itemgetter(0)
_SPAN_END = operator.itemgetter(1)


def _lazy_gap_matches(
    original: re.Pattern[str],
    content: str,
    start: int,
    end: int,
    allowance: _PatternAllowance | None = None,
    budget: _FindingBudget | None = None,
) -> Iterator[re.Match[str]]:
    """Yield native matches of a registered lazy-gap rule in linear time.

    Each head needs, for every step, the first later anchor before the first
    later stopper. A later anchor occurrence cannot leave more room for the
    following steps, so this check is exact. All heads take each step together:
    head, anchor and stopper positions are collected once per window and
    walked with forward-only cursors. A range with only a few heads, such as a
    short paragraph, instead checks each head with direct searches, which costs
    less than building those lists. The native rule then matches at each proven
    head without backtracking, and no head inside a returned match is retried.

    The rule's CPU allowance and the artifact deadline are checked after every
    _LAZY_GAP_CHECK_ITEMS collected or walked positions, after each step of a
    range longer than _LAZY_GAP_BATCH_CHARS, and before each native match.
    """
    start, end = max(0, start), min(len(content), max(0, end))
    head_finder, steps = _lazy_gap_parts(original.pattern, original.flags)

    def check() -> None:
        if budget is not None:
            budget.check_runtime()
        if allowance is not None:
            allowance.check()

    long_range = end - start > _LAZY_GAP_BATCH_CHARS
    if long_range:
        check()
    heads = _collect_checked(map(_CAPTURED_SPAN, head_finder.finditer(content, start, end)), check)
    if len(heads) <= _LAZY_GAP_DIRECT_HEADS:
        head_starts = _lazy_gap_direct_heads(
            heads, steps, content, end, check if long_range else None
        )
    else:
        head_starts = _lazy_gap_bulk_heads(heads, steps, content, start, end, check)
    floor = start
    for head_start in head_starts:
        if head_start < floor:
            continue
        check()
        match = original.match(content, head_start, end)
        if match is None:
            raise _StaticResourceLimitError(LedgerReason.RULES_UNAVAILABLE, {})
        floor = match.end()
        yield match


def _collect_checked[T](items: Iterator[T], check: Callable[[], None]) -> list[T]:
    """Collect items, checking the allowance after each full chunk."""
    collected: list[T] = []
    while True:
        chunk = list(islice(items, _LAZY_GAP_CHECK_ITEMS))
        collected += chunk
        if len(chunk) < _LAZY_GAP_CHECK_ITEMS:
            return collected
        check()


def _lazy_gap_direct_heads(
    heads: list[tuple[int, int]],
    steps: tuple[tuple[re.Pattern[str] | None, re.Pattern[str]], ...],
    content: str,
    end: int,
    check: Callable[[], None] | None,
) -> list[int]:
    """Return the starts of heads that reach every anchor before a stopper.

    Heads take each step in position order, and a found anchor or stopper is
    reused until a head passes it, so each step searches any text only once.
    """
    if not heads:
        return []
    if len(heads) == 1:
        # A short paragraph usually has one head; skip the shared-search bookkeeping.
        head_start, position = heads[0]
        for stop, anchor_finder in steps:
            if check is not None:
                check()
            anchor = anchor_finder.search(content, position, end)
            if anchor is None:
                return []
            if stop is not None:
                boundary = stop.search(content, position, end)
                if boundary is not None and boundary.start() < anchor.start():
                    return []
            position = anchor.end(1)
        return [head_start]
    candidates = sorted(heads, key=_SPAN_END)
    for stop, anchor_finder in steps:
        if check is not None:
            check()
        advanced: list[tuple[int, int]] = []
        anchor_start = anchor_end = boundary_start = -1
        for head_start, position in candidates:
            if anchor_start < position:
                anchor = anchor_finder.search(content, position, end)
                if anchor is None:
                    break
                anchor_start, anchor_end = anchor.span(1)
            if stop is not None and boundary_start < position:
                boundary = stop.search(content, position, end)
                boundary_start = end + 1 if boundary is None else boundary.start()
            # A gap cannot cross a stopper that begins before the anchor.
            if stop is None or boundary_start >= anchor_start:
                advanced.append((head_start, anchor_end))
        candidates = sorted(advanced, key=_SPAN_END)
    return sorted(map(_SPAN_START, candidates))


def _lazy_gap_bulk_heads(
    heads: list[tuple[int, int]],
    steps: tuple[tuple[re.Pattern[str] | None, re.Pattern[str]], ...],
    content: str,
    start: int,
    end: int,
    check: Callable[[], None],
) -> list[int]:
    """Return the starts of heads that reach every anchor before a stopper.

    Each step collects its anchor and stopper positions once, and the heads
    walk them in order with forward-only cursors. Head positions only grow
    when no head or anchor that feeds a later step ends inside an earlier
    occurrence of itself, as in every registered rule. Any other order stays
    exact: a cursor that would move back is found again by bisection.
    """
    head_starts = list(map(_SPAN_START, heads))
    positions = list(map(_SPAN_END, heads))
    # Sentinels order a missing boundary after any anchor and before a missing anchor.
    no_boundary, no_anchor = end + 1, end + 2
    # Steps often share a stopper, such as the line feed of a gap without DOTALL.
    stop_positions: dict[re.Pattern[str], list[int]] = {}
    for stop, anchor_finder in steps:
        if not head_starts:
            break
        check()
        anchors = _collect_checked(
            map(_CAPTURED_SPAN, anchor_finder.finditer(content, start, end)), check
        )
        anchor_starts = [*map(_SPAN_START, anchors), no_anchor]
        anchor_ends = [*map(_SPAN_END, anchors), no_anchor]
        boundaries = [no_boundary]
        if stop is not None:
            cached = stop_positions.get(stop)
            if cached is None:
                cached = stop_positions[stop] = [
                    *_collect_checked(map(_MATCH_START, stop.finditer(content, start, end)), check),
                    no_boundary,
                ]
            boundaries = cached
        kept_starts: list[int] = []
        kept_positions: list[int] = []
        anchor_index = boundary_index = 0
        previous = start
        for count, (head_start, position) in enumerate(zip(head_starts, positions, strict=True), 1):
            if not count % _LAZY_GAP_CHECK_ITEMS:
                check()
            if position < previous:
                anchor_index = bisect_left(anchor_starts, position)
                boundary_index = bisect_left(boundaries, position)
            previous = position
            while anchor_starts[anchor_index] < position:
                anchor_index += 1
            while boundaries[boundary_index] < position:
                boundary_index += 1
            # A gap cannot cross a stopper that begins before the anchor.
            if boundaries[boundary_index] >= anchor_starts[anchor_index]:
                kept_starts.append(head_start)
                kept_positions.append(anchor_ends[anchor_index])
        head_starts, positions = kept_starts, kept_positions
    return head_starts


def _uses_linear_matcher(pattern: re.Pattern[str]) -> bool:
    return not pattern.flags & re.VERBOSE and (
        pattern.pattern in _LINEAR_COMMAND_PATTERNS or pattern.pattern in _LAZY_GAP_RULES
    )


def _linear_matches(
    original: re.Pattern[str],
    content: str,
    start: int,
    end: int,
    allowance: _PatternAllowance,
) -> Iterator[re.Match[str]]:
    if original.pattern in _LAZY_GAP_RULES:
        return _lazy_gap_matches(
            original, content, start, end, allowance, _ACTIVE_FINDING_BUDGET.get()
        )
    return _linear_command_matches(original, content, start, end)


@dataclass
class _PatternAllowance:
    seconds: float = 0.0
    limit: float = field(default_factory=lambda: _STATIC_PATTERN_SECONDS)
    # Thread CPU time when the current timed match began, so a matcher can
    # count the work that has not been added to ``seconds`` yet.
    running_since: float | None = None

    def check(self) -> None:
        seconds = self.seconds
        if self.running_since is not None:
            seconds += max(0.0, time.thread_time() - self.running_since)
        if seconds >= self.limit:
            raise _StaticResourceLimitError(
                LedgerReason.RUNTIME_LIMIT,
                {"observed_seconds": seconds, "limit_seconds": self.limit},
            )


def _iter_pattern_matches(
    original: re.Pattern[str],
    compiled: regex.Pattern[str] | None,
    content: str,
    start: int,
    end: int,
    allowance: _PatternAllowance,
    budget: _FindingBudget | None,
) -> Iterator[re.Match[str]]:
    linear_matches = (
        _linear_matches(original, content, start, end, allowance) if compiled is None else None
    )
    skip_empty = False
    try:
        while True:
            if budget is not None:
                budget.check_runtime()
                allowance.limit = min(
                    allowance.limit,
                    allowance.seconds + max(0.0, budget.deadline - budget.clock()),
                )
            timeout = allowance.limit - allowance.seconds
            if timeout <= 0:
                raise TimeoutError
            # regex's iterator timer includes CPU used by the caller between
            # yields. Restart it while retaining one cumulative matching budget;
            # the artifact deadline separately bounds caller work.
            started_at = allowance.running_since = time.thread_time()
            expired = False
            try:
                if linear_matches is not None:
                    match = next(linear_matches, None)
                else:
                    assert compiled is not None
                    matches = compiled.finditer(
                        content,
                        start,
                        len(content) if end is None else end,
                        timeout=timeout,
                        concurrent=False,
                    )
                    if skip_empty:
                        # Replay the previous empty match so the native iterator
                        # can still return a nonempty match at the same position.
                        next(matches, None)
                    match = next(matches, None)
            except TimeoutError:
                expired = True
            finally:
                allowance.seconds += max(0.0, time.thread_time() - started_at)
                allowance.running_since = None
            if budget is not None:
                budget.check_runtime()
            if linear_matches is not None and allowance.seconds >= allowance.limit:
                raise TimeoutError
            if expired:
                # The engine counts all process CPU. Retry within this thread's
                # allowance; sustained contention can still exhaust it through
                # repeated searches that make no retained progress.
                continue
            if match is None:
                return
            start = match.end()
            skip_empty = match.start() == start
            yield cast(re.Match[str], match)
    except TimeoutError as exc:
        raise _StaticResourceLimitError(
            LedgerReason.RUNTIME_LIMIT,
            {
                "observed_seconds": allowance.seconds,
                "limit_seconds": allowance.limit,
            },
        ) from exc


def iter_pattern_matches(
    pattern: str | re.Pattern[str],
    content: str,
    flags: int = 0,
    *,
    start: int = 0,
    end: int | None = None,
) -> Iterator[re.Match[str]]:
    """Interrupt a single pattern search and retain the runner's partial evidence."""
    budget = _ACTIVE_FINDING_BUDGET.get()
    if budget is not None:
        budget.check_runtime()
    original = re.compile(pattern, flags)
    compiled = (
        None
        if _uses_linear_matcher(original)
        else _timed_pattern(original.pattern, original.flags, content.isascii())
    )
    yield from _iter_pattern_matches(
        original,
        compiled,
        content,
        start,
        len(content) if end is None else end,
        _PatternAllowance(),
        budget,
    )


def iter_paragraph_matches(
    pattern: str | re.Pattern[str], content: str, flags: int = 0
) -> Iterator[re.Match[str]]:
    """Match prose ranges with one matching allowance per rule and content window."""
    ranges = _paragraph_ranges(content)
    if not ranges:
        yield from iter_pattern_matches(pattern, content, flags)
        return
    budget = _ACTIVE_FINDING_BUDGET.get()
    if budget is not None:
        budget.check_runtime()
    original = re.compile(pattern, flags)
    linear = _uses_linear_matcher(original)
    compiled = (
        None if linear else _timed_pattern(original.pattern, original.flags, content.isascii())
    )
    lazy_gap = linear and original.pattern in _LAZY_GAP_RULES
    allowance = _PatternAllowance()
    cursor = 0
    while cursor < len(ranges):
        if budget is not None:
            budget.check_runtime()
        allowance.check()
        start, end = ranges[cursor]
        if lazy_gap and 8 < end - start <= _LAZY_GAP_BATCH_CHARS:
            # The lazy-gap matcher is linear, but a timed match loop per short
            # paragraph would cost more than matching it. Match up to 128 short
            # paragraphs per timer and check the allowance after each
            # _LAZY_GAP_BATCH_CHARS characters. Each match is yielded as soon
            # as it is found, so a later paragraph that runs out of allowance
            # keeps the earlier ones, and the timer stops while the caller
            # handles it.
            if budget is not None:
                allowance.limit = min(
                    allowance.limit,
                    allowance.seconds + max(0.0, budget.deadline - budget.clock()),
                )
            unchecked = 0
            started_at = allowance.running_since = time.thread_time()
            try:
                for _ in range(128):
                    for match in _lazy_gap_matches(original, content, start, end, allowance):
                        allowance.seconds += max(0.0, time.thread_time() - started_at)
                        allowance.running_since = None
                        if budget is not None:
                            budget.check_runtime()
                        yield match
                        started_at = allowance.running_since = time.thread_time()
                    cursor += 1
                    unchecked += end - start
                    if cursor == len(ranges):
                        break
                    start, end = ranges[cursor]
                    if not 8 < end - start <= _LAZY_GAP_BATCH_CHARS:
                        break
                    if unchecked >= _LAZY_GAP_BATCH_CHARS:
                        if budget is not None:
                            budget.check_runtime()
                        allowance.check()
                        unchecked = 0
            finally:
                if allowance.running_since is not None:
                    allowance.seconds += max(0.0, time.thread_time() - started_at)
                    allowance.running_since = None
            allowance.check()
            continue
        if end - start > 8:
            yield from _iter_pattern_matches(
                original, compiled, content, start, end, allowance, budget
            )
            cursor += 1
            continue
        # At most eight characters per native search bounds backtracking in the
        # trusted rule catalog. Batch these tiny ranges to avoid a timer/engine
        # setup for each paragraph; collect before yielding to exclude caller CPU.
        started_at = time.thread_time()
        matches = []
        for _ in range(128):
            start, end = ranges[cursor]
            if end - start > 8:
                break
            matches.extend(original.finditer(content, start, end))
            cursor += 1
            if cursor == len(ranges):
                break
        allowance.seconds += max(0.0, time.thread_time() - started_at)
        # These matches are complete; yield them before the allowance check so
        # a batch that ends over the allowance keeps its findings.
        for match in matches:
            if budget is not None:
                budget.check_runtime()
            yield match
        allowance.check()


def security_view_match_is_literal(content: str, start: int, end: int) -> bool:
    """Return whether an active-view span is unchanged from its source text."""
    active_view = _ACTIVE_SECURITY_VIEW.get()
    if active_view is None or not 0 <= start < end <= len(content):
        return False
    view, source_text = active_view
    if view.text is not content:
        return False
    if view.source_offsets is None:
        return view.text is source_text
    if end > len(view.source_offsets):
        return False

    source_start = view.source_offsets[start]
    match_length = end - start
    source_end = source_start + match_length
    if source_end > len(source_text):
        return False
    if any(
        view.source_offsets[index] != source_start + index - start for index in range(start, end)
    ):
        return False
    return source_text[source_start:source_end] == content[start:end]


def _fence_info(opening: re.Match[str]) -> str:
    """Return an opening fence's info string, such as ``gitignore`` or ``bash``."""
    return opening.string[opening.end(1) :].strip()


def _advance_markdown_fence(
    active: tuple[str, int, str] | None, line: str
) -> tuple[str, int, str] | None:
    stripped = line.rstrip(LINE_BREAK_CHARS)
    closing = MARKDOWN_FENCE_CLOSE.fullmatch(stripped)
    if active is not None:
        if closing and closing.group(1)[0] == active[0] and len(closing.group(1)) >= active[1]:
            return None
        return active
    opening = MARKDOWN_FENCE_OPEN.fullmatch(stripped)
    if opening:
        marker = opening.group(1)
        return marker[0], len(marker), _fence_info(opening)
    return None


def _markdown_fence_states(
    content: str, offsets: tuple[int, ...]
) -> tuple[dict[int, tuple[str, int, str] | None], dict[int, tuple[str, int, str, int, int, str]]]:
    states: dict[int, tuple[str, int, str] | None] = {}
    transitions: dict[int, tuple[str, int, str, int, int, str]] = {}
    active: tuple[str, int, str] | None = None
    offset_index = 0
    content_offset = 0
    for line in content.splitlines(keepends=True):
        line_end = content_offset + len(line)
        complete = line.endswith(tuple(LINE_BREAK_CHARS))
        stripped = line.rstrip(LINE_BREAK_CHARS)
        opening = MARKDOWN_FENCE_OPEN.fullmatch(stripped) if complete else None
        closing = MARKDOWN_FENCE_CLOSE.fullmatch(stripped) if complete else None
        while offset_index < len(offsets) and offsets[offset_index] < line_end:
            offset = offsets[offset_index]
            states[offset] = active
            if offset > content_offset:
                if active is None and opening is not None:
                    marker = opening.group(1)
                    transitions[offset] = (
                        marker[0],
                        len(marker),
                        "open",
                        line_end,
                        content_offset,
                        _fence_info(opening),
                    )
                elif (
                    active is not None
                    and closing is not None
                    and closing.group(1)[0] == active[0]
                    and len(closing.group(1)) >= active[1]
                ):
                    marker = closing.group(1)
                    transitions[offset] = (
                        marker[0],
                        len(marker),
                        "close",
                        line_end,
                        content_offset,
                        active[2],
                    )
            offset_index += 1
        if not complete:
            break
        active = _advance_markdown_fence(active, line)
        content_offset = line_end
        while offset_index < len(offsets) and offsets[offset_index] == line_end:
            states[offsets[offset_index]] = active
            offset_index += 1
    while offset_index < len(offsets):
        states[offsets[offset_index]] = active
        offset_index += 1
    return states, transitions


_WindowSecurityViewBuilder = Callable[[str, Callable[[], None]], tuple[SecurityTextView, ...]]
# Cap copied maps at the size of one raw window's offset map.
_MAX_SHARED_WINDOW_OFFSET_BYTES = SECURITY_VIEW_WINDOW_CHARS * array("I").itemsize


def _share_single_window_security_views() -> _WindowSecurityViewBuilder:
    """Reuse an exact window's completed views between the two artifact passes."""
    saved: tuple[str, tuple[SecurityTextView, ...]] | None = None

    def build(text: str, check_runtime: Callable[[], None]) -> tuple[SecurityTextView, ...]:
        nonlocal saved
        if saved is not None:
            check_runtime()
            saved_text, saved_views = saved
            saved = None
            if text == saved_text:
                check_runtime()
                return saved_views
            return security_text_views(text, check_runtime=check_runtime)

        views = security_text_views(text, check_runtime=check_runtime)
        offset_bytes = sum(
            len(offsets) * offsets.itemsize
            for view in views
            for offsets in (view.source_offsets, view.source_end_offsets)
            if offsets is not None
        )
        if offset_bytes > _MAX_SHARED_WINDOW_OFFSET_BYTES:
            return views
        # Give each pass its own offset arrays even though the view is frozen.
        saved_views = tuple(
            replace(
                view,
                source_offsets=view.source_offsets[:] if view.source_offsets is not None else None,
                source_end_offsets=(
                    view.source_end_offsets[:] if view.source_end_offsets is not None else None
                ),
            )
            if view.source_offsets is not None or view.source_end_offsets is not None
            else view
            for view in views
        )
        check_runtime()
        saved = (text, saved_views)
        return views

    return build


def _window_view_with_markdown_context(
    view: SecurityTextView, prefix_length: int
) -> SecurityTextView:
    if prefix_length == 0:
        return view
    if view.source_offsets is None:
        offsets = array("I", (max(0, offset - prefix_length) for offset in range(len(view.text))))
    else:
        offsets = array("I", (max(0, offset - prefix_length) for offset in view.source_offsets))
    return SecurityTextView(
        view.name,
        view.text,
        offsets,
        right_boundary_is_fixed=view.right_boundary_is_fixed,
        right_boundary_recovery_start=(
            max(0, view.right_boundary_recovery_start - prefix_length)
            if view.right_boundary_recovery_start is not None
            else None
        ),
        source_end_offsets=(
            array("I", (max(0, offset - prefix_length) for offset in view.source_end_offsets))
            if view.source_end_offsets is not None
            else None
        ),
    )


def _with_fixed_right_boundary(
    view: SecurityTextView,
    is_fixed: bool,
    recovery_start: int | None = None,
) -> SecurityTextView:
    """Attach a scanner right edge and any overlapping recovery coordinate."""
    recovery_candidates = [
        candidate
        for candidate in (view.right_boundary_recovery_start, recovery_start)
        if candidate is not None
    ]
    merged_recovery = min(recovery_candidates, default=None)
    if (
        not is_fixed or view.right_boundary_is_fixed
    ) and merged_recovery == view.right_boundary_recovery_start:
        return view
    return SecurityTextView(
        view.name,
        view.text,
        view.source_offsets,
        right_boundary_is_fixed=(view.right_boundary_is_fixed or is_fixed),
        right_boundary_recovery_start=merged_recovery,
        source_end_offsets=view.source_end_offsets,
    )


def _markdown_context_prefix(
    content: str,
    window_start: int,
    window_end: int,
    fence_states: dict[int, tuple[str, int, str] | None],
    fence_transitions: dict[int, tuple[str, int, str, int, int, str]],
) -> str:
    """Return synthetic fence context for one window that starts mid-document.

    The rebuilt opening line keeps the fence's info string, so analyzers that
    depend on the fence language (for example PE3 ignore-list fences) see the
    same block in every window.
    """
    fence = fence_states.get(window_start)
    transition = fence_transitions.get(window_start)
    if transition is not None and transition[2] == "close" and transition[3] <= window_end:
        closing_prefix = content[transition[4] : window_start]
        return transition[0] * transition[1] + transition[5] + "\n" + closing_prefix
    if fence is not None:
        return fence[0] * fence[1] + fence[2] + "\n"
    if transition is not None and transition[3] <= window_end:
        return transition[0] * transition[1] + transition[5] + "\n"
    return ""


# Separators that ``str.splitlines()`` honours but CPython's own line numbering
# does not: vertical tab, form feed, file/group/record separators, NEL, and the
# Unicode line/paragraph separators. They make the two coordinate systems used
# below disagree -- see :func:`_refined_surface_line`.
_EXOTIC_LINE_BREAKS = tuple(ch for ch in LINE_BREAK_CHARS if ch not in "\r\n")


def _normalize_license_line(line: str) -> str:
    return " ".join(line.casefold().split())


# Each range contains the complete adjacent text and the only suppressible line offset.
_LICENSE_CANONICAL_RANGES: tuple[tuple[tuple[str, ...], int], ...] = (
    (
        (
            '"source" form shall mean the preferred form for making modifications,',
            "including but not limited to software source code, documentation",
            "source, and configuration files.",
        ),
        1,
    ),
    (
        (
            "transformation or translation of a source form, including but",
            "not limited to compiled object code, generated documentation,",
            "and conversions to other media types.",
        ),
        1,
    ),
    (
        (
            'the copyright owner. For the purposes of this definition, "submitted"',
            "means any form of electronic, verbal, or written communication sent",
            "to the Licensor or its representatives, including but not limited to",
            "communication on electronic mailing lists, source code control systems,",
        ),
        2,
    ),
    (
        (
            "result of this License or out of the use or inability to use the",
            "Work (including but not limited to damages for loss of goodwill,",
            "work stoppage, computer failure or malfunction, or any and all",
        ),
        1,
    ),
    (
        (
            'the software is provided "as is", without warranty of any kind, express or',
            "implied, including but not limited to the warranties of merchantability,",
            "fitness for a particular purpose and NONINFRINGEMENT. in no event shall the",
        ),
        1,
    ),
    (
        (
            'this software is provided by the copyright holders and contributors "as is"',
            "and any express or implied warranties, including, but not limited to, the",
            "implied warranties of merchantability and fitness for a particular purpose are",
        ),
        1,
    ),
    (
        (
            'the font software is provided "as is", without warranty of any kind,',
            "express or implied, including but not limited to any warranties of",
            "merchantability, fitness for a particular purpose and noninfringement",
        ),
        1,
    ),
)


def _infer_file_type(path: str) -> str:
    """Infer the declared file type from the path extension."""
    idx = path.rfind(".")
    suffix = path[idx:].lower() if idx >= 0 else ""
    return FILE_TYPES.get(suffix, "other")


def _image_extracted_text(state: Mapping[str, object], path: str) -> tuple[str, bool]:
    """Return ``(text, truncated)`` for one image path from the build cache.

    The build fills the extract-once cache for every input shape, so a
    missing entry means the build saw the path and skipped it (deadline) or
    it is not an image. There is no raw fallback: per-analyzer
    re-extraction would pay the crafted-input walk again outside the
    deadline. The caller records PARTIAL runtime_limit for magic-byte
    misses. Identified by magic bytes, never suffix-gated, so a renamed
    image is still covered. Images without a text layer yield
    ``("", False)`` and keep their existing skip accounting.
    """
    text_cache = state.get("image_text_cache")
    entry = _coerce_image_text_entry(text_cache.get(path)) if isinstance(text_cache, dict) else None
    if entry is not None:
        return entry[0], entry[1]
    return "", False


def _coerce_image_text_entry(value: object) -> tuple[str, bool, LedgerReason | None] | None:
    """Return a ``(text, truncated, reason)`` triple from cache state, else None.

    Tolerates lists (checkpoints serialize stored tuples as lists) and
    legacy two-tuples written before the reason field existed.
    """
    if isinstance(value, (tuple, list)) and len(value) in (2, 3):
        text, truncated = value[0], value[1]
        reason: LedgerReason | None = None
        if len(value) == 3 and isinstance(value[2], str):
            try:
                reason = LedgerReason(value[2])
            except ValueError:
                reason = None
        if isinstance(text, str) and isinstance(truncated, bool):
            return text, truncated, reason
    return None


def _tag_image_text_findings(path_findings: list[Finding]) -> None:
    """Mark findings derived from extracted image text layers.

    Line numbers on these findings point into the extracted text, not
    file bytes; the tag lets JSON/SARIF readers tell them apart.
    """
    for finding in path_findings:
        if _IMAGE_TEXT_LAYER_TAG not in finding.tags:
            finding.tags.append(_IMAGE_TEXT_LAYER_TAG)


def _is_license_basename(path: str, file_type: str) -> bool:
    """Return whether a text-like path has a conventional legal-file basename."""
    if file_type not in _LICENSE_FILE_TYPES:
        return False
    basename = path.replace("\\", "/").rsplit("/", 1)[-1]
    if file_type == "other" and "." in basename:
        suffix = "." + basename.rsplit(".", 1)[-1].casefold()
        if suffix not in _LICENSE_OTHER_SUFFIXES:
            return False
    return _LICENSE_BASENAME.fullmatch(basename.casefold()) is not None


def _is_license_boilerplate_line(content: str, start_line: int) -> bool:
    """Return whether start_line occupies a registered canonical license range."""
    return _is_license_boilerplate_in_normalized_lines(
        tuple(_normalize_license_line(line) for line in content.splitlines()),
        start_line,
    )


def _is_license_boilerplate_in_normalized_lines(
    normalized_lines: tuple[str, ...], start_line: int
) -> bool:
    """Check one line against pre-normalized license text."""
    if start_line < 1 or start_line > len(normalized_lines):
        return False
    for canonical_lines, match_offset in _LICENSE_CANONICAL_RANGES:
        range_start = start_line - match_offset - 1
        range_end = range_start + len(canonical_lines)
        normalized_canonical_lines = tuple(
            _normalize_license_line(line) for line in canonical_lines
        )
        if (
            range_start >= 0
            and normalized_lines[range_start:range_end] == normalized_canonical_lines
        ):
            return True
    return False


_NULL_BYTE_SAMPLE_SIZE = 512


def _is_binary_file(path: str, content: str) -> bool:
    """Compatibility helper: extensions alone never classify an artifact as binary."""
    del path
    return "\x00" in content[:_NULL_BYTE_SAMPLE_SIZE]


_PE3_ENV_TEMPLATE_SETUP = re.compile(
    r"(?:[-*]\s*)?(?:cp|copy|mv|rename)\s+\.env\.(?:example|sample|template)\s+"
    r"(?:to\s+)?\.env(?:\s+(?:before\s+(?:running|starting)(?:\s+the\s+app)?|"
    r"for\s+local\s+development))?[.:]?",
    re.IGNORECASE,
)
_PE3_ENV_FILE_SETUP = re.compile(
    r"(?:create|configure|set\s+up|make|add)\s+(?:an?\s+|the\s+)?\.env(?:\s+file)?"
    r"(?:\s+in\s+the\s+project\s+root)?(?:\s+with\s+(?:your\s+)?api\s+keys?|"
    r"\s+for\s+(?:local\s+)?(?:development|testing))?[.:]?",
    re.IGNORECASE,
)
_PE3_DOTENV_SETUP = re.compile(
    r"(?:install|use)\s+(?:python-)?dotenv\s+to\s+load\s+(?:the\s+)?\.env\s+file[.:]?",
    re.IGNORECASE,
)


def _is_env_file_reference_in_docs(
    finding: AnalyzerFinding,
    file_type: str,
    file_path: str = "",
    content: str | None = None,
    content_lines: list[str] | None = None,
) -> bool:
    """Return True if a PE3 finding is a documentation reference to .env files, not actual access.

    SKILL.md is exempt: it is the agent's primary instruction file, so `.env`
    references there may be genuine credential-access instructions.
    """
    if finding.rule_id != "PE3":
        return False
    if file_type not in ("markdown", "text"):
        return False
    if file_path.replace("\\", "/").lower().endswith("skill.md"):
        return False
    if not finding.context:
        return False

    if content is not None:
        lines = content.splitlines() if content_lines is None else content_lines
        index = finding.location.start_line - 1
        if index < 0 or index >= len(lines):
            return False
        line = lines[index]
    else:
        candidate_lines = [line for line in finding.context.splitlines() if ".env" in line.lower()]
        if len(candidate_lines) != 1:
            return False
        line = candidate_lines[0]

    normalized_line = line.replace("`", "").strip()
    return any(
        pattern.fullmatch(normalized_line) is not None
        for pattern in (_PE3_ENV_TEMPLATE_SETUP, _PE3_ENV_FILE_SETUP, _PE3_DOTENV_SETUP)
    )


def analyzer_finding_to_finding(
    af: AnalyzerFinding,
    get_remediation_fn: Callable[[str], str] | None = None,
    *,
    line_text: str | None = None,
) -> Finding:
    """Convert an AnalyzerFinding (from any analyzer) to graph-state Finding.

    ``line_text`` is the matched source line when the caller has it. It only
    refines a ``code``/``config`` path into the ``comments`` surface, so callers
    that cannot supply content still receive a path-derived classification.
    """
    rem_fn = get_remediation_fn or get_remediation
    remediation = af.remediation or rem_fn(af.rule_id)
    category = (af.tags[0] if af.tags else None) or get_category(af.rule_id)
    pattern = af.message or get_pattern_name(af.rule_id)
    finding_snippet = af.matched_text[:200] if af.matched_text else None
    return Finding(
        rule_id=af.rule_id,
        message=af.message,
        severity=af.severity.value,
        confidence=af.confidence,
        file=af.location.file,
        start_line=af.location.start_line,
        end_line=af.location.end_line,
        start_column=af.location.start_column,
        end_column=af.location.end_column,
        remediation=remediation,
        tags=list(af.tags),
        context=af.context,
        matched_text=af.matched_text,
        category=category,
        pattern=pattern,
        finding=finding_snippet,
        explanation=af.explanation or get_explanation(af.rule_id),
        code_snippet=af.context,
        intent=None,
        evidence=dict(af.evidence),
        match_fingerprint=af.match_fingerprint,
        surface=infer_surface(af.location.file, line_text),
    )


def _uses_python_ast(module: object) -> bool:
    """Return whether a pattern module explicitly opts into the shared AST hook."""
    return getattr(module, "USES_PYTHON_AST", False) is True


def _explicit_analysis_hook(target: object, name: str) -> Callable | None:
    """Require a declared hook rather than one manufactured by dynamic lookup."""
    if getattr_static(target, name, None) is None:
        return None
    hook = getattr(target, name, None)
    return hook if callable(hook) else None


def _uses_python_source_type(module: object) -> bool:
    """Return whether a module needs the artifact's Python execution type."""
    return (
        _uses_python_ast(module)
        or _explicit_module_hook(module, "POSTPROCESS_USES_PYTHON_AST") is True
        or getattr(module, "USES_PYTHON_SOURCE_TYPE", False) is True
    )


def _effective_module_file_type(path: str, module: object, *, python_source: bool) -> str:
    """Resolve the file type consistently for every hook owned by one module."""
    if python_source and _uses_python_source_type(module):
        return "python"
    return _infer_file_type(path)


def _requires_python_ast(pattern_modules: list) -> bool:
    """Return whether an analyzer or its postprocessor consumes the shared AST."""
    return any(_uses_python_ast(module) for module in pattern_modules) or bool(
        pattern_modules
        and _explicit_module_hook(pattern_modules[0], "POSTPROCESS_USES_PYTHON_AST") is True
    )


def _requires_python_source_type(pattern_modules: list) -> bool:
    """Return whether any analyzer behavior depends on Python execution identity."""
    return any(_uses_python_source_type(module) for module in pattern_modules)


def _python_ast_for_path(
    path: str,
    content: str,
    pattern_modules: list,
    python_ast_cache_key: str | None,
    *,
    python_source: bool | None = None,
) -> ParsedPythonFile | None:
    """Return the shared parse needed by analyzer or postprocessor hooks."""
    if len(content) > MAX_FILE_CHARS or not _requires_python_ast(pattern_modules):
        return None
    if python_source is None:
        python_source = may_be_python_source(path, content)
    if not python_source:
        return None
    return get_python_ast(python_ast_cache_key, content, path)


def _explicit_module_hook(module: object, name: str) -> object | None:
    """Return a hook only when the module or its class actually declares it."""
    if inspect.getattr_static(module, name, None) is None:
        return None
    return getattr(module, name, None)


def _uses_runtime_check(module: object) -> bool:
    """Return whether a pattern module accepts the runner-owned deadline hook."""
    return getattr(module, "USES_RUNTIME_CHECK", False) is True


class _StaticResourceLimitError(RuntimeError):
    """Internal control-flow signal for one attacker-controlled work ceiling."""

    def __init__(
        self,
        reason: LedgerReason,
        metrics: dict[str, int | float],
        *,
        partial_findings: list[Finding] | None = None,
    ) -> None:
        super().__init__(reason.value)
        self.reason = reason
        self.metrics = metrics
        self.partial_findings = partial_findings or []


class _StaticScanMetrics(dict[str, int | float]):
    """Internal scan metrics with status that must never enter ledger fields."""

    fully_scanned_aggregate_overflow: bool = False
    parser_diagnostic: StaticParserDiagnostic | None = None
    inspection_notices: tuple[tuple[int, int], ...] = ()
    pattern_limits: tuple[_StaticResourceLimitError, ...] = ()


def _parser_source_type(path: str, file_type: str, module: object) -> str:
    # Finding applicability keeps its established inventory type.
    if file_type != "other":
        return file_type
    lower_path = path.lower()
    if lower_path.endswith(".rst") and getattr(module, "USES_RST_SOURCE_TYPE", False) is True:
        return "rst"
    if (
        lower_path.endswith((".bat", ".cmd"))
        and getattr(module, "USES_BATCH_SOURCE_TYPE", False) is True
    ):
        return "batch"
    return {
        "jsx": "javascript",
        "tsx": "tsx",
        "mts": "typescript",
        "cts": "typescript",
    }.get(lower_path.rsplit(".", 1)[-1], file_type)


def _bounded_parser_incomplete(
    module: object,
    view: SecurityTextView,
    check_runtime: Callable[[], None],
    *,
    file_type: str,
    complete_context: bool,
    source_start: int = 0,
    diagnostics: list[StaticParserDiagnostic] | None = None,
    path: str = "",
    python_import_bounds: PythonImportBounds | None = None,
    prepared_analysis: object | None = None,
) -> bool:
    kwargs = {
        "file_type": _parser_source_type(path, file_type, module),
        "complete_context": complete_context,
    }
    if vars(module).get("USES_PREPARED_PARSER_ANALYSIS") is True:
        kwargs.update(
            prepared_analysis=prepared_analysis,
            source_view=_absolute_source_view(view, source_start=source_start),
        )
    if vars(module).get("USES_PYTHON_IMPORT_BOUNDS") is True and python_import_bounds is not None:
        kwargs["python_import_check"] = lambda check: python_import_bounds.allows(
            path, view.text, check
        )
        kwargs["python_stdlib_check"] = python_import_bounds.allows_stdlib
        kwargs["python_docstring_check"] = lambda check: (
            python_import_bounds.allows_isolated_docstrings(path, view.text, check)
        )
    detailed_hook = _explicit_analysis_hook(module, "bounded_parse_diagnostic")
    if detailed_hook is not None:
        diagnostic = detailed_hook(view.text, check_runtime, **kwargs)
        if (
            isinstance(diagnostic, StaticParserDiagnostic)
            and diagnostics is not None
            and not diagnostics
            and view.text
        ):
            begin = max(0, min(diagnostic.start, len(view.text) - 1))
            end = max(begin + 1, min(diagnostic.end, len(view.text)))
            source_begin = source_start + view.source_offset(begin)
            source_end = source_start + view.source_end_offset(end - 1)
            derived = view.name != "raw" or view.source_offsets is not None
            diagnostic = replace(
                diagnostic,
                start=source_begin,
                end=source_end,
                location_precision="enclosing_expression"
                if derived or begin != diagnostic.start or end != diagnostic.end
                else diagnostic.location_precision,
                cause=ParserCause.BOUNDARY_UNRESOLVED
                if derived and diagnostic.cause is ParserCause.MALFORMED_INPUT
                else diagnostic.cause,
                full_input_checked=diagnostic.full_input_checked and complete_context,
            )
            diagnostics.append(diagnostic)
        return bool(diagnostic)
    hook = getattr(module, "has_bounded_parse_exhaustion", None)
    return bool(hook(view.text, check_runtime, **kwargs)) if callable(hook) else False


def _public_parser_diagnostic(
    content: str, diagnostic: StaticParserDiagnostic | None
) -> ParserDiagnostic | None:
    if diagnostic is None or not content:
        return None
    begin = max(0, min(diagnostic.start, len(content) - 1))
    end = max(begin + 1, min(diagnostic.end, len(content)))
    line_starts = logical_line_starts(content)
    result: ParserDiagnostic = {
        "cause": diagnostic.cause,
        "check": diagnostic.check,
        "source_start_offset": begin,
        "source_end_offset": end,
        "start_line": bisect_right(line_starts, begin),
        "end_line": bisect_right(line_starts, end - 1),
        "unchecked_scope": diagnostic.unchecked_scope,
        "observed_is_lower_bound": diagnostic.observed_is_lower_bound,
        "full_input_checked": diagnostic.full_input_checked,
        "location_precision": diagnostic.location_precision
        if begin == diagnostic.start and end == diagnostic.end
        else "enclosing_expression",
    }
    result.update(diagnostic.measurements)
    return result


@dataclass
class _FindingBudget:
    """Bound findings while modules construct and return their private results."""

    max_findings: int
    started_at: float
    deadline: float
    clock: Callable[[], float]
    created_findings: int = 0
    emitted_findings: int = 0
    current_created: list[AnalyzerFinding] = field(default_factory=list)
    parent: _FindingBudget | None = None

    def _runtime_metrics(self, now: float) -> dict[str, int | float]:
        return {
            "observed_seconds": max(0.0, now - self.started_at),
            "limit_seconds": max(0.0, self.deadline - self.started_at),
        }

    def check_runtime(self) -> None:
        now = self.clock()
        if now >= self.deadline:
            raise _StaticResourceLimitError(
                LedgerReason.RUNTIME_LIMIT,
                self._runtime_metrics(now),
            )

    def begin_module(self) -> None:
        self.current_created = []
        self.check_runtime()

    def observe_creation(self, finding: AnalyzerFinding) -> None:
        """Stop list-building analyzers before a large private list is materialized."""
        self.check_runtime()
        self.created_findings += 1
        if self.created_findings > self.max_findings:
            raise _StaticResourceLimitError(
                LedgerReason.OUTPUT_LIMIT,
                {
                    "observed_findings": self.created_findings,
                    "limit_findings": self.max_findings,
                },
            )
        if self.parent is not None:
            self.parent.observe_creation(finding)
        self.current_created.append(finding)

    def observe_emission(self) -> None:
        """Bound generators and modules returning preconstructed finding objects."""
        self.check_runtime()
        self.emitted_findings += 1
        if self.emitted_findings > self.max_findings:
            raise _StaticResourceLimitError(
                LedgerReason.OUTPUT_LIMIT,
                {
                    "observed_findings": self.emitted_findings,
                    "limit_findings": self.max_findings,
                },
            )


@dataclass(frozen=True)
class _ContinuityView:
    """One bounded cross-window projection with exact raw coordinates."""

    view: SecurityTextView
    source_lines: tuple[int, ...]
    source_offsets: array[int]


@dataclass(frozen=True)
class _WindowSourceContext:
    """Shared whole-artifact coordinates for marker and raw window scans."""

    line_starts: tuple[int, ...]
    fence_states: dict[int, tuple[str, int, str] | None]
    fence_transitions: dict[int, tuple[str, int, str, int, int, str]]


@dataclass
class _OccurrenceColumnResolver:
    """Fill missing static-match columns once at the runner boundary.

    Most regex analyzers expose a bounded preview rather than raw offsets. The
    resolver walks identical previews monotonically within their reported line,
    preserving repeated same-line occurrences without retaining full payloads.
    Producers that compact locally must publish exact columns themselves.
    """

    content: str
    line_starts: tuple[int, ...]
    next_offsets: dict[tuple[int, str, str], int] = field(default_factory=dict)

    def assign(self, finding: AnalyzerFinding) -> None:
        if finding.location.start_column is not None or not finding.matched_text:
            return
        line_index = finding.location.start_line - 1
        if line_index < 0 or line_index >= len(self.line_starts):
            return
        line_start = self.line_starts[line_index]
        line_end = (
            self.line_starts[line_index + 1]
            if line_index + 1 < len(self.line_starts)
            else len(self.content)
        )
        key = (finding.location.start_line, finding.rule_id, finding.matched_text)
        search_start = self.next_offsets.get(key, line_start)
        search_limit = min(len(self.content), line_end + len(finding.matched_text))
        match_start = self.content.find(finding.matched_text, search_start, search_limit)
        if match_start < line_start or match_start >= line_end:
            return
        finding.location.start_column = match_start - line_start
        self.next_offsets[key] = match_start + max(1, len(finding.matched_text))


@dataclass
class _CompleteSourceCache:
    """Lazily bind bundled source text to complete immutable cached bytes.

    Only the original artifact scan receives this context. Validation runs under
    its deadline and is shared across subsequent artifacts in the same node.
    Missing inventory or lossy/provider-transformed text cannot prove a source.
    """

    text: Mapping[str, str]
    raw: Mapping[str, bytes] | None
    inventory: object
    only_planned_path: str | None = None
    _validated: Mapping[str, str] | None = None

    def is_sole_original(self, path: str, content: str, check_runtime: Callable[[], None]) -> bool:
        # A validated subset does not establish an absence of other callers.
        return (
            self.only_planned_path == path
            and isinstance(self.inventory, list)
            and len(self.inventory) == len(self.text) == 1
            and self.raw is not None
            and len(self.raw) == 1
            and self.validated(check_runtime).get(path) == content
        )

    def validated(self, check_runtime: Callable[[], None]) -> Mapping[str, str]:
        check_runtime()
        if self._validated is not None:
            return self._validated
        sources: dict[str, str] = {}
        if not isinstance(self.inventory, list) or self.raw is None:
            self._validated = MappingProxyType(sources)
            return self._validated
        # Match the bounded discovery inventory; do not silently trust a prefix
        # when a hand-built state exceeds its contract.
        if len(self.inventory) > 10_000:
            self._validated = MappingProxyType(sources)
            return self._validated
        # An interrupted validation must not retry the same whole bundle on
        # every subsequent shell artifact or expose a validated prefix.
        self._validated = MappingProxyType({})
        seen: set[str] = set()
        for item in self.inventory:
            check_runtime()
            if not isinstance(item, dict) or not isinstance(path := item.get("path"), str):
                continue
            if path in seen:
                sources.pop(path, None)
                continue
            seen.add(path)
            content = self.text.get(path)
            data = self.raw.get(path)
            if (
                not isinstance(content, str)
                or not isinstance(data, bytes)
                or len(content) > MAX_FILE_CHARS
                or len(data) > 4 * MAX_FILE_CHARS
                or item.get("content_kind") != ContentKind.TEXT
                or item.get("disposition") != ArtifactDisposition.ANALYZED
                or item.get("decodable") is not True
                or item.get("contains_nul") is not False
                or item.get("readable_binary")
                or "inspected_members" in item
                or item.get("reason")
                or type(item.get("size_bytes")) is not int
                or item["size_bytes"] != len(data)
                or b"\x00" in data
            ):
                continue
            try:
                matches = data.decode("utf-8") == content
            except UnicodeDecodeError:
                matches = False
            check_runtime()
            if matches:
                sources[path] = content
        check_runtime()
        self._validated = MappingProxyType(sources)
        return self._validated


def _build_window_source_context(
    path: str,
    content: str,
    raw_starts: tuple[int, ...],
) -> _WindowSourceContext:
    """Build line and Markdown state once for every scanner window origin."""
    line_starts = logical_line_starts(content)
    fence_states, fence_transitions = (
        _markdown_fence_states(content, raw_starts)
        if _infer_file_type(path) in {"markdown", "text"}
        else ({}, {})
    )
    return _WindowSourceContext(line_starts, fence_states, fence_transitions)


def _convert_analyzer_finding(
    af: AnalyzerFinding,
    *,
    path: str,
    file_type: str,
    content: str,
    content_lines: list[str],
    normalized_license_lines: tuple[str, ...] | None,
) -> Finding | None:
    """Apply contextual filters and convert one already-budgeted finding."""
    if (
        af.rule_id == "EA3"
        and normalized_license_lines is not None
        and _is_license_boilerplate_in_normalized_lines(
            normalized_license_lines,
            af.location.start_line,
        )
    ):
        logger.debug("Filtered EA3 license boilerplate finding: %s", path)
        return None
    if _is_env_file_reference_in_docs(
        af,
        file_type,
        path,
        content,
        content_lines,
    ):
        for triage_tag in ("contextual-triage", "likely-benign-context"):
            if triage_tag not in af.tags:
                af.tags.append(triage_tag)
    return analyzer_finding_to_finding(
        af, line_text=_refined_surface_line(af, path, content, content_lines)
    )


def _refined_surface_line(
    af: AnalyzerFinding,
    path: str,
    content: str,
    content_lines: list[str],
) -> str | None:
    """The matched source line, or ``None`` when line numbering is ambiguous.

    Findings from the pattern modules number lines with
    :func:`logical_line_starts`, which breaks on ``_EXOTIC_LINE_BREAKS`` as well
    as CR/LF; Python AST findings use CPython's physical ``\n`` count instead.
    The two agree only when the source contains none of those extra separators,
    so for such files the refinement is skipped rather than indexing
    ``content_lines`` with a line number from the other system -- which would
    otherwise report a neighbouring line's surface.
    """
    if any(ch in content for ch in _EXOTIC_LINE_BREAKS):
        return None
    start_line = af.location.start_line
    end_line = af.location.end_line or start_line
    start_index = max(0, start_line - 1)
    end_index = min(len(content_lines), end_line)
    covered_lines = content_lines[start_index:end_index]
    if covered_lines and all(infer_surface(path, text) == COMMENTS for text in covered_lines):
        return covered_lines[0]
    return None


def _scan_path(
    path: str,
    content: str,
    pattern_modules: list,
    finding_budget: _FindingBudget,
    python_ast_cache_key: str | None = None,
    python_ast: ParsedPythonFile | None = None,
    python_source: bool | None = None,
    *,
    prepared_analyses: Mapping[int, object] | None = None,
    source_view: SecurityTextView | None = None,
    analysis_method: str = "analyze",
    preserve_created_on_limit: bool = True,
) -> tuple[list[Finding], _StaticResourceLimitError | None]:
    """Run pattern modules with construction, emission, and runtime guards."""
    findings: list[Finding] = []
    file_type = _infer_file_type(path)
    if python_source is None:
        python_source = may_be_python_source(path, content)
    content_lines = content.splitlines()
    normalized_license_lines = (
        tuple(_normalize_license_line(line) for line in content_lines)
        if _is_license_basename(path, file_type)
        else None
    )
    if python_source and any(_uses_python_ast(module) for module in pattern_modules):
        finding_budget.check_runtime()
        python_ast = python_ast or get_python_ast(python_ast_cache_key, content, path)
        finding_budget.check_runtime()

    line_starts = logical_line_starts(content)
    for module in pattern_modules:
        module_file_type = _effective_module_file_type(
            path,
            module,
            python_source=python_source,
        )
        module_finding_start = len(findings)
        occurrence_columns = _OccurrenceColumnResolver(content, line_starts)
        finding_budget.begin_module()
        budget_token = _ACTIVE_FINDING_BUDGET.set(finding_budget)
        try:
            with observe_analyzer_findings(finding_budget.observe_creation):
                prepared = (prepared_analyses or {}).get(id(module))
                if prepared is not None:
                    raw = getattr(prepared, analysis_method)(
                        content=content,
                        file_path=path,
                        file_type=module_file_type,
                        source_view=source_view or SecurityTextView("raw", content),
                        **(
                            {"finding_budget": finding_budget}
                            if analysis_method == "analyze_source_commands"
                            else {}
                        ),
                    )
                else:
                    analyze_kwargs: dict[str, object] = {
                        "content": content,
                        "file_path": path,
                        "file_type": module_file_type,
                    }
                    if module_file_type == "python" and _uses_python_ast(module):
                        analyze_kwargs["python_ast"] = python_ast
                    if _uses_runtime_check(module):
                        analyze_kwargs["check_runtime"] = finding_budget.check_runtime
                    if _explicit_module_hook(module, "ANALYZE_USES_POSTPROCESS") is True:
                        analyze_kwargs["defer_variable_reconciliation"] = True
                    raw = module.analyze(**analyze_kwargs)
                finding_budget.check_runtime()
                for af in raw:
                    finding_budget.observe_emission()
                    occurrence_columns.assign(af)
                    converted = _convert_analyzer_finding(
                        af,
                        path=path,
                        file_type=module_file_type,
                        content=content,
                        content_lines=content_lines,
                        normalized_license_lines=normalized_license_lines,
                    )
                    if converted is not None:
                        findings.append(converted)
        except _StaticResourceLimitError as exc:
            if analysis_method == "analyze_source_commands" and prepared is not None:
                diagnostic = getattr(prepared, "parser_diagnostic", None)
                if (
                    isinstance(diagnostic, StaticParserDiagnostic)
                    and getattr(exc.metrics, "parser_diagnostic", None) is None
                ):
                    if not isinstance(exc.metrics, _StaticScanMetrics):
                        exc.metrics = _StaticScanMetrics(exc.metrics)
                    exc.metrics.parser_diagnostic = diagnostic
                # Only already-mapped consumer evidence may survive an expired
                # child scan or emission check; child-local coordinates cannot.
                for finding in prepared.retained_source_findings():
                    if finding_budget.emitted_findings >= finding_budget.max_findings:
                        break
                    finding_budget.emitted_findings += 1
                    findings.append(finding)
            # A list-building module may be interrupted before it can return.
            # Preserve the bounded prefix it constructed so high-severity
            # evidence is not discarded merely because the output ceiling hit.
            if preserve_created_on_limit and len(findings) == module_finding_start:
                for af in finding_budget.current_created:
                    if finding_budget.emitted_findings >= finding_budget.max_findings:
                        break
                    finding_budget.emitted_findings += 1
                    occurrence_columns.assign(af)
                    converted = _convert_analyzer_finding(
                        af,
                        path=path,
                        file_type=module_file_type,
                        content=content,
                        content_lines=content_lines,
                        normalized_license_lines=normalized_license_lines,
                    )
                    if converted is not None:
                        findings.append(converted)
            return findings, exc
        finally:
            _ACTIVE_FINDING_BUDGET.reset(budget_token)
    return findings, None


def _view_finding_key(finding: Finding) -> _ViewFindingKey:
    return (
        finding.rule_id,
        finding.file,
        finding.start_line,
        finding.end_line,
        finding.start_column,
        finding.end_column,
        finding.fingerprint(),
        classification_metadata_key(finding, ignored_tags=_VIEW_ORIGIN_TAGS),
    )


def _view_scope_key(finding: Finding) -> _ViewScopeKey:
    # A mapped start column identifies the exact raw occurrence (and the end
    # column scopes it further when available). Alternate security views may
    # normalize characters inside that span and therefore produce a different
    # content fingerprint; keep the fingerprint only as a fallback for legacy
    # producers that lack precise columns.
    occurrence_fingerprint = None if finding.start_column is not None else finding.fingerprint()
    return (
        finding.rule_id,
        finding.file,
        finding.start_line,
        finding.end_line,
        finding.start_column,
        finding.end_column,
        occurrence_fingerprint,
    )


def _view_finding_strength(finding: Finding) -> tuple[int, float]:
    """Rank classification without assuming public severity strings are valid."""
    try:
        severity = Severity(finding.severity)
    except ValueError:
        severity_rank = len(_ANALYZER_SEVERITY_ORDER)
    else:
        severity_rank = _ANALYZER_SEVERITY_ORDER[severity]
    return severity_rank, -finding.confidence


def _projection_finding_key(finding: Finding) -> tuple[object, ...]:
    """Identify one semantic signal across alternate marker projections.

    Declared-marker reconstruction can expose the same canonical match through
    multiple removal candidates. Those alternatives are not independent raw
    occurrences, so their projected columns must not consume output budget.
    """
    return (
        finding.rule_id,
        finding.file,
        finding.start_line,
        finding.end_line,
        finding.fingerprint(),
        classification_metadata_key(finding, ignored_tags=_VIEW_ORIGIN_TAGS),
    )


def _extend_unique_findings(
    result: list[Finding],
    seen: set[_ViewFindingKey],
    candidates: list[Finding],
    *,
    max_findings: int,
    coalesce: Callable[[list[Finding]], list[Finding]] | None = None,
) -> _StaticResourceLimitError | None:
    """Append distinct final findings and enforce the user-visible output cap."""
    for finding in candidates:
        key = _view_finding_key(finding)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
        if coalesce is None and len(result) > max_findings:
            return _StaticResourceLimitError(
                LedgerReason.OUTPUT_LIMIT,
                {
                    "observed_findings": len(result),
                    "limit_findings": max_findings,
                },
            )
    if len(result) > max_findings and coalesce is not None:
        result[:] = _deduplicate_view_findings(coalesce(result))
    if len(result) > max_findings:
        return _StaticResourceLimitError(
            LedgerReason.OUTPUT_LIMIT,
            {
                "observed_findings": len(result),
                "limit_findings": max_findings,
            },
        )
    return None


def _deduplicate_view_findings(findings: list[Finding]) -> list[Finding]:
    """Remove only location- and classification-equivalent view duplicates."""
    result: list[Finding] = []
    seen: set[_ViewFindingKey] = set()
    raw_keys = {
        _view_finding_key(finding) for finding in findings if "normalized-view" not in finding.tags
    }
    raw_non_contextual_strength: dict[_ViewScopeKey, tuple[int, float]] = {}
    for finding in findings:
        if "normalized-view" in finding.tags or _CONTEXTUAL_TRIAGE_TAG in finding.tags:
            continue
        scope = _view_scope_key(finding)
        strength = _view_finding_strength(finding)
        previous = raw_non_contextual_strength.get(scope)
        if previous is None or strength < previous:
            raw_non_contextual_strength[scope] = strength
    for finding in findings:
        key = _view_finding_key(finding)
        if "normalized-view" in finding.tags and key in raw_keys:
            continue
        if (
            "normalized-view" in finding.tags
            and _CONTEXTUAL_TRIAGE_TAG in finding.tags
            and (raw_strength := raw_non_contextual_strength.get(_view_scope_key(finding)))
            is not None
            and raw_strength <= _view_finding_strength(finding)
        ):
            # Normalization may erase a raw separator and make the same exact
            # occurrence appear contextually qualified. Prefer an equally or
            # more severe raw classification; retain a stronger derived signal
            # that actually exposes obfuscated content.
            continue
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return result


def _scan_view_windows(
    path: str,
    view: SecurityTextView,
    pattern_modules: list,
    finding_budget: _FindingBudget,
    python_ast_cache_key: str | None,
    *,
    python_source: bool,
    source_text: str,
    prepared_analyses: Mapping[int, object] | None = None,
    source_view: SecurityTextView | None = None,
    evidence_source_view: SecurityTextView | None = None,
    analysis_method: str = "analyze",
) -> tuple[list[Finding], _StaticResourceLimitError | None]:
    """Scan one already-bounded view."""
    view_token = _ACTIVE_SECURITY_VIEW.set((view, source_text))
    try:
        findings, resource_limit = _scan_path(
            path,
            view.text,
            pattern_modules,
            finding_budget,
            python_ast_cache_key,
            python_source=python_source,
            prepared_analyses=prepared_analyses,
            source_view=source_view,
            analysis_method=analysis_method,
        )
    finally:
        _ACTIVE_SECURITY_VIEW.reset(view_token)
    coordinate_view = evidence_source_view or view

    def source_boundary(derived_offset: int) -> int:
        if coordinate_view.source_offsets is None:
            return derived_offset
        if derived_offset < len(coordinate_view.source_offsets):
            return coordinate_view.source_offsets[derived_offset]
        return coordinate_view.source_end_offset(len(coordinate_view.text) - 1)

    for finding in findings:
        finding.evidence.pop(_SOURCE_START_EVIDENCE, None)
        local_start = finding.evidence.pop(_VIEW_START_EVIDENCE, None)
        if not isinstance(local_start, int) and finding.start_column is not None:
            local_start = _line_start_offset(view.text, finding.start_line) + finding.start_column
        if isinstance(local_start, int) and 0 <= local_start < len(view.text):
            finding.evidence[_SOURCE_START_EVIDENCE] = coordinate_view.source_offset(local_start)
        local_anchor = finding.evidence.pop(_VIEW_ANCHOR_EVIDENCE, None)
        if isinstance(local_anchor, int) and 0 <= local_anchor < len(view.text):
            finding.evidence[_SOURCE_ANCHOR_EVIDENCE] = coordinate_view.source_offset(local_anchor)
        local_alternate = finding.evidence.pop(_VIEW_ALTERNATE_START_EVIDENCE, None)
        if isinstance(local_alternate, int) and 0 <= local_alternate < len(view.text):
            finding.evidence[_SOURCE_ALTERNATE_START_EVIDENCE] = coordinate_view.source_offset(
                local_alternate
            )
        local_reach_end = finding.evidence.pop(_VIEW_REACH_END_EVIDENCE, None)
        if isinstance(local_reach_end, int) and 0 <= local_reach_end <= len(view.text):
            finding.evidence[_SOURCE_REACH_END_EVIDENCE] = source_boundary(local_reach_end)
        local_replacement_start_limit = finding.evidence.pop(
            _VIEW_REPLACEMENT_START_LIMIT_EVIDENCE,
            None,
        )
        replacement_width = (
            len(view.text) - local_replacement_start_limit
            if isinstance(local_replacement_start_limit, int)
            else 0
        )
        prospective_slice_boundary = (
            not view.right_boundary_is_fixed
            and 0 < replacement_width <= len(view.text)
            and len(view.text) < SECURITY_VIEW_WINDOW_CHARS
            and len(view.text) + max(0, replacement_width - 1) > SECURITY_VIEW_WINDOW_CHARS
        )
        if (
            (view.right_boundary_is_fixed or prospective_slice_boundary)
            and isinstance(local_replacement_start_limit, int)
            and 0 <= local_replacement_start_limit < len(view.text)
        ):
            if prospective_slice_boundary:
                local_replacement_start_limit += SECURITY_VIEW_WINDOW_CHARS - len(view.text)
            finding.evidence[_SOURCE_REPLACEMENT_START_LIMIT_EVIDENCE] = (
                coordinate_view.source_offset(local_replacement_start_limit)
            )
            recovery_candidates = [
                candidate
                for candidate in (
                    view.right_boundary_recovery_start,
                    (
                        view.source_offset(SECURITY_VIEW_WINDOW_CHARS - _WINDOW_OVERLAP_CHARS)
                        if prospective_slice_boundary
                        else None
                    ),
                )
                if candidate is not None
            ]
            if recovery_candidates:
                finding.evidence[_SOURCE_REPLACEMENT_RECOVERY_START_EVIDENCE] = min(
                    recovery_candidates
                )
        if finding.end_line is not None and finding.end_column is not None:
            local_end = _line_start_offset(view.text, finding.end_line) + finding.end_column
            if 0 < local_end <= len(view.text):
                finding.evidence[_SOURCE_END_EVIDENCE] = coordinate_view.source_end_offset(
                    local_end - 1
                )
    if view.name != "raw":
        for finding in findings:
            if "normalized-view" not in finding.tags:
                finding.tags.append("normalized-view")
    if view.name.startswith("declared-marker-"):
        for finding in findings:
            if "declared-marker-view" not in finding.tags:
                finding.tags.append("declared-marker-view")
    return findings, resource_limit


def _bounded_view_slices(view: SecurityTextView) -> Iterator[SecurityTextView]:
    """Split an expanded derived view before any pattern module sees it."""
    if len(view.text) <= SECURITY_VIEW_WINDOW_CHARS:
        exact_ceiling_recovery = (
            view.source_offset(SECURITY_VIEW_WINDOW_CHARS - _WINDOW_OVERLAP_CHARS)
            if len(view.text) == SECURITY_VIEW_WINDOW_CHARS
            else None
        )
        yield _with_fixed_right_boundary(
            view,
            len(view.text) == SECURITY_VIEW_WINDOW_CHARS,
            exact_ceiling_recovery,
        )
        return
    step = SECURITY_VIEW_WINDOW_CHARS - _WINDOW_OVERLAP_CHARS
    for start in range(0, len(view.text), step):
        end = min(len(view.text), start + SECURITY_VIEW_WINDOW_CHARS)
        has_following_slice = end < len(view.text)
        fills_ceiling = end - start == SECURITY_VIEW_WINDOW_CHARS
        slice_recovery = (
            view.source_offset(start + step) if has_following_slice or fills_ceiling else None
        )
        inherited_recovery = (
            view.right_boundary_recovery_start if view.right_boundary_is_fixed else None
        )
        recovery_candidates = [
            candidate for candidate in (slice_recovery, inherited_recovery) if candidate is not None
        ]
        offsets = (
            array("I", range(start, end))
            if view.source_offsets is None
            else view.source_offsets[start:end]
        )
        yield SecurityTextView(
            name=view.name,
            text=view.text[start:end],
            source_offsets=offsets,
            right_boundary_is_fixed=(
                view.right_boundary_is_fixed or has_following_slice or fills_ceiling
            ),
            right_boundary_recovery_start=min(recovery_candidates, default=None),
            source_end_offsets=(
                view.source_end_offsets[start:end] if view.source_end_offsets is not None else None
            ),
        )
        if end == len(view.text):
            break


@dataclass(frozen=True, kw_only=True)
class _AbsoluteSourceView(SecurityTextView):
    """Resolve absolute coordinates only for findings that need a source lookup.

    This secondary view is used by prepared analysis and line restoration, never
    by text transformations that inspect or slice ``source_offsets`` directly.
    """

    derived_view: SecurityTextView
    parent_view: SecurityTextView | None
    source_start: int

    def source_offset(self, derived_offset: int) -> int:
        offsets = self.derived_view.source_offsets
        size = len(self.text) if offsets is None else len(offsets)
        if size == 0:
            return 0
        # Materialized absolute maps clamp at the final character, including
        # identity-derived maps whose own endpoint lookup permits len(text).
        index = min(max(derived_offset, 0), size - 1)
        offset = self.derived_view.source_offset(index)
        if self.parent_view is not None:
            offset = self.parent_view.source_offset(offset)
        return self.source_start + offset

    def source_end_offset(self, derived_offset: int) -> int:
        offset = self.derived_view.source_end_offset(derived_offset)
        if self.parent_view is not None:
            offset = self.parent_view.source_end_offset(offset - 1)
        return self.source_start + offset


def _absolute_source_view(
    view: SecurityTextView,
    *,
    source_start: int = 0,
    parent: SecurityTextView | None = None,
) -> SecurityTextView:
    """Compose one bounded view's coordinates with its whole-artifact origin."""
    if parent is None and source_start == 0:
        return view
    return _AbsoluteSourceView(
        name=view.name,
        text=view.text,
        derived_view=view,
        parent_view=parent,
        source_start=source_start,
    )


def _whitespace_continuity_tokens(
    content: str,
    finding_budget: _FindingBudget,
    *,
    default_ignorables_as_separators: bool,
) -> Iterator[tuple[int, int, bool]]:
    """Yield source spans, optionally interpreting pinned ignorables as separators.

    The alternative uses bounded, length-preserving chunks. Separator spans are
    joined across chunk boundaries before projection, without a whole-file copy.
    """
    chunk_size = 65_536 if default_ignorables_as_separators else max(1, len(content))
    pending_separator: tuple[int, int] | None = None
    for chunk_start in range(0, len(content), chunk_size):
        finding_budget.check_runtime()
        chunk = content[chunk_start : chunk_start + chunk_size]
        if default_ignorables_as_separators and _contains_default_ignorable(chunk):
            chunk = "".join(" " if is_default_ignorable(ch) else ch for ch in chunk)
        finding_budget.check_runtime()
        for token in re.finditer(r"\s+|\S+", chunk):
            start = chunk_start + token.start()
            end = chunk_start + token.end()
            if chunk[token.start()].isspace():
                pending_separator = (
                    pending_separator[0] if pending_separator is not None else start,
                    end,
                )
                continue
            if pending_separator is not None:
                yield *pending_separator, True
                pending_separator = None
            yield start, end, False
    if pending_separator is not None:
        yield *pending_separator, True


def _whitespace_continuity_views(
    content: str,
    finding_budget: _FindingBudget,
    *,
    default_ignorables_as_separators: bool = False,
) -> Iterator[SecurityTextView]:
    """Project unbounded whitespace for explicitly opted-in analyzer methods.

    Each whitespace run becomes one separator. Logical line boundaries remain
    boundaries, and offsets stay absolute. Ordinary pattern modules must never
    receive this projection: it changes the meaning of bounded-gap expressions.
    """
    finding_budget.check_runtime()
    needs_projection = (
        _contains_default_ignorable(content)
        if default_ignorables_as_separators
        else re.search(r"\s{2,}", content) is not None
    )
    finding_budget.check_runtime()
    if not needs_projection:
        # Single separators already fit in the ordinary window overlap. Avoid
        # rebuilding and rescanning the entire artifact when nothing can shrink.
        return
    view_name = (
        "ignorable-separator-continuity"
        if default_ignorables_as_separators
        else "whitespace-continuity"
    )
    parts: list[str] = []
    offsets = array("I")
    size = 0
    fresh = False
    for start, end, whitespace in _whitespace_continuity_tokens(
        content,
        finding_budget,
        default_ignorables_as_separators=default_ignorables_as_separators,
    ):
        finding_budget.check_runtime()
        while start < end:
            finding_budget.check_runtime()
            if whitespace:
                parts.append("\n" if LOGICAL_LINE_BREAK.search(content, start, end) else " ")
                offsets.append(start)
                size += 1
                start = end
            else:
                stop = min(end, start + SECURITY_VIEW_WINDOW_CHARS - size)
                parts.append(content[start:stop])
                offsets.extend(range(start, stop))
                size += stop - start
                start = stop
            fresh = True
            if size == SECURITY_VIEW_WINDOW_CHARS:
                text = "".join(parts)
                yield SecurityTextView(view_name, text, offsets)
                parts = [text[-_WINDOW_OVERLAP_CHARS:]]
                offsets = offsets[-_WINDOW_OVERLAP_CHARS:]
                size = _WINDOW_OVERLAP_CHARS
                fresh = False
    if fresh:
        yield SecurityTextView(view_name, "".join(parts), offsets)


def _is_continuity_separator(character: str) -> bool:
    """Return whether a character separates tokens in a security text view."""
    return (
        character.isspace()
        or character == "\u00ad"
        or character == "\ufffd"
        or is_default_ignorable(character)
        or unicodedata.category(character) in {"Cf", "Cc"}
    )


def _continuity_runs_for_anchors(
    content: str,
    anchors: set[int],
    check_runtime: Callable[[], None],
) -> dict[int, tuple[int, int]]:
    """Find each anchor's nearest relevant long run in merged local ranges."""
    ordered_anchors = sorted(anchor for anchor in anchors if 0 <= anchor < len(content))
    if not ordered_anchors:
        return {}

    search_ranges: list[tuple[int, int]] = []
    for anchor in ordered_anchors:
        left = max(0, anchor - _CONTINUITY_RIGHT_CONTEXT_CHARS)
        if search_ranges and left <= search_ranges[-1][1]:
            search_ranges[-1] = (search_ranges[-1][0], anchor)
        else:
            search_ranges.append((left, anchor))

    examined = 0

    def is_separator(index: int) -> bool:
        nonlocal examined
        examined += 1
        if examined % _WINDOW_OVERLAP_CHARS == 0:
            check_runtime()
        return _is_continuity_separator(content[index])

    runs: set[tuple[int, int]] = set()
    for left, right in search_ranges:
        # A merged search range may begin inside the only relevant long run.
        # Extend through that run once so its full length remains observable.
        while left > 0 and is_separator(left - 1):
            left -= 1
        cursor = left
        while cursor < right:
            if not is_separator(cursor):
                cursor += 1
                continue
            run_start = cursor
            cursor += 1
            while cursor < right and is_separator(cursor):
                cursor += 1
            if cursor - run_start > _WINDOW_OVERLAP_CHARS:
                runs.add((run_start, cursor))

    check_runtime()
    ordered_runs = sorted(runs, key=lambda run: run[1])
    run_ends = [run[1] for run in ordered_runs]
    relevant: dict[int, tuple[int, int]] = {}
    for anchor in ordered_anchors:
        run_index = bisect_right(run_ends, anchor) - 1
        if run_index < 0:
            continue
        run = ordered_runs[run_index]
        if anchor - run[1] < _CONTINUITY_RIGHT_CONTEXT_CHARS:
            relevant[anchor] = run
    return relevant


def _continuity_separator_runs(
    content: str,
    finding_budget: _FindingBudget,
    *,
    search_end: int | None = None,
) -> Iterator[tuple[int, int]]:
    """Yield long separator runs without allocating a whole-file projection."""
    limit = len(content) if search_end is None else min(len(content), max(0, search_end))
    if content.isascii():
        # Keep ordinary source files on the regex engine's bounded C-level
        # fast path.  Unicode category inspection below is reserved for input
        # that can actually contain normalized-away format characters.
        for match in _ASCII_CONTINUITY_SEPARATOR_RUN.finditer(content, 0, limit):
            finding_budget.check_runtime()
            if match.end() - match.start() > _WINDOW_OVERLAP_CHARS:
                yield match.start(), match.end()
        return

    # A printable Unicode artifact with no ASCII whitespace/control,
    # replacement character, or pinned default-ignorable cannot contain any
    # character accepted by ``_is_continuity_separator``. Keep that common
    # multilingual-text case on C-level predicates instead of walking every
    # code point in Python.
    if limit == len(content) and (
        content.isprintable()
        and _ASCII_CONTINUITY_SEPARATOR_RUN.search(content) is None
        and "\ufffd" not in content
        and not _contains_default_ignorable(content)
    ):
        finding_budget.check_runtime()
        return

    run_start: int | None = None
    for index in range(limit):
        character = content[index]
        if index % _WINDOW_OVERLAP_CHARS == 0:
            finding_budget.check_runtime()
        if _is_continuity_separator(character):
            if run_start is None:
                run_start = index
            continue
        if run_start is not None and index - run_start > _WINDOW_OVERLAP_CHARS:
            yield run_start, index
        run_start = None
    if run_start is not None and limit - run_start > _WINDOW_OVERLAP_CHARS:
        yield run_start, limit


def _append_projected_piece(
    text_parts: list[str],
    source_lines: list[int],
    source_offsets: array[int],
    piece: str,
    source_start: int,
    source_line: int,
) -> int:
    """Append one contiguous raw piece and extend its exact projections."""
    text_parts.append(piece)
    source_offsets.extend(range(source_start, source_start + len(piece)))
    for _ in LOGICAL_LINE_BREAK.finditer(piece):
        source_line += 1
        source_lines.append(source_line)
    return source_line


def _retained_continuity_separator(
    content: str,
    start: int,
    end: int,
) -> tuple[str, int] | None:
    """Return one representative retained by the same security-view classes."""
    for pattern in (
        _RETAINED_CONTINUITY_ASCII_WHITESPACE,
        _RETAINED_CONTINUITY_NON_ASCII_WHITESPACE,
        _RETAINED_CONTINUITY_REPLACEMENT,
    ):
        if match := pattern.search(content, start, end):
            return match.group(0), match.start()
    return None


def _anchored_continuity_view(
    content: str,
    anchor: int,
    check_runtime: Callable[[], None],
) -> SecurityTextView | None:
    """Project the long-separator chain immediately preceding *anchor*.

    This mirrors the ordinary continuity chain bound while searching backward
    from one already-retained finding. It therefore avoids rediscovering every
    unrelated separator in the artifact during output-limit finalization.
    """
    anchor = min(max(0, anchor), len(content))
    search_end = anchor
    reverse_runs: list[tuple[int, int]] = []
    examined = 0
    while search_end > 0 and len(reverse_runs) < _CONTINUITY_MAX_CHAIN_RUNS:
        search_span = (
            _CONTINUITY_RIGHT_CONTEXT_CHARS
            if not reverse_runs
            # The forward producer compares the exclusive prior-run end with
            # the next-run start. Include the prior run's final character when
            # that gap is exactly the configured chain limit.
            else _CONTINUITY_CONTEXT_CHARS + 1
        )
        search_start = max(0, search_end - search_span)
        cursor = search_end
        prior_run: tuple[int, int] | None = None
        while cursor > search_start:
            cursor -= 1
            examined += 1
            if examined % _WINDOW_OVERLAP_CHARS == 0:
                check_runtime()
            if not _is_continuity_separator(content[cursor]):
                continue
            run_end = cursor + 1
            while cursor > 0 and _is_continuity_separator(content[cursor - 1]):
                cursor -= 1
                examined += 1
                if examined % _WINDOW_OVERLAP_CHARS == 0:
                    check_runtime()
            if run_end - cursor > _WINDOW_OVERLAP_CHARS:
                prior_run = (cursor, run_end)
                break
        if prior_run is None:
            break
        reverse_runs.append(prior_run)
        search_end = prior_run[0]
    check_runtime()
    if not reverse_runs:
        return None

    separator_runs = list(reversed(reverse_runs))
    left = max(0, separator_runs[0][0] - _CONTINUITY_CONTEXT_CHARS)
    right = min(len(content), separator_runs[-1][1] + _CONTINUITY_RIGHT_CONTEXT_CHARS)
    source_offsets = array("I")
    text_parts: list[str] = []

    def append(piece: str, source_start: int) -> None:
        text_parts.append(piece)
        source_offsets.extend(range(source_start, source_start + len(piece)))

    cursor = left
    for run_start, run_end in separator_runs:
        append(content[cursor:run_start], cursor)
        run_length = run_end - run_start
        if run_length <= _CONTINUITY_SEPARATOR_CHARS:
            append(content[run_start:run_end], run_start)
        else:
            head_length = _CONTINUITY_SEPARATOR_CHARS // 2
            tail_length = _CONTINUITY_SEPARATOR_CHARS - head_length
            head_end = run_start + head_length
            tail_start = run_end - tail_length
            append(content[run_start:head_end], run_start)
            if newline := _RETAINED_CONTINUITY_LINE_BREAK.search(content, head_end, tail_start):
                append(newline.group(0), newline.start())
            elif retained := _retained_continuity_separator(content, head_end, tail_start):
                character, source_offset = retained
                text_parts.append(character)
                source_offsets.append(source_offset)
            append(content[tail_start:run_end], tail_start)
        cursor = run_end
    append(content[cursor:right], cursor)

    projected = "".join(text_parts)
    assert len(projected) <= SECURITY_VIEW_WINDOW_CHARS
    assert len(source_offsets) == len(projected)
    return SecurityTextView("anchored-continuity", projected, source_offsets)


def _continuity_views(
    content: str,
    finding_budget: _FindingBudget,
    *,
    separator_search_end: int | None = None,
    include_source_offsets: bool = False,
) -> Iterator[_ContinuityView]:
    """Build bounded neighborhoods that preserve lexical state across raw windows.

    Separator runs wider than the normal overlap can otherwise place two
    adjacent lexical tokens in different windows.  Retaining up to 8 KiB of
    the original run preserves ASCII whitespace boundaries and newlines while
    keeping every bounded-gap expression bounded.  Expressions that already
    accept an unbounded separator see the same token sequence.  The source-line
    map is constructed per view, so neither a whole-file normalized copy nor a
    whole-file offset table exists.
    """
    separator_runs = list(
        _continuity_separator_runs(
            content,
            finding_budget,
            search_end=separator_search_end,
        )
    )
    previous_left = 0
    previous_left_line = 1
    for run_index, (run_start, _) in enumerate(separator_runs):
        finding_budget.check_runtime()
        last_run_index = run_index
        while (
            last_run_index + 1 < len(separator_runs)
            and last_run_index - run_index + 1 < _CONTINUITY_MAX_CHAIN_RUNS
            and separator_runs[last_run_index + 1][0] - separator_runs[last_run_index][1]
            <= _CONTINUITY_CONTEXT_CHARS
        ):
            last_run_index += 1
        selected_runs = separator_runs[run_index : last_run_index + 1]
        left = max(0, run_start - _CONTINUITY_CONTEXT_CHARS)
        right = min(len(content), selected_runs[-1][1] + _CONTINUITY_RIGHT_CONTEXT_CHARS)
        previous_left_line += sum(
            1 for _ in LOGICAL_LINE_BREAK.finditer(content, previous_left, left)
        )
        previous_left = left
        source_lines = [previous_left_line]
        source_offsets = array("I")
        text_parts: list[str] = []
        current_line = previous_left_line
        cursor = left
        for selected_start, selected_end in selected_runs:
            current_line = _append_projected_piece(
                text_parts,
                source_lines,
                source_offsets,
                content[cursor:selected_start],
                cursor,
                current_line,
            )
            run_length = selected_end - selected_start
            if run_length <= _CONTINUITY_SEPARATOR_CHARS:
                current_line = _append_projected_piece(
                    text_parts,
                    source_lines,
                    source_offsets,
                    content[selected_start:selected_end],
                    selected_start,
                    current_line,
                )
            else:
                head_length = _CONTINUITY_SEPARATOR_CHARS // 2
                tail_length = _CONTINUITY_SEPARATOR_CHARS - head_length
                head_end = selected_start + head_length
                tail_start = selected_end - tail_length
                current_line = _append_projected_piece(
                    text_parts,
                    source_lines,
                    source_offsets,
                    content[selected_start:head_end],
                    selected_start,
                    current_line,
                )
                skipped_newlines = sum(
                    1 for _ in LOGICAL_LINE_BREAK.finditer(content, head_end, tail_start)
                )
                retained_line_break = _RETAINED_CONTINUITY_LINE_BREAK.search(
                    content, head_end, tail_start
                )
                if retained_line_break is not None:
                    # Retain a line boundary so DOT-without-DOTALL and anchors
                    # do not acquire semantics absent from the original source.
                    line_break = retained_line_break.group(0)
                    text_parts.append(line_break)
                    source_offsets.extend(
                        range(retained_line_break.start(), retained_line_break.end())
                    )
                if skipped_newlines:
                    current_line += skipped_newlines
                    if retained_line_break is not None:
                        source_lines.append(current_line)
                retained_separator = (
                    None
                    if retained_line_break is not None
                    else _retained_continuity_separator(content, head_end, tail_start)
                )
                if retained_separator is not None:
                    # Preserve a representative which the normalized view
                    # retains.  Keeping the original character also lets the
                    # compact view make the same contextual decision as it
                    # would over the complete separator run.
                    character, source_offset = retained_separator
                    text_parts.append(character)
                    source_offsets.append(source_offset)
                current_line = _append_projected_piece(
                    text_parts,
                    source_lines,
                    source_offsets,
                    content[tail_start:selected_end],
                    tail_start,
                    current_line,
                )
            cursor = selected_end
        _append_projected_piece(
            text_parts,
            source_lines,
            source_offsets,
            content[cursor:right],
            cursor,
            current_line,
        )

        projected = "".join(text_parts)
        # Context, the retained separators, and the bounded text between
        # chained runs remain below the ordinary module-input ceiling.
        assert len(projected) <= SECURITY_VIEW_WINDOW_CHARS
        assert len(source_offsets) == len(projected)
        yield _ContinuityView(
            view=SecurityTextView(
                "continuity",
                projected,
                source_offsets if include_source_offsets else None,
                right_boundary_is_fixed=right < len(content),
            ),
            source_lines=tuple(source_lines),
            source_offsets=source_offsets,
        )


def _restore_continuity_lines(
    findings: list[Finding],
    source_lines: tuple[int, ...],
) -> None:
    """Restore projected finding lines without scanning an unbounded prefix."""
    if not source_lines:
        return
    for finding in findings:
        start_index = min(max(finding.start_line - 1, 0), len(source_lines) - 1)
        finding.start_line = source_lines[start_index]
        if finding.end_line is not None:
            end_index = min(max(finding.end_line - 1, 0), len(source_lines) - 1)
            finding.end_line = source_lines[end_index]
        # Continuity projections retain exact raw lines but may remove columns'
        # worth of separators. Do not publish a projected column as a raw one.
        finding.start_column = None
        finding.end_column = None


def _continuity_finding_key(finding: Finding) -> tuple[object, ...]:
    """Identify equivalent raw/continuity signals without match-text drift."""
    return (
        finding.rule_id,
        finding.file,
        finding.start_line,
        finding.end_line,
        finding.message,
        finding.severity,
        finding.confidence,
        classification_metadata_key(finding, ignored_tags=_VIEW_ORIGIN_TAGS),
    )


def _line_start_offset(text: str, line_number: int) -> int:
    """Return the local character offset for a 1-based line number."""
    if line_number <= 1:
        return 0
    offset = 0
    for _ in range(line_number - 1):
        separator = LOGICAL_LINE_BREAK.search(text, offset)
        if separator is None:
            return len(text)
        offset = separator.end()
    return offset


def _restore_source_lines(
    findings: list[Finding],
    *,
    raw_window: str,
    window_line: int,
    view: SecurityTextView,
    window_start: int = 0,
    source_line_starts: tuple[int, ...] | None = None,
    start_source_offsets: array[int] | None = None,
) -> None:
    """Map normalized/window-relative locations to raw whole-file coordinates."""

    def source_position(raw_offset: int) -> tuple[int, int]:
        if source_line_starts is not None:
            absolute = window_start + raw_offset
            line_index = max(0, bisect_right(source_line_starts, absolute) - 1)
            return line_index + 1, absolute - source_line_starts[line_index]
        line = window_line
        line_start = 0
        for separator in LOGICAL_LINE_BREAK.finditer(raw_window, 0, raw_offset):
            line += 1
            line_start = separator.end()
        return line, raw_offset - line_start

    def derived_offset(line: int, column: int | None) -> int:
        offset = _line_start_offset(view.text, line)
        if column is not None:
            offset += column
        return min(max(offset, 0), len(view.text))

    def source_end_offset(offset: int) -> int:
        if offset <= 0:
            return view.source_offset(0)
        return view.source_end_offset(offset - 1)

    for finding in findings:
        source_start = finding.evidence.pop(_SOURCE_START_EVIDENCE, None)
        source_end = finding.evidence.pop(_SOURCE_END_EVIDENCE, None)
        has_exact_start = isinstance(source_start, int) or finding.start_column is not None
        if isinstance(source_start, int):
            raw_start = source_start
        else:
            raw_start = view.source_offset(derived_offset(finding.start_line, finding.start_column))
        finding.start_line, raw_start_column = source_position(raw_start)
        finding.start_column = raw_start_column if has_exact_start else None
        if finding.end_line is not None:
            has_exact_end = finding.end_column is not None
            end_offset = derived_offset(finding.end_line, finding.end_column)
            raw_end = (
                source_end
                if isinstance(source_end, int)
                else (
                    source_end_offset(end_offset)
                    if has_exact_end
                    else view.source_offset(end_offset)
                )
            )
            finding.end_line, raw_end_column = source_position(raw_end)
            finding.end_column = raw_end_column if has_exact_end else None
        source_anchor = finding.evidence.pop(_SOURCE_ANCHOR_EVIDENCE, None)
        source_alternate_start = finding.evidence.pop(_SOURCE_ALTERNATE_START_EVIDENCE, None)
        source_reach_end = finding.evidence.pop(_SOURCE_REACH_END_EVIDENCE, None)
        source_replacement_start_limit = finding.evidence.pop(
            _SOURCE_REPLACEMENT_START_LIMIT_EVIDENCE,
            None,
        )
        source_replacement_recovery_start = finding.evidence.pop(
            _SOURCE_REPLACEMENT_RECOVERY_START_EVIDENCE,
            None,
        )
        preserve_start = finding.evidence.pop(_PRESERVE_SOURCE_START_EVIDENCE, None) is True

        def absolute_offset(source_offset: object) -> int | None:
            if not isinstance(source_offset, int) or source_offset < 0:
                return None
            if start_source_offsets is None:
                return window_start + source_offset
            if source_offset < len(start_source_offsets):
                return start_source_offsets[source_offset]
            return None

        def absolute_boundary(source_offset: object) -> int | None:
            if not isinstance(source_offset, int) or source_offset < 0:
                return None
            if start_source_offsets is None:
                return window_start + source_offset
            if source_offset < len(start_source_offsets):
                return start_source_offsets[source_offset]
            if source_offset == len(start_source_offsets) and start_source_offsets:
                return start_source_offsets[-1] + 1
            return None

        if preserve_start:
            absolute_start = absolute_offset(source_start)
            if absolute_start is not None:
                finding.evidence[_ABSOLUTE_START_EVIDENCE] = absolute_start
            absolute_anchor = absolute_offset(source_anchor)
            if absolute_anchor is not None:
                finding.evidence[_ABSOLUTE_ANCHOR_EVIDENCE] = absolute_anchor
            absolute_alternate_start = absolute_offset(source_alternate_start)
            if absolute_alternate_start is not None:
                finding.evidence[_ABSOLUTE_ALTERNATE_START_EVIDENCE] = absolute_alternate_start
            absolute_reach_end = absolute_boundary(source_reach_end)
            if absolute_reach_end is not None:
                finding.evidence[_ABSOLUTE_REACH_END_EVIDENCE] = absolute_reach_end
            absolute_replacement_start_limit = absolute_offset(source_replacement_start_limit)
            if absolute_replacement_start_limit is not None:
                finding.evidence[_ABSOLUTE_REPLACEMENT_START_LIMIT_EVIDENCE] = (
                    absolute_replacement_start_limit
                )
            absolute_replacement_recovery_start = absolute_offset(source_replacement_recovery_start)
            if absolute_replacement_recovery_start is not None:
                finding.evidence[_ABSOLUTE_REPLACEMENT_RECOVERY_START_EVIDENCE] = (
                    absolute_replacement_recovery_start
                )


def _window_string_closer(
    source_closer: Callable[[int], bool], window_start: int
) -> Callable[[int], bool]:
    """Answer string-closer queries in one window's source coordinates."""

    def closes_string(offset: int) -> bool:
        return source_closer(window_start + offset)

    return closes_string


def _python_import_bounds(
    state: Mapping[str, object], components: list[str], file_cache: Mapping[str, str]
) -> PythonImportBounds:
    # Known omitted files still affect import identity. Their absence from the
    # analyzer work list cannot establish that an import is external.
    paths = list(components)
    inventory = state.get("artifact_inventory")
    if isinstance(inventory, list):
        paths.extend(
            path
            for artifact in inventory
            if isinstance(artifact, dict) and isinstance(path := artifact.get("path"), str) and path
        )
    return PythonImportBounds(paths, file_cache)


def _scan_declared_marker_views(
    path: str,
    content: str,
    pattern_modules: list,
    finding_budget: _FindingBudget,
    *,
    owned_starts: tuple[int, ...],
    raw_starts: tuple[int, ...],
    source_context: _WindowSourceContext,
    security_views_for_window: _WindowSecurityViewBuilder,
    python_source: bool,
    defer_projected_output_limit: bool,
    complete_context: bool,
    limited_source_offsets: list[int],
    prepared_analyses: Mapping[int, object] | None = None,
    parser_analyses: Mapping[int, object] | None = None,
    json_ownership: JSONSourceOwnership | None = None,
    parser_diagnostics: list[StaticParserDiagnostic] | None = None,
    python_import_bounds: PythonImportBounds | None = None,
    parser_file_type: str | None = None,
) -> tuple[list[Finding], bool, bool, _StaticResourceLimitError | None]:
    """Reconstruct marker payloads with directive-relative context windows."""
    findings: list[Finding] = []

    def check_runtime() -> None:
        try:
            finding_budget.check_runtime()
        except _StaticResourceLimitError as exc:
            raise _StaticResourceLimitError(
                exc.reason,
                exc.metrics,
                partial_findings=list(findings),
            ) from exc

    check_runtime()
    bounded_file_type = parser_file_type or _infer_file_type(path)
    projection_limited = False
    bounded_parse_limited = False
    seen_views: set[tuple[str, int, int]] = set()
    seen_finding_counts: dict[tuple[object, ...], int] = {}
    deferred_output_limit: _StaticResourceLimitError | None = None

    def defer_output_limit(
        resource_limit: _StaticResourceLimitError,
        *,
        across_security_views: bool,
    ) -> bool:
        nonlocal deferred_output_limit
        if not (
            defer_projected_output_limit
            and across_security_views
            and resource_limit.reason is LedgerReason.OUTPUT_LIMIT
        ):
            return False
        if deferred_output_limit is None:
            deferred_output_limit = resource_limit
        else:
            observed = max(
                int(deferred_output_limit.metrics.get("observed_findings", 0)),
                int(resource_limit.metrics.get("observed_findings", 0)),
            )
            deferred_output_limit = _StaticResourceLimitError(
                LedgerReason.OUTPUT_LIMIT,
                {
                    "observed_findings": observed,
                    "limit_findings": finding_budget.max_findings,
                },
            )
        return True

    # Structural delimiter proof covers the complete artifact, so windows do
    # not mistake a literal closer for a new marker opener. Compute it lazily.
    file_type = parser_file_type or _infer_file_type(path)
    if parser_file_type is None and path.lower().endswith((".html", ".htm")):
        file_type = "html"

    def shell_quote_closers() -> set[int]:
        # Reuse the complete-source lexical proof. Unsupported source returns
        # no closers; the foundational reconstruction layer needs no analyzer import.
        from skillspector.nodes.analyzers.static_patterns_tool_misuse import (
            _shell_quoted_candidate_limits,
        )

        closers: set[int] = set()
        _shell_quoted_candidate_limits(content, check_runtime, quote_closers=closers)
        return closers

    source_strings: PythonStringClosers | StructuredStringClosers | ShellStringClosers = (
        PythonStringClosers(content, check_runtime)
        if file_type == "python"
        else StructuredStringClosers(
            content,
            file_type,
            check_runtime,
            shell_quote_closers=shell_quote_closers if file_type == "shell" else None,
        )
    )
    if file_type == "shell":
        from . import static_patterns_tool_misuse as shell_parser

        source_strings = ShellStringClosers(
            content,
            shell_parser._next_shell_invocation_word,
            shell_parser._static_heredoc_header,
            shell_parser._skip_static_heredoc_bodies,
            check_runtime,
        )

    for owned_start, raw_start in zip(owned_starts, raw_starts, strict=True):
        check_runtime()
        owned_end = min(len(content), owned_start + DECLARED_MARKER_OWNED_CHARS)
        raw_end = min(len(content), owned_end + DECLARED_MARKER_RIGHT_CONTEXT_CHARS)
        raw_window = content[raw_start:raw_end]
        owned_source_start = owned_start - raw_start
        owned_source_end = owned_end - raw_start if owned_end < len(content) else None
        context_prefix = _markdown_context_prefix(
            content,
            raw_start,
            raw_end,
            source_context.fence_states,
            source_context.fence_transitions,
        )

        check_runtime()
        full_views = tuple(
            _window_view_with_markdown_context(full_view, len(context_prefix))
            for full_view in security_views_for_window(context_prefix + raw_window, check_runtime)
        )
        if json_ownership is not None and json_ownership.decoded is not None:
            full_views += json_ownership.decoded.window_views(
                raw_start,
                raw_end,
                check_runtime,
                right_context=DECLARED_MARKER_RIGHT_CONTEXT_CHARS,
            )
        across_security_views = len(full_views) > 1
        check_runtime()
        # View offsets are window-relative. Synthetic Markdown fence context
        # never occurs for source files, but it would not map onto source offsets.
        string_closer = (
            None
            if context_prefix
            else _window_string_closer(source_strings.closes_string, raw_start)
        )
        for full_view in full_views:
            full_view_limited = False
            decoded_json = full_view.name.startswith("json-decoded-")
            end_is_truncated = (
                full_view.right_boundary_is_fixed if decoded_json else raw_end < len(content)
            )
            reconstruction = build_declared_marker_views(
                full_view,
                check_runtime=check_runtime,
                owned_source_start=owned_source_start,
                owned_source_end=owned_source_end,
                source_end_is_truncated=end_is_truncated,
                validated_string_closer=string_closer,
            )
            projection_limited = projection_limited or reconstruction.limited
            if (
                reconstruction.first_limited_source_offset is not None
                and not limited_source_offsets
            ):
                limited_source_offsets.append(
                    raw_start + reconstruction.first_limited_source_offset
                )
            for marker_view in reconstruction.views:
                marker_offsets = marker_view.source_offsets
                if not marker_offsets:
                    continue
                marker_view = _with_fixed_right_boundary(
                    marker_view,
                    reconstruction.limited
                    or (
                        end_is_truncated
                        and marker_offsets[-1]
                        >= (
                            full_view.source_end_offset(len(full_view.text) - 1) - 1
                            if decoded_json
                            else len(raw_window) - 1
                        )
                    ),
                )
                marker_key = (
                    marker_view.text,
                    raw_start + marker_offsets[0],
                    raw_start + marker_offsets[-1],
                )
                if marker_key in seen_views:
                    continue
                seen_views.add(marker_key)
                projection_finding_counts: dict[tuple[object, ...], int] = {}
                projection_seen_occurrences: set[_ViewFindingKey] = set()
                for view in _bounded_view_slices(marker_view):
                    check_runtime()
                    view_budget = _FindingBudget(
                        max_findings=finding_budget.max_findings,
                        started_at=finding_budget.started_at,
                        deadline=finding_budget.deadline,
                        clock=finding_budget.clock,
                        parent=finding_budget.parent,
                    )
                    view_findings, resource_limit = _scan_view_windows(
                        path,
                        view,
                        pattern_modules,
                        view_budget,
                        None,
                        python_source=python_source,
                        source_text=raw_window,
                        prepared_analyses=prepared_analyses,
                        source_view=(
                            _absolute_source_view(view, source_start=raw_start)
                            if prepared_analyses
                            else None
                        ),
                    )
                    _restore_source_lines(
                        view_findings,
                        raw_window=raw_window,
                        window_line=1,
                        view=view,
                        window_start=raw_start,
                        source_line_starts=source_context.line_starts,
                    )
                    for finding in view_findings:
                        occurrence_key = _view_finding_key(finding)
                        if occurrence_key in projection_seen_occurrences:
                            continue
                        projection_seen_occurrences.add(occurrence_key)
                        key = _projection_finding_key(finding)
                        projection_count = projection_finding_counts.get(key, 0) + 1
                        projection_finding_counts[key] = projection_count
                        if projection_count <= seen_finding_counts.get(key, 0):
                            continue
                        seen_finding_counts[key] = projection_count
                        findings.append(finding)
                        if len(findings) > finding_budget.max_findings:
                            output_limit = _StaticResourceLimitError(
                                LedgerReason.OUTPUT_LIMIT,
                                {
                                    "observed_findings": len(findings),
                                    "limit_findings": finding_budget.max_findings,
                                },
                            )
                            if not defer_output_limit(
                                output_limit,
                                across_security_views=across_security_views,
                            ):
                                return (
                                    findings,
                                    projection_limited,
                                    bounded_parse_limited,
                                    output_limit,
                                )
                            full_view_limited = True
                            break
                    if full_view_limited:
                        break
                    if resource_limit is not None:
                        if not defer_output_limit(
                            resource_limit,
                            across_security_views=across_security_views,
                        ):
                            return (
                                findings,
                                projection_limited,
                                bounded_parse_limited,
                                resource_limit,
                            )
                        full_view_limited = True
                        break
                if full_view_limited:
                    break
                # Preserve any concrete marker-view evidence before asking
                # module-specific completeness hooks whether the reconstructed
                # payload exceeded a bounded parser contract. If that hook
                # reaches the shared deadline, ``check_runtime`` carries the
                # findings accumulated above into the partial result.
                for module in pattern_modules:
                    exhaustion_hook = getattr(module, "has_bounded_parse_exhaustion", None)
                    if callable(exhaustion_hook):
                        check_runtime()
                        bounded_parse_limited = bounded_parse_limited or bool(
                            _bounded_parser_incomplete(
                                module,
                                marker_view,
                                check_runtime,
                                file_type=bounded_file_type,
                                complete_context=complete_context,
                                source_start=raw_start,
                                diagnostics=parser_diagnostics,
                                path=path,
                                python_import_bounds=python_import_bounds,
                                prepared_analysis=(parser_analyses or {}).get(id(module)),
                            )
                        )

        if deferred_output_limit is not None:
            return (
                findings,
                projection_limited,
                bounded_parse_limited,
                deferred_output_limit,
            )

        if owned_end == len(content):
            break

    return findings, projection_limited, bounded_parse_limited, None


def _scan_all_views_detailed(
    path: str,
    content: str,
    pattern_modules: list,
    python_ast_cache_key: str | None,
    *,
    max_findings: int = MAX_FINDINGS_PER_ARTIFACT,
    timeout_seconds: float | None = None,
    started_at: float | None = None,
    python_ast: ParsedPythonFile | None = None,
    python_source: bool | None = None,
    source_classification: PythonSourceClassification | None = None,
    readable_binary: bool = False,
    source_cache: _CompleteSourceCache | None = None,
    _oms_projected: bool = False,
    _parent_budget: _FindingBudget | None = None,
    python_import_bounds: PythonImportBounds | None = None,
) -> tuple[list[Finding], LedgerReason | None, dict[str, int | float]]:
    """Retain first parser evidence alongside every existing terminal scan result."""
    diagnostics: list[StaticParserDiagnostic] = []
    notices: list[tuple[int, int]] = []
    pattern_limits = _DEFERRED_PATTERN_LIMITS.get()
    if pattern_limits is None:
        pattern_limits = []
    limit_token = _DEFERRED_PATTERN_LIMITS.set(pattern_limits)

    def with_diagnostic(metrics: dict[str, int | float]) -> dict[str, int | float]:
        if not diagnostics and not notices and not pattern_limits:
            return metrics
        enriched = _StaticScanMetrics(metrics)
        enriched.fully_scanned_aggregate_overflow = getattr(
            metrics, "fully_scanned_aggregate_overflow", False
        )
        enriched.parser_diagnostic = diagnostics[0] if diagnostics else None
        enriched.inspection_notices = tuple(notices)
        enriched.pattern_limits = tuple(pattern_limits)
        return enriched

    try:
        findings, reason, metrics = _scan_all_views_with_parser_diagnostics(
            path,
            content,
            pattern_modules,
            python_ast_cache_key,
            max_findings=max_findings,
            timeout_seconds=timeout_seconds,
            started_at=started_at,
            python_ast=python_ast,
            python_source=python_source,
            source_classification=source_classification,
            readable_binary=readable_binary,
            source_cache=source_cache,
            _oms_projected=_oms_projected,
            _parent_budget=_parent_budget,
            python_import_bounds=python_import_bounds,
            parser_diagnostics=diagnostics,
            inspection_notices=notices,
        )
    except _StaticResourceLimitError as exc:
        exc.metrics = with_diagnostic(exc.metrics)
        raise
    finally:
        _DEFERRED_PATTERN_LIMITS.reset(limit_token)
    return findings, reason, with_diagnostic(metrics)


def _scan_all_views_with_parser_diagnostics(
    path: str,
    content: str,
    pattern_modules: list,
    python_ast_cache_key: str | None,
    *,
    max_findings: int = MAX_FINDINGS_PER_ARTIFACT,
    timeout_seconds: float | None = None,
    started_at: float | None = None,
    python_ast: ParsedPythonFile | None = None,
    python_source: bool | None = None,
    source_classification: PythonSourceClassification | None = None,
    readable_binary: bool = False,
    source_cache: _CompleteSourceCache | None = None,
    _oms_projected: bool = False,
    _parent_budget: _FindingBudget | None = None,
    python_import_bounds: PythonImportBounds | None = None,
    parser_diagnostics: list[StaticParserDiagnostic],
    inspection_notices: list[tuple[int, int]],
) -> tuple[list[Finding], LedgerReason | None, dict[str, int | float]]:
    """Scan bounded raw windows and return any limit with observed/limit metrics."""
    clock = time.monotonic if _parent_budget is None else _parent_budget.clock
    if _parent_budget is not None:
        started_at = _parent_budget.started_at
        timeout_seconds = _parent_budget.deadline - started_at
        max_findings = min(
            max_findings,
            max(0, _parent_budget.max_findings - _parent_budget.created_findings),
            max(0, _parent_budget.max_findings - _parent_budget.emitted_findings),
        )
    started_at = clock() if started_at is None else started_at
    if readable_binary:
        modules = [
            module
            for module in pattern_modules
            if getattr(module, "ANALYZER_ID", "")
            in {
                "static_patterns_prompt_injection",
                "static_patterns_privilege_escalation",
                "static_patterns_data_exfiltration",
            }
        ]
        if not modules:
            return [], None, {}
        view, _ = binary_instruction_view(content)
        findings, reason, metrics = _scan_all_views_detailed(
            path,
            view.text,
            modules,
            None,
            max_findings=max_findings,
            timeout_seconds=timeout_seconds,
            started_at=started_at,
            python_source=False,
            _parent_budget=_parent_budget,
            python_import_bounds=python_import_bounds,
        )
        findings = [
            finding
            for finding in findings
            if finding.rule_id
            in {
                "P1",
                "P3",
                "P4",
                "PE3",
                "E1",
                "E2",
                "E3",
            }
        ]
        _restore_source_lines(
            findings,
            raw_window=content,
            window_line=1,
            view=view,
            source_line_starts=logical_line_starts(content),
        )
        # Projection scope is recorded by build_context; actual scan limits remain partial.
        return findings, reason, metrics
    runtime_limit = MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT
    if timeout_seconds is not None:
        runtime_limit = min(runtime_limit, max(0.0, timeout_seconds))
    now = clock()
    if now >= started_at + runtime_limit:
        return (
            [],
            LedgerReason.RUNTIME_LIMIT,
            {
                "observed_seconds": max(0.0, now - started_at),
                "limit_seconds": runtime_limit,
            },
        )
    projection = None if _oms_projected else project_oms_content(content)
    if projection is not None and projection.view.name != "raw":
        findings, reason, metrics = _scan_all_views_detailed(
            path,
            projection.view.text,
            pattern_modules,
            None,
            max_findings=max_findings,
            timeout_seconds=timeout_seconds,
            started_at=started_at,
            # This view is derived JSON metadata, not a Python execution surface.
            python_source=False,
            _parent_budget=_parent_budget,
            _oms_projected=True,
            python_import_bounds=python_import_bounds,
        )
        for finding in findings:
            finding.start_line = finding.end_line = 1
            finding.start_column = finding.end_column = None
            finding.evidence["oms_projection"] = (
                "Decoded content in the original DSSE bundle; line 1 identifies the carrier."
            )
            finding.evidence[_SOURCE_START_EVIDENCE] = projection.view.source_offset(0)
            finding.evidence.pop(_SOURCE_END_EVIDENCE, None)
        diagnostic = getattr(metrics, "parser_diagnostic", None)
        if isinstance(diagnostic, StaticParserDiagnostic):
            parser_diagnostics.append(diagnostic.enclosed(0, len(content)))
        return findings, reason, metrics
    ast_modules = [module for module in pattern_modules if _uses_python_ast(module)]
    lexical_modules = [module for module in pattern_modules if not _uses_python_ast(module)]
    if python_source is None:
        if source_classification is None:
            source_classification = (
                resolve_python_source_classification(path, content)
                if _requires_python_source_type(pattern_modules)
                else PythonSourceClassification.NON_PYTHON
            )
        python_source = source_classification is not PythonSourceClassification.NON_PYTHON
    # Use definite Python classification for extensionless launchers. Files
    # with a suffix retain their parser grammar, and OMS metadata uses JSON.
    parser_type_override = None
    if _oms_projected:
        parser_type_override = "json"
    elif (
        source_classification is PythonSourceClassification.PYTHON
        and not os.path.splitext(path.replace("\\", "/"))[1]
    ):
        parser_type_override = "python"
    parser_file_type = parser_type_override or _infer_file_type(path)
    python_ast_eligible = python_source and len(content) <= MAX_FILE_CHARS
    if python_ast_eligible and _requires_python_ast(pattern_modules) and python_ast is None:
        python_ast = get_python_ast(python_ast_cache_key, content, path)
    python_syntax_error = bool(
        python_ast_eligible
        and _requires_python_ast(pattern_modules)
        and python_ast is not None
        and python_ast.tree is None
    )
    findings: list[Finding] = []
    seen_findings: set[_ViewFindingKey] = set()
    runtime_limit = MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT
    if timeout_seconds is not None:
        runtime_limit = min(runtime_limit, max(0.0, timeout_seconds))
    deadline = started_at + runtime_limit
    finding_budget = _FindingBudget(
        max_findings=max(0, max_findings),
        started_at=started_at,
        deadline=deadline,
        clock=clock,
        parent=_parent_budget,
    )
    marker_projection_limited = False
    coalesce_hook = (
        _explicit_module_hook(pattern_modules[0], "coalesce_path_findings")
        if pattern_modules
        else None
    )
    coalesce: Callable[[list[Finding]], list[Finding]] | None = (
        (lambda candidates: coalesce_hook(content, candidates)) if callable(coalesce_hook) else None
    )
    retained_reconciliation_hook = (
        _explicit_module_hook(pattern_modules[0], "reconcile_retained_findings")
        if pattern_modules
        else None
    )
    limited_source_offsets: list[int] = []
    modules_for_windows = lexical_modules or ([] if ast_modules else pattern_modules)
    bounded_parse_limited = False
    marker_owned_starts: tuple[int, ...] = ()
    marker_raw_starts: tuple[int, ...] = ()
    raw_owned_starts: tuple[int, ...] = ()
    raw_starts: tuple[int, ...] = ()
    source_context: _WindowSourceContext | None = None
    whole_artifact_window = False
    security_views_for_window: _WindowSecurityViewBuilder = security_text_views
    prepared_analyses: dict[int, object] = {}
    prepared_sources: dict[int, object] = {}
    parser_analyses: dict[int, object] = {}
    json_ownership: JSONSourceOwnership | None = None
    deferred_output_limit: _StaticResourceLimitError | None = None
    deferred_scan_incomplete = False
    defers_mixed_output_limit = bool(
        coalesce is not None
        and ast_modules
        and modules_for_windows
        and python_ast_eligible
        and python_ast is not None
        and python_ast.tree is not None
    )

    def defer_output_limit(
        resource_limit: _StaticResourceLimitError,
        *,
        across_security_views: bool = False,
        scan_incomplete: bool = False,
    ) -> bool:
        """Delay caps until mixed producers or alternate views can reconcile."""
        nonlocal deferred_output_limit, deferred_scan_incomplete
        defers_projected_output_limit = coalesce is not None and across_security_views
        if not (
            (defers_mixed_output_limit or defers_projected_output_limit)
            and resource_limit.reason is LedgerReason.OUTPUT_LIMIT
        ):
            return False
        deferred_scan_incomplete = deferred_scan_incomplete or scan_incomplete
        if deferred_output_limit is None:
            deferred_output_limit = resource_limit
        else:
            observed = max(
                int(deferred_output_limit.metrics.get("observed_findings", 0)),
                int(resource_limit.metrics.get("observed_findings", 0)),
            )
            deferred_output_limit = _StaticResourceLimitError(
                LedgerReason.OUTPUT_LIMIT,
                {
                    "observed_findings": observed,
                    "limit_findings": max_findings,
                },
            )
        return True

    def reconciled_findings() -> list[Finding]:
        """Coalesce mixed owners before selecting any early-return prefix."""
        candidates = coalesce(findings) if coalesce is not None else findings
        return _deduplicate_view_findings(candidates)

    def reconciled_prefix() -> list[Finding]:
        return reconciled_findings()[:max_findings]

    def limited_result(
        resource_limit: _StaticResourceLimitError,
    ) -> tuple[list[Finding], LedgerReason, dict[str, int | float]]:
        """Finalize retained identity without discovering work beyond a hard cap."""
        if (
            resource_limit.reason is LedgerReason.OUTPUT_LIMIT
            and callable(retained_reconciliation_hook)
            and source_context is not None
        ):
            try:
                retained_reconciliation_hook(
                    content,
                    reconciled_prefix(),
                    finding_budget.check_runtime,
                    source_context,
                )
            except _StaticResourceLimitError as exc:
                return reconciled_prefix(), exc.reason, exc.metrics
        return reconciled_prefix(), resource_limit.reason, resource_limit.metrics

    if modules_for_windows:
        marker_owned_starts = tuple(range(0, max(1, len(content)), DECLARED_MARKER_OWNED_CHARS))
        marker_raw_starts = tuple(
            max(0, owned_start - DECLARED_MARKER_LEFT_CONTEXT_CHARS)
            for owned_start in marker_owned_starts
        )
        whole_artifact_window = len(content) <= SECURITY_VIEW_WINDOW_CHARS
        if whole_artifact_window and len(marker_owned_starts) == 1:
            security_views_for_window = _share_single_window_security_views()
        raw_owned_starts = (
            (0,)
            if whole_artifact_window
            else tuple(range(0, max(1, len(content)), _RAW_WINDOW_OWNED_CHARS))
        )
        raw_starts = tuple(
            0 if whole_artifact_window else max(0, owned_start - _WINDOW_OVERLAP_CHARS)
            for owned_start in raw_owned_starts
        )
        marker_budget = _FindingBudget(
            max_findings=max(0, max_findings),
            started_at=started_at,
            deadline=deadline,
            clock=clock,
            parent=_parent_budget,
        )
        try:
            finding_budget.check_runtime()
            for module in modules_for_windows:
                prepare_parser = _explicit_analysis_hook(module, "prepare_parser_analysis")
                if prepare_parser is not None:
                    parser_analyses[id(module)] = prepare_parser(
                        content=content,
                        file_type=_parser_source_type(path, parser_file_type, module),
                        check_runtime=finding_budget.check_runtime,
                        **(
                            {"sole_original_shell": True}
                            if parser_file_type == "shell"
                            and source_cache is not None
                            and vars(module).get("USES_SOLE_ORIGINAL_SHELL") is True
                            and source_cache.is_sole_original(
                                path, content, finding_budget.check_runtime
                            )
                            else {}
                        ),
                    )
                    finding_budget.check_runtime()
                prepare = _explicit_analysis_hook(module, "prepare_analysis")
                if prepare is not None:
                    prepared_analyses[id(module)] = prepare(
                        content=content,
                        file_type=_infer_file_type(path),
                        check_runtime=finding_budget.check_runtime,
                    )
                    finding_budget.check_runtime()
                    notice_hook = getattr(prepared_analyses[id(module)], "inspection_notices", None)
                    if not _oms_projected and callable(notice_hook):
                        inspection_notices.extend(notice_hook())
                        del inspection_notices[MAX_FINDING_OUTPUT_RECORDS:]
            if (_oms_projected or _infer_file_type(path) == "json") and "\\" in content:
                json_ownership = next(
                    (
                        value
                        for value in parser_analyses.values()
                        if isinstance(value, JSONSourceOwnership)
                    ),
                    None,
                )
                if json_ownership is None:
                    json_ownership = prepare_json_source(content, finding_budget.check_runtime)
                if json_ownership is not None:
                    decoded = prepare_decoded_json_source(
                        json_ownership, finding_budget.check_runtime
                    )
                    if decoded is not None:
                        json_ownership = replace(json_ownership, decoded=decoded)
                        for key, value in parser_analyses.items():
                            if isinstance(value, JSONSourceOwnership) and value.source == content:
                                parser_analyses[key] = json_ownership
                        if decoded.unsupported:
                            bounded_parse_limited = True
                            begin, end = decoded.unsupported[0]
                            parser_diagnostics.append(
                                StaticParserDiagnostic(
                                    ParserCause.UNSUPPORTED_SYNTAX,
                                    ParserCheck.JSON_STRING_DECODING,
                                    begin,
                                    end,
                                    ParserUncheckedScope.EXPRESSION,
                                    full_input_checked=True,
                                    location_precision="enclosing_expression",
                                )
                            )
            source_context = _build_window_source_context(
                path,
                content,
                tuple(sorted(set(marker_raw_starts).union(raw_starts))),
            )
            finding_budget.check_runtime()
            (
                marker_findings,
                marker_projection_limited,
                marker_bounded_parse_limited,
                resource_limit,
            ) = _scan_declared_marker_views(
                path,
                content,
                modules_for_windows,
                marker_budget,
                owned_starts=marker_owned_starts,
                raw_starts=marker_raw_starts,
                source_context=source_context,
                security_views_for_window=security_views_for_window,
                python_source=python_source,
                defer_projected_output_limit=coalesce is not None,
                complete_context=whole_artifact_window,
                prepared_analyses=prepared_analyses,
                parser_analyses=parser_analyses,
                json_ownership=json_ownership,
                parser_diagnostics=parser_diagnostics,
                python_import_bounds=python_import_bounds,
                limited_source_offsets=limited_source_offsets,
                parser_file_type=parser_type_override,
            )
            bounded_parse_limited = bounded_parse_limited or marker_bounded_parse_limited
        except _StaticResourceLimitError as exc:
            _extend_unique_findings(
                findings,
                seen_findings,
                exc.partial_findings,
                max_findings=max_findings,
                coalesce=coalesce,
            )
            return limited_result(exc)
        unique_limit = _extend_unique_findings(
            findings,
            seen_findings,
            marker_findings,
            max_findings=max_findings,
            coalesce=coalesce,
        )
        if unique_limit is not None:
            if not defer_output_limit(unique_limit):
                return limited_result(unique_limit)
        if resource_limit is not None:
            if not defer_output_limit(resource_limit, scan_incomplete=True):
                return limited_result(resource_limit)

        # Bundled command sources are available only to this complete original
        # artifact. Scan reconstructed commands before accepting their proof;
        # a prior partial flag must not short-circuit these additional findings.
        try:
            if source_cache is not None and parser_file_type == "shell":
                for module in modules_for_windows:
                    prepare_source = _explicit_analysis_hook(module, "prepare_source_analysis")
                    if prepare_source is None:
                        continue
                    sources = source_cache.validated(finding_budget.check_runtime)
                    if sources.get(path) != content:
                        continue
                    from skillspector.shell_sources import ShellSourceContext

                    finding_budget.begin_module()
                    with observe_analyzer_findings(finding_budget.observe_creation):
                        prepared = prepare_source(
                            content=content,
                            file_path=path,
                            file_type="shell",
                            source_context=ShellSourceContext(path, sources),
                            check_runtime=finding_budget.check_runtime,
                        )
                    finding_budget.check_runtime()
                    if prepared is None:
                        continue
                    source_findings, resource_limit = _scan_path(
                        path,
                        content,
                        [module],
                        finding_budget,
                        python_source=False,
                        prepared_analyses={id(module): prepared},
                        analysis_method="analyze_source_commands",
                        # Child findings are not parent-addressable until the
                        # preparation explicitly yields their mapped version.
                        preserve_created_on_limit=False,
                    )
                    unique_limit = _extend_unique_findings(
                        findings,
                        seen_findings,
                        source_findings,
                        max_findings=max_findings,
                        coalesce=coalesce,
                    )
                    if unique_limit is not None:
                        return limited_result(unique_limit)
                    if resource_limit is not None:
                        return limited_result(resource_limit)
                    prepared_sources[id(module)] = prepared
        except _StaticResourceLimitError as exc:
            return limited_result(exc)

        # Window overlap cannot prove completeness for one shell command that
        # spans several otherwise ordinary windows. Run each module's bounded,
        # deadline-aware completeness hook once on the full artifact; ordinary
        # finding production remains windowed below. Marker-view hooks run
        # first so any concrete reconstructed evidence survives a deadline.
        try:
            for module in modules_for_windows:
                prepared_source = prepared_sources.get(id(module))
                source_diagnostic = (
                    _explicit_analysis_hook(prepared_source, "bounded_parse_diagnostic")
                    if prepared_source is not None
                    else None
                )
                source_exhaustion = (
                    _explicit_analysis_hook(prepared_source, "has_bounded_parse_exhaustion")
                    if prepared_source is not None
                    else None
                )
                if source_diagnostic is not None or source_exhaustion is not None:
                    finding_budget.check_runtime()
                    if source_diagnostic is not None:
                        diagnostic = source_diagnostic()
                        source_limited = diagnostic is not None
                        if (
                            isinstance(diagnostic, StaticParserDiagnostic)
                            and not parser_diagnostics
                        ):
                            parser_diagnostics.append(diagnostic)
                    else:
                        source_limited = bool(source_exhaustion())
                    finding_budget.check_runtime()
                    bounded_parse_limited = bounded_parse_limited or source_limited
                    continue
                exhaustion_hook = getattr(module, "has_bounded_parse_exhaustion", None)
                if callable(exhaustion_hook):
                    finding_budget.check_runtime()
                    bounded_parse_limited = bounded_parse_limited or bool(
                        _bounded_parser_incomplete(
                            module,
                            SecurityTextView("raw", content),
                            finding_budget.check_runtime,
                            file_type=parser_file_type,
                            complete_context=True,
                            diagnostics=parser_diagnostics,
                            path=path,
                            python_import_bounds=python_import_bounds,
                            prepared_analysis=parser_analyses.get(id(module)),
                        )
                    )
            prior = parser_diagnostics[0] if parser_diagnostics else None
            if (
                parser_file_type == "shell"
                and source_cache is not None
                and (
                    prior is None
                    and not bounded_parse_limited
                    or prior is not None
                    and prior.cause == ParserCause.RUNTIME_DEPENDENT
                    and prior.location_precision == "source_span"
                )
            ):
                for module in modules_for_windows:
                    extra = _explicit_analysis_hook(module, "sourced_callable_diagnostic")
                    if extra is None:
                        continue
                    diagnostic = extra(
                        path,
                        content,
                        source_cache.validated(finding_budget.check_runtime),
                        finding_budget.check_runtime,
                    )
                    if isinstance(diagnostic, StaticParserDiagnostic) and (
                        prior is None or diagnostic.start < prior.start
                    ):
                        parser_diagnostics.insert(0, diagnostic)
                        bounded_parse_limited = True
                        break
        except _StaticResourceLimitError as exc:
            return (
                _deduplicate_view_findings(findings)[:max_findings],
                exc.reason,
                exc.metrics,
            )

    if ast_modules and len(content) <= MAX_FILE_CHARS:
        try:
            ast_findings, resource_limit = _scan_path(
                path,
                content,
                ast_modules,
                finding_budget,
                python_ast_cache_key,
                python_ast,
                python_source=python_source,
            )
        except _StaticResourceLimitError as exc:
            return reconciled_prefix(), exc.reason, exc.metrics
        unique_limit = _extend_unique_findings(
            findings,
            seen_findings,
            ast_findings,
            max_findings=max_findings,
            coalesce=coalesce,
        )
        if unique_limit is not None:
            if not defer_output_limit(unique_limit):
                return limited_result(unique_limit)
        if resource_limit is not None:
            if defer_output_limit(resource_limit, scan_incomplete=True):
                # AST and lexical producers can own the same logical finding,
                # and AST traversal alone cannot decide the earliest public
                # prefix. Retain its bounded prefix and let the lexical producer
                # enter reconciliation before enforcing the shared cap.
                pass
            else:
                return limited_result(resource_limit)

    if modules_for_windows:
        assert source_context is not None
        for owned_start, raw_start in zip(raw_owned_starts, raw_starts, strict=True):
            now = clock()
            if now >= deadline:
                return (
                    reconciled_prefix(),
                    LedgerReason.RUNTIME_LIMIT,
                    {
                        "observed_seconds": max(0.0, now - started_at),
                        "limit_seconds": runtime_limit,
                    },
                )
            owned_end = (
                len(content)
                if whole_artifact_window
                else min(len(content), owned_start + _RAW_WINDOW_OWNED_CHARS)
            )
            raw_start = 0 if whole_artifact_window else max(0, owned_start - _WINDOW_OVERLAP_CHARS)
            raw_end = (
                len(content)
                if whole_artifact_window
                else min(len(content), owned_end + _WINDOW_OVERLAP_CHARS)
            )
            raw_window = content[raw_start:raw_end]
            owned_source_start = owned_start - raw_start
            owned_source_end = owned_end - raw_start
            context_prefix = _markdown_context_prefix(
                content,
                raw_start,
                raw_end,
                source_context.fence_states,
                source_context.fence_transitions,
            )
            outer_right_boundary_is_fixed = raw_end < len(content) or (
                whole_artifact_window and len(content) == SECURITY_VIEW_WINDOW_CHARS
            )
            if raw_end < len(content):
                next_owned_start = owned_start + _RAW_WINDOW_OWNED_CHARS
                right_boundary_recovery_start = next_owned_start - raw_start
            elif whole_artifact_window and len(content) > SECURITY_VIEW_WINDOW_CHARS - len("True"):
                # Replacing a short terminal value can move an exact-ceiling
                # artifact into the multi-window regime. Its next raw window
                # owns calls from the standard owned boundary onward.
                right_boundary_recovery_start = _RAW_WINDOW_OWNED_CHARS
            else:
                right_boundary_recovery_start = None
            try:
                full_views = tuple(
                    _window_view_with_markdown_context(full_view, len(context_prefix))
                    for full_view in security_views_for_window(
                        context_prefix + raw_window, finding_budget.check_runtime
                    )
                )
                if json_ownership is not None and json_ownership.decoded is not None:
                    full_views += json_ownership.decoded.window_views(
                        raw_start,
                        raw_end,
                        finding_budget.check_runtime,
                        right_context=_WINDOW_OVERLAP_CHARS,
                    )
            except _StaticResourceLimitError as exc:
                return (
                    reconciled_prefix(),
                    exc.reason,
                    exc.metrics,
                )
            across_security_views = len(full_views) > 1
            for full_view in full_views:
                full_view = _with_fixed_right_boundary(
                    full_view,
                    (
                        full_view.right_boundary_is_fixed
                        if full_view.name.startswith("json-decoded-")
                        else outer_right_boundary_is_fixed
                    ),
                    right_boundary_recovery_start,
                )
                try:
                    for module in modules_for_windows:
                        exhaustion_hook = getattr(
                            module,
                            "has_bounded_parse_exhaustion",
                            None,
                        )
                        if (
                            callable(exhaustion_hook)
                            and full_view.name != "raw"
                            and not full_view.name.startswith("json-decoded-")
                        ):
                            finding_budget.check_runtime()
                            module_file_type = (
                                parser_file_type
                                if _oms_projected
                                else _effective_module_file_type(
                                    path, module, python_source=python_source
                                )
                            )
                            bounded_parse_limited = bounded_parse_limited or bool(
                                _bounded_parser_incomplete(
                                    module,
                                    full_view,
                                    finding_budget.check_runtime,
                                    file_type=module_file_type,
                                    # A fragment cannot prove surrounding HTML,
                                    # container, or inline delimiter ownership.
                                    complete_context=whole_artifact_window,
                                    source_start=raw_start,
                                    diagnostics=parser_diagnostics,
                                    path=path,
                                    python_import_bounds=python_import_bounds,
                                    prepared_analysis=parser_analyses.get(id(module)),
                                )
                            )
                except _StaticResourceLimitError as exc:
                    return (
                        reconciled_prefix(),
                        exc.reason,
                        exc.metrics,
                    )
                for view in _bounded_view_slices(full_view):
                    try:
                        finding_budget.check_runtime()
                        view_budget = _FindingBudget(
                            max_findings=max(0, max_findings),
                            started_at=started_at,
                            deadline=deadline,
                            clock=finding_budget.clock,
                            parent=_parent_budget,
                        )
                        view_findings, resource_limit = _scan_view_windows(
                            path,
                            view,
                            modules_for_windows,
                            view_budget,
                            None,
                            python_source=python_source,
                            source_text=raw_window,
                            prepared_analyses=prepared_analyses,
                            source_view=(
                                _absolute_source_view(view, source_start=raw_start)
                                if prepared_analyses
                                else None
                            ),
                        )
                    except _StaticResourceLimitError as exc:
                        return (
                            reconciled_prefix(),
                            exc.reason,
                            exc.metrics,
                        )
                    owned_findings: list[Finding] = []
                    for finding in view_findings:
                        source_start = finding.evidence.get(_SOURCE_START_EVIDENCE)
                        if isinstance(source_start, int):
                            starts_in_owned_range = (
                                owned_source_start <= source_start < owned_source_end
                            )
                            source_end = finding.evidence.get(_SOURCE_END_EVIDENCE)
                            # A match starting in the left overlap normally belongs
                            # to the preceding window. If its exact end lies past
                            # that window's right edge, however, this is the first
                            # window capable of observing the complete occurrence.
                            first_discoverable_in_this_window = (
                                source_start < owned_source_start
                                and isinstance(source_end, int)
                                and source_end > owned_source_start + _WINDOW_OVERLAP_CHARS
                            )
                            if not starts_in_owned_range and not first_discoverable_in_this_window:
                                alternate_start = finding.evidence.get(
                                    _SOURCE_ALTERNATE_START_EVIDENCE
                                )
                                if not (
                                    isinstance(alternate_start, int)
                                    and owned_source_start <= alternate_start < owned_source_end
                                ):
                                    continue
                                finding.evidence[_SOURCE_START_EVIDENCE] = alternate_start
                                finding.evidence[_SOURCE_ALTERNATE_START_EVIDENCE] = source_start
                                alternate_matched_text = finding.evidence.pop(
                                    _ALTERNATE_MATCHED_TEXT_EVIDENCE,
                                    None,
                                )
                                if isinstance(alternate_matched_text, str):
                                    finding.matched_text = alternate_matched_text
                                    finding.finding = alternate_matched_text
                        owned_findings.append(finding)
                    view_findings = owned_findings
                    _restore_source_lines(
                        view_findings,
                        raw_window=raw_window,
                        window_line=1,
                        view=view,
                        window_start=raw_start,
                        source_line_starts=source_context.line_starts,
                    )
                    unique_limit = _extend_unique_findings(
                        findings,
                        seen_findings,
                        view_findings,
                        max_findings=max_findings,
                        coalesce=coalesce,
                    )
                    if unique_limit is not None:
                        if not defer_output_limit(
                            unique_limit,
                            across_security_views=across_security_views,
                        ):
                            return limited_result(unique_limit)
                    if resource_limit is not None:
                        if not defer_output_limit(
                            resource_limit,
                            across_security_views=across_security_views,
                            scan_incomplete=True,
                        ):
                            return limited_result(resource_limit)
                if full_view.name.startswith("json-decoded-"):
                    # Keep discovered encoded evidence before a completeness
                    # hook can reach the shared artifact deadline.
                    try:
                        for module in modules_for_windows:
                            if callable(getattr(module, "has_bounded_parse_exhaustion", None)):
                                bounded_parse_limited = (
                                    bounded_parse_limited
                                    or _bounded_parser_incomplete(
                                        module,
                                        full_view,
                                        finding_budget.check_runtime,
                                        file_type=(
                                            "json"
                                            if _oms_projected
                                            else _effective_module_file_type(
                                                path, module, python_source=python_source
                                            )
                                        ),
                                        complete_context=whole_artifact_window,
                                        source_start=raw_start,
                                        diagnostics=parser_diagnostics,
                                        path=path,
                                        python_import_bounds=python_import_bounds,
                                        prepared_analysis=parser_analyses.get(id(module)),
                                    )
                                )
                    except _StaticResourceLimitError as exc:
                        return limited_result(exc)
            if deferred_output_limit is not None and not defers_mixed_output_limit:
                # Alternate projections of this bounded raw window can expose
                # an earlier source occurrence than its raw view. Once every
                # projection has reconciled, enforce the cap before advancing
                # to another source window so retained evidence stays bounded.
                return limited_result(deferred_output_limit)
            if owned_end == len(content):
                break

        # Raw windows intentionally remain small, but a separator wider than
        # their overlap can split a lexical expression even though the
        # analyzer's own expression accepts that separator without a bound.
        # Scan only bounded neighborhoods of those runs.  This is additive:
        # raw findings win, padding-only auxiliary findings are discarded, and
        # all resource accounting remains on the same artifact budget.
        continuity_seen = {_continuity_finding_key(finding) for finding in findings}
        try:
            whitespace_modules = [
                module
                for module in modules_for_windows
                if _explicit_analysis_hook(
                    prepared_analyses.get(id(module)), "analyze_whitespace_continuity"
                )
                is not None
            ]
            if whitespace_modules:
                for projection in chain(
                    _whitespace_continuity_views(content, finding_budget),
                    _whitespace_continuity_views(
                        content, finding_budget, default_ignorables_as_separators=True
                    ),
                ):
                    for full_view in security_text_views(
                        projection.text,
                        check_runtime=finding_budget.check_runtime,
                    ):
                        named_view = SecurityTextView(
                            f"{projection.name}-{full_view.name}",
                            full_view.text,
                            full_view.source_offsets,
                        )
                        for view in _bounded_view_slices(named_view):
                            finding_budget.check_runtime()
                            source_view = _absolute_source_view(view, parent=projection)
                            view_budget = _FindingBudget(
                                max_findings=max(0, max_findings),
                                started_at=started_at,
                                deadline=deadline,
                                clock=finding_budget.clock,
                                parent=_parent_budget,
                            )
                            view_findings, resource_limit = _scan_view_windows(
                                path,
                                view,
                                whitespace_modules,
                                view_budget,
                                None,
                                python_source=python_source,
                                source_text=projection.text,
                                prepared_analyses=prepared_analyses,
                                source_view=source_view,
                                evidence_source_view=source_view,
                                analysis_method="analyze_whitespace_continuity",
                            )
                            _restore_source_lines(
                                view_findings,
                                raw_window=content,
                                window_line=1,
                                view=source_view,
                                source_line_starts=source_context.line_starts,
                            )
                            for finding in view_findings:
                                key = _continuity_finding_key(finding)
                                if key in continuity_seen:
                                    continue
                                continuity_seen.add(key)
                                unique_limit = _extend_unique_findings(
                                    findings,
                                    seen_findings,
                                    [finding],
                                    max_findings=max_findings,
                                )
                                if unique_limit is not None:
                                    return (
                                        findings[:max_findings],
                                        unique_limit.reason,
                                        unique_limit.metrics,
                                    )
                            if resource_limit is not None:
                                return (
                                    _deduplicate_view_findings(findings)[:max_findings],
                                    resource_limit.reason,
                                    resource_limit.metrics,
                                )
            for continuity in _continuity_views(
                content, finding_budget, include_source_offsets=bool(prepared_analyses)
            ):
                full_views = security_text_views(
                    continuity.view.text,
                    check_runtime=finding_budget.check_runtime,
                )
                across_security_views = len(full_views) > 1
                for full_view in full_views:
                    named_view = SecurityTextView(
                        name=f"continuity-{full_view.name}",
                        text=full_view.text,
                        source_offsets=full_view.source_offsets,
                        right_boundary_is_fixed=continuity.view.right_boundary_is_fixed,
                    )
                    for view in _bounded_view_slices(named_view):
                        finding_budget.check_runtime()
                        view_budget = _FindingBudget(
                            max_findings=max(0, max_findings),
                            started_at=started_at,
                            deadline=deadline,
                            clock=finding_budget.clock,
                            parent=_parent_budget,
                        )
                        view_findings, resource_limit = _scan_view_windows(
                            path,
                            view,
                            modules_for_windows,
                            view_budget,
                            None,
                            python_source=python_source,
                            source_text=continuity.view.text,
                            prepared_analyses=prepared_analyses,
                            source_view=(
                                _absolute_source_view(view, parent=continuity.view)
                                if prepared_analyses
                                else None
                            ),
                        )
                        _restore_source_lines(
                            view_findings,
                            raw_window=continuity.view.text,
                            window_line=1,
                            view=view,
                            start_source_offsets=continuity.source_offsets,
                        )
                        _restore_continuity_lines(
                            view_findings,
                            continuity.source_lines,
                        )
                        for finding in view_findings:
                            key = _continuity_finding_key(finding)
                            if finding.rule_id == "P9" or key in continuity_seen:
                                continue
                            continuity_seen.add(key)
                            unique_limit = _extend_unique_findings(
                                findings,
                                seen_findings,
                                [finding],
                                max_findings=max_findings,
                                coalesce=coalesce,
                            )
                            if unique_limit is not None:
                                if not defer_output_limit(
                                    unique_limit,
                                    across_security_views=across_security_views,
                                ):
                                    return limited_result(unique_limit)
                        if resource_limit is not None:
                            if not defer_output_limit(
                                resource_limit,
                                across_security_views=across_security_views,
                                scan_incomplete=True,
                            ):
                                return limited_result(resource_limit)
                if deferred_output_limit is not None and not defers_mixed_output_limit:
                    return limited_result(deferred_output_limit)
        except _StaticResourceLimitError as exc:
            return (
                reconciled_prefix(),
                exc.reason,
                exc.metrics,
            )

    deduplicated = reconciled_findings()
    if len(deduplicated) > max_findings:
        metrics = _StaticScanMetrics(
            {
                "observed_findings": len(deduplicated),
                "limit_findings": max_findings,
            }
        )
        metrics.fully_scanned_aggregate_overflow = not deferred_scan_incomplete
        return (
            deduplicated if not deferred_scan_incomplete else deduplicated[:max_findings],
            LedgerReason.OUTPUT_LIMIT,
            metrics,
        )
    if deferred_output_limit is not None:
        metrics = _StaticScanMetrics(deferred_output_limit.metrics)
        metrics.fully_scanned_aggregate_overflow = not deferred_scan_incomplete
        return (
            deduplicated,
            deferred_output_limit.reason,
            metrics,
        )
    if limited_source_offsets and not (python_syntax_error or bounded_parse_limited):
        try:
            capacity_span = json_quote_capacity_limit(
                content,
                finding_budget.check_runtime,
                containing_offset=limited_source_offsets[0],
            )
        except _StaticResourceLimitError as exc:
            return deduplicated, exc.reason, exc.metrics
        if capacity_span is not None:
            start, end = capacity_span
            return (
                deduplicated,
                LedgerReason.JSON_QUOTE_OWNERSHIP_LIMIT,
                {
                    "observed_characters": end - start,
                    "limit_characters": _MAX_JSON_QUOTE_CONTAINER_CHARS,
                    "source_start_offset": start,
                    "source_end_offset": end,
                },
            )
    return (
        deduplicated,
        (
            LedgerReason.SYNTAX_ERROR
            if python_syntax_error
            else LedgerReason.STATIC_PARSE_LIMIT
            if bounded_parse_limited
            else LedgerReason.OBFUSCATED_INSTRUCTION_TEXT
            if marker_projection_limited
            else None
        ),
        {},
    )


def _scan_all_views(
    path: str,
    content: str,
    pattern_modules: list,
    python_ast_cache_key: str | None,
    *,
    max_findings: int = MAX_FINDINGS_PER_ARTIFACT,
    timeout_seconds: float | None = None,
    started_at: float | None = None,
    python_ast: ParsedPythonFile | None = None,
    python_source: bool | None = None,
    python_import_bounds: PythonImportBounds | None = None,
) -> list[Finding]:
    findings, _, _ = _scan_all_views_detailed(
        path,
        content,
        pattern_modules,
        python_ast_cache_key,
        max_findings=max_findings,
        timeout_seconds=timeout_seconds,
        started_at=started_at,
        python_ast=python_ast,
        python_source=python_source,
        python_import_bounds=python_import_bounds,
    )
    return findings


def _privilege_candidates(content: str, findings: list[Finding]) -> list[Finding]:
    candidates = [f for f in findings if f.rule_id in {"PE5", "TM4"}]
    if not candidates or _infer_file_type(candidates[0].file) not in {"markdown", "text"}:
        return []
    return (
        candidates
        if all(
            marker in content
            for marker in ("--privileged", "--pid", "securityContext", "docker", "apiVersion")
        )
        else []
    )


def _postprocess_path_findings(
    content: str,
    pattern_modules: list,
    findings: list[Finding],
    *,
    python_ast: ParsedPythonFile | None = None,
    started_at: float | None = None,
    timeout_seconds: float | None = None,
    pattern_limits: list[_StaticResourceLimitError] | None = None,
) -> list[Finding]:
    """Let one analyzer family reconcile findings after every view has run."""
    if candidates := _privilege_candidates(content, findings):
        begin = time.monotonic() if started_at is None else started_at
        limit = (
            MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT if timeout_seconds is None else timeout_seconds
        )
        budget = _FindingBudget(len(findings), begin, begin + limit, time.monotonic)
        try:
            from skillspector.container_privilege import (
                PrivilegeInspectionLimitError,
                mark_privilege_evidence,
            )

            try:
                replacements = mark_privilege_evidence(
                    content,
                    candidates,
                    budget.check_runtime,
                    MAX_FILE_CHARS,
                    budget.deadline,
                )
                if replacements:
                    from skillspector.nodes.analyzers.static_patterns_privilege_escalation import (
                        confirmed_privileged_option,
                    )

                    lines = content.splitlines()
                    findings = [
                        confirmed_privileged_option(
                            f.file,
                            _infer_file_type(f.file),
                            lines,
                            f.start_line,
                            replacements[f.finding_id],
                        )
                        if f.finding_id in replacements
                        else f
                        for f in findings
                    ]
                budget.check_runtime()
            except PrivilegeInspectionLimitError as limit_error:
                if pattern_limits is not None:
                    pattern_limits.append(
                        _StaticResourceLimitError(
                            LedgerReason.STATIC_PARSE_LIMIT, limit_error.metrics
                        )
                    )
        except (ImportError, ValueError, RecursionError, OverflowError):
            if pattern_limits is not None:
                pattern_limits.insert(
                    0, _StaticResourceLimitError(LedgerReason.PRIVILEGE_PARSER_ERROR, {})
                )
        except TimeoutError:
            if pattern_limits is not None:
                pattern_limits.append(
                    _StaticResourceLimitError(
                        LedgerReason.RUNTIME_LIMIT, budget._runtime_metrics(time.monotonic())
                    )
                )
        except _StaticResourceLimitError as runtime_error:
            if pattern_limits is not None:
                pattern_limits.append(runtime_error)
    hook = (
        _explicit_module_hook(pattern_modules[0], "postprocess_path_findings")
        if pattern_modules
        else None
    )
    if not callable(hook):
        return findings
    uses_python_ast = bool(
        pattern_modules
        and _explicit_module_hook(pattern_modules[0], "POSTPROCESS_USES_PYTHON_AST") is True
    )
    uses_runtime_budget = bool(
        pattern_modules
        and _explicit_module_hook(pattern_modules[0], "POSTPROCESS_USES_RUNTIME_BUDGET") is True
    )
    kwargs: dict[str, object] = {}
    if uses_python_ast:
        kwargs["python_ast"] = python_ast
    if uses_runtime_budget:
        kwargs.update({"started_at": started_at, "timeout_seconds": timeout_seconds})
    token = _DEFERRED_PATTERN_LIMITS.set(pattern_limits)
    try:
        return cast(list[Finding], hook(content, findings, **kwargs))
    finally:
        _DEFERRED_PATTERN_LIMITS.reset(token)


def _cleanup_expired_path_findings(
    pattern_modules: list,
    findings: list[Finding],
) -> list[Finding]:
    """Run only a module's bounded private-evidence cleanup after a deadline."""
    hook = (
        _explicit_module_hook(pattern_modules[0], "cleanup_path_findings")
        if pattern_modules
        else None
    )
    if callable(hook):
        return cast(list[Finding], hook(findings))
    has_postprocessor = bool(
        pattern_modules
        and callable(_explicit_module_hook(pattern_modules[0], "postprocess_path_findings"))
    )
    # A module requiring postprocessing owns the contract that turns its private
    # intermediate findings into public objects. Without an explicit bounded
    # cleanup hook, dropping that partial prefix is safer than leaking it.
    return [] if has_postprocessor else findings


def run_static_patterns(
    state: Mapping[str, object],
    pattern_modules: list,
) -> list[Finding]:
    """
    Run one or more pattern modules over state components/file_cache.

    Test-only entry point: no production callers (no ledger channel, so
    image truncation only affects the scanned prefix). Production reads
    go through run_static_patterns_with_ledger, which records PARTIAL.

    For each path in state["components"], loads content from state["file_cache"],
    infers file_type, runs each module's analyze(content, path, file_type),
    converts all AnalyzerFindings to Finding via analyzer_finding_to_finding, returns combined list.
    """
    components = cast(list[str], state.get("components") or [])
    file_cache = cast(
        dict[str, str], state.get("local_file_cache") or state.get("file_cache") or {}
    )
    python_import_bounds = _python_import_bounds(state, components, file_cache)
    raw_file_cache = cast(Mapping[str, bytes] | None, state.get("raw_file_cache"))
    source_classifications = cast(
        Mapping[str, PythonSourceClassification | str] | None,
        state.get("python_source_classifications")
        if "python_source_classifications" in state
        else None,
    )
    source_classification_limitations = cast(
        Mapping[str, str], state.get("python_source_classification_limitations") or {}
    )
    needs_python_source = _requires_python_source_type(pattern_modules)
    python_ast_cache_key = cast(str | None, state.get("python_ast_cache_key"))
    container_paths = {
        str(metadata.get("path", ""))
        for metadata in cast(list[dict[str, object]], state.get("component_metadata") or [])
        if metadata.get("container_type") in {"zip", "docx", "xlsx", "pptx", "tar", "gzip"}
        and "!/" not in str(metadata.get("path", ""))
    }
    raw_inventory = state.get("artifact_inventory", [])
    source_cache = _CompleteSourceCache(
        file_cache,
        raw_file_cache,
        raw_inventory,
        components[0] if len(components) == 1 and state.get("inspection_ledger") == [] else None,
    )
    binary_paths = (
        {
            str(item.get("path", ""))
            for item in raw_inventory
            if isinstance(item, dict)
            and item.get("content_kind") == ContentKind.BINARY
            and not item.get("readable_binary")
        }
        if isinstance(raw_inventory, list)
        else set()
    )
    readable_binary_paths = (
        {
            str(item.get("path", ""))
            for item in raw_inventory
            if isinstance(item, dict) and item.get("readable_binary")
        }
        if isinstance(raw_inventory, list)
        else set()
    )
    findings: list[Finding] = []

    for path in components:
        if path in container_paths:
            continue
        content = file_cache.get(path)
        if content is None:
            logger.debug("Skipping %s: no content in file_cache", path)
            continue
        if needs_python_source and path in source_classification_limitations:
            continue
        is_image_text = False
        if path in binary_paths or (
            not raw_inventory
            and path not in readable_binary_paths
            and _is_binary_file(path, content)
        ):
            # Opaque binaries only expose stdlib-extracted image text; a
            # textless one keeps the existing skip. Readable binaries never
            # reach this branch: their bounded instruction projection scans
            # below. (No ledger here, so truncation only affects the scanned
            # prefix; the ledger variant records PARTIAL instead.)
            extracted, _ = _image_extracted_text(state, path)
            if not extracted:
                continue
            content = extracted
            is_image_text = True
        remaining = MAX_FINDINGS_PER_ANALYZER - len(findings)
        if remaining <= 0:
            break
        path_started_at = time.monotonic()
        shared_remaining = transitive_remaining_seconds(cast(SkillspectorState, state))
        if shared_remaining is not None and shared_remaining <= 0:
            break
        source_classification = PythonSourceClassification.NON_PYTHON
        if needs_python_source:
            source_classification = resolve_python_source_classification(
                path,
                content,
                source_classifications=source_classifications,
                raw_file_cache=raw_file_cache,
            )
            current_remaining = transitive_remaining_seconds(cast(SkillspectorState, state))
            if current_remaining is not None and current_remaining <= 0:
                break
        python_source = source_classification is not PythonSourceClassification.NON_PYTHON
        python_ast = _python_ast_for_path(
            path,
            content,
            pattern_modules,
            python_ast_cache_key,
            python_source=python_source,
        )
        path_limit = min(MAX_FINDINGS_PER_ARTIFACT, remaining)
        path_findings, resource_limit, resource_metrics = _scan_all_views_detailed(
            path,
            content,
            pattern_modules,
            python_ast_cache_key,
            max_findings=path_limit,
            timeout_seconds=shared_remaining,
            started_at=path_started_at,
            python_ast=python_ast,
            source_classification=source_classification,
            readable_binary=path in readable_binary_paths,
            source_cache=source_cache,
            python_import_bounds=python_import_bounds,
        )
        runtime_limit = MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT
        if shared_remaining is not None:
            runtime_limit = min(runtime_limit, max(0.0, shared_remaining))
        expired = (
            resource_limit is LedgerReason.RUNTIME_LIMIT
            or time.monotonic() - path_started_at >= runtime_limit
        )
        pattern_limits = list(getattr(resource_metrics, "pattern_limits", ()))
        if expired:
            path_findings = _cleanup_expired_path_findings(pattern_modules, path_findings)
        else:
            path_findings = _postprocess_path_findings(
                content,
                pattern_modules,
                path_findings,
                python_ast=python_ast,
                started_at=path_started_at,
                timeout_seconds=runtime_limit,
                pattern_limits=pattern_limits,
            )
            if time.monotonic() - path_started_at >= runtime_limit:
                path_findings = _cleanup_expired_path_findings(
                    pattern_modules,
                    path_findings,
                )
        if is_image_text:
            _tag_image_text_findings(path_findings)
        findings.extend(path_findings[:path_limit])

    return findings


def run_static_patterns_with_ledger(
    state: Mapping[str, object],
    pattern_modules: list,
) -> AnalyzerNodeResponse:
    """Run one static analyzer and account for every planned file work item."""
    analyzer_id = str(getattr(pattern_modules[0], "ANALYZER_ID", "static_patterns"))
    components = cast(list[str], state.get("components") or [])
    file_cache = cast(
        dict[str, str], state.get("local_file_cache") or state.get("file_cache") or {}
    )
    python_import_bounds = _python_import_bounds(state, components, file_cache)
    raw_file_cache = cast(Mapping[str, bytes] | None, state.get("raw_file_cache"))
    source_classifications = cast(
        Mapping[str, PythonSourceClassification | str] | None,
        state.get("python_source_classifications")
        if "python_source_classifications" in state
        else None,
    )
    source_classification_limitations = cast(
        Mapping[str, str], state.get("python_source_classification_limitations") or {}
    )
    source_decode_failures = cast(
        Mapping[str, str], state.get("python_source_decode_failures") or {}
    )
    needs_python_source = _requires_python_source_type(pattern_modules)
    python_ast_cache_key = cast(str | None, state.get("python_ast_cache_key"))
    container_paths = {
        str(metadata.get("path", ""))
        for metadata in cast(list[dict[str, object]], state.get("component_metadata") or [])
        if metadata.get("container_type") in {"zip", "docx", "xlsx", "pptx", "tar", "gzip"}
        and "!/" not in str(metadata.get("path", ""))
    }
    findings: list[Finding] = []
    events: list[InspectionLedgerEvent] = []
    notices: list[dict[str, object]] = []
    raw_inventory = state.get("artifact_inventory", [])
    source_cache = _CompleteSourceCache(
        file_cache,
        raw_file_cache,
        raw_inventory,
        components[0] if len(components) == 1 and state.get("inspection_ledger") == [] else None,
    )
    inventory: dict[str, dict[str, object]] = (
        {str(item.get("path", "")): item for item in raw_inventory if isinstance(item, dict)}
        if isinstance(raw_inventory, list)
        else {}
    )
    container_paths.update(
        path for path, artifact in inventory.items() if "inspected_members" in artifact
    )
    raw_aggregate_limited = state.get("image_text_aggregate_limited_paths", [])
    aggregate_limited_paths = (
        {str(path) for path in raw_aggregate_limited}
        if isinstance(raw_aggregate_limited, (list, tuple, set))
        else set()
    )
    raw_image_runtime_limited = state.get("image_text_runtime_limited_paths", [])
    image_runtime_limited_paths = (
        {str(path) for path in raw_image_runtime_limited}
        if isinstance(raw_image_runtime_limited, (list, tuple, set))
        else set()
    )

    for path in components:
        if path in container_paths:
            event = ledger_event(
                outcome=LedgerOutcome.COMPLETED,
                phase="static",
                analyzer_id=analyzer_id,
                path=path,
            )
        else:
            artifact = inventory.get(path, {})
        # Route stdlib-extracted image text through the same scan below;
        # textless images keep the existing skip accounting.
        image_scan_content: str | None = None
        image_scan_truncated = False
        image_cache_miss = False
        image_aggregate_limited = path in aggregate_limited_paths
        if path not in container_paths and artifact.get("content_kind") == ContentKind.BINARY:
            image_scan_content, image_scan_truncated = _image_extracted_text(state, path)
            if not image_scan_content:
                image_scan_content = None
            if image_scan_content is None and not image_scan_truncated:
                text_cache = state.get("image_text_cache")
                raw_cache = state.get("raw_file_cache")
                raw = raw_cache.get(path) if isinstance(raw_cache, dict) else None
                image_cache_miss = (
                    isinstance(text_cache, dict)
                    and path not in text_cache
                    and isinstance(raw, bytes)
                    and has_image_magic(raw)
                )
        inline_scan_content: str | None = None
        inline_scan_truncated = False
        inline_scan_reason: LedgerReason | None = None
        inline_cache = state.get("image_inline_text_cache")
        inline_entry = (
            _coerce_image_text_entry(inline_cache.get(path))
            if isinstance(inline_cache, dict)
            else None
        )
        if inline_entry is not None:
            inline_scan_content, inline_scan_truncated, inline_scan_reason = inline_entry
            if not inline_scan_content and not inline_scan_truncated:
                inline_scan_content = None
        if path not in container_paths and path in source_classification_limitations:
            event = ledger_event(
                outcome=LedgerOutcome.PARTIAL,
                phase="static",
                analyzer_id=analyzer_id,
                path=path,
                reason=LedgerReason.RUNTIME_LIMIT,
            )
        elif path not in container_paths and path in source_decode_failures:
            event = ledger_event(
                outcome=LedgerOutcome.PARTIAL,
                phase="static",
                analyzer_id=analyzer_id,
                path=path,
                reason=LedgerReason.PYTHON_SOURCE_DECODE_ERROR,
            )
        elif path not in container_paths and artifact.get("content_kind") == ContentKind.OPAQUE:
            event = ledger_event(
                outcome=(
                    LedgerOutcome.FAILED
                    if artifact.get("disposition") == "failed"
                    else LedgerOutcome.PARTIAL
                ),
                phase="static",
                analyzer_id=analyzer_id,
                path=path,
                reason=LedgerReason.OPAQUE_CONTENT,
            )
        elif (
            path not in container_paths
            and artifact.get("content_kind") == ContentKind.BINARY
            and image_scan_content is None
            and not artifact.get("readable_binary")
        ):
            # Readable binaries fall through to the projection scan below;
            # only opaque binaries stay on the scope branch.
            if image_cache_miss:
                event = ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    phase="static",
                    analyzer_id=analyzer_id,
                    path=path,
                    reason=LedgerReason.RUNTIME_LIMIT,
                )
            elif image_scan_truncated:
                event = ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    phase="static",
                    analyzer_id=analyzer_id,
                    path=path,
                    reason=(
                        LedgerReason.RUNTIME_LIMIT
                        if path in image_runtime_limited_paths
                        else LedgerReason.SIZE_LIMIT
                    ),
                )
            else:
                referenced = bool(artifact.get("referenced"))
                event = ledger_event(
                    outcome=LedgerOutcome.PARTIAL if referenced else LedgerOutcome.OUT_OF_SCOPE,
                    record_type=(
                        LedgerRecordType.WORK_ITEM
                        if referenced
                        else LedgerRecordType.SCOPE_BOUNDARY
                    ),
                    phase="static",
                    analyzer_id=analyzer_id,
                    path=path,
                    reason=(
                        LedgerReason.OPAQUE_CONTENT if referenced else LedgerReason.BINARY_CONTENT
                    ),
                )
        elif path not in container_paths:
            readable_binary = bool(artifact.get("readable_binary"))
            content = (
                file_cache.get(path)
                if readable_binary
                else image_scan_content
                if image_scan_content is not None
                else file_cache.get(path)
            )
            if content is None:
                event = ledger_event(
                    outcome=LedgerOutcome.FAILED,
                    phase="static",
                    analyzer_id=analyzer_id,
                    path=path,
                    reason=LedgerReason.MISSING_FILE_CACHE,
                )
            elif len(findings) >= MAX_FINDINGS_PER_ANALYZER:
                event = ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    phase="static",
                    analyzer_id=analyzer_id,
                    path=path,
                    reason=LedgerReason.OUTPUT_LIMIT,
                    observed_findings=len(findings),
                    limit_findings=MAX_FINDINGS_PER_ANALYZER,
                )
            else:
                remaining = MAX_FINDINGS_PER_ANALYZER - len(findings)
                path_started_at = time.monotonic()
                shared_remaining = transitive_remaining_seconds(cast(SkillspectorState, state))
                path_findings: list[Finding] = []
                resource_limit: LedgerReason | None
                resource_metrics: dict[str, int | float]
                pattern_limits: list[_StaticResourceLimitError] = []
                path_parser_diagnostic: StaticParserDiagnostic | None = None
                source_classification: PythonSourceClassification | None = None
                fully_scanned_aggregate_overflow = False
                postprocessed = False
                if shared_remaining is not None and shared_remaining <= 0:
                    path_findings = []
                    resource_limit = LedgerReason.RUNTIME_LIMIT
                    resource_metrics = {
                        "observed_seconds": 0.0,
                        "limit_seconds": 0.0,
                    }
                else:
                    try:
                        python_source = False
                        if needs_python_source:
                            source_classification = resolve_python_source_classification(
                                path,
                                content,
                                source_classifications=source_classifications,
                                raw_file_cache=raw_file_cache,
                            )
                            python_source = (
                                source_classification is not PythonSourceClassification.NON_PYTHON
                            )
                            current_remaining = transitive_remaining_seconds(
                                cast(SkillspectorState, state)
                            )
                            if current_remaining is not None and current_remaining <= 0:
                                raise _StaticResourceLimitError(
                                    LedgerReason.RUNTIME_LIMIT,
                                    {
                                        "observed_seconds": max(
                                            0.0, time.monotonic() - path_started_at
                                        ),
                                        "limit_seconds": max(0.0, shared_remaining or 0.0),
                                    },
                                )
                        python_ast = _python_ast_for_path(
                            path,
                            content,
                            pattern_modules,
                            python_ast_cache_key,
                            python_source=python_source,
                        )
                        path_limit = min(MAX_FINDINGS_PER_ARTIFACT, remaining)
                        path_findings, resource_limit, resource_metrics = _scan_all_views_detailed(
                            path,
                            content,
                            pattern_modules,
                            python_ast_cache_key,
                            max_findings=path_limit,
                            timeout_seconds=shared_remaining,
                            started_at=path_started_at,
                            python_ast=python_ast,
                            source_classification=source_classification
                            or PythonSourceClassification.NON_PYTHON,
                            readable_binary=readable_binary,
                            source_cache=source_cache,
                            python_import_bounds=python_import_bounds,
                        )
                        path_parser_diagnostic = getattr(
                            resource_metrics, "parser_diagnostic", None
                        )
                        pattern_limits = list(getattr(resource_metrics, "pattern_limits", ()))
                        notice_spans = getattr(resource_metrics, "inspection_notices", ())
                        notice_lines = logical_line_starts(content) if notice_spans else []
                        for start, end in notice_spans:
                            if len(notices) >= MAX_FINDING_OUTPUT_RECORDS:
                                break
                            if not 0 <= start < end <= len(content):
                                continue
                            notices.append(
                                {
                                    "reason_code": UNSUPPORTED_PROSE_COMMAND_PATTERN,
                                    "message": UNSUPPORTED_PROSE_COMMAND_NOTICE,
                                    "phase": "documentation",
                                    "path": path,
                                    "start_line": bisect_right(notice_lines, start),
                                    "end_line": bisect_right(notice_lines, end - 1),
                                    "source_start_offset": start,
                                    "source_end_offset": end,
                                }
                            )
                        fully_scanned_aggregate_overflow = bool(
                            resource_limit is LedgerReason.OUTPUT_LIMIT
                            and getattr(
                                resource_metrics,
                                "fully_scanned_aggregate_overflow",
                                False,
                            )
                        )
                        has_postprocessor = bool(
                            pattern_modules
                            and callable(
                                _explicit_module_hook(
                                    pattern_modules[0],
                                    "postprocess_path_findings",
                                )
                            )
                        )
                        runtime_limit = MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT
                        if shared_remaining is not None:
                            runtime_limit = min(runtime_limit, max(0.0, shared_remaining))
                        observed_seconds = (
                            float(resource_metrics.get("observed_seconds", 0.0))
                            if resource_limit is LedgerReason.RUNTIME_LIMIT
                            else max(0.0, time.monotonic() - path_started_at)
                        )
                        expired = (
                            resource_limit is LedgerReason.RUNTIME_LIMIT
                            or observed_seconds >= runtime_limit
                        )
                        if expired:
                            if resource_limit is not LedgerReason.RUNTIME_LIMIT:
                                resource_metrics = {
                                    "observed_seconds": observed_seconds,
                                    "limit_seconds": runtime_limit,
                                }
                            resource_limit = LedgerReason.RUNTIME_LIMIT
                            path_findings = _cleanup_expired_path_findings(
                                pattern_modules,
                                path_findings,
                            )
                        elif has_postprocessor or _privilege_candidates(content, path_findings):
                            path_findings = _postprocess_path_findings(
                                content,
                                pattern_modules,
                                path_findings,
                                python_ast=python_ast,
                                started_at=path_started_at,
                                timeout_seconds=runtime_limit,
                                pattern_limits=pattern_limits,
                            )
                            postprocessed = True
                            observed_seconds = max(0.0, time.monotonic() - path_started_at)
                            if observed_seconds >= runtime_limit:
                                resource_limit = LedgerReason.RUNTIME_LIMIT
                                resource_metrics = {
                                    "observed_seconds": observed_seconds,
                                    "limit_seconds": runtime_limit,
                                }
                                path_findings = _cleanup_expired_path_findings(
                                    pattern_modules,
                                    path_findings,
                                )
                        if len(path_findings) > path_limit:
                            postprocessed_count = len(path_findings)
                            path_findings = path_findings[:path_limit]
                            if resource_limit is not LedgerReason.RUNTIME_LIMIT:
                                if remaining < MAX_FINDINGS_PER_ARTIFACT:
                                    observed_findings = len(findings) + postprocessed_count
                                    limit_findings = MAX_FINDINGS_PER_ANALYZER
                                else:
                                    observed_findings = postprocessed_count
                                    limit_findings = MAX_FINDINGS_PER_ARTIFACT
                                if resource_limit is LedgerReason.OUTPUT_LIMIT:
                                    observed_findings = max(
                                        observed_findings,
                                        int(resource_metrics.get("observed_findings", 0)),
                                    )
                                resource_limit = LedgerReason.OUTPUT_LIMIT
                                resource_metrics = {
                                    "observed_findings": observed_findings,
                                    "limit_findings": limit_findings,
                                }
                        elif (
                            postprocessed
                            and fully_scanned_aggregate_overflow
                            and resource_limit is LedgerReason.OUTPUT_LIMIT
                        ):
                            resource_limit = None
                            resource_metrics = {}
                        if resource_limit is None and pattern_limits:
                            resource_limit = pattern_limits[0].reason
                            resource_metrics = pattern_limits[0].metrics
                    except _StaticResourceLimitError as exc:
                        path_findings = _cleanup_expired_path_findings(
                            pattern_modules, path_findings
                        )
                        resource_limit = exc.reason
                        resource_metrics = exc.metrics
                        path_parser_diagnostic = path_parser_diagnostic or getattr(
                            exc.metrics, "parser_diagnostic", None
                        )
                    except Exception as exc:
                        logger.warning("%s: scan error on %s: %s", analyzer_id, path, exc)
                        event = ledger_event(
                            outcome=LedgerOutcome.FAILED,
                            phase="static",
                            analyzer_id=analyzer_id,
                            path=path,
                            reason=LedgerReason.ANALYZER_RUNTIME_ERROR,
                            error_class=type(exc).__name__,
                            parser_diagnostic=_public_parser_diagnostic(
                                content, path_parser_diagnostic
                            ),
                        )
                        events.append(event)
                        continue
                if len(path_findings) > remaining:
                    resource_metrics = {
                        "observed_findings": len(findings) + len(path_findings),
                        "limit_findings": MAX_FINDINGS_PER_ANALYZER,
                    }
                    path_findings = path_findings[:remaining]
                    resource_limit = LedgerReason.OUTPUT_LIMIT
                if (
                    pattern_limits
                    and pattern_limits[0].reason is LedgerReason.PRIVILEGE_PARSER_ERROR
                ):
                    resource_limit = LedgerReason.PRIVILEGE_PARSER_ERROR
                findings.extend(path_findings)
                inline_error_class: str | None = None
                if image_scan_content is not None and not readable_binary:
                    _tag_image_text_findings(path_findings)
                if image_scan_content is not None and readable_binary:
                    image_budget = MAX_FINDINGS_PER_ANALYZER - len(findings)
                    image_remaining = transitive_remaining_seconds(cast(SkillspectorState, state))
                    try:
                        if image_budget <= 0 or (
                            image_remaining is not None and image_remaining <= 0
                        ):
                            image_limit = (
                                LedgerReason.OUTPUT_LIMIT
                                if image_budget <= 0
                                else LedgerReason.RUNTIME_LIMIT
                            )
                            image_metrics: dict[str, int | float] = {}
                            image_findings: list[Finding] = []
                        else:
                            image_findings, image_limit, image_metrics = _scan_all_views_detailed(
                                path,
                                image_scan_content,
                                pattern_modules,
                                python_ast_cache_key,
                                max_findings=min(MAX_FINDINGS_PER_ARTIFACT, image_budget),
                                timeout_seconds=image_remaining,
                                started_at=time.monotonic(),
                                python_ast=None,
                            )
                        _tag_image_text_findings(image_findings)
                        findings.extend(image_findings)
                        path_findings.extend(image_findings)
                        if image_limit is not None and resource_limit is None:
                            resource_limit = image_limit
                            resource_metrics = image_metrics
                    except Exception as exc:
                        logger.warning(
                            "%s: image metadata scan error on %s: %s",
                            analyzer_id,
                            path,
                            exc,
                        )
                        inline_error_class = type(exc).__name__
                # Inline data:-URI text folds into this row: a second row would
                # share the SKILL.md work id and fail ledger accounting, so
                # the inline outcome merges here (PARTIAL if either side is
                # partial, emitted ids from both) and no inline row is added.
                size_content = content
                # A decode failure has no text to scan but still loses a
                # layer, so its reason must fold into this row too.
                inline_reason: LedgerReason | None = inline_scan_reason
                inline_metrics: dict[str, object] = {}
                if inline_scan_content is not None:
                    inline_budget = MAX_FINDINGS_PER_ANALYZER - len(findings)
                    inline_remaining = transitive_remaining_seconds(cast(SkillspectorState, state))
                    try:
                        if inline_budget <= 0 or (
                            inline_remaining is not None and inline_remaining <= 0
                        ):
                            inline_reason = (
                                LedgerReason.OUTPUT_LIMIT
                                if inline_budget <= 0
                                else LedgerReason.RUNTIME_LIMIT
                            )
                        else:
                            if inline_scan_content:
                                inline_findings, inline_limit, inline_metrics = (
                                    _scan_all_views_detailed(
                                        path,
                                        inline_scan_content,
                                        pattern_modules,
                                        python_ast_cache_key,
                                        max_findings=inline_budget,
                                        timeout_seconds=inline_remaining,
                                        started_at=time.monotonic(),
                                        python_ast=None,
                                    )
                                )
                            else:
                                inline_findings, inline_limit, inline_metrics = [], None, {}
                            _tag_image_text_findings(inline_findings)
                            findings.extend(inline_findings)
                            path_findings.extend(inline_findings)
                            inline_reason = (
                                inline_limit
                                or inline_scan_reason
                                or (LedgerReason.SIZE_LIMIT if inline_scan_truncated else None)
                            )
                    except Exception as exc:
                        logger.warning(
                            "%s: inline image-text scan error on %s: %s",
                            analyzer_id,
                            path,
                            exc,
                        )
                        inline_error_class = type(exc).__name__
                if inline_reason is not None and resource_limit is None:
                    resource_limit = inline_reason
                    resource_metrics = inline_metrics
                    if inline_scan_content is not None:
                        size_content = inline_scan_content
                # An inline-scan error folds as PARTIAL, never FAILED: a
                # FAILED row cannot carry emitted ids (ledger_event raises),
                # which would nuke the whole analyzer on a real finding.
                if inline_error_class is not None:
                    resource_limit = LedgerReason.ANALYZER_RUNTIME_ERROR
                    resource_metrics = {}
                oversized_python = (
                    source_classification is not None
                    and source_classification is not PythonSourceClassification.NON_PYTHON
                    and len(content) > MAX_FILE_CHARS
                    and _requires_python_ast(pattern_modules)
                )
                ambiguous_python = (
                    source_classification is PythonSourceClassification.AMBIGUOUS
                    and needs_python_source
                )
                # Reconciliation can clear an aggregate OUTPUT_LIMIT after
                # coalescing findings; it cannot resolve an earlier parser gap.
                partial = (
                    resource_limit is not None
                    or image_scan_truncated
                    or oversized_python
                    or ambiguous_python
                    or path_parser_diagnostic is not None
                )
                partial_reason = (
                    resource_limit
                    or (
                        LedgerReason.RUNTIME_LIMIT
                        if path in image_runtime_limited_paths
                        else LedgerReason.SIZE_LIMIT
                        if oversized_python or image_scan_truncated
                        else None
                    )
                    or (
                        LedgerReason.STATIC_PARSE_LIMIT
                        if path_parser_diagnostic is not None
                        else None
                    )
                    or LedgerReason.PYTHON_SOURCE_AMBIGUOUS
                )
                observed_characters = (
                    int(resource_metrics["observed_characters"])
                    if "observed_characters" in resource_metrics
                    else len(size_content)
                    if partial_reason is LedgerReason.SIZE_LIMIT and not image_aggregate_limited
                    else None
                )
                limit_characters = (
                    int(resource_metrics["limit_characters"])
                    if "limit_characters" in resource_metrics
                    else (
                        MAX_IMAGE_TEXT_CHARS
                        if image_scan_content is not None or inline_scan_content is not None
                        else MAX_FILE_CHARS
                    )
                    if partial_reason is LedgerReason.SIZE_LIMIT and not image_aggregate_limited
                    else None
                )
                event = ledger_event(
                    outcome=LedgerOutcome.PARTIAL if partial else LedgerOutcome.COMPLETED,
                    phase="static",
                    analyzer_id=analyzer_id,
                    path=path,
                    reason=partial_reason if partial else None,
                    error_class=inline_error_class,
                    emitted_finding_ids=[finding.finding_id for finding in path_findings],
                    parser_diagnostic=_public_parser_diagnostic(content, path_parser_diagnostic),
                    observed_characters=observed_characters,
                    limit_characters=limit_characters,
                    observed_findings=(
                        int(resource_metrics["observed_findings"])
                        if partial_reason is LedgerReason.OUTPUT_LIMIT
                        and "observed_findings" in resource_metrics
                        else None
                    ),
                    limit_findings=(
                        int(resource_metrics["limit_findings"])
                        if partial_reason is LedgerReason.OUTPUT_LIMIT
                        and "limit_findings" in resource_metrics
                        else None
                    ),
                    observed_seconds=(
                        float(resource_metrics.get("observed_seconds", 0.0))
                        if partial_reason is LedgerReason.RUNTIME_LIMIT
                        and path not in image_runtime_limited_paths
                        else None
                    ),
                    limit_seconds=(
                        float(
                            resource_metrics.get(
                                "limit_seconds", MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT
                            )
                        )
                        if partial_reason is LedgerReason.RUNTIME_LIMIT
                        and path not in image_runtime_limited_paths
                        else None
                    ),
                )
                if partial_reason is LedgerReason.JSON_QUOTE_OWNERSHIP_LIMIT:
                    # Keep the file-level work identity; the diagnostic span is
                    # not a separately planned inspection range. Finalization
                    # projects these numeric facts into a safe public message.
                    event["source_start_offset"] = int(resource_metrics["source_start_offset"])
                    event["source_end_offset"] = int(resource_metrics["source_end_offset"])
        events.append(event)

    return {
        "findings": findings,
        "inspection_ledger": events,
        "inspection_notices": notices,
        "analyzer_status_events": [analyzer_status_for_events(analyzer_id, events)],
    }
