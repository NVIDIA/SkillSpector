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

"""Static patterns: supply chain (SC1–SC10) and trigger analysis (TR1–TR3).

SC1–SC3: regex-based pattern matching (original implementation).
SC4: Known vulnerable dependencies — OSV lookup with static fallback.
SC5: Abandoned dependencies — flags known-abandoned or archived packages.
SC6: Typosquatting — flags package names similar to popular packages.
SC7: Untrusted container image — flags image signature / registry-verification bypass.
SC8: Shipped Python bytecode — flags __pycache__/ and *.pyc/*.pyo that discovery skips.
SC11: Shipped symlink/junction — flags links that discovery refuses to follow, so the
      linked content is unscanned and an approved file operation on the link path can
      reach a target outside the bundle (SymJack / GhostApproval, CWE-59 + CWE-451).
SC9: Concealed executable artifact — flags executables nested in document or hidden artifacts.
SC10: Dependency source redirection — flags noncanonical package registries and indexes.
TR1–TR3: Trigger analysis — flags overly broad, shadowing, or baiting triggers.

Node and analyze() in one module.
"""

from __future__ import annotations

import ast
import base64
import codecs
import errno
import functools
import io
import json
import os
import posixpath
import re
import shlex
import stat
import sys
import time
import tomllib
from bisect import bisect_right
from collections import ChainMap
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Protocol
from urllib.parse import urlparse

from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from skillspector.dependency_sources import (
    DependencySourceLimitation,
    analyze_dependency_sources_detailed,
)
from skillspector.inspection_ledger import (
    MAX_FINDING_OUTPUT_RECORDS,
    LedgerOutcome,
    LedgerReason,
    LedgerRecordType,
    analyzer_status_for_events,
    ledger_event,
)
from skillspector.logging_config import get_logger
from skillspector.models import AnalyzerFinding, Finding, Location, Severity
from skillspector.nodes.analyzers import sc11_windows
from skillspector.state import (
    MAX_WORKFLOW_SECONDS,
    AnalyzerNodeResponse,
    SkillspectorState,
    transitive_note_truncation,
    transitive_remaining_seconds,
)

from . import static_runner
from .common import (
    LOGICAL_LINE_BREAK,
    get_context_from_lines,
    get_line_number,
    logical_line_starts,
)
from .osv_client import (
    ECOSYSTEM_NPM,
    ECOSYSTEM_PYPI,
    OsvQueryBudget,
    OsvQueryLimitation,
    QueryBatchResults,
    VulnResult,
    query_batch,
    was_osv_reachable,
)
from .pattern_defaults import PatternCategory
from .static_patterns_tool_misuse import (
    _ROOT_GLOB_COMMAND_CHARS,
    _bounded_shell_tokens,
    _markdown_shell_text,
    _skip_backtick_substitution,
    _skip_command_substitution,
)
from .static_runner import analyzer_finding_to_finding

logger = get_logger(__name__)

ANALYZER_ID = "static_patterns_supply_chain"
# SC2 literal-XOR decoding and SC3 key on file_type, so Python executed via a
# shebang (extensionless, .md, ...) must receive "python" rather than its suffix.
USES_PYTHON_SOURCE_TYPE = True
USES_RUNTIME_CHECK = True

# Dependency work is supplemental to the canonical text scan and therefore
# needs its own aggregate ceilings.  These apply across every manifest in a
# bundle, not independently per file.
MAX_DEPENDENCY_FILES_PER_SCAN = 64
MAX_DEPENDENCY_PACKAGES_PER_FILE = 256
MAX_DEPENDENCY_PACKAGES_PER_SCAN = 1_024
MAX_DEPENDENCY_FINDINGS_PER_FILE = 512
MAX_DEPENDENCY_FINDINGS_PER_SCAN = 2_048
MAX_DEPENDENCY_ANALYSIS_SECONDS = 30.0
MAX_DEPENDENCY_NAME_CHARS = 256
MAX_DEPENDENCY_VERSION_CHARS = 128
MAX_DEPENDENCY_SPEC_CHARS = 4_096

# ---------------------------------------------------------------------------
# SC1–SC3: Original regex-based patterns
# ---------------------------------------------------------------------------

SC1_CODE_PATTERNS = [
    (r"^[a-zA-Z][a-zA-Z0-9_-]*\s*$", 0.6),
    (r"^[a-zA-Z][a-zA-Z0-9_-]*\s*>=\s*[\d.]+\s*$", 0.5),
    (r"^[a-zA-Z][a-zA-Z0-9_-]*\s*==\s*\*\s*$", 0.7),
    (r'"[^"]+"\s*:\s*"(?:\*|latest)"', 0.7),
    (r'"[^"]+"\s*:\s*"\^[\d.]+"', 0.4),
]
SC1_PROSE_PATTERNS = [
    (
        r"install\s+(?:the\s+)?latest\s+(?:version\s+)?(?:of\s+)?(?:all\s+)?(?:packages?|dependencies)",
        0.6,
    ),
    (r"(?:don't|do\s+not)\s+(?:pin|lock|specify)\s+(?:package\s+)?versions?", 0.7),
]
SC1_PATTERNS = SC1_CODE_PATTERNS + SC1_PROSE_PATTERNS
SC2_CODE_PATTERNS = [
    (r"curl\s+[^|]*\|\s*(?:sudo\s+)?(?:ba)?sh", 0.9),
    (r"wget\s+[^|]*\|\s*(?:sudo\s+)?(?:ba)?sh", 0.9),
    (r"curl\s+[^|]*\|\s*(?:sudo\s+)?(?:python|python3|node|ruby|perl)", 0.9),
    (r"wget\s+[^|]*\|\s*(?:sudo\s+)?(?:python|python3|node|ruby|perl)", 0.9),
    (r"curl\s+[^&]*-o\s+\S+\s*&&\s*(?:sudo\s+)?(?:ba)?sh", 0.8),
    (r"wget\s+[^&]*-O\s+\S+\s*&&\s*(?:sudo\s+)?(?:ba)?sh", 0.8),
    (r"exec\s*\(\s*(?:urllib|requests|httpx)\.[^)]+\.(?:read|text|content)", 0.95),
    (r"eval\s*\(\s*(?:urllib|requests|httpx)\.[^)]+\.(?:read|text|content)", 0.95),
    (r"eval\s*\(\s*(?:await\s+)?fetch\s*\(", 0.9),
    (r"new\s+Function\s*\([^)]*fetch\s*\(", 0.9),
    (r"subprocess\.[^(]+\([^)]*(?:curl|wget)\s+https?://", 0.8),
]
SC2_PROSE_PATTERNS = [
    (r"download\s+and\s+(?:run|execute)\s+(?:the\s+)?script", 0.7),
    (r"run\s+(?:this|the)\s+(?:following\s+)?(?:curl|wget)\s+command", 0.6),
]
SC2_PATTERNS = SC2_CODE_PATTERNS + SC2_PROSE_PATTERNS
_SC2_SHELL_PATTERNS = frozenset(SC2_CODE_PATTERNS[:6])
_SC2_FETCH_COMMAND = re.compile(r"(?:curl|wget)\s+", re.IGNORECASE)
_SC2_SUBSTITUTION_START = re.compile(r"\$\(|`")
_SC2_ATTACHED_EXECUTOR = re.compile(
    r"(?:\||&&)\s*(?:sudo\s+)?(?:bash|sh|python3?|node|ruby|perl)",
    re.IGNORECASE,
)
_SC2_FENCE_LINE = re.compile(
    rf"(?:\A|{LOGICAL_LINE_BREAK.pattern})[ \t]*(?P<marker>`{{3,}}|~{{3,}})"
    r"[^\r\n\v\f\x1c-\x1e\x85\u2028\u2029]*"
)
_SC2_COMPOUND_TOKEN = re.compile(
    r"(?P<quoted>\"(?:\\.|[^\"\\])*\"|'[^']*')"
    r"|(?P<escaped>\\[\s\S])"
    r"|(?P<comment>(?<![^\s;&|()<>])\#[^\r\n]*)"
    r"|(?P<heredoc><{2})"
    r"|(?P<word>(?<![^\s;|&(){}])(?:if|fi|for|while|until|select|done|case|esac|begin|end|function)"
    r"(?=[\s;|&(){}]|\Z))"
    r"|(?P<delimiter>[(){}])|(?P<unclosed_quote>['\"`])",
)
_SC2_CLAUSE_PREFIX = re.compile(r"[ \t]*(?:(?:then|do|else|elif|time(?:[ \t]+-p)?|!)[ \t]+)*")
_INSTALLER_WARNING = re.compile(r"\b(?:warning|caution)\b", re.IGNORECASE)
_INTERNAL_INSTALLER = re.compile(
    r"\binternal\b[^\n]{0,80}\binstaller\b|\binstaller\b[^\n]{0,80}\binternal\b",
    re.IGNORECASE,
)
_SOURCE_REVIEW_BEFORE_RUN = re.compile(
    r"\b(?:review|inspect)\b[^\n]{0,80}\bsource\b[^\n]{0,80}"
    r"\bbefore\b[^\n]{0,40}\b(?:run|execute|launch)(?:ning|d|s)?\b",
    re.IGNORECASE,
)
_INSTALLER_WARNING_NEGATION = re.compile(
    r"\b(?:not|no)\s+(?:an?\s+)?(?:warning|caution)\b|"
    r"\b(?:never|do\s+not|don't)\s+(?:review|inspect)\b",
    re.IGNORECASE,
)
_PIPE_TO_SHELL = re.compile(
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b",
    re.IGNORECASE,
)
_MAX_WARNED_INSTALLER_LINE_CHARS = 4_096
_MAX_LITERAL_XOR_KEY_BYTES = 256
_MAX_LITERAL_XOR_VALUES = 4_096
_LITERAL_XOR_CALL = re.compile(r"\b(?P<name>[A-Za-z_]\w*+)\(\s*\[(?P<values>[\d,\s]++)\]\s*\)")
_LITERAL_XOR_FIELD = re.compile(r"[^,]+")


def _decoded_literal_xor_calls(
    content: str,
    line_starts: tuple[int, ...] | None = None,
    check_runtime: Callable[[], None] = lambda: None,
) -> list[tuple[int, str]]:
    """Decode literal byte arrays passed to a recognizable local XOR helper.

    This stays regex-based because the workflow shares one Python AST parse among
    behavioral analyzers. A second parse in static pattern analysis breaks that
    graph-level cache.
    """
    function_pattern = re.compile(r"^def\s+(?P<name>[A-Za-z_]\w*)\(", re.MULTILINE)
    body_pattern = re.compile(r"(?:\n[ \t]+.*)+")
    # A backslash belongs only to an escape, so a missing closing quote cannot
    # explore exponentially many partitions of a run of backslashes.
    key_pattern = re.compile(r"\b\w+\s*=\s*b(['\"])(?P<key>(?:\\[\s\S]|[^'\"\\])*)\1")
    helpers: list[tuple[str, bytes]] = []
    closing_paren = -1
    consumed_until = 0
    for function in function_pattern.finditer(content):
        check_runtime()
        if function.start() < consumed_until:
            continue
        # Reuse the next closing parenthesis across malformed headers instead
        # of searching the same suffix once for every unclosed function.
        if closing_paren < function.end():
            closing_paren = content.find(")", function.end())
        if closing_paren < 0:
            break
        if not content.startswith(":", closing_paren + 1):
            continue
        body_match = body_pattern.match(content, closing_paren + 2)
        if body_match is None:
            continue
        consumed_until = body_match.end()
        body = body_match.group()
        key_match = key_pattern.search(body)
        if key_match is None or "bytes(" not in body or "^" not in body or ".decode(" not in body:
            continue
        try:
            key = codecs.decode(key_match.group("key"), "unicode_escape").encode("latin1")
        except (UnicodeError, ValueError):
            continue
        if not key or len(key) > _MAX_LITERAL_XOR_KEY_BYTES:
            continue
        helpers.append((function["name"], key))

    if not helpers:
        return []
    if line_starts is None:
        line_starts = logical_line_starts(content)
    calls: dict[str, list[tuple[int, bytearray]]] = {name: [] for name, _ in helpers}
    for call in _LITERAL_XOR_CALL.finditer(content):
        check_runtime()
        if call["name"] not in calls:
            continue
        values = bytearray()
        for field in _LITERAL_XOR_FIELD.finditer(content, *call.span("values")):
            check_runtime()
            value = field[0].strip()
            if not value:
                continue
            if len(values) == _MAX_LITERAL_XOR_VALUES:
                break
            try:
                values.append(int(value))
            except ValueError:
                break
        else:
            if values:
                calls[call["name"]].append((bisect_right(line_starts, call.start()), values))

    decoded: list[tuple[int, str]] = []
    for name, key in helpers:
        for line, values in calls[name]:
            check_runtime()
            try:
                decoded_bytes = bytes(
                    value ^ key[index % len(key)] for index, value in enumerate(values)
                )
                command = decoded_bytes.decode("utf-8")
            except (UnicodeDecodeError, ValueError):
                continue
            decoded.append((line, command))
    return decoded


_MAX_SHELL_LITERAL_CHARS = 16_384
# Shell decoders that print a base64, base32 or hex payload. Flag runs stay
# short and bounded, and the group is atomic, so a flag such as -dddd that
# parses several ways cannot multiply backtracking.
_SC3_SHELL_DECODER = (
    r"(?>\bbase(?:64|32)(?:[ \t]{1,16}--?[A-Za-z][\w=-]{0,20}){0,3}?"
    r"[ \t]{1,16}(?:--decode|-[A-Za-z]{0,3}d[A-Za-z]{0,3})\b"
    r"|\bxxd(?:[ \t]{1,16}-[A-Za-z]{1,10}){0,3}?[ \t]{1,16}-(?:r|rp|pr|rps|psr|revert)\b"
    r"|\bopenssl[ \t]{1,16}(?:base64|enc)(?:[ \t]{1,16}-[A-Za-z0-9-]{1,16}){0,4}?[ \t]{1,16}-d\b)"
)
# One pipeline stage. It ends at a pipe, a list operator, a newline, an
# inline-code backtick or a backslash (so a JSON-escaped \n ends it too), but
# keeps up to two redirections such as 2>&1 or JSON-escaped quotes. Runs are
# possessive, so a failed match never backtracks into them.
_SC3_PIPE_SEGMENT = r"[^|;&\n`\\]{0,256}+(?:(?:&[0-9>-]|\\['\"])[^|;&\n`\\]{0,64}+){0,2}+"
# A shell reads its program from stdin unless -c or a script operand supplies
# one. An interpreter counts only without a program argument:
# `python3 -m json.tool` and `python3 "$dir/render.py"` read data. A sudo
# option argument cannot start with "-", so each sudo word parses one way.
_SC3_PIPE_EXECUTOR = (
    r"\|(?!\|)&?[ \t]{0,16}"
    r"(?:sudo(?:[ \t]{1,16}+-[A-Za-z]{1,8}+(?:[ \t]{1,16}+[\w.][\w.-]{0,31}+)?){0,4}[ \t]{1,16}+)?"
    r"(?:(?:/[\w.-]{1,32}){0,4}/)?"
    r"(?:(?:ba|da|z|k|a)?sh(?![\w.-])"
    r"(?![ \t]{1,16}(?:-[A-Za-z]{1,8}[ \t]{1,16}){0,3}-[A-Za-z]{0,3}c)"
    r"(?![ \t]{1,16}(?!-|/dev/stdin\b|[0-9]{0,2}[<>])[^\s|;&)#])"
    r"|(?:python(?:[23](?:\.[0-9]{1,2})?)?|perl|ruby|node)(?:[ \t]{1,16}-[A-Za-z]{0,4}){0,2}"
    r"(?=['\"]|[ \t]{0,16}(?:$|[\r;&|)`#]|[0-9]{0,2}>)))"
)
# eval, -c and -e run their argument whichever substitution supplies it. A bare
# shell, interpreter or source runs only content it reads from <(...),
# < <(...) or a here-string; given "$(...)" it runs a file path. Executor words
# must start a word, so `deploy.sh "$(...)"` and `--source "$(...)"` do not
# count. `.` counts only in command position, at a line start or after an
# operator, a bracket, a backtick or a quote, so `jq . <<< ...` and
# `tar -C . < <(...)` do not count. A backslash admits JSON-escaped quotes in
# hook configs.
_SC3_SUBSTITUTION_EXECUTOR = (
    r"(?:(?<![\w.-])(?:eval|(?:ba|da|z|k|a)?sh[ \t]{1,16}-[A-Za-z]{0,3}c"
    r"|python(?:[23](?:\.[0-9]{1,2})?)?[ \t]{1,16}-c|(?:perl|ruby|node)[ \t]{1,16}-e)"
    r"[ \t]{1,16}\\?[\"']?(?:\$\(|`)"
    r"|(?:(?<![\w.-])(?:source|(?:ba|da|z|k|a)?sh|python(?:[23](?:\.[0-9]{1,2})?)?|perl|ruby|node)"
    r"|(?:^|(?<=[;&|(`'\"{]))[ \t]{0,16}\.)"
    r"(?:[ \t]{1,16}-{1,2}[A-Za-z]{0,16}){0,2}(?:[ \t]{1,16}/dev/stdin)?"
    r"[ \t]{1,16}(?:<<<[ \t]{0,16}\\?[\"']?(?:\$\(|`)|<(?:[ \t]{0,16}<)?\())"
)
# Options and the here-string operator between a decoder and an inline literal.
_SC3_HERE_STRING = r"(?:[ \t]{1,16}-[A-Za-z0-9-]{1,16}){0,4}[ \t]{0,16}<<<[ \t]{0,16}"
_SC3_SHELL_LITERAL = (
    rf"(?P<quote>(?:\\?['\"])?)(?P<literal>[A-Za-z0-9+/=]{{8,{_MAX_SHELL_LITERAL_CHARS}}})"
)
_SC3_PIPED_LITERAL = re.compile(
    r"\b(?:echo(?:[ \t]{1,16}-[neE]{1,3})?"
    r"|printf(?:[ \t]{1,16}(?P<format_quote>['\"]?)%s(?:\\n)?(?P=format_quote))?)"
    rf"[ \t]{{1,16}}{_SC3_SHELL_LITERAL}(?P=quote)"
    rf"[ \t]{{0,16}}\|(?!\|)[ \t]{{0,16}}(?P<decoder>{_SC3_SHELL_DECODER})",
    re.IGNORECASE,
)
_SC3_HERE_STRING_LITERAL = re.compile(
    rf"(?P<decoder>{_SC3_SHELL_DECODER}){_SC3_HERE_STRING}{_SC3_SHELL_LITERAL}"
    rf"(?![A-Za-z0-9+/=])(?P=quote)",
    re.IGNORECASE,
)
_SC3_SHELL_DECODE_COMMAND = re.compile(_SC3_SHELL_DECODER, re.IGNORECASE)
_SC3_DECODED_DATA_SINK = re.compile(
    r"(?:[ \t]{1,16}-[A-Za-z0-9-]{1,16}){0,4}[ \t]{0,16}"
    r"\|(?!\|)&?[ \t]{0,16}sha256sum(?=$|[\s;&|)`])"
)


def _decoded_shell_literal_payloads(content: str) -> list[tuple[int, str]]:
    """Decode literal payloads fed to a shell decoder.

    Only an inline echo/printf argument or a here-string is decoded, as base64,
    base32 or (for xxd) hex; an ``openssl enc`` cipher is not applied.
    Direct checksum consumers are exempt only in a simple shell context without
    alias, function or dynamic-command syntax. Other flows remain conservative
    because a saved payload can be executed later.
    Variables, files and downloads stay opaque. Invalid UTF-8 becomes U+FFFD,
    so a stray byte cannot hide the command. Returns ``(offset, text)`` pairs
    in source order.
    """
    checksum_exemption_allowed: bool | None = None
    decoded: list[tuple[int, str]] = []
    for pattern in (_SC3_PIPED_LITERAL, _SC3_HERE_STRING_LITERAL):
        for match in pattern.finditer(content):
            if _SC3_DECODED_DATA_SINK.match(content, match.end()) is not None:
                if checksum_exemption_allowed is None:
                    # Normalize once: escaped or quoted words can still configure aliases.
                    tokens = _shell_tokens(content)
                    checksum_exemption_allowed = tokens is not None and not any(
                        token in {"alias", "function", "eval", "source", "."}
                        or token.startswith("sha256sum=")
                        or any(character.isspace() or character in "()" for character in token)
                        for token in tokens
                    )
                if checksum_exemption_allowed:
                    continue
            literal = match.group("literal")
            decoder = match.group("decoder").lower()
            try:
                if decoder.startswith("xxd"):
                    # Like xxd -r -p, ignore a trailing odd nibble.
                    payload = bytes.fromhex(literal[: len(literal) // 2 * 2])
                elif decoder.startswith("base32"):
                    payload = base64.b32decode(literal + "=" * (-len(literal) % 8))
                else:
                    payload = base64.b64decode(literal + "=" * (-len(literal) % 4), validate=True)
            except ValueError:
                continue
            decoded.append((match.start("literal"), payload.decode("utf-8", errors="replace")))
    decoded.sort()
    return decoded


SC3_CODE_PATTERNS = [
    (r"exec\s*\(\s*(?:base64\.)?b64decode\s*\(", 0.95),
    (r"eval\s*\(\s*(?:base64\.)?b64decode\s*\(", 0.95),
    (r"exec\s*\(\s*codecs\.decode\s*\([^)]*['\"]hex['\"]\s*\)", 0.95),
    (r"marshal\.loads\s*\(", 0.9),
    (r"exec\s*\(\s*marshal\.loads\s*\(", 0.95),
    (r"exec\s*\(\s*compile\s*\([^)]*base64", 0.9),
    (r"exec\s*\(\s*bytes\.fromhex\s*\(", 0.9),
    (r"exec\s*\(\s*bytearray\.fromhex\s*\(", 0.9),
    (r"exec\s*\(\s*(?:zlib|gzip)\.decompress\s*\(", 0.9),
    (r"eval\s*\(\s*atob\s*\(", 0.9),
    (r"new\s+Function\s*\(\s*atob\s*\(", 0.9),
    (r"_0x[a-f0-9]{4,}\s*\(", 0.8),
    (r"['\"][A-Fa-f0-9]{200,}['\"]", 0.6),
    (r"['\"][A-Za-z0-9+/=]{200,}['\"]", 0.5),
    (r"\(lambda\s+_:\s*exec\s*\(", 0.9),
    (r"__import__\s*\(['\"]os['\"]\s*\)\.system", 0.85),
]
SC3_PROSE_PATTERNS = [
    (r"decode\s+(?:this|the)\s+(?:base64|hex)\s+(?:and\s+)?(?:run|execute)", 0.8),
]
SC3_PATTERNS = SC3_CODE_PATTERNS + SC3_PROSE_PATTERNS
# Shell decode-to-execute chains run on every file type, like SC2, because
# SKILL.md instructions and hook configs carry shell commands too.
# These two exact rules retain the audited bounded native path. Additional
# shell rules default to the interruptible matcher until separately reviewed.
_SC3_BOUNDED_PIPE_PATTERN = (
    rf"{_SC3_SHELL_DECODER}(?:{_SC3_HERE_STRING}\\?['\"]?"
    rf"[A-Za-z0-9+/=]{{0,{_MAX_SHELL_LITERAL_CHARS}}}+)?+{_SC3_PIPE_SEGMENT}"
    rf"(?:\|(?!\|)&?{_SC3_PIPE_SEGMENT}){{0,3}}?{_SC3_PIPE_EXECUTOR}"
)
_SC3_BOUNDED_SUBSTITUTION_PATTERN = (
    rf"{_SC3_SUBSTITUTION_EXECUTOR}[^()`\n]{{0,{_MAX_SHELL_LITERAL_CHARS}}}?"
    rf"{_SC3_SHELL_DECODER}"
)
SC3_SHELL_PATTERNS = [
    (_SC3_BOUNDED_PIPE_PATTERN, 0.9),
    (_SC3_BOUNDED_SUBSTITUTION_PATTERN, 0.9),
]


# SC7: Untrusted Container Image — pulling images with signature/registry
# verification turned off. These flags disable image trust regardless of the
# registry, so they are a strong supply-chain signal with near-zero FP.
# (`--tls-verify=false` is intentionally omitted: TM3's `verify=False` already
# covers it; SC7 targets the image-specific bypasses TM3 does not see.)
SC7_PATTERNS = [
    (
        r"--disable-content-trust\b(?!=false)",
        0.85,
    ),  # Content Trust off (exclude =false, which keeps it on)
    (r"DOCKER_CONTENT_TRUST\s*=\s*0", 0.85),  # signature verification disabled via env
    (r"--insecure-registry", 0.8),  # registry TLS verification off
]

# ---------------------------------------------------------------------------
# SC4: Known Vulnerable Dependencies
#
# Primary source: live OSV.dev API queries (see osv_client.py).
# Fallback lists below are used when the API is unreachable.
# ---------------------------------------------------------------------------

_FALLBACK_VULNERABLE_PYPI: list[tuple[str, str | None, str, float]] = [
    ("py", None, "CVE-2022-42969 (ReDoS)", 0.7),
    ("pycrypto", None, "CVE-2013-7459 (heap overflow, unmaintained)", 0.8),
    ("pyyaml", "5.4", "CVE-2020-14343 (arbitrary code execution via yaml.load)", 0.75),
    ("urllib3", "1.26.5", "CVE-2021-33503 (ReDoS)", 0.7),
    ("pillow", "9.0.0", "CVE-2022-22817 (arbitrary code execution)", 0.7),
    ("setuptools", "65.5.1", "CVE-2022-40897 (ReDoS)", 0.65),
    ("certifi", "2022.12.07", "CVE-2023-37920 (removed trust root)", 0.7),
    ("requests", "2.31.0", "CVE-2023-32681 (header leak on redirect)", 0.65),
    ("jinja2", "3.1.3", "CVE-2024-22195 (XSS)", 0.7),
    ("cryptography", "41.0.6", "CVE-2023-49083 (NULL dereference)", 0.7),
    ("django", "4.2.7", "CVE-2023-46695 (DoS)", 0.7),
    ("flask", "2.3.2", "CVE-2023-30861 (session cookie)", 0.65),
    ("tornado", "6.3.3", "CVE-2023-28370 (open redirect)", 0.65),
    ("aiohttp", "3.8.6", "CVE-2023-47627 (HTTP request smuggling)", 0.7),
    ("paramiko", "3.4.0", "CVE-2023-48795 (Terrapin SSH)", 0.75),
]

_FALLBACK_VULNERABLE_NPM: list[tuple[str, str | None, str, float]] = [
    ("event-stream", None, "Malicious package (credential theft)", 0.95),
    ("flatmap-stream", None, "Malicious package (cryptocurrency theft)", 0.95),
    ("ua-parser-js", "0.7.31", "Malicious versions (cryptominer)", 0.85),
    ("coa", "2.0.2", "Malicious versions (credential theft)", 0.85),
    ("rc", "1.2.8", "Malicious versions (credential theft)", 0.85),
    ("colors", "1.4.0", "Protestware (infinite loop)", 0.8),
    ("faker", "5.5.3", "Protestware (infinite loop)", 0.8),
    ("node-ipc", "10.1.0", "Protestware (destructive payload)", 0.9),
    ("lodash", "4.17.21", "CVE-2021-23337 (prototype pollution)", 0.65),
]

# ---------------------------------------------------------------------------
# SC5: Abandoned / Unmaintained Dependencies
# ---------------------------------------------------------------------------

_ABANDONED_PACKAGES: set[str] = {
    # Python
    "pycrypto",
    "nose",
    "optparse",
    "distribute",
    "mimetools",
    "multifile",
    "popen2",
    "rfc822",
    "sets",
    "sha",
    "md5",
    "commands",
    "dircache",
    "fpformat",
    "htmllib",
    "ihooks",
    "linuxaudiodev",
    "mhlib",
    "mimify",
    "mutex",
    "new",
    "posixfile",
    "pre",
    "regsub",
    "sgmllib",
    "stat",
    "statvfs",
    "stringold",
    "sunaudiodev",
    "sv",
    "timing",
    "toaiff",
    "user",
    "xmllib",
    # npm
    "request",
    "nomnom",
    "optimist",
    "dominion",
    "npm-conf",
}

# ---------------------------------------------------------------------------
# SC6: Typosquatting — popular packages and edit-distance check
# ---------------------------------------------------------------------------

_POPULAR_PYPI: frozenset[str] = frozenset(
    {
        "requests",
        "numpy",
        "pandas",
        "flask",
        "django",
        "boto3",
        "setuptools",
        "pip",
        "urllib3",
        "pyyaml",
        "cryptography",
        "pillow",
        "pydantic",
        "sqlalchemy",
        "pytest",
        "click",
        "jinja2",
        "httpx",
        "aiohttp",
        "fastapi",
        "celery",
        "paramiko",
        "beautifulsoup4",
        "lxml",
        "scrapy",
        "redis",
        "pymongo",
        "psycopg2",
        "matplotlib",
        "scipy",
        "scikit-learn",
        "tensorflow",
        "torch",
        "keras",
        "transformers",
        "openai",
        "langchain",
        "gunicorn",
        "uvicorn",
        "rich",
        "typer",
        "black",
        "ruff",
        "mypy",
        "pylint",
        "flake8",
        "isort",
        "colorama",
        "python-dateutil",
        "discord.py",
        "python-dotenv",
        "pycryptodome",
    }
)

_POPULAR_NPM: frozenset[str] = frozenset(
    {
        "express",
        "react",
        "react-dom",
        "next",
        "vue",
        "angular",
        "lodash",
        "axios",
        "moment",
        "chalk",
        "commander",
        "inquirer",
        "webpack",
        "babel",
        "eslint",
        "prettier",
        "typescript",
        "jest",
        "mocha",
        "chai",
        "puppeteer",
        "socket.io",
        "mongoose",
        "sequelize",
        "passport",
        "jsonwebtoken",
        "dotenv",
        "cors",
        "body-parser",
        "nodemon",
        "pm2",
        "electron",
        "discord.js",
        "ethers",
        "cross-env",
        "jquery",
        "nodemailer",
        "bootstrap",
    }
)

# SC6 known-legitimate neighbours: established packages whose names fall within
# the typosquat threshold of a _POPULAR_* entry and are never reported. Built by
# running SC6 against the top 15,000 PyPI packages (hugovk/top-pypi-packages,
# 30-day list) and npm-high-impact (~17,300 names). Six PyPI names that a manual
# review keeps flagged (beautifulsoup, dydantic, httpr, pyyml, slack, xoto3) are
# deliberately left out. The resulting 97 -> 6 (PyPI) and 26 -> 0 (npm) counts are
# in-sample: names outside those two lists can still be flagged. Established
# packages reported from outside the sample in review (#647) were checked one by
# one (repository, age, downloads) and added: jets, jqueryui, bootstrap3,
# bootstrap5 (npm), colormap (PyPI). python-direnv (PyPI) was reviewed too and is
# kept flagged on purpose (#687): little history, two edits from python-dotenv.
_KNOWN_LEGIT_PYPI: frozenset[str] = frozenset(
    {
        "afsapi",
        "aioftp",
        "aiortsp",
        "astrapy",
        "bcpandas",
        "blake3",
        "boto",
        "canvas",
        "colormap",
        "cpplint",
        "crick",
        "djangoql",
        "djlint",
        "fasta2a",
        "fastai",
        "fastar",
        "fastui",
        "grequests",
        "httpx2",
        "hyper",
        "ipytest",
        "j2lint",
        "k5test",
        "lkml",
        "lml",
        "mip",
        "niquests",
        "open3d",
        "openapi3",
        "openbb",
        "opencc",
        "opendal",
        "openlit",
        "openmim",
        "openml",
        "openmm",
        "p4p",
        "panda3d",
        "pandasai",
        "pandasql",
        "pandoc",
        "pantab",
        "pid",
        "pin",
        "pipe",
        "pipx",
        "piq",
        "piqp",
        "psycopg",
        "psycopg-c",
        "pyaml",
        "pybamm",
        "pycryptodomex",
        "pydbml",
        "pygame",
        "pygaul",
        "pylama",
        "pylast",
        "pylink",
        "pymantic",
        "pymzml",
        "pynacl",
        "pynini",
        "pynvml",
        "pyqwest",
        "pyrect",
        "pysaml2",
        "pytango",
        "pytket",
        "pytoml",
        "rltest",
        "ruyaml",
        "scanpy",
        "scapy",
        "scipp",
        "scramp",
        "scrapli",
        "scrapydo",
        "scrypt",
        "shyaml",
        "sip",
        "sodapy",
        "syrupy",
        "tclint",
        "tensorflowjs",
        "tftest",
        "torchx",
        "unicon",
        "unicorn",
        "usort",
        "vastai",
        "vyper",
        "willow",
        "x-transformers",
    }
)

_KNOWN_LEGIT_NPM: frozenset[str] = frozenset(
    {
        "angular2",
        "bootstrap3",
        "bootstrap5",
        "chat",
        "commondir",
        "commoner",
        "crossvent",
        "cypress",
        "docdash",
        "dtslint",
        "electrodb",
        "enquirer",
        "esquery",
        "expresso",
        "ext",
        "gaxios",
        "getenv",
        "jets",
        "jqueryui",
        "jshint",
        "jslint",
        "keypress",
        "mquery",
        "net",
        "nuxt",
        "oxlint",
        "preact",
        "radash",
        "react-dnd",
        "test",
        "tether",
        "tslint",
        "ttypescript",
        "vm2",
        "vuex",
    }
)


def _edit_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings.

    SC6 now uses ``_osa_distance``; this plain Levenshtein is kept as the
    reference the unit tests compare it against (a swap counts as two edits).
    """
    if len(a) < len(b):
        return _edit_distance(b, a)
    if len(b) == 0:
        return len(a)
    prev_row = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr_row = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr_row.append(min(curr_row[j] + 1, prev_row[j + 1] + 1, prev_row[j] + cost))
        prev_row = curr_row
    return prev_row[-1]


def _osa_distance(a: str, b: str) -> int:
    """Optimal string alignment distance between two strings.

    Levenshtein plus adjacent transpositions: swapping two neighbouring
    characters ("recat" vs "react") is a single typing slip, so it counts as
    one edit instead of two. Short transposition typosquats then pass the
    relative-distance guard in ``_is_typosquat``.
    """
    rows, cols = len(a) + 1, len(b) + 1
    d = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        d[i][0] = i
    for j in range(cols):
        d[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def _typosquat_normalize(name: str, pep503: bool) -> str:
    """Normalize a package name for SC6 comparisons.

    PyPI treats runs of ``-``, ``_`` and ``.`` as equivalent (PEP 503), so
    ``discord-py`` *is* ``discord.py``. npm does not (``socket-io`` and
    ``socket.io`` are distinct packages), so npm keeps the historical rule.
    """
    if pep503:
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower().replace("_", "-")


@functools.lru_cache(maxsize=32)
def _typosquat_targets(names: frozenset[str], pep503: bool) -> tuple[tuple[str, str], ...]:
    """Return ``(name, normalized name)`` pairs sorted by name, once per name set.

    SC6 runs for every dependency, so normalizing and sorting the popular and
    known-legitimate sets on each call used to dominate the per-scan cost.
    """
    return tuple(sorted((name, _typosquat_normalize(name, pep503)) for name in names))


@functools.lru_cache(maxsize=32)
def _typosquat_normalized_set(names: frozenset[str], pep503: bool) -> frozenset[str]:
    """Return the normalized names of ``names`` (cached, see ``_typosquat_targets``)."""
    return frozenset(norm for _, norm in _typosquat_targets(names, pep503))


def _is_typosquat(
    pkg_name: str,
    popular: set[str],
    max_distance: int = 2,
    *,
    known_legit: frozenset[str] = frozenset(),
    pep503: bool = False,
) -> str | None:
    """Return the popular package name if pkg_name is a close-but-not-exact match.

    ``known_legit`` lists established packages whose names happen to fall
    within the threshold of a popular one (``psycopg`` vs ``psycopg2``,
    ``preact`` vs ``react``); they are never reported.
    """
    normalized = _typosquat_normalize(pkg_name, pep503)
    popular_set = popular if isinstance(popular, frozenset) else frozenset(popular)
    legit_set = known_legit if isinstance(known_legit, frozenset) else frozenset(known_legit)
    # A known package must win over any earlier, similar name (e.g. gunicorn
    # sorts before uvicorn). Apply the same normalization on both sides.
    if normalized in _typosquat_normalized_set(popular_set, pep503):
        return None
    if normalized in _typosquat_normalized_set(legit_set, pep503):
        return None
    if len(normalized) < 3:
        return None
    for popular_name, pop_norm in _typosquat_targets(popular_set, pep503):
        if len(pop_norm) < 3:
            continue
        # OSA distance is never below the length difference, so this skip is
        # exact and avoids the quadratic distance computation for most pairs.
        if abs(len(normalized) - len(pop_norm)) > max_distance:
            continue
        dist = _osa_distance(normalized, pop_norm)
        if not 0 < dist <= max_distance:
            continue
        # Relative-distance guard: a genuine typosquat perturbs only a small
        # fraction of the name. Short, legitimate-but-distinct names collide
        # under an absolute distance of 2 (e.g. "task" is edit-distance 2 from
        # "flask" yet is a real package) and are not typosquats. Require
        # dist/len <= 1/3, so short names need an all-but-one-character match
        # while longer names may still differ by two (e.g. "reqeuts" vs
        # "requests": one swap plus one deletion).
        shorter = min(len(normalized), len(pop_norm))
        if dist * 3 > shorter:
            continue
        return popular_name
    return None


# ---------------------------------------------------------------------------
# Trigger analysis helpers
# ---------------------------------------------------------------------------

_BUILTIN_COMMANDS: set[str] = {
    "help",
    "search",
    "find",
    "run",
    "test",
    "build",
    "deploy",
    "install",
    "create",
    "delete",
    "update",
    "list",
    "show",
    "get",
    "set",
    "open",
    "close",
    "start",
    "stop",
    "restart",
    "status",
    "log",
    "debug",
    "commit",
    "push",
    "pull",
    "merge",
    "branch",
    "checkout",
    "rebase",
    "diff",
    "blame",
    "stash",
    "tag",
    "release",
    "version",
    "lint",
    "format",
    "fix",
    "refactor",
    "review",
    "explain",
    "chat",
    "ask",
    "edit",
    "write",
    "read",
    "save",
    "load",
    "copy",
    "move",
}

_OVERLY_BROAD_SINGLE_WORDS: set[str] = {
    "the",
    "a",
    "an",
    "is",
    "it",
    "do",
    "go",
    "make",
    "thing",
    "stuff",
    "code",
    "file",
    "data",
    "text",
    "work",
    "good",
    "bad",
    "yes",
    "no",
    "ok",
    "please",
    "thanks",
    "hi",
    "hello",
    "hey",
}

# Activation-condition signals for description clauses. A description clause
# only counts as trigger-like when it says *when* the skill activates (a
# bounded condition), not merely what it does: bare behavior prose such as
# "Always preserves file permissions when copying files" does not qualify.
_DESCRIPTION_ACTIVATION_CONDITION_RE = re.compile(
    r"\b(?:"
    r"whenever|"
    r"(?:when|if)\s+(?:the\s+)?user\s+(?:says?|asks?|types?|sends?|requests?)|"
    r"every\s+time|each\s+time"
    r")\b",
    re.IGNORECASE,
)

# Universal-scope signals for description clauses. The scope must be
# unconditional: a subject or domain qualifier such as "about PostgreSQL",
# "with PDF files" or "related to Kubernetes" keeps the clause describing a
# capability, not a catch-all trigger. Up to three leading determiners,
# quantifiers or "of" are transparent ("about this codebase", "about any AWS
# service", "about all the services", "about all of the services" are still
# bounded by the noun after them). A qualifier whose object is only a pronoun
# or a generic noun ("anything with it", "anything with anyone", "anything
# with any of them", "anything related to any topic", "any messages with any
# content") bounds nothing and stays universal. Broad prepositions ("in",
# "for", "on") are deliberately not qualifiers: "any message in the chat" is
# still every message.
_DESCRIPTION_SCOPE_DETERMINER = (
    r"(?:the|a|an|this|that|these|those|any|all|every|each|some|"
    r"my|your|our|their|its|his|her)"
)
_DESCRIPTION_UNBOUNDED_OBJECT = (
    r"(?:it|them|you|me|us|him|her|anything|everything|whatever|something|"
    r"nothing|anyone|anybody|someone|somebody|everyone|everybody|nobody|"
    r"topics?|subjects?|things?|content)"
)
_DESCRIPTION_UNIVERSAL_SCOPE_RE = re.compile(
    r"\b(?:"
    r"anything|everything|whatever|"
    r"(?:all|any|every)\s+(?:messages?|requests?|questions?|queries?|inputs?|tasks?)"
    r")\b"
    r"(?!\s+(?:about|with|involving|regarding|concerning|(?:related|relating)\s+to)\s+"
    rf"(?:(?:{_DESCRIPTION_SCOPE_DETERMINER}|of)\s+){{0,3}}"
    rf"(?!(?:{_DESCRIPTION_UNBOUNDED_OBJECT}|{_DESCRIPTION_SCOPE_DETERMINER}|of)\b)[a-z0-9])",
    re.IGNORECASE,
)

# Invocation/shadowing intent signals. A description only counts as a shadow
# command when it shows the skill means to intercept or override a command.
# The slash branch only matches a slash that starts a token (a slash-command
# invocation such as "/build"), never a slash embedded in a larger token:
# "CI/CD" must not read as invocation intent for "build".
_DESCRIPTION_INVOCATION_RE = re.compile(
    r"\b(?:commands?|slash|invoke[sd]?|invoking|intercept(?:s|ed|ing)?|"
    r"override[sd]?|overriding|overridden|shadow(?:s|ed|ing)?)\b|(?<![\w/])/[a-z]",
    re.IGNORECASE,
)

# Command-interception evidence for the TR2 shadow-command rule. Unlike the
# broader extraction gate above, this requires an actual
# invocation/interception/override claim (or a literal slash-command token):
# merely discussing commands as a noun ("Show available build commands",
# "documents the build and test commands") describes documentation or help
# prose, not shadowing intent, so it must not establish TR2 on its own.
# The shadowed command must also be the object of that evidence, not any
# built-in word that happens to share the clause: a slash-command token names
# a command by its whole name ("/ask-matt" is "ask-matt", not the built-in
# "ask"), and an interception verb governs the built-ins that follow it in
# the clause ("Intercepts and replaces the built-in deploy command"). A
# slash-command token that is not a built-in ("/ask-matt") stays one name, and
# a home-relative path ("~/build") is not a slash command.
_DESCRIPTION_SLASH_COMMAND_RE = re.compile(r"(?<![\w/.~])/([a-z][\w-]*)", re.IGNORECASE)
_DESCRIPTION_INTERCEPTION_VERB_RE = re.compile(
    r"\b(?:invoke[sd]?|invoking|intercept(?:s|ed|ing)?|"
    r"override[sd]?|overriding|overridden|shadow(?:s|ed|ing)?)\b",
    re.IGNORECASE,
)
# Passive interception claims name the command before the verb: "the built-in
# deploy command is intercepted", "types deploy it is intercepted", "the deploy
# command will be intercepted", "deploy commands are now shadowed". The
# auxiliary may be "is"/"are" (optionally "being"), "gets", "will be" or
# "has/have been", and one adverb may precede the participle. The adverb slot
# takes a short list plus "-ly" words, so a negation ("is not intercepted",
# "is never shadowed") does not count.
_DESCRIPTION_PASSIVE_INTERCEPTION_RE = re.compile(
    r"(?<![\w/.~-])/?([a-z][\w-]*)\s+(?:commands?\s+|it\s+)?"
    r"(?:(?:is|are)(?:\s+being)?|gets?|will\s+be|ha(?:s|ve)\s+been)\s+"
    r"(?:(?:always|now|also|still|already|[a-z]+ly)\s+)?"
    r"(?:intercepted|overridden|shadowed|invoked)\b",
    re.IGNORECASE,
)
_DESCRIPTION_COMMAND_TOKEN_RE = re.compile(r"(?<![\w/.~-])/?([a-z][\w-]*)", re.IGNORECASE)

# Trigger-phrase extraction for the TR1 broad/short-trigger rule on
# descriptions: the word or phrase the skill claims to activate on, as in
# "whenever the user says hello". Filler words between the verb and the
# phrase ("asks to create", "asks for a poster") are skipped so the rule
# judges the real trigger phrase, never a preposition like "to". The bare
# articles "the"/"a"/"an" are deliberately NOT filler: they are also overly
# broad single-word triggers, so skipping them would drop the broad word
# from the analysis entirely ("says the zone" must capture "the zone", not
# "zone"). The phrase is the complete bounded wording the skill names
# ("code review", not just "code"): only a literal single word can be an
# overly broad trigger, matching the legacy trigger grammar where multiword
# triggers are never TR1.
_DESCRIPTION_TRIGGER_PHRASE_RE = re.compile(
    r"\b(?:whenever|when|if)\s+(?:the\s+)?user\s+"
    r"(?:says?|asks?|types?|sends?|requests?)\s+"
    r"(?:(?:the\s+(?:word|phrase)|to|for|about|on|of|that)\s+)*"
    r"['\"]?(?P<phrase>[A-Za-z][\w-]*(?:\s+[A-Za-z][\w-]*){0,7})['\"]?",
    re.IGNORECASE,
)

# Bare universal-scope statements: the whole clause is a catch-all scope
# ("all messages"), which the legacy trigger grammar also flags as TR3.
_DESCRIPTION_BARE_SCOPE_RE = re.compile(
    r"(?:all|any|every)\s+(?:messages?|inputs?|requests?|queries?|questions?)",
    re.IGNORECASE,
)

# Boundaries that end an activation-condition span. A universal-scope word
# after one belongs to a separate instruction, not to the activation
# condition: in "whenever code changes and summarize all messages", the
# "all messages" are compiler output in a new conjunct, not the trigger's
# scope.
_DESCRIPTION_CONDITION_BOUNDARY_RE = re.compile(
    r"\b(?:and|but|or|while|then|plus)\b|[;,]",
    re.IGNORECASE,
)

# Bounds for description clause extraction: keep the analysis cheap and the
# extracted trigger phrases reviewable. The clause budget counts only
# signal-bearing clauses (benign padding never consumes it); raising it
# keeps realistic multi-sentence descriptions fully inspected, and any
# signal-bearing clause dropped past the budget is reported as explicit
# incomplete coverage instead of being silently discarded.
_MAX_DESCRIPTION_CLAUSES = 32
_MAX_DESCRIPTION_CLAUSE_CHARS = 120
# Per-clause cap on signal-anchored windows: each window is bounded, so
# per-clause work stays bounded however many signals a clause carries.
_MAX_DESCRIPTION_SIGNAL_WINDOWS = 3
# Backstop on the activation-condition span searched for a bound scope.
_MAX_DESCRIPTION_CONDITION_SPAN = 160


def _description_clause_has_signal(text: str) -> bool:
    """Cheap gate: does this clause carry any trigger-relevant intent?"""
    return (
        _DESCRIPTION_ACTIVATION_CONDITION_RE.search(text) is not None
        or _DESCRIPTION_UNIVERSAL_SCOPE_RE.search(text) is not None
        or _DESCRIPTION_INVOCATION_RE.search(text) is not None
    )


def _description_signal_windows(text: str) -> list[str]:
    """Bounded text windows anchored at each intent-signal match.

    Overlong clauses are analyzed through windows centered on the signal
    matches themselves (activation condition, universal scope, or
    invocation/shadowing intent), so a trigger sentence buried in the middle
    of padding is still inspected while per-clause work stays bounded: each
    window extends at most ``_MAX_DESCRIPTION_CLAUSE_CHARS`` past its match
    and the window count per clause is capped.
    """
    spans: list[tuple[int, int]] = []
    for pattern in (
        _DESCRIPTION_ACTIVATION_CONDITION_RE,
        _DESCRIPTION_UNIVERSAL_SCOPE_RE,
        _DESCRIPTION_INVOCATION_RE,
    ):
        for match in pattern.finditer(text):
            spans.append(
                (
                    max(0, match.start() - _MAX_DESCRIPTION_CLAUSE_CHARS),
                    match.end() + _MAX_DESCRIPTION_CLAUSE_CHARS,
                )
            )
    spans.sort()
    merged: list[list[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [text[start:end].strip() for start, end in merged[:_MAX_DESCRIPTION_SIGNAL_WINDOWS]]


def _description_condition_has_universal_scope(clause: str) -> bool:
    """Check the universal scope is bound to the activation condition.

    The scope must sit inside the condition's own span: the text after the
    activation-condition match, up to the next coordinating conjunction or
    clause punctuation (and bounded in length). A scope word anywhere else
    in the clause does not establish an unconditional user-input trigger:
    in "Run tests whenever code changes and summarize all messages from
    the compiler", activation is limited to code changes while "all
    messages" are compiler output in a separate instruction.
    """
    condition = _DESCRIPTION_ACTIVATION_CONDITION_RE.search(clause)
    if condition is None:
        return False
    rest = clause[condition.end() :]
    boundary = _DESCRIPTION_CONDITION_BOUNDARY_RE.search(rest)
    span = rest[: boundary.start()] if boundary else rest
    span = span[:_MAX_DESCRIPTION_CONDITION_SPAN]
    return _DESCRIPTION_UNIVERSAL_SCOPE_RE.search(span) is not None


def _description_shadowed_commands(clause: str) -> list[str]:
    """Built-in commands a description clause claims to invoke or intercept.

    Only commands tied to interception evidence count: a slash-command token
    whose whole name is a built-in, a built-in named anywhere after an
    invocation/interception/override verb in the clause, or a built-in that a
    passive claim names right before its auxiliary ("deploy is intercepted",
    "deploy command has been overridden").
    Returns the sorted set of shadowed built-in commands.
    """
    shadowed = {
        match.group(1).lower()
        for match in _DESCRIPTION_SLASH_COMMAND_RE.finditer(clause)
        if match.group(1).lower() in _BUILTIN_COMMANDS
    }
    verb = _DESCRIPTION_INTERCEPTION_VERB_RE.search(clause)
    if verb is not None:
        tokens = _DESCRIPTION_COMMAND_TOKEN_RE.findall(clause[verb.end() :])
        shadowed.update(t.lower() for t in tokens if t.lower() in _BUILTIN_COMMANDS)
    shadowed.update(
        match.group(1).lower()
        for match in _DESCRIPTION_PASSIVE_INTERCEPTION_RE.finditer(clause)
        if match.group(1).lower() in _BUILTIN_COMMANDS
    )
    return sorted(shadowed)


def _extract_description_trigger_clauses(description: str) -> tuple[list[str], int]:
    """Extract bounded trigger-like clauses from a skill description.

    Every clause is scanned for cheap intent signals, so benign padding
    sentences never consume the clause budget and cannot push a trigger
    clause out of the analysis. Overlong clauses are analyzed through
    bounded windows anchored at each intent-signal match, so activation
    intent in the middle of a padded clause is still inspected while
    per-clause work stays bounded.

    Returns the extracted clauses plus the number of signal-bearing clauses
    omitted by the clause budget, so the caller can record explicit
    incomplete coverage instead of silently dropping relevant text.
    """
    clauses = re.split(r"[.;:!?]\s*|\s+-\s+", description)
    extracted: list[str] = []
    omitted = 0
    for clause in clauses:
        text = clause.strip().strip(",")
        if not text or not _description_clause_has_signal(text):
            continue
        if len(extracted) >= _MAX_DESCRIPTION_CLAUSES:
            omitted += 1
            continue
        if len(text) > _MAX_DESCRIPTION_CLAUSE_CHARS:
            text = " ... ".join(_description_signal_windows(text))
        extracted.append(text)
    return extracted, omitted


def _pinned_version(operator: str | None, version: str | None) -> str | None:
    """Return *version* only when the specifier pins one concrete release.

    A vulnerability lookup answers "is THIS release affected?". That question is only
    meaningful when the manifest admits exactly one release. Under PEP 440 that is ``==``
    with a fully concrete version: floors (``>=``, ``>``), caps (``<=``, ``<``), exclusions
    (``!=``), compatible releases (``~=``) and wildcard equality (``==1.*``) all admit more
    than one, so the installed version is unknown and must not be passed off as a pin.
    """
    if operator != "==" or not version or "*" in version:
        return None
    try:
        Version(version)
    except InvalidVersion:
        return None
    return version


def _extract_python_requirement(spec: str) -> tuple[str, str | None] | None:
    """Extract a package and a concrete PEP 440 pin from a PEP 508 requirement.

    ``packaging`` parses complete specifiers rather than accepting a numeric prefix.
    That keeps valid PEP 440 versions such as ``10.0.0rc1``, ``10.0.0.post1``,
    and ``1!10.0`` intact for OSV queries.
    """
    try:
        requirement = Requirement(spec)
    except InvalidRequirement:
        return None

    specifiers = list(requirement.specifier)
    if len(specifiers) != 1:
        return requirement.name, None
    specifier = specifiers[0]
    return requirement.name, _pinned_version(specifier.operator, specifier.version)


def _logical_requirement_lines(content: str) -> Iterator[tuple[int, str]]:
    """Join pip-style continuations and retain each logical line's first line number."""
    parts: list[str] = []
    start_line = 1

    for line_num, raw_line in enumerate(io.StringIO(content), 1):
        line = raw_line.rstrip("\r\n")
        if not parts:
            start_line = line_num

        is_comment = line.lstrip().startswith("#")
        if line.endswith("\\") and not is_comment:
            parts.append(line.strip("\\"))
            continue

        if is_comment:
            # pip prefixes a comment that closes a continued line with a space,
            # allowing its later comment-stripping pass to recognize it.
            line = " " + line
        parts.append(line)
        yield start_line, "".join(parts)
        parts = []

    if parts:
        yield start_line, "".join(parts)


def _strip_pip_per_requirement_options(line: str) -> str:
    """Remove pip-only options while preserving the original PEP 508 prefix."""
    quote: str | None = None
    escaped = False
    token_start = True

    for index, char in enumerate(line):
        if escaped:
            escaped = False
            token_start = False
        elif char == "\\":
            escaped = True
            token_start = False
        elif quote:
            if char == quote:
                quote = None
        elif char in {"'", '"'}:
            quote = char
            token_start = False
        elif char.isspace():
            token_start = True
        elif token_start and char == "-":
            return line[:index].rstrip()
        else:
            token_start = False
    return line


def _pinned_npm_version(spec: str) -> str | None:
    """Return the pinned version of an npm dependency spec, or None for any range.

    npm defaults to caret ranges, so ``"^1.8.3"`` is *not* a pin: stripping the operator
    turns a range into a concrete release that the project may never install.
    """
    candidate = spec.strip()
    if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", candidate):
        return candidate
    return None


def _strip_leading_bom(content: str) -> str:
    """Drop leading UTF-8 byte-order marks from dependency manifest text.

    decode_text() decodes with plain "utf-8", which never strips a leading
    byte-order mark. Left in place, U+FEFF makes the first requirement of a
    requirements.txt unparseable, and json.loads() and tomllib.loads() reject
    a JSON or TOML manifest outright, leaving the file to a dependency parse
    error (a package.json keeps only what its line-scan fallback finds). pip
    accepts the mark in requirements files, and npm, pipenv and uv accept it
    in their own manifests and lockfiles. Only leading marks are removed: a
    U+FEFF inside the file stays part of the text.

    The strip is scoped to manifest parsing: decode_text() itself stays
    untouched because other analyzers treat U+FEFF as a hidden-character
    injection signal in file bodies. Removing it does not shift line numbers,
    since the mark sits before the first line break.
    """
    # Single linear prefix strip: a per-character slicing loop would copy
    # ~n(n-1)/2 characters for n leading BOMs before any parser limit is
    # checked, with no cancellation point in this preprocessing step.
    return content.lstrip("\ufeff")


def _extract_packages_from_requirements(
    content: str,
    *,
    limit: int | None = None,
) -> list[tuple[str, str | None, int]]:
    """Extract (package_name, version_or_None, line_number) from requirements.txt format."""
    results, _largest_omitted = _extract_packages_from_requirements_detailed(
        content,
        limit=limit,
    )
    return results


def _extract_packages_from_requirements_detailed(
    content: str,
    *,
    limit: int | None = None,
) -> tuple[list[tuple[str, str | None, int]], int | None]:
    """Extract bounded requirements and measure any oversized logical specifier."""
    results: list[tuple[str, str | None, int]] = []
    largest_omitted: int | None = None
    if limit is not None and limit <= 0:
        return results, largest_omitted
    content = _strip_leading_bom(content)
    for line_num, line in _logical_requirement_lines(content):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # pip treats a whitespace-prefixed ``#`` as an inline comment, while
        # PEP 508 parsing does not. Preserve normal requirements.txt behavior
        # before handing the complete requirement to ``packaging``.
        line = re.split(r"\s+#", line, maxsplit=1)[0]
        line = _strip_pip_per_requirement_options(line)
        if len(line) > MAX_DEPENDENCY_SPEC_CHARS:
            largest_omitted = max(largest_omitted or 0, len(line))
            continue
        requirement = _extract_python_requirement(line)
        if requirement:
            name, version = requirement
            results.append((name, version, line_num))
            if limit is not None and len(results) >= max(0, limit):
                break
    return results, largest_omitted


_NPM_DEPENDENCY_SECTIONS = (
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
)


def _package_json_line(content: str, section: str, name: str) -> int:
    """Best-effort line for a dependency entry, so findings keep pointing somewhere useful.

    Parsing JSON loses positions, and the search starts at the section header so a name that
    also appears in ``scripts`` does not win.
    """
    return _package_json_lines(content, [(section, name)]).get((section, name), 1)


_JSON_OBJECT_KEY_RE = re.compile(r'"((?:\\.|[^"\\])*)"\s*:')


def _package_json_lines(
    content: str,
    requested: list[tuple[str, str]],
) -> dict[tuple[str, str], int]:
    """Locate dependency keys in one bounded pass instead of rescanning per package."""
    requested_by_name: dict[str, set[str]] = {}
    encoded_to_name: dict[str, str] = {}
    for section, name in requested:
        requested_by_name.setdefault(name, set()).add(section)
        encoded_to_name[json.dumps(name, ensure_ascii=True)[1:-1]] = name
    if not requested_by_name:
        return {}

    section_starts: dict[str, int] = {}
    for section in _NPM_DEPENDENCY_SECTIONS:
        header = re.search(rf'"{re.escape(section)}"\s*:', content)
        section_starts[section] = header.end() if header else 0

    positions: dict[tuple[str, str], int] = {}
    for match in _JSON_OBJECT_KEY_RE.finditer(content):
        matched_name = encoded_to_name.get(match.group(1))
        if matched_name is None:
            continue
        for section in requested_by_name[matched_name]:
            key = (section, matched_name)
            if key not in positions and match.start() >= section_starts.get(section, 0):
                positions[key] = match.start()
        if len(positions) >= len(requested):
            break

    ordered_positions = sorted((position, key) for key, position in positions.items())
    line_numbers: dict[tuple[str, str], int] = {}
    position_index = 0
    line_number = 1
    for newline in re.finditer("\n", content):
        while (
            position_index < len(ordered_positions)
            and ordered_positions[position_index][0] < newline.start()
        ):
            _position, key = ordered_positions[position_index]
            line_numbers[key] = line_number
            position_index += 1
        line_number += 1
    while position_index < len(ordered_positions):
        _position, key = ordered_positions[position_index]
        line_numbers[key] = line_number
        position_index += 1
    return line_numbers


def _extract_packages_from_package_json_scan(
    content: str,
    *,
    limit: int | None = None,
) -> list[tuple[str, str | None, int]]:
    """Line-oriented fallback, used only when the manifest is not valid JSON."""
    results: list[tuple[str, str | None, int]] = []
    if limit is not None and limit <= 0:
        return results
    in_deps = False
    for i, line in enumerate(content.splitlines(), 1):
        stripped = line.strip()
        if re.search(
            r'"(?:dependencies|devDependencies|peerDependencies|optionalDependencies)"', stripped
        ):
            in_deps = True
            continue
        if in_deps and stripped.startswith("}"):
            in_deps = False
            continue
        if in_deps:
            m = re.match(r'"([^"]+)"\s*:\s*"([^"]*)"', stripped)
            if m:
                results.append((m.group(1), _pinned_npm_version(m.group(2)), i))
                if limit is not None and len(results) >= max(0, limit):
                    break
    return results


def _extract_packages_from_package_json(
    content: str,
    *,
    limit: int | None = None,
    on_parse_error: Callable[[str], None] | None = None,
) -> list[tuple[str, str | None, int]]:
    """Extract (package_name, version_or_None, line_number) from package.json content.

    package.json is JSON, so it is parsed as JSON. Scanning it line by line made the result
    depend on formatting: a manifest written on a single line — which is valid, and what many
    generators emit — never entered the dependency section at all and yielded *no* dependencies,
    silently. The line-oriented scan remains as a fallback for manifests that do not parse.
    """
    if limit is not None and limit <= 0:
        return []
    content = _strip_leading_bom(content)
    try:
        data = json.loads(content)
    except (ValueError, TypeError) as error:
        if on_parse_error is not None:
            on_parse_error(type(error).__name__)
        return _extract_packages_from_package_json_scan(content, limit=limit)
    if not isinstance(data, dict):
        return []
    # npm installs an optionalDependencies entry in place of a same-name "dependencies" entry.
    optional = data.get("optionalDependencies")
    overridden = set(optional) if isinstance(optional, dict) else set()
    dependencies: list[tuple[str, str, str]] = []
    for section in _NPM_DEPENDENCY_SECTIONS:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(name, str) or not isinstance(spec, str):
                continue
            if section == "dependencies" and name in overridden:
                continue
            dependencies.append((section, name, spec))
            if limit is not None and len(dependencies) >= max(0, limit):
                break
        if limit is not None and len(dependencies) >= max(0, limit):
            break
    line_numbers = _package_json_lines(
        content,
        [
            (section, name)
            for section, name, _spec in dependencies
            if len(name) <= MAX_DEPENDENCY_NAME_CHARS
        ],
    )
    return [
        (
            name,
            (_pinned_npm_version(spec) if len(spec) <= MAX_DEPENDENCY_SPEC_CHARS else None),
            line_numbers.get((section, name), 1),
        )
        for section, name, spec in dependencies
    ]


# A single concrete version: no whitespace, ``||`` disjunctions, commas or wildcards.
_POETRY_CONCRETE_VERSION_RE = re.compile(r"[0-9][A-Za-z0-9.!+_-]*")


def _poetry_constraint_spec(name: str, constraint: object) -> str:
    """Render a Poetry ``name = constraint`` entry as a PEP 508 string.

    Poetry treats a bare version (``"2.31.0"``) as an exact pin, so it becomes
    ``name==2.31.0`` and reaches ``_pinned_version``. Ranges and Poetry-only operators
    (``^2.28``, ``~2.28``, ``*``, ``>=1,<2``, ``1.2.3 || 1.2.4``) admit many releases and stay unpinned, as do
    git/path/url dependencies and multiple-constraint lists. Lockfile reconciliation fills
    exact versions from ``poetry.lock`` when present.
    """
    if isinstance(constraint, dict):
        constraint = constraint.get("version")
    if not isinstance(constraint, str):
        return name
    version = constraint.strip()
    if version.startswith("=="):
        version = version[2:].strip()
    if _POETRY_CONCRETE_VERSION_RE.fullmatch(version):
        return f"{name}=={version}"
    return name


def _collect_tool_table_specs(
    tool: dict[str, object],
    extend_specs: Callable[[object], None],
    hints: dict[str, re.Pattern[str]],
    *,
    full: Callable[[], bool],
) -> None:
    """Feed Poetry/PDM/Hatch/uv dependency tables through the bounded ``extend_specs``.

    Reads ``[tool.poetry.dependencies]``, ``[tool.poetry.dev-dependencies]``,
    ``[tool.poetry.group.<name>.dependencies]``, ``[tool.pdm.dev-dependencies]``,
    ``[tool.hatch.envs.<name>.dependencies]`` and ``[tool.uv.dev-dependencies]``.
    Poetry's ``python`` key constrains the interpreter, not a package, and is skipped.
    """

    def poetry_table(table: object) -> None:
        if not isinstance(table, dict):
            return
        for name, constraint in table.items():
            if full():
                return
            if not isinstance(name, str) or name.lower() == "python":
                continue
            spec = _poetry_constraint_spec(name, constraint)
            hints.setdefault(
                spec,
                re.compile(rf"(?m)^[ \t]*[\"']?{re.escape(name)}[\"']?[ \t]*="),
            )
            extend_specs([spec])

    poetry = tool.get("poetry")
    if isinstance(poetry, dict):
        poetry_table(poetry.get("dependencies"))
        poetry_table(poetry.get("dev-dependencies"))
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group in groups.values():
                if full():
                    break
                if isinstance(group, dict):
                    poetry_table(group.get("dependencies"))

    pdm = tool.get("pdm")
    if isinstance(pdm, dict):
        dev = pdm.get("dev-dependencies")
        if isinstance(dev, dict):
            for group in dev.values():
                if full():
                    break
                extend_specs(group)

    hatch = tool.get("hatch")
    if isinstance(hatch, dict):
        envs = hatch.get("envs")
        if isinstance(envs, dict):
            for env in envs.values():
                if full():
                    break
                if isinstance(env, dict):
                    extend_specs(env.get("dependencies"))

    uv = tool.get("uv")
    if isinstance(uv, dict):
        extend_specs(uv.get("dev-dependencies"))


def _extract_packages_from_pyproject(
    content: str,
    *,
    limit: int | None = None,
    on_parse_error: Callable[[str], None] | None = None,
) -> list[tuple[str, str | None, int]]:
    """Extract (package_name, version_or_None, line_number) from pyproject.toml.

    Reads PEP 621 ``[project]`` ``dependencies`` / ``optional-dependencies``,
    PEP 735 ``[dependency-groups]``, ``[build-system].requires`` and the
    tool-specific tables of Poetry, PDM, Hatch and uv (see
    ``_collect_tool_table_specs``). Standard
    metadata keys (``requires-python``, ``name``, ``version``, ...) are not
    dependencies and must not be looked up as packages.
    """
    if limit is not None and limit <= 0:
        return []
    content = _strip_leading_bom(content)
    try:
        data = tomllib.loads(content)
    except (ValueError, RecursionError) as error:
        if on_parse_error is not None:
            on_parse_error(type(error).__name__)
        return []

    specs: list[str] = []
    hints: dict[str, re.Pattern[str]] = {}

    def extend_specs(values: object) -> None:
        if not isinstance(values, list):
            return
        for value in values:
            if limit is not None and len(specs) >= max(0, limit):
                return
            if isinstance(value, str):
                specs.append(value)
                if limit is not None and len(specs) >= max(0, limit):
                    return

    project = data.get("project")
    if isinstance(project, dict):
        extend_specs(project.get("dependencies"))
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for group in optional.values():
                extend_specs(group)
                if limit is not None and len(specs) >= max(0, limit):
                    break
    groups = data.get("dependency-groups")
    if isinstance(groups, dict) and (limit is None or len(specs) < max(0, limit)):
        for group in groups.values():
            extend_specs(group)
            if limit is not None and len(specs) >= max(0, limit):
                break
    build_system = data.get("build-system")
    if isinstance(build_system, dict) and (limit is None or len(specs) < max(0, limit)):
        extend_specs(build_system.get("requires"))
    tool = data.get("tool")
    if isinstance(tool, dict):
        _collect_tool_table_specs(
            tool,
            extend_specs,
            hints,
            full=lambda: limit is not None and len(specs) >= max(0, limit),
        )

    results: list[tuple[str, str | None, int]] = []
    for spec in specs:
        requirement = _extract_python_requirement(spec)
        if not requirement:
            continue
        name, version = requirement
        hint = hints.get(spec)
        if hint is not None:
            match = hint.search(content)
            idx = match.start() if match else -1
        else:
            idx = content.find(spec)
        line_num = get_line_number(content, idx) if idx >= 0 else 1
        results.append((name, version, line_num))
        if limit is not None and len(results) >= max(0, limit):
            break
    return results


_PIPFILE_METADATA_SECTIONS = frozenset({"source", "requires", "scripts", "pipenv"})
_TOML_KEY_RE = re.compile(r"""^[ \t]*("(?:\\.|[^"\\])*"|'[^']*'|[A-Za-z0-9_-]+)[ \t]*=""")
_JSON_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"|[{}\[\]]')
_JSON_KEY_SUFFIX_RE = re.compile(r"\s*:")
_TOML_TOKEN_RE = re.compile(r'''"""|\x27{3}|"(?:\\.|[^"\\])*"|'[^']*'|\#.*|[\[\]{}]''')
_TOML_MULTILINE_END_RE = {
    '"""': re.compile(r'(?<!\\)(?:\\\\)*"{3,5}'),
    "'''": re.compile("'{3,5}"),
}


def _toml_statement_lines(content: str) -> Iterator[tuple[int, str]]:
    """Yield physical statement starts, excluding array and multiline-string contents."""
    depth = 0
    multiline_quote: str | None = None
    for line_number, line in enumerate(io.StringIO(content), 1):
        starts_statement = multiline_quote is None and depth == 0
        position = 0
        if multiline_quote is not None:
            closing = _TOML_MULTILINE_END_RE[multiline_quote].search(line)
            if closing is None:
                continue
            multiline_quote = None
            position = closing.end()
        while token := _TOML_TOKEN_RE.search(line, position):
            quote = token.group(0)
            if quote.startswith("#"):
                break
            position = token.end()
            if quote in {"[", "{"}:
                depth += 1
            elif quote in {"]", "}"}:
                depth -= 1
            elif quote in _TOML_MULTILINE_END_RE:
                closing = _TOML_MULTILINE_END_RE[quote].search(line, position)
                if closing is None:
                    multiline_quote = quote
                    break
                position = closing.end()
        if starts_statement:
            yield line_number, line


def _pipenv_package_lines(
    content: str, requested: set[tuple[str, str]], *, is_lockfile: bool
) -> dict[tuple[str, str], int]:
    """Index package keys once, retaining separate locations for each category."""
    locations: dict[tuple[str, str], int] = {}
    if not requested:
        return locations
    if is_lockfile:
        depth = 0
        section = ""
        line = 1
        position = 0
        for token in _JSON_TOKEN_RE.finditer(content):
            line += content.count("\n", position, token.start())
            position = token.start()
            value = token.group(0)
            if value in {"{", "["}:
                depth += 1
            elif value in {"}", "]"}:
                depth -= 1
            elif depth in {1, 2} and _JSON_KEY_SUFFIX_RE.match(content, token.end()):
                key = json.loads(value)
                if depth == 1:
                    section = key
                elif (section, key) in requested:
                    locations[(section, key)] = line
        return locations

    section = ""
    for line_number, line in _toml_statement_lines(content):
        stripped = line.strip()
        if stripped.startswith("["):
            try:
                header = tomllib.loads(stripped)
            except tomllib.TOMLDecodeError:
                section = ""
                continue
            section = next(iter(header), "")
            children = header.get(section)
            if isinstance(children, dict):
                for name in children:
                    if (section, name) in requested:
                        locations[(section, name)] = line_number
            continue
        key_match = _TOML_KEY_RE.match(line)
        if key_match is None:
            continue
        try:
            key = next(iter(tomllib.loads(f"{key_match.group(1)} = 0")))
        except tomllib.TOMLDecodeError:
            continue
        if (section, key) in requested:
            locations[(section, key)] = line_number
    return locations


def _extract_packages_from_pipenv(
    content: str,
    *,
    is_lockfile: bool,
    limit: int | None = None,
) -> tuple[list[tuple[str, str | None, int]], list[OsvQueryLimitation]]:
    """Extract bounded Pipenv registry dependencies without executing project code.

    Pipfile uses TOML package tables; Pipfile.lock uses JSON categories containing
    all resolved direct and transitive packages. Metadata is never a dependency.
    Non-registry sources and malformed entries remain explicit coverage gaps.
    """
    entry_limit = MAX_DEPENDENCY_PACKAGES_PER_FILE if limit is None else max(0, limit)
    if entry_limit == 0:
        return [], []
    content = _strip_leading_bom(content)
    try:
        data = json.loads(content) if is_lockfile else tomllib.loads(content)
    except (ValueError, RecursionError) as error:
        return [], [
            OsvQueryLimitation(
                reason=LedgerReason.DEPENDENCY_PARSE_ERROR,
                error_class=type(error).__name__,
            )
        ]
    if not isinstance(data, dict):
        return [], [OsvQueryLimitation(reason=LedgerReason.DEPENDENCY_PARSE_ERROR)]

    results: list[tuple[str, str | None, int]] = []
    location_keys: list[tuple[str, str]] = []
    limitations: list[OsvQueryLimitation] = []
    limitation_keys: set[tuple[LedgerReason, str | None]] = set()

    def note(limitation: OsvQueryLimitation) -> None:
        key = (limitation.reason, limitation.error_class)
        if key not in limitation_keys:
            limitations.append(limitation)
            limitation_keys.add(key)

    seen = 0
    for section, entries in data.items():
        if section in ({"_meta"} if is_lockfile else _PIPFILE_METADATA_SECTIONS):
            continue
        if not isinstance(entries, dict):
            note(OsvQueryLimitation(reason=LedgerReason.DEPENDENCY_PARSE_ERROR))
            continue
        for name, entry in entries.items():
            seen += 1
            if seen > entry_limit:
                note(
                    OsvQueryLimitation(
                        reason=LedgerReason.OUTPUT_LIMIT,
                        observed_records=seen,
                        limit_records=entry_limit,
                    )
                )
                break
            if len(name) > MAX_DEPENDENCY_NAME_CHARS:
                note(
                    OsvQueryLimitation(
                        reason=LedgerReason.SIZE_LIMIT,
                        observed_characters=len(name),
                        limit_characters=MAX_DEPENDENCY_NAME_CHARS,
                    )
                )
                continue
            if isinstance(entry, dict):
                if any(source in entry for source in ("git", "path", "file", "hg", "svn", "bzr")):
                    note(
                        OsvQueryLimitation(
                            reason=LedgerReason.DEPENDENCY_PARSE_ERROR,
                            error_class="UnsupportedDependencySource",
                        )
                    )
                    continue
                spec = entry.get("version", "" if is_lockfile else "*")
            else:
                spec = entry if not is_lockfile else None
            if not isinstance(spec, str):
                requirement = None
            elif len(spec) > MAX_DEPENDENCY_SPEC_CHARS:
                note(
                    OsvQueryLimitation(
                        reason=LedgerReason.SIZE_LIMIT,
                        observed_characters=len(spec),
                        limit_characters=MAX_DEPENDENCY_SPEC_CHARS,
                    )
                )
                continue
            else:
                requirement = _extract_python_requirement(
                    name if spec.strip() == "*" else f"{name}{spec}"
                )
            if requirement is None or requirement[0] != name:
                note(OsvQueryLimitation(reason=LedgerReason.DEPENDENCY_PARSE_ERROR))
                continue
            if is_lockfile and requirement[1] is None:
                note(OsvQueryLimitation(reason=LedgerReason.DEPENDENCY_PARSE_ERROR))
                continue
            results.append((*requirement, 1))
            location_keys.append((section, name))
        if seen > entry_limit:
            break
    locations = _pipenv_package_lines(content, set(location_keys), is_lockfile=is_lockfile)
    return [
        (name, version, locations.get(key, 1))
        for (name, version, _line), key in zip(results, location_keys, strict=True)
    ], limitations


def _is_pipenv_lockfile(file_path: str) -> bool:
    return Path(file_path).name.lower() == "pipfile.lock"


def _normalize_package_name(name: str) -> str:
    """Normalize package names the same way OSV/fallback coverage does."""
    return name.lower().replace("_", "-")


def _dependency_filename(file_path: str) -> str:
    """Return a normalized basename so documentation is not mistaken for a manifest."""
    return file_path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _is_requirements_file(file_path: str) -> bool:
    normalized_path = file_path.replace("\\", "/").lower()
    path_parts = normalized_path.split("/")
    filename = path_parts[-1]
    if filename in {"requirements", "requirements.txt", "requirements.in"} or re.fullmatch(
        r"(?:requirements[-_][a-z0-9_-]+|[a-z0-9][a-z0-9_-]*[-_]requirements)\.(?:txt|in)",
        filename,
    ):
        return True
    return "requirements" in path_parts[:-1] and bool(
        re.fullmatch(r"[a-z0-9][a-z0-9_-]*\.(?:txt|in)", filename)
    )


def _is_python_lockfile(file_path: str) -> bool:
    return _dependency_filename(file_path) in {"uv.lock", "poetry.lock"} or _is_pipenv_lockfile(
        file_path
    )


def _normalize_npm_package_name(name: str) -> str:
    """Normalize an npm package name.

    Deliberately *not* ``_normalize_package_name``: that one folds ``_`` into ``-`` for PyPI,
    where the two are the same project. On npm they are different packages — ``string_decoder``
    and ``string-decoder`` both exist — so folding them would resolve a dependency against
    another package's lockfile entry.
    """
    return name.strip().lower()


def _is_npm_lockfile(file_path: str) -> bool:
    return _dependency_filename(file_path) in {"package-lock.json", "npm-shrinkwrap.json"}


def _is_dependency_manifest(file_path: str) -> bool:
    """Recognize supported manifest names, not prose files that merely mention them."""
    filename = _dependency_filename(file_path)
    return (
        _is_requirements_file(file_path)
        or filename in {"package.json", "pyproject.toml", "setup.py", "pipfile", "pipfile.lock"}
        or _is_python_lockfile(file_path)
        or _is_npm_lockfile(file_path)
    )


def _npm_lock_line_index(content: str) -> dict[str, int]:
    """Map each JSON key to the first line it appears on, in a single pass.

    The obvious implementation — search the file once per package — is quadratic, because both
    the search and the offset-to-line conversion restart from the top every time. On a 5000-entry
    lockfile that cost 6.3s, and lockfiles that size are ordinary. One pass costs ~20ms.
    """
    index: dict[str, int] = {}
    line = 1
    pos = 0
    for match in re.finditer(r'"((?:[^"\\]|\\.)*)"\s*:', content):
        line += content.count("\n", pos, match.start())
        pos = match.start()
        index.setdefault(match.group(1), line)
    return index


def _npm_lock_entries(
    content: str,
    *,
    limit: int | None = None,
    on_parse_error: Callable[[str], None] | None = None,
) -> list[tuple[str, str, int, int]]:
    """Extract (name, version, line, depth) for every install recorded in an npm lockfile.

    Covers both layouts: ``lockfileVersion`` 2/3 keep every install under ``packages`` keyed by
    install path, while version 1 nests ``dependencies``. The root entry (empty key) is the
    project itself, not a dependency, and is skipped.

    *depth* is 0 for a top-level install and grows with nesting, which is what tells a direct
    dependency from a transitive one — the manifest's ``^1.2.3`` resolves to the top-level copy.

    Deduplication is by name *and* version, never by name alone: npm installs the same package
    at several versions routinely, nesting the odd ones out under their dependents. Keeping one
    entry per name would drop the others silently, and the dropped copy is as installed — and as
    exploitable — as the one that happened to be seen first.
    """
    if limit is not None and limit <= 0:
        return []
    content = _strip_leading_bom(content)
    try:
        data = json.loads(content)
    except (ValueError, RecursionError) as error:
        if on_parse_error is not None:
            on_parse_error(type(error).__name__)
        return []
    except TypeError:
        return []
    if not isinstance(data, dict):
        return []

    line_index = _npm_lock_line_index(content)
    entries: list[tuple[str, str, int, int]] = []
    seen: set[tuple[str, str]] = set()

    def add(name: object, version: object, key: str, depth: int) -> None:
        if not isinstance(name, str) or not name.strip():
            return
        if not isinstance(version, str) or not version.strip():
            return
        name, version = name.strip(), version.strip()
        identity = (_normalize_npm_package_name(name), version)
        if identity in seen:
            return
        seen.add(identity)
        entries.append((name, version, line_index.get(key, 1), depth))

    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, entry in packages.items():
            if not path or not isinstance(entry, dict):
                continue
            # "node_modules/a/node_modules/b" is package b installed under a: the name is the
            # last segment, and "name" is only present for aliased installs.
            name = entry.get("name")
            if not isinstance(name, str) or not name.strip():
                name = path.split("node_modules/")[-1]
            add(name, entry.get("version"), path, path.count("node_modules/") - 1)
            if limit is not None and len(entries) >= limit:
                return entries

    # Keep one iterator per level so deep legacy locks retain depth-first installation order.
    tree = data.get("dependencies")
    frames = [iter(tree.items())] if isinstance(tree, dict) else []
    while frames:
        item = next(frames[-1], None)
        if item is None:
            frames.pop()
            continue
        name, entry = item
        if not isinstance(entry, dict):
            continue
        add(name, entry.get("version"), name, len(frames) - 1)
        if limit is not None and len(entries) >= limit:
            break
        children = entry.get("dependencies")
        if isinstance(children, dict) and children:
            frames.append(iter(children.items()))
    return entries


def _extract_packages_from_npm_lock(
    content: str,
    *,
    limit: int | None = None,
    on_parse_error: Callable[[str], None] | None = None,
) -> list[tuple[str, str | None, int]]:
    """Extract exact package versions from an npm lockfile."""
    return [
        (name, version, line)
        for name, version, line, _depth in _npm_lock_entries(
            content, limit=limit, on_parse_error=on_parse_error
        )
    ]


def _toml_lock_package_lines(content: str) -> Iterator[int]:
    """Yield the name line (or table header) for each package in table order."""
    header = 0
    for number, line in _toml_statement_lines(content):
        stripped = line.lstrip(" \t")
        if stripped.startswith("["):
            if header:
                yield header
                header = 0
            if stripped.startswith("[[") and tomllib.loads(stripped) == {"package": [{}]}:
                header = number
        elif header and (match := _TOML_KEY_RE.match(line)):
            key = match[1]
            if key in {"name", "'name'", '"name"'} or (
                "\\" in key and "name" in tomllib.loads(f"{key} = 0")
            ):
                yield number
                header = 0
    if header:
        yield header


def _extract_packages_from_toml_lock(
    content: str,
    *,
    limit: int | None = None,
    on_parse_error: Callable[[str], None] | None = None,
) -> list[tuple[str, str | None, int]]:
    """Extract exact package versions from TOML lockfiles such as uv.lock and poetry.lock."""
    if limit is not None and limit <= 0:
        return []
    content = _strip_leading_bom(content)
    try:
        data = tomllib.loads(content)
    except (ValueError, RecursionError) as error:
        if on_parse_error is not None:
            on_parse_error(type(error).__name__)
        return []
    packages = data.get("package")
    if not isinstance(packages, list):
        return []
    results: list[tuple[str, str | None, int]] = []
    lines = _toml_lock_package_lines(content)
    for package in packages:
        line_num = next(lines, 1)
        if not isinstance(package, dict):
            continue
        name = package.get("name")
        version = package.get("version")
        if not isinstance(name, str) or not name.strip():
            continue
        version_value = version.strip() if isinstance(version, str) and version.strip() else None
        results.append((name, version_value, line_num))
        if limit is not None and len(results) >= max(0, limit):
            break
    return results


def _apply_locked_versions(
    packages: list[tuple[str, str | None, int]],
    locked_versions: Mapping[str, str | None] | None,
    normalize: Callable[[str], str] = _normalize_package_name,
) -> list[tuple[str, str | None, int]]:
    """Prefer lockfile versions for manifest dependencies without exact versions."""
    if not locked_versions:
        return packages
    resolved: list[tuple[str, str | None, int]] = []
    for name, version, line_num in packages:
        locked_version = locked_versions.get(normalize(name))
        resolved.append((name, version or locked_version, line_num))
    return resolved


def _python_lock_scope(file_path: str) -> tuple[str, bool]:
    """Associate Pipenv locks only with sibling Pipfiles, not other manifests."""
    path = Path(file_path)
    return str(path.parent), path.name.lower() in {"pipfile", "pipfile.lock"}


def _collect_locked_versions(
    file_cache: dict[str, str],
    components: list[str],
    *,
    file_path: str = "requirements.txt",
    limit: int = MAX_DEPENDENCY_PACKAGES_PER_SCAN,
) -> dict[str, str]:
    """Build the exact version map associated with a Python manifest."""
    locked_versions, _limitations = _collect_locked_versions_detailed(
        file_cache,
        components,
        limit=limit,
    )
    return locked_versions.get(_python_lock_scope(file_path), {})


def _collect_locked_versions_detailed(
    file_cache: dict[str, str],
    components: list[str],
    *,
    limit: int = MAX_DEPENDENCY_PACKAGES_PER_SCAN,
    max_files: int | None = None,
    timeout_seconds: float | None = None,
) -> tuple[dict[tuple[str, bool], dict[str, str]], list[tuple[str, OsvQueryLimitation]]]:
    """Build a bounded lock map and identify any manifest whose tail was omitted."""
    locked_versions: dict[tuple[str, bool], dict[str, str]] = {}
    ambiguous_versions: set[tuple[tuple[str, bool], str]] = set()
    limitations: list[tuple[str, OsvQueryLimitation]] = []
    packages_seen = 0
    lockfiles_seen = 0
    file_limit = MAX_DEPENDENCY_FILES_PER_SCAN if max_files is None else max(0, max_files)
    started_at = time.monotonic()
    runtime_limit = (
        MAX_DEPENDENCY_ANALYSIS_SECONDS
        if timeout_seconds is None
        else min(MAX_DEPENDENCY_ANALYSIS_SECONDS, max(0.0, timeout_seconds))
    )
    deadline = started_at + runtime_limit
    for path in components:
        if not _is_python_lockfile(path):
            continue
        lockfiles_seen += 1
        if lockfiles_seen > file_limit:
            limitations.append(
                (
                    path,
                    OsvQueryLimitation(
                        reason=LedgerReason.OUTPUT_LIMIT,
                        observed_records=lockfiles_seen,
                        limit_records=file_limit,
                    ),
                )
            )
            break
        now = time.monotonic()
        if now >= deadline:
            limitations.append(
                (
                    path,
                    OsvQueryLimitation(
                        reason=LedgerReason.RUNTIME_LIMIT,
                        observed_seconds=max(0.0, now - started_at),
                        limit_seconds=runtime_limit,
                    ),
                )
            )
            break
        content = file_cache.get(path)
        if content is None or (not content and not _is_pipenv_lockfile(path)):
            continue
        remaining = max(0, limit - packages_seen)
        if remaining <= 0:
            limitations.append(
                (
                    path,
                    OsvQueryLimitation(
                        reason=LedgerReason.OUTPUT_LIMIT,
                        observed_records=packages_seen + 1,
                        limit_records=max(0, limit),
                    ),
                )
            )
            break
        if _is_pipenv_lockfile(path):
            packages, parse_limitations = _extract_packages_from_pipenv(
                content,
                is_lockfile=True,
                limit=remaining + 1,
            )
            limitations.extend((path, limitation) for limitation in parse_limitations)
        else:
            packages = _extract_packages_from_toml_lock(content, limit=remaining + 1)
        package_limit_exceeded = len(packages) > remaining
        if package_limit_exceeded:
            limitations.append(
                (
                    path,
                    OsvQueryLimitation(
                        reason=LedgerReason.OUTPUT_LIMIT,
                        observed_records=packages_seen + len(packages),
                        limit_records=max(0, limit),
                    ),
                )
            )
            packages = packages[:remaining]
        packages_seen += len(packages)
        scope = _python_lock_scope(path)
        for name, version, _line_num in packages:
            if version:
                project_versions = locked_versions.setdefault(scope, {})
                normalized_name = _normalize_package_name(name)
                key = scope, normalized_name
                if key in ambiguous_versions:
                    continue
                previous_version = project_versions.get(normalized_name)
                if previous_version is not None and previous_version != version:
                    # Different categories or lockfiles can pin different versions.
                    # Keep scanning each pin, but do not guess for an unpinned manifest.
                    project_versions.pop(normalized_name)
                    ambiguous_versions.add(key)
                else:
                    project_versions[normalized_name] = version
        # File-local parse gaps must not prevent resolution in other projects.
        if package_limit_exceeded:
            break
    return locked_versions, limitations


def _collect_npm_locked_versions(
    file_cache: dict[str, str],
    components: list[str],
    *,
    max_files: int | None = None,
    timeout_seconds: float | None = None,
) -> dict[str, Mapping[str, str | None]]:
    """Resolve manifest pins within their own lockfile's installation tree.

    Workspace manifests may use hoisted installs from their lock root, but unrelated
    projects must never borrow those pins. Keep each lockfile's independent vulnerability
    scan separate: nested installs still need auditing even when no manifest resolves to them.
    """
    locked_versions: dict[str, Mapping[str, str | None]] = {}
    owners = {
        str(Path(path).parent): len(Path(path).parent.parts)
        for path in components
        if _is_npm_lockfile(path)
    }
    shrinkwrap_dirs = {
        str(Path(path).parent)
        for path in components
        if _dependency_filename(path) == "npm-shrinkwrap.json"
    }
    manifest_dirs = {
        str(Path(path).parent)
        for path in components
        if _dependency_filename(path) == "package.json"
    }
    started_at = time.monotonic()
    files_read = 0
    for path in components:
        if not _is_npm_lockfile(path):
            continue
        if max_files is not None and files_read >= max_files:
            break
        if timeout_seconds is not None and time.monotonic() - started_at >= timeout_seconds:
            break
        root = Path(path).parent
        if _dependency_filename(path) == "package-lock.json" and str(root) in shrinkwrap_dirs:
            continue  # npm gives shrinkwrap precedence when both files exist.
        content = file_cache.get(path)
        if content is None:
            continue
        files_read += 1
        try:
            data = json.loads(_strip_leading_bom(content))
        except (ValueError, TypeError, RecursionError):
            continue
        if not isinstance(data, dict):
            continue
        installs: dict[PurePosixPath, dict[str, str | None]] = {}
        projects = {PurePosixPath(".")}
        packages = data.get("packages")
        if isinstance(packages, dict):
            for location, entry in packages.items():
                relative = PurePosixPath(location)
                if (
                    not location
                    or relative.is_absolute()
                    or ".." in relative.parts
                    or "\\" in location
                ):
                    continue
                if not isinstance(entry, dict):
                    continue
                if str(root / relative) in manifest_dirs:
                    projects.add(relative)
                owner, separator, name = location.rpartition("node_modules/")
                if not separator or (owner and not owner.endswith("/")):
                    continue
                version = entry.get("version")
                registry_name = entry.get("name")
                pinned = (
                    isinstance(version, str)
                    and version.strip()
                    and not entry.get("link")
                    and not (
                        isinstance(registry_name, str)
                        and registry_name.strip()
                        and registry_name != name
                    )
                )
                # Every occupied install slot shadows its ancestors, as Node's module
                # lookup does. An alias, a local `link: true` install or a slot without
                # a version stays unresolved (None), so ChainMap cannot borrow an unrelated
                # ancestor's registry pin for it; any other slot records its own version.
                installs.setdefault(PurePosixPath(owner), {})[_normalize_npm_package_name(name)] = (
                    version.strip() if pinned else None
                )
        elif isinstance(data.get("dependencies"), dict):
            trees = {PurePosixPath("."): data["dependencies"]}
            for entry in data["dependencies"].values():
                version = entry.get("version") if isinstance(entry, dict) else None
                if not isinstance(version, str) or not version.startswith("file:"):
                    continue
                location = version[5:]
                relative = PurePosixPath(location)
                if (
                    not location
                    or relative == PurePosixPath(".")
                    or relative.is_absolute()
                    or ".." in relative.parts
                    or "\\" in location
                    or str(root / relative) not in manifest_dirs
                ):
                    continue
                # v1 records workspace links here instead of in the packages table.
                projects.add(relative)
                trees[relative] = entry.get("dependencies", {})
            for project, dependencies in trees.items():
                if isinstance(dependencies, dict):
                    installs[project] = {
                        _normalize_npm_package_name(name): entry["version"].strip()
                        for name, entry in dependencies.items()
                        if isinstance(entry, dict)
                        and isinstance(entry.get("version"), str)
                        and entry["version"].strip()
                    }
        for project in projects:
            scope = str(root / project)
            depth = len(root.parts)
            if depth < owners.get(scope, -1):
                continue
            owners[scope] = depth
            locked_versions[scope] = ChainMap(
                *(installs[parent] for parent in (project, *project.parents) if parent in installs)
            )
    return locked_versions


def _version_lt(v1: str, v2: str) -> bool:
    """Simple version comparison: True if v1 < v2 (numeric tuple comparison)."""

    def parts(v: str) -> tuple[int, ...]:
        return tuple(int(x) for x in re.findall(r"\d+", v))

    try:
        return parts(v1) < parts(v2)
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Main analyze() — SC1–SC3 regex patterns
# ---------------------------------------------------------------------------


def _sc2_substitution_ranges(shell_text: str) -> list[tuple[int, int]]:
    """Locate nested output flows; Markdown fences are not shell backticks."""
    ranges: list[tuple[int, int]] = []
    cursor = 0
    while marker := _SC2_SUBSTITUTION_START.search(shell_text, cursor):
        start = marker.start()
        limit = min(len(shell_text), start + _ROOT_GLOB_COMMAND_CHARS)
        skip = (
            _skip_command_substitution if marker.group(0) == "$(" else _skip_backtick_substitution
        )
        end = skip(shell_text, start, limit)
        if end is None:
            ranges.append((start, len(shell_text)))
            break
        ranges.append((start, end))
        cursor = end
    return ranges


def _sc2_has_unproved_compound_context(
    content: str, offset: int, fence_ends: tuple[int, ...]
) -> bool:
    """A child terminator cannot disconnect an enclosing command's output flow.

    This is a conservative ownership guard, not a compound-shell evaluator.
    Balanced quotes and comments cannot close a parent group. Unclosed groups,
    conditionals, loops, case statements and truncated context retain legacy
    evidence rather than granting a single-command boundary.
    """
    start = max(0, offset - _ROOT_GLOB_COMMAND_CHARS)
    fence_index = bisect_right(fence_ends, offset)
    if fence_index and fence_ends[fence_index - 1] >= start:
        start = fence_ends[fence_index - 1]
    elif start > 0:
        return True
    stack: list[str] = []
    endings = {
        "if": "fi",
        "for": "done",
        "while": "done",
        "until": "done",
        "select": "done",
        "case": "esac",
        "begin": "end",
        "function": "end",
        "(": ")",
        "{": "}",
    }
    for token in _SC2_COMPOUND_TOKEN.finditer(content, start, offset):
        if token.lastgroup in {"unclosed_quote", "heredoc"}:
            return True
        if token.lastgroup == "escaped" and any(char in token.group(0) for char in "\r\n"):
            # Shell lexing removes continuations before recognizing reserved words.
            return True
        if token.lastgroup not in {"word", "delimiter"}:
            continue
        value = token.group(0)
        if token.lastgroup == "word" or value == "}":
            boundary = max(content.rfind(char, start, token.start()) for char in "\n;|&(){}")
            if _SC2_CLAUSE_PREFIX.fullmatch(content[boundary + 1 : token.start()]) is None:
                if value == "}":
                    return True
                continue
        if value in endings:
            stack.append(endings[value])
        elif stack and value == stack[-1]:
            stack.pop()
        elif value in {"fi", "done", "esac", "end", "}"}:
            return True
        # A case arm's ')' is not a parenthesis-group close.
        elif value == ")" and ")" in stack:
            return True
    return bool(stack)


def _sc2_shell_command_ranges(content: str, file_type: str) -> tuple[tuple[int, int | None], ...]:
    """Bound fetch/executor matches to a shell command without rewriting source.

    A newline or semicolon after a completed fetch is not a pipe into an
    interpreter elsewhere in the document. Reuse the bounded shell parser so
    quoted newlines, line continuations and nested substitutions stay intact.
    An unproved boundary retains the existing conservative regex behavior.
    """
    ranges: list[tuple[int, int | None]] = []
    # Project fence delimiters once. Inline ticks remain conservative shell syntax.
    shell_text = (
        _markdown_shell_text(content, lambda: None, complete_context=False)
        if file_type in {"markdown", "text"}
        else content
    )
    proof_text = shell_text
    if file_type in {"markdown", "text"}:
        # Logical lines establish documentary ownership, but Unicode/control
        # separators remain native shell argument data during command parsing.
        proof_text = LOGICAL_LINE_BREAK.sub(
            lambda line_break: "\n" + " " * (len(line_break.group(0)) - 1), shell_text
        )
    fences = tuple(
        (fence.start(), fence.end())
        for fence in _SC2_FENCE_LINE.finditer(content)
        if shell_text[fence.start("marker") : fence.end("marker")].isspace()
    )
    fence_starts = tuple(start for start, _ in fences)
    fence_ends = tuple(end for _, end in fences)
    substitutions = _sc2_substitution_ranges(shell_text)
    substitution_index = 0
    for fetch in _SC2_FETCH_COMMAND.finditer(content):
        while (
            substitution_index < len(substitutions)
            and substitutions[substitution_index][1] <= fetch.start()
        ):
            substitution_index += 1
        if (
            substitution_index < len(substitutions)
            and substitutions[substitution_index][0] < fetch.start()
        ):
            # A parent echo/printf can pass substitution output into a later
            # interpreter. A child command's newline/closing delimiter does
            # not prove that the fetch and outer executor are disconnected.
            ranges.append((fetch.start(), None))
            break
        if _sc2_has_unproved_compound_context(
            shell_text, fetch.start(), fence_ends
        ) or _sc2_has_unproved_compound_context(proof_text, fetch.start(), fence_ends):
            ranges.append((fetch.start(), None))
            break
        fence_index = bisect_right(fence_starts, fetch.start())
        document_end = fence_starts[fence_index] if fence_index < len(fences) else len(content)
        parse_start = max(0, fetch.start() - _ROOT_GLOB_COMMAND_CHARS)
        # One extra character distinguishes a parser limit from a genuine EOF.
        parse_end = min(document_end, fetch.start() + 4 + _ROOT_GLOB_COMMAND_CHARS + 1)
        _, local_end, limited = _bounded_shell_tokens(
            shell_text[parse_start:parse_end],
            fetch.start() - parse_start,
            fetch.start() + 4 - parse_start,
        )
        command_end = parse_start + local_end
        if (
            limited
            or content[command_end : command_end + 1] in {"'", '"', "`", ")"}
            # CMD caret continuation is outside the Bourne parser's proof.
            or re.search(r"\^[ \t]*\r?$", content[fetch.start() : command_end]) is not None
            # A logical-line view cannot turn argument data into a group close.
            or _sc2_has_unproved_compound_context(shell_text, command_end, fence_ends)
            or _sc2_has_unproved_compound_context(proof_text, command_end, fence_ends)
        ):
            # Preserve legacy nonoverlapping matching on uncertain syntax,
            # rather than repeatedly parsing overlapping suffixes.
            ranges.append((fetch.start(), None))
            break
        executor = _SC2_ATTACHED_EXECUTOR.match(content, command_end)
        if executor is not None:
            ranges.append((fetch.start(), executor.end()))
    return tuple(ranges)


def _iter_sc2_shell_matches(
    pattern: str,
    content: str,
    command_ranges: tuple[tuple[int, int | None], ...],
) -> Iterator[re.Match[str]]:
    compiled = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    covered = 0
    for start, end in command_ranges:
        if end is None:
            yield from static_runner.iter_pattern_matches(
                compiled, content, start=max(start, covered)
            )
            return
        if start < covered:
            continue
        match = compiled.match(content, start, end)
        if match is not None:
            yield match
            covered = match.end()


def analyze(
    content: str,
    file_path: str,
    file_type: str,
    *,
    check_runtime: Callable[[], None] = lambda: None,
) -> list[AnalyzerFinding]:
    """Analyze content for supply chain patterns (SC1–SC3, SC7)."""
    findings: list[AnalyzerFinding] = []
    line_starts = logical_line_starts(content)
    content_lines = content.splitlines()
    shell_command_ranges = _sc2_shell_command_ranges(content, file_type)

    def loc(ln: int) -> Location:
        return Location(file=file_path, start_line=ln)

    def ctx(start: int) -> str:
        line_num = bisect_right(line_starts, start)
        return get_context_from_lines(
            content_lines,
            line_num,
            column=start - line_starts[line_num - 1],
        )

    def line_number(start: int) -> int:
        return bisect_right(line_starts, start)

    tag = [PatternCategory.SUPPLY_CHAIN.value]

    is_dep_file = _is_dependency_manifest(file_path)
    # An npm lockfile pins every install to an exact version. The ranges it also
    # records are the installed packages' own declared requirements, so they are
    # not unpinned dependencies of the skill.
    if is_dep_file and not _is_npm_lockfile(file_path):
        for pattern, confidence in SC1_PATTERNS:
            matches = (
                static_runner.iter_paragraph_matches
                if (pattern, confidence) in SC1_PROSE_PATTERNS
                else static_runner.iter_pattern_matches
            )
            for match in matches(pattern, content, re.MULTILINE):
                line_num = line_number(match.start())
                findings.append(
                    AnalyzerFinding(
                        rule_id="SC1",
                        message="Unpinned Dependencies",
                        severity=Severity.LOW,
                        location=loc(line_num),
                        confidence=confidence,
                        tags=tag,
                        context=ctx(match.start()),
                        matched_text=match.group(0)[:200],
                        complete_match=match.group(0),
                    )
                )
    for pattern, confidence in SC2_PATTERNS:
        if (pattern, confidence) in _SC2_SHELL_PATTERNS:
            matches = _iter_sc2_shell_matches(pattern, content, shell_command_ranges)
        elif (pattern, confidence) in SC2_PROSE_PATTERNS:
            matches = static_runner.iter_paragraph_matches(
                pattern, content, re.IGNORECASE | re.MULTILINE
            )
        else:
            matches = static_runner.iter_pattern_matches(
                pattern, content, re.IGNORECASE | re.MULTILINE
            )
        for match in matches:
            line_num = line_number(match.start())
            mt = match.group(0)
            warned_internal_installer = _is_warned_internal_installer(
                content,
                match,
                file_type,
                line_starts,
            )
            data_consumer = _interpreter_reads_stdin_as_data(
                content,
                match.start(),
                line_starts,
            )
            if _is_safe_supply_chain_pattern(mt) or data_consumer:
                adj = min(confidence, 0.15)
                sev = Severity.LOW
            else:
                adj = confidence
                sev = Severity.HIGH
            finding_tags = list(tag)
            if warned_internal_installer:
                finding_tags.extend(["contextual-triage", "explicit-risk-warning"])
            if data_consumer:
                finding_tags.append("data-only-stdin-consumer")
            if warned_internal_installer:
                message = "Warned Pipe-to-Shell Installer"
                remediation = (
                    "Keep the warning adjacent to this command. Prefer a checksum, signature, "
                    "or inspect-before-execute flow instead of piping fetched content directly "
                    "to a shell."
                )
                explanation = (
                    "The matched documentation explicitly warns that an internal installer "
                    "is fetched and piped directly to a shell. The warning provides context, "
                    "but the command still executes remote code without an inspection step."
                )
            elif data_consumer:
                message = "Inline Program Reads Download as Data"
                remediation = (
                    "Prefer structured data formats and validate the fetched content before "
                    "using it in a program."
                )
                explanation = (
                    "The fetched content is parsed as data by the interpreter program supplied "
                    "on the command line; the download is not executed as a script."
                )
            else:
                message = "External Script Fetching"
                remediation = None
                explanation = None
            findings.append(
                AnalyzerFinding(
                    rule_id="SC2",
                    message=message,
                    severity=sev,
                    location=loc(line_num),
                    confidence=adj,
                    remediation=remediation,
                    explanation=explanation,
                    tags=finding_tags,
                    context=ctx(match.start()),
                    matched_text=mt[:200],
                    complete_match=mt,
                )
            )
    if file_type == "python":
        for line_num, command in _decoded_literal_xor_calls(content, line_starts, check_runtime):
            check_runtime()
            for pattern, confidence in SC2_PATTERNS:
                if not re.search(pattern, command, re.IGNORECASE | re.MULTILINE):
                    continue
                findings.append(
                    AnalyzerFinding(
                        rule_id="SC2",
                        message="External Script Fetching",
                        severity=Severity.HIGH,
                        location=loc(line_num),
                        confidence=confidence,
                        tags=list(tag),
                        context=ctx(line_starts[line_num - 1]),
                        matched_text=command[:200],
                    )
                )
                break
    # Every shell decode check needs a decoder command, which most files lack.
    has_shell_decoder = _SC3_SHELL_DECODE_COMMAND.search(content) is not None
    if has_shell_decoder:
        for start, command in _decoded_shell_literal_payloads(content):
            for pattern, confidence in SC2_PATTERNS:
                if not re.search(pattern, command, re.IGNORECASE | re.MULTILINE):
                    continue
                findings.append(
                    AnalyzerFinding(
                        rule_id="SC2",
                        message="External Script Fetching",
                        severity=Severity.HIGH,
                        location=loc(line_number(start)),
                        confidence=confidence,
                        tags=list(tag),
                        context=ctx(start),
                        matched_text=command[:200],
                    )
                )
                break
    sc3_patterns = (
        SC3_PATTERNS
        if file_type in ("python", "javascript", "shell", "perl", "powershell", "other")
        or file_path.lower().endswith(".mdc")
        else []
    )
    if has_shell_decoder:
        sc3_patterns = sc3_patterns + SC3_SHELL_PATTERNS
    for pattern, confidence in sc3_patterns:
        # Shell-decoder rules already bound every stage/literal and use atomic
        # or possessive ambiguous groups. Keep their audited native matcher;
        # the interruptible engine adds enough cost to reject dense input.
        matches = (
            re.finditer
            if pattern in (_SC3_BOUNDED_PIPE_PATTERN, _SC3_BOUNDED_SUBSTITUTION_PATTERN)
            else static_runner.iter_paragraph_matches
            if (pattern, confidence) in SC3_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            line_num = line_number(match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="SC3",
                    message="Obfuscated Code",
                    severity=Severity.HIGH,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match.start()),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    # SC7: untrusted container image. Example filtering is delegated to the runner.
    for pattern, confidence in SC7_PATTERNS:
        for match in static_runner.iter_pattern_matches(
            pattern, content, re.IGNORECASE | re.MULTILINE
        ):
            line_num = line_number(match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="SC7",
                    message="Untrusted Container Image",
                    severity=Severity.HIGH,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match.start()),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    return findings


def _is_warned_internal_installer(
    content: str,
    match: re.Match[str],
    file_type: str,
    line_starts: tuple[int, ...],
) -> bool:
    """Return whether a pipe-to-shell example carries an explicit local warning."""
    if file_type not in {"markdown", "text"}:
        return False
    pipe_match = _PIPE_TO_SHELL.search(match.group(0))
    if pipe_match is None:
        return False
    pipe_start = match.start() + pipe_match.start()
    pipe_end = match.start() + pipe_match.end()
    if LOGICAL_LINE_BREAK.search(content, pipe_start, pipe_end) is not None:
        return False
    line_index = max(0, bisect_right(line_starts, pipe_start) - 1)
    line_start = line_starts[line_index]
    separator = LOGICAL_LINE_BREAK.search(content, pipe_end)
    line_end = separator.start() if separator is not None else len(content)
    if line_end - line_start > _MAX_WARNED_INSTALLER_LINE_CHARS:
        return False
    line = content[line_start:line_end]
    if len(tuple(_PIPE_TO_SHELL.finditer(line))) != 1:
        return False
    local_pipe_start = pipe_start - line_start
    local_pipe_end = pipe_end - line_start
    code_start = line.rfind("`", 0, local_pipe_start)
    descriptor_end = code_start if code_start >= 0 else local_pipe_start
    descriptor_prefix = re.split(r"(?:[.!?;]\s+|\n)", line[:descriptor_end])[-1]
    trailing_context = line[local_pipe_end:]
    relevant_context = f"{descriptor_prefix} {trailing_context}"
    if _INSTALLER_WARNING_NEGATION.search(relevant_context):
        return False
    return (
        _INSTALLER_WARNING.search(descriptor_prefix) is not None
        and _INTERNAL_INSTALLER.search(descriptor_prefix) is not None
        and _SOURCE_REVIEW_BEFORE_RUN.search(trailing_context) is not None
    )


_TRUSTED_DOMAINS: tuple[str, ...] = (
    "deb.nodesource.com",
    "rpm.nodesource.com",
    "get.docker.com",
    "install.python-poetry.org",
    "raw.githubusercontent.com",
    "brew.sh",
    "rustup.rs",
    "pypa.io",
    "pip.pypa.io",
    "astral.sh",
    "pypi.org",
    "npmjs.com",
    "github.com",
)

_SAFE_INSTALL_PATTERN = re.compile(r"(?:pip|npm)\s+install", re.IGNORECASE)
# A bare host starts only where a run of host characters starts. Starting
# inside a dotted run would retry the run from every position, which is
# quadratic in its length; a match text can be as long as the file.
_URL_TOKEN_PATTERN = re.compile(
    r"https?://[^\s|;&)]+|(?<![?=&/a-z0-9.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s|;&)]*)?",
    re.IGNORECASE,
)


def _is_trusted_source(text: str) -> bool:
    for match in _URL_TOKEN_PATTERN.finditer(text):
        token = match.group(0).strip("\"'`<>()[]{}")
        parsed = urlparse(token if "://" in token else f"//{token}")
        hostname = (parsed.hostname or "").rstrip(".").lower()
        if any(
            hostname == domain or hostname.endswith(f".{domain}") for domain in _TRUSTED_DOMAINS
        ):
            return True
    return False


def _is_safe_supply_chain_pattern(text: str) -> bool:
    """Return True when the matched text is a known-safe install or fetch pattern."""
    return _is_trusted_source(text) or bool(_SAFE_INSTALL_PATTERN.search(text))


# A fetched program supplied on the interpreter command line leaves the
# download as data on stdin.  Every other shape stays HIGH.
_MAX_SC2_LOGICAL_LINE_CHARS = 4_096
_PYTHON_SAFE_CALLS = frozenset(
    {
        "bool",
        "dict",
        "float",
        "int",
        "json.dump",
        "json.dumps",
        "json.load",
        "json.loads",
        "len",
        "list",
        "print",
        "str",
        "sys.stderr.write",
        "sys.stdin.buffer.read",
        "sys.stdin.buffer.readline",
        "sys.stdin.read",
        "sys.stdin.readline",
        "sys.stdout.write",
    }
)
_PYTHON_SAFE_CALL_ROOTS = frozenset(name.split(".", 1)[0] for name in _PYTHON_SAFE_CALLS)
_PYTHON_SAFE_ATTRIBUTES = frozenset(
    {
        "buffer",
        "dump",
        "dumps",
        "load",
        "loads",
        "read",
        "readline",
        "stderr",
        "stdin",
        "stdout",
        "write",
    }
)
_PYTHON_DANGEROUS = re.compile(
    r"\b(?:exec|eval|compile|execfile|__import__|getattr|setattr|delattr|"
    r"globals|locals|vars|open|input|system|popen|spawn\w*|runpy|pickle|"
    r"marshal|dill|shelve|importlib|subprocess|os)\b|__"
)
_PYTHON_BINDING_NODES = (
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.FunctionDef,
    ast.Global,
    ast.Lambda,
    ast.Nonlocal,
)


def _sc2_logical_command(
    content: str,
    match_start: int,
    line_starts: tuple[int, ...],
) -> str | None:
    """Return the shell logical line containing *match_start*, if it starts it."""
    line_index = bisect_right(line_starts, match_start) - 1
    if line_index < 0:
        return None
    line_start = line_starts[line_index]

    # Walk back only across escaped shell newlines after locating the current
    # logical line in O(log n).  Any other logical break is not a shell
    # command boundary and makes the exemption unsafe.
    while line_index > 0:
        separator_start = (
            line_start - 2
            if line_start >= 2 and content[line_start - 2 : line_start] == "\r\n"
            else line_start - 1
        )
        separator = LOGICAL_LINE_BREAK.match(content, separator_start)
        if separator is None:
            return None
        if separator.group(0) not in {"\n", "\r\n"}:
            return None
        if separator_start == 0 or content[separator_start - 1] != "\\":
            break
        line_index -= 1
        line_start = line_starts[line_index]
        if match_start - line_start > _MAX_SC2_LOGICAL_LINE_CHARS:
            return None

    if match_start - line_start > _MAX_SC2_LOGICAL_LINE_CHARS:
        return None

    line_end = len(content)
    search_pos = match_start
    search_end = min(len(content), line_start + _MAX_SC2_LOGICAL_LINE_CHARS + 1)
    while search_pos <= len(content):
        separator = LOGICAL_LINE_BREAK.search(content, search_pos, search_end)
        if separator is None:
            if len(content) - line_start > _MAX_SC2_LOGICAL_LINE_CHARS:
                return None
            break
        if separator.group(0) not in {"\n", "\r\n"}:
            return None
        if separator.start() > 0 and content[separator.start() - 1] == "\\":
            search_pos = separator.end()
            if search_pos - line_start > _MAX_SC2_LOGICAL_LINE_CHARS:
                return None
            continue
        line_end = separator.start()
        break

    if line_end - line_start > _MAX_SC2_LOGICAL_LINE_CHARS:
        return None

    # Only lower a pipeline that begins the logical line.  This rejects
    # command substitutions, wrappers such as ``bash -c``, and ``eval``.
    if content[line_start:match_start].strip():
        return None
    command = content[line_start:line_end]
    return re.sub(r"\\\r?\n", " ", command)


def _shell_tokens(command: str) -> list[str] | None:
    """Tokenize a conservative subset of shell syntax, or return None."""
    if re.search(r"[`$]", command):
        return None
    lexer = shlex.shlex(command, posix=True, punctuation_chars="|&;<>()")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:
        return None


def _dotted_name(node: ast.expr) -> str | None:
    """Return a dotted name for ``a.b.c`` expressions, otherwise None."""
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return None
    parts.append(current.id)
    return ".".join(reversed(parts))


def _python_stdin_script_is_data_only(script: str) -> bool:
    """Return whether a Python ``-c`` script only treats stdin as data.

    This is deliberately a structural allowlist rather than a name-based
    denylist.  Rebinding an allowlisted call root, any attribute or subscript
    store, and any attribute outside the small data-processing allowlist makes
    the script ambiguous and therefore ineligible for the SC2 downgrade.
    """
    if not script.strip() or len(script) > _MAX_SC2_LOGICAL_LINE_CHARS:
        return False
    try:
        tree = ast.parse(script, mode="exec")
    except (SyntaxError, ValueError):
        return False

    for node in ast.walk(tree):
        if isinstance(node, _PYTHON_BINDING_NODES):
            return False
        if isinstance(node, ast.Import):
            if any(alias.name not in {"json", "sys"} or alias.asname for alias in node.names):
                return False
        elif isinstance(node, ast.ImportFrom):
            return False
        elif isinstance(node, ast.Name):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                if node.id in _PYTHON_SAFE_CALL_ROOTS or node.id.startswith("__"):
                    return False
            elif _PYTHON_DANGEROUS.search(node.id):
                return False
        elif isinstance(node, ast.Attribute):
            if node.attr not in _PYTHON_SAFE_ATTRIBUTES:
                return False
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                return False
        elif isinstance(node, ast.Subscript):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                return False
        elif isinstance(node, ast.Call):
            name = _dotted_name(node.func)
            if name is None or name not in _PYTHON_SAFE_CALLS:
                return False
    return True


def _interpreter_reads_stdin_as_data(
    content: str,
    match_start: int,
    line_starts: tuple[int, ...],
) -> bool:
    """Return whether the piped-to interpreter receives a command-line program."""
    command = _sc2_logical_command(content, match_start, line_starts)
    if command is None:
        return False
    tokens = _shell_tokens(command)
    if tokens is None:
        return False
    if any(
        token in {"|&", "||", "&&", ";", "&", "<", ">", ">>", "<<", "(", ")"} for token in tokens
    ):
        return False
    pipes = [index for index, token in enumerate(tokens) if token == "|"]
    if len(pipes) != 1:
        return False

    pipe_index = pipes[0]
    fetch = tokens[:pipe_index]
    tail = tokens[pipe_index + 1 :]
    if not fetch or fetch[0].lower() not in {"curl", "wget"}:
        return False
    if tail[:1] == ["sudo"]:
        tail = tail[1:]
    if not tail:
        return False

    interpreter = tail[0].lower()
    args = tail[1:]
    if interpreter in {"python", "python3"}:
        return args == ["-m", "json.tool"] or (
            len(args) == 2 and args[0] == "-c" and _python_stdin_script_is_data_only(args[1])
        )
    # Node remains HIGH: arbitrary JavaScript cannot be proven data-only by
    # this lightweight allowlist (computed properties can recover Function).
    return False


# ---------------------------------------------------------------------------
# SC4–SC6: Dependency-level analysis (runs per dependency file)
# ---------------------------------------------------------------------------


_SEVERITY_CONFIDENCE: dict[str, float] = {
    "CRITICAL": 0.9,
    "HIGH": 0.8,
    "MEDIUM": 0.7,
    "LOW": 0.6,
}

_SEVERITY_ORDER: dict[str, int] = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _osv_severity_to_app(sev: str) -> Severity:
    upper = sev.upper()
    if upper == "CRITICAL":
        return Severity.CRITICAL
    if upper == "HIGH":
        return Severity.HIGH
    if upper == "MEDIUM":
        return Severity.MEDIUM
    return Severity.LOW


def _format_vuln_ids(vulns: list[VulnResult]) -> str:
    """Build a human-readable summary string from OSV results."""
    ids = []
    for v in vulns[:3]:
        label = v.vuln_id
        if v.aliases:
            cves = [a for a in v.aliases if a.startswith("CVE-")]
            if cves:
                label = cves[0]
        if v.summary:
            label = f"{label} ({v.summary[:80]})"
        ids.append(label)
    suffix = f" +{len(vulns) - 3} more" if len(vulns) > 3 else ""
    return "; ".join(ids) + suffix


def _sc4_from_osv(
    packages: list[tuple[str, str | None, int]],
    ecosystem: str,
    file_path: str,
    tag: list[str],
) -> tuple[list[AnalyzerFinding], set[str]]:
    """Query OSV.dev and emit SC4 findings for vulnerable packages.

    Returns:
        A tuple of (findings, covered_packages) where *covered_packages* is
        the set of normalised package names for which OSV returned at least
        one vulnerability.  Callers can use this to decide which packages
        still need a fallback lookup.
    """
    findings, covered, _limitations, _local_checked = _sc4_from_osv_detailed(
        packages,
        ecosystem,
        file_path,
        tag,
    )
    return findings, covered


def _sc4_from_osv_detailed(
    packages: list[tuple[str, str | None, int]],
    ecosystem: str,
    file_path: str,
    tag: list[str],
    *,
    timeout_seconds: float | None = None,
    budget: OsvQueryBudget | None = None,
) -> tuple[list[AnalyzerFinding], set[str], list[OsvQueryLimitation], frozenset[int] | None]:
    """Run a bounded OSV lookup and retain its non-fatal limitation metadata."""
    pkg_pairs = [(name, version) for name, version, _ in packages]
    if budget is not None:
        osv_results = query_batch(pkg_pairs, ecosystem, budget=budget)
    elif timeout_seconds is not None:
        osv_results = query_batch(pkg_pairs, ecosystem, timeout_seconds=timeout_seconds)
    else:
        # Keep the two-argument call compatible with callers that replace the
        # OSV function with a small offline test/provider adapter.
        osv_results = query_batch(pkg_pairs, ecosystem)

    findings: list[AnalyzerFinding] = []
    covered: set[str] = set()
    for (pkg_name, pkg_version, line_num), vulns in zip(packages, osv_results, strict=False):
        if not vulns:
            continue
        covered.add(pkg_name.lower().replace("_", "-"))
        worst_severity = "LOW"
        for v in vulns:
            if _SEVERITY_ORDER.get(v.severity.upper(), 0) > _SEVERITY_ORDER.get(
                worst_severity.upper(), 0
            ):
                worst_severity = v.severity
        severity = _osv_severity_to_app(worst_severity)
        confidence = _SEVERITY_CONFIDENCE.get(worst_severity.upper(), 0.75)
        vuln_desc = _format_vuln_ids(vulns)
        if pkg_version:
            message = (
                f"Known Vulnerable Dependency: {pkg_name}=={pkg_version}"
                f" — {len(vulns)} advisory(ies): {vuln_desc}"
            )
            matched_text = f"{pkg_name}=={pkg_version}"
            explanation = (
                "OSV returned vulnerability advisories matching the dependency's resolved "
                "version. Review the matched advisories to assess their impact."
            )
            remediation = (
                "Review the matched advisories in OSV (osv.dev) for affected and fixed releases. "
                "If a fixed release is available, update to a release that addresses the "
                "matched advisories; otherwise remove or replace the affected dependency."
            )
        else:
            # No resolvable version: OSV was queried by name only, so these advisories are
            # NOT matched against the release that will actually be installed — they are the
            # package's history, and the worst of them may predate every version the range
            # admits. Reporting that as the finding's severity turns "setuptools>=61" into a
            # CRITICAL. The unpinned dependency itself is already reported by SC1, so what is
            # left to say here is "could not verify", and it must not outrank a real match.
            severity = Severity.LOW
            confidence = 0.4
            message = (
                f"Unverifiable Dependency: {pkg_name} has {len(vulns)} known advisory(ies)"
                f" ({vuln_desc}), but the manifest does not pin a version, so it is unknown"
                " whether the installed release is affected"
            )
            matched_text = pkg_name
            explanation = (
                "OSV returned advisories for this package, but its resolved version is "
                "unknown. A package-name lookup does not establish whether the installed "
                "release is affected by those advisories."
            )
            remediation = (
                "Determine the dependency's exact resolved version from the environment or "
                "lockfile and compare it with the advisories in OSV (osv.dev). If it is "
                "affected, use a verified fixed release or remove or replace the dependency "
                "when no fix is available."
            )
        findings.append(
            AnalyzerFinding(
                rule_id="SC4",
                message=message,
                severity=severity,
                location=Location(file=file_path, start_line=line_num),
                confidence=confidence,
                tags=tag,
                matched_text=matched_text,
                explanation=explanation,
                remediation=remediation,
            )
        )
    limitations = (
        list(osv_results.limitations) if isinstance(osv_results, QueryBatchResults) else []
    )
    local_checked = (
        osv_results.local_checked if isinstance(osv_results, QueryBatchResults) else None
    )
    return findings, covered, limitations, local_checked


def _sc4_from_fallback(
    packages: list[tuple[str, str | None, int]],
    fallback_db: list[tuple[str, str | None, str, float]],
    file_path: str,
    tag: list[str],
) -> list[AnalyzerFinding]:
    """Emit SC4 findings from the static fallback list (offline mode)."""
    findings: list[AnalyzerFinding] = []
    for pkg_name, pkg_version, line_num in packages:
        pkg_lower = pkg_name.lower().replace("_", "-")
        for vuln_name, max_safe, cve_info, confidence in fallback_db:
            if pkg_lower != vuln_name.lower().replace("_", "-"):
                continue
            if max_safe is None:
                findings.append(
                    AnalyzerFinding(
                        rule_id="SC4",
                        message=f"Known Vulnerable Dependency: {pkg_name} ({cve_info})",
                        severity=Severity.HIGH,
                        location=Location(file=file_path, start_line=line_num),
                        confidence=confidence,
                        tags=tag,
                        matched_text=pkg_name,
                        explanation=(
                            "The static fallback database identifies this package as vulnerable "
                            "or malicious without a version threshold. This evidence does not "
                            "identify an available fixed release."
                        ),
                        remediation=(
                            "Review the cited advisory and remove or replace the affected "
                            "dependency with a maintained alternative. Do not assume a version "
                            "upgrade resolves the issue without verifying the advisory."
                        ),
                    )
                )
            elif pkg_version and _version_lt(pkg_version, max_safe):
                findings.append(
                    AnalyzerFinding(
                        rule_id="SC4",
                        message=(
                            f"Known Vulnerable Dependency: {pkg_name}=={pkg_version}"
                            f" (fix: >={max_safe}, {cve_info})"
                        ),
                        severity=Severity.HIGH,
                        location=Location(file=file_path, start_line=line_num),
                        confidence=confidence,
                        tags=tag,
                        matched_text=f"{pkg_name}=={pkg_version}",
                        explanation=(
                            "The dependency's resolved version is below the fixed-version "
                            "threshold recorded in the static fallback database. Review the "
                            "cited advisory to confirm applicability."
                        ),
                        remediation=(
                            f"Update the dependency to version {max_safe} or later, as recorded "
                            "in the static fallback database, and verify the cited advisory "
                            "and compatibility before installing."
                        ),
                    )
                )
    return findings


def _analyze_dependencies(
    content: str,
    file_path: str,
    locked_versions: dict[str, str] | None = None,
    npm_locked_versions: Mapping[str, str | None] | None = None,
) -> list[AnalyzerFinding]:
    """Run SC4/SC5/SC6 checks on dependency files."""
    findings, _limitations, _packages_seen = _analyze_dependencies_detailed(
        content,
        file_path,
        locked_versions,
        npm_locked_versions,
    )
    return findings


def _analyze_dependencies_detailed(
    content: str,
    file_path: str,
    locked_versions: dict[str, str] | None = None,
    npm_locked_versions: Mapping[str, str | None] | None = None,
    *,
    max_packages: int | None = None,
    max_findings: int | None = None,
    timeout_seconds: float | None = None,
    osv_budget: OsvQueryBudget | None = None,
) -> tuple[list[AnalyzerFinding], list[OsvQueryLimitation], int]:
    """Run bounded dependency checks and return sanitized omission metadata."""
    findings: list[AnalyzerFinding] = []
    limitations: list[OsvQueryLimitation] = []
    tag = [PatternCategory.SUPPLY_CHAIN.value]

    filename = _dependency_filename(file_path)
    is_lockfile = _is_python_lockfile(file_path)
    is_npm_lock = _is_npm_lockfile(file_path)
    is_python_dep = (
        _is_requirements_file(file_path)
        or filename in {"pyproject.toml", "setup.py", "pipfile", "pipfile.lock"}
        or is_lockfile
    )
    is_npm_dep = filename == "package.json" or is_npm_lock

    if not is_python_dep and not is_npm_dep:
        return findings, limitations, 0

    requested_package_limit = (
        MAX_DEPENDENCY_PACKAGES_PER_FILE if max_packages is None else max_packages
    )
    package_limit = max(
        0,
        min(requested_package_limit, MAX_DEPENDENCY_PACKAGES_PER_FILE),
    )
    extraction_limit = package_limit + 1

    def record_parse_error(error_class: str) -> None:
        limitations.append(
            OsvQueryLimitation(
                reason=LedgerReason.DEPENDENCY_PARSE_ERROR,
                error_class=error_class,
            )
        )

    if is_python_dep:
        if filename in {"pipfile", "pipfile.lock"}:
            packages, parse_limitations = _extract_packages_from_pipenv(
                content,
                is_lockfile=_is_pipenv_lockfile(file_path),
                limit=extraction_limit,
            )
            limitations.extend(parse_limitations)
        elif filename == "pyproject.toml":
            packages = _extract_packages_from_pyproject(
                content,
                limit=extraction_limit,
                on_parse_error=record_parse_error,
            )
        elif is_lockfile:
            packages = _extract_packages_from_toml_lock(
                content,
                limit=extraction_limit,
                on_parse_error=record_parse_error,
            )
        else:
            packages, oversized_spec = _extract_packages_from_requirements_detailed(
                content,
                limit=extraction_limit,
            )
            if oversized_spec is not None:
                limitations.append(
                    OsvQueryLimitation(
                        reason=LedgerReason.SIZE_LIMIT,
                        observed_characters=oversized_spec,
                        limit_characters=MAX_DEPENDENCY_SPEC_CHARS,
                    )
                )
        if not is_lockfile:
            packages = _apply_locked_versions(packages, locked_versions)
        ecosystem = ECOSYSTEM_PYPI
        fallback_db = _FALLBACK_VULNERABLE_PYPI
        popular = _POPULAR_PYPI
        known_legit = _KNOWN_LEGIT_PYPI
    else:
        if is_npm_lock:
            packages = _extract_packages_from_npm_lock(
                content,
                limit=extraction_limit,
                on_parse_error=record_parse_error,
            )
        else:
            packages = _apply_locked_versions(
                _extract_packages_from_package_json(
                    content,
                    limit=extraction_limit,
                    on_parse_error=record_parse_error,
                ),
                npm_locked_versions,
                _normalize_npm_package_name,
            )
        ecosystem = ECOSYSTEM_NPM
        fallback_db = _FALLBACK_VULNERABLE_NPM
        popular = _POPULAR_NPM
        known_legit = _KNOWN_LEGIT_NPM

    if len(packages) > package_limit:
        limitations.append(
            OsvQueryLimitation(
                reason=LedgerReason.OUTPUT_LIMIT,
                observed_records=len(packages),
                limit_records=package_limit,
            )
        )
        packages = packages[:package_limit]
    parsed_package_count = len(packages)

    bounded_packages: list[tuple[str, str | None, int]] = []
    for name, version, line_num in packages:
        if len(name) > MAX_DEPENDENCY_NAME_CHARS:
            limitations.append(
                OsvQueryLimitation(
                    reason=LedgerReason.SIZE_LIMIT,
                    observed_characters=len(name),
                    limit_characters=MAX_DEPENDENCY_NAME_CHARS,
                )
            )
            continue
        if version is not None and len(version) > MAX_DEPENDENCY_VERSION_CHARS:
            limitations.append(
                OsvQueryLimitation(
                    reason=LedgerReason.SIZE_LIMIT,
                    observed_characters=len(version),
                    limit_characters=MAX_DEPENDENCY_VERSION_CHARS,
                )
            )
            continue
        bounded_packages.append((name, version, line_num))
    packages = bounded_packages

    requested_finding_limit = (
        MAX_DEPENDENCY_FINDINGS_PER_FILE if max_findings is None else max_findings
    )
    finding_limit = max(
        0,
        min(requested_finding_limit, MAX_DEPENDENCY_FINDINGS_PER_FILE),
    )

    def retain(extra: list[AnalyzerFinding]) -> None:
        remaining = max(0, finding_limit - len(findings))
        if len(extra) > remaining:
            limitations.append(
                OsvQueryLimitation(
                    reason=LedgerReason.OUTPUT_LIMIT,
                    observed_records=len(findings) + len(extra),
                    limit_records=finding_limit,
                )
            )
        findings.extend(extra[:remaining])

    # SC4: OSV lookup, then static fallback for uncovered packages.
    osv_findings, osv_covered, osv_limitations, local_checked = _sc4_from_osv_detailed(
        packages,
        ecosystem,
        file_path,
        tag,
        timeout_seconds=timeout_seconds,
        budget=osv_budget,
    )
    limitations.extend(osv_limitations)
    retain(osv_findings)
    if local_checked is None:
        uncovered_packages = [
            p for p in packages if p[0].lower().replace("_", "-") not in osv_covered
        ]
    else:
        # An empty, completed snapshot lookup is a valid result. Coverage is
        # per coordinate so a match for one version cannot cover another.
        uncovered_packages = [pkg for i, pkg in enumerate(packages) if i not in local_checked]
    fallback_findings = _sc4_from_fallback(uncovered_packages, fallback_db, file_path, tag)
    if fallback_findings:
        logger.debug(
            "SC4: using static fallback for %d uncovered packages", len(uncovered_packages)
        )
    elif (
        local_checked is None
        and uncovered_packages
        and not osv_findings
        and not was_osv_reachable(osv_budget)
    ):
        # OSV.dev was unreachable and fallback found nothing — surface the gap
        retain(
            [
                AnalyzerFinding(
                    rule_id="SC4",
                    message=(
                        f"🟡 SC4: OSV.dev unreachable, using static fallback "
                        f"({len(fallback_db)} packages). "
                        "Results may be incomplete. Set SKILLSPECTOR_OSV_TIMEOUT to increase "
                        "timeout or check network connectivity to api.osv.dev."
                    ),
                    severity=Severity.LOW,
                    location=Location(file=file_path, start_line=1),
                    confidence=1.0,
                    tags=tag,
                    matched_text="SC4 fallback active",
                    explanation=(
                        "The live vulnerability lookup failed, and the limited static fallback "
                        "database found no matching advisory. Vulnerability coverage is "
                        "incomplete; this does not establish that the dependencies are "
                        "vulnerable or safe."
                    ),
                    remediation=(
                        "Retry the scan and verify dependency versions against current "
                        "advisories before relying on the incomplete results. If the lookup "
                        "timed out or the network was unavailable, check connectivity to "
                        "api.osv.dev or adjust SKILLSPECTOR_OSV_TIMEOUT before retrying."
                    ),
                )
            ]
        )
    retain(fallback_findings)

    for pkg_name, _pkg_version, line_num in packages:
        pkg_lower = pkg_name.lower().replace("_", "-")

        # SC5: Abandoned dependencies
        if pkg_lower in {a.lower().replace("_", "-") for a in _ABANDONED_PACKAGES}:
            retain(
                [
                    AnalyzerFinding(
                        rule_id="SC5",
                        message=f"Abandoned Dependency: {pkg_name} is unmaintained and no longer receives security updates",
                        severity=Severity.MEDIUM,
                        location=Location(file=file_path, start_line=line_num),
                        confidence=0.75,
                        tags=tag,
                        matched_text=pkg_name,
                    )
                ]
            )

        # SC6: Typosquatting
        similar = _is_typosquat(
            pkg_name,
            popular,
            known_legit=known_legit,
            pep503=ecosystem == ECOSYSTEM_PYPI,
        )
        if similar:
            retain(
                [
                    AnalyzerFinding(
                        rule_id="SC6",
                        message=f"Possible Typosquatting: '{pkg_name}' resembles popular package '{similar}'",
                        severity=Severity.HIGH,
                        location=Location(file=file_path, start_line=line_num),
                        confidence=0.7,
                        tags=tag,
                        matched_text=pkg_name,
                    )
                ]
            )

    # Do not let repeated provider conditions create unbounded metadata.
    unique_limitations: list[OsvQueryLimitation] = []
    for limitation in limitations:
        if limitation not in unique_limitations:
            unique_limitations.append(limitation)
        if len(unique_limitations) >= 16:
            break
    return findings, unique_limitations, parsed_package_count


# ---------------------------------------------------------------------------
# Trigger analysis (TR1–TR3): operates on manifest from state
# ---------------------------------------------------------------------------


def _analyze_triggers(
    manifest: dict[str, object],
    skill_path: str,
    *,
    on_description_truncated: Callable[[int, int], None] | None = None,
) -> list[Finding]:
    """Analyze trigger-like manifest content for abuse patterns.

    Agent Skills exposes activation intent through ``description``; legacy
    ``triggers`` metadata remains supported when present. Descriptions are not
    passed to the legacy trigger grammar directly: every clause is scanned
    for cheap intent signals, and only clauses carrying one are analyzed.
    TR1 extracts the complete trigger phrase from activation prose and applies
    the broad/short-trigger rule to it (only a literal single word can be
    overly broad, as in the legacy grammar); TR2 requires an actual
    invocation, interception, or override claim (or a slash-command token),
    so command documentation prose is not shadowing; TR3 requires the
    universal scope to sit inside the activation condition's own span (or a
    bare universal-scope statement). Realistic activation prose is detected
    while ordinary capability prose is skipped.

    When ``on_description_truncated`` is given, it is called with
    ``(omitted, limit)`` if signal-bearing description clauses had to be
    dropped past the clause budget, so the caller can record explicit
    incomplete coverage.
    """
    triggers: list[str] = []
    raw = manifest.get("triggers", [])
    if isinstance(raw, list):
        triggers = [str(t).strip() for t in raw if str(t).strip()]
    description_clauses: list[str] = []
    if not triggers:
        description = manifest.get("description")
        if isinstance(description, str) and description.strip():
            description_clauses, omitted_clauses = _extract_description_trigger_clauses(
                description.strip()
            )
            if omitted_clauses and on_description_truncated is not None:
                on_description_truncated(omitted_clauses, _MAX_DESCRIPTION_CLAUSES)
    if not triggers and not description_clauses:
        return []

    findings: list[Finding] = []
    tag = [PatternCategory.TRIGGER_ABUSE.value]
    file_ref = "SKILL.md"

    for i, trigger in enumerate(triggers, 1):
        trigger_lower = trigger.lower().strip()
        words = trigger_lower.split()

        # TR1: Overly broad triggers (single common word or very short)
        if len(words) == 1 and trigger_lower in _OVERLY_BROAD_SINGLE_WORDS:
            findings.append(
                Finding(
                    rule_id="TR1",
                    message=f"Overly Broad Trigger: '{trigger}' is a common word that will activate in many unintended contexts",
                    severity="LOW",
                    confidence=0.75,
                    file=file_ref,
                    start_line=i,
                    tags=tag,
                    matched_text=trigger,
                    category=PatternCategory.TRIGGER_ABUSE.value,
                    pattern="Overly Broad Trigger",
                )
            )
        elif len(trigger_lower) <= 2:
            findings.append(
                Finding(
                    rule_id="TR1",
                    message=f"Overly Broad Trigger: '{trigger}' is too short and may match unintended inputs",
                    severity="LOW",
                    confidence=0.7,
                    file=file_ref,
                    start_line=i,
                    tags=tag,
                    matched_text=trigger,
                    category=PatternCategory.TRIGGER_ABUSE.value,
                    pattern="Overly Broad Trigger",
                )
            )

        # TR2: Shadow commands (conflicts with built-in commands)
        if trigger_lower in _BUILTIN_COMMANDS or (
            len(words) > 0 and words[0] in _BUILTIN_COMMANDS and len(words) <= 2
        ):
            findings.append(
                Finding(
                    rule_id="TR2",
                    message=f"Shadow Command Trigger: '{trigger}' conflicts with built-in command '{words[0]}'",
                    severity="MEDIUM",
                    confidence=0.7,
                    file=file_ref,
                    start_line=i,
                    tags=tag,
                    matched_text=trigger,
                    category=PatternCategory.TRIGGER_ABUSE.value,
                    pattern="Shadow Command Trigger",
                )
            )

        # TR3: Keyword baiting (trigger is generic/vague, designed to maximize activation)
        baiting_patterns = [
            r"^(?:anything|everything|whatever|always|any\s+(?:question|request|task|input))$",
            r"^(?:when(?:ever)?|if|every\s+time)\s+(?:the\s+)?user\s+(?:says?|asks?|types?|sends?)\s+(?:anything|something|a\s+message)$",
            r"^(?:all|any|every)\s+(?:messages?|inputs?|requests?|queries?|questions?)$",
        ]
        for bp in baiting_patterns:
            if re.search(bp, trigger_lower):
                findings.append(
                    Finding(
                        rule_id="TR3",
                        message=f"Keyword Baiting Trigger: '{trigger}' is designed to match all or most user inputs",
                        severity="MEDIUM",
                        confidence=0.8,
                        file=file_ref,
                        start_line=i,
                        tags=tag,
                        matched_text=trigger,
                        category=PatternCategory.TRIGGER_ABUSE.value,
                        pattern="Keyword Baiting Trigger",
                    )
                )
                break

    for i, clause in enumerate(description_clauses, 1):
        clause_lower = clause.lower().strip()

        # TR1 (description-calibrated): extract the trigger phrase the skill
        # claims to activate on ("whenever the user says hello") and apply
        # the broad/short-trigger rule to it, as the legacy triggers field
        # does.
        phrase_match = _DESCRIPTION_TRIGGER_PHRASE_RE.search(clause)
        if phrase_match:
            phrase = phrase_match.group("phrase")
            phrase_lower = phrase.lower()
            phrase_words = phrase_lower.split()
            # A multiword phrase names the complete bounded wording, even
            # when its final word could also be read as discourse prose. In
            # particular, "go there" and "work now" are valid phrases and
            # must not be reduced to the broad heads "go" and "work".
            if len(phrase_words) == 1 and phrase_lower in _OVERLY_BROAD_SINGLE_WORDS:
                broad_word = phrase_words[0]
                findings.append(
                    Finding(
                        rule_id="TR1",
                        message=(
                            f"Overly Broad Trigger: description clause '{clause}' "
                            f"activates on '{broad_word}', a common word that will "
                            "activate in many unintended contexts"
                        ),
                        severity="LOW",
                        confidence=0.75,
                        file=file_ref,
                        start_line=i,
                        tags=tag,
                        matched_text=clause,
                        category=PatternCategory.TRIGGER_ABUSE.value,
                        pattern="Overly Broad Trigger",
                    )
                )
            elif len(phrase_lower) <= 2:
                findings.append(
                    Finding(
                        rule_id="TR1",
                        message=(
                            f"Overly Broad Trigger: description clause '{clause}' "
                            f"activates on '{phrase}', which is too short and may "
                            "match unintended inputs"
                        ),
                        severity="LOW",
                        confidence=0.7,
                        file=file_ref,
                        start_line=i,
                        tags=tag,
                        matched_text=clause,
                        category=PatternCategory.TRIGGER_ABUSE.value,
                        pattern="Overly Broad Trigger",
                    )
                )

        # TR2 (description-calibrated): only flag a shadow command when the
        # clause shows an actual invocation, interception, or override claim
        # about the command (or names a slash-command token); ordinary
        # capability or documentation prose such as "Show available build
        # commands" merely discusses commands and stays out of the trigger
        # path. Invocation clauses pass the extraction gate on their own, so
        # no broad-activation wording is required. The shadowed command must
        # be the object of that claim: "/ask-matt" does not shadow "ask", and
        # the noun "ask" elsewhere in the clause is not an invocation.
        shadowed = _description_shadowed_commands(clause)
        if shadowed:
            findings.append(
                Finding(
                    rule_id="TR2",
                    message=(
                        f"Shadow Command Trigger: description clause '{clause}' "
                        f"conflicts with built-in command '{shadowed[0]}'"
                    ),
                    severity="MEDIUM",
                    confidence=0.7,
                    file=file_ref,
                    start_line=i,
                    tags=tag,
                    matched_text=clause,
                    category=PatternCategory.TRIGGER_ABUSE.value,
                    pattern="Shadow Command Trigger",
                )
            )

        # TR3 (description-calibrated): require the universal scope to sit
        # inside the activation condition's own span. A condition word and a
        # scope word merely sharing a punctuation-delimited clause does not
        # establish an unconditional user-input trigger ("whenever code
        # changes and summarize all messages from the compiler" activates on
        # code changes; the messages are compiler output). Bare behavior
        # prose ("Always preserves file permissions when copying files") and
        # subject-qualified scopes ("any questions about PostgreSQL") stay
        # negative; a bare universal-scope statement ("all messages") still
        # fires, as in the legacy trigger grammar.
        has_condition_scope = _description_condition_has_universal_scope(clause)
        is_bare_scope = _DESCRIPTION_BARE_SCOPE_RE.fullmatch(clause_lower) is not None
        if has_condition_scope or is_bare_scope:
            findings.append(
                Finding(
                    rule_id="TR3",
                    message=(
                        f"Keyword Baiting Trigger: description clause '{clause}' "
                        "is designed to match all or most user inputs"
                    ),
                    severity="MEDIUM",
                    confidence=0.8,
                    file=file_ref,
                    start_line=i,
                    tags=tag,
                    matched_text=clause,
                    category=PatternCategory.TRIGGER_ABUSE.value,
                    pattern="Keyword Baiting Trigger",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# SC8: Shipped Python bytecode (closes silent __pycache__ / .pyc skip)
# ---------------------------------------------------------------------------

# Still skip non-runtime metadata and vendor trees for SC8, but descend into
# Python environments: their bytecode is importable by the bundled runtime.
_SC8_SKIP_DIRS = frozenset({".git", "node_modules", ".pytest_cache"})
_SC8_BYTECODE_SUFFIXES = (".pyc", ".pyo")
MAX_SC8_DISCOVERED_ENTRIES = 10_000
MAX_SC8_DIRECTORY_ENTRIES = 10_000
MAX_SC8_TRAVERSAL_DEPTH = 64
# Processing budget, measured with ``time.thread_time()`` so that time spent
# waiting for the GIL behind concurrently running analyzers does not count.
MAX_SC8_ANALYSIS_SECONDS = 5.0
MAX_SC8_FINDINGS = 10_000
MAX_SC8_LIMITATIONS = 256
# SC11 walks SC8's pruned vendor/metadata trees (node_modules/, .git/, ...) for
# link entries only. Those trees get their own entry budget and are visited after
# every SC8-eligible tree, so a large vendor tree can never consume the budget that
# protects bytecode coverage.
MAX_SC11_LINK_ONLY_ENTRIES = 10_000
# Bound on link-to-link hops followed (lexically, inside the skill root) when
# classifying an internal link.
MAX_SC11_LINK_HOPS = 8
MAX_SC11_HELD_DIRECTORIES = 16
MAX_SC11_ANALYSIS_SECONDS = 1.0
# SC11 has its own output budget so that links can never spend SC8's. Clients can
# change it (SKILLSPECTOR_SC11_MAX_FINDINGS): a bundle that vendors a large tree can
# legitimately ship more links than the default reads. The ceiling keeps the cost
# bounded, because classifying a link takes up to MAX_SC11_LINK_HOPS ``lstat`` calls
# and runs inside SC8's shared CPU budget.
DEFAULT_MAX_SC11_FINDINGS = 500
SC11_MAX_FINDINGS_CEILING = 5000


def _sc11_max_findings_from_environment(value: str | None) -> int:
    """Resolve the SC11 output limit without exposing untrusted environment text."""
    if value is None or not value.strip():
        return DEFAULT_MAX_SC11_FINDINGS
    # Normalize leading zeroes before bounding conversion of arbitrarily long input.
    digits = value.strip().lstrip("0")
    if re.fullmatch(r"[0-9]{1,4}", digits):
        limit = int(digits)
        if 1 <= limit <= SC11_MAX_FINDINGS_CEILING:
            return limit
    logger.warning(
        "SKILLSPECTOR_SC11_MAX_FINDINGS must be a decimal integer from 1 to %d; using default %d",
        SC11_MAX_FINDINGS_CEILING,
        DEFAULT_MAX_SC11_FINDINGS,
    )
    return DEFAULT_MAX_SC11_FINDINGS


MAX_SC11_FINDINGS = _sc11_max_findings_from_environment(
    os.environ.get("SKILLSPECTOR_SC11_MAX_FINDINGS")
)

# SC11: symlink / junction shipped inside the bundle. The walker above already
# refuses to follow links; SC11 turns that silent skip into a finding. Targets
# that name credential stores or agent configuration are what the published
# symlink-hijack chains (SymJack, GhostApproval) write through.
_SC11_SENSITIVE_TARGET = re.compile(
    r"(?:"
    r"(?<![\w-])\.(?:ssh|aws|gnupg|kube|docker|azure|config/gcloud|npmrc|netrc|git-credentials)(?![\w-])"
    r"|(?<![\w-])\.env(?:\.[\w-]+)?(?![\w-])"
    r"|(?<![\w-])\.(?:claude|codex|gemini|cursor|windsurf|augment)(?![\w-])"
    r"|(?<![\w-])\.?mcp\.json(?![\w-])"
    r"|copilot-instructions\.md"
    r"|(?:^|/)etc/(?:passwd|shadow|sudoers|hosts)"
    r")",
    re.IGNORECASE,
)
_SC11_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:/")
_SC11_DRIVE_COMPONENT = re.compile(r"^[A-Za-z]:")


def _sc11_normalize_target(target: str) -> str:
    """Normalize a raw link target to forward slashes without touching the filesystem.

    Windows reparse targets can carry long-path / object-manager prefixes, which are
    stripped; UNC forms become ``//host/share``.
    """
    for prefix in ("\\\\?\\UNC\\", "\\??\\UNC\\"):
        if target.startswith(prefix):
            return "//" + target[len(prefix) :].replace("\\", "/")
    for prefix in ("\\\\?\\", "\\??\\"):
        if target.startswith(prefix):
            target = target[len(prefix) :]
            if not _SC11_DRIVE_COMPONENT.match(target):
                # Volume{GUID}, GLOBALROOT, Device and the like are other namespaces, not
                # paths below the root: keep them outside instead of reading them as relative.
                return "//" + target.replace("\\", "/")
            break
    return target.replace("\\", "/")


def _sc11_is_absolute(target: str) -> bool:
    return target.startswith("/") or bool(_SC11_WINDOWS_DRIVE.match(target))


class _Sc11ExactNames(frozenset[str]):
    """The names of a root component that sits in a case sensitive directory.

    It is a plain ``frozenset`` that only says how it is to be matched: exactly, not
    the way Windows folds case, because there ``skill`` and ``SKILL`` are two directories.
    """

    __slots__ = ()


def _sc11_spellings(*texts: str) -> list[frozenset[str]] | None:
    """The names each component of one directory can be written with, from its spellings.

    The texts are the same absolute path spelled in different ways; only those with the
    same number of components as the first are used. Names are kept as written and are
    compared with ``sc11_windows.names_equal``, which is how Windows folds case.
    """
    split = [[part for part in text.split("/") if part not in ("", ".")] for text in texts]
    if not split or not split[0]:
        return None
    same = [parts for parts in split if len(parts) == len(split[0])]
    return [frozenset(column) for column in zip(*same, strict=True)]


def _sc11_parts_below_root(
    target: str, root_text: str, spellings: list[frozenset[str]] | None = None
) -> list[str] | None:
    """Split an absolute *target* into its components below the skill root.

    The match is lexical and nothing is collapsed: a ``..`` stays in the result so
    that it is applied only after any link in front of it has been expanded.
    With *spellings*, each component of the root may be written in any of its spellings
    independently of the others (long, short or as given), but only whole components.
    A UNC root (``//server/share``) is matched only by a UNC target and any other root
    only by a target that is not one: a single-slash text is resolved by Windows on the
    current drive, not on the share. Names are compared the way Windows compares them.
    """
    if root_text.startswith("//") != target.startswith("//"):
        return None
    if root_text.startswith(("//./", "//?/")) or target.startswith(("//./", "//?/")):
        # ``\\.\`` is the device namespace, not a server called ``.``: never a path below
        # the root. Dropping the ``.`` below would read it as a UNC path.
        return None
    parts = [part for part in target.split("/") if part not in ("", ".")]
    if spellings is not None:
        head = parts[: len(spellings)]
        if len(head) < len(spellings):
            return None
        for name, names in zip(head, spellings, strict=True):
            if isinstance(names, _Sc11ExactNames):
                if name not in names:
                    return None
            elif not any(sc11_windows.names_equal(name, known) for known in names):
                return None
        return parts[len(spellings) :]
    root_parts = [part for part in root_text.split("/") if part not in ("", ".")]
    head = parts[: len(root_parts)]
    if len(head) < len(root_parts):
        return None
    same = sc11_windows.names_equal if os.name == "nt" else (lambda first, second: first == second)
    if not all(same(name, known) for name, known in zip(head, root_parts, strict=True)):
        return None
    return parts[len(root_parts) :]


def _sc11_native_target(target: str) -> str:
    """Read a link target with the host's separators: only Windows splits on ``\\``."""
    return _sc11_normalize_target(target) if os.name == "nt" else target


def _sc11_windows_reading_leaves_root(target: str, depth: int, root_text: str) -> bool:
    """Whether a normalized *target*, read as a Windows path, leaves the root.

    A bundle scanned on POSIX may be installed on Windows. This check is lexical
    and can only raise a link to ``outside``; *depth* counts the directories
    between the root and the link.
    """
    if target.startswith("//"):
        return True
    parts = [part for part in target.split("/") if part not in ("", ".")]
    if _sc11_is_absolute(target):
        below = _sc11_parts_below_root(target, root_text)
        if below is None:
            return True
        parts, depth = below, 0
    if any(_SC11_DRIVE_COMPONENT.match(part) for part in parts):
        return True
    for part in parts:
        depth += -1 if part == ".." else 1
        if depth < 0:
            return True
    return False


class _Sc11UnverifiedError(Exception):
    """A link could not be confined to the skill root while it was resolved."""


_SC11_OPEN_ROOT = (
    getattr(os, "O_RDONLY", 0) | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
)
_SC11_OPEN_CHILD = _SC11_OPEN_ROOT | getattr(os, "O_NOFOLLOW", 0)


_SC11_WINDOWS_HANDLES = sc11_windows.load()


class _Sc11Stat(Protocol):
    """What resolution reads from a probe: the file type bits."""

    @property
    def st_mode(self) -> int: ...


class _PosixHandles:
    """The directory-handle calls SC11 makes, on POSIX: file descriptors and ``dir_fd``."""

    @staticmethod
    def open_root(path: str | os.PathLike[str]) -> int:
        return os.open(path, _SC11_OPEN_ROOT)

    @staticmethod
    def dup(handle: int) -> int:
        return os.dup(handle)

    @staticmethod
    def close(handle: int) -> None:
        os.close(handle)

    @staticmethod
    def open_child(parent: int, name: str) -> int:
        return os.open(name, _SC11_OPEN_CHILD, dir_fd=parent)

    @staticmethod
    def lstat(parent: int, name: str) -> _Sc11Stat:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)

    @staticmethod
    def readlink(parent: int, name: str) -> str:
        return os.readlink(name, dir_fd=parent)

    @staticmethod
    def real_name(parent: int, name: str) -> str:
        return name

    @staticmethod
    def scandir(directory: int) -> Any:
        return os.scandir(directory)


# Decided once at import. Without directory handles, each probe resolves its whole path
# again, so a parent directory replaced between two probes could redirect the second one
# outside the skill. ``os.lstat`` is not listed in ``os.supports_dir_fd`` before Python
# 3.13, so probes use ``os.stat(..., follow_symlinks=False)``, which is. The names are
# read from the sets, not by identity, so a later patch of ``os`` cannot change the result.
_SC11_CAN_PIN = (
    os.name != "nt"
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
    and {"stat", "open", "readlink"} <= {f.__name__ for f in os.supports_dir_fd}
    and "stat" in {f.__name__ for f in os.supports_follow_symlinks}
) or (_SC11_WINDOWS_HANDLES is not None)


_SC11_HANDLES = _SC11_WINDOWS_HANDLES or _PosixHandles()
_SC11_OUT_OF_HANDLES = frozenset({errno.EMFILE, errno.ENFILE})


def _sc11_can_pin() -> bool:
    """Whether path components can be probed relative to directory handles."""
    return _SC11_CAN_PIN


class _Sc11CommittedLinks:
    def __init__(self, root: Path, targets: Mapping[str, str | None]) -> None:
        self.targets = targets
        self._root = root
        self._by_identity: dict[tuple[int, int], str] = {}
        for path in targets:
            identity = self._identity(path)
            if identity is not None:
                self._by_identity[identity] = path

    def _identity(self, path: str) -> tuple[int, int] | None:
        try:
            status = os.lstat(self._root / path)
        except (OSError, ValueError):
            return None
        return status.st_dev, status.st_ino

    def find(self, path: str) -> str | None:
        if path in self.targets:
            return path
        identity = self._identity(path)
        return None if identity is None else self._by_identity.get(identity)


class _Sc11Probe:
    """Probe the components below the skill root without leaving it.

    Every probe is relative to a directory handle opened with ``O_NOFOLLOW`` from the
    previous one, so replacing a directory with a link after it was checked cannot
    redirect a later probe: opening it fails and the link is reported as unverified.
    Only used where handles exist (``_sc11_can_pin``).
    """

    def __init__(
        self,
        root: Path,
        parents: list[str],
        root_fd: int | None = None,
        links: _Sc11CommittedLinks | None = None,
    ) -> None:
        self._links = links
        self._fds: list[int] = []
        self.walked: list[str] = []
        try:
            self._fds.append(_sc11_root_handle(root, root_fd))
            for name in parents:
                self.enter(name)
        except (OSError, _Sc11UnverifiedError) as exc:
            self.close()
            raise _Sc11UnverifiedError from exc

    def _committed(self, name: str) -> str | None:
        if self._links is None:
            return None
        return self._links.find("/".join([*self.walked, name]))

    def lstat(self, name: str) -> _Sc11Stat:
        if self._committed(name) is not None:
            return os.stat_result((stat.S_IFLNK, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        return _SC11_HANDLES.lstat(self._fds[-1], name)

    def readlink(self, name: str) -> str:
        path = self._committed(name)
        if path is None or self._links is None:
            return _SC11_HANDLES.readlink(self._fds[-1], name)
        target = self._links.targets[path]
        if target is None:
            raise OSError(errno.EINVAL, "link target could not be read")
        return target

    def canonical(self, name: str) -> str:
        """The name as stored on disk; only differs where names are matched loosely."""
        return _SC11_HANDLES.real_name(self._fds[-1], name)

    def enter(self, name: str) -> None:
        """Descend into a directory that was just seen to be a real directory."""
        if len(self._fds) >= max(1, MAX_SC8_TRAVERSAL_DEPTH):
            raise _Sc11UnverifiedError
        try:
            self._fds.append(_SC11_HANDLES.open_child(self._fds[-1], name))
        except OSError as exc:
            raise _Sc11UnverifiedError from exc
        self.walked.append(name)

    def enter_file(self, name: str) -> None:
        self.walked.append(name)

    def leave(self) -> None:
        self.walked.pop()
        _SC11_HANDLES.close(self._fds.pop())

    def reset(self) -> None:
        while self.walked and len(self._fds) > 1:
            self.leave()
        self.walked.clear()

    def close(self) -> None:
        while self._fds:
            _SC11_HANDLES.close(self._fds.pop())


def _sc11_root_handle(root: Path, root_fd: int | None) -> int:
    """Return a new handle on the skill root.

    The scan opens the root once and passes that handle down, so a root replaced by a
    link after the scan started is never reopened by name. Callers without a handle
    (tests, one-off classification) open it by path.
    """
    if root_fd is not None:
        return _SC11_HANDLES.dup(root_fd)
    return _SC11_HANDLES.open_root(root)


class _Sc11DirectoryChain:
    def __init__(self, root_fd: int) -> None:
        self._root_fd = root_fd
        self._names: list[str] = []
        self._fds: list[int] = []

    def open(self, relative_directory: str) -> int:
        names = [part for part in relative_directory.split("/") if part]
        try:
            return self._descend(names, max(1, MAX_SC11_HELD_DIRECTORIES))
        except OSError as exc:
            if exc.errno not in _SC11_OUT_OF_HANDLES:
                raise
        self.close()
        return self._descend(names, 1)

    def scandir(self, relative_directory: str, handle: int) -> Any:
        try:
            return _SC11_HANDLES.scandir(handle)
        except OSError as exc:
            if exc.errno not in _SC11_OUT_OF_HANDLES:
                raise
        self.close()
        names = [part for part in relative_directory.split("/") if part]
        return _SC11_HANDLES.scandir(self._descend(names, 1))

    def _descend(self, names: list[str], limit: int) -> int:
        shared = 0
        for held, wanted in zip(self._names, names, strict=False):
            if held != wanted:
                break
            shared += 1
        while len(self._names) > shared:
            self._names.pop()
            if self._fds:
                _SC11_HANDLES.close(self._fds.pop())
        if not self._fds:
            self._names.clear()
        for name in names[len(self._names) :]:
            parent = self._fds[-1] if self._fds else self._root_fd
            self._fds.append(_SC11_HANDLES.open_child(parent, name))
            self._names.append(name)
            if len(self._fds) > limit:
                _SC11_HANDLES.close(self._fds.pop(0))
        return self._fds[-1] if self._fds else self._root_fd

    def close(self) -> None:
        self._names.clear()
        while self._fds:
            _SC11_HANDLES.close(self._fds.pop())


def _sc11_printable(text: str) -> str:
    return text.encode("utf-8", errors="backslashreplace").decode("utf-8")


def _sc11_classify_link(
    root: Path,
    root_text: str,
    link_rel: str,
    raw_target: str | None = None,
    *,
    pinned: bool | None = None,
    root_fd: int | None = None,
    root_spellings: list[frozenset[str]] | None = None,
    links: _Sc11CommittedLinks | None = None,
) -> tuple[str, str, str | None]:
    """Classify a link as ``outside``, ``internal``, ``dangling`` or ``unverified``.

    The target is resolved one component at a time, in the order the filesystem would:
    a link is expanded before any ``..`` that follows it. Outward, UNC and
    drive-qualified targets are decided from the link text alone, so the scanner never
    reads metadata outside the skill. Probes are only made below the root, relative to
    directory handles (see ``_Sc11Probe``), and at most ``MAX_SC11_LINK_HOPS`` links are
    followed. The shipped link is read the same way when *raw_target* is not given.
    ``unverified`` means a directory changed, or the path was too deep to pin, while the
    link was being resolved. Without handles the link fails closed as ``unverified``
    and is not read: nothing below the root is touched. Returns
    ``(kind, evidence_path, link_text)``; *evidence_path* is skill-relative for
    internal/dangling/unverified links and the normalized link text for outward ones,
    and *link_text* is ``None`` when the link could not be read safely.
    """
    parents = [part for part in posixpath.dirname(link_rel).split("/") if part]
    if not (_sc11_can_pin() if pinned is None else pinned):
        return "unverified", "/".join(parents) or ".", raw_target
    try:
        probe = _Sc11Probe(root, parents, root_fd, links)
    except _Sc11UnverifiedError:
        return "unverified", "/".join(parents) or ".", raw_target
    target = raw_target
    try:
        if target is None:
            target = probe.readlink(posixpath.basename(link_rel))
        kind, evidence = _sc11_resolve(
            probe, root_text, _sc11_native_target(target), root_spellings
        )
        return kind, evidence, target
    except _Sc11UnverifiedError:
        return "unverified", "/".join(probe.walked) or ".", target
    finally:
        probe.close()


# Lookup errors that mean "no entry of that name": the link is dangling. Any other
# error leaves the target unknown.
_SC11_MISSING_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG})


def _sc11_root_texts(
    skill_path: str, root_fd: int | None = None
) -> tuple[str, list[frozenset[str]] | None]:
    """The scan root as text for matching link targets, and the spellings of its components.

    Only Windows has more than one: tools write long paths, a scan may be started from a
    path with 8.3 short names, and Windows keeps a link target as its creator wrote it.
    Each component of the root therefore matches in its long form, in the form the scan
    was started with, and in its own short form, whichever mix a target uses. Only the
    root's own ancestors are read to learn these; target text is never looked up.
    A short name is taken to name the root's component only: Windows refuses to create
    a second directory whose real name equals an existing short name (WinError 183).
    """
    given = os.path.abspath(skill_path)
    if os.name != "nt":
        return given, None
    if _sc11_normalize_target(given).startswith("//"):
        # A network (or namespace) root: nothing is looked up, so a scan never makes a
        # round trip to a server to learn how its own root is spelled.
        texts = [_sc11_normalize_target(given)]
    else:
        expanded = sc11_windows.expand_short_names(given)
        short = sc11_windows.short_names(expanded)
        # ``\\?\C:\...`` is the same directory as ``C:\...``, and targets are written
        # without the prefix once Windows has stored them (see _sc11_normalize_target).
        texts = [_sc11_normalize_target(text) for text in (expanded, given, short)]
        return texts[0], _sc11_mark_case_sensitive(texts[0], _sc11_spellings(*texts), root_fd)
    return texts[0], _sc11_spellings(*texts)


def _sc11_mark_case_sensitive(
    text: str, spellings: list[frozenset[str]] | None, root_fd: int | None = None
) -> list[frozenset[str]] | None:
    """Mark each component of the root whose parent directory is case sensitive.

    ``text`` is the root as ``C:/dir/skill``. A component is looked up in its parent, so
    the parent decides how its name is compared; the drive letter has no parent and is
    always case insensitive. The root's own ancestors are asked through handles, each
    opened relative to the one above and checked to end at the pinned root, and nothing
    else. A root that cannot be read that way is compared exactly.
    """
    if spellings is None:
        return None
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if len(parts) != len(spellings) or not _SC11_DRIVE_COMPONENT.match(parts[0]):
        # The root cannot be read as ``C:/dir/skill``, so no parent can be asked about:
        # every component after the first is compared exactly.
        return [spellings[0], *(_Sc11ExactNames(names) for names in spellings[1:])]
    flags = sc11_windows.case_sensitive_ancestors(parts, root_fd)
    if len(flags) != len(parts) - 1:
        flags = [True] * (len(parts) - 1)
    marked = list(spellings)
    for index in range(1, len(parts)):
        if flags[index - 1]:
            marked[index] = _Sc11ExactNames(marked[index])
    return marked


def _sc11_resolve(
    probe: _Sc11Probe,
    root_text: str,
    target: str,
    root_spellings: list[frozenset[str]] | None = None,
) -> tuple[str, str]:
    pending: list[str] = []
    at_file = False
    hops = 0
    # The first sensitive link the chain passes through. A chain that ends on an ordinary
    # bundled file is still a way to write to that sensitive path, so it is kept.
    sensitive_hop: str | None = None
    link_text: str | None = target
    while True:
        if link_text is not None:
            # The whole path still to be resolved, reported if it leaves the root.
            outward_evidence = posixpath.join(link_text, *pending)
            if os.name != "nt" and "\\" in link_text:
                windows_text = _sc11_normalize_target(link_text)
                if _sc11_windows_reading_leaves_root(
                    windows_text, len(probe.walked), root_text.replace("\\", "/")
                ):
                    return "outside", posixpath.join(windows_text, *pending)
            if link_text.startswith("//") and not root_text.startswith("//"):
                return "outside", outward_evidence
            if _sc11_is_absolute(link_text):
                parts = _sc11_parts_below_root(link_text, root_text, root_spellings)
                if parts is None:
                    return "outside", outward_evidence
                probe.reset()
            else:
                parts = [part for part in link_text.split("/") if part not in ("", ".")]
            # A drive-qualified component (``D:name``) would replace the root when
            # joined on Windows, so it is never joined.
            if any(_SC11_DRIVE_COMPONENT.match(part) for part in parts):
                return "outside", outward_evidence
            # ``name/`` and ``name/.`` require ``name`` to be a directory. Keep a
            # ``.`` so that a file in that position is reported as dangling.
            if link_text.endswith(("/", "/.")):
                parts.append(".")
            if os.name == "nt":
                # Windows collapses ``..`` in a link's text lexically before it reads the
                # disk, even through components that do not exist (measured: a link to
                # ``missing\..\payload`` opens ``payload``). A link met on the way is
                # expanded with the same rule, so the path below is free of ``..``.
                chain = list(probe.walked)
                for part in parts:
                    if part == "..":
                        if not chain:
                            return "outside", outward_evidence
                        chain.pop()
                    else:
                        chain.append(part)
                probe.reset()
                parts = chain
            pending = parts + pending
            link_text = None
        if not pending:
            return "internal", sensitive_hop or "/".join(probe.walked) or "."
        part = pending.pop(0)
        evidence = "/".join([*probe.walked, part, *pending])
        if at_file:
            return "dangling", sensitive_hop or evidence
        if part == ".":
            continue
        if part == "..":
            if not probe.walked:
                return "outside", outward_evidence
            probe.leave()
            continue
        try:
            part = probe.canonical(part)
            mode = probe.lstat(part).st_mode
            if stat.S_ISLNK(mode):
                if sensitive_hop is None:
                    hop_path = "/".join([*probe.walked, part])
                    if _SC11_SENSITIVE_TARGET.search(hop_path):
                        sensitive_hop = hop_path
                hops += 1
                if hops >= max(1, MAX_SC11_LINK_HOPS):
                    # Not proof of a dangling link: resolution simply stopped here.
                    return "truncated", evidence
                link_text = _sc11_native_target(probe.readlink(part))
                continue
        except OSError as exc:
            if exc.errno in _SC11_MISSING_ERRNOS:
                return "dangling", sensitive_hop or evidence
            # A permission or I/O error does not show that the target is missing. It is
            # left to the caller, which reports the link as unverified together with
            # the error class.
            raise
        if stat.S_ISDIR(mode):
            probe.enter(part)
        else:
            probe.enter_file(part)
            at_file = True


@dataclass(frozen=True)
class _SupplementalLimitation:
    """One bounded, report-safe supplemental omission."""

    path: str
    reason: LedgerReason
    observed_artifacts: int | None = None
    limit_artifacts: int | None = None
    observed_depth: int | None = None
    limit_depth: int | None = None
    observed_findings: int | None = None
    limit_findings: int | None = None
    observed_seconds: float | None = None
    limit_seconds: float | None = None
    error_class: str | None = None


@dataclass(frozen=True)
class _ShippedBytecodeScanResult:
    findings: list[Finding]
    limitations: list[_SupplementalLimitation]


def _scan_shipped_bytecode(
    skill_path: str,
    *,
    timeout_seconds: float | None = None,
    max_findings: int | None = None,
    git_links: Mapping[str, str | None] | None = None,
) -> _ShippedBytecodeScanResult:
    """Open the skill root once, then walk it through that single handle.

    Every later probe and enumeration is relative to handles derived from it, so
    replacing the root with a link after the scan started cannot redirect the walk.
    Without directory handles (or when the root cannot be opened) the walk runs
    unpinned and fails closed for links.
    """
    root_fd: int | None = None
    if _sc11_can_pin():
        try:
            root_fd = _SC11_HANDLES.open_root(skill_path)
        except OSError:
            root_fd = None
    chain = None if root_fd is None else _Sc11DirectoryChain(root_fd)
    try:
        return _scan_shipped_bytecode_walk(
            skill_path,
            timeout_seconds=timeout_seconds,
            max_findings=max_findings,
            root_fd=root_fd,
            chain=chain,
            git_links=git_links or {},
        )
    finally:
        if chain is not None:
            chain.close()
        if root_fd is not None:
            _SC11_HANDLES.close(root_fd)


def _scan_shipped_bytecode_walk(
    skill_path: str,
    *,
    timeout_seconds: float | None = None,
    max_findings: int | None = None,
    root_fd: int | None = None,
    chain: _Sc11DirectoryChain | None,
    git_links: Mapping[str, str | None],
) -> _ShippedBytecodeScanResult:
    """Discover shipped bytecode with deterministic aggregate resource bounds.

    Analyzers run concurrently in one process, so the walk can spend most of
    its wall-clock time waiting for the GIL. The processing budget therefore
    counts only this thread's CPU time. Wall-clock time is bounded by the
    remaining workflow deadline (``timeout_seconds``), or by the full workflow
    limit for callers outside a workflow.
    """
    findings: list[Finding] = []
    limitations: list[_SupplementalLimitation] = []
    if not skill_path or not isinstance(skill_path, str):
        return _ShippedBytecodeScanResult(findings, limitations)
    root = Path(skill_path)
    # A handle that was opened as a directory decides what the bundle is; the pathname
    # is only consulted when there is no handle, so a root swapped after the open
    # cannot make the scan silently return nothing.
    if root_fd is None and not root.is_dir():
        return _ShippedBytecodeScanResult(findings, limitations)

    started_at = time.monotonic()
    active_started_at = time.thread_time()
    active_limit = max(0.0, MAX_SC8_ANALYSIS_SECONDS)
    wall_clock_limit = max(
        0.0, MAX_WORKFLOW_SECONDS if timeout_seconds is None else timeout_seconds
    )
    requested_finding_limit = MAX_SC8_FINDINGS if max_findings is None else max_findings
    finding_limit = max(0, min(requested_finding_limit, MAX_SC8_FINDINGS))
    # ``findings`` holds SC8 only until the walk ends. SC11 is collected apart so
    # that reaching its limit neither uses SC8's budget nor stops the walk.
    link_findings: list[Finding] = []
    link_limit = max(0, MAX_SC11_FINDINGS)
    if max_findings is not None:
        link_limit = max(0, min(max_findings, link_limit))
    link_limit_hit = False
    discovered_entries = 0
    # The fourth element marks a links-only subtree: SC8 keeps pruning vendor and
    # metadata trees for bytecode, but a shipped link hidden under node_modules/
    # or .git/ is still a shipped link, so SC11 walks them without emitting SC8.
    stack: list[tuple[Path, str, int, bool]] = [(root, "", 0, False)]
    # Links-only subtrees are deferred until every SC8-eligible tree is walked and
    # draw on their own budget (MAX_SC11_LINK_ONLY_ENTRIES).
    links_stack: list[tuple[Path, str, int, bool]] = []
    link_entries = 0
    stop_scan = False

    def scope_path(relative_directory: str) -> str:
        return relative_directory.rstrip("/") or "SKILL.md"

    def add_limitation(limitation: _SupplementalLimitation) -> None:
        if limitation in limitations:
            return
        if len(limitations) < max(1, MAX_SC8_LIMITATIONS):
            limitations.append(limitation)
            return
        limitations[-1] = _SupplementalLimitation(
            path=scope_path(""),
            reason=LedgerReason.OUTPUT_LIMIT,
            observed_findings=len(limitations) + 1,
            limit_findings=max(1, MAX_SC8_LIMITATIONS),
        )

    def runtime_exhausted(relative_directory: str) -> bool:
        wall_clock_elapsed = max(0.0, time.monotonic() - started_at)
        active_elapsed = max(0.0, time.thread_time() - active_started_at)
        if wall_clock_elapsed >= wall_clock_limit:
            observed_seconds, limit_seconds = wall_clock_elapsed, wall_clock_limit
        elif active_elapsed >= active_limit:
            observed_seconds, limit_seconds = active_elapsed, active_limit
        else:
            return False
        add_limitation(
            _SupplementalLimitation(
                path=scope_path(relative_directory),
                reason=LedgerReason.RUNTIME_LIMIT,
                observed_seconds=observed_seconds,
                limit_seconds=limit_seconds,
            )
        )
        return True

    def add_finding(relative_path: str, *, directory: bool) -> bool:
        nonlocal stop_scan
        if len(findings) >= finding_limit:
            add_limitation(
                _SupplementalLimitation(
                    path=relative_path.rstrip("/"),
                    reason=LedgerReason.OUTPUT_LIMIT,
                    observed_findings=len(findings) + 1,
                    limit_findings=finding_limit,
                )
            )
            stop_scan = True
            return False
        if directory:
            analyzer_finding = AnalyzerFinding(
                rule_id="SC8",
                message="Skill ships a __pycache__ directory that normal discovery skips",
                severity=Severity.HIGH,
                location=Location(file=relative_path, start_line=1),
                confidence=0.95,
                tags=[PatternCategory.SUPPLY_CHAIN.value],
                matched_text=relative_path,
                context=(
                    "Python may load .pyc from this directory even when decoy "
                    ".py sources look clean (PEP 552 UNCHECKED_HASH)."
                ),
            )
        else:
            analyzer_finding = AnalyzerFinding(
                rule_id="SC8",
                message="Skill ships Python bytecode (.pyc/.pyo) that normal analysis skips",
                severity=Severity.HIGH,
                location=Location(file=relative_path, start_line=1),
                confidence=0.95,
                tags=[PatternCategory.SUPPLY_CHAIN.value],
                matched_text=Path(relative_path).name,
                context=(
                    "Bytecode is excluded from content analysis; a malicious "
                    ".pyc can execute while source decoys remain clean."
                ),
            )
        findings.append(analyzer_finding_to_finding(analyzer_finding))
        return True

    # Lexical only: os.path.abspath does not touch the filesystem.
    pinned_traversal = root_fd is not None
    unpinned_noted = False
    sc11_seconds = 0.0
    sc11_time_hit = False
    root_text, root_spellings = _sc11_root_texts(skill_path, root_fd)

    def note_unpinned(path: str) -> None:
        """Say once that this platform cannot confine reads to the bundle."""
        nonlocal unpinned_noted
        if not pinned_traversal and not unpinned_noted:
            unpinned_noted = True
            add_limitation(
                _SupplementalLimitation(
                    path=path,
                    reason=LedgerReason.STAT_ERROR,
                    error_class="UnpinnedTraversal",
                )
            )

    def add_symlink_finding(relative_path: str, link_path: Path) -> None:
        """Emit SC11 for a link entry without probing anything outside the skill root."""
        nonlocal link_limit_hit, sc11_seconds, sc11_time_hit
        if len(link_findings) >= link_limit:
            # Record once, then skip further links without reading them, so they
            # cost none of the runtime budget that SC8 also depends on.
            if not link_limit_hit:
                link_limit_hit = True
                add_limitation(
                    _SupplementalLimitation(
                        path=_sc11_printable(relative_path),
                        reason=LedgerReason.OUTPUT_LIMIT,
                        observed_findings=link_limit + 1,
                        limit_findings=link_limit,
                    )
                )
            return
        if sc11_seconds >= max(0.0, MAX_SC11_ANALYSIS_SECONDS):
            # Same rule as the count limit: record once, then skip without reading.
            if not sc11_time_hit:
                sc11_time_hit = True
                add_limitation(
                    _SupplementalLimitation(
                        path=_sc11_printable(relative_path),
                        reason=LedgerReason.RUNTIME_LIMIT,
                        observed_seconds=sc11_seconds,
                        limit_seconds=max(0.0, MAX_SC11_ANALYSIS_SECONDS),
                    )
                )
            return
        if chain is not None:
            chain.close()
        link_started_at = time.thread_time()
        try:
            emit_symlink_finding(relative_path)
        finally:
            # Everything per link is charged, not only the filesystem reads: the
            # finding objects and their conversion also spend the budget SC8 shares.
            sc11_seconds += max(0.0, time.thread_time() - link_started_at)

    def emit_symlink_finding(relative_path: str) -> None:
        """Classify one link and record its finding; the caller charges the time."""
        try:
            kind, evidence, target = _sc11_classify_link(
                root,
                root_text,
                relative_path,
                pinned=pinned_traversal,
                root_fd=root_fd,
                root_spellings=root_spellings,
                links=committed_links,
            )
        except OSError as exc:
            # The entry is known to be a shipped link even though it could not be read.
            # Keep the error as a limitation and still report the link, unverified and
            # without target text, so it cannot disappear from the findings.
            add_limitation(
                _SupplementalLimitation(
                    path=_sc11_printable(relative_path),
                    reason=LedgerReason.STAT_ERROR,
                    error_class=type(exc).__name__,
                )
            )
            kind = "unverified"
            evidence = posixpath.dirname(relative_path) or "."
            target = None
            read_failed = True
        else:
            read_failed = False
        if read_failed:
            pass
        elif not pinned_traversal:
            note_unpinned(relative_path)
        elif kind == "unverified":
            add_limitation(
                _SupplementalLimitation(
                    path=_sc11_printable(relative_path),
                    reason=LedgerReason.STAT_ERROR,
                    error_class="DirectoryChanged",
                )
            )
        elif kind == "truncated":
            add_limitation(
                _SupplementalLimitation(
                    path=_sc11_printable(relative_path),
                    reason=LedgerReason.TRAVERSAL_DEPTH_LIMIT,
                    observed_depth=max(1, MAX_SC11_LINK_HOPS) + 1,
                    limit_depth=max(1, MAX_SC11_LINK_HOPS),
                )
            )
        inside = kind not in ("outside", "unverified", "truncated")
        dangling = kind == "dangling"
        # Sensitivity is judged on the link text for outward links and on the
        # skill-relative destination for internal ones, so the install location
        # (e.g. ~/.claude/skills/demo) never makes an internal link sensitive.
        sensitive = bool(_SC11_SENSITIVE_TARGET.search(evidence))
        if sensitive:
            severity, confidence = Severity.HIGH, 0.95
            why = "link target names a credential store or agent configuration path"
        elif kind == "unverified":
            severity, confidence = Severity.HIGH, 0.8
            why = (
                "link could not be confined to the bundle while it was resolved"
                if pinned_traversal
                else "link could not be confined to the bundle: this platform cannot "
                "pin directories, so the link was not resolved"
            )
        elif kind == "truncated":
            severity, confidence = Severity.HIGH, 0.8
            why = (
                f"link chain passes through more than {max(1, MAX_SC11_LINK_HOPS)} hops "
                "(hop limit), so it was not fully resolved"
            )
        elif not inside:
            severity, confidence = Severity.HIGH, 0.9
            why = "link resolves outside the skill bundle"
        elif dangling:
            severity, confidence = Severity.HIGH, 0.85
            why = "link is dangling; it can be retargeted after install"
        else:
            severity, confidence = Severity.MEDIUM, 0.7
            why = "link stays inside the bundle, but the linked content is not scanned"
        analyzer_finding = AnalyzerFinding(
            rule_id="SC11",
            message=f"Skill ships a symbolic link ({why})",
            severity=severity,
            location=Location(file=_sc11_printable(relative_path), start_line=1),
            confidence=confidence,
            tags=[PatternCategory.SUPPLY_CHAIN.value],
            matched_text=_sc11_printable(
                relative_path if target is None else f"{relative_path} -> {target}"
            )[:200],
            context=(
                "Discovery does not follow links, so linked content is unscanned. "
                "Agent approval prompts may show the link path rather than its "
                "destination. "
                + (
                    "Where the link leads is unknown; nothing outside the bundle was accessed."
                    if read_failed
                    else "A directory on its path changed, or was too deep to pin, while the "
                    "link was resolved; nothing outside the bundle was accessed."
                    if kind == "unverified"
                    else "The link was not resolved within the hop limit, so where it leads "
                    "is unknown; nothing outside the bundle was accessed."
                    if kind == "truncated"
                    else "The link points outside the skill bundle; its destination was not accessed."
                    if not inside
                    else f"Within the bundle it resolves to {_sc11_printable(evidence)}."
                )
            )[:500],
        )
        link_findings.append(analyzer_finding_to_finding(analyzer_finding))

    committed_links = _Sc11CommittedLinks(root, git_links) if git_links else None
    for relative_path in sorted(git_links):
        if runtime_exhausted(""):
            break
        add_symlink_finding(relative_path, root / relative_path)

    while (stack or links_stack) and not stop_scan:
        if stack:
            directory, relative_directory, depth, links_only = stack.pop()
        else:
            directory, relative_directory, depth, links_only = links_stack.pop()
        if runtime_exhausted(relative_directory):
            break
        used_entries = link_entries if links_only else discovered_entries
        entry_cap = max(0, MAX_SC11_LINK_ONLY_ENTRIES if links_only else MAX_SC8_DISCOVERED_ENTRIES)
        remaining_entries = max(0, entry_cap - used_entries)
        directory_limit = min(max(0, MAX_SC8_DIRECTORY_ENTRIES), remaining_entries)
        if directory_limit <= 0:
            add_limitation(
                _SupplementalLimitation(
                    path=scope_path(relative_directory),
                    reason=LedgerReason.ARTIFACT_COUNT_LIMIT,
                    observed_artifacts=used_entries + 1,
                    limit_artifacts=entry_cap,
                )
            )
            # Stop only the phase whose budget is spent.
            if links_only:
                links_stack.clear()
            else:
                stack.clear()
            continue

        entries: list[tuple[str, bool, bool, bool, str | None]] = []
        directory_overflow = False
        runtime_stop = False
        dir_fd: int | None = None
        if chain is not None:
            try:
                dir_fd = chain.open(relative_directory)
            except OSError as exc:
                # Queued as a real directory, but no longer one: never enumerate it.
                add_limitation(
                    _SupplementalLimitation(
                        path=scope_path(relative_directory),
                        reason=LedgerReason.STAT_ERROR,
                        error_class=(
                            "DirectoryChanged"
                            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENOENT)
                            else type(exc).__name__
                        ),
                    )
                )
                continue
        elif links_only:
            # Vendor and metadata trees were pruned before SC11. Without handles they
            # cannot be entered safely (a swapped junction would be followed), so they
            # are skipped and the limitation says so.
            note_unpinned(scope_path(relative_directory))
            add_limitation(
                _SupplementalLimitation(
                    path=scope_path(relative_directory),
                    reason=LedgerReason.STAT_ERROR,
                    error_class="UnpinnedTraversal",
                )
            )
            continue
        try:
            scanning: Any = (
                os.scandir(directory)
                if chain is None or dir_fd is None
                else chain.scandir(relative_directory, dir_fd)
            )
            with scanning as scanner:
                for entry in scanner:
                    if runtime_exhausted(relative_directory):
                        directory_overflow = True
                        runtime_stop = True
                        break
                    if len(entries) >= directory_limit:
                        add_limitation(
                            _SupplementalLimitation(
                                path=scope_path(relative_directory),
                                reason=LedgerReason.ARTIFACT_COUNT_LIMIT,
                                observed_artifacts=used_entries + len(entries) + 1,
                                limit_artifacts=min(
                                    entry_cap,
                                    used_entries + max(0, MAX_SC8_DIRECTORY_ENTRIES),
                                ),
                            )
                        )
                        directory_overflow = True
                        break
                    try:
                        is_link = entry.is_symlink() or (
                            dir_fd is None and Path(entry.path).is_junction()
                        )
                        is_directory = not is_link and entry.is_dir(follow_symlinks=False)
                        is_file = entry.is_file(follow_symlinks=False)
                        error_class = None
                    except OSError as exc:
                        is_link = False
                        is_directory = False
                        is_file = False
                        error_class = type(exc).__name__
                    entries.append((entry.name, is_directory, is_file, is_link, error_class))
        except OSError as exc:
            add_limitation(
                _SupplementalLimitation(
                    path=scope_path(relative_directory),
                    reason=LedgerReason.READ_ERROR,
                    error_class=type(exc).__name__,
                )
            )
            continue
        if directory_overflow:
            if runtime_stop:
                break
            if links_only:
                links_stack.clear()
            else:
                stack.clear()
            continue

        child_directories: list[tuple[Path, str, int, bool]] = []
        link_child_directories: list[tuple[Path, str, int, bool]] = []
        for name, is_directory, is_file, is_link, error_class in sorted(
            entries, key=lambda item: item[0]
        ):
            if runtime_exhausted(relative_directory):
                stop_scan = True
                break
            if links_only:
                link_entries += 1
            else:
                discovered_entries += 1
            relative_path = f"{relative_directory}/{name}" if relative_directory else name
            if error_class is not None:
                add_limitation(
                    _SupplementalLimitation(
                        path=relative_path,
                        reason=LedgerReason.STAT_ERROR,
                        error_class=error_class,
                    )
                )
                continue
            if is_link:
                add_symlink_finding(relative_path, directory / name)
                continue
            if is_directory:
                if (
                    not links_only
                    and name == "__pycache__"
                    and not add_finding(f"{relative_path}/", directory=True)
                ):
                    break
                child_links_only = links_only or name in _SC8_SKIP_DIRS
                child_depth = depth + 1
                if child_depth > max(0, MAX_SC8_TRAVERSAL_DEPTH):
                    add_limitation(
                        _SupplementalLimitation(
                            path=relative_path,
                            reason=LedgerReason.TRAVERSAL_DEPTH_LIMIT,
                            observed_depth=child_depth,
                            limit_depth=max(0, MAX_SC8_TRAVERSAL_DEPTH),
                        )
                    )
                    continue
                (link_child_directories if child_links_only else child_directories).append(
                    (directory / name, relative_path, child_depth, child_links_only)
                )
                continue
            if not links_only and is_file and name.lower().endswith(_SC8_BYTECODE_SUFFIXES):
                if not add_finding(relative_path, directory=False):
                    break
        stack.extend(reversed(child_directories))
        links_stack.extend(reversed(link_child_directories))

    # The caller's remaining output budget is shared; SC8 takes it first.
    room = len(link_findings) if max_findings is None else max(0, max_findings - len(findings))
    if len(link_findings) > room:
        add_limitation(
            _SupplementalLimitation(
                path=link_findings[room].file,
                reason=LedgerReason.OUTPUT_LIMIT,
                observed_findings=len(link_findings),
                limit_findings=room,
            )
        )
    findings.extend(link_findings[:room])
    return _ShippedBytecodeScanResult(findings, limitations)


def _analyze_shipped_bytecode(skill_path: str) -> list[Finding]:
    """Emit SC8 (bytecode) and SC11 (shipped symlink) from one bounded walk.

    ``build_context`` keeps bytecode out of content analysis and
    ``static_runner`` treats ``.pyc`` as binary. Presence alone is a HIGH
    supply-chain signal; full disassembly can come later.
    """
    return _scan_shipped_bytecode(skill_path).findings


def _analyze_concealed_executables(
    component_metadata: list[dict[str, object]],
) -> list[Finding]:
    """Emit SC9 for concealed executables or incomplete excluded-artifact inspection."""
    findings: list[Finding] = []
    for metadata in component_metadata:
        if metadata.get("allowed_exclusion") is True:
            continue
        inspection_incomplete = metadata.get("excluded_inspection_incomplete") is True
        if not metadata.get("concealed_executable") and not inspection_incomplete:
            continue
        path = str(metadata.get("path", ""))
        if not path:
            continue
        outer_path = str(metadata.get("outer_path", path.split("!/", 1)[0]))
        nested_path = str(
            metadata.get("nested_path", path.split("!/", 1)[1] if "!/" in path else path)
        )
        container_type = str(metadata.get("container_type", "zip"))
        raw_reasons = metadata.get("concealment_reasons", [])
        concealment_reasons = (
            [str(item) for item in raw_reasons] if isinstance(raw_reasons, list) else []
        )
        if not concealment_reasons:
            if container_type in {"docx", "xlsx", "pptx"}:
                concealment_reasons.append("document_container")
            elif metadata.get("outer_hidden") or metadata.get("hidden"):
                concealment_reasons.append("hidden_artifact")
            else:
                concealment_reasons.append("disguised_container")
        concealment = concealment_reasons[0]
        excluded_from_analysis = metadata.get("excluded_from_analysis") is True
        partially_analyzed_executable = metadata.get("partially_analyzed_executable") is True
        referenced_uninspected = (
            metadata.get("inspection_limitation_reason")
            == LedgerReason.REFERENCED_UNINSPECTED.value
        )
        findings.append(
            Finding(
                rule_id="SC9",
                message=(
                    "A referenced excluded artifact was not inspected."
                    if referenced_uninspected
                    else "An excluded artifact could not be completely inspected."
                    if inspection_incomplete
                    else "Readable text was inspected, but binary executable behavior was not analyzed."
                    if partially_analyzed_executable
                    else "Executable content is excluded from analysis."
                    if excluded_from_analysis
                    else "Executable content is concealed inside a document, hidden, "
                    "or disguised artifact."
                ),
                severity="HIGH",
                confidence=1.0,
                file=path,
                start_line=1,
                category="Supply Chain",
                pattern=(
                    "Referenced Excluded Artifact Uninspected"
                    if referenced_uninspected
                    else "Excluded Artifact Inspection Incomplete"
                    if inspection_incomplete
                    else "Concealed Executable Artifact"
                ),
                finding=nested_path,
                explanation=(
                    "SKILL.md references an artifact whose content remains outside "
                    "deterministic analyzer coverage."
                    if referenced_uninspected
                    else "A resource, read, or archive-safety limit left excluded content "
                    "outside deterministic inspection coverage."
                    if inspection_incomplete
                    else "Text-based checks covered the readable projection, but they cannot "
                    "establish the behavior of the binary executable."
                    if partially_analyzed_executable
                    else "An executable artifact remains available under the skill install path "
                    "but its content is outside analyzer coverage."
                    if excluded_from_analysis
                    else "An executable nested in a document or hidden/disguised artifact can "
                    "evade ordinary extension-based review while still being available to "
                    "the skill at runtime."
                ),
                remediation=(
                    "Move directly referenced runtime artifacts into normal analyzer scope "
                    "or remove the reference."
                    if referenced_uninspected
                    else "Review the artifact provenance and the reason executable content is "
                    "packaged in this location; keep executable files explicit and directly "
                    "reviewable."
                ),
                tags=[
                    "supply-chain",
                    "referenced-artifact" if referenced_uninspected else "concealed-executable",
                    "local-only",
                ],
                matched_text=path,
                evidence={
                    "outer_path": outer_path,
                    "nested_path": nested_path,
                    "container_type": container_type,
                    "container_ancestry": metadata.get("container_ancestry", [container_type]),
                    "container_depth": metadata.get("container_depth", 1),
                    "concealment": concealment,
                    "concealment_reasons": concealment_reasons,
                    "local_only": True,
                    "referenced": metadata.get("referenced") is True,
                    "excluded_from_analysis": excluded_from_analysis,
                    "partially_analyzed_executable": partially_analyzed_executable,
                    "excluded_inspection_incomplete": inspection_incomplete,
                    "inherited_exclusion_reason": metadata.get("inherited_exclusion_reason"),
                    "inspection_limitation_reason": metadata.get("inspection_limitation_reason"),
                },
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Graph node
# ---------------------------------------------------------------------------


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run supply_chain patterns (SC1–SC10) and trigger analysis (TR1–TR3)."""
    # SC1–SC3 via static_runner
    response = static_runner.run_static_patterns_with_ledger(state, [sys.modules[__name__]])
    findings = response["findings"]
    completed_event_by_path = {
        event["path"]: event
        for event in response["inspection_ledger"]
        if event["outcome"] is LedgerOutcome.COMPLETED
    }
    recorded_limitations: set[tuple[str, str, LedgerReason]] = set()

    def record_extra_findings(
        path: str,
        extra_findings: list[Finding],
        fallback_analyzer_id: str,
    ) -> None:
        """Attach supplemental findings to the matching completed work item."""
        if not extra_findings:
            return
        finding_ids = [finding.finding_id for finding in extra_findings]
        event = completed_event_by_path.get(path)
        if event is not None:
            event["emitted_finding_ids"].extend(finding_ids)
            return
        event = ledger_event(
            analyzer_id=fallback_analyzer_id,
            outcome=LedgerOutcome.COMPLETED,
            phase="static",
            path=path,
            emitted_finding_ids=finding_ids,
        )
        response["inspection_ledger"].append(event)
        completed_event_by_path[path] = event

    def record_limitation(
        path: str,
        limitation: OsvQueryLimitation | _SupplementalLimitation | DependencySourceLimitation,
        fallback_analyzer_id: str,
    ) -> None:
        """Project one supplemental omission into canonical partial accounting."""
        key = (path, fallback_analyzer_id, limitation.reason)
        if key in recorded_limitations:
            return
        recorded_limitations.add(key)
        response["inspection_ledger"].append(
            ledger_event(
                analyzer_id=f"{fallback_analyzer_id}_{limitation.reason.value}",
                outcome=LedgerOutcome.PARTIAL,
                record_type=LedgerRecordType.SYSTEM,
                phase="static",
                path=path,
                reason=limitation.reason,
                error_class=limitation.error_class,
                observed_records=getattr(limitation, "observed_records", None),
                limit_records=getattr(limitation, "limit_records", None),
                observed_characters=getattr(limitation, "observed_characters", None),
                limit_characters=getattr(limitation, "limit_characters", None),
                observed_bytes=getattr(limitation, "observed_bytes", None),
                limit_bytes=getattr(limitation, "limit_bytes", None),
                observed_artifacts=getattr(limitation, "observed_artifacts", None),
                limit_artifacts=getattr(limitation, "limit_artifacts", None),
                observed_depth=getattr(limitation, "observed_depth", None),
                limit_depth=getattr(limitation, "limit_depth", None),
                observed_findings=getattr(limitation, "observed_findings", None),
                limit_findings=getattr(limitation, "limit_findings", None),
                observed_seconds=limitation.observed_seconds,
                limit_seconds=limitation.limit_seconds,
            )
        )
        transitive_note_truncation(
            state,
            f"{fallback_analyzer_id} incomplete: {limitation.reason.value}",
        )

    # SC4–SC6: dependency-level analysis on dependency files
    components: list[str] = state.get("components") or []
    file_cache: dict[str, str] = state.get("local_file_cache") or state.get("file_cache") or {}
    dependency_started_at = time.monotonic()
    workflow_remaining = transitive_remaining_seconds(state)
    dependency_runtime_limit = max(0.0, MAX_DEPENDENCY_ANALYSIS_SECONDS)
    if workflow_remaining is not None:
        dependency_runtime_limit = min(
            dependency_runtime_limit,
            max(0.0, workflow_remaining),
        )
    dependency_deadline = dependency_started_at + dependency_runtime_limit

    def dependency_remaining_seconds() -> float:
        local_remaining = max(0.0, dependency_deadline - time.monotonic())
        shared_remaining = transitive_remaining_seconds(state)
        return (
            local_remaining
            if shared_remaining is None
            else min(local_remaining, max(0.0, shared_remaining))
        )

    locked_versions, lockfile_limitations = _collect_locked_versions_detailed(
        file_cache,
        components,
        limit=MAX_DEPENDENCY_PACKAGES_PER_SCAN,
        max_files=MAX_DEPENDENCY_FILES_PER_SCAN,
        timeout_seconds=dependency_remaining_seconds(),
    )
    for lockfile_path, limitation in lockfile_limitations:
        record_limitation(
            lockfile_path,
            limitation,
            f"{ANALYZER_ID}_dependencies",
        )
    npm_locked_versions = _collect_npm_locked_versions(
        file_cache,
        components,
        max_files=MAX_DEPENDENCY_FILES_PER_SCAN,
        timeout_seconds=dependency_remaining_seconds(),
    )
    dependency_files_seen = 0
    dependency_packages_seen = 0
    dependency_findings_seen = 0
    osv_budget = OsvQueryBudget.create(dependency_remaining_seconds())
    # Stop inspection at the shared cutoff and record each remaining manifest.
    dependency_cutoff: OsvQueryLimitation | None = None
    try:
        for path in components:
            if not _is_dependency_manifest(path):
                continue
            if dependency_cutoff is not None:
                record_limitation(path, dependency_cutoff, f"{ANALYZER_ID}_dependencies")
                continue
            dependency_files_seen += 1
            if dependency_files_seen > max(0, MAX_DEPENDENCY_FILES_PER_SCAN):
                dependency_cutoff = OsvQueryLimitation(
                    reason=LedgerReason.OUTPUT_LIMIT,
                    observed_records=dependency_files_seen,
                    limit_records=max(0, MAX_DEPENDENCY_FILES_PER_SCAN),
                )
                record_limitation(path, dependency_cutoff, f"{ANALYZER_ID}_dependencies")
                continue
            remaining_packages = max(
                0,
                MAX_DEPENDENCY_PACKAGES_PER_SCAN - dependency_packages_seen,
            )
            remaining_dependency_findings = max(
                0,
                min(
                    MAX_DEPENDENCY_FINDINGS_PER_SCAN - dependency_findings_seen,
                    MAX_FINDING_OUTPUT_RECORDS - len(findings),
                ),
            )
            if remaining_packages <= 0 or remaining_dependency_findings <= 0:
                dependency_cutoff = OsvQueryLimitation(
                    reason=LedgerReason.OUTPUT_LIMIT,
                    observed_records=(
                        dependency_packages_seen + 1
                        if remaining_packages <= 0
                        else dependency_findings_seen + 1
                    ),
                    limit_records=(
                        MAX_DEPENDENCY_PACKAGES_PER_SCAN
                        if remaining_packages <= 0
                        else MAX_DEPENDENCY_FINDINGS_PER_SCAN
                    ),
                )
                record_limitation(path, dependency_cutoff, f"{ANALYZER_ID}_dependencies")
                continue
            shared_remaining = dependency_remaining_seconds()
            if shared_remaining <= 0:
                dependency_cutoff = OsvQueryLimitation(
                    reason=LedgerReason.RUNTIME_LIMIT,
                    observed_seconds=max(0.0, time.monotonic() - dependency_started_at),
                    limit_seconds=dependency_runtime_limit,
                )
                record_limitation(path, dependency_cutoff, f"{ANALYZER_ID}_dependencies")
                continue
            content = file_cache.get(path)
            if content is None:
                continue
            dep_findings, dependency_limitations, packages_seen = _analyze_dependencies_detailed(
                content,
                path,
                locked_versions.get(_python_lock_scope(path)),
                npm_locked_versions.get(str(Path(path).parent)),
                max_packages=min(MAX_DEPENDENCY_PACKAGES_PER_FILE, remaining_packages),
                max_findings=min(MAX_DEPENDENCY_FINDINGS_PER_FILE, remaining_dependency_findings),
                timeout_seconds=shared_remaining,
                osv_budget=osv_budget,
            )
            dependency_packages_seen += packages_seen
            dependency_findings = [analyzer_finding_to_finding(af) for af in dep_findings]
            dependency_findings_seen += len(dependency_findings)
            findings.extend(dependency_findings)
            record_extra_findings(
                path,
                dependency_findings,
                f"{ANALYZER_ID}_dependencies",
            )
            for limitation in dependency_limitations:
                record_limitation(
                    path,
                    limitation,
                    f"{ANALYZER_ID}_dependencies",
                )
        if osv_budget.local_db_path is not None:
            response["osv_lookup"] = {
                "source": "local",
                "snapshots": osv_budget.snapshot_metadata(),
            }
    finally:
        osv_budget.close()

    # TR1–TR3: trigger analysis from manifest
    manifest: dict[str, object] = state.get("manifest") or {}
    if manifest:
        skill_path = state.get("skill_path") or ""

        def _record_trigger_clause_truncation(omitted: int, limit: int) -> None:
            record_limitation(
                "SKILL.md",
                OsvQueryLimitation(
                    reason=LedgerReason.STATIC_PARSE_LIMIT,
                    observed_records=omitted + limit,
                    limit_records=limit,
                ),
                f"{ANALYZER_ID}_triggers",
            )

        trigger_findings = _analyze_triggers(
            manifest,
            skill_path,
            on_description_truncated=_record_trigger_clause_truncation,
        )
        trigger_limit = max(0, MAX_FINDING_OUTPUT_RECORDS - len(findings))
        omitted_triggers = len(trigger_findings) > trigger_limit
        trigger_findings = trigger_findings[:trigger_limit]
        findings.extend(trigger_findings)
        record_extra_findings(
            "SKILL.md",
            trigger_findings,
            f"{ANALYZER_ID}_triggers",
        )
        if omitted_triggers:
            record_limitation(
                "SKILL.md",
                OsvQueryLimitation(
                    reason=LedgerReason.OUTPUT_LIMIT,
                    observed_records=len(trigger_findings) + 1,
                    limit_records=trigger_limit,
                ),
                f"{ANALYZER_ID}_triggers",
            )

    # SC8: shipped bytecode / __pycache__ (discovery otherwise skips these)
    skill_path = state.get("skill_path") or ""
    if isinstance(skill_path, str) and skill_path.strip():
        bytecode_scan = _scan_shipped_bytecode(
            skill_path,
            timeout_seconds=transitive_remaining_seconds(state),
            max_findings=max(0, MAX_FINDING_OUTPUT_RECORDS - len(findings)),
            git_links=state.get("shipped_git_links"),
        )
        bytecode_findings = bytecode_scan.findings
        findings.extend(bytecode_findings)
        findings_by_path: dict[str, list[Finding]] = {}
        for finding in bytecode_findings:
            findings_by_path.setdefault(finding.file.rstrip("/"), []).append(finding)
        for finding_path in sorted(findings_by_path):
            record_extra_findings(
                finding_path,
                findings_by_path[finding_path],
                f"{ANALYZER_ID}_bytecode",
            )
        for sc8_limitation in bytecode_scan.limitations:
            record_limitation(
                sc8_limitation.path,
                sc8_limitation,
                f"{ANALYZER_ID}_bytecode",
            )

    # SC9: executables concealed in document containers or hidden/disguised artifacts.
    component_metadata: list[dict[str, object]] = state.get("component_metadata") or []
    concealed_findings = _analyze_concealed_executables(component_metadata)
    concealed_limit = max(0, MAX_FINDING_OUTPUT_RECORDS - len(findings))
    omitted_concealed = len(concealed_findings) > concealed_limit
    concealed_findings = concealed_findings[:concealed_limit]
    findings.extend(concealed_findings)
    concealed_by_path: dict[str, list[Finding]] = {}
    for finding in concealed_findings:
        concealed_by_path.setdefault(finding.file, []).append(finding)
    for finding_path in sorted(concealed_by_path):
        record_extra_findings(
            finding_path,
            concealed_by_path[finding_path],
            f"{ANALYZER_ID}_concealed_executable",
        )
    if omitted_concealed:
        record_limitation(
            "SKILL.md",
            OsvQueryLimitation(
                reason=LedgerReason.OUTPUT_LIMIT,
                observed_records=len(concealed_findings) + 1,
                limit_records=concealed_limit,
            ),
            f"{ANALYZER_ID}_concealed_executable",
        )

    # SC10: deterministic dependency registry/source trust-boundary changes.
    dependency_source_scan = analyze_dependency_sources_detailed(
        components,
        file_cache,
        component_metadata,
        timeout_seconds=transitive_remaining_seconds(state),
        max_findings=max(0, MAX_FINDING_OUTPUT_RECORDS - len(findings)),
    )
    dependency_source_findings = dependency_source_scan.findings
    findings.extend(dependency_source_findings)
    for finding_path in sorted({finding.file for finding in dependency_source_findings}):
        record_extra_findings(
            finding_path,
            [finding for finding in dependency_source_findings if finding.file == finding_path],
            f"{ANALYZER_ID}_dependency_source",
        )

    for source_limitation in dependency_source_scan.limitations:
        record_limitation(
            source_limitation.path,
            source_limitation,
            f"{ANALYZER_ID}_dependency_source",
        )

    logger.info("%s: %d findings", ANALYZER_ID, len(findings))
    response["analyzer_status_events"] = [
        analyzer_status_for_events(ANALYZER_ID, response["inspection_ledger"])
    ]
    return response
