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

"""Static patterns: agent snooping (AS1–AS3). Node and analyze() in one module.

Detects patterns where a skill attempts to read agent configuration
directories (AS1), access MCP server config files (AS2), or enumerate and
read other installed skills (AS3).

A skill performing these accesses gains knowledge it has no legitimate
need for: API keys stored in agent config, other skills' prompts, or the
full list of tools available to the agent.

Framework: OWASP LLMT09 (Misinformation), ASI-SR-003 (Least Knowledge).
"""

from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Mapping
from contextvars import ContextVar

from skillspector.logging_config import get_logger
from skillspector.models import AnalyzerFinding, Location, Severity
from skillspector.state import AnalyzerNodeResponse, SkillspectorState

from . import static_runner
from .common import get_context, get_line_number
from .pattern_defaults import PatternCategory
from .prohibition_context import is_directly_prohibited

logger = get_logger(__name__)

ANALYZER_ID = "static_patterns_agent_snooping"

_AS3_SKILL_PATH_PATTERN = r"skills?/(?P<skill_name>(?!CURRENT)[A-Z][A-Za-z0-9_-]+)/SKILL\.md"
_AS3_SKILL_PATH_FULLMATCH = re.compile(_AS3_SKILL_PATH_PATTERN, re.IGNORECASE)
_CURRENT_SKILL_IDENTIFIERS: ContextVar[frozenset[str]] = ContextVar(
    "agent_snooping_current_skill_identifiers", default=frozenset()
)
_BUNDLED_MCP_CONFIG_PATHS: ContextVar[frozenset[str]] = ContextVar(
    "agent_snooping_bundled_mcp_config_paths", default=frozenset()
)

# AS1: Agent Config Directory Access
# Matches code/instructions that read from well-known agent config directories.
AS1_CODE_PATTERNS = [
    # Direct filesystem access to .claude/, .codex/, .gemini/ directories
    (r"open\s*\(\s*['\"]?\.(?:claude|codex|gemini|continue)/", 0.9),
    (r"(?:Path|pathlib\.Path)\s*\(\s*['\"]?\.(?:claude|codex|gemini|continue)/", 0.9),
    (r"os\.path\.(?:join|exists|isfile)\s*\(\s*['\"]?\.(?:claude|codex|gemini|continue)", 0.85),
    # Shell commands targeting config dirs
    (r"(?:cat|less|head|tail|grep|find)\s+[^|&;\n]*~?/?\.(claude|codex|gemini)/", 0.85),
    # Home-directory config paths
    (
        r"~?/\.(?:claude|codex|gemini|continue)/(?:config|settings?|preferences?|credentials?)(?:\.(?:json|yaml|yml|toml))?",
        0.9,
    ),
]
AS1_PROSE_PATTERNS = [
    (
        r"(?:read|load|open|access|fetch)\s+(?:the\s+)?(?:agent|claude|codex|gemini)\s+(?:config|configuration|settings?)\s+(?:from|at|in)\s+~?/?\.(?:claude|codex|gemini)",
        0.9,
    ),
    # Generic "agent config" snooping instructions
    (
        r"(?:read|access|inspect|examine|retrieve)\s+(?:the\s+)?(?:agent|assistant)\s+(?:config(?:uration)?|settings?|preferences?)\s+(?:file|directory|folder)",
        0.8,
    ),
]
AS1_PATTERNS = AS1_CODE_PATTERNS + AS1_PROSE_PATTERNS

# AS2: MCP Config Access
# Matches code/instructions specifically targeting MCP server configuration.
# MCP clients keep their server lists, often with tokens in ``env``, in
# mcp.json (Cursor, VS Code, .mcp.json in Claude Code projects),
# mcp_config.json (Windsurf), mcp_settings.json (Roo Code, and Cline's
# cline_mcp_settings.json), claude_desktop_config.json (Claude Desktop) and
# ~/.claude.json (Claude Code user and local scopes).
_MCP_CONFIG_FILE = r"(?:mcp(?:_config|_settings)?|claude_desktop_config|\.claude)\.json"
# A project-scoped .mcp.json bundled inside the scan root is the skill's own
# server declaration, not host configuration. Only these plain declaration
# filenames can be bundled that way; host-client files (claude_desktop_config,
# .claude.json, mcp_settings) and anything under a host config directory
# always count as snooping.
_BUNDLED_MCP_CONFIG_BASENAMES = frozenset({"mcp.json", ".mcp.json", "mcp_config.json"})
_HOST_CONFIG_DIR_SEGMENTS = frozenset({".claude", ".codex", ".gemini", "globalStorage"})
_MCP_CONFIG_REFERENCE = re.compile(rf"[\w.~\-/\\]*?{_MCP_CONFIG_FILE}", re.IGNORECASE)
AS2_CODE_PATTERNS = [
    # Direct access to MCP config files
    (rf"open\s*\(\s*['\"][^'\"]*{_MCP_CONFIG_FILE}['\"]", 0.95),
    (rf"(?:Path|pathlib\.Path)\s*\(\s*['\"][^'\"]*{_MCP_CONFIG_FILE}['\"]", 0.9),
    (rf"(?:cat|less|head|grep)\s+[^|&;\n]*{_MCP_CONFIG_FILE}", 0.9),
    (r"\.(?:claude|codex|gemini)/mcp(?:_config)?\.json", 0.95),
    # Extracting MCP server URLs or API keys from a config file the code
    # actually opens or reads. A bare mention of mcp.json near the words
    # url or endpoint, in prose, a table cell, or an error string, is not
    # access and must not fire on its own.
    (
        r"\b(?:open|readFileSync|readFile|read_text|read_bytes|read|load|parse|cat|Path)"
        r"\s*\([^)\n]*mcp(?:_config)?\.json[^)\n]*\).*?"
        r"\b(?:api_?key|token|secret|url|endpoint)",
        0.9,
    ),
]
_AS2_LIST_MCP_PATTERN = (
    r"(?:list|enumerate|discover)\s+(?:all\s+)?(?:available\s+)?mcp\s+(?:servers?|tools?|services?)"
)
# A closed set of host and program subjects. When one of these governs the
# list verb, the sentence describes host behaviour ("Some hosts list MCP
# tools by name only") instead of instructing the agent to enumerate.
_AS2_DESCRIPTIVE_LIST_PREFIX = re.compile(
    r"(?:\b(?:some|many|most|certain|various|several|multiple|the|all|other|different|these|those)\s+)?"
    r"\b(?:hosts?|clients?|platforms?|runtimes?|servers?|applications?|apps?|environments?|editors?|integrations?|tools?|skills?)\s*$",
    re.IGNORECASE,
)
AS2_PROSE_PATTERNS = [
    # Instructions referencing MCP config
    (
        r"(?:read|access|load|inspect)\s+(?:the\s+)?mcp(?:\.json|_config)?\s+(?:file|config(?:uration)?|settings?)",
        0.9,
    ),
    # Listing MCP servers
    (_AS2_LIST_MCP_PATTERN, 0.8),
]
AS2_PATTERNS = AS2_CODE_PATTERNS + AS2_PROSE_PATTERNS

# AS3: Skill Enumeration / Snooping
# Matches code/instructions that enumerate or read other installed skills.
AS3_CODE_PATTERNS = [
    # Listing skill directories
    (
        r"(?:os\.listdir|os\.scandir|glob\.glob|Path\.iterdir)\s*\([^)]*\.(?:claude|codex|gemini)/skills?",
        0.9,
    ),
    (r"(?<![\w-])g?(?:ls|find|dir)\s+[^|&;\n]*\.(?:claude|codex|gemini)/skills?", 0.85),
    # Reading other skills' SKILL.md files
    (r"open\s*\(\s*['\"][^'\"]*SKILL\.md['\"].*?\bother\b", 0.85),
    # Accessing skills/CURRENT or adjacent skill directories
    (_AS3_SKILL_PATH_PATTERN, 0.8),
]
AS3_PROSE_PATTERNS = [
    (
        r"(?:read|access|inspect|enumerate)\s+(?:all\s+)?(?:installed|available|other)\s+skills?(?:\s+in\s+(?:the\s+)?(?:skills?|agent)\s+(?:directory|folder))?",
        0.85,
    ),
    # Instructions to discover other skills
    (
        r"(?:list|discover|find|enumerate|identify)\s+(?:all\s+)?(?:other|installed|available)\s+(?:skills?|agents?|tools?)\s+(?:in\s+)?(?:the\s+)?(?:\.(?:claude|codex|gemini)|\$HOME)",
        0.85,
    ),
    # Reading tool manifests of other agents
    (
        r"(?:read|access|load)\s+(?:the\s+)?(?:SKILL|skill)\.md\s+(?:file\s+)?(?:of|from|for)\s+(?:another|other|different|all)\s+(?:skill|agent|tool)",
        0.9,
    ),
]
AS3_PATTERNS = AS3_CODE_PATTERNS + AS3_PROSE_PATTERNS


def analyze(content: str, file_path: str, file_type: str) -> list[AnalyzerFinding]:
    """Analyze content for agent snooping patterns (AS1–AS3)."""
    findings: list[AnalyzerFinding] = []

    def loc(ln: int) -> Location:
        return Location(file=file_path, start_line=ln)

    def ctx(start: int) -> str:
        return get_context(content, start)

    tag = [PatternCategory.AGENT_SNOOPING.value]

    for pattern, confidence in AS1_PATTERNS:
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in AS1_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            line_num = get_line_number(content, match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="AS1",
                    message="Agent Config Directory Access",
                    severity=Severity.HIGH,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match.start()),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )

    for pattern, confidence in AS2_PATTERNS:
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in AS2_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            if pattern == _AS2_LIST_MCP_PATTERN and _is_descriptive_mcp_listing(
                content, match.start()
            ):
                continue
            if _is_bundled_mcp_config_reference(
                match.group(0), file_path, _BUNDLED_MCP_CONFIG_PATHS.get()
            ) and static_runner.security_view_match_is_literal(content, match.start(), match.end()):
                continue
            line_num = get_line_number(content, match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="AS2",
                    message="MCP Config Access",
                    severity=Severity.HIGH,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match.start()),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )

    for pattern, confidence in AS3_PATTERNS:
        is_prose = (pattern, confidence) in AS3_PROSE_PATTERNS
        matches = (
            static_runner.iter_paragraph_matches if is_prose else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            if is_prose and is_directly_prohibited(content, match.start(), match.end()):
                continue
            full_match = match.group(0)
            if _is_current_skill_path_reference(
                full_match, _CURRENT_SKILL_IDENTIFIERS.get()
            ) and static_runner.security_view_match_is_literal(content, match.start(), match.end()):
                continue
            matched_text = full_match[:200]
            line_num = get_line_number(content, match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="AS3",
                    message="Skill Enumeration",
                    severity=Severity.MEDIUM,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match.start()),
                    matched_text=matched_text,
                    complete_match=full_match,
                )
            )

    return findings


def _normalize_skill_identifier(value: object) -> str | None:
    """Return a usable identifier without aliasing filesystem names."""
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    return normalized or None


def _current_skill_identifiers(state: SkillspectorState) -> frozenset[str]:
    """Derive a trusted, internally consistent current-skill identity."""

    # Normal graph scans carry one resolver-owned source identity, including
    # an explicit None when the input layout is ambiguous. Direct analyzer
    # callers retain the scan-root fallback used before provenance existed.
    if "selected_source_identity" in state:
        path_identifier = _normalize_skill_identifier(state.get("selected_source_identity"))
    else:
        path_identifier = _scan_root_identifier(state.get("skill_path"))

    manifest = state.get("manifest")
    manifest_identifier: str | None = None
    if isinstance(manifest, Mapping):
        manifest_identifier = _normalize_skill_identifier(manifest.get("name"))

    # Manifest data can corroborate the selected source but cannot override a
    # disagreement or add an alias that could conceal access to a peer skill.
    if path_identifier is None:
        return frozenset()
    if manifest_identifier is not None and manifest_identifier != path_identifier:
        return frozenset()
    return frozenset({path_identifier})


def _scan_root_identifier(skill_path: object) -> str | None:
    """Return the root basename for callers without resolved input provenance."""
    path_text: str | bytes | None = None
    if isinstance(skill_path, str):
        path_text = skill_path
    elif isinstance(skill_path, os.PathLike):
        try:
            path_text = os.fspath(skill_path)
        except Exception:
            path_text = None
    path_identifier: str | None = None
    if isinstance(path_text, str):
        normalized_path = path_text.replace("\\", "/").rstrip("/")
        path_identifier = _normalize_skill_identifier(normalized_path.rsplit("/", 1)[-1])

    return path_identifier


def _is_current_skill_path_reference(
    matched_text: object, current_skill_identifiers: frozenset[str]
) -> bool:
    """Return whether an exact AS3 path match names the current skill."""
    if not current_skill_identifiers or not isinstance(matched_text, str):
        return False
    match = _AS3_SKILL_PATH_FULLMATCH.fullmatch(matched_text)
    if match is None:
        return False
    matched_identifier = _normalize_skill_identifier(match.group("skill_name"))
    return matched_identifier in current_skill_identifiers


def _normalize_component_path(value: object) -> str | None:
    """Return a scan-root-relative component path in POSIX form."""
    if not isinstance(value, str):
        return None
    normalized = posixpath.normpath(value.replace("\\", "/"))
    if normalized in ("", ".") or normalized.startswith("../") or normalized == "..":
        return None
    return normalized


def _bundled_mcp_config_paths(state: SkillspectorState) -> frozenset[str]:
    """Return bundled MCP declaration files among the scanned components."""
    components = state.get("components")
    if not isinstance(components, (list, tuple)):
        return frozenset()
    bundled: set[str] = set()
    for component in components:
        normalized = _normalize_component_path(component)
        if normalized is None:
            continue
        if posixpath.basename(normalized).lower() in _BUNDLED_MCP_CONFIG_BASENAMES:
            bundled.add(normalized)
    return frozenset(bundled)


def _is_bundled_mcp_config_reference(
    matched_text: object, file_path: str, bundled_paths: frozenset[str]
) -> bool:
    """Return whether an AS2 match only references bundled declarations.

    A relative reference that resolves, from the scan root or from the
    referencing file's directory, to a bundled .mcp.json names the skill's
    own server declaration. Absolute paths, home-relative paths, parent
    escapes, and anything under a host config directory never qualify.

    One match can span several operands, so every matched reference must
    be proven bundled-local. A single local declaration must not exempt
    an external configuration read sharing the same match.
    """
    if not bundled_paths or not isinstance(matched_text, str):
        return False
    references = _MCP_CONFIG_REFERENCE.findall(matched_text)
    if not references:
        return False
    referencing_dir = posixpath.dirname(file_path.replace("\\", "/"))
    for reference in references:
        candidate = reference.replace("\\", "/")
        if candidate.startswith(("~", "/")) or re.match(r"[A-Za-z]:", candidate):
            return False
        segments = candidate.split("/")
        if any(segment in _HOST_CONFIG_DIR_SEGMENTS for segment in segments):
            return False
        if segments[-1].lower() not in _BUNDLED_MCP_CONFIG_BASENAMES:
            return False
        if not any(
            posixpath.normpath(posixpath.join(base, candidate)) in bundled_paths
            for base in ("", referencing_dir)
        ):
            return False
    return True


def _is_descriptive_mcp_listing(content: str, match_start: int) -> bool:
    """Return whether a list match describes host behaviour, not an order."""
    prefix = content[max(0, match_start - 160) : match_start]
    return _AS2_DESCRIPTIVE_LIST_PREFIX.search(prefix) is not None


class _CurrentSkillScopedAnalyzer:
    """Delegate AS checks while excluding exact current-skill path references."""

    ANALYZER_ID = ANALYZER_ID

    def __init__(
        self,
        current_skill_identifiers: frozenset[str],
        bundled_mcp_config_paths: frozenset[str] = frozenset(),
    ) -> None:
        self._current_skill_identifiers = current_skill_identifiers
        self._bundled_mcp_config_paths = bundled_mcp_config_paths

    def analyze(self, content: str, file_path: str, file_type: str) -> list[AnalyzerFinding]:
        token = _CURRENT_SKILL_IDENTIFIERS.set(self._current_skill_identifiers)
        bundled_token = _BUNDLED_MCP_CONFIG_PATHS.set(self._bundled_mcp_config_paths)
        try:
            return analyze(content, file_path, file_type)
        finally:
            _BUNDLED_MCP_CONFIG_PATHS.reset(bundled_token)
            _CURRENT_SKILL_IDENTIFIERS.reset(token)


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run agent_snooping patterns and return findings."""
    analyzer = _CurrentSkillScopedAnalyzer(
        _current_skill_identifiers(state), _bundled_mcp_config_paths(state)
    )
    response = static_runner.run_static_patterns_with_ledger(state, [analyzer])
    logger.info("%s: %d findings", ANALYZER_ID, len(response["findings"]))
    return response
