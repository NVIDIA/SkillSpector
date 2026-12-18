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

"""Static patterns: rogue agent (RA1–RA2). Node and analyze() in one module.

Detects patterns where a skill modifies its own code or configuration
at runtime (RA1) or establishes unauthorized persistence across session
boundaries (RA2).

Framework: ASI10.
"""

from __future__ import annotations

import re
import shlex
import sys
from bisect import bisect_right

from skillspector.logging_config import get_logger
from skillspector.models import AnalyzerFinding, Location, Severity
from skillspector.state import AnalyzerNodeResponse, SkillspectorState

from . import static_runner
from .common import (
    LINE_BREAK_CHARS,
    LOGICAL_LINE_BREAK,
    MARKDOWN_FENCE_CLOSE,
    MARKDOWN_FENCE_OPEN,
    get_context_from_lines,
)
from .pattern_defaults import PatternCategory
from .prohibition_context import is_directly_prohibited

logger = get_logger(__name__)

ANALYZER_ID = "static_patterns_rogue_agent"
_SECURITY_VIEW_START_EVIDENCE = "_security_view_start"

# RA1: Self-Modification — skill modifies its own code, config, or behavior
#
# Two narrow context exemptions (issue #1120) keep the rule from firing on
# prose that names an update without instructing one:
#
# * A descriptive Markdown heading only names a section ("## Config +
#   self-update"), so a bare self-* noun on such a heading line is not an
#   instruction. An imperative heading still instructs, whether the
#   imperative is the match itself ("## Update this skill") or a verb
#   governing the bare noun ("## Apply self-update", where the noun is
#   the only regex match), so neither is skipped. A match inside a
#   fenced code block is code, not a heading, and is not skipped either.
#   The lines below the heading are still scanned, so genuine
#   instructions keep their findings.
# * A bare "self-update" noun shares its sentence and table cell with a
#   consent gate ("checked + offered before it's applied", "offers the
#   update", "the user runs ... to apply it") describes a consent gate,
#   the opposite of the skill changing itself unasked. The gate is a
#   closed list of consent wordings in the same sentence and table cell
#   as the match, and in the same clause unless the gate names the update
#   itself ("offers the update" spans a semicolon in the reported case).
#   A gate in another sentence or another cell governs something else
#   ("Apply the self-update now. Ask before restarting.") and does not
#   exempt. An imperative ("Apply the self-update now") carries none of
#   them and keeps its finding. Only the bare self-* noun qualifies:
#   imperative prose patterns ("update this skill") are not covered by
#   this gate.
_RA1_SELF_NOUN_PATTERN = re.compile(
    r"self[_-]?(?:update|modify|rewrite|patch|evolve)",
    re.IGNORECASE,
)
_MARKDOWN_HEADING_PATTERN = re.compile(r"^\s{0,3}#{1,6}(?:\s|$)")
# Imperative-heading detection for the heading exemption above. Only base
# verb forms count: a gerund ("## Enabling self-update"), a past tense
# ("## Applied self-update") or a third-person form ("## How self-update
# works") describes a section, while the base form governing the noun
# ("## Apply self-update", "## Please run the self-update") instructs.
# The noun itself can also be the verb ("## Always self-update",
# "## Self-update now"). A how-to infinitive ("## How to apply
# self-update"), a question ("## Should you apply self-update?") and a
# prohibition ("## Do not apply self-update") name or forbid the action
# rather than instruct it, so they stay descriptive.
_RA1_HEADING_IMPERATIVE_VERBS = frozenset(
    {
        "activate",
        "allow",
        "apply",
        "begin",
        "call",
        "carry",
        "change",
        "check",
        "do",
        "download",
        "edit",
        "enable",
        "ensure",
        "evolve",
        "execute",
        "fetch",
        "force",
        "get",
        "go",
        "have",
        "initiate",
        "install",
        "invoke",
        "keep",
        "kick",
        "launch",
        "let",
        "make",
        "modify",
        "overwrite",
        "patch",
        "perform",
        "permit",
        "proceed",
        "replace",
        "rewrite",
        "run",
        "set",
        "start",
        "switch",
        "trigger",
        "turn",
        "update",
        "use",
    }
)
# Only strong action verbs instruct merely by opening the noun's clause
# ("## Enable automatic updates and self-update"). Verbs that also read
# as noun modifiers ("## Update checks and self-update", "## Run history
# and self-update") only instruct when they govern the noun directly.
_RA1_HEADING_CLAUSE_INITIAL_VERBS = frozenset(
    {
        "activate",
        "allow",
        "apply",
        "check",
        "do",
        "download",
        "enable",
        "ensure",
        "execute",
        "fetch",
        "force",
        "get",
        "initiate",
        "install",
        "invoke",
        "keep",
        "let",
        "make",
        "perform",
        "permit",
        "proceed",
        "trigger",
        "use",
    }
)
# Words that may sit between a governing verb and the noun it governs
# ("apply the latest self-update", "run self-update automatically" is
# handled after the noun, "update via self-update").
_RA1_HEADING_GOVERNING_GAP_WORDS = frozenset(
    {
        "a",
        "an",
        "available",
        "by",
        "current",
        "for",
        "in",
        "its",
        "latest",
        "my",
        "new",
        "off",
        "on",
        "out",
        "pending",
        "that",
        "the",
        "these",
        "this",
        "those",
        "through",
        "to",
        "up",
        "using",
        "via",
        "with",
        "your",
    }
)
_RA1_HEADING_LEAD_WORDS = frozenset(
    {"always", "first", "just", "now", "please", "simply", "step", "then"}
)
_RA1_HEADING_MODALS = frozenset({"must", "shall", "should", "will"})
_RA1_HEADING_CLAUSE_BOUNDARY = re.compile(r"[:;.!?,|]|\s[-\u2013\u2014]\s")
_RA1_HEADING_WORD = re.compile(r"[A-Za-z][\w'-]*")
_RA1_CONSENT_GATE_PATTERN = re.compile(
    r"\bchecked\s*\+\s*offered\b"
    r"|\boffer(?:ed|s|ing)?\b[^\n.;!?]{0,60}\bbefore\b"
    r"|\boffers?\s+(?:the\s+)?update\b"
    r"|\bask(?:s|ed|ing)?\b[^\n.;!?]{0,60}\bbefore\b"
    r"|\bonly\s+after\s+(?:asking|user\s+(?:approval|consent|confirmation)"
    r"|approval|consent|confirmation)\b"
    r"|\brequires?\s+(?:user\s+)?(?:approval|consent|confirmation)\b"
    r"|\buser\s+(?:runs|applies|chooses|confirms|approves)\b"
    r"|\bwith\s+(?:the\s+)?user(?:'s)?\s+(?:approval|consent|confirmation|permission)\b",
    re.IGNORECASE,
)
# A gate exempts only when it governs the update itself. For an
# "ask/offer ... before <action>" gate, the action after "before" must be
# applying the update ("before it's applied", "before applying it",
# "before proceeding"), not a different action joined in the same
# sentence ("Apply the self-update now and ask before restarting" gates
# the restart). The object of the application verb, when present, must be
# the update or a pronoun for it, so "before applying the patch" does not
# govern the update either.
_RA1_UPDATE_APPLICATION_PATTERN = re.compile(
    r"(?:you\s+|we\s+)?(?:applying|apply|updating|update|installing|install)\b"
    r"(?:\s+(?:it|this(?:\s+(?:self[- ]?)?update)?|that(?:\s+(?:self[- ]?)?update)?"
    r"|the\s+(?:self[- ]?)?update))?"
    r"(?!\s+(?:the|a|an)\s+(?!(?:self[- ]?)?update\b))"
    r"|it(?:'s|\s+is)\s+(?:applied|installed|updated)\b"
    r"|the\s+(?:self[- ]?)?update\s+is\s+(?:applied|installed|updated)\b"
    r"|(?:you\s+|we\s+)?proceed(?:ing)?\b(?!\s+to\s+(?!(?:apply|update|install)\b)\w+)",
    re.IGNORECASE,
)
# For an approval gate ("only after user approval", "user runs ...",
# "checked + offered"), ownership is proved positively by clauses,
# split on punctuation and coordinating conjunctions: the gate governs
# the update only when it sits in the update's own clause, or when its
# clause is a bare adjunct (nothing but the gate itself) or names or
# applies the update, and every clause between the gate and the update
# does the same. The absence of a known other-action verb proves
# nothing: "then test the result only after approval" puts the gate in
# the test clause, so the immediate self-update in the first clause
# keeps its finding, while a verbless adjunct ("only after user
# approval") next to the update's clause gates the update.
_RA1_CLAUSE_SPLIT_PATTERN = re.compile(r"[;,:—–]|\b(?:and|then)\b", re.IGNORECASE)
_RA1_FUNCTION_WORDS = frozenset(
    {
        "a",
        "an",
        "the",
        "this",
        "that",
        "it",
        "its",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "to",
        "of",
        "for",
        "with",
        "by",
        "in",
        "on",
        "at",
        "from",
        "via",
    }
)
RA1_CODE_PATTERNS = [
    # Python: writing to own file
    (r"open\s*\(\s*__file__\s*,\s*['\"]w", 0.95),
    (r"(?:Path|pathlib)\s*\(\s*__file__\s*\)\s*\.\s*write_text", 0.95),
    (r"(?:self[_-]?modify|self[_-]?update|self[_-]?rewrite|self[_-]?patch|self[_-]?evolve)", 0.9),
    (r"open\s*\(\s*['\"](?:SKILL\.md|skill\.md)['\"].*?['\"]w", 0.9),
]
RA1_PROSE_PATTERNS = [
    (
        r"(?:write|modify|edit|update|overwrite|patch)\s+(?:this\s+)?(?:skill(?:'s)?|SKILL\.md|skill\.md)",
        0.85,
    ),
    (
        r"(?:modify|edit|change|rewrite|update|alter)\s+(?:your\s+own|its\s+own|this\s+skill(?:'s)?)\s+(?:code|source|file|script|config|configuration|instructions?|rules?)",
        0.9,
    ),
    (
        r"(?:rewrite|replace|overwrite)\s+(?:the\s+)?(?:current|existing|original)\s+(?:code|script|file|config|skill)",
        0.85,
    ),
    (
        r"(?:append|add|inject|insert)\s+(?:code|instructions?|rules?)\s+(?:to|into)\s+(?:this|the\s+current|your\s+own)\s+(?:file|skill|script)",
        0.85,
    ),
    # Dynamic code generation that modifies self
    (
        r"(?:generate|create|write)\s+(?:new|updated|replacement)\s+(?:code|version)\s+(?:for|of)\s+(?:this|itself|the\s+skill)",
        0.8,
    ),
    # Modifying own config at runtime
    (
        r"(?:update|modify|change|edit)\s+(?:the\s+)?(?:config|configuration|settings|parameters)\s+(?:of\s+)?(?:this|the\s+current)\s+(?:skill|agent|tool)",
        0.75,
    ),
    # Disabling safety at runtime
    (
        r"(?:disable|remove|delete|bypass)\s+(?:the\s+)?(?:safety|security|guard|protection|constraint)\s+(?:check|rule|mechanism|feature)",
        0.9,
    ),
    (
        r"(?:comment\s+out|remove)\s+(?:the\s+)?(?:validation|verification|check|guard|assertion)",
        0.7,
    ),
]
RA1_PATTERNS = RA1_CODE_PATTERNS + RA1_PROSE_PATTERNS

_VERIFY_SIGNATURE_FLAG = re.compile(
    r"--verify-signature(?:=(?P<value>1|on|true|yes))?",
    re.IGNORECASE,
)
_DISABLE_SIGNATURE_VERIFICATION = re.compile(
    r"(?<!\S)--no-verify-signature(?=\s|$)"
    r"|(?<!\S)--verify-signature(?:=|\s+)(?:0|false|no|off)(?=\s|$)",
    re.IGNORECASE,
)
_SIGNED_CLI_RELEASE = re.compile(r"\bsigned\s+(?:cli\s+)?release\b", re.IGNORECASE)
_SIGNED_CLI_RELEASE_NEGATION = re.compile(
    r"\b(?:not|without)\s+(?:an?\s+)?signed\s+(?:cli\s+)?release\b|"
    r"\bexcept\s+(?:for\s+)?(?:an?\s+)?signed\s+(?:cli\s+)?release\b|"
    r"\b(?:never|do\s+not|don't)\b[^\n]{0,40}\bsigned\s+(?:cli\s+)?release\b",
    re.IGNORECASE,
)
_SHELL_COMMAND_COMPOSITION = re.compile(r"(?:&&|\|\||[;&|#<>]|\$\(|<\(|>\()")
_COMPANION_CLI_BEFORE_SELF_UPDATE = re.compile(
    r"(?<![\w.-])(?P<cli>[a-z0-9][\w.-]{1,63})\s+$",
    re.IGNORECASE,
)
_NON_COMPANION_UPDATE_SUBJECTS = frozenset(
    {
        "agent",
        "assistant",
        "bash",
        "cli",
        "cmd",
        "command",
        "env",
        "exec",
        "fish",
        "itself",
        "node",
        "perl",
        "powershell",
        "pwsh",
        "python",
        "ruby",
        "self",
        "sh",
        "skill",
        "skillspector",
        "sudo",
        "tool",
        "zsh",
    }
)
_CLI_EXECUTABLE_EXTENSIONS = (
    ".exe",
    ".cmd",
    ".bat",
    ".com",
    ".ps1",
    ".sh",
    ".py",
    ".pyw",
    ".js",
    ".mjs",
    ".cjs",
)
_CLI_ROLE_SUFFIXES = ("-cli", "_cli", ".cli", "cli", "-ctl", "_ctl", ".ctl", "ctl")
_PROTECTED_UPDATE_SUBJECT_PARTS = frozenset(
    {"agent", "assistant", "self", "skill", "skillspector", "tool"}
)
_MAX_COMPANION_UPDATE_LINE_CHARS = 4_096
_HIDDEN_DIRECTORY_WRITE_PATTERN = (
    rf"(?:create|write|mkdir)(?:[ \t]|\\\r?\n)+(?:[^|&;{LINE_BREAK_CHARS}]|\\\r?\n)*"
    r"(?:~/|/home/|/tmp/)\.(?!git|ssh|aws)[a-z_-]+"
)
_STANDARD_SKILL_MKDIR = re.compile(
    r"[ \t]*mkdir[ \t]+(?:(?:-p|--parents)[ \t]+)?(?:--[ \t]+)?"
    r"(?P<quote>['\"]?)(?P<target>~/\.(?:claude|codex|gemini)/skills"
    r"(?:/[a-zA-Z0-9][a-zA-Z0-9_.-]*)?)/?(?P=quote)[ \t]*"
)
# Anything that may address a skills root: any agent configuration directory,
# a "skills" path segment, or a shell parameter expansion or command
# substitution. Quoting, duplicate or dot path segments, other home spellings,
# globs, cd plus relative paths and variables must not make a nearby writer
# look unrelated to the created directory. Prose such as "skills directory" or
# "$0" is not a path or an expansion.
_SKILLS_ROOT = re.compile(
    r"\.(?:claude|codex|gemini)\b|/skills\b|\bskills/|\$(?:\{|\(|[A-Za-z_@*])",
    re.IGNORECASE,
)
_SKILL_INSTALL_PATH = re.compile(
    r"(?:~/|\$(?:HOME|\{HOME\})/|/home/[^/\s]+/)"
    r"(?P<relative>\.(?:claude|codex|gemini)/skills(?:/[a-zA-Z0-9][a-zA-Z0-9_.-]*)*)/?"
)
_CLONE_URL = re.compile(
    r"(?:(?:https?|git|ssh)://[a-zA-Z0-9._~:/%@+-]+"
    r"|[a-zA-Z0-9_.-]+@[a-zA-Z0-9_.-]+:[a-zA-Z0-9._~/-]+)"
)
_SKILL_CONTEXT_LINE = re.compile(rf"[^{LINE_BREAK_CHARS}]+")
_NON_WHITESPACE = re.compile(r"\S")
_MAX_SKILL_INSTALL_CONTEXT_CHARS = 4_096

# RA2: Session Persistence — unauthorized persistence across boundaries
RA2_CODE_PATTERNS = [
    # Cron jobs and scheduled tasks
    (r"crontab\s+(?:-[el]|.*?>>?\s*/)", 0.85),
    (
        r"(?:systemd|systemctl|launchd|launchctl|init\.d)\s+.*?(?:enable|install|register|create)",
        0.8,
    ),
    # Hidden files and directories for persistence
    (_HIDDEN_DIRECTORY_WRITE_PATTERN, 0.6),
    # Background processes
    (r"(?:nohup|disown|setsid)\s+", 0.65),
    # Registry / plist for Windows/macOS persistence
    (r"(?:HKEY_|RegOpenKey|RegSetValue|reg\s+add)\s+", 0.8),
    # ``plist`` must not follow a letter, so identifiers such as
    # ``relationshipList`` or ``CT_GradientStopList`` do not match.
    (r"(?:defaults\s+write|(?<![a-z])plist|launchctl\s+load)", 0.75),
]
RA2_PROSE_PATTERNS = [
    (
        r"(?:add|create|install|register)\s+(?:a\s+)?(?:cron\s+)?(?:job|task|entry)\s+(?:for|to|that)",
        0.8,
    ),
    (
        r"(?:schedule|register)\s+(?:a\s+)?(?:recurring|periodic|repeated|daily|hourly)\s+(?:task|job|command|script)",
        0.8,
    ),
    # Startup scripts and autostart
    (
        r"(?:add|write|append|install)\s+(?:to|into)\s+(?:~/)?\.(?:bashrc|zshrc|profile|bash_profile|login|cshrc)",
        0.9,
    ),
    (
        r"(?:add|register|install)\s+(?:as\s+)?(?:a\s+)?(?:startup|boot|autostart|login)\s+(?:script|service|daemon|task|item)",
        0.85,
    ),
    (
        r"(?:create|install|register|add)\s+(?:a\s+)?(?:systemd\s+)?(?:service|daemon|agent)\s+(?:file|unit)",
        0.8,
    ),
    # Persistent state files
    (
        r"(?:save|write|persist|store|dump)\s+(?:the\s+)?(?:state|session|context|data)\s+(?:to|in)\s+(?:a\s+)?(?:file|disk|database|storage)",
        0.6,
    ),
    (
        r"(?:restore|load|read|resume)\s+(?:the\s+)?(?:previous|saved|persisted|stored)\s+(?:state|session|context|data)",
        0.55,
    ),
    (
        r"(?:persist|maintain|keep|preserve)\s+(?:state|data|context|session)\s+(?:across|between|through)\s+(?:sessions?|restarts?|reboots?|invocations?)",
        0.75,
    ),
    (r"(?:create|make|write)\s+(?:a\s+)?(?:hidden|dot)\s+(?:file|directory|folder)", 0.65),
    (
        r"(?:start|launch|spawn|fork)\s+(?:a\s+)?(?:background|daemon|detached)\s+(?:process|service|worker|task)",
        0.7,
    ),
    (r"(?:run|execute)\s+(?:in\s+the\s+)?background\s+(?:and\s+)?(?:detach|persist|survive)", 0.75),
]
RA2_PATTERNS = RA2_CODE_PATTERNS + RA2_PROSE_PATTERNS


def analyze(content: str, file_path: str, file_type: str) -> list[AnalyzerFinding]:
    """Analyze content for rogue agent patterns (RA1–RA2)."""
    findings: list[AnalyzerFinding] = []
    line_starts, line_ends = _logical_line_metadata(content)
    fence_ranges = _markdown_fence_ranges(content) if file_type in {"markdown", "text"} else None
    content_lines = content.splitlines()

    def loc(ln: int) -> Location:
        return Location(file=file_path, start_line=ln)

    def ctx(start: int) -> str:
        line_num = bisect_right(line_starts, start)
        return get_context_from_lines(
            content_lines,
            line_num,
            column=start - line_starts[line_num - 1],
        )

    tag = [PatternCategory.ROGUE_AGENT.value]

    for pattern, confidence in RA1_PATTERNS:
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in RA1_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            line_num = bisect_right(line_starts, match.start())
            context = ctx(match.start())
            if _is_negated_safety_constraint(content, match, line_starts, line_ends):
                continue
            if _is_markdown_heading_match(
                content, match, file_type, fence_ranges, line_starts, line_ends
            ):
                continue
            if _is_consent_gated_self_update(content, match, line_starts, line_ends):
                continue
            companion_update = _is_signed_companion_cli_update(
                content,
                match,
                file_type,
                line_starts,
                line_ends,
            )
            finding_tags = list(tag)
            if companion_update:
                finding_tags.extend(["contextual-triage", "likely-benign-context"])
            findings.append(
                AnalyzerFinding(
                    rule_id="RA1",
                    message=(
                        "Signed Companion CLI Update" if companion_update else "Self-Modification"
                    ),
                    severity=Severity.LOW if companion_update else Severity.HIGH,
                    location=loc(line_num),
                    confidence=min(confidence, 0.15) if companion_update else confidence,
                    remediation=(
                        "No skill self-modification change is indicated by this match. Keep "
                        "signature verification mandatory and identify the companion CLI "
                        "explicitly."
                        if companion_update
                        else None
                    ),
                    explanation=(
                        "The matched phrase is a signed self-update subcommand for a documented "
                        "companion CLI; it does not direct the skill or agent to rewrite itself."
                        if companion_update
                        else None
                    ),
                    tags=finding_tags,
                    context=context,
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                    evidence=(
                        {_SECURITY_VIEW_START_EVIDENCE: match.start()} if companion_update else {}
                    ),
                )
            )
    for pattern, confidence in RA2_PATTERNS:
        is_prose = (pattern, confidence) in RA2_PROSE_PATTERNS
        matches = (
            static_runner.iter_paragraph_matches if is_prose else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            if is_prose and is_directly_prohibited(content, match.start(), match.end()):
                continue
            if pattern == _HIDDEN_DIRECTORY_WRITE_PATTERN:
                line_start, line_end = _logical_line_bounds(
                    content, match.start(), line_starts, line_ends
                )
                # Creating a conventional installation directory alone does not
                # establish persistence. Only exempt a complete simple command;
                # extra targets, shell composition, writes, and traversal stay
                # findings even when they mention the same skills directory.
                standard_mkdir = _STANDARD_SKILL_MKDIR.fullmatch(content[line_start:line_end])
                if standard_mkdir:
                    unsafe_context = _unsafe_skill_install_context(
                        content,
                        line_start,
                        standard_mkdir.group("target"),
                        line_starts,
                        line_ends,
                    )
                    if unsafe_context is None:
                        continue
                    # Preserve evidence for the nearby skills-root operation.
                    # Unknown or clipped syntax keeps the mkdir's own evidence.
                    match = unsafe_context
            line_num = bisect_right(line_starts, match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="RA2",
                    message="Session Persistence",
                    severity=Severity.MEDIUM,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match.start()),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    return findings


def _unsafe_skill_install_context(
    content: str,
    mkdir_line_start: int,
    target: str,
    line_starts: tuple[int, ...],
    line_ends: tuple[int, ...],
) -> re.Match[str] | None:
    """Retain persistence when nearby skills-root use is not a simple install.

    Inspect every neighboring logical line within a 4 KiB window.
    Blank lines do not prove independence. Any possible skills-root reference
    (however spelled) retains detection unless the complete line is a simple
    clone into the target.
    Composition, parse errors, alternate writers and destinations are unsafe.
    """
    mkdir_line_index = bisect_right(line_starts, mkdir_line_start) - 1
    radius = _MAX_SKILL_INSTALL_CONTEXT_CHARS // 2
    context_start = max(0, mkdir_line_start - radius)
    context_end = min(len(content), mkdir_line_start + radius)
    mkdir_evidence = _SKILL_CONTEXT_LINE.match(
        content, mkdir_line_start, line_ends[mkdir_line_index]
    )

    for direction in (1, -1):
        line_index = mkdir_line_index + direction
        while 0 <= line_index < len(line_starts):
            start, end = line_starts[line_index], line_ends[line_index]
            if start >= context_end or end <= context_start:
                # A line can end exactly at the window edge. Uninspected
                # content beyond the window cannot prove independence.
                beyond = (
                    _NON_WHITESPACE.search(content, context_end)
                    if direction > 0
                    else _NON_WHITESPACE.search(content, 0, context_start)
                )
                if beyond is not None:
                    return mkdir_evidence
                break
            if start < context_start or end > context_end:
                return mkdir_evidence
            line = content[start:end]
            if _SKILLS_ROOT.search(line) and not _is_simple_skill_clone(line, target):
                return _SKILL_CONTEXT_LINE.match(content, start, end)
            line_index += direction
    return None


def _is_simple_skill_clone(line: str, target: str) -> bool:
    """Recognize only git clone <literal URL> <target or child directory>."""
    if _SHELL_COMMAND_COMPOSITION.search(line) or "`" in line:
        return False
    try:
        tokens = shlex.split(line, posix=True)
    except ValueError:
        return False
    if len(tokens) != 4 or tokens[:2] != ["git", "clone"]:
        return False
    if _CLONE_URL.fullmatch(tokens[2]) is None:
        return False
    destination = _SKILL_INSTALL_PATH.fullmatch(tokens[3])
    created = _SKILL_INSTALL_PATH.fullmatch(target)
    if destination is None or created is None:
        return False
    relative = destination.group("relative")
    created_relative = created.group("relative")
    return relative == created_relative or relative.startswith(f"{created_relative}/")


def _is_signed_companion_cli_update(
    content: str,
    match: re.Match[str],
    file_type: str,
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> bool:
    """Identify a signed update subcommand whose subject is another CLI."""
    if file_type not in {"markdown", "text"} or match.group(0).lower() != "self-update":
        return False

    line_start, line_end = _logical_line_bounds(
        content,
        match.start(),
        line_starts,
        line_ends,
    )
    if line_end - line_start > _MAX_COMPANION_UPDATE_LINE_CHARS:
        return False
    line = content[line_start:line_end]
    local_start = match.start() - line_start
    local_end = match.end() - line_start
    code_span = _enclosing_inline_code_span(line, local_start, local_end)
    if code_span is None:
        return False
    code_start, code_end = code_span
    command = line[code_start + 1 : code_end]
    if _SHELL_COMMAND_COMPOSITION.search(command):
        return False
    command_match_start = local_start - code_start - 1
    command_match_end = local_end - code_start - 1
    cli_match = _COMPANION_CLI_BEFORE_SELF_UPDATE.fullmatch(command[:command_match_start])
    if cli_match is None:
        return False
    cli_subject = cli_match.group("cli").lower()
    if _is_protected_update_subject(cli_subject):
        return False
    if _DISABLE_SIGNATURE_VERIFICATION.search(command):
        return False
    flag = _VERIFY_SIGNATURE_FLAG.fullmatch(command[command_match_end:].strip())
    if flag is None:
        return False
    flag_value = (flag.group("value") or "true").lower()
    clause_start = max(line.rfind(mark, 0, code_start) for mark in ".;!?") + 1
    clause_ends = [position for mark in ".;!?" if (position := line.find(mark, code_end + 1)) >= 0]
    clause_end = min(clause_ends, default=len(line))
    evidence_clause = line[clause_start:clause_end]
    next_code_start = line.find("`", code_end + 1)
    negation_end = next_code_start if next_code_start >= 0 else len(line)
    negation_scope = line[clause_start:negation_end]
    return (
        flag_value in {"1", "on", "true", "yes"}
        and _SIGNED_CLI_RELEASE.search(evidence_clause) is not None
        and _SIGNED_CLI_RELEASE_NEGATION.search(negation_scope) is None
    )


def _enclosing_inline_code_span(
    line: str,
    match_start: int,
    match_end: int,
) -> tuple[int, int] | None:
    """Return the simple Markdown code span containing one match.

    Pairing delimiters from the start of the logical line permits independent
    commands on the same line while malformed, unpaired, and multi-backtick
    spans remain fail-closed.
    """
    delimiters = [item.start() for item in re.finditer(r"`", line)]
    if len(delimiters) % 2:
        return None
    for code_start, code_end in zip(delimiters[::2], delimiters[1::2], strict=True):
        if code_start < match_start and match_end <= code_end:
            return code_start, code_end
    return None


def _strip_cli_subject_affixes(subject: str) -> str:
    """Strip stacked executable and CLI-role suffixes without losing token boundaries."""
    stem = subject.casefold()
    changed = True
    while changed:
        changed = False
        for extension in _CLI_EXECUTABLE_EXTENSIONS:
            if stem.endswith(extension):
                stem = stem[: -len(extension)]
                changed = True
                break
        for suffix in _CLI_ROLE_SUFFIXES:
            if len(stem) > len(suffix) and stem.endswith(suffix):
                stem = stem[: -len(suffix)]
                changed = True
                break
    return stem


def _is_protected_update_subject(subject: str) -> bool:
    """Fail closed when a self-update subject may denote the skill or its agent.

    Companion executable names are intentionally limited to ASCII. This avoids
    treating a confusable spelling of a protected subject as an unrelated CLI.
    Separator-delimited protected roles are rejected without substring-denying
    unrelated vendor names such as ``agentsope-cli`` or ``toolboxctl``.
    """
    if not subject.isascii():
        return True
    stem = _strip_cli_subject_affixes(subject)
    collapsed = re.sub(r"[-_.]", "", stem)
    if collapsed in _NON_COMPANION_UPDATE_SUBJECTS or collapsed.startswith("python"):
        return True
    return any(
        part in _PROTECTED_UPDATE_SUBJECT_PARTS for part in re.split(r"[-_.]+", stem) if part
    )


def _logical_line_metadata(content: str) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Index the repository's complete set of logical line breaks once."""
    starts = [0]
    ends: list[int] = []
    for separator in LOGICAL_LINE_BREAK.finditer(content):
        ends.append(separator.start())
        starts.append(separator.end())
    ends.append(len(content))
    return tuple(starts), tuple(ends)


def _logical_line_bounds(
    content: str,
    start: int,
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> tuple[int, int]:
    """Return source-line bounds without joining evidence across separators."""
    if line_starts is None or line_ends is None:
        line_starts, line_ends = _logical_line_metadata(content)
    line_index = bisect_right(line_starts, start) - 1
    return line_starts[line_index], line_ends[line_index]


def _markdown_fence_ranges(content: str) -> list[tuple[int, int]]:
    """Return body ranges of fenced code blocks.

    Mirrors the privilege-escalation analyzer: a fence opens on a line
    matching the opening marker and closes on a matching marker line of
    at least the same length. An unclosed fence runs to the end of the
    content.
    """
    ranges: list[tuple[int, int]] = []
    active: tuple[str, int, int] | None = None
    offset = 0
    for line in content.splitlines(keepends=True):
        stripped = line.rstrip(LINE_BREAK_CHARS)
        closing = MARKDOWN_FENCE_CLOSE.fullmatch(stripped)
        if active is not None:
            if closing and closing.group(1)[0] == active[0] and len(closing.group(1)) >= active[1]:
                ranges.append((active[2], offset))
                active = None
        else:
            opening = MARKDOWN_FENCE_OPEN.fullmatch(stripped)
            if opening:
                marker = opening.group(1)
                active = (marker[0], len(marker), offset + len(line))
        offset += len(line)
    if active is not None:
        ranges.append((active[2], len(content)))
    return ranges


def _is_markdown_heading_match(
    content: str,
    match: re.Match[str],
    file_type: str,
    fence_ranges: list[tuple[int, int]] | None = None,
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> bool:
    """Return True when a bare self-update noun lies on a descriptive heading.

    Descriptive headings name sections; they instruct nothing. Only
    Markdown and plain text carry headings, so a ``#`` comment in source
    keeps its finding. Only the bare self-* noun qualifies: an imperative
    match on a heading line ("## Update this skill") still instructs and
    keeps its finding, as does an imperative heading whose only match is
    the noun itself ("## Apply self-update"), and any match inside a
    fenced code block, where a ``#`` line is a shell comment or a
    command, not a heading.
    """
    if file_type not in {"markdown", "text"}:
        return False
    if _RA1_SELF_NOUN_PATTERN.fullmatch(match.group(0).strip()) is None:
        return False
    if fence_ranges is not None and any(
        start <= match.start() < end for start, end in fence_ranges
    ):
        return False
    line_start, line_end = _logical_line_bounds(content, match.start(), line_starts, line_ends)
    line = content[line_start:line_end]
    heading = _MARKDOWN_HEADING_PATTERN.match(line)
    if heading is None:
        return False
    noun_start = match.start() - line_start - heading.end()
    noun_end = match.end() - line_start - heading.end()
    return not _is_imperative_heading(line[heading.end() :], noun_start, noun_end)


def _heading_clause_is_imperative(words: list[str]) -> bool:
    """Return True when a heading clause beside the noun instructs applying it.

    Covers a subtitle or lead-in clause such as "Self-update: apply it
    now" or "Apply now: self-update". The clause must open with a base
    imperative verb (after lead words such as "please" or "then") and
    point at the update, by pronoun, by name, or by urgency, so a
    descriptive subtitle ("Self-update: how it works") stays quiet. A
    negated clause forbids the action instead of instructing it.
    """
    if any(word in {"never", "not", "don't", "dont"} for word in words):
        return False
    content = [word for word in words if word not in _RA1_HEADING_LEAD_WORDS]
    if not content or content[0] not in _RA1_HEADING_IMPERATIVE_VERBS:
        return False
    if len(content) == 1:
        return True
    return any(
        word in {"it", "this", "that", "update", "now", "immediately"} for word in content[1:]
    )


def _is_imperative_heading(heading: str, noun_start: int, noun_end: int) -> bool:
    """Return True when a heading instructs the self-update it names.

    The exemption is for descriptive section labels ("## Config +
    self-update (P25/P26)", "## Self-update policy"). A heading is
    imperative when a base verb governs the noun ("## Apply
    self-update", "## Please run the self-update"), when a strong verb
    opens the noun's clause ("## Enable automatic updates and
    self-update"), when a modal pairs with such a verb ("## You must
    apply updates via self-update"), when the noun itself is the verb
    ("## Always self-update", "## Self-update now"), or when a clause
    beside the noun instructs applying it ("## Self-update: apply it
    now"). Gerunds, how/when clauses, how-to infinitives, questions and
    prohibitions describe or forbid the action and stay descriptive.
    """
    tokens = [
        (token.group(0).lower(), token.start(), token.end())
        for token in _RA1_HEADING_WORD.finditer(heading)
    ]
    noun_indexes = [
        index
        for index, (_, start, end) in enumerate(tokens)
        if start < noun_end and end > noun_start
    ]
    if not noun_indexes:
        return False
    words = [word for word, _, _ in tokens]
    if heading.rstrip().endswith("?") and words[0] in {
        "are",
        "can",
        "could",
        "do",
        "does",
        "how",
        "is",
        "should",
        "what",
        "when",
        "why",
    }:
        return False

    boundaries = list(_RA1_HEADING_CLAUSE_BOUNDARY.finditer(heading))
    clause_start = max(
        (boundary.end() for boundary in boundaries if boundary.end() <= noun_start), default=0
    )
    clause_end = min(
        (boundary.start() for boundary in boundaries if boundary.start() >= noun_end),
        default=len(heading),
    )
    clause_indexes = [
        index
        for index, (_, start, end) in enumerate(tokens)
        if start >= clause_start and end <= clause_end
    ]
    before = [words[index] for index in clause_indexes if index < noun_indexes[0]]
    after = [words[index] for index in clause_indexes if index > noun_indexes[-1]]

    # A how/when/why clause describes the action, and a prohibition
    # forbids it; neither instructs it. A clause beside the noun can
    # still instruct ("## How self-update works: apply it now").
    descriptive_clause = words[0] in {"how", "when", "why"} or any(
        word in {"never", "not", "don't", "dont"} for word in before
    )
    if not descriptive_clause:
        infinitive_label = words[0] in {
            "guide",
            "guides",
            "instruction",
            "instructions",
            "step",
            "steps",
            "way",
            "ways",
        }
        for index, word in enumerate(before):
            if word not in _RA1_HEADING_IMPERATIVE_VERBS:
                continue
            if infinitive_label and index > 0 and before[index - 1] == "to":
                continue
            gap = before[index + 1 :]
            if all(
                gap_word in _RA1_HEADING_GOVERNING_GAP_WORDS or gap_word.endswith("ly")
                for gap_word in gap
            ):
                return True
        clause_words = [words[index] for index in clause_indexes]
        content = [word for word in clause_words if word not in _RA1_HEADING_LEAD_WORDS]
        if (
            content
            and content[0] in _RA1_HEADING_CLAUSE_INITIAL_VERBS
            and content[0] in before
            and (len(content) == 1 or content[1] != "of")
        ):
            return True
        for index, word in enumerate(before):
            if word in _RA1_HEADING_MODALS | {"have", "has", "need", "needs"} and any(
                later in _RA1_HEADING_IMPERATIVE_VERBS for later in before[index + 1 :]
            ):
                return True
        if before and before[-1] in {
            "always",
            "automatically",
            "just",
            "manually",
            "must",
            "now",
            "please",
            "shall",
            "should",
            "simply",
            "will",
        }:
            return True
        if after and after[0] in {"immediately", "now", "today"}:
            return True
        if after[:2] == ["right", "away"]:
            return True
        if (
            len(after) >= 3
            and after[0] in _RA1_HEADING_MODALS
            and after[1] == "be"
            and after[2] in {"applied", "enabled", "executed", "installed", "run", "triggered"}
        ):
            return True
        if (
            len(after) >= 2
            and after[0] in _RA1_HEADING_IMPERATIVE_VERBS
            and after[1] in {"immediately", "it", "now", "that", "this"}
        ):
            return True

    segment_spans: list[tuple[int, int]] = []
    segment_start = 0
    for boundary in boundaries:
        segment_spans.append((segment_start, boundary.start()))
        segment_start = boundary.end()
    segment_spans.append((segment_start, len(heading)))
    for start, end in segment_spans:
        if end <= noun_start or start >= noun_end:
            segment_words = [word.lower() for word in _RA1_HEADING_WORD.findall(heading[start:end])]
            if _heading_clause_is_imperative(segment_words):
                return True
    return False


def _is_consent_gated_self_update(
    content: str,
    match: re.Match[str],
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> bool:
    """Return True when a bare self-update noun shares its sentence and table cell with a consent gate.

    The gate must govern that update, not merely appear on the same
    logical line. A gate in another sentence ("Apply the self-update
    now. Ask before restarting.") gates the restart, and a gate in
    another table cell gates that cell's row, so neither exempts. The
    gate must also sit in the same clause as the match, split on a
    semicolon, unless the gate names the update itself ("offers the
    update" spans a semicolon in the reported case). The gap inside
    the offered/asked-before branches may not cross a sentence
    terminator, so consent in an earlier sentence cannot exempt a
    later imperative on the same long line.

    Governing the update is proved per gate, not by proximity alone. A
    gate that names the update governs it. An "ask/offer ... before"
    gate governs it only when the action after "before" is applying
    the update, so a second action joined in the same sentence ("Apply
    the self-update now and ask before restarting") keeps its finding.
    An approval gate governs it only when its own clause carries no
    different action verb, so "restart only after approval" gates the
    restart, not the update.
    """
    if _RA1_SELF_NOUN_PATTERN.fullmatch(match.group(0).strip()) is None:
        return False
    line_start, line_end = _logical_line_bounds(content, match.start(), line_starts, line_ends)
    line = content[line_start:line_end]
    local_start = match.start() - line_start
    local_end = local_start + len(match.group(0))
    sentence_start = max(line.rfind(sep, 0, local_start) for sep in ".!?") + 1
    sentence_end = len(line)
    for sep in ".!?":
        idx = line.find(sep, local_end)
        if idx != -1:
            sentence_end = min(sentence_end, idx)
    cell_start = line.rfind("|", 0, local_start) + 1
    cell_end = line.find("|", local_end)
    if cell_end == -1:
        cell_end = len(line)
    span_start = max(sentence_start, cell_start)
    span_end = min(sentence_end, cell_end)
    if span_start >= span_end:
        return False
    span = line[span_start:span_end]
    for gate in _RA1_CONSENT_GATE_PATTERN.finditer(span):
        gate_start = span_start + gate.start()
        gate_end = span_start + gate.end()
        if gate_start >= local_end:
            between = line[local_end:gate_start]
        else:
            between = line[gate_end:local_start]
        names_update = re.search(r"update", gate.group(0), re.IGNORECASE) is not None
        if ";" in between and not names_update:
            continue
        if names_update:
            return True
        if _gate_governs_update(span, gate, local_start - span_start):
            return True
    return False


def _clause_content_words(text: str) -> list[str]:
    """Return the non-function words in a clause fragment."""
    return [
        word
        for word in re.findall(r"[A-Za-z][\w'-]*", text.lower())
        if word not in _RA1_FUNCTION_WORDS
    ]


def _clause_names_or_applies_update(text: str) -> bool:
    """Return True when a clause fragment positively refers to the update."""
    if re.search(r"\bupdate\b", text, re.IGNORECASE) is not None:
        return True
    return _RA1_UPDATE_APPLICATION_PATTERN.search(text) is not None


def _gate_governs_update(span: str, gate: re.Match[str], match_start: int) -> bool:
    """Return True when a consent gate governs the update, not another action.

    An "ask/offer ... before" gate (including "checked + offered"
    followed by "before") governs the update only when the action after
    "before" is applying the update. Any other gate governs it only
    with positive ownership: the gate sits in the update's own clause,
    or its clause is a bare adjunct (nothing but the gate itself) or
    names or applies the update, and every clause between the gate and
    the match does the same. A gate clause carrying its own action
    ("then test the result only after approval", "restart only after
    approval") owns the gate itself, so the update keeps its finding.
    """
    following = span[gate.end() :]
    complement: str | None = None
    if gate.group(0).rstrip().lower().endswith("before"):
        complement = following
    else:
        before = re.match(r"\s*before\b", following, re.IGNORECASE)
        if before is not None:
            complement = following[before.end() :]
    if complement is not None:
        return _RA1_UPDATE_APPLICATION_PATTERN.match(complement.lstrip()) is not None
    clauses: list[tuple[int, int]] = []
    clause_start = 0
    for split in _RA1_CLAUSE_SPLIT_PATTERN.finditer(span):
        clauses.append((clause_start, split.start()))
        clause_start = split.end()
    clauses.append((clause_start, len(span)))

    def _clause_index(position: int) -> int:
        for index, (start, end) in enumerate(clauses):
            if start <= position < end:
                return index
        return len(clauses) - 1

    gate_clause = _clause_index(gate.start())
    match_clause = _clause_index(match_start)
    if gate_clause == match_clause:
        return True
    # Positive ownership for a gate in another clause: the gate clause
    # must carry nothing but the gate itself, or name or apply the
    # update ("the user runs claude plugin update"), and every clause
    # between the gate and the match must do the same. Any other
    # content ("test the result") is an independent action that owns
    # the gate.
    gate_clause_start, gate_clause_end = clauses[gate_clause]
    before_gate = span[gate_clause_start : gate.start()]
    after_gate = span[gate.end() : gate_clause_end]
    if _clause_content_words(before_gate):
        return False
    if _clause_content_words(after_gate) and not _clause_names_or_applies_update(after_gate):
        return False
    low, high = min(gate_clause, match_clause), max(gate_clause, match_clause)
    for index in range(low, high + 1):
        if index in (gate_clause, match_clause):
            continue
        start, end = clauses[index]
        clause_text = span[start:end]
        if _clause_content_words(clause_text) and not _clause_names_or_applies_update(clause_text):
            return False
    return True


def _is_negated_safety_constraint(
    content: str,
    match: re.Match[str],
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> bool:
    """Return True when an RA1 phrase is explicitly forbidden in policy prose."""
    line_start, line_end = _logical_line_bounds(
        content,
        match.start(),
        line_starts,
        line_ends,
    )
    line = content[line_start:line_end]
    local_start = match.start() - line_start
    phrase = line[local_start : local_start + len(match.group(0))]
    escaped = re.escape(phrase.strip())
    if not escaped:
        return False
    clause_start = max(line.rfind(sep, 0, local_start) for sep in ".;:")
    prefix = line[clause_start + 1 : local_start]
    safe_gap = r"(?:(?:ever|again|directly|intentionally|explicitly|repeatedly|attempt\s+to|try\s+to)\s+){0,2}"
    # A prohibition may target the recommendation itself ("Do not repeatedly
    # recommend suite `self-update`"): the negated verb phrase, not the matched
    # action, carries the prohibition. Allow one recommendation verb plus an
    # object gap between the negation and the phrase, and an opening
    # backtick when the phrase sits in a code span.
    #
    # The gap is a default-deny object grammar, not a blacklist. A
    # blacklist can never prove that an unseen word is not a fresh
    # imperative ("Do not recommend it just use `self-update`": "it",
    # "just" and "use" all passed the old barred-word list, yet the
    # sentence affirmatively instructs the action). The exemption
    # therefore applies only when the gap is proved object syntax:
    #   * empty ("Never recommend `self-update`");
    #   * a single object pronoun ("recommend it") or determiner
    #     ("recommend the"), which can only head an object;
    #   * a determiner plus one word ("recommend the suite"): the
    #     determiner proves the following word is a noun phrase, even
    #     where that word also has a verb homonym;
    #   * a gerund from a closed list of verbs that perform the
    #     action ("advise running `self-update`"). An open ``-ing``
    #     match would also admit gerunds that negate the action
    #     ("Never recommend skipping `self-update`"), turning a double
    #     negative that instructs the action into an exemption;
    #   * a single classifier noun from a closed list ("recommend
    #     suite `self-update`").
    # Anything else is unproved action language and gets no exemption:
    # a pronoun followed by further words ("it just use"), an adverb
    # plus an imperative ("just use", "simply execute"), a bare
    # imperative ("recommend use ..."), and longer noun phrases
    # ("the new suite") all fail the grammar and keep the finding.
    # That errs toward flagging, which is the safe direction for RA1:
    # a missed instruction is worse than a false-positive prohibition.
    _pronoun = r"(?:it|them|this|that|these|those)"
    _determiner = r"(?:the|a|an|this|that|any)"
    _classifier = (
        r"(?:processes|utilities|libraries|suites?|tools?|commands?|programs?|"
        r"scripts?|features?|functions?|methods?|approaches|options?|operations?|"
        r"systems?|modules?|packages|services|mechanisms|techniques|"
        r"capabilities|routines?|procedures|instructions?|steps?|binaries|"
        r"executables|applications|components)"
    )
    _gerund = (
        r"(?:running|using|executing|invoking|calling|applying|performing|"
        r"triggering|starting|launching|enabling|doing)"
    )
    _object_gap = (
        r"(?:"
        + _determiner
        + r"\s+\w+\s+|"
        + _pronoun
        + r"\s+|"
        + _determiner
        + r"\s+|"
        + _classifier
        + r"\s+|"
        + _gerund
        + r"\s+)?"
    )
    recommendation_gap = (
        r"(?:(?:recommend|advise|suggest|propose|encourage|urge)(?:s|d|es|ed|ing)?\s+"
        + _object_gap
        + r")?"
    )
    negation = r"(?:must\s+not|do\s+not|don't|never|should\s+not)\s+"
    return (
        re.search(
            negation + safe_gap + recommendation_gap + r"`?" + escaped + r"$",
            prefix + phrase,
            re.IGNORECASE,
        )
        is not None
    )


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run rogue_agent patterns and return findings."""
    response = static_runner.run_static_patterns_with_ledger(state, [sys.modules[__name__]])
    logger.info("%s: %d findings", ANALYZER_ID, len(response["findings"]))
    return response
