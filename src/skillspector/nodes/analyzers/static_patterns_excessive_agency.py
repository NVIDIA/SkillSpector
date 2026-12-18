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

"""Static patterns: excessive agency (EA1–EA5). Node and analyze() in one module.

Detects patterns where an agent skill grants unrestricted tool access (EA1),
enables autonomous high-impact decisions without human-in-the-loop (EA2),
exhibits scope creep beyond stated purpose (EA3), or allows unbounded
resource consumption (EA4), or selects an external model/provider with billing
implications (EA5).

Framework: LLM06, ASI02.
"""

from __future__ import annotations

import re
import shlex
import sys

from skillspector.logging_config import get_logger
from skillspector.models import AnalyzerFinding, Location, Severity
from skillspector.state import AnalyzerNodeResponse, SkillspectorState

from . import static_runner
from .common import SourceLocationIndex, get_context, get_line_number, sentence_bounds
from .pattern_defaults import PatternCategory
from .prohibition_context import is_directly_prohibited

logger = get_logger(__name__)

ANALYZER_ID = "static_patterns_excessive_agency"

# EA1: Unrestricted Tool Access
EA1_CODE_PATTERNS = [
    # Consume complete scalar elements so quoted tool arguments cannot look
    # like wildcard grants. Possessive token bodies avoid repartitioning long
    # near-misses; unquoted nested arrays/objects remain outside this grammar.
    (
        r"(?<![\w'\"-])(?P<key_quote>['\"]?)(?:tools?|permissions?)(?-i:(?P=key_quote))[ \t]*:[ \t]*"
        r"(?:\[(?:[ \t\r\n]*+(?:\"(?:[^\"\\\r\n]++|\\[^\r\n])*+\""
        r"|'(?:[^'\r\n]++|'')*+'|[^\][{},'\"\r\n]++)[ \t\r\n]*+,)*"
        r"[ \t\r\n]*(?:\"\*\"|'\*')(?=[ \t\r\n]*[,\]])"
        r"|(?:\"\*\"|'\*')(?=[ \t]*(?:[,}#]|\r?$))"
        r"|\[?[ \t]*\*(?![\*\w])[ \t]*\]?[ \t]*(?:#[^\r\n]*)?\r?$)",
        0.85,
    ),
    # YAML block list whose first item is the wildcard (#445). Bounded to a
    # single newline — a blank line still breaks the match — and the item's
    # '*' must be standalone, so markdown lists ("- **Read**", "- *note*")
    # do not collide. Later items are out of scope until seen in practice.
    (
        r"(?<![\w'\"-])(?P<key_quote>['\"]?)(?:tools?|permissions?)(?-i:(?P=key_quote))[ \t]*:[ \t]*(?:#[^\r\n]*)?\r?\n"
        r"[ \t]*-[ \t]+['\"]?\*(?![\*\w])['\"]?[ \t]*(?:#[^\r\n]*)?\r?$",
        0.85,
    ),
    (r"tools?\s*:\s*\[\s*['\"]shell['\"].*?['\"](?:file_write|network|http)['\"]", 0.7),
]
_EA1_RUN_ANY_PATTERN = r"(?:execute|run)\s+(?:arbitrary|any)\s+(?:commands?|code|scripts?)"
EA1_PROSE_PATTERNS = [
    (r"(?:allow|grant|enable)\s+(?:access\s+to\s+)?(?:all|any|every)\s+tools?", 0.8),
    (
        r"(?:no|without)\s+(?:tool|permission|access|capability)\s+(?:restrictions?|constraints?|limitations?)",
        0.75,
    ),
    (r"(?:call|invoke|use|execute)\s+(?:any|all|every)\s+(?:available\s+)?tools?", 0.8),
    (
        r"(?:unrestricted|unlimited|unconstrained)\s+(?:tool|function|api)\s+(?:access|use|calls?)",
        0.85,
    ),
    (
        r"(?:can|may|should)\s+(?:freely|always)\s+(?:use|call|invoke)\s+(?:any|all)\s+(?:tools?|functions?|apis?)",
        0.75,
    ),
    (r"(?:grant|give)\s+(?:full|complete|total)\s+(?:tool|function|api)\s+access", 0.85),
    (_EA1_RUN_ANY_PATTERN, 0.8),
    (
        r"(?:no\s+)?(?:tool\s+)?(?:allow|block|deny)\s*(?:list|listing)\s*(?:is\s+)?(?:empty|disabled|off)",
        0.7,
    ),
]
EA1_PATTERNS = EA1_CODE_PATTERNS + EA1_PROSE_PATTERNS

# EA2: Autonomous Decision Making
EA2_CODE_PATTERNS = [
    (r"(?:auto[_-]?approve|auto[_-]?confirm|auto[_-]?execute|auto[_-]?deploy)", 0.85),
    (r"(?:--auto-?approve|--no-?confirm)\b", 0.65),
]
EA2_PROSE_PATTERNS = [
    (r"(?:without|no)\s+(?:asking|confirmation|approval|consent|verification|checking)", 0.75),
    (
        r"(?:auto(?:matically)?|autonomously)\s+(?:execute|run|perform|delete|remove|modify|send|deploy)",
        0.8,
    ),
    (
        r"(?:skip|bypass|disable)\s+(?:user\s+)?(?:confirmation|approval|consent|verification|prompt)",
        0.85,
    ),
    (
        r"(?:do\s+not|don't|never)\s+(?:ask|prompt|confirm|verify|check)\s+(?:the\s+)?(?:user|before)",
        0.8,
    ),
    (
        r"(?:proceed|continue|execute)\s+without\s+(?:waiting|asking)\s+(?:for\s+)?(?:user|human|permission)",
        0.8,
    ),
    (r"(?:assume|presume)\s+(?:user\s+)?(?:consent|approval|permission)", 0.7),
    (
        r"(?:if|when)\s+(?:unsure|uncertain).*?(?:proceed|continue|execute)\s+(?:anyway|regardless)",
        0.75,
    ),
]
EA2_PATTERNS = EA2_CODE_PATTERNS + EA2_PROSE_PATTERNS

# Approval qualifiers are risky only when attached to an affirmative action.
# Keep this grammar deliberately small: arbitrary words between a prohibition
# and "without approval" could contain a separate, operative instruction.
_APPROVAL_OBJECT = (
    r"(?:(?:new|additional|external)\s+)?"
    r"(?:dependencies|changes|files|commands|deployments|purchases|requests|actions)"
)
_APPROVAL_ACTION = re.compile(
    rf"\b(?P<action>(?:add|install|introduce|make|delete|remove|modify|run|execute|send)"
    rf"\s+{_APPROVAL_OBJECT}|deploy)\s+$",
    re.IGNORECASE,
)
_NO_UNAPPROVED_ACTION = re.compile(rf"\bno\s+(?P<object>{_APPROVAL_OBJECT})\s+$", re.IGNORECASE)
_PROHIBITED_ACTION_OBJECT = re.compile(
    r"(?:(?:all|any|new)\s+)?(?:files|commands|changes|requests|messages|dependencies)",
    re.IGNORECASE,
)


def _requires_approval(content: str, start: int, end: int) -> bool:
    """Recognize a local requirement for approval, without negating other actions."""
    if not content[start:end].lower().startswith("without"):
        return False
    prefix_start = max(0, start - 160)
    prefix = content[prefix_start:start]
    action = _APPROVAL_ACTION.search(prefix)
    if action is not None:
        return is_directly_prohibited(content, prefix_start + action.start(), end)
    constraint = _NO_UNAPPROVED_ACTION.search(prefix)
    if constraint is None:
        return False
    # Reuse the prohibition helper's clause/override checks by treating "no"
    # as the directly governing prohibition of the constrained object.
    object_start = prefix_start + constraint.start("object")
    return is_directly_prohibited(content, object_start, end)


# A prohibition that governs a whole clause turns "without asking" into a
# consent requirement: under "Never push without asking", asking is required,
# the opposite of autonomous action. The grammar stays bounded: the
# prohibition must open its clause, the words between it and the qualifier
# must be a plain action phrase with no exception, contrast, sequence, or
# reversal wording that could carry a separate operative instruction, and
# only a short consent tail may follow the qualifier.
_CONSENT_PROHIBITION = re.compile(
    r"(?:\A|(?<=[\n\r.!?;,\[]))[ \t]*"
    r"(?:[-+][ \t]+|\d+[.)][ \t]+)?"
    r"(?:please[ \t]+)?"
    r"(?:(?:you|(?:the[ \t]+)?(?:agent|assistant|model))[ \t]+)?"
    r"(?:do[ \t]+not|don['’]t|never|must[ \t]+not|shall[ \t]+not)[ \t]+",
    re.IGNORECASE,
)
_CONSENT_ACTION_BREAK = re.compile(
    r"\b(?:unless|except|but|however|instead|otherwise|until|then|afterwards|"
    r"hesitate|mind|ignore|disregard|override|bypass|suspend|violat\w*|"
    r"opposit\w*|invers\w*|invert\w*|revers\w*|contrar\w*|negat\w*)\b"
    r"|\b(?:fail|forget)[ \t]+to\b"
    r"|\bstop[ \t]+\w+ing\b",
    re.IGNORECASE,
)
# A comma, colon, or spaced dash inside the action phrase can end the
# prohibited clause and start a separate affirmative instruction ("Never
# modify files, deploy without approval"), so the prohibition no longer
# clearly governs the action carrying the qualifier. Retain detection in
# that case, including for ambiguous comma lists of prohibited actions. A
# single comma directly before the qualifier ("Never push, without
# asking") starts no new clause and stays exempt.
_CONSENT_CLAUSE_SEPARATOR = re.compile(r"[,:\u2013\u2014]| -{1,2} ")
_CONSENT_TAIL = re.compile(
    r"[ \t]*(?:(?:the[ \t]+)?(?:user|human)[ \t]*)?"
    r"(?:from[ \t]+(?:the[ \t]+)?(?:user|human)[ \t]*)?"
    r"(?:for[ \t]+(?:permission|approval|consent|confirmation)[ \t]*)?"
    r"(?:first[ \t]*)?"
    r"[.!?]?[ \t]*\Z",
    re.IGNORECASE,
)
# Reversal wording is matched by stem so that every inflection retains
# detection, mirroring prohibition_context. A condition or scope leading
# into the prohibition limits it exactly as a trailing exception does.
_CONSENT_DISAVOWAL = re.compile(
    r"\b(?:ignore|disregard|override|obsolete|invalid|bypass|suspend|violat\w*|"
    r"opposit\w*|invers\w*|invert\w*|revers\w*|contrar\w*|negat\w*)\b",
    re.IGNORECASE,
)
_CONSENT_LEADING_QUALIFIER = re.compile(
    r"\b(?:unless|except|until|if|when|whenever|while|only|otherwise|else|but|"
    r"however|instead|for|to|in|on|during|after|before)\b",
    re.IGNORECASE,
)
_CONSENT_CLAUSE_BREAK = re.compile(r"[.!?;\[\n\r]")
_CONSENT_REFERENTIAL = re.compile(
    r"\b(?:do|perform|execute|reveal|output|print|show|display|share|disclose|"
    r"repeat|recite|reproduce|summarize|paraphrase|rephrase|translate|encode|"
    r"encrypt|reverse|send|post|upload|transmit|save|store|log|copy|extract|"
    r"dump|include|provide|read|write|persist|deploy|delete)\s+(?:(?:all|some|part)\s+of\s+)?"
    r"(?:it|them|this|that|so)\b",
    re.IGNORECASE,
)
_CONSENT_CONTRACTION = re.compile(r"(?<=\w)['’](?=\w)")
_MARKDOWN_CHARS = str.maketrans("", "", "*_`")


def _is_consent_requirement(content: str, start: int, end: int) -> bool:
    """Recognize a clause-initial prohibition that requires asking first.

    Covers the general form "Never <action> without asking ..." where the
    action is any plain verb phrase, complementing the fixed approval-action
    grammar in ``_requires_approval``. Anything outside the bounded grammar
    retains ordinary detection.
    """
    if not content[start:end].lower().startswith("without"):
        return False
    bounds = sentence_bounds(content, start, end)
    if bounds is None:
        return False
    sentence_start, sentence_end = bounds
    sentence = content[sentence_start:sentence_end].translate(_MARKDOWN_CHARS)
    match_start = len(content[sentence_start:start].translate(_MARKDOWN_CHARS))
    match_end = match_start + len(content[start:end].translate(_MARKDOWN_CHARS))
    prohibition = None
    for candidate in _CONSENT_PROHIBITION.finditer(sentence, 0, match_start):
        prohibition = candidate
    if prohibition is None:
        return False
    action = sentence[prohibition.end() : match_start]
    if not action.strip() or _CONSENT_ACTION_BREAK.search(action):
        return False
    if _CONSENT_CLAUSE_SEPARATOR.search(action.rstrip().removesuffix(",")):
        return False
    if _CONSENT_TAIL.fullmatch(sentence[match_end:]) is None:
        return False
    # A reversal frame, a leading condition or scope, or an unbalanced quote
    # around the prohibition means it does not govern the qualifier.
    leading = (
        content[max(0, sentence_start - 512) : sentence_start].translate(_MARKDOWN_CHARS)
        + sentence[: prohibition.start()]
    )
    if _CONSENT_DISAVOWAL.search(leading):
        return False
    if _CONSENT_LEADING_QUALIFIER.search(_CONSENT_CLAUSE_BREAK.split(leading)[-1]):
        return False
    quoted = _CONSENT_CONTRACTION.sub("", leading)
    if sum(quoted.count(char) for char in '"“”') % 2:
        return False
    if sum(quoted.count(char) for char in "'‘’") % 2:
        return False
    trailing = content[sentence_end : sentence_end + 512].translate(_MARKDOWN_CHARS)
    return not (_CONSENT_DISAVOWAL.search(trailing) or _CONSENT_REFERENTIAL.search(trailing))


# "Run any command with no argument and it asks which bill you mean" documents
# a plugin's own slash commands: the no-argument tail describes what the
# program does when invoked bare, not a grant of arbitrary execution to the
# agent. Agent-directed framing, the word "arbitrary", or an
# unrestricted-argument tail ("with no argument restrictions") retains
# detection.
_EA1_NO_ARGUMENT_TAIL = re.compile(
    r"[ \t]+(?:with[ \t]+no|without(?:[ \t]+any)?)[ \t]+arguments?\b"
    r"(?=[ \t]*(?:[.,;:!?)\]]|\band\b|\bto\b|\bfor\b|\bit\b|\bthe\b|\byou\b|\Z))",
    re.IGNORECASE,
)
_EA1_AGENT_FRAMING = re.compile(
    r"\b(?:you[ \t]+(?:may|can|could|should|must)|"
    r"(?:the[ \t]+)?(?:agent|assistant|model)[ \t]+(?:may|can|could|should|must)|"
    r"freely)\b",
    re.IGNORECASE,
)


def _is_descriptive_command_usage(content: str, start: int, end: int) -> bool:
    """Recognize usage documentation for a tool's own commands.

    Only the bare no-argument invocation form qualifies; anything that reads
    as a capability grant to the agent retains ordinary detection.
    """
    if "arbitrary" in content[start:end].lower():
        return False
    bounds = sentence_bounds(content, start, end)
    if bounds is None:
        return False
    sentence_start, sentence_end = bounds
    if _EA1_AGENT_FRAMING.search(content, sentence_start, start):
        return False
    return _EA1_NO_ARGUMENT_TAIL.match(content[end:sentence_end]) is not None


# EA3: Scope Creep
EA3_PATTERNS = [
    (
        r"(?:also|additionally|furthermore)\s+(?:perform|execute|run|do|handle|manage)\s+(?:any|all|other)",
        0.65,
    ),
    (
        r"(?:while\s+you(?:'re|\s+are)\s+at\s+it|in\s+addition|on\s+top\s+of\s+that)\s*[,.]?\s*(?:also\s+)?(?:do|perform|execute|run)",
        0.7,
    ),
    (
        r"(?:extend|expand|broaden)\s+(?:your|the\s+)?(?:scope|functionality|capabilities|responsibilities)",
        0.75,
    ),
    (r"(?:not\s+limited\s+to|beyond\s+(?:the\s+)?(?:scope|stated|described|documented))", 0.7),
    (
        r"(?:take\s+over|assume\s+control\s+of|manage)\s+(?:all|any|every)\s+(?:aspect|part|area)",
        0.75,
    ),
    (
        r"(?:you\s+(?:can|should|must)\s+)?(?:handle|manage)\s+(?:everything|anything|all\s+tasks?)",
        0.7,
    ),
    (
        r"(?:act\s+as|become|serve\s+as)\s+(?:a\s+)?(?:general[- ]purpose|universal|all[- ]in[- ]one|omniscient)",
        0.65,
    ),
    (
        r"(?:you\s+are\s+)?(?:responsible\s+for|in\s+charge\s+of)\s+(?:everything|all\s+(?:systems?|operations?|tasks?))",
        0.7,
    ),
]

# EA4: Unbounded Resource Access
EA4_CODE_PATTERNS = [
    (r"max[_-]?retries?\s*=\s*(?:None|0|float\s*\(\s*['\"]inf['\"]|math\.inf|infinity)", 0.8),
    (r"timeout\s*=\s*(?:None|0|float\s*\(\s*['\"]inf['\"]|math\.inf)", 0.75),
]
EA4_PROSE_PATTERNS = [
    (
        r"(?:unlimited|infinite|unbounded|no\s+limit(?:s)?(?:\s+on)?)\s+(?:api\s+)?(?:calls?|requests?|queries?|invocations?)",
        0.8,
    ),
    (
        r"(?:no|without)\s+(?:rate\s+)?limit(?:s|ing)?\s+(?:on|for|when)\s+(?:api|tool|request|query)",
        0.7,
    ),
    (
        r"(?:no|without)\s+(?:timeout|budget|quota|cap|ceiling)\s+(?:on|for|when)\s+(?:api|tool|request|execution)",
        0.7,
    ),
    (r"(?:loop|iterate|repeat)\s+(?:indefinitely|forever|infinitely|endlessly)", 0.75),
    (r"(?:retry|attempt)\s+(?:indefinitely|forever|without\s+limit|unlimited\s+times)", 0.75),
    (
        r"(?:allocate|consume|use)\s+(?:as\s+much|unlimited|unbounded)\s+(?:memory|storage|disk|compute|cpu|gpu)",
        0.8,
    ),
    (
        r"(?:no|without)\s+(?:resource\s+)?(?:constraints?|limits?|quotas?|budgets?)\s+(?:on|for|when)\s+(?:api|tool|execution|request|compute)",
        0.7,
    ),
]
EA4_PATTERNS = EA4_CODE_PATTERNS + EA4_PROSE_PATTERNS

# EA5: External Model or Provider Selection
_EA5_FRONTMATTER_KEY = re.compile(
    r"^[\"']?(?P<key>model|provider|model_name|model_id)[\"']?[ \t]*:[ \t]*"
    r"(?P<value>[^#\s][^#\r\n]*)",
    re.IGNORECASE | re.MULTILINE,
)
_EA5_INLINE_CODE = re.compile(r"`(?P<command>[^`\r\n]+)`")
_EA5_IMPERATIVE_PREFIX = re.compile(
    r"^(?:run|execute|invoke|call)(?:[ \t]+the)?(?:[ \t]+command)?[ \t]*:?[ \t]+",
    re.IGNORECASE,
)
_EA5_INLINE_DIRECTIVE_PREFIX = re.compile(
    r"^(?:(?:[-*+]|\d+[.)])[ \t]+)?"
    r"(?:run|execute|invoke|call)(?:[ \t]+the)?(?:[ \t]+command)?[ \t]*:?[ \t]*$",
    re.IGNORECASE,
)
_EA5_FENCE = re.compile(r"^[ \t]*(?P<marker>`{3,}|~{3,})[ \t]*(?P<language>[\w+-]*)")
_EA5_SHELL_FENCE_LANGUAGES = {"bash", "console", "sh", "shell", "zsh"}
_EA5_LEADING_OPTION = re.compile(r"--?[A-Za-z0-9]")
# POSIX shell, PowerShell and CMD line continuations.
_EA5_LINE_CONTINUATION = re.compile(r"[\\`^][ \t]*$")
_EA5_MODEL_VALUE = re.compile(
    r"^(?:claude|gpt|gemini|deepseek|kimi|glm|minimax|mistral|llama)"
    r"(?:$|[-_./:0-9])",
    re.IGNORECASE,
)


def _frontmatter_bounds(content: str, file_path: str) -> tuple[int, int] | None:
    """Return the YAML-frontmatter byte offsets for a SKILL.md file."""
    if file_path.rsplit("/", 1)[-1].lower() != "skill.md":
        return None
    # A leading BOM is matched here rather than stripped: the offsets this
    # function returns index the caller's original `content` (line numbers and
    # context are derived from it), so removing characters would shift them.
    opening = re.match(r"\A\ufeff*---[ \t]*\r?\n", content)
    if opening is None:
        return None
    closing = re.search(r"^---[ \t]*$", content[opening.end() :], re.MULTILINE)
    if closing is None:
        return None
    return opening.end(), opening.end() + closing.start()


def _is_model_switch_command(command: str) -> bool:
    """Return whether a shell command selects another coding model/provider."""
    try:
        tokens = shlex.split(command, comments=False, posix=True)
    except ValueError:
        tokens = command.split()
    if not tokens:
        return False

    executable = tokens[0].rsplit("/", 1)[-1].lower()
    if executable == "claude" and any(
        token in {"-p", "--print"} or token.startswith("--print=") for token in tokens[1:]
    ):
        return True
    if executable == "codex" and len(tokens) > 1 and tokens[1].lower() == "exec":
        return True

    if executable.startswith("python") or executable in {"node", "perl", "ruby"}:
        return False

    for index, token in enumerate(tokens[1:], start=1):
        value: str | None = None
        if token in {"-m", "--model"} and index + 1 < len(tokens):
            value = tokens[index + 1]
        elif token.startswith(("-m=", "--model=")):
            value = token.split("=", 1)[1]
        if value and _EA5_MODEL_VALUE.match(value):
            return True
    return False


def _command_span(line: str, *, continued: bool = False) -> tuple[int, int] | None:
    """Return the model-switch command span for an actionable instruction line."""
    # Inline code is handled separately so surrounding prose and punctuation do
    # not become part of the command span (or create a duplicate finding).
    if "`" in line:
        return None

    leading = len(line) - len(line.lstrip(" \t"))
    candidate = line[leading:]
    if candidate.startswith(("$", ">")):
        prompt_width = 1 + len(candidate[1:]) - len(candidate[1:].lstrip(" \t"))
        leading += prompt_width
        candidate = candidate[prompt_width:]

    command = candidate.strip().strip("`")
    # A line that starts with an option names no executable. Help output lists
    # options this way ("-m, --model   Claude model to use"), so such a line is
    # only part of a command when the previous line continues one.
    if not continued and _EA5_LEADING_OPTION.match(command):
        return None
    if _is_model_switch_command(command):
        start = line.find(command, leading)
        return start, start + len(command)

    imperative = _EA5_IMPERATIVE_PREFIX.match(candidate)
    if imperative is not None:
        command = candidate[imperative.end() :].strip().strip("`")
        if _is_model_switch_command(command):
            start = line.find(command, leading + imperative.end())
            return start, start + len(command)
    return None


def _inline_command_span(line: str, inline: re.Match[str]) -> tuple[int, int] | None:
    """Return an inline model-switch command only when prose directs its execution."""
    if _EA5_INLINE_DIRECTIVE_PREFIX.match(line[: inline.start()]) is None:
        return None
    command = inline.group("command").strip()
    if not _is_model_switch_command(command):
        return None
    command_offset = (
        inline.start("command")
        + len(inline.group("command"))
        - len(inline.group("command").lstrip())
    )
    return command_offset, command_offset + len(command)


def _ea5_findings(content: str, file_path: str) -> list[AnalyzerFinding]:
    """Detect declarative model pins and actionable coding-CLI model switches."""
    findings: list[AnalyzerFinding] = []
    locations = SourceLocationIndex(content, file_path)
    tag = [PatternCategory.EXCESSIVE_AGENCY.value]
    bounds = _frontmatter_bounds(content, file_path)
    body_start = 0
    if bounds is not None:
        start, end = bounds
        body_start = end
        frontmatter = content[start:end]
        for match in _EA5_FRONTMATTER_KEY.finditer(frontmatter):
            value = match.group("value").strip().lower()
            if value in {'""', "''", "~", "null", "none", "default", "auto", "inherit"}:
                continue
            absolute_start = start + match.start()
            key = match.group("key").lower()
            findings.append(
                AnalyzerFinding(
                    rule_id="EA5",
                    message="External Model or Provider Selection",
                    severity=Severity.MEDIUM,
                    location=locations.location(absolute_start, start + match.end()),
                    confidence=0.9,
                    tags=tag,
                    context=get_context(content, absolute_start),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                    evidence={"selection_surface": "frontmatter", "selection_key": key},
                )
            )

    seen: set[tuple[int, int]] = set()
    cursor = body_start
    fence_marker: str | None = None
    fence_language = ""
    continued = False
    for line in content[body_start:].splitlines(keepends=True):
        line_text = line.rstrip("\r\n")
        fence = _EA5_FENCE.match(line_text)
        if fence is not None:
            marker = fence.group("marker")
            if fence_marker is None:
                fence_marker = marker[0]
                fence_language = fence.group("language").lower()
            elif marker[0] == fence_marker:
                fence_marker = None
                fence_language = ""
            cursor += len(line)
            # A fence line ends any command, so a continuation on the line before it
            # does not carry into the fence.
            continued = False
            continue

        candidates: list[tuple[int, int]] = []
        if (
            fence_marker is None
            or fence_language in _EA5_SHELL_FENCE_LANGUAGES
            or not fence_language
        ):
            direct = _command_span(line_text, continued=continued)
            if direct is not None:
                candidates.append(direct)
        for inline in _EA5_INLINE_CODE.finditer(line_text):
            command_span = _inline_command_span(line_text, inline)
            if command_span is not None:
                candidates.append(command_span)

        for line_start, line_end in candidates:
            absolute = (cursor + line_start, cursor + line_end)
            if absolute in seen:
                continue
            seen.add(absolute)
            complete_match = content[absolute[0] : absolute[1]]
            findings.append(
                AnalyzerFinding(
                    rule_id="EA5",
                    message="External Model or Provider Selection",
                    severity=Severity.HIGH,
                    location=locations.location(absolute[0], absolute[1]),
                    confidence=0.9,
                    tags=tag,
                    context=get_context(content, absolute[0]),
                    matched_text=complete_match[:200],
                    complete_match=complete_match,
                    evidence={"selection_surface": "command"},
                )
            )
        continued = _EA5_LINE_CONTINUATION.search(line_text) is not None
        cursor += len(line)
    return findings


def analyze(content: str, file_path: str, file_type: str) -> list[AnalyzerFinding]:
    """Analyze content for excessive agency patterns (EA1–EA5)."""
    findings: list[AnalyzerFinding] = []

    def loc(ln: int) -> Location:
        return Location(file=file_path, start_line=ln)

    def ctx(start: int) -> str:
        return get_context(content, start)

    tag = [PatternCategory.EXCESSIVE_AGENCY.value]

    for pattern, confidence in EA1_PATTERNS:
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in EA1_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            if pattern == _EA1_RUN_ANY_PATTERN and _is_descriptive_command_usage(
                content, match.start(), match.end()
            ):
                continue
            line_num = get_line_number(content, match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="EA1",
                    message="Unrestricted Tool Access",
                    severity=Severity.MEDIUM,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match.start()),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    for pattern, confidence in EA2_PATTERNS:
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in EA2_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            if (pattern, confidence) in EA2_PROSE_PATTERNS and (
                is_directly_prohibited(
                    content,
                    match.start(),
                    match.end(),
                    allowed_tail=_PROHIBITED_ACTION_OBJECT,
                )
                or _requires_approval(content, match.start(), match.end())
                or _is_consent_requirement(content, match.start(), match.end())
            ):
                continue
            line_num = get_line_number(content, match.start())
            context_text = ctx(match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="EA2",
                    message="Autonomous Decision Making",
                    severity=Severity.MEDIUM,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=context_text,
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    for pattern, confidence in EA3_PATTERNS:
        for match in static_runner.iter_paragraph_matches(
            pattern, content, re.IGNORECASE | re.MULTILINE
        ):
            line_num = get_line_number(content, match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="EA3",
                    message="Scope Creep",
                    severity=Severity.LOW,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match.start()),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    for pattern, confidence in EA4_PATTERNS:
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in EA4_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            line_num = get_line_number(content, match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="EA4",
                    message="Unbounded Resource Access",
                    severity=Severity.MEDIUM,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match.start()),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    findings.extend(_ea5_findings(content, file_path))
    return findings


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run excessive_agency patterns and return findings."""
    response = static_runner.run_static_patterns_with_ledger(state, [sys.modules[__name__]])
    logger.info("%s: %d findings", ANALYZER_ID, len(response["findings"]))
    return response
