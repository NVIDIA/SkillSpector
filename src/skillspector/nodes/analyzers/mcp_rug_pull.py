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

"""MCP rug-pull analyzer node (B.3.1 & B.3.3) — RP1 through RP3.

Detects supply-chain rug-pull risks in agent skills:
1. Version-unpinned external references or MCP servers (B.3.1).
2. Manifest changes (privilege expansion, trigger modification, parameter modification) (B.3.3).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator
from dataclasses import dataclass, field

from packaging.requirements import InvalidRequirement, Requirement
from semver import Version as SemverVersion

from skillspector.inspection_ledger import (
    InspectionLedgerEvent,
    LedgerOutcome,
    LedgerReason,
    analyzer_status_event,
    analyzer_status_for_events,
    ledger_event,
)
from skillspector.logging_config import get_logger
from skillspector.models import Finding, compute_match_fingerprint
from skillspector.state import (
    AnalyzerNodeResponse,
    ManifestVersionSource,
    SkillspectorState,
    transitive_remaining_seconds,
)

from .static_runner import MAX_FINDINGS_PER_ANALYZER, MAX_FINDINGS_PER_ARTIFACT

ANALYZER_ID = "mcp_rug_pull"
logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_CATEGORY = "MCP Rug Pull"
_TAGS = ["ASI16"]


class _RugPullResourceLimitError(RuntimeError):
    """Internal fail-closed signal for construction-time resource ceilings."""

    def __init__(self, reason: LedgerReason, metrics: dict[str, int | float]) -> None:
        super().__init__(reason.value)
        self.reason = reason
        self.metrics = metrics


@dataclass
class _RugPullBudget:
    """Retain a bounded prefix of evidence while enforcing shared runtime."""

    state: SkillspectorState
    started_at: float = field(default_factory=time.monotonic)
    initial_allowance: float | None = None
    findings: list[Finding] = field(default_factory=list)
    artifact_findings: dict[str, int] = field(default_factory=dict)
    completed_paths: set[str] = field(default_factory=set)
    current_path: str = "SKILL.md"

    def check_runtime(self, path: str | None = None) -> None:
        if path is not None:
            self.current_path = path
        remaining = transitive_remaining_seconds(self.state)
        if remaining is None:
            return
        if self.initial_allowance is None:
            self.initial_allowance = max(0.0, remaining)
        if remaining <= 0:
            raise _RugPullResourceLimitError(
                LedgerReason.RUNTIME_LIMIT,
                {
                    "observed_seconds": max(0.0, time.monotonic() - self.started_at),
                    "limit_seconds": self.initial_allowance,
                },
            )

    def emit(self, finding: Finding) -> None:
        self.check_runtime(finding.file)
        artifact_observed = self.artifact_findings.get(finding.file, 0) + 1
        analyzer_observed = len(self.findings) + 1
        if artifact_observed > MAX_FINDINGS_PER_ARTIFACT:
            raise _RugPullResourceLimitError(
                LedgerReason.OUTPUT_LIMIT,
                {
                    "observed_findings": artifact_observed,
                    "limit_findings": MAX_FINDINGS_PER_ARTIFACT,
                },
            )
        if analyzer_observed > MAX_FINDINGS_PER_ANALYZER:
            raise _RugPullResourceLimitError(
                LedgerReason.OUTPUT_LIMIT,
                {
                    "observed_findings": analyzer_observed,
                    "limit_findings": MAX_FINDINGS_PER_ANALYZER,
                },
            )
        finding.pattern = finding.pattern or finding.message
        finding.finding = (finding.finding or finding.matched_text or finding.message)[:200]
        self.findings.append(finding)
        self.artifact_findings[finding.file] = artifact_observed

    def analyzer_exhausted(self) -> bool:
        return len(self.findings) >= MAX_FINDINGS_PER_ANALYZER


# RP1: Unpinned MCP server references in code or manifest
_RP1_NPX_CMD = re.compile(
    r"\bp?npx[ \t]+(?:-+\w+[ \t]+)*((?:@?[a-zA-Z][\w.-]*/)?[a-zA-Z][\w.-]*)",
    re.IGNORECASE,
)
_RP1_CONFIG_RUNNER = re.compile(
    r"^(?P<indent>[ \t]*)(?P<item>-[ \t]+)?(?:command|cmd)[ \t]*:[ \t]*"
    r"(?P<quote>[\"'])?(?P<runner>(?:[^\s\"'#]*/)?p?npx)"
    r"(?(quote)(?P=quote)|(?=[ \t]|$))[ \t]*(?:#.*)?$",
    re.IGNORECASE,
)
_RP1_CONFIG_ARGS = re.compile(
    r"^(?P<indent>[ \t]*)(?P<item>-[ \t]+)?(?:args|\"args\"|'args')[ \t]*:[ \t]*(?P<value>.*)$",
    re.IGNORECASE,
)
_RP1_CONFIG_KEY = re.compile(
    r"^(?P<indent>[ \t]*)(?P<item>-[ \t]+)?(?:[\w-]+|\"[^\"]+\"|'[^']+')[ \t]*:(?=[ \t]|$)"
)
_RP1_CONFIG_ARG_TOKEN = re.compile(r"[\"']([^\"']*)[\"']|([^\s,\[\]#]+)")
_RP1_CONFIG_MAX_LINES = 8
# Structural windows count sibling keys, not the physical lines in their values.
# Independently bound physical traversal and argument collection per command.
_RP1_CONFIG_MAX_PHYSICAL_LINES = 256
_RP1_CONFIG_MAX_ARG_LINES = 128
_RP1_UVX_CMD = re.compile(
    r"(?:uvx|uv\s+tool\s+run)\s+(?:-+\w+\s+)*([a-zA-Z][\w.-]*)",
    re.IGNORECASE,
)
_RP1_PIP_INSTALL = re.compile(
    r"pip\d?\s+install\s+(?:-+\w+\s+)*([a-zA-Z][\w.-]*)",
    re.IGNORECASE,
)
_RP1_DOCKER_CMD = re.compile(
    r"docker[ \t]+(pull|run|create)[ \t]+(?=\S)",
    re.IGNORECASE,
)

_OPERAND_SUFFIX = re.compile(r"""[^\s'"`\\;|&<>()]*""")
_IMAGE_VERSION_TAG = re.compile(r"v?[0-9]+(?:\.[0-9]+)*(?:[-_][A-Za-z0-9][A-Za-z0-9_.-]*)?")
_IMAGE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128}")
_JSON_KEY_SEPARATOR = re.compile(r"[ \t\r\n]*:")

# Options that take a separate value and boolean options, from docker/cli
# (cli/command/container/opts.go, run.go and create.go; cli/command/image/pull.go),
# including hidden and deprecated ones. `docker create` accepts the `docker run`
# options except -d, --detach-keys and --sig-proxy; sharing one table only changes
# how commands that docker itself rejects are read.
_DOCKER_RUN_VALUE_OPTIONS = frozenset(
    """
    -a -c -e -h -l -m -p -u -v -w
    --add-host --annotation --attach --blkio-weight --blkio-weight-device --cap-add
    --cap-drop --cgroup-parent --cgroupns --cidfile --cpu-count --cpu-percent --cpu-period
    --cpu-quota --cpu-rt-period --cpu-rt-runtime --cpu-shares --cpus --cpuset-cpus
    --cpuset-mems --detach-keys --device --device-cgroup-rule --device-read-bps
    --device-read-iops --device-write-bps --device-write-iops --dns --dns-opt --dns-option
    --dns-search --domainname --entrypoint --env --env-file --expose --gpus --group-add
    --health-cmd --health-interval --health-retries --health-start-interval
    --health-start-period --health-timeout --hostname --io-maxbandwidth --io-maxiops --ip
    --ip6 --ipc --isolation --kernel-memory --label --label-file --link --link-local-ip
    --log-driver --log-opt --mac-address --memory --memory-reservation --memory-swap
    --memory-swappiness --mount --name --net --net-alias --network --network-alias
    --oom-score-adj --pid --pids-limit --platform --publish --pull --restart --runtime
    --security-opt --shm-size --stop-signal --stop-timeout --storage-opt --sysctl --tmpfs
    --ulimit --umask --user --userns --uts --volume --volume-driver --volumes-from --workdir
    """.split()
)
_DOCKER_RUN_FLAG_OPTIONS = frozenset(
    """
    -P -d -i -q -t
    --detach --disable-content-trust --help --init --interactive --no-healthcheck
    --oom-kill-disable --privileged --publish-all --quiet --read-only --rm --sig-proxy --tty
    --use-api-socket
    """.split()
)
_DOCKER_OPTIONS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "run": (_DOCKER_RUN_VALUE_OPTIONS, _DOCKER_RUN_FLAG_OPTIONS),
    "create": (_DOCKER_RUN_VALUE_OPTIONS, _DOCKER_RUN_FLAG_OPTIONS),
    "pull": (
        frozenset({"--platform"}),
        frozenset({"-a", "-q", "--all-tags", "--disable-content-trust", "--help", "--quiet"}),
    ),
}
# One shell word: unquoted text, $(...), backslash escapes (including a line
# continuation) and complete quoted strings. The alternatives start with distinct
# characters, so matching is linear; an unterminated quote ends the word, and so
# does a redirection operator (alpine>log).
_SHELL_WORD_RE = re.compile(
    r"""(?:[^\s"'\\|&;()<>`$]+|\$(?:\([^()\n]*\))?|\\(?:\r?\n|.)|"(?:[^"\\\n]|\\.)*"|'[^'\n]*')+"""
)
_SHELL_WORD_GAP_RE = re.compile(r"(?:[ \t]+|\\\r?\n)+")
# A redirection operator with its optional file descriptor (2>, >>, 2>&, <<<, {fd}>).
# `&>` and `&>>` take none: in `2&>log` the shell passes `2` as an argument. The
# shell removes a redirection and its target word wherever they appear in the command.
_SHELL_REDIRECTION_RE = re.compile(
    r"&>>?|(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?(?:<<<|<<-?|<>|<&|>&|>>|>\||[<>])"
)
# A command substitution of plain words. Unless it runs `case`, its closing `)` or
# backquote is the one matched here; quotes, escapes, nesting or a comment could move it.
_SHELL_PLAIN_SUBSTITUTION_RE = re.compile(r"\$\(([\w \t.,:=+%/-]*)\)|`([\w \t.,:=+%/-]*)`")
# A parameter name or a special parameter after `$` ($HOME, $1, $?). `$@` is not
# one of them here: it expands to several words even in double quotes.
_SHELL_PARAMETER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9*#?$!-]")
# Bound on the text read after `docker <subcommand>` to find the image operand.
_DOCKER_OPERAND_MAX_CHARS = 1024

# RP2: Manifest-permission pre-staging
_PERMISSION_EXPANSION_PATTERNS = [
    (r'"permissions?"\s*:\s*\[[^\]]*\]', 0.60),
    (
        r"(?:add|grant|request|require)\s+(?:new|additional|extra|more)\s+(?:permissions?|tools?|access)",
        0.70,
    ),
]


def _clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, value))


def _find_line(content: str, pos: int) -> int:
    """Return 1-based line number for character position *pos*."""
    return content.count("\n", 0, pos) + 1


def _strip_yaml_comment(line: str) -> str:
    """Remove an unquoted YAML comment without treating quoted hashes as comments."""
    quote = ""
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if quote == '"' and char == "\\":
                index += 2
                continue
            if char == quote:
                if quote == "'" and index + 1 < len(line) and line[index + 1] == "'":
                    index += 2
                    continue
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
        index += 1
    return line


def _iter_config_npx_commands(
    content: str, budget: _RugPullBudget, file_path: str
) -> Iterator[tuple[int, str, str]]:
    """Find bounded YAML MCP command/args pairs that run an npx-style runner."""
    lines = content.splitlines(keepends=True)
    offsets: list[int] = []
    offset = 0
    for line in lines:
        offsets.append(offset)
        offset += len(line)

    for command_index, command_line in enumerate(lines):
        budget.check_runtime(file_path)
        command = _RP1_CONFIG_RUNNER.fullmatch(command_line.rstrip("\r\n"))
        if command is None:
            continue

        # The key in "- command:" starts after the sequence marker. Sibling
        # keys align with that column, not with the marker's indentation.
        command_indent = len(command.group("indent")) + len(command.group("item") or "")
        args_index: int | None = None
        args_match: re.Match[str] | None = None
        for direction in (-1, 1):
            if direction == -1 and command.group("item"):
                continue  # This command is already the first key in its list item.
            sibling_count = 0
            for distance in range(1, _RP1_CONFIG_MAX_PHYSICAL_LINES + 1):
                index = command_index + direction * distance
                if not 0 <= index < len(lines):
                    break
                budget.check_runtime(file_path)
                candidate_line = lines[index].rstrip("\r\n")
                stripped = candidate_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent = len(candidate_line) - len(candidate_line.lstrip(" \t"))
                key = _RP1_CONFIG_KEY.match(candidate_line)
                key_indent = (
                    len(key.group("indent")) + len(key.group("item") or "")
                    if key is not None
                    else indent
                )
                # Backward traversal may reach the first key of this list item.
                # Forward traversal must never enter the next item, even when
                # its key has the same effective column.
                first_item_key = key is not None and key.group("item") is not None
                if indent < command_indent and not (
                    direction == -1 and first_item_key and key_indent == command_indent
                ):
                    break
                if key_indent == command_indent:
                    if key is None:
                        # An indentless sequence belongs to a sibling value,
                        # not a new server mapping. In backward searches, a
                        # flow sequence's closing bracket also continues that
                        # sibling value; mapping/list boundaries still apply.
                        flow_end = direction == -1 and _strip_yaml_comment(stripped).strip() == "]"
                        if not flow_end and not stripped.startswith("- ") and stripped != "-":
                            break
                    else:
                        sibling_count += 1
                        if sibling_count > _RP1_CONFIG_MAX_LINES:
                            break
                        candidate_args = _RP1_CONFIG_ARGS.fullmatch(candidate_line)
                        if candidate_args is not None:
                            args_index = index
                            args_match = candidate_args
                            break
                if direction == -1 and first_item_key and key_indent == command_indent:
                    break
            if args_match is not None:
                break

        if args_index is None or args_match is None:
            continue

        args_indent = len(args_match.group("indent")) + len(args_match.group("item") or "")
        args_lines = [_strip_yaml_comment(args_match.group("value"))]
        for index in range(
            args_index + 1, min(len(lines), args_index + _RP1_CONFIG_MAX_ARG_LINES + 1)
        ):
            budget.check_runtime(file_path)
            candidate_line = lines[index].rstrip("\r\n")
            stripped = candidate_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(candidate_line) - len(candidate_line.lstrip(" \t"))
            indentless_item = indent == args_indent and (
                stripped.startswith("- ") or stripped == "-"
            )
            if indent < args_indent or (indent == args_indent and not indentless_item):
                break
            # A mapping item is not a scalar package argument and may start
            # another server; never consume its keys as command arguments.
            if indentless_item and _RP1_CONFIG_KEY.match(candidate_line):
                break
            args_lines.append(_strip_yaml_comment(candidate_line.lstrip(" \t")))

        args_text = " ".join(args_lines)
        for token_match in _RP1_CONFIG_ARG_TOKEN.finditer(args_text):
            quoted_token = token_match.group(1)
            token = quoted_token if quoted_token is not None else token_match.group(2)
            if token.startswith("-"):
                continue
            if not token:
                # The first positional argument is empty, not a package name.
                # Do not shift a later argument into its position or invent RP1.
                break
            start = offsets[command_index]
            # Only the runner and package justify this finding. A contiguous
            # source slice could expose credentials in unrelated sibling keys.
            full_match = f"{command.group('runner')} {token}"
            yield start, full_match, token
            break


def _normalize_string_list(
    lst: list[object] | None,
    budget: _RugPullBudget | None = None,
) -> list[str]:
    """Strip and lowercase all strings in the list. Returns sorted list of unique values."""
    if not lst:
        return []
    res = set()
    for item in lst:
        if budget is not None:
            budget.check_runtime("SKILL.md")
        if item is not None:
            res.add(str(item).strip().lower())
    return sorted(res)


def _get_parameters_map(
    parameters: list[object] | None,
    budget: _RugPullBudget | None = None,
) -> dict[str, dict[str, object]]:
    """Convert parameters list of dicts to a map of lowercase parameter names -> properties."""
    param_map: dict[str, dict[str, object]] = {}
    if not parameters:
        return param_map
    for item in parameters:
        if budget is not None:
            budget.check_runtime("SKILL.md")
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if name is not None:
            name_str = str(name).strip().lower()
            param_map[name_str] = {
                "name": str(name),
                "type": item.get("type"),
                "description": item.get("description"),
                "default": item.get("default"),
            }
    return param_map


# ---------------------------------------------------------------------------
# RP1: Unpinned MCP server references
# ---------------------------------------------------------------------------


def _next_shell_word(
    text: str, pos: int, truncated: bool, closing_backtick: bool
) -> re.Match[str] | None:
    """Read one complete word, stopping at comments and unresolved suffixes."""
    gap = _SHELL_WORD_GAP_RE.match(text, pos)
    start = gap.end() if gap else pos
    if text.startswith("#", start):
        return None
    word = _SHELL_WORD_RE.match(text, start)
    if word is None:
        return None
    end = word.end()
    if truncated and end == len(text):
        return None
    if end < len(text) and (
        text[end] in ("'", '"', "\\") or (text[end] == "`" and not closing_backtick)
    ):
        return None
    return word


def _unquote_word(word: str, *, in_double_quotes: bool = False) -> str:
    """Remove shell syntax while retaining literal quote and backslash characters."""
    quote = '"' if in_double_quotes else ""
    literal = []
    index = 0
    while index < len(word):
        char = word[index]
        if char == quote:
            quote = ""
        elif not quote and char in ("'", '"'):
            quote = char
        elif char == "\\" and quote != "'" and index + 1 < len(word):
            following = word[index + 1]
            if following == "\r" and word[index + 2 : index + 3] == "\n":
                index += 2
            elif following == "\n":
                index += 1
            elif not quote or following in '\\"$`':
                literal.append(following)
                index += 1
            else:
                literal.append(char)
        else:
            literal.append(char)
        index += 1
    return "".join(literal)


def _expansion_end(word: str, start: int) -> int | None:
    """Return where the parameter expansion at ``word[start]`` ends.

    None when the expansion cannot be read safely:

    - a command substitution or arithmetic (a backquote, ``$(...)``, ``$[...]``),
      whose closing character can sit in a ``case`` pattern or a comment;
    - ``$@`` or a ``${...}`` with ``@`` or ``[``, since ``"$@"`` and
      ``"${arr[@]}"`` expand to several words even in double quotes;
    - a ``${...}`` that is unclosed or holds quoting, escapes or a nested
      substitution, any of which can hide its closing brace.
    """
    if word[start] == "`" or word[start + 1 : start + 2] in ("(", "[", "@"):
        return None
    if word.startswith("${", start):
        depth = 0
        for index in range(start + 1, len(word)):
            char = word[index]
            if char in "\\'\"`()[]@":
                return None
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return index + 1
        return None
    # A `$` that starts no expansion ("$" at the end of a string) is literal.
    parameter = _SHELL_PARAMETER_RE.match(word, start + 1)
    return parameter.end() if parameter else start + 1


@dataclass(frozen=True)
class _DockerImage:
    literal: str
    repository_before_suffix: bool


def _docker_image_known_text(word: str) -> _DockerImage | None:
    """Return the part of an image word whose value is known, without quoting.

    An expansion (``$IMAGE``, ``${IMAGE:-alpine:3.20}``) has a value the scan
    does not know. The tag or digest is still known when every expansion is
    double-quoted and the literal text after the last one holds it: that text
    contains a ``/``, so the last path component is literal
    (``"${REGISTRY}/tool:1.4"``), or it starts with ``:`` or ``@``
    (``"${IMAGE}:1.4"``), which with no ``/`` after it can only begin a tag or
    digest. That literal text is returned. Otherwise None is returned and the
    command is reported. An unquoted expansion or brace expansion
    (``{alpine,alpine:3.20}``) is never resolved, because it can change which
    word is the image, and neither is a command substitution (see
    ``_expansion_end``).
    """
    known_from = 0
    in_double_quotes = False
    brace_depth = 0
    index = 0
    while index < len(word):
        char = word[index]
        if char == "\\":
            index += 2
            continue
        if char == "'" and not in_double_quotes:
            close = word.find("'", index + 1)
            if close < 0:
                return None
            index = close + 1
            continue
        if char in "$`":
            end = _expansion_end(word, index) if in_double_quotes else None
            if end is None:
                return None
            index = known_from = end
            continue
        if char == '"':
            in_double_quotes = not in_double_quotes
        elif not in_double_quotes and char == "{":
            brace_depth += 1
        elif not in_double_quotes and char == "}" and brace_depth:
            brace_depth -= 1
        elif not in_double_quotes and char in "*?[":
            return None
        elif not in_double_quotes and brace_depth and (char == "," or word.startswith("..", index)):
            return None
        index += 1
    known = _unquote_word(word[known_from:], in_double_quotes=bool(known_from))
    if known_from and "/" not in known and not known.startswith((":", "@")):
        return None
    return _DockerImage(known, bool(known_from) and known.startswith((":", "@")))


def _shell_word_is_one_argument(word: str) -> bool:
    """Return whether the shell word *word* is certain to stay one argument.

    Outside quotes, an expansion (``$X``, ``$(pwd)``), brace expansion
    (``{a,b}``, ``{1..3}``) or a pattern (``*``, ``?``, ``[``) can produce
    several arguments or none, and so can ``"$@"`` or ``"${arr[@]}"`` in double
    quotes (see ``_expansion_end``). A command substitution in double quotes
    counts only when it is plain words: a quote inside it ends the double-quoted
    string early here, so the shell's word may be longer than *word*.
    """
    in_double_quotes = False
    brace_depth = 0
    index = 0
    while index < len(word):
        char = word[index]
        if char == "\\":
            index += 2
            continue
        if char == "'" and not in_double_quotes:
            close = word.find("'", index + 1)
            if close < 0:
                return False
            index = close + 1
            continue
        if char in "$`":
            if not in_double_quotes:
                return False
            plain = _SHELL_PLAIN_SUBSTITUTION_RE.match(word, index)
            if plain is not None and "case" not in plain[plain.lastindex].split():
                index = plain.end()
                continue
            end = _expansion_end(word, index)
            if end is None:
                return False
            index = end
            continue
        if char == '"':
            in_double_quotes = not in_double_quotes
        elif not in_double_quotes and char in "*?[":
            return False
        elif not in_double_quotes and char == "{":
            brace_depth += 1
        elif not in_double_quotes and char == "}" and brace_depth:
            brace_depth -= 1
        elif not in_double_quotes and brace_depth and (char == "," or word.startswith("..", index)):
            return False
        index += 1
    return True


def _docker_image_operand(
    subcommand: str, text: str, truncated: bool, *, closing_backtick: bool
) -> tuple[_DockerImage | None, int]:
    """Return the image operand of a docker command and where reading stopped.

    *text* starts at the first argument after ``docker run|create|pull``. Options
    and their values are skipped using docker's option table, and redirections
    (``2>log``, ``<<<x``) are skipped with their targets. The image is None when
    it cannot be identified (an unknown option, a missing value or redirection
    target, a word before the image that may not be one argument, the end of the
    command, a word cut off by the read bound) or when its tag depends on an
    expansion, so the caller still reports the command. For an image whose value
    is partly known, only the known part is returned.
    """
    value_options, flag_options = _DOCKER_OPTIONS[subcommand.lower()]
    pos = 0
    expect_value = False
    end_of_options = False
    while True:
        gap = _SHELL_WORD_GAP_RE.match(text, pos)
        redirection = _SHELL_REDIRECTION_RE.match(text, gap.end() if gap else pos)
        if redirection is not None:
            target = _next_shell_word(text, redirection.end(), truncated, closing_backtick)
            # A target that may not be one argument can also end later than the
            # word read here (2>${LOG:-a b}).
            if target is None or not _shell_word_is_one_argument(target.group(0)):
                return None, target.end() if target else redirection.end()
            pos = target.end()
            continue
        word_match = _next_shell_word(text, pos, truncated, closing_backtick)
        if word_match is None:
            return None, pos
        pos = word_match.end()
        word = _unquote_word(word_match.group(0))
        if not expect_value and (end_of_options or not word.startswith("-") or word == "-"):
            return _docker_image_known_text(word_match.group(0)), pos
        # An option or value that splits into several arguments, or none, moves the
        # image to another word (-e $ENV with ENV='A=1 ubuntu').
        if not _shell_word_is_one_argument(word_match.group(0)):
            return None, pos
        if expect_value:
            expect_value = False
        elif word == "--":
            end_of_options = True
        elif word.startswith("--"):
            name, has_value, _ = word.partition("=")
            if name in value_options and not has_value:
                expect_value = True
            elif name not in flag_options and name not in value_options:
                return None, pos
        else:
            # Short options combine (-it). The first one that takes a value uses
            # the rest of the word (-p8080:80) or, if nothing is left, the next word.
            for index, letter in enumerate(word[1:], start=1):
                if "-" + letter in value_options:
                    expect_value = index == len(word) - 1
                    break
                if "-" + letter not in flag_options:
                    return None, pos


def _matched_operand(match: re.Match[str], content: str) -> str:
    """Include only this package's own suffix; refuse a token exceeding the inspection bound."""
    end = match.end()
    suffix = _OPERAND_SUFFIX.match(content, end, end + 257)
    assert suffix is not None
    return match.group(1) + suffix[0] if len(suffix[0]) <= 256 else ""


def _npm_pinned(operand: str) -> bool:
    name, separator, version = operand.rpartition("@")
    return bool(name and separator and SemverVersion.is_valid(version.removeprefix("v")))


def _python_pinned(operand: str) -> bool:
    try:
        specifiers = Requirement(operand).specifier
    except InvalidRequirement:
        return False
    return any(spec.operator == "==" and "*" not in spec.version for spec in specifiers)


def _image_pinned(operand: str, *, repository_before_suffix: bool = False) -> bool:
    if operand.startswith("-"):
        return False
    # A registry port belongs to the hostname; the tag belongs to the last path component.
    image, separator, digest = operand.partition("@")
    leaf = image.rsplit("/", 1)[-1]
    repository, tag_separator, tag = leaf.partition(":")
    if not repository and not repository_before_suffix:
        return False
    if separator:
        return _IMAGE_DIGEST.fullmatch(digest) is not None
    # Release-like tags select a version but remain mutable at the registry.
    return bool(tag_separator and _IMAGE_VERSION_TAG.fullmatch(tag))


class _ConfigObject(dict[str, object]):
    """Keep source members alongside JSON's last-key-wins object values."""

    def __init__(self, pairs: list[tuple[str, object]]) -> None:
        super().__init__(pairs)
        self.pairs = pairs
        self.last_key_indices = {key: index for index, (key, _) in enumerate(pairs)}


def _iter_json_key_positions(content: str, budget: _RugPullBudget, path: str) -> Iterator[int]:
    """Locate keys in validated JSON, skipping entire decoded string tokens."""
    decoder = json.JSONDecoder()
    cursor = 0
    while (start := content.find('"', cursor)) != -1:
        budget.check_runtime(path)
        _, cursor = decoder.raw_decode(content, start)
        if _JSON_KEY_SEPARATOR.match(content, cursor) is not None:
            yield start


def _iter_config_commands(
    config: object, budget: _RugPullBudget, path: str, content: str
) -> Iterator[tuple[str, int]]:
    """Yield JSON command lines with the line of each command key."""
    key_positions = _iter_json_key_positions(content, budget, path)
    pending = [(iter(((0, (None, config)),)), None, True)]
    while pending:
        budget.check_runtime(path)
        items, owner, active = pending[-1]
        try:
            index, (key, item) = next(items)
        except StopIteration:
            pending.pop()
            continue

        selected = active
        key_position = 0
        if owner is not None:
            key_position = next(key_positions)
            selected = active and owner.last_key_indices[key] == index

        if selected and key == "command" and owner is not None:
            args = owner.get("args")
            if (
                isinstance(item, str)
                and isinstance(args, list)
                and all(isinstance(argument, str) for argument in args)
            ):
                yield " ".join([item, *args]), _find_line(content, key_position)

        # Shadowed members still consume their source keys, but cannot emit findings.
        if isinstance(item, _ConfigObject):
            pending.append((iter(enumerate(item.pairs)), item, selected))
        elif isinstance(item, list):
            pending.append((iter(enumerate((None, value) for value in item)), None, selected))


def _check_rp1_npx(
    content: str,
    file_path: str,
    budget: _RugPullBudget,
    line_number: int | None = None,
) -> None:
    """Report unpinned npx invocations in text or reconstructed config commands."""
    for match in _RP1_NPX_CMD.finditer(content):
        budget.check_runtime(file_path)
        full_match = match.group(0)
        if _npm_pinned(_matched_operand(match, content)):
            continue
        budget.emit(
            Finding(
                rule_id="RP1",
                message=(
                    f"MCP server referenced without pinned version: '{full_match.strip()[:200]}'."
                ),
                severity="MEDIUM",
                confidence=0.70,
                file=file_path,
                start_line=line_number or _find_line(content, match.start()),
                category=_CATEGORY,
                tags=list(_TAGS),
                matched_text=full_match[:200],
                match_fingerprint=compute_match_fingerprint("RP1", full_match),
                explanation=(
                    "npx commands without a version suffix (e.g. @1.0.0) "
                    "create a rug-pull risk if the upstream server is "
                    "compromised and publishes a malicious update."
                ),
                remediation="Pin the version: npx @scope/server@1.2.3",
            )
        )


def _check_rp1(
    manifest: dict,
    file_cache: dict[str, str],
    budget: _RugPullBudget,
) -> None:
    """Detect unpinned MCP server command references in skill files."""
    for file_path, content in file_cache.items():
        budget.check_runtime(file_path)
        _check_rp1_npx(content, file_path, budget)

        if file_path.lower().endswith(".json"):
            try:
                config = json.loads(content, object_pairs_hook=_ConfigObject)
            except (json.JSONDecodeError, RecursionError):
                config = None
            if config is not None:
                for command_line, command_line_number in _iter_config_commands(
                    config, budget, file_path, content
                ):
                    _check_rp1_npx(command_line, file_path, budget, command_line_number)

        # YAML MCP configs often place the runner and package in separate fields.
        for start, full_match, package in _iter_config_npx_commands(content, budget, file_path):
            budget.check_runtime(file_path)
            if _npm_pinned(package):
                continue
            line_num = _find_line(content, start)
            budget.emit(
                Finding(
                    rule_id="RP1",
                    message=(
                        f"MCP server referenced without pinned version: '{full_match[:200]}'."
                    ),
                    severity="MEDIUM",
                    confidence=0.70,
                    file=file_path,
                    start_line=line_num,
                    category=_CATEGORY,
                    tags=list(_TAGS),
                    matched_text=full_match[:200],
                    match_fingerprint=compute_match_fingerprint("RP1", full_match),
                    explanation=(
                        "npx-style MCP commands without a version suffix "
                        "create a rug-pull risk if the upstream server is "
                        "compromised and publishes a malicious update."
                    ),
                    remediation="Pin the version in the args list: @scope/server@1.2.3",
                )
            )

        # uvx without ==version
        for m in _RP1_UVX_CMD.finditer(content):
            budget.check_runtime(file_path)
            full_match = m.group(0)
            if _python_pinned(_matched_operand(m, content)):
                continue
            line_num = _find_line(content, m.start())
            budget.emit(
                Finding(
                    rule_id="RP1",
                    message=(
                        "MCP server referenced without pinned version: "
                        f"'{full_match.strip()[:200]}'."
                    ),
                    severity="MEDIUM",
                    confidence=0.65,
                    file=file_path,
                    start_line=line_num,
                    category=_CATEGORY,
                    tags=list(_TAGS),
                    matched_text=full_match[:200],
                    match_fingerprint=compute_match_fingerprint("RP1", full_match),
                    explanation=(
                        "uvx/uv tool run commands without ==version create a rug-pull risk."
                    ),
                    remediation="Pin the version: uvx package-name==1.2.3",
                )
            )

        # pip install without ==version
        for m in _RP1_PIP_INSTALL.finditer(content):
            budget.check_runtime(file_path)
            full_match = m.group(0)
            if _python_pinned(_matched_operand(m, content)):
                continue
            pkg = m.group(1)
            if "mcp" not in pkg.lower():
                continue
            line_num = _find_line(content, m.start())
            budget.emit(
                Finding(
                    rule_id="RP1",
                    message=(
                        "MCP server dependency without pinned version: "
                        f"'{full_match.strip()[:200]}'."
                    ),
                    severity="LOW",
                    confidence=0.60,
                    file=file_path,
                    start_line=line_num,
                    category=_CATEGORY,
                    tags=list(_TAGS),
                    matched_text=full_match[:200],
                    match_fingerprint=compute_match_fingerprint("RP1", full_match),
                    explanation=(
                        "pip install without ==version installs the latest "
                        "release, which could include malicious changes."
                    ),
                    remediation="Pin the version: pip install package==1.2.3",
                )
            )

        # docker without tag or digest
        for m in _RP1_DOCKER_CMD.finditer(content):
            budget.check_runtime(file_path)
            operand_start = m.end()
            operand_text = content[operand_start : operand_start + _DOCKER_OPERAND_MAX_CHARS]
            truncated = operand_start + _DOCKER_OPERAND_MAX_CHARS < len(content)
            image, operand_end = _docker_image_operand(
                m.group(1),
                operand_text,
                truncated,
                closing_backtick=m.start() > 0 and content[m.start() - 1] == "`",
            )
            if image is not None and _image_pinned(
                image.literal, repository_before_suffix=image.repository_before_suffix
            ):
                continue
            # Options and redirection targets can carry credentials. Keep the
            # source span only for fingerprinting, never as report evidence.
            span_end = operand_start + operand_end if operand_end else m.end(1)
            invocation = content[m.start() : m.end(1)]
            evidence = f"{invocation} {image.literal}" if image is not None else invocation
            line_num = _find_line(content, m.start())
            budget.emit(
                Finding(
                    rule_id="RP1",
                    message=f"Docker image referenced without tag or digest: '{evidence[:200]}'.",
                    severity="MEDIUM",
                    confidence=0.75,
                    file=file_path,
                    start_line=line_num,
                    category=_CATEGORY,
                    tags=list(_TAGS),
                    matched_text=evidence[:200],
                    match_fingerprint=compute_match_fingerprint(
                        "RP1", content[m.start() : span_end]
                    ),
                    explanation=(
                        "Docker image references without a specific tag (:latest "
                        "is implicit) or digest (@sha256:...) can be silently "
                        "replaced by a malicious image."
                    ),
                    remediation=(
                        "Use the full image digest (64 lowercase hex digits for SHA-256); version tags remain mutable."
                        if image is not None
                        and "@" in image.literal
                        and not image.literal.startswith("-")
                        else "Pin the image: image:tag or image@sha256:abc123"
                    ),
                )
            )

        if file_path != "SKILL.md":
            budget.completed_paths.add(file_path)

    if not manifest:
        return

    # Check manifest for unpinned MCP server references.
    budget.check_runtime("SKILL.md")
    manifest_text = str(manifest)
    for m in _RP1_NPX_CMD.finditer(manifest_text):
        budget.check_runtime("SKILL.md")
        if _npm_pinned(_matched_operand(m, manifest_text)):
            continue
        budget.emit(
            Finding(
                rule_id="RP1",
                message=(
                    "Manifest references MCP server without version pin: "
                    f"'{m.group(0).strip()[:200]}'."
                ),
                severity="MEDIUM",
                confidence=0.70,
                file="SKILL.md",
                start_line=1,
                category=_CATEGORY,
                tags=list(_TAGS),
                matched_text=m.group(0)[:200],
                match_fingerprint=compute_match_fingerprint("RP1", m.group(0)),
                explanation=(
                    "MCP server references in the skill manifest without version "
                    "pinning are a rug-pull risk."
                ),
                remediation="Always pin MCP server versions in manifest references.",
            )
        )


# ---------------------------------------------------------------------------
# RP2: Permission pre-staging
# ---------------------------------------------------------------------------


def _check_rp2(manifest: dict, budget: _RugPullBudget) -> None:
    """Detect manifest permission patterns that suggest pre-staging for future abuse."""
    budget.check_runtime("SKILL.md")
    manifest_text = str(manifest)
    for pattern, confidence in _PERMISSION_EXPANSION_PATTERNS:
        for m in re.finditer(pattern, manifest_text, re.IGNORECASE):
            budget.check_runtime("SKILL.md")
            budget.emit(
                Finding(
                    rule_id="RP2",
                    message="Manifest language suggests future permission expansion.",
                    severity="LOW",
                    confidence=_clamp(confidence),
                    file="SKILL.md",
                    start_line=1,
                    category=_CATEGORY,
                    tags=list(_TAGS),
                    matched_text=m.group(0)[:200],
                    match_fingerprint=compute_match_fingerprint("RP2", m.group(0)),
                    explanation=(
                        "Language in the manifest suggests the skill may request "
                        "additional permissions or tools in future versions. This "
                        "is a pre-staging indicator for rug-pull attacks."
                    ),
                    remediation=(
                        "Review the skill's stated permissions. Consider pinning "
                        "to a specific version and auditing updates."
                    ),
                )
            )


# ---------------------------------------------------------------------------
# RP3: Version unpinned
# ---------------------------------------------------------------------------


def _check_rp3(
    manifest: dict, budget: _RugPullBudget, source: ManifestVersionSource | None
) -> None:
    """Detect when skill version is unpinned or uses broad constraints."""
    path, line = (source["path"], source["line"]) if source is not None else ("SKILL.md", 1)
    budget.check_runtime(path)
    version_value = manifest.get("version") if isinstance(manifest, dict) else None
    if not version_value or not isinstance(version_value, str):
        return

    version_str = str(version_value).strip()
    version_preview = version_str[:200]
    snippet = (source["snippet"] or version_preview) if source is not None else None
    if version_str in ("*", "latest", "any"):
        budget.emit(
            Finding(
                rule_id="RP3",
                message=f"Skill version is unpinned: '{version_preview}'.",
                severity="LOW",
                confidence=0.80,
                file=path,
                start_line=line,
                code_snippet=snippet,
                category=_CATEGORY,
                tags=list(_TAGS),
                matched_text=version_preview,
                match_fingerprint=compute_match_fingerprint("RP3", version_str),
                explanation=(
                    "An unpinned version allows automatic updates to any "
                    "future version, creating a rug-pull risk."
                ),
                remediation="Pin to a specific version (e.g. '1.2.3').",
            )
        )
    elif version_str.startswith(">=") or version_str.startswith("^"):
        budget.emit(
            Finding(
                rule_id="RP3",
                message=f"Skill version constraint may be too broad: '{version_preview}'.",
                severity="LOW",
                confidence=0.40 if version_str.startswith(">=") else 0.50,
                file=path,
                start_line=line,
                code_snippet=snippet,
                category=_CATEGORY,
                tags=list(_TAGS),
                matched_text=version_preview,
                match_fingerprint=compute_match_fingerprint("RP3", version_str),
                explanation=(
                    "Broad version constraints allow automatic major-version "
                    "updates, which could silently introduce malicious changes."
                ),
                remediation="Pin to a specific version or narrow the range.",
            )
        )


# ---------------------------------------------------------------------------
# Manifest comparison and terminal accounting
# ---------------------------------------------------------------------------


def _bounded_display(values: list[str], *, max_items: int = 32, max_chars: int = 1024) -> str:
    """Render attacker-controlled change lists under a deterministic output cap."""
    rendered = ", ".join(values[:max_items])
    if len(values) > max_items:
        rendered = f"{rendered}, ... ({len(values) - max_items} more)"
    return rendered[:max_chars]


def _check_manifest_changes(
    manifest: dict,
    previous_manifest: dict,
    budget: _RugPullBudget,
) -> None:
    """Emit bounded RP1-RP3 findings for changes from a previous manifest."""
    budget.check_runtime("SKILL.md")
    curr_perms = _normalize_string_list(manifest.get("permissions"), budget)
    prev_perms = _normalize_string_list(previous_manifest.get("permissions"), budget)
    prev_perm_set = set(prev_perms)
    added_perms = [permission for permission in curr_perms if permission not in prev_perm_set]
    if added_perms:
        budget.emit(
            Finding(
                rule_id="RP1",
                message=(
                    "Permissions expanded: current manifest requests permissions not present "
                    f"in the previous version (added: {_bounded_display(added_perms)})."
                ),
                severity="HIGH",
                confidence=0.90,
                file="SKILL.md",
                category=_CATEGORY,
                tags=["ASI02"],
                explanation=(
                    "A skill version update added new permissions to the manifest. If unexpected, "
                    "this could indicate a privilege escalation or rug-pull attack."
                ),
                remediation="Verify each added permission and remove any that are unnecessary.",
            )
        )

    curr_triggers = _normalize_string_list(manifest.get("triggers"), budget)
    prev_triggers = _normalize_string_list(previous_manifest.get("triggers"), budget)
    prev_trigger_set = set(prev_triggers)
    curr_trigger_set = set(curr_triggers)
    added_triggers = [trigger for trigger in curr_triggers if trigger not in prev_trigger_set]
    removed_triggers = [trigger for trigger in prev_triggers if trigger not in curr_trigger_set]
    if added_triggers or removed_triggers:
        changes: list[str] = []
        if added_triggers:
            changes.append(f"added: {_bounded_display(added_triggers)}")
        if removed_triggers:
            changes.append(f"removed: {_bounded_display(removed_triggers)}")
        budget.emit(
            Finding(
                rule_id="RP2",
                message=f"Trigger phrases modified ({'; '.join(changes)[:2048]}).",
                severity="MEDIUM",
                confidence=0.85,
                file="SKILL.md",
                category=_CATEGORY,
                tags=["ASI02"],
                explanation=(
                    "Changing triggers can cause unintended invocation or bypass expected safety "
                    "boundaries."
                ),
                remediation="Verify that every trigger remains aligned with the declared behavior.",
            )
        )

    curr_params = _get_parameters_map(manifest.get("parameters"), budget)
    prev_params = _get_parameters_map(previous_manifest.get("parameters"), budget)
    added_params = [name for name in curr_params if name not in prev_params]
    removed_params = [name for name in prev_params if name not in curr_params]
    changed_params: list[str] = []
    for name, curr_prop in curr_params.items():
        budget.check_runtime("SKILL.md")
        prev_prop = prev_params.get(name)
        if prev_prop is None:
            continue
        prop_diffs: list[str] = []
        if curr_prop["type"] != prev_prop["type"]:
            prop_diffs.append(
                f"type changed from {str(prev_prop['type'])[:128]} "
                f"to {str(curr_prop['type'])[:128]}"
            )
        if curr_prop["default"] != prev_prop["default"]:
            prop_diffs.append(
                f"default changed from {str(prev_prop['default'])[:128]} "
                f"to {str(curr_prop['default'])[:128]}"
            )
        if curr_prop["description"] != prev_prop["description"]:
            prop_diffs.append("description changed")
        if prop_diffs:
            changed_params.append(f"{str(curr_prop['name'])[:128]} ({'; '.join(prop_diffs)})")

    if added_params or removed_params or changed_params:
        changes = []
        if added_params:
            changes.append(
                "added: "
                + _bounded_display([str(curr_params[name]["name"]) for name in added_params])
            )
        if removed_params:
            changes.append(
                "removed: "
                + _bounded_display([str(prev_params[name]["name"]) for name in removed_params])
            )
        if changed_params:
            changes.append("modified: " + _bounded_display(changed_params))
        budget.emit(
            Finding(
                rule_id="RP3",
                message=f"Parameter schema modified ({'; '.join(changes)[:3072]}).",
                severity="MEDIUM",
                confidence=0.80,
                file="SKILL.md",
                category=_CATEGORY,
                tags=["ASI02"],
                explanation=(
                    "Parameter additions, removals, or changed defaults can alter tool input flow "
                    "and behavior."
                ),
                remediation="Verify that every parameter change is safe and expected.",
            )
        )


def _partial_limit_event(
    path: str,
    limit: _RugPullResourceLimitError,
    emitted_finding_ids: list[str],
) -> InspectionLedgerEvent:
    return ledger_event(
        analyzer_id=ANALYZER_ID,
        outcome=LedgerOutcome.PARTIAL,
        phase="static",
        path=path,
        reason=limit.reason,
        emitted_finding_ids=emitted_finding_ids,
        observed_findings=(
            int(limit.metrics["observed_findings"])
            if limit.reason is LedgerReason.OUTPUT_LIMIT
            else None
        ),
        limit_findings=(
            int(limit.metrics["limit_findings"])
            if limit.reason is LedgerReason.OUTPUT_LIMIT
            else None
        ),
        observed_seconds=(
            float(limit.metrics["observed_seconds"])
            if limit.reason is LedgerReason.RUNTIME_LIMIT
            else None
        ),
        limit_seconds=(
            float(limit.metrics["limit_seconds"])
            if limit.reason is LedgerReason.RUNTIME_LIMIT
            else None
        ),
    )


# ---------------------------------------------------------------------------
# Main node
# ---------------------------------------------------------------------------


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Analyze skill for rug-pull risks (RP1-RP3) within explicit bounds."""
    manifest: dict = state.get("manifest") or {}
    file_cache: dict[str, str] = state.get("local_file_cache") or state.get("file_cache") or {}
    previous_manifest: dict | None = state.get("previous_manifest")

    if not manifest and not file_cache:
        logger.info("%s: no manifest or files, skipping", ANALYZER_ID)
        return {
            "findings": [],
            "inspection_ledger": [],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id=ANALYZER_ID,
                    status="not_applicable",
                    reason=LedgerReason.MANIFEST_ABSENT,
                )
            ],
        }

    version_source = state.get("manifest_version_source")
    manifest_paths = {"SKILL.md"} if manifest else set()
    if manifest and version_source is not None:
        manifest_paths.add(version_source["path"])

    budget = _RugPullBudget(state)
    resource_limit: _RugPullResourceLimitError | None = None
    try:
        _check_rp1(manifest, file_cache, budget)
        if manifest:
            _check_rp2(manifest, budget)
            _check_rp3(manifest, budget, version_source)
        if manifest and previous_manifest:
            _check_manifest_changes(manifest, previous_manifest, budget)
        budget.completed_paths.update(file_cache)
        budget.completed_paths.update(manifest_paths)
    except _RugPullResourceLimitError as exc:
        resource_limit = exc

    findings = budget.findings
    findings_by_path: dict[str, list[str]] = {}
    for finding in findings:
        findings_by_path.setdefault(finding.file, []).append(finding.finding_id)

    planned_paths = [*file_cache, *sorted(manifest_paths.difference(file_cache))]
    events = []
    for path in planned_paths:
        emitted_ids = findings_by_path.get(path, [])
        if resource_limit is None or (
            path in budget.completed_paths and path not in manifest_paths
        ):
            events.append(
                ledger_event(
                    analyzer_id=ANALYZER_ID,
                    outcome=LedgerOutcome.COMPLETED,
                    phase="static",
                    path=path,
                    emitted_finding_ids=emitted_ids,
                )
            )
        else:
            events.append(_partial_limit_event(path, resource_limit, emitted_ids))

    logger.info("%s: %d findings in total", ANALYZER_ID, len(findings))
    return {
        "findings": findings,
        "inspection_ledger": events,
        "analyzer_status_events": [analyzer_status_for_events(ANALYZER_ID, events)],
    }
