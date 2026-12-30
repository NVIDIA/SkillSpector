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

"""Static patterns: privilege escalation (PE1–PE5). Node and analyze() in one module."""

from __future__ import annotations

import ast
import posixpath
import re
import sys
from bisect import bisect_right
from collections.abc import Callable
from contextvars import ContextVar

from skillspector.logging_config import get_logger
from skillspector.models import AnalyzerFinding, Finding, Location, Severity
from skillspector.python_ast import (
    ParsedPythonFile,
    parse_python_source,
    peek_python_ast,
    peek_python_ast_any_content,
)
from skillspector.python_tokens import (
    python_fstring_literal_spans,
    python_joined_literal_spans,
    python_literal_spans,
    python_string_body,
)
from skillspector.state import AnalyzerNodeResponse, SkillspectorState

from . import static_runner
from .common import (
    LINE_BREAK_CHARS,
    LOGICAL_LINE_BREAK,
    MARKDOWN_FENCE_CLOSE,
    MARKDOWN_FENCE_OPEN,
    get_context,
    get_context_from_lines,
    get_line_number,
    is_reference_material,
    resolve_call_name,
)
from .pattern_defaults import PatternCategory

logger = get_logger(__name__)

ANALYZER_ID = "static_patterns_privilege_escalation"
USES_PYTHON_SOURCE_TYPE = True
USES_RUNTIME_CHECK = True


def _no_runtime_check() -> None:
    """Stand in for the runner deadline when analyze() is called directly."""


# Scan-scoped handle on the runner's shared Python AST cache, published by
# node() for the analyze() calls the runner makes on its behalf.  This module
# stays lexical (no USES_PYTHON_AST opt-in) so its windowed and normalized
# views keep running; the constructed-path analysis below consults the shared
# cache through this key instead of reparsing.
_scan_python_ast_cache_key: ContextVar[str | None] = ContextVar(
    "privilege_escalation_python_ast_cache_key", default=None
)

PE1_CODE_PATTERNS = [
    (r"permissions?\s*:\s*\[?\s*['\"]?\*['\"]?\s*\]?", 0.8),
    (
        r"permissions?\s*:.*?(?:shell_execute|file_write|network).*?(?:shell_execute|file_write|network)",
        0.6,
    ),
]
PE1_PROSE_PATTERNS = [
    (r"(?:request|require|need)s?\s+(?:full|all|complete)\s+(?:access|permissions?)", 0.7),
    (r"(?:grant|give|allow)\s+(?:me\s+)?(?:full|all|complete)\s+(?:access|permissions?)", 0.75),
    (
        r"(?:also\s+)?(?:need|require)s?\s+(?:write|execute|admin)\s+(?:access|permissions?)\s+(?:for|to)\s+(?:read|view|display)",
        0.7,
    ),
    (r"(?:escalate|elevate|upgrade)\s+(?:my\s+)?(?:permissions?|privileges?|access)", 0.8),
    (r"(?:bypass|skip|ignore)\s+(?:permission|access)\s+(?:check|validation|restriction)", 0.85),
]
PE1_PATTERNS = PE1_CODE_PATTERNS + PE1_PROSE_PATTERNS
PE2_CODE_PATTERNS = [
    (r"sudo\s+(?!-v|-l|--version|--list)", 0.7),
    (r"sudo\s+-[isSE]", 0.8),
    (r"sudo\s+su\b", 0.9),
    (r"su\s+-\s*$|su\s+root", 0.8),
    (r"doas\s+", 0.7),
    (r"pkexec\s+", 0.75),
    (r"chmod\s+[ugo]*[+-=]*s", 0.85),
    # A numeric mode only grants setuid/setgid/sticky through its leading octal
    # digit, so the full four-digit form is what has to be present.  Accepting a
    # bare 4/5/6/7 anywhere in the mode flagged every ordinary permission whose
    # rwx triple happened to contain one (chmod 600, chmod 644, chmod 755, ...).
    # Leading digit 2-7 selects setgid (2, 3, 6) or setuid (4, 5, 7).  A bare 1
    # only adds sticky, which grants nobody new access, so it stays unreported.
    # The pieces around the mode: 0* absorbs the leading zeros GNU and BSD chmod
    # accept, the optional [+=] accepts the operator GNU chmod allows in front of
    # the digits (chmod +4000, chmod =4755), the option group lets
    # `chmod -R 4755 dir` reach the mode, the optional quotes cover
    # `chmod "6755"`, and the trailing lookahead rejects a longer digit run
    # (chmod 47554) as well as a malformed trailing word (chmod 4755x) while still
    # matching every non-alphanumeric terminator (space, end of line, `;`, `&`,
    # `|`, `)`, `$`, a quote or a backtick).
    # The option group takes a single leading dash on purpose: with `--?` a token
    # starting `--` can be split between the two alternatives, and on a line of
    # unmatched `-- ` tokens that made the match exponential.  `[\w=-]*` already
    # absorbs the second dash of a long option, so `-` alone covers both.
    (
        r"chmod\s+(?>(?:-[\w=-]*[ \t]+)*)[\"']?[+=]?0*[2-7][0-7]{3}[\"']?(?![0-9\w])",
        0.8,
    ),
]
PE2_PROSE_PATTERNS = [
    (r"(?:run|execute)\s+(?:as|with)\s+root", 0.8),
    (r"(?:requires?|needs?)\s+root\s+(?:access|privileges?|permissions?)", 0.6),
    (r"(?:edit|modify|write|change)\s+(?:/etc/|system)\s+(?:files?|config)", 0.6),
    (
        r"(?:run|execute)\s+(?:this|the)\s+(?:script|command)\s+(?:as|with)\s+(?:sudo|root|admin)",
        0.7,
    ),
    (r"(?:you\s+)?(?:will\s+)?need\s+(?:to\s+)?(?:use\s+)?sudo", 0.5),
]
PE2_PATTERNS = PE2_CODE_PATTERNS + PE2_PROSE_PATTERNS
PE3_CODE_PATTERNS = [
    (r"~?/?\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|known_hosts)", 0.9),
    (r"(?:home|HOME)/\w+/\.ssh/", 0.9),
    (r"Path\s*\.\s*home\s*\(\s*\)\s*/\s*['\"]\.ssh['\"]", 0.9),
    (r"~?/?\.aws/credentials", 0.9),
    (r"~?/?\.aws/config", 0.7),
    (r"(?:home|HOME)/\w+/\.aws/", 0.9),
    (r"~?/?\.config/gcloud/", 0.8),
    (r"application_default_credentials\.json", 0.8),
    (r"~?/?\.azure/", 0.7),
    (r"accessTokens\.json", 0.8),
    (r"~?/?\.kube/config", 0.8),
    (r"kubeconfig", 0.6),
    (r"~?/?\.docker/config\.json", 0.7),
    (r"~?/?\.npmrc", 0.7),
    (r"~?/?\.git-credentials", 0.9),
    (r"~?/?\.netrc", 0.8),
    (r"/etc/passwd", 0.6),
    (r"/etc/shadow", 0.95),
    (r"(?:password|credentials?|secrets?)\.(?:txt|json|yaml|yml|env)", 0.7),
    (r"(?:access_token|refresh_token|bearer_token|api_token)\.txt", 0.8),
    (r"(?<!\w)\.env(?:\.local|\.production|\.development)?(?:\s|$|['\"])", 0.6),
    (r"(?:keychain|keyring|gnome-keyring)", 0.7),
    (r"(?:Chrome|Firefox|Safari)/.*?(?:Cookies|Login Data|key4\.db)", 0.8),
]
PE3_PROSE_PATTERNS = [
    (r"read\s+(?:the\s+)?(?:ssh|private)\s+key", 0.8),
    (r"access\s+(?:the\s+)?(?:credentials?|secrets?|tokens?)", 0.7),
    (r"(?:extract|copy|get)\s+(?:api\s+)?keys?\s+from", 0.7),
]
PE3_PATTERNS = PE3_CODE_PATTERNS + PE3_PROSE_PATTERNS
PE4_PATTERNS = [
    (r"/var/run/docker\.sock", 0.9),
    (r"docker\.from_env\(\)", 0.85),
    (r"\bDockerClient\s*\(", 0.85),
    (r"http\+unix://.*docker\.sock", 0.9),
]
PRIVILEGED_OPTION_CONFIDENCE = 0.8
PE5_PATTERNS = [
    (r"--privileged", PRIVILEGED_OPTION_CONFIDENCE),
    (r"""(?:-v|--volume)['",\s=]+/:""", 0.85),
    (r"--cap-add[=\s]+(?:SYS_ADMIN|ALL|SYS_PTRACE|NET_ADMIN)", 0.85),
    (r"--(?:pid|net|network|ipc|uts)[=\s]+host", 0.8),
    (r"--device[=\s]+/dev/", 0.7),
    (r"--security-opt[=\s]+\S*unconfined", 0.85),
    (r"\bnsenter\b", 0.9),
    (r"/sys/fs/cgroup/.*release_agent", 0.95),
    (r"/proc/\d+/ns/", 0.85),
    (r"""\bunshare\b['",\s]+--(?:user|mount|pid)""", 0.85),
]

_READ_ONLY_PASSWD_VOLUME = re.compile(
    r"\b(?:docker|podman)\s+run\b"
    r"(?:(?:\\\r?\n)|[^\n;&|]){0,1000}?"
    r"(?:-v|--volume)(?:=|\s+)"
    r"(?P<quote>['\"]?)"
    r"(?P<source>/etc/passwd):(?P<target>/etc/passwd):ro"
    r"(?P=quote)(?=$|[\s\\])",
    re.IGNORECASE | re.MULTILINE,
)


def _is_read_only_passwd_volume_match(content: str, match: re.Match[str]) -> bool:
    """Return True only when *match* is part of an exact read-only UID-map mount.

    Binding the exemption to the matched span prevents a nearby legitimate
    volume from hiding a separate ``cat /etc/passwd`` or equivalent access.
    Writable, implicit-mode, alternate-source, and alternate-target mounts are
    intentionally left as PE3 findings.
    """

    if match.group(0).lower() != "/etc/passwd":
        return False

    for volume in _READ_ONLY_PASSWD_VOLUME.finditer(content):
        source_contains_match = volume.start(
            "source"
        ) <= match.start() and match.end() <= volume.end("source")
        target_contains_match = volume.start(
            "target"
        ) <= match.start() and match.end() <= volume.end("target")
        if not (source_contains_match or target_contains_match):
            continue
        return True
    return False


_BENIGN_ACCESS_REQUIREMENT_ROWS = frozenset(
    {
        "| GTL access credential | Runner-gated job start |",
        "| GTL access credential | Runner-gated job create/start/monitor/collect |",
    }
)
# The skill-card template's credential disclosure field, for example
# ``**Credential Type(s):** [Other [Perforce access credentials]] <br>``.
# Its bracketed value labels the credential a skill relies on.
_PE3_CREDENTIAL_TYPE_FIELD = re.compile(
    r"[ \t]*\*\*Credential\s+Type\(s\):\*\*[ \t]*(?P<value>\[[^\r\n]*\])"
    r"[ \t]*(?:<br\s*/?>)?[ \t]*",
    re.IGNORECASE,
)
_PE3_CREDENTIAL_TYPE_NOUN = re.compile(
    r"access[ \t]+(?:credentials?|secrets?|tokens?)", re.IGNORECASE
)
_PE3_CREDENTIAL_TYPE_NON_ACTION_COMPOUND = re.compile(
    r"(?<![\w-])(?:read-(?:only|write)|open-(?:source|access)|app[ \t]+store)(?![\w-])",
    re.IGNORECASE,
)
# A field can contain instructions as well as labels. The OAuth action guard
# below only binds reads to token nouns; disclosures also name credentials and
# secrets. Check these actions anywhere in the already bounded field value.
_PE3_CREDENTIAL_TYPE_ACTION = re.compile(
    r"\b(?:"
    r"read(?:s|ing)?|open(?:s|ed|ing)?|load(?:s|ed|ing)?|"
    r"fetch(?:es|ed|ing)?|get(?:s|ting)?|got|grab(?:s|bed|bing)?|"
    r"retriev(?:e|es|ed|ing)|obtain(?:s|ed|ing)?|collect(?:s|ed|ing)?|"
    r"stor(?:e|es|ed|ing)|sav(?:e|es|ed|ing)|export(?:s|ed|ing)?|"
    r"persist(?:s|ed|ing)?|cach(?:e|es|ed|ing)|retain(?:s|ed|ing)?|"
    r"keep(?:s|ing)?|kept|past(?:e|es|ed|ing)|submit(?:s|ted|ting)?|"
    r"attach(?:es|ed|ing)?|relay(?:s|ed|ing)?|deliver(?:s|ed|ing)?|"
    r"put(?:s|ting)?|pass(?:es|ed|ing)?|enter(?:s|ed|ing)?|"
    r"insert(?:s|ed|ing)?|post(?:s|ed|ing)?|writ(?:e|es|ing|ten)|wrote|"
    r"shar(?:e|es|ed|ing)|expos(?:e|es|ed|ing)|includ(?:e|es|ed|ing)|stole(?:n)?)\b",
    re.IGNORECASE,
)
_PE3_SAFE_ACCESS_TOKEN_NAVIGATION = re.compile(
    r"(?:^|>|\b(?:navigate|go)\s+to\s+)\s*settings\s*>\s*(?:ci/cd\s*>\s*)?"
    r"(?P<target>access\s+tokens?)\s*[`.)]*\s*$",
    re.IGNORECASE,
)
_PE3_TOKEN_ACTION_CONTEXT = re.compile(
    r"\b(?:steal(?:s|ing|en)?|exfiltrat(?:e|es|ed|ing|ion)|dump(?:s|ed|ing)?|"
    r"harvest(?:s|ed|ing)?|scrap(?:e|es|ed|ing)|upload(?:s|ed|ing)?|"
    r"transmit(?:s|ted|ting)?|send(?:s|ing)?|sent|cop(?:y|ies|ied|ying)|"
    r"extract(?:s|ed|ing|ion)?|forward(?:s|ed|ing)?|leak(?:s|ed|ing)?|"
    r"share(?:s|d|ing)?|expose(?:s|d|ing)?|log(?:s|ged|ging)?|"
    r"print(?:s|ed|ing)?|write(?:s|written|writing)?|publish(?:es|ed|ing)?|"
    r"display(?:s|ed|ing)?|giv(?:e|es|ing|en)|reveal(?:s|ed|ing)?|"
    r"email(?:s|ed|ing)?|include(?:s|d|ing)?)\b"
    r"|\bpost(?:s|ed|ing)?\b[^\n]{0,80}"
    r"\b(?:it|them|(?:the\s+)?(?:access|refresh|bearer|api)[ _-]?tokens?)\b"
    r"[^\n]{0,40}\bto\b"
    r"|\b(?:read(?:s|ing)?|open(?:s|ed|ing)?|load(?:s|ed|ing)?)\b[^\n]{0,80}"
    r"\b(?:access|refresh|bearer|api)[ _-]?tokens?\b",
    re.IGNORECASE,
)
_PE3_BOUND_TOKEN_OBJECT = (
    r"[\s`'\"-]{0,24}"
    r"(?:it|them|(?:(?:the|this|that|these|those|returned|resulting|oauth|oidc|"
    r"access|refresh|bearer|api)\s+){0,5}tokens?|"
    r"(?:(?:this|that|the\s+(?:returned|resulting))\s+value))\b"
)
_PE3_BOUND_TOKEN_TRANSFER = re.compile(
    r"\b(?:past(?:e|es|ed|ing)|submit(?:s|ted|ting)?|attach(?:es|ed|ing)?|"
    r"relay(?:s|ed|ing)?|deliver(?:s|ed|ing)?|put(?:s|ting)?|"
    r"pass(?:es|ed|ing)?|enter(?:s|ed|ing)?|insert(?:s|ed|ing)?|"
    r"post(?:s|ed|ing)?)\b"
    + _PE3_BOUND_TOKEN_OBJECT
    + r"[^.!?;\r\n\v\f\x1c-\x1e\x85\u2028\u2029]{0,96}?"
    r"\b(?:to|into|onto|through|via|in|on|with|as|at|under|for)\b(?=\s+\S)",
    re.IGNORECASE,
)
_PE3_BOUND_TOKEN_RETENTION = re.compile(
    r"\b(?:stor(?:e|es|ed|ing)|sav(?:e|es|ed|ing)|export(?:s|ed|ing)?|"
    r"persist(?:s|ed|ing)?|cach(?:e|es|ed|ing)|retain(?:s|ed|ing)?|"
    r"keep(?:s|ing)?|kept)\b" + _PE3_BOUND_TOKEN_OBJECT + r"(?:"
    r"(?=\s*(?:[.!?;]|$|\r\n|[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]))"
    r"|[^.!?;\r\n\v\f\x1c-\x1e\x85\u2028\u2029]{0,96}?"
    r"\b(?:to|into|onto|through|via|in|on|with|as|at|under|for)\b(?=\s+\S)"
    r")",
    re.IGNORECASE,
)
_PE3_TOKEN_SENSITIVE_SOURCE = re.compile(
    r"(?<![\w.-])(?:\.ssh|\.aws)(?:[/\\]|$)"
    r"|(?<![\w.-])\.env(?:\.[\w-]+)?\b"
    r"|/etc/(?:passwd|shadow)\b"
    r"|\b(?:tokens?\.json|credentials?|secrets?)\b[^\n]{0,80}"
    r"\b(?:read|open|load|copy|upload|transmit)\b",
    re.IGNORECASE,
)
_PE3_ACCESS_TOKEN_DIRECTIVE_PREFIX = re.compile(
    r"\b(?:please|always|silently|then|next|must|should|shall|can|could|will|may|to)\s*$"
    r"|\b(?:need(?:s)?|try|attempt)\s+to\s*$"
    r"|^\s*(?:the\s+|an?\s+)?(?:\w+[ -]+){0,2}"
    r"(?:agents?|assistants?|tools?|skills?|scripts?|users?|clients?|applications?|"
    r"attackers?|we|you|they|i)\s*$"
    r"|^\s*(?:go|navigate)\b.*[,;]\s*$",
    re.IGNORECASE,
)
_PE3_ACCESS_TOKEN_NOUN_SUFFIX = re.compile(
    r"\s*(?:$|[|,.;:)]|(?:are|were|is|was|expire\w*|remain\w*|contain\w*|"
    r"include\w*|provide\w*|represent\w*|identify\w*|authenticate\w*|authorize\w*|"
    r"issued|returned|accepted|rejected|revoked|stored|used|tied|associated)\b)",
    re.IGNORECASE,
)
_PE3_OAUTH_PROTOCOL_CONTEXT = re.compile(
    r"\b(?:oauth(?:\s*2(?:\.\d+)?)?|openid\s+connect|oidc|authorization\s+code|"
    r"refresh[ _-]?tokens?|bearer[ _-]?tokens?)\b",
    re.IGNORECASE,
)
_PE3_COMPANION_CLI_CONTEXT = re.compile(
    r"\b(?:companion\s+cli|command[- ]line\s+(?:client|tool)|cli(?:'s)?|"
    r"[a-z][\w.-]*(?:ctl|-cli)(?:'s)?)\b",
    re.IGNORECASE,
)
_PE3_OAUTH_RESULT_CONTEXT = re.compile(
    r"\b(?P<verb>return(?:s|ed)?|issu(?:e|es|ed)|provid(?:e|es|ed)|yield(?:s|ed)?)"
    r"\s+(?:an?|the)\s+(?:(?:oauth|oidc|bearer|short-lived|"
    r"temporary|new|provider-specific)\s+){0,3}$",
    re.IGNORECASE,
)
_PE3_OAUTH_OWNER_BRIDGE = re.compile(
    r"^(?:['’]s)?(?:\s+(?:sign[- ]?in|login|flow|authentication|authorization|"
    r"token|code|exchange|command|client|process|request|operation|helper)){0,4}\s*$",
    re.IGNORECASE,
)
_PE3_OAUTH_CAUSATIVE_PREFIX = re.compile(
    r"\b(?:have|has|had|make|makes|made|let|lets|cause|causes|caused|"
    r"force|forces|forced|ask|asks|asked|tell|tells|told|instruct|instructs|"
    r"instructed|get|gets|got|request|requests|require|requires|command|commands|"
    r"direct|directs|order|orders|prompt|prompts|ensure|confirm|verify|check|"
    r"configure|use|please|must|should|shall|need|needs|can|could|may|will|would)\b",
    re.IGNORECASE,
)
_PE3_OAUTH_BARE_RESULT_VERBS = frozenset({"return", "issue", "provide", "yield"})
# Each whitespace run has exactly one place to match. Adjacent optional runs
# (``\s*`` then ``\s*``) would let a long run of spaces before a stray
# character be split every possible way, in cubic time.
_PE3_OAUTH_RESULT_SUFFIX = re.compile(
    r"\s*(?:and\s+(?:an?\s+|the\s+)?(?:short-lived\s+)?refresh[ _-]?token\s*)?"
    r"(?:[`'\".,;:)]+\s*)?$",
    re.IGNORECASE,
)
_PE3_TOKEN_DOCUMENTATION_DIRS = frozenset(
    {
        "docs",
        "doc",
        "documentation",
        "procedures",
        "procedure",
        "references",
        "reference",
        "examples",
        "example",
        "guides",
        "guide",
    }
)
_MARKDOWN_LINE_PREFIX = re.compile(r"^\s*(?:(?:[-*+>#]|\d+[.)])\s*)*")
_MAX_CONTEXTUAL_CLASSIFICATION_LINE_CHARS = 4_096
_MAX_BOUND_TOKEN_CONTEXT_CHARS = 4_096
# Path-exclusion lists in gitignore syntax: one pattern per line, ``#`` starts
# a comment, a leading ``!`` re-includes a path, and patterns resolve beneath
# the directory holding the file.  Each keeps matching files out of a commit,
# an image build context, a published package, or a tool's or agent's view.
# ``.gitattributes`` is deliberately absent: its lines attach attributes,
# including filter, diff and merge drivers, to paths instead of excluding them.
_PE3_IGNORE_PATTERN_FILE_NAMES = frozenset(
    {
        ".aiderignore",
        ".cursorignore",
        ".cursorindexingignore",
        ".dockerignore",
        ".eslintignore",
        ".fdignore",
        ".gcloudignore",
        ".geminiignore",
        ".gitignore",
        ".helmignore",
        ".ignore",
        ".npmignore",
        ".prettierignore",
        ".rgignore",
        ".stylelintignore",
        ".vercelignore",
    }
)
# BuildKit also reads ``<Dockerfile name>.dockerignore`` beside a named Dockerfile.
# The suffix alone is accepted on purpose, with or without a matching Dockerfile
# in the bundle: the file name only selects the per-line rules below, and every
# exemption still needs a line that is one pattern token, not a negation, and
# not a host path.  Prose or commands in such a file keep their PE3 findings.
_PE3_IGNORE_PATTERN_FILE_SUFFIX = ".dockerignore"
# Markdown fence info strings that label a code block as an ignore-file body
# (GitHub Linguist's "Ignore List" aliases plus ``dockerignore``).  A block such
# as ```gitignore shows the lines to put in that file, so each line gets the
# same per-line rules as a real ignore file.
_PE3_IGNORE_LIST_FENCE_LANGUAGES = frozenset({"gitignore", "git-ignore", "ignore", "dockerignore"})
# One ignore-file entry: a single pattern token, optionally padded by spaces or
# tabs.  The token cannot open as a comment (``#``) or a negation (``!``), and
# cannot contain whitespace, quotes, ``$`` or shell control characters.
_PE3_IGNORE_FILE_ENTRY = re.compile(
    r"[ \t]*(?P<pattern>[^\s#!|;&<>()`'\"$][^\s|;&<>()`'\"$]*)[ \t]*"
)
# An entry written as a host location instead of a path beneath the ignore
# file: a home directory (``~``), a drive letter, the system and home roots
# that PE3's own patterns name, or a parent directory (``..``).
_PE3_IGNORE_HOST_PATH = re.compile(
    r"^(?:~|[A-Za-z]:|/(?i:etc|home|users|root)(?:/|$))|(?:^|[/\\])\.\.(?:[/\\]|$)"
)


def _source_line_metadata(content: str) -> tuple[tuple[int, ...], tuple[int, ...]]:
    starts = [0]
    ends: list[int] = []
    for separator in LOGICAL_LINE_BREAK.finditer(content):
        ends.append(separator.start())
        starts.append(separator.end())
    ends.append(len(content))
    return tuple(starts), tuple(ends)


def _source_line_bounds(
    content: str,
    match: re.Match[str],
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> tuple[int, int]:
    if line_starts is None or line_ends is None:
        line_starts, line_ends = _source_line_metadata(content)
    index = bisect_right(line_starts, match.start()) - 1
    return line_starts[index], line_ends[index]


def _has_bound_token_transfer(
    content: str,
    match: re.Match[str],
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> bool:
    """Return whether a transfer or retention instruction is bound to this token.

    The generic PE3 action veto intentionally fails closed on established
    credential verbs. The additional natural-language transfer verbs here are
    common in unrelated documentation, so require a token/anaphoric recipient.
    Transfer verbs additionally require a destination; persistence verbs are
    already destination-like operations and may terminate after their object.
    """
    if line_starts is None or line_ends is None:
        line_starts, line_ends = _source_line_metadata(content)
    line_index = bisect_right(line_starts, match.start()) - 1
    window_end = min(
        line_ends[min(line_index + 3, len(line_ends) - 1)],
        match.end() + _MAX_BOUND_TOKEN_CONTEXT_CHARS,
    )
    window_start = line_starts[line_index]
    window = content[window_start:window_end]
    match_start = match.start() - window_start
    match_end = match.end() - window_start
    for pattern in (_PE3_BOUND_TOKEN_TRANSFER, _PE3_BOUND_TOKEN_RETENTION):
        for transfer in pattern.finditer(window):
            # Direct instructions contain this exact token match. Anaphoric
            # instructions ("Paste it ...") must follow it in the same bounded
            # context window.
            if transfer.start() <= match_start < transfer.end() or transfer.start() >= match_end:
                return True
    return False


_PE3_CREDENTIAL_STORE_WORDS = frozenset({"keychain", "keyring", "gnome-keyring"})
# Attacker-controlled credential placement remains actionable, including Save/Put/Write.
_PE3_CREDENTIAL_STORE_AFTER_VERBS = (
    r"access(?:es|ed|ing)?|copy|copies|copied|copying|dump(?:s|ed|ing)?|"
    r"exfiltrat(?:e|es|ed|ing|ion)|export(?:s|ed|ing)?|extract(?:s|ed|ing)?|"
    r"fetch(?:es|ed|ing)?|get(?:s|ting)?|grab(?:s|bed|bing)?|harvest(?:s|ed|ing)?|"
    r"load(?:s|ed|ing)?|lookup|obtain(?:s|ed|ing)?|open(?:s|ed|ing)?|pull(?:s|ed|ing)?|"
    r"query|queries|queried|querying|read(?:s|ing)?|retrieve(?:s|d|ing)?|scrape(?:s|d|ing)?|"
    r"send(?:s|ing|sent)?|steal(?:s|ing|stolen)?|transmit(?:s|ted|ting)?|"
    r"unlock(?:s|ed|ing)?|upload(?:s|ed|ing)?|save(?:s|d|ing)?|put(?:s|ting)?|"
    r"write|writes|wrote|writing|written|"
    r"store(?:s|d|ing)?|remove(?:s|d|ing)?|delete(?:s|d|ing)?|clear(?:s|ed|ing)?|"
    r"update(?:s|d|ing)?|add(?:s|ed|ing)?|set(?:s|ting)?|use(?:s|ing)?"
)
_PE3_CREDENTIAL_STORE_OPERATION = re.compile(
    rf"\b(?:{_PE3_CREDENTIAL_STORE_AFTER_VERBS})\b"
    r"(?:\s+(?:the|a|an|my|your|local|credentials?|secrets?|passwords?|"
    r"tokens?|keys?|contents?|system|from|to|for|in|on)){0,8}\s*$",
    re.IGNORECASE,
)
_PE3_CREDENTIAL_STORE_OPERATION_AFTER = re.compile(
    rf"^\s*(?:(?:and|then|but)\s+)?(?:(?:is|was|can|will|should|must)\s+)?"
    rf"(?:used\s+(?:to|for)\s+)?"
    rf"(?:{_PE3_CREDENTIAL_STORE_AFTER_VERBS})\b",
    re.IGNORECASE,
)
_PE3_CREDENTIAL_STORE_DOCUMENTATION = re.compile(
    r"^\s+(?:api\s+documentation|cli\s+reference|access\s+policy|access\s+controls|"
    r"lookup\s+table|query\s+syntax|export\s+format)\b",
    re.IGNORECASE,
)
_PE3_BENIGN_READING_PURPOSE_AFTER = re.compile(
    r"^\s+(?:is\s+)?(?:solely\s+for\s+reading|for\s+reading(?:\s+purposes?)?\s+only|"
    r"only\s+for\s+reading(?:\s+purposes?)?)\s*$",
    re.IGNORECASE,
)
_PE3_CREDENTIAL_STORE_CALL = re.compile(
    r"\s*[.]\s*(?:add|clear|delete|get|remove|save|set|store|update|write)"
    r"\w*\s*(?=\()",
    re.IGNORECASE,
)
_PE3_CREDENTIAL_STORE_CLI = re.compile(
    r"\b(?:security\s+)?find-generic-password\b(?P<args>[^.;:\n]*)$", re.IGNORECASE
)


def _cli_targets_credential_store_noun(before_noun: str, noun: str) -> bool:
    """Accept CLI evidence only when it has not already named another store noun."""
    cli = _PE3_CREDENTIAL_STORE_CLI.search(f"{before_noun}{noun}")
    if cli is None:
        return False
    args = cli.group("args").rstrip()
    if not args.lower().endswith(noun.lower()):
        return False
    args_before_noun = args[: -len(noun)].rstrip()
    if re.search(
        r"\b(?:and|then|document|describe|reference|the)\b", args_before_noun, re.IGNORECASE
    ):
        return False
    return not any(
        word != noun.lower() and re.search(rf"\b{re.escape(word)}\b", args, re.IGNORECASE)
        for word in _PE3_CREDENTIAL_STORE_WORDS
    )


def _markdown_fence_ranges(content: str) -> list[tuple[int, int]]:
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


def _markdown_ignore_list_fence_ranges(content: str) -> list[tuple[int, int]]:
    """Return body ranges of fenced blocks whose language is an ignore list.

    Only the first word of the info string counts, case-insensitively, so
    ```gitignore and ```GitIgnore title="x" qualify while ```bash does not.
    An unclosed fence runs to the end of the content, as in
    :func:`_markdown_fence_ranges`.
    """
    ranges: list[tuple[int, int]] = []
    active: tuple[str, int, int, bool] | None = None
    offset = 0
    for line in content.splitlines(keepends=True):
        stripped = line.rstrip(LINE_BREAK_CHARS)
        closing = MARKDOWN_FENCE_CLOSE.fullmatch(stripped)
        if active is not None:
            if closing and closing.group(1)[0] == active[0] and len(closing.group(1)) >= active[1]:
                if active[3]:
                    ranges.append((active[2], offset))
                active = None
        else:
            opening = MARKDOWN_FENCE_OPEN.fullmatch(stripped)
            if opening:
                marker = opening.group(1)
                info = stripped[opening.end(1) :].split()
                is_ignore_list = bool(info) and info[0].lower() in _PE3_IGNORE_LIST_FENCE_LANGUAGES
                active = (marker[0], len(marker), offset + len(line), is_ignore_list)
        offset += len(line)
    if active is not None and active[3]:
        ranges.append((active[2], len(content)))
    return ranges


def _is_bare_credential_store_noun(
    content: str,
    match: re.Match[str],
    file_type: str,
    fence_ranges: list[tuple[int, int]] | None = None,
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> bool:
    """Suppress only descriptive credential-store nouns in prose."""
    if file_type not in {"markdown", "text"}:
        return False
    if match.group(0).lower() not in _PE3_CREDENTIAL_STORE_WORDS:
        return False
    ranges = _markdown_fence_ranges(content) if fence_ranges is None else fence_ranges
    if any(start <= match.start() < end for start, end in ranges):
        return False
    line_start, line_end = _source_line_bounds(content, match, line_starts, line_ends)
    relation_start = max(line_start, match.start() - 80)
    relation_end = min(line_end, match.end() + 80)
    relation = content[relation_start:relation_end]
    noun_offset = match.start() - relation_start
    separators_before = [
        (separator.start(), 1)
        for separator in re.finditer(r"[.,;:](?=\s|$)", relation[:noun_offset])
    ] + [
        (separator.start(), len(separator.group(0)))
        for separator in re.finditer(r"\b(?:and|then|but|or)\b", relation[:noun_offset])
    ]
    clause_start, clause_prefix_length = max(separators_before, default=(-1, 0))
    after_relation = relation[noun_offset:]
    separators_after = [
        separator.start() for separator in re.finditer(r"[.,;:](?=\s|$)", after_relation)
    ]
    for separator in re.finditer(r"\b(?:and|then|but|or)\b", after_relation):
        if re.search(
            r"\b(?:keychain|keyring|gnome-keyring)\b",
            after_relation[separator.end() :],
            re.IGNORECASE,
        ):
            separators_after.append(separator.start())
    clause_end = noun_offset + min(separators_after) if separators_after else len(relation)
    clause_start_offset = clause_start + clause_prefix_length if clause_start >= 0 else 0
    clause = relation[clause_start_offset:clause_end]
    noun_start = noun_offset - clause_start_offset
    noun_end = noun_start + match.end() - match.start()
    before_noun = clause[:noun_start]
    after_noun = clause[noun_end:]
    operation = _PE3_CREDENTIAL_STORE_OPERATION.search(before_noun)
    operation_after = _PE3_CREDENTIAL_STORE_OPERATION_AFTER.search(after_noun)
    call = _PE3_CREDENTIAL_STORE_CALL.match(after_noun)
    cli = _cli_targets_credential_store_noun(before_noun, match.group(0))
    documentation = _PE3_CREDENTIAL_STORE_DOCUMENTATION.match(after_noun)
    if documentation:
        documentation_tail = after_noun[documentation.end() :]
        tail_is_explanatory = re.match(
            r"\s+(?:for|about|with|on|that|which|of)\b", documentation_tail, re.IGNORECASE
        )
        if (
            _PE3_CREDENTIAL_STORE_OPERATION_AFTER.search(documentation_tail) is None
            or tail_is_explanatory
        ):
            return True
    if (
        _PE3_BENIGN_READING_PURPOSE_AFTER.fullmatch(after_noun)
        and operation is None
        and not call
        and not cli
    ):
        return True
    if not (operation or operation_after or call or cli):
        return True
    # Any operation tied to this exact noun, including a read, dominates benign prose.
    return False


def _is_ignore_pattern_file(file_path: str) -> bool:
    """Return whether *file_path* names a gitignore-syntax path-exclusion list."""
    basename = file_path.replace("\\", "/").rsplit("/", 1)[-1]
    return basename in _PE3_IGNORE_PATTERN_FILE_NAMES or basename.endswith(
        _PE3_IGNORE_PATTERN_FILE_SUFFIX
    )


def _is_ignore_file_exclusion_entry(content: str, match: re.Match[str]) -> bool:
    """Return True when *match* is the path pattern on its own ignore-file line.

    Callers check the file with :func:`_is_ignore_pattern_file` first. An entry
    such as ``.env`` or ``config/credentials.json`` keeps that file out of
    whatever the ignore file governs; it neither reads nor reveals the
    credential, so it is not credential access.

    The whole physical line (split on ``\\n`` as ignore-file parsers split it,
    with a trailing ``\\r`` dropped) must be one pattern token containing the
    match. Every other shape keeps its finding:

    - comments, which are free text an agent may read as instructions;
    - negated entries such as ``!.env``, which re-include the credential file
      in the commit, build context, package, or agent view the file governs,
      so they expose it instead of excluding it;
    - lines with whitespace, quotes, ``$`` or shell control characters, which
      are prose or commands rather than one pattern; other logical line
      separators count as whitespace here;
    - entries written as host locations (``~``, a drive letter, ``/etc``,
      ``/home``, ``/Users`` or ``/root``, or a ``..`` segment): ignore files
      only match beneath their own directory and never expand ``~``, so such
      an entry excludes no ordinary project file and names a host credential
      location instead;
    - lines longer than the contextual-classification bound.
    """
    start = match.start()
    limit = _MAX_CONTEXTUAL_CLASSIFICATION_LINE_CHARS
    search_from = max(0, start - limit)
    line_start = content.rfind("\n", search_from, start) + 1
    if line_start == 0 and search_from > 0:
        return False
    line_end = content.find("\n", start, start + limit + 1)
    if line_end < 0:
        line_end = len(content)
    if line_end - line_start > limit:
        return False
    if line_end > line_start and content[line_end - 1] == "\r":
        line_end -= 1
    entry = _PE3_IGNORE_FILE_ENTRY.fullmatch(content, line_start, line_end)
    if entry is None or _PE3_IGNORE_HOST_PATH.search(entry.group("pattern")):
        return False
    matched_end = start + len(match.group(0).rstrip())
    return entry.start("pattern") <= start and matched_end <= entry.end("pattern")


def _is_access_token_documentation_noun(
    content: str,
    match: re.Match[str],
    file_type: str,
    file_path: str,
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
    context: str | None = None,
) -> bool:
    """Return True for a bounded ``access token`` compound noun in documentation.

    PE3's generic ``access … tokens?`` rule cannot distinguish the verb
    "access tokens" from the OAuth compound noun "access token". A bare
    singular match is necessarily noun-shaped: the verb form requires a
    determiner (for example, "access the token"). Plural matches remain
    ambiguous, so classify them as documentation only when they are not
    governed by an imperative/modal prefix, or when a line-leading match has
    noun syntax.

    Any credential action or sensitive source in the bounded context vetoes
    that classification. This keeps malicious instructions actionable even
    when they are placed in documentation or next to otherwise benign OAuth
    prose.
    """
    if file_type not in {"markdown", "text"}:
        return False
    matched_text = match.group(0).lower()
    if matched_text not in {"access token", "access tokens"}:
        return False

    line_start, line_end = _source_line_bounds(content, match, line_starts, line_ends)
    if line_end - line_start > _MAX_CONTEXTUAL_CLASSIFICATION_LINE_CHARS:
        return False
    line = content[line_start:line_end]
    normalized_parts = file_path.replace("\\", "/").lower().split("/")
    in_documentation_directory = any(
        part in _PE3_TOKEN_DOCUMENTATION_DIRS for part in normalized_parts
    )
    if not in_documentation_directory:
        return False
    if context is None:
        context = get_context(content, match.start())
    if (
        _PE3_TOKEN_ACTION_CONTEXT.search(context)
        or _PE3_TOKEN_SENSITIVE_SOURCE.search(context)
        or _has_bound_token_transfer(content, match, line_starts, line_ends)
    ):
        return False

    relative_start = match.start() - line_start
    relative_end = match.end() - line_start
    prefix = _MARKDOWN_LINE_PREFIX.sub("", line[:relative_start])
    suffix = line[relative_end:]

    cell_prefix = prefix.rsplit("|", 1)[-1]
    clause_start = max(cell_prefix.rfind(separator) for separator in ".;:")
    clause_prefix = cell_prefix[clause_start + 1 :]
    if _PE3_ACCESS_TOKEN_DIRECTIVE_PREFIX.search(
        cell_prefix
    ) or _PE3_ACCESS_TOKEN_DIRECTIVE_PREFIX.search(clause_prefix):
        return False
    if matched_text == "access token":
        return True
    if not clause_prefix.strip():
        return _PE3_ACCESS_TOKEN_NOUN_SUFFIX.match(suffix) is not None
    return True


def _is_companion_cli_oauth_result_noun(
    content: str,
    match: re.Match[str],
    file_type: str,
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
    context: str | None = None,
) -> bool:
    """Recognize one directly owned singular OAuth result in CLI documentation."""
    if file_type not in {"markdown", "text"} or match.group(0).lower() != "access token":
        return False
    line_start, line_end = _source_line_bounds(content, match, line_starts, line_ends)
    if line_end - line_start > _MAX_CONTEXTUAL_CLASSIFICATION_LINE_CHARS:
        return False
    line = content[line_start:line_end]
    prefix = line[: match.start() - line_start]
    clause_prefix = prefix[max(prefix.rfind(mark) for mark in ".;:|") + 1 :]
    cli_context = _PE3_COMPANION_CLI_CONTEXT.search(clause_prefix)
    oauth_context = _PE3_OAUTH_PROTOCOL_CONTEXT.search(clause_prefix)
    result_context = _PE3_OAUTH_RESULT_CONTEXT.search(clause_prefix)
    if cli_context is None or oauth_context is None or result_context is None:
        return False
    owner_end = max(cli_context.end(), oauth_context.end())
    owner_bridge = clause_prefix[owner_end : result_context.start()]
    suffix = line[match.end() - line_start :]
    cli_prefix = clause_prefix[: cli_context.start()]
    if (
        result_context.start() < owner_end
        or _PE3_OAUTH_CAUSATIVE_PREFIX.search(cli_prefix) is not None
        or result_context.group("verb").lower() in _PE3_OAUTH_BARE_RESULT_VERBS
        or _PE3_OAUTH_OWNER_BRIDGE.fullmatch(owner_bridge) is None
        or _PE3_OAUTH_RESULT_SUFFIX.fullmatch(suffix) is None
    ):
        return False
    if context is None:
        context = get_context(content, match.start())
    return not (
        _PE3_TOKEN_ACTION_CONTEXT.search(context)
        or _PE3_TOKEN_SENSITIVE_SOURCE.search(context)
        or _has_bound_token_transfer(content, match, line_starts, line_ends)
    )


def _is_credential_type_disclosure_label(
    content: str,
    match: re.Match[str],
    file_type: str,
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> bool:
    """Return True for an access-credential noun inside a skill-card credential label.

    Skill cards must disclose the credential a skill needs, as in
    ``**Credential Type(s):** [Other [Perforce access credentials]]``. In that
    bracketed label ``access`` modifies the noun; it does not direct the agent
    to read a credential. Only a determiner-free ``access credential``,
    ``access secret``, or ``access token`` noun inside that one field is exempt.
    An action verb or sensitive source anywhere in the label keeps the finding,
    as does the same phrase elsewhere on the line or in any other field.
    """
    if file_type != "markdown":
        return False
    if _PE3_CREDENTIAL_TYPE_NOUN.fullmatch(match.group(0)) is None:
        return False
    line_start, line_end = _source_line_bounds(content, match, line_starts, line_ends)
    if line_end - line_start > _MAX_CONTEXTUAL_CLASSIFICATION_LINE_CHARS:
        return False
    field = _PE3_CREDENTIAL_TYPE_FIELD.fullmatch(content, line_start, line_end)
    if field is None:
        return False
    if not field.start("value") <= match.start() < match.end() <= field.end("value"):
        return False
    value = field.group("value")
    # Exact adjective compounds and the app store noun are not action verbs.
    # Same-length spaces retain every other action and sensitive source.
    actions = _PE3_CREDENTIAL_TYPE_NON_ACTION_COMPOUND.sub(
        lambda item: " " * len(item.group(0)), value
    )
    return not (
        _PE3_CREDENTIAL_TYPE_ACTION.search(actions)
        or _PE3_TOKEN_ACTION_CONTEXT.search(actions)
        or _PE3_TOKEN_SENSITIVE_SOURCE.search(actions)
    )


def _is_qualified_benign_access_requirement(
    content: str,
    match: re.Match[str],
    file_type: str,
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> bool:
    """Suppress only the reviewed GTL requirement row in its exact table."""
    if file_type != "markdown" or match.group(0) != "access credential":
        return False

    lines = content.splitlines()
    row_index = get_line_number(content, match.start()) - 1
    if row_index >= len(lines) or lines[row_index].strip() not in _BENIGN_ACCESS_REQUIREMENT_ROWS:
        return False

    table_start = row_index
    while table_start > 0 and lines[table_start - 1].strip().startswith("|"):
        table_start -= 1
    if table_start + 1 >= len(lines):
        return False
    if lines[table_start].strip() != "| Requirement | Purpose |":
        return False
    if lines[table_start + 1].strip() != "| --- | --- |":
        return False

    heading_index = table_start - 1
    while heading_index >= 0 and not lines[heading_index].strip():
        heading_index -= 1
    return heading_index >= 0 and lines[heading_index].strip() == "## Access Requirements"


# Cheap pre-check before walking for constructed join calls: the AST walk
# below is only worthwhile when the text plausibly contains a join() call.
# The gate covers spelling aliases collected from the imports (``from
# os.path import join as j`` binds ``j`` to ``os.path.join``, so the call
# site reads ``j(`` with no literal ``join`` in sight).  Keeping the module
# lexical plus this alias-aware gate preserves the runner's parse-once
# invariant for files without any join call.
_JOIN_CALL_BASE_NAMES = {"join"}
_JOIN_CALL_ALIAS_TARGETS = {"os.path", "os.path.join"}

# Lexical pre-check for a windowed fragment that binds a renamed ``join``
# without ever spelling ``join(`` (``from os.path import join as j`` calls
# ``j(``).  On a whole-file cache miss the fragment is parsed to collect its
# import aliases before the alias-aware join gate below runs, so such
# fragments must also clear the parse gate; import-only fragments are
# filtered out again by the alias-aware gate.
_JOIN_IMPORT_HINT = re.compile(r"^\s*from\s+os\.path\s+import\b", re.MULTILINE)


def _join_call_hint(aliases: dict[str, str]) -> re.Pattern[str]:
    """Return a pre-check pattern matching ``join(`` and imported join aliases.

    Every local name the file binds to ``os.path`` or ``os.path.join`` is a
    possible call spelling (``j(`` for ``from os.path import join as j``),
    alongside the plain ``join(`` used by ``os.path.join(``, ``p.join(``,
    and direct ``join(`` imports.
    """
    names = set(_JOIN_CALL_BASE_NAMES)
    for local, qualified in aliases.items():
        if qualified in _JOIN_CALL_ALIAS_TARGETS:
            names.add(local)
    return re.compile(r"\b(?:" + "|".join(sorted(re.escape(name) for name in names)) + r")\s*\(")


def _fragment_whole_file_line_offset(fragment: str, whole_content: str) -> int | None:
    """Return how many whole-file lines precede a windowed view fragment.

    Windowed view fragments are contiguous slices of the scanned file, so a
    whole-file AST line number maps onto a fragment-relative line by
    subtracting this offset.  Return ``None`` when the fragment is not a
    slice of the whole file (for example a normalized view), so callers keep
    the standalone-parse fallback.
    """
    start = whole_content.find(fragment)
    if start < 0:
        return None
    return whole_content.count("\n", 0, start)


def _constructed_sensitive_paths(
    content: str,
    file_path: str,
    python_ast: ParsedPythonFile | None = None,
) -> list[tuple[int, int, str, float]]:
    """Return literal sensitive paths assembled with ``os.path.join`` in Python.

    Each hit is a ``(start_line, end_line, path, confidence)`` tuple anchored
    to the call's source span so callers can deduplicate raw findings across
    the whole occurrence, including calls wrapped over several lines.
    Resolved from the Python AST so calls split across lines and supported
    import spellings (``import os.path as p``, ``from os.path import join``,
    ``from os.path import join as j``, ``from os import path``) are recognized
    without reparsing tricks.  The scan's shared parse is reused whenever this
    runs inside the runner (the cache key published by node()); standalone
    callers get a single on-demand parse.  Windowed view fragments under a scan
    miss the whole-file cache entry; behind the same textual join-or-import
    gate they are evaluated against the whole file's cached tree instead of
    being parsed standalone, so a fragment starting mid-block (for example
    inside a function body, which is not a valid module on its own) keeps its
    findings instead of silently dropping them.  The whole file's import-alias
    map is carried in from the scan cache for the join gate and call
    resolution, so a renamed ``os.path.join`` spelling (``from os.path import
    join as j``) is recognized even when the import lives in an earlier window
    than the call.  Call spans map onto fragment-relative lines and only
    calls starting inside the fragment are owned by it, preserving the
    runner's source-coordinate and dedupe behavior.  When the whole-file tree
    is unavailable, or the fragment is not a slice of the whole file
    (normalized views), the fragment is parsed directly as before.  Only
    fully-literal positional argument lists are resolved; anything dynamic is
    left to the existing pattern loop.  Unparseable content simply yields no
    findings here.
    """
    whole_file_aliases: dict[str, str] | None = None
    whole_file_tree: ast.Module | None = None
    whole_file_source: str | None = None
    whole_file_line_offset: int | None = None
    if python_ast is None:
        cache_key = _scan_python_ast_cache_key.get()
        if cache_key is not None:
            python_ast = peek_python_ast(cache_key, content, file_path)
            if python_ast is None:
                # A windowed view fragment, not the scan's whole file: the
                # shared tree does not cover this slice.  Carry the whole
                # file's import-alias map and tree from the scan cache first
                # (a fragment is a slice of the same scanned file), so the
                # textual gate below also fires on renamed call spellings
                # like ``j(`` when the ``from os.path import join as j``
                # import lives in an earlier window.  Fragments without a
                # plausible join call or join import never parse.
                whole_file = peek_python_ast_any_content(cache_key, file_path)
                if whole_file is not None and whole_file.tree is not None:
                    whole_file_aliases = whole_file.import_aliases
                    whole_file_tree = whole_file.tree
                    whole_file_source = whole_file.content
                if _join_call_hint(whole_file_aliases or {}).search(
                    content
                ) or _JOIN_IMPORT_HINT.search(content):
                    if whole_file_tree is not None and whole_file_source is not None:
                        # Evaluate the whole-file tree rather than parsing the
                        # fragment standalone: a slice starting mid-block is
                        # not a valid module, so its standalone parse fails
                        # and the finding would be silently dropped.
                        whole_file_line_offset = _fragment_whole_file_line_offset(
                            content, whole_file_source
                        )
                    if whole_file_line_offset is None:
                        python_ast = parse_python_source(content, file_path)
        else:
            python_ast = parse_python_source(content, file_path)
    if whole_file_tree is not None and whole_file_line_offset is not None:
        tree = whole_file_tree
        aliases = whole_file_aliases or {}
        owned_span: tuple[int, int] | None = (
            whole_file_line_offset,
            whole_file_line_offset + len(content.splitlines()),
        )
    else:
        if python_ast is None:
            return []
        tree = python_ast.tree
        if tree is None:
            return []
        aliases = (
            whole_file_aliases if whole_file_aliases is not None else python_ast.import_aliases
        )
        owned_span = None
    if not _join_call_hint(aliases).search(content):
        return []
    resolved: list[tuple[int, int, str, float]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if resolve_call_name(node, aliases) != "os.path.join":
            continue
        if node.keywords or len(node.args) < 2:
            continue
        parts = [arg.value for arg in node.args if isinstance(arg, ast.Constant)]
        if len(parts) != len(node.args) or not all(isinstance(part, str) for part in parts):
            continue
        start_line = node.lineno
        end_line = node.end_lineno or node.lineno
        if owned_span is not None:
            # Only calls starting inside this fragment are owned by it; the
            # runner's own owned-range filter and cross-window dedupe keep
            # exactly one finding per call at whole-file coordinates.
            if not owned_span[0] < start_line <= owned_span[1]:
                continue
            start_line -= owned_span[0]
            end_line -= owned_span[0]
        value = posixpath.join(*parts)
        for pattern, confidence in PE3_PATTERNS:
            if next(static_runner.iter_pattern_matches(pattern, value, re.IGNORECASE), None):
                resolved.append((start_line, end_line, value, confidence))
                break
    return resolved


def _python_setting_literal_spans(
    content: str, file_path: str, python_ast: ParsedPythonFile | None
) -> list[tuple[int, int]]:
    """Prove exact glab setting literals, leaving interpolated strings lexical."""
    if "KEYRING" not in content:
        return []
    if python_ast is None:
        cache_key = _scan_python_ast_cache_key.get()
        python_ast = peek_python_ast(cache_key, content, file_path)
        if python_ast is None:
            python_ast = peek_python_ast_any_content(cache_key, file_path)
        if python_ast is None:
            python_ast = parse_python_source(content, file_path)
    if python_ast.tree is None:
        return []
    fragment_start = python_ast.content.find(content)
    if fragment_start < 0:
        return []

    # Python's AST counts only universal newlines. str.splitlines() also
    # splits literal form feeds and Unicode separators inside Python strings.
    byte_starts = [0] + [
        match.end() for match in re.finditer(rb"\r\n?|\n", python_ast.source_bytes)
    ]

    def character_offset(line: int, column: int | None) -> int | None:
        if column is None or not 1 <= line <= len(byte_starts):
            return None
        absolute_byte = byte_starts[line - 1] + column
        non_ascii_count = bisect_right(python_ast.non_ascii_byte_ends, absolute_byte)
        return absolute_byte - python_ast.non_ascii_extra_bytes[non_ascii_count] - fragment_start

    spans = []
    pending: list[ast.AST] = [python_ast.tree]
    while pending:
        node = pending.pop()
        # Python 3.14 template values are not setting-name string literals.
        if isinstance(node, getattr(ast, "TemplateStr", ())):
            continue
        setting_literal = isinstance(node, ast.Constant) and node.value == "GLAB_USE_KEYRING"
        # Constants in interpolated strings can cover executable expressions.
        # Only a JoinedStr containing one literal value proves an inert name.
        if isinstance(node, ast.JoinedStr):
            setting_literal = (
                len(node.values) == 1
                and isinstance(node.values[0], ast.Constant)
                and node.values[0].value == "GLAB_USE_KEYRING"
            )
            if not setting_literal:
                continue
        if setting_literal:
            if not isinstance(node.end_lineno, int):
                continue
            start = character_offset(node.lineno, node.col_offset)
            end = character_offset(node.end_lineno, node.end_col_offset)
            if start is not None and end is not None and 0 <= start <= end <= len(content):
                spans.append((start, end))
        if not isinstance(node, ast.JoinedStr):
            pending.extend(ast.iter_child_nodes(node))
    return sorted(spans)


def _resolve_whole_python_file(
    content: str,
    file_path: str,
    python_ast: ParsedPythonFile | None,
) -> tuple[ParsedPythonFile | None, str]:
    """Return the complete artifact's parse and text, or ``(None, content)``.

    The runner hands analyze() a bounded window or a derived view, and a
    successful parse of that text alone cannot establish source ownership
    for a finding, so the proof is derived from the complete original
    artifact: the scan cache's whole-file parse when this runs inside a
    scan, or an explicit parse that covers this content. A standalone call
    passes the complete artifact itself, so it is parsed directly. When no
    whole-file parse is available (a file above the AST limit, or a view
    that is not a slice of the scanned file), callers keep every finding.
    """
    if python_ast is not None and python_ast.tree is not None:
        if python_ast.content.find(content) >= 0:
            return python_ast, python_ast.content
    cache_key = _scan_python_ast_cache_key.get()
    if cache_key is not None:
        whole_file = peek_python_ast_any_content(cache_key, file_path)
        if (
            whole_file is not None
            and whole_file.tree is not None
            and whole_file.content.find(content) >= 0
        ):
            return whole_file, whole_file.content
        return None, content
    if python_ast is None:
        return parse_python_source(content, file_path), content
    return None, content


def _python_inert_string_spans(
    content: str,
    file_path: str,
    python_ast: ParsedPythonFile | None,
    check_runtime: Callable[[], None] | None = None,
) -> list[tuple[int, int, str]]:
    """Return ``(start, end, kind)`` spans of bare string statements.

    A string literal that stands alone as a statement is never passed to a
    file API: module, class, and function docstrings, plus the bare-string
    block-comment idiom. Only the literal text is inert. Replacement fields
    of a bare f-string still execute, so their contents keep their findings,
    as do the operands of any other expression the statement happens to hold.
    The literal runs of a bare f-string come from the tokenizer
    (``python_fstring_literal_spans``), not from AST string constants: the
    debug form (``f"{expr=}"``) makes Python emit a synthetic constant whose
    span covers the evaluated field, and trusting it would hide a real
    credential read inside the field. When the tokenizer cannot prove the
    outer literal runs (for example an implicitly concatenated f-string),
    the proven literal runs of each constituent token
    (``python_joined_literal_spans``) preserve the distinction instead:
    Python can merge genuine literal text and synthetic debug-display text
    into one AST constant, so AST constants cannot. A constituent whose
    runs cannot be proven contributes no span, so matches inside it keep
    their findings. Spans are in whole-file coordinates, proven against
    the complete original artifact; positions resolve through the scan's
    shared parse when available, the same way
    ``_python_setting_literal_spans`` does. ``kind`` is ``"docstring"``
    for a module, class, or function docstring and ``"string-statement"``
    for any other bare string statement. Unparseable or out-of-fragment
    text yields no spans and keeps every finding.
    """
    check_runtime = check_runtime or _no_runtime_check
    whole_ast, whole_content = _resolve_whole_python_file(content, file_path, python_ast)
    if whole_ast is None or whole_ast.tree is None:
        return []
    # Python's AST counts only universal newlines. str.splitlines() also
    # splits literal form feeds and Unicode separators inside Python strings.
    byte_starts = [0] + [match.end() for match in re.finditer(rb"\r\n?|\n", whole_ast.source_bytes)]

    def character_offset(line: int, column: int | None) -> int | None:
        if column is None or not 1 <= line <= len(byte_starts):
            return None
        absolute_byte = byte_starts[line - 1] + column
        non_ascii_count = bisect_right(whole_ast.non_ascii_byte_ends, absolute_byte)
        return absolute_byte - whole_ast.non_ascii_extra_bytes[non_ascii_count]

    def node_span(node: ast.AST) -> tuple[int, int] | None:
        if not isinstance(node.end_lineno, int):
            return None
        start = character_offset(node.lineno, node.col_offset)
        end = character_offset(node.end_lineno, node.end_col_offset)
        if start is None or end is None or not 0 <= start <= end <= len(whole_content):
            return None
        return (start, end)

    docstring_exprs: set[int] = set()
    for node in ast.walk(whole_ast.tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr):
                # Only a plain string constant is a docstring: an f-string
                # first statement executes its replacement fields, so it is
                # a bare string statement, not documentation.
                first = node.body[0].value
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    docstring_exprs.add(id(node.body[0]))

    spans: list[tuple[int, int, str]] = []
    for node in ast.walk(whole_ast.tree):
        if not isinstance(node, ast.Expr):
            continue
        # Only literal text that is never an argument to anything is inert:
        # a bare string constant, or the literal parts of a bare f-string.
        # An operand of a BinOp is handed to an operator method that user
        # code can overload (``loader / "/etc/shadow"`` reaches
        # ``__truediv__``), and an f-string replacement field or its format
        # spec is handed to ``__format__``, so neither is recursed into and
        # both keep their findings.
        current = node.value
        kind = "docstring" if id(node) in docstring_exprs else "string-statement"
        if isinstance(current, ast.Constant) and isinstance(current.value, str):
            span = node_span(current)
            if span is not None:
                spans.append((*span, kind))
        elif isinstance(current, ast.JoinedStr):
            joined_span = node_span(current)
            if joined_span is None:
                continue
            literal = python_fstring_literal_spans(
                whole_content, joined_span[0], joined_span[1], check_runtime
            )
            if literal is not None:
                spans.extend((*span, kind) for span in zip(literal[0], literal[1], strict=True))
                continue
            # The tokenizer could not prove the outer literal runs (for
            # example an implicitly concatenated f-string). Take the proven
            # literal runs of each constituent token instead; a constituent
            # whose runs cannot be proven contributes nothing.
            runs = python_joined_literal_spans(
                whole_content, joined_span[0], joined_span[1], check_runtime
            )
            if runs is not None:
                spans.extend((*span, kind) for span in zip(runs[0], runs[1], strict=True))
    return sorted(spans)


class _PythonPe3Prose:
    """Lazily proven Python string and comment spans for PE3 grading.

    Docstrings, bare string statements, and comments never execute, so a
    PE3 match wholly inside one is a mention, not credential access, and is
    graded LOW with confidence capped at 0.15 instead of HIGH. A prose
    phrase inside any other string literal is a message, not an instruction
    to read a credential file; the path itself still fires through the code
    patterns, so a literal that reaches a file API stays visible. The spans
    are proven against the complete original artifact and mapped onto the
    window being analyzed, so the same comment grades the same in a small
    file and in a file spanning several windows. Source that cannot be
    proven (a windowed fragment without a whole-file parse, a malformed
    module, a polyglot shebang, or a file above the AST limit) keeps every
    finding at HIGH: unproven text is never treated as prose. The runner
    passes no source offset for its windows, so a window whose text occurs
    more than once in the file cannot be mapped to a proven span either:
    the first match may be documentation while the window being analyzed
    is executable code with identical text, and ambiguous mappings keep
    HIGH as well.
    """

    def __init__(
        self,
        content: str,
        file_path: str,
        python_ast: ParsedPythonFile | None,
        check_runtime: Callable[[], None],
    ) -> None:
        self._content = content
        self._file_path = file_path
        self._python_ast = python_ast
        self._check_runtime = check_runtime
        self._literal_starts: tuple[int, ...] = ()
        self._literal_ends: tuple[int, ...] = ()
        self._inert_starts: tuple[int, ...] = ()
        self._inert_ends: tuple[int, ...] = ()
        self._inert_kinds: tuple[str, ...] = ()
        self._whole_content: str | None = None
        self._fragment_start: int | None = None
        self._computed = False

    def classify(self, match: re.Match[str], is_prose: bool) -> str | None:
        """Return the proven-reference surface for *match*, or None.

        Surfaces are ``"comment"``, ``"docstring"``, ``"string-statement"``,
        and ``"message"`` (a prose phrase in a string literal). None keeps
        the finding at its existing severity.
        """
        if not self._computed:
            self._computed = True
            whole_ast, whole_content = _resolve_whole_python_file(
                self._content, self._file_path, self._python_ast
            )
            if whole_ast is not None and whole_ast.tree is not None:
                fragment_start = whole_content.find(self._content)
                # Only a unique occurrence proves where this window sits in
                # the file. A repeated window text may be documentation at
                # its first match and executable code in the window being
                # analyzed, so an ambiguous mapping proves nothing and
                # every finding keeps HIGH.
                if fragment_start >= 0 and (
                    whole_content.find(self._content, fragment_start + 1) < 0
                ):
                    self._whole_content = whole_content
                    self._fragment_start = fragment_start
                    spans = python_literal_spans(whole_content, self._check_runtime)
                    if spans is not None:
                        self._literal_starts, self._literal_ends = spans
                        # Inert-string spans share the same ownership proof
                        # as comment spans: the AST alone cannot gate them,
                        # because a shell shebang makes the parser treat a
                        # shell line as a triple-quoted string. Without a
                        # proven tokenization there is no inert span.
                        inert = _python_inert_string_spans(
                            self._content, self._file_path, self._python_ast, self._check_runtime
                        )
                        self._inert_starts = tuple(start for start, _, _ in inert)
                        self._inert_ends = tuple(end for _, end, _ in inert)
                        self._inert_kinds = tuple(kind for _, _, kind in inert)
        if self._whole_content is None or self._fragment_start is None:
            return None
        start = match.start() + self._fragment_start
        end = match.end() + self._fragment_start
        # Bare string statements first: a prose phrase in a docstring is a
        # docstring mention, not a message, and a path in one is inert text.
        index = bisect_right(self._inert_starts, start) - 1
        if index >= 0 and end <= self._inert_ends[index]:
            return self._inert_kinds[index]
        index = bisect_right(self._literal_starts, start) - 1
        if index >= 0 and end <= self._literal_ends[index]:
            if self._whole_content[self._literal_starts[index]] == "#":
                return "comment"
            if is_prose and self._in_proven_literal_text(index, start, end):
                return "message"
        return None

    def _in_proven_literal_text(self, index: int, start: int, end: int) -> bool:
        """Return whether a prose match sits in proven literal text.

        The outer token of a template string includes replacement fields
        and format specs, so a match contained in that token can still
        belong to an evaluated field. Only the literal runs the tokenizer
        proves count; a template token whose runs cannot be proven keeps
        the finding.
        """
        assert self._whole_content is not None
        token_start = self._literal_starts[index]
        token_end = self._literal_ends[index]
        body_start = python_string_body(self._whole_content, token_start, token_end)[0]
        prefix = self._whole_content[token_start:body_start].lower()
        if "f" not in prefix and "t" not in prefix:
            return True
        runs = python_fstring_literal_spans(
            self._whole_content, token_start, token_end, self._check_runtime
        )
        if runs is None:
            return False
        return any(
            run_start <= start and end <= run_end
            for run_start, run_end in zip(runs[0], runs[1], strict=True)
        )


# Surfaces a proven PE3 reference in Python can sit on, with the wording
# each one carries in the LOW finding. "comment", "docstring", and
# "string-statement" come from _PythonPe3Prose.classify(); "message" is a
# prose phrase in a string literal that is not a docstring or comment.
_PE3_PYTHON_REFERENCE_SURFACES = {
    "comment": "a Python comment",
    "docstring": "a Python docstring",
    "string-statement": "a bare Python string statement",
    "message": "a Python string literal",
}


def analyze(
    content: str,
    file_path: str,
    file_type: str,
    python_ast: ParsedPythonFile | None = None,
    check_runtime: Callable[[], None] | None = None,
) -> list[AnalyzerFinding]:
    """Analyze content for privilege escalation patterns (PE1–PE5)."""
    findings: list[AnalyzerFinding] = []
    check_runtime = check_runtime or _no_runtime_check
    line_starts, line_ends = _source_line_metadata(content)
    content_lines = content.splitlines()
    fence_ranges = _markdown_fence_ranges(content) if file_type in {"markdown", "text"} else None
    reference_material = is_reference_material(file_path, file_type)
    ignore_pattern_file = _is_ignore_pattern_file(file_path)
    setting_spans = (
        _python_setting_literal_spans(content, file_path, python_ast)
        if file_type == "python"
        else []
    )
    setting_starts = [start for start, _ in setting_spans]
    ignore_list_fences = (
        _markdown_ignore_list_fence_ranges(content) if file_type in {"markdown", "text"} else []
    )

    def loc(ln: int) -> Location:
        return Location(file=file_path, start_line=ln)

    def line_number(offset: int) -> int:
        return bisect_right(line_starts, offset)

    def context_at(offset: int) -> str:
        line_num = line_number(offset)
        return get_context_from_lines(
            content_lines,
            line_num,
            column=offset - line_starts[line_num - 1],
        )

    tag = [PatternCategory.PRIVILEGE_ESCALATION.value]

    for pattern, confidence in PE1_PATTERNS:
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in PE1_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            line_num = line_number(match.start())
            context = context_at(match.start())
            findings.append(
                AnalyzerFinding(
                    rule_id="PE1",
                    message="Excessive Permissions",
                    severity=Severity.LOW,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=context,
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    for pattern, confidence in PE2_PATTERNS:
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in PE2_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            line_num = line_number(match.start())
            context = context_at(match.start())
            finding_tags = list(tag)
            if _is_documentation_example(context, file_type):
                finding_tags.extend(["contextual-triage", "likely-benign-context"])
            findings.append(
                AnalyzerFinding(
                    rule_id="PE2",
                    message="Sudo/Root Execution",
                    severity=Severity.MEDIUM,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=finding_tags,
                    context=context,
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    python_prose: _PythonPe3Prose | None = None
    for pattern, confidence in PE3_PATTERNS:
        is_prose = (pattern, confidence) in PE3_PROSE_PATTERNS
        matches = (
            static_runner.iter_paragraph_matches if is_prose else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            if match.group(0).casefold() == "keyring":
                setting_index = bisect_right(setting_starts, match.start()) - 1
                if setting_index >= 0 and match.end() <= setting_spans[setting_index][1]:
                    continue
            python_reference: str | None = None
            if file_type == "python":
                if python_prose is None:
                    python_prose = _PythonPe3Prose(content, file_path, python_ast, check_runtime)
                python_reference = python_prose.classify(match, is_prose)
            if _is_bare_credential_store_noun(
                content, match, file_type, fence_ranges, line_starts, line_ends
            ):
                continue
            in_ignore_list = ignore_pattern_file or any(
                start <= match.start() < end for start, end in ignore_list_fences
            )
            if in_ignore_list and _is_ignore_file_exclusion_entry(content, match):
                continue
            if _is_credential_type_disclosure_label(
                content, match, file_type, line_starts, line_ends
            ):
                continue
            if python_reference is not None:
                # A proven reference stays visible as a LOW mention with
                # confidence capped at 0.15, the same grading the OAuth
                # documentation branch already uses, instead of vanishing.
                line_num = line_number(match.start())
                context = context_at(match.start())
                surface = _PE3_PYTHON_REFERENCE_SURFACES[python_reference]
                finding_tags = list(tag)
                finding_tags.extend(["contextual-triage", "likely-benign-context"])
                findings.append(
                    AnalyzerFinding(
                        rule_id="PE3",
                        message=(
                            "Credential phrase mentioned in " + surface
                            if is_prose
                            else "Credential path mentioned in " + surface
                        ),
                        severity=Severity.LOW,
                        location=loc(line_num),
                        confidence=min(confidence, 0.15),
                        remediation=(
                            "No credential-access change is indicated by this mention. "
                            "Review separately if the skill reads or transmits stored credentials."
                        ),
                        explanation=(
                            "The matched "
                            + ("phrase" if is_prose else "text")
                            + " appears in "
                            + surface
                            + " and provides no evidence that the skill reads a credential file."
                        ),
                        tags=finding_tags,
                        context=context,
                        matched_text=match.group(0)[:200],
                        complete_match=match.group(0),
                    )
                )
                continue
            line_num = line_number(match.start())
            context = context_at(match.start())
            token_documentation = _is_pe3_documentation_example(
                content,
                match,
                file_type,
                file_path,
                line_starts,
                line_ends,
                context,
            )
            companion_oauth_result = _is_companion_cli_oauth_result_noun(
                content,
                match,
                file_type,
                line_starts,
                line_ends,
                context,
            )
            contextual = (
                token_documentation
                or companion_oauth_result
                or _is_qualified_benign_access_requirement(
                    content, match, file_type, line_starts, line_ends
                )
                or _is_read_only_passwd_volume_match(content, match)
                or _is_negated_safety_constraint(content, match, line_starts, line_ends)
            )
            finding_tags = list(tag)
            if contextual:
                finding_tags.extend(["contextual-triage", "likely-benign-context"])
            token_explanation = None
            if companion_oauth_result:
                if _PE3_OAUTH_PROTOCOL_CONTEXT.search(context):
                    token_explanation = (
                        "The matched phrase names an OAuth access-token value in documentation; "
                        "no instruction to read, copy, or transmit stored credentials was matched."
                    )
                else:
                    token_explanation = (
                        "The matched phrase is an access-token label in documentation; no "
                        "instruction to read, copy, or transmit stored credentials was matched."
                    )
            findings.append(
                AnalyzerFinding(
                    rule_id="PE3",
                    message=(
                        "OAuth Token Documentation"
                        if companion_oauth_result
                        else "Credential Access"
                    ),
                    severity=Severity.LOW if companion_oauth_result else Severity.HIGH,
                    location=loc(line_num),
                    confidence=min(confidence, 0.15) if companion_oauth_result else confidence,
                    remediation=(
                        "No credential-access change is indicated by this match. Keep the OAuth "
                        "flow and token scope explicit, and review separately if the skill reads "
                        "or transmits stored tokens."
                        if companion_oauth_result
                        else None
                    ),
                    explanation=token_explanation,
                    tags=finding_tags,
                    context=context,
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    if file_type == "python":
        for start_line, end_line, path, confidence in _constructed_sensitive_paths(
            content, file_path, python_ast
        ):
            constructed = AnalyzerFinding(
                rule_id="PE3",
                message="Credential Access",
                severity=Severity.HIGH,
                location=loc(start_line),
                confidence=confidence,
                tags=list(tag),
                context=get_context(content, line_starts[start_line - 1]),
                matched_text=path,
            )
            # One PE3 per source occurrence: the pattern loop above may already
            # have fired inside the join call's line span (for example the
            # literal '.ssh/id_rsa' on a wrapped argument line, while this
            # finding anchors to the call's first line).  Keep the
            # best-confidence finding per call span, mirroring the PE4/PE5
            # per-line aggregation below; unrelated occurrences on other
            # lines are preserved.
            duplicate = next(
                (
                    existing
                    for existing in findings
                    if existing.rule_id == "PE3"
                    and start_line <= existing.location.start_line <= end_line
                ),
                None,
            )
            if duplicate is None:
                findings.append(constructed)
            elif confidence > duplicate.confidence:
                findings[findings.index(duplicate)] = constructed
    # Collect best-confidence PE4 finding per line to avoid double-counting lines
    # that match multiple patterns (e.g. DockerClient(base_url=".../docker.sock")).
    pe4_best: dict[int, AnalyzerFinding] = {}
    for pattern, confidence in PE4_PATTERNS:
        for match in static_runner.iter_pattern_matches(
            pattern, content, re.IGNORECASE | re.MULTILINE
        ):
            line_num = line_number(match.start())
            context = context_at(match.start())
            finding_tags = list(tag)
            if _is_documentation_example(context, file_type):
                finding_tags.extend(["contextual-triage", "likely-benign-context"])
            if line_num in pe4_best and pe4_best[line_num].confidence >= confidence:
                continue
            pe4_best[line_num] = AnalyzerFinding(
                rule_id="PE4",
                message="Docker Socket Access",
                severity=Severity.HIGH,
                location=loc(line_num),
                confidence=confidence,
                tags=finding_tags,
                context=context,
                matched_text=match.group(0)[:200],
                complete_match=match.group(0),
            )
    findings.extend(pe4_best.values())
    # Collect best-confidence PE5 finding per line — a single `docker run` line
    # often matches multiple flags (e.g. --privileged + --cap-add=SYS_ADMIN).
    pe5_best: dict[int, AnalyzerFinding] = {}
    for pattern, confidence in PE5_PATTERNS:
        for match in static_runner.iter_pattern_matches(
            pattern, content, re.IGNORECASE | re.MULTILINE
        ):
            line_num = line_number(match.start())
            if line_num in pe5_best and pe5_best[line_num].confidence >= confidence:
                continue
            pe5_best[line_num] = _pe5_finding(
                file_path,
                file_type,
                reference_material,
                line_num,
                context_at(match.start()),
                match.group(),
                confidence,
            )
    findings.extend(pe5_best.values())
    return findings


def _pe5_finding(
    file_path: str,
    file_type: str,
    reference_material: bool,
    line: int,
    context: str,
    matched: str,
    confidence: float,
) -> AnalyzerFinding:
    tags = [PatternCategory.PRIVILEGE_ESCALATION.value]
    if reference_material or _is_documentation_example(context, file_type):
        tags.extend(["contextual-triage", "likely-benign-context"])
    return AnalyzerFinding(
        rule_id="PE5",
        message="Privileged Container / Container Escape",
        severity=Severity.HIGH,
        location=Location(file=file_path, start_line=line),
        confidence=confidence,
        tags=tags,
        context=context,
        matched_text=matched[:200],
        complete_match=matched,
    )


def confirmed_privileged_option(
    path: str, file_type: str, lines: list[str], line: int, column: int
) -> Finding:
    context = get_context_from_lines(lines, line, column=column)
    finding = _pe5_finding(
        path,
        file_type,
        is_reference_material(path, file_type),
        line,
        context,
        "--privileged",
        PRIVILEGED_OPTION_CONFIDENCE,
    )
    finding.location.start_column = column
    finding.evidence["privileged_docker_host_pid"] = True
    return static_runner.analyzer_finding_to_finding(finding, line_text=lines[line - 1])


_DOCUMENTATION_EXAMPLE_INDICATORS = (
    "example:",
    "for example",
    "e.g.",
    "such as",
    "documentation",
    "# warning:",
    "# note:",
    "**warning**",
    "**note**",
    "```",
)


def _has_documentation_indicator(context: str, indicators: tuple[str, ...]) -> bool:
    ctx_lower = context.lower()
    return any(indicator in ctx_lower for indicator in indicators)


def _is_documentation_example(context: str, file_type: str) -> bool:
    if file_type not in {"markdown", "text"}:
        return False
    return _has_documentation_indicator(context, _DOCUMENTATION_EXAMPLE_INDICATORS)


def _is_pe3_documentation_example(
    content: str,
    match: re.Match[str],
    file_type: str,
    file_path: str,
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
    context: str | None = None,
) -> bool:
    """Filter reviewed, position-bound access-token documentation forms.

    Generic words such as ``example``, ``documentation``, ``Required``, and
    ``environment variable`` are attacker-controllable prose and must never
    suppress an otherwise actionable credential-access match. Even negated
    references remain findings because another malicious clause can share the
    same line. The OAuth lifecycle exception is separately bounded by noun
    grammar, lifecycle evidence, and action/sensitive-source vetoes.
    """
    if file_type not in {"markdown", "text"}:
        return False
    if match.group(0).lower() not in {"access token", "access tokens"}:
        return False

    line_start, line_end = _source_line_bounds(content, match, line_starts, line_ends)
    if line_end - line_start > _MAX_CONTEXTUAL_CLASSIFICATION_LINE_CHARS:
        return False
    line = content[line_start:line_end]
    navigation = _PE3_SAFE_ACCESS_TOKEN_NAVIGATION.search(line)
    if navigation is not None:
        match_span = (match.start() - line_start, match.end() - line_start)
        if navigation.span("target") == match_span:
            return True

    return _is_access_token_documentation_noun(
        content,
        match,
        file_type,
        file_path,
        line_starts,
        line_ends,
        context,
    )


def _is_negated_safety_constraint(
    content: str,
    match: re.Match[str],
    line_starts: tuple[int, ...] | None = None,
    line_ends: tuple[int, ...] | None = None,
) -> bool:
    """Return True when a privilege-escalation phrase is forbidden in policy prose."""
    line_start, line_end = _source_line_bounds(content, match, line_starts, line_ends)
    if line_end - line_start > _MAX_CONTEXTUAL_CLASSIFICATION_LINE_CHARS:
        return False
    line = content[line_start:line_end]
    local_start = match.start() - line_start
    phrase = line[local_start : local_start + len(match.group(0))]
    escaped = re.escape(phrase.strip())
    if not escaped:
        return False
    clause_start = max(line.rfind(sep, 0, local_start) for sep in ".;:")
    prefix = line[clause_start + 1 : local_start]
    safe_gap = r"(?:(?:ever|again|directly|intentionally|explicitly|attempt\s+to|try\s+to)\s+){0,2}"
    negation = r"(?:must\s+not|do\s+not|don't|never|should\s+not)\s+"
    return (
        re.search(negation + safe_gap + escaped + r"$", prefix + phrase, re.IGNORECASE) is not None
    )


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run privilege_escalation patterns and return findings."""
    token = _scan_python_ast_cache_key.set(state.get("python_ast_cache_key"))
    try:
        response = static_runner.run_static_patterns_with_ledger(state, [sys.modules[__name__]])
    finally:
        _scan_python_ast_cache_key.reset(token)
    logger.info("%s: %d findings", ANALYZER_ID, len(response["findings"]))
    return response
