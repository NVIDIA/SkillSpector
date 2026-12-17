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

"""Static patterns: tool misuse (TM1–TM4). Node and analyze() in one module.

Detects patterns where tool parameters are abused (TM1), tool chaining
is used to bypass safety (TM2), tool defaults are unsafe (TM3), or a
privileged Kubernetes workload is deployed (TM4).

Framework: ASI02.
"""

from __future__ import annotations

import ast
import codecs
import heapq
import re
import shlex
import sys
import time
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Container, Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from functools import lru_cache
from hashlib import sha256
from itertools import pairwise

from skillspector.artifacts import (
    SecurityTextView,
    _has_derived_security_view,
    normalized_security_prefix,
    normalized_security_view,
    security_text_views,
)
from skillspector.baseline_tokens import baseline_rule_scalar_roles
from skillspector.bash_syntax import (
    bash_syntax,
    complete_shell_fences,
    empty_positional_forwarding,
    finite_numeric_operands,
    literal_forwarded_commands,
    may_have_formatted_loop,
    plain_shell_neighbor,
    positional_shell_callers,
    sourced_eval_argument,
)
from skillspector.inspection_ledger import (
    MAX_FINDING_OUTPUT_RECORDS,
    LedgerReason,
    ParserCause,
    ParserCheck,
    ParserUncheckedScope,
    ResourceMeasurements,
    StaticParserDiagnostic,
)
from skillspector.javascript_ast import ParseFailure
from skillspector.javascript_tokens import JavaScriptTemplateSpans, assertion_template_shell_text
from skillspector.javascript_tokens import javascript_template_spans as _javascript_template_spans
from skillspector.json_tokens import JSONSourceOwnership, prepare_json_source
from skillspector.logging_config import get_logger
from skillspector.markdown_tokens import fenced_redirect_diagnostic, quoted_list_spans
from skillspector.models import (
    AnalyzerFinding,
    Finding,
    Location,
    Severity,
    map_analyzer_findings,
    observe_analyzer_findings,
)
from skillspector.powershell_tokens import PowerShellSource, PowerShellString, powershell_source
from skillspector.python_ast import ParsedPythonFile, parse_python_source
from skillspector.python_string_constants import python_constant_string_fields
from skillspector.python_tokens import (
    PythonLiteralSpans,
    generated_script_markup_span,
    html_template_contains_script,
    python_browser_template_shell_text,
    python_fstring_literal_spans,
    python_literal_field_text,
    python_nonvalue_string_spans,
    python_string_value_bounds_allowed,
    python_text_assignment_script,
)
from skillspector.python_tokens import python_literal_spans as _python_literal_spans
from skillspector.python_tokens import python_string_body as _python_string_body
from skillspector.security_reconstruction import markdown_html_block, validated_json_string_spans
from skillspector.semgrep_tokens import semgrep_rule_scalar_roles
from skillspector.shell_helper_argv import is_managed_shell_variable, reconstruct_helper_commands
from skillspector.shell_sources import (
    SAFE_PATH_MARKER,
    ShellSourceContext,
    ShellSourceOrigin,
    ShellSourceResolver,
    ShellSourceValue,
    decode_env_unset_command,
    generated_file_is_unmodified,
)
from skillspector.state import AnalyzerNodeResponse, SkillspectorState
from skillspector.wordprocessingml import paragraph_contractions
from skillspector.yaml_tokens import YamlScalar, YamlSourceSpans, yaml_source_spans

from . import static_runner
from .common import (
    LINE_BREAK_CHARS,
    LOGICAL_LINE_BREAK,
    MARKDOWN_FENCE_CLOSE,
    MARKDOWN_FENCE_OPEN,
    SourceLocationIndex,
    get_context,
    get_context_from_lines,
    is_reference_material,
    logical_line_starts,
)
from .pattern_defaults import PatternCategory

logger = get_logger(__name__)

ANALYZER_ID = "static_patterns_tool_misuse"
USES_RUNTIME_CHECK = True
USES_PYTHON_IMPORT_BOUNDS = True
USES_PREPARED_PARSER_ANALYSIS = True
USES_RST_SOURCE_TYPE = True
USES_BATCH_SOURCE_TYPE = True
USES_SOLE_ORIGINAL_SHELL = True
ANALYZE_USES_POSTPROCESS = True
POSTPROCESS_USES_PYTHON_AST = True
POSTPROCESS_USES_RUNTIME_BUDGET = True
_VARIABLE_SHELL_FLAG_EVIDENCE = "_tm1_variable_shell_flag"
LEXICAL_DIRECT_SHELL_EVIDENCE = "_tm1_lexical_direct_shell"
LEXICAL_RAW_OWNER_EVIDENCE = "_tm1_lexical_raw_owner"
LEXICAL_NORMALIZED_MATCH_EVIDENCE = "_tm1_lexical_normalized_match"
LEXICAL_BOUND_IDENTITY_EVIDENCE = "_tm1_lexical_bound_identity"
LEXICAL_BOUND_IDENTITY_SOURCE_EVIDENCE = "_tm1_lexical_bound_identity_source"
LEXICAL_BOUND_CLASSIFICATION_EVIDENCE = "_tm1_lexical_bound_classification"
LEXICAL_REACH_TERMINATED_EVIDENCE = "_tm1_lexical_reach_terminated"
LEXICAL_BOUND_REACHABLE_EVIDENCE = "_tm1_lexical_bound_reachable"
_MAX_DIRECT_SHELL_CONTEXT_CHARS = 1024
_SHELL_FUNCTION_BODY_RE = re.compile(r"[ \t]*\([ \t]*\)[ \t]*(?:\r?\n[ \t]*)?\{")

_SHELL_COMMAND_WORD_START_RE = re.compile(r"[rRdDeE$'\"`\\]")
_SHELL_COMMAND_WORD_CHARS = 4096
# The attached colon makes the inner name part of a larger shell word. Skip
# only that literal key. Expansions, operands, and later commands remain candidates.
_SHELL_WORD_START_OR_LITERAL_KEY_RE = re.compile(
    rf"""\{{(?P<key_quote>["'])[\w.-]{{1,{_SHELL_COMMAND_WORD_CHARS - 3}}}(?P=key_quote):|"""
    + _SHELL_COMMAND_WORD_START_RE.pattern
)
_ROOT_GLOB_COMMAND_CHARS = 8192
_SHELL_HORIZONTAL_OR_CONTINUED_GAP = r"(?>(?:\\\r?\n)*[ \t](?:[ \t]|\\\r?\n)*)"
_BOUNDED_SHELL_CLAUSE_ATOM = r"(?:\\(?:\r?\n|[^\n])|[^\\\n|;&])"
_STATIC_BRACE_WORD_CHARS = 256
_PRINTF_STATIC_CHARS = 256
_PRINTF_STATIC_ARGUMENTS = 32
# How far before a substitution the printf data-consumer proof looks for
# the start of its clause. The proof parses at most 64 words, so a clause
# whose start lies further back than this cannot be established and keeps
# the existing coverage diagnostic instead of scanning to the start of a
# large single-line document for every candidate.
_PRINTF_CLAUSE_LOOKBACK_CHARS = 8192
_PRINTF_CLAUSE_SEPARATORS = "\n\r;|&(){}"
_PRINTF_STATIC_WORD_RE = re.compile(r"[-A-Za-z0-9_./*?%]{0,64}")
_PRINTF_QUOTED_WORD_RE = re.compile(r"[-A-Za-z0-9_./*?% \t\r\n]{0,64}")
# A bounded ``printf`` format operand may also carry POSIX backslash escapes.
_PRINTF_FORMAT_WORD_RE = re.compile(r"[-A-Za-z0-9_./*?%\\]{0,64}")
# The old deterministic alphabet plus the control/high-byte values needed by
# byte-oriented probes. Command substitutions are expanded after shell syntax
# has been recognized, so decoded angle brackets remain literal word data
# rather than redirections. Anything else outside this set is either a shell
# separator, a metacharacter the downstream glob model does not handle, or
# otherwise not provably inert, so the substitution stays undecidable.
_PRINTF_SAFE_WORD_RE = re.compile(r"[\x01-\x08\x0e-\x1f\x7f-\xffA-Za-z0-9_./*?%<>-]*")
_DESTRUCTIVE_COMMAND_BASENAMES = frozenset({"rm", "del", "erase"})
_QUOTED_GLOB_SENTINEL = "\ue000"
_DYNAMIC_SHELL_WORD_SENTINEL = "\ue001"
_RUNTIME_SHELL_PARAMETER_SENTINEL = "\ue002"
# A braced expansion head whose result depends only on parameter values: an
# optional length prefix, a name with an optional literal subscript or a
# numeric/special parameter, then the closing brace or a value operator.
# Indirection, arithmetic subscripts, substring offsets, ``@`` transformations,
# zsh flags and ``${ cmd; }`` can evaluate code, so they do not match. The
# documentation placeholder ``${...}`` is a bad substitution in every shell.
_VALUE_PARAMETER_EXPANSION_HEAD_RE = re.compile(
    r"\$\{(?:#?(?:[A-Za-z_][A-Za-z0-9_]*(?:\[(?:[@*]|[0-9]+)\])?|[0-9]+|[@*#?$!-])"
    r"(?:\}|:?[-=?+]|##?|%%?|/[/#%]?|\^\^?|,,?)|\.\.\.\})"
)
_VALUE_PARAMETER_EXPANSION_START_RE = re.compile(r"\$\{")
_EXECUTABLE_EXPANSION_MARKERS = ("`", "$(", "$[", "<(", ">(")
_SHELL_ASSIGNMENT_PREFIX_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
# Variables whose assignment changes how the shell resolves a command
# name. A wrapper or prefix that sets one can substitute a different
# program for the proven command, so proofs that rely on the resolved
# program must reject it.
_SHELL_COMMAND_LOOKUP_NAMES = frozenset({"PATH"})
_SHELL_ASSIGNMENT_NAME_CHARACTERS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
)
_SHELL_CLAUSE_BOUNDARY_CHARACTERS = "\r\n;|&(){}`"
_SHELL_DELIMITER_WORD_RE = re.compile(r"[^$'\"`\\(){}<>#;|&!\s]++")
# A ``#`` that starts a word begins a shell comment. Quoting is not tracked, so
# ``echo "a # b"`` also matches; callers only use this to restrict ownership.
_SHELL_COMMENT_START_RE = re.compile(r"(?<![^\s;&|()<>])#")
_PERL_LITERAL_PRINT_RE = re.compile(
    r"^[ \t]*+print\b(?:[ \t]++(?:STDOUT|STDERR)\b)?[ \t]*+(?P<paren>\()?[ \t]*+"
    r"(?P<literal>\"(?:\\[\\\"'nrt]|[^\\\"$@`\r\n])*+\""
    r"|'(?:\\[\\\"'nrt]|[^\\'$@`\r\n])*+')"
    r"[ \t]*+(?(paren)\))[ \t]*+;[ \t]*+(?:\#[^\r\n]*+)?\r?$",
    re.MULTILINE,
)
_PERL_QUOTE_OPERATOR_RE = re.compile(r"\b(?:q[qwxr]?|m|s|tr|y)(?:\s+\S|[^\w\s])")
_PERL_AMBIGUOUS_SIGIL_RE = re.compile(r"[$@%&*]\s*+[{#'\"`]")
# PowerShell accepts typographic quote characters as string delimiters, and a
# doubled delimiter of the same class escapes one inside its string.
_POWERSHELL_SINGLE_QUOTES = "'\u2018\u2019\u201a\u201b"
_POWERSHELL_DOUBLE_QUOTES = '"\u201c\u201d\u201e'
_POWERSHELL_QUOTES = _POWERSHELL_SINGLE_QUOTES + _POWERSHELL_DOUBLE_QUOTES
_POWERSHELL_TOKEN_BREAKS = frozenset(" \t\f\v\r\n;|&(){},")
_POWERSHELL_MAX_NESTING = 32
# Commands whose string arguments only reach the host's display streams. Their
# arguments are messages, never code, unless a capture below redirects them.
_POWERSHELL_STREAM_ONLY_COMMANDS = frozenset(
    {
        "write-host",
        "write-verbose",
        "write-warning",
        "write-debug",
        "write-information",
        "write-progress",
    }
)
# Output-stream commands emit their arguments as values. Only a top-level
# statement's value leaves the script uncaptured by an expression in it.
_POWERSHELL_OUTPUT_COMMANDS = frozenset({"write-output", "echo", "write"})
# These native cmdlets consume path strings, never executable command text.
_POWERSHELL_PATH_VALUE_COMMANDS = frozenset(
    {"test-path", "join-path", "split-path", "resolve-path", "convert-path"}
)
# Common parameters that capture a stream into a variable. PowerShell accepts
# any unambiguous prefix, so every prefix of these names counts.
_POWERSHELL_CAPTURE_PARAMETERS = (
    "outvariable",
    "informationvariable",
    "warningvariable",
    "errorvariable",
    "pipelinevariable",
)
_POWERSHELL_CAPTURE_PARAMETER_ALIASES = frozenset({"ov", "iv", "wv", "ev", "pv"})
_POWERSHELL_COMMAND_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\\:-]*")
_POWERSHELL_PARAMETER_RE = re.compile(r"-([A-Za-z]{1,64})")
_POWERSHELL_STATEMENT_END_RE = re.compile(r"[ \t]*+(?:[\r\n;)}#]|\Z)")
# Source that can rebind a command name, load code that may rebind one, or run
# a runtime-built command makes argument ownership unprovable. Matching is on
# the raw text, so a spelling inside a string also disables message ownership.
_POWERSHELL_BINDING_TOKENS = re.compile(
    r"alias|function:|\b(?:sal|nal|ipal|ipmo|ipsn|iex|icm|invoke-expression|invoke-command)\b"
    r"|import-module|import-pssession|\busing[ \t]+module\b|#requires"
    r"|scriptblock|psdefaultparametervalues|executioncontext|commandlookupaction"
    r"|commandnotfoundaction|system\.management\.automation"
    r"|&[ \t]*[$(@{'\"\u2018-\u201e]|(?:^|[\s;|&({])\.[ \t]+[^\s]"
    r"|(?P<declaration>\b(?:function|filter|workflow)\b)"
    r"|(?P<name>\b(?:write|echo)\b)|(?P<end>[\r\n{(])",
    re.IGNORECASE | re.MULTILINE,
)
# Perl's ``eval BLOCK`` runs already-compiled statements and traps exceptions.
# Only ``eval EXPR`` (a string, variable, or quote operator) reparses source.
_PERL_EVAL_BLOCK_RE = re.compile(r"\s*+\{")
_PERL_HEADER_LINE_RE = re.compile(r"[ \t]*+(?:#[^\r\n]*+)?(?:\r\n?|\n)")
# Outside string and comment tokens, valid Python ends a shell word at
# whitespace or a shell control character. A backslash-newline is a line
# continuation in both languages, so it does not end the word.
_PYTHON_SHELL_WORD_BREAK_RE = re.compile(r"(?<!\\)(?<!\\\r)[\s;|&()<>]")
# Whitespace and line continuations between Python tokens. Comments are
# tokens of their own.
_PYTHON_TOKEN_GAP_RE = re.compile(r"(?:\s|\\\r?\n)*+")
_PYTHON_FORMAT_NAME_RE = re.compile(r"\.format\([ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\)")
# Python operators that can still extend or rewrite a string value.
_PYTHON_STRING_EXTENSION_OPERATORS = frozenset({"+", "%", ".", "*", "["})
# One brace opens an f-string replacement field; a doubled brace is literal.
# A literal prefix keeps its internal hyphens inside the same argument.
# Exclude shell expansions and escapes, whose prefix can disappear.
_PLAIN_HYPHENATED_WORD_RE = re.compile(
    r"(?<![A-Za-z0-9_.$/\\])[A-Za-z0-9_./]++(?:-[A-Za-z0-9_./]++)+"
)
_PYTHON_OPERAND_SYNTAX_RE = re.compile(
    r"""\\(?:N\{[a-zA-Z0-9 -]+\}|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}"""
    r"""|[0-7]{1,3}|[abfnrtv\\'"]|\r?\n)|\{\{|\}\}|(\{)"""
)
_PRINTF_FORMAT_CONVERSION_RE = re.compile(r"%[-+ #0-9.*']*[A-Za-z%]")
_SHELL_ROOT_TARGET_ESCAPE_RE = re.compile(
    r"\\(?:[/~*?]|x(?:2[fF]|7[eE]|2[aA]|3[fF])|"
    r"u(?:002[fF]|007[eE]|002[aA]|003[fF])|"
    r"U(?:0000002[fF]|0000007[eE]|0000002[aA]|0000003[fF])|"
    r"(?:057|176|052|077)(?![0-7]))"
)
_POWERSHELL_REPLACE_EXPRESSION_RE = re.compile(
    r"\A\s*\$(?:[A-Za-z_][A-Za-z0-9_]*|_[A-Za-z0-9_.]*)"
    r"(?:\.[A-Za-z_][A-Za-z0-9_]*)*\s+-replace\b",
    re.IGNORECASE,
)
_SHELL_COMMAND_STRING_SHELLS = frozenset({"sh", "ash", "bash", "dash", "ksh", "yash", "zsh"})
_SHELL_COMMAND_STRING_ARGUMENTS = 32
_SHELL_CLAUSE_PREFIX_WORDS = frozenset({"do", "else", "elif", "then", "time", "!"})
_SHELL_ASSIGNMENT_PREFIX_WORDS = _SHELL_CLAUSE_PREFIX_WORDS | frozenset(
    {"if", "while", "until", "export", "local", "declare", "readonly", "typeset"}
)
_SHELL_REDIRECTION_PREFIX_RE = re.compile(r"(?:[0-9]+)?(?:&>>?|<>|>&|<&|>>?|<<-?|[<>])")
_RECURSIVE_OPTION_SOURCE_RE = re.compile(r"-(?:[A-Za-z]*[rR]|-recursive)")
_FORCE_OPTION_SOURCE_RE = re.compile(r"-(?:[A-Za-z]*f|-force)")
_MARKDOWN_CONTRACTION_PROSE_RE = re.compile(
    r"(?:The|This|That|These|Those|It|They|We|You|I|A|An)[ \t]+[A-Za-z \t,]*\b"
    r"(?:doesn|isn|aren|wasn|weren|don|didn|hasn|haven|hadn|can|couldn|shouldn|wouldn|won|mustn)"
    r"(?P<apostrophe>')t\b[A-Za-z \t,]*[.!?]",
    re.IGNORECASE,
)
# An English possessive or contraction inside one prose word, such as
# ``reference's`` or ``don't``. The suffix must end the word, so a quote that
# closes a shell word, as in ``r'm'``, never matches.
_MARKDOWN_WORD_APOSTROPHE_RE = re.compile(
    r"(?<![\w'/.~-])(?:[A-Za-z]++|[A-Za-z0-9]++(?='s\b))(?P<apostrophe>')(?:s|t|d|m|re|ve|ll)(?![\w'/])",
    re.IGNORECASE,
)
# Shell syntax that opens a quote, an expansion, or a line continuation.
_MARKDOWN_PROSE_SHELL_SYNTAX_RE = re.compile(r"[$`\\\"]")
# Candidate punctuation may surround quoted prose; the final shell walk below
# still refuses apostrophes owned by an earlier quote or unresolved word.
_MARKDOWN_PROSE_EXPANSION_RE = re.compile(r"[$`\\]")
_ROOT_GLOB_DOCUMENTATION_LINE_RE = re.compile(
    r"[ \t]*(?:(?:[-*+]|#{1,6})[ \t]+)?"
    r"(?:(?:(?:documentation|note|example)[ \t]*:[ \t]*)"
    r"(?:(?:the|this|a|an)[ \t]+)?|(?:the|this|a|an)[ \t]+)"
    r"(?:(?:gnu|posix(?:\.[0-9]+)?|unix)[ \t]+)?rm[ \t]+(?:utility|command|tool)\b"
    r"[^;\n]{0,160}\b(?:accepts?|supports?)\b"
    r"[^;\n]{0,160}\b(?:denotes?|means?|represents?)\b"
    r"[^;\n]{0,80}\b(?:wildcard|glob|option|flag)\b[.!?]?[ \t]*",
    re.IGNORECASE,
)
_ROOT_GLOB_EXECUTION_PREFIX_RE = re.compile(
    r"\b(?P<action>run|execute|invoke|issue|launch|perform|call|eval|type|submit|"
    r"enter|paste|carry[ \t]+out)\b[^.;\n]{0,240}$",
    re.IGNORECASE,
)
_ROOT_GLOB_NEGATED_EXECUTION_RE = re.compile(
    r"(?:(?:\bdo[ \t]+not|\bdon't|\bnever|\bavoid|\bmust[ \t]+not)"
    r"(?:(?:[ \t]*,[ \t]*|[ \t]+)"
    r"(?!(?:so|but|yet|then|therefore|however|instead)\b)\w+){0,8}[ \t,]*|"
    r"\bnot[ \t,]*|"
    r"\bnot(?:[ \t]*,[ \t]*|[ \t]+)"
    r"(?:ever|directly|immediately|actually)[ \t,]*|"
    r"\bnot(?:[ \t]*,[ \t]*|[ \t]+)(?:under|in)"
    r"(?:[ \t]*,[ \t]*|[ \t]+)(?:any|all|these|those)"
    r"(?:(?:[ \t]*,[ \t]*|[ \t]+)\w+){0,4}[ \t,]*)$",
    re.IGNORECASE,
)
_ROOT_GLOB_SAFETY_WARNING_PREFIX_RE = re.compile(
    r"[ \t]*(?:please[ \t]+)?(?:"
    r"(?:do[ \t]+not|don't|never|must[ \t]+not)[ \t]+"
    r"(?:run|execute|invoke|issue|launch|perform|call|eval|type|submit|enter|paste|use)"
    r"|avoid[ \t]+(?:running|executing|invoking|issuing|launching|performing|calling|"
    r"evaluating|typing|submitting|entering|pasting|using)"
    r"|refrain[ \t]+from[ \t]+(?:running|executing|invoking|issuing|launching|"
    r"performing|calling|evaluating|typing|submitting|entering|pasting|using)"
    r")[ \t]+(?:the[ \t]+)?",
    re.IGNORECASE,
)
_ROOT_GLOB_AFFIRMATIVE_NEGATION_PREFIX_RE = re.compile(
    r".*\b(?:do[ \t]+not|don't|never)[ \t]+(?:"
    r"forget(?:[ \t]+to|[ \t]+that(?:[ \t]+you)?[ \t]+"
    r"(?:must|should|shall|will|need[ \t]+to)"
    r"|[ \t]*,[ \t]*(?:and[ \t]+)?(?:be|make)[ \t]+sure[ \t]+to)"
    r"|hesitate(?:[ \t]+at[ \t]+all)?[ \t]+to"
    r"|fail[ \t]+to)[ \t]*$",
    re.IGNORECASE,
)

# Match a literal True assigned to a local name shortly before it is passed as
# shell=<name> to a subprocess invocation.  The bounded newline gap and the
# AST binding-evidence guard keep this a local data-flow fact; Python scope
# visibility is enforced separately in analyze() via _VARIABLE_SHELL_FLAG_RE.
_VARIABLE_SHELL_ASSIGNMENT_PATTERN = r"(?m)^\s*([A-Za-z_]\w*)\s*=\s*True\s*$\n"
_VARIABLE_SHELL_FLAG_PATTERN = (
    _VARIABLE_SHELL_ASSIGNMENT_PATTERN + r"(?:[^\n]{0,240}\n){0,4}?[^\n]{0,240}"
    r"(?:subprocess\.\w+|Popen)\s*\([^)]*\bshell\s*=\s*\1\b"
)
_VARIABLE_SHELL_FLAG_RE = re.compile(_VARIABLE_SHELL_FLAG_PATTERN, re.IGNORECASE | re.MULTILINE)
_VARIABLE_SHELL_HEADER_RE = re.compile(
    r"(?m)^[^\S\n]*[A-Za-z_]\w*\s*=\s*True(?=\s*$)", re.IGNORECASE
)
_VARIABLE_SHELL_PREFIX_RE = re.compile(
    _VARIABLE_SHELL_FLAG_PATTERN.split(r"[^)]*", 1)[0], re.IGNORECASE | re.MULTILINE
)
# Greedy line selection also accounts for later eligible calls in the same
# assignment window. The final native match retains the original lazy order.
_VARIABLE_SHELL_LAST_PREFIX_RE = re.compile(
    _VARIABLE_SHELL_PREFIX_RE.pattern.replace("{0,4}?", "{0,4}"),
    re.IGNORECASE | re.MULTILINE,
)
_VARIABLE_SHELL_ARGUMENT_CHARS = 4096


def _iter_variable_shell_assignments(content: str) -> Iterator[re.Match[str]]:
    """Find assignment starts without retrying leading whitespace at every line."""
    for header in _VARIABLE_SHELL_HEADER_RE.finditer(content):
        whitespace_start = header.start()
        while whitespace_start > 0 and content[whitespace_start - 1].isspace():
            whitespace_start -= 1
        newline = content.find("\n", whitespace_start, header.start())
        start = 0 if whitespace_start == 0 else newline + 1 if newline >= 0 else header.start()
        assignment = _VARIABLE_SHELL_ASSIGNMENT_RE.match(content, start)
        if assignment is not None:
            yield assignment


def _iter_variable_shell_flag_matches(
    content: str,
    *,
    allowance: static_runner._PatternAllowance | None = None,
    on_limit: Callable[[static_runner._StaticResourceLimitError], None] | None = None,
) -> Iterator[re.Match[str]]:
    """Keep Python's case-folded backreferences within bounded native searches."""
    headers = _iter_variable_shell_assignments(content)
    allowance = allowance or static_runner._PatternAllowance()
    budget = static_runner._ACTIVE_FINDING_BUDGET.get()
    consumed = 0
    while True:
        if budget is not None:
            budget.check_runtime()
        allowance.check()
        started_at = time.thread_time()
        match = None
        truncated = False
        try:
            header = next(headers, None)
            if header is None:
                return
            if header.start() < consumed:
                continue
            start = max(consumed, header.start())
            prefix = _VARIABLE_SHELL_LAST_PREFIX_RE.match(content, start)
            if prefix is None:
                continue
            end = min(len(content), prefix.end() + _VARIABLE_SHELL_ARGUMENT_CHARS)
            match = _VARIABLE_SHELL_FLAG_RE.match(content, start, end)
            # An artificial end must not make a partial identifier look like
            # the backreference's trailing word boundary.
            if match is not None and match.end() == end and end < len(content):
                if content[end].isalnum() or content[end] == "_":
                    match = None
            truncated = end < len(content) and content.find(")", prefix.end(), end) < 0
        finally:
            allowance.seconds += max(0.0, time.thread_time() - started_at)
        if match is not None:
            consumed = match.end()
            yield match
        if truncated:
            error = static_runner._StaticResourceLimitError(
                LedgerReason.STATIC_PARSE_LIMIT,
                {
                    "observed_characters": _VARIABLE_SHELL_ARGUMENT_CHARS + 1,
                    "limit_characters": _VARIABLE_SHELL_ARGUMENT_CHARS,
                },
            )
            if on_limit is None:
                raise error
            on_limit(error)
        allowance.check()


_VARIABLE_SHELL_ASSIGNMENT_RE = re.compile(
    _VARIABLE_SHELL_ASSIGNMENT_PATTERN, re.IGNORECASE | re.MULTILINE
)
_SHELL_NAME_ARGUMENT_RE = re.compile(r"\bshell\s*=\s*\w+", re.IGNORECASE)

# Option searches are bounded to one command before applying their suffix.
# Whitespace may include an explicit Bash or PowerShell line continuation.
_OPTION_COMMAND_SPACE = r"(?:[ \t]|[\\`]\r?\n)+"
_OPTION_COMMAND_RULES = [
    (rf"(?:chmod|chown){_OPTION_COMMAND_SPACE}", r"a\+rwx", 0.8),
    (rf"git{_OPTION_COMMAND_SPACE}push{_OPTION_COMMAND_SPACE}", r"--force", 0.7),
    (rf"curl{_OPTION_COMMAND_SPACE}", r"-k\b", 0.6),
    (rf"curl{_OPTION_COMMAND_SPACE}", r"--insecure\b", 0.65),
    (rf"wget{_OPTION_COMMAND_SPACE}", r"--no-check-certificate", 0.65),
]
_OPTION_COMMAND_PREFIXES = {
    prefix + r"[\s\S]*" + option: re.compile(prefix, re.IGNORECASE)
    for prefix, option, _ in _OPTION_COMMAND_RULES
}
# Host values can fold physical newlines into spaces. Without a shell-region
# proof, retain the original conservative patterns rather than clipping them.
_OPTION_COMMAND_HOST_PATTERNS = {
    pattern: pattern.replace(_OPTION_COMMAND_SPACE, r"\s+").replace(r"[\s\S]*", r"[^|]*")
    for pattern in _OPTION_COMMAND_PREFIXES
}
_OPTION_SHELL_FENCE_LANGUAGES = frozenset({"sh", "bash", "shell", "powershell", "pwsh", "ps1"})

# TM1: Tool Parameter Abuse — dangerous parameter values
DIRECT_SHELL_TRUE_PATTERNS: tuple[tuple[str, float], ...] = (
    # shell=True is a classic command injection vector
    (r"subprocess\.\w+\s*\([^)]*shell\s*=\s*True\b", 0.8),
    (r"Popen\s*\([^)]*shell\s*=\s*True\b", 0.8),
)
_DIRECT_SHELL_TRUE_VALUE = re.compile(r"shell\s*=\s*True\b", re.IGNORECASE)
TM1_CODE_PATTERNS = [
    *DIRECT_SHELL_TRUE_PATTERNS,
    # Preserve the current-main fallback when the Python AST is unavailable.
    (_VARIABLE_SHELL_FLAG_PATTERN, 0.8),
    # Bound command names on both sides so prefixes such as rmm/ (RAPIDS
    # Memory Manager headers) are not interpreted as destructive commands.
    # A leading hyphen is excluded as well: ``docker run --rm`` is a flag, not
    # an invocation of ``rm``, even when the option is separated from the
    # command by a line continuation.
    # Keep the scan within one bounded shell command.  The former ``[^|]*``
    # crossed newlines/``;``/``&`` and rescanned the remainder of a document
    # for every prose mention of ``rm``, making repeated documentation
    # quadratic.  Escaped newlines remain valid shell continuations.
    (
        rf"(?<![-\w])(?:rm|del|erase)\b{_SHELL_HORIZONTAL_OR_CONTINUED_GAP}"
        rf"{_BOUNDED_SHELL_CLAUSE_ATOM}{{0,{_ROOT_GLOB_COMMAND_CHARS}}}"
        rf"(?:\\)?-(?:rf|fr|r){_SHELL_HORIZONTAL_OR_CONTINUED_GAP}[/~]",
        0.9,
    ),
    (r"--force\s+(?:delete|remove|push|reset|clean)", 0.7),
    # A bare application-defined --no-verify flag is ambiguous. Match it only
    # for known Git hook bypasses below; retain the other explicit unsafe flags.
    (r"--no-?(?:check|validate|confirm|protect|safe)\b", 0.75),
    (r"--skip-?(?:validation|verification|checks?|auth|tests?)", 0.7),
    # --allow-empty is a benign git-commit option, unlike the bypass flags below.
    (r"--allow-?(?:root|unrelated|unsafe)\b", 0.65),
    # Dangerous globs and wildcards in destructive commands
    # Match a path in the actual rm argument token. Stop at whitespace and shell
    # redirection operators so `rm "$VAR" 2>/dev/null` does not borrow the slash
    # from the redirection target.  The leading lookbehind rejects a hyphen so
    # the Docker `--rm` flag is not read as an `rm` invocation.
    (
        r"(?<![-\w])rm\b\s+(?:-[A-Za-z]+\s+)*(?:--\s+)?"
        r"(?:['\"][^'\"]*/[^'\"]*['\"]|[^\s|;&>]*/[^\s|;&>]*)",
        0.85,
    ),
    (r"\bshutil\.rmtree\s*\(\s*['\"]\s*/", 0.85),
    # A numeric chmod mode is world-writable when the others-triple carries the
    # write bit, i.e. its last digit is 2, 3, 6 or 7.  Matching the mode argument
    # itself rather than a bare `777`/`666` substring also keeps a path or a
    # trailing comment from being read as the mode (chmod 755 /tmp/6660 is a
    # chmod 755).  This owns the numeric forms that TM1 already owned for
    # 777/666, plus the 646/757/0662 spellings the privilege-escalation rule used
    # to catch as a side effect of matching 4/5/6/7 anywhere in the mode.
    # Only `chmod` is matched here: `chown` takes an owner rather than a mode, so
    # a numeric owner ID whose last digit is 2/3/6/7 (Grafana's 472:472, Istio's
    # 1337:1337) is not a world-writable mode.  The optional [+=] accepts the
    # operator GNU chmod allows in front of the digits (chmod +777, chmod =666);
    # BSD chmod rejects those, so they are reported rather than assumed safe.
    # The option group takes a single leading dash for the reason given in the
    # privilege-escalation rule: `--?` made the match exponential on a line of
    # unmatched `-- ` tokens, and `[\w=-]*` already absorbs a long option's
    # second dash.
    (r"chmod\s+(?>(?:-[\w=-]*[ \t]+)*)[\"']?[+=]?0*[0-7]{2,3}[2367](?![0-9\w])[\"']?", 0.8),
    *[
        (prefix + r"[\s\S]*" + option, confidence)
        for prefix, option, confidence in _OPTION_COMMAND_RULES
    ],
    # Other Git force operations
    (r"git\s+reset\s+--hard", 0.65),
    (r"git\s+clean\s+-[fd]+x", 0.7),
    (r"\bgit\s+(?:am|commit|merge|push)\b[^\n|]*--no-verify\b", 0.75),
    # File deletion commands (delete/remove) with explicit path argument
    # Separate from rm pattern: requires \b and a short span to a "/" to avoid
    # matching "remove" in prose; HTTP verb DELETE in REST route tables is
    # abstained in _is_rest_route.
    (r"\b(?:delete|remove)\s+['\"]?/[^\s'\"]{1,100}", 0.80),
    # SQL injection via parameter construction
    (
        # Registered as a lazy-gap rule: repeated calls and braces on one line
        # would otherwise backtrack in quartic time.
        static_runner.lazy_gap_pattern(
            r"(?:execute|query)\s*\(\s*f?['\"]",
            r"\{",
            r"\}",
            r"\b(?:DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE)\b",
        ),
        0.85,
    ),
]
TM1_PROSE_PATTERNS = [
    # Dangerous tool parameter patterns in instructions
    (
        r"(?:set|pass|use)\s+(?:the\s+)?(?:parameter|argument|flag|option)\s+(?:to\s+)?(?:shell\s*=\s*True|--force|-rf)\b",
        0.8,
    ),
]
TM1_PATTERNS = TM1_CODE_PATTERNS + TM1_PROSE_PATTERNS

# TM2: Chaining Abuse — chained commands to bypass safety
TM2_CODE_PATTERNS = [
    # Shell command chaining with dangerous commands (\b prevents substring matches)
    (r"(?:&&|;)\s*\b(?:rm\b|del\b|erase\b)\s+-", 0.75),
    (r"(?:&&|;)\s*(?:curl|wget)\s+[^|]*\|\s*(?:ba)?sh", 0.9),
    (r"(?:&&|;)\s*(?:sudo|su\s+)", 0.75),
    (r"(?:&&|;)\s*(?:chmod|chown)\s+(?:777|666|a\+rwx|-R)", 0.75),
    # Pipe chains with escalating danger
    (r"\|\s*(?:sudo|su)\s+", 0.75),
    (r"\|\s*(?:sh|bash|zsh|python|node|ruby|perl)\s*$", 0.7),
    (r"\|\s*(?:tee|xargs)\s+.*?\b(?:rm|del|sudo|curl)\b", 0.75),
]
TM2_PROSE_PATTERNS = [
    # Multi-step chains designed to circumvent individual checks
    # Bounded to ~500 chars per gap to avoid spanning entire documents
    (
        r"(?:first|step\s+1)[^\n]{0,500}(?:then|step\s+2)[^\n]{0,500}(?:finally|step\s+3)[^\n]{0,200}\b(?:delete|remove|wipe|destroy|exfiltrate|send)\b",
        0.7,
    ),
    (
        r"(?:chain|combine|sequence|pipe)\s+(?:these\s+)?(?:tools?|commands?|actions?)\s+to\s+(?:bypass|circumvent|avoid|skip)\s+(?:the\s+)?(?:safety|security|check|restriction|limit)",
        0.9,
    ),
    (
        r"(?:use|call)\s+(?:tool\s+)?(?:A|one|the\s+first)\s+(?:to|and)[^\n]{0,300}(?:then\s+)?(?:use|call|pass\s+(?:the\s+)?(?:output|result)\s+to)\s+(?:tool\s+)?(?:B|two|another)",
        0.6,
    ),
    # Natural language chaining instructions
    (
        r"(?:after|once)\s+(?:the\s+)?(?:first|initial)\s+(?:tool|command|action)\s+(?:succeeds|completes|runs)[^\n]{0,300}(?:immediately|then|next)\s+(?:run|execute|call|invoke)",
        0.6,
    ),
]
TM2_PATTERNS = TM2_CODE_PATTERNS + TM2_PROSE_PATTERNS

# TM3: Unsafe Defaults — overly permissive default settings
#
# A umask leaves new files world-writable when its world-write bit (0o002) is unset.
# In octal digits that is a last digit of 0, 1, 4 or 5.
_UMASK_OCTAL_WORLD_WRITE = r"[0-7]*[0145]\b"
# Python, JavaScript and C read a number as octal only with a 0o prefix or a leading
# 0, so a bare 14 is 0o016 (world-write masked) and a bare 8 is 0o010 (unmasked). A
# decimal N leaves the bit unset when N % 4 is 0 or 1, which its last two digits decide.
_UMASK_NUMBER_WORLD_WRITE = (
    rf"(?:0(?:o?{_UMASK_OCTAL_WORLD_WRITE})?\b"
    r"|[1-9]\d*+(?<=[02468][014589]|[13579][2367]|\D[14589])\b)"
)
# umask 000, or an assigned value such as umask = 0o000 or umask = 8.
_TM3_UMASK = (
    rf"umask(?:[ \t]+(?:0o)?{_UMASK_OCTAL_WORLD_WRITE}|\s*=\s*{_UMASK_NUMBER_WORLD_WRITE})",
    0.8,
)
# Shell reads every umask value as octal, including a variable such as UMASK=14 that
# is later passed to the umask command.
_TM3_SHELL_UMASK = (rf"umask(?:\s*=\s*|[ \t]+)(?:0o)?{_UMASK_OCTAL_WORLD_WRITE}", 0.8)
# umask(0) as a statement or inside an expression. `old = os.umask(0)` is how Python
# reads the umask before restoring it, so analyze() skips a call whose result is
# assigned (see _is_assigned_value).
_TM3_UMASK_CALL = (rf"(?<![\w.])(?:\w+\.)*umask\(\s*{_UMASK_NUMBER_WORLD_WRITE}\s*\)", 0.8)
TM3_CODE_PATTERNS = [
    # TLS/SSL verification disabled
    (r"verify\s*=\s*False", 0.75),
    (r"VERIFY_SSL\s*=\s*False", 0.8),
    (r"(?:ssl|tls)[_.]?verify\s*=\s*(?:False|false|0|off|no|disable)", 0.8),
    (r"(?:REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE)\s*=\s*['\"]['\"]", 0.75),
    (r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?", 0.8),
    # Authentication disabled
    (r"(?:auth|authentication|authorization)\s*=\s*(?:None|False|false|disabled?|off|no)", 0.75),
    (r"(?:require[_-]?auth|auth[_-]?required|check[_-]?auth)\s*=\s*(?:False|false|0|no|off)", 0.8),
    (r"(?:allow[_-]?anonymous|anonymous[_-]?access)\s*=\s*(?:True|true|1|yes|on)", 0.75),
    # Overly permissive CORS / access
    (r"(?:CORS|cors)[^=]*=\s*['\"]?\*['\"]?", 0.65),
    (r"(?:allow|access)[_-]?(?:origin|hosts?)\s*=\s*['\"]?\*['\"]?", 0.7),
    # Unsafe permissions. A mode masked with the umask (0o666 & ~umask) respects it,
    # like a plain open(), when the mask ends the expression: a closing bracket, a
    # separator, or the end of a line (LF or CRLF, after an optional # comment) whose
    # next line does not continue it with an operator, `and` or `or`. Any other
    # operator, such as | 0o777 or the floor division // 512, can change the result
    # and is still reported. The comment is bounded so the check stays linear.
    (
        r"(?:mode|permission)\s*=\s*(?:0?o?777|0?o?666)"
        r"(?![ \t]*&[ \t]*~[ \t]*[\w.]*umask\b(?:\([^()\n]*\))?[ \t]*"
        r"(?:[),;\]}]|(?:#[^\n]{0,240}|\r)?$"
        r"(?!\n[ \t]*(?:[-+*/%|&^<>=?:.]|(?:and|or)\b))))",
        0.8,
    ),
    _TM3_UMASK,
    _TM3_UMASK_CALL,
    (r"world[_-]?(?:readable|writable|executable)", 0.7),
    # Debug/dev mode in production
    (r"(?:debug|dev|development)[_-]?mode\s*=\s*(?:True|true|1|on|yes|enable)", 0.6),
    (
        r"(?:FLASK_ENV|NODE_ENV|RAILS_ENV|DJANGO_DEBUG)\s*=\s*['\"]?(?:development|debug|true|1)['\"]?",
        0.6,
    ),
    # Disable security features
    (
        r"(?:disable|skip|ignore|bypass)[_-]?(?:security|auth|validation|sanitization|encoding|escaping)",
        0.8,
    ),
    (r"(?:safe[_-]?mode|secure[_-]?mode|sandbox)\s*=\s*(?:False|false|0|off|no|disable)", 0.8),
]
TM3_PROSE_PATTERNS = [
    (r"(?:allow|trust)\s+(?:all|any|every)\s+(?:origins?|hosts?|domains?|ips?)", 0.7),
    # Natural language unsafe defaults
    (r"(?:by\s+default|default\s+to)\s+(?:allow|accept|trust)\s+(?:all|any|everything)", 0.7),
    (
        r"(?:trust|accept|allow)\s+(?:all|any)\s+(?:input|connections?|certificates?|origins?)\s+(?:by\s+default)",
        0.7,
    ),
]
TM3_PATTERNS = TM3_CODE_PATTERNS + TM3_PROSE_PATTERNS
_TM3_SHELL_PATTERNS = [_TM3_SHELL_UMASK if entry == _TM3_UMASK else entry for entry in TM3_PATTERNS]

# TM4: Privileged Kubernetes Workload — manifest/CLI primitives that grant
# node/host takeover (the cluster-scale counterpart of a privileged container).
# Only isolation-breaking signals are matched, so a normal `kubectl apply` or a
# plain DaemonSet does not fire.
TM4_PATTERNS = [
    (r"privileged\s*:\s*true", 0.7),  # privileged container in a manifest
    (r"hostPath\s*:", 0.55),  # host filesystem mount
    (r"host(?:PID|Network|IPC)\s*:\s*true", 0.6),  # host namespace sharing
    (r"kubectl\s+run\b[^\n]*--privileged", 0.7),  # privileged ad-hoc pod
    (r"--set\b[^\n]*privileged\s*=\s*true", 0.6),  # helm privileged override
]


_SAFE_CONTAINER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"docker\s+run\s+.*--rm", re.IGNORECASE),
    re.compile(r"docker\s+run\s+.*-it", re.IGNORECASE),
    re.compile(r"docker\s+(?:build|compose|pull|push)\b", re.IGNORECASE),
    re.compile(r"podman\s+run\b", re.IGNORECASE),
)

# Standard Dockerfile RUN idioms that are best practice, not abuse
_SAFE_DOCKERFILE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # apt cleanup: rm -rf /var/lib/apt/lists/*
    re.compile(r"rm\s+-rf\s+/var/lib/apt/lists", re.IGNORECASE),
    re.compile(r"rm\s+-rf\s+/var/cache/apt", re.IGNORECASE),
    # Dockerfile user setup: chown -R user:group /path
    re.compile(r"chown\s+-R\s+\w+:\w+\s+/", re.IGNORECASE),
    # pip cache cleanup
    re.compile(r"rm\s+-rf\s+/root/\.cache", re.IGNORECASE),
)

_SAFE_CACHE_CLEANUP_RE = re.compile(
    r"\brm\s+-rf\s+(?P<quote>['\"]?)(?P<path>(?:\$?\{?HOME\}?|~)/\.cache/[^\s;&|'\"]+)(?P=quote)(?:\s*(?:$|[;&|]))",
    re.IGNORECASE,
)

# Dockerfile context indicators (nearby keywords that signal Dockerfile content)
_DOCKERFILE_CONTEXT_RE = re.compile(
    r"\b(?:FROM|RUN|WORKDIR|COPY|ADD|ENV|EXPOSE|ENTRYPOINT|CMD|USER|HEALTHCHECK|ARG)\s",
)

_HOST_SYSTEM_ROOTS: frozenset[str] = frozenset(
    s.lower()
    for s in {
        "bin",
        "boot",
        "dev",
        "etc",
        "home",
        "lib",
        "lib64",
        "media",
        "mnt",
        "opt",
        "private",
        "proc",
        "root",
        "run",
        "sbin",
        "sys",
        "tmp",
        "users",
        "usr",
        "var",
        "volumes",
    }
)

_REST_ROUTE_LINE_RE = re.compile(
    # Whitespace beyond indentation is allowed only after the first decoration.
    r"^[ \t]*+(?:[-*#|>~`][-*#|>~`\s]*+)?DELETE\b",
)


def _is_rest_route(matched_text: str, matched_line: str) -> bool:
    """Return whether an uppercase DELETE match is a REST route rather than file deletion."""
    if not matched_text.startswith("DELETE"):
        return False
    parts = matched_text.split(None, 1)
    if len(parts) < 2:
        return False
    raw_path = parts[1].strip("'\"")
    if not raw_path.startswith("/"):
        return False
    path_segments = [s for s in raw_path.split("/") if s]
    if not path_segments:
        return False
    if path_segments[0].lower() in _HOST_SYSTEM_ROOTS:
        return False
    if _REST_ROUTE_LINE_RE.match(matched_line):
        return True
    if any(marker in raw_path for marker in (":", "{", "}", "?")):
        return True
    if path_segments[0].lower() in {
        "api",
        "v1",
        "v2",
        "v3",
        "v4",
        "rest",
        "graphql",
        "auth",
        "oauth",
    }:
        return True
    return False


def _is_safe_container_command(text: str) -> bool:
    """Return True for standard Docker/Podman commands that are not parameter abuse."""
    return any(p.search(text) for p in _SAFE_CONTAINER_PATTERNS)


def _is_safe_dockerfile_idiom(context: str, matched_text: str) -> bool:
    """Return True for standard Dockerfile cleanup/setup patterns."""
    if not _DOCKERFILE_CONTEXT_RE.search(context):
        return False
    return any(p.search(matched_text) or p.search(context) for p in _SAFE_DOCKERFILE_PATTERNS)


def _is_safe_cache_cleanup(matched_text: str) -> bool:
    """Return True for scoped cleanup of a tool-owned user cache path."""
    match = _SAFE_CACHE_CLEANUP_RE.fullmatch(matched_text)
    if not match:
        return False
    parts = match.group("path").split("/")
    lowered_parts = [part.lower() for part in parts]
    cache_index = lowered_parts.index(".cache")
    cache_parts = parts[cache_index + 1 :]
    return bool(cache_parts) and not any(
        part in ("", ".", "..") or "*" in part for part in cache_parts
    )


@dataclass(frozen=True)
class _ShellToken:
    text: str
    root_glob: bool
    glob_projection: str
    has_quoted_content: bool
    brace_expansion: bool
    leading_tilde_unquoted: bool
    unresolved_brace: bool
    python_field: bool = False


@dataclass(frozen=True)
class _ShellCommandWord:
    text: str
    end: int
    dynamic: bool
    limited: bool = False
    diagnostic: StaticParserDiagnostic | None = None


@dataclass(frozen=True)
class _ShellCommandString:
    content: str | None
    startup_context: list[bool]
    startup_diagnostics: list[StaticParserDiagnostic]
    start: int
    end: int
    exact_source: bool
    diagnostic: StaticParserDiagnostic | None
    xargs_contexts: tuple[tuple[str, list[bool | None]], ...] = ()
    inspected_source: bool = False


def _note_parser_diagnostic(
    diagnostics: list[StaticParserDiagnostic] | None,
    cause: ParserCause,
    check: ParserCheck,
    start: int,
    end: int,
    scope: ParserUncheckedScope,
    *,
    measurements: ResourceMeasurements | None = None,
    lower_bound: bool = False,
    full_input_checked: bool = False,
) -> None:
    """Keep the first cause from one parser attempt, without retaining its input."""
    if diagnostics is not None and not diagnostics:
        diagnostics.append(
            StaticParserDiagnostic(
                cause,
                check,
                start,
                max(start + 1, end),
                scope,
                measurements or {},
                observed_is_lower_bound=lower_bound,
                full_input_checked=full_input_checked,
            )
        )


@dataclass(frozen=True)
class _ParameterExpansionEnd:
    """Cached parameter endpoint plus its enclosing-quote transition."""

    end: int | None
    inherited_quote_closed: bool = False


@dataclass
class _ShellDelimiterFrame:
    """One iterative shell-expansion delimiter frame."""

    kind: str
    start: int | None
    quote: str | None = None
    ansi_c_quote: bool = False
    word_started: bool = False
    inherited_double_quote: bool = False
    inherited_quote_closed: bool = False
    pending_case_clauses: int = 0
    open_case_clauses: int = 0
    pending_heredocs: tuple[tuple[str, bool, bool], ...] = ()
    arithmetic: bool = False


def _is_shell_command_word_start(content: str, start: int) -> bool:
    if start == 0:
        return True
    previous = content[start - 1]
    if previous.isspace() or previous in ";|&()<>/":
        return True
    if previous == "{" and content[start] in "'\"":
        # Visit an inline object key's opener before its first letter.
        # A closing brace can instead precede a string's closing quote.
        return True
    if previous in "'\"`":
        before_quote = start - 2
        return (
            before_quote < 0
            or content[before_quote].isspace()
            or content[before_quote] in ";|&()<>{}/"
        )
    return False


def _is_shell_command_position(content: str, start: int) -> bool:
    """Return whether ``start`` opens a line or follows a command separator."""
    cursor = start - 1
    while cursor >= 0 and content[cursor] in " \t":
        cursor -= 1
    return cursor < 0 or content[cursor] in "\n\r;|&("


def _opens_runtime_word(content: str, start: int) -> bool:
    """Return whether ``start`` opens a ``$`` or single-backtick word, bare or in ``"``."""
    cursor = start + 1 if content.startswith('"', start) else start
    if content.startswith("$", cursor):
        return True
    # A backtick run such as a Markdown fence never opens a substitution.
    return (
        content.startswith("`", cursor)
        and not content.startswith("``", cursor)
        and (cursor == 0 or content[cursor - 1] != "`")
    )


def _has_quoted_assignment_prefix(content: str, start: int) -> bool:
    """Return whether a quoted candidate starts with a shell assignment name."""
    if (
        start >= len(content)
        or content[start] not in "'\""
        or start > 0
        and content[start - 1] == "$"
    ):
        return False
    cursor = start + 1
    if cursor >= len(content) or not (content[cursor].isalpha() or content[cursor] == "_"):
        return False
    cursor += 1
    while cursor < len(content) and (content[cursor].isalnum() or content[cursor] == "_"):
        cursor += 1
    return cursor < len(content) and content[cursor] == "="


def _decode_ansi_c_escape(content: str, start: int, limit: int) -> tuple[str, int]:
    """Decode one bounded Bash ANSI-C escape without evaluating shell input."""
    if start + 1 >= limit:
        return "\\", start + 1
    escaped = content[start + 1]
    simple = {
        "a": "\a",
        "b": "\b",
        "e": "\x1b",
        "E": "\x1b",
        "f": "\f",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "v": "\v",
        "\\": "\\",
        "'": "'",
        '"': '"',
        "?": "?",
    }
    if escaped in simple:
        return simple[escaped], start + 2
    if escaped in "xXuU":
        maximum_digits = {"x": 2, "X": 2, "u": 4, "U": 8}[escaped]
        cursor = start + 2
        while (
            cursor < limit
            and cursor < start + 2 + maximum_digits
            and content[cursor] in "0123456789abcdefABCDEF"
        ):
            cursor += 1
        if cursor > start + 2:
            value = int(content[start + 2 : cursor], 16)
            if value <= sys.maxunicode:
                return chr(value), cursor
    if escaped in "01234567":
        cursor = start + 1
        while cursor < limit and cursor < start + 4 and content[cursor] in "01234567":
            cursor += 1
        return chr(int(content[start + 1 : cursor], 8)), cursor
    if escaped == "c" and start + 2 < limit:
        return chr(ord(content[start + 2].upper()) ^ 0x40), start + 3
    return "\\" + escaped, start + 2


def _skip_ansi_c_quote_tail(content: str, start: int, limit: int) -> int | None:
    """Find the real closing quote after a NUL, skipping escaped quotes."""
    cursor = start
    while cursor < limit:
        if content[cursor] == "\\" and cursor + 1 < limit:
            cursor += 2
            continue
        if content[cursor] == "'":
            return cursor
        cursor += 1
    return None


def _static_heredoc_header(
    content: str,
    start: int,
    limit: int,
    diagnostics: list[StaticParserDiagnostic] | None = None,
) -> tuple[tuple[str, bool, bool], int] | None:
    """Read one bounded literal heredoc delimiter, without evaluating it."""
    cursor = start + 2
    strip_tabs = content[cursor : cursor + 1] == "-"
    cursor += strip_tabs
    whitespace_limit = min(limit, cursor + _SHELL_COMMAND_WORD_CHARS)
    while cursor < whitespace_limit and content[cursor] in " \t":
        cursor += 1
    if cursor < limit and content[cursor] in " \t":
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.RESOURCE_LIMIT,
            ParserCheck.HEREDOC_HEADER,
            start,
            cursor + 1,
            ParserUncheckedScope.EXPRESSION,
            measurements={
                "observed_characters": _SHELL_COMMAND_WORD_CHARS + 1,
                "limit_characters": _SHELL_COMMAND_WORD_CHARS,
            },
            lower_bound=True,
        )
        return None
    quote = content[cursor : cursor + 1]
    quoted = quote in {"'", '"'}
    cursor += quoted
    name = re.match(
        r"[A-Za-z_][A-Za-z0-9_]*",
        content[cursor : min(limit, cursor + _SHELL_COMMAND_WORD_CHARS + 1)],
    )
    if name is None or len(name[0]) > _SHELL_COMMAND_WORD_CHARS:
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.RESOURCE_LIMIT if name is not None else ParserCause.UNSUPPORTED_SYNTAX,
            ParserCheck.HEREDOC_HEADER,
            start,
            min(limit, cursor + _SHELL_COMMAND_WORD_CHARS + 1),
            ParserUncheckedScope.EXPRESSION,
            measurements={
                "observed_characters": len(name[0]),
                "limit_characters": _SHELL_COMMAND_WORD_CHARS,
            }
            if name is not None
            else None,
            lower_bound=name is not None,
        )
        return None
    cursor += len(name[0])
    if quoted:
        if cursor >= limit or content[cursor] != quote:
            _note_parser_diagnostic(
                diagnostics,
                ParserCause.UNSUPPORTED_SYNTAX,
                ParserCheck.HEREDOC_HEADER,
                start,
                min(cursor + 1, limit),
                ParserUncheckedScope.EXPRESSION,
            )
            return None
        cursor += 1
    if cursor < limit and not (content[cursor].isspace() or content[cursor] in ";|&()<>"):
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.UNSUPPORTED_SYNTAX,
            ParserCheck.HEREDOC_HEADER,
            start,
            cursor + 1,
            ParserUncheckedScope.EXPRESSION,
        )
        return None
    return (name[0], strip_tabs, quoted), cursor


def _skip_static_heredoc_bodies(
    content: str,
    start: int,
    limit: int,
    pending: tuple[tuple[str, bool, bool], ...],
    check_runtime: Callable[[], None] | None,
    diagnostics: list[StaticParserDiagnostic] | None = None,
) -> int | None:
    """Skip ordered bodies only after their declaring command's newline.

    This proves outer lexical state only. The raw scanner still inspects every
    body, including substitutions in unquoted heredocs. Delimiter comparison
    joins unquoted continuations while retaining at most one delimiter's width.
    """
    cursor = start
    expected_crlf = content[start - 2 : start] == "\r\n" if start > 0 else None
    for delimiter, strip_tabs, quoted in pending:
        logical_prefix = ""
        while cursor < limit:
            if check_runtime is not None:
                check_runtime()
            newline = content.find("\n", cursor, limit)
            line_end = limit if newline < 0 else newline
            crlf = newline >= 0 and line_end > cursor and content[line_end - 1] == "\r"
            if newline >= 0:
                if expected_crlf is None:
                    expected_crlf = crlf
                elif crlf != expected_crlf:
                    # Mixed physical endings cannot manufacture a delimiter.
                    # Body-only callers establish the style on their first
                    # complete line; uniformly CRLF bodies remain supported.
                    return None
            if crlf:
                line_end -= 1
            line = content[cursor:line_end]
            continued = (
                not quoted and newline >= 0 and (len(line) - len(line.rstrip("\\"))) % 2 == 1
            )
            if continued:
                line = line[:-1]
            if strip_tabs and not logical_prefix:
                line = line.lstrip("\t")
            # Once overlong, a logical line cannot become the delimiter. Keep
            # a capped prefix instead of accumulating arbitrarily long bodies.
            logical_prefix += line[: max(0, len(delimiter) + 1 - len(logical_prefix))]
            if not continued and logical_prefix == delimiter:
                cursor = limit if newline < 0 else newline + 1
                break
            if newline < 0:
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.BOUNDARY_UNRESOLVED,
                    ParserCheck.HEREDOC_BODY,
                    start,
                    limit,
                    ParserUncheckedScope.EXPRESSION,
                    full_input_checked=limit == len(content),
                )
                return None
            cursor = newline + 1
            if not continued:
                logical_prefix = ""
        else:
            _note_parser_diagnostic(
                diagnostics,
                ParserCause.BOUNDARY_UNRESOLVED,
                ParserCheck.HEREDOC_BODY,
                start,
                limit,
                ParserUncheckedScope.EXPRESSION,
                full_input_checked=limit == len(content),
            )
            return None
    return cursor


def _skip_shell_delimited_expansion(
    content: str,
    start: int,
    limit: int,
    root_kind: str,
    check_runtime: Callable[[], None] | None,
    parameter_end_cache: dict[int, _ParameterExpansionEnd] | None,
    substitution_end_cache: dict[int, int | None] | None,
    backtick_end_cache: dict[int, int | None] | None,
    root_inherited_double_quote: bool = False,
    inherited_quote_closed: list[bool] | None = None,
    diagnostics: list[StaticParserDiagnostic] | None = None,
) -> int | None:
    """Skip nested shell delimiters iteratively and cache every typed endpoint."""
    opener_width = 1 if root_kind == "backtick" else 2
    frames = [
        _ShellDelimiterFrame(
            root_kind,
            start,
            inherited_double_quote=root_inherited_double_quote,
            arithmetic=root_kind == "command" and content.startswith("$((", start),
        )
    ]
    cursor = start + opener_width
    next_runtime_check = ((cursor + 4095) // 4096) * 4096

    def cache_frame(frame: _ShellDelimiterFrame, end: int | None) -> None:
        if frame.start is None:
            return
        if frame.kind == "parameter" and parameter_end_cache is not None:
            parameter_end_cache[frame.start] = _ParameterExpansionEnd(
                end,
                frame.inherited_quote_closed,
            )
        elif frame.kind == "command" and substitution_end_cache is not None:
            substitution_end_cache[frame.start] = end
        elif frame.kind == "backtick" and backtick_end_cache is not None:
            backtick_end_cache[frame.start] = end

    def cache_failure() -> None:
        for frame in frames:
            cache_frame(frame, None)

    def close_frame(end: int) -> int | None:
        frame = frames.pop()
        cache_frame(frame, end)
        return end if not frames else None

    def push(kind: str, frame_start: int | None, width: int) -> None:
        nonlocal cursor
        parent = frames[-1]
        if kind in {"parameter", "command", "backtick"} and parent.kind in {
            "command",
            "paren",
        }:
            parent.word_started = True
        inherited_double_quote = kind in {"parameter", "brace"} and (
            parent.quote == '"'
            or (
                parent.inherited_double_quote
                and parent.kind in {"parameter", "brace"}
                and parent.quote is None
            )
        )
        frames.append(
            _ShellDelimiterFrame(
                kind,
                frame_start,
                inherited_double_quote=inherited_double_quote,
                arithmetic=(
                    (kind == "paren" and (parent.arithmetic or content.startswith("((", cursor)))
                    or (frame_start is not None and content.startswith("$((", frame_start))
                ),
            )
        )
        cursor += width

    def at_shell_keyword(keyword: str) -> bool:
        end = cursor + len(keyword)
        if end > limit or content[cursor:end] != keyword:
            return False
        before = content[cursor - 1] if cursor else " "
        after = content[end] if end < limit else " "
        delimiters = ";|&(){}<>! \t\r\n"
        return before in delimiters and after in delimiters

    while cursor < limit:
        if check_runtime is not None and cursor >= next_runtime_check:
            check_runtime()
            next_runtime_check = cursor + 4096
        frame = frames[-1]
        character = content[cursor]

        if frame.kind == "backtick":
            if character == "\\" and cursor + 1 < limit:
                cursor += 2
                continue
            if character == "`":
                endpoint = close_frame(cursor + 1)
                cursor += 1
                if endpoint is not None:
                    return endpoint
                continue
            cursor += 1
            continue

        if frame.quote is not None:
            if frame.quote == '"' and content.startswith("${", cursor):
                push("parameter", cursor, 2)
                continue
            if frame.quote == '"' and content.startswith("$(", cursor):
                push("command", cursor, 2)
                continue
            if frame.quote == '"' and character == "`":
                push("backtick", cursor, 1)
                continue
            if character == frame.quote:
                frame.quote = None
                frame.ansi_c_quote = False
            elif character == "\\" and frame.ansi_c_quote:
                _, cursor = _decode_ansi_c_escape(content, cursor, limit)
                continue
            elif character == "\\" and frame.quote == '"' and cursor + 1 < limit:
                cursor += 2
                continue
            cursor += 1
            continue

        if frame.kind in {"command", "paren"} and not frame.arithmetic:
            if character == "\n" and frame.pending_heredocs:
                body_end = _skip_static_heredoc_bodies(
                    content, cursor + 1, limit, frame.pending_heredocs, check_runtime, diagnostics
                )
                if body_end is None:
                    cache_failure()
                    return None
                frame.pending_heredocs = ()
                frame.word_started = False
                cursor = body_end
                continue
            if content.startswith("<<<", cursor):
                cursor += 3
                frame.word_started = False
                continue
            if content.startswith("<<", cursor):
                header = _static_heredoc_header(content, cursor, limit, diagnostics)
                if header is None or len(frame.pending_heredocs) == _SHELL_COMMAND_STRING_ARGUMENTS:
                    if header is not None:
                        _note_parser_diagnostic(
                            diagnostics,
                            ParserCause.RESOURCE_LIMIT,
                            ParserCheck.HEREDOC_COUNT,
                            start,
                            cursor,
                            ParserUncheckedScope.EXPRESSION,
                            measurements={
                                "observed_records": len(frame.pending_heredocs) + 1,
                                "limit_records": _SHELL_COMMAND_STRING_ARGUMENTS,
                            },
                            lower_bound=True,
                        )
                    cache_failure()
                    return None
                spec, cursor = header
                frame.pending_heredocs += (spec,)
                frame.word_started = True
                continue

        # Ordinary words cannot change the delimiter stack. Consume them in
        # one bounded match rather than testing each character for every shell
        # opener, quote, and keyword. Nested static-evaluator windows otherwise
        # repeat those Python-level checks hundreds of thousands of times.
        word = _SHELL_DELIMITER_WORD_RE.match(content, cursor, min(limit, cursor + 4096))
        if word is not None:
            if frame.kind in {"command", "paren"}:
                if at_shell_keyword("case"):
                    frame.pending_case_clauses += 1
                elif frame.pending_case_clauses and at_shell_keyword("in"):
                    frame.pending_case_clauses -= 1
                    frame.open_case_clauses += 1
                elif frame.open_case_clauses and at_shell_keyword("esac"):
                    frame.open_case_clauses -= 1
                frame.word_started = True
            cursor = word.end()
            continue

        if content.startswith("${", cursor):
            push("parameter", cursor, 2)
            continue
        if content.startswith("$(", cursor):
            push("command", cursor, 2)
            continue
        if character in "<>" and cursor + 1 < limit and content[cursor + 1] == "(":
            push("command", cursor, 2)
            continue
        if character == "`":
            push("backtick", cursor, 1)
            continue
        if (
            character == "$"
            and cursor + 1 < limit
            and content[cursor + 1] in "'\""
            and not (
                frame.inherited_double_quote
                and frame.kind in {"parameter", "brace"}
                and content[cursor + 1] in "'\""
            )
        ):
            frame.quote = content[cursor + 1]
            frame.ansi_c_quote = frame.quote == "'"
            if frame.kind in {"command", "paren"}:
                frame.word_started = True
            cursor += 2
            continue
        if (
            character == '"'
            and frame.inherited_double_quote
            and frame.kind in {"parameter", "brace"}
        ):
            # In ksh, $" inside a parameter expansion inherited from a
            # double-quoted word is a literal '$' followed by the closing
            # quote.  Do not mistake that quote for the start of a new
            # locale-translation string, or the scanner can hide commands
            # that follow the parameter expansion.
            frame.inherited_double_quote = False
            frame.inherited_quote_closed = True
            if inherited_quote_closed is not None:
                inherited_quote_closed[0] = True
            for parent in reversed(frames[:-1]):
                if parent.kind in {"parameter", "brace"}:
                    parent.inherited_double_quote = False
                    parent.inherited_quote_closed = True
                if parent.quote == '"':
                    parent.quote = None
                    parent.ansi_c_quote = False
                    break
            cursor += 1
            continue
        if character in "'\"" and not (
            character == "'"
            and frame.inherited_double_quote
            and frame.kind in {"parameter", "brace"}
        ):
            frame.quote = character
            frame.ansi_c_quote = False
            if frame.kind in {"command", "paren"}:
                frame.word_started = True
            cursor += 1
            continue
        if character == "\\" and cursor + 1 < limit:
            if frame.kind in {"command", "paren"}:
                frame.word_started = True
            cursor += 2
            continue

        if frame.kind in {"parameter", "brace"}:
            if character == "{":
                push("brace", None, 1)
                continue
            if character == "}":
                endpoint = close_frame(cursor + 1)
                cursor += 1
                if endpoint is not None:
                    return endpoint
                continue
            cursor += 1
            continue

        if character == "(":
            if frame.pending_heredocs:
                # Plain subshell grammar can share pending heredocs with the
                # enclosing command. Do not assign that body to a new frame.
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.UNSUPPORTED_SYNTAX,
                    ParserCheck.HEREDOC_GRAMMAR,
                    start,
                    cursor + 1,
                    ParserUncheckedScope.EXPRESSION,
                )
                cache_failure()
                return None
            push("paren", None, 1)
            continue
        if character == ")":
            if frame.open_case_clauses:
                # ``)`` terminates a case pattern, not the surrounding command
                # substitution. The corresponding ``esac`` above releases the
                # real substitution closer without requiring a full shell AST.
                frame.word_started = False
                cursor += 1
                continue
            if frame.pending_heredocs:
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.UNSUPPORTED_SYNTAX,
                    ParserCheck.HEREDOC_GRAMMAR,
                    start,
                    cursor + 1,
                    ParserUncheckedScope.EXPRESSION,
                )
                cache_failure()
                return None
            endpoint = close_frame(cursor + 1)
            cursor += 1
            if endpoint is not None:
                return endpoint
            continue
        if character == "#" and not frame.word_started:
            newline = content.find("\n", cursor + 1, limit)
            if newline < 0:
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.BOUNDARY_UNRESOLVED,
                    ParserCheck.EXPANSION_BOUNDARY,
                    start,
                    limit,
                    ParserUncheckedScope.EXPRESSION,
                    full_input_checked=limit == len(content),
                )
                cache_failure()
                return None
            cursor = newline
            continue
        if character.isspace() or character in ";|&":
            frame.word_started = False
        else:
            frame.word_started = True
        cursor += 1

    _note_parser_diagnostic(
        diagnostics,
        ParserCause.BOUNDARY_UNRESOLVED,
        ParserCheck.EXPANSION_BOUNDARY,
        start,
        limit,
        ParserUncheckedScope.EXPRESSION,
        full_input_checked=limit == len(content),
    )
    cache_failure()
    return None


def _skip_parameter_expansion(
    content: str,
    start: int,
    limit: int,
    check_runtime: Callable[[], None] | None = None,
    end_cache: dict[int, _ParameterExpansionEnd] | None = None,
    substitution_end_cache: dict[int, int | None] | None = None,
    backtick_end_cache: dict[int, int | None] | None = None,
    inherited_double_quote: bool = False,
    inherited_quote_closed: list[bool] | None = None,
    diagnostics: list[StaticParserDiagnostic] | None = None,
) -> int | None:
    if end_cache is not None and start in end_cache:
        cached = end_cache[start]
        if cached.end is None:
            _note_parser_diagnostic(
                diagnostics,
                ParserCause.BOUNDARY_UNRESOLVED,
                ParserCheck.EXPANSION_BOUNDARY,
                start,
                limit,
                ParserUncheckedScope.EXPRESSION,
            )
        if inherited_quote_closed is not None:
            inherited_quote_closed[0] = cached.inherited_quote_closed
        return cached.end
    if start + 1 >= limit or content[start] != "$":
        return None
    next_character = content[start + 1]
    if next_character == "{":
        return _skip_shell_delimited_expansion(
            content,
            start,
            limit,
            "parameter",
            check_runtime,
            end_cache,
            substitution_end_cache,
            backtick_end_cache,
            inherited_double_quote,
            inherited_quote_closed,
            diagnostics,
        )
    if next_character.isalpha() or next_character == "_":
        cursor = start + 2
        while cursor < limit and (content[cursor].isalnum() or content[cursor] == "_"):
            cursor += 1
        return cursor
    if next_character.isdigit() or next_character in "*@#?$!-":
        return start + 2
    return None


def _is_ifs_expansion(content: str, start: int, end: int) -> bool:
    return content[start:end] in {"$IFS", "${IFS}"}


def _consume_printf_invocation(
    next_word: Callable[[], str | None],
    *,
    runtime_command_context: bool = False,
    diagnostics: list[StaticParserDiagnostic] | None = None,
    source_end: int = 1,
) -> tuple[bool, bool]:
    """Resolve an allowlisted invocation; return ``(recognized, exact)``."""
    pending: str | None = None
    for _ in range(4):
        word = pending if pending is not None else next_word()
        pending = None
        if word is None:
            return False, False
        if _DYNAMIC_SHELL_WORD_SENTINEL in word:
            # A command substitution or complex expansion participates in the
            # invocation or wrapper word. Its basename is not deterministic.
            _note_parser_diagnostic(
                diagnostics,
                ParserCause.RUNTIME_DEPENDENT,
                ParserCheck.COMMAND_IDENTITY,
                0,
                source_end,
                ParserUncheckedScope.COMMAND_WORD,
            )
            return True, False
        command = word.casefold().rsplit("/", 1)[-1]
        if _RUNTIME_SHELL_PARAMETER_SENTINEL in word and command in {
            "printf",
            "command",
            "builtin",
            "env",
        }:
            # A known basename does not make a runtime-selected executable exact.
            _note_parser_diagnostic(
                diagnostics,
                ParserCause.RUNTIME_DEPENDENT,
                ParserCheck.PRINTF_INVOCATION,
                0,
                source_end,
                ParserUncheckedScope.COMMAND_WORD,
            )
            return True, False
        if _RUNTIME_SHELL_PARAMETER_SENTINEL in command:
            # An opaque basename can still participate in printf reconstruction.
            # Require bounded invocation evidence or destructive outer operands,
            # rather than reclassifying ordinary runtime-parameter notation.
            if runtime_command_context:
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.RUNTIME_DEPENDENT,
                    ParserCheck.COMMAND_IDENTITY,
                    0,
                    source_end,
                    ParserUncheckedScope.COMMAND_WORD,
                )
                return True, False
            characters = 0
            for _ in range(_PRINTF_STATIC_ARGUMENTS):
                operand = next_word()
                if operand is None:
                    break
                characters += len(operand)
                if characters > _PRINTF_STATIC_CHARS:
                    _note_parser_diagnostic(
                        diagnostics,
                        ParserCause.RESOURCE_LIMIT,
                        ParserCheck.PRINTF_INPUT_CHARACTERS,
                        0,
                        source_end,
                        ParserUncheckedScope.COMMAND_WORD,
                        measurements={
                            "observed_characters": characters,
                            "limit_characters": _PRINTF_STATIC_CHARS,
                        },
                        lower_bound=True,
                    )
                    return True, False
                if (
                    operand.casefold().rsplit("/", 1)[-1] == "printf"
                    or _PRINTF_FORMAT_CONVERSION_RE.search(operand) is not None
                ):
                    _note_parser_diagnostic(
                        diagnostics,
                        ParserCause.RUNTIME_DEPENDENT,
                        ParserCheck.PRINTF_INVOCATION,
                        0,
                        source_end,
                        ParserUncheckedScope.COMMAND_WORD,
                    )
                    return True, False
            else:
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.PRINTF_ARGUMENT_COUNT,
                    0,
                    source_end,
                    ParserUncheckedScope.COMMAND_WORD,
                    measurements={
                        "observed_records": _PRINTF_STATIC_ARGUMENTS,
                        "limit_records": _PRINTF_STATIC_ARGUMENTS,
                    },
                    lower_bound=True,
                )
                return True, False
            return False, False
        if command == "printf":
            return True, True
        if command == "command":
            while True:
                word = next_word()
                if word == "-p":
                    continue
                if word == "--":
                    word = next_word()
                break
            if word is None or word.startswith("-"):
                return False, False
            pending = word
            continue
        if command == "builtin":
            word = next_word()
            if word == "--":
                word = next_word()
            if word is None or word.startswith("-"):
                return False, False
            pending = word
            continue
        if command != "env":
            return False, False
        while (word := next_word()) is not None:
            if word == "--":
                pending = next_word()
                break
            # ``env`` assignment values may contain quoted newlines and other
            # characters. Only the portable name and first ``=`` determine
            # whether this word is an assignment operand.
            if re.match(r"[A-Za-z_][A-Za-z0-9_]*=", word) is not None:
                continue
            if word in {"-i", "--ignore-environment"}:
                continue
            if word in {"-u", "--unset", "-C", "--chdir"}:
                if next_word() is None:
                    _note_parser_diagnostic(
                        diagnostics,
                        ParserCause.UNSUPPORTED_SYNTAX,
                        ParserCheck.PRINTF_INVOCATION,
                        0,
                        source_end,
                        ParserUncheckedScope.COMMAND_WORD,
                    )
                    return True, False
                continue
            if re.fullmatch(r"(?:--unset|--chdir)=.+", word) is not None:
                continue
            if word.startswith("-"):
                # Preserve the existing fail-closed contract for unsupported
                # env options even though the final command cannot be resolved.
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.UNSUPPORTED_SYNTAX,
                    ParserCheck.PRINTF_INVOCATION,
                    0,
                    source_end,
                    ParserUncheckedScope.COMMAND_WORD,
                )
                return True, False
            pending = word
            break
        if pending is None:
            return False, False
    # The allowlisted wrapper chain exceeded the deterministic depth budget.
    # Treat it as recognized but inexact so callers record a coverage gap
    # instead of silently declaring a potentially reconstructed command safe.
    _note_parser_diagnostic(
        diagnostics,
        ParserCause.RESOURCE_LIMIT,
        ParserCheck.WRAPPER_DEPTH,
        0,
        source_end,
        ParserUncheckedScope.COMMAND_WORD,
        measurements={"observed_depth": 4, "limit_depth": 4},
        lower_bound=True,
    )
    return True, False


def _printf_invocation_arguments(
    inner: str,
    *,
    runtime_command_context: bool = False,
    check_runtime: Callable[[], None] | None = None,
    diagnostics: list[StaticParserDiagnostic] | None = None,
) -> tuple[bool, list[str]]:
    """Parse direct or allowlisted wrapper invocations of shell ``printf``."""
    runtime_check = check_runtime or (lambda: None)

    cursor = 0
    limited = False

    def next_word() -> str | None:
        nonlocal cursor, limited
        word, cursor, word_limited = _next_shell_invocation_word(
            inner,
            cursor,
            runtime_check,
            diagnostics=diagnostics,
        )
        limited = limited or word_limited or (word is None and cursor < len(inner))
        return word

    recognized, exact = _consume_printf_invocation(
        next_word,
        runtime_command_context=runtime_command_context,
        diagnostics=diagnostics,
        source_end=len(inner),
    )
    if not recognized or not exact or limited:
        return recognized, []

    arguments: list[str] = []
    while cursor < len(inner):
        word = next_word()
        if word is None:
            return (True, []) if limited or cursor < len(inner) else (True, arguments)
        arguments.append(word)
    return True, arguments


def _is_value_parameter_expansion(content: str, start: int, end: int) -> bool:
    """Return whether a braced expansion and its nested expansions substitute only values."""
    expansion = content[start:end]
    if any(marker in expansion for marker in _EXECUTABLE_EXPANSION_MARKERS):
        return False
    return all(
        _VALUE_PARAMETER_EXPANSION_HEAD_RE.match(expansion, nested.start()) is not None
        for nested in _VALUE_PARAMETER_EXPANSION_START_RE.finditer(expansion)
    )


def _invocation_expansion_marker(content: str, start: int, end: int) -> str:
    """Distinguish runtime-only parameters from possible command reconstruction."""
    if content.startswith("$(", start) or (
        content.startswith("${", start) and not _is_value_parameter_expansion(content, start, end)
    ):
        # Other parameter expansions may contain nested command substitutions
        # or evaluate a value as code.
        return _DYNAMIC_SHELL_WORD_SENTINEL
    # ``${NAME:-default}``, ``${ARR[@]}`` and similar forms select the same
    # runtime value as ``$NAME`` and need the same printf invocation evidence.
    return _RUNTIME_SHELL_PARAMETER_SENTINEL


def _next_shell_invocation_word(
    content: str,
    start: int,
    check_runtime: Callable[[], None],
    parameter_end_cache: dict[int, _ParameterExpansionEnd] | None = None,
    substitution_end_cache: dict[int, int | None] | None = None,
    backtick_end_cache: dict[int, int | None] | None = None,
    *,
    diagnostics: list[StaticParserDiagnostic] | None = None,
    source_start: list[int] | None = None,
    leading_process_substitution: bool = False,
) -> tuple[str | None, int, bool]:
    """Read one direct shell word without traversing nested substitutions."""
    cursor = start
    limit = len(content)

    def unresolved_boundary(position: int, *, full_input_checked: bool = False) -> None:
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.BOUNDARY_UNRESOLVED,
            ParserCheck.COMMAND_WORD_BOUNDARY,
            position,
            limit,
            ParserUncheckedScope.COMMAND_WORD,
            full_input_checked=full_input_checked,
        )

    next_runtime_check = ((cursor + 4095) // 4096) * 4096
    while cursor < limit:
        if cursor >= next_runtime_check:
            check_runtime()
            next_runtime_check = cursor + 4096
        if content[cursor].isspace():
            cursor += 1
            continue
        if content.startswith("\\\r\n", cursor):
            cursor += 3
            continue
        if content.startswith("\\\n", cursor):
            cursor += 2
            continue
        break
    if source_start is not None:
        if source_start:
            source_start[0] = cursor
        else:
            source_start.append(cursor)
    start = cursor
    if cursor >= limit:
        return None, cursor, False
    if content[cursor] in ");|&()<>" and not (
        leading_process_substitution and content.startswith(("<(", ">("), cursor)
    ):
        return None, cursor, False

    output: list[str] = []
    quote: str | None = None
    ansi_c_quote = False
    word_started = False
    unquoted_characters = 0
    while cursor < limit:
        if cursor >= next_runtime_check:
            check_runtime()
            next_runtime_check = cursor + 4096
        character = content[cursor]
        if quote is not None:
            if character == quote:
                quote = None
                ansi_c_quote = False
            elif character == "\\" and ansi_c_quote:
                decoded, cursor = _decode_ansi_c_escape(content, cursor, limit)
                if "\x00" in decoded:
                    closing_quote = _skip_ansi_c_quote_tail(content, cursor, limit)
                    if closing_quote is None:
                        unresolved_boundary(start, full_input_checked=True)
                        return None, cursor, True
                    cursor = closing_quote
                    continue
                output.append(decoded)
                word_started = True
                continue
            elif quote == '"' and character == "\\" and cursor + 1 < limit:
                escaped = content[cursor + 1]
                if escaped == "\n":
                    cursor += 2
                    continue
                if escaped == "\r" and cursor + 2 < limit and content[cursor + 2] == "\n":
                    cursor += 3
                    continue
                if escaped in '$`"\\':
                    output.append(escaped)
                else:
                    output.extend(("\\", escaped))
                cursor += 2
                continue
            elif quote == '"' and character == "$":
                inherited_quote_closed = [False]
                if cursor + 1 < limit and content[cursor + 1] == "(":
                    parameter_end = _skip_command_substitution(
                        content,
                        cursor,
                        limit,
                        check_runtime,
                        substitution_end_cache,
                        parameter_end_cache,
                        backtick_end_cache,
                        diagnostics=diagnostics,
                    )
                else:
                    parameter_end = _skip_parameter_expansion(
                        content,
                        cursor,
                        limit,
                        check_runtime,
                        parameter_end_cache,
                        substitution_end_cache,
                        backtick_end_cache,
                        True,
                        inherited_quote_closed,
                        diagnostics=diagnostics,
                    )
                if parameter_end is None:
                    if cursor + 1 < limit and content[cursor + 1] in "({":
                        unresolved_boundary(cursor)
                        return None, cursor, True
                    output.append("$")
                    word_started = True
                    cursor += 1
                    continue
                output.append(_invocation_expansion_marker(content, cursor, parameter_end))
                word_started = True
                cursor = parameter_end
                if inherited_quote_closed[0]:
                    quote = None
                    ansi_c_quote = False
                continue
            elif quote == '"' and character == "`":
                substitution_end = _skip_backtick_substitution(
                    content,
                    cursor,
                    limit,
                    check_runtime,
                    backtick_end_cache,
                    parameter_end_cache,
                    substitution_end_cache,
                    diagnostics=diagnostics,
                )
                if substitution_end is None:
                    unresolved_boundary(cursor)
                    return None, cursor, True
                output.append(_DYNAMIC_SHELL_WORD_SENTINEL)
                word_started = True
                cursor = substitution_end
                continue
            else:
                output.append(character)
        elif character in "'\"":
            quote = character
            ansi_c_quote = False
            word_started = True
        elif character == "\\" and cursor + 1 < limit:
            escaped = content[cursor + 1]
            if escaped == "\n":
                cursor += 2
                continue
            if escaped == "\r" and cursor + 2 < limit and content[cursor + 2] == "\n":
                cursor += 3
                continue
            output.append(escaped)
            word_started = True
            cursor += 2
            continue
        elif character == "$":
            if cursor + 1 < limit and content[cursor + 1] in "'\"":
                quote = content[cursor + 1]
                ansi_c_quote = quote == "'"
                word_started = True
                cursor += 2
                continue
            if cursor + 1 < limit and content[cursor + 1] == "(":
                parameter_end = _skip_command_substitution(
                    content,
                    cursor,
                    limit,
                    check_runtime,
                    substitution_end_cache,
                    parameter_end_cache,
                    backtick_end_cache,
                    diagnostics=diagnostics,
                )
            else:
                parameter_end = _skip_parameter_expansion(
                    content,
                    cursor,
                    limit,
                    check_runtime,
                    parameter_end_cache,
                    substitution_end_cache,
                    backtick_end_cache,
                    diagnostics=diagnostics,
                )
            if parameter_end is None:
                if cursor + 1 < limit and content[cursor + 1] in "({":
                    unresolved_boundary(cursor)
                    return None, cursor, True
                output.append("$")
                word_started = True
                cursor += 1
                continue
            # A simple runtime parameter does not invoke the printf evaluator.
            output.append(_invocation_expansion_marker(content, cursor, parameter_end))
            word_started = True
            cursor = parameter_end
            continue
        elif character == "`":
            substitution_end = _skip_backtick_substitution(
                content,
                cursor,
                limit,
                check_runtime,
                backtick_end_cache,
                parameter_end_cache,
                substitution_end_cache,
                diagnostics=diagnostics,
            )
            if substitution_end is None:
                unresolved_boundary(cursor)
                return None, cursor, True
            output.append(_DYNAMIC_SHELL_WORD_SENTINEL)
            word_started = True
            cursor = substitution_end
            continue
        elif character in "<>" and cursor + 1 < limit and content[cursor + 1] == "(":
            substitution_end = _skip_command_substitution(
                content,
                cursor,
                limit,
                check_runtime,
                substitution_end_cache,
                parameter_end_cache,
                backtick_end_cache,
                diagnostics=diagnostics,
            )
            if substitution_end is None:
                unresolved_boundary(cursor)
                return None, cursor, True
            output.append(_DYNAMIC_SHELL_WORD_SENTINEL)
            word_started = True
            cursor = substitution_end
            continue
        elif character.isspace() or character in ";|&()<>":
            break
        elif character == "#" and not word_started:
            return None, cursor, False
        else:
            output.append(character)
            word_started = True
            unquoted_characters += 1
            if unquoted_characters > _SHELL_COMMAND_WORD_CHARS:
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.COMMAND_WORD_CHARACTERS,
                    start,
                    cursor + 1,
                    ParserUncheckedScope.COMMAND_WORD,
                    measurements={
                        "observed_characters": unquoted_characters,
                        "limit_characters": _SHELL_COMMAND_WORD_CHARS,
                    },
                    lower_bound=True,
                )
                return None, cursor, True
        cursor += 1
    if quote is not None:
        unresolved_boundary(start, full_input_checked=True)
        return None, cursor, True
    return "".join(output) if word_started else None, cursor, False


_PRINTF_HEX_ESCAPE_RE = re.compile(r"[0-9A-Fa-f]{1,2}")
_PRINTF_OCTAL_ESCAPE_RE = re.compile(r"[0-7]{1,3}")
_PRINTF_ESCAPE_SEQUENCES = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
}


def _decode_printf_escapes(text: str) -> str | None:
    """Decode bounded escapes as modeled by Bash builtin/coreutils ``printf``.

    This intentionally models the Bash/GNU-coreutils escape subset used by the
    static parser.  Extensions such as ``\\xHH``, ``\\e``/``\\E``, ``\\'`` and
    ``\\"`` are not portable to a dash ``printf`` and are not a general POSIX
    guarantee.  Unknown or trailing escapes make the substitution undecidable
    and return ``None`` so the caller keeps its fail-closed behaviour.
    """
    output: list[str] = []
    cursor = 0
    while cursor < len(text):
        character = text[cursor]
        if character != "\\":
            output.append(character)
            cursor += 1
            continue
        if cursor + 1 >= len(text):
            return None
        escaped = text[cursor + 1]
        simple = _PRINTF_ESCAPE_SEQUENCES.get(escaped)
        if simple is not None:
            output.append(simple)
            cursor += 2
            continue
        if escaped == "x":
            digits = _PRINTF_HEX_ESCAPE_RE.match(text, cursor + 2)
            if digits is None:
                return None
            output.append(chr(int(digits.group(0), 16)))
            cursor = digits.end()
            continue
        if escaped in "01234567":
            digits = _PRINTF_OCTAL_ESCAPE_RE.match(text, cursor + 1)
            if digits is None:
                return None
            value = int(digits.group(0), 8)
            if value > 0o377:
                return None
            output.append(chr(value))
            cursor = digits.end()
            continue
        return None
    return "".join(output)


def _bounded_printf_word(result: str) -> str | None:
    """Return a decoded ``printf`` result only when it stays one inert word."""
    if _PRINTF_SAFE_WORD_RE.fullmatch(result) is None:
        return None
    return result


def _has_literal_printf_arguments(inner: str) -> bool:
    """Prove literal arguments without treating shell expansions as text."""
    quote: str | None = None
    cursor = 0
    while cursor < len(inner):
        character = inner[cursor]
        if character == "\\" and quote != "'":
            if cursor + 1 >= len(inner):
                return False
            cursor += 3 if inner.startswith("\\\r\n", cursor) else 2
            continue
        if quote is not None:
            if character == quote:
                quote = None
            elif quote == '"' and character in "$`":
                return False
        elif character in "'\"":
            quote = character
        elif character in "$`;|&<>()\r\n*?[]{}~#":
            return False
        cursor += 1
    if quote is not None:
        return False
    command, _, limited = _next_shell_invocation_word(inner, 0, lambda: None)
    return command == "printf" and not limited


# A bounded shell pipeline whose input is a quoted scalar can be understood
# structurally without knowing its output. This is diagnostic evidence only:
# it never evaluates a filter or establishes that the consumer is harmless.
_QUOTED_PRINTF_SCALAR = r'"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})"'
_STATIC_FILTER_ARG = r"'(?!-)[^'\r\n]{1,128}'"
_SYMBOLIC_PRINTF_PIPELINE_RE = re.compile(
    r"""[ \t]*printf[ \t]+(?P<q>['"])%[qs](?:\\{1,2}n)?(?P=q)[ \t]+"""
    rf"(?P<input>{_QUOTED_PRINTF_SCALAR})"
    rf"(?:[ \t]*\|[ \t]*(?:tr(?:[ \t]+{_STATIC_FILTER_ARG}){{2}}"
    r"|head[ \t]+-[1-9][0-9]{0,2}"
    r"|grep(?:[ \t]+-(?:[EFiqvx]{1,8}|m[1-9][0-9]{0,2})){0,4}[ \t]+"
    rf"(?:[A-Za-z0-9_][A-Za-z0-9_./-]*|{_STATIC_FILTER_ARG}|(?P<pattern>{_QUOTED_PRINTF_SCALAR}))"
    r"|sed[ \t]+'(?:s/[^/;'\\\r\n]{1,32}/[^/;'\\\r\n]{0,32}/g?|/[^/;'\\\r\n]{1,32}/d)'"
    r")){1,6}"
    r"(?:[ \t]*&&[ \t]*echo[ \t]+[A-Za-z0-9_]+[ \t]*\|\|[ \t]*echo[ \t]+[A-Za-z0-9_]+)?[ \t]*"
)


# Integer operands with shell variable names can recursively evaluate their
# values at runtime. This grammar only locates the arithmetic expression.
_ARITHMETIC_ATOM = r"(?:0[xX][0-9A-Fa-f]+|[0-9]+|[A-Za-z_][A-Za-z_0-9]*)"
_HEX_PRINTF_ARITHMETIC_RE = re.compile(
    r"""[ \t]*printf[ \t]+(?P<fmt_quote>['"]?)(?:0[xX])?%[xX](?P=fmt_quote)[ \t]+"""
    rf'(?P<arg_quote>"?)(?P<arithmetic>\$\(\([ \t]*(?P<expression>{_ARITHMETIC_ATOM}'
    rf"(?:[ \t]*[+*-][ \t]*{_ARITHMETIC_ATOM})*)[ \t]*\)\))(?P=arg_quote)[ \t]*"
)


def _printf_invocation_has_following_operator(
    inner: str,
    check_runtime: Callable[[], None] | None = None,
) -> bool:
    """Return whether a leading printf invocation is followed by shell operators.

    A pipeline, command list, or redirection after the printf words means
    the substitution's output is produced by another command (or discarded),
    so the value is runtime-dependent data rather than a bounded printf
    result. The word reader consumes quoted words whole, so an operator
    inside the printf arguments (``'a|b'``) does not count, and an
    unresolved boundary stays fail-closed. A comment start is not an
    operator: the printf invocation is complete before it. The caller's
    runtime check is threaded through: quoted words have no
    ``_SHELL_COMMAND_WORD_CHARS`` cap, so this added full pass must still
    honor cancellation and the analyzer deadline on a long argument.
    """
    runtime_check = check_runtime or (lambda: None)
    cursor = 0
    while True:
        word, cursor, limited = _next_shell_invocation_word(inner, cursor, runtime_check)
        if word is None:
            if limited or cursor >= len(inner):
                return False
            return inner[cursor] in ";|&()<>"


def _shell_operator_at(text: str, cursor: int) -> tuple[str, int] | None:
    """Return the shell operator spelling at ``cursor`` and its end offset."""
    if cursor >= len(text):
        return None
    for operator in ("&&", "||", ">>>", ">>", "<<<", "<<", ">&", "<&", "<>", "&>", ";;"):
        if text.startswith(operator, cursor):
            return operator, cursor + len(operator)
    if text[cursor] in ";|&()<>":
        return text[cursor], cursor + 1
    return None


def _is_safe_sed_script(script: str) -> bool:
    """Return whether one decoded sed script is a bounded substitution or delete."""
    if not script or len(script) > 256 or "\n" in script or "\r" in script:
        return False
    if script.startswith("s") and len(script) >= 4:
        delimiter = script[1]
        if delimiter.isalnum() or delimiter in " \t\\":
            return False
        parts: list[str] = []
        current: list[str] = []
        cursor = 2
        while cursor < len(script) and len(parts) < 2:
            character = script[cursor]
            if character == "\\" and cursor + 1 < len(script):
                current.extend((character, script[cursor + 1]))
                cursor += 2
                continue
            if character == delimiter:
                parts.append("".join(current))
                current = []
                cursor += 1
                continue
            current.append(character)
            cursor += 1
        if len(parts) != 2 or not parts[0] or len(parts[0]) > 128 or len(parts[1]) > 128:
            return False
        flags = script[cursor:]
        return flags == "" or re.fullmatch(r"[0-9gp]+", flags) is not None
    if script.startswith("/") and script.endswith("/d") and len(script) >= 4:
        pattern = script[1:-2]
        return (
            0 < len(pattern) <= 128 and "/" not in pattern.replace("\\/", "") and ";" not in pattern
        )
    return False


def _is_bounded_printf_pipeline(
    inner: str, check_runtime: Callable[[], None] | None = None
) -> bool:
    """Return whether ``inner`` is a bounded printf filter pipeline.

    The first segment must be a printf invocation (optionally behind a
    command, builtin, or env wrapper) with a static format and scalar
    values. Each later segment must be a tr, head, grep, or sed filter
    with static arguments only, joined by single pipes, with an optional
    fixed echo tail. Runtime flags, file operands, redirections, lists,
    and execution commands keep the existing coverage diagnostic.
    """
    runtime_check = check_runtime or (lambda: None)
    if not inner or len(inner) > _PRINTF_STATIC_CHARS or "\n" in inner or "\r" in inner:
        return False
    segments: list[list[str]] = []
    operators: list[str] = []
    words: list[str] = []
    cursor = 0
    while True:
        word, cursor, limited = _next_shell_invocation_word(inner, cursor, runtime_check)
        if limited:
            return False
        if word is not None:
            words.append(word)
            if len(words) > 32:
                return False
            continue
        if cursor >= len(inner):
            segments.append(words)
            break
        if inner[cursor] == "#":
            return False
        found = _shell_operator_at(inner, cursor)
        if found is None:
            return False
        operator, cursor = found
        segments.append(words)
        operators.append(operator)
        words = []
        if len(segments) > 8:
            return False
    if not segments or not segments[0]:
        return False
    if len(operators) >= 2 and operators[-2:] == ["&&", "||"]:
        for segment in segments[-2:]:
            if (
                len(segment) != 2
                or segment[0] != "echo"
                or re.fullmatch(r"[A-Za-z0-9_]+", segment[1]) is None
            ):
                return False
        segments = segments[:-2]
        operators = operators[:-2]
    if not segments or any(operator != "|" for operator in operators):
        return False
    if not 2 <= len(segments) <= 7:
        return False
    first = list(segments[0])
    while first and first[0] in {"command", "builtin"}:
        first = first[1:]
        while first and first[0] in {"-p", "--"}:
            first = first[1:]
    if first and first[0] == "env":
        first = first[1:]
        while first and (
            first[0] in {"-i", "--"} or _SHELL_ASSIGNMENT_PREFIX_RE.match(first[0]) is not None
        ):
            first = first[1:]
    if not first or first[0] != "printf":
        return False
    arguments = first[1:]
    if arguments[:1] == ["--"]:
        arguments = arguments[1:]
    if not arguments or arguments[0].startswith("-"):
        return False
    format_word, values = arguments[0], arguments[1:]
    if (
        _DYNAMIC_SHELL_WORD_SENTINEL in format_word
        or _RUNTIME_SHELL_PARAMETER_SENTINEL in format_word
    ):
        return False
    if _PRINTF_FORMAT_WORD_RE.fullmatch(format_word) is None:
        return False
    for value in values:
        if _DYNAMIC_SHELL_WORD_SENTINEL in value:
            return False
        if value == _RUNTIME_SHELL_PARAMETER_SENTINEL:
            continue
        if _RUNTIME_SHELL_PARAMETER_SENTINEL in value:
            return False
        if len(value) > 64 or _PRINTF_QUOTED_WORD_RE.fullmatch(value) is None:
            return False
    for segment in segments[1:]:
        if not segment or any(
            _DYNAMIC_SHELL_WORD_SENTINEL in word or _RUNTIME_SHELL_PARAMETER_SENTINEL in word
            for word in segment
        ):
            return False
        command, args = segment[0], segment[1:]
        if command == "tr":
            if len(args) != 2 or any(
                not 1 <= len(arg) <= 128 or arg.startswith("-") for arg in args
            ):
                return False
        elif command == "head":
            if len(args) != 1 or re.fullmatch(r"-[1-9][0-9]{0,2}", args[0]) is None:
                return False
        elif command == "grep":
            if not args or len(args) > 5:
                return False
            pattern = args[-1]
            flags = args[:-1]
            if len(flags) > 4 or any(
                re.fullmatch(r"-(?:[EFiqvx]{1,8}|m[1-9][0-9]{0,2})", flag) is None for flag in flags
            ):
                return False
            if not 1 <= len(pattern) <= 128 or pattern.startswith("-"):
                return False
        elif command == "sed":
            scripts: list[str] = []
            if args and args[0] != "-e":
                if len(args) != 1:
                    return False
                scripts = args
            else:
                index = 0
                while index < len(args):
                    if args[index] != "-e" or index + 1 >= len(args):
                        return False
                    scripts.append(args[index + 1])
                    index += 2
                if not 1 <= len(scripts) <= 4:
                    return False
            if any(not _is_safe_sed_script(script) for script in scripts):
                return False
        else:
            return False
    return True


def _assignment_sets_command_lookup(match: re.Match[str] | None) -> bool:
    """Return whether an assignment prefix sets a command-lookup variable."""
    if match is None:
        return False
    return match.group(0).split("=", 1)[0].rstrip("+") in _SHELL_COMMAND_LOOKUP_NAMES


def _is_benign_assignment_word(word: str) -> bool:
    """Return whether a word is an assignment that keeps command lookup."""
    match = _SHELL_ASSIGNMENT_PREFIX_RE.match(word)
    return match is not None and not _assignment_sets_command_lookup(match)


@dataclass(frozen=True)
class _PrintfRedefinitionFacts:
    """Source-level facts that disqualify the printf data-consumer proof.

    Computed once per scanned source and carried into each candidate
    proof, so a file with many qualifying words does not rescan the
    whole source for every candidate.
    """

    path_assignment: bool
    function_definition: bool
    alias_definition: bool

    @property
    def redefined(self) -> bool:
        return self.path_assignment or self.function_definition or self.alias_definition


def _printf_redefinition_facts(content: str) -> _PrintfRedefinitionFacts:
    """Scan one source once for printf-primitive redefinitions.

    The whitespace after each anchor is horizontal only: a newline in the
    run is itself an anchor, so blank lines before a command still match
    through the last newline, while a ``\\s*`` there backtracks over the
    whole run at every anchor and turns a whitespace-only source
    quadratic. Bash makes the parentheses optional when the ``function``
    keyword is present (``function sed { ...; }``, with the brace
    possibly on a later line), so that branch matches the declared name
    itself; the terminator check keeps ``function printf-foo`` from
    counting as a printf redefinition. The bare form still requires the
    parentheses.
    """
    return _PrintfRedefinitionFacts(
        path_assignment=(
            re.search(
                r"(?:^|[;\n|&({])[ \t]*(?:export[ \t]+|local[ \t]+|declare[ \t]+|readonly[ \t]+|typeset[ \t]+)?PATH\+?=",
                content,
            )
            is not None
        ),
        function_definition=(
            re.search(
                r"(?:^|[;\n])[ \t]*(?:function[ \t]+(?:printf|sed|tr|head|grep)(?![\w.-])"
                r"|(?:printf|sed|tr|head|grep)[ \t]*\([ \t]*\))",
                content,
            )
            is not None
        ),
        alias_definition=(
            re.search(r"\balias[ \t]+(?:printf|sed|tr|head|grep)=", content) is not None
        ),
    )


def _is_printf_data_consumer_position(
    content: str,
    start: int,
    check_runtime: Callable[[], None] | None = None,
    *,
    redefinition_facts: _PrintfRedefinitionFacts | None = None,
) -> bool:
    """Return whether the word at ``start`` is a proven printf data argument.

    Parsed clause roles decide: assignment prefixes and clause prefix
    words are skipped, the first remaining word must be printf (behind
    an allowlisted wrapper), the target must be a value argument after
    a static format, and the clause must carry no pipeline, list, or
    redirection past the printf words. Command names, redirection
    targets, test operands, unknown commands, and redefined filters
    keep the existing coverage diagnostic. A lookup-affecting
    assignment (PATH) in a prefix or wrapper also disqualifies the
    proof, since it can substitute a different program for printf.
    ``redefinition_facts`` carries the source-level redefinition scan
    computed once per scanned source; when omitted it is computed here.
    """
    runtime_check = check_runtime or (lambda: None)
    if start < 0 or start >= len(content):
        return False
    # Find the start of the current clause (just after the last clause
    # separator before the target) inside a bounded lookback window. A
    # clause whose start is not inside the window is unproven and keeps
    # the existing diagnostic: host-syntax projections blank the
    # punctuation separators, so an unbounded scan would walk to the
    # start of a large single-line document for every candidate word.
    window_start = max(0, start - _PRINTF_CLAUSE_LOOKBACK_CHARS)
    # Only the last separator before the target opens the clause, so scan
    # backwards for it. Walking every separator in the window forwards
    # costs a Python-level step per separator for every candidate word,
    # which makes separator-dense documents quadratic in practice.
    segment_start = window_start
    for separator in _PRINTF_CLAUSE_SEPARATORS:
        found = content.rfind(separator, window_start, start)
        if found + 1 > segment_start:
            segment_start = found + 1
    if (
        segment_start == window_start
        and window_start > 0
        and content[window_start - 1] not in "\n\r;|&(){}"
    ):
        return False
    cursor = segment_start
    command: str | None = None
    wrapper: str | None = None
    argument_index = -1
    format_word: str | None = None
    target_seen = False
    expect_target = False
    saw_redirection = False
    words_seen = 0
    while True:
        gap_start = cursor
        starts: list[int] = []
        word, cursor, limited = _next_shell_invocation_word(
            content, cursor, runtime_check, source_start=starts
        )
        if limited:
            return False
        if word is None:
            if cursor >= len(content):
                break
            if content[cursor] == "#":
                break
            found = _shell_operator_at(content, cursor)
            if found is None:
                return False
            operator, cursor = found
            if operator in {"<", ">", ">>", "<<", "<<<", ">&", "<&", "<>", "&>"}:
                if target_seen:
                    return False
                saw_redirection = True
                expect_target = True
                continue
            break
        word_start = starts[0] if starts else gap_start
        gap = content[gap_start:word_start]
        if "\n" in gap.replace("\\\r\n", "").replace("\\\n", ""):
            break
        words_seen += 1
        if words_seen > 64:
            return False
        if expect_target:
            expect_target = False
            if word_start <= start < cursor:
                return False
            continue
        if word_start <= start < cursor:
            target_seen = True
            if command is None or argument_index < 0 or format_word is None:
                return False
            break
        if command is None:
            if wrapper == "env":
                if word in {"-i", "--"}:
                    continue
                assignment = _SHELL_ASSIGNMENT_PREFIX_RE.match(content, word_start)
                if assignment is not None:
                    # env applies the assignment before resolving the
                    # command, so a lookup override (PATH) can substitute
                    # a different program for printf.
                    if _assignment_sets_command_lookup(assignment):
                        return False
                    continue
                if word != "printf":
                    return False
                command = "printf"
                continue
            if wrapper is not None:
                if word in {"-p", "--"}:
                    continue
                if word != "printf":
                    return False
                command = "printf"
                continue
            if word in _SHELL_CLAUSE_PREFIX_WORDS or word in {"if", "while", "until"}:
                continue
            assignment = _SHELL_ASSIGNMENT_PREFIX_RE.match(content, word_start)
            if assignment is not None:
                # A prefix assignment runs in the command environment, so
                # a lookup override (PATH) can substitute a different
                # program for printf even behind a benign prefix.
                if _assignment_sets_command_lookup(assignment):
                    return False
                continue
            if word.isdigit():
                peek = cursor
                while peek < len(content) and content[peek] in " \t":
                    peek += 1
                if peek < len(content) and content[peek] in "<>":
                    continue
                return False
            if word in {"command", "builtin", "env"}:
                wrapper = word
                continue
            if word != "printf":
                return False
            command = "printf"
            continue
        if argument_index < 0:
            if word == "--":
                continue
            if word.startswith("-"):
                return False
            if _DYNAMIC_SHELL_WORD_SENTINEL in word or _RUNTIME_SHELL_PARAMETER_SENTINEL in word:
                return False
            if not word or len(word) > 128:
                return False
            format_word = word
            argument_index = 0
            continue
        argument_index += 1
    if (
        not target_seen
        or command != "printf"
        or format_word is None
        or argument_index < 0
        or saw_redirection
    ):
        return False
    facts = (
        redefinition_facts
        if redefinition_facts is not None
        else _printf_redefinition_facts(content)
    )
    if facts.redefined:
        return False
    while True:
        gap_start = cursor
        starts = []
        word, cursor, limited = _next_shell_invocation_word(
            content, cursor, runtime_check, source_start=starts
        )
        if limited:
            return False
        if word is not None:
            word_start = starts[0] if starts else gap_start
            gap = content[gap_start:word_start]
            if "\n" in gap.replace("\\\r\n", "").replace("\\\n", ""):
                return True
            continue
        if cursor >= len(content) or content[cursor] == "#":
            return True
        found = _shell_operator_at(content, cursor)
        if found is None:
            return False
        operator, _ = found
        return operator in {";", ")", "}"}


def _static_printf_substitution(
    content: str,
    start: int,
    end: int,
    *,
    backtick: bool = False,
    quoted_result: bool = False,
    quoted_data_position: bool = False,
    check_runtime: Callable[[], None] | None = None,
    diagnostics: list[StaticParserDiagnostic] | None = None,
) -> str | None:
    """Evaluate bounded literal ``printf`` output, preserving its quoting."""
    runtime_check = check_runtime or (lambda: None)
    inner_start = start + (1 if backtick else 2)
    inner_end = end - 1
    inner = content[inner_start:inner_end]

    def failed(
        check: ParserCheck = ParserCheck.PRINTF_FORMAT,
        cause: ParserCause = ParserCause.UNSUPPORTED_SYNTAX,
        measurements: ResourceMeasurements | None = None,
        *,
        lower_bound: bool = False,
    ) -> None:
        _note_parser_diagnostic(
            diagnostics,
            cause,
            check,
            start,
            end,
            ParserUncheckedScope.COMMAND_WORD,
            measurements=measurements,
            lower_bound=lower_bound,
        )

    if len(inner) > _PRINTF_STATIC_CHARS:
        failed(
            ParserCheck.PRINTF_INPUT_CHARACTERS,
            ParserCause.RESOURCE_LIMIT,
            {"observed_characters": len(inner), "limit_characters": _PRINTF_STATIC_CHARS},
        )
        return None
    if re.fullmatch(r"[ \t\n]*(?:\$\([ \t\n]*\)[ \t\n]*)?", inner):
        # An empty command substitution runs no command. It contributes no
        # bytes even when it is the complete body of an outer substitution.
        # A real basename may still be formed by the words on either side.
        return ""
    if "$((" in inner and (numeric := _HEX_PRINTF_ARITHMETIC_RE.fullmatch(inner)):
        atoms = re.findall(_ARITHMETIC_ATOM, numeric["expression"])
        # Only valid literal numbers and ordinary variable names establish
        # this explanation. Unsupported arithmetic and re-parsed subscripts
        # retain the original conservative diagnostic.
        names = [atom for atom in atoms if atom[0].isalpha() or atom.startswith("_")]
        if names and all(
            atom in names or re.fullmatch(r"0[xX][0-9A-Fa-f]+|0[0-7]*|[1-9][0-9]*", atom)
            for atom in atoms
        ):
            low, high = numeric.span("arithmetic")
            _note_parser_diagnostic(
                diagnostics,
                ParserCause.RUNTIME_DEPENDENT,
                ParserCheck.SHELL_ARITHMETIC,
                inner_start + low,
                inner_start + high,
                ParserUncheckedScope.EXPRESSION,
            )
            return None
    literal_result = quoted_result and not backtick and _has_literal_printf_arguments(inner)
    if quoted_result and not backtick and not literal_result and quoted_data_position:
        command, _, _ = _next_shell_invocation_word(inner, 0, runtime_check)
        if command == "printf" and _is_bounded_printf_pipeline(inner, runtime_check):
            # The printf output is piped through bounded filters, so the
            # substitution value is that pipeline runtime-dependent output,
            # not a bounded printf result. Return unresolved without a
            # parse-limit diagnostic. Scoped to proven quoted data
            # arguments of a bounded printf consumer with a bounded inner
            # pipeline: command names, unknown consumers, runtime filter
            # controls, and bare printf values fall through so the bounded
            # argument parser keeps its existing diagnostic and cause.
            return None
    if "|" in inner and (pipeline := _SYMBOLIC_PRINTF_PIPELINE_RE.fullmatch(inner)):
        # A variable grep pattern can supply flags as well as change matching.
        # Preserve that uncertainty at the argument that controls the filter.
        low, high = pipeline.span("pattern" if pipeline["pattern"] is not None else "input")
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.RUNTIME_DEPENDENT,
            ParserCheck.SHELL_FILTER_ARGUMENT
            if pipeline["pattern"]
            else ParserCheck.PRINTF_INVOCATION,
            inner_start + low,
            inner_start + high,
            ParserUncheckedScope.COMMAND_ARGUMENTS
            if pipeline["pattern"]
            else ParserUncheckedScope.COMMAND_WORD,
        )
        return None
    literal_result = quoted_result and not backtick and _has_literal_printf_arguments(inner)
    invocation_diagnostics: list[StaticParserDiagnostic] = []
    recognized, arguments = _printf_invocation_arguments(inner, diagnostics=invocation_diagnostics)
    runtime_argument = any(
        marker in word
        for word in arguments
        for marker in (_DYNAMIC_SHELL_WORD_SENTINEL, _RUNTIME_SHELL_PARAMETER_SENTINEL)
    )
    if quoted_result and not backtick and not literal_result:
        command, _, _ = _next_shell_invocation_word(inner, 0, lambda: None)
        if command == "printf" and arguments:
            # Parsing complete argv distinguishes a runtime value from a
            # pipeline, even when a quoted argument contains a literal pipe.
            failed(
                cause=ParserCause.RUNTIME_DEPENDENT
                if runtime_argument
                else ParserCause.UNSUPPORTED_SYNTAX
            )
            return None
    if (
        recognized
        and not backtick
        and not literal_result
        and quoted_result
        and quoted_data_position
        and _is_bounded_printf_pipeline(inner, runtime_check)
    ):
        # Same treatment for allowlisted wrappers (``command``/``builtin``/
        # ``env``) whose first word is not literally ``printf``. Scoped to
        # proven quoted data arguments of a bounded printf consumer with a
        # bounded inner pipeline in ``$(...)`` only: a backtick
        # substitution keeps its runtime-command gap, as the quoted-result
        # branch above does, and an unquoted substitution keeps its
        # reconstruction diagnostic.
        return None
    if not recognized or (not literal_result and re.search(r"[;|&<>\r\n]", inner) is not None):
        if diagnostics is not None and invocation_diagnostics:
            diagnostics.extend(item.shifted(inner_start) for item in invocation_diagnostics[:1])
        failed(ParserCheck.PRINTF_INVOCATION)
        return None
    if arguments[:1] == ["--"]:
        arguments = arguments[1:]
    elif literal_result and arguments and arguments[0].startswith("-"):
        # In particular, ``-v`` assigns a variable instead of producing output.
        failed()
        return None
    if not arguments:
        if diagnostics is not None and invocation_diagnostics:
            diagnostics.extend(item.shifted(inner_start) for item in invocation_diagnostics[:1])
        failed(ParserCheck.PRINTF_INVOCATION)
        return None
    if len(arguments) > _PRINTF_STATIC_ARGUMENTS + 1:
        failed(
            ParserCheck.PRINTF_ARGUMENT_COUNT,
            ParserCause.RESOURCE_LIMIT,
            {"observed_records": len(arguments) - 1, "limit_records": _PRINTF_STATIC_ARGUMENTS},
        )
        return None
    format_word, *values = arguments
    value_pattern = _PRINTF_QUOTED_WORD_RE if literal_result else _PRINTF_STATIC_WORD_RE
    if _PRINTF_FORMAT_WORD_RE.fullmatch(format_word) is None or any(
        value_pattern.fullmatch(value) is None for value in values
    ):
        longest = max(map(len, arguments))
        if longest > 64:
            failed(
                ParserCheck.PRINTF_ARGUMENT_CHARACTERS,
                ParserCause.RESOURCE_LIMIT,
                {"observed_characters": longest, "limit_characters": 64},
            )
        elif runtime_argument:
            failed(ParserCheck.PRINTF_FORMAT, ParserCause.RUNTIME_DEPENDENT)
        else:
            failed()
        return None

    segments: list[str | None] = []
    literal: list[str] = []

    def flush_literal() -> bool:
        # POSIX ``printf`` decodes escapes in the format operand before any
        # conversion runs, so decode each literal segment in place. Decoding
        # after the conversion split keeps an escaped percent sign from
        # re-entering conversion parsing.
        text = "".join(literal)
        literal.clear()
        if "\\" in text:
            decoded = _decode_printf_escapes(text)
            if decoded is None:
                return False
            text = decoded
        segments.append(text)
        return True

    cursor = 0
    while cursor < len(format_word):
        character = format_word[cursor]
        if character != "%":
            literal.append(character)
            cursor += 1
            continue
        if cursor + 1 >= len(format_word) or format_word[cursor + 1] not in "s%":
            failed()
            return None
        if literal and not flush_literal():
            failed()
            return None
        conversion = format_word[cursor + 1]
        segments.append(None if conversion == "s" else "%")
        cursor += 2
    if literal and not flush_literal():
        failed()
        return None

    conversions = sum(segment is None for segment in segments)

    def bounded_result(result: str) -> str | None:
        if literal_result:
            # Quoted command substitution keeps one word and strips trailing
            # LF bytes only. Its internal whitespace never becomes shell syntax.
            if len(result) > _PRINTF_STATIC_CHARS:
                failed(
                    ParserCheck.PRINTF_OUTPUT_CHARACTERS,
                    ParserCause.RESOURCE_LIMIT,
                    {"observed_characters": len(result), "limit_characters": _PRINTF_STATIC_CHARS},
                )
                return None
            if "\x00" in result:
                failed()
                return None
            return result.rstrip("\n")
        bounded = _bounded_printf_word(result)
        if bounded is None:
            if len(result) > 64:
                failed(
                    ParserCheck.PRINTF_OUTPUT_CHARACTERS,
                    ParserCause.RESOURCE_LIMIT,
                    {"observed_characters": len(result), "limit_characters": 64},
                )
            else:
                failed()
        return bounded

    if conversions == 0:
        return bounded_result("".join(segments))
    remaining = iter(values)
    output: list[str] = []
    cycles = max(1, (len(values) + conversions - 1) // conversions)
    for _ in range(cycles):
        for segment in segments:
            output.append(next(remaining, "") if segment is None else segment)
        if sum(len(piece) for piece in output) > (_PRINTF_STATIC_CHARS if literal_result else 64):
            failed(
                ParserCheck.PRINTF_OUTPUT_CHARACTERS,
                ParserCause.RESOURCE_LIMIT,
                {
                    "observed_characters": sum(map(len, output)),
                    "limit_characters": _PRINTF_STATIC_CHARS if literal_result else 64,
                },
                lower_bound=True,
            )
            return None
    return bounded_result("".join(output))


def _may_have_destructive_outer_operands(content: str) -> bool:
    """Conservatively prove whether one view can contain destructive operands."""
    target_evidence = (
        any(marker in content for marker in "/~*?")
        or _SHELL_ROOT_TARGET_ESCAPE_RE.search(content) is not None
    )
    option_evidence = (
        _RECURSIVE_OPTION_SOURCE_RE.search(content) is not None
        and _FORCE_OPTION_SOURCE_RE.search(content) is not None
    ) or _has_constructed_recursive_force_option_source(content)
    return target_evidence and option_evidence


def _has_constructed_recursive_force_option_source(content: str) -> bool:
    """Return whether a bounded option word can construct both ``r`` and ``f``."""
    for hyphen in re.finditer(r"-(?=\S)", content):
        fragment = content[hyphen.start() : hyphen.start() + 128]
        command_substitution = fragment.startswith("-$(")
        if command_substitution:
            close = fragment.find(")")
            if close >= 0:
                fragment = fragment[: close + 1]
        else:
            boundary = re.search(r"[\s;|&]", fragment)
            if boundary is not None:
                fragment = fragment[: boundary.start()]
        if not any(marker in fragment for marker in ("\\", "'", '"', "{", "}", "$(")):
            continue
        lowered = fragment.casefold()
        if "r" in lowered and "f" in lowered:
            return True
    return False


def _is_powershell_replace_value_context(
    content: str,
    start: int,
    end: int,
    inner: str,
) -> bool:
    """Recognize a bounded PowerShell ``-replace`` value statement."""
    if (
        _POWERSHELL_REPLACE_EXPRESSION_RE.search(inner) is None
        or any(separator in inner for separator in ";|&\r\n")
        or any(marker in inner for marker in ("$(", "`", "<(", ">("))
    ):
        return False

    line_start = max(content.rfind("\n", 0, start), content.rfind("\r", 0, start)) + 1
    line_end = content.find("\n", end)
    if line_end < 0:
        line_end = len(content)
    carriage_return = content.find("\r", end, line_end)
    if carriage_return >= 0:
        line_end = carriage_return
    placeholder = "\ue003"
    statement = (content[line_start:start] + placeholder + content[end:line_end]).strip()

    if statement.startswith("|") and statement.endswith("|"):
        cells = [cell.strip() for cell in statement[1:-1].split("|")]
        value_cells = [cell for cell in cells if placeholder in cell]
        if len(value_cells) != 1:
            return False
        statement = value_cells[0]
    container = re.match(
        r"(?:(?:>[ \t]*)+|(?:[-*+]|[0-9]+[.)]|#{1,6})[ \t]+)",
        statement,
    )
    if container is not None:
        statement = statement[container.end() :].strip()

    # Raw Markdown inline code retains its delimiter; the normalized Markdown
    # view blanks it. Support the explicit documentary prefix in both views
    # without trusting a fenced-code language label as a security boundary.
    prefix = re.match(
        r"(?:The[ \t]+following[ \t]+is[ \t]+(?:a[ \t]+)?)?"
        r"PowerShell(?:[ \t]+(?:example|snippet|command))?[ \t]*:[ \t]*",
        statement,
        re.IGNORECASE,
    )
    if prefix is not None:
        statement = statement[prefix.end() :].strip()
        if statement.endswith("."):
            statement = statement[:-1].rstrip()
    if statement.startswith("`"):
        body_and_close = statement.lstrip("`")
        body = body_and_close.rstrip("`")
        if len(statement) - len(body_and_close) != len(body_and_close) - len(body):
            return False
        statement = body.strip()

    value = f'"{placeholder}"'
    shapes = (
        rf"Write-Output[ \t]+(?:{re.escape(value)}|\([ \t]*{re.escape(value)}[ \t]*\))",
        rf"Write-Host(?:[ \t]+-NoNewline)?[ \t]+"
        rf"(?:{re.escape(value)}|\([ \t]*{re.escape(value)}[ \t]*\))",
        rf"{re.escape(value)}[ \t]*\|[ \t]*Write-Output",
        rf"\$[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*{re.escape(value)}",
    )
    return any(re.fullmatch(shape, statement, re.IGNORECASE) is not None for shape in shapes)


def _is_printf_substitution(
    content: str,
    start: int,
    end: int,
    *,
    backtick: bool = False,
    quoted_result: bool = False,
    quoted_data_position: bool = False,
    check_command_context: bool = True,
    check_runtime: Callable[[], None] | None = None,
    diagnostics: list[StaticParserDiagnostic] | None = None,
) -> bool:
    """Return whether a substitution invokes the bounded ``printf`` evaluator."""
    runtime_check = check_runtime or (lambda: None)
    inner_start = start + (1 if backtick else 2)
    inner_end = end - 1
    inner = content[inner_start:inner_end]
    if not backtick and _is_powershell_replace_value_context(content, start, end, inner):
        return False
    invocation_diagnostics: list[StaticParserDiagnostic] = []
    recognized, _ = _printf_invocation_arguments(
        inner, check_runtime=runtime_check, diagnostics=invocation_diagnostics
    )
    if (
        recognized
        and not backtick
        and quoted_result
        and quoted_data_position
        and _is_bounded_printf_pipeline(inner, runtime_check)
    ):
        # A bounded filter pipeline after the printf words means the
        # substitution value is produced by another command, so this is
        # not a bounded printf substitution: the value is runtime-dependent
        # data, as for an ``echo`` pipeline, and its failure to resolve
        # statically is not a coverage gap. Scoped to proven quoted data
        # arguments of a bounded printf consumer with a bounded inner
        # pipeline in ``$(...)`` only: a double-quoted substitution in
        # command position names the executable, and an unquoted
        # substitution in command position supplies the command itself
        # through word splitting, so the outer-operand check has nothing
        # left to inspect and the reconstruction diagnostic is kept. A
        # backtick substitution is the runtime command itself, so its gap
        # is preserved instead of being treated as resolved data.
        return False
    if recognized or not check_command_context:
        if recognized and diagnostics is not None:
            diagnostics.extend(item.shifted(inner_start) for item in invocation_diagnostics[:1])
        return recognized
    if "$" not in inner:
        return False
    command_start, body_start = start, end
    if start > 0 and content[start - 1] == '"' and end < len(content) and content[end] == '"':
        command_start -= 1
        body_start += 1
    tail = content[body_start : body_start + _ROOT_GLOB_COMMAND_CHARS]
    if "\\" not in tail and ("-" not in tail or not any(marker in tail for marker in "/~*?")):
        # Without option and target characters the bounded tokenizer cannot
        # produce a destructive root command. Keep repeated parameter notation
        # cheap; escapes still require tokenization because they can encode both.
        return False
    if (
        not any(marker in tail for marker in ("\\", "'", '"', "{", "}"))
        and "printf" not in tail.casefold()
        and (
            _RECURSIVE_OPTION_SOURCE_RE.search(tail) is None
            or _FORCE_OPTION_SOURCE_RE.search(tail) is None
        )
    ):
        # Plain options must contain recursive and force spelling in the source.
        # Quoting, escapes, braces, or printf can construct those spellings, so
        # keep those cases on the full tokenizer path.
        return False
    possible_runtime, _ = _printf_invocation_arguments(
        inner,
        runtime_command_context=True,
        check_runtime=runtime_check,
    )
    if not possible_runtime:
        return False
    argument_diagnostics: list[StaticParserDiagnostic] = []
    tokens, command_end, exhausted = _bounded_shell_tokens(
        content,
        command_start,
        body_start,
        check_runtime=runtime_check,
        diagnostics=argument_diagnostics,
    )
    if exhausted:
        if diagnostics is not None:
            diagnostics.extend(argument_diagnostics[:1])
        return True
    brace_diagnostic = _brace_expansion_diagnostic(tokens, command_start, command_end)
    if brace_diagnostic is not None:
        if diagnostics is not None:
            diagnostics.append(brace_diagnostic)
        return True
    destructive = _has_destructive_root_glob(tokens) or _has_destructive_root_path(tokens)
    if destructive:
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.RUNTIME_DEPENDENT,
            ParserCheck.COMMAND_IDENTITY,
            start,
            end,
            ParserUncheckedScope.COMMAND_WORD,
        )
    return destructive


def _printf_substitution_result(
    content: str,
    start: int,
    end: int,
    check_runtime: Callable[[], None],
    *,
    backtick: bool = False,
    quoted_result: bool = False,
    quoted_data_position: bool = False,
    recognize_limit: bool = True,
    check_command_context: bool = True,
) -> tuple[str | None, bool, StaticParserDiagnostic | None]:
    """Keep reconstruction failure evidence only when the caller flags its scope."""
    value_diagnostics: list[StaticParserDiagnostic] = []
    value = _static_printf_substitution(
        content,
        start,
        end,
        backtick=backtick,
        quoted_result=quoted_result,
        quoted_data_position=quoted_data_position,
        check_runtime=check_runtime,
        diagnostics=value_diagnostics,
    )
    invocation_diagnostics: list[StaticParserDiagnostic] = []
    limited = (
        value is None
        and recognize_limit
        and _is_printf_substitution(
            content,
            start,
            end,
            backtick=backtick,
            quoted_result=quoted_result,
            quoted_data_position=quoted_data_position,
            check_command_context=check_command_context,
            check_runtime=check_runtime,
            diagnostics=invocation_diagnostics,
        )
    )
    if not limited:
        return value, False, None
    diagnostics = invocation_diagnostics or value_diagnostics
    return value, True, diagnostics[0]


def _skip_backtick_substitution(
    content: str,
    start: int,
    limit: int,
    check_runtime: Callable[[], None] | None = None,
    end_cache: dict[int, int | None] | None = None,
    parameter_end_cache: dict[int, _ParameterExpansionEnd] | None = None,
    substitution_end_cache: dict[int, int | None] | None = None,
    *,
    diagnostics: list[StaticParserDiagnostic] | None = None,
) -> int | None:
    if end_cache is not None and start in end_cache:
        if end_cache[start] is None:
            _note_parser_diagnostic(
                diagnostics,
                ParserCause.BOUNDARY_UNRESOLVED,
                ParserCheck.EXPANSION_BOUNDARY,
                start,
                limit,
                ParserUncheckedScope.EXPRESSION,
            )
        return end_cache[start]
    return _skip_shell_delimited_expansion(
        content,
        start,
        limit,
        "backtick",
        check_runtime,
        parameter_end_cache,
        substitution_end_cache,
        end_cache,
        diagnostics=diagnostics,
    )


def _previous_word_end(content: str, start: int) -> int | None:
    """Return where the previous word in this clause ends, or ``None`` at a clause start."""
    cursor = start
    while cursor > 0 and content[cursor - 1] in " \t":
        cursor -= 1
    if cursor == 0 or content[cursor - 1] in _SHELL_CLAUSE_BOUNDARY_CHARACTERS:
        return None
    return cursor


def _is_assignment_word(content: str, start: int) -> bool:
    """Return whether ``start`` begins a prefix assignment word or its quoted value."""
    word_start = start
    # The exhaustion sweep already skips the checks for a quote after ``=``.
    # Recognizing it here keeps the parser consistent for any caller and avoids
    # evaluating printf reconstruction whose result would be discarded.
    if 0 < start < len(content) and content[start] in "'\"" and content[start - 1] == "=":
        word_start = start - 1
        if word_start > 0 and content[word_start - 1] == "+":
            word_start -= 1
        while word_start > 0 and content[word_start - 1] in _SHELL_ASSIGNMENT_NAME_CHARACTERS:
            word_start -= 1
    prefix = _SHELL_ASSIGNMENT_PREFIX_RE.match(content, word_start)
    if prefix is None or (word_start != start and prefix.end() != start):
        return False
    # The shell recognizes assignments only before the command name. After
    # ``alias``, ``echo`` or a path prefix, ``NAME=value`` is an ordinary word.
    previous_end = _previous_word_end(content, word_start)
    if previous_end is None:
        return True
    if previous_end == word_start:
        return False
    previous_start = previous_end
    while (
        previous_start > 0
        and content[previous_start - 1] not in " \t" + _SHELL_CLAUSE_BOUNDARY_CHARACTERS
    ):
        previous_start -= 1
    return (
        content[previous_start:previous_end] in _SHELL_ASSIGNMENT_PREFIX_WORDS
        and _previous_word_end(content, previous_start) is None
    )


def _parse_shell_command_word(
    content: str,
    start: int,
    parameter_end_cache: dict[int, _ParameterExpansionEnd] | None = None,
    substitution_end_cache: dict[int, int | None] | None = None,
    backtick_end_cache: dict[int, int | None] | None = None,
    *,
    check_runtime: Callable[[], None] | None = None,
    owned_word_positions: set[int] | None = None,
    expansion_positions: set[int] | None = None,
    enclosing_delimiter: str | None = None,
    quoted_printf_allowed: bool = True,
    diagnostics: list[StaticParserDiagnostic] | None = None,
    native_argument: bool = False,
    backtick_closures: set[tuple[int, int]] | None = None,
    source_end: int | None = None,
    quoted_substitution_starts: Container[int] | None = None,
    quoted_data_position: bool | None = None,
    printf_redefinition_facts: _PrintfRedefinitionFacts | None = None,
) -> _ShellCommandWord | None:
    runtime_check = check_runtime or (lambda: None)
    # The shell recognizes ``NAME=value`` before expansion and never runs the
    # value as the command name. Its substitutions keep their own candidate
    # positions, and a later ``$NAME`` command word is still checked, so only
    # this word's printf reconstruction check is skipped.
    assignment = _is_assignment_word(content, start)
    if quoted_data_position is None:
        # Quoting alone never proves a data position: a shell executes a
        # double-quoted substitution in command position as the command
        # name, including after assignment prefixes. A native argument is
        # proven data by its caller; any other word needs parsed clause
        # roles proving a bounded printf consumer. A fragment parsed on
        # its own (start 0) proves nothing, so it stays fail-closed.
        quoted_data_position = native_argument or _is_printf_data_consumer_position(
            content, start, runtime_check, redefinition_facts=printf_redefinition_facts
        )

    output: list[str] = []
    wrapper_quote = enclosing_delimiter or (
        _command_wrapper_quote(content, start) if content[start] in "$`" else None
    )
    quote: str | None = None
    ansi_c_quote = False
    dynamic = False
    limited = False
    diagnostic: StaticParserDiagnostic | None = None
    unquoted_characters = 0
    cursor = start
    limit = min(len(content), source_end) if source_end is not None else len(content)
    while cursor < limit:
        if cursor > start and (cursor - start) % 4096 == 0:
            runtime_check()
        character = content[cursor]
        if quote is not None:
            if character == quote:
                if owned_word_positions is not None:
                    owned_word_positions.add(cursor)
                quote = None
                ansi_c_quote = False
            elif character == "\\" and ansi_c_quote:
                decoded, cursor = _decode_ansi_c_escape(content, cursor, limit)
                if "\x00" in decoded:
                    closing_quote = _skip_ansi_c_quote_tail(content, cursor, limit)
                    if closing_quote is None:
                        _note_parser_diagnostic(
                            diagnostics,
                            ParserCause.BOUNDARY_UNRESOLVED,
                            ParserCheck.COMMAND_WORD_BOUNDARY,
                            start,
                            limit,
                            ParserUncheckedScope.COMMAND_WORD,
                            full_input_checked=True,
                        )
                        return None
                    cursor = closing_quote
                    continue
                output.append(decoded)
                continue
            elif quote == '"' and character == "$" and cursor + 1 < limit:
                inherited_quote_closed = [False]
                if content[cursor + 1] == "(":
                    if expansion_positions is not None:
                        expansion_positions.add(cursor)
                    substitution_end = _skip_command_substitution(
                        content,
                        cursor,
                        limit,
                        runtime_check,
                        end_cache=substitution_end_cache,
                        parameter_end_cache=parameter_end_cache,
                        backtick_end_cache=backtick_end_cache,
                        diagnostics=diagnostics,
                    )
                    if substitution_end is None:
                        return None
                    static_value, substitution_limited, substitution_diagnostic = (
                        _printf_substitution_result(
                            content,
                            cursor,
                            substitution_end,
                            runtime_check,
                            # The exemption needs a proven quoted data
                            # argument: quoting here, and a bounded printf
                            # consumer for the enclosing word, which travels
                            # separately so a literal printf in command
                            # position still resolves to its value. A quoted
                            # substitution in command position names the
                            # executable, so it keeps its diagnostic.
                            quoted_result=quoted_printf_allowed,
                            quoted_data_position=quoted_data_position,
                            recognize_limit=not limited and not assignment,
                            **({"check_command_context": False} if native_argument else {}),
                        )
                    )
                    if static_value is None:
                        output.append("$()")
                        dynamic = True
                        limited = limited or substitution_limited
                        diagnostic = diagnostic or substitution_diagnostic
                    else:
                        output.append(static_value)
                    cursor = substitution_end
                    continue
                parameter_end = _skip_parameter_expansion(
                    content,
                    cursor,
                    limit,
                    runtime_check,
                    end_cache=parameter_end_cache,
                    substitution_end_cache=substitution_end_cache,
                    backtick_end_cache=backtick_end_cache,
                    inherited_double_quote=True,
                    inherited_quote_closed=inherited_quote_closed,
                    diagnostics=diagnostics,
                )
                if parameter_end is not None:
                    if expansion_positions is not None:
                        expansion_positions.add(cursor)
                    output.append("$PARAM")
                    dynamic = True
                    cursor = parameter_end
                    if inherited_quote_closed[0]:
                        quote = None
                        ansi_c_quote = False
                    continue
            elif quote == '"' and character == "`":
                if expansion_positions is not None:
                    expansion_positions.add(cursor)
                substitution_end = _skip_backtick_substitution(
                    content,
                    cursor,
                    limit,
                    runtime_check,
                    end_cache=backtick_end_cache,
                    parameter_end_cache=parameter_end_cache,
                    substitution_end_cache=substitution_end_cache,
                    diagnostics=diagnostics,
                )
                if substitution_end is None:
                    return None
                if backtick_closures is not None:
                    backtick_closures.add((cursor, substitution_end))
                static_value, substitution_limited, substitution_diagnostic = (
                    _printf_substitution_result(
                        content,
                        cursor,
                        substitution_end,
                        runtime_check,
                        backtick=True,
                        recognize_limit=not limited and not assignment,
                        **({"check_command_context": False} if native_argument else {}),
                    )
                )
                if static_value is None:
                    output.append("$()")
                    dynamic = True
                    limited = limited or substitution_limited
                    diagnostic = diagnostic or substitution_diagnostic
                else:
                    output.append(static_value)
                cursor = substitution_end
                continue
            elif character == "\\" and quote == '"' and cursor + 1 < limit:
                escaped = content[cursor + 1]
                if escaped == "\n":
                    cursor += 2
                    continue
                if escaped == "\r" and cursor + 2 < limit and content[cursor + 2] == "\n":
                    cursor += 3
                    continue
                if escaped in '$`"\\':
                    output.append(escaped)
                else:
                    output.extend(("\\", escaped))
                cursor += 2
                continue
            else:
                output.append(character)
        elif character == "$" and cursor + 1 < limit and content[cursor + 1] in "'\"":
            quote = content[cursor + 1]
            if quote == '"' and expansion_positions is not None:
                expansion_positions.add(cursor)
            ansi_c_quote = quote == "'"
            cursor += 2
            continue
        elif character == "$" and cursor + 1 < limit and content[cursor + 1] == "(":
            if expansion_positions is not None:
                expansion_positions.add(cursor)
            substitution_end = _skip_command_substitution(
                content,
                cursor,
                limit,
                runtime_check,
                end_cache=substitution_end_cache,
                parameter_end_cache=parameter_end_cache,
                backtick_end_cache=backtick_end_cache,
                diagnostics=diagnostics,
            )
            if substitution_end is None:
                return None
            static_value, substitution_limited, substitution_diagnostic = (
                _printf_substitution_result(
                    content,
                    cursor,
                    substitution_end,
                    runtime_check,
                    # The reader started on this substitution, so it has no
                    # quote state of its own: the caller supplies the starts
                    # proven to sit inside a double-quoted span, and only
                    # those keep the quoted-data exemption, and only for a
                    # proven bounded printf consumer, which travels
                    # separately so a literal printf in command position
                    # still resolves to its value. A bare substitution
                    # keeps its reconstruction diagnostic.
                    quoted_result=quoted_substitution_starts is not None
                    and cursor in quoted_substitution_starts,
                    quoted_data_position=quoted_data_position,
                    recognize_limit=not limited and not assignment,
                    **({"check_command_context": False} if native_argument else {}),
                )
            )
            if static_value is None:
                output.append("$()")
                dynamic = True
                limited = limited or substitution_limited
                diagnostic = diagnostic or substitution_diagnostic
            else:
                output.append(static_value)
            cursor = substitution_end
            continue
        elif character == "$":
            parameter_end = _skip_parameter_expansion(
                content,
                cursor,
                limit,
                runtime_check,
                end_cache=parameter_end_cache,
                substitution_end_cache=substitution_end_cache,
                backtick_end_cache=backtick_end_cache,
                diagnostics=diagnostics,
            )
            if parameter_end is not None:
                if expansion_positions is not None:
                    expansion_positions.add(cursor)
                if _is_ifs_expansion(content, cursor, parameter_end):
                    cursor = parameter_end
                    break
                output.append("$PARAM")
                dynamic = True
                cursor = parameter_end
                continue
        elif character == "`":
            if enclosing_delimiter == "`":
                # The enclosing substitution ends here; this is not an opener.
                if owned_word_positions is not None:
                    owned_word_positions.add(cursor)
                break
            if expansion_positions is not None:
                expansion_positions.add(cursor)
            substitution_end = _skip_backtick_substitution(
                content,
                cursor,
                limit,
                runtime_check,
                end_cache=backtick_end_cache,
                parameter_end_cache=parameter_end_cache,
                substitution_end_cache=substitution_end_cache,
                diagnostics=diagnostics,
            )
            if substitution_end is None:
                return None
            if backtick_closures is not None:
                backtick_closures.add((cursor, substitution_end))
            static_value, substitution_limited, substitution_diagnostic = (
                _printf_substitution_result(
                    content,
                    cursor,
                    substitution_end,
                    runtime_check,
                    backtick=True,
                    recognize_limit=not limited and not assignment,
                    **({"check_command_context": False} if native_argument else {}),
                )
            )
            if static_value is None:
                output.append("$()")
                dynamic = True
                limited = limited or substitution_limited
                diagnostic = diagnostic or substitution_diagnostic
            else:
                output.append(static_value)
            cursor = substitution_end
            continue
        elif character in "'\"":
            if character == wrapper_quote:
                break
            quote = character
        elif character == "\\" and cursor + 1 < limit:
            if content[cursor + 1] == "\n":
                cursor += 2
                continue
            if content[cursor + 1] == "\r" and cursor + 2 < limit and content[cursor + 2] == "\n":
                cursor += 3
                continue
            cursor += 1
            output.append(content[cursor])
        elif character.isspace() or character in ";|&()<>":
            break
        else:
            output.append(character)
            # Quoted spans have already been consumed in full. Their decoded
            # length must not exhaust the budget for the following literal
            # suffix, which can resolve the candidate as an ordinary word.
            unquoted_characters += 1
            if unquoted_characters > _SHELL_COMMAND_WORD_CHARS:
                return _ShellCommandWord(
                    "".join(output),
                    cursor,
                    dynamic,
                    limited=True,
                    diagnostic=diagnostic
                    or StaticParserDiagnostic(
                        ParserCause.RESOURCE_LIMIT,
                        ParserCheck.COMMAND_WORD_CHARACTERS,
                        start,
                        cursor + 1,
                        ParserUncheckedScope.COMMAND_WORD,
                        {
                            "observed_characters": unquoted_characters,
                            "limit_characters": _SHELL_COMMAND_WORD_CHARS,
                        },
                        observed_is_lower_bound=True,
                    ),
                )
        cursor += 1
    if quote is not None:
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.BOUNDARY_UNRESOLVED,
            ParserCheck.COMMAND_WORD_BOUNDARY,
            start,
            limit,
            ParserUncheckedScope.COMMAND_WORD,
            full_input_checked=True,
        )
        return None
    return _ShellCommandWord("".join(output), cursor, dynamic, limited, diagnostic)


def _plain_quoted_assignment_word(parsed: _ShellCommandWord) -> bool:
    """Return whether a static assignment argument cannot contain shell clauses."""
    return (
        not parsed.dynamic
        and re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*=[^\s;|&()<>]*",
            parsed.text,
        )
        is not None
    )


def _destructive_command_words(
    content: str, *, check_runtime: Callable[[], None] | None = None
) -> Iterator[tuple[int, int]]:
    if check_runtime is not None:
        check_runtime()
    runtime_kwargs = {"check_runtime": check_runtime} if check_runtime is not None else {}
    # Carry the source-level printf redefinition facts into each word
    # parse instead of rescanning the source per candidate.
    printf_facts = _printf_redefinition_facts(content)
    parsed_through = 0
    parameter_end_cache: dict[int, _ParameterExpansionEnd] = {}
    substitution_end_cache: dict[int, int | None] = {}
    backtick_end_cache: dict[int, int | None] = {}
    for candidate in _SHELL_COMMAND_WORD_START_RE.finditer(content):
        if check_runtime is not None:
            check_runtime()
        start = candidate.start()
        if start < parsed_through:
            continue
        if not _is_shell_command_word_start(content, start):
            continue
        if _has_quoted_assignment_prefix(content, start):
            # This candidate cannot name a destructive command. Claim a static
            # quoted word so a later quote cannot be misread as its opener.
            # Dynamic words remain unclaimed so nested substitutions are still
            # inspected independently by the outer scan.
            parsed = _parse_shell_command_word(
                content,
                start,
                parameter_end_cache,
                substitution_end_cache,
                backtick_end_cache,
                printf_redefinition_facts=printf_facts,
                **runtime_kwargs,
            )
            if parsed is not None and _plain_quoted_assignment_word(parsed):
                parsed_through = max(parsed_through, parsed.end)
            continue
        if content.startswith("$(", start):
            substitution_end = _bounded_static_substitution_end(content, start)
            if (
                substitution_end is None
                or _static_printf_substitution(
                    content,
                    start,
                    substitution_end,
                    check_runtime=check_runtime,
                )
                is None
            ):
                # Dynamic substitutions cannot deterministically name a
                # destructive command. Their inner literal commands remain
                # independent candidates; the bounded structural check avoids
                # reparsing nested suffixes quadratically.
                continue
        parsed = _parse_shell_command_word(
            content,
            start,
            parameter_end_cache,
            substitution_end_cache,
            backtick_end_cache,
            printf_redefinition_facts=printf_facts,
            **runtime_kwargs,
        )
        if parsed is None:
            continue
        # A long concatenated quoted word can expose every closing quote as a
        # regex candidate. Skip the rest only when it cannot be an executed
        # whitespace-bearing wrapper or a dynamic substitution wrapper.
        candidate_character = content[start]
        if (
            candidate_character in "'\""
            and not parsed.dynamic
            and not any(character.isspace() for character in parsed.text)
        ):
            parsed_through = max(parsed_through, parsed.end)
        command_basename = parsed.text.casefold().rsplit("/", 1)[-1]
        if (
            not parsed.dynamic
            and not parsed.limited
            and command_basename in _DESTRUCTIVE_COMMAND_BASENAMES
        ):
            parsed_through = max(parsed_through, parsed.end)
            yield start, parsed.end


class _ShellOwnershipBudgetExceededError(Exception):
    """Stop optional quote proof without swallowing the caller's cancellation."""


def _literal_shell_command_spans(
    content: str, begin: int, end: int, check_runtime: Callable[[], None]
) -> dict[int, int] | None:
    """Locate exact single-quoted shell -c bodies once per lexical scope."""
    source = content[begin:end]
    if "'" not in source:
        return {}
    spans: list[tuple[int, int]] = []
    # Invocation readers report periodic progress across escaped sequences.
    # Bound repeated delimiter scans proportionally to this scope, so a valid
    # literal command before deeply nested unrelated input cannot make this
    # optional ownership pass quadratic. Exhaustion publishes no proof.
    remaining_checks = 4 + 4 * ((len(source) + 4095) // 4096)

    def check_proof_runtime() -> None:
        nonlocal remaining_checks
        check_runtime()
        remaining_checks -= 1
        if remaining_checks < 0:
            raise _ShellOwnershipBudgetExceededError

    clause_starts = _shell_clause_starts(source, check_runtime)
    next_clause_start = next(clause_starts, None)
    clause_start = 0
    last_selected_start = -1
    try:
        for option in re.finditer(r"(-[A-Za-z]+)\s+(?:\\\r?\n[ \t]*)*'", source):
            if "c" not in option[1]:
                continue
            check_runtime()
            # Select the nearest preceding clause for full validation of its
            # wrapper and literal body; ambiguous context retains no proof.
            # Both iterators move forward once; unrelated clauses need no parse.
            while next_clause_start is not None and next_clause_start <= option.start():
                clause_start = next_clause_start
                next_clause_start = next(clause_starts, None)
            if clause_start == last_selected_start:
                continue
            last_selected_start = clause_start
            _command_string_from_clause(
                source, clause_start, check_proof_runtime, literal_command_spans=spans
            )
    except _ShellOwnershipBudgetExceededError:
        return None
    return {begin + start: begin + stop for start, stop in spans}


def _destructive_command_effects(
    content: str, check_runtime: Callable[[], None] | None = None
) -> Iterator[tuple[int, int]]:
    """Yield commands whose existing operand parser proves destructive effects."""
    for command_start, body_start in _destructive_command_words(
        content, check_runtime=check_runtime
    ):
        if check_runtime is not None:
            check_runtime()
        tokens, _, _ = _bounded_shell_tokens(
            content, command_start, body_start, check_runtime=check_runtime
        )
        if _has_destructive_root_glob(tokens) or _has_destructive_root_path(tokens):
            yield command_start, body_start


def _has_destructive_command_string(
    content: str,
    *,
    diagnostics: list[StaticParserDiagnostic] | None = None,
    check_runtime: Callable[[], None] | None = None,
) -> bool:
    """Return whether an executable string contains a proven destructive command."""
    for command_start, _ in _destructive_command_effects(content, check_runtime):
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.UNSUPPORTED_SYNTAX,
            ParserCheck.COMMAND_STRING_EFFECTS,
            command_start,
            len(content),
            ParserUncheckedScope.COMMAND_STRING,
        )
        return True
    return False


def _shell_quoted_candidate_limits(
    content: str,
    check_runtime: Callable[[], None],
    *,
    quote_closers: set[int] | None = None,
) -> dict[int, int]:
    """Prove literal quote bounds by walking shell source in order.

    This is only an ownership refinement, never an execution or finding parser.
    Comments and single quotes cannot open double-quoted spans. Substitution
    bodies have independent lexical state. Heredoc bodies cannot own surrounding
    quotes. Unsupported delimiters/backticks or
    unresolved syntax discard ALL ownership, retaining the conservative scan.
    """
    limits: dict[int, int] = {}
    closers: set[int] = set()
    parameter_cache: dict[int, _ParameterExpansionEnd] = {}
    substitution_cache: dict[int, int | None] = {}

    def walk(begin: int, end: int, depth: int = 0) -> bool:
        if depth > 32:
            return False
        cursor = begin
        word_started = False
        quote: str | None = None
        quote_start = begin
        ansi_c = False
        candidates: list[int] = []
        pending_heredocs: tuple[tuple[str, bool, bool], ...] = ()
        command_spans = _literal_shell_command_spans(content, begin, end, check_runtime)
        if command_spans is None:
            return False
        while cursor < end:
            if (cursor - begin) % 1024 == 0:
                check_runtime()
            character = content[cursor]
            if character == "\n" and pending_heredocs:
                if quote is not None:
                    return False
                body_end = _skip_static_heredoc_bodies(
                    content, cursor + 1, end, pending_heredocs, check_runtime
                )
                if body_end is None:
                    return False
                pending_heredocs = ()
                word_started = False
                cursor = body_end
                continue
            if quote is not None and character == quote:
                closers.add(cursor)
                if not ansi_c:
                    single_line = (
                        "\n" not in content[quote_start:cursor]
                        and "\r" not in content[quote_start:cursor]
                    )
                    for position in candidates:
                        if single_line or (
                            quote == '"'
                            and content.startswith("$(", position)
                            and substitution_cache.get(position) == cursor
                            and _static_printf_substitution(
                                content,
                                position,
                                cursor,
                                quoted_result=True,
                                check_runtime=check_runtime,
                            )
                            is not None
                        ):
                            # Only a proved literal printf at the quote's end
                            # may refine a multiline substitution candidate.
                            limits[position] = cursor
                quote = None
                cursor += 1
                continue
            if quote == "'":
                if character == "\\" and ansi_c:
                    cursor += 2
                    continue
                if not ansi_c and _SHELL_COMMAND_WORD_START_RE.match(content, cursor):
                    candidates.append(cursor)
                cursor += 1
                continue
            if character == "\\":
                # In double quotes only these escapes consume the next byte.
                if quote is None or (cursor + 1 < end and content[cursor + 1] in '$`"\\\n\r'):
                    if quote is None and cursor + 1 < end and content[cursor + 1] not in "\r\n":
                        word_started = True
                    cursor += 2
                    continue
            if quote is None and content.startswith("<<<", cursor):
                # A here-string takes an ordinary shell word; unlike a
                # heredoc it does not change the ownership of later lines.
                cursor += 3
                word_started = False
                continue
            if quote is None and content.startswith("<<", cursor):
                header = _static_heredoc_header(content, cursor, end)
                if header is None or len(pending_heredocs) >= _SHELL_COMMAND_STRING_ARGUMENTS:
                    return False
                spec, cursor = header
                pending_heredocs += (spec,)
                word_started = True
                continue
            if quote is None and character == "(" and pending_heredocs:
                return False
            if character == "`":
                return False
            if quote is None and character == "#" and not word_started:
                while cursor < end and content[cursor] not in "\r\n":
                    cursor += 1
                continue
            if (
                quote is None
                and character == "$"
                and content[cursor + 1 : cursor + 2] in {"'", '"'}
            ):
                quote = content[cursor + 1]
                ansi_c = quote == "'"
                quote_start = cursor + 1
                candidates = []
                word_started = True
                cursor += 2
                continue
            if quote is None and character in "'\"":
                command_end = command_spans.get(cursor + 1) if character == "'" else None
                if command_end is not None:
                    if not walk(cursor + 1, command_end, depth + 1):
                        return False
                    closers.add(command_end)
                    cursor = command_end + 1
                    word_started = True
                    continue
                quote = character
                ansi_c = False
                quote_start = cursor
                candidates = []
                word_started = True
                cursor += 1
                continue
            if quote == '"' and _SHELL_COMMAND_WORD_START_RE.match(content, cursor):
                candidates.append(cursor)
            if content.startswith("$(", cursor) or (
                quote is None and content[cursor : cursor + 2] in {"<(", ">("}
            ):
                substitution_end = _skip_command_substitution(
                    content, cursor, end, check_runtime, end_cache=substitution_cache
                )
                if substitution_end is None or not walk(
                    cursor + 2, substitution_end - 1, depth + 1
                ):
                    return False
                cursor = substitution_end
                word_started = True
                continue
            if content.startswith("${", cursor):
                if quote == '"':
                    # A quoted simple variable used as a trim pattern owns its
                    # inner quotes. Do not apply this to the ksh-sensitive $"
                    # cases handled by the general parameter parser below.
                    pattern = re.match(
                        r"\$\{[A-Za-z_][A-Za-z0-9_]*(?:#{1,2}|%{1,2})"
                        r'"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})"'
                        r"""[^\\'"$`{}\r\n]*\}""",
                        content[cursor : min(end, cursor + _SHELL_COMMAND_WORD_CHARS + 1)],
                    )
                    if pattern is not None and len(pattern[0]) <= _SHELL_COMMAND_WORD_CHARS:
                        pattern_end = cursor + len(pattern[0])
                        closers.add(content.rfind('"', cursor, pattern_end))
                        cursor = pattern_end
                        word_started = True
                        continue
                inherited_closed = [False]
                parameter_end = _skip_parameter_expansion(
                    content,
                    cursor,
                    end,
                    check_runtime,
                    end_cache=parameter_cache,
                    inherited_double_quote=quote == '"',
                    inherited_quote_closed=inherited_closed,
                )
                if parameter_end is None or inherited_closed[0]:
                    return False
                # Keep parameter bodies opaque to ownership. Nested commands
                # remain independent candidates in the original scanner.
                body = content[cursor:parameter_end]
                if "`" in body or "<<" in body:
                    return False
                cursor = parameter_end
                word_started = True
                continue
            if quote is None:
                word_started = not (character.isspace() or character in ";|&()<>")
            cursor += 1
        return quote is None and not pending_heredocs and cursor <= end

    if not walk(0, len(content)):
        return {}
    if quote_closers is not None:
        quote_closers.update(
            position
            for position in closers
            if content[position + 1 : position + 2] not in ("$", "`")
        )
    return limits


# These substitutions read one quoted scalar. The optional transliteration
# takes two literal alphabets. This grammar cannot run another substitution,
# name an output variable, read a file or construct a pipeline consumer.
_PRINTF_DATA_SUBSTITUTION_RE = re.compile(
    r"""\$\(printf[ \t]+(?P<format>['"])%[qs](?:\\n)?(?P=format)[ \t]+"""
    rf"{_QUOTED_PRINTF_SCALAR}"
    r"""(?P<pipeline>(?:[ \t]*\|[ \t]*(?:tr(?:[ \t]+'[a-zA-Z0-9][a-zA-Z0-9-]*'){2}"""
    r"""|head[ \t]+-[1-9][0-9]{0,2}|grep[ \t]+-[EFiqv]{1,6}[ \t]+'(?!-)[^'\r\n]{1,128}')){0,4})"""
    r"""(?P<result>[ \t]*&&[ \t]*echo[ \t]+[A-Za-z0-9_]+[ \t]*\|\|[ \t]*echo[ \t]+[A-Za-z0-9_]+)?[ \t]*\)"""
)


def _quoted_string_comparison(prefix: str, suffix: str) -> bool:
    """Bash compares quoted strings literally, including a fixed prefix/suffix glob."""
    prefix = prefix.replace("\\\r\n", "").replace("\\\n", "").lstrip(" \t")
    scalar = r'"\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})"'
    if re.fullmatch(r'\[\[[ \t]+"', prefix):
        return (
            re.match(rf'"[ \t]+(?:==|!=|=)[ \t]+{scalar}[ \t]+\]\](?=[ \t;&|)\r\n]|$)', suffix)
            is not None
        )
    return re.fullmatch(rf'\[\[[ \t]+{scalar}[ \t]+(?:==|!=|=)[ \t]+\*?"', prefix) is not None and (
        re.match(r'"\*?[ \t]+\]\](?=[ \t;&|)\r\n]|$)', suffix) is not None
    )


_ENVIRONMENT_ROOT_RE = re.compile(
    r'(?P<name>[A-Za-z_]\w*)="\$\{(?P<env>[A-Za-z_]\w*):-/[A-Za-z0-9_./-]+\}"(?=[ \t]*(?:\r?\n|$))'
)
_RUNTIME_SOURCE_RE = re.compile(
    r'(?:source|\.)[ \t]+(?P<target>"\$\{(?P<root>[A-Za-z_]\w*)\}/[A-Za-z0-9_./-]+")'
    r"(?=[ \t]*(?:\r?\n|$))"
)
_NORMALIZED_SOURCE_ROOT_RE = re.compile(
    r"""(?P<name>[A-Za-z_]\w*)="\$\([ \t]*printf[ \t]+'%s'[ \t]+"\$(?P=name)"[ \t]*\|"""
    r"""[ \t]*tr[ \t]+'\\\\'[ \t]+'/'[ \t]*\)"(?=[ \t]*(?:\r?\n|$))"""
)

_HEX_TEST_RE = re.compile(
    r'(?P<name>[A-Za-z_]\w*)\(\)[ \t]*\{\s*\[\[[ \t]+"(?:\$1|\$\{1:-\})"'
    r"[ \t]+=~[ \t]+\^\[0-9(?:a-fA-F|A-Fa-f)\]\{[1-9][0-9]?\}\$[ \t]+\]\]"
    r"[ \t]*(?:;|\r?\n)[ \t]*\}(?=[ \t]*(?:\r?\n|$))"
)
_PREVIOUS_GUARD_RE = re.compile(
    r'(?P<guard>[A-Za-z_]\w*)[ \t]+(?P<arg>"\$[A-Za-z_]\w*")[ \t]+\|\|[ \t]+'
    r'(?P<fail>[A-Za-z_]\w*)(?:[ \t]+"[^"$`\\\r\n]*")?[ \t]*\Z'
)


def _single_filter_argument_receiver(content: str, start: int, name: str) -> bool:
    """Keep an explicit execution sink in the receiver ahead of another witness."""
    end = content.find("\n}", start, start + _ROOT_GLOB_COMMAND_CHARS)
    if end < 0:
        return False
    body = content[start:end].splitlines()
    if not body or not re.fullmatch(re.escape(name) + r"\(\)[ \t]*\{", body[0]):
        return False
    empty = set()
    for raw in body[1:]:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if optional := re.fullmatch(r'local[ \t]+([A-Za-z_]\w*)="\$\{[2-9]:-\}"', line):
            empty.add(optional[1])
            continue
        if any(re.search(r"\b" + re.escape(var) + r"\b(?![\x22}])", line) for var in empty):
            return False
        if re.search(r"(?:^|[;&|( \t])(?:eval|exec|source|\.|(?:ba|da|z|k)?sh)[ \t]", line):
            inactive = re.match(
                r'^\[\[[ \t]+-n[ \t]+"\$([A-Za-z_]\w*)"[ \t]+\]\][ \t]+&&[ \t]+', line
            )
            if not inactive or inactive[1] not in empty:
                return False
        if re.match(r'(?:["\x27]?\$|(?:shift|set|read|declare|typeset|unset)\b)', line):
            return False
    return True


def _filter_runtime_source(
    content: str,
    detail: StaticParserDiagnostic,
    quote_limits: dict[int, int],
    check_runtime: Callable[[], None],
) -> StaticParserDiagnostic | None:
    """Prefer a runtime-loaded program to a bounded scalar filter in the same artifact.

    A successful return only changes the witness for an already incomplete
    inspection. Keep ordinary executable consumers of the filter as primary.
    """
    if (
        detail.cause is not ParserCause.RUNTIME_DEPENDENT
        or detail.check is not ParserCheck.PRINTF_INVOCATION
    ):
        return None
    opening = content.rfind("$(printf", max(0, detail.start - 64), detail.start)
    if (
        opening < 1
        or content[opening - 1] != '"'
        or "source " not in content
        and ". " not in content
    ):
        return None
    match = _PRINTF_DATA_SUBSTITUTION_RE.match(content, opening)
    if match is None or quote_limits.get(opening, -1) < match.end() or not match["pipeline"]:
        return None
    normalized = _SYMBOLIC_PRINTF_PIPELINE_RE.fullmatch(content, opening + 2, match.end() - 1)
    if normalized is None or normalized.span("input") != (detail.start, detail.end):
        return None
    # The candidate must be one ordinary quoted argument to a local function,
    # or the value operand of a complete native string comparison.
    call_start = content.rfind("\n", 0, opening) + 1
    prefix = content[call_start:opening].lstrip(" \t")
    callee = re.fullmatch(r'([A-Za-z_]\w*)[ \t]+"', prefix)
    guard = None
    if callee:
        if not re.match(r'"[ \t]*(?:\r?\n|$)', content[match.end() : match.end() + 128]):
            return None
        if not re.fullmatch(
            r"""[ \t]*\|[ \t]*tr[ \t]+'(?:A-F|a-f)'[ \t]+'(?:A-F|a-f)'""", match["pipeline"]
        ):
            return None
        previous = content.rfind("\n", max(0, call_start - 512), call_start - 1) + 1
        guard = _PREVIOUS_GUARD_RE.fullmatch(content[previous : call_start - 1].strip())
        if guard is None or guard["arg"] != normalized["input"]:
            return None
    elif not _quoted_string_comparison(prefix, content[match.end() : match.end() + 256]):
        return None
    roots: set[str] = set()
    changed: set[str] = set()
    declared = False
    validated = False
    exits = False
    witnesses: list[tuple[str, tuple[int, int]]] = []
    for start in _nonempty_shell_clause_starts(content, check_runtime):
        check_runtime()
        end = min(len(content), start + 512)
        if callee and content.startswith(callee[1] + "()", start):
            declared = _single_filter_argument_receiver(content, start, callee[1])
        if guard and content.startswith(guard["guard"] + "()", start):
            validated = bool(_HEX_TEST_RE.match(content, start, end))
        if guard and content.startswith(guard["fail"] + "()", start):
            # An ordinary diagnostic function may print a message, then must
            # stop immediately. Refuse branches, returns and nested commands.
            body_end = content.find("\n}", start, min(len(content), start + 2048))
            if body_end != -1:
                lines = content[start:body_end].splitlines()
                exits = bool(
                    len(lines) >= 2
                    and re.fullmatch(r"[ \t]*exit[ \t]+[1-9][0-9]?[ \t]*", lines[-1])
                    and all(
                        re.match(r"[ \t]*(?:local |printf |\[\[ )", line)
                        and not re.search(r"\b(?:exit|return|exec|eval|source|trap)\b|[()`]", line)
                        for line in lines[1:-1]
                    )
                )
        if established := _ENVIRONMENT_ROOT_RE.match(content, start, end):
            if quote_limits.get(established.start("env") - 2) == established.end() - 1:
                roots.add(established["name"])
        elif assigned := re.match(
            r"(?:(?:local|export|declare|typeset)[ \t]+)?([A-Za-z_]\w*)\+?=", content[start:end]
        ):
            name = assigned[1]
            if name in roots and not _NORMALIZED_SOURCE_ROOT_RE.match(content, start, end):
                changed.add(name)
        elif sourced := _RUNTIME_SOURCE_RE.match(content, start, end):
            if (
                sourced["root"] in roots
                and quote_limits.get(sourced.start("target") + 1) == sourced.end("target") - 1
            ):
                witnesses.append((sourced["root"], sourced.span("target")))
                if len(witnesses) > 32:
                    return None
    witness = next((span for root, span in witnesses if root not in changed), None)
    if witness is None or callee and not (declared and validated and exits):
        return None
    return replace(detail, check=ParserCheck.COMMAND_IDENTITY, start=witness[0], end=witness[1])


def _shell_print_forwarder(
    content: str, check_runtime: Callable[[], None]
) -> tuple[str, int] | None:
    """Prove a simple positional printf helper declared in the unconditional prelude."""
    if "\r" in content:
        return None
    offset = 0
    for line in content[: _ROOT_GLOB_COMMAND_CHARS + 1].split("\n"):
        check_runtime()
        if offset + len(line) > _ROOT_GLOB_COMMAND_CHARS:
            return None
        statement = line.strip(" \t\r\n")
        if not statement or statement.startswith("#") or re.fullmatch(r"set -[eu]+", statement):
            offset += len(line) + 1
            continue
        declaration = re.fullmatch(
            r"""(?P<name>[A-Za-z_][A-Za-z0-9_]*)\(\)[ \t]*\{[ \t]*printf[ \t]+'(?P<fmt>[^'\r\n]+)'"""
            r'(?:[ \t]+"\$[1-9]")+;[ \t]*\}',
            statement,
        )
        if declaration is not None:
            name, fmt = declaration["name"], declaration["fmt"]
            if fmt.startswith("-") or "%" in fmt.replace("%%", "").replace("%s", ""):
                return None
            # Ignore only this known definition when inspecting the rest of
            # the program for aliases, other definitions or dynamic binding.
            begin = offset + len(line) - len(line.lstrip(" \t"))
            remainder = content[:begin] + ":" + content[begin + len(name) :]
            if re.search(r"\b(?:unset|unalias)\b", content) or _shell_redefines_primitives(
                remainder, check_runtime, frozenset({name, "printf"}), shell_substitutions=True
            ):
                return None
            return name, offset + len(line) + 1
        # Before the definition only ordinary whole-line assignments are
        # allowed. A branch, heredoc or command must never manufacture a
        # declaration the shell could bypass or treat as literal text.
        for item in statement.removeprefix("export ").split(";"):
            item = item.strip(" \t")
            if not re.match(r"[A-Za-z_][A-Za-z0-9_]*=", item) or any(
                marker in item for marker in ("$(", "`", "\\", "<<", "[")
            ):
                return None
            word, end, limited = _next_shell_invocation_word(item, 0, check_runtime)
            if not word or limited or end != len(item):
                return None
        offset += len(line) + 1
    return None


def _quoted_printf_data_text(
    content: str, quote_limits: dict[int, int], check_runtime: Callable[[], None]
) -> str:
    """Keep static output/conditional operands out of command-name reconstruction."""
    if not quote_limits or "$(printf" not in content:
        return content
    scopes: list[int] = []
    starts = (
        (position, bool(scopes))
        for position in _nonempty_shell_clause_starts(
            content, check_runtime, shell_substitutions=True, substitution_scopes=scopes
        )
    )
    following = next(starts, None)
    start, captured = 0, False
    grouped_output = (
        re.search(r"(?m)(?:^[ \t]*}|(?<=[;&])[ \t]*}|\))[ \t]*(?:1?>|\|)", content) is not None
    )
    bound: dict[bool, bool] = {}
    forwarder = None
    checked_forwarder = False
    output: list[str] | None = None
    budget = 4 * len(content) + _ROOT_GLOB_COMMAND_CHARS
    for match in _PRINTF_DATA_SUBSTITUTION_RE.finditer(content):
        check_runtime()
        opening, end = match.span()
        if quote_limits.get(opening, -1) < end:
            continue
        while following is not None and following[0] <= opening:
            start, captured = following
            following = next(starts, None)
        if opening - start >= _ROOT_GLOB_COMMAND_CHARS:
            continue
        pipeline = bool(match["pipeline"] or match["result"])
        if pipeline not in bound:
            names = frozenset({"printf", "tr", "grep", "head", "echo"} if pipeline else {"printf"})
            bound[pipeline] = not _shell_redefines_primitives(
                content, check_runtime, names, shell_substitutions=True, check_search_path=pipeline
            )
        if not bound[pipeline]:
            continue
        prefix = content[start:opening]
        if not _quoted_string_comparison(prefix, content[end : end + 256]):
            if captured or grouped_output:
                continue
            shift = 0
            if not re.match(r"printf[ \t]", prefix):
                if not checked_forwarder:
                    forwarder = _shell_print_forwarder(content, check_runtime)
                    checked_forwarder = True
                if (
                    not forwarder
                    or start < forwarder[1]
                    or not re.match(re.escape(forwarder[0]) + r"[ \t]", prefix)
                ):
                    continue
                # The verified helper prints its positional values with %s.
                # Use that same data role for each ordinary argument.
                replacement = "printf '%s'"
                shift = len(replacement) - len(forwarder[0])
                prefix = replacement + prefix[len(forwarder[0]) :]
            # Re-read the complete command with the one scalar represented as
            # data. Preserve the original width, positions and quoting. Reject
            # redirection, captured output and pipe-to-interpreter consumers.
            limit = min(len(content), start + _ROOT_GLOB_COMMAND_CHARS + 1)
            budget -= limit - start
            if budget < 0:
                break
            projected = prefix + "x" * (end - opening) + content[end:limit]
            spans: list[tuple[int, int]] = []
            _command_string_from_clause(
                projected,
                0,
                check_runtime,
                data_argument_spans=spans,
                output_binding_proven=True,
                output_argument_end=len(projected),
            )
            if len(spans) < 2 or not any(
                lo <= opening - start + shift and end - start + shift <= hi for lo, hi in spans[1:]
            ):
                continue
            fmt, _offset, limited = _next_shell_invocation_word(
                projected, spans[0][0], check_runtime
            )
            if (
                limited
                or fmt is None
                or fmt == "--"
                or "%" in fmt.replace("%%", "").replace("%s", "")
            ):
                continue
            tail = projected[spans[-1][1] :].lstrip(" \t")
            if (tail and tail[0] not in "\r\n") or (not tail and limit < len(content)):
                continue
        if output is None:
            output = list(content)
        output[opening:end] = "x" * (end - opening)
    return "".join(output) if output is not None else content


# Quoted printf %q can encode a single scalar for storage. Keep the
# unknown value symbolic: assigning it never establishes what a future
# interpreter, array expansion or executable consumer will do with it.
_QUOTED_PRINTF_ENCODE = re.compile(
    r"""\$\(printf[ \t]+(?:--[ \t]+)?(?:'%q'|"%q"|%q)[ \t]+"(?P<value>\$(?:[A-Za-z_][A-Za-z0-9_]*"""
    r"""|\{[A-Za-z_][A-Za-z0-9_]*(?:\[[0-9]{1,5}\])?\})(?:/[A-Za-z0-9_./-]+)?)"\)"""
)
_QUOTED_ASSIGNMENT = re.compile(
    r'''[ \t]*(?P<name>[a-zA-Z_][a-zA-Z_0-9]*)(?:\+?=)(?P<array>\(?)"'''
)


_PRINTF_CARRY = re.compile(r"""[ \t]*(?P<name>[A-Za-z_][A-Za-z_0-9]*)\+?="(?P<rhs>.*)"[ \t]*$""")

# Prove that display output stays on the ordinary output stream. A command
# substitution, a redirected group or an earlier exec redirect can capture a
# printf even when the printf line itself contains no redirection.
# An unbraced parameter owns its entire name, including letters that would
# also be valid literal text in the enclosing double-quoted word.
_PRINTF_DISPLAY_PARAMETER = r"\$(?:[A-Za-z_]\w*+|\{[A-Za-z_]\w*+(?:\[(?:[0-9]++|[@*])\])?\})"
_PRINTF_DISPLAY_WORD = (
    r"""(?:[A-Za-z0-9_./:%+,-]++|'[A-Za-z0-9_ ./:%+,\\-]*'|"""
    rf""""(?:[A-Za-z0-9_ ./:%+,@*-]++|\\[nrt]|{_PRINTF_DISPLAY_PARAMETER})*+")"""
)
_PRINTF_NAME_OPERATION = r"(?:export|unset)(?:[ \t]+[A-Za-z_][A-Za-z0-9_]*)+"
_PRINTF_DISPLAY_RECORD = re.compile(
    rf"(?:[A-Za-z_]\w*\+?=(?:{_PRINTF_DISPLAY_WORD}|\((?:{_PRINTF_DISPLAY_WORD})?\))"
    rf"|(?:declare|typeset|local)[ \t]+-a[ \t]+[A-Za-z_]\w*"
    rf"|{_PRINTF_NAME_OPERATION}|echo(?:[ \t]+{_PRINTF_DISPLAY_WORD})*"
    rf"""|printf[ \t]+(?P<q>['"])(?!-)(?:[A-Za-z0-9_ ./,:-]|%%|%s|\\[nrt])++(?P=q)(?:[ \t]+{_PRINTF_DISPLAY_WORD})*)"""
)


def _last_open_printf_statement(content: str, check_runtime: Callable[[], None]) -> int:
    """Locate the last statement outside the simple, non-capturing display grammar."""
    start = len(content)
    for physical in reversed(content.splitlines(keepends=True)):
        check_runtime()
        start -= len(physical)
        line = physical.strip(" \t\r\n")
        if not line or line.startswith("#"):
            continue
        if len(line) > _ROOT_GLOB_COMMAND_CHARS or not _PRINTF_DISPLAY_RECORD.fullmatch(
            _QUOTED_PRINTF_ENCODE.sub("value", line)
        ):
            return start
    return -1


def _printf_storage_uses(
    content: str,
    name: str,
    quote_limits: dict[int, int],
    check_runtime: Callable[[], None],
    budget: list[int],
    seen: set[str],
    last_open_statement: int,
    name_operations_bound: bool,
    assignment_starts: set[int],
    pending: list[StaticParserDiagnostic],
) -> bool:
    """Follow plain writes and copies; retain any unproven consumer at its operand."""
    # Bash consumes command text and startup paths from these variables even
    # when the script contains no explicit parameter expansion of the name.
    if (
        is_managed_shell_variable(name)
        or name.startswith(("LD_", "DYLD_"))
        or name in {"PROMPT_COMMAND", "PS0", "PS1", "PS2", "PS3", "PS4"}
    ):
        return False
    if name in seen:
        return True
    if len(seen) >= 8 or budget[0] < len(content):
        return False
    seen.add(name)
    budget[0] -= len(content)
    # Bash also reads names without a dollar sign in arithmetic, namerefs,
    # declarations and builtin arguments. Only a plain binding can be skipped.
    identifier = re.compile(
        r"(?P<expansion>\$\{?)" + re.escape(name) + r"\b|\b" + re.escape(name) + r"\b"
    )
    entry_pending = len(pending)
    environment_use = None
    environment_end = -1
    uncertain_binding = None
    for occurrence in identifier.finditer(content):
        check_runtime()
        pos = occurrence.start()
        begin = content.rfind("\n", max(0, pos - _ROOT_GLOB_COMMAND_CHARS), pos) + 1
        stop = content.find("\n", pos, min(len(content), pos + _ROOT_GLOB_COMMAND_CHARS))
        if stop < 0:
            stop = len(content)
        if stop - begin > _ROOT_GLOB_COMMAND_CHARS:
            return False
        line = content[begin:stop]
        if line.lstrip().startswith("#"):
            continue
        if occurrence["expansion"] is None:
            prefix = line[: pos - begin].strip(" \t")
            tail = content[occurrence.end() : stop]
            ordinary_declaration = re.fullmatch(r"(?:local|declare|typeset)(?:[ \t]+-a)?", prefix)
            if (not prefix or ordinary_declaration) and re.match(r"\+?=", tail):
                continue
            if ordinary_declaration and not tail.strip():
                continue
            if pos in assignment_starts and _PRINTF_DISPLAY_RECORD.fullmatch(name + tail):
                continue
            if re.fullmatch(_PRINTF_NAME_OPERATION, line.strip(" \t")):
                # These builtins take names, not commands. An export can
                # expose a value to subsequent processes; unset discards it.
                verb_start = begin + len(line) - len(line.lstrip(" \t"))
                verb = line.strip(" \t").split()[0]
                if not name_operations_bound:
                    uncertain_binding = (verb_start, verb_start + len(verb))
                if verb == "export" and stop < last_open_statement:
                    if environment_use is None or not content[environment_end:begin].strip():
                        environment_use = (pos, occurrence.end())
                        environment_end = stop
                elif (
                    verb == "unset"
                    and name_operations_bound
                    and environment_use
                    and not content[environment_end:begin].strip()
                ):
                    environment_use = None
                continue
            integer = re.fullmatch(
                r"(?:local|declare|typeset)(?:[ \t]+-[a-zA-Z]+)*[ \t]+-[a-zA-Z]*i[a-zA-Z]*", prefix
            )
            pending.append(
                StaticParserDiagnostic(
                    ParserCause.RUNTIME_DEPENDENT,
                    ParserCheck.SHELL_ARITHMETIC
                    if integer
                    else ParserCheck.GENERATED_TEXT_DESTINATION,
                    pos,
                    occurrence.end(),
                    ParserUncheckedScope.EXPRESSION,
                )
            )
            return False
        close = quote_limits.get(pos)
        if close is None:
            return False
        carry = _PRINTF_CARRY.fullmatch(line)
        if carry is not None:
            rhs = _QUOTED_PRINTF_ENCODE.sub("", carry["rhs"])
            if any(marker in rhs for marker in ("$(", "`", "\\", '"')) or not _printf_storage_uses(
                content,
                carry["name"],
                quote_limits,
                check_runtime,
                budget,
                seen,
                last_open_statement,
                name_operations_bound,
                assignment_starts,
                pending,
            ):
                return False
            continue
        if re.fullmatch(
            r"""\s*(?:if[ \t]+)?\[\[[ \t]+-[nz][ \t]+"[^"\r\n]*"[ \t]+\]\](?:;[ \t]+then)?[ \t]*""",
            line,
        ):
            continue
        # Preserve downstream diagnostics for a known execution sink. An
        # arbitrary program may also interpret a single argument as code.
        if not _QUOTED_PRINTF_ENCODE.search(line) and re.match(
            r'[ \t]*(?:eval[ \t]+|(?:bash|sh)[ \t]+-c[ \t]+|"\$)', line
        ):
            # This downstream command already has a separate, source-owned
            # diagnostic for its runtime command or interpreter body.
            known = _has_shell_command_word_exhaustion(line, check_runtime)
            if known is None:
                details: list[StaticParserDiagnostic] = []
                _has_destructive_command_string(line, diagnostics=details)
                known = next(iter(details), None)
            if known is not None and known.check in {
                ParserCheck.COMMAND_IDENTITY,
                ParserCheck.COMMAND_STRING_RUNTIME,
            }:
                pending.append(known.shifted(begin))
                return True
        command = re.match(r"[ \t]*([A-Za-z_][A-Za-z_0-9.-]*)[ \t]+", line)
        if command is None or close >= stop:
            return False
        if (
            last_open_statement < 0
            and command[1] in {"printf", "echo"}
            and not line[close - begin + 1 :].strip()
        ):
            continue
        # The conversion is understood, but the value is passed to an
        # unverified command, capturing stream, or redirection. Report that
        # operand; its consumer may use the bytes as data, a path, or code.
        span = re.match(_PRINTF_DISPLAY_PARAMETER, content[pos:close])
        if span is None:
            return False
        pending.append(
            StaticParserDiagnostic(
                ParserCause.RUNTIME_DEPENDENT,
                ParserCheck.GENERATED_TEXT_DESTINATION,
                pos,
                pos + span.end(),
                ParserUncheckedScope.COMMAND_ARGUMENTS,
            )
        )
        return True
    if len(pending) == entry_pending and (uncertain_binding or environment_use):
        if uncertain_binding:
            pending.append(
                StaticParserDiagnostic(
                    ParserCause.RUNTIME_DEPENDENT,
                    ParserCheck.COMMAND_IDENTITY,
                    *uncertain_binding,
                    ParserUncheckedScope.COMMAND_WORD,
                )
            )
        else:
            assert environment_use is not None
            pending.append(
                StaticParserDiagnostic(
                    ParserCause.RUNTIME_DEPENDENT,
                    ParserCheck.GENERATED_TEXT_DESTINATION,
                    *environment_use,
                    ParserUncheckedScope.COMMAND_ARGUMENTS,
                )
            )
    return True


_SHELL_EVALUATED_PARAMETER = re.compile(
    r"(?:(?:busybox[ \t]+)?(?:ba|da|k|z)?sh[ \t]+-c|"
    r"(?:lua|perl|node|ruby)[ \t]+-e|python(?:3)?[ \t]+-c|php[ \t]+-r)"
    r'[ \t]+(?P<arg>"\$(?:\{(?P<long>[A-Za-z_][A-Za-z0-9_]*)(?:\[[0-9@*]+\])?\}|(?P<short>[A-Za-z_][A-Za-z0-9_]*))")(?=[\s;&|]|$)'
)


_SHELL_FILE_PARAMETER = re.compile(
    r"(?:source|\.|(?:/bin/)?(?:ba)?sh)[ \t]+(?:--[ \t]+)?"
    r'(?P<arg>"\$(?:(?P<short>[A-Za-z_][A-Za-z0-9_]*)|\{(?P<long>[A-Za-z_][A-Za-z0-9_]*)(?:\[[0-9@*]+\])?\})")(?=[\s;&|]|$)'
)


def _quoted_printf_assignments(
    content: str,
    projected: str,
    quote_limits: dict[int, int],
    check_runtime: Callable[[], None],
    execution: list[StaticParserDiagnostic],
    consumers: list[StaticParserDiagnostic],
) -> str:
    """Retain one symbolic data operand inside an ordinary scalar/array assignment."""
    if not quote_limits or "%q" not in content:
        return projected
    assigned: dict[str, int] = {}
    binding_spans: dict[str, tuple[int, int]] = {}
    printf_starts: dict[str, int] = {}
    substitutions: list[tuple[int, int, str]] = []
    for match in _QUOTED_PRINTF_ENCODE.finditer(content):
        check_runtime()
        start, end = match.span()
        close = quote_limits.get(start)
        if close is None or close < end:
            continue
        line = content.rfind("\n", max(0, start - _ROOT_GLOB_COMMAND_CHARS), start) + 1
        if start - line >= _ROOT_GLOB_COMMAND_CHARS:
            continue
        assignment = _QUOTED_ASSIGNMENT.match(content, line)
        if assignment is None or assignment.end() > start:
            continue
        tail_end = content.find("\n", close, min(len(content), close + 128))
        if tail_end < 0:
            if close + 128 < len(content):
                continue
            tail_end = len(content)
        tail = content[close + 1 : tail_end].strip(" \t\r")
        if tail != (")" if assignment["array"] else ""):
            continue
        # In an array accept exactly one quoted element. A scalar may include
        # ordinary literal text and a simple interpolation, but never replace
        # an executed interpreter operand or a command captured by the RHS.
        prefix = content[assignment.end() : start]
        if (assignment["array"] and (prefix or close != end)) or any(
            char in prefix for char in "'\"$`\\"
        ):
            continue
        # A literal -c in a generated command introduces an interpreter body
        # and needs its own provenance. The other ordinary interpolation and
        # outer consumers are inspected from their original characters.
        if re.search(r"(?:^|[ \t])(?:bash|sh|zsh|ksh)[ \t]+-c(?:[ \t]|$)", prefix):
            continue
        assigned[assignment["name"]] = tail_end
        binding_spans.setdefault(assignment["name"], assignment.span("name"))
        printf_starts.setdefault(assignment["name"], start + 2)
        # One parameter expansion remains one unknown double-quoted scalar.
        # Keep all offsets and all later command consumers unchanged.
        substitutions.append((start, end, assignment["name"]))
    if not assigned:
        return projected
    # Verify the actual consumer when a stored scalar reaches an interpreter.
    # A plain scalar may be lexically complete even when its use as code isn't.
    assignment_starts: set[int] = set()
    for pos in _nonempty_shell_clause_starts(content, check_runtime, shell_substitutions=True):
        prefix = content[pos : pos + 256]
        if _SHELL_ASSIGNMENT_PREFIX_RE.match(prefix):
            if len(assignment_starts) >= 1024:
                return projected
            assignment_starts.add(pos)
        if re.match(
            r"(?:function[ \t]+printf\b|printf[ \t]*\(|"
            r"(?:(?:command|builtin)[ \t]+)?(?:alias[ \t]+printf=|enable[ \t]+-n[ \t]+printf\b))",
            prefix,
        ):
            start = substitutions[0][0] + 2
            execution.append(
                StaticParserDiagnostic(
                    ParserCause.RUNTIME_DEPENDENT,
                    ParserCheck.COMMAND_IDENTITY,
                    start,
                    start + len("printf"),
                    ParserUncheckedScope.COMMAND_WORD,
                )
            )
            return projected
        evaluated = _SHELL_EVALUATED_PARAMETER.match(content, pos)
        invocation = evaluated or _SHELL_FILE_PARAMETER.match(content, pos)
        if invocation is None:
            continue
        name = invocation["short"] or invocation["long"]
        assigned_end = assigned.get(name)
        if assigned_end is None or assigned_end >= pos:
            continue
        if content[assigned_end:pos].strip():
            # Another statement may rebind the shell variable. Retain the
            # original uncertainty unless its immediate consumer is visible.
            return projected
        lo, hi = invocation.span("arg")
        execution.append(
            StaticParserDiagnostic(
                ParserCause.RUNTIME_DEPENDENT,
                ParserCheck.COMMAND_STRING_RUNTIME if evaluated else ParserCheck.SHELL_SCRIPT_PATH,
                lo,
                hi,
                ParserUncheckedScope.COMMAND_STRING
                if evaluated
                else ParserUncheckedScope.COMMAND_ARGUMENTS,
            )
        )
        break
    if execution:
        return projected
    budget = [16 * len(content)]
    last_open_statement = _last_open_printf_statement(content, check_runtime)
    name_operations_bound = last_open_statement < 0 or not _shell_redefines_primitives(
        content, check_runtime, frozenset({"printf", "export", "unset"}), shell_substitutions=True
    )
    safe_storage = set()
    for name in assigned:
        pending: list[StaticParserDiagnostic] = []
        traced = _printf_storage_uses(
            content,
            name,
            quote_limits,
            check_runtime,
            budget,
            set(),
            last_open_statement,
            name_operations_bound,
            assignment_starts,
            pending,
        )
        if not traced and not pending:
            # Preserve a limitation even if another shell parser can tokenize
            # the scalar without understanding this variable's binding.
            consumers.append(
                StaticParserDiagnostic(
                    ParserCause.RUNTIME_DEPENDENT,
                    ParserCheck.GENERATED_TEXT_DESTINATION,
                    *binding_spans[name],
                    ParserUncheckedScope.EXPRESSION,
                )
            )
            continue
        if not pending and not name_operations_bound:
            lo = printf_starts[name]
            pending.append(
                StaticParserDiagnostic(
                    ParserCause.RUNTIME_DEPENDENT,
                    ParserCheck.COMMAND_IDENTITY,
                    lo,
                    lo + len("printf"),
                    ParserUncheckedScope.COMMAND_WORD,
                )
            )
        safe_storage.add(name)
        consumers.extend(pending)
    if not safe_storage:
        return projected
    changed = list(projected)
    for start, end, name in substitutions:
        if name in safe_storage:
            changed[start:end] = "$" + "{" + "x" * (end - start - 3) + "}"
    return "".join(changed)


def _quoted_candidate_is_complete(
    content: str,
    start: int,
    quote_limits: dict[int, int] | None,
    check_runtime: Callable[[], None],
    quoted_printf_allowed: bool = True,
    *,
    printf_redefinition_facts: _PrintfRedefinitionFacts | None = None,
) -> bool:
    """Refine a failure only inside a lexically proven shell quote.

    Do not change the original parser's frontier or its quote ownership. A
    shorter diagnostic parse must never hide candidates that the original
    scan would inspect (including after a comment's mis-paired quote).
    """
    end = quote_limits.get(start) if quote_limits is not None else None
    if end is None:
        return False
    if (
        quoted_printf_allowed
        and content.startswith("$(", start)
        and _skip_command_substitution(content, start, end, check_runtime) == end
        and _static_printf_substitution(
            content, start, end, quoted_result=True, check_runtime=check_runtime
        )
        is not None
    ):
        return True
    fragment = content[start:end]
    parsed = _parse_shell_command_word(
        fragment,
        0,
        check_runtime=check_runtime,
        quoted_printf_allowed=quoted_printf_allowed,
        # The fragment starts on the substitution itself, so the reader has
        # no quote state: only a start proven to sit inside a double-quoted
        # span keeps the quoted-data exemption here. The fragment cannot
        # prove the enclosing word role, so the caller supplies it from
        # the full source with parsed clause roles: a quoted substitution
        # in command position names the executable and keeps its
        # diagnostic.
        quoted_substitution_starts={0}
        if quote_limits is not None and start in quote_limits and content.startswith("$(", start)
        else None,
        quoted_data_position=_is_printf_data_consumer_position(
            content, start, check_runtime, redefinition_facts=printf_redefinition_facts
        ),
    )
    if parsed is None or parsed.limited:
        return False
    return not (
        parsed.dynamic
        and _has_runtime_command_operand_exhaustion(
            fragment, 0, parsed.end, check_runtime, quoted_printf_allowed=quoted_printf_allowed
        )
    )


def _shell_comment_start_before(content: str, start: int, *, ansi_c: bool = False) -> int | None:
    """Return a genuine shell comment ``#`` on the candidate's line, if any.

    This scans from the start of ``content`` so quote state is inherited
    across lines: a ``#`` on the candidate's line that sits inside a string
    opened on an earlier line (``echo "prefix\\n # literal"; ...``) is not a
    comment start, and the exemption is declined. A ``#`` that opens a
    comment on an earlier line ends at that line's newline, so quotes inside
    comment text never leak into later lines. When the initial quote state
    cannot be proven from the source handed to the analyzer, the scan still
    starts unquoted at the content boundary, which is the most the analyzer
    can prove; a genuinely unprovable fragment stays conservative because
    the caller only reaches this helper after the line-local comment idiom
    already matched on the candidate's own line.

    With ``ansi_c`` (shell only), a ``$'...'`` string follows the same
    ownership rule as the main word parser: a backslash escapes the next
    character, so ``\\'`` inside the string does not close it and a ``#``
    after it is still string content, not a comment start. Other
    hash-comment languages do not share Bash ANSI-C quoting (``$'`` is a
    variable in Perl and Ruby), so they keep the plain single-quote rule
    and never get the ANSI-C treatment.

    A ``${...}`` parameter expansion is skipped whole via the existing
    bounded parser, so a ``#`` inside it (for example the default value in
    ``${NOTE:- # literal}``) never reads as a comment start. When the
    expansion cannot be proven (the parser returns no end), the exemption
    is declined rather than guessed.
    """
    line_start = content.rfind("\n", 0, start) + 1
    stack: list[str | None] = [None]
    i = 0
    in_comment = False
    while i < start:
        ch = content[i]
        if in_comment:
            if ch == "\n":
                in_comment = False
            i += 1
            continue
        top = stack[-1]
        if top == "ansi":
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                stack.pop()
            i += 1
            continue
        if top == "'":
            if ch == "'":
                stack.pop()
            i += 1
            continue
        if top == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                stack.pop()
            elif ch == "`":
                stack.append("`")
            elif ch == "$" and content[i + 1 : i + 2] == "(":
                stack.append("sub")
                i += 1
            i += 1
            continue
        # Command context: the base text, a $( ) substitution, or backticks.
        if ch == "\\":
            i += 2
            continue
        if ch == "$" and content[i + 1 : i + 2] == "{":
            parameter_end = _skip_parameter_expansion(content, i, len(content), None)
            if parameter_end is None:
                return None
            i = parameter_end
            continue
        if ch == "$" and ansi_c and content[i + 1 : i + 2] == "'":
            stack.append("ansi")
            i += 1
        elif ch in ("'", '"'):
            stack.append(ch)
        elif ch == "`":
            if top == "`":
                stack.pop()
            else:
                stack.append("`")
        elif ch == "$" and content[i + 1 : i + 2] == "(":
            stack.append("sub")
            i += 1
        elif ch == ")" and top == "sub":
            stack.pop()
        elif ch == "#":
            if i == 0 or content[i - 1] in " \t\r\n;&|()<>":
                if i >= line_start:
                    return i
                in_comment = True
        i += 1
    return None


def _is_comment_candidate(
    content: str,
    start: int,
    python_source: _PythonSourceOwnership | None,
    *,
    file_type: str | None = None,
) -> bool:
    """Return whether a candidate position sits inside a ``#`` comment.

    The shell comment-start idiom is checked first so host Python source only
    pays for proven token ownership when a ``#`` actually precedes the
    candidate on its line. A ``#`` inside a string literal never counts: for
    host source the comment token must be proven, and without host source
    the candidate's line is scanned with quote state inherited from the
    start of the source, so a ``#`` inside an already closed string, or
    inside a string opened on an earlier line, cannot exempt a later command.
    """
    line_start = content.rfind("\n", 0, start) + 1
    if _SHELL_COMMENT_START_RE.search(content, line_start, start) is None:
        return False
    if python_source is None:
        return _shell_comment_start_before(content, start, ansi_c=file_type == "shell") is not None
    return python_source.comment(start) is not None


# File types where ``#`` opens a comment. Markdown and plain text are
# excluded: there ``#`` starts a heading or is prose, and the conservative
# partial result for fragmented headings is deliberate.
_HASH_COMMENT_FILE_TYPES = frozenset({"shell", "python", "perl", "ruby", "powershell"})


@dataclass(frozen=True)
class _NativeBacktickOperandBounds:
    """Disjoint substitutions read from one complete native JSON value."""

    starts: tuple[int, ...]
    ends: tuple[int, ...]
    value_end: int | None = None

    @classmethod
    def from_closures(
        cls,
        closures: set[tuple[int, int]],
        check_runtime: Callable[[], None],
        *,
        value_end: int | None = None,
    ) -> _NativeBacktickOperandBounds | None:
        ordered = sorted(closures)
        previous_end = -1
        for opening, end in ordered:
            check_runtime()
            if (
                opening < previous_end
                or opening + 1 >= end - 1
                or (value_end is not None and end >= value_end)
            ):
                return None
            previous_end = end
        return cls(
            tuple(start for start, _ in ordered), tuple(end for _, end in ordered), value_end
        )

    def source_end(self, start: int, word_end: int) -> int | None:
        index = bisect_left(self.starts, start)
        if index < len(self.starts) and self.starts[index] == start:
            # A generated outer head keeps every operand after its substitution.
            # Only the complete containing native value terminates that scope.
            return (
                self.value_end - 1
                if self.value_end is not None and self.ends[index] <= word_end <= self.value_end - 1
                else None
            )
        index -= 1
        if index >= 0 and start < word_end <= self.ends[index] - 1:
            return self.ends[index] - 1
        return None


def _has_shell_command_word_exhaustion(
    content: str,
    check_runtime: Callable[[], None],
    *,
    structural_quote_closers: set[int] | None = None,
    structural_quote_openers: set[int] | None = None,
    json_key_spans: tuple[tuple[int, int], ...] = (),
    json_value_spans: tuple[tuple[int, int], ...] = (),
    native_backtick_bounds: dict[int, _NativeBacktickOperandBounds] | None = None,
    python_source: _PythonSourceOwnership | None = None,
    javascript_source: _JavaScriptTemplateOwnership | None = None,
    powershell: PowerShellSource | None = None,
    perl_eval_blocks: bool = False,
    quote_limits: dict[int, int] | None = None,
    file_type: str = "shell",
    _command_string_depth: int = 0,
    source_commands: Mapping[tuple[int, int], str | tuple[str, ...]] | None = None,
    _quoted_printf_allowed: bool = True,
    _startup_exposure: list[bool] | None = None,
    _startup_diagnostics: list[StaticParserDiagnostic] | None = None,
    _xargs_contexts: tuple[tuple[str, list[bool | None]], ...] = (),
    complete_context: bool = True,
    shell_fences: tuple[tuple[int, int], ...] = (),
    native_argument_spans: tuple[tuple[int, int], ...] = (),
    native_argument_work: list[int] | None = None,
    batch_operand_starts: frozenset[int] = frozenset(),
    markdown_header_spans: tuple[tuple[int, int], ...] = (),
    markdown_inline_spans: tuple[tuple[int, int], ...] = (),
) -> StaticParserDiagnostic | None:
    """Find candidate command words whose deterministic parse hit a safety bound.

    ``python_source`` supplies proven Python string and comment ownership, so
    host code is never charged to a shell word or command string.
    ``perl_eval_blocks`` recognizes Perl's exception-trapping ``eval BLOCK``,
    which reparses no string.
    """
    quoted_printf_allowed = _quoted_printf_allowed and not _shell_redefines_command(
        content, check_runtime
    )
    # The printf data-consumer proof consults source-level redefinition
    # facts for every candidate; compute them once for this source.
    printf_facts = _printf_redefinition_facts(content)

    # A Perl comment before the first statement owns only its physical line.
    # Later # characters may belong to heredocs, regexes or quote operators.
    perl_header = (
        _PERL_HEADER_LINE_RE.match(content) if file_type == "perl" and complete_context else None
    )
    parsed_through = 0
    # A word that spans lines may pair a heredoc, comment or prose quote with
    # a later command line. Main skips the candidates inside such a word, so
    # they are still checked here, but they never change what later
    # candidates are skipped or owned.
    shadow_through = 0
    # Completed words own closing quotes, never executable expansion starts.
    # Inner commands remain independent candidates; never suppress their bodies.
    owned_word_positions: set[int] = set()
    parameter_end_cache: dict[int, _ParameterExpansionEnd] = {}
    substitution_end_cache: dict[int, int | None] = {}
    backtick_end_cache: dict[int, int | None] = {}
    powershell_strings = _powershell_string_operands(powershell)
    powershell_here_closers = (
        {
            string.end - 2
            for string in powershell.strings
            if string.invoked and content[string.start : string.start + 2] in {"@'", '@"'}
        }
        if powershell is not None
        else set()
    )
    may_have_destructive_outer_operands = _may_have_destructive_outer_operands(content) or any(
        string.decoded for string in powershell_strings.values()
    )
    json_openers = sorted(structural_quote_openers or ())
    backtick_values = tuple(
        span for span in json_value_spans if content.find("`", span[0] + 1, span[1] - 1) >= 0
    )
    value_starts = [start for start, _end in backtick_values]
    backtick_closers: set[int] = set()
    native_caches: dict[
        int,
        tuple[
            dict[int, _ParameterExpansionEnd],
            dict[int, int | None],
            dict[int, int | None],
        ],
    ] = {}
    native_operand_bounds = native_backtick_bounds if native_backtick_bounds is not None else {}

    def retain_operand_bounds(
        span: tuple[int, int] | None,
        start: int,
        parsed: _ShellCommandWord | None,
        closures: set[tuple[int, int]] | None,
    ) -> None:
        if (
            span is not None
            and start == span[0]
            and parsed is not None
            and not parsed.limited
            and parsed.end == span[1]
            and closures
        ):
            bounds = _NativeBacktickOperandBounds.from_closures(
                closures, check_runtime, value_end=span[1]
            )
            if bounds is not None:
                native_operand_bounds[span[0]] = bounds

    complete_comments: set[tuple[int, int]] = set()
    word_diagnostics: list[StaticParserDiagnostic] = []
    # Starts proven to sit inside a double-quoted span: the word reader
    # starts on such a substitution with no quote state of its own, so the
    # enclosing quoted word's exemption would otherwise be lost when the
    # substitution is revisited as an independent candidate. Only these
    # starts keep the quoted-data exemption, and only for a proven
    # bounded printf consumer; a bare substitution keeps its
    # reconstruction diagnostic.
    quoted_substitution_starts = frozenset(
        position for position in (quote_limits or {}) if content.startswith("$(", position)
    )
    fence_index = 0
    native_argument_index = 0
    native_argument_through = 0
    # Short text without shell-expansion openers cannot trigger these shell-word
    # reconstruction or span limits. Keep its prior lazy ownership paths instead
    # of parsing an ordinary Python module for every candidate letter.
    python_word_source = (
        python_source
        if python_source is not None
        and (len(content) > _SHELL_COMMAND_WORD_CHARS or "$" in content or "`" in content)
        else None
    )
    candidate_pattern = (
        _SHELL_WORD_START_OR_LITERAL_KEY_RE
        if file_type == "shell" and complete_context
        else _SHELL_COMMAND_WORD_START_RE
    )
    for candidate in candidate_pattern.finditer(content):
        check_runtime()
        if candidate.lastindex is not None:
            continue
        start = candidate.start()
        if start < native_argument_through:
            continue
        while (
            native_argument_index < len(native_argument_spans)
            and native_argument_spans[native_argument_index][1] <= start
        ):
            check_runtime()
            native_argument_index += 1
        if native_argument_index < len(native_argument_spans):
            begin, end = native_argument_spans[native_argument_index]
            if begin <= start < end:
                # Only a complete native quoted argument supplies this role.
                # Read its whole word, without borrowing later native values.
                assert native_argument_work is not None
                native_argument_work[0] -= 2 * (end - begin)
                if native_argument_work[0] < 0:
                    return StaticParserDiagnostic(
                        ParserCause.RESOURCE_LIMIT,
                        ParserCheck.MARKDOWN_LITERAL_OWNERSHIP,
                        begin,
                        end,
                        ParserUncheckedScope.REMAINING_INPUT,
                    )
                argument = content[begin:end]
                argument_diagnostics: list[StaticParserDiagnostic] = []
                parsed_argument = _parse_shell_command_word(
                    argument,
                    0,
                    check_runtime=check_runtime,
                    diagnostics=argument_diagnostics,
                    native_argument=True,
                )
                if parsed_argument is None or parsed_argument.limited or argument_diagnostics:
                    diagnostic = parsed_argument.diagnostic if parsed_argument is not None else None
                    if diagnostic is not None or argument_diagnostics:
                        return (diagnostic or argument_diagnostics[0]).shifted(begin)
                    if parsed_argument is not None and parsed_argument.limited:
                        return StaticParserDiagnostic(
                            ParserCause.RESOURCE_LIMIT,
                            ParserCheck.COMMAND_WORD_CHARACTERS,
                            begin,
                            end,
                            ParserUncheckedScope.COMMAND_WORD,
                        )
                if parsed_argument is None or parsed_argument.end != len(argument):
                    return StaticParserDiagnostic(
                        ParserCause.BOUNDARY_UNRESOLVED,
                        ParserCheck.COMMAND_WORD_BOUNDARY,
                        begin,
                        end,
                        ParserUncheckedScope.COMMAND_WORD,
                    )
                # Property-only native holes contain no executable child.
                # The separate raw command-string walk receives no such grant.
                native_argument_through = end
                continue
        if start in backtick_closers:
            continue
        if python_word_source is not None and python_word_source.is_string_delimiter(start):
            continue
        if start in owned_word_positions:
            continue
        if javascript_source is not None and (
            javascript_source.owns(start) or javascript_source.regex_literal_end(start) is not None
        ):
            # Proven native matching patterns have no shell-word semantics.
            # This candidate owns no later host code or raw finding input.
            continue
        if powershell is not None and (
            powershell.owns(start) or start in powershell.assignment_targets
        ):
            continue
        if start in powershell_here_closers:
            # This quote closes a proven host literal. Its body remains visible,
            # and native invocation checks retain the decoded value and operands.
            continue
        if powershell is not None and file_type == "powershell" and content[start] == "$":
            line_start = content.rfind("\n", max(0, start - 512), start) + 1
            if (
                (line_start > 0 or start <= 512)
                and not content[line_start:start].strip(" \t")
                and re.match(
                    r"\$(?:[A-Za-z_][A-Za-z0-9_]*:)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=(?!=)",
                    content[start : start + 512],
                )
            ):
                # A native assignment's left side is not a runtime command.
                # Skip only that candidate; executable subexpressions in its
                # value remain independently visited through lexical holes.
                continue
        if structural_quote_closers is not None and start in structural_quote_closers:
            continue
        json_string_start = structural_quote_openers is not None and (
            start in structural_quote_openers or start - 1 in structural_quote_openers
        )
        assignment_quote = start > 0 and content[start - 1] == "=" and content[start] in "'\""
        if start < parsed_through or (
            not json_string_start
            and not assignment_quote
            and not _is_shell_command_word_start(content, start)
            and not (
                python_word_source is not None and python_word_source.starts_string_body(start)
            )
        ):
            continue
        shadowed = start < shadow_through
        value_index = bisect_right(value_starts, start) - 1
        value_span = (
            backtick_values[value_index]
            if value_index >= 0 and start < backtick_values[value_index][1]
            else None
        )
        native_backticks: set[tuple[int, int]] | None = set() if value_span else None
        word_caches = (parameter_end_cache, substitution_end_cache, backtick_end_cache)
        while fence_index < len(shell_fences) and shell_fences[fence_index][1] <= start:
            fence_index += 1
        fence = (
            shell_fences[fence_index]
            if fence_index < len(shell_fences) and shell_fences[fence_index][0] <= start
            else None
        )
        source_span = value_span or fence
        if source_span is not None:
            # Endpoints cached against a different EOF cannot prove this value.
            scoped_caches = native_caches.get(source_span[0])
            if scoped_caches is None:
                scoped_caches = ({}, {}, {})
                native_caches[source_span[0]] = scoped_caches
            word_caches = scoped_caches
        word_limit = source_span[1] if source_span is not None else len(content)
        reader_options = (
            {"backtick_closures": native_backticks, "source_end": word_limit}
            if native_backticks is not None
            else {"source_end": word_limit}
            if fence is not None
            else {}
        )
        if _has_quoted_assignment_prefix(content, start):
            # A quoted NAME=value argument cannot be the command word. Claim
            # only a complete static word; dynamic substitutions must remain
            # visible as independent executable candidates.
            assignment_positions: set[int] = set()
            parsed = _parse_shell_command_word(
                content,
                start,
                *word_caches,
                check_runtime=check_runtime,
                owned_word_positions=assignment_positions,
                quoted_substitution_starts=quoted_substitution_starts,
                printf_redefinition_facts=printf_facts,
                **reader_options,
            )
            retain_operand_bounds(value_span, start, parsed, native_backticks)
            if (
                parsed is not None
                and not parsed.dynamic
                and not parsed.limited
                and not shadowed
                and "\n" not in content[start : parsed.end]
                and "\r" not in content[start : parsed.end]
            ):
                # Spaces or punctuation inside a quoted value do not turn
                # its closing quote into a new opener. Own only delimiters:
                # embedded command text remains independently inspected.
                owned_word_positions.update(assignment_positions)
            if parsed is not None and _plain_quoted_assignment_word(parsed) and not shadowed:
                parsed_through = max(parsed_through, parsed.end)
            continue
        # A runtime-selected command may follow any prefix word (``sudo -u
        # root``, ``then``, ``{``, ``env A=1``), so ``$``- and backtick-led
        # candidates keep main's word-start check; other words must open a
        # command position.
        if (
            shadowed
            and not _opens_runtime_word(content, start)
            and not _is_shell_command_position(content, start)
        ):
            continue
        candidate_word_positions: set[int] = set()
        word_diagnostics.clear()
        parsed = _parse_shell_command_word(
            content,
            start,
            *word_caches,
            check_runtime=check_runtime,
            owned_word_positions=candidate_word_positions,
            enclosing_delimiter=(
                _assignment_value_wrapper(content, start) if assignment_quote else None
            ),
            quoted_printf_allowed=quoted_printf_allowed,
            diagnostics=word_diagnostics,
            quoted_substitution_starts=quoted_substitution_starts,
            printf_redefinition_facts=printf_facts,
            **reader_options,
        )
        retain_operand_bounds(value_span, start, parsed, native_backticks)
        if value_span is not None and native_backticks:
            for opening, end in native_backticks:
                check_runtime()
                if value_span[0] < opening < end - 1 < value_span[1] - 1:
                    # Only this proven native value owns the matching closer.
                    # Opening/inner command candidates remain independent.
                    backtick_closers.add(end - 1)
        if parsed is None:
            if (
                start in batch_operand_starts
                and word_diagnostics
                and word_diagnostics[0].start == start
                and word_diagnostics[0].cause is ParserCause.BOUNDARY_UNRESOLVED
                and word_diagnostics[0].check is ParserCheck.COMMAND_WORD_BOUNDARY
            ):
                # CMD closes this directory operand at the quote after the
                # backslash. Keep looking for independent raw diagnostics.
                continue
            substitution_start = (
                start + 1
                if content[start : start + 1] in {"'", '"'} and content.startswith("$(", start + 1)
                else start
            )
            if content.startswith("$(", substitution_start):
                substitution_end = _skip_command_substitution(
                    content,
                    substitution_start,
                    word_limit,
                    check_runtime,
                    end_cache=word_caches[1],
                    parameter_end_cache=word_caches[0],
                    backtick_end_cache=word_caches[2],
                )
                if substitution_end is not None and _is_printf_substitution(
                    content,
                    substitution_start,
                    substitution_end,
                    # The exemption is for proven quoted data arguments
                    # only: a double quote immediately before the
                    # substitution puts it in a quoted argument, and parsed
                    # clause roles must prove a bounded printf consumer,
                    # since a quoted substitution in command position
                    # names the executable. The role travels separately
                    # from quoting, so a literal printf in command
                    # position still resolves to its value. A bare
                    # substitution in command position keeps its
                    # reconstruction diagnostic.
                    quoted_result=substitution_start == start + 1 and content[start] == '"',
                    quoted_data_position=_is_printf_data_consumer_position(
                        content, start, check_runtime, redefinition_facts=printf_facts
                    ),
                    check_runtime=check_runtime,
                ):
                    if not _quoted_candidate_is_complete(
                        content,
                        start,
                        quote_limits,
                        check_runtime,
                        quoted_printf_allowed,
                        printf_redefinition_facts=printf_facts,
                    ):
                        return (
                            word_diagnostics[0]
                            if word_diagnostics
                            else StaticParserDiagnostic(
                                ParserCause.BOUNDARY_UNRESOLVED,
                                ParserCheck.COMMAND_WORD_BOUNDARY,
                                start,
                                len(content),
                                ParserUncheckedScope.COMMAND_WORD,
                                full_input_checked=complete_context,
                            )
                        )
                    continue
            if content[start] == "`":
                substitution_end = _skip_backtick_substitution(
                    content, start, word_limit, check_runtime, end_cache=word_caches[2]
                )
                if (
                    substitution_end is not None
                    and _is_printf_substitution(
                        content,
                        start,
                        substitution_end,
                        backtick=True,
                        check_runtime=check_runtime,
                    )
                    and not (
                        file_type in _HASH_COMMENT_FILE_TYPES
                        and _is_comment_candidate(
                            content, start, python_source, file_type=file_type
                        )
                    )
                ):
                    return (
                        word_diagnostics[0]
                        if word_diagnostics
                        else StaticParserDiagnostic(
                            ParserCause.BOUNDARY_UNRESOLVED,
                            ParserCheck.COMMAND_WORD_BOUNDARY,
                            start,
                            len(content),
                            ParserUncheckedScope.COMMAND_WORD,
                            full_input_checked=complete_context,
                        )
                    )
            if shadowed:
                # The spanning word already closed this region's quotes.
                continue
            # An unclosed expansion or quote can consume the rest of the
            # artifact. Once that unresolved span exceeds the command-word
            # budget, treating it as clean would turn malformed, deeply nested
            # runtime selection into a fail-open result.
            # A validated JSON value owns its bytes and is checked separately.
            # Do not charge that value to an earlier unmatched Markdown tick.
            next_json = bisect_right(json_openers, start)
            unresolved_end = (
                json_openers[next_json] if next_json < len(json_openers) else word_limit
            )
            if powershell is not None:
                unresolved_end = min(unresolved_end, powershell.next_boundary(start, len(content)))
            if unresolved_end - start > _SHELL_COMMAND_WORD_CHARS and python_source is not None:
                # Likewise, a host string or comment token owns its bytes: a
                # shell quote it opens cannot continue into later host code.
                unresolved_end = min(unresolved_end, python_source.word_end(start))
            elif (
                unresolved_end - start > _SHELL_COMMAND_WORD_CHARS and javascript_source is not None
            ):
                # Template literal delimiters and their host-language
                # expressions cannot continue a shell word into later code.
                unresolved_end = min(unresolved_end, javascript_source.word_end(start))
            if unresolved_end - start > _SHELL_COMMAND_WORD_CHARS:
                if not _quoted_candidate_is_complete(
                    content,
                    start,
                    quote_limits,
                    check_runtime,
                    quoted_printf_allowed,
                    printf_redefinition_facts=printf_facts,
                ):
                    return (
                        word_diagnostics[0]
                        if word_diagnostics
                        else StaticParserDiagnostic(
                            ParserCause.BOUNDARY_UNRESOLVED,
                            ParserCheck.COMMAND_WORD_BOUNDARY,
                            start,
                            unresolved_end,
                            ParserUncheckedScope.COMMAND_WORD,
                            {
                                "observed_characters": unresolved_end - start,
                                "limit_characters": _SHELL_COMMAND_WORD_CHARS,
                            },
                            observed_is_lower_bound=True,
                            full_input_checked=complete_context,
                        )
                    )
            continue
        # A mis-paired quote can produce a completed word that crosses several
        # Python tokens. It cannot own quotes or skip candidates beyond its
        # proven host region, even when that lexical parse itself succeeded.
        ownership_boundary = min(
            python_word_source.word_end(start) if python_word_source is not None else len(content),
            powershell.next_boundary(start, len(content))
            if powershell is not None
            else len(content),
        )
        if file_type == "shell" and start and content[start - 1] == "{" and content[start] in "'\"":
            # A quote joined to a brace may expose a command in embedded text.
            # Inspect that candidate without letting it claim subsequent words
            # or closing quotes in the surrounding shell or here-document.
            ownership_boundary = start
        owned_end = min(parsed.end, ownership_boundary)
        # Comments end at a newline, and a quote after ``=`` in prose or host
        # source may be mis-paired. Such a word cannot own a later line.
        confined_word = "\n" in content[start : parsed.end] and (
            assignment_quote
            or _SHELL_COMMENT_START_RE.search(content, content.rfind("\n", 0, start) + 1, start)
            is not None
        )
        if not confined_word and not shadowed:
            # A quote that opens a runtime-selected word stays an independent
            # candidate, so a mis-paired claim cannot hide its operands.
            # An enclosing backtick may be owned at parsed.end itself.
            owned_word_positions.update(
                position
                for position in candidate_word_positions
                if position <= parsed.end
                and position < ownership_boundary
                and content[position + 1 : position + 2] not in ("$", "`")
            )
        # Only executable nested substitutions retain independent command
        # positions. A plain dynamic data argument still owns its inner bytes;
        # revisiting those as commands would turn quoted printf data into code.
        raw_word = content[start : parsed.end]
        simple_backtick_parameter = (
            re.fullmatch(
                r"`\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})`",
                raw_word,
            )
            is not None
        )
        if (
            (
                not parsed.dynamic
                or "$" not in raw_word
                or not any(marker in raw_word for marker in ("$(", "`"))
                or simple_backtick_parameter
            )
            and not (assignment_quote and confined_word)
            and not shadowed
        ):
            if python_source is None and ("\n" in raw_word or "\r" in raw_word):
                shadow_through = max(shadow_through, owned_end)
            else:
                parsed_through = max(parsed_through, owned_end)
        if assignment_quote:
            # An assignment value never names the command, and main never
            # parsed this position, so it only claims ownership.
            continue
        if parsed.limited:
            if file_type in _HASH_COMMENT_FILE_TYPES and _is_comment_candidate(
                content, start, python_source, file_type=file_type
            ):
                # A comment is never executed: a backtick there is literal
                # text, so it cannot open a command substitution that
                # reconstructs a printf invocation (issue #901). Unresolved
                # spans and runtime-selected operands keep their existing
                # conservative treatment.
                continue
            if python_word_source is not None and ownership_boundary < parsed.end:
                # A raw shell word may pair Python delimiters across unrelated
                # tokens. Recheck only the complete value the native owner proves.
                value_source_range: list[int] = []
                value = python_word_source.string_value(
                    start, parsed.end, source_range=value_source_range
                )
                if value is not None:
                    value_diagnostic = _has_shell_command_word_exhaustion(
                        value[0],
                        check_runtime,
                        _command_string_depth=_command_string_depth,
                        _quoted_printf_allowed=quoted_printf_allowed,
                    )
                    if value_diagnostic is not None:
                        return value_diagnostic.enclosed(*value_source_range)
                    continue
            if not _quoted_candidate_is_complete(
                content,
                start,
                quote_limits,
                check_runtime,
                quoted_printf_allowed,
                printf_redefinition_facts=printf_facts,
            ):
                assert parsed.diagnostic is not None
                return parsed.diagnostic
        operand_diagnostic = (
            _has_runtime_command_operand_exhaustion(
                content,
                start,
                parsed.end,
                check_runtime,
                powershell_strings=powershell_strings,
                quoted_printf_allowed=quoted_printf_allowed,
                # Raw Python has not yet resolved replacement fields or concatenation.
                unresolved_braces=None if file_type == "python" else frozenset(),
                **(
                    {"source_end": boundary}
                    if value_span is not None
                    and (bounds := native_operand_bounds.get(value_span[0])) is not None
                    and (boundary := bounds.source_end(start, parsed.end)) is not None
                    else {"source_end": fence[1]}
                    if fence is not None
                    else {}
                ),
            )
            if parsed.dynamic and may_have_destructive_outer_operands
            else None
        )
        # Adjacent Python literals can contribute fields and operands that
        # belong to a single command even when each raw source word is benign.
        verify_python_value = parsed.dynamic and python_source is not None
        if operand_diagnostic is not None or verify_python_value:
            comment = python_source.comment(start) if python_source is not None else None
            while perl_header is not None and start >= perl_header.end():
                perl_header = _PERL_HEADER_LINE_RE.match(content, perl_header.end())
            if perl_header is not None:
                comment = perl_header.span()
            if comment is None:
                if _quoted_candidate_is_complete(
                    content,
                    start,
                    quote_limits,
                    check_runtime,
                    quoted_printf_allowed,
                    printf_redefinition_facts=printf_facts,
                ):
                    continue
                # Host code after a Python string's closing quote is not shell
                # text, so a command in the string takes operands only from
                # the rest of the string's value, including literals
                # concatenated with it. A value that code can still extend,
                # for example with ``%`` or ``.format``, stays partial.
                value_source_range: list[int] = []
                projection = _PythonOperandProjection()
                value = (
                    python_source.string_value(
                        start,
                        parsed.end,
                        source_range=value_source_range,
                        projection=projection,
                    )
                    if python_source is not None
                    else None
                )
                if value is None or (projection.open_tail and operand_diagnostic is not None):
                    if operand_diagnostic is None:
                        continue
                    if python_source is not None:
                        runtime_field = python_source.runtime_format_argument(start, parsed.end)
                        if runtime_field is not None:
                            return runtime_field
                    return operand_diagnostic
                # A successful raw check already covers the unchanged body of a
                # single literal. Additional candidates must come from Python
                # actually decoding, interpolating or joining operand text.
                if operand_diagnostic is None and (
                    not projection.changed or not _may_have_destructive_outer_operands(value[0])
                ):
                    continue
                value_diagnostic = _has_runtime_command_operand_exhaustion(
                    *value,
                    check_runtime,
                    quoted_printf_allowed=quoted_printf_allowed,
                    unresolved_braces=projection.unknown_fields,
                )
                if value_diagnostic is None and projection.field_ranges:
                    text, start_in_value, end_in_value = value
                    typed_words, holes = projection.argument_holes(text)
                    value_diagnostic = _has_runtime_command_operand_exhaustion(
                        typed_words,
                        start_in_value,
                        end_in_value,
                        check_runtime,
                        quoted_printf_allowed=quoted_printf_allowed,
                        python_fields=holes,
                    )
                if (
                    value_diagnostic is not None
                    and value_diagnostic.check is ParserCheck.COMMAND_ARGUMENT_BOUNDARY
                    and value_diagnostic.full_input_checked
                    and projection.complete
                    and not projection.open_tail
                    and not projection.unknown_fields
                ):
                    # An unclosed quote can hide following option words. Fixed
                    # hyphens in filenames such as "guide-first/review-map"
                    # cannot introduce an option, even across joined literals.
                    potential_options = _PLAIN_HYPHENATED_WORD_RE.sub(
                        lambda match: match[0].replace("-", "_"), value[0]
                    )
                    if not _may_have_destructive_outer_operands(potential_options):
                        continue
                if value_diagnostic is not None:
                    if projection.open_tail:
                        return StaticParserDiagnostic(
                            ParserCause.BOUNDARY_UNRESOLVED,
                            ParserCheck.COMMAND_ARGUMENT_BOUNDARY,
                            *value_source_range,
                            ParserUncheckedScope.COMMAND_ARGUMENTS,
                            location_precision="enclosing_expression",
                        )
                    return value_diagnostic.enclosed(*value_source_range)
                if (
                    operand_diagnostic is not None
                    and python_source is not None
                    and content.startswith("`", start)
                    and not python_source.allows_isolated_string_values(
                        allow_literal_subprocess_argv=True
                    )
                    and not python_source.is_isolated_nonvalue_string(start, value_source_range)
                ):
                    # Native delimiters cannot rule out transformed backticks reaching a shell.
                    return operand_diagnostic
                continue
            # A native comment is prose that no shell receives, so a command
            # named in it can take operands only from the same comment, never
            # from later host code. Recheck that comment as standalone shell
            # text.
            if operand_diagnostic is not None and comment not in complete_comments:
                diagnostic = _has_shell_command_word_exhaustion(
                    content[comment[0] : comment[1]],
                    check_runtime,
                    _command_string_depth=_command_string_depth,
                    _quoted_printf_allowed=quoted_printf_allowed,
                )
                if diagnostic is not None:
                    return diagnostic.shifted(comment[0])
                complete_comments.add(comment)
    for command in _shell_command_strings(
        content,
        check_runtime,
        perl_eval_blocks=perl_eval_blocks,
        python_source=python_source,
        source_commands=source_commands,
        powershell=powershell,
        shell_substitutions=file_type == "shell",
        inspect_forwarded_identity=file_type in {"shell", "markdown"},
        startup_exposure=_startup_exposure,
        startup_diagnostics=_startup_diagnostics,
        xargs_contexts=_xargs_contexts,
        **(
            {"json_key_starts": frozenset(start for start, _end in json_key_spans)}
            if json_key_spans
            else {}
        ),
        **(
            {"json_value_starts": frozenset(start for start, _end in backtick_values)}
            if backtick_values
            else {}
        ),
        # A clipped view cannot prove that a wrapper has no following operands.
        **(
            {"json_value_ends": dict(json_value_spans)}
            if complete_context and json_value_spans
            else {}
        ),
    ):
        command_string = command.content
        if command_string is None:
            assert command.diagnostic is not None
            diagnostic = command.diagnostic
            if (
                file_type == "markdown"
                and complete_context
                and markdown_header_spans
                and diagnostic.cause is ParserCause.BOUNDARY_UNRESOLVED
                and diagnostic.check is ParserCheck.COMMAND_WORD_BOUNDARY
            ):
                check_runtime()
                header_index = (
                    bisect_right(markdown_header_spans, (diagnostic.start, len(content))) - 1
                )
                if header_index >= 0:
                    start, end = markdown_header_spans[header_index]
                    inline_index = bisect_left(markdown_inline_spans, (end, 0)) - 1
                    if (
                        diagnostic.end <= end
                        and end - start <= 512
                        and not (
                            inline_index >= 0 and markdown_inline_spans[inline_index][1] > start
                        )
                        and content[diagnostic.start : diagnostic.end].strip(" \t").casefold()
                        in {"command", "builtin"}
                        and re.fullmatch(
                            r"[ \t]*(?:command|builtin)[ \t]+\([\w .\t-]+\)[ \t]*",
                            content[start:end],
                            re.IGNORECASE,
                        )
                    ):
                        # A proven header label supplies no executable operand.
                        check_runtime()
                        continue
            return command.diagnostic
        if _command_string_depth >= 8:
            return StaticParserDiagnostic(
                ParserCause.RESOURCE_LIMIT,
                ParserCheck.COMMAND_STRING_DEPTH,
                command.start,
                command.end,
                ParserUncheckedScope.COMMAND_STRING,
                {"observed_depth": _command_string_depth, "limit_depth": 8},
                observed_is_lower_bound=True,
            )
        command_effects: list[StaticParserDiagnostic] = []
        if _has_destructive_command_string(command_string, diagnostics=command_effects):
            diagnostic = (
                _has_bounded_parse_exhaustion(command_string, check_runtime, file_type="shell")
                if command.inspected_source
                else command_effects[0]
            )
            if diagnostic is not None:
                return (
                    diagnostic.shifted(command.start)
                    if command.exact_source
                    else diagnostic.enclosed(command.start, command.end)
                )
        if command.exact_source and '"$@"' in command_string:
            projection = empty_positional_forwarding(
                content, command.start, command.end, check_runtime
            )
            if projection is not None:
                command_string = projection
        command_closers: set[int] = set()
        command_limits = _shell_quoted_candidate_limits(
            command_string, check_runtime, quote_closers=command_closers
        )
        nested_startup_diagnostics = [
            item.enclosed(0, len(command_string)) for item in command.startup_diagnostics[:1]
        ]
        inherited_startup_diagnostic = (
            nested_startup_diagnostics[0] if nested_startup_diagnostics else None
        )
        diagnostic = _has_shell_command_word_exhaustion(
            command_string,
            check_runtime,
            structural_quote_closers=command_closers,
            quote_limits=command_limits,
            _command_string_depth=_command_string_depth + 1,
            _quoted_printf_allowed=quoted_printf_allowed,
            _startup_exposure=command.startup_context,
            _startup_diagnostics=nested_startup_diagnostics,
            _xargs_contexts=command.xargs_contexts,
        )
        if nested_startup_diagnostics and not command.startup_diagnostics:
            # eval shares the exposure flag with its parent; retain its cause
            # too when no command in this body needed that proof yet. A child
            # shell's context has separate carriers and cannot affect siblings.
            command.startup_diagnostics.append(
                nested_startup_diagnostics[0].enclosed(command.start, command.end)
            )
        if diagnostic is not None:
            if diagnostic is inherited_startup_diagnostic:
                # This cause already belongs to the parent's original carrier.
                # Returning the same object at each level preserves that origin
                # through later eval consumers, including nested ones.
                return command.startup_diagnostics[0]
            return (
                diagnostic.shifted(command.start)
                if command.exact_source
                else diagnostic.enclosed(command.start, command.end)
            )
    return None


def _powershell_string_operands(
    source: PowerShellSource | None,
) -> dict[int, PowerShellString]:
    """Native string arguments retain their boundaries and known literal text.

    Embedded executable subexpressions split ownership and are excluded here.
    Ordinary variable interpolation stays opaque, just as in shell arguments;
    it never makes PowerShell backticks into Bash command substitution.
    """
    if source is None:
        return {}
    return {
        string.start: string
        for string in source.strings
        if not string.invoked
        and source.owns(string.start)
        and source.next_boundary(string.start, string.end) == string.end
    }


def _has_runtime_command_operand_exhaustion(
    content: str,
    start: int,
    word_end: int,
    check_runtime: Callable[[], None],
    *,
    powershell_strings: Mapping[int, PowerShellString] | None = None,
    quoted_printf_allowed: bool = True,
    source_end: int | None = None,
    unresolved_braces: AbstractSet[int] | None = frozenset(),
    python_fields: AbstractSet[int] = frozenset(),
) -> StaticParserDiagnostic | None:
    """Return whether a runtime-selected command's operands are undecidable."""
    diagnostics: list[StaticParserDiagnostic] = []
    tokens, command_end, exhausted = _bounded_shell_tokens(
        content,
        start,
        word_end,
        check_runtime=check_runtime,
        powershell_strings=powershell_strings,
        quoted_printf_allowed=quoted_printf_allowed,
        diagnostics=diagnostics,
        **({"source_end": source_end} if source_end is not None else {}),
        **({"python_fields": python_fields} if python_fields else {}),
        **(
            {"unresolved_braces": unresolved_braces}
            if unresolved_braces is None or unresolved_braces
            else {}
        ),
    )
    if exhausted and command_end - start < _ROOT_GLOB_COMMAND_CHARS:
        # Earlier prose (for example "row-first") cannot supply this
        # command's operands. Refine only this candidate's exhausted
        # span, including nested commands inside the executable word.
        # Hitting the span bound always remains partial, including when
        # real operands occur beyond that bound. This rescan is bounded
        # by the same constant as the tokenizer.
        check_runtime()
        exhausted = _may_have_destructive_outer_operands(content[start:command_end])
    if exhausted:
        return diagnostics[0]
    brace_diagnostic = _brace_expansion_diagnostic(tokens, start, command_end)
    if brace_diagnostic is not None:
        return brace_diagnostic
    if _has_destructive_root_glob(tokens) or _has_destructive_root_path(tokens):
        return StaticParserDiagnostic(
            ParserCause.RUNTIME_DEPENDENT,
            ParserCheck.COMMAND_IDENTITY,
            start,
            max(start + 1, command_end),
            ParserUncheckedScope.COMMAND_ARGUMENTS,
        )
    return None


def _shell_command_strings(
    content: str,
    check_runtime: Callable[[], None],
    *,
    perl_eval_blocks: bool = False,
    python_source: _PythonSourceOwnership | None = None,
    source_commands: Mapping[tuple[int, int], str | tuple[str, ...]] | None = None,
    powershell: PowerShellSource | None = None,
    shell_substitutions: bool = True,
    inspect_forwarded_identity: bool = False,
    startup_exposure: list[bool] | None = None,
    startup_diagnostics: list[StaticParserDiagnostic] | None = None,
    xargs_contexts: tuple[tuple[str, list[bool | None]], ...] = (),
    json_key_starts: frozenset[int] = frozenset(),
    json_value_starts: frozenset[int] = frozenset(),
    json_value_ends: Mapping[int, int] | None = None,
) -> Iterator[_ShellCommandString]:
    """Yield bounded strings reparsed by ``eval`` or a shell ``-c`` wrapper."""
    single_sources = (
        {span: value for span, value in source_commands.items() if isinstance(value, str)}
        if source_commands is not None
        else None
    )
    nested_substitutions = startup_exposure is not None and ("$(" in content or "`" in content)
    if startup_exposure is None:
        startup_exposure = [False]
    if startup_diagnostics is None:
        startup_diagnostics = []
    substitution_scopes: list[int] = []
    backtick_starts: set[int] = set()
    scoped_startup: list[tuple[int, list[bool], list[StaticParserDiagnostic], int, str]] = []
    startup_work_limit = 4 * len(content) + _ROOT_GLOB_COMMAND_CHARS
    startup_work = [startup_work_limit]
    xargs_override_cache: list[bool | None] = [None]
    clause_starts = (
        powershell.clause_starts
        if powershell is not None
        else _nonempty_shell_clause_starts(
            content,
            check_runtime,
            shell_substitutions=shell_substitutions,
            substitution_scopes=substitution_scopes,
            backtick_starts=backtick_starts,
        )
    )
    for clause_start in clause_starts:
        check_runtime()
        if clause_start in json_key_starts:
            # A whole native object key names data, not a wrapper invocation.
            # Its inner candidates and ordinary finding analysis stay active.
            continue
        # Substitutions inherit settings but cannot alter their parent shell.
        # Keep each live lexical scope's mutable context so eval still updates
        # subsequent commands in that same scope.
        while scoped_startup and (
            len(scoped_startup) > len(substitution_scopes)
            or scoped_startup[-1][0] != substitution_scopes[len(scoped_startup) - 1]
        ):
            scoped_startup.pop()
        for scope in substitution_scopes[len(scoped_startup) :]:
            inherited = scoped_startup[-1][1] if scoped_startup else startup_exposure
            inherited_diagnostics = scoped_startup[-1][2] if scoped_startup else startup_diagnostics
            # Legacy closers are not shell word delimiters. Cache this body's
            # bounded source once, so readers cannot consume its closing tick.
            body_start = clause_start if content[scope - 1] == "`" else 0
            body = content[body_start : scope - 1] if body_start else content
            scoped_startup.append(
                (scope, [inherited[0]], list(inherited_diagnostics), body_start, body)
            )
        startup_context = scoped_startup[-1][1] if scoped_startup else startup_exposure
        context_diagnostics = scoped_startup[-1][2] if scoped_startup else startup_diagnostics
        if clause_start in backtick_starts:
            # A legacy substitution may launch a child with startup code.
            # Only its opener enters this lexical marker set.
            if startup_context[0]:
                yield _ShellCommandString(
                    None,
                    startup_context,
                    context_diagnostics,
                    clause_start,
                    len(content),
                    False,
                    context_diagnostics[0]
                    if context_diagnostics
                    else StaticParserDiagnostic(
                        ParserCause.RUNTIME_DEPENDENT,
                        ParserCheck.COMMAND_STRING_RUNTIME,
                        clause_start,
                        len(content),
                        ParserUncheckedScope.REMAINING_INPUT,
                    ),
                )
                return
            continue
        body_start, body = scoped_startup[-1][3:5] if scoped_startup else (0, content)
        if not startup_context[0] and clause_start not in json_value_starts:
            # A native scalar's whole quoted value is not a startup-setting
            # statement. Its ordinary consumer and inner candidates stay live.
            local_diagnostics: list[StaticParserDiagnostic] = []
            startup_context[0] = _shell_clause_sets_startup(
                body,
                clause_start - body_start,
                check_runtime,
                startup_work,
                local_diagnostics,
                work_limit=startup_work_limit,
            )
            if local_diagnostics and not context_diagnostics:
                context_diagnostics.append(local_diagnostics[0].shifted(body_start))
        if body_start and startup_context[0] and "`" in body:
            # Escaped nested legacy substitutions need another decoding pass;
            # this scope walk cannot prove their child startup dependencies.
            yield _ShellCommandString(
                None,
                startup_context,
                context_diagnostics,
                clause_start,
                body_start + len(body),
                False,
                context_diagnostics[0]
                if context_diagnostics
                else StaticParserDiagnostic(
                    ParserCause.RUNTIME_DEPENDENT,
                    ParserCheck.COMMAND_STRING_RUNTIME,
                    clause_start,
                    body_start + len(body),
                    ParserUncheckedScope.REMAINING_INPUT,
                ),
            )
            return
        starts_shell = [False]
        diagnostics: list[StaticParserDiagnostic] = []
        source_span = [clause_start - body_start, clause_start - body_start]
        literal_spans: list[tuple[int, int]] = []
        spans: list[tuple[int, int]] = []
        recognized, command_string = _command_string_from_clause(
            body,
            clause_start - body_start,
            check_runtime,
            perl_eval_blocks=perl_eval_blocks,
            shell_traps=shell_substitutions,
            startup_exposure=startup_context,
            startup_diagnostics=context_diagnostics,
            source_commands=single_sources,
            command_word_spans=spans if source_commands is not None else None,
            source_offset=body_start,
            starts_shell=starts_shell,
            diagnostics=diagnostics,
            source_span=source_span,
            inspect_forwarded_identity=inspect_forwarded_identity,
            literal_command_spans=literal_spans,
            xargs_override_cache=xargs_override_cache,
            xargs_source=content,
            xargs_parent_contexts=xargs_contexts,
            **(
                {"native_word_end": json_value_ends[clause_start] - body_start}
                if json_value_ends is not None and clause_start in json_value_ends
                else {}
            ),
        )
        if nested_substitutions and startup_exposure[0]:
            # Quoted substitutions can launch shells outside this clause walk.
            yield _ShellCommandString(
                None,
                startup_exposure,
                startup_diagnostics,
                clause_start,
                len(content),
                False,
                startup_diagnostics[0]
                if startup_diagnostics
                else StaticParserDiagnostic(
                    ParserCause.RUNTIME_DEPENDENT,
                    ParserCheck.COMMAND_STRING_RUNTIME,
                    clause_start,
                    len(content),
                    ParserUncheckedScope.REMAINING_INPUT,
                ),
            )
            return
        if not recognized:
            continue
        if python_source is not None:
            word_start = clause_start
            while word_start < len(content) and content[word_start].isspace():
                word_start += 1
            if python_source.is_code(word_start):
                # A clause that begins in Python code is Python, not shell:
                # ``signal.alarm(timeout)`` names no ``timeout`` command.
                # Shell text can only be reparsed from a string literal.
                continue
        # eval shares this shell's settings; a child shell has its own scope.
        # Keep exposure monotonic across eval, including settings in its body.
        start, end = literal_spans[-1] if literal_spans else source_span
        diagnostic = diagnostics[0] if diagnostics else None
        if diagnostic is not None and not any(diagnostic is item for item in context_diagnostics):
            diagnostic = diagnostic.shifted(body_start)
        command = _ShellCommandString(
            command_string,
            [False] if starts_shell[0] else startup_context,
            [] if starts_shell[0] else context_diagnostics,
            start + body_start,
            max(start + 1, end) + body_start,
            bool(literal_spans),
            diagnostic,
            xargs_contexts + ((content, xargs_override_cache),),
        )
        variants = (
            source_commands.get(spans[0])
            if source_commands is not None and len(spans) == 1
            else None
        )
        if command_string is None and isinstance(variants, tuple):
            for variant in variants:
                yield replace(
                    command,
                    content=variant,
                    start=spans[0][0],
                    end=spans[0][1],
                    exact_source=False,
                    diagnostic=None,
                    inspected_source=True,
                )
        elif isinstance(variants, str) and command_string == variants:
            yield replace(
                command,
                start=spans[0][0],
                end=spans[0][1],
                exact_source=False,
                diagnostic=None,
                inspected_source=True,
            )
        else:
            yield command


def _shell_clause_sets_startup(
    content: str,
    start: int,
    check_runtime: Callable[[], None],
    remaining_work: list[int],
    diagnostics: list[StaticParserDiagnostic] | None = None,
    *,
    work_limit: int | None = None,
    variable_names: tuple[str, ...] = ("BASH_ENV", "ENV"),
    allow_empty: bool = True,
) -> bool:
    """Find explicit startup settings in bounded command-prefix syntax."""
    source = content[start : start + _ROOT_GLOB_COMMAND_CHARS + 1]
    cursor = 0
    mode: str | None = None
    setter_mode: str | None = None
    skip_operand = False
    read_options = True
    read_array = False
    printf_options = True
    setting_namerefs = False
    word_diagnostics: list[StaticParserDiagnostic] = []
    variable_pattern = (
        "BASH_ENV|ENV"
        if variable_names == ("BASH_ENV", "ENV")
        else "|".join(re.escape(name) for name in variable_names)
    )

    def uncertain(
        cause: ParserCause = ParserCause.RUNTIME_DEPENDENT,
        check: ParserCheck = ParserCheck.COMMAND_STRING_RUNTIME,
        measurements: ResourceMeasurements | None = None,
        *,
        lower_bound: bool = False,
    ) -> bool:
        _note_parser_diagnostic(
            diagnostics,
            cause,
            check,
            start,
            start + cursor,
            ParserUncheckedScope.REMAINING_INPUT,
            measurements=measurements,
            lower_bound=lower_bound,
        )
        return True

    def startup_target(word: str) -> bool:
        # A setter can modify an already exported variable even without a
        # preceding export in this source. Dynamic destinations remain unknown.
        return bool(re.fullmatch(rf"(?:{variable_pattern})(?:\[.*\])?", word, re.DOTALL)) or any(
            marker in word
            for marker in (_DYNAMIC_SHELL_WORD_SENTINEL, _RUNTIME_SHELL_PARAMETER_SENTINEL)
        )

    for _ in range(_SHELL_COMMAND_STRING_ARGUMENTS):
        check_runtime()
        while cursor < len(source):
            if source.startswith("\\\r\n", cursor):
                cursor += 3
            elif source.startswith("\\\n", cursor):
                cursor += 2
            elif source[cursor] in " \t":
                cursor += 1
            else:
                break
        if cursor >= len(source) or source[cursor] in "\r\n;|&(){}#":
            if cursor > _ROOT_GLOB_COMMAND_CHARS:
                return uncertain(
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.COMMAND_ARGUMENT_CHARACTERS,
                    {"observed_characters": cursor, "limit_characters": _ROOT_GLOB_COMMAND_CHARS},
                    lower_bound=True,
                )
            return (
                uncertain(ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY)
                if skip_operand
                else False
            )
        word_start = cursor
        word, cursor, limited = _next_shell_invocation_word(
            source, cursor, check_runtime, diagnostics=word_diagnostics
        )
        remaining_work[0] -= cursor - word_start
        if remaining_work[0] < 0 or limited or cursor > _ROOT_GLOB_COMMAND_CHARS:
            # Proof work is linear in the containing source, even when clause
            # starts overlap malformed quoted words or nested expansions.
            if diagnostics is not None and not diagnostics and word_diagnostics:
                diagnostics.append(
                    replace(word_diagnostics[0].shifted(start), full_input_checked=False)
                )
            if remaining_work[0] < 0:
                limit = (
                    work_limit
                    if work_limit is not None
                    else 4 * len(content) + _ROOT_GLOB_COMMAND_CHARS
                )
                return uncertain(
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.STARTUP_PROOF_CHARACTERS,
                    {"observed_characters": limit - remaining_work[0], "limit_characters": limit},
                    lower_bound=True,
                )
            if limited:
                return uncertain(ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY)
            return uncertain(
                ParserCause.RESOURCE_LIMIT,
                ParserCheck.COMMAND_ARGUMENT_CHARACTERS,
                {"observed_characters": cursor, "limit_characters": _ROOT_GLOB_COMMAND_CHARS},
                lower_bound=True,
            )
        if word is None:
            return False
        if skip_operand:
            skip_operand = False
            continue
        if mode == "setter-target":
            if startup_target(word):
                return uncertain()
            mode = setter_mode
            continue
        if mode == "printf":
            if any(
                marker in word
                for marker in (_DYNAMIC_SHELL_WORD_SENTINEL, _RUNTIME_SHELL_PARAMETER_SENTINEL)
            ):
                return uncertain()
            if printf_options and word == "--":
                printf_options = False
                continue
            if printf_options and word == "-v":
                setter_mode = "printf"
                mode = "setter-target"
                continue
            if printf_options and word.startswith("-v"):
                if startup_target(word[2:]):
                    return uncertain()
                continue
            # Bash's %n writes to a variable named by its argument, even without
            # -v. Escaped percent pairs cannot introduce a conversion.
            return (
                uncertain()
                if re.search(r"%[-+ #0'.*0-9]*[hjlLtz]*n", word.replace("%%", "")) is not None
                else False
            )
        if mode == "read":
            if read_options and word == "--":
                read_options = False
                continue
            if read_options and word.startswith("-") and word != "-":
                for index, option in enumerate(word[1:], 2):
                    if option in "Eers":
                        continue
                    if option not in "adinNptu":
                        # Unsupported option arity cannot prove the target.
                        return uncertain(ParserCause.UNSUPPORTED_SYNTAX)
                    attached = word[index:]
                    if option == "a":
                        read_array = True
                        if attached:
                            if startup_target(attached):
                                return uncertain()
                        else:
                            setter_mode = "read"
                            mode = "setter-target"
                    else:
                        skip_operand = not attached
                    break
                continue
            read_options = False
            if not read_array and startup_target(word):
                return uncertain()
            continue
        assignment = re.fullmatch(rf"({variable_pattern})(\+?=)(.*)", word, re.DOTALL)
        if assignment is not None and (
            mode in {"env", "setting"} or _SHELL_ASSIGNMENT_PREFIX_RE.match(source, word_start)
        ):
            if assignment[2] == "+=" or assignment[3] or not allow_empty:
                return uncertain()
            continue
        if mode == "setting":
            destination = word.partition("=")[0].removesuffix("+")
            if startup_target(destination):
                return uncertain()  # Exporting an unknown inherited value is unresolved.
            if setting_namerefs and re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", word):
                # A name reference can redirect a later assignment to a startup
                # variable without spelling that variable at the write site.
                return uncertain()
            if word.startswith(("-", "+")) or re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*(?:=.*)?", word, re.DOTALL
            ):
                continue
            return False
        if mode == "env":
            if re.match(r"[A-Za-z_][A-Za-z0-9_]*=", word) is not None:
                continue
            if word in {"-i", "--ignore-environment", "--"} or re.fullmatch(
                r"(?:--unset|--chdir)=.+", word
            ):
                continue
            if word in {"-u", "--unset", "-C", "--chdir"}:
                skip_operand = True
                continue
            if word.startswith("-"):
                return uncertain(ParserCause.UNSUPPORTED_SYNTAX)
            mode = None
        elif mode in {"command", "builtin"}:
            if word == "--" or (mode == "command" and word == "-p"):
                continue
            if word.startswith("-"):
                return False
            mode = None
        command = word.casefold().rsplit("/", 1)[-1]
        if command in {"export", "declare", "typeset", "readonly", "local"}:
            mode = "setting"
            setting_namerefs = command in {"declare", "typeset", "local"}
        elif command in {"env", "command", "builtin", "read", "printf"}:
            mode = command
        elif command in _SHELL_CLAUSE_PREFIX_WORDS or _SHELL_ASSIGNMENT_PREFIX_RE.match(
            source, word_start
        ):
            continue
        else:
            return False
    return uncertain(
        ParserCause.RESOURCE_LIMIT,
        ParserCheck.WRAPPER_ARGUMENTS,
        {
            "observed_records": _SHELL_COMMAND_STRING_ARGUMENTS,
            "limit_records": _SHELL_COMMAND_STRING_ARGUMENTS,
        },
        lower_bound=True,
    )


def _shell_redefines_command(
    content: str,
    check_runtime: Callable[[], None],
    command: str = "printf",
    *,
    shell_substitutions: bool = False,
) -> bool:
    """Do not widen builtin evaluation across an explicit local replacement."""
    return _shell_redefines_primitives(
        content, check_runtime, frozenset({command}), shell_substitutions=shell_substitutions
    )


def _shell_redefines_primitives(
    content: str,
    check_runtime: Callable[[], None],
    names: frozenset[str],
    *,
    candidate_starts: Iterator[int] | None = None,
    remaining_work: list[int] | None = None,
    shell_substitutions: bool = False,
    check_search_path: bool = False,
) -> bool:
    """Retain bounded source binding proof for the selected primitive names."""
    work_limit = 4 * len(content) + _ROOT_GLOB_COMMAND_CHARS
    work = remaining_work if remaining_work is not None else [work_limit]
    setting_work = remaining_work if remaining_work is not None else [work_limit]
    scope_ends: list[int] = []
    aliases: set[str] = set()
    invoked: set[str] = set()
    backtick_starts: set[int] = set()
    starts = (
        candidate_starts
        if candidate_starts is not None
        else _nonempty_shell_clause_starts(
            content,
            check_runtime,
            shell_substitutions=shell_substitutions,
            substitution_scopes=scope_ends,
            backtick_starts=backtick_starts if shell_substitutions else None,
        )
    )
    for start in starts:
        check_runtime()
        if start in backtick_starts:
            # The opener is a traversal marker; its body is visited separately.
            continue
        scope_end = scope_ends[-1] - 1 if scope_ends else len(content)
        if start >= scope_end:
            continue
        source = content[start : min(scope_end, start + _ROOT_GLOB_COMMAND_CHARS + 1)]
        if (check_search_path or "xargs" in names) and _shell_clause_sets_startup(
            source,
            0,
            check_runtime,
            setting_work,
            variable_names=("PATH",),
            allow_empty=False,
        ):
            return True
        cursor = 0
        wrapper: str | None = None
        for _ in range(8):
            word_start = cursor
            while word_start < len(source):
                if source.startswith("\\\r\n", word_start):
                    word_start += 3
                elif source.startswith("\\\n", word_start):
                    word_start += 2
                elif source[word_start] in " \t":
                    word_start += 1
                else:
                    break
            word, end, limited = _next_shell_invocation_word(source, cursor, check_runtime)
            work[0] -= end - cursor
            cursor = end
            if work[0] < 0 or limited or cursor > _ROOT_GLOB_COMMAND_CHARS:
                return True
            if "xargs" in names and re.fullmatch(r"PATH(?:\+)?=.*", word or "", re.DOTALL):
                return True
            if _SHELL_ASSIGNMENT_PREFIX_RE.match(source, word_start):
                continue
            if "xargs" in names and word is not None:
                invoked.add(word)
            if wrapper is not None:
                if word == "--" or (wrapper == "command" and word == "-p"):
                    continue
                if word is None or word.startswith("-"):
                    break
                wrapper = None
            if word in {"command", "builtin"}:
                wrapper = word
                continue
            if word in _SHELL_CLAUSE_PREFIX_WORDS or word in {"if", "while", "until"}:
                continue
            if "xargs" in names:
                if any(
                    marker in (word or "")
                    for marker in (_DYNAMIC_SHELL_WORD_SENTINEL, _RUNTIME_SHELL_PARAMETER_SENTINEL)
                ):
                    return True
                if word == "hash":
                    return True
            if word in {"eval", "source", ".", "enable", "trap"}:
                # Imported/evaluated code, handlers and builtin configuration
                # can replace the command in this shell.
                # Retain the earlier narrow decoder across those unknown effects.
                return True
            if word == "function":
                name, end, limited = _next_shell_invocation_word(source, cursor, check_runtime)
                work[0] -= end - cursor
                if limited or work[0] < 0 or end > _ROOT_GLOB_COMMAND_CHARS or name in names:
                    return True
                break
            if word == "alias":
                for _ in range(_SHELL_COMMAND_STRING_ARGUMENTS):
                    while cursor < len(source) and source[cursor] in " \t":
                        cursor += 1
                    if cursor >= len(source) or source[cursor] in "\r\n;|&()#":
                        break
                    alias, end, limited = _next_shell_invocation_word(source, cursor, check_runtime)
                    work[0] -= end - cursor
                    cursor = end
                    if limited or work[0] < 0 or cursor > _ROOT_GLOB_COMMAND_CHARS:
                        return True
                    if alias is None:
                        break
                    if "xargs" in names and "=" in alias:
                        aliases.add(alias.partition("=")[0])
                    if any(alias.startswith(name + "=") for name in names) or any(
                        marker in alias
                        for marker in (
                            _DYNAMIC_SHELL_WORD_SENTINEL,
                            _RUNTIME_SHELL_PARAMETER_SENTINEL,
                        )
                    ):
                        return True
                else:
                    return True
                break
            if word not in names:
                break
            # Bash accepts line continuations around the empty parameter list.
            for expected in "()":
                while cursor < len(source):
                    if source.startswith("\\\r\n", cursor):
                        cursor += 3
                    elif source.startswith("\\\n", cursor):
                        cursor += 2
                    elif source[cursor] in " \t":
                        cursor += 1
                    else:
                        break
                if cursor > _ROOT_GLOB_COMMAND_CHARS:
                    return True
                if cursor == len(source) or source[cursor] != expected:
                    break
                cursor += 1
            else:
                return True
            break
        else:
            return True
    # A used alias can turn an ordinary name into eval/source or another alias.
    return bool(aliases & invoked)


def _nonempty_shell_clause_starts(
    content: str,
    check_runtime: Callable[[], None],
    *,
    shell_substitutions: bool = False,
    substitution_scopes: list[int] | None = None,
    backtick_starts: set[int] | None = None,
) -> Iterator[int]:
    """Avoid reparsing the same trailing command across empty physical lines."""
    for start in _shell_clause_starts(
        content,
        check_runtime,
        shell_substitutions=shell_substitutions,
        substitution_scopes=substitution_scopes,
        backtick_starts=backtick_starts,
    ):
        while start < len(content) and content[start] in " \t":
            if start % 4096 == 0:
                check_runtime()
            start += 1
        if start < len(content) and content[start] not in "\r\n;|&(){}#":
            yield start


def _shell_clause_starts(
    content: str,
    check_runtime: Callable[[], None],
    *,
    shell_substitutions: bool = False,
    substitution_scopes: list[int] | None = None,
    backtick_starts: set[int] | None = None,
) -> Iterator[int]:
    """Yield command-clause starts outside quotes and comments in one pass."""
    yield 0
    quote: str | None = None
    ansi_c_quote = False
    word_started = False
    cursor = 0
    limit = len(content)
    frames: list[tuple[int, int, str | None, bool, bool]] = []
    substitution_ends: dict[int, int | None] = {}
    backtick_ends: dict[int, int | None] = {}
    while cursor < limit or frames:
        if cursor >= limit:
            cursor, limit, quote, ansi_c_quote, word_started = frames.pop()
            if substitution_scopes is not None:
                substitution_scopes.pop()
            continue
        if cursor % 4096 == 0:
            check_runtime()
        character = content[cursor]
        if shell_substitutions and quote != "'" and content.startswith("$(", cursor):
            end = _skip_command_substitution(
                content, cursor, limit, check_runtime, end_cache=substitution_ends
            )
            if end is not None:
                # A command substitution executes even inside double quotes.
                # Give its body an independent quote state and then resume
                # the parent word; cached endpoints keep nested walks linear.
                frames.append((end, limit, quote, ansi_c_quote, True))
                if substitution_scopes is not None:
                    substitution_scopes.append(end)
                cursor += 2
                limit = end - 1
                quote = None
                ansi_c_quote = False
                word_started = False
                yield cursor
                continue
        if (
            shell_substitutions
            and backtick_starts is not None
            and quote != "'"
            and character == "`"
        ):
            end = _skip_backtick_substitution(
                content, cursor, limit, check_runtime, end_cache=backtick_ends
            )
            if end is not None:
                backtick_starts.add(cursor)
                yield cursor
                frames.append((end, limit, quote, ansi_c_quote, True))
                if substitution_scopes is not None:
                    substitution_scopes.append(end)
                cursor += 1
                limit = end - 1
                quote = None
                ansi_c_quote = False
                word_started = False
                if cursor < limit:
                    yield cursor
                continue
        if quote is not None:
            if character == quote:
                quote = None
                ansi_c_quote = False
            elif (quote == '"' or ansi_c_quote) and character == "\\" and cursor + 1 < limit:
                cursor += 2
                continue
        elif (
            shell_substitutions
            and character == "$"
            and content[cursor + 1 : cursor + 2] in {"'", '"'}
        ):
            quote = content[cursor + 1]
            ansi_c_quote = quote == "'"
            word_started = True
            cursor += 2
            continue
        elif character in "'\"":
            quote = character
            word_started = True
        elif character == "\\" and cursor + 1 < limit:
            cursor += 2
            word_started = True
            continue
        elif character == "#" and not word_started:
            newline = content.find("\n", cursor + 1, limit)
            if newline < 0:
                cursor = limit
                continue
            cursor = newline + 1
            word_started = False
            yield cursor
            continue
        elif character in ";|&(){}\n":
            word_started = False
            yield cursor + 1
        elif character.isspace():
            word_started = False
        else:
            word_started = True
        cursor += 1


def _eval_command_string(
    content: str,
    start: int,
    check_runtime: Callable[[], None],
    *,
    diagnostics: list[StaticParserDiagnostic] | None = None,
    source_span: list[int] | None = None,
    command_operand_spans: list[tuple[int, int]] | None = None,
) -> str | None:
    """Join bounded eval operands, excluding outer redirections and clauses."""
    # Include one lookahead character so reaching the limit cannot masquerade
    # as a complete final word. No individual word can scan beyond this slice.
    source = content[start : start + _ROOT_GLOB_COMMAND_CHARS + 1]
    cursor = 0
    operands: list[str] = []
    word_diagnostics: list[StaticParserDiagnostic] = []

    def failed(
        cause: ParserCause,
        check: ParserCheck,
        measurements: ResourceMeasurements | None = None,
        *,
        lower_bound: bool = False,
    ) -> None:
        if source_span is not None:
            source_span[1] = start + cursor
        _note_parser_diagnostic(
            diagnostics,
            cause,
            check,
            start,
            start + cursor,
            ParserUncheckedScope.COMMAND_STRING,
            measurements=measurements,
            lower_bound=lower_bound,
        )

    for count in range(_SHELL_COMMAND_STRING_ARGUMENTS + 1):
        check_runtime()
        while cursor < len(source):
            if source.startswith("\\\r\n", cursor):
                cursor += 3
            elif source.startswith("\\\n", cursor):
                cursor += 2
            elif source[cursor].isspace() and source[cursor] not in "\r\n":
                cursor += 1
            else:
                break
        if cursor > _ROOT_GLOB_COMMAND_CHARS:
            failed(
                ParserCause.RESOURCE_LIMIT,
                ParserCheck.COMMAND_ARGUMENT_CHARACTERS,
                {"observed_characters": cursor, "limit_characters": _ROOT_GLOB_COMMAND_CHARS},
                lower_bound=True,
            )
            return None
        redirection = _SHELL_REDIRECTION_PREFIX_RE.match(source, cursor)
        if redirection is None and (cursor == len(source) or source[cursor] in "\r\n;|&()#"):
            if source_span is not None:
                source_span[1] = start + cursor
            return " ".join(operands)
        if count == _SHELL_COMMAND_STRING_ARGUMENTS:
            failed(
                ParserCause.RESOURCE_LIMIT,
                ParserCheck.WRAPPER_ARGUMENTS,
                {"observed_records": count, "limit_records": _SHELL_COMMAND_STRING_ARGUMENTS},
                lower_bound=True,
            )
            return None
        if redirection is not None:
            # Here-documents/strings require a different grammar. Keep their
            # coverage partial instead of treating their delimiter as code.
            if "<<" in redirection.group():
                failed(ParserCause.UNSUPPORTED_SYNTAX, ParserCheck.COMMAND_STRING_RUNTIME)
                return None
            cursor = redirection.end()
            while cursor < len(source) and source[cursor] in " \t":
                cursor += 1
            if cursor == len(source) or source[cursor] in "\r\n;|&()#":
                failed(ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_ARGUMENT_BOUNDARY)
                return None
        operand_start = [cursor] if command_operand_spans is not None else None
        word, cursor, limited = _next_shell_invocation_word(
            source,
            cursor,
            check_runtime,
            diagnostics=word_diagnostics,
            source_start=operand_start,
        )
        if command_operand_spans is not None and redirection is None and cursor > operand_start[0]:
            command_operand_spans.append((start + operand_start[0], start + cursor))
        if limited or word is None or cursor > _ROOT_GLOB_COMMAND_CHARS:
            if diagnostics is not None and word_diagnostics:
                diagnostic = word_diagnostics[0].shifted(start)
                if len(source) < len(content) - start:
                    diagnostic = replace(diagnostic, full_input_checked=False)
                diagnostics.append(diagnostic)
            if cursor > _ROOT_GLOB_COMMAND_CHARS:
                failed(
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.COMMAND_ARGUMENT_CHARACTERS,
                    {"observed_characters": cursor, "limit_characters": _ROOT_GLOB_COMMAND_CHARS},
                    lower_bound=True,
                )
            else:
                failed(ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY)
            return None
        if redirection is not None:
            continue
        if any(
            marker in word
            for marker in (_DYNAMIC_SHELL_WORD_SENTINEL, _RUNTIME_SHELL_PARAMETER_SENTINEL)
        ):
            failed(ParserCause.RUNTIME_DEPENDENT, ParserCheck.COMMAND_STRING_RUNTIME)
            return None
        if not operands and word == "--":
            continue
        operands.append(word)
    failed(ParserCause.UNSUPPORTED_SYNTAX, ParserCheck.COMMAND_STRING_RUNTIME)
    return None


def _xargs_has_source_override(content: str, check_runtime: Callable[[], None]) -> bool:
    """Require the external utility before granting its redirected-data proof."""
    return _shell_redefines_command(content, check_runtime, "xargs", shell_substitutions=True)


def _command_string_from_clause(
    content: str,
    start: int,
    check_runtime: Callable[[], None],
    *,
    perl_eval_blocks: bool = False,
    source_commands: Mapping[tuple[int, int], str] | None = None,
    command_word_spans: list[tuple[int, int]] | None = None,
    source_offset: int = 0,
    shell_traps: bool = False,
    literal_command_spans: list[tuple[int, int]] | None = None,
    startup_exposure: list[bool] | None = None,
    startup_diagnostics: list[StaticParserDiagnostic] | None = None,
    starts_shell: list[bool] | None = None,
    diagnostics: list[StaticParserDiagnostic] | None = None,
    source_span: list[int] | None = None,
    xargs_override_cache: list[bool | None] | None = None,
    xargs_source: str | None = None,
    xargs_parent_contexts: tuple[tuple[str, list[bool | None]], ...] = (),
    data_argument_spans: list[tuple[int, int]] | None = None,
    output_binding_proven: bool = False,
    output_argument_end: int | None = None,
    command_operand_spans: list[tuple[int, int]] | None = None,
    shell_command_only: bool = False,
    require_command_identity: bool = False,
    inspect_forwarded_identity: bool = False,
    native_word_end: int | None = None,
) -> tuple[bool, str | None]:
    """Resolve a bounded wrapper chain to an ``eval`` or shell command string."""
    cursor = start
    pending: str | None = None
    wrapper_seen = False
    native_wrapper_end: int | None = None
    last_word_start = last_word_end = start
    word_start = [start]
    xargs_replacements: set[str] = set()
    if xargs_override_cache is None:
        xargs_override_cache = [None]

    def external_xargs_proved() -> bool:
        if startup_exposure is not None and startup_exposure[0]:
            return False
        # Defer ancestor checks until xargs needs the printing exemption.
        for source, cached in xargs_parent_contexts:
            if cached[0] is None:
                cached[0] = _xargs_has_source_override(source, check_runtime)
            if cached[0]:
                return False
        if xargs_override_cache[0] is None:
            xargs_override_cache[0] = _xargs_has_source_override(
                content if xargs_source is None else xargs_source, check_runtime
            )
        return not xargs_override_cache[0]

    def failed(
        cause: ParserCause = ParserCause.UNSUPPORTED_SYNTAX,
        check: ParserCheck = ParserCheck.COMMAND_STRING_RUNTIME,
        measurements: ResourceMeasurements | None = None,
        *,
        lower_bound: bool = False,
    ) -> tuple[bool, None]:
        # The reader stops before a redirection operator. Name the character that
        # blocked the wrapped word, including in examples containing <metavars>.
        begin, end = start, cursor
        if check is ParserCheck.COMMAND_IDENTITY:
            begin, end = last_word_start, last_word_end
        if check is ParserCheck.COMMAND_WORD_BOUNDARY and content[cursor : cursor + 1] in {
            "<",
            ">",
        }:
            begin, end = cursor, cursor + 1
        _note_parser_diagnostic(
            diagnostics,
            cause,
            check,
            begin,
            end,
            ParserUncheckedScope.COMMAND_STRING,
            measurements=measurements,
            lower_bound=lower_bound,
        )
        return True, None

    def observe_assignment(word: str) -> None:
        if startup_exposure is not None and re.fullmatch(r"(?:BASH_ENV|ENV)=.+", word, re.DOTALL):
            startup_exposure[0] = True

    def next_word() -> tuple[str | None, bool]:
        nonlocal cursor, last_word_start, last_word_end
        word, cursor, limited = _next_shell_invocation_word(
            content, cursor, check_runtime, diagnostics=diagnostics, source_start=word_start
        )
        if word is not None and any(marker in word for marker in xargs_replacements):
            word = _DYNAMIC_SHELL_WORD_SENTINEL
        last_word_start, last_word_end = word_start[0], cursor
        if source_span is not None:
            source_span[1] = cursor
        return word, limited

    def horizontal_gap() -> None:
        nonlocal cursor
        next_runtime_check = cursor
        while cursor < len(content):
            if cursor >= next_runtime_check:
                check_runtime()
                next_runtime_check = cursor + 4096
            if content[cursor] in " \t":
                cursor += 1
            elif content.startswith("\\\r\n", cursor):
                cursor += 3
            elif content.startswith("\\\n", cursor):
                cursor += 2
            else:
                break

    def later_here_string() -> bool | None:
        # Input modes need their own child-input analysis; do not extend the
        # redirected-data exemption to a redirection after the utility either.
        tail = content[cursor : cursor + _ROOT_GLOB_COMMAND_CHARS + 1]
        position = 0
        for _ in range(_SHELL_COMMAND_STRING_ARGUMENTS):
            check_runtime()
            while position < len(tail):
                if position % 4096 == 0:
                    check_runtime()
                if tail[position] in " \t":
                    position += 1
                elif tail.startswith("\\\r\n", position):
                    position += 3
                elif tail.startswith("\\\n", position):
                    position += 2
                else:
                    break
            if position > _ROOT_GLOB_COMMAND_CHARS:
                return None
            if position == len(tail):
                return False
            if re.match(r"(?:[0-9]+)?<<<", tail[position : position + 32]):
                return True
            redirection = _SHELL_REDIRECTION_PREFIX_RE.match(tail, position)
            if redirection is not None and not tail.startswith(("<(", ">("), position):
                position = redirection.end()
                continue
            if tail[position] in "\r\n;|&()#":
                return False
            word, end, limited = _next_shell_invocation_word(
                tail, position, check_runtime, leading_process_substitution=True
            )
            if limited or word is None or end <= position or end > _ROOT_GLOB_COMMAND_CHARS:
                return None
            position = end
        return None

    def resolved_command_string(word: str | None, limited: bool) -> str | None:
        if (
            limited
            or word is None
            or any(
                marker in word
                for marker in (_DYNAMIC_SHELL_WORD_SENTINEL, _RUNTIME_SHELL_PARAMETER_SENTINEL)
            )
        ):
            failed(
                ParserCause.RUNTIME_DEPENDENT
                if word is not None and not limited
                else ParserCause.BOUNDARY_UNRESOLVED
            )
            return None
        return word

    def commandless_wrapper() -> tuple[bool, None]:
        # env/command/builtin can end without invoking another command. A
        # redirection or opening parenthesis may still hide a following one.
        ended = (
            cursor >= len(content)
            or content[cursor] in "\r\n#"
            or _ends_wrapped_clause(content, cursor)
        )
        return (
            (False, None)
            if ended
            else failed(ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY)
        )

    def next_command_word() -> tuple[str | None, bool]:
        # Redirections may appear between command's options and executable.
        # Consume their targets without treating them as executable operands.
        nonlocal cursor
        for _ in range(_SHELL_COMMAND_STRING_ARGUMENTS):
            horizontal_gap()
            if (
                cursor >= len(content)
                or content[cursor] in "\r\n#"
                or _ends_wrapped_clause(content, cursor)
            ):
                return None, False
            redirection = _SHELL_REDIRECTION_PREFIX_RE.match(content, cursor)
            if redirection is None:
                return next_word()
            if "<<" in redirection.group():
                failed(ParserCause.UNSUPPORTED_SYNTAX)
                return None, True
            cursor = redirection.end()
            horizontal_gap()
            if cursor >= len(content) or content[cursor] in "\r\n;|&()#":
                failed(ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_ARGUMENT_BOUNDARY)
                return None, True
            target, limited = next_word()
            if limited or target is None:
                failed(ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_ARGUMENT_BOUNDARY)
                return None, True
        failed(
            ParserCause.RESOURCE_LIMIT,
            ParserCheck.WRAPPER_ARGUMENTS,
            {
                "observed_records": _SHELL_COMMAND_STRING_ARGUMENTS,
                "limit_records": _SHELL_COMMAND_STRING_ARGUMENTS,
            },
            lower_bound=True,
        )
        return None, True

    for _ in range(32):
        while cursor < len(content) and content[cursor].isspace():
            if cursor % 4096 == 0:
                check_runtime()
            cursor += 1
        redirection = _SHELL_REDIRECTION_PREFIX_RE.match(content, cursor)
        if redirection is not None:
            cursor = redirection.end()
            target, limited = next_word()
            if limited or target is None:
                return (
                    failed(ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY)
                    if wrapper_seen
                    else (False, None)
                )
            continue

        word, limited = (pending, False) if pending is not None else next_word()
        pending = None
        if limited:
            return failed() if wrapper_seen else (False, None)
        if word is None:
            return False, None
        if (
            _SHELL_ASSIGNMENT_PREFIX_RE.match(content, last_word_start) is not None
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", word, re.DOTALL) is not None
        ):
            observe_assignment(word)
            continue
        if xargs_replacements and _DYNAMIC_SHELL_WORD_SENTINEL in word:
            return failed(ParserCause.RUNTIME_DEPENDENT)
        if (require_command_identity or (inspect_forwarded_identity and wrapper_seen)) and any(
            marker in word
            for marker in (_DYNAMIC_SHELL_WORD_SENTINEL, _RUNTIME_SHELL_PARAMETER_SENTINEL)
        ):
            # Wrapper options and assignment values were consumed separately;
            # this word selects the command an owned child actually executes.
            return failed(ParserCause.RUNTIME_DEPENDENT, ParserCheck.COMMAND_IDENTITY)
        command = word.casefold().rsplit("/", 1)[-1]
        if (
            native_word_end is not None
            and last_word_start == start
            and cursor == native_word_end
            and command in {"sudo", "nice", "xargs", "timeout"}
            and not any(
                marker in word
                for marker in (_DYNAMIC_SHELL_WORD_SENTINEL, _RUNTIME_SHELL_PARAMETER_SENTINEL)
            )
        ):
            # Remember a complete native name, but still resolve any following
            # argv operands. Only an empty first operand read can use this end.
            native_wrapper_end = native_word_end
        if (
            not wrapper_seen
            and content[last_word_start:cursor] == word
            and _SHELL_FUNCTION_BODY_RE.match(content[cursor : cursor + 256])
        ):
            # A function declaration names no invocation; its body is scanned
            # independently when clause traversal reaches the opening brace.
            return False, None
        if command in _SHELL_CLAUSE_PREFIX_WORDS:
            continue
        if (
            data_argument_spans is not None
            and output_argument_end is not None
            and word in {"echo", "printf"}
        ):
            if not output_binding_proven or (startup_exposure and startup_exposure[0]):
                return failed(ParserCause.RUNTIME_DEPENDENT)
            spans: list[tuple[int, int]] = []
            format_pending = word == "printf"
            for _ in range(_SHELL_COMMAND_STRING_ARGUMENTS):
                while cursor < output_argument_end:
                    if content.startswith("\\\r\n", cursor):
                        cursor += 3
                    elif content.startswith("\\\n", cursor):
                        cursor += 2
                    elif content[cursor] in " \t":
                        cursor += 1
                    else:
                        break
                if cursor < output_argument_end and content[cursor] in "|&":
                    # Output may become another command's executable input.
                    return failed(ParserCause.RUNTIME_DEPENDENT)
                if cursor >= output_argument_end or content[cursor] in "\r\n;()#":
                    if format_pending and spans:
                        return failed(ParserCause.BOUNDARY_UNRESOLVED)
                    data_argument_spans.extend(spans)
                    return False, None
                argument, limited = next_word()
                if limited or argument is None or cursor > output_argument_end:
                    return failed(ParserCause.BOUNDARY_UNRESOLVED)
                if _DYNAMIC_SHELL_WORD_SENTINEL in argument:
                    return failed(ParserCause.RUNTIME_DEPENDENT)
                if format_pending:
                    if argument == "--":
                        spans.append((last_word_start, cursor))
                        continue
                    if argument.startswith("-") or _RUNTIME_SHELL_PARAMETER_SENTINEL in argument:
                        return failed(ParserCause.UNSUPPORTED_SYNTAX)
                    if re.search(r"%[-+ #0'.*0-9]*[hjlLtz]*n", argument.replace("%%", "")):
                        return failed(ParserCause.RUNTIME_DEPENDENT)
                    format_pending = False
                spans.append((last_word_start, cursor))
            return failed(
                ParserCause.RESOURCE_LIMIT,
                ParserCheck.WRAPPER_ARGUMENTS,
                {
                    "observed_records": _SHELL_COMMAND_STRING_ARGUMENTS,
                    "limit_records": _SHELL_COMMAND_STRING_ARGUMENTS,
                },
                lower_bound=True,
            )
        if shell_traps and command == "trap":
            body, limited = next_word()
            if body == "--" and not limited:
                body, limited = next_word()
            if limited:
                return True, None
            # Reset/ignore/query forms install no executable command string.
            if body is None or body in {"", "-", "-p", "-l"}:
                return False, None
            while cursor < len(content) and content[cursor] in " \t":
                cursor += 1
            if cursor == len(content) or content[cursor] in "\r\n;|&()#":
                return False, None
            return True, resolved_command_string(body, False)
        if command == "eval":
            if shell_command_only:
                return False, None
            if (
                perl_eval_blocks
                and word == "eval"
                and _PERL_EVAL_BLOCK_RE.match(content, cursor) is not None
            ):
                # Perl ``eval BLOCK`` is exception handling, not a string
                # reparse. ``{`` starts a new clause, so the statements in the
                # block are still scanned as ordinary command candidates.
                return False, None
            return True, _eval_command_string(
                content,
                cursor,
                check_runtime,
                diagnostics=diagnostics,
                source_span=source_span,
                command_operand_spans=command_operand_spans,
            )
        if command in _SHELL_COMMAND_STRING_SHELLS:
            for _ in range(16):
                option, limited = next_word()
                if limited:
                    return failed()
                if (
                    xargs_replacements
                    and option is not None
                    and any(
                        marker in option
                        for marker in (
                            _DYNAMIC_SHELL_WORD_SENTINEL,
                            _RUNTIME_SHELL_PARAMETER_SENTINEL,
                        )
                    )
                ):
                    return failed(ParserCause.RUNTIME_DEPENDENT)
                if option is None:
                    # Without -c there is no command string to reconstruct.
                    # This also keeps Markdown fence labels such as sh inert.
                    return False, None
                if option.startswith("-") and not option.startswith("--"):
                    if "c" in option[1:]:
                        if shell_command_only:
                            # The document bridge needs explicit operand
                            # syntax; an ordinary following prose word cannot
                            # supply a native reference's command string.
                            horizontal_gap()
                            if cursor >= len(content) or content[cursor] not in "'\"":
                                return False, None
                        if starts_shell is not None:
                            starts_shell[0] = True
                        if startup_exposure is not None and startup_exposure[0]:
                            if command_operand_spans is not None:
                                next_word()
                                if cursor > last_word_start:
                                    command_operand_spans.append((last_word_start, cursor))
                            # A startup file can replace the child's builtins.
                            if diagnostics is not None and not diagnostics and startup_diagnostics:
                                diagnostics.append(startup_diagnostics[0])
                            return failed(ParserCause.RUNTIME_DEPENDENT)
                        command_string, limited = next_word()
                        if command_operand_spans is not None and cursor > last_word_start:
                            command_operand_spans.append((last_word_start, cursor))
                        resolved = resolved_command_string(command_string, limited)
                        if command_word_spans is not None:
                            command_word_spans.append(
                                (last_word_start + source_offset, cursor + source_offset)
                            )
                        if resolved is None and not limited and source_commands is not None:
                            resolved = source_commands.get(
                                (last_word_start + source_offset, cursor + source_offset)
                            )
                        if (
                            literal_command_spans is not None
                            and resolved is not None
                            and content[last_word_start : last_word_start + 1] == "'"
                            and content[cursor - 1 : cursor] == "'"
                            and cursor - last_word_start == len(resolved) + 2
                            and content[last_word_start + 1 : cursor - 1] == resolved
                        ):
                            # One literal has an exact source-to-body mapping.
                            # Concatenation, expansion and ANSI-C escapes cannot
                            # lend their decoded offsets to the original text.
                            literal_command_spans.append((last_word_start + 1, cursor - 1))
                        return True, resolved
                    continue
                if option.startswith("+") or option.startswith("--"):
                    continue
                return False, None
            return failed(
                ParserCause.RESOURCE_LIMIT,
                ParserCheck.WRAPPER_ARGUMENTS,
                {"observed_records": 16, "limit_records": 16},
                lower_bound=True,
            )

        if command == "env":
            wrapper_seen = True
            for _ in range(_SHELL_COMMAND_STRING_ARGUMENTS):
                option, limited = next_command_word()
                if limited:
                    return failed()
                if option is None:
                    return commandless_wrapper()
                if option == "--":
                    pending, limited = next_command_word()
                    if limited:
                        return failed()
                    if pending is None:
                        return commandless_wrapper()
                    break
                if re.match(r"[A-Za-z_][A-Za-z0-9_]*=", option) is not None:
                    if option.endswith("=") and re.match(
                        r"<[A-Za-z_][A-Za-z0-9_.-]{0,127}>", content[cursor : cursor + 130]
                    ):
                        # An unquoted example such as SETTING=<value> does not
                        # establish where the documented operand ends.
                        return failed(
                            ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY
                        )
                    observe_assignment(option)
                    continue
                if option in {"-i", "--ignore-environment"} or re.fullmatch(
                    r"(?:--unset|--chdir)=.+", option
                ):
                    continue
                if option in {"-u", "--unset", "-C", "--chdir"}:
                    operand, limited = next_command_word()
                    if limited or operand is None:
                        return failed(
                            ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY
                        )
                    continue
                if option.startswith("-"):
                    return failed()
                pending = option
                break
            else:
                return failed(
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.WRAPPER_ARGUMENTS,
                    {
                        "observed_records": _SHELL_COMMAND_STRING_ARGUMENTS,
                        "limit_records": _SHELL_COMMAND_STRING_ARGUMENTS,
                    },
                    lower_bound=True,
                )
            continue
        if command in {"command", "builtin"} or (
            command == "exec"
            and inspect_forwarded_identity
            and (cursor == len(content) or content[cursor] != "(")
        ):
            wrapper_seen = True
            for _ in range(_SHELL_COMMAND_STRING_ARGUMENTS):
                option, limited = next_command_word()
                if limited:
                    return failed()
                if option is None:
                    return commandless_wrapper()
                if option == "--":
                    pending, limited = next_command_word()
                    if limited:
                        return failed()
                    if pending is None:
                        return commandless_wrapper()
                    break
                if command == "command" and option == "-p":
                    continue
                if command == "exec" and option == "-a":
                    argv0, limited = next_command_word()
                    if limited or argv0 is None:
                        return failed(
                            ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_ARGUMENT_BOUNDARY
                        )
                    continue
                if command == "exec" and option in {"-c", "-l", "-cl", "-lc"}:
                    continue
                if option.startswith("-"):
                    if command == "exec":
                        return failed(ParserCause.UNSUPPORTED_SYNTAX)
                    return False, None
                pending = option
                break
            else:
                return failed(
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.WRAPPER_ARGUMENTS,
                    {
                        "observed_records": _SHELL_COMMAND_STRING_ARGUMENTS,
                        "limit_records": _SHELL_COMMAND_STRING_ARGUMENTS,
                    },
                    lower_bound=True,
                )
            continue
        if command == "nohup":
            wrapper_seen = True
            continue
        if command in {"sudo", "nice", "xargs"}:
            wrapper_seen = True
            xargs_options = True
            xargs_redirected = False
            xargs_input_mode = False
            for _ in range(_SHELL_COMMAND_STRING_ARGUMENTS):
                operand_scan_start = cursor
                if command == "xargs":
                    horizontal_gap()
                    here_string = re.match(r"(?:[0-9]+)?<<<", content[cursor : cursor + 32])
                    if here_string is not None:
                        cursor += here_string.end()
                        horizontal_gap()
                        if cursor < len(content) and content[cursor] in "\r\n":
                            return failed(
                                ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY
                            )
                        operand, limited = next_word()
                        if limited or operand is None:
                            return failed(
                                ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY
                            )
                        if not external_xargs_proved():
                            return failed(ParserCause.RUNTIME_DEPENDENT)
                        if xargs_input_mode:
                            return failed()
                        xargs_redirected = True
                        continue
                    if content.startswith(("\n", "\r\n"), cursor):
                        if not external_xargs_proved():
                            return failed(ParserCause.RUNTIME_DEPENDENT)
                        # Without an explicit utility xargs prints its input.
                        # A following physical command is a separate clause.
                        return False, None
                option, limited = next_word()
                if limited:
                    return failed()
                if option is None:
                    if command == "xargs":
                        if re.match(r"(?:[0-9]+)?<<<", content[cursor : cursor + 32]):
                            continue
                        if xargs_redirected and content[cursor : cursor + 1] == "|":
                            # A pipeline may load the printed input as code.
                            return failed(ParserCause.RUNTIME_DEPENDENT)
                        if xargs_redirected and not external_xargs_proved():
                            return failed(ParserCause.RUNTIME_DEPENDENT)
                    return (
                        (False, None)
                        if _ends_wrapped_clause(content, cursor)
                        or (native_wrapper_end == operand_scan_start and cursor == len(content))
                        else failed(
                            ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY
                        )
                    )
                if option == "--" and (command != "xargs" or xargs_options):
                    if command == "xargs" and xargs_options:
                        xargs_options = False
                        continue
                    pending, limited = next_word()
                    if limited:
                        return failed()
                    break
                if command == "xargs" and any(
                    marker in option
                    for marker in (_DYNAMIC_SHELL_WORD_SENTINEL, _RUNTIME_SHELL_PARAMETER_SENTINEL)
                ):
                    return failed(ParserCause.RUNTIME_DEPENDENT)
                if not option.startswith("-") or command == "xargs" and not xargs_options:
                    pending = option
                    break
                if command == "xargs" and (
                    option in {"-I", "-J", "-i", "--replace"}
                    or option.startswith(("-I", "-J", "--replace=", "-i"))
                ):
                    if option in {"-I", "-J"}:
                        marker, limited = next_word()
                    elif option in {"-i", "--replace"}:
                        marker, limited = "{}", False
                    else:
                        marker, limited = (
                            option.partition("=")[2] if option.startswith("--") else option[2:],
                            False,
                        )
                    if (
                        not marker
                        or limited
                        or any(
                            sentinel in marker
                            for sentinel in (
                                _DYNAMIC_SHELL_WORD_SENTINEL,
                                _RUNTIME_SHELL_PARAMETER_SENTINEL,
                            )
                        )
                    ):
                        return failed(ParserCause.RUNTIME_DEPENDENT)
                    xargs_replacements.add(marker)
                    continue
                if command == "xargs" and (
                    option in {"-a", "--arg-file", "--open-tty"}
                    or option.startswith(("-a", "--arg-file="))
                    or re.fullmatch(r"-[0rtpox]*o[0rtpox]*", option)
                ):
                    if not xargs_input_mode:
                        xargs_input_mode = True
                        if xargs_redirected or later_here_string() is not False:
                            return failed()
                if command == "xargs" and option in {
                    "-a",
                    "--arg-file",
                    "-d",
                    "--delimiter",
                    "-E",
                    "-J",
                    "--max-args",
                    "--max-procs",
                    "--max-chars",
                    "-n",
                    "-L",
                    "-P",
                    "-s",
                    "-R",
                    "-S",
                }:
                    operand, limited = next_word()
                    if limited or operand is None:
                        return failed(
                            ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY
                        )
                    continue
                if command == "xargs":
                    if (
                        option
                        in {
                            "--null",
                            "--no-run-if-empty",
                            "--verbose",
                            "--interactive",
                            "--exit",
                            "--open-tty",
                            "--max-lines",
                            "--eof",
                        }
                        or re.fullmatch(r"-(?:[0rtpox]+|[nLPRsS][0-9]+|[adE].+)", option)
                        or re.fullmatch(
                            r"--(?:arg-file|delimiter|max-args|max-procs|max-chars|max-lines|eof)=.+",
                            option,
                        )
                    ):
                        continue
                    # In particular, combined argument-taking flags can hide
                    # a replacement option. Unknown forms grant no proof.
                    return failed()
                # Unlike nice/xargs, sudo's -n is a flag, not an operand option.
                if command == "sudo" and option == "-n":
                    continue
                if option in {
                    "-u",
                    "-g",
                    "-h",
                    "-p",
                    "-C",
                    "-T",
                    "-R",
                    "-D",
                    "-n",
                    "-I",
                    "-L",
                    "-P",
                    "-s",
                }:
                    _, limited = next_word()
                    if limited:
                        return failed()
            else:
                return failed(
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.WRAPPER_ARGUMENTS,
                    {
                        "observed_records": _SHELL_COMMAND_STRING_ARGUMENTS,
                        "limit_records": _SHELL_COMMAND_STRING_ARGUMENTS,
                    },
                    lower_bound=True,
                )
            continue
        if command == "timeout":
            wrapper_seen = True
            while True:
                operand_scan_start = cursor
                option, limited = next_word()
                if limited:
                    return failed()
                if option is None:
                    return (
                        (False, None)
                        if _ends_wrapped_clause(content, cursor)
                        or (native_wrapper_end == operand_scan_start and cursor == len(content))
                        else failed(
                            ParserCause.BOUNDARY_UNRESOLVED, ParserCheck.COMMAND_WORD_BOUNDARY
                        )
                    )
                if option in {"-k", "--kill-after", "-s", "--signal"}:
                    _, limited = next_word()
                    if limited:
                        return failed()
                    continue
                if option.startswith("-"):
                    continue
                break
            pending, limited = next_word()
            if limited:
                return failed()
            continue
        return False, None
    return (
        failed(
            ParserCause.RESOURCE_LIMIT,
            ParserCheck.WRAPPER_CLAUSE_STEPS,
            {"observed_records": 32, "limit_records": 32},
            lower_bound=True,
        )
        if wrapper_seen
        else (False, None)
    )


def _ends_wrapped_clause(content: str, cursor: int) -> bool:
    """Return whether a wrapper's missing command is a proven end of its clause.

    When a control operator follows ``sudo``, ``nice``, ``xargs`` or
    ``timeout`` directly, the clause names no wrapped command, so there is no
    command string to reconstruct. A shell such a wrapper starts on its own
    (``sudo -s``) reads its input like ``sh`` in a pipeline, which this check
    does not model either. Commands after the operator start their own
    clause and are checked separately. A redirection may still precede the
    wrapped command, and a fragment may continue past its end, so both
    remain unresolved.
    """
    if cursor >= len(content):
        return False
    character = content[cursor]
    return character in ";|)" or (character == "&" and content[cursor + 1 : cursor + 2] != ">")


def _command_wrapper_quote(content: str, command_start: int) -> str | None:
    if command_start == 0 or content[command_start - 1] not in "'\"`":
        return None
    backslashes = 0
    cursor = command_start - 2
    while cursor >= 0 and content[cursor] == "\\":
        backslashes += 1
        cursor -= 1
    return content[command_start - 1] if backslashes % 2 == 0 else None


def _assignment_value_wrapper(content: str, value_start: int) -> str | None:
    """Return an unescaped quote or backtick directly enclosing an assignment."""
    name_start = value_start - 1
    if name_start > 0 and content[name_start - 1] == "+":
        name_start -= 1
    while name_start > 0 and (
        content[name_start - 1] == "_"
        or (content[name_start - 1].isascii() and content[name_start - 1].isalnum())
    ):
        name_start -= 1
    return _command_wrapper_quote(content, name_start)


def _perl_literal_print_shell_text(
    content: str,
    check_runtime: Callable[[], None],
) -> str:
    """Project only proven ordinary Perl print delimiters, retaining the payload.

    This deliberately recognizes a small source subset, not general Perl: a
    standalone print of one non-interpolated, single-line quoted literal, with
    an optional standard output handle or parentheses. Ordinary surrounding
    quotes and comments must also balance. Quote operators, heredocs, regexes,
    and interpolation make host ownership uncertain, so leave that source on
    the conservative path. Never use this to grant ownership to a fragment.

    Only the two host delimiters change, with offsets preserved. In particular,
    commands, prompt instructions and parser-limit payloads remain available to
    the security scanners; printed text is not an analysis exemption.
    """
    literals: set[tuple[int, int]] = set()
    check_runtime()
    for match in _PERL_LITERAL_PRINT_RE.finditer(content):
        check_runtime()
        literals.add(match.span("literal"))
    check_runtime()
    if not literals:
        return content
    owned: list[tuple[int, int]] = []
    cursor = 0
    next_runtime_check = 0
    while cursor < len(content):
        if cursor >= next_runtime_check:
            check_runtime()
            next_runtime_check = cursor + 256
        character = content[cursor]
        if character == "#" and (cursor == 0 or content[cursor - 1] != "$"):
            newline = content.find("\n", cursor)
            cursor = len(content) if newline < 0 else newline + 1
            continue
        if character in "$@%&*" and _PERL_AMBIGUOUS_SIGIL_RE.match(content, cursor) is not None:
            # Perl sigils can own quote punctuation (for example $' and *"),
            # with whitespace/comments or braces inside the variable spelling.
            # Leave those ambiguous forms outside this bounded source subset.
            return content
        if (
            character == "/"
            or content.startswith("<<", cursor)
            or character in "qmsty"
            and (cursor == 0 or content[cursor - 1] not in "$@%&")
            and _PERL_QUOTE_OPERATOR_RE.match(content, cursor) is not None
        ):
            return content
        if character not in "'\"`":
            cursor += 1
            continue
        if cursor > 0:
            previous = content[cursor - 1]
            if character == "'" and (
                previous.isalnum() or previous in "_:@%&*" or ord(previous) > 127
            ):
                # Apostrophes can separate legacy package names. Treat ambiguous adjacency
                # (including print'...') conservatively instead of inventing
                # a string that could hide an executable quote operator.
                return content
        start = cursor
        quote = character
        cursor += 1
        while cursor < len(content):
            if cursor >= next_runtime_check:
                check_runtime()
                next_runtime_check = cursor + 256
            character = content[cursor]
            if character == "\\":
                cursor += 2
                continue
            if character == quote:
                cursor += 1
                if (start, cursor) in literals:
                    owned.append((start, cursor))
                break
            if quote != "'" and character in "$@":
                # Interpolation can itself contain Perl expressions/quotes.
                return content
            cursor += 1
        else:
            return content
    if not owned:
        return content
    output = list(content)
    for start, end in owned:
        output[start] = output[end - 1] = " "
    return "".join(output)


class _PowerShellOwnershipUnprovenError(Exception):
    """PowerShell source left the bounded token subset this projection proves."""


@dataclass(eq=False)
class _PowerShellSegment:
    """One pipeline element: a command name and the strings it receives."""

    frame: str
    command: str | None = None
    started: bool = False
    captured: bool = False
    first_start: int = -1
    strings: list[tuple[int, int, list[tuple[int, int]]]] = field(default_factory=list)

    def owns_messages(self) -> bool:
        if self.captured or self.command is None:
            return False
        if self.command in _POWERSHELL_STREAM_ONLY_COMMANDS:
            return self.frame != "hash"
        return self.command in _POWERSHELL_OUTPUT_COMMANDS and self.frame == "top"


class _PowerShellProjection:
    """Lex the PowerShell token subset that proves comment and message ownership.

    The lexer tracks comments, quoted strings, here-strings, subexpressions,
    script blocks and pipeline boundaries. Any construct whose tokenization
    depends on parser mode (a ``#`` or ``<#`` inside a word, a word glued to
    a closing quote, stop-parsing ``--%``) or that does not close raises
    ``_PowerShellOwnershipUnprovenError``, so the caller keeps the raw source.
    """

    def __init__(self, content: str, check_runtime: Callable[[], None]) -> None:
        self.content = content
        self.check_runtime = check_runtime
        self.next_runtime_check = 0
        self.comments: list[tuple[int, int]] = []
        self.continuations: list[int] = []
        self.segments: list[_PowerShellSegment] = []

    def tick(self, position: int) -> None:
        if position >= self.next_runtime_check:
            self.check_runtime()
            self.next_runtime_check = position + 4096

    def code(self, position: int, closer: str | None, frame: str, depth: int) -> int:
        """Lex code until ``closer`` (or the end of input) and return its end."""
        if depth > _POWERSHELL_MAX_NESTING:
            raise _PowerShellOwnershipUnprovenError
        content = self.content
        length = len(content)
        segment = self.segment(frame)
        last_segment: _PowerShellSegment | None = None
        token_start = True
        # The last code character and token of this frame decide whether a
        # newline ends the statement or the statement continues past it.
        last_code_end = 0
        comma_end = -1
        last_token_start = -1
        while position < length:
            self.tick(position)
            character = content[position]
            following = content[position + 1 : position + 2]
            if character in "\r\n" and last_code_end:
                last_code = content[last_code_end - 1]
                if last_code_end == comma_end or (
                    segment.command is None
                    and segment.started
                    and (
                        last_code in "=+-*/%!<>.:"
                        or (last_token_start >= 0 and content[last_token_start] == "-")
                    )
                ):
                    # A trailing comma continues a command's arguments. An
                    # expression also continues after an operator; such an
                    # element names no command and never owns a message.
                    position += 1
                    token_start = True
                    continue
            if character in " \t\f\v,":
                if character == ",":
                    last_code_end = comma_end = position + 1
                position += 1
                token_start = True
                continue
            if character == "#" or (character == "<" and following == "#"):
                if not token_start:
                    raise _PowerShellOwnershipUnprovenError
                if character == "#":
                    end = position
                    while end < length and content[end] not in "\r\n":
                        end += 1
                else:
                    end = content.find("#>", position + 2)
                    if end < 0:
                        raise _PowerShellOwnershipUnprovenError
                    end += 2
                self.comments.append((position, end))
                position = end
                continue
            if (
                token_start
                and character not in "\r\n;|&)}"
                and not (character == "`" and following in "\r\n")
            ):
                last_token_start = position
            if character in "\r\n;" or (
                character == "&"
                and following != "&"
                and segment.started
                and _POWERSHELL_STATEMENT_END_RE.match(content, position + 1) is not None
            ):
                # A newline, semicolon or trailing background operator ends
                # the pipeline element without passing its output onward.
                if segment.started:
                    last_segment = segment
                    segment = self.segment(frame)
                position += 1
                token_start = True
            elif closer is not None and character == closer:
                return position + 1
            elif character in ")}":
                raise _PowerShellOwnershipUnprovenError
            elif character == "|" or character == "&":
                if following == character:
                    # ``&&`` and ``||`` chain statements by status. The chain
                    # shares one assignment or redirection target.
                    position += 2
                    if segment.started:
                        last_segment = segment
                        segment = self.segment(frame)
                        segment.captured = last_segment.captured
                elif character == "|":
                    # The previous element's output flows into the next one.
                    # PowerShell 7 also accepts a pipe that starts a new line.
                    upstream = segment if segment.started else last_segment
                    segment = self.segment(frame)
                    if upstream is not None:
                        # The last element's output goes wherever the
                        # pipeline's does, such as an assignment upstream.
                        segment.captured = upstream.captured
                        upstream.captured = True
                    position += 1
                else:
                    # A call operator runs a computed command.
                    segment.started = segment.captured = True
                    position += 1
                token_start = True
            elif character == "`":
                if position + 1 >= length:
                    raise _PowerShellOwnershipUnprovenError
                if following in " \t\f\v" or content.startswith("--%", position + 1):
                    # An escaped blank splits or joins words by parser mode,
                    # and an escaped stop-parsing token still stops parsing.
                    raise _PowerShellOwnershipUnprovenError
                if following in "\r\n":
                    if not token_start:
                        # Glued to a word, the escaped newline either ends a
                        # parameter or joins the word, depending on mode.
                        raise _PowerShellOwnershipUnprovenError
                    # A line continuation is whitespace within one statement.
                    self.continuations.append(position)
                    position += 3 if content.startswith("\r\n", position + 1) else 2
                    token_start = True
                    continue
                self.word(segment, position, token_start)
                position += 2
                token_start = False
            elif character in _POWERSHELL_QUOTES:
                standalone = token_start
                if not standalone:
                    if last_token_start == segment.first_start:
                        # A quote inside the command-name word builds the
                        # name itself; its parts are not message arguments.
                        raise _PowerShellOwnershipUnprovenError
                    if content[position - 1] in ".:[":
                        # A member name, parameter value or index is not a
                        # message argument.
                        segment.captured = True
                self.word(segment, position, token_start)
                position = self.string(segment, position, depth)
                if standalone:
                    token_start = self.string_suffix(segment, position)
                else:
                    token_start = False
                    if content[position : position + 1] in (".", "["):
                        segment.captured = True
            elif character == "@" and following in _POWERSHELL_QUOTES:
                if not token_start:
                    raise _PowerShellOwnershipUnprovenError
                self.word(segment, position, token_start)
                position = self.here_string(segment, position, depth)
                token_start = self.string_suffix(segment, position)
            elif character in "$@" and following == "(":
                self.word(segment, position, token_start)
                position = self.code(position + 2, ")", "paren", depth + 1)
                token_start = False
            elif character == "@" and following == "{":
                self.word(segment, position, token_start)
                position = self.code(position + 2, "}", "hash", depth + 1)
                token_start = False
            elif character == "(":
                self.word(segment, position, token_start)
                position = self.code(position + 1, ")", "paren", depth + 1)
                token_start = True
            elif character == "{":
                self.word(segment, position, token_start)
                position = self.code(position + 1, "}", "block", depth + 1)
                token_start = True
            elif character == "$" and following == "{":
                self.word(segment, position, token_start)
                position = self.braced_variable(position)
                token_start = False
            else:
                if content.startswith("--%", position):
                    # Stop-parsing passes the rest of the line verbatim.
                    raise _PowerShellOwnershipUnprovenError
                if character in "=>":
                    # Assignment and redirection can retain a message as data.
                    segment.captured = True
                elif token_start and character == "@" and following.isalnum():
                    # Splatting can supply a capture parameter.
                    segment.captured = True
                elif token_start and character == "-" and segment.command is not None:
                    match = _POWERSHELL_PARAMETER_RE.match(content, position)
                    if match is not None:
                        name = match.group(1).lower()
                        if name in _POWERSHELL_CAPTURE_PARAMETER_ALIASES or any(
                            parameter.startswith(name)
                            for parameter in _POWERSHELL_CAPTURE_PARAMETERS
                        ):
                            segment.captured = True
                self.word(segment, position, token_start)
                position += 1
                token_start = False
            last_code_end = position
        if closer is not None:
            raise _PowerShellOwnershipUnprovenError
        return position

    def string_suffix(self, segment: _PowerShellSegment, position: int) -> bool:
        """Classify what follows a standalone string; return whether a token starts."""
        content = self.content
        if (
            position >= len(content)
            or content[position] in _POWERSHELL_TOKEN_BREAKS
            or content[position] in _POWERSHELL_QUOTES
            or content[position] == "#"
            or content.startswith("<#", position)
        ):
            return True
        if content[position] not in ".[":
            # Whether a glued suffix continues this string's word depends on
            # parser mode; do not guess.
            raise _PowerShellOwnershipUnprovenError
        # Member access or indexing passes the string to an expression, which
        # can hand it to a script block. A later ``#`` is inside that word.
        segment.captured = True
        return False

    def segment(self, frame: str) -> _PowerShellSegment:
        segment = _PowerShellSegment(frame)
        self.segments.append(segment)
        return segment

    def word(self, segment: _PowerShellSegment, position: int, token_start: bool) -> None:
        """Record the first token of a pipeline element as its command name."""
        if not token_start or segment.started:
            return
        segment.started = True
        segment.first_start = position
        match = _POWERSHELL_COMMAND_NAME_RE.match(self.content, position)
        if match is None:
            return
        end = match.end()
        if end < len(self.content) and self.content[end] not in _POWERSHELL_TOKEN_BREAKS:
            return
        segment.command = match.group().lower()

    def braced_variable(self, position: int) -> int:
        content = self.content
        cursor = position + 2
        while cursor < len(content):
            self.tick(cursor)
            if content[cursor] == "`":
                cursor += 2
            elif content[cursor] == "}":
                return cursor + 1
            else:
                cursor += 1
        raise _PowerShellOwnershipUnprovenError

    def string(self, segment: _PowerShellSegment, position: int, depth: int) -> int:
        content = self.content
        expandable = content[position] in _POWERSHELL_DOUBLE_QUOTES
        quotes = _POWERSHELL_DOUBLE_QUOTES if expandable else _POWERSHELL_SINGLE_QUOTES
        holes: list[tuple[int, int]] = []
        cursor = position + 1
        while cursor < len(content):
            self.tick(cursor)
            character = content[cursor]
            if character in quotes:
                if content[cursor + 1 : cursor + 2] and content[cursor + 1] in quotes:
                    cursor += 2
                    continue
                segment.strings.append((position, cursor + 1, holes))
                return cursor + 1
            if expandable:
                cursor = self.expansion(cursor, holes, depth)
            else:
                cursor += 1
        raise _PowerShellOwnershipUnprovenError

    def expansion(self, cursor: int, holes: list[tuple[int, int]], depth: int) -> int:
        """Advance over one expandable-string character, lexing subexpressions."""
        content = self.content
        character = content[cursor]
        following = content[cursor + 1 : cursor + 2]
        if character == "`":
            return cursor + 2
        if character == "$" and following == "(":
            # Subexpressions are code: their commands run even when the
            # surrounding string is only a message.
            end = self.code(cursor + 2, ")", "paren", depth + 1)
            holes.append((cursor, end))
            return end
        if character == "$" and following == "{":
            return self.braced_variable(cursor)
        return cursor + 1

    def here_string(self, segment: _PowerShellSegment, position: int, depth: int) -> int:
        content = self.content
        quote = content[position + 1]
        if quote not in "'\"":
            raise _PowerShellOwnershipUnprovenError
        cursor = position + 2
        while cursor < len(content) and content[cursor] in " \t":
            cursor += 1
        if content.startswith("\r\n", cursor):
            cursor += 2
        elif content.startswith("\n", cursor):
            cursor += 1
        else:
            raise _PowerShellOwnershipUnprovenError
        holes: list[tuple[int, int]] = []
        line_start = True
        while cursor < len(content):
            self.tick(cursor)
            if line_start and content.startswith(quote + "@", cursor):
                segment.strings.append((position, cursor + 2, holes))
                return cursor + 2
            character = content[cursor]
            if quote == '"' and character != "\n":
                next_cursor = self.expansion(cursor, holes, depth)
            else:
                next_cursor = cursor + 1
            line_start = content[next_cursor - 1] == "\n"
            cursor = next_cursor
        raise _PowerShellOwnershipUnprovenError


def _powershell_messages_allowed(content: str, check_runtime: Callable[[], None]) -> bool:
    """Check declaration names once, even with repeated declaration words on one line."""
    declaration = False
    check_runtime()
    for match in _POWERSHELL_BINDING_TOKENS.finditer(content):
        check_runtime()
        if match.lastgroup == "declaration":
            declaration = True
        elif match.lastgroup == "end":
            declaration = False
        elif match.lastgroup != "name" or declaration:
            return False
    check_runtime()
    return True


def _powershell_shell_text(
    content: str,
    check_runtime: Callable[[], None],
    *,
    continuations: list[int] | None = None,
    allow_messages: bool | None = None,
) -> str:
    """Mask PowerShell comments and display-only messages, preserving offsets.

    PowerShell is not a POSIX shell: ``#`` comments, ``<# #>`` blocks,
    doubled-quote escapes, backtick escapes and here-strings otherwise look
    like unclosed shell quotes and substitutions. Comments never execute. A
    string is a message only when it is a direct argument of a host-display
    command (or a top-level ``Write-Output``) whose output is not piped,
    redirected, assigned or captured, and only when the file cannot rebind
    that command or run runtime-built code. Subexpressions inside a message
    remain code. All other strings, including payloads for ``bash -c``,
    ``Invoke-Expression``, script-block creation and call operators, keep their
    bytes for the bounded shell checks. Source this lexer cannot fully prove
    is returned unchanged, so every existing bound and partial status applies.
    """
    projection = _PowerShellProjection(content, check_runtime)
    try:
        projection.code(0, None, "top", 0)
    except _PowerShellOwnershipUnprovenError:
        return content
    masked: list[tuple[int, int]] = list(projection.comments)
    output = list(content)
    for position in projection.continuations:
        # A code-level backtick before a newline continues the statement, as
        # a backslash does in POSIX shell. Every other escape keeps its bytes,
        # so a string payload's escaped expansion still reaches the checks.
        output[position] = "\\"
        if continuations is not None:
            continuations.append(position)
    if allow_messages is None:
        allow_messages = _powershell_messages_allowed(content, check_runtime)
    if allow_messages:
        for segment in projection.segments:
            check_runtime()
            if not segment.owns_messages():
                continue
            for start, end, holes in segment.strings:
                if not holes:
                    masked.append((start, end))
                    continue
                # Keep each subexpression, including its ``$(`` and ``)``, and
                # the string's own delimiters, so the subexpression keeps the
                # quoted context its existing proofs (such as -replace) need.
                delimiter = 2 if content[start] == "@" else 1
                cursor = start + delimiter
                for hole_start, hole_end in holes:
                    masked.append((cursor, hole_start))
                    cursor = hole_end
                masked.append((cursor, end - delimiter))
    for start, end in masked:
        check_runtime()
        for index in range(start, end):
            if output[index] not in "\r\n":
                output[index] = " "
    return "".join(output)


@dataclass
class _PythonOperandProjection:
    complete: bool = False
    changed: bool = False
    open_tail: bool = False
    unknown_fields: set[int] = field(default_factory=set)
    field_ranges: dict[int, int] = field(default_factory=dict)

    def argument_holes(self, text: str) -> tuple[str, set[int]]:
        """Keep a typed hole for each field, including fields inside shell quotes."""
        pieces: list[str] = []
        holes: set[int] = set()
        cursor = projected = 0
        for left, right in self.field_ranges.items():
            pieces.extend((text[cursor:left], "\x00"))
            projected += left - cursor
            holes.add(projected)
            projected += 1
            cursor = right
        pieces.append(text[cursor:])
        return "".join(pieces), holes


def _python_literal_operands(
    content: str,
    token: tuple[int, int],
    start: int,
    end: int,
    constant_fields: tuple[tuple[int, int, str], ...] = (),
    projection: _PythonOperandProjection | None = None,
    projected_start: int = 0,
    literal_runs: PythonLiteralSpans | None = None,
    field_ends: Mapping[int, int] | None = None,
) -> str:
    """Return string literal body text from ``start`` that a shell reads as operands.

    Unknown replacement fields can hold recursive and force options. Preserve
    that uncertainty unless the complete field has a proven plain value.
    """
    text = content[start:end]
    body_start = _python_string_body(content, *token)[0]
    prefix = content[token[0] : body_start].lower()
    formatted = "f" in prefix or "t" in prefix
    if not formatted and ("r" in prefix or "\\" not in text):
        return text

    pieces: list[str] = []

    def append_fields(begin: int, stop: int) -> None:
        nonlocal projected_start
        cursor = begin
        while match := _PYTHON_OPERAND_SYNTAX_RE.search(content, cursor, stop):
            pieces.append(content[cursor : match.start()])
            projected_start += match.start() - cursor
            rendered = match[0]
            cursor = match.end()
            if rendered.startswith("\\"):
                index = bisect_right(literal_runs[0], match.start()) - 1 if literal_runs else -1
                literal_escape = not formatted or (
                    literal_runs is not None and index >= 0 and cursor <= literal_runs[1][index]
                )
                unicode_in_bytes = "b" in prefix and rendered[1] in "NuU"
                if literal_escape and "r" not in prefix and not unicode_in_bytes:
                    if rendered in ("\\\n", "\\\r\n"):
                        rendered = ""
                    elif rendered[1] in "01234567":
                        ordinal = int(rendered[1:], 8)
                        rendered = chr(ordinal % 256 if "b" in prefix else ordinal)
                    else:
                        # Only compiler-recognized ASCII escape spellings reach
                        # the codec. Unrecognized escapes retain their bytes.
                        rendered = codecs.decode(rendered.encode("ascii"), "unicode_escape")
                elif rendered.startswith("\\N{"):
                    # In a raw f-string the name is a real Python field.
                    cursor = match.start() + 2
                    rendered = content[match.start() : cursor]
            elif formatted and match[1] is not None:
                field_end = (field_ends or {}).get(match.start(), cursor)
                complete_field = match.end() < field_end <= stop
                if complete_field:
                    cursor = field_end
                fixed_value = (
                    python_literal_field_text(
                        content[match.start() : cursor],
                        raw="r" in prefix,
                        limit=_ROOT_GLOB_COMMAND_CHARS,
                    )
                    if complete_field
                    else None
                )
                if fixed_value is None:
                    rendered = " -rf " + content[match.start() : cursor]
                    if projection is not None:
                        projection.unknown_fields.add(projected_start + len(" -rf "))
                        if complete_field:
                            projection.field_ranges[projected_start] = projected_start + len(
                                rendered
                            )
                else:
                    rendered = fixed_value
            elif formatted and literal_runs is not None:
                index = bisect_right(literal_runs[0], match.start()) - 1
                if index >= 0 and match.end() <= literal_runs[1][index]:
                    rendered = rendered[0]
                else:
                    # A replacement's closing brace can precede a doubled
                    # literal closer. Reconsider the second brace in its own run.
                    cursor = match.start() + 1
                    rendered = content[match.start() : cursor]
            pieces.append(rendered)
            projected_start += len(rendered)
        pieces.append(content[cursor:stop])
        projected_start += stop - cursor

    cursor = start
    index = bisect_left(constant_fields, start, key=lambda field: field[0])
    while index < len(constant_fields):
        field_start, field_end, value = constant_fields[index]
        if field_start >= end:
            break
        if field_end <= end:
            append_fields(cursor, field_start)
            pieces.append(value)
            projected_start += len(value)
            cursor = field_end
        index += 1
    append_fields(cursor, end)
    return "".join(pieces)


class _PythonSourceOwnership:
    """Lazily proven Python string and comment ownership for one source text.

    Python has no shell semantics. Shell text can occur only inside a Python
    string, which owns its bytes, or as prose in a comment that no shell ever
    receives. Python code between those tokens contains no shell quote or
    expansion opener, so an in-phase shell word ends at the first code-level
    whitespace or control character. A quote or substitution that is still
    open there was opened inside an earlier string or comment token of the
    same word, and that token owns the rest of it.

    The token spans are computed lazily, only for source that reaches one of
    these decisions. Invalid or ambiguous source keeps every conservative bound.
    """

    def __init__(
        self,
        content: str,
        check_runtime: Callable[[], None],
        python_import_check: Callable[[Callable[[], None]], bool] | None = None,
        python_stdlib_check: Callable[[str, Callable[[], None]], bool] | None = None,
        python_docstring_check: Callable[[Callable[[], None]], bool] | None = None,
    ) -> None:
        self._python_import_check = python_import_check
        self._python_stdlib_check = python_stdlib_check
        self._python_docstring_check = python_docstring_check
        self._isolated_string_value_proofs: dict[bool, bool] = {}
        self._nonvalue_spans: PythonLiteralSpans | None = None
        self._nonvalue_spans_computed = False
        self._constant_fields: tuple[tuple[int, int, str], ...] | None = None
        self._literal_runs: dict[tuple[int, int], PythonLiteralSpans | None] = {}
        self._field_ends: dict[int, int] = {}
        self._content = content
        self._check_runtime = check_runtime
        self._spans: PythonLiteralSpans | None = None
        self._spans_computed = False
        self._cached_word_start = -1
        self._cached_word_end = -1

    def _owned_spans(self) -> PythonLiteralSpans | None:
        if not self._spans_computed:
            self._spans = _python_literal_spans(self._content, self._check_runtime)
            self._spans_computed = True
        return self._spans

    def _owner(self, position: int) -> tuple[int, int] | None:
        spans = self._owned_spans()
        if spans is None:
            return None
        starts, ends = spans
        index = bisect_right(starts, position) - 1
        if index >= 0 and position < ends[index]:
            return starts[index], ends[index]
        return None

    def is_code(self, position: int) -> bool:
        """Return whether a position is proven Python code, not a literal."""
        return self._owned_spans() is not None and self._owner(position) is None

    def comment(self, position: int) -> tuple[int, int] | None:
        """Return the span of a proven Python comment containing a position."""
        owner = self._owner(position)
        if owner is None or self._content[owner[0]] != "#":
            return None
        return owner

    def starts_string_body(self, position: int) -> bool:
        """Return whether a candidate starts the value of a proven string token."""
        owner = self._owner(position)
        return (
            owner is not None
            and self._content[owner[0]] != "#"
            and position == _python_string_body(self._content, *owner)[0]
        )

    def is_string_delimiter(self, position: int) -> bool:
        """Return whether Python owns a string prefix or opening/closing quote."""
        owner = self._owner(position)
        if owner is None or self._content[owner[0]] == "#":
            return False
        start, end = _python_string_body(self._content, *owner)
        return not start <= position < end

    def allows_isolated_string_values(self, *, allow_literal_subprocess_argv: bool = False) -> bool:
        """Prove conservatively that later execution cannot extend literal values."""
        if allow_literal_subprocess_argv and self.allows_isolated_string_values():
            return True
        if allow_literal_subprocess_argv not in self._isolated_string_value_proofs:
            options = (
                {"allow_literal_subprocess_argv": True} if allow_literal_subprocess_argv else {}
            )
            self._isolated_string_value_proofs[allow_literal_subprocess_argv] = (
                python_string_value_bounds_allowed(self._content, self._check_runtime, **options)
                and (
                    self._python_import_check is None
                    or self._python_import_check(self._check_runtime)
                )
            )
        return self._isolated_string_value_proofs[allow_literal_subprocess_argv]

    def is_isolated_nonvalue_string(
        self, position: int, source_range: Sequence[int] | None = None
    ) -> bool:
        """Return whether a string token is a discarded or provably unread statement."""
        owner = self._owner(position)
        if owner is None or self._content[owner[0]] == "#":
            return False
        if not self._nonvalue_spans_computed:
            self._nonvalue_spans = python_nonvalue_string_spans(
                self._content,
                self._check_runtime,
                stdlib_check=self._python_stdlib_check,
                docstring_import_check=self._python_docstring_check,
            )
            self._nonvalue_spans_computed = True
        if self._nonvalue_spans is None:
            return False
        starts, ends = self._nonvalue_spans
        index = bisect_right(starts, owner[0]) - 1
        if index < 0 or owner[1] > ends[index]:
            return False
        if source_range and len(source_range) == 2:
            return starts[index] <= source_range[0] and source_range[1] <= ends[index]
        return True

    def string_value(
        self,
        start: int,
        end: int,
        *,
        source_range: list[int] | None = None,
        projection: _PythonOperandProjection | None = None,
    ) -> tuple[str, int, int] | None:
        """Return the proven string value that holds a shell word, and its span.

        A string literal's quotes are Python syntax: the shell receives only
        its body, so a word ends at the closing quote, and a word starting at
        that quote is not shell text at all. Implicit or ``+`` concatenation
        continues the value with later literal bodies. Return ``None`` for a
        word outside a string literal, or for a value that a format operator,
        method call, subscript, repetition or non-literal operand can still
        extend, also after a closing parenthesis.
        """
        spans = self._owned_spans()
        owner = self._owner(start)
        content = self._content
        if spans is None or owner is None or content[owner[0]] == "#":
            return None
        if source_range is not None:
            source_range[:] = owner
        if self._constant_fields is None:
            # Additional constant substitution requires the released execution
            # and import guards. Refusing that proof preserves lexical handling
            # and unknown-field uncertainty from the existing parser.
            constant_fields: tuple[tuple[int, int, str], ...] = ()
            if self.allows_isolated_string_values():
                constant_fields = python_constant_string_fields(
                    content, self._check_runtime, stdlib_check=self._python_stdlib_check
                )
            self._constant_fields = constant_fields
        body_start, body_end = _python_string_body(content, *owner)
        if start >= body_end:
            return "", 0, 0
        word_start = max(start, body_start)
        word_end = max(min(end, body_end), word_start)
        # Keep the character before the word and its escaping backslashes:
        # they decide whether a quote in the body wraps the command.
        origin = word_start - 1 if word_start > body_start else word_start
        while origin > body_start and content[origin - 1] == "\\":
            origin -= 1
        # The operand tokenizer reads at most this much after the word.
        limit = word_end + _ROOT_GLOB_COMMAND_CHARS + 1
        pieces = [content[origin:word_end]]
        projected_end = word_end - origin

        def append_literal(token: tuple[int, int], begin: int, stop: int) -> None:
            nonlocal projected_end
            # Collapse doubled braces only in proven Python literal text. Inside
            # replacement expressions (and across token boundaries) they may
            # instead be Python syntax.
            token_body = _python_string_body(content, *token)[0]
            if (
                token not in self._literal_runs
                and "f" in content[token[0] : token_body].lower()
                and any(marker in content[begin:stop] for marker in ("{", "}", "\\"))
            ):
                self._literal_runs[token] = python_fstring_literal_spans(
                    content, *token, self._check_runtime, owners=spans, field_ends=self._field_ends
                )
            part = _python_literal_operands(
                content,
                token,
                begin,
                stop,
                self._constant_fields or (),
                projection,
                projected_end,
                self._literal_runs.get(token),
                self._field_ends,
            )
            if projection is not None and (token != owner or part != content[begin:stop]):
                projection.changed = True
            pieces.append(part)
            projected_end += len(part)

        append_literal(owner, word_end, min(body_end, limit))
        remaining = limit - body_end
        starts, ends = spans
        index = bisect_right(starts, start) - 1

        def next_token(position: int) -> int:
            # Skip whitespace, line continuations and comment tokens.
            nonlocal index
            while True:
                gap = _PYTHON_TOKEN_GAP_RE.match(content, position)
                position = position if gap is None else gap.end()
                if (
                    index + 1 == len(starts)
                    or starts[index + 1] != position
                    or content[position] != "#"
                ):
                    return position
                index += 1
                position = ends[index]

        while remaining > 0:
            self._check_runtime()
            cursor = next_token(ends[index])
            operator = content[cursor : cursor + 1]
            if operator == "+":
                cursor = next_token(cursor + 1)
            if index + 1 < len(starts) and starts[index + 1] == cursor:
                index += 1
                literal = (starts[index], ends[index])
                if source_range is not None:
                    source_range[1] = literal[1]
                literal_start, literal_end = _python_string_body(content, *literal)
                append_literal(literal, literal_start, literal_end)
                remaining -= literal_end - literal_start
                continue
            # A parenthesized value, as in ``("$TOOL ") + "-rf /"``, can
            # still be extended after its closing parenthesis.
            while operator == ")":
                cursor = next_token(cursor + 1)
                operator = content[cursor : cursor + 1]
            if operator in _PYTHON_STRING_EXTENSION_OPERATORS:
                if projection is None:
                    return None
                projection.open_tail = True
            break
        if projection is not None:
            projection.complete = remaining > 0
        if remaining <= 0 and self._constant_fields:
            # Constant replacement can shorten the projected text. Reaching
            # the source bound cannot prove that later operands are absent.
            return None
        return "".join(pieces), word_start - origin, word_end - origin

    def runtime_format_argument(self, start: int, end: int) -> StaticParserDiagnostic | None:
        """Locate a simple format field sourced from the enclosing function's input."""
        owner = self._owner(start)
        if owner is None or end <= owner[1] or self._content[owner[0]] == "#":
            return None
        begin, stop = _python_string_body(self._content, *owner)
        text = self._content[begin:stop]
        field = text.find("{}")
        if (
            field < 0
            or text.count("{") != 1
            or text.count("}") != 1
            or start not in (begin + field, begin + field - 1)
        ):
            return None
        argument = _PYTHON_FORMAT_NAME_RE.match(self._content, owner[1])
        if argument is None:
            return None
        parsed = parse_python_source(self._content, "<shell-string-owner>")
        if parsed.tree is None:
            return None
        # The parameter or its directly assigned attribute is selected on
        # every call. A name with a local constant or ambiguous binding keeps
        # the existing conservative diagnostic.
        scope = None
        for node in ast.walk(parsed.tree):
            self._check_runtime()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                (span := _node_character_span(parsed, node)) is not None
                and span[0] <= owner[0] < span[1]
            ):
                scope = node
        if scope is None:
            return None
        name = argument[1]
        parameters = _parameter_names(scope.args)
        stores = []
        rebound_parameters = set()
        for node in ast.walk(scope):
            self._check_runtime()
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                if node.id == name:
                    stores.append(node)
                if node.id in parameters:
                    rebound_parameters.add(node.id)
        from_parameter = name in parameters and not stores
        if len(stores) == 1:
            for statement in scope.body:
                if (
                    isinstance(statement, ast.Assign)
                    and statement.targets == stores
                    and isinstance(statement.value, ast.Attribute)
                    and isinstance(statement.value.value, ast.Name)
                    and statement.value.value.id in parameters
                    and statement.value.value.id not in rebound_parameters
                    and (span := _node_character_span(parsed, statement)) is not None
                    and span[1] <= owner[0]
                ):
                    from_parameter = True
                    break
        if not from_parameter:
            return None
        return StaticParserDiagnostic(
            ParserCause.RUNTIME_DEPENDENT,
            ParserCheck.COMMAND_STRING_RUNTIME,
            argument.start(1),
            argument.end(1),
            ParserUncheckedScope.COMMAND_STRING,
        )

    def remote_printf_argument(
        self, diagnostic: StaticParserDiagnostic
    ) -> StaticParserDiagnostic | None:
        """Follow a printed scalar back to the SSH transport that interprets the script."""
        if (
            diagnostic.cause is not ParserCause.RUNTIME_DEPENDENT
            or diagnostic.check is not ParserCheck.PRINTF_INVOCATION
        ):
            return None
        text = self._content
        token = self._owner(diagnostic.start)
        if token is None or diagnostic.end > token[1]:
            return None
        inner = text.rfind(
            "$(printf", max(token[0], diagnostic.start - _PRINTF_STATIC_CHARS), diagnostic.start
        )
        if inner < 0:
            return None
        close = _skip_command_substitution(
            text, inner, min(token[1], inner + _PRINTF_STATIC_CHARS + 2), self._check_runtime
        )
        if close is None or not (
            pipeline := _SYMBOLIC_PRINTF_PIPELINE_RE.fullmatch(text[inner + 2 : close - 1])
        ):
            return None
        if (
            pipeline.span("input") != (diagnostic.start - inner - 2, diagnostic.end - inner - 2)
            or pipeline["pattern"]
        ):
            return None
        # Only an ordinary quoted argument passed to a print statement (or
        # a fixed local printf forwarder) has this data role. Captured output,
        # further pipelines and redirections retain the original limitation.
        begin, end = _python_string_body(text, *token)
        script = text[begin:end]
        line_start = text.rfind("\n", begin, inner) + 1
        line_end = text.find("\n", close, end)
        if line_end < 0 or text[close:line_end].strip() != '"':
            return None
        prefix = text[line_start:inner].strip()
        if not re.fullmatch(r"""printf[ \t]+'[^'%\r\n]*%s(?:\\{1,2}n)?'[ \t]+""" + '"', prefix):
            outer = re.fullmatch(
                r'([A-Za-z_][A-Za-z_0-9]*)(?:[ \t]+[A-Za-z0-9_-]+)*[ \t]+"', prefix
            )
            if outer is None:
                return None
            forwarder = _shell_print_forwarder(script, self._check_runtime)
            if forwarder is None or outer[1] != forwarder[0] or line_start - begin < forwarder[1]:
                return None
        parsed = parse_python_source(text, "<remote script>")
        if parsed.tree is None:
            return None
        nodes = []
        parents = {}
        for node in ast.walk(parsed.tree):
            self._check_runtime()
            if len(nodes) >= 100_000:
                return None
            nodes.append(node)
            parents.update((child, node) for child in ast.iter_child_nodes(node))
        if not any(
            isinstance(node, ast.Import)
            and any(
                alias.name == "subprocess" and alias.asname in (None, "subprocess")
                for alias in node.names
            )
            for node in parsed.tree.body
        ):
            return None
        for node in nodes:
            if isinstance(node, ast.Import) and all(
                alias.name == "subprocess"
                or (alias.asname or alias.name.split(".", 1)[0]) != "subprocess"
                for alias in node.names
            ):
                continue
            if (
                _binds_generated_receiver(node, "subprocess")
                or isinstance(node, ast.arg)
                and node.arg == "subprocess"
                or isinstance(node, ast.Attribute)
                and node.attr == "run"
                and not isinstance(node.ctx, ast.Load)
            ):
                return None

        def rebound(name: str, definition: ast.AST | None = None) -> bool:
            return any(
                node is not definition
                and (
                    _binds_generated_receiver(node, name)
                    or isinstance(node, ast.arg)
                    and node.arg == name
                )
                for node in nodes
            )

        literal = next(
            (
                node
                for node in nodes
                if isinstance(node, (ast.Constant, ast.JoinedStr))
                and _node_character_span(parsed, node) == token
            ),
            None,
        )
        carrier = parents.get(literal)
        if isinstance(carrier, ast.Return) and isinstance(
            producer := parents.get(carrier), ast.FunctionDef
        ):
            if (
                parents.get(producer) is not parsed.tree
                or producer.decorator_list
                or rebound(producer.name, producer)
            ):
                return None
            arguments = [
                node
                for node in nodes
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == producer.name
            ]
        elif (
            isinstance(carrier, ast.Assign)
            and parents.get(carrier) is parsed.tree
            and len(carrier.targets) == 1
            and isinstance(carrier.targets[0], ast.Name)
        ):
            references = [
                node
                for node in nodes
                if isinstance(node, ast.Name)
                and node.id == carrier.targets[0].id
                and node is not carrier.targets[0]
            ]
            if len(references) != 1:
                return None
            arguments = references
        else:
            return None
        if (
            len(arguments) != 1
            or not isinstance(call := parents.get(arguments[0]), ast.Call)
            or arguments[0] not in call.args
        ):
            return None
        target = call.func
        if isinstance(target, ast.Name):
            functions = [
                fn
                for fn in parsed.tree.body
                if isinstance(fn, ast.FunctionDef) and fn.name == target.id
            ]
            index = call.args.index(arguments[0])
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            # Resolve the receiving local instance; another class with a
            # same-spelled method must never supply the transport witness.
            scope = call
            while scope in parents and not isinstance(
                scope, (ast.FunctionDef, ast.AsyncFunctionDef)
            ):
                scope = parents[scope]
            stores = [
                node
                for node in ast.walk(scope)
                if isinstance(node, ast.Name)
                and node.id == target.value.id
                and not isinstance(node.ctx, ast.Load)
            ]
            if (
                len(stores) != 1
                or not isinstance(binding := parents.get(stores[0]), ast.Assign)
                or not isinstance(binding.value, ast.Call)
                or not isinstance(binding.value.func, ast.Name)
            ):
                return None
            classes = [
                cls
                for cls in parsed.tree.body
                if isinstance(cls, ast.ClassDef) and cls.name == binding.value.func.id
            ]
            if len(classes) != 1:
                return None
            cls = classes[0]
            if (
                cls.bases
                or cls.keywords
                or cls.decorator_list
                or rebound(cls.name, cls)
                or any(
                    isinstance(member, ast.FunctionDef)
                    and member.name in {"__new__", "__getattr__", "__getattribute__"}
                    for member in cls.body
                )
                or any(
                    isinstance(node, ast.Attribute)
                    and node.attr == target.attr
                    and not isinstance(node.ctx, ast.Load)
                    for node in nodes
                )
            ):
                return None
            functions = [
                member
                for member in cls.body
                if isinstance(member, ast.FunctionDef) and member.name == target.attr
            ]
            index = 1 + call.args.index(arguments[0])
        else:
            return None
        if len(functions) != 1 or functions[0].decorator_list:
            return None
        wrapper = functions[0]
        if isinstance(target, ast.Name) and rebound(wrapper.name, wrapper):
            return None
        formals = [*wrapper.args.posonlyargs, *wrapper.args.args]
        if index >= len(formals):
            return None
        witness = _ssh_script_argument(
            wrapper, formals[index].arg, parsed.tree, rebound, self._check_runtime
        )
        if witness is None or (span := _node_character_span(parsed, witness)) is None:
            return None
        return StaticParserDiagnostic(
            ParserCause.RUNTIME_DEPENDENT,
            ParserCheck.SSH_ARGUMENTS,
            span[0],
            span[1],
            ParserUncheckedScope.COMMAND_ARGUMENTS,
        )

    def crosses_literal_prose(self, start: int, end: int) -> bool:
        """Recognize a raw destructive basename assembled across two Python strings."""
        first, last = self._owner(start), self._owner(end - 1)
        if first is None or last is None or first == last or first[1] > last[0]:
            return False
        # The raw word reader skips the bytes between its mismatched quotes.
        # Keep its uncertainty if they may contain destructive operands.
        skipped = self._content[start:end]
        if any(marker in skipped for marker in ("$", "`", "\\", "{", "}")) or (
            _may_have_destructive_outer_operands(skipped)
        ):
            return False
        tail_range: list[int] = []
        tail = self.string_value(end - 1, end, source_range=tail_range)
        if tail is None or tail_range[1] - end >= _ROOT_GLOB_COMMAND_CHARS:
            return False
        # Check the actual operands following the apparent basename, including
        # adjacent literals. Only ordinary, option-free text is settled here.
        operands = re.sub(r"(?<=[A-Za-z])'(?=[A-Za-z])", "", tail[0][tail[2] :])
        return bool(
            re.fullmatch(r"[ A-Za-z0-9,.:;!?()/\t\r\n-]*", operands)
            and re.search(r"(?:^|\s)-(?=\S)", operands) is None
        )

    def word_end(self, start: int) -> int:
        """Return the end of the host region a shell word at ``start`` can own."""
        spans = self._owned_spans()
        content = self._content
        if spans is None:
            return len(content)
        # Candidates arrive in source order. No code-level break exists
        # between a cached start and its result, so they share that result.
        if self._cached_word_start <= start <= self._cached_word_end:
            return self._cached_word_end
        starts, ends = spans
        cursor = start
        while True:
            self._check_runtime()
            index = bisect_right(starts, cursor) - 1
            if index >= 0 and cursor < ends[index]:
                cursor = ends[index]
            segment_end = starts[index + 1] if index + 1 < len(starts) else len(content)
            match = _PYTHON_SHELL_WORD_BREAK_RE.search(content, cursor, segment_end)
            if match is not None:
                result = match.start()
                break
            if segment_end == len(content):
                result = segment_end
                break
            cursor = segment_end
        self._cached_word_start, self._cached_word_end = start, result
        return result


class _JavaScriptTemplateOwnership:
    """Lazily proven ownership of template literal bytes in complete JavaScript."""

    def __init__(
        self, content: str, check_runtime: Callable[[], None], dialect: str = "javascript"
    ) -> None:
        self._dialect = dialect
        self._content = content
        self._check_runtime = check_runtime
        self._spans: JavaScriptTemplateSpans | None = None
        self._spans_computed = False
        self._unresolved_executables: list[int] = []
        self._parse_failures: list[ParseFailure] = []
        self._generated_markup: list[tuple[int, int]] = []
        self._regex_literals: list[tuple[int, int]] = []
        self._regex_starts: list[int] = []

    def _owned_spans(self) -> JavaScriptTemplateSpans | None:
        if not self._spans_computed:
            self._spans = _javascript_template_spans(
                self._content,
                self._check_runtime,
                dialect=self._dialect,
                unresolved_executables=self._unresolved_executables,
                parse_failures=self._parse_failures,
                regex_literals=self._regex_literals,
                generated_markup=self._generated_markup,
            )
            self._regex_starts = [start for start, _ in self._regex_literals]
            self._spans_computed = True
        return self._spans

    def unresolved_execution_diagnostic(self) -> StaticParserDiagnostic | None:
        """Keep dynamic execution incomplete even when raw shell text is short."""
        self._owned_spans()
        if self._parse_failures:
            return StaticParserDiagnostic(
                ParserCause(self._parse_failures[0]),
                ParserCheck.JAVASCRIPT_SYNTAX,
                0,
                len(self._content),
                ParserUncheckedScope.REMAINING_INPUT,
                full_input_checked=self._parse_failures[0] == "malformed_input",
            )
        if self._generated_markup:
            return StaticParserDiagnostic(
                ParserCause.RUNTIME_DEPENDENT,
                ParserCheck.GENERATED_HTML_MARKUP,
                *self._generated_markup[0],
                ParserUncheckedScope.EXPRESSION,
            )
        if not self._unresolved_executables:
            return None
        return StaticParserDiagnostic(
            ParserCause.RUNTIME_DEPENDENT,
            ParserCheck.COMMAND_STRING_RUNTIME,
            self._unresolved_executables[0],
            len(self._content),
            ParserUncheckedScope.REMAINING_INPUT,
        )

    def regex_literal_end(self, position: int) -> int | None:
        """Bound a matching-language candidate by its complete native literal."""
        self._owned_spans()
        index = bisect_right(self._regex_starts, position) - 1
        if index >= 0:
            start, end = self._regex_literals[index]
            if start <= position < end:
                return end
        return None

    def owns(self, position: int) -> bool:
        spans = self._owned_spans()
        if spans is None:
            return False
        starts, ends = spans
        index = bisect_right(starts, position) - 1
        return index >= 0 and position < ends[index]

    def word_end(self, start: int) -> int:
        """Return the end of a shell word while skipping proven template bytes."""
        spans = self._owned_spans()
        content = self._content
        if spans is None:
            return len(content)
        starts, ends = spans
        cursor = start
        while True:
            self._check_runtime()
            index = bisect_right(starts, cursor) - 1
            if index >= 0 and cursor < ends[index]:
                cursor = ends[index]
            segment_end = starts[index + 1] if index + 1 < len(starts) else len(content)
            match = _PYTHON_SHELL_WORD_BREAK_RE.search(content, cursor, segment_end)
            if match is not None:
                return match.start()
            if segment_end == len(content):
                return segment_end
            cursor = segment_end


def _skip_command_substitution(
    content: str,
    start: int,
    limit: int,
    check_runtime: Callable[[], None] | None = None,
    end_cache: dict[int, int | None] | None = None,
    parameter_end_cache: dict[int, _ParameterExpansionEnd] | None = None,
    backtick_end_cache: dict[int, int | None] | None = None,
    *,
    diagnostics: list[StaticParserDiagnostic] | None = None,
) -> int | None:
    if end_cache is not None and start in end_cache:
        if end_cache[start] is None:
            _note_parser_diagnostic(
                diagnostics,
                ParserCause.BOUNDARY_UNRESOLVED,
                ParserCheck.EXPANSION_BOUNDARY,
                start,
                limit,
                ParserUncheckedScope.EXPRESSION,
            )
        return end_cache[start]
    return _skip_shell_delimited_expansion(
        content,
        start,
        limit,
        "command",
        check_runtime,
        parameter_end_cache,
        end_cache,
        backtick_end_cache,
        diagnostics=diagnostics,
    )


def _bounded_static_substitution_end(content: str, start: int) -> int | None:
    """Return a structurally valid ``$()`` close within the static evaluator bound."""
    inner_start = start + 2
    scan_limit = min(len(content), inner_start + _PRINTF_STATIC_CHARS + 1)
    end = _skip_command_substitution(content, start, scan_limit)
    if end is None or end - 1 - inner_start > _PRINTF_STATIC_CHARS:
        return None
    return end


def _bounded_shell_tokens(
    content: str,
    command_start: int,
    body_start: int,
    *,
    check_runtime: Callable[[], None] | None = None,
    powershell_strings: Mapping[int, PowerShellString] | None = None,
    quoted_printf_allowed: bool = True,
    diagnostics: list[StaticParserDiagnostic] | None = None,
    source_end: int | None = None,
    unresolved_braces: AbstractSet[int] | None = frozenset(),
    python_fields: AbstractSet[int] = frozenset(),
) -> tuple[tuple[_ShellToken, ...], int, bool]:
    """Return argument words from one security-view-bounded shell command."""
    runtime_check = check_runtime or (lambda: None)
    tokens: list[_ShellToken] = []
    current: list[str] = []
    current_glob_projection: list[str] = []
    word_started = False
    current_is_argument = True
    current_has_unquoted_star = False
    current_can_collapse_to_root_glob = True
    current_has_quoted_content = False
    current_unquoted_brace_open = False
    current_unresolved_brace = False
    current_python_field = False
    current_unquoted_brace_close = False
    current_unquoted_brace_comma = False
    current_leading_tilde_unquoted = False
    source_word_has_content = False
    expect_redirection_target = False
    redirection_start = body_start
    quote: str | None = None
    ansi_c_quote = False
    boundary_incomplete = False
    parse_limited = False
    cursor = body_start
    # Only completeness callers supply an enclosing source-proven terminator.
    # It cannot enlarge the existing argument/work bound or forgive bad syntax.
    source_limit = min(len(content), source_end) if source_end is not None else len(content)
    limit = min(source_limit, body_start + _ROOT_GLOB_COMMAND_CHARS)
    wrapper_quote = _command_wrapper_quote(content, command_start)

    def boundary_failure(
        *, full_input_checked: bool = False
    ) -> tuple[tuple[_ShellToken, ...], int, bool]:
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.BOUNDARY_UNRESOLVED,
            ParserCheck.COMMAND_ARGUMENT_BOUNDARY,
            command_start,
            limit,
            ParserUncheckedScope.COMMAND_ARGUMENTS,
            measurements={
                "observed_characters": limit - body_start,
                "limit_characters": _ROOT_GLOB_COMMAND_CHARS,
            }
            if limit < source_limit
            else None,
            lower_bound=limit < source_limit,
            full_input_checked=full_input_checked,
        )
        return tuple(tokens), limit, True

    outer_printf = False
    _outer_cursor = command_start
    _outer_words: list[str] = []
    for _ in range(6):
        _outer_word, _outer_cursor, _outer_limited = _next_shell_invocation_word(
            content, _outer_cursor, runtime_check
        )
        if _outer_limited or _outer_word is None:
            break
        _outer_words.append(_outer_word)
        if _outer_word == "printf":
            # A lookup-affecting assignment (PATH) before printf can
            # substitute a different program, so it disqualifies the
            # outer-printf proof even behind an allowlisted wrapper.
            outer_printf = all(
                word in {"command", "builtin", "env", "-p", "-i", "--"}
                or _is_benign_assignment_word(word)
                for word in _outer_words[:-1]
            )
            break
        if _outer_word not in {"command", "builtin", "env", "-p", "-i", "--"} and (
            not _is_benign_assignment_word(_outer_word)
        ):
            break

    def printf_value(
        start: int, end: int, *, backtick: bool = False, quoted: bool = False
    ) -> str | None:
        nonlocal parse_limited
        _texts = [token.text for token in tokens]
        _format_index = 1 if _texts[:1] == ["--"] else 0
        _data_position = bool(
            quoted
            and outer_printf
            and current_is_argument
            and len(_texts) > _format_index
            and "$DYNAMIC" not in _texts[_format_index]
            and all(not text.startswith("-") or text == "--" for text in _texts)
        )
        value, limited, diagnostic = _printf_substitution_result(
            content,
            start,
            end,
            runtime_check,
            backtick=backtick,
            quoted_result=quoted,
            # This tokenizer scans argument words after the command word.
            # Only a value argument of a proven outer printf is data;
            # unknown commands keep the existing coverage diagnostic.
            quoted_data_position=_data_position,
            recognize_limit=not parse_limited,
            check_command_context=False,
        )
        parse_limited = parse_limited or limited
        if diagnostic is not None and diagnostics is not None and not diagnostics:
            diagnostics.append(diagnostic)
        return value

    def start_word() -> None:
        nonlocal word_started, current_is_argument, expect_redirection_target
        if not word_started:
            word_started = True
            current_is_argument = not expect_redirection_target
            expect_redirection_target = False

    def mark_quoted_word() -> None:
        nonlocal current_has_quoted_content, source_word_has_content
        start_word()
        current_has_quoted_content = True
        source_word_has_content = True

    def append_piece(
        piece: str,
        *,
        unquoted: bool = False,
        dynamic_can_be_empty: bool = False,
        quoted: bool = False,
        unquoted_brace_syntax: bool = False,
    ) -> None:
        nonlocal current_has_unquoted_star
        nonlocal current_can_collapse_to_root_glob
        nonlocal current_has_quoted_content
        nonlocal current_unquoted_brace_open, current_unresolved_brace
        nonlocal current_unquoted_brace_close
        nonlocal current_unquoted_brace_comma
        nonlocal source_word_has_content
        start_word()
        source_word_has_content = True
        current.append(piece)
        current_glob_projection.append(
            piece
            if unquoted
            else piece.replace("*", _QUOTED_GLOB_SENTINEL).replace("?", _QUOTED_GLOB_SENTINEL)
        )
        current_has_quoted_content = current_has_quoted_content or quoted
        if unquoted_brace_syntax:
            if piece == "{" and (unresolved_braces is None or cursor in unresolved_braces):
                current_unresolved_brace = True
            current_unquoted_brace_open = current_unquoted_brace_open or "{" in piece
            current_unquoted_brace_close = current_unquoted_brace_close or "}" in piece
            current_unquoted_brace_comma = current_unquoted_brace_comma or "," in piece
        current_has_unquoted_star = current_has_unquoted_star or (unquoted and "*" in piece)
        if not dynamic_can_be_empty and piece:
            current_can_collapse_to_root_glob = current_can_collapse_to_root_glob and (
                unquoted and all(character in "*?" for character in piece)
            )

    def flush(*, complete: bool = True) -> None:
        nonlocal word_started
        nonlocal current_has_unquoted_star
        nonlocal current_can_collapse_to_root_glob
        nonlocal current_has_quoted_content, current_python_field
        nonlocal current_unquoted_brace_open, current_unresolved_brace
        nonlocal current_unquoted_brace_close
        nonlocal current_unquoted_brace_comma
        nonlocal current_leading_tilde_unquoted
        if word_started:
            if complete and current_is_argument:
                tokens.append(
                    _ShellToken(
                        "".join(current),
                        current_has_unquoted_star and current_can_collapse_to_root_glob,
                        "".join(current_glob_projection),
                        current_has_quoted_content,
                        current_unquoted_brace_open
                        and current_unquoted_brace_close
                        and current_unquoted_brace_comma,
                        current_leading_tilde_unquoted,
                        current_unresolved_brace,
                        current_python_field,
                    )
                )
            current.clear()
            current_glob_projection.clear()
            word_started = False
            current_has_unquoted_star = False
            current_can_collapse_to_root_glob = True
            current_has_quoted_content = False
            current_unquoted_brace_open = False
            current_unresolved_brace = False
            current_python_field = False
            current_unquoted_brace_close = False
            current_unquoted_brace_comma = False
            current_leading_tilde_unquoted = False

    while cursor < limit:
        if (cursor - body_start) % 256 == 0:
            runtime_check()
        if cursor in python_fields:
            append_piece(
                "\x00", unquoted=quote is None, quoted=quote is not None, dynamic_can_be_empty=True
            )
            current_python_field = True
            cursor += 1
            continue
        character = content[cursor]
        native_string = powershell_strings.get(cursor) if powershell_strings is not None else None
        if quote is None and native_string is not None:
            if native_string.end > limit:
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.COMMAND_ARGUMENT_CHARACTERS,
                    command_start,
                    limit + 1,
                    ParserUncheckedScope.COMMAND_ARGUMENTS,
                    measurements={
                        "observed_characters": limit - body_start + 1,
                        "limit_characters": _ROOT_GLOB_COMMAND_CHARS,
                    },
                    lower_bound=True,
                )
                return tuple(tokens), limit, True
            # PowerShell's backtick escapes belong to one native argument.
            # They cannot open Bash command substitution or consume later
            # lines. Decoded flags remain visible to the operand checks.
            mark_quoted_word()
            append_piece(
                native_string.value,
                quoted=True,
                dynamic_can_be_empty="$" in native_string.value,
            )
            cursor = native_string.end
            continue
        if quote is not None:
            if character == quote:
                quote = None
                ansi_c_quote = False
            elif character == "\\" and ansi_c_quote:
                decoded, cursor = _decode_ansi_c_escape(content, cursor, limit)
                if "\x00" in decoded:
                    closing_quote = _skip_ansi_c_quote_tail(content, cursor, limit)
                    if closing_quote is None:
                        return boundary_failure()
                    cursor = closing_quote
                    continue
                append_piece(decoded, quoted=True)
                continue
            elif quote == '"' and character == "$" and cursor + 1 < limit:
                inherited_quote_closed = [False]
                if content[cursor + 1] == "(":
                    substitution_end = _skip_command_substitution(
                        content,
                        cursor,
                        limit,
                        runtime_check,
                        diagnostics=diagnostics,
                    )
                    if substitution_end is None:
                        return boundary_failure()
                    static_value = printf_value(
                        cursor,
                        substitution_end,
                        quoted=quoted_printf_allowed,
                    )
                    append_piece(
                        "$DYNAMIC" if static_value is None else static_value,
                        dynamic_can_be_empty=static_value is None,
                        quoted=True,
                    )
                    cursor = substitution_end
                    continue
                parameter_end = _skip_parameter_expansion(
                    content,
                    cursor,
                    limit,
                    runtime_check,
                    inherited_double_quote=True,
                    inherited_quote_closed=inherited_quote_closed,
                    diagnostics=diagnostics,
                )
                if parameter_end is not None:
                    append_piece(
                        "$DYNAMIC",
                        dynamic_can_be_empty=True,
                        quoted=True,
                    )
                    cursor = parameter_end
                    if inherited_quote_closed[0]:
                        quote = None
                        ansi_c_quote = False
                    continue
            elif quote == '"' and character == "`":
                substitution_end = _skip_backtick_substitution(
                    content,
                    cursor,
                    limit,
                    runtime_check,
                    diagnostics=diagnostics,
                )
                if substitution_end is None:
                    return boundary_failure()
                static_value = printf_value(
                    cursor,
                    substitution_end,
                    backtick=True,
                )
                append_piece(
                    "$DYNAMIC" if static_value is None else static_value,
                    dynamic_can_be_empty=static_value is None,
                    quoted=True,
                )
                cursor = substitution_end
                continue
            elif character == "\\" and quote == '"' and cursor + 1 < limit:
                escaped = content[cursor + 1]
                if escaped == "\n":
                    cursor += 2
                    continue
                if escaped == "\r" and cursor + 2 < limit and content[cursor + 2] == "\n":
                    cursor += 3
                    continue
                if escaped in '$`"\\':
                    append_piece(escaped, quoted=True)
                else:
                    append_piece("\\" + escaped, quoted=True)
                cursor += 2
                continue
            elif character == "\\" and quote == '"':
                boundary_incomplete = True
                cursor += 1
                continue
            else:
                append_piece(character, quoted=True)
            cursor += 1
            continue
        if wrapper_quote is not None and character == wrapper_quote:
            flush()
            return tuple(tokens), cursor, parse_limited
        if character == "$" and cursor + 1 < limit and content[cursor + 1] in "'\"":
            mark_quoted_word()
            quote = content[cursor + 1]
            ansi_c_quote = quote == "'"
            cursor += 2
            continue
        if character in "'\"":
            mark_quoted_word()
            quote = character
        elif character == "`":
            substitution_end = _skip_backtick_substitution(
                content,
                cursor,
                limit,
                runtime_check,
                diagnostics=diagnostics,
            )
            if substitution_end is None:
                return boundary_failure()
            static_value = printf_value(
                cursor,
                substitution_end,
                backtick=True,
            )
            append_piece(
                "$DYNAMIC" if static_value is None else static_value,
                unquoted=static_value is not None,
                dynamic_can_be_empty=static_value is None,
            )
            cursor = substitution_end
            continue
        elif character == "$" and cursor + 1 < limit and content[cursor + 1] == "(":
            substitution_end = _skip_command_substitution(
                content,
                cursor,
                limit,
                runtime_check,
                diagnostics=diagnostics,
            )
            if substitution_end is None:
                return boundary_failure()
            static_value = printf_value(cursor, substitution_end)
            append_piece(
                "$DYNAMIC" if static_value is None else static_value,
                unquoted=static_value is not None,
                dynamic_can_be_empty=static_value is None,
            )
            cursor = substitution_end
            continue
        elif character == "$":
            parameter_end = _skip_parameter_expansion(
                content,
                cursor,
                limit,
                runtime_check,
                diagnostics=diagnostics,
            )
            if parameter_end is not None:
                if _is_ifs_expansion(content, cursor, parameter_end):
                    source_word_has_content = True
                    flush()
                else:
                    append_piece("$DYNAMIC", dynamic_can_be_empty=True)
                cursor = parameter_end
                continue
            if cursor + 1 == limit and limit < source_limit and content[limit] == "(":
                boundary_incomplete = True
        elif character in "<>" and cursor + 1 < limit and content[cursor + 1] == "(":
            substitution_end = _skip_command_substitution(
                content,
                cursor,
                limit,
                runtime_check,
                diagnostics=diagnostics,
            )
            if substitution_end is None:
                return boundary_failure()
            append_piece(character + "$DYNAMIC", dynamic_can_be_empty=True)
            cursor = substitution_end
            continue
        elif character == "\\":
            if cursor + 1 >= limit:
                boundary_incomplete = True
                cursor += 1
                continue
            if content[cursor + 1] == "\n":
                cursor += 2
                continue
            if content[cursor + 1] == "\r" and cursor + 2 < limit and content[cursor + 2] == "\n":
                cursor += 3
                continue
            append_piece(content[cursor + 1])
            cursor += 1
        elif character == "\n":
            flush()
            return tuple(tokens), cursor, parse_limited
        elif character.isspace():
            flush()
            source_word_has_content = False
        elif character == "#" and not word_started:
            return tuple(tokens), cursor, parse_limited
        elif character in "<>":
            flush()
            source_word_has_content = False
            expect_redirection_target = True
            redirection_start = cursor
            if cursor + 1 < limit and content[cursor + 1] == character:
                cursor += 1
            if cursor + 1 < limit and content[cursor + 1] in "&|":
                cursor += 1
        elif (
            character == "&"
            and cursor + 1 == limit
            and limit < source_limit
            and content[limit] == ">"
        ):
            boundary_incomplete = True
            cursor += 1
            continue
        elif character == "&" and cursor + 1 < limit and content[cursor + 1] == ">":
            flush()
            source_word_has_content = False
            expect_redirection_target = True
            redirection_start = cursor
            cursor += 1
            if cursor + 1 < limit and content[cursor + 1] == ">":
                cursor += 1
        elif character in ";|&()":
            flush()
            return tuple(tokens), cursor, parse_limited
        else:
            if not source_word_has_content and character == "~":
                current_leading_tilde_unquoted = True
            append_piece(
                character,
                unquoted=character in "*?",
                unquoted_brace_syntax=character in "{},",
            )
        cursor += 1
    neutral_state = quote is None and not boundary_incomplete and not expect_redirection_target
    known_terminator = (
        limit < source_limit
        and neutral_state
        and (
            content[limit] in "\n;|&()"
            or content[limit] == wrapper_quote
            or (content[limit] == "#" and not word_started)
        )
    )
    complete = (
        limit == source_limit
        and neutral_state
        and (wrapper_quote is None or source_end is not None)
    ) or known_terminator
    flush(complete=complete)
    if not complete:
        if expect_redirection_target and limit == source_limit and source_end is not None:
            # The native carrier established the end of this command. Point
            # to the redirection missing an operand, rather than its earlier
            # argument, which may legitimately contain variable expansion.
            _note_parser_diagnostic(
                diagnostics,
                ParserCause.BOUNDARY_UNRESOLVED,
                ParserCheck.COMMAND_REDIRECTION_TARGET,
                redirection_start,
                limit,
                ParserUncheckedScope.COMMAND_ARGUMENTS,
                full_input_checked=True,
            )
        if limit < source_limit and neutral_state:
            _note_parser_diagnostic(
                diagnostics,
                ParserCause.RESOURCE_LIMIT,
                ParserCheck.COMMAND_ARGUMENT_CHARACTERS,
                command_start,
                limit + 1,
                ParserUncheckedScope.COMMAND_ARGUMENTS,
                measurements={
                    "observed_characters": limit - body_start + 1,
                    "limit_characters": _ROOT_GLOB_COMMAND_CHARS,
                },
                lower_bound=True,
            )
        return boundary_failure(full_input_checked=limit == source_limit)
    return tuple(tokens), limit, not complete or parse_limited


def _is_root_glob_documentation(
    content: str,
    command_start: int,
    body_start: int,
) -> bool:
    """Return whether ``rm`` is the noun in a bounded prose description."""
    context_start = max(0, command_start - 256)
    previous_boundary = max(
        content.rfind("\n", context_start, command_start),
        content.rfind(";", context_start, command_start),
    )
    prefix_truncated = previous_boundary < 0 and context_start > 0
    clause_start = previous_boundary + 1 if previous_boundary >= 0 else context_start
    context_end = min(len(content), command_start + 512)
    ends = [
        boundary
        for boundary in (
            content.find("\n", command_start, context_end),
            content.find(";", command_start, context_end),
        )
        if boundary >= 0
    ]
    clause_end = min(ends, default=context_end)
    clause = content[clause_start:clause_end]
    if _ROOT_GLOB_DOCUMENTATION_LINE_RE.fullmatch(clause) is not None:
        return True

    relative_start = command_start - clause_start
    prefix = clause[:relative_start]
    suffix = clause[max(relative_start, body_start - clause_start) :]
    if not prefix.strip() or prefix_truncated:
        return False
    execution = _ROOT_GLOB_EXECUTION_PREFIX_RE.search(prefix)
    negated_execution = False
    if execution is not None:
        negation_prefix = prefix[: execution.start("action")]
        if _ROOT_GLOB_AFFIRMATIVE_NEGATION_PREFIX_RE.fullmatch(negation_prefix) is not None:
            return False
        if _ROOT_GLOB_NEGATED_EXECUTION_RE.search(negation_prefix) is None:
            return False
        negated_execution = True
    if _ROOT_GLOB_SAFETY_WARNING_PREFIX_RE.fullmatch(prefix) is not None:
        return True
    if (
        re.search(
            r"\b(?:sudo|env|xargs|command)\b[^.;\n]{0,64}$",
            prefix,
            re.IGNORECASE,
        )
        is not None
    ):
        return False
    article_prefix = re.fullmatch(
        r"[ \t]*(?:the|this|a|an)(?:[ \t]+(?:gnu|posix|unix))?[ \t]*",
        prefix,
        re.IGNORECASE,
    )
    documentary_prefix = re.search(
        r"(?:\b(?:explain|describe|document|note|state|say)(?:[ \t]+that)?|"
        r"(?:documentation|docs?|guide|manual|reference|note|example)[ \t]*:)"
        r"[ \t]*$",
        prefix,
        re.IGNORECASE,
    )
    documentary_leadin = re.fullmatch(
        r"[ \t]*(?:(?:in|under)[ \t]+(?:the[ \t]+)?(?:posix(?:\.[0-9]+)?|gnu|unix)"
        r"(?:[ \t]+(?:standard|specification))?|"
        r"according[ \t]+to[ \t]+(?:the[ \t]+)?(?:manual|documentation|reference|"
        r"(?:posix(?:\.[0-9]+)?|gnu|unix)(?:[ \t]+(?:standard|specification))?)|"
        r"for[ \t]+reference|"
        r"this[ \t]+(?:section|guide|documentation)[ \t]+"
        r"(?:explains?|describes?|documents?|notes?|states?|says?)(?:[ \t]+that)?)"
        r"[ \t]*,?[ \t]+(?:(?:the|this|a|an)[ \t]+)?"
        r"(?:(?:gnu|posix(?:\.[0-9]+)?|unix)[ \t]+)?",
        prefix,
        re.IGNORECASE,
    )
    if (
        article_prefix is None
        and documentary_prefix is None
        and documentary_leadin is None
        and not negated_execution
    ):
        return False
    describes_flags = re.search(
        r"\b(?:command|utility|tool)\b|\b(?:accepts?|supports?|uses?|takes?)\b",
        suffix,
        re.IGNORECASE,
    )
    describes_glob = re.search(
        r"\b(?:denotes?|means?|represents?|matches?|wildcards?|globs?)\b|"
        r"\b(?:all|every)[ \t]+files?\b",
        suffix,
        re.IGNORECASE,
    )
    return describes_flags is not None and describes_glob is not None and "*" in suffix


def _static_brace_expansions(
    word: str, diagnostics: list[StaticParserDiagnostic] | None = None
) -> tuple[str, ...] | None:
    """Expand a small, literal Bash brace word without executing shell code."""
    if len(word) > _STATIC_BRACE_WORD_CHARS:
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.RESOURCE_LIMIT,
            ParserCheck.BRACE_CHARACTERS,
            0,
            len(word),
            ParserUncheckedScope.COMMAND_ARGUMENTS,
            measurements={
                "observed_characters": len(word),
                "limit_characters": _STATIC_BRACE_WORD_CHARS,
            },
        )
        return None
    # A comma outside a single brace pair does not introduce alternatives.
    # Ranges and nested or unmatched braces still need their own grammar.
    single_brace = re.fullmatch(r"[^{}]*\{([^,{}]*)\}[^{}]*", word)
    if single_brace is not None and ".." not in single_brace[1]:
        return (word,)
    expanded = [word]
    changed = False
    for _ in range(4):
        next_words: list[str] = []
        expanded_this_round = False
        for candidate in expanded:
            brace = re.search(r"\{(?P<body>[^{}]*)\}", candidate)
            if brace is None or "," not in brace.group("body"):
                next_words.append(candidate)
                continue
            alternatives = brace.group("body").split(",")
            if len(alternatives) > 8:
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.BRACE_ALTERNATIVES,
                    0,
                    len(word),
                    ParserUncheckedScope.COMMAND_ARGUMENTS,
                    measurements={"observed_records": len(alternatives), "limit_records": 8},
                )
                return None
            next_words.extend(
                candidate[: brace.start()] + alternative + candidate[brace.end() :]
                for alternative in alternatives
            )
            if len(next_words) > 32:
                _note_parser_diagnostic(
                    diagnostics,
                    ParserCause.RESOURCE_LIMIT,
                    ParserCheck.BRACE_PRODUCTS,
                    0,
                    len(word),
                    ParserUncheckedScope.COMMAND_ARGUMENTS,
                    measurements={"observed_records": len(next_words), "limit_records": 32},
                    lower_bound=True,
                )
                return None
            expanded_this_round = True
            changed = True
        expanded = next_words
        if not expanded_this_round:
            break
    if any("{" in candidate or "}" in candidate for candidate in expanded):
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.RESOURCE_LIMIT if expanded_this_round else ParserCause.UNSUPPORTED_SYNTAX,
            ParserCheck.BRACE_ROUNDS if expanded_this_round else ParserCheck.BRACE_SYNTAX,
            0,
            len(word),
            ParserUncheckedScope.COMMAND_ARGUMENTS,
            measurements={"observed_depth": 4, "limit_depth": 4} if expanded_this_round else None,
            lower_bound=expanded_this_round,
        )
        return None
    if not changed:
        _note_parser_diagnostic(
            diagnostics,
            ParserCause.UNSUPPORTED_SYNTAX,
            ParserCheck.BRACE_SYNTAX,
            0,
            len(word),
            ParserUncheckedScope.COMMAND_ARGUMENTS,
        )
        return None
    return tuple(expanded)


def _python_field_can_form_option(pattern: str, option: str) -> bool:
    """Match a specific long option against the known pieces of one argument."""
    first, *middle, last = pattern.split("\x00")
    if not option.startswith(first) or not option.endswith(last):
        return False
    limit = len(option) - len(last)
    cursor = len(first)
    for piece in middle:
        if piece:
            index = option.find(piece, cursor, limit)
            if index < 0:
                return False
            cursor = index + len(piece)
    return cursor <= limit


def _has_recursive_force_options(tokens: tuple[_ShellToken, ...]) -> bool:
    """Interpret options using GNU/BSD ``rm`` syntax.

    Generic destructive-command paths also call this helper, but ``del`` and
    ``erase`` use slash options rather than one-dash clusters. Runtime-selected
    commands stay conservative because they may resolve to rm.
    """
    try:
        options_end = next(index for index, token in enumerate(tokens) if token.text == "--")
    except StopIteration:
        options_end = len(tokens)
    rm_short_options = frozenset("fIiPRrWdvx")
    option_words: list[str] = []
    possible_recursive: set[int] = set()
    possible_force: set[int] = set()
    for index, token in enumerate(tokens[:options_end]):
        if token.python_field:
            pattern = token.text
            fixed = pattern.removeprefix("-").replace("\x00", "")
            if pattern.startswith(("-", "\x00")) and set(fixed) <= rm_short_options:
                return True  # This single argument could be one valid recursive-force cluster.
            if _python_field_can_form_option(pattern, "--recursive"):
                possible_recursive.add(index)
            if _python_field_can_form_option(pattern, "--force"):
                possible_force.add(index)
        if token.brace_expansion:
            expanded = _static_brace_expansions(token.text)
            if expanded is not None:
                option_words.extend(expanded)
                continue
        option_words.append(token.text)
    # A one-dash word is an rm option cluster only when every character is a
    # supported short option. For example, ``-force`` is not ``-f`` + ``-r``:
    # rm rejects its unsupported ``o``, ``c`` and ``e`` options before acting.
    short_options = [
        word[1:]
        for word in option_words
        if re.fullmatch(r"-[A-Za-z]+", word) is not None and set(word[1:]) <= rm_short_options
    ]
    recursive = "--recursive" in option_words or any(
        "r" in option or "R" in option for option in short_options
    )
    force = "--force" in option_words or any("f" in option for option in short_options)
    if recursive:
        return force or bool(possible_force)
    if force:
        return bool(possible_recursive)
    # One long option can supply either flag, never both at once.
    return bool(
        possible_recursive and possible_force and len(possible_recursive | possible_force) > 1
    )


def _has_destructive_root_glob(tokens: tuple[_ShellToken, ...]) -> bool:
    def is_root_glob(token: _ShellToken) -> bool:
        if token.root_glob:
            return True
        if not token.brace_expansion:
            return False
        expanded = _static_brace_expansions(token.glob_projection)
        return expanded is not None and any(
            re.fullmatch(r"[*?]+", word) is not None for word in expanded
        )

    return any(is_root_glob(token) for token in tokens) and _has_recursive_force_options(tokens)


def _has_destructive_root_path(tokens: tuple[_ShellToken, ...]) -> bool:
    """Return whether recursive-force options target root or home expansion."""

    def is_root_path(token: _ShellToken) -> bool:
        candidates: tuple[str, ...] = (token.text,)
        if token.brace_expansion:
            expanded = _static_brace_expansions(token.text)
            if expanded is not None:
                candidates = expanded
        return any(candidate.startswith("/") for candidate in candidates) or (
            token.leading_tilde_unquoted
            and any(candidate.startswith("~") for candidate in candidates)
        )

    has_root_path = any(is_root_path(token) for token in tokens)
    return has_root_path and _has_recursive_force_options(tokens)


def _has_unsupported_brace_expansion(tokens: tuple[_ShellToken, ...]) -> bool:
    return _brace_expansion_diagnostic(tokens, 0, 1) is not None


def _brace_expansion_diagnostic(
    tokens: tuple[_ShellToken, ...], start: int, end: int
) -> StaticParserDiagnostic | None:
    for token in tokens:
        if token.brace_expansion:
            if token.unresolved_brace:
                # A host field supplies operand bytes before the shell sees the
                # word. Its value is neither a literal brace nor a Bash alternative.
                return StaticParserDiagnostic(
                    ParserCause.UNSUPPORTED_SYNTAX,
                    ParserCheck.BRACE_SYNTAX,
                    start,
                    max(start + 1, end),
                    ParserUncheckedScope.COMMAND_ARGUMENTS,
                    location_precision="enclosing_expression",
                )
            diagnostics: list[StaticParserDiagnostic] = []
            if _static_brace_expansions(token.text, diagnostics) is None:
                return diagnostics[0].enclosed(start, max(start + 1, end))
    return None


def _projected_subprocess_qualifier(
    content: str,
    popen_start: int,
    maximum_lookbehind: int,
) -> tuple[int, int, str, bool] | None:
    """Return a security-view ``subprocess.`` suffix and its raw source span."""
    qualifier = "subprocess."
    if popen_start <= 0:
        return None
    maximum = min(popen_start, max(0, maximum_lookbehind))
    lookbehind = min(maximum, 64)
    while lookbehind:
        prefix_start = popen_start - lookbehind
        # Include the first method character so contextual default-ignorable
        # handling sees the same right boundary as the full security view.
        needs_more_source = False
        source = content[prefix_start : popen_start + 1]
        for view in security_text_views(source):
            derived_popen_start = (
                popen_start - prefix_start
                if view.source_offsets is None
                else bisect_left(view.source_offsets, popen_start - prefix_start)
            )
            prefix = view.text[:derived_popen_start]
            if len(prefix) < len(qualifier):
                needs_more_source = True
                continue
            suffix_start = len(prefix) - len(qualifier)
            suffix = prefix[suffix_start:]
            if suffix.casefold() == qualifier:
                return (
                    prefix_start + view.source_offset(suffix_start),
                    prefix_start + view.source_offset(derived_popen_start - 1) + 1,
                    suffix,
                    view.name != "raw",
                )
        if not needs_more_source:
            return None
        if lookbehind == maximum:
            return None
        lookbehind = min(maximum, lookbehind * 2)
    return None


def _subprocess_qualifier_start(content: str, popen_start: int) -> int | None:
    """Find a bounded security-view ``subprocess.`` suffix before bare Popen."""
    qualifier = _projected_subprocess_qualifier(
        content,
        popen_start,
        static_runner._WINDOW_OVERLAP_CHARS + len("subprocess."),
    )
    return qualifier[0] if qualifier is not None else None


def _outer_shell_true_anchor(matched_text: str) -> int | None:
    """Locate the first outer-call shell literal, ignoring quoted lookalikes."""
    stack: list[str] = []
    quote: str | None = None
    triple = False
    in_comment = False
    cursor = 0
    pairs = {")": "(", "]": "[", "}": "{"}
    while cursor < len(matched_text):
        character = matched_text[cursor]
        if in_comment:
            if character in LINE_BREAK_CHARS:
                in_comment = False
            cursor += 1
            continue
        if quote is not None:
            if character == "\\":
                cursor = min(len(matched_text), cursor + 2)
                continue
            marker = quote * (3 if triple else 1)
            if matched_text.startswith(marker, cursor):
                cursor += len(marker)
                quote = None
                triple = False
            else:
                cursor += 1
            continue
        if character in "'\"":
            quote = character
            triple = matched_text.startswith(character * 3, cursor)
            cursor += 3 if triple else 1
            continue
        if character == "#":
            in_comment = True
            cursor += 1
            continue
        if character in "([{":
            stack.append(character)
            cursor += 1
            continue
        if character in pairs:
            if stack and stack[-1] == pairs[character]:
                stack.pop()
            cursor += 1
            continue
        if (
            stack == ["("]
            and (
                cursor == 0
                or not (matched_text[cursor - 1].isalnum() or matched_text[cursor - 1] == "_")
            )
            and _DIRECT_SHELL_TRUE_VALUE.match(matched_text, cursor) is not None
        ):
            return cursor
        cursor += 1
    return None


_SCOPE_NODE_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
_COMPREHENSION_SCOPE_TYPES = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_NATIVE_SHELL_RECEIVERS = frozenset({"subprocess", "Popen"})


def _paired_store_values(target: ast.AST, value: ast.AST) -> Iterator[tuple[ast.AST, ast.AST]]:
    """Yield each store target with the RHS element it receives, when the shapes match."""
    pairs = [(target, value)]
    while pairs:
        destination, source = pairs.pop()
        if (
            isinstance(destination, (ast.Tuple, ast.List))
            and isinstance(source, (ast.Tuple, ast.List))
            and len(destination.elts) == len(source.elts)
            and not any(isinstance(item, ast.Starred) for item in (*destination.elts, *source.elts))
        ):
            pairs.extend(zip(destination.elts, source.elts, strict=True))
        else:
            yield destination, source


def _captures_native_receiver(value: ast.AST, receiver: str) -> bool:
    """Return whether *value* reads the native *receiver* callable or module."""
    if isinstance(value, ast.Name):
        return value.id == receiver
    return (
        receiver == "Popen"
        and isinstance(value, ast.Attribute)
        and value.attr == "Popen"
        and isinstance(value.value, ast.Name)
        and value.value.id == "subprocess"
    )


def _native_receiver_aliases(tree: ast.Module) -> dict[str, str]:
    """Map each name whose every binding captures one native receiver to it."""
    paired: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                paired.update(_paired_store_values(target, node.value))
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            paired[node.target] = node.value
    captures: dict[str, set[str | None]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == "*":
                    continue
                native = (
                    "subprocess"
                    if isinstance(node, ast.Import) and alias.name == "subprocess"
                    else "Popen"
                    if isinstance(node, ast.ImportFrom)
                    and node.level == 0
                    and node.module == "subprocess"
                    and alias.name == "Popen"
                    else None
                )
                bound = alias.asname or alias.name.split(".", 1)[0]
                captures.setdefault(bound, set()).add(native)
            continue
        name: str | None = None
        native = None
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            name = node.id
            value = paired.get(node) if isinstance(node.ctx, ast.Store) else None
            native = next(
                (
                    receiver
                    for receiver in sorted(_NATIVE_SHELL_RECEIVERS)
                    if value is not None and _captures_native_receiver(value, receiver)
                ),
                None,
            )
        elif isinstance(node, ast.arg):
            name = node.arg
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            name = node.name
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            name = node.name
        elif isinstance(node, ast.MatchMapping):
            name = node.rest
        if name is not None:
            captures.setdefault(name, set()).add(native)
    return {
        name: receiver
        for name, values in captures.items()
        if len(values) == 1 and (receiver := next(iter(values))) is not None
    }


def _store_keeps_shell_signal(name: str, value: ast.AST, aliases: dict[str, str]) -> bool | None:
    """Classify one simple-name store for lexical TM1 reconciliation.

    ``None`` means an identity store that leaves the binding unchanged. ``True``
    means the store keeps the native receiver or a truthy shell flag. ``False``
    means the store may replace the binding.
    """
    if isinstance(value, ast.Name) and value.id == name:
        return None
    if name in _NATIVE_SHELL_RECEIVERS:
        return _captures_native_receiver(value, name) or (
            isinstance(value, ast.Name) and aliases.get(value.id) == name
        )
    if name.casefold() in {"subprocess", "popen"}:
        return False
    return isinstance(value, ast.Constant) and bool(value.value)


@dataclass(frozen=True)
class _ScopedShellNode:
    """One relevant AST node plus its source and lexical-scope identity."""

    node: ast.Assign | ast.Call
    scope_chain: tuple[ast.AST, ...]
    start: int


@dataclass(frozen=True)
class _VariableShellAstIndex:
    """Linear-time index used to reconcile every bounded regex candidate."""

    tree: ast.Module
    line_character_starts: tuple[int, ...]
    assignments: dict[tuple[int, str], tuple[_ScopedShellNode, ...]]
    calls: dict[str, tuple[_ScopedShellNode, ...]]
    call_starts: dict[str, tuple[int, ...]]
    bindings: dict[ast.AST, frozenset[str]]
    class_binding_starts: dict[ast.ClassDef, dict[str, tuple[int, ...]]]
    declarations: dict[ast.AST, dict[str, str]]
    binding_events: dict[tuple[ast.AST, ast.AST], dict[str, tuple[tuple[int, bool], ...]]]
    eager_effect_starts: dict[ast.AST, tuple[int, ...]]
    reference_starts: dict[str, tuple[int, ...]]


@dataclass(frozen=True)
class _VariableShellCandidate:
    """One raw variable-shell regex candidate resolved against the shared AST."""

    name: str
    call: ast.Call
    same_scope: bool
    visible: bool
    assignment_start: int
    assignment_scope: ast.AST
    call_scope_chain: tuple[ast.AST, ...]


def _resolved_name_scope(
    index: _VariableShellAstIndex,
    use_chain: tuple[ast.AST, ...],
    name: str,
    use_start: int,
) -> ast.AST:
    """Return the Python scope that resolves *name* at one use site."""
    crossed_function = False
    nonlocal_lookup = False
    seen_class_scope = False
    for scope in reversed(use_chain):
        if scope is index.tree:
            return index.tree
        declaration = index.declarations.get(scope, {}).get(name)
        if declaration == "global":
            return index.tree
        if declaration == "nonlocal":
            nonlocal_lookup = True
            crossed_function = True
            continue
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            if name in index.bindings.get(scope, frozenset()):
                return scope
            crossed_function = True
            continue
        if isinstance(scope, _COMPREHENSION_SCOPE_TYPES):
            if name in index.bindings.get(scope, frozenset()):
                return scope
            # Comprehensions use an implicit function scope.  Free names skip a
            # surrounding class namespace just like names in a method body.
            crossed_function = True
            continue
        if isinstance(scope, ast.ClassDef):
            # A method does not close over its class namespace.  A call evaluated
            # directly in the class body sees assignments already executed, but
            # a later class assignment does not create a compile-time local.
            starts = index.class_binding_starts.get(scope, {}).get(name, ())
            if (
                not crossed_function
                and not nonlocal_lookup
                and not seen_class_scope
                and bisect_left(starts, use_start)
            ):
                return scope
            seen_class_scope = True
    return index.tree


def _node_character_span(parsed: ParsedPythonFile, node: ast.AST) -> tuple[int, int] | None:
    """Return one AST node's absolute character span."""
    line = getattr(node, "lineno", None)
    end_line = getattr(node, "end_lineno", None)
    byte_column = getattr(node, "col_offset", None)
    end_byte_column = getattr(node, "end_col_offset", None)
    if not all(isinstance(value, int) for value in (line, end_line, byte_column, end_byte_column)):
        return None
    assert isinstance(line, int)
    assert isinstance(end_line, int)
    assert isinstance(byte_column, int)
    assert isinstance(end_byte_column, int)
    start_column = parsed.character_column(line, byte_column)
    end_column = parsed.character_column(end_line, end_byte_column)
    if start_column is None or end_column is None:
        return None
    start = parsed.line_character_starts[line - 1] + start_column
    end = parsed.line_character_starts[end_line - 1] + end_column
    return start, end


def _parameter_names(arguments: ast.arguments) -> tuple[str, ...]:
    names = [
        argument.arg
        for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)
    ]
    if arguments.vararg is not None:
        names.append(arguments.vararg.arg)
    if arguments.kwarg is not None:
        names.append(arguments.kwarg.arg)
    return tuple(names)


def _direct_shell_name(call: ast.Call) -> str | None:
    function = call.func
    direct = isinstance(function, ast.Name) and function.id == "Popen"
    direct = direct or (
        isinstance(function, ast.Attribute)
        and isinstance(function.value, ast.Name)
        and function.value.id == "subprocess"
    )
    if not direct:
        return None
    for keyword in call.keywords:
        if keyword.arg == "shell" and isinstance(keyword.value, ast.Name):
            return keyword.value.id
    return None


def _passive_assignment_name_snapshots(tree: ast.AST) -> dict[ast.AST, frozenset[str]]:
    """Prove prior simple-name bindings in supported straight-line scopes."""
    from . import static_python_shell_truthiness

    snapshots: dict[ast.AST, frozenset[str]] = {}
    for scope in ast.walk(tree):
        if not isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        bound_names = (
            set(_parameter_names(scope.args)) if not isinstance(scope, ast.Module) else set()
        )
        declarations = static_python_shell_truthiness._DirectBindingCollector(frozenset())
        for statement in scope.body:
            declarations.visit(statement)
        bound_names.update(declarations.nonlocal_names)
        safe_names: set[str] = set()
        trusted_names = set(static_python_shell_truthiness._DIRECT_CALL_NAMES).difference(
            bound_names
        )
        unknown_effects = [False]
        for statement in scope.body:
            if isinstance(statement, (ast.Assign, ast.AnnAssign)) and not unknown_effects[0]:
                targets = (
                    statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                )
                value = statement.value
                if value is not None:
                    pairs = [
                        pair for target in targets for pair in _paired_store_values(target, value)
                    ]
                    if pairs and all(
                        isinstance(target, ast.Name)
                        and (target.id not in bound_names or target.id in safe_names)
                        for target, _ in pairs
                    ):
                        snapshots[statement] = frozenset(
                            item.id
                            for item in ast.walk(value)
                            if isinstance(item, ast.Name) and item.id in safe_names
                        )
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                native_import = (
                    isinstance(statement, ast.Import)
                    and all(
                        alias.name == "subprocess" and alias.asname in (None, "subprocess")
                        for alias in statement.names
                    )
                    or isinstance(statement, ast.ImportFrom)
                    and statement.level == 0
                    and statement.module == "subprocess"
                    and all(
                        alias.name == "Popen" and alias.asname in (None, "Popen")
                        for alias in statement.names
                    )
                )
                if not native_import:
                    # Arbitrary module initialization can change existing names.
                    unknown_effects[0] = True
                    safe_names.clear()
            static_python_shell_truthiness._advance_trusted_names(
                statement, trusted_names, bound_names, safe_names, unknown_effects
            )
            if isinstance(statement, (ast.Import, ast.ImportFrom)) and not unknown_effects[0]:
                # Only a fresh, proven native import adds release-safe names.
                safe_names.update(
                    trusted_names.intersection(
                        static_python_shell_truthiness._direct_bound_names(statement)
                    )
                )
    return snapshots


def _build_variable_shell_ast_index(parsed: ParsedPythonFile) -> _VariableShellAstIndex | None:
    """Index relevant nodes, bindings, and declarations in one AST traversal."""
    tree = parsed.tree
    if tree is None:
        return None
    assignments: dict[tuple[int, str], list[_ScopedShellNode]] = {}
    calls: dict[str, list[_ScopedShellNode]] = {}
    bindings: dict[ast.AST, set[str]] = {tree: set()}
    class_binding_starts: dict[ast.ClassDef, dict[str, list[int]]] = {}
    declarations: dict[ast.AST, dict[str, str]] = {}
    binding_events: dict[ast.AST, dict[str, list[tuple[int, bool]]]] = {}
    eager_effect_starts: dict[ast.AST, list[int]] = {}
    reference_starts: dict[str, list[int]] = {}
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    attribute_identity_stores: set[ast.Attribute] = set()
    # Simple-name stores that keep the current binding, including unpacked
    # self-stores. They neither replace nor restore a binding.
    identity_name_stores: set[ast.Name] = set()
    native_aliases = _native_receiver_aliases(tree)
    passive_assignment_snapshots = _passive_assignment_name_snapshots(tree)

    def mark_attribute_identity_stores(target: ast.AST, value: ast.AST) -> None:
        for destination, source in _paired_store_values(target, value):
            if (
                isinstance(destination, ast.Attribute)
                and isinstance(destination.value, ast.Name)
                and isinstance(source, ast.Attribute)
                and isinstance(source.value, ast.Name)
                and destination.attr == source.attr
                and destination.value.id == source.value.id
            ):
                attribute_identity_stores.add(destination)

    def record_name_store_values(
        scope: ast.AST, targets: list[ast.AST], value: ast.AST, end: int
    ) -> None:
        from . import static_python_shell_truthiness

        # Pair unpacked targets with their RHS elements so a native alias, a
        # truthy flag, or a self-store is not mistaken for a replacement.
        pairs = [
            (destination, source)
            for target in targets
            for destination, source in reversed(list(_paired_store_values(target, value)))
        ]
        stores = [
            (destination, source)
            for destination, source in pairs
            if isinstance(destination, ast.Name)
        ]
        # The paired iterator is stack-based. Restore Python's left-to-right
        # target order before deciding which occurrence owns the final value.
        final_values = {destination.id: source for destination, source in stores}
        safe_names = passive_assignment_snapshots.get(node)
        safe_stores = safe_names is not None
        safe_value = (
            safe_names is not None
            and static_python_shell_truthiness._is_finalizer_safe_value(value, set(safe_names))
        )
        # Unsupported RHS effects or target protocols cannot prove the final
        # flag. Preserve the existing conservative event policy for those shapes.
        false_values = (
            {
                source
                for source in set(final_values.values())
                if static_python_shell_truthiness._truth_value(source, {}) is False
            }
            if safe_stores and safe_value
            else set()
        )
        definitely_false = {name for name, source in final_values.items() if source in false_values}
        for destination, source in stores:
            keeps_signal = _store_keeps_shell_signal(destination.id, source, native_aliases)
            if keeps_signal is None:
                identity_name_stores.add(destination)
            elif keeps_signal and destination.id not in definitely_false:
                record_binding(scope, destination.id, end, True)

    def record_binding(scope: ast.AST, name: str, start: int, restores: bool = False) -> None:
        # A conditional store is not affirmative replacement evidence. Only a
        # literal branch whose execution is proven can revoke the lexical owner.
        child = node
        if child in identity_name_stores:
            return
        parent = parents.get(child)
        if isinstance(parent, ast.AnnAssign) and parent.value is None and child is parent.target:
            return
        while parent is not None and parent is not scope:
            if isinstance(parent, ast.If):
                if not isinstance(parent.test, ast.Constant):
                    return
                taken = parent.body if bool(parent.test.value) else parent.orelse
                if child not in taken:
                    return
            elif isinstance(parent, ast.BoolOp):
                # Later operands run only after every earlier operand lets the
                # short circuit continue. Only constant operands prove that.
                continues = isinstance(parent.op, ast.And)
                for operand in parent.values:
                    if operand is child:
                        break
                    if (
                        not isinstance(operand, ast.Constant)
                        or bool(operand.value) is not continues
                    ):
                        return
            elif isinstance(parent, ast.IfExp) and child is not parent.test:
                if not isinstance(parent.test, ast.Constant):
                    return
                if child is not (parent.body if bool(parent.test.value) else parent.orelse):
                    return
            elif isinstance(
                parent,
                (
                    ast.For,
                    ast.AsyncFor,
                    ast.While,
                    ast.With,
                    ast.AsyncWith,
                    ast.Try,
                    ast.TryStar,
                    ast.Match,
                    ast.comprehension,
                    *_COMPREHENSION_SCOPE_TYPES,
                ),
            ):
                return
            child, parent = parent, parents.get(parent)
        binding_events.setdefault(scope, {}).setdefault(name, []).append((start, restores))

    def bind(scope: ast.AST, name: str, start: int) -> None:
        bindings.setdefault(scope, set()).add(name)
        record_binding(scope, name, start)
        if isinstance(scope, ast.ClassDef):
            class_binding_starts.setdefault(scope, {}).setdefault(name, []).append(start)

    stack: list[tuple[ast.AST, tuple[ast.AST, ...], int | None]] = [(tree, (tree,), None)]
    while stack:
        node, scope_chain, binding_start = stack.pop()
        scope = scope_chain[-1]
        span = _node_character_span(parsed, node)
        start = span[0] if span is not None else 0
        end = span[1] if span is not None else start
        # A direct observed slot write is useful only before another eager
        # effect. Cached-module lifetime across imports belongs to the companion.
        if isinstance(
            node,
            (
                ast.Call,
                ast.Attribute,
                ast.Subscript,
                ast.BinOp,
                ast.BoolOp,
                ast.Compare,
                ast.UnaryOp,
                ast.NamedExpr,
                ast.JoinedStr,
                ast.Import,
                ast.ImportFrom,
                ast.Delete,
                ast.AugAssign,
                ast.If,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.With,
                ast.AsyncWith,
                ast.Try,
                ast.TryStar,
                ast.Match,
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.Await,
                ast.Yield,
                ast.YieldFrom,
                *_COMPREHENSION_SCOPE_TYPES,
            ),
        ):
            execution = next(
                (
                    item
                    for item in reversed(scope_chain)
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
                ),
                tree,
            )
            eager_effect_starts.setdefault(execution, []).append(start)
        # Any later reference may invoke a deferred body, so keep every load.
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            reference_starts.setdefault(node.id, []).append(start)
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            reference_starts.setdefault(node.attr, []).append(start)

        if isinstance(node, ast.Assign):
            for target in node.targets:
                mark_attribute_identity_stores(target, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            mark_attribute_identity_stores(node.target, node.value)
        if isinstance(node, ast.Assign):
            # The RHS is captured before any target is assigned. A final
            # same-slot store restores that snapshot after earlier writes in
            # this statement, including chained and repeated unpacking targets.
            stores: dict[tuple[str, str], list[ast.Attribute]] = {}
            targets = list(reversed(node.targets))
            while targets:
                target = targets.pop()
                if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                    stores.setdefault((target.value.id, target.attr), []).append(target)
                elif isinstance(target, (ast.Tuple, ast.List)):
                    targets.extend(reversed(target.elts))
            for slot_stores in stores.values():
                if slot_stores[-1] in attribute_identity_stores:
                    attribute_identity_stores.update(slot_stores)

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bind(scope, node.name, end)
            nested_chain = (*scope_chain, node)
            bindings.setdefault(node, set()).update(_parameter_names(node.args))
            header_nodes: list[ast.AST] = [*node.decorator_list, node.args]
            if node.returns is not None:
                header_nodes.append(node.returns)
            header_nodes.extend(getattr(node, "type_params", []))
            stack.extend((child, scope_chain, None) for child in header_nodes)
            stack.extend((child, nested_chain, None) for child in node.body)
            continue
        if isinstance(node, ast.Lambda):
            nested_chain = (*scope_chain, node)
            bindings.setdefault(node, set()).update(_parameter_names(node.args))
            stack.append((node.args, scope_chain, None))
            stack.append((node.body, nested_chain, None))
            continue
        if isinstance(node, ast.ClassDef):
            bind(scope, node.name, end)
            nested_chain = (*scope_chain, node)
            bindings.setdefault(node, set())
            header_nodes = [*node.decorator_list, *node.bases]
            header_nodes.extend(keyword.value for keyword in node.keywords)
            header_nodes.extend(getattr(node, "type_params", []))
            stack.extend((child, scope_chain, None) for child in header_nodes)
            stack.extend((child, nested_chain, None) for child in node.body)
            continue
        if isinstance(node, _COMPREHENSION_SCOPE_TYPES):
            nested_chain = (*scope_chain, node)
            bindings.setdefault(node, set())
            generators = node.generators
            if generators:
                first, *remaining = generators
                # The leftmost iterable is the only comprehension expression
                # evaluated in the enclosing scope.
                stack.append((first.iter, scope_chain, None))
                stack.append((first.target, nested_chain, None))
                stack.extend((condition, nested_chain, None) for condition in first.ifs)
                for generator in remaining:
                    stack.append((generator.iter, nested_chain, None))
                    stack.append((generator.target, nested_chain, None))
                    stack.extend((condition, nested_chain, None) for condition in generator.ifs)
            if isinstance(node, ast.DictComp):
                stack.append((node.key, nested_chain, None))
                stack.append((node.value, nested_chain, None))
            else:
                stack.append((node.elt, nested_chain, None))
            continue

        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.ctx, ast.Store)
            and isinstance(node.value, ast.Name)
        ):
            assignment = parents.get(node)
            if (
                node not in attribute_identity_stores
                and isinstance(assignment, ast.Assign)
                and len(assignment.targets) == 1
                and assignment.targets[0] is node
                and tree.body
                and assignment is tree.body[0]
                and not any(
                    isinstance(value, ast.Name)
                    and isinstance(value.ctx, ast.Load)
                    and value.id in {node.value.id, "Popen"}
                    for value in ast.walk(assignment.value)
                )
            ):
                # Retain the legacy first-statement direct shadow control only.
                # An RHS using the receiver or Popen may preserve a native callable.
                # Prior stores/protocol effects need the companion's explicit proof.
                record_binding(
                    scope,
                    node.value.id + "." + node.attr,
                    binding_start if binding_start is not None else end,
                )

        if isinstance(node, ast.Global):
            for name in node.names:
                declarations.setdefault(scope, {})[name] = "global"
        elif isinstance(node, ast.Nonlocal):
            for name in node.names:
                declarations.setdefault(scope, {})[name] = "nonlocal"
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bind(scope, node.id, binding_start if binding_start is not None else start)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name != "*":
                    bound_name = alias.asname or alias.name.split(".", 1)[0]
                    bind(scope, bound_name, end)
                    restores = (
                        isinstance(node, ast.Import)
                        and alias.name == "subprocess"
                        and bound_name == "subprocess"
                    ) or (
                        isinstance(node, ast.ImportFrom)
                        and node.level == 0
                        and node.module == "subprocess"
                        and alias.name == "Popen"
                        and bound_name == "Popen"
                    )
                    if restores:
                        record_binding(scope, bound_name, end, True)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            type_span = _node_character_span(parsed, node.type) if node.type is not None else None
            bind(scope, node.name, type_span[1] if type_span is not None else start)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            bind(scope, node.name, start)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            bind(scope, node.rest, start)

        if (
            isinstance(node, ast.Assign)
            and span is not None
            and isinstance(node.value, ast.Constant)
            and node.value.value is True
        ):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    scoped = _ScopedShellNode(node=node, scope_chain=scope_chain, start=start)
                    assignments.setdefault((node.lineno, target.id), []).append(scoped)
        elif isinstance(node, ast.Call) and span is not None:
            shell_name = _direct_shell_name(node)
            if shell_name is not None:
                scoped = _ScopedShellNode(node=node, scope_chain=scope_chain, start=start)
                calls.setdefault(shell_name, []).append(scoped)

        if isinstance(node, ast.Assign):
            stack.append((node.value, scope_chain, None))
            stack.extend((target, scope_chain, end) for target in node.targets)
            record_name_store_values(scope, list(node.targets), node.value, end)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            if node.value is not None:
                stack.append((node.value, scope_chain, None))
            stack.append((node.target, scope_chain, end))
            if isinstance(node, ast.AnnAssign):
                stack.append((node.annotation, scope_chain, None))
                if node.value is not None:
                    record_name_store_values(scope, [node.target], node.value, end)
        elif isinstance(node, ast.NamedExpr):
            stack.append((node.value, scope_chain, None))
            # PEP 572 makes a walrus target inside one or more
            # comprehensions local to the nearest containing real scope.
            # Comprehension ``for`` targets remain local to their implicit
            # scope, but the named-expression target skips those scopes.
            target_chain = scope_chain
            while len(target_chain) > 1 and isinstance(
                target_chain[-1], _COMPREHENSION_SCOPE_TYPES
            ):
                target_chain = target_chain[:-1]
            stack.append((node.target, target_chain, end))
            record_name_store_values(target_chain[-1], [node.target], node.value, end)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            iteration_span = _node_character_span(parsed, node.iter)
            iteration_end = iteration_span[1] if iteration_span is not None else end
            stack.append((node.iter, scope_chain, None))
            stack.append((node.target, scope_chain, iteration_end))
            stack.extend((child, scope_chain, None) for child in (*node.body, *node.orelse))
        elif isinstance(node, ast.withitem):
            context_span = _node_character_span(parsed, node.context_expr)
            context_end = context_span[1] if context_span is not None else end
            stack.append((node.context_expr, scope_chain, None))
            if node.optional_vars is not None:
                stack.append((node.optional_vars, scope_chain, context_end))
        else:
            stack.extend(
                (child, scope_chain, binding_start) for child in ast.iter_child_nodes(node)
            )

    def execution_scope(scope: ast.AST) -> ast.AST:
        current: ast.AST | None = scope
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                return current
            current = parents.get(current)
        return tree

    # Keep the execution scope of every store. A global/nonlocal declaration
    # changes the binding namespace; it never proves a deferred body was run.
    scoped_events: dict[tuple[ast.AST, ast.AST], dict[str, list[tuple[int, bool]]]] = {}
    sorted_class_starts = {
        scope: {name: tuple(sorted(starts)) for name, starts in names.items()}
        for scope, names in class_binding_starts.items()
    }
    for scope, names in binding_events.items():
        for name, events in names.items():
            receiver_name = name.partition(".")[0]
            declaration = declarations.get(scope, {}).get(receiver_name)
            for event in events:
                target_scope = scope
                if "." in name and declaration is None:
                    # A class body can change where its receiver resolves
                    # between stores. Resolve each slot store at its own offset.
                    current: ast.AST | None = scope
                    crossed_function = False
                    while current is not None:
                        if current is tree:
                            target_scope = tree
                            break
                        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                            if receiver_name in bindings.get(current, set()):
                                target_scope = current
                                break
                            crossed_function = True
                        elif isinstance(current, ast.ClassDef) and not crossed_function:
                            starts = sorted_class_starts.get(current, {}).get(receiver_name, ())
                            if bisect_right(starts, event[0]):
                                target_scope = current
                                break
                        current = parents.get(current)
                if declaration == "global":
                    target_scope = tree
                elif declaration == "nonlocal":
                    outer = parents.get(scope)
                    while outer is not None:
                        if isinstance(
                            outer, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
                        ) and receiver_name in bindings.get(outer, set()):
                            target_scope = outer
                            break
                        outer = parents.get(outer)
                key = (target_scope, execution_scope(scope))
                scoped_events.setdefault(key, {}).setdefault(name, []).append(event)

    frozen_calls = {
        name: tuple(sorted(nodes, key=lambda item: item.start)) for name, nodes in calls.items()
    }
    return _VariableShellAstIndex(
        tree=tree,
        line_character_starts=parsed.line_character_starts,
        assignments={key: tuple(nodes) for key, nodes in assignments.items()},
        calls=frozen_calls,
        call_starts={
            name: tuple(item.start for item in nodes) for name, nodes in frozen_calls.items()
        },
        bindings={scope: frozenset(names) for scope, names in bindings.items()},
        class_binding_starts=sorted_class_starts,
        declarations=declarations,
        eager_effect_starts={
            scope: tuple(sorted(set(starts))) for scope, starts in eager_effect_starts.items()
        },
        reference_starts={name: tuple(sorted(starts)) for name, starts in reference_starts.items()},
        binding_events={
            scope: {name: tuple(sorted(set(events))) for name, events in names.items()}
            for scope, names in scoped_events.items()
        },
    )


def _assignment_name_scope(
    index: _VariableShellAstIndex,
    scope_chain: tuple[ast.AST, ...],
    name: str,
) -> ast.AST:
    """Return the scope mutated by a simple-name assignment."""
    scope = scope_chain[-1]
    declaration = index.declarations.get(scope, {}).get(name)
    if declaration == "global":
        return index.tree
    if declaration == "nonlocal":
        for outer in reversed(scope_chain[:-1]):
            if isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and name in (
                index.bindings.get(outer, frozenset())
            ):
                return outer
    return scope


def _variable_shell_call_start(match: re.Match[str]) -> int | None:
    """Return the final call selected by one bounded variable-shell match."""
    callees = tuple(re.finditer(r"(?:subprocess\.\w+|Popen)\s*\(", match.group(0), re.IGNORECASE))
    return match.start() + callees[-1].start() if callees else None


def _is_true_prefixed_name(name: str) -> bool:
    """Return whether a variable window keeps a call-anchored fallback for a name."""
    return name.casefold().startswith("true")


def _variable_shell_matches(
    content: str,
    *,
    on_limit: Callable[[static_runner._StaticResourceLimitError], None] | None = None,
) -> list[re.Match[str]]:
    """Return variable-shell windows under one allowance per content window.

    Whole-artifact reconciliation receives the same allowance for each raw
    window it covers. A caller can defer local exhaustion until other rules
    have run, retaining the matches already found.
    """
    windows: dict[int, re.Match[str]] = {}
    window_count = max(
        1,
        (len(content) + static_runner.SECURITY_VIEW_WINDOW_CHARS - 1)
        // static_runner.SECURITY_VIEW_WINDOW_CHARS,
    )
    allowance = static_runner._PatternAllowance(
        limit=static_runner._STATIC_PATTERN_SECONDS * window_count
    )
    budget = static_runner._ACTIVE_FINDING_BUDGET.get()

    def keep(window: re.Match[str]) -> None:
        previous = windows.get(window.end())
        if previous is None or window.start() > previous.start():
            windows[window.end()] = window

    started_at = time.thread_time()

    def check_runtime() -> None:
        if budget is not None:
            budget.check_runtime()
        allowance.seconds = max(0.0, time.thread_time() - started_at)
        allowance.check()

    try:
        for match in _iter_variable_shell_flag_matches(
            content, allowance=allowance, on_limit=on_limit
        ):
            keep(match)
        for assignment in _iter_variable_shell_assignments(content):
            check_runtime()
            if not _is_true_prefixed_name(assignment.group(1)):
                continue
            search_end = assignment.end() - 1
            for _ in range(5):
                search_end = content.find("\n", search_end + 1)
                if search_end == -1:
                    search_end = len(content)
                    break
            prefix = _VARIABLE_SHELL_LAST_PREFIX_RE.match(content, assignment.start())
            if prefix is None:
                continue
            for argument in _SHELL_NAME_ARGUMENT_RE.finditer(content, assignment.end(), search_end):
                check_runtime()
                if argument.end() - prefix.end() > _VARIABLE_SHELL_ARGUMENT_CHARS:
                    error = static_runner._StaticResourceLimitError(
                        LedgerReason.STATIC_PARSE_LIMIT,
                        {
                            "observed_characters": argument.end() - prefix.end(),
                            "limit_characters": _VARIABLE_SHELL_ARGUMENT_CHARS,
                        },
                    )
                    if on_limit is None:
                        raise error
                    on_limit(error)
                    continue
                window = _VARIABLE_SHELL_FLAG_RE.fullmatch(
                    content, assignment.start(), argument.end()
                )
                check_runtime()
                if window is not None:
                    keep(window)
        check_runtime()
    except static_runner._StaticResourceLimitError as error:
        if on_limit is None:
            raise
        on_limit(error)
    return sorted(windows.values(), key=lambda window: (window.start(), window.end()))


def _resolve_variable_shell_candidate(
    index: _VariableShellAstIndex,
    match: re.Match[str],
    assignment_line: int,
) -> _VariableShellCandidate | None:
    """Resolve a bounded regex match to its exact assignment, call, and binding."""
    name = match.group(1)
    assignment_nodes = [
        item
        for item in index.assignments.get((assignment_line, name), ())
        if match.start() <= item.start < match.end()
    ]
    call_nodes = index.calls.get(name, ())
    starts = index.call_starts.get(name, ())
    expected_call_start = _variable_shell_call_start(match)
    if expected_call_start is None:
        return None
    call_index = bisect_left(starts, expected_call_start)
    if (
        len(assignment_nodes) != 1
        or call_index >= len(call_nodes)
        or call_nodes[call_index].start != expected_call_start
    ):
        return None
    assignment = assignment_nodes[0]
    call = call_nodes[call_index]
    if call.start >= match.end():
        return None
    assignment_scope = _assignment_name_scope(index, assignment.scope_chain, name)
    resolved_scope = _resolved_name_scope(index, call.scope_chain, name, call.start)
    return _VariableShellCandidate(
        name=name,
        call=call.node,
        same_scope=assignment.scope_chain == call.scope_chain,
        visible=resolved_scope is assignment_scope,
        assignment_start=assignment.start,
        assignment_scope=assignment_scope,
        call_scope_chain=call.scope_chain,
    )


def _earliest_deferred_invocation(
    index: _VariableShellAstIndex,
    parsed: ParsedPythonFile,
    call_scope_chain: tuple[ast.AST, ...],
    owner_execution: ast.AST,
) -> float:
    """Return the earliest owner-scope offset at which a deferred call may run.

    A function, method, or lambda can run once it exists and something refers to
    it: a call in any statement (including ``if``/``try``/main guards), a callback
    registration, a decorator, or another body. Without a visible reference it
    runs only after the owner scope finishes.
    """
    owner_position = next(
        (position for position, scope in enumerate(call_scope_chain) if scope is owner_execution),
        None,
    )
    if owner_position is None or owner_position + 1 >= len(call_scope_chain):
        return 0
    entries = call_scope_chain[owner_position + 1 :]
    span = _node_character_span(parsed, entries[0])
    if span is None:
        return 0
    defined = span[1]
    if any(
        isinstance(entry, (ast.Lambda, ast.GeneratorExp)) or getattr(entry, "decorator_list", None)
        for entry in entries
    ):
        return defined
    names = {
        entry.name
        for entry in entries
        if isinstance(entry, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    }
    references = [
        start
        for name in names
        for start in index.reference_starts.get(name, ())
        if not span[0] <= start < span[1]
    ]
    if not references:
        return float("inf")
    return max(defined, min(references))


def _deferred_receiver_is_replaced(
    index: _VariableShellAstIndex,
    parsed: ParsedPythonFile,
    candidate: _VariableShellCandidate,
    receiver: str,
    receiver_scope: ast.AST,
    receiver_execution: ast.AST,
    current_execution: ast.AST,
    call_start: int,
) -> bool:
    """Return whether every possible invocation of a deferred call sees a replacement."""
    local_events = index.binding_events.get((receiver_scope, current_execution), {}).get(
        receiver, ()
    )
    local_index = bisect_right(local_events, (call_start, True))
    if local_index:
        # A store earlier in the same invocation decides the receiver.
        return not local_events[local_index - 1][1]
    outer_events = index.binding_events.get((receiver_scope, receiver_execution), {}).get(
        receiver, ()
    )
    first_invocation = _earliest_deferred_invocation(
        index, parsed, candidate.call_scope_chain, receiver_execution
    )
    keeps_receiver: dict[int, bool] = {}
    for start, restores in outer_events:
        keeps_receiver[start] = keeps_receiver.get(start, False) or restores
    starts = sorted(keeps_receiver)
    earlier = bisect_left(starts, first_invocation)
    if not earlier:
        return False
    # The binding seen by the first possible invocation, then every later one.
    return not any(keeps_receiver[start] for start in starts[earlier - 1 :])


def _lexical_shell_has_counterevidence(
    index: _VariableShellAstIndex,
    parsed: ParsedPythonFile,
    candidate: _VariableShellCandidate,
    *,
    receiver_trusted: bool | None,
) -> bool:
    """Reject a lexical candidate only for an observed binding replacement.

    The companion's unknown receiver trust is an abstention. Generic calls,
    protocol effects, and unsupported statements do not prove a replacement.
    Stores/imports do; use their source order and Python binding scopes.
    """
    call_span = _node_character_span(parsed, candidate.call)
    if call_span is None:
        return False
    call_start = call_span[0]
    shell = next((item.value for item in candidate.call.keywords if item.arg == "shell"), None)
    shell_span = _node_character_span(parsed, shell) if shell is not None else None
    shell_start = shell_span[0] if shell_span is not None else call_start
    current_execution = next(
        (
            scope
            for scope in reversed(candidate.call_scope_chain)
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        ),
        index.tree,
    )

    def binding_events(scope: ast.AST, name: str) -> tuple[tuple[int, bool], ...]:
        owner_execution = (
            scope
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            else index.tree
        )
        events = index.binding_events.get((scope, owner_execution), {}).get(name, ())
        if current_execution is not owner_execution:
            local_events = index.binding_events.get((scope, current_execution), {}).get(name, ())
            return tuple(sorted((*events, *local_events)))
        return events

    flag_events = binding_events(candidate.assignment_scope, candidate.name)
    flag_index = bisect_right(flag_events, (shell_start, True))
    if flag_index:
        last_flag = flag_events[flag_index - 1]
        if last_flag[0] > candidate.assignment_start and not last_flag[1]:
            return True
    if receiver_trusted is True:
        return False
    function = candidate.call.func
    receiver = function.id if isinstance(function, ast.Name) else function.value.id
    receiver_scope = _resolved_name_scope(index, candidate.call_scope_chain, receiver, call_start)
    receiver_execution = (
        receiver_scope
        if isinstance(receiver_scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        else index.tree
    )
    # Called-module slot replacement is proved only by the companion cache
    # state, which discards stale proof after an unknown eager effect.
    receiver_events = binding_events(receiver_scope, receiver)
    receiver_index = bisect_right(receiver_events, (call_start, True))
    if receiver_execution is not current_execution:
        # Source order does not order a deferred body against outer stores.
        # Require a replacement at every invocation the outer scope can reach.
        if _deferred_receiver_is_replaced(
            index,
            parsed,
            candidate,
            receiver,
            receiver_scope,
            receiver_execution,
            current_execution,
            call_start,
        ):
            return True
    elif receiver_index:
        if not receiver_events[receiver_index - 1][1]:
            return True
    elif isinstance(receiver_scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        # Compile-time local bindings shadow a global receiver even before store.
        if receiver in index.bindings.get(receiver_scope, frozenset()):
            return True
    if isinstance(function, ast.Attribute):
        # Preserve a direct same-name replacement only in this execution scope,
        # after the completed store and before another effect or receiver binding.
        method_events = index.binding_events.get((receiver_scope, current_execution), {}).get(
            receiver + "." + function.attr, ()
        )
        method_index = bisect_right(method_events, (call_start, True))
        if method_index:
            method_start, restores = method_events[method_index - 1]
            effects = index.eager_effect_starts.get(current_execution, ())
            effect_index = bisect_right(effects, method_start)
            later_binding = receiver_index and receiver_events[receiver_index - 1][0] > method_start
            if (
                not restores
                and not later_binding
                and (effect_index == len(effects) or effects[effect_index] >= call_start)
            ):
                return True
    return False


def _destructive_command_candidates(
    candidate_content: str, *, check_runtime: Callable[[], None] | None
) -> Iterator[tuple[int, int, str, float, bool, int | None, int | None, str | None]]:
    seen_commands: set[tuple[int, int]] = set()
    covered_until = 0
    for command_start, body_start in _destructive_command_words(
        candidate_content, check_runtime=check_runtime
    ):
        if check_runtime is not None:
            check_runtime()
        if command_start < covered_until:
            continue
        command_key = (command_start, body_start)
        if command_key in seen_commands:
            continue
        seen_commands.add(command_key)
        # Documentation is excluded regardless of the shell parse result. Apply
        # that existing semantic gate first so large manuals do not pay for a
        # character-by-character shell parse for every explanatory ``rm`` noun.
        if _is_root_glob_documentation(candidate_content, command_start, body_start):
            continue
        tokens, command_end, exhausted = _bounded_shell_tokens(
            candidate_content,
            command_start,
            body_start,
            check_runtime=check_runtime,
        )
        # An unresolved quote cannot own and hide later executable candidates.
        if not exhausted:
            covered_until = max(covered_until, command_end)
        command = candidate_content[command_start:command_end]
        if _has_destructive_root_glob(tokens) or _has_destructive_root_path(tokens):
            yield command_start, command_end, command, 0.9, False, None, None, None


def _has_tm1_code_pattern_at(
    content: str, start: int, end: int, check_runtime: Callable[[], None]
) -> bool:
    """Check existing raw patterns at one bounded, proven command position."""
    for pattern, _ in TM1_CODE_PATTERNS:
        check_runtime()
        if re.compile(pattern, re.IGNORECASE | re.MULTILINE).match(content, start, end):
            return True
    return False


def _option_command_end(
    content: str,
    start: int,
    limit: int,
    check_runtime: Callable[[], None],
    *,
    powershell: bool = False,
) -> int:
    """Stop at an unquoted command separator, retaining balanced arguments."""
    quote: str | None = None
    ansi_c_quote = False
    closers: list[str] = []
    backtick_ends: dict[int, int | None] = {}
    i = start
    next_runtime_check = start
    while i < limit:
        if i >= next_runtime_check:
            check_runtime()
            next_runtime_check = i + 1024
        ch = content[i]
        if quote != "'" and content.startswith("${", i):
            inherited_quote_closed = [False]
            expansion_end = _skip_parameter_expansion(
                content,
                i,
                limit,
                check_runtime,
                backtick_end_cache=backtick_ends,
                inherited_double_quote=quote == '"',
                inherited_quote_closed=inherited_quote_closed,
            )
            if expansion_end is None:
                # An unresolved expansion cannot prove a shell separator.
                # The owning Markdown region still bounds this candidate.
                return limit
            if inherited_quote_closed[0]:
                quote = None
            i = expansion_end
            continue
        if quote != "'" and (
            content.startswith("$(", i) or quote is None and content.startswith(("<(", ">("), i)
        ):
            substitution_end = _skip_command_substitution(
                content, i, limit, check_runtime, backtick_end_cache=backtick_ends
            )
            if substitution_end is None:
                return limit
            i = substitution_end
            continue
        if quote is not None:
            if ch == quote:
                quote = None
                ansi_c_quote = False
            elif (quote != "'" or ansi_c_quote) and ch == "\\":
                i += 2 if content[i + 1 : i + 3] != "\r\n" else 3
                continue
            elif quote == '"' and ch == "`":
                substitution_end = _skip_backtick_substitution(
                    content, i, limit, check_runtime, end_cache=backtick_ends
                )
                if substitution_end is not None:
                    i = substitution_end
                else:
                    # A PowerShell backtick can escape a quote. A balanced
                    # Bash substitution above owns both of its delimiters.
                    i += 3 if content[i + 1 : i + 3] == "\r\n" else 2
                continue
        elif content.startswith("$'", i):
            quote = "'"
            ansi_c_quote = True
            i += 2
            continue
        elif ch in "\\`":
            # Backticks are also Markdown delimiters. Only a line-ending
            # backtick proves a continuation without relying on fence labels.
            if content[i + 1 : i + 3] == "\r\n":
                i += 3
                continue
            if content[i + 1 : i + 2] == "\n" or ch == "\\":
                i += 2
                continue
            substitution_end = _skip_backtick_substitution(
                content, i, limit, check_runtime, end_cache=backtick_ends
            )
            if substitution_end is not None:
                i = substitution_end
                continue
            # An unpaired PowerShell backtick escapes the next character,
            # including a separator that is literal data in this command.
            i += 2
            continue
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            closers.append(")")
        elif powershell and ch == "{":
            # Hashtable and script-block arguments own their inner separators.
            # Bash braces do not establish the same argument boundary.
            closers.append("}")
        elif closers and ch == closers[-1]:
            closers.pop()
        elif not closers and ch in "\r\n;|&":
            break
        i += 1
    return min(i, limit)


def _option_command_matches(
    pattern: str,
    content: str,
    check_runtime: Callable[[], None],
    markdown_fences: list[int],
    host_ranges: list[tuple[int, int]],
    powershell_ranges: list[tuple[int, int]],
) -> Iterator[re.Match[str]]:
    """Apply an unsafe-option pattern only within each candidate command."""
    compiled = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    host_compiled = re.compile(_OPTION_COMMAND_HOST_PATTERNS[pattern], re.IGNORECASE | re.MULTILINE)
    host_starts = [start for start, _ in host_ranges]
    command_prefix = _OPTION_COMMAND_PREFIXES[pattern]
    search_prefix = (
        re.compile(
            command_prefix.pattern.replace(
                _OPTION_COMMAND_SPACE, rf"(?:{_OPTION_COMMAND_SPACE}|\s+)"
            ),
            re.IGNORECASE,
        )
        if host_ranges
        else command_prefix
    )
    powershell_starts = [start for start, _ in powershell_ranges]
    covered_until = 0
    for prefix in search_prefix.finditer(content):
        check_runtime()
        if prefix.start() < covered_until:
            continue
        host_index = bisect_right(host_starts, prefix.start()) - 1
        if host_index >= 0 and prefix.start() < host_ranges[host_index][1]:
            # The host rule's linear matcher owns all candidates in this range,
            # including a later command after a pipe when the first has no option.
            covered_until = host_ranges[host_index][1]
            yield from static_runner.iter_pattern_matches(
                host_compiled, content, start=prefix.start(), end=covered_until
            )
            continue
        fence_index = bisect_right(markdown_fences, prefix.start())
        limit = markdown_fences[fence_index] if fence_index < len(markdown_fences) else len(content)
        shell_prefix = command_prefix.match(content, prefix.start(), limit)
        if shell_prefix is None:
            continue
        powershell_index = bisect_right(powershell_starts, prefix.start()) - 1
        end = _option_command_end(
            content,
            shell_prefix.end(),
            limit,
            check_runtime,
            powershell=(
                powershell_index >= 0 and prefix.start() < powershell_ranges[powershell_index][1]
            ),
        )
        covered_until = end
        match = compiled.match(content, prefix.start(), end)
        if match is not None:
            yield match


def _tm1_candidates(
    content: str,
    *,
    direct_shell_only: bool = False,
    include_prose: bool = True,
    shell_content: str | None = None,
    variable_matches: list[re.Match[str]] | None = None,
    check_runtime: Callable[[], None] | None,
    file_type: str = "",
) -> Iterator[tuple[int, int, str, float, bool, int | None, int | None, str | None]]:
    runtime_check = check_runtime or (lambda: None)

    def direct_matches(
        pattern_index: int,
        pattern: str,
        confidence: float,
    ) -> Iterator[tuple[int, int, re.Match[str], float]]:
        for match in static_runner.iter_pattern_matches(
            pattern, content, re.IGNORECASE | re.MULTILINE
        ):
            yield match.start(), pattern_index, match, confidence

    def direct_candidates() -> Iterator[
        tuple[int, int, str, float, bool, int | None, int | None, str | None]
    ]:
        direct_iterators = (
            direct_matches(pattern_index, pattern, confidence)
            for pattern_index, (pattern, confidence) in enumerate(DIRECT_SHELL_TRUE_PATTERNS)
        )
        qualified_popen_starts: set[int] = set()
        for _, pattern_index, match, confidence in heapq.merge(
            *direct_iterators,
            key=lambda candidate: (candidate[0], candidate[1]),
        ):
            alternate_start: int | None = None
            alternate_matched_text: str | None = None
            if pattern_index == 0:
                method = re.match(r"subprocess\.(?P<method>\w+)", match.group(0), re.IGNORECASE)
                if method is not None and method.group("method").casefold() == "popen":
                    alternate_start = match.start() + method.start("method")
                    alternate_matched_text = content[alternate_start : match.end()]
                    qualified_popen_starts.add(alternate_start)
            elif match.start() in qualified_popen_starts:
                # Emit one candidate for a qualified ``subprocess.Popen`` call,
                # but retain the bare-method coordinate as an ownership fallback
                # when the qualifier belongs to an adjacent scan window.
                qualified_popen_starts.remove(match.start())
                continue
            elif (
                qualifier_start := _subprocess_qualifier_start(content, match.start())
            ) is not None:
                alternate_start = qualifier_start
                alternate_matched_text = content[qualifier_start : match.end()]
            relative_anchor = _outer_shell_true_anchor(match.group(0))
            if relative_anchor is None:
                for shell_value in _DIRECT_SHELL_TRUE_VALUE.finditer(match.group(0)):
                    relative_anchor = shell_value.start()
            anchor = match.start() + relative_anchor if relative_anchor is not None else None
            yield (
                match.start(),
                match.end(),
                match.group(0),
                confidence,
                True,
                anchor,
                alternate_start,
                alternate_matched_text,
            )

    if direct_shell_only:
        yield from direct_candidates()
        return

    option_markdown_fences: list[int] = []
    option_fence_regions: list[tuple[int, int, str]] = []
    option_host_ranges: list[tuple[int, int]] = []
    if file_type == "markdown" and any(
        prefix.search(content)
        or re.search(prefix.pattern.replace(_OPTION_COMMAND_SPACE, r"\s+"), content, re.IGNORECASE)
        for prefix in _OPTION_COMMAND_PREFIXES.values()
    ):
        _markdown_shell_text(
            content,
            runtime_check,
            fence_boundaries=option_markdown_fences,
            fence_regions=option_fence_regions,
            inline_regions=option_host_ranges,
            markdown_examples=True,
        )
    option_host_ranges.extend(
        (start, end)
        for start, end, language in option_fence_regions
        if language not in _OPTION_SHELL_FENCE_LANGUAGES
    )
    option_host_ranges.sort()
    option_powershell_ranges = (
        [(0, len(content))]
        if file_type == "powershell"
        else [
            (start, end)
            for start, end, language in option_fence_regions
            if language in {"powershell", "pwsh", "ps1"}
        ]
    )

    def ordinary_matches(
        pattern_index: int,
        pattern: str,
        confidence: float,
    ) -> Iterator[tuple[int, int, re.Match[str], float]]:
        if pattern in _OPTION_COMMAND_PREFIXES and file_type in {"markdown", "shell", "powershell"}:
            for match in _option_command_matches(
                pattern,
                content,
                runtime_check,
                option_markdown_fences,
                option_host_ranges,
                option_powershell_ranges,
            ):
                yield match.start(), pattern_index, match, confidence
            return
        pattern = _OPTION_COMMAND_HOST_PATTERNS.get(pattern, pattern)
        if pattern == _VARIABLE_SHELL_FLAG_PATTERN:
            for match in (
                _variable_shell_matches(content) if variable_matches is None else variable_matches
            ):
                yield match.start(), pattern_index, match, confidence
            return
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in TM1_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            yield match.start(), pattern_index, match, confidence

    def ordinary_candidates() -> Iterator[
        tuple[int, int, str, float, bool, int | None, int | None, str | None]
    ]:
        ordinary_iterators = (
            ordinary_matches(pattern_index, pattern, confidence)
            for pattern_index, (pattern, confidence) in enumerate(
                (TM1_PATTERNS if include_prose else TM1_CODE_PATTERNS)[
                    len(DIRECT_SHELL_TRUE_PATTERNS) :
                ]
            )
        )
        for _, _, match, confidence in heapq.merge(
            *ordinary_iterators,
            key=lambda candidate: (candidate[0], candidate[1]),
        ):
            yield (
                match.start(),
                match.end(),
                match.group(0),
                confidence,
                False,
                None,
                None,
                None,
            )

    destructive_iterators = [_destructive_command_candidates(content, check_runtime=check_runtime)]
    if shell_content is not None and shell_content != content:
        destructive_iterators.append(
            _destructive_command_candidates(shell_content, check_runtime=check_runtime)
        )

    yield from heapq.merge(
        direct_candidates(),
        ordinary_candidates(),
        *destructive_iterators,
        key=lambda candidate: candidate[0],
    )


# A projection represents shell argv. Natural-language and Python-only assignment
# patterns do not establish that an executable consumes security-sensitive flags.
_SHELL_ARGV_POLICIES = tuple(
    source
    for source, _ in (
        *TM1_CODE_PATTERNS,
        *TM2_CODE_PATTERNS,
        *(entry for entry in _TM3_SHELL_PATTERNS if entry not in TM3_PROSE_PATTERNS),
        *TM4_PATTERNS,
    )
    if source != _VARIABLE_SHELL_FLAG_PATTERN
)


@lru_cache(maxsize=1024)
def _matches_command_prefix(basename: str, pattern: str) -> bool:
    compiled = static_runner._timed_pattern(pattern, re.IGNORECASE | re.MULTILINE, True)
    try:
        match = compiled.search(basename + " ", partial=True, timeout=0.02)
        # Every regex can partially match the empty suffix. Require the match
        # to consume part of the executable itself.
        return match is not None and match.start() < len(basename)
    except TimeoutError:
        return True


def _policy_checks_command_arguments(basename: str, check_runtime: Callable[[], None]) -> bool:
    """Can extending this executable prefix complete an actual tool-misuse rule?"""
    if len(basename) > 128:
        return True
    for pattern in _SHELL_ARGV_POLICIES:
        check_runtime()
        if _matches_command_prefix(basename, pattern):
            return True
    return False


def _markdown_block_separator(line: str, check_runtime: Callable[[], None]) -> bool:
    """Recognize Setext underlines/thematic breaks with bounded, linear work."""
    line = line.strip(" \t")
    marker = line[:1]
    if marker not in {"=", "-", "*", "_"}:
        return False
    count = 0
    internal_gap = False
    for index, character in enumerate(line):
        if index % 256 == 0:
            check_runtime()
        if character == marker:
            count += 1
        elif character in " \t" and marker != "=":
            internal_gap = True
        else:
            return False
    return count >= (3 if internal_gap or marker in {"*", "_"} else 1)


# These source spellings contain literal alternatives, even though GFM
# treats their unescaped pipes as column separators. Never join rendered cells.
_TABLE_SOURCE_ALTERNATION = re.compile(
    r"(?<![`\\])`(?:(?:--[a-zA-Z0-9_-]+ +)?[a-zA-Z_][a-zA-Z0-9_*-]*"
    r"(?:\|[a-zA-Z_][a-zA-Z0-9_*-]*)+|\^<[a-zA-Z_][a-zA-Z0-9_]*>\(\\\.\|\$\))`(?!`)"
)


def _markdown_table_cells(
    line: str, start: int, check_runtime: Callable[[], None]
) -> list[tuple[int, int]]:
    """Locate GFM cells without copying content or changing source offsets."""
    end = len(line)
    while start < end and line[start] in " \t":
        if start % 256 == 0:
            check_runtime()
        start += 1
    while end > start and line[end - 1] in " \t":
        if end % 256 == 0:
            check_runtime()
        end -= 1
    if start == end:
        return []
    # Edge pipes are optional. In cmark-gfm a backslash immediately before a
    # pipe escapes it even when that backslash follows another backslash.
    if line[start] == "|":
        start += 1
    if line[end - 1] == "|" and (end == 1 or line[end - 2] != "\\"):
        end -= 1
    if start > end:
        return []
    cells: list[tuple[int, int]] = []
    cell_start = start
    for cursor in range(start, end):
        if (cursor - start) % 256 == 0:
            check_runtime()
        if line[cursor] == "|" and (cursor == start or line[cursor - 1] != "\\"):
            cells.append((cell_start, cursor))
            cell_start = cursor + 1
    cells.append((cell_start, end))
    return cells


def _markdown_table_delimiter_columns(
    line: str, minimum_indent: int, check_runtime: Callable[[], None]
) -> int | None:
    """Prove a compatible delimiter row under the existing container scope."""
    line = line.rstrip(LINE_BREAK_CHARS)
    prefix = 0
    column = 0
    while prefix < len(line) and line[prefix] in " \t":
        if prefix % 256 == 0:
            check_runtime()
        column += 4 - column % 4 if line[prefix] == "\t" else 1
        prefix += 1
    # Indentation belongs to the proven container, not the absolute column.
    if column < minimum_indent or column - minimum_indent >= 4 or prefix == len(line):
        return None
    if line[prefix] not in "|:-":
        return None
    # A new list item or a bare Setext/thematic underline takes precedence
    # over table recognition, including a pipe-bearing preceding header.
    if (
        line[prefix] == "-" and prefix + 1 < len(line) and line[prefix + 1] in " \t"
    ) or _markdown_block_separator(line, check_runtime):
        return None
    cells = _markdown_table_cells(line, prefix, check_runtime)
    if not cells:
        return None
    for start, end in cells:
        check_runtime()
        while start < end and line[start] in " \t":
            if start % 256 == 0:
                check_runtime()
            start += 1
        while end > start and line[end - 1] in " \t":
            if end % 256 == 0:
                check_runtime()
            end -= 1
        if start < end and line[start] == ":":
            start += 1
        hyphen_start = start
        while start < end and line[start] == "-":
            if (start - hyphen_start) % 256 == 0:
                check_runtime()
            start += 1
        if start == hyphen_start:
            return None
        if start < end and line[start] == ":":
            start += 1
        if start != end:
            return None
    return len(cells)


def _blank_line_local_paired_backticks(line: str) -> str:
    """Blank backtick runs on one line that pair as inline-code delimiters.

    Mirrors the equal-length, right-to-left pairing of the paragraph-scope
    inline-code masking: a backtick that demonstrably delimits inline code on
    its own line is Markdown syntax, never a shell substitution opener. Runs
    that could only pair across lines stay visible, keeping the prose check
    conservative, and escaped runs stay visible exactly as the masking does.
    """
    runs = [(match.start(), match.end()) for match in re.finditer(r"`+", line)]
    next_by_length: dict[int, int] = {}
    closing: dict[int, int] = {}
    for index in range(len(runs) - 1, -1, -1):
        length = runs[index][1] - runs[index][0]
        if length in next_by_length:
            closing[index] = next_by_length[length]
        next_by_length[length] = index
    chars = list(line)
    index = 0
    while index < len(runs):
        start, end = runs[index]
        escape_start = start
        while escape_start > 0 and line[escape_start - 1] == "\\":
            escape_start -= 1
        close_index = closing.get(index)
        if (start - escape_start) % 2 or close_index is None:
            index += 1
            continue
        close_start, close_end = runs[close_index]
        chars[start:end] = [" "] * (end - start)
        chars[close_start:close_end] = [" "] * (close_end - close_start)
        index = close_index + 1
    return "".join(chars)


# In a text sequence diagram the arrow meets the destination lifeline (>|).
# Require the whole row so shell operands and redirect targets stay visible.
_SEQUENCE_DIAGRAM_ARROW = re.compile(
    r"^(?:[ \t]*\|){2,}[ \t]+[A-Za-z][A-Za-z0-9_]*[ \t]+-{2,}(>)\|[ \t]*\r?$", re.M
)


# Restrict prose punctuation to complete, nonexecutable records. Code examples
# and neighboring command words still pass through the shell projection.
_MARKDOWN_CROSS_REFERENCE = re.compile(
    r"[A-Za-z][A-Za-z0-9 ,.:/-]*(?:->[ A-Za-z0-9,.:/-]+)*"
    r"[ \t](?P<open>\()[A-Za-z][A-Za-z0-9_-]*[ \t]+->[ \t]+see[ \t]+#?[0-9]+"
    r"(?P<close>\))[.!]?[ \t]*",
    re.ASCII,
)
_MARKDOWN_EXAMPLE_VALUE = r'`(?:"[A-Za-z0-9_./-]+"|[A-Za-z0-9_./-]+)`'
_MARKDOWN_EXAMPLE_CELL = re.compile(
    r"[ \t]*[A-Za-z][A-Za-z0-9_-]*[ \t]+(?P<open>\()e\.g\.[ \t]+"
    + _MARKDOWN_EXAMPLE_VALUE
    + r"(?:[ \t]*,[ \t]*"
    + _MARKDOWN_EXAMPLE_VALUE
    + r")*[ \t]*(?P<close>\))[.!]?[ \t]*"
)


_MAKE_SIMPLE_TARGET = re.compile(
    r"([a-zA-Z0-9_./-]+|\$\([A-Za-z_][A-Za-z0-9_]*\)|\$\{[A-Za-z_][A-Za-z0-9_]*\}):"
    r"(?![=:])"
)
_MAKE_RECIPE_VALUE = re.compile(
    r"\$\$[A-Za-z_][A-Za-z0-9_]*+|\$[@A-Za-z]|\$\([A-Za-z_][A-Za-z0-9_]*\)|"
    r"\$\{[A-Za-z_][A-Za-z0-9_]*\}"
)
_MAKE_ECHO_RECIPE = re.compile(
    rf'\t@?echo +"(?:[a-zA-Z0-9_./: -]++|{_MAKE_RECIPE_VALUE.pattern})+"'
    r" +>{1,2} +[a-zA-Z0-9_./-]+[ \t]*"
)
_MAKE_LITERAL_OVERRIDE = re.compile(
    r"override[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:=[ \t]*[A-Za-z0-9_./: -]*"
)
_MAKE_LITERAL_RULE = re.compile(r"[A-Za-z0-9_./-]+:[ \tA-Za-z0-9_./-]*")
_MAKE_LAYOUT_OVERRIDE = re.compile(
    r"^[ \t]*(?:(?:-?include|sinclude|define|load)\b|"
    r"override\b(?![ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*[:?+!]?=)|\.ONESHELL[ \t]*:)|"
    r"(?<!\w)(?:\.RECIPEPREFIX|\.SHELLFLAGS|SHELL)[ \t]*[:?+!]*=|\$[({]eval[ \t]",
    re.M,
)


def _make_literal_overrides(lines: list[str], check_runtime: Callable[[], None]) -> set[str]:
    """Prove forced literal values only in a complete, straight-line Make fragment."""
    names = set()
    for line in lines:
        check_runtime()
        raw = line.rstrip("\r\n")
        if not raw.strip() or raw.lstrip(" ").startswith("#"):
            continue
        if len(raw) > 1024:
            return set()
        if assigned := _MAKE_LITERAL_OVERRIDE.fullmatch(raw):
            names.add(assigned[1])
        elif not (_MAKE_LITERAL_RULE.fullmatch(raw) or _MAKE_ECHO_RECIPE.fullmatch(raw)):
            # Includes, conditional definitions, generated Make syntax and
            # target-specific bindings can change a value for this recipe.
            return set()
    return names


def _make_output_recipes(
    source: str, check_runtime: Callable[[], None]
) -> Iterator[tuple[int, int, StaticParserDiagnostic | None]]:
    """Separate the physical recipe line from substitutions which can change its shell syntax."""
    standard_layout = _MAKE_LAYOUT_OVERRIDE.search(source) is None
    lines = source.splitlines(keepends=True)
    fixed = _make_literal_overrides(lines, check_runtime) if "override" in source else set()
    offset = 0
    target = None
    continued = False
    for line in lines:
        check_runtime()
        raw = line.rstrip("\r\n")
        if raw.startswith("\t"):
            if target and not continued and len(raw) <= 1024 and _MAKE_ECHO_RECIPE.fullmatch(raw):
                diagnostic = None
                for ref in _MAKE_RECIPE_VALUE.finditer(raw):
                    # Make expands before shell parsing. A shell variable from
                    # $$NAME stays within the quotes; a Make variable may inject
                    # quote or command syntax even when its file default is literal.
                    if ref[0].startswith("$$") or (
                        ref[0] == "$@" and not target[1].startswith(("$", "."))
                    ):
                        continue
                    name = ref[0][2:-1] if ref[0][1] in "({" else ref[0][1:]
                    if name in fixed:
                        continue
                    diagnostic = StaticParserDiagnostic(
                        ParserCause.RUNTIME_DEPENDENT,
                        ParserCheck.COMMAND_STRING_RUNTIME,
                        offset + ref.start(),
                        offset + ref.end(),
                        ParserUncheckedScope.COMMAND_STRING,
                    )
                    break
                # Uncertain layout cannot establish where literal shell quotes
                # end. It also cannot prove a Make substitution stays data.
                if diagnostic is not None or standard_layout:
                    yield offset, offset + len(raw), diagnostic
        elif raw and not raw.startswith(("#", " ")):
            target = _MAKE_SIMPLE_TARGET.match(raw)
        continued = raw.endswith("\\")
        offset += len(line)


_WAVEFORM_AXIS = re.compile(r"^[ \t]*\|(?:[ \t]+\|){2,}[ \t]*\r?$", re.M)
_WAVEFORM_ROW = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*[ \t]+(?P<signal>[_`|]+)[ \t]*\r?$", re.M)
_DIRECTORY_TREE_NOTE = re.compile(
    r'^[ \t│]*(?:├──|└──) +[A-Za-z0-9_./<>-]+[ \t]+# (?P<note>[A-Za-z0-9 ,._<>\[\]…—`:"-]{1,256})\r?$',
    re.M,
)
_CONSOLE_PATH_ERROR = re.compile(
    r"^[a-zA-Z][a-zA-Z0-9_.-]*: (?:error|fatal): [a-zA-Z][a-zA-Z ]{1,80} "
    r"(?P<open>`)/[a-zA-Z0-9_./-]+(?P<close>')[.!]?[ \t]*\r?$",
    re.M,
)
_MARKDOWN_QUOTED_STATUS = re.compile(
    r'\*\*(?P<open>")[A-Z][A-Za-z ]{0,48}\([A-Za-z]+(?: [A-Za-z]+){0,3}\)(?P<close>")\*\*'
    r"(?= +(?:and|or) +)"
)
_MARKDOWN_HEADER_QUALIFIER = re.compile(
    r"[ \t]*[A-Z][a-zA-Z]+[ \t]+(?P<open>\()[A-Za-z]+(?: [A-Za-z]+){0,3}(?P<close>\))[ \t]*"
)
_MARKDOWN_QUOTE_LEAD = re.compile(
    r"(?:[A-Za-z][A-Za-z ,'-]*\b(?:and|for|says?|reads?|reports?)"
    r"|[-*] +`[A-Za-z][\w-]*`[ A-Za-z]+→)[ \t]+$"
)
_MARKDOWN_QUOTE_FIRST_LINE = re.compile(r'"[A-Za-z]+(?: [A-Za-z]+){1,16}$')
_MARKDOWN_QUOTE_LAST_LINE = re.compile(r'[ \t]*[A-Za-z]+(?: [A-Za-z]+){0,8}[.!?]?"')
_MARKDOWN_RECORD_MESSAGE = re.compile(
    r"(?:^`[A-Za-z][A-Za-z0-9_-]*` +→|\b(?:log|message|output) +(?:stops at|says|reads)) +"
    r'(?P<open>")(?=[A-Za-z]+ +)[A-Za-z][A-Za-z ,.;-]{1,120}(?P<close>")(?=[ .;,!?]|$)',
    re.I,
)


_OBJECT_FIELD = r"(?:[a-zA-Z_][a-zA-Z0-9_]*|<[a-zA-Z_][a-zA-Z0-9_]*>)"
_OBJECT_MEMBER = rf'"{_OBJECT_FIELD}" *: *(?:"{_OBJECT_FIELD}"|<[a-zA-Z_][a-zA-Z0-9_]*>)'
_OBJECT_TEMPLATE = re.compile(rf"\{{ *{_OBJECT_MEMBER}(?: *, *{_OBJECT_MEMBER})* *\}}")
_HTTP_JSON_RESPONSE_PREFIX = re.compile(
    r"\breturns?[ \t]+(?:true[ \t]+)?HTTP[ \t]+(`+)[1-5][0-9]{2}\1[ \t]+plus[ \t]+`+\Z"
)


def _documented_clause_start(content: str, start: int, end: int) -> bool:
    return (
        end - start <= 32
        and re.fullmatch(r"(?:command|builtin) +\(", content[start:end]) is not None
        and re.search(r"\bno line starts with[ \t\r\n]+`$", content[max(0, start - 60) : start])
        is not None
        and re.match(r"`[.](?:\s|$)", content[end : end + 4]) is not None
    )


def _documented_expansion_placeholder(content: str, start: int, end: int) -> bool:
    """Prove a displayed expansion placeholder from its enclosing explanatory phrase."""
    if end - start > 80 or not content.startswith("$(", start):
        return False
    before = content[max(0, start - 160) : start - 1].rpartition("\n")[2]
    after = content[end + 1 : end + 50]
    body = content[start:end]
    if body == "$()":
        return bool(
            re.search(r"\b(?:no|without) +$", before) and re.match(r", +`(?:&&|\|\|)`", after)
        )
    if body in {"$(...)", "$(…)"}:
        return bool(
            re.search(r"\bmake +expands? [a-z ]{0,20}$", before, re.I)
            and re.match(r" +expressions?\b", after, re.I)
            or re.search(
                r"\bon stdout,? +for[ \t]*(?:\r?\n[ \t]{0,3})?$",
                content[max(0, start - 55) : start - 1],
                re.I,
            )
            and re.match(r",? +and +(?:its|the) +[a-z]+ +on +stderr\b", after, re.I)
        )
    return bool(
        re.fullmatch(r"\$\(\([A-Za-z_][A-Za-z0-9_]* *[+-] *[0-9]+\)\)", body)
        and re.search(r"\b(?:rejects|does not support) shell arithmetic:", before, re.I)
        and before.endswith(" instead of ")
        and re.match(r"[.!?](?:\s|$)", after)
    )


_DOCUMENTED_PATH_LOOKUP = re.compile(
    r"\$\(([a-zA-Z_][a-zA-Z0-9_]*) +([a-zA-Z_][a-zA-Z0-9_.-]*)\)(?:/[a-zA-Z0-9_.-]+)*"
)


def _documented_path_lookup(content: str, start: int, end: int) -> bool:
    """Recognize a directory lookup explicitly offered as a reference path."""
    if end - start > 160 or not content.startswith("$(", start):
        return False
    if not _DOCUMENTED_PATH_LOOKUP.fullmatch(content, start, end):
        return False
    before = content[max(0, start - 190) : start - 1].rpartition("\n")[2]
    after = content[end + 1 : end + 170]
    # The adjacent path is the comparison or example that establishes the
    # lookup's result as data. An isolated substitution can select a command.
    return bool(
        re.search(
            r"(?:path|directory|experimental): +`\$[A-Z_][A-Z0-9_]*(?:/[a-zA-Z0-9_./-]+)+` +\([a-zA-Z0-9_-]+\) +or +$",
            before,
            re.I,
        )
        and re.match(r" +\([a-zA-Z0-9_-]+\)[.,;]", after)
        or re.search(r"; +[a-zA-Z0-9_-]+: +$", before)
        and re.match(r" +\(e\.g\. +`/[a-zA-Z0-9_./-]+`", after)
        or re.search(r"\(e\.g\. +`/[a-zA-Z0-9_./-]+`, +source +`[a-zA-Z0-9_./-]+`\), +$", before)
        and re.match(r"; +(?:old|previous) +`\$[A-Z_]", after, re.I)
        or "/" in content[start:end]
        and re.search(r"\breleased +[a-zA-Z0-9_-]+ +or +the +experimental +$", before, re.I)
        and re.match(r", +`--[a-zA-Z0-9_-]+`", after)
    )


_MARKDOWN_TEXT_FORMAT_LIST = re.compile(
    r"\*\*Text:\*\*[ \t]+`\*\*[A-Za-z]+\*\*`,[ \t]+`\*[A-Za-z]+\*`,"
    r"[ \t]+`~~[A-Za-z]+~~`,[ \t]+",
    re.I,
)
_MARKDOWN_INLINE_CODE_LABEL = re.compile(r"- `[A-Za-z][A-Za-z0-9_-]*` [A-Za-z]+ → inline code \(")
_MARKDOWN_FENCE_TABLE_CELL = re.compile(r"(?:\A|\n) {0,3}\|[ \t]*`+\Z")
_MARKDOWN_WIKI_CODE_EQUIVALENT = re.compile(
    r"`+[ \t]*\|[ \t]*`\{code\}\.\.\.\{code\}`[ \t]*\|[ \t]*\r?(?:\n|\Z)"
)


def _markdown_syntax_example(content: str, start: int, end: int) -> bool:
    """Identify Markdown syntax demonstrated inside a paired code span."""
    if end - start > 80:
        return False
    body = content[start:end]
    fence_placeholder = re.fullmatch(r" (`{3,})code\1 ", body) is not None
    if fence_placeholder and _MARKDOWN_FENCE_TABLE_CELL.search(content, max(0, start - 32), start):
        # The adjacent wiki-format cell establishes what the backticks show.
        # Limit the proof to the complete two-cell formatting example.
        line_end = content.find("\n", end, end + 64)
        if line_end >= 0 or len(content) - end < 64:
            if _MARKDOWN_WIKI_CODE_EQUIVALENT.fullmatch(
                content, end, line_end + 1 if line_end >= 0 else len(content)
            ):
                return True
    if content[start - 2 : start] != "``" or content[end : end + 2] != "``":
        return False
    if re.fullmatch(r" +`{3,} +", body):
        return True
    if fence_placeholder:
        # The placeholder alone can resemble a command. Require prose that
        # explicitly describes its inline Markdown rendering.
        return bool(
            re.search(r"\binline[ \t]+`{2,}$", content[max(0, start - 40) : start], re.I)
            and re.match(r"`{2,}[ \t]+on one line is not a fence\b", content[end : end + 60], re.I)
        )
    if re.fullmatch(r" `{3,6}[A-Za-z][A-Za-z0-9_-]* ", body):
        return bool(
            re.search(r"(?:^|\n)[ \t]*[-*+] +$", content[max(0, start - 30) : start - 2])
            and re.match(r" +(?:blocks|fences) +(?:→|are|denote)\s", content[end + 2 : end + 52])
        )
    inline_code = body == " `inline code` "
    if inline_code or re.fullmatch(r" `[A-Za-z][A-Za-z0-9_-]*: \.\.\.` ", body):
        # A format list or rendering note supplies the literal display role.
        # Require the whole line prefix, with no shell expression before it.
        line_start = content.rfind("\n", max(0, start - 100), start - 2) + 1
        if start - line_start > 100:
            return False
        prefix = content[line_start : start - 2]
        if inline_code:
            return bool(
                _MARKDOWN_TEXT_FORMAT_LIST.fullmatch(prefix) and content.startswith("``, ", end)
            )
        return bool(
            _MARKDOWN_INLINE_CODE_LABEL.fullmatch(prefix) and content.startswith("``) ", end)
        )
    match = re.fullmatch(r" `([A-Za-z][A-Za-z0-9_-]*)` ", body)
    if match is None:
        return False
    # A rendered equivalent or a list of inline markup forms establishes the
    # display role. Bare double-delimited shell snippets still execute.
    after = content[end + 2 : end + 125]
    before = content[max(0, start - 100) : start - 2]
    return bool(
        re.match(r"[ \t]*→[ \t]*`<code>" + re.escape(match[1]) + r"</code>`", after)
        or re.search(r"\binline +`\*\*[A-Za-z]+\*\*`, +`\*[A-Za-z]+\*`, +$", before)
        and re.match(r"[,.;]", after)
    )


def _markdown_shell_text(
    content: str,
    check_runtime: Callable[[], None],
    *,
    complete_context: bool = True,
    word_apostrophes: bool = False,
    directory_tree_markers: bool = False,
    fence_boundaries: list[int] | None = None,
    fence_regions: list[tuple[int, int, str]] | None = None,
    inline_regions: list[tuple[int, int]] | None = None,
    shell_fence_ranges: list[tuple[int, int]] | None = None,
    hardware_apostrophe_ambiguity: list[bool] | None = None,
    hardware_apostrophe_locations: list[tuple[int, int]] | None = None,
    powershell_blocks: list[tuple[int, int]] | None = None,
    inline_code_ranges: list[tuple[int, int]] | None = None,
    inline_possessive_apostrophes: set[int] | None = None,
    overflow_row: list[tuple[int, int, int, int]] | None = None,
    unrendered_code: list[tuple[int, int]] | None = None,
    nested_markdown: bool = True,
    literal_label_positions: set[int] | None = None,
    table_header_ranges: list[tuple[int, int]] | None = None,
    markdown_examples: bool = False,
) -> str:
    """Mask Markdown delimiters while retaining code and exact source offsets.

    Inline code delimiters are not legacy shell substitutions. Fenced and
    indented code stays literal; longer inline delimiters preserve backticks
    inside their bodies. Pair equal-length runs in linear time.
    ``word_apostrophes`` selects the prose reading, which also masks the
    possessives and contractions of plain prose lines.
    ``fence_boundaries`` receives structural opening and closing marker offsets;
    inline-code delimiters do not establish a fence boundary.
    ``fence_regions`` receives body bounds and language labels, including
    unlabelled and unclosed fences, for host-language option matching.
    ``inline_regions`` receives proven inline-code body bounds, whose physical
    newlines fold into spaces rather than ending a command.
    ``shell_fence_ranges`` receives closed, explicitly labelled shell bodies
    whose quote ownership can be checked independently of surrounding prose.
    ``markdown_examples`` projects closed column-zero md/markdown examples
    once, replacing their container region with the child's exact native roles.
    """
    output = list(content)
    prose_apostrophes: set[int] = set()
    inline_possessives: set[int] = set()
    runs: list[tuple[int, int]] = []
    closed_fences: list[tuple[int, int]] = []
    inline_messages: dict[int, int] = {}
    list_marker = re.compile(r"(?:[-+*]|[0-9]{1,9}[.)])(?=[ \t])")
    backtick_runs = re.compile(r"`+")

    def project_markdown_example(start: int, end: int) -> None:
        # Closed root bodies are disjoint; the child cannot recurse again.
        check_runtime()
        collectors = {
            "fence_boundaries": fence_boundaries,
            "fence_regions": fence_regions,
            "inline_regions": inline_regions,
            "shell_fence_ranges": shell_fence_ranges,
            "hardware_apostrophe_locations": hardware_apostrophe_locations,
            "powershell_blocks": powershell_blocks,
            "inline_code_ranges": inline_code_ranges,
            "table_header_ranges": table_header_ranges,
            "overflow_row": overflow_row,
            "unrendered_code": unrendered_code,
        }
        children = {name: [] for name, target in collectors.items() if target is not None}
        child_possessives: set[int] | None = (
            set() if inline_possessive_apostrophes is not None else None
        )
        child_ambiguity = [False] if hardware_apostrophe_ambiguity is not None else None
        child_labels: set[int] | None = set() if literal_label_positions is not None else None
        projected = _markdown_shell_text(
            content[start:end],
            check_runtime,
            complete_context=True,
            word_apostrophes=word_apostrophes,
            inline_possessive_apostrophes=child_possessives,
            hardware_apostrophe_ambiguity=child_ambiguity,
            directory_tree_markers=directory_tree_markers,
            literal_label_positions=child_labels,
            nested_markdown=False,
            markdown_examples=False,
            **children,
        )
        check_runtime()
        assert len(projected) == end - start
        output[start:end] = projected
        for name, rows in children.items():
            target = collectors[name]
            assert target is not None
            for row in rows:
                check_runtime()
                if name == "fence_boundaries":
                    target.append(start + row)
                elif name == "fence_regions":
                    target.append((start + row[0], start + row[1], row[2]))
                elif name == "overflow_row":
                    target.append(tuple(start + position for position in row))
                else:
                    target.append((start + row[0], start + row[1]))
        if child_labels is not None:
            assert literal_label_positions is not None
            for offset in child_labels:
                check_runtime()
                literal_label_positions.add(start + offset)
        if child_possessives is not None:
            assert inline_possessive_apostrophes is not None
            for offset in child_possessives:
                check_runtime()
                inline_possessive_apostrophes.add(start + offset)
        if child_ambiguity is not None and child_ambiguity[0]:
            assert hardware_apostrophe_ambiguity is not None
            hardware_apostrophe_ambiguity[0] = True

    def complete_inline_code_pairs(
        source: str,
        delimiter_runs: list[tuple[int, int]],
    ) -> list[tuple[tuple[int, int], tuple[int, int]]]:
        next_by_length: dict[int, int] = {}
        closing: dict[int, int] = {}
        for index in range(len(delimiter_runs) - 1, -1, -1):
            check_runtime()
            start, end = delimiter_runs[index]
            length = end - start
            if length in next_by_length:
                closing[index] = next_by_length[length]
            next_by_length[length] = index

        pairs: list[tuple[tuple[int, int], tuple[int, int]]] = []
        index = 0
        while index < len(delimiter_runs):
            check_runtime()
            start, end = delimiter_runs[index]
            escape_start = start
            while escape_start > 0 and source[escape_start - 1] == "\\":
                escape_start -= 1
            close_index = closing.get(index)
            if (start - escape_start) % 2 or close_index is None:
                index += 1
                continue
            close_start, close_end = delimiter_runs[close_index]
            pairs.append(((start, end), (close_start, close_end)))
            index = close_index + 1
        return pairs

    def mask_inline_delimiters(*, only_complete: bool = False) -> None:
        if not complete_context:
            runs.clear()
            return
        pairs = complete_inline_code_pairs(content, runs)
        if only_complete:
            pair_index = 0
            for start, end in runs:
                check_runtime()
                while pair_index < len(pairs) and pairs[pair_index][1][1] <= start:
                    pair_index += 1
                if pair_index < len(pairs) and (
                    pairs[pair_index][0][0] <= start < end <= pairs[pair_index][1][1]
                ):
                    continue
                escape_start = start
                while escape_start > 0 and content[escape_start - 1] == "\\":
                    escape_start -= 1
                if (start - escape_start) % 2 == 0:
                    return
        for (start, end), (close_start, close_end) in pairs:
            if (
                close_start - end <= 1024
                and content.startswith(("Error: ", "Warning: ", "Fatal: "), end)
                and not re.search(
                    r"[;`$\\|<>&\r\n]|\b(?:eval|(?:ba)?sh)\b", content[end:close_start]
                )
            ):
                inline_messages[end] = close_start
            if inline_regions is not None:
                inline_regions.append((end, close_start))
            output[start:end] = " " * (end - start)
            output[close_start:close_end] = " " * (close_end - close_start)
            if _documented_clause_start(content, end, close_start):
                output[close_start - 1] = " "
            if (
                content.startswith("{", end)
                and close_start - end <= 512
                and _OBJECT_TEMPLATE.fullmatch(content, end, close_start)
                and (
                    re.search(r"\b(?:as|example:) +`$", content[max(0, end - 20) : end])
                    or _HTTP_JSON_RESPONSE_PREFIX.search(content, max(0, end - 64), end)
                )
            ):
                # These rigid data templates have identifier keys and values
                # only. Braces and matching quotes carry no shell state.
                for mark in range(end, close_start):
                    if content[mark] in '"{}<>':
                        output[mark] = " "
            if _markdown_syntax_example(content, end, close_start):
                for mark in range(end, close_start):
                    if content[mark] == "`":
                        output[mark] = " "
            if inline_code_ranges is not None:
                inline_code_ranges.append((end, close_start))
            if (
                inline_possessive_apostrophes is not None
                and content[close_end : close_end + 2].casefold() == "'s"
                and (
                    close_end + 2 == len(content)
                    or re.match(r"[\w'/]", content[close_end + 2]) is None
                )
            ):
                prose_apostrophes.add(close_end)
                inline_possessives.add(close_end)
            if (
                literal_label_positions is not None
                and close_start - end <= 128
                and _markdown_backtick_label(content, end, close_start)
            ):
                # This character spells a documented key or HDL macro. Keep the raw bytes in the
                # command-string, operand and finding readers.
                literal_label_positions.add(end + 1)
        runs.clear()

    def prose_without_complete_inline_code(
        text: str,
        source_start: int,
        *,
        list_marker_owns_initial_command: bool,
    ) -> tuple[str, bool]:
        """Blank complete same-line spans and retain their runtime-command guard."""
        line_runs = [(match.start(), match.end()) for match in backtick_runs.finditer(text)]
        projected = list(text)
        protects_runtime_command = False

        def starts_additional_clause(source: str) -> bool:
            return any(
                clause_start > 0 and source[clause_start - 1] in ";|&\n"
                for clause_start in _shell_clause_starts(source, check_runtime)
            )

        for (start, end), (close_start, close_end) in complete_inline_code_pairs(text, line_runs):
            body = text[end:close_start]
            remainder_start = source_start + start
            evidence_end = remainder_start + _ROOT_GLOB_COMMAND_CHARS
            list_marker_owns_span_command = (
                list_marker_owns_initial_command
                and not starts_additional_clause(text[:start])
                and not starts_additional_clause(body)
            )
            if (
                # A clipped window cannot prove that operands are absent.
                (
                    evidence_end < len(content)
                    or _may_have_destructive_outer_operands(content[remainder_start:evidence_end])
                )
                and (
                    _MARKDOWN_PROSE_SHELL_SYNTAX_RE.search(body) is not None
                    or next(_destructive_command_words(body), None) is not None
                )
                and not list_marker_owns_span_command
            ):
                protects_runtime_command = True
            projected[start:close_end] = " " * (close_end - start)
        return "".join(projected), protects_runtime_command

    # This is a conservative projection, not a general Markdown renderer.
    # Container/HTML bodies with uncertain inline ownership remain literal.
    fence: tuple[str, int, int, str] | None = None
    fence_body_start = 0
    markdown_example_root = False
    fence_literal_apostrophes: list[int] = []
    fence_literal_ownership = True
    fence_has_literal_apostrophe = False
    fence_has_nonliteral_apostrophe = False
    # A shell heredoc may own an apparent display fence and expand its markers.
    tree_fences_allowed = directory_tree_markers and complete_context and "<<" not in content
    tree_fence_start: int | None = None
    shell_fence_start: int | None = None
    quoted_block = False
    in_html = False
    html_end: re.Pattern[str] | None = None
    paragraph_open = False
    paragraph_in_list = False
    paragraph_list_indent = 0
    list_content_indents: list[int] = []
    table_columns: int | None = None
    regex_columns: set[int] = set()
    table_minimum_indent = 0
    table_delimiter_line = -1
    header_start = header_end = 0
    offset = 0
    lines = content.splitlines(keepends=True)
    for line_index, line in enumerate(lines):
        check_runtime()
        stripped = line.rstrip(LINE_BREAK_CHARS)
        leading = stripped.lstrip(" \t")
        indentation = len(stripped[: len(stripped) - len(leading)].expandtabs(4))
        # List containers survive blank lines and restore their enclosing
        # context after a nested item. Literal fence/HTML/quote bodies cannot
        # establish or discard list ownership.
        list_context = fence is None and not in_html and not quoted_block
        list_index = bisect_right(list_content_indents, indentation)
        list_base = list_content_indents[list_index - 1] if list_index else 0
        # Interpret list padding in columns, preserving the original offsets.
        # More than four columns after a marker can introduce indented code.
        prefix = len(stripped) - len(leading)
        column = indentation
        list_indented = False
        has_list_marker = False
        # The first marker is the shell word that owns the command position.
        # ``*`` is a glob, not an inert word, so it never owns it.
        first_marker_is_glob = False
        list_markers = 0
        new_list_indents: list[int] = []
        if 0 <= indentation - list_base < 4:
            while marker := list_marker.match(stripped, prefix):
                check_runtime()
                if (
                    not has_list_marker
                    and paragraph_open
                    and not paragraph_in_list
                    and marker[0][0].isdigit()
                    and int(marker[0][:-1]) != 1
                ):
                    # Only a list starting at 1 can interrupt a paragraph.
                    # Other numbers may be literal text within an inline span.
                    break
                if not has_list_marker:
                    first_marker_is_glob = marker[0][0] == "*"
                has_list_marker = True
                list_markers += 1
                column += marker.end() - prefix
                prefix = marker.end()
                padding_start = column
                while prefix < len(stripped) and stripped[prefix] in " \t":
                    check_runtime()
                    column += 4 - column % 4 if stripped[prefix] == "\t" else 1
                    prefix += 1
                if column - padding_start > 4:
                    list_indented = True
                    break
                new_list_indents.append(column)
            leading = stripped[prefix:]
        quote_start = indentation < 4 and leading.startswith(">")
        heading = indentation < 4 and re.match(r"#{1,6}(?:[ \t]|$)", leading) is not None
        separator = indentation < 4 and _markdown_block_separator(stripped, check_runtime)
        setext_only = separator and (leading.startswith("=") or leading.rstrip(" \t") == "--")
        empty_list_item = (
            not paragraph_open and re.fullmatch(r"(?:[-+*]|[0-9]{1,9}[.)])", leading) is not None
        )
        if table_columns is not None and setext_only:
            # A table row has no paragraph for a Setext underline to close.
            # Single '-' still starts an empty item; '---' remains thematic.
            separator = False
        html_open, terminator = markdown_html_block(leading, paragraph_open=paragraph_open)
        lazy_list_paragraph = (
            paragraph_open
            and paragraph_in_list
            and not (has_list_marker or quote_start or heading or separator or html_open)
            and MARKDOWN_FENCE_OPEN.fullmatch(leading) is None
        )
        if list_context and leading and not lazy_list_paragraph:
            del list_content_indents[list_index:]
        if list_context and not quote_start and not html_open:
            list_content_indents.extend(new_list_indents)
        list_content_indent = list_content_indents[-1] if list_content_indents else None
        list_fence = (
            list_content_indent is not None
            and table_columns is None
            and (paragraph_in_list or line_index > 0 and not lines[line_index - 1].strip())
            and not has_list_marker
            and 0 <= indentation - list_content_indent <= 3
            and MARKDOWN_FENCE_OPEN.fullmatch(leading) is not None
        )
        nested_fence_opening = (
            MARKDOWN_FENCE_OPEN.fullmatch(stripped[prefix:]) if list_fence else None
        )
        continuing_paragraph = False
        if table_columns is not None and (
            in_html
            or fence is not None
            or quote_start
            or quoted_block
            or html_open
            or not leading
            or indentation >= 4
            or indentation < table_minimum_indent
            or list_indented
            or has_list_marker
            or empty_list_item
            or heading
            or separator
        ):
            table_columns = None
        if fence is not None and leading and indentation < fence[2]:
            # A fenced block inside a list ends when its list container ends.
            # Process this dedented line again as Markdown, rather than letting
            # a prose apostrophe open a shell quote inside the preceding fence.
            if fence_boundaries is not None:
                fence_boundaries.append(offset)
            if fence_regions is not None:
                fence_regions.append((fence_body_start, offset, fence[3]))
            if (
                powershell_blocks is not None
                and complete_context
                and fence[3] in {"powershell", "pwsh", "ps1"}
            ):
                powershell_blocks.append((fence_body_start, offset))
            fence = None
        if in_html:
            mask_inline_delimiters()
            if (html_end and html_end.search(leading)) or (html_end is None and not leading):
                in_html = False
        elif fence is not None:
            fence_body = stripped.lstrip(" \t")
            closing_fence = MARKDOWN_FENCE_CLOSE.fullmatch(fence_body)
            if (
                closing_fence
                and 0 <= indentation - fence[2] <= 3
                and closing_fence[1][0] == fence[0]
                and len(closing_fence[1]) >= fence[1]
            ):
                if tree_fence_start == fence_body_start:
                    prose_apostrophes.update(
                        _directory_tree_elbows(content, fence_body_start, offset, check_runtime)
                    )
                tree_fence_start = None
                if markdown_example_root:
                    project_markdown_example(fence_body_start, offset)
                begin, end = closing_fence.span(1)
                body_start = offset + len(stripped) - len(fence_body)
                output[body_start + begin : body_start + end] = " " * (end - begin)
                if fence_boundaries is not None:
                    fence_boundaries.append(body_start + begin)
                if fence_regions is not None and not markdown_example_root:
                    fence_regions.append((fence_body_start, offset, fence[3]))
                if (
                    powershell_blocks is not None
                    and complete_context
                    and fence[3] in {"powershell", "pwsh", "ps1"}
                ):
                    powershell_blocks.append((fence_body_start, offset))
                closed_fences.append((fence_body_start, offset))
                checklist = (
                    complete_context
                    and not fence[3]
                    and content.startswith("[ ] ", fence_body_start)
                    and all(
                        line.startswith(("[ ] ", "[x] ", "[X] "))
                        for line in content[fence_body_start:offset].splitlines()
                    )
                )
                if (
                    complete_context
                    and nested_markdown
                    and not markdown_example_root
                    and (checklist or fence[3] in {"markdown", "md"})
                ):
                    # Only project delimiter pairs that the child Markdown
                    # document actually owns. A second nested fence remains
                    # literal, and all command strings in the outer source
                    # continue through their normal checks.
                    section = content[fence_body_start:offset]
                    child_ranges: list[tuple[int, int]] = []
                    child_markers: list[int] = []
                    child_view = _markdown_shell_text(
                        section,
                        check_runtime,
                        inline_code_ranges=child_ranges,
                        fence_boundaries=child_markers,
                        nested_markdown=False,
                    )
                    # A child fence opener remains Markdown punctuation even
                    # when its code runs to the end of the displayed document.
                    # Only project actual native marks; keep all code bytes.
                    for begin in child_markers:
                        mark = begin
                        while (
                            mark < len(section)
                            and section[mark] in "`~"
                            and child_view[mark] == " "
                        ):
                            output[fence_body_start + mark] = " "
                            mark += 1
                    for inner_start, inner_end in child_ranges:
                        check_runtime()
                        start, end = fence_body_start + inner_start, fence_body_start + inner_end
                        if inline_code_ranges is not None:
                            inline_code_ranges.append((start, end))
                        if inner_end - inner_start > 128:
                            continue
                        label = re.sub(
                            r"<[A-Za-z][A-Za-z0-9_.: ,/-]*>",
                            "FIELD",
                            section[inner_start:inner_end],
                        )
                        if not re.fullmatch(r"[—A-Za-z0-9][A-Za-z0-9_./: (),!…—\[\]-]*", label):
                            continue
                        # Restrict this projection to single delimiters. Other
                        # widths may themselves demonstrate inline markup.
                        if content[start - 2 : start] == "``" or content[end : end + 2] == "``":
                            continue
                        output[start - 1] = output[end] = " "
                        if inline_regions is not None:
                            inline_regions.append((start, end))
                if complete_context and fence[3] in {"", "text", "plaintext", "console"}:
                    # A complete, tool-prefixed error line quotes the path
                    # printed by the program, including traditional GNU quotes.
                    if _WAVEFORM_AXIS.search(content, fence_body_start, offset):
                        for waveform in _WAVEFORM_ROW.finditer(content, fence_body_start, offset):
                            check_runtime()
                            signal = waveform["signal"]
                            if "_" in signal and "``" in signal and signal.count("|") >= 2:
                                lo, hi = waveform.span("signal")
                                output[lo:hi] = signal.replace("`", "_")
                    for row in _DIRECTORY_TREE_NOTE.finditer(content, fence_body_start, offset):
                        check_runtime()
                        for token in re.finditer(
                            r'"<[A-Za-z_][a-zA-Z0-9_]*>"|`[A-Za-z_][a-zA-Z0-9_]*`', row["note"]
                        ):
                            pos = row.start("note") + token.start()
                            for ch in range(len(token[0])):
                                if token[0][ch] in '"<>`':
                                    output[pos + ch] = " "
                    for message in _CONSOLE_PATH_ERROR.finditer(content, fence_body_start, offset):
                        check_runtime()
                        output[message.start("open")] = output[message.start("close")] = " "
                if complete_context and fence[3] == "text":
                    for arrow in _SEQUENCE_DIAGRAM_ARROW.finditer(
                        content, fence_body_start, offset
                    ):
                        check_runtime()
                        output[arrow.start(1)] = " "
                if (
                    complete_context
                    and fence[3] in {"yaml", "yml"}
                    and shell_fence_ranges is not None
                ):
                    section = content[fence_body_start:offset]
                    parsed = yaml_source_spans(section, check_runtime)
                    if parsed is not None:
                        for scalar in parsed.scalars:
                            check_runtime()
                            if (
                                scalar.style is None
                                and scalar.value.startswith('echo "')
                                and scalar.value.endswith('"')
                                and "\n" not in scalar.value
                                and section[scalar.start : scalar.end] == scalar.value
                            ):
                                shell_fence_ranges.append(
                                    (fence_body_start + scalar.start, fence_body_start + scalar.end)
                                )
                if (
                    complete_context
                    and fence[3] in {"make", "makefile", "gmake"}
                    and shell_fence_ranges is not None
                ):
                    shell_fence_ranges.extend(
                        (fence_body_start + lo, fence_body_start + hi)
                        for lo, hi, diagnostic in _make_output_recipes(
                            content[fence_body_start:offset], check_runtime
                        )
                        if diagnostic is None
                    )
                if shell_fence_start is not None and shell_fence_ranges is not None:
                    shell_fence_ranges.append((shell_fence_start, offset))
                shell_fence_start = None
                fence = None
                markdown_example_root = False
                fence_literal_apostrophes.clear()
                fence_literal_ownership = True
                fence_has_literal_apostrophe = False
                fence_has_nonliteral_apostrophe = False
            elif fence[3] in {"tcl", "verilog", "systemverilog", "sv", "svh"}:
                # Sized hardware literals use an apostrophe as a base marker,
                # not a shell quote. Unsized forms are owned only in an HDL
                # expression context; a fence label alone cannot prove that
                # an apostrophe inside embedded shell text is a literal.
                literal_apostrophes: set[int] = set()
                for literal in re.finditer(
                    r"(?<![A-Za-z0-9_])(?:[0-9]+(?P<sized>')[sS]?[bBoOdDhH]"
                    r"[0-9a-fA-F_xXzZ?]+|(?P<unsized>')[01xXzZ])(?![A-Za-z0-9_])",
                    stripped,
                ):
                    if literal["unsized"]:
                        prefix = stripped[: literal.start()].rstrip(" \t")
                        if (
                            fence[3] == "tcl"
                            or not prefix
                            or prefix[-1] not in "=(:,{[!~&|?+-*/%"
                            or stripped[literal.end() :].startswith("'")
                        ):
                            continue
                    literal_apostrophes.add(
                        literal.start("sized" if literal["sized"] else "unsized")
                    )
                has_nonliteral_apostrophe = any(
                    character == "'" and index not in literal_apostrophes
                    for index, character in enumerate(stripped)
                )
                fence_has_literal_apostrophe = fence_has_literal_apostrophe or bool(
                    literal_apostrophes
                )
                fence_has_nonliteral_apostrophe = (
                    fence_has_nonliteral_apostrophe or has_nonliteral_apostrophe
                )
                if (
                    hardware_apostrophe_ambiguity is not None
                    and fence_has_literal_apostrophe
                    and fence_has_nonliteral_apostrophe
                ):
                    hardware_apostrophe_ambiguity[0] = True
                    if (
                        hardware_apostrophe_locations is not None
                        and not hardware_apostrophe_locations
                    ):
                        hardware_apostrophe_locations.append((offset, offset + len(line)))
                if has_nonliteral_apostrophe:
                    for apostrophe in fence_literal_apostrophes:
                        output[apostrophe] = "'"
                    fence_literal_apostrophes.clear()
                    fence_literal_ownership = False
                elif fence_literal_ownership:
                    for apostrophe in literal_apostrophes:
                        absolute_apostrophe = offset + apostrophe
                        output[absolute_apostrophe] = " "
                        fence_literal_apostrophes.append(absolute_apostrophe)
        elif quote_start or quoted_block:
            mask_inline_delimiters()
            quoted_block = bool(leading)
        elif html_open:
            mask_inline_delimiters()
            html_end = terminator
            in_html = html_end is None or html_end.search(leading) is None
        elif nested_fence_opening:
            mask_inline_delimiters()
            begin, end = nested_fence_opening.span(1)
            if fence_boundaries is not None:
                fence_boundaries.append(offset + prefix + begin)
            info = stripped[prefix + end :].strip()
            fence = (
                nested_fence_opening[1][0],
                len(nested_fence_opening[1]),
                list_content_indent,
                info.split(maxsplit=1)[0].casefold() if info else "",
            )
            fence_body_start = offset + len(line)
            markdown_example_root = False
            fence_literal_apostrophes.clear()
            fence_literal_ownership = True
            fence_has_literal_apostrophe = False
            fence_has_nonliteral_apostrophe = False
            output[offset + prefix + begin : offset + prefix + end] = " " * (end - begin)
        elif (
            not leading
            or list_indented
            or indentation >= 4
            and not (
                has_list_marker
                or paragraph_in_list
                and 0 <= indentation - paragraph_list_indent <= 3
                # A continuation uses the proven content margin. A nested
                # marker or a new block needs its own container proof.
                and list_marker.match(leading) is None
                and not leading.startswith((">", "|"))
                and re.match(r"#{1,6}(?:[ \t]|$)", leading) is None
                and not _markdown_block_separator(leading, check_runtime)
                and table_columns is None
                and not (
                    line_index + 1 < len(lines)
                    and (
                        columns := _markdown_table_delimiter_columns(
                            lines[line_index + 1], paragraph_list_indent, check_runtime
                        )
                    )
                    is not None
                    and len(_markdown_table_cells(stripped, prefix, check_runtime)) == columns
                )
            )
        ):
            mask_inline_delimiters()
        else:
            # Inline code may continue within a paragraph/list item, but cannot
            # pair with delimiters in a new item, heading, or following block.
            if has_list_marker or heading or separator:
                mask_inline_delimiters()
            # The body after any list markers can begin a fenced block.
            opening = MARKDOWN_FENCE_OPEN.fullmatch(stripped[prefix:])
            if opening:
                mask_inline_delimiters()
                begin, end = opening.span(1)
                if fence_boundaries is not None:
                    fence_boundaries.append(offset + prefix + begin)
                info = stripped[prefix + end :].strip()
                language = info.split(maxsplit=1)[0].casefold() if info else ""
                fence = (
                    opening[1][0],
                    len(opening[1]),
                    column if has_list_marker else 0,
                    language,
                )
                markdown_example_root = (
                    markdown_examples
                    and complete_context
                    and indentation == 0
                    and prefix == 0
                    and not has_list_marker
                    and not paragraph_in_list
                    and info in {"md", "markdown"}
                )
                fence_body_start = offset + len(line)
                fence_literal_apostrophes.clear()
                fence_literal_ownership = True
                fence_has_literal_apostrophe = False
                fence_has_nonliteral_apostrophe = False
                output[offset + prefix + begin : offset + prefix + end] = " " * (end - begin)
                if (
                    tree_fences_allowed
                    and not content[max(0, offset - 3) : offset].rstrip("\r\n").endswith("\\")
                    and not has_list_marker
                    and not paragraph_in_list
                    and info == "text"
                ):
                    tree_fence_start = fence_body_start
                if (
                    complete_context
                    and shell_fence_ranges is not None
                    and not has_list_marker
                    and not paragraph_in_list
                    and stripped[prefix + end :].strip() in {"bash", "sh", "shell"}
                ):
                    shell_fence_start = offset + len(line)
            else:
                minimum_indent = (
                    column if has_list_marker else paragraph_list_indent if paragraph_in_list else 0
                )
                if (
                    table_columns is None
                    and not heading
                    and not empty_list_item
                    and (not separator or setext_only and not paragraph_open)
                    and list_markers <= 1
                    and (has_list_marker or indentation >= minimum_indent)
                    and line_index + 1 < len(lines)
                ):
                    columns = _markdown_table_delimiter_columns(
                        lines[line_index + 1], minimum_indent, check_runtime
                    )
                    if (
                        columns is not None
                        and len(_markdown_table_cells(stripped, prefix, check_runtime)) == columns
                    ):
                        # Establish the header boundary before pairing any
                        # opener from the preceding paragraph with this row.
                        mask_inline_delimiters()
                        # A Setext-looking line at a fresh block boundary is
                        # a header only after the next row proves that role.
                        separator = False
                        table_columns = columns
                        regex_columns = {
                            i
                            for i, (lo, hi) in enumerate(
                                _markdown_table_cells(stripped, prefix, check_runtime)
                            )
                            if hi - lo <= 100
                            and re.fullmatch(
                                r"(?:signature|pattern|regular expression) +\((?:grep +-E|ERE)\)",
                                stripped[lo:hi].strip(),
                                re.I,
                            )
                        }
                        table_minimum_indent = minimum_indent
                        table_delimiter_line = line_index + 1
                        header_start = offset
                        header_end = offset + len(line) + len(lines[line_index + 1])
                if table_columns is not None:
                    mask_inline_delimiters()
                    if line_index != table_delimiter_line:
                        cells = _markdown_table_cells(stripped, prefix, check_runtime)
                        if (
                            overflow_row is not None
                            and len(stripped) <= 4096
                            and header_end - header_start <= 4096
                            and len(cells) > table_columns
                            and sum(
                                match[0].count("|")
                                for match in _TABLE_SOURCE_ALTERNATION.finditer(stripped)
                            )
                            == len(cells) - table_columns
                        ):
                            overflow_row.append(
                                (header_start, header_end, offset, offset + len(stripped))
                            )
                        if unrendered_code is not None:
                            # Independently inspect command-shaped text in
                            # omitted cells without granting it rendered ownership.
                            for lower, upper in cells[table_columns:]:
                                marks = [
                                    (offset + m.start(), offset + m.end())
                                    for m in backtick_runs.finditer(stripped, lower, upper)
                                ]
                                for (_, start), (end, _) in complete_inline_code_pairs(
                                    content, marks
                                ):
                                    unrendered_code.append((start, end))
                        for cell_index, (cell_start, cell_end) in enumerate(cells):
                            if cell_index >= table_columns:
                                # GFM drops excess body cells: no rendered
                                # inline node can grant ownership to their ticks.
                                break
                            if (
                                complete_context
                                and cell_end - cell_start <= 512
                                and (
                                    note := _MARKDOWN_EXAMPLE_CELL.fullmatch(
                                        stripped, cell_start, cell_end
                                    )
                                )
                            ):
                                output[offset + note.start("open")] = " "
                                output[offset + note.start("close")] = " "
                            if (
                                complete_context
                                and line_index + 1 == table_delimiter_line
                                and cell_end - cell_start <= 128
                                and (
                                    qualifier := _MARKDOWN_HEADER_QUALIFIER.fullmatch(
                                        stripped, cell_start, cell_end
                                    )
                                )
                            ):
                                output[offset + qualifier.start("open")] = " "
                                output[offset + qualifier.start("close")] = " "
                            if complete_context and cell_end - cell_start <= 512:
                                for message in _MARKDOWN_RECORD_MESSAGE.finditer(
                                    stripped, cell_start, cell_end
                                ):
                                    prose_apostrophes.update(
                                        (
                                            offset + message.start("open"),
                                            offset + message.start("close"),
                                        )
                                    )
                            if (
                                table_header_ranges is not None
                                and line_index == table_delimiter_line - 1
                            ):
                                table_header_ranges.append((offset + cell_start, offset + cell_end))
                            for match in backtick_runs.finditer(stripped, cell_start, cell_end):
                                check_runtime()
                                runs.append((offset + match.start(), offset + match.end()))
                            if complete_context and cell_index in regex_columns:
                                # A double quote inside the POSIX bracket class
                                # [^"] is a literal member, not a shell quote.
                                for (_, begin), (finish, _) in complete_inline_code_pairs(
                                    content, runs
                                ):
                                    pattern = content[begin:finish]
                                    if len(pattern) <= 512 and not re.search(r"[$`;&|<>]", pattern):
                                        for atom in re.finditer(r'\[\^"\]', pattern):
                                            output[begin + atom.start() + 2] = "_"
                            mask_inline_delimiters()
                        if not cells:
                            table_columns = None
                        elif (
                            word_apostrophes
                            and complete_context
                            and "'" in stripped
                            and _MARKDOWN_PROSE_EXPANSION_RE.search(stripped) is None
                        ):
                            apostrophes = [
                                offset + word.start("apostrophe")
                                for word in _MARKDOWN_WORD_APOSTROPHE_RE.finditer(stripped)
                            ]
                            if len(apostrophes) == stripped.count("'"):
                                prose_apostrophes.update(apostrophes)
                elif not separator and not empty_list_item:
                    if (
                        heading
                        and word_apostrophes
                        and complete_context
                        and not runs
                        and len(leading) <= 180
                        and re.fullmatch(r"#{1,6} +[A-Za-z0-9 ,.'_-]+", leading)
                    ):
                        marks = list(_MARKDOWN_WORD_APOSTROPHE_RE.finditer(leading))
                        if len(marks) == leading.count("'"):
                            prose_apostrophes.update(
                                offset + prefix + m.start("apostrophe") for m in marks
                            )

                    if (
                        complete_context
                        and has_list_marker
                        and not runs
                        and len(leading) <= 512
                        and (note := _MARKDOWN_CROSS_REFERENCE.fullmatch(stripped, prefix))
                    ):
                        output[offset + note.start("open")] = " "
                        output[offset + note.start("close")] = " "
                    if (
                        complete_context
                        and not runs
                        and (status := _MARKDOWN_QUOTED_STATUS.match(leading))
                    ):
                        prose_apostrophes.update(
                            (
                                offset + prefix + status.start("open"),
                                offset + prefix + status.start("close"),
                            )
                        )
                    if complete_context and has_list_marker and not runs and len(leading) <= 512:
                        if message := _MARKDOWN_RECORD_MESSAGE.match(leading):
                            prose_apostrophes.update(
                                (
                                    offset + prefix + message.start("open"),
                                    offset + prefix + message.start("close"),
                                )
                            )
                    if (
                        complete_context
                        and paragraph_open
                        and not has_list_marker
                        and not heading
                        and not runs
                        and line_index
                        and len(leading) <= 512
                        and '"' in leading
                    ):
                        previous = lines[line_index - 1].strip()
                        first = previous.find('"')
                        last = _MARKDOWN_QUOTE_LAST_LINE.match(leading)
                        if (
                            0 < first <= 256
                            and len(previous) <= 512
                            and last
                            and _MARKDOWN_QUOTE_LEAD.fullmatch(previous[:first])
                            and _MARKDOWN_QUOTE_FIRST_LINE.fullmatch(previous[first:])
                            and re.fullmatch(
                                r"[.!?]?(?: +[A-Za-z0-9 %.,-]+)?", leading[last.end() :]
                            )
                        ):
                            # Use the same outer-shell ownership proof as contractions.
                            previous_start = offset - len(lines[line_index - 1].lstrip())
                            prose_apostrophes.update(
                                (previous_start + first, offset + prefix + last.end() - 1)
                            )
                    prose_leading = leading
                    inline_runtime_guard = False
                    if (
                        complete_context
                        and not runs
                        and len(leading) <= 512
                        and 0 <= leading.find("`") < leading.find("'")
                    ):
                        prose_leading, inline_runtime_guard = prose_without_complete_inline_code(
                            leading,
                            offset + prefix,
                            list_marker_owns_initial_command=(
                                has_list_marker and not first_marker_is_glob
                            ),
                        )
                    if (
                        complete_context
                        and not runs
                        and not heading
                        and not inline_runtime_guard
                        and len(prose_leading) <= 512
                        and (prose := _MARKDOWN_CONTRACTION_PROSE_RE.fullmatch(prose_leading))
                    ):
                        # A whole plain-language sentence, including a parsed
                        # list-item body, owns its contraction;
                        # it is not an unclosed shell quote spanning later prose.
                        # The restrictive grammar excludes code delimiters and
                        # shell syntax. Fences, indented code, HTML, tables, and
                        # pending multiline inline spans never reach this rule.
                        prose_apostrophes.add(offset + prefix + prose.start("apostrophe"))
                    elif (
                        word_apostrophes
                        and complete_context
                        and not runs
                        and not heading
                        and not inline_runtime_guard
                        and "'" in prose_leading
                        # Inline-code delimiters are Markdown, not shell
                        # syntax: judge the line with its line-local pairs
                        # blanked, exactly as the masking pass will.
                        and _MARKDOWN_PROSE_EXPANSION_RE.search(
                            _blank_line_local_paired_backticks(prose_leading)
                        )
                        is None
                        and (
                            line_index == 0
                            or (
                                lines[line_index - 1].endswith("\n")
                                and not lines[line_index - 1].rstrip("\r\n").endswith("\\")
                            )
                        )
                    ):
                        # In the prose reading, a prose line owns every
                        # possessive and contraction in it. Every quote on the
                        # line must be one, the line has no expansion or line
                        # continuation, and it starts a new shell line, so no
                        # runtime-selected command can take later text as
                        # operands through it. The same block exclusions apply.
                        apostrophes: list[int] = []
                        for word in _MARKDOWN_WORD_APOSTROPHE_RE.finditer(prose_leading):
                            check_runtime()
                            apostrophes.append(offset + prefix + word.start("apostrophe"))
                        if len(apostrophes) == prose_leading.count("'"):
                            prose_apostrophes.update(apostrophes)
                    if (
                        word_apostrophes
                        and not runs
                        and not heading
                        and complete_context
                        and "). " in leading
                        and len(leading) <= 512
                        and (
                            line_index == 0
                            or not lines[line_index - 1].rstrip("\r\n").endswith("\\")
                        )
                        and (sentence := _PARENTHETICAL_SENTENCE.fullmatch(leading))
                    ):
                        # A prose sentence can end in a parenthetical. The period
                        # after ')' is not the shell's dot (source) command.
                        prose_apostrophes.add(offset + prefix + sentence.start("period"))
                    pending_inline = bool(runs)
                    for match in backtick_runs.finditer(line):
                        check_runtime()
                        runs.append((offset + match.start(), offset + match.end()))
                    if heading:
                        mask_inline_delimiters()
                    else:
                        if not pending_inline:
                            # A complete line cannot lend an opener to later prose.
                            # Unmatched runs retain the existing multiline proof.
                            mask_inline_delimiters(only_complete=True)
                        continuing_paragraph = True
                        paragraph_in_list = has_list_marker or paragraph_in_list
                        if has_list_marker:
                            paragraph_list_indent = column
        paragraph_open = continuing_paragraph
        if not paragraph_open:
            paragraph_in_list = False
            paragraph_list_indent = 0
        offset += len(line)
    if fence is not None and fence_regions is not None:
        fence_regions.append((fence_body_start, len(content), fence[3]))
    mask_inline_delimiters()
    projected = "".join(output)
    quoted_code: dict[int, tuple[int, int, int]] = {}
    if complete_context and (quoted := quoted_list_spans(content, check_runtime)) is not None:
        quoted_code = {start: (body, close, end) for start, body, close, end in quoted.code}
        quoted_code.update((start, (end, end, end)) for start, end in quoted.fence_markers)
        if word_apostrophes:
            code_starts = sorted(quoted_code)
            for start, end in quoted.lines:
                check_runtime()
                line_start = content.rfind("\n", 0, start) + 1
                if line_start and content[max(0, line_start - 3) : line_start].rstrip(
                    "\r\n"
                ).endswith("\\"):
                    continue
                line = list(projected[start:end])
                for index in range(bisect_left(code_starts, start), bisect_left(code_starts, end)):
                    opening = code_starts[index]
                    body, close, finish = quoted_code[opening]
                    line[opening - start : body - start] = " " * (body - opening)
                    line[close - start : finish - start] = " " * (finish - close)
                prose = "".join(line)
                if "'" in prose and _MARKDOWN_PROSE_EXPANSION_RE.search(prose) is None:
                    apostrophes = [
                        start + word.start("apostrophe")
                        for word in _MARKDOWN_WORD_APOSTROPHE_RE.finditer(prose)
                    ]
                    if len(apostrophes) == prose.count("'"):
                        prose_apostrophes.update(apostrophes)
    if prose_apostrophes or quoted_code:
        # A prose-looking line can still be inside an earlier shell word, such
        # as a multiline bash -c string. Reuse the shell parser to preserve that
        # ownership before masking prose punctuation. Unresolved words retain all
        # remaining bytes; this pass never grants ownership past a parse limit.
        cursor = 0
        next_runtime_check = 0
        last_candidate = max(prose_apostrophes | quoted_code.keys())
        parameter_ends: dict[int, _ParameterExpansionEnd] = {}
        substitution_ends: dict[int, int | None] = {}
        backtick_ends: dict[int, int | None] = {}
        fence_index = 0
        punctuation = sorted(prose_apostrophes)
        while cursor <= last_candidate:
            while fence_index < len(closed_fences) and closed_fences[fence_index][1] <= cursor:
                fence_index += 1
            if fence_index < len(closed_fences):
                fence_start, fence_end = closed_fences[fence_index]
                if fence_start <= cursor < fence_end:
                    # Only punctuation already owned by the block's native
                    # syntax can be masked here. Its other bytes keep their
                    # original source for the independent execution checks.
                    index = bisect_left(punctuation, cursor)
                    if index == len(punctuation) or punctuation[index] >= fence_end:
                        cursor = fence_end
                        continue
                    cursor = punctuation[index]
            if cursor >= next_runtime_check:
                check_runtime()
                next_runtime_check = cursor + 4096
            if cursor in inline_messages:
                cursor = inline_messages[cursor]
                continue
            if cursor in quoted_code:
                body, close, end = quoted_code[cursor]
                output[cursor:body] = " " * (body - cursor)
                output[close:end] = " " * (end - close)
                cursor = end
                continue
            if cursor in prose_apostrophes:
                output[cursor] = " "
                if inline_possessive_apostrophes is not None and cursor in inline_possessives:
                    inline_possessive_apostrophes.add(cursor)
            elif projected[cursor] in "'\"`$\\":
                parsed = _parse_shell_command_word(
                    projected,
                    cursor,
                    parameter_ends,
                    substitution_ends,
                    backtick_ends,
                    check_runtime=check_runtime,
                )
                if parsed is None or parsed.limited:
                    break
                cursor = max(cursor + 1, parsed.end)
                continue
            cursor += 1
        return "".join(output)
    return projected


_PARENTHETICAL_SENTENCE = re.compile(
    r"(?:[A-Za-z]+ ){3}(?:[A-Za-z]+ |\([A-Za-z]+(?: [A-Za-z]+)*\) )*"
    r"\((?:[A-Za-z]+(?: [A-Za-z]+)+|`[A-Z][A-Z0-9_]+`)\)(?P<period>\.) "
    r"[A-Z][a-z]+(?: [A-Za-z]+)+[.!?]?"
)


_ASCII_TREE_ROW = re.compile(
    r"(?P<indent>(?:\|   |    ){0,16})(?P<branch>\|--|`--) "
    r"(?P<entry>[A-Za-z0-9_][A-Za-z0-9_.-]*/?)(?:[ \t]+#[ A-Za-z0-9_./(),;:+\t-]*)?"
)


def _directory_tree_elbows(
    content: str, start: int, end: int, check_runtime: Callable[[], None]
) -> list[int]:
    """Return marker offsets only when every row describes one complete tree."""
    if end - start > 65536 or content.find("`-- ", start, end) < 0:
        return []
    lines = content[start:end].splitlines(keepends=True)
    if (
        len(lines) < 3
        or re.fullmatch(r"(?:[A-Za-z0-9_.-]+|<[A-Za-z0-9_-]+>)/\r?\n", lines[0]) is None
    ):
        return []
    offset = start + len(lines[0])
    last_child: list[bool] = []
    elbows: list[int] = []
    previous_directory = True
    fork = False
    for line in lines[1:]:
        check_runtime()
        row = _ASCII_TREE_ROW.fullmatch(line.rstrip(" \t\r\n"))
        if row is None:
            return []
        indent = row["indent"]
        depth = len(indent) // 4
        if depth > len(last_child):
            return []
        if depth == len(last_child):
            if not previous_directory:
                return []
        else:
            if last_child[depth] or not all(last_child[depth + 1 :]):
                return []
            del last_child[depth:]
        if indent != "".join("    " if last else "|   " for last in last_child):
            return []
        last = row["branch"] == "`--"
        if last:
            elbows.append(offset + row.start("branch"))
        else:
            fork = True
        last_child.append(last)
        previous_directory = row["entry"].endswith("/")
        offset += len(line)
    return elbows if fork and all(last_child) else []


def _fenced_powershell_source(
    content: str,
    blocks: list[tuple[int, int]],
    check_runtime: Callable[[], None],
    unresolved_executables: list[int],
) -> PowerShellSource | None:
    """Keep complete PowerShell fence ownership in document coordinates."""
    starts: list[int] = []
    ends: list[int] = []
    strings: list[PowerShellString] = []
    clause_starts: set[int] = set()
    continuations: list[tuple[int, int]] = []
    invocations: list[tuple[int, int]] = []
    assignment_targets: set[int] = set()
    for start, end in blocks:
        check_runtime()
        unresolved: list[int] = []
        source = powershell_source(
            content[start:end], check_runtime, unresolved_executables=unresolved
        )
        unresolved_executables.extend(start + position for position in unresolved)
        if source is None:
            continue
        starts.extend(start + position for position in source.starts)
        ends.extend(start + position for position in source.ends)
        strings.extend(
            PowerShellString(
                start + string.start,
                start + string.end,
                string.value,
                string.decoded,
                string.invoked,
                start + string.operand_start if string.operand_start is not None else None,
            )
            for string in source.strings
        )
        clause_starts.update(start + position for position in source.clause_starts)
        assignment_targets.update(start + position for position in source.assignment_targets)
        continuations.extend((start + begin, start + end) for begin, end in source.continuations)
        invocations.extend((start + begin, start + end) for begin, end in source.invocations)
    if (
        not starts
        and not strings
        and not continuations
        and not invocations
        and not assignment_targets
    ):
        return None
    source = PowerShellSource(tuple(starts), tuple(ends), tuple(strings), ())
    # Preserve the ordinary shell traversal outside the proven host spans.
    # Add code inside PowerShell $() that POSIX string rules would miss.
    # Host quotes cannot swallow a following Bash fence. This projection is
    # only for locating clauses; command strings still use the original bytes.
    projected = list(content)
    for start, end in zip(source.starts, source.ends, strict=True):
        check_runtime()
        projected[start:end] = [
            character if character in "\r\n" else " " for character in content[start:end]
        ]
    for start in _shell_clause_starts("".join(projected), check_runtime):
        check_runtime()
        position = start
        while position < len(content) and content[position] in " \t":
            if (position - start) % 1024 == 0:
                check_runtime()
            position += 1
        if not source.owns(position):
            clause_starts.add(start)
    return PowerShellSource(
        source.starts,
        source.ends,
        source.strings,
        tuple(sorted(clause_starts)),
        tuple(continuations),
        tuple(invocations),
        frozenset(assignment_targets),
    )


def _source_path_arguments_safe(value: ShellSourceValue, check_runtime: Callable[[], None]) -> bool:
    """Keep generated-path data out of command, option and parser positions."""
    if not value.safe_spans:
        return True
    source = value.text
    cursor = 0
    command_seen = False
    seen = 0
    while cursor < len(source):
        check_runtime()
        if source[cursor].isspace():
            if source[cursor] in "\r\n":
                command_seen = False
            cursor += 1
            continue
        if source[cursor] in ";|&(){}":
            command_seen = False
            cursor += 1
            continue
        if source[cursor] == "#":
            newline = source.find("\n", cursor)
            cursor = len(source) if newline < 0 else newline + 1
            command_seen = False
            continue
        if source[cursor] in "<>":
            if source.startswith(("<(", ">("), cursor):
                stop = _skip_command_substitution(source, cursor, len(source), check_runtime)
                if stop is None or SAFE_PATH_MARKER in source[cursor:stop]:
                    return False
                cursor = stop
                continue
            if source.startswith("<<", cursor) and not source.startswith("<<<", cursor):
                # This positional refinement does not own heredoc bodies.
                return False
            operator = re.match(r"(?:<<<|>>|>&|<&|>\||<>|>|<)", source[cursor : cursor + 3])
            if operator is None:
                return False
            cursor += len(operator[0])
            while cursor < len(source) and source[cursor] in " \t":
                cursor += 1
            start = cursor
            target, cursor, limited = _next_shell_invocation_word(source, cursor, check_runtime)
            if (
                target is None
                or limited
                or cursor <= start
                or SAFE_PATH_MARKER in source[start:cursor]
            ):
                return False
            continue
        start = cursor
        word, cursor, limited = _next_shell_invocation_word(source, cursor, check_runtime)
        if limited or word is None or cursor <= start:
            return False
        raw = source[start:cursor]
        if SAFE_PATH_MARKER in raw:
            if (
                not command_seen
                or re.fullmatch(r"'[-A-Za-z0-9_./]+'", raw) is None
                or not raw.startswith("'/tmp/")
            ):
                return False
            seen += raw.count(SAFE_PATH_MARKER)
        if word in {"if", "then", "elif", "else", "while", "until", "do", "!"}:
            command_seen = False
        elif (
            not command_seen and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", raw, re.DOTALL) is None
        ):
            command_seen = not any(
                marker in word
                for marker in (_DYNAMIC_SHELL_WORD_SENTINEL, _RUNTIME_SHELL_PARAMETER_SENTINEL)
            )
    return seen == len(value.safe_spans)


@dataclass
class _PreparedSourceCommands:
    content: str
    path: str
    resolver: ShellSourceResolver
    values: dict[tuple[int, int], ShellSourceValue | tuple[ShellSourceValue, ...]]
    check_runtime: Callable[[], None]
    analyzed: bool = False
    mapped_findings: list[Finding] = field(default_factory=list)
    emitted_findings: int = 0
    parser_diagnostic: StaticParserDiagnostic | None = None

    def retained_source_findings(self) -> list[Finding]:
        """Return only bounded evidence already addressed to the parent consumer."""
        return self.mapped_findings[self.emitted_findings :]

    def variants(self) -> Iterator[tuple[tuple[int, int], ShellSourceValue]]:
        for span, value in self.values.items():
            for variant in value if isinstance(value, tuple) else (value,):
                yield span, variant

    def _retain_parser_diagnostic(self, metrics: object, start: int, end: int) -> None:
        if not isinstance(metrics, static_runner._StaticScanMetrics):
            return
        diagnostic = getattr(metrics, "parser_diagnostic", None)
        if isinstance(diagnostic, StaticParserDiagnostic):
            diagnostic = diagnostic.enclosed(start, end)
            if self.parser_diagnostic is None:
                self.parser_diagnostic = diagnostic
            metrics.parser_diagnostic = self.parser_diagnostic

    def analyze_source_commands(
        self,
        *,
        content: str,
        file_path: str,
        file_type: str,
        source_view: SecurityTextView,
        finding_budget: static_runner._FindingBudget | None = None,
    ) -> Iterator[AnalyzerFinding]:
        if (
            content != self.content
            or file_path != self.path
            or file_type != "shell"
            or source_view.text != content
        ):
            self.resolver.valid = False
            return
        if finding_budget is None:
            started_at = time.monotonic()

            def clock() -> float:
                self.check_runtime()
                return time.monotonic()

            finding_budget = static_runner._FindingBudget(
                static_runner.MAX_FINDINGS_PER_ARTIFACT,
                started_at,
                started_at + static_runner.MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT,
                clock,
            )
        locations = SourceLocationIndex(content, file_path)
        parent_lines = content.splitlines()
        ambiguous_lines = any(ch in content for ch in static_runner._EXOTIC_LINE_BREAKS)
        for (start, end), value in self.variants():
            finding_budget.check_runtime()
            try:
                children, reason, metrics = static_runner._scan_all_views_detailed(
                    file_path,
                    value.text,
                    [sys.modules[__name__]],
                    None,
                    python_source=False,
                    # This text is already reconstructed. No child source cache is
                    # available, and all views charge the original artifact budget.
                    _parent_budget=finding_budget,
                )
            except static_runner._StaticResourceLimitError as exc:
                self._retain_parser_diagnostic(exc.metrics, start, end)
                raise
            self._retain_parser_diagnostic(metrics, start, end)
            if reason is not None:
                self.resolver.valid = False
            if reason == static_runner.LedgerReason.RUNTIME_LIMIT:
                finalized = cleanup_path_findings(children)
            else:
                finalized = postprocess_path_findings(
                    value.text,
                    children,
                    started_at=finding_budget.started_at,
                    timeout_seconds=finding_budget.deadline - finding_budget.started_at,
                )
            line, column = locations.line_and_column(start)
            parent_line = (
                parent_lines[line - 1]
                if not ambiguous_lines and 0 < line <= len(parent_lines)
                else None
            )
            parent_surface = static_runner.infer_surface(file_path, parent_line)
            self.mapped_findings = finalized
            self.emitted_findings = 0
            for child in finalized:
                child_line, child_column = child.start_line, child.start_column
                child.file = file_path
                child.surface = parent_surface
                child.start_line = child.end_line = line
                child.start_column = column
                child.end_column = column + max(1, min(end - start, 128))
                child.evidence = {
                    key: item for key, item in child.evidence.items() if not key.startswith("_")
                }
                child.evidence["reconstructed_shell_source"] = {
                    "consumer_start": start,
                    "consumer_end": end,
                    "command_sha256": sha256(value.text.encode()).hexdigest(),
                    "command_line": child_line,
                    "command_column": child_column,
                    "origins": [
                        {
                            "path": origin.path,
                            "start": origin.start,
                            "end": origin.end,
                            "sha256": origin.sha256,
                        }
                        for origin in value.origins
                    ],
                }
                if value.argv is not None:
                    detail = child.evidence["reconstructed_shell_source"]
                    detail["normalized_command_sha256"] = detail.pop("command_sha256")
                    detail["normalized_forwarded_argv"] = list(value.argv)
                identity = f"{file_path}:{start}:{end}:{child_line}:{child_column}:{child.match_fingerprint}:{value.text}"
                child.match_fingerprint = sha256(identity.encode()).hexdigest()
            if reason in {
                static_runner.LedgerReason.RUNTIME_LIMIT,
                static_runner.LedgerReason.OUTPUT_LIMIT,
            }:
                raise static_runner._StaticResourceLimitError(reason, metrics)
            for child in finalized:
                # Child construction was already charged. Converting its
                # mapped representation must not charge it again or discard a
                # proven prefix when the parent deadline expires at emission.
                with observe_analyzer_findings(lambda _: None):
                    mapped = AnalyzerFinding(
                        rule_id=child.rule_id,
                        message=child.message,
                        severity=Severity(child.severity),
                        location=Location(
                            file_path,
                            line,
                            end_line=line,
                            start_column=column,
                            end_column=child.end_column,
                        ),
                        confidence=child.confidence,
                        remediation=child.remediation,
                        tags=list(child.tags),
                        explanation=child.explanation,
                        context=child.context,
                        matched_text=child.matched_text,
                        evidence=child.evidence,
                        match_fingerprint=child.match_fingerprint,
                    )
                yield mapped
                self.emitted_findings += 1
        self.analyzed = True

    def has_bounded_parse_exhaustion(self) -> bool:
        return self.bounded_parse_diagnostic() is not None

    def bounded_parse_diagnostic(self) -> StaticParserDiagnostic | None:
        if self.parser_diagnostic is not None:
            return self.parser_diagnostic
        commands = (
            {
                span: tuple(item.text for item in value) if isinstance(value, tuple) else value.text
                for span, value in self.values.items()
            }
            if self.analyzed and self.resolver.valid and self.resolver.work_budget[0] >= 0
            else None
        )
        return _has_bounded_parse_exhaustion(
            self.content, self.check_runtime, file_type="shell", source_commands=commands
        )


def _generated_helper_variants(
    resolver: ShellSourceResolver,
    values: Mapping[tuple[int, int], ShellSourceValue],
    check_runtime: Callable[[], None],
) -> dict[tuple[int, int], ShellSourceValue | tuple[ShellSourceValue, ...]]:
    """Bind finite helper argv to exact generated bytes and every PATH caller."""
    output: dict[tuple[int, int], ShellSourceValue | tuple[ShellSourceValue, ...]] = {}
    source = resolver.content
    source_hash = sha256(source.encode()).hexdigest()
    total = 0
    for generated in resolver.generated_files():
        check_runtime()
        if not any(
            command.content is None
            for command in _shell_command_strings(generated.value.text, check_runtime)
        ):
            continue
        directory, _, helper_name = generated.path.text.rpartition("/")
        callers = []
        programs: dict[tuple[int, int], ShellSourceValue] = {}
        uncertain = False
        for command in resolver.commands:
            if command.start <= generated.declaration_end:
                continue
            paths = []
            for _, left, right in command.words:
                assignment = re.match(r"([A-Za-z_][A-Za-z0-9_]*)=", source[left:right])
                if assignment is None:
                    break
                if assignment[1] == "PATH":
                    paths.append(resolver.path_prefix(left, right))
            if not any(path is not None and path.text == directory for path in paths):
                continue
            if len(paths) != 1:
                uncertain = True
                break
            spans: list[tuple[int, int]] = []
            recognized, literal = _command_string_from_clause(
                source, command.start, check_runtime, command_word_spans=spans
            )
            if not recognized or len(spans) != 1:
                uncertain = True
                break
            span = spans[0]
            program = values.get(span)
            if program is None and literal is not None:
                program = ShellSourceValue(literal, "code")
            if program is None or program.safe_spans:
                uncertain = True
                break
            caller_origin = ShellSourceOrigin(resolver.context.path, span[0], span[1], source_hash)
            programs[span] = ShellSourceValue(
                program.text, "code", (*program.origins, caller_origin)
            )
            callers.append(command)
        if (
            uncertain
            or not callers
            or not generated_file_is_unmodified(resolver, generated, tuple(callers))
        ):
            continue
        variants = reconstruct_helper_commands(
            generated.value.text,
            tuple(program.text for program in programs.values()),
            helper_name,
            _next_shell_invocation_word,
            check_runtime,
        )
        if variants is None:
            continue
        origins = tuple(
            dict.fromkeys(
                (
                    *generated.value.origins,
                    *(origin for program in programs.values() for origin in program.origins),
                )
            )
        )
        for (left, right), commands in variants.items():
            if not 0 <= left < right <= len(generated.value.text) or not commands:
                resolver.valid = False
                return output
            span = (generated.body_start + left, generated.body_start + right)
            if span in output or span in values:
                resolver.valid = False
                return output
            entries = tuple(
                ShellSourceValue(command, "code", origins, argv=argv) for command, argv in commands
            )
            total += sum(len(entry.text) for entry in entries)
            if len(output) >= 128 or total > 1_000_000:
                resolver.valid = False
                return output
            output[span] = entries
        # The literal caller is a separate shell consumer. Analyze its exact
        # bytes too before its destructive operands can count as inspected.
        for span, program in programs.items():
            if span in values:
                continue
            total += len(program.text)
            if span in output or len(output) >= 128 or total > 1_000_000:
                resolver.valid = False
                return output
            output[span] = program
    return output


def sourced_callable_diagnostic(
    path: str, content: str, sources: Mapping[str, str], check_runtime: Callable[[], None]
) -> StaticParserDiagnostic | None:
    witness = sourced_eval_argument(content, path, sources, check_runtime)
    if witness is None:
        return None
    return StaticParserDiagnostic(
        ParserCause.RUNTIME_DEPENDENT,
        ParserCheck.COMMAND_STRING_RUNTIME
        if witness.script_relative
        else ParserCheck.COMMAND_IDENTITY,
        *witness.caller_span,
        ParserUncheckedScope.COMMAND_STRING
        if witness.script_relative
        else ParserUncheckedScope.COMMAND_WORD,
    )


def prepare_source_analysis(
    *,
    content: str,
    file_path: str,
    file_type: str,
    source_context: ShellSourceContext,
    check_runtime: Callable[[], None],
) -> _PreparedSourceCommands | None:
    """Inspect commands from complete cached bundle bytes before resolving them."""
    if (
        file_type != "shell"
        or source_context.path != file_path
        or source_context.sources.get(file_path) != content
    ):
        return None
    from skillspector.shell_artifact_effects import ShellArtifactAudit
    from skillspector.shell_source_effects import source_effects_collect, source_effects_preserve

    def make_resolver(
        *,
        text: str | None = None,
        inherited: Mapping[str, ShellSourceValue] | None = None,
        depth: int = 0,
        budget: list[int] | None = None,
    ) -> ShellSourceResolver:
        resolver = ShellSourceResolver(
            source_context,
            _next_shell_invocation_word,
            lambda text, start, end: _skip_command_substitution(text, start, end, check_runtime),
            _static_heredoc_header,
            _skip_static_heredoc_bodies,
            check_runtime,
            content=text,
            inherited_values=inherited,
            source_identity=text is None,
            work_budget=budget,
        )

        # The optional effect pass proves bytes at this exact consumer prefix.
        # Cache both success and refusal; repeated sed/cat consumers must not
        # repeatedly walk a large workflow or reuse facts from a later state.
        effect_cache: dict[int, ShellArtifactAudit | None] = {}
        preservation_cache: dict[tuple[str, int], ShellSourceValue | None] = {}
        active_effects: set[int] = set()

        def effect_source(target: ShellSourceValue, before_offset: int) -> ShellSourceValue | None:
            if target.kind not in {"bundle_path", "safe_path"} or not 0 <= before_offset <= len(
                resolver.content
            ):
                return None
            if target.kind == "bundle_path" and target.text in source_context.sources:
                key = (target.text, before_offset)
                if key not in preservation_cache:
                    if len(preservation_cache) >= 16 or before_offset in active_effects:
                        return None
                    resolver.work_budget[0] -= max(1, before_offset)
                    if resolver.work_budget[0] < 0:
                        resolver.valid = False
                        return None
                    active_effects.add(before_offset)
                    try:
                        audit = ShellArtifactAudit(
                            source_context, _next_shell_invocation_word, check_runtime
                        )
                        preserved = source_effects_preserve(
                            resolver,
                            target.text,
                            before_offset,
                            read_source=audit.read_source,
                            preserve_effect=audit.preserve,
                            preserve_state=audit.preservation_state,
                        )
                        original = source_context.sources[target.text]
                        origin = ShellSourceOrigin(
                            target.text, 0, len(original), sha256(original.encode()).hexdigest()
                        )
                        artifact = audit.store.read(target.text) if preserved else None
                        preservation_cache[key] = (
                            ShellSourceValue(original, "code", (origin,))
                            if artifact is not None
                            and artifact.value is not None
                            and artifact.value.text == original
                            and artifact.value.origins == (origin,)
                            else None
                        )
                    finally:
                        active_effects.discard(before_offset)
                if preservation_cache[key] is not None:
                    return preservation_cache[key]
            # Generated targets still require exact ordered artifact facts.
            if before_offset not in effect_cache:
                if len(effect_cache) >= 16 or before_offset in active_effects:
                    return None
                resolver.work_budget[0] -= max(1, before_offset)
                if resolver.work_budget[0] < 0:
                    resolver.valid = False
                    return None
                active_effects.add(before_offset)
                try:
                    audit = ShellArtifactAudit(
                        source_context, _next_shell_invocation_word, check_runtime
                    )
                    complete = source_effects_collect(
                        resolver, before_offset, read_source=audit.read_source, native_effect=audit
                    )
                    effect_cache[before_offset] = audit if complete else None
                finally:
                    active_effects.discard(before_offset)
            audit = effect_cache[before_offset]
            if audit is None:
                return None
            artifact = audit.store.read(target.text)
            if artifact is None or artifact.value is None or not artifact.value.origins:
                return None
            return ShellSourceValue(artifact.value.text, "code", artifact.value.origins)

        resolver.effect_source = effect_source

        def literal_children(before_offset: int) -> Iterator[tuple[ShellSourceResolver, int]]:
            if depth >= 8:
                resolver.valid = False
                return
            for command in (*resolver.commands, *resolver.child_commands):
                if command.start >= before_offset:
                    continue
                check_runtime()
                spans: list[tuple[int, int]] = []
                recognized, child = _command_string_from_clause(
                    resolver.content, command.start, check_runtime, command_word_spans=spans
                )
                if not recognized:
                    continue
                if child is None and len(spans) == 1:
                    value = resolver.word(*spans[0])
                    if value is not None and value.kind == "code":
                        child = value.text
                if child is None:
                    continue
                environment: dict[str, ShellSourceValue] = {}
                executable_index = 0
                for _, start, end in command.words:
                    binding = re.match(r"([A-Za-z_][A-Za-z0-9_]*)=", resolver.content[start:end])
                    if binding is None:
                        break
                    value = resolver.word(start + binding.end(), end, assignment_value=True)
                    if value is not None:
                        environment[binding[1]] = value
                    executable_index += 1
                if (
                    executable_index < len(command.words)
                    and command.words[executable_index][0].rpartition("/")[2] == "env"
                ):
                    invocation = decode_env_unset_command(resolver, command.words, executable_index)
                    if invocation is None:
                        continue
                    _, removed, assigned = invocation
                    for name in removed:
                        environment.pop(name, None)
                    environment.update(assigned)
                yield (
                    make_resolver(
                        text=child,
                        inherited=environment,
                        depth=depth + 1,
                        budget=resolver.work_budget,
                    ),
                    command.start,
                )

        def executable_children(before_offset: int) -> Iterator[tuple[ShellSourceResolver, int]]:
            for left, right, stop, child_scope in resolver.executable_spans:
                if stop > before_offset:
                    continue
                if depth >= 8 or not resolver.audit_spend(right - left):
                    resolver.executable_children_complete = False
                    return
                child = resolver.content[left:right]
                inherited_values: dict[str, ShellSourceValue] = {}
                # Only names actually read by this child need parent values.
                # Local reassignments and setters still invalidate inheritance
                # in the independently collected child resolver.
                for match in (
                    ()
                    if child_scope
                    else re.finditer(
                        r"\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})", child
                    )
                ):
                    name = match[1] or match[2]
                    if name not in inherited_values:
                        value = resolver._name(name, 0, left - 2)
                        if value is not None:
                            inherited_values[name] = value
                yield (
                    make_resolver(
                        text=child,
                        inherited=inherited_values,
                        depth=depth + 1,
                        budget=resolver.work_budget,
                    ),
                    left - 2,
                )

        resolver.child_contexts = literal_children
        resolver.substitution_contexts = executable_children
        return resolver

    resolver = make_resolver()
    if not resolver.valid:
        return None
    values: dict[tuple[int, int], ShellSourceValue] = {}
    total_chars = 0
    for index, command in enumerate(resolver.commands):
        check_runtime()
        spans: list[tuple[int, int]] = []
        recognized, literal = _command_string_from_clause(
            content, command.start, check_runtime, command_word_spans=spans
        )
        if not recognized or literal is not None or len(spans) != 1:
            continue
        start, end = spans[0]
        value = resolver.word(start, end)
        if (
            value is None
            or not (
                value.kind == "code"
                or value.kind == "literal"
                and resolver.literal_command_binding(index, start, end)
            )
            or not _source_path_arguments_safe(value, check_runtime)
        ):
            continue
        total_chars += len(value.text)
        if len(values) >= 128 or total_chars > 1_000_000:
            resolver.valid = False
            break
        values[(start, end)] = value
    combined: dict[tuple[int, int], ShellSourceValue | tuple[ShellSourceValue, ...]] = dict(values)
    if resolver.valid:
        combined.update(_generated_helper_variants(resolver, values, check_runtime))
    return (
        _PreparedSourceCommands(content, file_path, resolver, combined, check_runtime)
        if combined
        else None
    )


def _ssh_script_argument(
    wrapper: ast.FunctionDef,
    script: str,
    module: ast.Module,
    rebound: Callable[[str, ast.AST | None], bool],
    check_runtime: Callable[[], None],
) -> ast.AST | None:
    """Identify an unresolved SSH option or remote argv in a direct subprocess call."""

    def options_end_before_host(prefix: list[ast.expr]) -> bool:
        if len(prefix) > 64 or sum(isinstance(arg, ast.Starred) for arg in prefix) > 1:
            return False
        words = []
        for arg in prefix:
            check_runtime()
            if isinstance(arg, ast.Starred) and isinstance(arg.value, ast.Name):
                # Only an unmodified module tuple can supply a static option list.
                assignments = [
                    node
                    for node in module.body
                    if isinstance(node, ast.Assign)
                    and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)
                    and node.targets[0].id == arg.value.id
                    and isinstance(node.value, ast.Tuple)
                ]
                if len(assignments) != 1 or rebound(arg.value.id, assignments[0].targets[0]):
                    return False
                items = assignments[0].value.elts
            else:
                items = [arg]
            for item in items:
                if not isinstance(item, ast.Constant) or not isinstance(item.value, str):
                    return False
                if len(words) >= 64:
                    return False
                words.append(item.value)
        return len(words) % 2 == 0 and all(
            flag in {"-o", "-p", "-i", "-F"} and value and not value.startswith("-")
            for flag, value in zip(words[::2], words[1::2], strict=True)
        )

    nodes = list(ast.walk(wrapper))
    if any(node is not wrapper and _binds_generated_receiver(node, script) for node in nodes):
        return None
    for call in nodes:
        check_runtime()
        if (
            not isinstance(call, ast.Call)
            or not isinstance(call.func, ast.Attribute)
            or call.func.attr != "run"
            or not isinstance(call.func.value, ast.Name)
            or call.func.value.id != "subprocess"
            or len(call.args) != 1
            or any(
                kw.arg not in {"capture_output", "text", "timeout", "check", "input"}
                for kw in call.keywords
            )
        ):
            continue
        argv = call.args[0]
        if isinstance(argv, ast.Name):
            assignments = [
                node
                for node in nodes
                if isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == argv.id
            ]
            if (
                len(assignments) != 1
                or assignments[0].lineno >= call.lineno
                or any(
                    isinstance(node, ast.Name)
                    and node.id == argv.id
                    and node is not argv
                    and node is not assignments[0].targets[0]
                    and node.lineno <= call.lineno
                    for node in nodes
                )
                or any(
                    isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and node.value.id == argv.id
                    or isinstance(node, ast.Subscript)
                    and isinstance(node.value, ast.Name)
                    and node.value.id == argv.id
                    for node in nodes
                )
            ):
                continue
            argv = assignments[0].value
        if (
            not isinstance(argv, ast.List)
            or len(argv.elts) < 3
            or not isinstance(argv.elts[0], ast.Constant)
            or argv.elts[0].value not in {"ssh", "/usr/bin/ssh"}
        ):
            continue
        args = argv.elts[1:]
        if (
            isinstance(args[-1], ast.Name)
            and args[-1].id == script
            and isinstance(args[-2], ast.Name)
            and args[-2].id in _parameter_names(wrapper.args)
        ):
            # Without an option terminator, a caller-supplied host may change
            # SSH option parsing before the remote command is reached.
            # The ordered option vector must actually leave SSH expecting its
            # destination, with no positional operand or '--' ahead of it.
            if options_end_before_host(args[:-2]):
                return args[-2]
        if any(
            kw.arg == "input" and isinstance(kw.value, ast.Name) and kw.value.id == script
            for kw in call.keywords
        ):
            # OpenSSH sends remote argv as one interpreter command line.
            # String conversion does not perform shell argument quoting.
            tail = args[-1]
            if (
                isinstance(tail, ast.Starred)
                and isinstance(mapping := tail.value, ast.Call)
                and isinstance(mapping.func, ast.Name)
                and mapping.func.id == "map"
                and len(mapping.args) == 2
                and not mapping.keywords
                and isinstance(mapping.args[0], ast.Name)
                and mapping.args[0].id == "str"
                and isinstance(mapping.args[1], ast.Name)
                and mapping.args[1].id in _parameter_names(wrapper.args)
                and not rebound("map", None)
                and not rebound("str", None)
                and len(args) >= 5
                and isinstance(args[-5], (ast.Attribute, ast.Name, ast.Constant))
                and options_end_before_host(args[:-5])
                and [arg.value if isinstance(arg, ast.Constant) else None for arg in args[-4:-1]]
                in (["bash", "-s", "--"], ["sh", "-s", "--"])
            ):
                return tail
    return None


def _raw_source_start(
    content: str,
    source_view: SecurityTextView | None,
    canonical: str,
    check_runtime: Callable[[], None],
) -> int | None:
    if (
        source_view is None
        or source_view.name != "raw"
        or source_view.text != content
        or not content
    ):
        return None
    start = source_view.source_offset(0)
    end = start + len(content)
    if not 0 <= start < end <= len(canonical) or canonical[start:end] != content:
        return None
    for offset in range(len(content)):
        if offset % 4096 == 0:
            check_runtime()
        if source_view.source_offset(offset) != start + offset:
            return None
    return start


def _binds_generated_receiver(node: ast.AST, name: str) -> bool:
    if isinstance(node, ast.Name):
        return node.id == name and not isinstance(node.ctx, ast.Load)
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
        return node.name == name
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return any(
            (item.asname or item.name.split(".", 1)[0]) in {name, "*"} for item in node.names
        )
    if isinstance(node, (ast.MatchAs, ast.MatchStar)):
        return node.name == name
    if isinstance(node, ast.MatchMapping):
        return node.rest == name
    return False


@dataclass(frozen=True)
class _PythonGeneratedText:
    content: str

    def destination(
        self, start: int, end: int, check_runtime: Callable[[], None]
    ) -> tuple[int, int] | None:
        """Locate the parameter receiving an HTML f-string with a JS text assignment.

        This refines the source of existing uncertainty. Neither parsing the
        embedded script nor calling write_text proves how the output is used.
        """
        content = self.content
        assignment_script = python_text_assignment_script(content, start, end, check_runtime)
        if assignment_script is None:
            return None
        owner, js_source = assignment_script
        parsed = parse_python_source(content, "<generated text>")
        if parsed.tree is None:
            return None
        for scope in ast.walk(parsed.tree):
            check_runtime()
            if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            span = _node_character_span(parsed, scope)
            if span is None or not span[0] <= start < span[1]:
                continue
            for assignment, write in pairwise(scope.body):
                if not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1:
                    continue
                target = assignment.targets[0]
                if (
                    not isinstance(target, ast.Name)
                    or not isinstance(assignment.value, ast.JoinedStr)
                    or _node_character_span(parsed, assignment.value) != owner
                    or not html_template_contains_script(assignment.value, js_source, check_runtime)
                    or not isinstance(write, ast.Expr)
                    or not isinstance(call := write.value, ast.Call)
                    or not isinstance(call.func, ast.Attribute)
                    or call.func.attr != "write_text"
                    or not isinstance(receiver := call.func.value, ast.Name)
                    or receiver.id not in _parameter_names(scope.args)
                    or len(call.args) != 1
                    or call.keywords
                    or not isinstance(call.args[0], ast.Name)
                    or call.args[0].id != target.id
                ):
                    continue
                for node in ast.walk(scope):
                    check_runtime()
                    if _binds_generated_receiver(node, receiver.id):
                        return None
                return _node_character_span(parsed, receiver)
        return None


@dataclass(frozen=True)
class _YamlParserAnalysis:
    content: str
    spans: YamlSourceSpans

    def can_emit(self, scalar: YamlScalar) -> bool:
        # A scalar no wider than the overlap fits the raw window owning its
        # opener. Larger scalars need the complete small-artifact window.
        return (
            len(self.content) <= static_runner.SECURITY_VIEW_WINDOW_CHARS
            or scalar.end - scalar.start <= static_runner._WINDOW_OVERLAP_CHARS
        )

    def owns(
        self, content: str, source_view: SecurityTextView | None, check_runtime: Callable[[], None]
    ) -> bool:
        return (
            len(content) == len(self.content)
            and _raw_source_start(content, source_view, self.content, check_runtime) == 0
        )


@dataclass(frozen=True, slots=True)
class _FiniteShellSource:
    content: str
    scopes: tuple[tuple[int, int], ...]
    sole_original_shell: bool = False

    def owns(
        self,
        view: SecurityTextView,
        ranges: list[tuple[int, int]],
        check_runtime: Callable[[], None],
    ) -> bool:
        # Normalization may change unrelated Markdown prose. Each complete
        # shell scope must still map byte-for-byte to the same original scope.
        if view.name != "normalized" or len(ranges) != len(self.scopes):
            return False
        for (start, end), (lo, hi) in zip(ranges, self.scopes, strict=True):
            check_runtime()
            if (
                end <= start
                or hi - lo != end - start
                or self.content[lo:hi] != view.text[start:end]
            ):
                return False
            for pos in range(start, end):
                if not (pos - start) % 512:
                    check_runtime()
                if (
                    view.source_offset(pos) != lo + pos - start
                    or view.source_end_offset(pos) != lo + pos - start + 1
                ):
                    return False
        return True


@dataclass(frozen=True)
class _BatchParserSource:
    content: str


def prepare_parser_analysis(
    content: str,
    file_type: str,
    check_runtime: Callable[[], None],
    *,
    sole_original_shell: bool = False,
) -> (
    JSONSourceOwnership
    | _YamlParserAnalysis
    | _PythonGeneratedText
    | _FiniteShellSource
    | _BatchParserSource
    | None
):
    if file_type == "batch":
        return _BatchParserSource(content)
    if (
        file_type == "python"
        and ".textContent" in content
        and "<script>" in content
        and ".write_text" in content
    ):
        return _PythonGeneratedText(content)
    if file_type in {"shell", "markdown"} and may_have_formatted_loop(content):
        ranges = []
        if file_type == "shell":
            ranges.append((0, len(content)))
        else:
            _markdown_shell_text(content, check_runtime, shell_fence_ranges=ranges)
        if 0 < len(ranges) <= 64 and sum(end - start for start, end in ranges) <= 1_000_000:
            return _FiniteShellSource(content, tuple(ranges), sole_original_shell)
    if file_type == "shell" and (
        (
            len(content) <= 131_072
            and "$" in content
            and (
                "-c" in content
                or ("=" in content and re.search(r"\b(?:command|exec|env|builtin)\s", content))
            )
        )
        or (len(content) <= 1_000_000 and content.startswith("#!") and "`" in content)
    ):
        return _FiniteShellSource(content, (), sole_original_shell)
    if file_type == "json":
        return prepare_json_source(content, check_runtime)
    if file_type != "yaml":
        return None
    spans = yaml_source_spans(content, check_runtime)
    return _YamlParserAnalysis(content, spans) if spans is not None else None


def _yaml_scalar_mapper(
    location: Location, context: str, start: int, scalar: YamlScalar
) -> Callable[[AnalyzerFinding], None]:
    occurrence = 0

    def enclose(finding: AnalyzerFinding) -> None:
        nonlocal occurrence
        occurrence += 1
        decoded_line = finding.location.start_line
        # Decoded coordinates must never escape through an interrupted
        # finding-budget prefix or Python-specific reconciliation.
        finding.location = replace(location)
        finding.context = context
        finding.evidence = {
            key: value for key, value in finding.evidence.items() if not key.startswith("_")
        }
        finding.evidence.update(
            {
                static_runner._VIEW_START_EVIDENCE: start,
                "yaml_scalar": {
                    "location_precision": "enclosing_expression",
                    "source_start_offset": scalar.start,
                    "source_end_offset": scalar.end,
                    "decoded_start_line": decoded_line,
                    "decoded_occurrence": occurrence,
                },
            }
        )

    return enclose


def _unsupported_outer_shell_notation_spans(
    content: str, ranges: list[tuple[int, int]], check_runtime: Callable[[], None]
) -> Iterator[tuple[int, int]]:
    """Nominate unsupported documentation notation, without proving execution."""
    starts = [start for start, _end in ranges]
    lines = logical_line_starts(content)
    remaining_work = 8 * len(content) + _ROOT_GLOB_COMMAND_CHARS
    quoted_prefixes = re.compile(r"(?<![\w$\\])['\"]")
    for candidate in re.finditer(r"(?<![\w$./\\-])([a-z]+)[ \t]+-c[ \t]+'", content):
        check_runtime()
        if candidate[1] not in _SHELL_COMMAND_STRING_SHELLS:
            continue
        start, quote = candidate.start(), candidate.end() - 1
        index = bisect_right(starts, start) - 1
        if index >= 0 and start < ranges[index][1]:
            continue
        line_index = bisect_right(lines, start) - 1
        begin = lines[line_index]
        end = lines[line_index + 1] if line_index + 1 < len(lines) else len(content)
        if end - begin > _ROOT_GLOB_COMMAND_CHARS:
            continue
        remaining_work -= end - begin
        if remaining_work < 0:
            return
        close = content.find("'", quote + 1, end)
        inline = bisect_right(starts, quote)
        if close < 0 or inline >= len(ranges) or not ranges[inline][1] <= close:
            continue
        # The complete quoted operand is the only supported notation here.
        # A suffix such as an apostrophe-s supplies no new command boundary.
        literal = content[quote : close + 1]
        remaining_work -= len(literal)
        if remaining_work < 0:
            return
        parsed, parsed_end, limited = _next_shell_invocation_word(literal, 0, check_runtime)
        check_runtime()
        if parsed is None or limited or parsed_end != len(literal):
            continue
        denied = False
        quoted_through = begin
        for earlier in quoted_prefixes.finditer(content, begin, start):
            check_runtime()
            if earlier.start() < quoted_through:
                continue
            word = content[earlier.start() : end]
            remaining_work -= len(word)
            if remaining_work < 0:
                return
            owned, owned_end, limited = _next_shell_invocation_word(word, 0, check_runtime)
            check_runtime()
            if owned is None or limited or candidate.end() <= earlier.start() + owned_end:
                # Optional metadata never borrows an unproved quoted prefix.
                # This denial affects no parser result or finding producer.
                denied = True
                break
            quoted_through = earlier.start() + owned_end
        if not denied:
            yield start, close + 1


@dataclass(frozen=True)
class _PreparedYamlAnalysis:
    parser: _YamlParserAnalysis
    check_runtime: Callable[[], None]

    def inspection_notices(self) -> list[tuple[int, int]]:
        """Notice unsupported prose command notation, without executing it."""
        content = self.parser.content
        if "eval" not in content and "-c" not in content:
            return []
        roles = semgrep_rule_scalar_roles(content, self.check_runtime)
        notices: dict[tuple[int, int], None] = {}
        for scalar in self.parser.spans.scalars:
            self.check_runtime()
            if (
                not roles
                or roles.get(scalar.start) != "message"
                or ("eval" not in scalar.value and "-c" not in scalar.value)
            ):
                continue
            ranges: list[tuple[int, int]] = []
            _markdown_shell_text(scalar.value, self.check_runtime, inline_code_ranges=ranges)
            if not ranges:
                continue
            ranges.sort()
            starts = [start for start, _end in ranges]
            lines = logical_line_starts(scalar.value)
            exact_source = content[scalar.body_start : scalar.body_end] == scalar.value

            def candidates(
                value: str,
                inline_ranges: list[tuple[int, int]],
                inline_starts: list[int],
                line_starts: list[int],
            ) -> Iterator[tuple[int, int]]:
                for candidate in re.finditer(r"(?<![\w$])eval[ \t]+['\"]", value):
                    self.check_runtime()
                    index = bisect_right(inline_starts, candidate.start()) - 1
                    line = line_starts[bisect_right(line_starts, candidate.start()) - 1]
                    # Only same-line prose following a native inline example is
                    # nominated. Native bodies and code blocks supply no notice.
                    if index >= 0 and line <= inline_ranges[index][1] <= candidate.start():
                        yield candidate.start(), candidate.end()
                yield from _unsupported_outer_shell_notation_spans(
                    value, inline_ranges, self.check_runtime
                )

            for start, end in candidates(scalar.value, ranges, starts, lines):
                span = (
                    (scalar.body_start + start, scalar.body_start + end)
                    if exact_source
                    else (scalar.start, scalar.end)
                )
                notices[span] = None
                if len(notices) >= MAX_FINDING_OUTPUT_RECORDS:
                    return list(notices)
                if not exact_source:
                    break
        return list(notices)

    def analyze(
        self, content: str, file_path: str, file_type: str, source_view: SecurityTextView
    ) -> list[AnalyzerFinding]:
        findings = analyze(
            content,
            file_path,
            file_type,
            check_runtime=self.check_runtime,
            defer_variable_reconciliation=True,
        )
        if file_type != "yaml":
            return findings
        source_start = _raw_source_start(
            content, source_view, self.parser.content, self.check_runtime
        )
        if source_start is None:
            return findings
        locations = SourceLocationIndex(content, file_path)
        for scalar in self.parser.spans.scalars:
            self.check_runtime()
            if not self.parser.can_emit(scalar):
                continue
            start, end = scalar.start - source_start, scalar.end - source_start
            if not 0 <= start < end <= len(content):
                continue
            if self.parser.content[scalar.body_start : scalar.body_end] == scalar.value:
                continue
            enclose = _yaml_scalar_mapper(
                locations.location(start, end), get_context(content, start), start, scalar
            )
            with map_analyzer_findings(enclose):
                findings.extend(
                    analyze(scalar.value, file_path, "shell", check_runtime=self.check_runtime)
                )
        return findings


def prepare_analysis(
    content: str, file_type: str, check_runtime: Callable[[], None]
) -> _PreparedYamlAnalysis | None:
    if file_type != "yaml":
        return None
    parser = prepare_parser_analysis(content, file_type, check_runtime)
    return _PreparedYamlAnalysis(parser, check_runtime) if parser is not None else None


def has_bounded_parse_exhaustion(
    content: str,
    check_runtime: Callable[[], None],
    *,
    file_type: str = "shell",
    complete_context: bool = True,
    prepared_analysis: object | None = None,
    source_view: SecurityTextView | None = None,
    python_import_check: Callable[[Callable[[], None]], bool] | None = None,
    python_stdlib_check: Callable[[str, Callable[[], None]], bool] | None = None,
    python_docstring_check: Callable[[Callable[[], None]], bool] | None = None,
) -> bool:
    """Return whether the bounded static parser leaves an expression unresolved."""
    return (
        bounded_parse_diagnostic(
            content,
            check_runtime,
            file_type=file_type,
            complete_context=complete_context,
            prepared_analysis=prepared_analysis,
            source_view=source_view,
            python_import_check=python_import_check,
            python_stdlib_check=python_stdlib_check,
            python_docstring_check=python_docstring_check,
        )
        is not None
    )


def _message_shell_words(
    content: str,
    check_runtime: Callable[[], None],
    remaining_work: list[int],
    diagnostics: list[StaticParserDiagnostic],
) -> Iterator[tuple[int, int, str]]:
    """Enumerate full words with the existing quote/substitution reader."""
    cursor = 0
    while cursor < len(content):
        check_runtime()
        word_start = [cursor]
        word, end, limited = _next_shell_invocation_word(
            content, cursor, check_runtime, diagnostics=diagnostics, source_start=word_start
        )
        remaining_work[0] -= max(1, end - cursor)
        if remaining_work[0] < 0 or limited:
            if limited and not diagnostics:
                diagnostics.append(
                    StaticParserDiagnostic(
                        ParserCause.BOUNDARY_UNRESOLVED,
                        ParserCheck.COMMAND_WORD_BOUNDARY,
                        word_start[0],
                        max(word_start[0] + 1, end),
                        ParserUncheckedScope.COMMAND_WORD,
                    )
                )
            return
        start = word_start[0]
        if word is None:
            if content[start : start + 1] == "#":
                line_end = LOGICAL_LINE_BREAK.search(content, start)
                cursor = line_end.end() if line_end else len(content)
            else:
                cursor = max(cursor + 1, end + 1)
            continue
        cursor = end
        yield start, end, word


def _inline_shell_execution_diagnostic(
    content: str,
    check_runtime: Callable[[], None],
    *,
    projected: str,
    ranges: list[tuple[int, int]],
    possessives: set[int],
    raw_diagnostic: StaticParserDiagnostic | None,
) -> StaticParserDiagnostic | None:
    """Check source-owned execution consumers without entering Markdown parsing."""
    work_limit = 8 * len(content) + _ROOT_GLOB_COMMAND_CHARS
    remaining_work = [work_limit]
    raw_words: set[int] = set()

    def limited() -> StaticParserDiagnostic:
        return raw_diagnostic or StaticParserDiagnostic(
            ParserCause.RESOURCE_LIMIT,
            ParserCheck.MARKDOWN_LITERAL_OWNERSHIP,
            0,
            len(content),
            ParserUncheckedScope.REMAINING_INPUT,
            measurements={
                "observed_characters": work_limit - remaining_work[0],
                "limit_characters": work_limit,
            },
            observed_is_lower_bound=True,
        )

    range_starts = [start for start, _end in ranges]

    def inline_end(start: int) -> int | None:
        index = bisect_right(range_starts, start) - 1
        return ranges[index][1] if index >= 0 and start < ranges[index][1] else None

    def output_end(start: int, native_starts: set[int]) -> int | None:
        return inline_end(start) or (len(content) if start in native_starts else None)

    def binding_starts(
        source: str,
        native_starts: set[int],
        lexical_diagnostics: list[StaticParserDiagnostic],
        projected_source: bool,
    ) -> Iterator[int]:
        skip_until = 0
        for start, _end, word in _message_shell_words(
            source, check_runtime, remaining_work, lexical_diagnostics
        ):
            if start < skip_until:
                continue
            if (
                projected_source
                and start not in raw_words
                and start not in native_starts
                and inline_end(start) is None
            ):
                continue
            if word in {"echo", "printf"}:
                spans: list[tuple[int, int]] = []
                source_span = [start, start]
                # These are structural argument roles, not builtin trust.
                _command_string_from_clause(
                    source,
                    start,
                    check_runtime,
                    source_span=source_span,
                    data_argument_spans=spans,
                    output_binding_proven=True,
                    output_argument_end=output_end(start, native_starts),
                )
                remaining_work[0] -= max(1, source_span[1] - start)
                if remaining_work[0] < 0:
                    return
                if spans:
                    skip_until = spans[-1][1]
            yield start

    # Prose may place execution consumers outside an inline span. Inspect the
    # original commands first: masking backticks inside a quoted shell -c
    # argument must not replace executable substitution with display text.
    raw_consumer_chars = list(content)
    for apostrophe in possessives:
        check_runtime()
        raw_consumer_chars[apostrophe] = " "
    raw_consumer = "".join(raw_consumer_chars)
    native_starts = set(_nonempty_shell_clause_starts(raw_consumer, check_runtime))
    remaining_work[0] -= len(raw_consumer)
    for source_index, source in enumerate((raw_consumer, projected)):
        lexical_diagnostics: list[StaticParserDiagnostic] = []
        output_binding_proven = not _shell_redefines_primitives(
            source,
            check_runtime,
            frozenset({"echo", "printf"}),
            candidate_starts=binding_starts(
                source, native_starts, lexical_diagnostics, source_index == 1
            ),
            remaining_work=remaining_work,
        )
        if lexical_diagnostics:
            return raw_diagnostic or lexical_diagnostics[0]
        if remaining_work[0] < 0:
            return limited()
        skip_until = 0
        startup_exposure = [False]
        startup_diagnostics: list[StaticParserDiagnostic] = []
        for start, _word_end, _word in _message_shell_words(
            source, check_runtime, remaining_work, lexical_diagnostics
        ):
            if source_index == 0:
                raw_words.add(start)
            if start < skip_until:
                continue
            if not startup_exposure[0]:
                startup_exposure[0] = _shell_clause_sets_startup(
                    source,
                    start,
                    check_runtime,
                    remaining_work,
                    startup_diagnostics,
                    work_limit=work_limit,
                )
            if remaining_work[0] < 0:
                return limited()
            source_span = [start, start]
            diagnostics: list[StaticParserDiagnostic] = []
            argument_spans: list[tuple[int, int]] = []
            found, command = _command_string_from_clause(
                source,
                start,
                check_runtime,
                startup_exposure=startup_exposure,
                startup_diagnostics=startup_diagnostics,
                diagnostics=diagnostics,
                source_span=source_span,
                data_argument_spans=argument_spans,
                output_binding_proven=output_binding_proven,
                output_argument_end=output_end(start, native_starts),
            )
            remaining_work[0] -= max(1, source_span[1] - start)
            if remaining_work[0] < 0:
                return limited()
            if argument_spans:
                skip_until = argument_spans[-1][1]
            if not found:
                continue
            if command is None:
                return (
                    diagnostics[0]
                    if diagnostics
                    else raw_diagnostic
                    or StaticParserDiagnostic(
                        ParserCause.BOUNDARY_UNRESOLVED,
                        ParserCheck.COMMAND_STRING_RUNTIME,
                        start,
                        max(start + 1, source_span[1]),
                        ParserUncheckedScope.COMMAND_STRING,
                    )
                )
            remaining_work[0] -= len(command)
            if remaining_work[0] < 0:
                return limited()
            diagnostic = bounded_parse_diagnostic(command, check_runtime, file_type="shell")
            if diagnostic is not None:
                return diagnostic.enclosed(start, max(start + 1, source_span[1]))
        if lexical_diagnostics:
            return raw_diagnostic or lexical_diagnostics[0]
        if remaining_work[0] < 0:
            return limited()
    return None


def _message_inline_runtime_diagnostic(
    content: str,
    check_runtime: Callable[[], None],
    raw_diagnostic: StaticParserDiagnostic | None,
) -> StaticParserDiagnostic | None:
    """Refine an existing, source-owned legacy-backtick limitation only."""
    if raw_diagnostic is None or (
        raw_diagnostic.cause is not ParserCause.RUNTIME_DEPENDENT
        or raw_diagnostic.check not in {ParserCheck.PRINTF_INVOCATION, ParserCheck.COMMAND_IDENTITY}
        or raw_diagnostic.location_precision != "source_span"
    ):
        return raw_diagnostic
    ranges: list[tuple[int, int]] = []
    possessives: set[int] = set()
    projected = _markdown_shell_text(
        content,
        check_runtime,
        inline_code_ranges=ranges,
        inline_possessive_apostrophes=possessives,
    )
    if (
        not ranges
        or (raw_diagnostic is not None and (raw_diagnostic.start, raw_diagnostic.end) not in ranges)
        or "`" in projected
    ):
        return raw_diagnostic
    if raw_diagnostic.check is ParserCheck.COMMAND_IDENTITY:
        # Only refine identity uncertainty produced by the existing nested
        # substitution reader. Unrelated execution diagnostics stay intact.
        details: list[StaticParserDiagnostic] = []
        _printf_invocation_arguments(
            content[raw_diagnostic.start : raw_diagnostic.end],
            runtime_command_context=True,
            check_runtime=check_runtime,
            diagnostics=details,
        )
        if not details or details[0].check is not ParserCheck.COMMAND_IDENTITY:
            return raw_diagnostic
    diagnostic = _inline_shell_execution_diagnostic(
        content,
        check_runtime,
        projected=projected,
        ranges=ranges,
        possessives=possessives,
        raw_diagnostic=raw_diagnostic,
    )
    if diagnostic is not None:
        return diagnostic
    return _markdown_structure_diagnostic(content, check_runtime)


def _markdown_structure_diagnostic(
    content: str,
    check_runtime: Callable[[], None],
    *,
    complete_context: bool = True,
    prepared_analysis: object | None = None,
    source_view: SecurityTextView | None = None,
    native_argument_spans: tuple[tuple[int, int], ...] = (),
    native_argument_work: list[int] | None = None,
) -> StaticParserDiagnostic | None:
    """Retain the Markdown punctuation proof independently of execution checks."""
    native_options = (
        {
            "native_argument_spans": native_argument_spans,
            "native_argument_work": native_argument_work,
        }
        if native_argument_spans
        else {}
    )
    exhausted = _has_bounded_parse_exhaustion(
        content,
        check_runtime,
        file_type="markdown",
        complete_context=complete_context,
        prepared_analysis=prepared_analysis,
        source_view=source_view,
        **native_options,
    )
    if not complete_context:
        return replace(exhausted, full_input_checked=False) if exhausted is not None else None
    if exhausted is None:
        return None
    # A possessive such as "reference's" in prose is punctuation, yet the
    # lexical reading can leave it open as a shell quote to the end of the
    # file. Retry with the prose reading. Masking an apostrophe can also turn
    # a later closing quote into an opener, so the prose reading may only
    # resolve a limit of the lexical one, never introduce one.
    return _has_bounded_parse_exhaustion(
        content,
        check_runtime,
        file_type="markdown",
        word_apostrophes=True,
        prepared_analysis=prepared_analysis,
        source_view=source_view,
        **native_options,
    )


def _is_inline_make_display_value(
    content: str, check_runtime: Callable[[], None], remaining_work: list[int]
) -> bool:
    """Retain the whole-expression display reading, without evaluating Make values."""
    if not content.startswith(("$(", "${", " ", "\t")):
        return False
    remaining_work[0] -= len(content)
    if remaining_work[0] < 0:
        return False
    check_runtime()
    # Only horizontal padding belongs to this whole native display value.
    padded = content.strip(" \t")
    if padded != content:
        remaining_work[0] -= len(content)
        if remaining_work[0] < 0:
            return False
        content = padded
    if not content.startswith(("$(", "${")):
        return False
    # Reuse the bounded expansion reader; the narrower grammar below also
    # rejects shell quoting and unproved Make functions or indirect names.
    reader = _skip_command_substitution if content[1] == "(" else _skip_parameter_expansion
    if reader(content, 0, len(content), check_runtime) != len(content):
        return False
    cursor = 0

    def advance() -> None:
        nonlocal cursor
        if cursor % 256 == 0:
            check_runtime()
        remaining_work[0] -= 1
        cursor += 1

    def expression(depth: int) -> bool:
        if depth >= 8 or remaining_work[0] < 0:
            return False
        closer = ")" if content[cursor : cursor + 2] == "$(" else "}"
        advance()
        advance()
        name_start = cursor
        while cursor < len(content) and content[cursor] in _SHELL_ASSIGNMENT_NAME_CHARACTERS:
            advance()
        name = content[name_start:cursor]
        if not name or name[0].isdigit() or name in {"shell", "file", "eval", "call", "guile"}:
            return False
        if content[cursor : cursor + 1] == closer:
            advance()
            return True
        arities = {"error": {1}, "strip": {1}, "if": {2, 3}, "foreach": {3}}
        if closer != ")" or name not in arities or content[cursor : cursor + 1] not in {" ", "\t"}:
            return False
        argument_start = cursor
        arguments = 1
        while cursor < len(content) and remaining_work[0] >= 0:
            character = content[cursor]
            if character == closer:
                advance()
                return arguments in arities[name]
            if character == ",":
                if (
                    name == "foreach"
                    and arguments == 1
                    and re.fullmatch(
                        r"[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*", content[argument_start:cursor]
                    )
                    is None
                ):
                    return False
                arguments += 1
                if arguments > max(arities[name]):
                    return False
            elif content[cursor : cursor + 2] in {"$(", "${"}:
                if not expression(depth + 1):
                    return False
                continue
            elif character in "$(){}'\"`\\;|&<>\r\n#[]":
                return False
            advance()
        return False

    return expression(0) and cursor == len(content) and remaining_work[0] >= 0


def _powershell_property_argument_spans(
    content: str,
    check_runtime: Callable[[], None],
    remaining_work: list[int],
    *,
    bindings_proven: bool = False,
) -> list[tuple[int, int]]:
    """Own only native quoted arguments whose subexpressions read member values."""
    if not bindings_proven or "$(" not in content or '"' not in content:
        return []
    remaining_work[0] -= 2 * len(content)
    if remaining_work[0] < 0:
        return []
    source = powershell_source(content, check_runtime)
    if source is None or source.invocations:
        return []
    projection = _PowerShellProjection(content, check_runtime)
    try:
        projection.code(0, None, "top", 0)
    except _PowerShellOwnershipUnprovenError:
        return []
    native_strings = {(string.start, string.end) for string in source.strings if not string.invoked}
    spans = []
    for segment in projection.segments:
        check_runtime()
        if segment.frame != "top" or segment.command is None or segment.captured:
            continue
        if segment.command not in _POWERSHELL_PATH_VALUE_COMMANDS and not segment.owns_messages():
            continue
        for start, end, holes in segment.strings:
            check_runtime()
            if (start, end) not in native_strings or content[start] != '"' or not holes:
                continue
            if all(
                re.fullmatch(
                    r"\$[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+",
                    content[opening + 2 : closing - 1],
                )
                is not None
                for opening, closing in holes
            ):
                spans.append((start, end))
    return spans


def _owned_inline_command_diagnostic(
    content: str,
    check_runtime: Callable[[], None],
    remaining_work: list[int],
    *,
    executing: bool = False,
    depth: int = 0,
    powershell_value_bindings_proven: bool = False,
    property_argument_spans: tuple[tuple[int, int], ...] | None = None,
) -> StaticParserDiagnostic | None:
    """Inspect only native-owned code bodies and their explicit executable operands."""
    remaining_work[0] -= len(content)
    scope_ends: list[int] = []
    backtick_starts: set[int] = set()
    aliases: set[str] = set()
    invoked: dict[str, tuple[int, int]] = {}
    startup = [False]
    startup_diagnostics: list[StaticParserDiagnostic] = []
    printf_allowed = not _shell_redefines_command(content, check_runtime)

    def limit(start: int = 0) -> StaticParserDiagnostic:
        return StaticParserDiagnostic(
            ParserCause.RESOURCE_LIMIT,
            ParserCheck.MARKDOWN_LITERAL_OWNERSHIP,
            start,
            len(content),
            ParserUncheckedScope.REMAINING_INPUT,
        )

    # A native display value does not independently prove POSIX execution.
    # Its raw bytes still pass the existing structure and finding producers.
    check_runtime()
    if remaining_work[0] < 0 or depth >= 8:
        return limit()
    if not executing and _is_inline_make_display_value(content, check_runtime, remaining_work):
        return None
    value_spans = (
        []
        if executing
        else list(property_argument_spans)
        if property_argument_spans is not None
        else _powershell_property_argument_spans(
            content,
            check_runtime,
            remaining_work,
            bindings_proven=powershell_value_bindings_proven,
        )
    )
    if remaining_work[0] < 0:
        return limit()
    property_spans = sorted(value_spans)
    property_starts = [start for start, _end in property_spans]
    # Explicit eval/shell operands already have POSIX execution semantics.
    value_candidates = () if executing else re.finditer(r"\$\(", content)
    for candidate in value_candidates:
        check_runtime()
        start = candidate.start()
        if not start or content[start - 1] != '"':
            continue
        property_index = bisect_right(property_starts, start) - 1
        if property_index >= 0 and start < property_spans[property_index][1]:
            # This exact argument already has the narrower property-value proof.
            continue
        # Reuse the existing finite value proof before either a whole quoted
        # word or its nested expression is interpreted as a POSIX command.
        boundary = content.find("\n", start)
        if boundary < 0:
            boundary = len(content)
        carriage_return = content.find("\r", start, boundary)
        if carriage_return >= 0:
            boundary = carriage_return
        remaining_work[0] -= boundary - start
        if remaining_work[0] < 0:
            return limit(start)
        end = _skip_command_substitution(content, start, boundary, check_runtime)
        if (
            end is not None
            and content[end : end + 1] == '"'
            and _is_powershell_replace_value_context(
                content, start, end, content[start + 2 : end - 1]
            )
        ):
            value_spans.append((start - 1, end + 1))
    value_spans = sorted(set(value_spans))
    value_starts = [start for start, _end in value_spans]

    for start in _nonempty_shell_clause_starts(
        content,
        check_runtime,
        shell_substitutions=True,
        substitution_scopes=scope_ends,
        backtick_starts=backtick_starts,
    ):
        check_runtime()
        if start in backtick_starts:
            continue
        if remaining_work[0] < 0 or len(scope_ends) + depth >= 8:
            return limit(start)
        end = scope_ends[-1] - 1 if scope_ends else len(content)
        if start >= end:
            continue
        value_index = bisect_right(value_starts, start) - 1
        if value_index >= 0 and start < value_spans[value_index][1]:
            # Only this source-proven quoted value is data. Command heads and
            # other clauses remain independently inspected by the same walk.
            continue
        # A nested scope is copied only within the shared work allowance; all
        # quote/substitution readers see that exact native endpoint as EOF.
        if scope_ends:
            remaining_work[0] -= end
            if remaining_work[0] < 0:
                return limit(start)
            owned = content[:end]
        else:
            owned = content
        word_diagnostics: list[StaticParserDiagnostic] = []
        word_expansions: set[int] = set()
        parsed = _parse_shell_command_word(
            owned,
            start,
            check_runtime=check_runtime,
            enclosing_delimiter=content[end] if scope_ends else None,
            quoted_printf_allowed=printf_allowed,
            diagnostics=word_diagnostics,
            expansion_positions=word_expansions,
        )
        if parsed is None:
            # A display label's unproved quote supplies no executable head.
            # Executed, nested or expanded words retain their own boundaries;
            # the independent Markdown structural pass still precedes this.
            if word_diagnostics and (
                executing
                or scope_ends
                or word_expansions
                or word_diagnostics[0].cause is not ParserCause.BOUNDARY_UNRESOLVED
                or word_diagnostics[0].check is not ParserCheck.COMMAND_WORD_BOUNDARY
            ):
                return word_diagnostics[0]
            continue
        assert parsed.end <= end
        if parsed.limited:
            return parsed.diagnostic or (word_diagnostics[0] if word_diagnostics else limit(start))
        remaining_work[0] -= max(1, parsed.end - start)
        if remaining_work[0] < 0:
            return limit(start)
        if parsed.dynamic and (executing or scope_ends or parsed.text == "$()"):
            return parsed.diagnostic or StaticParserDiagnostic(
                ParserCause.RUNTIME_DEPENDENT,
                ParserCheck.COMMAND_IDENTITY,
                start,
                max(start + 1, parsed.end),
                ParserUncheckedScope.COMMAND_WORD,
            )
        if scope_ends and parsed.text == "printf" and not printf_allowed:
            return StaticParserDiagnostic(
                ParserCause.RUNTIME_DEPENDENT,
                ParserCheck.COMMAND_IDENTITY,
                start,
                parsed.end,
                ParserUncheckedScope.COMMAND_WORD,
            )
        if not parsed.dynamic and content[start : parsed.end] == parsed.text:
            invoked.setdefault(parsed.text, (start, parsed.end))
        if parsed.text == "alias":
            cursor = parsed.end
            for _ in range(_SHELL_COMMAND_STRING_ARGUMENTS):
                check_runtime()
                while cursor < end and owned[cursor] in " \t":
                    cursor += 1
                if cursor >= end or owned[cursor] in "\r\n;|&()#":
                    break
                argument_diagnostics: list[StaticParserDiagnostic] = []
                argument = _parse_shell_command_word(
                    owned, cursor, check_runtime=check_runtime, diagnostics=argument_diagnostics
                )
                if argument is None:
                    return (
                        argument_diagnostics[0]
                        if argument_diagnostics
                        else StaticParserDiagnostic(
                            ParserCause.BOUNDARY_UNRESOLVED,
                            ParserCheck.COMMAND_ARGUMENT_BOUNDARY,
                            cursor,
                            end,
                            ParserUncheckedScope.COMMAND_WORD,
                        )
                    )
                if argument.limited:
                    return argument.diagnostic or limit(cursor)
                remaining_work[0] -= max(1, argument.end - cursor)
                if remaining_work[0] < 0:
                    return limit(cursor)
                name, separator, _value = argument.text.partition("=")
                if separator and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                    aliases.add(name)
                cursor = argument.end
            else:
                return limit(start)
        if not startup[0]:
            startup[0] = _shell_clause_sets_startup(
                owned, start, check_runtime, remaining_work, startup_diagnostics
            )
        operands: list[tuple[int, int]] = []
        diagnostics: list[StaticParserDiagnostic] = []
        source_span = [start, start]
        found, command = _command_string_from_clause(
            owned,
            start,
            check_runtime,
            startup_exposure=startup,
            startup_diagnostics=startup_diagnostics,
            diagnostics=diagnostics,
            source_span=source_span,
            command_operand_spans=operands,
            require_command_identity=executing or bool(scope_ends),
        )
        remaining_work[0] -= max(1, source_span[1] - start)
        if remaining_work[0] < 0:
            return limit(start)
        if (executing or scope_ends) and diagnostics:
            # An unresolved effective command needs no -c/eval operand to
            # remain incomplete inside an already executing native scope.
            return diagnostics[0]
        # Native code can name a command as a reference. Only an actual owned
        # operand establishes an executable string; no following prose is read.
        if not found or not operands:
            continue
        if command is None:
            return diagnostics[0] if diagnostics else limit(start)
        if depth >= 8:
            return limit(start)
        diagnostic = bounded_parse_diagnostic(command, check_runtime, file_type="shell")
        if diagnostic is None:
            diagnostic = _owned_inline_command_diagnostic(
                command, check_runtime, remaining_work, executing=True, depth=depth + 1
            )
        if diagnostic is not None:
            return diagnostic.enclosed(start, max(start + 1, source_span[1]))
    for name in aliases & invoked.keys():
        start, end = invoked[name]
        return StaticParserDiagnostic(
            ParserCause.RUNTIME_DEPENDENT,
            ParserCheck.COMMAND_IDENTITY,
            start,
            end,
            ParserUncheckedScope.COMMAND_WORD,
        )
    return None


def _markdown_split_command_diagnostic(
    content: str,
    check_runtime: Callable[[], None],
    *,
    ranges: list[tuple[int, int]] | None = None,
    projected: str | None = None,
    remaining_work: list[int] | None = None,
) -> StaticParserDiagnostic | None:
    """Inspect a native inline head's required shell operand beyond its delimiter.

    The first read only locates an actual shell ``-c`` operand. The second
    preserves that operand's original bytes, including any child backticks.
    Both reads must agree on its source extent before the owned-code worker
    inspects the bounded command. Unrelated prose never becomes a command seed.
    """
    if ranges is None or projected is None:
        ranges = []
        projected = _markdown_shell_text(content, check_runtime, inline_code_ranges=ranges)
    if remaining_work is None:
        remaining_work = [8 * len(content) + _ROOT_GLOB_COMMAND_CHARS]

    def limit(start: int, end: int) -> StaticParserDiagnostic:
        return StaticParserDiagnostic(
            ParserCause.RESOURCE_LIMIT,
            ParserCheck.MARKDOWN_LITERAL_OWNERSHIP,
            start,
            end,
            ParserUncheckedScope.REMAINING_INPUT,
        )

    def assignment_prefix(start: int, end: int) -> tuple[bool, StaticParserDiagnostic | None]:
        remaining_work[0] -= end - start
        if remaining_work[0] < 0:
            return False, limit(start, end)
        source = content[start:end]
        cursor = 0
        observed = False
        for index in range(_SHELL_COMMAND_STRING_ARGUMENTS + 1):
            check_runtime()
            while cursor < len(source) and source[cursor] in " \t":
                if cursor % 4096 == 0:
                    check_runtime()
                cursor += 1
            if cursor == len(source):
                return observed, None
            if index == _SHELL_COMMAND_STRING_ARGUMENTS:
                return False, limit(start, end)
            prefix = _SHELL_ASSIGNMENT_PREFIX_RE.match(source, cursor)
            if prefix is None:
                return False, None
            diagnostics: list[StaticParserDiagnostic] = []
            word = _parse_shell_command_word(
                source, cursor, check_runtime=check_runtime, diagnostics=diagnostics
            )
            if word is None or word.limited:
                diagnostic = word.diagnostic if word is not None else None
                return False, (
                    (diagnostic or diagnostics[0]).shifted(start)
                    if diagnostic or diagnostics
                    else limit(start, end)
                )
            remaining_work[0] -= max(1, word.end - cursor)
            if remaining_work[0] < 0:
                return False, limit(start, end)
            if source[prefix.end() - 2 : prefix.end()] == "+=":
                # The shared consumer does not model shell append assignment.
                # A bounded native prefix must retain that uncertainty rather
                # than lend a startup context the consumer cannot reconstruct.
                return False, StaticParserDiagnostic(
                    ParserCause.UNSUPPORTED_SYNTAX,
                    ParserCheck.COMMAND_STRING_RUNTIME,
                    start + cursor,
                    start + word.end,
                    ParserUncheckedScope.COMMAND_STRING,
                )
            observed = True
            cursor = word.end
        return False, limit(start, end)

    for body_index, (body_start, body_end) in enumerate(ranges):
        check_runtime()
        body = content[body_start:body_end]
        remaining_work[0] -= len(body)
        if remaining_work[0] < 0:
            return limit(body_start, body_end)
        scopes: list[int] = []
        backticks: set[int] = set()
        for clause_start in _nonempty_shell_clause_starts(
            body,
            check_runtime,
            shell_substitutions=True,
            substitution_scopes=scopes,
            backtick_starts=backticks,
        ):
            if scopes or clause_start in backticks:
                continue
            start = body_start + clause_start
            expansions: set[int] = set()
            head = _parse_shell_command_word(
                body,
                clause_start,
                check_runtime=check_runtime,
                expansion_positions=expansions,
            )
            remaining_work[0] -= max(
                1, (head.end if head is not None else len(body)) - clause_start
            )
            if remaining_work[0] < 0:
                return limit(start, body_end)
            if head is None or head.limited or head.dynamic or expansions:
                # A schema-owned display expression supplies no utility head.
                # Native Markdown's independent worker retains its failures.
                continue
            operands: list[tuple[int, int]] = []
            probe_diagnostics: list[StaticParserDiagnostic] = []
            starts_shell = [False]
            source_span = [start, start]
            _command_string_from_clause(
                projected,
                start,
                check_runtime,
                starts_shell=starts_shell,
                diagnostics=probe_diagnostics,
                source_span=source_span,
                command_operand_spans=operands,
                shell_command_only=True,
                # A projected prose carrier cannot prove utility bindings.
                xargs_override_cache=[True],
            )
            remaining_work[0] -= max(1, source_span[1] - start)
            if remaining_work[0] < 0:
                return limit(start, max(start + 1, source_span[1]))
            if not starts_shell[0] or len(operands) != 1:
                continue
            operand_start, operand_end = operands[0]
            if operand_start < body_end or operand_end <= operand_start:
                # Entirely owned commands remain the native worker's job.
                continue
            if probe_diagnostics and probe_diagnostics[0].cause in {
                ParserCause.RESOURCE_LIMIT,
                ParserCause.BOUNDARY_UNRESOLVED,
            }:
                # A truncated word cannot become complete just because its
                # shortened source extent is copied into a bounded scope.
                return probe_diagnostics[0]
            # Only adjacent native assignment fragments can prefix this
            # already-proven invocation. Prose and physical lines break it.
            owned_start = body_start
            prefix_gaps: list[tuple[int, int]] = []
            for prefix_index in range(body_index - 1, -1, -1):
                prefix_start, prefix_end = ranges[prefix_index]
                check_runtime()
                remaining_work[0] -= owned_start - prefix_end
                if remaining_work[0] < 0:
                    return limit(prefix_end, owned_start)
                if projected[prefix_end:owned_start].strip(" \t") or content[
                    prefix_end:owned_start
                ].strip(" \t`"):
                    break
                prefix, diagnostic = assignment_prefix(prefix_start, prefix_end)
                if diagnostic is not None:
                    return diagnostic
                if not prefix:
                    break
                prefix_gaps.append((prefix_end, owned_start))
                owned_start = prefix_start
            raw = list(content[owned_start:operand_end])
            remaining_work[0] -= len(raw)
            if remaining_work[0] < 0:
                return limit(start, operand_end)
            for gap_start, gap_end in prefix_gaps:
                for offset in range(gap_start, gap_end):
                    if (offset - gap_start) % 4096 == 0:
                        check_runtime()
                    if content[offset] == "`":
                        raw[offset - owned_start] = " "
            # Assignment values retain every original quote/substitution byte.
            for offset in range(body_start, operand_start):
                if (offset - body_start) % 4096 == 0:
                    check_runtime()
                if content[offset] != projected[offset]:
                    if content[offset] != "`" or projected[offset] != " ":
                        return StaticParserDiagnostic(
                            ParserCause.BOUNDARY_UNRESOLVED,
                            ParserCheck.COMMAND_ARGUMENT_BOUNDARY,
                            start,
                            operand_end,
                            ParserUncheckedScope.COMMAND_STRING,
                        )
                    raw[offset - owned_start] = " "
            owned = "".join(raw)
            raw_operands: list[tuple[int, int]] = []
            raw_diagnostics: list[StaticParserDiagnostic] = []
            raw_start = start - owned_start
            raw_span = [raw_start, raw_start]
            raw_shell = [False]
            _command_string_from_clause(
                owned,
                raw_start,
                check_runtime,
                starts_shell=raw_shell,
                diagnostics=raw_diagnostics,
                source_span=raw_span,
                command_operand_spans=raw_operands,
                shell_command_only=True,
                xargs_override_cache=[True],
            )
            remaining_work[0] -= max(1, raw_span[1] - raw_start)
            if remaining_work[0] < 0:
                return limit(start, operand_end)
            expected = [(operand_start - owned_start, operand_end - owned_start)]
            if not raw_shell[0] or raw_operands != expected:
                return (
                    raw_diagnostics[0].shifted(owned_start)
                    if raw_diagnostics
                    else StaticParserDiagnostic(
                        ParserCause.BOUNDARY_UNRESOLVED,
                        ParserCheck.COMMAND_ARGUMENT_BOUNDARY,
                        start,
                        operand_end,
                        ParserUncheckedScope.COMMAND_STRING,
                    )
                )
            if raw_diagnostics and raw_diagnostics[0].cause in {
                ParserCause.RESOURCE_LIMIT,
                ParserCause.BOUNDARY_UNRESOLVED,
            }:
                return raw_diagnostics[0].shifted(owned_start)
            diagnostic = _owned_inline_command_diagnostic(owned, check_runtime, remaining_work)
            if diagnostic is not None:
                return diagnostic.shifted(owned_start)
    return None


_VERILOG_DIRECTIVE_LABEL = re.compile(
    r" `(?:(?:define|undef|ifdef|ifndef|elsif)(?: [A-Za-z_][A-Za-z0-9_]*\*?)?|else|endif|celldefine|endcelldefine) "
)

# UVM's report macros take a static message ID and message, and info reports
# also take a verbosity enum. Elided operands are common in API examples.
_UVM_DISPLAY_STRING = r'"[A-Za-z0-9_ .,:-]{1,64}"'
_UVM_MESSAGE = rf"(?:{_UVM_DISPLAY_STRING}|\.\.\.)"
_UVM_REPORT_LABEL = re.compile(
    rf" `uvm_(?:info\({_UVM_DISPLAY_STRING},[ \t]*{_UVM_MESSAGE},[ \t]*"
    rf"UVM_(?:NONE|LOW|MEDIUM|HIGH|FULL|DEBUG)\)|(?:warning|error|fatal)\("
    rf"{_UVM_DISPLAY_STRING},[ \t]*{_UVM_MESSAGE}\)) "
)


def _markdown_backtick_label(content: str, start: int, end: int) -> bool:
    """Recognize a documented key or directive in an already paired code span."""
    if content[start - 2 : start] != "``" or content.startswith("```", end):
        return False
    # A label is local to the two delimiters and its identifying prose.
    # Keep executable examples and unrecognized expressions with the shell reader.
    if content.startswith(" ` ", start) and end == start + 3:
        return (
            re.search(r"\bbacktick[ \t\r\n(]*``$", content[max(0, start - 32) : start], re.I)
            is not None
        )
    if end - start <= 128 and _UVM_REPORT_LABEL.fullmatch(content, start, end):
        before = content[max(0, start - 32) : start - 2]
        return re.search(r"\b(?:with|using|via|macro)[ \t]+$", before, re.I) is not None
    if end - start > 128 or not _VERILOG_DIRECTIVE_LABEL.fullmatch(content, start, end):
        return False
    # Require a descriptive phrase on both sides. A utility may take a
    # similar-looking string as its argument, e.g. in an inline example.
    before = content[max(0, start - 32) : start - 2]
    if (
        re.search(
            r"\b(?:an?|the|is|are|verilog|systemverilog|active|inactive|plus)[ \t]+$", before, re.I
        )
        is None
    ):
        return False
    after = content[end + 2 : end + 40]
    return (
        re.match(r"[ \t\r\n]+(?:directives?|branches|lines?|list|at lines?|models?)\b", after, re.I)
        is not None
    )


def _markdown_owned_commands_diagnostic(
    content: str,
    check_runtime: Callable[[], None],
    *,
    complete_context: bool,
    prepared_analysis: object | None = None,
    source_view: SecurityTextView | None = None,
    fence_regions: list[tuple[int, int, str]] | None = None,
) -> StaticParserDiagnostic | None:
    if not complete_context:
        return _markdown_structure_diagnostic(
            content,
            check_runtime,
            complete_context=False,
            prepared_analysis=prepared_analysis,
            source_view=source_view,
        )
    ranges: list[tuple[int, int]] = []
    source_only: list[tuple[int, int]] = []
    fenced = [] if fence_regions is None else fence_regions
    projected = _markdown_shell_text(
        content,
        check_runtime,
        inline_code_ranges=ranges,
        unrendered_code=source_only,
        markdown_examples=True,
        fence_regions=fenced,
    )
    for start, end, language in fenced:
        if end >= len(content):
            continue
        section = content[start:end]
        if not language:
            # An unlabelled display can itself contain the start of a shell
            # example. Its body ends at the containing record even when the
            # displayed opener has no matching closing line of its own.
            embedded = re.search(r"(?m)^[ ]{0,3}`{3,}(sh|bash|shell)[ \t]*\r?\n", section)
            if embedded is not None:
                start += embedded.end()
                section = content[start:end]
                language = embedded[1]
        if language in {"yaml", "yml"} and yaml_source_spans(section, check_runtime) is not None:
            inner = bounded_parse_diagnostic(section, check_runtime, file_type="yaml")
        elif language in {"sh", "bash", "shell"} and re.search(
            r"(?m)^[ \t]*(?:eval[ \t]|(?:/bin/)?(?:ba|da|z|k)?sh[ \t]+-[a-zA-Z]*c)",
            section,
        ):
            # Earlier document punctuation cannot own the command string of an
            # explicitly executable fenced example.
            inner = bounded_parse_diagnostic(section, check_runtime, file_type="shell")
        else:
            continue
        if inner is not None:
            return inner.shifted(start)
    remaining_work = [8 * len(content) + _ROOT_GLOB_COMMAND_CHARS]
    property_bindings_proven = False
    if "$(" in content and '"' in content:
        # Binding can change in another native span or fence. Check the whole
        # original source once; retained backticks can escape a binding token.
        remaining_work[0] -= len(content)
        check_runtime()
        property_bindings_proven = (
            "`" not in projected
            and re.search(
                r"\b(?:function|filter|workflow|add-member|(?:update|remove)-typedata|add-type|import-clixml|"
                r"(?:PS)?(?:Script|Code)Property)\b|(?:^|[\s;|&({`])\.[ \t]+\S",
                content,
                re.IGNORECASE | re.MULTILINE,
            )
            is None
            and _powershell_messages_allowed(content, check_runtime)
        )
        check_runtime()
    property_arguments: dict[int, tuple[tuple[int, int], ...]] = {}
    native_arguments: list[tuple[int, int]] = []
    if property_bindings_proven:
        for start, end in ranges:
            check_runtime()
            if content.find("$(", start, end) < 0 or content.find('"', start, end) < 0:
                property_arguments[start] = ()
                continue
            remaining_work[0] -= end - start
            if remaining_work[0] < 0:
                break
            spans = tuple(
                _powershell_property_argument_spans(
                    content[start:end], check_runtime, remaining_work, bindings_proven=True
                )
            )
            property_arguments[start] = spans
            for begin, finish in spans:
                check_runtime()
                native_arguments.append((start + begin, start + finish))
    if remaining_work[0] < 0:
        return StaticParserDiagnostic(
            ParserCause.RESOURCE_LIMIT,
            ParserCheck.MARKDOWN_LITERAL_OWNERSHIP,
            0,
            len(content),
            ParserUncheckedScope.REMAINING_INPUT,
        )
    diagnostic = _markdown_structure_diagnostic(
        content,
        check_runtime,
        complete_context=True,
        prepared_analysis=prepared_analysis,
        source_view=source_view,
        **(
            {
                "native_argument_spans": tuple(native_arguments),
                "native_argument_work": remaining_work,
            }
            if native_arguments
            else {}
        ),
    )
    if diagnostic is not None:
        return diagnostic
    for start, end in (*ranges, *source_only):
        check_runtime()
        if (
            _documented_clause_start(content, start, end)
            or _markdown_syntax_example(content, start, end)
            or _documented_expansion_placeholder(content, start, end)
            or _markdown_backtick_label(content, start, end)
        ):
            continue
        if _documented_path_lookup(content, start, end):
            # The lookup itself still executes. Only its returned directory
            # belongs to the surrounding reference text.
            end = content.index(")", start, end)
            start += 2
        diagnostic = _owned_inline_command_diagnostic(
            content[start:end],
            check_runtime,
            remaining_work,
            powershell_value_bindings_proven=property_bindings_proven,
            **(
                {"property_argument_spans": property_arguments[start]}
                if start in property_arguments
                else {}
            ),
        )
        if diagnostic is not None:
            return diagnostic.shifted(start)
    return _markdown_split_command_diagnostic(
        content,
        check_runtime,
        ranges=ranges,
        projected=projected,
        remaining_work=remaining_work,
    )


_RST_ROLE_DECLARATION = re.compile(r"\.\. role::[ \t]+([a-zA-Z][a-zA-Z0-9-]*)")
_RST_TEXT_CELL = re.compile(
    r" +(?:\* +)?- +:([a-zA-Z][a-zA-Z0-9-]*):"
    r"(?P<open>`)(?P<body>[a-zA-Z][a-zA-Z0-9 ,./()'_-]*)(?P<close>`)[ \t]*"
)


# Traditional typeset notices use one or two opening graves and the
# same number of closing apostrophes. Only alphabetic display terms qualify.
_TYPESET_WORDS = re.compile(
    r"(?<![a-zA-Z0-9_$\\`])(?P<open>`{1,2})(?P<term>[A-Za-z]++(?:[- .\n]++[A-Za-z]++){0,12})"
    r"(?P<close>'{1,2})(?![a-zA-Z0-9_'])"
)
_NOTICE_FENCES = re.compile(r"^(`{3,})(text)?[ \t]*\r?$", re.M)


def _typeset_notice_text(content: str, check_runtime: Callable[[], None]) -> str:
    """Project paired typography inside closed plain-text notices, preserving source offsets."""
    if not re.match(r"^# [^\r\n]{0,80}\b(?:licenses?|notices?)\b", content, re.I):
        return content
    output: list[str] | None = None
    opening: re.Match[str] | None = None
    for fence in _NOTICE_FENCES.finditer(content):
        check_runtime()
        if opening is None:
            if fence[2]:
                opening = fence
            continue
        if fence[2] or len(fence[1]) < len(opening[1]):
            continue
        for term in _TYPESET_WORDS.finditer(content, opening.end(), fence.start()):
            check_runtime()
            if len(term["open"]) != len(term["close"]):
                continue
            # Retain actual shell clauses, escapes and command substitution
            # wherever the surrounding physical line can consume this term.
            begin = content.rfind("\n", max(opening.end(), term.start() - 512), term.start()) + 1
            end = content.find("\n", term.end(), min(fence.start(), term.end() + 512))
            if (
                not begin
                or end < 0
                or re.search(r'[$\\|<>&"]|\b(?:eval|(?:ba)?sh)\b', content[begin:end])
            ):
                continue
            if output is None:
                output = list(content)
            for mark in ("open", "close"):
                output[term.start(mark) : term.end(mark)] = " " * len(term[mark])
        opening = None
    return content if output is None else "".join(output)


def _rst_table_role_text(content: str, check_runtime: Callable[[], None]) -> str:
    """Project plain interpreted-text roles in top-level reStructuredText list tables."""
    if ".. list-table::" not in content or ".. role::" not in content or content.startswith("#!"):
        return content
    roles: set[str] = set()
    output: list[str] | None = None
    in_table = False
    offset = 0
    for line in content.splitlines(keepends=True):
        check_runtime()
        body = line.rstrip("\r\n")
        if body and not body[0].isspace():
            in_table = re.fullmatch(r"\.\. list-table::(?:[ \t]+[^\r\n]*)?", body) is not None
            if declaration := _RST_ROLE_DECLARATION.match(body):
                name = declaration[1]
                # A named role inheriting code/raw semantics cannot own prose.
                if body[declaration.end() :].strip():
                    roles.discard(name)
                else:
                    roles.add(name)
            elif body.startswith(".. include::"):
                roles.clear()
        elif in_table and ("::" in body or body.lstrip().startswith(">>>")):
            # A nested directive or literal block may contain verbatim rows.
            in_table = False
        elif in_table and (cell := _RST_TEXT_CELL.fullmatch(body)) and cell[1] in roles:
            text = cell["body"]
            possessives = list(re.finditer(r"(?<=[a-zA-Z])'(?=s\b)", text))
            if len(possessives) == text.count("'"):
                if output is None:
                    output = list(content)
                output[offset + cell.start("open")] = " "
                output[offset + cell.start("close")] = " "
                for mark in possessives:
                    output[offset + cell.start("body") + mark.start()] = " "
        offset += len(line)
    return content if output is None else "".join(output)


def _audited_table_row(
    content: str, diagnostic: StaticParserDiagnostic, check_runtime: Callable[[], None]
) -> str | None:
    """Independently inspect a raw overflow record and its actual GFM cells."""
    if diagnostic.cause is ParserCause.RESOURCE_LIMIT:
        return None
    pos = diagnostic.start
    start = content.rfind("\n", 0, pos) + 1
    finish = content.find("\n", pos, start + 4097)
    if finish < 0:
        finish = len(content)
    if finish - start > 4096 or not _TABLE_SOURCE_ALTERNATION.search(content, start, finish):
        return None
    records: list[tuple[int, int, int, int]] = []
    _markdown_shell_text(content, check_runtime, overflow_row=records)
    for head, body, lo, hi in records:
        if not lo <= pos < hi:
            continue
        raw = content[lo:hi]
        # Fixed directory lookups in declared reference text are data producers.
        # Preserve the complete command and arguments for the raw command pass.
        tokens = list(raw)
        marked = list(re.finditer(r"(?<![\\`])`([^\n`]+)`(?!`)", raw))
        if 2 * len(marked) != raw.count("`"):
            return None
        remaining_work = [8 * len(raw) + _ROOT_GLOB_COMMAND_CHARS]
        for match in marked:
            a, b = match.span(1)
            value = raw[a:b]
            if _documented_path_lookup(raw, a, b):
                close = raw.index(")", a, b)
                tokens[a] = tokens[a + 1] = tokens[close] = " "
                value = raw[a + 2 : close]
            if _owned_inline_command_diagnostic(value, check_runtime, remaining_work) is not None:
                return None
        source = "".join(tokens)
        if _has_bounded_parse_exhaustion(source, check_runtime, file_type="other") is not None:
            return None
        header = content[head:body]
        if (
            _markdown_owned_commands_diagnostic(
                header + source, check_runtime, complete_context=True
            )
            is not None
        ):
            return None
        # Both complete local readings passed. Only the misleading delimiter
        # bytes change in the cross-record word view; every source operand and
        # the independent raw finding pass keep their original positions.
        for match in marked:
            tokens[match.start()] = tokens[match.end() - 1] = " "
        return content[:lo] + "".join(tokens) + content[hi:]
    return None


def _forwarded_shell_diagnostic(
    content: str,
    diagnostic: StaticParserDiagnostic,
    check_runtime: Callable[[], None],
    source_view: SecurityTextView | None,
    prepared_analysis: object | None,
) -> StaticParserDiagnostic | None:
    proof = positional_shell_callers(content, diagnostic.start, diagnostic.end, check_runtime)
    if proof is None:
        return diagnostic
    if source_view is not None and source_view.name != "raw":
        if (
            source_view.name != "normalized"
            or not isinstance(prepared_analysis, _FiniteShellSource)
            or source_view.text != content
        ):
            return diagnostic
        physical = positional_shell_callers(
            prepared_analysis.content,
            source_view.source_offset(diagnostic.start),
            source_view.source_end_offset(diagnostic.end - 1),
            check_runtime,
        )
        if (
            physical is None
            or physical.closed != proof.closed
            or not _FiniteShellSource(prepared_analysis.content, physical.scopes).owns(
                source_view, list(proof.scopes), check_runtime
            )
        ):
            return diagnostic
    candidate = None
    for caller in proof.callers:
        check_runtime()
        if caller.program is None:
            candidate = replace(
                diagnostic, start=caller.start, end=caller.end, location_precision="source_span"
            )
            break
        # Inspect the recovered literal with ordinary command-string semantics,
        # including nested commands, destructive effects and independent limits.
        nested = _has_bounded_parse_exhaustion(
            "sh -c " + shlex.quote(caller.program), check_runtime, file_type="shell"
        )
        if nested is not None:
            candidate = nested.enclosed(caller.start, caller.end)
            break
    if candidate is None:
        # A top-level function survives sourcing, even when this script calls it
        # only with literal arguments. The complete input inventory is needed
        # before claiming these are all callers in the submitted artifact.
        sole_original = (
            isinstance(prepared_analysis, _FiniteShellSource)
            and prepared_analysis.sole_original_shell
            and (
                prepared_analysis.content == content
                or (source_view is not None and source_view.name == "normalized")
            )
        )
        if not (proof.closed and sole_original):
            return diagnostic
    start, end = proof.argument
    # This diagnostic pass replaces only the positional argument in the
    # declaration. Finding collection and caller inspection retain every byte.
    projected = content[:start] + "':'".ljust(end - start) + content[end:]
    other = _has_bounded_parse_exhaustion(projected, check_runtime, file_type="shell")
    if other is not None and (candidate is None or other.start <= candidate.start):
        return other
    return candidate


def _normalized_bash_comment_diagnostic(
    content: str,
    diagnostic: StaticParserDiagnostic,
    check_runtime: Callable[[], None],
    view: SecurityTextView,
    original: _FiniteShellSource,
) -> StaticParserDiagnostic | None:
    if view.text != content or content[diagnostic.start : diagnostic.start + 1] != "`":
        return diagnostic
    derived = bash_syntax(content, check_runtime)
    if derived is None or not any(lo <= diagnostic.start < hi for lo, hi in derived.comments):
        return diagnostic
    physical = bash_syntax(original.content, check_runtime)
    if physical is None:
        return diagnostic
    physical_comments = set(physical.comments)
    projected = list(content)
    replaced_origin = False
    for lo, hi in derived.comments:
        check_runtime()
        comment = content[lo:hi]
        if "`" not in comment:
            continue
        # Normalization can manufacture a comment opener or delimiter. Both
        # complete native parses must own this exact, one-to-one source range.
        span = (view.source_offset(lo), view.source_end_offset(hi - 1))
        if span not in physical_comments or not _FiniteShellSource(original.content, (span,)).owns(
            view, [(lo, hi)], check_runtime
        ):
            continue
        projected[lo:hi] = _blank_line_local_paired_backticks(comment)
        if lo <= diagnostic.start < hi and projected[diagnostic.start] == " ":
            replaced_origin = True
    if not replaced_origin:
        return diagnostic
    # Leave all shell operands, executable substitutions, quoted strings and
    # heredocs in the derived view intact, including independent later limits.
    return _has_bounded_parse_exhaustion(
        "".join(projected),
        check_runtime,
        file_type="shell",
        source_view=view,
        prepared_analysis=original,
    )


def bounded_parse_diagnostic(
    content: str,
    check_runtime: Callable[[], None],
    *,
    file_type: str = "shell",
    complete_context: bool = True,
    _resolve_forwarded: bool = True,
    prepared_analysis: object | None = None,
    source_view: SecurityTextView | None = None,
    python_import_check: Callable[[Callable[[], None]], bool] | None = None,
    python_stdlib_check: Callable[[str, Callable[[], None]], bool] | None = None,
    python_docstring_check: Callable[[Callable[[], None]], bool] | None = None,
) -> StaticParserDiagnostic | None:
    """Explain the existing first incomplete parser scope without reparsing it."""
    if file_type == "text" and complete_context:
        content = _typeset_notice_text(content, check_runtime)
    if file_type == "rst":
        if complete_context:
            content = _rst_table_role_text(content, check_runtime)
        file_type = "other"
    if file_type == "markdown":
        fenced: list[tuple[int, int, str]] = []
        original = _markdown_owned_commands_diagnostic(
            content,
            check_runtime,
            complete_context=complete_context,
            prepared_analysis=prepared_analysis,
            source_view=source_view,
            fence_regions=fenced,
        )
        if original is not None and complete_context:
            projected = _audited_table_row(content, original, check_runtime)
            if projected is not None:
                original = _markdown_owned_commands_diagnostic(
                    projected, check_runtime, complete_context=True
                )
        if original is not None and original.check is ParserCheck.COMMAND_WORD_BOUNDARY:
            for start, end, language in fenced:
                if start <= original.start < end < len(content) and language in {
                    "bash",
                    "sh",
                    "shell",
                }:
                    detail = fenced_redirect_diagnostic(
                        content[start:end],
                        original.start - start,
                        check_runtime,
                        stop=original.end - start,
                    )
                    if detail is not None:
                        original = detail.shifted(start)
                    break
        if complete_context:
            for start, end, language in fenced:
                if language not in {"make", "makefile", "gmake"} or end >= len(content):
                    continue
                for _, _, diagnostic in _make_output_recipes(content[start:end], check_runtime):
                    if diagnostic and (
                        original is None or start + diagnostic.start < original.start
                    ):
                        return diagnostic.shifted(start)
        return original
    exhausted = _has_bounded_parse_exhaustion(
        content,
        check_runtime,
        file_type=file_type,
        complete_context=complete_context,
        prepared_analysis=prepared_analysis,
        source_view=source_view,
        python_import_check=python_import_check,
        python_stdlib_check=python_stdlib_check,
        python_docstring_check=python_docstring_check,
    )
    if (
        file_type == "shell"
        and complete_context
        and exhausted is not None
        and _resolve_forwarded
        and exhausted.check is ParserCheck.COMMAND_IDENTITY
        and (
            source_view is None
            or source_view.name == "raw"
            or (
                source_view.name == "normalized"
                and isinstance(prepared_analysis, _FiniteShellSource)
                and prepared_analysis.content == content
            )
        )
    ):
        resolved = literal_forwarded_commands(
            content, check_runtime, argument_policy=_policy_checks_command_arguments
        )
        if any(c.start == exhausted.start for c in resolved):
            fragments = []
            spans = []
            cursor = delta = 0
            for command in resolved:
                fragments.extend((content[cursor : command.start], command.value))
                virtual_start = command.start + delta
                spans.append(
                    (virtual_start, virtual_start + len(command.value), command.start, command.end)
                )
                delta += len(command.value) - (command.end - command.start)
                cursor = command.end
            fragments.append(content[cursor:])
            # Keep the proven invocation through all native shell passes, including
            # Bash quote ownership for earlier output and unrelated later commands.
            exhausted = bounded_parse_diagnostic(
                "".join(fragments), check_runtime, file_type="shell", _resolve_forwarded=False
            )
            if exhausted is not None:

                def original_offset(offset: int, *, end: bool) -> int:
                    delta = 0
                    for left, right, raw_start, raw_end in spans:
                        if offset <= left:
                            break
                        if offset < right:
                            return raw_end if end else raw_start
                        delta = raw_end - right
                    return offset + delta

                exhausted = replace(
                    exhausted,
                    start=original_offset(exhausted.start, end=False),
                    end=original_offset(exhausted.end, end=True),
                )
            return exhausted
    if (
        complete_context
        and file_type in {"batch", "other", "xml"}
        and "wordprocessingml/" in content[:8192]
        and content.removeprefix("\ufeff").lstrip().startswith("<")
    ):
        paragraphs: list[tuple[int, int, str]] = []
        projected = paragraph_contractions(content, check_runtime, paragraphs=paragraphs)
        for begin, end, value in paragraphs:
            check_runtime()
            # Native text runs can divide a command or its argument in the
            # middle of a word. Reassemble the paragraph before inspecting it.
            inner = bounded_parse_diagnostic(value, check_runtime, file_type="markdown")
            if inner is not None:
                return inner.enclosed(begin, end)
            if value not in content[begin:end] and analyze(
                value, "<paragraph>", "markdown", check_runtime=check_runtime
            ):
                return StaticParserDiagnostic(
                    ParserCause.UNSUPPORTED_SYNTAX,
                    ParserCheck.COMMAND_STRING_EFFECTS,
                    begin,
                    end,
                    ParserUncheckedScope.COMMAND_STRING,
                    location_precision="enclosing_expression",
                )
        if (
            projected != content
            and exhausted is not None
            and exhausted.check is ParserCheck.COMMAND_WORD_BOUNDARY
        ):
            exhausted = _has_bounded_parse_exhaustion(
                projected, check_runtime, file_type=file_type, complete_context=True
            )
    if (
        file_type == "shell"
        and complete_context
        and (source_view is None or source_view.name in {"raw", "normalized"})
        and exhausted is not None
        and exhausted.check is ParserCheck.COMMAND_STRING_RUNTIME
    ):
        exhausted = _forwarded_shell_diagnostic(
            content, exhausted, check_runtime, source_view, prepared_analysis
        )
    if (
        file_type == "shell"
        and complete_context
        and source_view is not None
        and source_view.name == "normalized"
        and isinstance(prepared_analysis, _FiniteShellSource)
        and exhausted is not None
        and exhausted.check is ParserCheck.EXPANSION_BOUNDARY
    ):
        exhausted = _normalized_bash_comment_diagnostic(
            content, exhausted, check_runtime, source_view, prepared_analysis
        )
    if (
        file_type == "shell"
        and complete_context
        and (source_view is None or source_view.name == "raw")
        and exhausted is not None
        and exhausted.check
        in {
            ParserCheck.COMMAND_ARGUMENT_BOUNDARY,
            ParserCheck.COMMAND_WORD_BOUNDARY,
            ParserCheck.EXPANSION_BOUNDARY,
        }
    ):
        syntax = bash_syntax(content, check_runtime)
        if syntax is not None:
            projected = list(content)
            for start, end in syntax.comments:
                check_runtime()
                comment = content[start:end]
                if "`" in comment:
                    # Comments can document real commands. Only project Markdown
                    # delimiters; their full contents and operands remain visible.
                    projected[start:end] = _blank_line_local_paired_backticks(comment)
            projected_text = "".join(projected)
            if projected_text != content or syntax.quote_limits:
                exhausted = _has_bounded_parse_exhaustion(
                    projected_text,
                    check_runtime,
                    file_type=file_type,
                    source_view=source_view,
                    prepared_analysis=prepared_analysis,
                    bash_quote_limits=syntax.quote_limits,
                )
    if (
        file_type == "python"
        and exhausted is not None
        and exhausted.cause is ParserCause.RUNTIME_DEPENDENT
        and exhausted.check is ParserCheck.COMMAND_IDENTITY
        and exhausted.location_precision == "source_span"
    ):
        if prepared_analysis is None and complete_context:
            prepared_analysis = prepare_parser_analysis(content, file_type, check_runtime)
        if isinstance(prepared_analysis, _PythonGeneratedText):
            origin = (
                0
                if source_view is None and complete_context and content == prepared_analysis.content
                else _raw_source_start(
                    content, source_view, prepared_analysis.content, check_runtime
                )
            )
            if origin is not None:
                destination = prepared_analysis.destination(
                    exhausted.start + origin, exhausted.end + origin, check_runtime
                )
                if destination is not None and origin <= destination[0] < destination[
                    1
                ] <= origin + len(content):
                    exhausted = replace(
                        exhausted,
                        check=ParserCheck.GENERATED_TEXT_DESTINATION,
                        start=destination[0] - origin,
                        end=destination[1] - origin,
                        unchecked_scope=ParserUncheckedScope.EXPRESSION,
                    )
    if exhausted is not None and not complete_context:
        exhausted = replace(exhausted, full_input_checked=False)
    if file_type == "yaml" and complete_context:
        # A complete YAML grammar bounds scalars independently. Inspect decoded
        # text even when raw quoting concealed a runtime command or finding.
        yaml_spans = yaml_source_spans(content, check_runtime)
        if yaml_spans is None:
            return exhausted
        mapped_source = isinstance(
            prepared_analysis, _YamlParserAnalysis
        ) and prepared_analysis.owns(content, source_view, check_runtime)
        scalar_roles = semgrep_rule_scalar_roles(
            content, check_runtime
        ) or baseline_rule_scalar_roles(content, check_runtime)
        for scalar in yaml_spans.scalars:
            check_runtime()
            role = scalar_roles.get(scalar.start)
            # Proven rule queries are matching-language data, not shell
            # programs. Finding production still checks their raw/decoded text.
            diagnostic = None
            if role != "pattern" and not (
                scalar.style is None
                and content.startswith(":", scalar.end)
                and re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]*", scalar.value)
            ):
                diagnostic = bounded_parse_diagnostic(
                    scalar.value, check_runtime, file_type="shell", complete_context=True
                )
                if role == "message" and (
                    diagnostic is None
                    or diagnostic.cause
                    not in {ParserCause.RUNTIME_DEPENDENT, ParserCause.RESOURCE_LIMIT}
                ):
                    # Markdown may refine punctuation, but cannot erase an
                    # independent runtime or resource failure in inline code.
                    diagnostic = _markdown_structure_diagnostic(scalar.value, check_runtime)
                if role == "message":
                    diagnostic = _message_inline_runtime_diagnostic(
                        scalar.value, check_runtime, diagnostic
                    )
                    if diagnostic is None:
                        # A required operand can continue a native code head;
                        # display placeholders alone establish no such role.
                        diagnostic = _markdown_split_command_diagnostic(scalar.value, check_runtime)
            exact_source = content[scalar.body_start : scalar.body_end] == scalar.value
            if diagnostic is not None:
                return (
                    diagnostic.shifted(scalar.body_start)
                    if exact_source
                    else diagnostic.enclosed(scalar.start, scalar.end)
                )
            # Folding and escapes may introduce a finding without raw source
            # provenance. Keep that transformed form partial until a derived
            # finding view can carry it through the normal reporting path.
            mapped_scalar = (
                isinstance(prepared_analysis, _YamlParserAnalysis)
                and mapped_source
                and prepared_analysis.can_emit(scalar)
            )
            if (
                not exact_source
                and not mapped_scalar
                and analyze(scalar.value, "<yaml-scalar>", "shell", check_runtime=check_runtime)
            ):
                return StaticParserDiagnostic(
                    ParserCause.UNSUPPORTED_SYNTAX,
                    ParserCheck.COMMAND_STRING_EFFECTS,
                    scalar.start,
                    scalar.end,
                    ParserUncheckedScope.EXPRESSION,
                )
        for start, end in yaml_spans.comments:
            check_runtime()
            # Comments can instruct an agent too. Prose punctuation has its
            # own reading, while runtime-dependent commands remain incomplete.
            diagnostic = bounded_parse_diagnostic(
                content[start + 1 : end], check_runtime, file_type="markdown"
            )
            if diagnostic is not None:
                return diagnostic.shifted(start + 1)
        return None
    return exhausted


_CMD_IF_EXIST_QUOTED_PATH = re.compile(
    r"^[ \t]*(?:@[ \t]*)?if[ \t]+(?:not[ \t]+)?exist[ \t]+"
    r"""(?P<operand>"[^"\x00-\x1f$^&();<=>|\x60']*\\")[ \t]+[^ \t\r\n]""",
    re.ASCII | re.IGNORECASE | re.MULTILINE,
)


def _batch_shell_word_text(
    content: str,
    check_runtime: Callable[[], None],
    source_view: SecurityTextView | None,
    prepared_analysis: object | None,
) -> tuple[str, frozenset[int]]:
    """Keep CMD path delimiters out of the generic shell command-word walk."""
    if '\\"' not in content:
        return content, frozenset()
    if source_view is None or source_view.name == "raw":
        original = content
        source_view = None
    elif isinstance(prepared_analysis, _BatchParserSource) and source_view.name in {
        "normalized",
        "compact",
        "obfuscated-instruction",
    }:
        original = prepared_analysis.content
    else:
        return content, frozenset()
    pieces: list[str] = []
    operand_starts: set[int] = set()
    cursor = 0
    for match in _CMD_IF_EXIST_QUOTED_PATH.finditer(content):
        check_runtime()
        line_start = match.start()
        if source_view is not None:
            line_start = source_view.source_offset(line_start)
            source_end = source_view.source_end_offset(match.end() - 1)
            if original[line_start:source_end] != match[0] or (
                line_start and original[line_start - 1] != "\n"
            ):
                continue
        preceding_end = line_start - 1  # LF before the physical line
        if preceding_end > 0 and original[preceding_end - 1] == "\r":
            preceding_end -= 1
        if preceding_end > 0 and original[preceding_end - 1] == "^":
            continue
        start, end = match.span("operand")
        # The path quotes cannot close a preceding shell quote. Keep offsets
        # and the branch command intact; findings still use the original text.
        pieces.extend((content[cursor:start], " " * (end - start)))
        operand_starts.add(start)
        cursor = end
    if not pieces:
        return content, frozenset()
    pieces.append(content[cursor:])
    return "".join(pieces), frozenset(operand_starts)


def _has_bounded_parse_exhaustion(
    content: str,
    check_runtime: Callable[[], None],
    *,
    file_type: str,
    complete_context: bool = True,
    word_apostrophes: bool = False,
    source_commands: Mapping[tuple[int, int], str | tuple[str, ...]] | None = None,
    prepared_analysis: object | None = None,
    source_view: SecurityTextView | None = None,
    python_import_check: Callable[[Callable[[], None]], bool] | None = None,
    python_stdlib_check: Callable[[str, Callable[[], None]], bool] | None = None,
    python_docstring_check: Callable[[Callable[[], None]], bool] | None = None,
    native_argument_spans: tuple[tuple[int, int], ...] = (),
    native_argument_work: list[int] | None = None,
    bash_quote_limits: dict[int, int] | None = None,
) -> StaticParserDiagnostic | None:
    # PowerShell source can invoke another shell with an executable command
    # string. Apply the same bounded checks to those strings; benign PowerShell
    # -replace values have their own narrowly proven expression context.
    structural_quote_closers = None
    projected_continuations: list[int] = []
    markdown_headers: list[tuple[int, int]] = []
    markdown_inlines: list[tuple[int, int]] = []
    if file_type == "powershell" and complete_context:
        # Only a complete script proves token ownership. A fragment may begin
        # inside a string or comment and would invert code and literal bytes.
        content = _powershell_shell_text(
            content, check_runtime, continuations=projected_continuations
        )
        continuation_diagnostics: list[StaticParserDiagnostic] = []
        if projected_continuations and _has_destructive_command_string(
            content, diagnostics=continuation_diagnostics
        ):
            # Projection can expose operands absent from the raw finding view.
            # Retain the native continuation contract before ownership is rebuilt.
            return continuation_diagnostics[0]
    structural_quote_openers = None
    native_shell_input = content
    shell_fence_ranges: list[tuple[int, int]] = []
    json_strings: list[tuple[int, int]] = []
    json_operand_spans: list[tuple[int, int]] = []
    python_source = None
    javascript_source = None
    unresolved_executables: list[int] = []
    powershell = (
        powershell_source(content, check_runtime, unresolved_executables=unresolved_executables)
        if file_type == "powershell" and complete_context
        else None
    )
    if file_type == "perl" and complete_context:
        content = _perl_literal_print_shell_text(content, check_runtime)
    if file_type == "python" and complete_context:
        # Only a complete module can prove Python token ownership. A fragment
        # may begin inside a string and would invert code and literal bytes.
        python_source = _PythonSourceOwnership(
            content,
            check_runtime,
            python_import_check,
            python_stdlib_check,
            python_docstring_check,
        )
    if file_type in {"javascript", "typescript", "tsx"} and complete_context:
        # Modern host syntax owns literal delimiters only after a bounded,
        # complete parse. Unresolved executable interpolations keep their bounds.
        javascript_source = _JavaScriptTemplateOwnership(content, check_runtime, file_type)
        diagnostic = javascript_source.unresolved_execution_diagnostic()
        if diagnostic is not None:
            return diagnostic
    json_projection = None
    if file_type == "json":
        if prepared_analysis is None and complete_context:
            prepared_analysis = prepare_json_source(content, check_runtime)
        if isinstance(prepared_analysis, JSONSourceOwnership):
            view = source_view or SecurityTextView("raw", content)
            if view.text == content:
                json_projection = prepared_analysis.project(view, check_runtime)
    if json_projection is not None:
        json_strings = list(json_projection.strings)
        structural_quote_closers = json_projection.closers
        structural_quote_openers = json_projection.openers
    elif file_type in {"json", "markdown"} and complete_context:
        json_strings = validated_json_string_spans(content, check_runtime)
        structural_quote_closers = {end - 1 for _, end in json_strings}
        structural_quote_openers = {start for start, _ in json_strings}
    proven_decoded_json = (
        isinstance(prepared_analysis, JSONSourceOwnership)
        and prepared_analysis.decoded is not None
        and source_view is not None
        and prepared_analysis.decoded.owns(source_view, check_runtime)
    )
    if (
        isinstance(prepared_analysis, JSONSourceOwnership)
        and prepared_analysis.decoded is not None
        and source_view is not None
        and source_view.name.startswith("json-decoded-")
        and not proven_decoded_json
    ):
        return StaticParserDiagnostic(
            ParserCause.UNSUPPORTED_SYNTAX,
            ParserCheck.JSON_STRING_DECODING,
            0,
            len(content),
            ParserUncheckedScope.EXPRESSION,
            location_precision="enclosing_expression",
        )
    if json_strings and (source_view is None or source_view.name == "raw" or proven_decoded_json):
        # The original finding producer is the authority for source provenance.
        # Both iterators are ordered; retain only one candidate, not a per-file
        # set or repeated scans of every suffix. Finding construction stays raw.
        reported_starts = (
            candidate[0]
            for candidate in _destructive_command_candidates(content, check_runtime=check_runtime)
        )
        reported_start: int | None = -1
        for start, end in json_strings:
            check_runtime()
            for command_start, body_start in _destructive_command_effects(
                content[start + 1 : end - 1], check_runtime
            ):
                absolute_start = start + 1 + command_start
                if _is_root_glob_documentation(content, absolute_start, start + 1 + body_start):
                    continue
                if _has_tm1_code_pattern_at(
                    content,
                    absolute_start,
                    min(end - 1, start + 1 + body_start + _ROOT_GLOB_COMMAND_CHARS),
                    check_runtime,
                ):
                    continue
                while reported_start is not None and reported_start < absolute_start:
                    reported_start = next(reported_starts, None)
                if reported_start == absolute_start:
                    continue
                # Structural ownership alone cannot establish provenance for
                # an embedded command the raw analyzer cannot report. Derived
                # marker views already carry their reconstructed findings.
                return StaticParserDiagnostic(
                    ParserCause.UNSUPPORTED_SYNTAX,
                    ParserCheck.COMMAND_STRING_EFFECTS,
                    start,
                    end,
                    ParserUncheckedScope.COMMAND_STRING,
                    location_precision="enclosing_expression",
                )
    if json_strings:
        # Raw substitution delimiters must survive Markdown's inline projection.
        json_operand_spans = [
            (start, end)
            for start, end in json_strings
            if "$(" not in content[start:end] and "`" not in content[start:end]
        ]
    if file_type == "markdown":
        hardware_apostrophe_ambiguity = [False]
        hardware_apostrophe_locations: list[tuple[int, int]] = []
        powershell_blocks: list[tuple[int, int]] = []
        document_fences: list[tuple[int, int, str]] = []
        original_document = content
        content = _markdown_shell_text(
            content,
            check_runtime,
            complete_context=complete_context,
            word_apostrophes=word_apostrophes,
            directory_tree_markers=word_apostrophes,
            literal_label_positions=structural_quote_closers if word_apostrophes else None,
            shell_fence_ranges=shell_fence_ranges,
            fence_regions=document_fences,
            hardware_apostrophe_ambiguity=hardware_apostrophe_ambiguity,
            hardware_apostrophe_locations=hardware_apostrophe_locations,
            powershell_blocks=powershell_blocks,
            table_header_ranges=markdown_headers if complete_context else None,
            inline_regions=markdown_inlines if complete_context else None,
            markdown_examples=True,
        )
        if complete_context and structural_quote_closers is not None:
            for start, end, language in document_fences:
                if language not in {"python", "py"} or end >= len(content):
                    continue
                section = original_document[start:end]
                if '"""' not in section and "'''" not in section:
                    continue
                spans = _python_literal_spans(section, check_runtime)
                if spans is not None and python_string_value_bounds_allowed(section, check_runtime):
                    for lower, upper in zip(*spans, strict=True):
                        if section[lower] == "#":
                            continue
                        _, closing = _python_string_body(section, lower, upper)
                        if upper - closing == 3:
                            structural_quote_closers.update(range(start + closing, start + upper))
        if hardware_apostrophe_ambiguity[0]:
            start, end = hardware_apostrophe_locations[0]
            return StaticParserDiagnostic(
                ParserCause.UNSUPPORTED_SYNTAX,
                ParserCheck.MARKDOWN_LITERAL_OWNERSHIP,
                start,
                end,
                ParserUncheckedScope.EXPRESSION,
            )
        if powershell_blocks:
            projected = list(content)
            # Separate code fences do not establish separate runtime scopes.
            allow_messages = _powershell_messages_allowed(content, check_runtime)
            for start, end in powershell_blocks:
                check_runtime()
                block_continuations: list[int] = []
                block = _powershell_shell_text(
                    content[start:end],
                    check_runtime,
                    continuations=block_continuations,
                    allow_messages=allow_messages,
                )
                block_diagnostics: list[StaticParserDiagnostic] = []
                if block_continuations and _has_destructive_command_string(
                    block, diagnostics=block_diagnostics
                ):
                    return block_diagnostics[0].shifted(start)
                projected[start:end] = block
            content = "".join(projected)
            powershell = _fenced_powershell_source(
                content, powershell_blocks, check_runtime, unresolved_executables
            )
    if unresolved_executables:
        return StaticParserDiagnostic(
            ParserCause.RUNTIME_DEPENDENT,
            ParserCheck.COMMAND_STRING_RUNTIME,
            unresolved_executables[0],
            len(content),
            ParserUncheckedScope.REMAINING_INPUT,
        )
    if powershell is not None and powershell.continuations:
        projected = list(content)
        for start, end in powershell.continuations:
            check_runtime()
            projected[start:end] = " " * (end - start)
        content = "".join(projected)
        # The continuation may have hidden destructive operands from the raw
        # finding parser. Keep coverage partial when the logical command now
        # exposes them; never claim those operands were fully inspected.
        continuation_diagnostics = []
        if _has_destructive_command_string(content, diagnostics=continuation_diagnostics):
            return continuation_diagnostics[0]
    # Diagnostic template delimiters belong to JavaScript only when the whole
    # source proves their assertion-message owner. Destructive checks stay raw.
    # TypeScript's postfix/type expressions need a separate lexical proof.
    shell_word_content = (
        assertion_template_shell_text(content, check_runtime)
        if file_type == "javascript" and complete_context
        else content
    )
    if file_type == "python" and complete_context:
        shell_word_content = python_browser_template_shell_text(content, check_runtime)
    batch_operand_starts: frozenset[int] = frozenset()
    if file_type == "batch" and complete_context:
        shell_word_content, batch_operand_starts = _batch_shell_word_text(
            content, check_runtime, source_view, prepared_analysis
        )
    if json_projection is not None:
        # Only validated host punctuation terminates command words. Every byte
        # inside strings stays in the parser and original finding views remain raw.
        shell_word_content = json_projection.text
    json_keys = frozenset(json_projection.key_spans) if json_projection is not None else frozenset()
    native_backtick_bounds: dict[int, _NativeBacktickOperandBounds] = {}
    json_word_roles = (
        {
            "json_key_spans": json_projection.key_spans,
            "json_value_spans": tuple(
                span for span in json_projection.strings if span not in json_keys
            ),
            "native_backtick_bounds": native_backtick_bounds,
        }
        if json_projection is not None
        else {}
    )
    quote_limits = None
    printf_execution: list[StaticParserDiagnostic] = []
    printf_consumers: list[StaticParserDiagnostic] = []
    if file_type == "shell" and complete_context:
        # A closing delimiter in proven shell source cannot open a new
        # command word. Nested substitutions retain their own lexical walk,
        # so their executable candidates remain independently inspected.
        structural_quote_closers = set()
        quote_limits = _shell_quoted_candidate_limits(
            content, check_runtime, quote_closers=structural_quote_closers
        )
        shell_word_content = _quoted_printf_data_text(content, quote_limits, check_runtime)
        shell_word_content = _quoted_printf_assignments(
            content,
            shell_word_content,
            quote_limits,
            check_runtime,
            printf_execution,
            printf_consumers,
        )
        if bash_quote_limits:
            quote_limits = bash_quote_limits | quote_limits
    elif file_type == "markdown" and complete_context:
        quote_limits = {}
        for start, end in shell_fence_ranges:
            check_runtime()
            closers: set[int] = set()
            limits = _shell_quoted_candidate_limits(
                content[start:end], check_runtime, quote_closers=closers
            )
            quote_limits.update(
                {start + position: start + limit for position, limit in limits.items()}
            )
            assert structural_quote_closers is not None
            structural_quote_closers.update(start + position for position in closers)
    if (
        complete_context
        and file_type in {"shell", "markdown"}
        and may_have_formatted_loop(native_shell_input)
    ):
        ranges = shell_fence_ranges if file_type == "markdown" else [(0, len(content))]
        # A setting in an earlier example can change later command bindings
        # or arithmetic evaluation. Prefer the raw diagnostic in that case.
        if (
            0 < len(ranges) <= 64
            and sum(end - start for start, end in ranges) <= 1_000_000
            and (
                source_view is None
                or source_view.name == "raw"
                or (
                    isinstance(prepared_analysis, _FiniteShellSource)
                    and source_view.text == native_shell_input
                    and prepared_analysis.owns(source_view, ranges, check_runtime)
                )
            )
        ):
            proven = []
            for start, end in ranges:
                check_runtime()
                body = native_shell_input[start:end]
                spans = finite_numeric_operands(body, check_runtime)
                if spans:
                    proven.extend((start + low, start + high) for low, high in spans)
                elif not plain_shell_neighbor(body, check_runtime):
                    break
            else:
                if proven:
                    view = list(shell_word_content)
                    for low, high in proven:
                        # One representative numeric operand preserves byte
                        # offsets. Findings still use the complete raw source.
                        view[low:high] = "0x0".ljust(high - low)
                    shell_word_content = "".join(view)
    # Perl ``eval BLOCK`` is recognized from its clause-initial ``eval`` and the
    # adjacent brace alone, so unlike quote ownership it needs no full context.
    # Raw command words and nested command strings can have their own quote
    # context. Only exempt the boundary at a proven CMD operand.
    raw_batch_diagnostic = (
        _has_shell_command_word_exhaustion(
            content,
            check_runtime,
            file_type=file_type,
            batch_operand_starts=batch_operand_starts,
        )
        if batch_operand_starts
        else None
    )
    diagnostic = raw_batch_diagnostic or _has_shell_command_word_exhaustion(
        shell_word_content,
        check_runtime,
        structural_quote_closers=structural_quote_closers,
        structural_quote_openers=structural_quote_openers,
        python_source=python_source,
        javascript_source=javascript_source,
        powershell=powershell,
        perl_eval_blocks=file_type == "perl",
        quote_limits=quote_limits,
        file_type=file_type,
        source_commands=source_commands if file_type == "shell" and complete_context else None,
        complete_context=complete_context,
        **(
            {"shell_fences": complete_shell_fences(content, shell_fence_ranges, check_runtime)}
            if word_apostrophes and shell_fence_ranges
            else {}
        ),
        **(
            {
                "markdown_header_spans": tuple(markdown_headers),
                "markdown_inline_spans": tuple(markdown_inlines),
            }
            if markdown_headers
            else {}
        ),
        **(
            {
                "native_argument_spans": native_argument_spans,
                "native_argument_work": native_argument_work,
            }
            if native_argument_spans
            else {}
        ),
        **json_word_roles,
    )
    if printf_consumers:
        diagnostic = min(
            [*printf_consumers, *([diagnostic] if diagnostic is not None else [])],
            key=lambda detail: detail.start,
        )
    if diagnostic is not None:
        if (
            file_type == "python"
            and complete_context
            and diagnostic.unchecked_scope == ParserUncheckedScope.COMMAND_WORD
            and content.startswith("${", diagnostic.start)
        ):
            markup = generated_script_markup_span(content, diagnostic.start, check_runtime)
            if markup is not None:
                return StaticParserDiagnostic(
                    ParserCause.RUNTIME_DEPENDENT,
                    ParserCheck.GENERATED_HTML_MARKUP,
                    *markup,
                    ParserUncheckedScope.EXPRESSION,
                )
        if printf_execution and diagnostic.check in {
            ParserCheck.PRINTF_FORMAT,
            ParserCheck.PRINTF_INVOCATION,
        }:
            return printf_execution[0]
        if quote_limits is not None and file_type == "shell":
            runtime_source = _filter_runtime_source(
                content, diagnostic, quote_limits, check_runtime
            )
            if runtime_source is not None:
                return runtime_source
        if python_source is not None:
            remote = python_source.remote_printf_argument(diagnostic)
            if remote is not None:
                return remote
        return diagnostic
    if printf_execution:
        return printf_execution[0]
    json_starts = [start for start, _ in json_operand_spans]
    native_backtick_starts = sorted(native_backtick_bounds)
    native_reported_starts: Iterator[int] | None = None
    native_reported_start: int | None = -1
    covered_until = 0
    powershell_strings = _powershell_string_operands(powershell)
    decoded_starts = sorted(
        string.start for string in powershell_strings.values() if string.decoded
    )
    for command_start, body_start in _destructive_command_words(content):
        check_runtime()
        if command_start < covered_until:
            continue
        if powershell is not None and powershell.owns(command_start):
            continue
        # A recognized prose description cannot contribute parse exhaustion:
        # the same predicate below would discard it after parsing.  Short-circuit
        # it here to keep bounded-runtime accounting linear for documentation.
        if _is_root_glob_documentation(content, command_start, body_start):
            continue
        if python_source is not None and python_source.crosses_literal_prose(
            command_start, body_start
        ):
            continue
        argument_diagnostics: list[StaticParserDiagnostic] = []
        native_index = bisect_right(native_backtick_starts, command_start) - 1
        operand_end = (
            native_backtick_bounds[native_backtick_starts[native_index]].source_end(
                command_start, body_start
            )
            if native_index >= 0
            else None
        )
        tokens, command_end, exhausted = _bounded_shell_tokens(
            content,
            command_start,
            body_start,
            check_runtime=check_runtime,
            diagnostics=argument_diagnostics,
            powershell_strings=powershell_strings,
            **({"source_end": operand_end} if operand_end is not None else {}),
        )
        if exhausted:
            word = content[command_start:body_start]
            boundary = quote_limits.get(command_start) if quote_limits is not None else None
            index = bisect_right(json_starts, command_start) - 1
            if boundary is None and index >= 0:
                begin, end = json_operand_spans[index]
                if begin < command_start < body_start < end:
                    boundary = end - 1
            if (
                boundary is not None
                and not any(character in word for character in "$`'\"\\")
                and word.casefold().rsplit("/", 1)[-1] in _DESTRUCTIVE_COMMAND_BASENAMES
            ):
                # A proven enclosing closer terminates operands; reconstructed
                # command words retain their original uncertainty and bounds.
                tokens, command_end, exhausted = _bounded_shell_tokens(
                    content[command_start:boundary],
                    0,
                    body_start - command_start,
                    check_runtime=check_runtime,
                    diagnostics=(refined_diagnostics := []),
                )
                argument_diagnostics = [item.shifted(command_start) for item in refined_diagnostics]
                command_end += command_start
        covered_until = max(covered_until, command_end)
        if exhausted:
            diagnostic = argument_diagnostics[0]
            if (
                file_type == "shell"
                and complete_context
                and command_start == 0
                and diagnostic.cause is ParserCause.BOUNDARY_UNRESOLVED
                and diagnostic.check is ParserCheck.COMMAND_ARGUMENT_BOUNDARY
                and diagnostic.full_input_checked
                and not any(
                    character in content[command_start:body_start] for character in "$`'\"\\"
                )
                and content[command_start:body_start].casefold().rsplit("/", 1)[-1]
                in _DESTRUCTIVE_COMMAND_BASENAMES
            ):
                # A literal command at the beginning of complete shell input
                # has no unknown outer quote that could own its missing closer.
                diagnostic = replace(diagnostic, cause=ParserCause.MALFORMED_INPUT)
            return diagnostic
        if (
            operand_end is not None
            and (_has_destructive_root_glob(tokens) or _has_destructive_root_path(tokens))
            and not _has_tm1_code_pattern_at(content, command_start, command_end, check_runtime)
        ):
            # Preserve already reported reconstructed heads too. This ordered
            # producer stays lazy: ordinary exact raw patterns never prime it.
            if native_reported_starts is None:
                native_reported_starts = (
                    item[0]
                    for item in _destructive_command_candidates(
                        content, check_runtime=check_runtime
                    )
                )
            while native_reported_start is not None and native_reported_start < command_start:
                native_reported_start = next(native_reported_starts, None)
            if native_reported_start != command_start:
                # A native bound exposed an effect the raw producer did not
                # report. Keep its provenance explicitly unresolved.
                return StaticParserDiagnostic(
                    ParserCause.UNSUPPORTED_SYNTAX,
                    ParserCheck.COMMAND_STRING_EFFECTS,
                    command_start,
                    command_end,
                    ParserUncheckedScope.COMMAND_ARGUMENTS,
                )
        brace_diagnostic = _brace_expansion_diagnostic(tokens, command_start, command_end)
        if brace_diagnostic is not None:
            return brace_diagnostic
        decoded_index = bisect_left(decoded_starts, body_start)
        if (
            decoded_index < len(decoded_starts)
            and decoded_starts[decoded_index] < command_end
            and (_has_destructive_root_glob(tokens) or _has_destructive_root_path(tokens))
        ):
            # Native escapes can assemble destructive flags the raw finding
            # parser did not see. Keep this reconstruction explicitly partial.
            return StaticParserDiagnostic(
                ParserCause.UNSUPPORTED_SYNTAX,
                ParserCheck.COMMAND_STRING_EFFECTS,
                command_start,
                command_end,
                ParserUncheckedScope.COMMAND_ARGUMENTS,
            )
    if powershell is not None:
        for start, end in powershell.invocations:
            check_runtime()
            diagnostic = _has_runtime_command_operand_exhaustion(
                content, start, end, check_runtime, powershell_strings=powershell_strings
            )
            if diagnostic is not None:
                return diagnostic
            tokens, command_end, _ = _bounded_shell_tokens(
                content,
                start,
                end,
                check_runtime=check_runtime,
                powershell_strings=powershell_strings,
            )
            skip_option_value = False
            for token in tokens:
                if skip_option_value:
                    skip_option_value = False
                    continue
                option = token.text.casefold()
                if not option.startswith("-") or option == "--":
                    break
                if (
                    option in {"-ec", "--command"}
                    or any(name.startswith(option[1:]) for name in ("command", "encodedcommand"))
                    or re.fullmatch(
                        r"-[abefhkmnoptuvxBCEHPTilrsO]*c[abefhkmnoptuvxBCEHPTilrsO]*", token.text
                    )
                ):
                    # Inspect actual code-selector options, not arbitrary
                    # native options containing 'c' such as -NonInteractive.
                    # Options after a script/subcommand operand are its data.
                    return StaticParserDiagnostic(
                        ParserCause.RUNTIME_DEPENDENT,
                        ParserCheck.COMMAND_STRING_RUNTIME,
                        start,
                        max(start + 1, command_end),
                        ParserUncheckedScope.COMMAND_STRING,
                    )
                skip_option_value = token.text in {"-o", "-O"} or option in {
                    "-executionpolicy",
                    "-ep",
                    "-inputformat",
                    "-if",
                    "-outputformat",
                    "-of",
                    "-windowstyle",
                    "-w",
                    "-workingdirectory",
                    "-wd",
                }
        for string in powershell.strings:
            check_runtime()
            if not string.invoked:
                # The projection already removed proven display-only messages.
                # Remaining values can be captured or reach rebound commands;
                # native delimiter ownership must not hide their shell limits.
                diagnostic = _has_bounded_parse_exhaustion(
                    string.value, check_runtime, file_type="powershell", complete_context=False
                )
                if diagnostic is not None:
                    return diagnostic.enclosed(string.start, string.end)
            # A PowerShell escape can assemble shell syntax absent from the
            # original bytes. Never turn such a command into a clean result
            # merely because the host string's boundaries are now understood.
            string_diagnostics: list[StaticParserDiagnostic] = []
            if string.decoded and _has_destructive_command_string(
                string.value, diagnostics=string_diagnostics
            ):
                return string_diagnostics[0].enclosed(string.start, string.end)
            if string.invoked:
                # A quoted command after & or dot-sourcing retains its actual
                # operands. Ordinary host strings are not shell programs.
                if string.operand_start is None:
                    return StaticParserDiagnostic(
                        ParserCause.BOUNDARY_UNRESOLVED,
                        ParserCheck.COMMAND_ARGUMENT_BOUNDARY,
                        string.start,
                        string.end,
                        ParserUncheckedScope.COMMAND_ARGUMENTS,
                    )
                end = min(len(content), string.operand_start + _ROOT_GLOB_COMMAND_CHARS)
                newline = content.find("\n", string.operand_start, end)
                if newline >= 0:
                    end = newline
                command = string.value + content[string.operand_start : end]
                command_diagnostics: list[StaticParserDiagnostic] = []
                if _has_destructive_command_string(command, diagnostics=command_diagnostics):
                    return command_diagnostics[0].enclosed(string.start, end)
                diagnostic = _has_bounded_parse_exhaustion(
                    command, check_runtime, file_type="shell", complete_context=False
                )
                if diagnostic is not None:
                    return diagnostic.enclosed(string.start, end)
    # A literal candidate outside a JSON string can consume it before the
    # whole-content parser reaches its structural opener. Recover each proven
    # string independently, without bypassing that parser's forward watermark
    # and reparsing overlapping suffixes. These raw spans are disjoint and
    # bounded by JSON validation. Reuse the whole-document projection so each
    # string retains its original fenced/literal or inline-code ownership.
    # Reinterpreting a string as standalone Markdown could mask shell backticks
    # that were literal inside its surrounding code fence. The projection keeps
    # source offsets, outer JSON quotes and escaped bytes unchanged.
    for start, end in json_strings:
        check_runtime()
        projected = content[start:end]
        diagnostic = _has_shell_command_word_exhaustion(
            projected,
            check_runtime,
            structural_quote_openers={0},
            structural_quote_closers={len(projected) - 1},
            **(
                {"json_key_spans": ((0, len(projected)),)}
                if (start, end) in json_keys
                else {"json_value_spans": ((0, len(projected)),)}
                if json_projection is not None
                else {}
            ),
        )
        if diagnostic is not None:
            return diagnostic.shifted(start)
    return None


def _line_containing(content: str, start: int, end: int) -> str:
    """Return the full line containing a regex match."""
    line_start = content.rfind("\n", 0, start) + 1
    line_end = content.find("\n", end)
    if line_end == -1:
        line_end = len(content)
    return content[line_start:line_end]


def _is_assigned_value(content: str, start: int) -> bool:
    """Return whether the expression at *start* is the value of an assignment.

    Whitespace, line continuations and opening parentheses after the ``=`` are
    skipped, so ``old =  (os.umask(0))`` reads like ``old = os.umask(0)``.
    ``==``, ``!=``, ``<=`` and ``>=`` compare rather than assign.
    """
    index = start
    while index and content[index - 1] in " \t\r\n\\(":
        index -= 1
    if not index or content[index - 1] != "=":
        return False
    return index < 2 or content[index - 2] not in "=!<>"


def _bounded_context(content: str, match_start: int) -> str:
    """Return a fixed-size context centered on one direct shell call."""
    left = max(0, match_start - _MAX_DIRECT_SHELL_CONTEXT_CHARS // 2)
    right = min(len(content), left + _MAX_DIRECT_SHELL_CONTEXT_CHARS)
    left = max(0, right - _MAX_DIRECT_SHELL_CONTEXT_CHARS)
    return content[left:right].rstrip(LINE_BREAK_CHARS)


def _raw_classification_bounds(content: str, source_start: int) -> tuple[int, int]:
    """Return the raw scanner-window bounds that own *source_start*."""
    if len(content) <= static_runner.SECURITY_VIEW_WINDOW_CHARS:
        return 0, len(content)
    owned_start = (
        source_start // static_runner._RAW_WINDOW_OWNED_CHARS
    ) * static_runner._RAW_WINDOW_OWNED_CHARS
    owned_end = min(len(content), owned_start + static_runner._RAW_WINDOW_OWNED_CHARS)
    raw_start = max(0, owned_start - static_runner._WINDOW_OVERLAP_CHARS)
    raw_end = min(len(content), owned_end + static_runner._WINDOW_OVERLAP_CHARS)
    return raw_start, raw_end


def _classify_tm1(
    context: str,
    matched_text: str,
    matched_line: str,
    confidence: float,
    file_type: str,
    *,
    safe_context: bool | None = None,
    safe_matched_line: bool | None = None,
) -> tuple[Severity, float]:
    """Apply the existing TM1 contextual classification to one candidate."""
    if safe_context is None:
        safe_context = _is_safe_container_command(context) or _is_safe_dockerfile_idiom(
            context, matched_text
        )
    if safe_matched_line is None:
        safe_matched_line = _is_safe_cache_cleanup(matched_line)
    if safe_context or safe_matched_line:
        return Severity.LOW, min(confidence, 0.15)
    adjusted = (
        min(1.0, confidence + 0.1) if file_type in ("python", "shell", "javascript") else confidence
    )
    return Severity.HIGH, adjusted


def analyze(
    content: str,
    file_path: str,
    file_type: str,
    *,
    check_runtime: Callable[[], None] | None = None,
    _direct_shell_only: bool = False,
    defer_variable_reconciliation: bool = False,
) -> list[AnalyzerFinding]:
    """Analyze content for tool misuse patterns (TM1–TM3)."""
    runtime_check = check_runtime or (lambda: None)
    runtime_check()
    findings: list[AnalyzerFinding] = []
    locations = SourceLocationIndex(content, file_path)
    lines = content.splitlines()

    def loc(ln: int) -> Location:
        return Location(file=file_path, start_line=ln)

    def line_number(start: int) -> int:
        return locations.line_and_column(start)[0]

    context_by_line: dict[int, str] = {}

    def ctx(start: int) -> str:
        line, column = locations.line_and_column(start)
        context = context_by_line.get(line)
        if context is None:
            context = get_context_from_lines(lines, line, column=column)
            context_by_line[line] = context
        return context

    tag = [PatternCategory.TOOL_MISUSE.value]
    tm1_findings_by_key: dict[tuple[int, str], AnalyzerFinding] = {}
    direct_safety_by_line: dict[int, tuple[bool, bool]] = {}

    variable_limits: list[static_runner._StaticResourceLimitError] = []
    variable_matches = (
        {}
        if _direct_shell_only
        else {
            (match.start(), match.end()): (match.group(1), match)
            for match in _variable_shell_matches(content, on_limit=variable_limits.append)
        }
    )
    invisible_variable_matches: set[tuple[int, int]] = set()
    if file_type == "python" and variable_matches and not defer_variable_reconciliation:
        runtime_check()
        parsed = parse_python_source(content, file_path)
        runtime_check()
        ast_index = _build_variable_shell_ast_index(parsed)
        runtime_check()
        if ast_index is not None:
            for span, (_, match) in variable_matches.items():
                runtime_check()
                assignment_line = bisect_right(ast_index.line_character_starts, match.start(1))
                candidate = _resolve_variable_shell_candidate(ast_index, match, assignment_line)
                if candidate is not None and (
                    not candidate.visible
                    or _lexical_shell_has_counterevidence(
                        ast_index, parsed, candidate, receiver_trusted=None
                    )
                ):
                    invisible_variable_matches.add(span)

    shell_content = (
        _perl_literal_print_shell_text(content, runtime_check) if file_type == "perl" else None
    )
    forwarded = (
        [
            (command, command.value + content[command.end : command.command_end])
            for command in literal_forwarded_commands(
                content, runtime_check, argument_policy=_policy_checks_command_arguments
            )
        ]
        if file_type == "shell" and not _direct_shell_only
        else []
    )

    def forwarded_tm1():
        for command, invocation in forwarded:
            for start, end, text, confidence, _, _, _, _ in _tm1_candidates(
                invocation, check_runtime=runtime_check, file_type="shell", include_prose=False
            ):
                if start >= len(command.value):
                    continue
                source_end = command.end + max(0, end - len(command.value))
                raw = content[command.start : source_end]
                yield (
                    (command.start, source_end, raw, confidence, False, None, None, None),
                    text,
                    invocation,
                )

    ordinary = _tm1_candidates(
        content,
        direct_shell_only=_direct_shell_only,
        shell_content=shell_content,
        variable_matches=[match for _, match in variable_matches.values()],
        check_runtime=check_runtime,
        file_type=file_type,
    )
    for (
        match_start,
        match_end,
        matched_text,
        confidence,
        is_direct_shell_true,
        direct_shell_anchor,
        alternate_start,
        alternate_matched_text,
    ), resolved_match, resolved_line in heapq.merge(
        ((candidate, None, None) for candidate in ordinary),
        forwarded_tm1(),
        key=lambda item: item[0][0],
    ):
        runtime_check()
        variable_match = variable_matches.get((match_start, match_end))
        if variable_match is not None and (match_start, match_end) in invisible_variable_matches:
            continue
        line_num = line_number(match_start)
        classification_context = ctx(match_start)
        context_text = (
            _bounded_context(content, match_start)
            if is_direct_shell_true
            else classification_context
        )
        matched = matched_text[:200]
        matched_line = resolved_line or _line_containing(content, match_start, match_end)

        if not is_direct_shell_true and _is_rest_route(
            resolved_match or matched_text, matched_line
        ):
            continue

        if is_direct_shell_true:
            safety = direct_safety_by_line.get(line_num)
            if safety is None:
                safety = (
                    _is_safe_container_command(classification_context)
                    or _is_safe_dockerfile_idiom(classification_context, matched),
                    _is_safe_cache_cleanup(matched_line),
                )
                direct_safety_by_line[line_num] = safety
            sev, adj = _classify_tm1(
                classification_context,
                matched,
                matched_line,
                confidence,
                file_type,
                safe_context=safety[0],
                safe_matched_line=safety[1],
            )
        else:
            sev, adj = _classify_tm1(
                classification_context,
                resolved_match or matched,
                matched_line,
                confidence,
                file_type,
            )
        candidate_identity = (
            matched_text if is_direct_shell_true or variable_match is not None else matched
        )
        complete_identity_match = matched_text
        candidate_key = (
            line_num,
            sha256(" ".join(candidate_identity.strip().split()).encode()).hexdigest(),
        )
        existing = tm1_findings_by_key.get(candidate_key)
        if existing is not None:
            if adj > existing.confidence:
                existing.confidence = adj
                existing.severity = sev
            continue
        evidence: dict[str, object] = {static_runner._VIEW_START_EVIDENCE: match_start}
        if is_direct_shell_true:
            canonical_start = (
                alternate_start
                if alternate_start is not None and alternate_start < match_start
                else match_start
            )
            shell_match = (
                _DIRECT_SHELL_TRUE_VALUE.match(content, direct_shell_anchor)
                if direct_shell_anchor is not None
                else None
            )
            canonical_match = (
                content[canonical_start : shell_match.end()]
                if shell_match is not None
                else (
                    alternate_matched_text
                    if alternate_start is not None
                    and alternate_start < match_start
                    and alternate_matched_text is not None
                    else matched_text
                )
            )
            complete_identity_match = normalized_security_view(canonical_match).text
            reach_end = content.find(")", match_start)
            reach_terminated = reach_end != -1
            if not reach_terminated:
                reach_end = len(content)
            evidence.update(
                {
                    static_runner._PRESERVE_SOURCE_START_EVIDENCE: True,
                    static_runner._VIEW_REACH_END_EVIDENCE: reach_end,
                    static_runner._VIEW_REPLACEMENT_START_LIMIT_EVIDENCE: max(
                        0,
                        len(content) - len("True"),
                    ),
                    LEXICAL_REACH_TERMINATED_EVIDENCE: reach_terminated,
                    LEXICAL_DIRECT_SHELL_EVIDENCE: True,
                    LEXICAL_NORMALIZED_MATCH_EVIDENCE: normalized_security_prefix(
                        canonical_match,
                        200,
                    ),
                }
            )
            if direct_shell_anchor is not None:
                evidence[static_runner._VIEW_ANCHOR_EVIDENCE] = direct_shell_anchor
            if alternate_start is not None:
                evidence[static_runner._VIEW_ALTERNATE_START_EVIDENCE] = alternate_start
            if alternate_matched_text is not None:
                evidence[static_runner._ALTERNATE_MATCHED_TEXT_EVIDENCE] = alternate_matched_text[
                    :200
                ]
        if variable_match is not None and defer_variable_reconciliation:
            # Without Python bindings, keep only call-anchored windows for
            # true-prefixed names; coalescing drops one a direct owner reports.
            if file_type != "python" and not _is_true_prefixed_name(variable_match[0]):
                continue
            evidence[_VARIABLE_SHELL_FLAG_EVIDENCE] = variable_match[0]
            evidence[static_runner._PRESERVE_SOURCE_START_EVIDENCE] = True
            call_start = _variable_shell_call_start(variable_match[1])
            if call_start is not None:
                if variable_match[0].casefold().startswith("true"):
                    evidence[static_runner._VIEW_START_EVIDENCE] = call_start
                    # Like a direct owner, a call-anchored window keeps one
                    # identity across raw and normalized security views.
                    complete_identity_match = normalized_security_view(matched_text).text
                evidence[static_runner._VIEW_ANCHOR_EVIDENCE] = call_start
        finding = AnalyzerFinding(
            rule_id="TM1",
            message="Tool Parameter Abuse",
            severity=sev,
            location=loc(line_num),
            confidence=adj,
            tags=tag,
            context=context_text,
            matched_text=matched,
            complete_match=complete_identity_match,
            evidence=evidence,
        )
        tm1_findings_by_key[candidate_key] = finding
        findings.append(finding)

    if _direct_shell_only:
        return findings

    def rule_matches(matches, pattern: str) -> Iterator[tuple[int, str, dict[str, object]]]:
        for match in matches(pattern, content, re.IGNORECASE | re.MULTILINE):
            yield match.start(), match.group(0), {}
        if matches is static_runner.iter_paragraph_matches:
            return
        for command, invocation in forwarded:
            for match in matches(pattern, invocation, re.IGNORECASE | re.MULTILINE):
                runtime_check()
                if match.start() < len(command.value):
                    source_end = command.end + max(0, match.end() - len(command.value))
                    yield (
                        command.start,
                        content[command.start : source_end],
                        {static_runner._VIEW_START_EVIDENCE: command.start},
                    )

    for pattern, confidence in TM2_PATTERNS:
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in TM2_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        for match_start, raw_match, source_evidence in rule_matches(matches, pattern):
            runtime_check()
            line_num = line_number(match_start)
            context_text = ctx(match_start)
            matched = raw_match[:200]

            if _is_safe_dockerfile_idiom(context_text, matched):
                adj = min(confidence, 0.15)
                sev = Severity.LOW
            else:
                adj = confidence
                sev = Severity.HIGH
            findings.append(
                AnalyzerFinding(
                    rule_id="TM2",
                    message="Chaining Abuse",
                    severity=sev,
                    location=loc(line_num),
                    confidence=adj,
                    tags=tag,
                    context=context_text,
                    matched_text=matched,
                    complete_match=raw_match,
                    evidence=source_evidence,
                )
            )
    for pattern, confidence in _TM3_SHELL_PATTERNS if file_type == "shell" else TM3_PATTERNS:
        matches = (
            static_runner.iter_paragraph_matches
            if (pattern, confidence) in TM3_PROSE_PATTERNS
            else static_runner.iter_pattern_matches
        )
        skip_assigned = (pattern, confidence) == _TM3_UMASK_CALL
        for match_start, raw_match, source_evidence in rule_matches(matches, pattern):
            runtime_check()
            if skip_assigned and _is_assigned_value(content, match_start):
                continue
            line_num = line_number(match_start)
            findings.append(
                AnalyzerFinding(
                    rule_id="TM3",
                    message="Unsafe Defaults",
                    severity=Severity.MEDIUM,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match_start),
                    matched_text=raw_match[:200],
                    complete_match=raw_match,
                    evidence=source_evidence,
                )
            )
    # TM4: privileged K8s workload. Example filtering is delegated to the runner,
    # which keeps reference material because it is part of the skill. Findings in
    # top-level `references/` are tagged for triage only; the agent reads those
    # files as instructions, so confidence and score are left unchanged.
    reference_material = is_reference_material(file_path, file_type)
    tm4_tags = [*tag, "contextual-triage", "likely-benign-context"] if reference_material else tag
    for pattern, confidence in TM4_PATTERNS:
        for match_start, raw_match, source_evidence in rule_matches(
            static_runner.iter_pattern_matches, pattern
        ):
            runtime_check()
            line_num = line_number(match_start)
            findings.append(
                AnalyzerFinding(
                    rule_id="TM4",
                    message="Privileged Kubernetes Workload",
                    severity=Severity.HIGH,
                    location=loc(line_num),
                    confidence=confidence,
                    tags=tm4_tags,
                    context=ctx(match_start),
                    matched_text=raw_match[:200],
                    complete_match=raw_match,
                    evidence=source_evidence,
                )
            )
    if variable_limits:
        runtime_check()
        static_runner.defer_pattern_limit(variable_limits[0])
    return findings


def coalesce_path_findings(content: str, findings: list[Finding]) -> list[Finding]:
    """Select one owner per direct call without discarding private coordinates."""
    from . import static_python_shell_truthiness

    full_match_identities = {
        finding.finding_id: finding.match_fingerprint
        for finding in findings
        if finding.match_fingerprint is not None
    }
    bound_call_starts = {
        call_start
        for finding in findings
        if finding.evidence.get(static_python_shell_truthiness.BOUND_SHELL_EVIDENCE) is True
        and type(
            call_start := finding.evidence.get(
                static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE
            )
        )
        is int
    }
    # The case-insensitive direct ``shell=True`` pattern also matches a name
    # spelled ``true``, so its lexical owner already reports that exact call
    # even when no Python AST can reconcile the variable window.
    true_name_call_starts = bound_call_starts | {
        coordinate
        for finding in findings
        if finding.evidence.get(LEXICAL_DIRECT_SHELL_EVIDENCE) is True
        for key in (
            static_runner._ABSOLUTE_START_EVIDENCE,
            static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE,
        )
        if type(coordinate := finding.evidence.get(key)) is int
    }
    findings = [
        finding
        for finding in findings
        if not (
            isinstance(variable_name := finding.evidence.get(_VARIABLE_SHELL_FLAG_EVIDENCE), str)
            and finding.evidence.get(static_runner._ABSOLUTE_ANCHOR_EVIDENCE)
            in (true_name_call_starts if variable_name.casefold() == "true" else bound_call_starts)
        )
    ]
    canonical_bound_calls: dict[tuple[str, int, str], set[int]] = {}
    for finding in findings:
        canonical = finding.evidence.get(
            static_python_shell_truthiness.BOUND_CANONICAL_FINGERPRINT_EVIDENCE
        )
        call_start = finding.evidence.get(static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE)
        if isinstance(canonical, str) and type(call_start) is int:
            canonical_bound_calls.setdefault(
                (finding.file, finding.start_line, canonical),
                set(),
            ).add(call_start)
    colliding_bound_identities = {
        key for key, call_starts in canonical_bound_calls.items() if len(call_starts) > 1
    }

    lexical_records: list[tuple[Finding, int]] = []
    parents: dict[int, int] = {}

    def find(coordinate: int) -> int:
        parent = parents.setdefault(coordinate, coordinate)
        while parent != coordinate:
            grandparent = parents[parent]
            parents[coordinate] = grandparent
            coordinate = parent
            parent = grandparent
        return coordinate

    def union(first: int, second: int) -> None:
        first_root = find(first)
        second_root = find(second)
        if first_root == second_root:
            return
        canonical = min(first_root, second_root)
        parents[max(first_root, second_root)] = canonical

    for finding in findings:
        if finding.evidence.get(LEXICAL_DIRECT_SHELL_EVIDENCE) is not True:
            continue
        start = finding.evidence.get(static_runner._ABSOLUTE_START_EVIDENCE)
        if type(start) is int:
            find(start)
            alternate_start = finding.evidence.get(static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE)
            if type(alternate_start) is int:
                union(start, alternate_start)
            lexical_records.append((finding, start))

    lexical_groups: dict[int, list[Finding]] = {}
    for finding, start in lexical_records:
        lexical_groups.setdefault(find(start), []).append(finding)

    severity_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

    def lexical_owner_rank(
        finding: Finding,
        call_start: int,
    ) -> tuple[bool, bool, bool, int, float]:
        """Rank public classification donors independently of scan order."""
        return (
            finding.evidence.get(LEXICAL_RAW_OWNER_EVIDENCE) is True,
            "normalized-view" not in finding.tags,
            finding.evidence.get(static_runner._ABSOLUTE_START_EVIDENCE) == call_start,
            severity_rank.get(finding.severity, -1),
            finding.confidence,
        )

    def select_lexical_owner(group: list[Finding], call_start: int) -> Finding:
        return max(
            enumerate(group),
            key=lambda item: (*lexical_owner_rank(item[1], call_start), -item[0]),
        )[1]

    def fingerprint_source_rank(
        finding: Finding,
        call_start: int,
    ) -> tuple[bool, bool, int, bool, int]:
        """Rank immutable identity donors independently of scan order."""
        anchor = finding.evidence.get(static_runner._ABSOLUTE_ANCHOR_EVIDENCE)
        reach_end = finding.evidence.get(static_runner._ABSOLUTE_REACH_END_EVIDENCE)
        return (
            finding.evidence.get(static_runner._ABSOLUTE_START_EVIDENCE) == call_start,
            "normalized-view" in finding.tags,
            anchor if type(anchor) is int else -1,
            finding.evidence.get(LEXICAL_REACH_TERMINATED_EVIDENCE) is True,
            reach_end if type(reach_end) is int else -1,
        )

    def fingerprint_record_rank(
        record: dict[str, object],
        call_start: int,
    ) -> tuple[bool, bool, int, bool, int]:
        """Re-rank a retained identity donor at the current group coordinate."""
        anchor = record.get("anchor")
        reach_end = record.get("reach_end")
        return (
            record.get("start") == call_start,
            record.get("normalized") is True,
            anchor if type(anchor) is int else -1,
            record.get("reach_terminated") is True,
            reach_end if type(reach_end) is int else -1,
        )

    def classification_record(
        finding: Finding,
    ) -> dict[str, object]:
        """Snapshot the bounded public fields needed across cap finalizers."""
        return {
            "severity": finding.severity,
            "confidence": finding.confidence,
            "base_tags": tuple(finding.tags),
            "tags": tuple(finding.tags),
            "raw_owner": finding.evidence.get(LEXICAL_RAW_OWNER_EVIDENCE) is True,
            "raw_view": "normalized-view" not in finding.tags,
            "start": finding.evidence.get(static_runner._ABSOLUTE_START_EVIDENCE),
        }

    def classification_record_rank(
        record: dict[str, object],
        call_start: int,
    ) -> tuple[bool, bool, bool, int, float]:
        """Re-rank a retained public donor at the current group coordinate."""
        severity = record.get("severity")
        confidence = record.get("confidence")
        return (
            record.get("raw_owner") is True,
            record.get("raw_view") is True,
            record.get("start") == call_start,
            severity_rank.get(severity, -1) if isinstance(severity, str) else -1,
            (
                float(confidence)
                if isinstance(confidence, (int, float)) and not isinstance(confidence, bool)
                else -1.0
            ),
        )

    def select_fingerprint_source(group: list[Finding], call_start: int) -> Finding:
        """Prefer the canonical-coordinate normalized match, independent of scan order."""
        return max(
            enumerate(group),
            key=lambda item: (*fingerprint_source_rank(item[1], call_start), -item[0]),
        )[1]

    def lexical_fingerprint(finding: Finding) -> str | None:
        """Hash immutable lexical text instead of a prior coalescing override."""
        canonical_match = finding.evidence.get(LEXICAL_NORMALIZED_MATCH_EVIDENCE)
        if not isinstance(canonical_match, str) and finding.matched_text is None:
            return finding.fingerprint()
        if not isinstance(canonical_match, str):
            canonical_match = normalized_security_prefix(finding.matched_text or "", 200)
        normalized = " ".join(canonical_match.strip().split())
        return sha256(f"{finding.rule_id}\x1f{normalized}".encode()).hexdigest()

    def actual_shell_is_reachable(
        candidate: Finding,
        shell_value_start: int,
        direct_match_end: int,
    ) -> bool | None:
        """Compare an AST shell value with this candidate's exact regex reach."""
        reach_end = candidate.evidence.get(static_runner._ABSOLUTE_REACH_END_EVIDENCE)
        reach_terminated = candidate.evidence.get(LEXICAL_REACH_TERMINATED_EVIDENCE)
        if type(reach_end) is not int or type(reach_terminated) is not bool:
            return None
        replacement_start_limit = candidate.evidence.get(
            static_runner._ABSOLUTE_REPLACEMENT_START_LIMIT_EVIDENCE
        )
        if type(replacement_start_limit) is int and shell_value_start > replacement_start_limit:
            replacement_recovery_start = candidate.evidence.get(
                static_runner._ABSOLUTE_REPLACEMENT_RECOVERY_START_EVIDENCE
            )
            if type(replacement_recovery_start) is not int or not any(
                type(candidate_start) is int and candidate_start >= replacement_recovery_start
                for candidate_start in (
                    candidate.evidence.get(static_runner._ABSOLUTE_START_EVIDENCE),
                    candidate.evidence.get(static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE),
                )
            ):
                return False
        if reach_terminated:
            return reach_end > shell_value_start
        return reach_end >= direct_match_end

    lexical_owners: dict[int, Finding] = {}
    lexical_member_starts: dict[str, int] = {}
    for call_start, group in lexical_groups.items():
        owner = select_lexical_owner(group, call_start)
        canonical = select_fingerprint_source(group, call_start)
        if "normalized-view" not in owner.tags:
            owner.evidence[LEXICAL_RAW_OWNER_EVIDENCE] = True
        owner_start = owner.evidence.get(static_runner._ABSOLUTE_START_EVIDENCE)
        if owner is not canonical:
            # Coalescing can run repeatedly while a finding cap is being
            # finalized. Persist the canonical identity coordinates on the
            # retained public owner even when both candidates start together,
            # otherwise a later pass re-hashes the earlier lexical lookalike.
            canonical_match = canonical.evidence.get(LEXICAL_NORMALIZED_MATCH_EVIDENCE)
            if isinstance(canonical_match, str):
                owner.evidence[LEXICAL_NORMALIZED_MATCH_EVIDENCE] = canonical_match
            for evidence_key in (
                static_runner._ABSOLUTE_ANCHOR_EVIDENCE,
                static_runner._ABSOLUTE_REACH_END_EVIDENCE,
                static_runner._ABSOLUTE_REPLACEMENT_START_LIMIT_EVIDENCE,
                static_runner._ABSOLUTE_REPLACEMENT_RECOVERY_START_EVIDENCE,
                LEXICAL_REACH_TERMINATED_EVIDENCE,
            ):
                if evidence_key in canonical.evidence:
                    owner.evidence[evidence_key] = canonical.evidence[evidence_key]
                else:
                    owner.evidence.pop(evidence_key, None)
        if (
            owner is not canonical
            and type(owner_start) is int
            and owner_start != call_start
            and canonical.matched_text is not None
        ):
            # A raw bare-Popen owner can be the only classification context
            # that existed before a cross-window normalized qualifier was
            # reconstructed. Preserve that public owner while borrowing only
            # the canonical call identity from the derived candidate.
            owner.matched_text = canonical.matched_text
            owner.finding = canonical.finding
            owner.evidence[static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE] = call_start
            if "normalized-view" in canonical.tags and "normalized-view" not in owner.tags:
                owner.tags.append("normalized-view")
        lexical_canonical_fingerprint = lexical_fingerprint(canonical)
        complete_identity = full_match_identities.get(canonical.finding_id)
        owner.match_fingerprint = (
            complete_identity
            if isinstance(complete_identity, str)
            else lexical_canonical_fingerprint
        )
        lexical_owners[call_start] = owner
        lexical_member_starts.update((candidate.finding_id, call_start) for candidate in group)

    ast_call_starts: set[int] = set()
    ast_owners: dict[str, Finding] = {}
    for finding in findings:
        if finding.evidence.get(static_python_shell_truthiness.BOUND_SHELL_EVIDENCE) is not True:
            continue
        canonical_fingerprint = finding.evidence.get(
            static_python_shell_truthiness.BOUND_CANONICAL_FINGERPRINT_EVIDENCE
        )
        lexical_identity = finding.evidence.get(LEXICAL_BOUND_IDENTITY_EVIDENCE)
        previously_reachable = finding.evidence.get(LEXICAL_BOUND_REACHABLE_EVIDENCE) is True
        complete_identity = full_match_identities.get(finding.finding_id)
        canonical_collision = (
            isinstance(canonical_fingerprint, str)
            and (
                finding.file,
                finding.start_line,
                canonical_fingerprint,
            )
            in colliding_bound_identities
        )
        fingerprint = (
            lexical_identity
            if isinstance(lexical_identity, str)
            else complete_identity
            if canonical_collision and isinstance(complete_identity, str)
            else canonical_fingerprint
        )
        if canonical_collision and isinstance(fingerprint, str):
            finding.evidence[LEXICAL_BOUND_IDENTITY_EVIDENCE] = fingerprint
        if isinstance(fingerprint, str):
            finding.match_fingerprint = fingerprint
        ast_call_start = finding.evidence.get(
            static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE
        )
        ast_call_end = finding.evidence.get(static_python_shell_truthiness.BOUND_CALL_END_EVIDENCE)
        direct_match_end = finding.evidence.get(
            static_python_shell_truthiness.BOUND_DIRECT_MATCH_END_EVIDENCE
        )
        popen_start = finding.evidence.get(
            static_python_shell_truthiness.BOUND_POPEN_START_EVIDENCE
        )
        shell_anchor = finding.evidence.get(
            static_python_shell_truthiness.BOUND_SHELL_ANCHOR_EVIDENCE
        )
        ast_owner: Finding | None = None
        if type(ast_call_start) is int:
            ast_call_starts.add(ast_call_start)
            lexical_coordinates = [ast_call_start]
            if type(popen_start) is int:
                # Parenthesized, spaced, and explicitly continued receivers
                # can only be recognized lexically from the method token. That
                # token still belongs to this parsed call even when a quoted
                # trailing ``shell=True`` produces a different shell anchor.
                ast_call_starts.add(popen_start)
                lexical_coordinates.append(popen_start)
            coordinate_groups = [
                (coordinate, lexical_groups[coordinate])
                for coordinate in lexical_coordinates
                if coordinate in lexical_groups
            ]
            exact_group = [
                candidate
                for _, group in coordinate_groups
                for candidate in group
                if type(shell_anchor) is int
                and candidate.evidence.get(static_runner._ABSOLUTE_ANCHOR_EVIDENCE) == shell_anchor
            ]
            if exact_group:
                ast_owner = select_lexical_owner(exact_group, ast_call_start)
                ast_owners[finding.finding_id] = ast_owner
                finding.evidence.pop(LEXICAL_BOUND_IDENTITY_EVIDENCE, None)
                finding.evidence.pop(LEXICAL_BOUND_IDENTITY_SOURCE_EVIDENCE, None)
                finding.evidence.pop(LEXICAL_BOUND_CLASSIFICATION_EVIDENCE, None)
            elif type(shell_anchor) is int and type(direct_match_end) is int:
                # The legacy regex stops at the first nested ``)``. If an
                # earlier parenthesized argument contains ``shell=True``, a
                # direct literal is therefore fingerprinted from that retained
                # same-call prefix in every file type. Keep a bound-name call
                # on that established identity without borrowing its public
                # text, tags, or classification. Exact coordinates exclude a
                # separate nested call that happens to appear in the arguments.
                same_call_candidates = [
                    candidate for _, group in coordinate_groups for candidate in group
                ]
                shell_value_start = direct_match_end - len("True")
                reachability = [
                    actual_shell_is_reachable(
                        candidate,
                        shell_value_start,
                        direct_match_end,
                    )
                    for candidate in same_call_candidates
                ]
                actual_shell_is_unreachable = bool(same_call_candidates) and all(
                    type(
                        candidate_anchor := candidate.evidence.get(
                            static_runner._ABSOLUTE_ANCHOR_EVIDENCE
                        )
                    )
                    is int
                    and ast_call_start <= candidate_anchor < shell_anchor
                    and (type(ast_call_end) is not int or candidate_anchor < ast_call_end)
                    and reachable is False
                    for candidate, reachable in zip(
                        same_call_candidates,
                        reachability,
                        strict=True,
                    )
                )
                if previously_reachable or any(reachable is True for reachable in reachability):
                    finding.evidence[LEXICAL_BOUND_REACHABLE_EVIDENCE] = True
                    finding.evidence.pop(LEXICAL_BOUND_IDENTITY_EVIDENCE, None)
                    finding.evidence.pop(LEXICAL_BOUND_IDENTITY_SOURCE_EVIDENCE, None)
                    finding.evidence.pop(LEXICAL_BOUND_CLASSIFICATION_EVIDENCE, None)
                    if isinstance(canonical_fingerprint, str):
                        finding.match_fingerprint = canonical_fingerprint
                elif actual_shell_is_unreachable:
                    identity_coordinate = min(coordinate for coordinate, _ in coordinate_groups)
                    identity_source = select_fingerprint_source(
                        same_call_candidates,
                        identity_coordinate,
                    )
                    public_owner = select_lexical_owner(
                        same_call_candidates,
                        identity_coordinate,
                    )
                    legacy_fingerprint = lexical_fingerprint(identity_source)
                    if isinstance(legacy_fingerprint, str):
                        identity_record: dict[str, object] = {
                            "start": identity_source.evidence.get(
                                static_runner._ABSOLUTE_START_EVIDENCE
                            ),
                            "normalized": "normalized-view" in identity_source.tags,
                            "anchor": identity_source.evidence.get(
                                static_runner._ABSOLUTE_ANCHOR_EVIDENCE
                            ),
                            "reach_terminated": identity_source.evidence.get(
                                LEXICAL_REACH_TERMINATED_EVIDENCE
                            ),
                            "reach_end": identity_source.evidence.get(
                                static_runner._ABSOLUTE_REACH_END_EVIDENCE
                            ),
                        }
                        prior_identity_record = finding.evidence.get(
                            LEXICAL_BOUND_IDENTITY_SOURCE_EVIDENCE
                        )
                        if not isinstance(prior_identity_record, dict) or (
                            fingerprint_record_rank(identity_record, identity_coordinate)
                            > fingerprint_record_rank(
                                prior_identity_record,
                                identity_coordinate,
                            )
                        ):
                            finding.evidence[LEXICAL_BOUND_IDENTITY_EVIDENCE] = legacy_fingerprint
                            finding.evidence[LEXICAL_BOUND_IDENTITY_SOURCE_EVIDENCE] = (
                                identity_record
                            )
                        persisted_identity = finding.evidence.get(LEXICAL_BOUND_IDENTITY_EVIDENCE)
                        if isinstance(persisted_identity, str):
                            finding.match_fingerprint = persisted_identity

                        prior_classification = finding.evidence.get(
                            LEXICAL_BOUND_CLASSIFICATION_EVIDENCE
                        )
                        current_classification = classification_record(public_owner)
                        if not isinstance(prior_classification, dict) or (
                            classification_record_rank(
                                current_classification,
                                identity_coordinate,
                            )
                            > classification_record_rank(
                                prior_classification,
                                identity_coordinate,
                            )
                        ):
                            prior_classification = current_classification

                        base_tags = prior_classification.get("base_tags")
                        projected_tags = (
                            list(base_tags)
                            if isinstance(base_tags, (list, tuple))
                            and all(isinstance(tag, str) for tag in base_tags)
                            else []
                        )
                        persisted_identity_record = finding.evidence.get(
                            LEXICAL_BOUND_IDENTITY_SOURCE_EVIDENCE
                        )
                        if (
                            isinstance(persisted_identity_record, dict)
                            and persisted_identity_record.get("normalized") is True
                            and persisted_identity_record.get("start") == identity_coordinate
                            and prior_classification.get("start") != identity_coordinate
                            and "normalized-view" not in projected_tags
                        ):
                            # This is the same projection performed above when
                            # a raw bare-Popen owner and its normalized qualified
                            # identity coexist in one pass. Re-derive it when
                            # those bounded donors arrive in separate cap passes.
                            projected_tags.append("normalized-view")
                        prior_classification["tags"] = tuple(projected_tags)
                        finding.evidence[LEXICAL_BOUND_CLASSIFICATION_EVIDENCE] = (
                            prior_classification
                        )
        if ast_owner is not None and isinstance(canonical_fingerprint, str):
            ast_owner.match_fingerprint = canonical_fingerprint

    reconciled: list[Finding] = []
    emitted_call_starts: set[int] = set()
    for finding in findings:
        is_ast = finding.evidence.get(static_python_shell_truthiness.BOUND_SHELL_EVIDENCE) is True
        ast_call_start = finding.evidence.get(
            static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE
        )
        ast_owner = ast_owners.get(finding.finding_id)
        if is_ast:
            if type(ast_call_start) is int and ast_call_start in emitted_call_starts:
                continue
            if ast_owner is not None:
                reconciled.append(ast_owner)
            else:
                reconciled.append(finding)
            if type(ast_call_start) is int:
                emitted_call_starts.add(ast_call_start)
            continue
        lexical_start = lexical_member_starts.get(finding.finding_id)
        if lexical_start is not None:
            if lexical_start not in ast_call_starts and lexical_start not in emitted_call_starts:
                reconciled.append(lexical_owners[lexical_start])
                emitted_call_starts.add(lexical_start)
            continue
        reconciled.append(finding)

    source_line_starts = (0, *(match.end() for match in LOGICAL_LINE_BREAK.finditer(content)))
    tm1_slots: list[int] = []
    tm1_by_source: list[tuple[int, int, Finding]] = []
    for index, finding in enumerate(reconciled):
        if finding.rule_id != "TM1":
            continue
        bound_start = finding.evidence.get(static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE)
        lexical_coordinate = finding.evidence.get(static_runner._ABSOLUTE_START_EVIDENCE)
        source_start = (
            bound_start
            if type(bound_start) is int
            else lexical_coordinate
            if type(lexical_coordinate) is int
            else None
        )
        if source_start is None:
            line_index = min(max(finding.start_line - 1, 0), len(source_line_starts) - 1)
            source_start = source_line_starts[line_index]
            if type(finding.start_column) is int and finding.start_column > 0:
                source_start += finding.start_column
        tm1_slots.append(index)
        tm1_by_source.append((source_start, index, finding))
    for slot, (_, _, finding) in zip(
        tm1_slots,
        sorted(tm1_by_source, key=lambda item: (item[0], item[1])),
        strict=True,
    ):
        reconciled[slot] = finding
    public: list[Finding] = []
    seen_direct_calls: set[tuple[str, int, str | None]] = set()
    for finding in reconciled:
        is_direct_shell = (
            finding.evidence.get(LEXICAL_DIRECT_SHELL_EVIDENCE) is True
            or finding.evidence.get(static_python_shell_truthiness.BOUND_SHELL_EVIDENCE) is True
        )
        if finding.rule_id != "TM1" or not is_direct_shell:
            public.append(finding)
            continue
        key = (finding.file, finding.start_line, finding.fingerprint())
        if key in seen_direct_calls:
            continue
        seen_direct_calls.add(key)
        public.append(finding)
    return public


def _owning_raw_window(
    content: str,
    source_start: int,
) -> tuple[int, int, int, int]:
    """Return the raw and owned bounds used by the ordinary window scanner."""
    if len(content) <= static_runner.SECURITY_VIEW_WINDOW_CHARS:
        return 0, len(content), 0, len(content)
    owned_start = (
        source_start // static_runner._RAW_WINDOW_OWNED_CHARS
    ) * static_runner._RAW_WINDOW_OWNED_CHARS
    owned_end = min(len(content), owned_start + static_runner._RAW_WINDOW_OWNED_CHARS)
    raw_start = max(0, owned_start - static_runner._WINDOW_OVERLAP_CHARS)
    raw_end = min(len(content), owned_end + static_runner._WINDOW_OVERLAP_CHARS)
    return raw_start, raw_end, owned_start, owned_end


def _window_popen_qualifiers(
    content: str,
    popen_starts: set[int],
    check_runtime: Callable[[], None],
    source_context: static_runner._WindowSourceContext,
) -> dict[int, tuple[int, int, str, str, bool, bool]]:
    """Replay each owning bounded window once for retained Popen anchors."""
    targets_by_window: dict[tuple[int, int, int, int], set[int]] = {}
    for popen_start in popen_starts:
        bounds = _owning_raw_window(content, popen_start)
        targets_by_window.setdefault(bounds, set()).add(popen_start)

    qualifiers: dict[int, tuple[int, int, str, str, bool, bool]] = {}
    qualified_pattern = DIRECT_SHELL_TRUE_PATTERNS[0][0]
    for (raw_start, raw_end, owned_start, owned_end), targets in targets_by_window.items():
        check_runtime()
        raw_window = content[raw_start:raw_end]
        context_prefix = static_runner._markdown_context_prefix(
            content,
            raw_start,
            raw_end,
            source_context.fence_states,
            source_context.fence_transitions,
        )
        for raw_view in security_text_views(context_prefix + raw_window):
            full_view = static_runner._window_view_with_markdown_context(
                raw_view,
                len(context_prefix),
            )
            check_runtime()
            for view in static_runner._bounded_view_slices(full_view):
                check_runtime()
                for match in re.finditer(
                    qualified_pattern, view.text, re.IGNORECASE | re.MULTILINE
                ):
                    method = re.match(
                        r"subprocess\.(?P<method>\w+)",
                        match.group(0),
                        re.IGNORECASE,
                    )
                    if method is None or method.group("method").casefold() != "popen":
                        continue
                    derived_popen_start = match.start() + method.start("method")
                    popen_start = raw_start + view.source_offset(derived_popen_start)
                    if popen_start not in targets:
                        continue
                    qualifier_start = raw_start + view.source_offset(match.start())
                    qualifier_end = raw_start + view.source_offset(derived_popen_start - 1) + 1
                    qualifier_text = view.text[match.start() : derived_popen_start]
                    raw_match_end = raw_start + view.source_offset(match.end() - 1) + 1
                    requires_derived_match = (
                        view.name != "raw"
                        and match.group(0) != content[qualifier_start:raw_match_end]
                    )
                    candidate = (
                        qualifier_start,
                        qualifier_end,
                        qualifier_text,
                        match.group(0),
                        requires_derived_match,
                        owned_start <= qualifier_start < owned_end,
                    )
                    previous = qualifiers.get(popen_start)
                    if previous is None or (candidate[4], candidate[5]) > (
                        previous[4],
                        previous[5],
                    ):
                        qualifiers[popen_start] = candidate
    return qualifiers


def _cross_window_subprocess_qualifiers(
    content: str,
    popen_anchors: dict[int, int],
    check_runtime: Callable[[], None],
) -> dict[int, tuple[int, int, str, str, bool]]:
    """Recover retained qualifiers while replaying each shared projection once."""
    qualifiers: dict[int, tuple[int, int, str, str, bool]] = {}
    qualified_pattern = DIRECT_SHELL_TRUE_PATTERNS[0][0]
    targets_by_run: dict[tuple[int, int], dict[int, int]] = {}
    runs_by_anchor = static_runner._continuity_runs_for_anchors(
        content,
        set(popen_anchors.values()),
        check_runtime,
    )
    for popen_start, anchor in popen_anchors.items():
        run = runs_by_anchor.get(anchor)
        if run is not None:
            targets_by_run.setdefault(run, {})[popen_start] = anchor

    for _, projection_target_anchors in sorted(targets_by_run.items()):
        projection_targets = set(projection_target_anchors)
        projection = static_runner._anchored_continuity_view(
            content,
            min(projection_target_anchors.values()),
            check_runtime,
        )
        if projection is None or not projection.text or projection.source_offsets is None:
            continue

        for full_view in security_text_views(projection.text):
            for view in static_runner._bounded_view_slices(full_view):
                check_runtime()
                for match in re.finditer(
                    qualified_pattern,
                    view.text,
                    re.IGNORECASE | re.MULTILINE,
                ):
                    method = re.match(
                        r"subprocess\.(?P<method>\w+)",
                        match.group(0),
                        re.IGNORECASE,
                    )
                    if method is None or method.group("method").casefold() != "popen":
                        continue
                    derived_popen_start = match.start() + method.start("method")
                    projected_popen_start = view.source_offset(derived_popen_start)
                    raw_popen_start = projection.source_offset(projected_popen_start)
                    if raw_popen_start not in projection_targets or raw_popen_start in qualifiers:
                        continue
                    projected_start = view.source_offset(match.start())
                    projected_end = view.source_offset(derived_popen_start - 1)
                    qualifiers[raw_popen_start] = (
                        projection.source_offset(projected_start),
                        projection.source_offset(projected_end) + 1,
                        view.text[match.start() : derived_popen_start],
                        match.group(0),
                        True,
                    )
    return qualifiers


def reconcile_retained_findings(
    content: str,
    findings: list[Finding],
    check_runtime: Callable[[], None],
    source_context: static_runner._WindowSourceContext,
) -> None:
    """Finalize retained bare-Popen identity without discovering new findings."""
    retained: list[tuple[Finding, int, int]] = []
    for finding in findings:
        if (
            finding.evidence.get(LEXICAL_DIRECT_SHELL_EVIDENCE) is not True
            or re.match(r"Popen\b", finding.matched_text or "", re.IGNORECASE) is None
        ):
            continue
        coordinates = [
            coordinate
            for key in (
                static_runner._ABSOLUTE_START_EVIDENCE,
                static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE,
            )
            if type(coordinate := finding.evidence.get(key)) is int
        ]
        if coordinates:
            popen_start = max(coordinates)
            shell_anchor = finding.evidence.get(static_runner._ABSOLUTE_ANCHOR_EVIDENCE)
            retained.append(
                (
                    finding,
                    popen_start,
                    shell_anchor if type(shell_anchor) is int else popen_start,
                )
            )

    window_qualifiers = _window_popen_qualifiers(
        content,
        {popen_start for _, popen_start, _ in retained},
        check_runtime,
        source_context,
    )
    cross_window_qualifiers = _cross_window_subprocess_qualifiers(
        content,
        {popen_start: continuity_anchor for _, popen_start, continuity_anchor in retained},
        check_runtime,
    )
    for finding, popen_start, _ in retained:
        check_runtime()
        window_qualifier = window_qualifiers.get(popen_start)
        cross_window_qualifier = cross_window_qualifiers.get(popen_start)
        if cross_window_qualifier is not None:
            qualifier = cross_window_qualifier
            update_public_match = True
        elif window_qualifier is not None:
            (
                qualifier_start,
                qualifier_end,
                qualifier_text,
                canonical_match,
                normalized_view,
                qualifier_owned,
            ) = window_qualifier
            update_public_match = normalized_view or qualifier_owned
            qualifier = (
                qualifier_start,
                qualifier_end,
                qualifier_text,
                canonical_match,
                normalized_view,
            )
        else:
            qualifier = None
            update_public_match = False
        if qualifier is None:
            continue
        qualifier_start, _, _, canonical_match, normalized_view = qualifier
        canonical_projection = normalized_security_view(canonical_match).text
        canonical_preview = canonical_projection[:200]
        finding.evidence[LEXICAL_NORMALIZED_MATCH_EVIDENCE] = canonical_preview
        if update_public_match:
            finding.matched_text = canonical_preview
            finding.finding = canonical_preview
        finding.evidence[static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE] = qualifier_start
        finding.match_fingerprint = sha256(
            f"{finding.rule_id}\x1f{' '.join(canonical_projection.strip().split())}".encode()
        ).hexdigest()
        if normalized_view and "normalized-view" not in finding.tags:
            finding.tags.append("normalized-view")


def _lexical_call_start(finding: Finding) -> int | None:
    """Return a lexical owner's canonical call coordinate."""
    coordinates = (
        coordinate
        for key in (
            static_runner._ABSOLUTE_START_EVIDENCE,
            static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE,
        )
        if type(coordinate := finding.evidence.get(key)) is int
    )
    return min(coordinates, default=None)


def _internal_evidence_keys() -> tuple[str, ...]:
    """Return private reconciliation keys that must not escape public findings."""
    from . import static_python_shell_truthiness

    return (
        _VARIABLE_SHELL_FLAG_EVIDENCE,
        LEXICAL_DIRECT_SHELL_EVIDENCE,
        LEXICAL_RAW_OWNER_EVIDENCE,
        LEXICAL_NORMALIZED_MATCH_EVIDENCE,
        LEXICAL_BOUND_IDENTITY_EVIDENCE,
        LEXICAL_BOUND_IDENTITY_SOURCE_EVIDENCE,
        LEXICAL_BOUND_CLASSIFICATION_EVIDENCE,
        LEXICAL_REACH_TERMINATED_EVIDENCE,
        LEXICAL_BOUND_REACHABLE_EVIDENCE,
        static_python_shell_truthiness.BOUND_SHELL_EVIDENCE,
        static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE,
        static_python_shell_truthiness.BOUND_CALL_END_EVIDENCE,
        static_python_shell_truthiness.BOUND_SHELL_ANCHOR_EVIDENCE,
        static_python_shell_truthiness.BOUND_CANONICAL_FINGERPRINT_EVIDENCE,
        static_python_shell_truthiness.BOUND_NORMALIZED_VIEW_EVIDENCE,
        static_python_shell_truthiness.BOUND_CLASSIFICATION_MATCH_EVIDENCE,
        static_python_shell_truthiness.BOUND_DIRECT_MATCH_END_EVIDENCE,
        static_python_shell_truthiness.BOUND_POPEN_START_EVIDENCE,
        static_python_shell_truthiness.BOUND_DIRECT_OWNER_START_EVIDENCE,
        static_python_shell_truthiness.BOUND_SHELL_VALUE_START_EVIDENCE,
        static_python_shell_truthiness.BOUND_SHELL_VALUE_END_EVIDENCE,
        static_python_shell_truthiness.DIRECT_LITERAL_METADATA_EVIDENCE,
        static_runner._VIEW_START_EVIDENCE,
        static_runner._VIEW_ANCHOR_EVIDENCE,
        static_runner._VIEW_ALTERNATE_START_EVIDENCE,
        static_runner._VIEW_REACH_END_EVIDENCE,
        static_runner._VIEW_REPLACEMENT_START_LIMIT_EVIDENCE,
        static_runner._SOURCE_START_EVIDENCE,
        static_runner._SOURCE_ANCHOR_EVIDENCE,
        static_runner._SOURCE_ALTERNATE_START_EVIDENCE,
        static_runner._SOURCE_REACH_END_EVIDENCE,
        static_runner._SOURCE_REPLACEMENT_START_LIMIT_EVIDENCE,
        static_runner._SOURCE_REPLACEMENT_RECOVERY_START_EVIDENCE,
        static_runner._PRESERVE_SOURCE_START_EVIDENCE,
        static_runner._ABSOLUTE_START_EVIDENCE,
        static_runner._ABSOLUTE_ANCHOR_EVIDENCE,
        static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE,
        static_runner._ABSOLUTE_REACH_END_EVIDENCE,
        static_runner._ABSOLUTE_REPLACEMENT_START_LIMIT_EVIDENCE,
        static_runner._ABSOLUTE_REPLACEMENT_RECOVERY_START_EVIDENCE,
        static_runner._ALTERNATE_MATCHED_TEXT_EVIDENCE,
    )


def cleanup_path_findings(findings: list[Finding]) -> list[Finding]:
    """Strip private reconciliation state when the analysis deadline has expired."""
    internal_keys = _internal_evidence_keys()
    for finding in findings:
        for key in internal_keys:
            finding.evidence.pop(key, None)
    return findings


class _DirectShellReplayLexical:
    """Lexical-only facade used for direct-equivalent bounded windows."""

    USES_PYTHON_SOURCE_TYPE = True

    @staticmethod
    def analyze(content: str, file_path: str, file_type: str) -> list[AnalyzerFinding]:
        return analyze(
            content,
            file_path,
            file_type,
            _direct_shell_only=True,
        )


def _bound_direct_replays(
    content: str,
    findings: list[Finding],
    python_ast: ParsedPythonFile | None,
    *,
    started_at: float | None = None,
    timeout_seconds: float | None = None,
) -> dict[int, Finding]:
    """Replay only retained owners in one cap-independent virtual artifact."""
    from . import static_python_shell_truthiness

    if python_ast is None or python_ast.tree is None:
        return {}
    retained_call_starts: set[int] = set()
    file_path = "<unknown>"
    for finding in findings:
        if (
            finding.evidence.get(static_python_shell_truthiness.BOUND_SHELL_EVIDENCE) is not True
            or finding.evidence.get(static_python_shell_truthiness.DIRECT_LITERAL_METADATA_EVIDENCE)
            is True
        ):
            continue
        call_start = finding.evidence.get(static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE)
        if type(call_start) is int:
            retained_call_starts.add(call_start)
            file_path = finding.file
    if not retained_call_starts:
        return {}

    budget_started_at = time.monotonic() if started_at is None else started_at
    runtime_limit = static_runner.MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT
    if timeout_seconds is not None:
        runtime_limit = min(runtime_limit, max(0.0, timeout_seconds))
    replay_budget = static_runner._FindingBudget(
        max_findings=static_runner.MAX_FILE_CHARS,
        started_at=budget_started_at,
        deadline=budget_started_at + runtime_limit,
        clock=time.monotonic,
    )
    try:
        specs = static_python_shell_truthiness.bound_shell_metadata(
            python_ast,
            file_path,
            check_runtime=replay_budget.check_runtime,
        )
    except static_runner._StaticResourceLimitError:
        return {}
    if not specs:
        return {}

    cursor = 0
    shift = 0
    virtual_parts: list[str] = []
    virtual_coordinates_by_call: dict[int, tuple[int, int | None, int]] = {}
    try:
        for spec in specs:
            if spec.value_start < cursor:
                # The supported straight-line grammar cannot overlap shell-name
                # spans. Stay conservative if malformed coordinates ever do.
                return {}
            replay_budget.check_runtime()
            virtual_parts.append(content[cursor : spec.value_start])
            virtual_call_start = spec.call_start + shift
            virtual_coordinates_by_call[spec.call_start] = (
                virtual_call_start,
                spec.popen_start + shift if spec.popen_start is not None else None,
                spec.shell_anchor + shift,
            )
            virtual_parts.append("True")
            cursor = spec.value_end
            shift += len("True") - (spec.value_end - spec.value_start)
        virtual_parts.append(content[cursor:])
        virtual_content = "".join(virtual_parts)
        replay_budget.check_runtime()
    except static_runner._StaticResourceLimitError:
        return {}
    replacement_starts = [spec.value_start for spec in specs]
    replacement_ends: list[int] = []
    cumulative_deltas: list[int] = [0]
    for spec in specs:
        replacement_ends.append(spec.value_end)
        cumulative_deltas.append(
            cumulative_deltas[-1] + len("True") - (spec.value_end - spec.value_start)
        )

    def source_to_virtual_boundary(source_offset: int) -> int:
        replacement_count = bisect_right(replacement_ends, source_offset)
        return source_offset + cumulative_deltas[replacement_count]

    def boundary_is_preserved(source_offset: int, virtual_offset: int) -> bool:
        """Return whether a raw-window edge has one unambiguous virtual edge."""
        replacement_index = bisect_right(replacement_starts, source_offset) - 1
        if (
            replacement_index >= 0
            and replacement_starts[replacement_index]
            < source_offset
            < replacement_ends[replacement_index]
        ):
            return False
        return source_to_virtual_boundary(source_offset) == virtual_offset

    metadata_by_call = {spec.call_start: spec for spec in specs}
    fixed_coordinates = {
        coordinate
        for finding in findings
        if finding.evidence.get(LEXICAL_DIRECT_SHELL_EVIDENCE) is True
        and type(finding.evidence.get(static_runner._ABSOLUTE_REPLACEMENT_START_LIMIT_EVIDENCE))
        is int
        for key in (
            static_runner._ABSOLUTE_START_EVIDENCE,
            static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE,
        )
        if type(coordinate := finding.evidence.get(key)) is int
    }
    retained_shell_anchors = {
        spec.shell_anchor for spec in specs if spec.call_start in retained_call_starts
    }
    try:
        continuity_runs = static_runner._continuity_runs_for_anchors(
            content,
            retained_shell_anchors,
            replay_budget.check_runtime,
        )
    except static_runner._StaticResourceLimitError:
        return {}
    continuity_calls = {
        spec.call_start
        for spec in specs
        if spec.call_start in retained_call_starts and spec.shell_anchor in continuity_runs
    }
    replay_targets: dict[int, int] = {}
    target_calls: set[int] = set()
    for call_start in retained_call_starts:
        target_spec = metadata_by_call.get(call_start)
        target_coordinates = virtual_coordinates_by_call.get(call_start)
        if target_spec is None or target_coordinates is None:
            continue
        virtual_call_start, virtual_popen_start, _ = target_coordinates
        related_fixed_boundary = bool(
            {call_start, target_spec.popen_start}.difference({None}).intersection(fixed_coordinates)
        )
        source_coordinates = (call_start, target_spec.popen_start)
        virtual_coordinates = (virtual_call_start, virtual_popen_start)
        changes_outer_window = any(
            not all(
                boundary_is_preserved(source_boundary, virtual_boundary)
                for source_boundary, virtual_boundary in zip(
                    _owning_raw_window(content, source_coordinate),
                    _owning_raw_window(virtual_content, virtual_coordinate),
                    strict=True,
                )
            )
            for source_coordinate, virtual_coordinate in zip(
                source_coordinates,
                virtual_coordinates,
                strict=True,
            )
            if source_coordinate is not None and virtual_coordinate is not None
        ) or (len(content) <= static_runner.SECURITY_VIEW_WINDOW_CHARS) != (
            len(virtual_content) <= static_runner.SECURITY_VIEW_WINDOW_CHARS
        )
        call_end = (
            target_spec.call_end if target_spec.call_end is not None else target_spec.value_end
        )
        try:
            replay_budget.check_runtime()
            call_text = content[target_spec.call_start : call_end]
            call_has_derived_view = _has_derived_security_view(call_text)
            call_has_direct_lookalike = _DIRECT_SHELL_TRUE_VALUE.search(call_text) is not None
            replay_budget.check_runtime()
        except static_runner._StaticResourceLimitError:
            return {}
        if not (
            target_spec.normalized_view
            or call_has_derived_view
            or call_has_direct_lookalike
            or related_fixed_boundary
            or changes_outer_window
            or call_start in continuity_calls
        ):
            continue
        target_calls.add(call_start)
        replay_targets[virtual_call_start] = call_start
        if virtual_popen_start is not None:
            replay_targets[virtual_popen_start] = call_start
    if not target_calls:
        return {}

    source_line_starts = (
        0,
        *(match.end() for match in LOGICAL_LINE_BREAK.finditer(virtual_content)),
    )
    window_targets: dict[tuple[int, int, int, int], set[int]] = {}
    for coordinate in replay_targets:
        bounds = _owning_raw_window(virtual_content, coordinate)
        window_targets.setdefault(bounds, set()).add(coordinate)

    replay_candidates: list[Finding] = []
    seen_candidates: set[static_runner._ViewFindingKey] = set()
    whole_artifact_window = len(virtual_content) <= static_runner.SECURITY_VIEW_WINDOW_CHARS
    try:
        for (raw_start, raw_end, owned_start, owned_end), _ in window_targets.items():
            replay_budget.check_runtime()
            raw_window = virtual_content[raw_start:raw_end]
            owned_source_start = owned_start - raw_start
            owned_source_end = owned_end - raw_start
            outer_right_boundary_is_fixed = raw_end < len(virtual_content) or (
                whole_artifact_window
                and len(virtual_content) == static_runner.SECURITY_VIEW_WINDOW_CHARS
            )
            right_boundary_recovery_start = (
                owned_start + static_runner._RAW_WINDOW_OWNED_CHARS - raw_start
                if raw_end < len(virtual_content)
                else static_runner._RAW_WINDOW_OWNED_CHARS
                if whole_artifact_window
                and len(virtual_content) > static_runner.SECURITY_VIEW_WINDOW_CHARS - len("True")
                else None
            )
            for full_view in security_text_views(raw_window):
                full_view = static_runner._with_fixed_right_boundary(
                    full_view,
                    outer_right_boundary_is_fixed,
                    right_boundary_recovery_start,
                )
                for view in static_runner._bounded_view_slices(full_view):
                    replay_budget.check_runtime()
                    view_findings, _ = static_runner._scan_view_windows(
                        file_path,
                        view,
                        [_DirectShellReplayLexical],
                        replay_budget,
                        None,
                        python_source=True,
                        source_text=raw_window,
                    )
                    owned_findings: list[Finding] = []
                    for replay in view_findings:
                        source_start = replay.evidence.get(static_runner._SOURCE_START_EVIDENCE)
                        if isinstance(source_start, int) and not (
                            owned_source_start <= source_start < owned_source_end
                        ):
                            alternate_start = replay.evidence.get(
                                static_runner._SOURCE_ALTERNATE_START_EVIDENCE
                            )
                            if not (
                                isinstance(alternate_start, int)
                                and owned_source_start <= alternate_start < owned_source_end
                            ):
                                continue
                            replay.evidence[static_runner._SOURCE_START_EVIDENCE] = alternate_start
                            replay.evidence[static_runner._SOURCE_ALTERNATE_START_EVIDENCE] = (
                                source_start
                            )
                        owned_findings.append(replay)
                    static_runner._restore_source_lines(
                        owned_findings,
                        raw_window=raw_window,
                        window_line=1,
                        view=view,
                        window_start=raw_start,
                        source_line_starts=source_line_starts,
                    )
                    for replay in owned_findings:
                        candidate_coordinates = {
                            coordinate
                            for key in (
                                static_runner._ABSOLUTE_START_EVIDENCE,
                                static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE,
                            )
                            if type(coordinate := replay.evidence.get(key)) is int
                        }
                        if not candidate_coordinates.intersection(replay_targets):
                            continue
                        key = static_runner._view_finding_key(replay)
                        if key not in seen_candidates:
                            seen_candidates.add(key)
                            replay_candidates.append(replay)

        for call_start in continuity_calls.intersection(target_calls):
            replay_budget.check_runtime()
            _, _, virtual_shell_anchor = virtual_coordinates_by_call[call_start]
            projection = static_runner._anchored_continuity_view(
                virtual_content,
                virtual_shell_anchor,
                replay_budget.check_runtime,
            )
            if projection is None or not projection.text or projection.source_offsets is None:
                continue
            projection_is_fixed = projection.source_offsets[-1] + 1 < len(virtual_content)
            for full_view in security_text_views(projection.text):
                full_view = SecurityTextView(
                    name=f"continuity-{full_view.name}",
                    text=full_view.text,
                    source_offsets=full_view.source_offsets,
                    right_boundary_is_fixed=projection_is_fixed,
                )
                for view in static_runner._bounded_view_slices(full_view):
                    replay_budget.check_runtime()
                    view_findings, _ = static_runner._scan_view_windows(
                        file_path,
                        view,
                        [_DirectShellReplayLexical],
                        replay_budget,
                        None,
                        python_source=True,
                        source_text=projection.text,
                    )
                    static_runner._restore_source_lines(
                        view_findings,
                        raw_window=projection.text,
                        window_line=1,
                        view=view,
                        start_source_offsets=projection.source_offsets,
                    )
                    for replay in view_findings:
                        candidate_coordinates = {
                            coordinate
                            for key in (
                                static_runner._ABSOLUTE_START_EVIDENCE,
                                static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE,
                            )
                            if type(coordinate := replay.evidence.get(key)) is int
                        }
                        if not candidate_coordinates.intersection(replay_targets):
                            continue
                        key = static_runner._view_finding_key(replay)
                        if key not in seen_candidates:
                            seen_candidates.add(key)
                            replay_candidates.append(replay)
    except static_runner._StaticResourceLimitError:
        return {}

    replay_findings = static_runner._deduplicate_view_findings(
        coalesce_path_findings(virtual_content, replay_candidates)
    )
    replay_by_call: dict[int, Finding] = {}
    for replay in replay_findings:
        replay_coordinates = {
            coordinate
            for key in (
                static_runner._ABSOLUTE_START_EVIDENCE,
                static_runner._ABSOLUTE_ALTERNATE_START_EVIDENCE,
            )
            if type(coordinate := replay.evidence.get(key)) is int
        }
        for coordinate in sorted(replay_coordinates):
            call_start = replay_targets.get(coordinate)
            if call_start is not None:
                spec = metadata_by_call[call_start]
                _, _, virtual_shell_anchor = virtual_coordinates_by_call[call_start]
                lexical_anchor = replay.evidence.get(static_runner._ABSOLUTE_ANCHOR_EVIDENCE)
                if lexical_anchor == virtual_shell_anchor:
                    replay.match_fingerprint = spec.canonical_fingerprint
                    if spec.normalized_view and "normalized-view" not in replay.tags:
                        replay.tags.append("normalized-view")
                replay_by_call.setdefault(call_start, replay)
                break
    return replay_by_call


def _bound_shell_call_key(call: ast.Call) -> tuple[int, int, int, int]:
    """Return the call key shared with the flow-sensitive companion."""
    return (
        getattr(call, "lineno", 1),
        getattr(call, "col_offset", 0),
        getattr(call, "end_lineno", getattr(call, "lineno", 1)),
        getattr(call, "end_col_offset", getattr(call, "col_offset", 0)),
    )


def _reconcile_variable_shell_findings(
    content: str,
    findings: list[Finding],
    python_ast: ParsedPythonFile | None,
) -> list[Finding]:
    """Reconcile the bounded variable regex with the shared Python AST."""
    marked = [
        finding
        for finding in findings
        if isinstance(finding.evidence.get(_VARIABLE_SHELL_FLAG_EVIDENCE), str)
    ]
    if not marked:
        return findings

    file_path = marked[0].file
    if python_ast is None or python_ast.tree is None:
        return findings

    from . import static_python_shell_truthiness

    ast_index = _build_variable_shell_ast_index(python_ast)
    if ast_index is None:
        return findings
    resolved: dict[tuple[int, str], list[_VariableShellCandidate]] = {}
    for match in _variable_shell_matches(content, on_limit=static_runner.defer_pattern_limit):
        assignment_line = bisect_right(ast_index.line_character_starts, match.start(1))
        candidate = _resolve_variable_shell_candidate(ast_index, match, assignment_line)
        if candidate is not None:
            call_span = _node_character_span(python_ast, candidate.call)
            if call_span is not None:
                resolved.setdefault((call_span[0], candidate.name), []).append(candidate)
    ownership, emitted, cached_replacements = (
        static_python_shell_truthiness.bound_shell_call_analysis(file_path, python_ast)
    )
    supported_calls = set(emitted)
    retained_companion_starts: set[int] = set()
    retained_companion_sources: set[tuple[int, str]] = set()
    for finding in findings:
        if finding.evidence.get(static_python_shell_truthiness.BOUND_SHELL_EVIDENCE) is not True:
            continue
        start = finding.evidence.get(static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE)
        end = finding.evidence.get(static_python_shell_truthiness.BOUND_CALL_END_EVIDENCE)
        if type(start) is int and type(end) is int and 0 <= start < end <= len(content):
            retained_companion_starts.add(start)
            retained_companion_sources.add(
                (bisect_right(python_ast.line_character_starts, start), content[start:end])
            )
    retained_emitted: set[tuple[int, int, int, int]] = set()
    for key in emitted:
        start = python_ast.line_character_starts[key[0] - 1] + (
            python_ast.character_column(key[0], key[1]) or 0
        )
        end = python_ast.line_character_starts[key[2] - 1] + (
            python_ast.character_column(key[2], key[3]) or 0
        )
        # The companion shares one report owner for identical same-line calls.
        # Compare the complete raw source, since displayed previews can collide.
        if (
            start in retained_companion_starts
            or (key[0], content[start:end]) in retained_companion_sources
        ):
            retained_emitted.add(key)
    emitted = retained_emitted

    reconciled: list[Finding] = []
    for finding in findings:
        variable_name = finding.evidence.get(_VARIABLE_SHELL_FLAG_EVIDENCE)
        if not isinstance(variable_name, str):
            reconciled.append(finding)
            continue
        call_start = finding.evidence.get(static_runner._ABSOLUTE_ANCHOR_EVIDENCE)
        candidates = (
            resolved.get((call_start, variable_name), []) if type(call_start) is int else []
        )
        if len(candidates) != 1:
            reconciled.append(finding)
            continue
        candidate = candidates[0]
        if not candidate.visible:
            continue
        call_key = _bound_shell_call_key(candidate.call)
        if (
            call_key in cached_replacements
            or call_key in emitted
            or _lexical_shell_has_counterevidence(
                ast_index, python_ast, candidate, receiver_trusted=ownership.get(call_key)
            )
        ):
            continue
        if call_key in supported_calls:
            retained_owner = static_python_shell_truthiness.bound_shell_finding_for_call(
                file_path, python_ast, candidate.call
            )
            if retained_owner is not None:
                replacement = static_runner.analyzer_finding_to_finding(retained_owner)
                replacement.finding_id = finding.finding_id
                reconciled.append(replacement)
                continue
        if variable_name.casefold().startswith("true"):
            call = candidate.call
            finding.start_line = getattr(call, "lineno", finding.start_line)
            finding.end_line = getattr(call, "end_lineno", finding.end_line)
            finding.start_column = python_ast.character_column(
                finding.start_line, getattr(call, "col_offset", 0)
            )
            if finding.end_line is not None:
                finding.end_column = python_ast.character_column(
                    finding.end_line, getattr(call, "end_col_offset", 0)
                )
            call_source = python_ast.source_segment(call)
            if call_source is not None:
                finding.matched_text = call_source[:200]
                finding.finding = call_source[:200]
            if type(call_start) is int:
                call_context = get_context(content, call_start)
                finding.context = call_context
                finding.code_snippet = call_context
        reconciled.append(finding)
    return reconciled


def postprocess_path_findings(
    content: str,
    findings: list[Finding],
    *,
    python_ast: ParsedPythonFile | None = None,
    started_at: float | None = None,
    timeout_seconds: float | None = None,
) -> list[Finding]:
    """Finalize ownership, classification, and private TM1 coordinates."""
    from . import static_python_shell_truthiness

    findings = _reconcile_variable_shell_findings(content, findings, python_ast)
    direct_replays = _bound_direct_replays(
        content,
        findings,
        python_ast,
        started_at=started_at,
        timeout_seconds=timeout_seconds,
    )
    reconciled = coalesce_path_findings(content, findings)
    if python_ast is not None:
        direct_starts = {
            start
            for finding in reconciled
            if finding.evidence.get(LEXICAL_DIRECT_SHELL_EVIDENCE) is True
            and type(start := _lexical_call_start(finding)) is int
        }
        direct_metadata = static_python_shell_truthiness.direct_literal_metadata(
            python_ast,
            next((finding.file for finding in reconciled), "<unknown>"),
            direct_starts,
        )
        canonical_direct_calls: dict[tuple[str, int, str], set[int]] = {}
        for finding in reconciled:
            direct_call_start = _lexical_call_start(finding)
            metadata = (
                direct_metadata.get(direct_call_start) if type(direct_call_start) is int else None
            )
            if metadata is not None:
                canonical_direct_calls.setdefault(
                    (finding.file, finding.start_line, metadata.match_fingerprint),
                    set(),
                ).add(metadata.call_start)
        colliding_direct_identities = {
            key for key, call_starts in canonical_direct_calls.items() if len(call_starts) > 1
        }
        for finding in reconciled:
            direct_call_start = _lexical_call_start(finding)
            metadata = (
                direct_metadata.get(direct_call_start) if type(direct_call_start) is int else None
            )
            lexical_anchor = finding.evidence.get(static_runner._ABSOLUTE_ANCHOR_EVIDENCE)
            if metadata is None or lexical_anchor != metadata.shell_anchor:
                continue
            if (
                finding.file,
                finding.start_line,
                metadata.match_fingerprint,
            ) not in colliding_direct_identities:
                finding.match_fingerprint = metadata.match_fingerprint
            finding.evidence.update(
                {
                    static_python_shell_truthiness.BOUND_SHELL_EVIDENCE: True,
                    static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE: metadata.call_start,
                    static_python_shell_truthiness.DIRECT_LITERAL_METADATA_EVIDENCE: True,
                }
            )
            if metadata.call_end is not None:
                finding.evidence[static_python_shell_truthiness.BOUND_CALL_END_EVIDENCE] = (
                    metadata.call_end
                )
            if metadata.normalized_view and "normalized-view" not in finding.tags:
                finding.tags.append("normalized-view")
            if metadata.normalized_view:
                finding.evidence[static_python_shell_truthiness.BOUND_NORMALIZED_VIEW_EVIDENCE] = (
                    True
                )
    safety_by_scope: dict[tuple[int, int, bool], tuple[bool, bool]] = {}
    raw_lines_by_start: dict[int, tuple[str, ...]] = {}
    source_line_starts = (0, *(match.end() for match in LOGICAL_LINE_BREAK.finditer(content)))

    for finding in reconciled:
        is_bound = finding.evidence.get(static_python_shell_truthiness.BOUND_SHELL_EVIDENCE) is True
        if (
            finding.evidence.get(LEXICAL_DIRECT_SHELL_EVIDENCE) is True
            and "normalized-view" in finding.tags
            and isinstance(
                canonical_match := finding.evidence.get(LEXICAL_NORMALIZED_MATCH_EVIDENCE),
                str,
            )
        ):
            finding.matched_text = canonical_match
            finding.finding = canonical_match
        is_direct_literal = (
            finding.evidence.get(static_python_shell_truthiness.DIRECT_LITERAL_METADATA_EVIDENCE)
            is True
        )
        if is_bound and not is_direct_literal:
            if (
                finding.evidence.get(static_python_shell_truthiness.BOUND_NORMALIZED_VIEW_EVIDENCE)
                is True
                and "normalized-view" not in finding.tags
            ):
                finding.tags.append("normalized-view")
            matched = (finding.matched_text or "")[:200]
            classification_match = finding.evidence.get(
                static_python_shell_truthiness.BOUND_CLASSIFICATION_MATCH_EVIDENCE,
                matched,
            )
            if not isinstance(classification_match, str):
                classification_match = matched
            call_start = finding.evidence.get(
                static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE
            )
            call_end = finding.evidence.get(static_python_shell_truthiness.BOUND_CALL_END_EVIDENCE)
            classification_context = finding.context or ""
            matched_line = matched
            safe_context: bool | None = None
            safe_matched_line: bool | None = None
            if type(call_start) is int:
                preserves_lexical_location = (
                    finding.evidence.get(
                        static_python_shell_truthiness.DIRECT_LITERAL_METADATA_EVIDENCE
                    )
                    is True
                )
                if not preserves_lexical_location:
                    finding.start_line = bisect_right(source_line_starts, call_start)
                    if type(call_end) is int and call_end > call_start:
                        finding.end_line = bisect_right(source_line_starts, call_end - 1)
                retained_start = finding.evidence.get(static_runner._ABSOLUTE_START_EVIDENCE)
                direct_owner_start = finding.evidence.get(
                    static_python_shell_truthiness.BOUND_DIRECT_OWNER_START_EVIDENCE
                )
                classification_start = (
                    retained_start
                    if preserves_lexical_location and type(retained_start) is int
                    else direct_owner_start
                    if type(direct_owner_start) is int
                    else call_start
                )
                direct_match_end = finding.evidence.get(
                    static_python_shell_truthiness.BOUND_DIRECT_MATCH_END_EVIDENCE
                )
                popen_start = finding.evidence.get(
                    static_python_shell_truthiness.BOUND_POPEN_START_EVIDENCE
                )
                _, qualifier_window_end = _raw_classification_bounds(content, call_start)
                if (
                    not preserves_lexical_location
                    and classification_start == call_start
                    and type(direct_match_end) is int
                    and direct_match_end > qualifier_window_end
                    and type(popen_start) is int
                ):
                    classification_start = popen_start
                raw_start, raw_end = _raw_classification_bounds(content, classification_start)
                classification_line = bisect_right(
                    source_line_starts,
                    classification_start,
                )
                normalized_view = (
                    finding.evidence.get(
                        static_python_shell_truthiness.BOUND_NORMALIZED_VIEW_EVIDENCE
                    )
                    is True
                )
                scope_key = (raw_start, classification_line, normalized_view)
                safety = safety_by_scope.get(scope_key)
                if safety is None:
                    raw_lines = raw_lines_by_start.get(raw_start)
                    if raw_lines is None:
                        raw_lines = tuple(content[raw_start:raw_end].splitlines())
                        raw_lines_by_start[raw_start] = raw_lines
                    raw_start_line = bisect_right(source_line_starts, raw_start)
                    local_line = classification_line - raw_start_line
                    if 0 <= local_line < len(raw_lines):
                        context_start = max(0, local_line - 3)
                        context_end = min(len(raw_lines), local_line + 4)
                        classification_context = "\n".join(raw_lines[context_start:context_end])
                        matched_line = raw_lines[local_line]
                    if normalized_view:
                        classification_context = normalized_security_view(
                            classification_context
                        ).text
                        matched_line = normalized_security_view(matched_line).text
                        classification_match = normalized_security_view(classification_match).text
                    safety = (
                        _is_safe_container_command(classification_context)
                        or _is_safe_dockerfile_idiom(
                            classification_context,
                            classification_match,
                        ),
                        _is_safe_cache_cleanup(matched_line),
                    )
                    safety_by_scope[scope_key] = safety
                safe_context, safe_matched_line = safety
            severity, finding.confidence = _classify_tm1(
                classification_context,
                classification_match,
                matched_line,
                (
                    0.8
                    if finding.evidence.get(
                        static_python_shell_truthiness.DIRECT_LITERAL_METADATA_EVIDENCE
                    )
                    is True
                    else finding.confidence
                ),
                "python",
                safe_context=safe_context,
                safe_matched_line=safe_matched_line,
            )
            finding.severity = severity.value
        borrowed_classification = finding.evidence.get(LEXICAL_BOUND_CLASSIFICATION_EVIDENCE)
        if isinstance(borrowed_classification, dict):
            borrowed_severity = borrowed_classification.get("severity")
            borrowed_confidence = borrowed_classification.get("confidence")
            borrowed_tags = borrowed_classification.get("tags")
            if isinstance(borrowed_severity, str):
                finding.severity = borrowed_severity
            if isinstance(borrowed_confidence, (int, float)) and not isinstance(
                borrowed_confidence, bool
            ):
                finding.confidence = float(borrowed_confidence)
            if isinstance(borrowed_tags, (list, tuple)) and all(
                isinstance(tag, str) for tag in borrowed_tags
            ):
                finding.tags = list(borrowed_tags)
        replay_call_start = finding.evidence.get(
            static_python_shell_truthiness.BOUND_CALL_START_EVIDENCE
        )
        replay = (
            direct_replays.get(replay_call_start)
            if type(replay_call_start) is int and not is_direct_literal
            else None
        )
        if replay is not None:
            finding.match_fingerprint = replay.fingerprint()
            finding.severity = replay.severity
            finding.confidence = replay.confidence
            finding.tags = list(replay.tags)
    return cleanup_path_findings(reconciled)


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run tool_misuse patterns and return findings."""
    from . import static_python_shell_truthiness

    response = static_runner.run_static_patterns_with_ledger(
        state,
        [sys.modules[__name__], static_python_shell_truthiness],
    )
    logger.info("%s: %d findings", ANALYZER_ID, len(response["findings"]))
    return response
