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

"""Locate PowerShell download-and-execute cradles with a small lexical pass.

A regular expression cannot tell a statement separator from a semicolon inside
a hashtable argument, a comment from code, or a quoted string from a command.
This module tokenizes PowerShell just far enough to answer those questions in
one linear pass:

* quoted strings, here-strings and comments are single tokens, so text inside
  them is never read as a command;
* ``( )``, ``{ }``, ``@( )``, ``@{ }`` and ``$( )`` are nested groups, so a
  ``;`` or newline inside one stays part of the argument that owns it;
* a backtick-newline, a trailing ``|`` and a leading ``|`` on the next line
  continue the pipeline, while an unquoted ``;``, ``||``, ``&&`` or newline at
  the owning level ends the statement.

A cradle is reported only when fetched content actually reaches an executor:
piped into ``iex`` or a PowerShell host that runs stdin, passed as the argument
of ``iex``, or turned into a script block that is invoked.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

_MAX_GROUP_DEPTH = 32
_MAX_NESTED_HOST_DEPTH = 2

_FETCH_COMMANDS = frozenset(
    {
        "iwr",
        "irm",
        "invoke-webrequest",
        "invoke-restmethod",
        "curl",
        "wget",
        "curl.exe",
        "wget.exe",
    }
)
_EXEC_COMMANDS = frozenset({"iex", "invoke-expression"})
_HOST_COMMANDS = frozenset({"pwsh", "powershell", "pwsh.exe", "powershell.exe"})
# Host switches that consume the next token as their value.
_HOST_VALUE_FLAGS = frozenset(
    {
        "executionpolicy",
        "ep",
        "windowstyle",
        "w",
        "inputformat",
        "if",
        "outputformat",
        "of",
        "version",
        "v",
        "workingdirectory",
        "wd",
        "configurationname",
        "config",
        "custompipename",
        "settingsfile",
        "psconsolefile",
    }
)
_COMMAND_FLAG_NAMES = ("c", "co", "com", "comm", "comma", "comman", "command")
_FILE_FLAG_NAMES = ("f", "fi", "fil", "file")
_ENCODED_FLAG_NAMES = ("e", "ec", "enc", "enco", "encod", "encode", "encoded", "encodedc")
# ``Invoke-Expression`` takes one operand, ``-Command``; the other parameters it
# accepts are the common ones. Those that take a value (an action, or the name
# of a variable to fill) never carry the program to run.
_COMMON_VALUE_PARAMS = (
    "erroraction",
    "warningaction",
    "informationaction",
    "progressaction",
    "errorvariable",
    "warningvariable",
    "informationvariable",
    "outvariable",
    "outbuffer",
    "pipelinevariable",
)
_COMMON_VALUE_ALIASES = frozenset({"ea", "wa", "ia", "proga", "ev", "wv", "iv", "ov", "ob", "pv"})
_CREATE_SCRIPTBLOCK = re.compile(r"\[(?:[\w.]+\.)?scriptblock\]::create", re.IGNORECASE)
# ``Invoke-WebRequest`` / ``Invoke-RestMethod`` parameters that take a value.
# Any other parameter is treated as a switch, so a value this table does not
# know about shows up as a second positional argument and the source stays
# unproven.
_CMDLET_VALUE_PARAMS = frozenset(
    {
        "authentication",
        "body",
        "certificate",
        "certificatethumbprint",
        "contenttype",
        "credential",
        "custommethod",
        "form",
        "headers",
        "infile",
        "maximumredirection",
        "maximumretrycount",
        "method",
        "outfile",
        "proxy",
        "proxycredential",
        "retryintervalsec",
        "sessionvariable",
        "sslprotocol",
        "timeoutsec",
        "token",
        "transferencoding",
        "useragent",
        "websession",
    }
)
_URI_PARAM_NAMES = ("ur", "uri")
# Native ``curl`` / ``wget`` options that take a value.
_NATIVE_VALUE_LETTERS = {
    "curl": frozenset("AbcCdDeEFhHKmoPQrtTuUwxXyYz"),
    "wget": frozenset("aeoOPtTUwQ"),
}
_NATIVE_VALUE_OPTIONS = frozenset(
    {
        "cacert",
        "cert",
        "connect-timeout",
        "cookie",
        "cookie-jar",
        "data",
        "data-binary",
        "data-raw",
        "data-urlencode",
        "form",
        "header",
        "key",
        "max-time",
        "output",
        "proxy",
        "referer",
        "request",
        "retry",
        "retry-delay",
        "user",
        "user-agent",
        "write-out",
    }
)
_STDIN_EXPRESSION = re.compile(r"\[(?:system\.)?console\]::in\b", re.IGNORECASE)
_STDIN_IN_STRING = re.compile(r"(?<!`)\$input\b", re.IGNORECASE)
_PIPELINE_ITEM_VARS = frozenset({"$_", "$psitem"})
_CHECK_INTERVAL = 256
_ORDINARY_RUN = re.compile(r"[^\s`'\"|;&(){}#<@]+")
_PROSE_START = re.compile(
    r"(?<![\w-])(?:iwr|irm|curl|wget|iex|invoke-\w+|powershell|pwsh|\[scriptblock\]|\(\s*new-object)",
    re.IGNORECASE,
)
_MAX_PROSE_STARTS = 32
_HEREDOC_END = {"'": "\n'@", '"': '\n"@'}
# A redirection of the success stream: the value goes to a file, not down the
# pipeline. ``2>`` and friends redirect other streams and keep it.
_SUCCESS_REDIRECT = re.compile(r"^(?:[1*])?>")
# Any stream redirection: ``>``, ``>>``, ``2>``, ``*>``, ``3>>``.
_REDIRECTION = re.compile(r"(?:[1-6*])?>>?")
# Stages that hand the text they receive on to the next stage unchanged.
_PASSING_COMMANDS = frozenset(
    {
        "out-string",
        "sort-object",
        "sort",
        "get-unique",
        "tee-object",
        "tee",
        "write-output",
        "write",
        "echo",
    }
)
# Writers that also emit what they wrote when given ``-PassThru``.
_PASSTHRU_WRITERS = frozenset({"set-content", "add-content", "sc", "ac"})
_IDENTITY_MEMBERS = frozenset({"content", "rawcontent", "tostring"})
_TEXT_METHODS = ("tostring", "trim", "trimstart", "trimend")
_COUNT_LIST = re.compile(r"[\d,]+")
# Stages whose script block only decides which items pass.
_FILTER_COMMANDS = frozenset({"where-object", "where", "?", "sort-object", "sort"})
_FOREACH_COMMANDS = frozenset({"foreach-object", "foreach", "%"})
_SELECT_COMMANDS = frozenset({"select-object", "select"})
# ``ForEach-Object`` bodies that give back the script text they were handed.
_IDENTITY_ITEMS = frozenset(
    {"$_", "$psitem", "$_.content", "$psitem.content", "$_.rawcontent", "$psitem.rawcontent"}
)
# ``$x=value`` written without spaces: the target, the operator and the rest.
_COMPACT_ASSIGNMENT = re.compile(r"(\$[\w:]+)(\+?=)")
_COMPACT_OPERATOR = re.compile(r"\+?=")
_VARIABLE = re.compile(r"\$[\w:]+")
# Commands whose result is never the text they were given as an argument. Any
# other command may forward it (a user function, ``ConvertFrom-Json``, ...).
_NON_FORWARDING_COMMANDS = frozenset(
    {
        *("test-path", "test-connection", "get-item", "get-childitem", "gci", "ls", "dir"),
        *("new-item", "remove-item", "start-sleep", "measure-object", "measure"),
        *("write-host", "write-verbose", "write-warning", "write-debug", "write-error"),
        *("write-information", "out-null", "out-file", "out-host", "out-default"),
    }
)
# Longest ``$name=`` read as an assignment when a string follows it.
_MAX_ASSIGNMENT_CHARS = 256
# Bounds on following calls: how deep one may lead into another, and how many
# recorded steps a scan replays in all. Past them, bindings are left as they are.
_MAX_CALL_DEPTH = 8
_MAX_REPLAYED_STEPS = 100_000
_LINE_BREAKS = "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029"
# Separators the lexer would read as part of the last word on the line.
_OTHER_LINE_BREAKS = _LINE_BREAKS.replace("\n", "").replace("\r", "")
_LINE = re.compile(rf"[^{_LINE_BREAKS}]*(?:\r\n|[{_LINE_BREAKS}])|[^{_LINE_BREAKS}]+\Z")
_INVOKE_SUFFIXES = frozenset({"", "withcontext", "returnasis"})
# File types in which an unquoted ``#`` starts a comment.
_HASH_COMMENT_TYPES = frozenset({"shell", "python", "ruby", "yaml", "toml", "perl"})


@dataclass
class _Atom:
    kind: str  # "word", "str" or "group"
    start: int
    end: int
    text: str
    # Statements of a group, or of the ``$( )`` subexpressions of a string.
    children: list[list[list[_Atom]]] = field(default_factory=list)
    inner: tuple[int, int] | None = None
    # A plain ``( )``: unlike ``$( )`` and ``{ }`` it also yields an assignment.
    value: bool = False
    # Memo of what the statements yield; ``False`` until first computed.
    yields: Any = field(default=False, compare=False, repr=False)


_Element = list[_Atom]
_Statement = list[_Element]


class TextMatch:
    """The slice of ``re.Match`` that SC2 reporting needs."""

    def __init__(self, content: str, start: int, end: int, sources: tuple[str, ...]) -> None:
        self._content = content
        self._start = start
        self._end = end
        self.sources = sources

    def start(self, group: int = 0) -> int:
        return self._start

    def end(self, group: int = 0) -> int:
        return self._end

    def span(self, group: int = 0) -> tuple[int, int]:
        return (self._start, self._end)

    def group(self, group: int = 0) -> str:
        return self._content[self._start : self._end]


class _Parser:
    def __init__(self, text: str, check_runtime: Callable[[], None] | None = None) -> None:
        self.text = text
        self._check_runtime = check_runtime
        self._steps = 0
        self.n = len(text)
        self.i = 0
        self._sig_cache: tuple[int, int, int] | None = None
        self.unterminated = False
        # Set once a ``$(`` runs to the end of the text, so that quotes holding
        # a literal ``$(`` are read as plain strings and stay linear.
        self._plain_strings = False

    # -- lexical helpers ---------------------------------------------------

    def _skip_comment(self, i: int) -> int:
        text = self.text
        if text.startswith("<#", i):
            end = text.find("#>", i + 2)
            return self.n if end < 0 else end + 2
        end = i
        while end < self.n and text[end] not in "\r\n":
            end += 1
        return end

    def _next_significant(self, j: int) -> int:
        """Return the first position at or after ``j`` that is not blank or comment."""
        cache = self._sig_cache
        if cache is not None and cache[0] <= j <= cache[1]:
            return cache[2]
        text, k = self.text, j
        while k < self.n:
            ch = text[k]
            if ch in " \t\r\n\f\v":
                k += 1
            elif ch == "#" or text.startswith("<#", k):
                k = self._skip_comment(k)
            else:
                break
        self._sig_cache = (j, k, k)
        return k

    def _continues_with_pipe(self, j: int) -> bool:
        k = self._next_significant(j)
        return k < self.n and self.text[k] == "|"

    def _single_quoted_end(self, i: int) -> int:
        text, n = self.text, self.n
        i += 1
        while i < n:
            if text[i] == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                return i + 1
            i += 1
        return n

    def _here_string_end(self, i: int) -> int | None:
        """End of ``@'...'@`` / ``@"..."@`` starting at ``i`` or ``None``."""
        text = self.text
        quote = text[i + 1] if i + 1 < self.n else ""
        if quote not in _HEREDOC_END:
            return None
        k = i + 2
        while k < self.n and text[k] in " \t":
            k += 1
        if k >= self.n or text[k] not in "\r\n":
            return None
        end = text.find(_HEREDOC_END[quote], k)
        return self.n if end < 0 else end + len(_HEREDOC_END[quote])

    def _expandable(self, i: int, depth: int, here: bool) -> tuple[int, list[_Statement]]:
        """End of the ``"..."`` or ``@"..."@`` at ``i`` and what its ``$( )`` run."""
        text, n = self.text, self.n
        j = i + (2 if here else 1)
        statements: list[_Statement] = []
        while j < n:
            self._steps += 1
            if self._check_runtime is not None and self._steps % _CHECK_INTERVAL == 0:
                self._check_runtime()
            ch = text[j]
            if ch == "`":
                j += 2
            elif here and text.startswith('\n"@', j):
                return j + 3, statements
            elif not here and ch == '"':
                if j + 1 < n and text[j + 1] == '"':
                    j += 2
                else:
                    return j + 1, statements
            elif not self._plain_strings and text.startswith("$(", j) and depth < _MAX_GROUP_DEPTH:
                self.i = j + 2
                outer, self.unterminated = self.unterminated, False
                found = self.parse_block(")", depth + 1)
                if self.unterminated:
                    # Not a subexpression after all (``"\$("`` in a shell file).
                    self._plain_strings = True
                    j += 2
                else:
                    statements.extend(found)
                    j = self.i
                self.unterminated = outer
            else:
                j += 1
        return n, statements

    # -- parser ------------------------------------------------------------

    def parse_block(self, closer: str | None, depth: int) -> list[_Statement]:
        text, n = self.text, self.n
        statements: list[_Statement] = []
        pipeline: _Statement = []
        atoms: _Element = []
        word_start: int | None = None
        after_pipe = False

        def end_word(at: int) -> None:
            nonlocal word_start
            if word_start is None:
                return
            start, word_start = word_start, None
            # ``$x=irm`` and ``$x =irm`` read like ``$x = irm``.
            operator: re.Match[str] | None = None
            if not atoms:
                operator = _COMPACT_ASSIGNMENT.match(text, start, at)
                if operator:
                    atoms.append(_Atom("word", start, operator.end(1), operator.group(1)))
                    start = operator.start(2)
            if operator or (len(atoms) == 1 and _VARIABLE.fullmatch(atoms[0].text)):
                operator = _COMPACT_OPERATOR.match(text, start, at)
                if operator:
                    atoms.append(_Atom("word", start, operator.end(), operator.group()))
                    start = operator.end()
            if start < at:
                atoms.append(_Atom("word", start, at, text[start:at]))

        def end_element() -> None:
            nonlocal atoms
            if atoms:
                pipeline.append(atoms)
                atoms = []

        def end_statement() -> None:
            nonlocal pipeline
            end_element()
            if pipeline:
                statements.append(pipeline)
                pipeline = []

        while self.i < n:
            self._steps += 1
            if self._check_runtime is not None and self._steps % _CHECK_INTERVAL == 0:
                self._check_runtime()
            i = self.i
            c = text[i]
            if closer is not None and c == closer:
                end_word(i)
                self.i = i + 1
                end_statement()
                return statements
            if c in " \t\f\v":
                end_word(i)
                self.i = i + 1
            elif c == "`":
                nxt = text[i + 1 : i + 3]
                if nxt.startswith("\r\n") or nxt[:1] == "\n":
                    end_word(i)
                    self.i = i + (3 if nxt.startswith("\r\n") else 2)
                else:
                    if word_start is None:
                        word_start = i
                    after_pipe = False
                    self.i = min(n, i + 2)
            elif c in "\r\n":
                end_word(i)
                j = i + 2 if text.startswith("\r\n", i) else i + 1
                self.i = j
                if not (after_pipe or self._continues_with_pipe(j)):
                    end_statement()
            elif c == ";":
                end_word(i)
                end_statement()
                after_pipe = False
                self.i = i + 1
            elif c == "|":
                end_word(i)
                if text.startswith("||", i):
                    end_statement()
                    after_pipe = False
                    self.i = i + 2
                else:
                    end_element()
                    after_pipe = True
                    self.i = i + 1
            elif c == "&":
                if text.startswith("&&", i):
                    end_word(i)
                    end_statement()
                    after_pipe = False
                    self.i = i + 2
                elif word_start is None:
                    atoms.append(_Atom("word", i, i + 1, "&"))
                    after_pipe = False
                    self.i = i + 1
                else:
                    self.i = i + 1
            elif c == "#" and word_start is None:
                self.i = self._skip_comment(i)
            elif c == "<" and word_start is None and text.startswith("<#", i):
                self.i = self._skip_comment(i)
            elif c in "'\"" or (c == "@" and i + 1 < n and text[i + 1] in "'\""):
                # A string right after ``$x=`` is the value, not part of the word.
                if (
                    word_start is not None
                    and not atoms
                    and text[i - 1] == "="
                    and i - word_start <= _MAX_ASSIGNMENT_CHARS
                ):
                    prefix = _COMPACT_ASSIGNMENT.match(text, word_start, i)
                    if prefix and prefix.end() == i:
                        end_word(i)
                here_end = self._here_string_end(i) if c == "@" else None
                subexpressions: list[_Statement] = []
                if here_end is not None:
                    end, inner = here_end, None
                    if text[i + 1] == '"':
                        end, subexpressions = self._expandable(i, depth, here=True)
                elif c == "@":
                    # ``@'`` that is not a here-string: ordinary word text.
                    if word_start is None:
                        word_start = i
                    after_pipe = False
                    self.i = i + 1
                    continue
                elif c == "'":
                    end = self._single_quoted_end(i)
                    inner = (i + 1, max(i + 1, end - 1))
                else:
                    end, subexpressions = self._expandable(i, depth, here=False)
                    inner = (i + 1, max(i + 1, end - 1))
                after_pipe = False
                self.i = end
                if subexpressions:
                    end_word(i)
                if word_start is None:
                    atoms.append(_Atom("str", i, end, text[i:end], subexpressions, inner=inner))
            elif c in "({" and depth < _MAX_GROUP_DEPTH:
                end_word(i)
                self.i = i + 1
                children = self.parse_block(")" if c == "(" else "}", depth + 1)
                value = c == "(" and (i == 0 or text[i - 1] not in "$@")
                atoms.append(_Atom("group", i, self.i, text[i : self.i], children, value=value))
                after_pipe = False
            else:
                run = _ORDINARY_RUN.match(text, i)
                if word_start is None:
                    word_start = i
                after_pipe = False
                self.i = run.end() if run else i + 1
        end_word(n)
        end_statement()
        if closer is not None:
            self.unterminated = True
        return statements


# -- semantic helpers --------------------------------------------------------


def _command_index(elem: _Element) -> int:
    """Index of the atom naming the command, past ``$x =`` and a call operator."""
    k = 0
    if (
        len(elem) >= 2
        and elem[0].kind == "word"
        and elem[0].text.startswith("$")
        and elem[1].kind == "word"
        and elem[1].text in ("=", "+=")
    ):
        k = 2
    if k < len(elem) and elem[k].kind == "word" and elem[k].text in ("&", "."):
        k += 1
    return k


def _command_name(elem: _Element) -> str:
    k = _command_index(elem)
    if k >= len(elem):
        return ""
    atom = elem[k]
    if atom.kind == "word":
        name = atom.text.lower()
    elif atom.kind == "str" and k and elem[k - 1].text in ("&", ".") and atom.inner:
        # ``& 'iex'`` names the command; an expandable name is not known.
        name = atom.text[1:-1].lower()
        if atom.text.startswith('"') and ("$" in name or "`" in name):
            return ""
    else:
        return ""
    return name.replace("\\", "/").rsplit("/", 1)[-1]


def _has_download_string(elem: _Element) -> bool:
    return any(
        atom.kind == "word"
        and atom.text.lower().endswith(".downloadstring")
        and idx + 1 < len(elem)
        and elem[idx + 1].kind == "group"
        and elem[idx + 1].text.startswith("(")
        for idx, atom in enumerate(elem)
    )


def _is_fetch_command(elem: _Element) -> bool:
    # A fetch cmdlet with no operand downloads nothing.
    return _command_name(elem) in _FETCH_COMMANDS and len(elem) > _command_index(elem) + 1


def _has_passthru(words: list[str]) -> bool:
    for index, word in enumerate(words):
        name, colon, value = word.partition(":")
        if len(name) < 4 or not "-passthru".startswith(name):
            continue
        if colon and not value and index + 1 < len(words):
            value = words[index + 1]
        if value != "$false":
            return True
    return False


def _lowered_words(atoms: list[_Atom]) -> list[str]:
    return [atom.text.lower() for atom in atoms if atom.kind == "word"]


def _discards_output(elem: _Element) -> bool:
    """True when what ``elem`` produces does not continue down the pipeline."""
    words = _lowered_words(elem)
    if any(_SUCCESS_REDIRECT.match(word) for word in words):
        return True
    return (
        _is_fetch_command(elem)
        and any(len(word) > 4 and "-outfile".startswith(word) for word in words)
        and not _has_passthru(words)
    )


def _keeps_item(body: list[_Statement]) -> bool:
    """True for a ``ForEach-Object`` block that hands its item's text on."""
    if len(body) != 1 or len(body[0]) != 1:
        return False
    atoms = body[0][0]
    head = atoms[0]
    if head.kind != "word":
        return False
    item = head.text.lower()
    if len(atoms) == 1:
        return item in _IDENTITY_ITEMS
    if item in _IDENTITY_ITEMS and atoms[1].text.lower() in ("-replace", "-creplace", "-ireplace"):
        return True
    # ``$_.Content.Trim()``: a text method called on the item.
    receiver, _, method = item.rpartition(".")
    return receiver in _IDENTITY_ITEMS and method in _TEXT_METHODS and atoms[1].kind == "group"


def _passes_text_on(elem: _Element) -> bool:
    """True for a stage known to hand on the script text it receives."""
    if _discards_output(elem):
        return False
    name = _command_name(elem)
    if name in _PASSING_COMMANDS or name in _FILTER_COMMANDS:
        return True
    args = elem[_command_index(elem) + 1 :]
    words = _lowered_words(args)
    if name in _PASSTHRU_WRITERS:
        return _has_passthru(words)
    if name in _SELECT_COMMANDS:
        for position, atom in enumerate(args):
            word = atom.text.lower()
            if word.startswith("-ex") and "-expandproperty".startswith(word):
                following = args[position + 1].text.lower() if position + 1 < len(args) else ""
                return following.strip("'\"") in ("content", "rawcontent")
        # ``-First 1`` keeps the object; naming properties builds another one.
        return bool(words) and all(w.startswith("-") or _COUNT_LIST.fullmatch(w) for w in words)
    if name in _FOREACH_COMMANDS:
        if args and args[0].text.lower() in ("-process", "-membername"):
            args = args[1:]
        if len(args) != 1:
            return False
        if args[0].kind == "group":
            return _keeps_item(args[0].children)
        return args[0].text.lower() in _IDENTITY_MEMBERS
    return False


def _output_atoms(elem: _Element) -> list[_Atom]:
    """The atoms of ``elem`` whose value can become its output."""
    name = _command_name(elem)
    if name in _NON_FORWARDING_COMMANDS:
        return []
    if name in _PASSTHRU_WRITERS and not _has_passthru(_lowered_words(elem)):
        return []
    return elem


def _produces_fetch(elem: _Element) -> bool:
    if _discards_output(elem):
        return False
    if _is_fetch_command(elem):
        return True
    if _command_name(elem) in _FILTER_COMMANDS:
        return False
    return _args_have_fetch(_output_atoms(elem))


def _reads_name(atoms: list[_Atom], name: str) -> bool:
    """True when the text of ``atoms`` uses the variable ``name``."""
    pattern = re.escape(name) + r"(?![\w:])"
    return any(re.search(pattern, atom.text, re.IGNORECASE) for atom in atoms)


def _element_yield(elem: _Element, held: dict[str, tuple[str, ...]]) -> tuple[str, ...] | None:
    """The origins of the download ``elem`` yields, or ``None`` when it yields none."""
    if _produces_fetch(elem):
        return tuple(_fetch_sources(elem))
    rest = elem[_command_index(elem) :]
    if held and len(rest) == 1 and rest[0].kind == "word":
        name = rest[0].text.lower()
        for member in (".content", ".rawcontent"):
            name = name.removesuffix(member)
        return held.get(name)
    return None


def _group_yield(group: _Atom) -> tuple[str, ...] | None:
    """The origins of the downloads a group or subexpression emits, else ``None``."""
    if group.yields is not False:
        return group.yields
    result: list[str] | None = None
    # Variables the group itself filled with a download.
    held: dict[str, tuple[str, ...]] = {}
    for stmt in group.children:
        first = stmt[0]
        name = first[0].text.lower() if _command_index(first) >= 2 else ""
        flowing: tuple[str, ...] | None = None
        for elem in stmt:
            produced = _element_yield(elem, held)
            if produced is not None:
                flowing = produced
            elif flowing is not None and not _passes_text_on(elem):
                flowing = None
        if name and name != "$null":
            if flowing is not None:
                held[name] = flowing
            elif first[1].text == "=" and not _reads_name(first[2:], name):
                held.pop(name, None)
        # An assignment yields its value only inside a plain pair of
        # parentheses, and ``$null =`` throws it away.
        if flowing is not None and (not name or (group.value and name != "$null")):
            if result is None:
                result = []
            result.extend(flowing)
    group.yields = None if result is None else tuple(result)
    return group.yields


def _group_has_fetch(group: _Atom) -> bool:
    return _group_yield(group) is not None


def _args_have_fetch(atoms: list[_Atom]) -> bool:
    if _has_download_string(atoms):
        return True
    return any(
        atom.children
        and not (idx and atoms[idx - 1].text.lower() == "[void]")
        and _group_has_fetch(atom)
        for idx, atom in enumerate(atoms)
    )


def _takes_common_value(param: str) -> bool:
    return param in _COMMON_VALUE_ALIASES or any(
        name.startswith(param) for name in _COMMON_VALUE_PARAMS
    )


def _exec_operand(args: list[_Atom]) -> list[_Atom]:
    """The atoms of the program ``Invoke-Expression`` is given.

    That is the ``-Command`` value or a positional argument. A value handed to
    a common parameter (``-ErrorVariable (irm ...)``) is not executed.
    """
    arguments = _arguments(args)
    operand: list[_Atom] = []
    i = 0
    while i < len(arguments):
        argument = arguments[i]
        i += 1
        head = argument[0]
        if not (head.kind == "word" and head.text.startswith("-") and len(head.text) > 1):
            operand.extend(argument)
            continue
        param, colon, attached = head.text[1:].partition(":")
        param = param.lower()
        has_attached = bool(attached) or (bool(colon) and len(argument) > 1)
        is_command = len(param) > 0 and "command".startswith(param)
        if is_command:
            if has_attached:
                operand.extend(argument[1:] if not attached else argument)
            elif i < len(arguments):
                operand.extend(arguments[i])
                i += 1
        elif _takes_common_value(param) and not has_attached:
            i += 1
    return operand


def _without_redirections(args: list[_Atom]) -> list[_Atom]:
    """``args`` without redirections (``2>$null``, ``> log.txt``) and their targets."""
    kept: list[_Atom] = []
    target_next = False
    for atom in args:
        word = atom.text if atom.kind == "word" else ""
        if target_next:
            target_next = False
        elif _REDIRECTION.match(word):
            # ``2>`` alone takes the next word; ``2>$null`` and ``2>&1`` carry theirs.
            target_next = _REDIRECTION.fullmatch(word) is not None
        else:
            kept.append(atom)
    return kept


def _takes_pipeline_input(elem: _Element, prose: bool = False) -> bool:
    """True when ``Invoke-Expression`` here still has its command to bind.

    ``-Command`` takes it, and in PowerShell source so does any positional
    operand: a bare command word, a string, a variable or a group. In a line of
    documentation or of another language, what follows ``iex`` usually belongs
    to the surrounding text.
    """
    args = _without_redirections(elem[_command_index(elem) + 1 :])
    operand = _exec_operand(args)
    if not operand:
        return True
    for atom in args:
        param = atom.text[1:].partition(":")[0].lower() if atom.text.startswith("-") else ""
        if param and "command".startswith(param):
            return False
    return prose


def _arguments(atoms: list[_Atom]) -> list[list[_Atom]]:
    """Group atoms with no space between them, so ``@{...}`` is one argument."""
    arguments: list[list[_Atom]] = []
    for atom in atoms:
        if arguments and arguments[-1][-1].end == atom.start:
            arguments[-1].append(atom)
        else:
            arguments.append([atom])
    return arguments


def _url_origin(value: str) -> str:
    """``scheme://host/`` of a literal URL, or ``""`` when the host is not fixed.

    Only the origin is returned, so a trusted URL inside a path or query string
    cannot vouch for the host that is really fetched.
    """
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    if any(ch in value for ch in " \t\r\n'\","):
        return ""
    try:
        parts = urlsplit(value)
        host = parts.hostname
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not host:
        return ""
    # Interpolation, escapes and backslashes can all change which host is used.
    if any(ch in parts.netloc for ch in "$`\\"):
        return ""
    return f"{parts.scheme.lower()}://{host}/"


def _literal_url(argument: list[_Atom]) -> str:
    if len(argument) != 1 or argument[0].kind == "group":
        return ""
    return _url_origin(argument[0].text)


def _command_uri(elem: _Element) -> str:
    """The origin a fetch command downloads from, or ``""`` when unproven."""
    k = _command_index(elem)
    name = _command_name(elem).removesuffix(".exe")
    arguments = _arguments(elem[k + 1 :])
    flags = [a[0].text for a in arguments if a[0].kind == "word" and a[0].text.startswith("-")]
    # ``curl`` and ``wget`` are also Windows PowerShell aliases of the cmdlet.
    native = name in _NATIVE_VALUE_LETTERS and not any(
        flag[1:].split(":", 1)[0].lower() in _URI_PARAM_NAMES for flag in flags
    )
    named: list[str] = []
    positional: list[str] = []
    i = 0
    while i < len(arguments):
        argument = arguments[i]
        head = argument[0]
        i += 1
        if not (head.kind == "word" and head.text.startswith("-") and len(head.text) > 1):
            positional.append(_literal_url(argument))
            continue
        following = arguments[i] if i < len(arguments) else []
        if native and head.text.startswith("--"):
            option, equals, attached = head.text[2:].partition("=")
            if option == "url":
                positional.append(_url_origin(attached) if equals else _literal_url(following))
                i += 0 if equals else 1
            elif option in _NATIVE_VALUE_OPTIONS and not equals:
                i += 1
        elif native:
            letters = head.text[1:]
            takes = _NATIVE_VALUE_LETTERS[name]
            first = next((p for p, letter in enumerate(letters) if letter in takes), None)
            if first is not None and first == len(letters) - 1:
                i += 1
        else:
            param, colon, attached = head.text[1:].partition(":")
            param = param.lower()
            has_attached = bool(attached) or (bool(colon) and len(argument) > 1)
            if param in _URI_PARAM_NAMES:
                if has_attached:
                    named.append(_url_origin(attached) if len(argument) == 1 else "")
                else:
                    named.append(_literal_url(following))
                    i += 1
            elif param in _CMDLET_VALUE_PARAMS and not has_attached:
                i += 1
    # A second positional means this parser cannot tell which one is fetched.
    candidates = named or positional
    return candidates[0] if len(candidates) == 1 else ""


def _download_string_uri(group: _Atom) -> str:
    if len(group.children) != 1 or len(group.children[0]) != 1:
        return ""
    arguments = _arguments(group.children[0][0])
    return _literal_url(arguments[0]) if len(arguments) == 1 else ""


def _fetch_sources(elem: _Element) -> list[str]:
    """One origin (or ``""``) for every download whose content ``elem`` yields."""
    if _is_fetch_command(elem):
        return [_command_uri(elem)]
    return _atom_sources(_output_atoms(elem))


def _atom_sources(elem: list[_Atom]) -> list[str]:
    """The origins of the downloads nested in these atoms."""
    sources: list[str] = []
    consumed: _Atom | None = None
    for idx, atom in enumerate(elem):
        if atom is consumed:
            continue
        if (
            atom.kind == "word"
            and atom.text.lower().endswith(".downloadstring")
            and idx + 1 < len(elem)
            and elem[idx + 1].kind == "group"
            and elem[idx + 1].text.startswith("(")
        ):
            consumed = elem[idx + 1]
            sources.append(_download_string_uri(consumed))
        elif atom.children:
            sources.extend(_group_yield(atom) or ())
    return sources


def _host_program(args: list[_Atom]) -> tuple[str, _Atom | None]:
    """Classify what a PowerShell host will run: stdin, a command, a file or encoded."""
    i = 0
    while i < len(args):
        atom = args[i]
        if atom.kind == "word" and atom.text.startswith("-"):
            flag = atom.text.lstrip("-").split(":", 1)[0].lower()
            nxt = args[i + 1] if i + 1 < len(args) else None
            if atom.text == "-":
                return ("stdin", None)
            if flag in _HOST_VALUE_FLAGS:
                i += 2
                continue
            if flag in _ENCODED_FLAG_NAMES:
                return ("encoded", None)
            if flag in _COMMAND_FLAG_NAMES or flag in _FILE_FLAG_NAMES:
                kind = "command" if flag in _COMMAND_FLAG_NAMES else "file"
                if nxt is None or (nxt.kind == "word" and nxt.text == "-"):
                    return ("stdin", None)
                return (kind, nxt)
            i += 1
            continue
        # A bare first argument is the command to run.
        return ("command", atom)
    return ("stdin", None)


def _host_executes_stdin(
    elem: _Element, depth: int = 0, check_runtime: Callable[[], None] | None = None
) -> bool:
    args = elem[_command_index(elem) + 1 :]
    kind, atom = _host_program(args)
    if kind == "stdin":
        return True
    if kind != "command" or atom is None or depth >= _MAX_NESTED_HOST_DEPTH:
        return False
    # An explicit program that itself runs its input (``$input | iex``).
    if atom.kind == "group":
        statements = atom.children
    else:
        if atom.kind == "str":
            program = atom.text[1:-1]
            if atom.text.startswith('"'):
                program = program.replace("`$", "$")
        else:
            rest = next(i for i, candidate in enumerate(args) if candidate is atom)
            program = " ".join(a.text for a in args[rest:])
        statements = _Parser(program, check_runtime).parse_block(None, 0)
    # ``-Command iex`` on its own is the executor itself.
    if len(statements) == 1 and len(statements[0]) == 1:
        only = statements[0][0]
        if _command_name(only) in _EXEC_COMMANDS and len(only) == _command_index(only) + 1:
            return True
    return _runs_stdin(statements, {"$input"}, depth, check_runtime)


def _mentions(
    atoms: list[_Atom],
    names: set[str] | frozenset[str],
    check_runtime: Callable[[], None] | None = None,
) -> bool:
    """True when ``atoms`` read one of ``names`` or ``[Console]::In``."""
    for atom in atoms:
        if check_runtime is not None:
            check_runtime()
        if atom.kind == "word":
            lowered = atom.text.lower()
            if lowered.split(".", 1)[0] in names or _STDIN_EXPRESSION.match(lowered):
                return True
        elif atom.kind == "str" and atom.text.startswith(('"', '@"')) and "$input" in names:
            if _STDIN_IN_STRING.search(atom.text):
                return True
        if any(_mentions(inner, names, check_runtime) for stmt in atom.children for inner in stmt):
            return True
    return False


def _runs_item(atoms: list[_Atom], check_runtime: Callable[[], None] | None = None) -> bool:
    """True when a script block here runs ``iex`` on its pipeline item."""
    for atom in atoms:
        if check_runtime is not None:
            check_runtime()
        for stmt in atom.children:
            for position, inner in enumerate(stmt):
                if _command_name(inner) in _EXEC_COMMANDS and (
                    (position > 0 and _takes_pipeline_input(inner))
                    or _mentions(
                        _exec_operand(inner[_command_index(inner) + 1 :]),
                        _PIPELINE_ITEM_VARS,
                        check_runtime,
                    )
                ):
                    return True
                if _runs_item(inner, check_runtime):
                    return True
    return False


def _defines_function(elem: _Element) -> bool:
    return elem[0].kind == "word" and elem[0].text.lower() in ("function", "filter")


def _is_invoke_call(elem: _Element, idx: int) -> bool:
    """True for ``.Invoke(...)``; reading the member without calling it is not."""
    atom = elem[idx]
    _, found, suffix = atom.text.lower().rpartition(".invoke")
    return (
        bool(found)
        and suffix in _INVOKE_SUFFIXES
        and idx + 1 < len(elem)
        and elem[idx + 1].kind == "group"
        and elem[idx + 1].text.startswith("(")
        and elem[idx + 1].start == atom.end
    )


def _runs_stdin(
    statements: list[_Statement],
    tainted: set[str],
    depth: int,
    check_runtime: Callable[[], None] | None = None,
    may_clear: bool = True,
) -> bool:
    """Follow standard input through ``statements`` to an executor."""
    for stmt in statements:
        flowing = False
        for position, elem in enumerate(stmt):
            if check_runtime is not None:
                check_runtime()
            k = _command_index(elem)
            name = _command_name(elem)
            if name in _EXEC_COMMANDS and (
                (flowing and _takes_pipeline_input(elem))
                or _mentions(_exec_operand(elem[k + 1 :]), tainted, check_runtime)
            ):
                return True
            if flowing:
                if _runs_item(elem, check_runtime):
                    return True
                if name in _HOST_COMMANDS and _host_executes_stdin(elem, depth + 1, check_runtime):
                    return True
            if _creates_scriptblock(
                elem, lambda group: _mentions([group], tainted, check_runtime)
            ) and any(
                atom.kind == "word" and (atom.text in ("&", ".") or _is_invoke_call(elem, idx))
                for idx, atom in enumerate(elem)
            ):
                return True
            if name == "foreach" and len(elem) > k + 1:
                header = elem[k + 1]
                if header.kind == "group" and _mentions([header], tainted, check_runtime):
                    for inner_stmt in header.children:
                        tainted.update(
                            a.text.lower() for e in inner_stmt for a in e[:1] if a.kind == "word"
                        )
            for atom in elem:
                # A nested block may add to what carries the input, but a
                # replacement made there does not clear the outer value.
                if atom.children and _runs_stdin(
                    atom.children, tainted, depth, check_runtime, may_clear=False
                ):
                    return True
            # The target of an assignment is not a read of its old value.
            read = elem[2:] if position == 0 and _command_index(elem) >= 2 else elem
            flowing = flowing or _mentions(read, tainted, check_runtime)
        first = stmt[0]
        if _command_index(first) >= 2:
            if flowing:
                tainted.add(first[0].text.lower())
            elif (
                may_clear
                and first[1].text == "="
                and first[0].text.lower() != "$input"
                and not _reads_name(first[2:], first[0].text.lower())
            ):
                tainted.discard(first[0].text.lower())
    return False


def _is_executor(
    elem: _Element, check_runtime: Callable[[], None] | None = None, prose: bool = False
) -> bool:
    name = _command_name(elem)
    if name in _EXEC_COMMANDS:
        return _takes_pipeline_input(elem, prose)
    return name in _HOST_COMMANDS and _host_executes_stdin(elem, 0, check_runtime)


def _creates_scriptblock(atoms: list[_Atom], accepts: Callable[[_Atom], bool]) -> bool:
    """True for ``[scriptblock]::Create(<argument accepted by accepts>)``."""
    for idx, atom in enumerate(atoms):
        if (
            atom.kind == "word"
            and _CREATE_SCRIPTBLOCK.fullmatch(atom.text)
            and idx + 1 < len(atoms)
            and atoms[idx + 1].kind == "group"
            and accepts(atoms[idx + 1])
        ):
            return True
        if any(_creates_scriptblock(inner, accepts) for stmt in atom.children for inner in stmt):
            return True
    return False


def _creates_fetched_scriptblock(atoms: list[_Atom]) -> bool:
    return _creates_scriptblock(atoms, _group_has_fetch)


_Binding = tuple[int, int, tuple[str, ...]]


@dataclass
class _Function:
    """What running a function does to the variables and calls it reaches."""

    # ("write", name, binding or None), ("call", name, None) and
    # ("invoke", name, None) for a variable that is run, in order.
    steps: list[tuple[str, str, _Binding | None]] = field(default_factory=list)
    # Functions its own body defines, visible while it runs.
    nested: dict[str, _Function] = field(default_factory=dict)
    # The state the last replay left, so that repeating it can be skipped.
    applied: int = -1


def _is_outer(name: str) -> bool:
    return name.startswith(("$global:", "$script:"))


class _Scan:
    def __init__(
        self,
        text: str,
        base: int,
        depth: int,
        check_runtime: Callable[[], None] | None,
        prose: bool = False,
    ) -> None:
        self.check_runtime = check_runtime
        self.prose = prose
        self.text = text
        self.base = base
        self.depth = depth
        self.found: dict[tuple[int, int], tuple[str, ...]] = {}
        self.scriptblock_vars: dict[str, _Binding] = {}
        # One entry per enclosing ``{ }``: for each name written inside it, the
        # value it had on entry and the last block it held.
        self.frames: list[dict[str, list[_Binding | None]]] = []
        # Functions visible everywhere, then those of each enclosing scope.
        self.functions: dict[str, _Function] = {}
        self.scopes: list[dict[str, _Function]] = []
        # The functions whose bodies are being walked.
        self.recording: list[_Function] = []
        self.version = 0
        self.replayed = 0
        # The last block each name ever held, consulted once calls could no
        # longer be followed to the end.
        self.ever: dict[str, _Binding] = {}
        self.overflowed = False

    def add(self, start: int, end: int, sources: tuple[str, ...]) -> None:
        self.found.setdefault((self.base + start, self.base + end), sources)

    def walk(self, statements: list[_Statement]) -> None:
        for stmt in statements:
            if self.check_runtime is not None:
                self.check_runtime()
            self.check_pipeline(stmt)
            for elem in stmt:
                # In ``$x = f`` the call happens before the assignment.
                assigns = _command_index(elem) >= 2
                if not assigns:
                    self.check_element(elem)
                for atom in elem:
                    if atom.children:
                        self.walk_nested(elem, atom)
                # The arguments are evaluated before the function runs.
                self.check_call(elem)
                if assigns:
                    self.check_element(elem)

    def walk_nested(self, elem: _Element, atom: _Atom) -> None:
        if not atom.text.startswith("{"):
            self.walk(atom.children)
            return
        # Assignments in a function body or a ``& { }`` block are local to that
        # scope. A conditional or loop body may not run, so there only a removal
        # is undone and what was bound before stays bound.
        call_scope = len(elem) > 1 and elem[0].text == "&" and elem[1] is atom
        defines = _defines_function(elem) and len(elem) > 1
        local = defines or call_scope
        function = _Function()
        # ``$x = { ... }`` only stores the block: what it calls does not run here.
        # (``{ ... }.Invoke()`` runs at once.)
        stored = (
            len(elem) == 3
            and elem[2] is atom
            and elem[1].text == "="
            and elem[0].text.startswith("$")
        )
        if defines or stored:
            self.recording.append(function)
        if local:
            self.scopes.append({})
        self.frames.append({})
        self.walk(atom.children)
        self.leave_block(local, defines)
        if local:
            function.nested = self.scopes.pop()
        if defines or stored:
            self.recording.pop()
        if defines:
            self.define(elem[1].text.lower(), function)

    def set_variable(self, name: str, binding: _Binding | None) -> None:
        previous = self.scriptblock_vars.get(name)
        if self.frames:
            seen = self.frames[-1].setdefault(name, [previous, previous])
            seen[1] = binding or previous or seen[1]
        if binding is not None:
            self.ever[name] = binding
        if previous == binding:
            return
        self.version += 1
        if binding is None:
            del self.scriptblock_vars[name]
        else:
            self.scriptblock_vars[name] = binding

    def leave_block(self, local: bool, defines: bool) -> None:
        frame = self.frames.pop()
        for name, (original, last) in frame.items():
            current = self.scriptblock_vars.get(name)
            if local and not _is_outer(name):
                target = original
            elif _is_outer(name) and not defines:
                target = current
            else:
                # A block that may not run keeps what was there if it removed it.
                target = current or last
            if defines and _is_outer(name):
                # In a function, only replacing an outer value waits for the call.
                target = original or last
            if self.frames:
                seen = self.frames[-1].setdefault(name, [original, original])
                seen[1] = target or original or seen[1]
            if target != current:
                self.version += 1
                if target is None:
                    del self.scriptblock_vars[name]
                else:
                    self.scriptblock_vars[name] = target

    def define(self, name: str, function: _Function) -> None:
        qualified = name.startswith(("global:", "script:"))
        name = name.removeprefix("global:").removeprefix("script:")
        table = self.functions if qualified or not self.scopes else self.scopes[-1]
        table[name] = function
        self.version += 1

    def find_function(self, name: str, running: tuple[_Function, ...] = ()) -> _Function | None:
        """The function a call of ``name`` reaches from here."""
        if name.startswith(("global:", "script:")):
            return self.functions.get(name.partition(":")[2])
        for function in reversed(running):
            if name in function.nested:
                return function.nested[name]
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return self.functions.get(name)

    def record(self, step: tuple[str, str, _Binding | None]) -> None:
        if self.recording:
            steps = self.recording[-1].steps
            if not steps or steps[-1] != step:
                steps.append(step)

    def check_call(self, elem: _Element) -> None:
        name = _command_name(elem)
        if not name:
            return
        self.record(("call", name, None))
        if self.recording:
            # Nothing runs while a definition or a stored block is only read.
            return
        function = self.find_function(name)
        if function is not None and function.applied != self.version:
            self.run_function(function, ())
            function.applied = self.version

    def run_function(self, function: _Function, running: tuple[_Function, ...]) -> None:
        if any(function is other for other in running):
            return
        if len(running) >= _MAX_CALL_DEPTH:
            self.overflowed = True
            return
        running = (*running, function)
        for kind, name, binding in function.steps:
            if self.replayed >= _MAX_REPLAYED_STEPS:
                self.overflowed = True
                return
            self.replayed += 1
            if self.check_runtime is not None and self.replayed % _CHECK_INTERVAL == 0:
                self.check_runtime()
            if kind == "write":
                self.set_variable(name, binding)
                continue
            if kind == "invoke":
                self.report_variable(name)
                continue
            callee = self.find_function(name, running)
            if callee is not None:
                self.run_function(callee, running)

    def check_pipeline(self, stmt: _Statement) -> None:
        # The element whose download is still flowing down the pipeline.
        producer: _Element | None = None
        for elem in stmt:
            if producer is not None and _is_executor(elem, self.check_runtime, self.prose):
                end = (
                    elem[_command_index(elem)].end
                    if _command_name(elem) in _EXEC_COMMANDS
                    else elem[-1].end
                )
                self.add(producer[0].start, end, tuple(_fetch_sources(producer)))
            if _produces_fetch(elem):
                producer = elem
            elif producer is not None and not _passes_text_on(elem):
                producer = None

    def check_element(self, elem: _Element) -> None:
        k = _command_index(elem)
        name = _command_name(elem)
        if name in _EXEC_COMMANDS:
            operand = _exec_operand(elem[k + 1 :])
            if _args_have_fetch(operand):
                self.add(elem[0].start, elem[-1].end, tuple(_atom_sources(operand)))
        if name in _HOST_COMMANDS:
            self.check_host_command(elem, k)
        self.check_scriptblock(elem)

    def check_host_command(self, elem: _Element, k: int) -> None:
        kind, atom = _host_program(elem[k + 1 :])
        if kind != "command" or atom is None or atom.kind != "str" or atom.inner is None:
            return
        if self.depth >= _MAX_NESTED_HOST_DEPTH:
            return
        lo, hi = atom.inner
        nested = _scan(self.text[lo:hi], self.base + lo, self.depth + 1, self.check_runtime)
        for span, sources in nested.items():
            self.found.setdefault(span, sources)

    def check_scriptblock(self, elem: _Element) -> None:
        call = elem[0].kind == "word" and elem[0].text in ("&", ".")
        if call and len(elem) > 1:
            target = elem[1]
            # ``& ( ... )`` runs the block the expression yields. ``& { ... }`` runs
            # the braces themselves; what they only create is not invoked.
            if target.value and _creates_fetched_scriptblock([target]):
                self.add(elem[0].start, target.end, tuple(_fetch_sources([target])))
            elif target.kind == "word" and target.text.startswith("$"):
                self.invoke_variable(target.text.lower())
        for idx, atom in enumerate(elem):
            if atom.kind != "word":
                continue
            lowered = atom.text.lower()
            if lowered.startswith(".invoke") and idx > 0 and _is_invoke_call(elem, idx):
                prev = elem[idx - 1]
                if prev.kind == "group" and _creates_fetched_scriptblock([prev]):
                    self.add(prev.start, atom.end, tuple(_fetch_sources([prev])))
                elif (
                    idx >= 2
                    and prev.kind == "group"
                    and elem[idx - 2].kind == "word"
                    and _CREATE_SCRIPTBLOCK.fullmatch(elem[idx - 2].text)
                    and _group_has_fetch(prev)
                ):
                    self.add(elem[idx - 2].start, atom.end, tuple(_fetch_sources([prev])))
            elif not lowered.startswith(".invoke") and _is_invoke_call(elem, idx):
                # One lookup per word, however many variables are tracked.
                receiver = lowered.rpartition(".invoke")[0]
                if receiver.startswith("$"):
                    self.invoke_variable(receiver)
        self.bind(elem)

    def bind(self, elem: _Element) -> None:
        """Track which variables hold a downloaded script block."""
        if not (
            len(elem) > 1
            and elem[0].text.startswith("$")
            and elem[1].kind == "word"
            and elem[1].text == "="
        ):
            return
        name, value = elem[0].text.lower(), elem[2:]
        if _creates_fetched_scriptblock(value):
            binding = (elem[0].start, elem[-1].end, tuple(_fetch_sources(value)))
        elif (name in self.scriptblock_vars or _is_outer(name)) and not _reads_name(value, name):
            # Whatever it held before, it holds something else now.
            binding = None
        else:
            return
        if _is_outer(name):
            self.record(("write", name, binding))
        self.set_variable(name, binding)

    def invoke_variable(self, name: str) -> None:
        if _is_outer(name):
            self.record(("invoke", name, None))
        self.report_variable(name)

    def report_variable(self, name: str) -> None:
        binding = self.scriptblock_vars.get(name)
        if binding is None and self.overflowed:
            # A call that was not followed may have stored it again.
            binding = self.ever.get(name)
        if binding is not None:
            self.add(*binding)


def _scan(
    text: str,
    base: int,
    depth: int,
    check_runtime: Callable[[], None] | None,
    prose: bool = False,
) -> dict[tuple[int, int], tuple[str, ...]]:
    parser = _Parser(text, check_runtime)
    scan = _Scan(text, base, depth, check_runtime, prose)
    scan.walk(parser.parse_block(None, 0))
    return scan.found


# -- unit selection -----------------------------------------------------------


def _comment_start(line: str) -> int:
    """Where an unquoted ``#`` comment begins in ``line``, else its length."""
    quote = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t;&|("):
            return i
        i += 1
    return len(line)


def _outermost(
    found: dict[tuple[int, int], tuple[str, ...]],
) -> dict[tuple[int, int], tuple[str, ...]]:
    """Drop a match that lies inside another one and adds no new source."""
    kept: dict[tuple[int, int], tuple[str, ...]] = {}
    enclosing: tuple[int, int] | None = None
    for span in sorted(found, key=lambda item: (item[0], -item[1])):
        if (
            enclosing is not None
            and span[1] <= enclosing[1]
            and set(found[span]) <= set(kept[enclosing])
        ):
            continue
        kept[span] = found[span]
        enclosing = span
    return kept


def _units(
    content: str, file_type: str, check_runtime: Callable[[], None] | None = None
) -> Iterator[tuple[int, str, bool]]:
    """Split ``content`` into independently tokenized (offset, text) units.

    PowerShell files are one unit.  In prose an apostrophe or backtick is not
    PowerShell syntax, so markdown prose and other file types are tokenized one
    line at a time, with fenced markdown blocks kept whole.
    """
    if file_type == "powershell":
        yield (0, content, False)
        return
    offset = 0
    fence: str | None = None
    fence_start = 0
    for number, found in enumerate(_LINE.finditer(content)):
        if check_runtime is not None and number % _CHECK_INTERVAL == 0:
            check_runtime()
        line = found.group()
        stripped = line.lstrip(" \t")
        marker = stripped[:3]
        is_fence = file_type == "markdown" and marker in ("```", "~~~")
        if fence is not None:
            if is_fence and marker == fence:
                yield (fence_start, content[fence_start:offset], False)
                fence = None
        elif is_fence:
            fence = marker
            fence_start = offset + len(line)
        else:
            body = line.rstrip(_OTHER_LINE_BREAKS)
            if file_type == "markdown":
                body = body.replace("`", " ")
            if file_type in _HASH_COMMENT_TYPES:
                body = body[: _comment_start(body)]
            yield (offset, body, True)
        offset += len(line)
    if fence is not None:
        yield (fence_start, content[fence_start:], False)


def find_cradles(
    content: str, file_type: str, check_runtime: Callable[[], None] | None = None
) -> list[TextMatch]:
    """Return every PowerShell download-and-execute cradle in ``content``."""
    found: dict[tuple[int, int], tuple[str, ...]] = {}
    for offset, text, prose in _units(content, file_type, check_runtime):
        if check_runtime is not None:
            check_runtime()
        if not text.strip():
            continue
        if not prose:
            found.update(_scan(text, offset, 0, check_runtime))
            continue
        # A prose line ("Run: irm ... | iex") does not start with the command,
        # so tokenize from each place a cradle could begin.
        line: dict[tuple[int, int], tuple[str, ...]] = {}
        for keyword in list(_PROSE_START.finditer(text))[:_MAX_PROSE_STARTS]:
            start = keyword.start()
            line.update(_scan(text[start:], offset + start, 0, check_runtime, prose=True))
        found.update(_outermost(line))
    return [
        TextMatch(content, start, end, sources) for (start, end), sources in sorted(found.items())
    ]


def fetched_sources(match: Any) -> tuple[str, ...] | None:
    """The fetched origins for a cradle match, or ``None`` for ordinary regex matches."""
    return getattr(match, "sources", None)
