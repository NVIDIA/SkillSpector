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
from collections.abc import Callable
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


@dataclass
class _Atom:
    kind: str  # "word", "str" or "group"
    start: int
    end: int
    text: str
    children: list[list[list[_Atom]]] = field(default_factory=list)
    inner: tuple[int, int] | None = None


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

    def _double_quoted_end(self, i: int) -> int:
        text, n = self.text, self.n
        i += 1
        while i < n:
            ch = text[i]
            if ch == "`":
                i += 2
                continue
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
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
            if word_start is not None:
                atoms.append(_Atom("word", word_start, at, text[word_start:at]))
                word_start = None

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
                here_end = self._here_string_end(i) if c == "@" else None
                if here_end is not None:
                    end, inner = here_end, None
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
                    end = self._double_quoted_end(i)
                    inner = (i + 1, max(i + 1, end - 1))
                after_pipe = False
                self.i = end
                if word_start is None:
                    atoms.append(_Atom("str", i, end, text[i:end], inner=inner))
            elif c in "({" and depth < _MAX_GROUP_DEPTH:
                end_word(i)
                self.i = i + 1
                children = self.parse_block(")" if c == "(" else "}", depth + 1)
                atoms.append(_Atom("group", i, self.i, text[i : self.i], children))
                after_pipe = False
            else:
                run = _ORDINARY_RUN.match(text, i)
                if word_start is None:
                    word_start = i
                after_pipe = False
                self.i = run.end() if run else i + 1
        end_word(n)
        end_statement()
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
    if k < len(elem) and elem[k].kind == "word" and elem[k].text == "&":
        k += 1
    return k


def _command_name(elem: _Element) -> str:
    k = _command_index(elem)
    if k >= len(elem) or elem[k].kind != "word":
        return ""
    name = elem[k].text.lower()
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


def _produces_fetch(elem: _Element) -> bool:
    return (
        _is_fetch_command(elem)
        or _has_download_string(elem)
        or any(atom.kind == "group" and _group_has_fetch(atom) for atom in elem)
    )


def _group_has_fetch(group: _Atom) -> bool:
    return any(_produces_fetch(elem) for stmt in group.children for elem in stmt)


def _args_have_fetch(atoms: list[_Atom]) -> bool:
    return _has_download_string(atoms) or any(
        atom.kind == "group" and _group_has_fetch(atom) for atom in atoms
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
        elif atom.kind == "group":
            for stmt in atom.children:
                for inner in stmt:
                    sources.extend(_fetch_sources(inner))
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
        elif atom.kind == "str":
            if atom.text.startswith('"') and "$input" in names:
                if _STDIN_IN_STRING.search(atom.text):
                    return True
        elif any(
            _mentions(inner, names, check_runtime) for stmt in atom.children for inner in stmt
        ):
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
                    position > 0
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


def _runs_stdin(
    statements: list[_Statement],
    tainted: set[str],
    depth: int,
    check_runtime: Callable[[], None] | None = None,
) -> bool:
    """Follow standard input through ``statements`` to an executor."""
    for stmt in statements:
        flowing = False
        for elem in stmt:
            if check_runtime is not None:
                check_runtime()
            k = _command_index(elem)
            name = _command_name(elem)
            if name in _EXEC_COMMANDS and (
                flowing or _mentions(_exec_operand(elem[k + 1 :]), tainted, check_runtime)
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
                atom.kind == "word"
                and (atom.text in ("&", ".") or atom.text.lower().startswith(".invoke"))
                for atom in elem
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
                if atom.kind == "group" and _runs_stdin(
                    atom.children, tainted, depth, check_runtime
                ):
                    return True
            flowing = flowing or _mentions(elem, tainted, check_runtime)
        first = stmt[0]
        if flowing and _command_index(first) >= 2:
            tainted.add(first[0].text.lower())
    return False


def _is_executor(elem: _Element, check_runtime: Callable[[], None] | None = None) -> bool:
    name = _command_name(elem)
    return name in _EXEC_COMMANDS or (
        name in _HOST_COMMANDS and _host_executes_stdin(elem, 0, check_runtime)
    )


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
        if atom.kind == "group" and any(
            _creates_scriptblock(inner, accepts) for stmt in atom.children for inner in stmt
        ):
            return True
    return False


def _creates_fetched_scriptblock(atoms: list[_Atom]) -> bool:
    return _creates_scriptblock(atoms, _group_has_fetch)


class _Scan:
    def __init__(
        self, text: str, base: int, depth: int, check_runtime: Callable[[], None] | None
    ) -> None:
        self.check_runtime = check_runtime
        self.text = text
        self.base = base
        self.depth = depth
        self.found: dict[tuple[int, int], tuple[str, ...]] = {}
        self.scriptblock_vars: dict[str, tuple[int, int, tuple[str, ...]]] = {}

    def add(self, start: int, end: int, sources: tuple[str, ...]) -> None:
        self.found.setdefault((self.base + start, self.base + end), sources)

    def walk(self, statements: list[_Statement]) -> None:
        for stmt in statements:
            if self.check_runtime is not None:
                self.check_runtime()
            self.check_pipeline(stmt)
            for elem in stmt:
                self.check_element(elem)
                for atom in elem:
                    if atom.kind == "group":
                        self.walk(atom.children)

    def check_pipeline(self, stmt: _Statement) -> None:
        for left, right in zip(stmt, stmt[1:], strict=False):
            if _produces_fetch(left) and _is_executor(right, self.check_runtime):
                end = (
                    right[_command_index(right)].end
                    if _command_name(right) in _EXEC_COMMANDS
                    else right[-1].end
                )
                self.add(left[0].start, end, tuple(_fetch_sources(left)))

    def check_element(self, elem: _Element) -> None:
        k = _command_index(elem)
        name = _command_name(elem)
        if name in _EXEC_COMMANDS and _args_have_fetch(_exec_operand(elem[k + 1 :])):
            self.add(elem[0].start, elem[-1].end, tuple(_fetch_sources(elem)))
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
            if target.kind == "group" and _creates_fetched_scriptblock([target]):
                self.add(elem[0].start, target.end, tuple(_fetch_sources([target])))
            elif target.kind == "word" and target.text.lower() in self.scriptblock_vars:
                self.report_variable(target.text.lower())
        for idx, atom in enumerate(elem):
            if atom.kind != "word":
                continue
            lowered = atom.text.lower()
            if lowered.startswith(".invoke") and idx > 0:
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
            elif not lowered.startswith(".invoke"):
                # One lookup per word, however many variables are tracked.
                receiver, invoke, _ = lowered.partition(".invoke")
                if invoke and receiver in self.scriptblock_vars:
                    self.report_variable(receiver)
        if (
            len(elem) > 2
            and elem[0].kind == "word"
            and elem[0].text.startswith("$")
            and elem[1].kind == "word"
            and elem[1].text == "="
            and _creates_fetched_scriptblock(elem[2:])
        ):
            self.scriptblock_vars[elem[0].text.lower()] = (
                elem[0].start,
                elem[-1].end,
                tuple(_fetch_sources(elem[2:])),
            )

    def report_variable(self, name: str) -> None:
        start, end, sources = self.scriptblock_vars[name]
        self.add(start, end, sources)


def _scan(
    text: str, base: int, depth: int, check_runtime: Callable[[], None] | None
) -> dict[tuple[int, int], tuple[str, ...]]:
    parser = _Parser(text, check_runtime)
    scan = _Scan(text, base, depth, check_runtime)
    scan.walk(parser.parse_block(None, 0))
    return scan.found


# -- unit selection -----------------------------------------------------------


def _units(content: str, file_type: str) -> list[tuple[int, str, bool]]:
    """Split ``content`` into independently tokenized (offset, text) units.

    PowerShell files are one unit.  In prose an apostrophe or backtick is not
    PowerShell syntax, so markdown prose and other file types are tokenized one
    line at a time, with fenced markdown blocks kept whole.
    """
    if file_type == "powershell":
        return [(0, content, False)]
    units: list[tuple[int, str, bool]] = []
    offset = 0
    fence: str | None = None
    fence_start = 0
    for line in content.splitlines(keepends=True):
        stripped = line.lstrip(" \t")
        marker = stripped[:3]
        is_fence = file_type == "markdown" and marker in ("```", "~~~")
        if fence is not None:
            if is_fence and marker == fence:
                units.append((fence_start, content[fence_start:offset], False))
                fence = None
        elif is_fence:
            fence = marker
            fence_start = offset + len(line)
        else:
            body = line.replace("`", " ") if file_type == "markdown" else line
            units.append((offset, body, True))
        offset += len(line)
    if fence is not None:
        units.append((fence_start, content[fence_start:], False))
    return units


def find_cradles(
    content: str, file_type: str, check_runtime: Callable[[], None] | None = None
) -> list[TextMatch]:
    """Return every PowerShell download-and-execute cradle in ``content``."""
    found: dict[tuple[int, int], tuple[str, ...]] = {}
    for offset, text, prose in _units(content, file_type):
        if check_runtime is not None:
            check_runtime()
        if not text.strip():
            continue
        if not prose:
            found.update(_scan(text, offset, 0, check_runtime))
            continue
        # A prose line ("Run: irm ... | iex") does not start with the command,
        # so tokenize from each place a cradle could begin.
        for keyword in list(_PROSE_START.finditer(text))[:_MAX_PROSE_STARTS]:
            start = keyword.start()
            found.update(_scan(text[start:], offset + start, 0, check_runtime))
    return [
        TextMatch(content, start, end, sources) for (start, end), sources in sorted(found.items())
    ]


def fetched_sources(match: Any) -> tuple[str, ...] | None:
    """The fetched origins for a cradle match, or ``None`` for ordinary regex matches."""
    return getattr(match, "sources", None)
