# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Rebuild command text from literal ``subprocess`` argument lists.

The command rules match shell text, so ``["rm", "-rf", "/"]`` would otherwise be
invisible to them. Only lists made entirely of string literals are rebuilt, and
so are the positional string literals of ``asyncio.create_subprocess_exec``.
"""

from __future__ import annotations

import ast
import ntpath
import shlex
import subprocess
import time
from collections.abc import Callable
from dataclasses import replace

from skillspector.inspection_ledger import LedgerReason
from skillspector.logging_config import get_logger
from skillspector.models import AnalyzerFinding, Location
from skillspector.python_ast import ParsedPythonFile, parse_python_source

from . import static_runner
from .common import get_context_from_lines

logger = get_logger(__name__)

_CALLS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
_ASYNC_CALLS = frozenset({"create_subprocess_exec"})
_SHELLS = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "ash", "rbash", "mksh", "fish", "csh", "tcsh"}
)
# Options of a POSIX shell that take the next word as their value.
_SHELL_VALUE_OPTIONS = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
# Options of ``env`` that take a value, and the letters that end a bundled option such as -iu.
_ENV_VALUE_OPTIONS = frozenset({"-u", "--unset", "-C", "--chdir", "-P", "-a", "--argv0"})
_ENV_VALUE_LETTERS = "uCPa"
MAX_ENV_PREFIX_WORDS = 16
MAX_WRAPPER_DEPTH = 4
MAX_ARGV_SOURCE_CHARS = 1_000_000
MAX_ARGV_COMMANDS = 200
MAX_ARGV_COMMAND_CHARS = 4_096
# CPU seconds one rule may spend on a file's rebuilt commands. The text rules run
# afterwards under the same artifact deadline, so this pass has to stay bounded.
MAX_ARGV_SECONDS = 2.0


def _program(word: str) -> str:
    """The lower-cased program name of *word*: either separator, no ``.exe``."""
    name = ntpath.basename(word.replace("/", "\\")).lower()
    return name[:-4] if name.endswith(".exe") else name


def _after_env(words: list[str]) -> list[str]:
    """Drop an ``env`` prefix: its options, their values and ``NAME=value`` words.

    ``-S`` carries a whole command line in one word, which is split here. At most
    ``MAX_ENV_PREFIX_WORDS`` words after ``env`` are read.
    """
    index = 1
    while index <= min(len(words) - 1, MAX_ENV_PREFIX_WORDS):
        word = words[index]
        is_split = word == "--split-string" or (
            word.startswith("-") and not word.startswith("--") and word.endswith("S")
        )
        attached = word.startswith("-S") and len(word) > 2  # -Sstring
        if (is_split or attached or word.startswith("--split-string=")) and (
            index + 1 < len(words) or "=" in word or attached
        ):
            if attached:
                text, tail = word[2:], words[index + 1 :]
            elif "=" in word:
                text, tail = word.split("=", 1)[1], words[index + 1 :]
            else:
                text, tail = words[index + 1], words[index + 2 :]
            try:
                split = [*shlex.split(text), *tail]
            except ValueError:
                return words
            return split or words
        if word in _ENV_VALUE_OPTIONS or (
            word.startswith("-") and not word.startswith("--") and word[-1] in _ENV_VALUE_LETTERS
        ):
            index += 2
        elif word.startswith("-") or ("=" in word and not word.startswith("=")):
            index += 1
        else:
            break
    return words[index:] or words


def _data_or_word(word: str) -> str:
    """A word that holds whitespace is data (a message, a pattern), not more commands."""
    return "ARG" if any(c.isspace() for c in word) else word


def _joined(script: list[str], separator_quoting: bool) -> str:
    """The command a wrapper receives: one word is the command line itself."""
    if len(script) == 1:
        return script[0]
    words = [_data_or_word(word) for word in script]
    return subprocess.list2cmdline(words) if separator_quoting else " ".join(words)


def _command_text(words: list[str], depth: int = 0) -> str:
    """Return the shell text that stands for one argument vector."""
    if not words:
        return ""
    program = _program(words[0])
    if program == "env" and depth < MAX_WRAPPER_DEPTH:
        rest = _after_env(words)
        if rest is not words:
            return _command_text(rest, depth + 1)
    if program in _SHELLS:
        index = 1
        while index < len(words) - 1:
            word = words[index]
            if word in ("-", "--"):
                break  # end of options: the next word is the script file
            if word in _SHELL_VALUE_OPTIONS:
                index += 2
            elif word.startswith("-") and not word.startswith("--") and "c" in word[1:]:
                return words[index + 1]
            elif word.startswith(("-", "+")):
                index += 1
            else:
                break  # the script file: what follows is its arguments
    elif program == "cmd":
        # Windows joins the remaining words into one command line for cmd to parse.
        for index, word in enumerate(words[1:-1], start=1):
            if word.lower() in ("/c", "/k", "/r"):
                return _joined(words[index + 1 :], separator_quoting=True)
            if not word.startswith("/"):
                break
    elif program in ("powershell", "pwsh"):
        # PowerShell takes any unambiguous prefix of a parameter name.
        for index, word in enumerate(words[1:-1], start=1):
            name = word[1:].lower()
            if len(word) > 1 and word[0] in "-/":
                if "command".startswith(name):
                    return _joined(words[index + 1 :], separator_quoting=False)
                if "file".startswith(name):
                    break  # what follows is the script's own arguments
    # No shell parses these words, so one containing spaces is data (a search
    # pattern, a message), never further commands.
    return shlex.join(_data_or_word(word) for word in words)


def _add_command(commands: list[tuple[int, str]], line: int, elements: list[ast.expr]) -> None:
    """Record the command when every element is a string literal."""
    words = [e.value for e in elements if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    if not elements or len(words) != len(elements):
        return
    # A literal such as "\ud800" has no UTF-8 form, which the matchers require.
    command = _command_text(words).encode("utf-8", "replace").decode("utf-8")
    if len(command) <= MAX_ARGV_COMMAND_CHARS:
        commands.append((line, command))


def literal_argv_commands(
    content: str, python_ast: ParsedPythonFile | None = None
) -> list[tuple[int, str]]:
    """Return ``(line, command)`` for each literal argument list passed to subprocess."""
    if "subprocess" not in content or len(content) > MAX_ARGV_SOURCE_CHARS:
        return []
    # A scan supplies the shared parse; parsing here is only for standalone use.
    tree = (python_ast or parse_python_source(content, "<argv>")).tree
    if tree is None:
        return []

    nodes = list(ast.walk(tree))
    modules: set[str] = set()
    functions: set[str] = set()
    async_modules: set[str] = set()
    async_functions: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            modules.update(a.asname or a.name for a in node.names if a.name == "subprocess")
            async_modules.update(a.asname or a.name for a in node.names if a.name == "asyncio")
        elif isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            functions.update(a.asname or a.name for a in node.names if a.name in _CALLS)
        elif isinstance(node, ast.ImportFrom) and node.module == "asyncio":
            async_functions.update(a.asname or a.name for a in node.names if a.name in _ASYNC_CALLS)

    commands: list[tuple[int, str]] = []
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (isinstance(func, ast.Name) and func.id in async_functions) or (
            isinstance(func, ast.Attribute)
            and func.attr in _ASYNC_CALLS
            and isinstance(func.value, ast.Name)
            and func.value.id in async_modules
        ):
            # The program and its arguments are separate positional arguments.
            _add_command(commands, node.lineno, list(node.args))
            continue
        if not (
            (isinstance(func, ast.Name) and func.id in functions)
            or (
                isinstance(func, ast.Attribute)
                and func.attr in _CALLS
                and isinstance(func.value, ast.Name)
                and func.value.id in modules
            )
        ):
            continue
        argv = node.args[0] if node.args else None
        argv = next((k.value for k in node.keywords if k.arg == "args"), argv)
        if isinstance(argv, (ast.List, ast.Tuple)):
            _add_command(commands, node.lineno, list(argv.elts))
    return sorted(commands)[:MAX_ARGV_COMMANDS]


def _list_pass_failure(error: Exception) -> static_runner._StaticResourceLimitError:
    """Log a list-pass failure by type and report the file as partially inspected."""
    logger.warning("literal argument list check failed: %s", type(error).__name__)
    return static_runner._StaticResourceLimitError(LedgerReason.ANALYZER_RUNTIME_ERROR, {})


class ArgvCommandRule:
    """Pattern module that applies one command rule to literal argument lists."""

    USES_PYTHON_AST = True

    def __init__(
        self, analyzer_id: str, rule_id: str, analyze_shell: Callable[..., list[AnalyzerFinding]]
    ) -> None:
        self.ANALYZER_ID = analyzer_id
        self.__name__ = f"{__name__}.{rule_id}"
        self._rule_id = rule_id
        self._analyze_shell = analyze_shell

    def analyze(
        self,
        content: str,
        file_path: str,
        file_type: str,
        python_ast: ParsedPythonFile | None = None,
    ) -> list[AnalyzerFinding]:
        """Return the rule's findings for the file's literal argument lists."""
        if file_type != "python":
            return []
        lines = content.splitlines()
        findings: list[AnalyzerFinding] = []
        limit = None
        started = time.thread_time()
        try:
            commands = literal_argv_commands(content, python_ast)
        except Exception as exc:  # crafted input must not fail the whole file
            commands, limit = [], _list_pass_failure(exc)
        for line, command in commands:
            seconds = time.thread_time() - started
            if seconds >= MAX_ARGV_SECONDS:
                limit = limit or static_runner._StaticResourceLimitError(
                    LedgerReason.RUNTIME_LIMIT,
                    {"observed_seconds": seconds, "limit_seconds": MAX_ARGV_SECONDS},
                )
                break
            matches: list[AnalyzerFinding] = []
            # A rebuilt command is scratch text: its matches must not use up the
            # file's finding budget, and its limits must not end the file's scan.
            with static_runner.isolated_pattern_scan() as deferred:
                try:
                    matches = self._analyze_shell(command, file_path, "shell")
                except static_runner._StaticResourceLimitError as exc:
                    deferred.append(exc)
                except Exception as exc:  # crafted input must not fail the whole file
                    deferred.append(_list_pass_failure(exc))
            limit = limit or next(iter(deferred), None)
            match = next((f for f in matches if f.rule_id == self._rule_id), None)
            if match is not None:
                findings.append(
                    replace(
                        match,
                        location=Location(file=file_path, start_line=line),
                        context=get_context_from_lines(lines, line),
                    )
                )
        if limit is not None:
            static_runner.defer_pattern_limit(limit)
        return findings
