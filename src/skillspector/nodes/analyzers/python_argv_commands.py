# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Rebuild command text from literal ``subprocess`` argument lists.

The command rules match shell text, so ``["rm", "-rf", "/"]`` would otherwise be
invisible to them. Only lists made entirely of string literals are rebuilt, and
so are the positional string literals of ``asyncio.create_subprocess_exec``.
"""

from __future__ import annotations

import ast
import posixpath
import shlex
from collections.abc import Callable
from dataclasses import replace

from skillspector.models import AnalyzerFinding, Location
from skillspector.python_ast import ParsedPythonFile, parse_python_source

from .common import get_context_from_lines

_CALLS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
_ASYNC_CALLS = frozenset({"create_subprocess_exec"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
MAX_ARGV_SOURCE_CHARS = 1_000_000
MAX_ARGV_COMMANDS = 200
MAX_ARGV_COMMAND_CHARS = 4_096


def _command_text(words: list[str]) -> str:
    """Return the shell text that stands for one argument vector."""
    if posixpath.basename(words[0]) in _SHELLS:
        for index, word in enumerate(words[1:-1], start=1):
            if word.startswith("-") and not word.startswith("--") and word.endswith("c"):
                return words[index + 1]
    # No shell parses these words, so one containing spaces is data (a search
    # pattern, a message), never further commands.
    return shlex.join("ARG" if any(c.isspace() for c in word) else word for word in words)


def _add_command(commands: list[tuple[int, str]], line: int, elements: list[ast.expr]) -> None:
    """Record the command when every element is a string literal."""
    words = [e.value for e in elements if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    if not elements or len(words) != len(elements):
        return
    command = _command_text(words)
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
        for line, command in literal_argv_commands(content, python_ast):
            matches = self._analyze_shell(command, file_path, "shell")
            match = next((f for f in matches if f.rule_id == self._rule_id), None)
            if match is not None:
                findings.append(
                    replace(
                        match,
                        location=Location(file=file_path, start_line=line),
                        context=get_context_from_lines(lines, line),
                    )
                )
        return findings
