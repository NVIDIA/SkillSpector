# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A literal argument list is checked like the equivalent command string."""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers import static_patterns_privilege_escalation as pe
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers.python_argv_commands import literal_argv_commands


def _ids(body: str) -> set[tuple[str, int]]:
    state = {
        "components": ["a.py"],
        "file_cache": {"a.py": "import subprocess\n" + body + "\n"},
    }
    return {
        (f.rule_id, f.start_line) for module in (tm, pe) for f in module.node(state)["findings"]
    }


@pytest.mark.parametrize(
    ("body", "rule"),
    [
        ('subprocess.run(["rm", "-rf", "/"])', "TM1"),
        ('subprocess.Popen(("rm", "-rf", "/"))', "TM1"),
        ('subprocess.check_call(args=["chmod", "4755", "/tmp/x"])', "PE2"),
        ('subprocess.run(["sudo", "cat", "/etc/hosts"])', "PE2"),
    ],
)
def test_literal_list_is_checked_as_a_command(body: str, rule: str) -> None:
    assert (rule, 2) in _ids(body)


@pytest.mark.parametrize(
    "body",
    [
        'import subprocess as sp\nsp.run(["rm", "-rf", "/"])',
        'from subprocess import run as go\ngo(["rm", "-rf", "/"])',
        'subprocess.run(\n    [\n        "rm",\n        "-rf",\n        "/",\n    ]\n)',
    ],
)
def test_aliases_and_multiline_calls(body: str) -> None:
    assert "TM1" in {rule for rule, _ in _ids(body)}


@pytest.mark.parametrize(
    ("body", "command"),
    [
        ('subprocess.run(["git", "status"])', "git status"),
        ('subprocess.run(["grep", "-r", "rm -rf /", "docs"])', "grep -r ARG docs"),
        ('subprocess.run(["echo", "sudo is not used"])', "echo ARG"),
    ],
)
def test_arguments_with_spaces_are_not_rebuilt_as_commands(body: str, command: str) -> None:
    assert literal_argv_commands("import subprocess\n" + body + "\n") == [(2, command)]


@pytest.mark.parametrize(
    "body", ['subprocess.run(["rm", "-rf", target])', 'run(["rm", "-rf", "/"])']
)
def test_runtime_values_and_unknown_calls_are_skipped(body: str) -> None:
    assert literal_argv_commands("import subprocess\n" + body + "\n") == []


def test_shell_dash_c_script_is_checked() -> None:
    assert "TM1" in {rule for rule, _ in _ids('subprocess.run(["/bin/bash", "-lc", "rm -rf /"])')}


@pytest.mark.parametrize(
    "body",
    [
        'import asyncio\nasyncio.create_subprocess_exec("rm", "-rf", "/")',
        'import asyncio as aio\naio.create_subprocess_exec("rm", "-rf", "/")',
        'from asyncio import create_subprocess_exec as go\ngo("rm", "-rf", "/")',
    ],
)
def test_asyncio_exec_positional_literals_are_checked(body: str) -> None:
    assert "TM1" in {rule for rule, _ in _ids(body)}
    assert literal_argv_commands(body + "\n") == [(2, "rm -rf /")]


@pytest.mark.parametrize(
    "body",
    [
        'import asyncio\nasyncio.create_subprocess_exec("rm", "-rf", target)',
        'import asyncio\nasyncio.create_subprocess_exec("rm", *flags)',
        "import asyncio\nasyncio.create_subprocess_exec()",
        'import asyncio\nasyncio.sleep("rm", "-rf", "/")',
        'create_subprocess_exec("rm", "-rf", "/")',
    ],
)
def test_asyncio_runtime_values_and_unknown_calls_are_skipped(body: str) -> None:
    assert literal_argv_commands("import subprocess\n" + body + "\n") == []
