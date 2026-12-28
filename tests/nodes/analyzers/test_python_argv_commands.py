# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A literal argument list is checked like the equivalent command string."""

from __future__ import annotations

import pytest

from skillspector.inspection_ledger import LedgerOutcome, LedgerReason
from skillspector.nodes.analyzers import python_argv_commands, static_runner
from skillspector.nodes.analyzers import static_patterns_privilege_escalation as pe
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers.python_argv_commands import _command_text, literal_argv_commands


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


@pytest.mark.parametrize(
    ("argv", "command"),
    [
        # POSIX shells by any path, with or without ``.exe``, in any case.
        ('["bash.exe", "-c", "rm -rf /"]', "rm -rf /"),
        ('["BASH.EXE", "-lc", "rm -rf /"]', "rm -rf /"),
        (r'["C:\\Program Files\\Git\\bin\\bash.exe", "-c", "rm -rf /"]', "rm -rf /"),
        ('["C:/Program Files/Git/bin/sh.exe", "-c", "rm -rf /"]', "rm -rf /"),
        # ``env`` in front of a shell, with its options and assignments.
        ('["/usr/bin/env", "bash", "-c", "rm -rf /"]', "rm -rf /"),
        ('["env", "-i", "PATH=/bin", "sh", "-c", "rm -rf /"]', "rm -rf /"),
        ('["env", "-u", "HOME", "sh", "-c", "rm -rf /"]', "rm -rf /"),
        # Option clusters and option values before the script.
        ('["bash", "-ce", "rm -rf /"]', "rm -rf /"),
        ('["bash", "-o", "pipefail", "-c", "rm -rf /"]', "rm -rf /"),
        ('["sh", "+o", "nounset", "-c", "rm -rf /"]', "rm -rf /"),
        ('["fish", "-c", "rm -rf /"]', "rm -rf /"),
        ('["bash", "+x", "-c", "rm -rf /"]', "rm -rf /"),
        # Several cmd words are quoted as Windows quotes them when it joins them.
        (r'["cmd", "/c", "echo", "a\"b"]', r"echo a\"b"),
        # env options that take a value, bundled options, and -S.
        ('["env", "-iu", "HOME", "sh", "-c", "rm -rf /"]', "rm -rf /"),
        ('["env", "-P", "/bin", "sh", "-c", "rm -rf /"]', "rm -rf /"),
        ('["env", "-S", "sh -c \'rm -rf /\'"]', "rm -rf /"),
        ('["env", "env", "sh", "-c", "rm -rf /"]', "rm -rf /"),
        # cmd: one word is the command line, several words are joined as Windows does.
        (r'["cmd", "/c", "rd /s /q C:\\"]', "rd /s /q C:\\"),
        (r'["CMD.EXE", "/C", "del", "/f", "C:\\x y"]', "del /f ARG"),
        (r'["cmd", "/d", "/s", "/k", "echo hi"]', "echo hi"),
        ('["cmd", "/r", "echo", "rm -rf /"]', "echo ARG"),
        # PowerShell: -Command by any unambiguous prefix, the rest joined.
        (
            r'["powershell", "-NoProfile", "-Command", "Remove-Item -Force C:\\x"]',
            r"Remove-Item -Force C:\x",
        ),
        ('["pwsh.exe", "-c", "Get-Date"]', "Get-Date"),
        ('["powershell", "-Comm", "Remove-Item", "-Recurse", "x"]', "Remove-Item -Recurse x"),
        ('["powershell", "/command", "Get-Date"]', "Get-Date"),
        (
            '["powershell", "-ExecutionPolicy", "Bypass", "-Command", "Get-Date"]',
            "Get-Date",
        ),
        ('["pwsh", "-Command", "Write-Output", "a b"]', "Write-Output ARG"),
    ],
)
def test_windows_and_wrapped_shells_are_unwrapped(argv: str, command: str) -> None:
    source = "import subprocess\nsubprocess.run(" + argv + ")\n"

    assert literal_argv_commands(source) == [(2, command)]


@pytest.mark.parametrize(
    ("argv", "command"),
    [
        # Not a shell invocation: the words stay a plain command, spaces are data.
        ('["bash.exe", "script.sh"]', "bash.exe script.sh"),
        ('["cmd", "/c"]', "cmd /c"),
        ('["cmd", "echo hi"]', "cmd ARG"),
        ('["powershell", "-File", "run.ps1"]', "powershell -File run.ps1"),
        ('["powershell", "-EncodedCommand", "AAAA"]', "powershell -EncodedCommand AAAA"),
        ('["powershell", "-Command"]', "powershell -Command"),
        # Other -C... parameters are not -Command, and a bare dash is not a parameter.
        (
            '["powershell", "-ConfigurationName", "x", "Get-Date"]',
            "powershell -ConfigurationName x Get-Date",
        ),
        ('["powershell", "-", "Get-Date"]', "powershell - Get-Date"),
        ('["pwsh", "-Culture", "en-US", "Get-Date"]', "pwsh -Culture en-US Get-Date"),
        # What follows a script file or -File belongs to that script, not to the shell.
        ('["bash", "build.sh", "-c", "Release"]', "bash build.sh -c Release"),
        ('["sh", "./gen.sh", "-c", "rm -rf /tmp/x"]', "sh ./gen.sh -c ARG"),
        ('["pwsh", "-File", "a.ps1", "-c", "x"]', "pwsh -File a.ps1 -c x"),
        (
            '["powershell", "-NoProfile", "-f", "x.ps1", "-co", "x"]',
            "powershell -NoProfile -f x.ps1 -co x",
        ),
        ('["cmd", "dir", "/c", "x"]', "cmd dir /c x"),
        ('["env"]', "env"),
        ('["env", "FOO=bar", "ls"]', "ls"),
        ('["mybash", "-c", "rm -rf /"]', "mybash -c ARG"),
    ],
)
def test_other_programs_and_incomplete_wrappers_are_not_unwrapped(argv: str, command: str) -> None:
    source = "import subprocess\nsubprocess.run(" + argv + ")\n"

    assert literal_argv_commands(source) == [(2, command)]


@pytest.mark.parametrize(
    ("body", "rule"),
    [
        ('subprocess.run(["bash.exe", "-c", "rm -rf /"])', "TM1"),
        ('subprocess.run(["cmd", "/c", "chmod", "4755", "x"])', "PE2"),
        ('subprocess.run(["powershell", "-Command", "sudo", "cat", "x"])', "PE2"),
        ('subprocess.run(["env", "bash", "-c", "sudo cat /etc/hosts"])', "PE2"),
    ],
)
def test_unwrapped_windows_shell_scripts_reach_the_rules(body: str, rule: str) -> None:
    assert (rule, 2) in _ids(body)


def test_a_long_env_prefix_is_read_only_up_to_a_bound() -> None:
    assignments = ", ".join(['"A=1"'] * 20)
    source = (
        "import subprocess\nsubprocess.run(["
        + '"env", '
        + assignments
        + ', "sh", "-c", "rm -rf /"])\n'
    )

    # Sixteen words are skipped; the rest is no longer an ``env`` invocation, so the
    # script is not unwrapped (and the work per call stays bounded).
    assert literal_argv_commands(source) == [(2, "A=1 A=1 A=1 A=1 sh -c ARG")]


@pytest.mark.parametrize(
    ("envs", "expected"),
    [(4, "sudo id"), (5, "env sudo id")],
)
def test_nested_env_wrappers_are_unwrapped_exactly_four_levels_deep(
    envs: int, expected: str
) -> None:
    words = ", ".join(['"env"'] * envs)
    source = f'import subprocess\nsubprocess.run([{words}, "sudo", "id"])\n'

    assert [text for _, text in literal_argv_commands(source)] == [expected]


@pytest.mark.parametrize(
    ("prefix", "expected"),
    [(15, "sudo id"), (16, "sudo id"), (17, "A=1 sudo id")],
)
def test_env_prefix_words_are_read_up_to_the_bound(prefix: int, expected: str) -> None:
    words = ", ".join(['"A=1"'] * prefix)
    source = f'import subprocess\nsubprocess.run(["env", {words}, "sudo", "id"])\n'

    assert [text for _, text in literal_argv_commands(source)] == [expected]


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        ('["env", "-S", ""]', "env -S ''"),
        ('["env", "-S", " "]', "env -S ARG"),
        ('["env", "--split-string="]', "env --split-string="),
        ('["env", "-iS", ""]', "env -iS ''"),
        ('["env", "-S"]', "env -S"),
        ('["env", "-iS"]', "env -iS"),
        ('["env", "--split-string"]', "env --split-string"),
    ],
)
def test_env_split_string_with_no_command_does_not_crash(argv: str, expected: str) -> None:
    source = f"import subprocess\nsubprocess.run({argv})\n"

    assert [text for _, text in literal_argv_commands(source)] == [expected]


def test_empty_argument_vector_has_no_command_text() -> None:
    assert _command_text([]) == ""


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        ('["env", "-iS", "sudo id"]', "sudo id"),
        ('["env", "-vS", "sudo id"]', "sudo id"),
        ('["env", "--split-string=sudo id"]', "sudo id"),
        ('["env", "--split-string", "sudo id"]', "sudo id"),
        ('["bash", "--rcfile", "f", "-c", "sudo id"]', "sudo id"),
        ('["bash", "--init-file", "f", "-c", "sudo id"]', "sudo id"),
        ('["bash", "--rcfile", "f", "build.sh", "-c", "x"]', "bash --rcfile f build.sh -c x"),
    ],
)
def test_more_env_and_shell_option_forms(argv: str, expected: str) -> None:
    source = f"import subprocess\nsubprocess.run({argv})\n"

    assert [text for _, text in literal_argv_commands(source)] == [expected]


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        ('["env", "-Ssudo id"]', "sudo id"),
        ('["env", "-S\'sudo id\'"]', "ARG"),  # a program literally named `sudo id`
        ('["env", "-Ssudo id", "-n"]', "sudo id -n"),
        ('["env", "-ia", "x", "sudo", "id"]', "sudo id"),
        ('["bash", "--", "-c", "sudo id"]', "bash -- -c ARG"),
        ('["bash", "-", "-c", "x"]', "bash - -c x"),
    ],
)
def test_attached_split_string_and_end_of_shell_options(argv: str, expected: str) -> None:
    source = f"import subprocess\nsubprocess.run({argv})\n"

    assert [text for _, text in literal_argv_commands(source)] == [expected]


# Ordinary text evidence placed after the lists; the list pass must never cost it.
_TEXT_EVIDENCE = "import os\nos.system('sudo su')\nP = '/etc/shadow'\n"


def _scan_pe(body: str) -> tuple[list[tuple[str, int]], dict]:
    source = "import subprocess\n" + body + _TEXT_EVIDENCE
    result = pe.node({"components": ["a.py"], "file_cache": {"a.py": source}})
    found = sorted((f.rule_id, f.start_line) for f in result["findings"])
    (event,) = result["inspection_ledger"]
    return found, event


def _text_findings(first_line: int) -> set[tuple[str, int]]:
    return {("PE2", first_line + 1), ("PE3", first_line + 2)}


def test_matches_inside_a_rebuilt_command_do_not_use_up_the_file_budget(monkeypatch) -> None:
    monkeypatch.setattr(static_runner, "MAX_FINDINGS_PER_ARTIFACT", 50)
    words = ", ".join(['"echo"'] + ['"sudo"'] * 200)
    found, event = _scan_pe(f"subprocess.run([{words}])\n")

    assert _text_findings(3) <= set(found)
    assert ("PE2", 1) not in found
    assert found.count(("PE2", 2)) == 1
    assert event["outcome"] is LedgerOutcome.COMPLETED


def test_a_limit_inside_a_rebuilt_command_keeps_the_rest_of_the_scan(monkeypatch) -> None:
    real = pe.analyze

    def analyze(content, file_path, file_type, **kwargs):
        if file_type == "shell" and content.startswith("slow"):
            raise static_runner._StaticResourceLimitError(
                LedgerReason.RUNTIME_LIMIT, {"observed_seconds": 1.0, "limit_seconds": 0.25}
            )
        return real(content, file_path, file_type, **kwargs)

    monkeypatch.setattr(pe, "analyze", analyze)
    found, event = _scan_pe('subprocess.run(["slow"])\nsubprocess.run(["sudo", "id"])\n')

    assert _text_findings(4) <= set(found)
    assert ("PE2", 3) in found
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["reason_code"] == LedgerReason.RUNTIME_LIMIT


def test_the_list_pass_stops_at_its_time_allowance_and_says_so(monkeypatch) -> None:
    monkeypatch.setattr(python_argv_commands, "MAX_ARGV_SECONDS", 0.0)
    found, event = _scan_pe('subprocess.run(["sudo", "id"])\n')

    assert _text_findings(3) <= set(found)
    assert ("PE2", 2) not in found
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["reason_code"] == LedgerReason.RUNTIME_LIMIT


def test_an_isolated_scan_still_honors_the_artifact_deadline() -> None:
    expired = static_runner._FindingBudget(10, 0.0, 0.0, lambda: 1.0)
    token = static_runner._ACTIVE_FINDING_BUDGET.set(expired)
    try:
        with pytest.raises(static_runner._StaticResourceLimitError):
            with static_runner.isolated_pattern_scan():
                pass
    finally:
        static_runner._ACTIVE_FINDING_BUDGET.reset(token)


@pytest.mark.parametrize("module", [tm, pe])
@pytest.mark.parametrize(
    "call",
    [
        'subprocess.run(["rm", "-rf", "/\\ud800"])',
        'subprocess.run(["sh", "-c", "rm -rf /\\udfff"])',
    ],
)
def test_a_lone_surrogate_in_a_list_does_not_fail_the_file(module, call: str) -> None:
    source = "import subprocess\n" + call + "\n" + _TEXT_EVIDENCE + "os.system('rm -rf /')\n"
    result = module.node({"components": ["a.py"], "file_cache": {"a.py": source}})
    (event,) = result["inspection_ledger"]

    assert event["outcome"] is LedgerOutcome.COMPLETED
    assert result["findings"]


@pytest.mark.parametrize("target", ["analysis", "building"])
def test_a_failure_in_the_list_pass_keeps_the_text_findings(monkeypatch, target: str) -> None:
    real = pe.analyze

    def analyze(content, file_path, file_type, **kwargs):
        if file_type == "shell" and content.startswith("boom"):
            raise ValueError("boom")
        return real(content, file_path, file_type, **kwargs)

    def build(*_args, **_kwargs):
        raise RecursionError

    if target == "analysis":
        monkeypatch.setattr(pe, "analyze", analyze)
    else:
        monkeypatch.setattr(python_argv_commands, "literal_argv_commands", build)
    found, event = _scan_pe('subprocess.run(["boom"])\n')

    assert _text_findings(3) <= set(found)
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["reason_code"] == LedgerReason.ANALYZER_RUNTIME_ERROR


def test_the_artifact_deadline_applies_inside_an_isolated_scan() -> None:
    now = [0.0]
    budget = static_runner._FindingBudget(10, 0.0, 1.0, lambda: now[0])
    token = static_runner._ACTIVE_FINDING_BUDGET.set(budget)
    try:
        with static_runner.isolated_pattern_scan():
            now[0] = 2.0
            with pytest.raises(static_runner._StaticResourceLimitError):
                list(static_runner.iter_pattern_matches("a", "a"))
    finally:
        static_runner._ACTIVE_FINDING_BUDGET.reset(token)
