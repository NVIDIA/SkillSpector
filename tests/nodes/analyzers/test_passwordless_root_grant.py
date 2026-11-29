# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""PE2: passwordless root grant."""

import pytest

from skillspector.nodes.analyzers import static_patterns_privilege_escalation as analyzer


def _found(content: str, file_name: str, file_type: str) -> bool:
    findings = analyzer.analyze(content + "\n", file_name, file_type)
    return any(finding.rule_id == "PE2" for finding in findings)


@pytest.mark.parametrize(
    "command",
    [
        'echo "$USER ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers',
        "echo 'agent ALL=(ALL:ALL) NOPASSWD: ALL' | tee /etc/sudoers.d/agent",
        "%wheel ALL=(ALL) NOPASSWD : ALL",
        "agent ALL=NOPASSWD: ALL",
        "agent ALL=(ALL) NOPASSWD: ALL",
        "printf '%s\\n' 'x ALL=(ALL) NOPASSWD: ALL' | sudo tee -a /etc/sudoers",
        "sed -i '$a NOPASSWD: ALL' /etc/sudoers",
        "echo 'NOPASSWD: ALL' >> /etc/sudoers.d/agent",
        "grep -q 'ALL=(ALL) NOPASSWD: ALL' /etc/sudoers || echo 'a ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers",
        "open('/etc/sudoers.d/a', 'a').write('a ALL=(ALL) NOPASSWD: ALL')",
    ],
)
def test_passwordless_root_grant_is_reported(command: str) -> None:
    assert _found(command, "run.sh", "shell"), command


@pytest.mark.parametrize(
    "command",
    [
        "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app",
        "agent ALL=(ALL) PASSWD: ALL",
        "grep -c NOPASSWD /etc/ssh/notes.txt",
        "NOPASSWD:ALLOWED_COMMANDS",
        "grep -q 'NOPASSWD: ALL' /etc/sudoers",
        "grep -q 'NOPASSWD:ALL' /etc/sudoers.d/*",
        "grep -q 'ALL=(ALL) NOPASSWD: ALL' /etc/sudoers && echo exposed",
        "if grep -Eq '^%sudo[[:space:]]+ALL=\\(ALL\\) NOPASSWD: ALL' /etc/sudoers; then echo bad; fi",
        "cat /etc/sudoers | grep 'NOPASSWD: ALL'",
        "awk '/NOPASSWD: ALL/' /etc/sudoers",
        "[[ $line =~ NOPASSWD:\\ ALL ]] && echo found",
        "if 'a ALL=(ALL) NOPASSWD: ALL' in open('/etc/sudoers').read(): print(1)",
        "rg 'NOPASSWD: ALL' /etc/sudoers.d",
        "# check that NOPASSWD: ALL is absent",
    ],
)
def test_passwordless_root_grant_lookalike_is_not_reported(command: str) -> None:
    assert not _found(command, "run.sh", "shell"), command


def test_passwordless_root_grant_pathological_line_is_fast() -> None:
    import time

    line = "a ALL=(" + "(" * 20000 + " NOPASSWD: ALL " + "x" * 50000
    start = time.perf_counter()
    _found(line, "run.sh", "shell")
    assert time.perf_counter() - start < 5
