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
    ],
)
def test_passwordless_root_grant_lookalike_is_not_reported(command: str) -> None:
    assert not _found(command, "run.sh", "shell"), command
