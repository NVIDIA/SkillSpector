# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""RA2: windows persistence."""

import pytest

from skillspector.nodes.analyzers import static_patterns_rogue_agent as analyzer


def _found(content: str, file_name: str, file_type: str) -> bool:
    findings = analyzer.analyze(content + "\n", file_name, file_type)
    return any(finding.rule_id == "RA2" for finding in findings)


@pytest.mark.parametrize(
    "command",
    [
        "schtasks /create /sc minute /tn updater /tr C:\\tmp\\a.exe",
        "schtasks.exe /F /Create /TN updater /TR a.exe /SC ONLOGON",
        "Register-ScheduledTask -TaskName updater -Action $a -Trigger $t",
        "New-Service -Name updater -BinaryPathName C:\\tmp\\a.exe",
        "New-ItemProperty -Path HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -Name x -Value a.exe",
        "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce' x a.exe",
    ],
)
def test_windows_persistence_is_reported(command: str) -> None:
    assert _found(command, "run.ps1", "powershell"), command


@pytest.mark.parametrize(
    "command",
    [
        "schtasks /query /fo LIST",
        "schtasks /delete /tn updater /f",
        "Get-ScheduledTask -TaskName updater",
        "Get-ItemProperty -Path HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "Set-ItemProperty -Path HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunMRU -Name a -Value b",
    ],
)
def test_windows_persistence_lookalike_is_not_reported(command: str) -> None:
    assert not _found(command, "run.ps1", "powershell"), command
