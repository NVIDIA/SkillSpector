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
        "schtasks /query; schtasks /create /tn updater /tr a.exe",
        'schtasks /create /tn "x;y" /tr a.exe',
        "schtasks -create -tn updater -tr a.exe",
        "SCHTASKS.EXE /CREATE /TN updater /TR a.exe",
        "cmd /c schtasks /f /create /tn updater /tr a.exe",
        "Set-ItemProperty -LiteralPath HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -Name x -Value a.exe",
        "New-ItemProperty -Path 'Registry::HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name x -Value a.exe",
        "New-ItemProperty -Path HKLM:\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run -Name x -Value a.exe",
        'Set-ItemProperty -Value a.exe -Name x -Path "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"',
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
        # The create token belongs to another command or is only an argument value.
        "schtasks /query; Write-Output '/create'",
        "schtasks /query /fo LIST | findstr /create",
        "schtasks /query && echo /create",
        "schtasks /delete /tn updater /f; Write-Host /create",
        'schtasks /query /tn "/create"',
        "schtasks /query /tn x\nWrite-Output /create",
        "schtasks /run /tn /create",
        "schtasks.exe /changeX /tn a /createx",
        "echo /create; schtasks /query",
        # A file system path that ends like a Run key is not the registry.
        "Set-ItemProperty -Path C:\\Work\\CurrentVersion\\Run -Name x -Value a.exe",
        "New-ItemProperty -Path 'C:\\Work\\CurrentVersion\\RunOnce' -Name x -Value a.exe",
        "Set-ItemProperty -Path .\\CurrentVersion\\Run -Name x -Value a.exe",
        "Set-ItemProperty -Path \\\\server\\share\\CurrentVersion\\Run -Name x -Value a.exe",
        "Set-ItemProperty -Path D:\\HKCU\\Software\\CurrentVersion\\Run -Name x -Value a.exe",
        "Set-ItemProperty -Path ~/CurrentVersion/Run -Name x -Value a.exe",
        "Set-ItemProperty -Path HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Runner -Name x -Value a.exe",
        # The registry path belongs to another command.
        "Get-ItemProperty HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run; Set-ItemProperty -Path C:\\a -Name x -Value 1",
        "Set-ItemProperty -Path C:\\a -Name x -Value 1 | Out-Null; Get-Item HKCU:\\Software\\CurrentVersion\\Run",
        "Set-ItemProperty -Path C:\\a -Name x -Value 1\nGet-Item HKCU:\\Software\\CurrentVersion\\Run",
    ],
)
def test_windows_persistence_lookalike_is_not_reported(command: str) -> None:
    assert not _found(command, "run.ps1", "powershell"), command


def test_windows_persistence_patterns_stay_fast() -> None:
    import re
    import time

    patterns = [
        pattern
        for pattern, _ in analyzer.RA2_CODE_PATTERNS
        if "schtasks" in pattern or "ItemProperty" in pattern
    ]
    assert len(patterns) == 2
    for command in (
        "schtasks " + "/tn x " * 20000,
        "schtasks " + '"a b" ' * 20000 + "/create",
        "schtasks " + '"' * 20000,
        "Set-ItemProperty " + "-Path HKCU: " * 20000,
        "Set-ItemProperty " + "x" * 50000,
        "New-ItemProperty HKCU:" + "\\CurrentVersion" * 20000,
    ):
        started = time.perf_counter()
        for pattern in patterns:
            list(re.finditer(pattern, command, re.IGNORECASE | re.MULTILINE))
        assert time.perf_counter() - started < 2.0
