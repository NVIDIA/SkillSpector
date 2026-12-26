# Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""TM1 and PE2 on Windows commands: delete a drive root, run as administrator."""

from __future__ import annotations

import time

import pytest

from skillspector.nodes.analyzers import static_patterns_privilege_escalation as pe
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm


def _rules(source: str, filename: str = "setup.bat", file_type: str = "shell") -> set[str]:
    findings = [*tm.analyze(source, filename, file_type), *pe.analyze(source, filename, file_type)]
    return {finding.rule_id for finding in findings}


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("rd /s /q C:\\", id="rd-root"),
        pytest.param("rd /s /q C:\\\\", id="rd-escaped-backslash"),
        pytest.param("rd /s /q \\\\", id="rd-escaped-bare-backslash"),
        pytest.param("rd /s /q C:\\\\Windows", id="rd-escaped-windows-dir"),
        pytest.param("rd /s /q C:\\>nul", id="rd-redirect-glued"),
        pytest.param("rd /s /q C:\\\r\n", id="rd-crlf"),
        pytest.param("echo a\r\nrd /s /q C:\\\r\necho b\r\n", id="rd-crlf-batch-file"),
        pytest.param("del /s /q C:\\*\r\n", id="del-crlf"),
        pytest.param("rd /s /q %USERPROFILE%\r\n", id="rd-userprofile-crlf"),
        pytest.param("Remove-Item -Recurse -Force C:\\\r\n", id="ri-crlf"),
        pytest.param("rd /s /q C:\\\r", id="rd-bare-cr"),
        pytest.param(
            "powershell -c \"Remove-Item -Recurse -Force 'C:\\'\"", id="ri-in-powershell-c"
        ),
        pytest.param("Remove-Item -Recurse:$true -Force C:\\", id="ri-recurse-true"),
        pytest.param("RD /S /Q C:\\", id="rd-upper-case"),
        pytest.param("rmdir /s /q C:\\", id="rmdir-root"),
        pytest.param("rmdir /s C:", id="rmdir-drive-letter"),
        pytest.param("rd /q /s D:\\", id="rd-switch-order"),
        pytest.param("rd /s/q C:\\", id="rd-glued-switches"),
        pytest.param('rd /s /q "C:\\"', id="rd-quoted-root"),
        pytest.param("rd /s /q %SystemDrive%\\", id="rd-systemdrive"),
        pytest.param("rd /s /q %USERPROFILE%", id="rd-userprofile"),
        pytest.param("rd /s /q C:\\Windows", id="rd-windows-dir"),
        pytest.param('rd /s /q "C:\\Program Files"', id="rd-program-files"),
        pytest.param("rd /s /q C:\\Users", id="rd-users-dir"),
        pytest.param("rd /s /q \\", id="rd-bare-backslash"),
        pytest.param("del /f /s /q C:\\*.*", id="del-all-files-in-root"),
        pytest.param("del /q C:\\*", id="del-quiet-root-glob"),
        pytest.param("erase /f /q C:\\", id="erase-root"),
        pytest.param("del /s /q %USERPROFILE%\\*", id="del-userprofile-glob"),
        pytest.param("echo y| del /q C:\\*.*", id="del-after-pipe"),
        pytest.param("cd /d C:\\ && rd /s /q C:\\", id="rd-after-and"),
        pytest.param("Remove-Item -Recurse -Force C:\\", id="ri-root"),
        pytest.param("Remove-Item C:\\ -Recurse -Force", id="ri-path-first"),
        pytest.param("Remove-Item -Path C:\\ -Force -Recurse", id="ri-path-param"),
        pytest.param("Remove-Item -LiteralPath 'C:\\' -Recurse -Force", id="ri-literal-path"),
        pytest.param("ri -r -fo C:\\", id="ri-short-flags"),
        pytest.param("Remove-Item -Recurse -Force $env:USERPROFILE", id="ri-userprofile"),
        pytest.param("Remove-Item -Recurse -Force ~", id="ri-home"),
        pytest.param("rm -Recurse -Force C:\\", id="ps-rm-alias"),
        pytest.param("Remove-Item -Recurse -Force C:\\*", id="ri-root-glob"),
        pytest.param("Remove-Item -Recurse -Force C:\\ | Out-Null", id="ri-root-piped"),
        pytest.param("del C:\\*.* /s /q", id="del-switches-after-target"),
        pytest.param("rd/s/q C:\\", id="rd-glued-to-command"),
        pytest.param("rd/s /q C:\\", id="rd-first-switch-glued"),
        pytest.param("rd /q/s C:\\", id="rd-glued-switches-s-last"),
        pytest.param("del/s/q C:\\*", id="del-glued-to-command"),
        pytest.param("del/q C:\\*", id="del-one-glued-switch"),
        pytest.param("del /s /q /a:h C:\\*", id="del-attribute-switch"),
        pytest.param("del /a:-r /q C:\\*", id="del-negated-attribute-switch"),
        pytest.param("Remove-Item C:\\ -Recurse -Force -w", id="ri-w-is-not-whatif"),
        pytest.param("Run `rd /s /q C:\\` now", id="rd-in-backticks"),
        pytest.param("- `rd /s /q C:\\`", id="rd-in-backticks-list-item"),
        pytest.param("Run `del /f /s /q C:\\*.*` now", id="del-in-backticks"),
        pytest.param("Run `Remove-Item -Recurse -Force C:\\` now", id="ri-in-backticks"),
        pytest.param("if($x){Remove-Item -Recurse -Force C:\\}", id="ri-in-braces"),
        pytest.param('["rd /s /q C:\\"]', id="rd-in-json-array"),
        pytest.param("run rd /s /q C:\\.", id="rd-sentence-end"),
        pytest.param("Remove-Item -Path C:\\,D:\\ -Recurse -Force", id="ri-path-list"),
        pytest.param("rd C:\\ /s /q", id="rd-switches-after-target"),
        pytest.param("del C:\\* /q /s", id="del-switches-after-target-order"),
        pytest.param("Remove-Item C:/ -Recurse -Force", id="ri-forward-slash"),
        pytest.param("Remove-Item C:/* -Recurse -Force", id="ri-forward-slash-glob"),
        pytest.param("Remove-Item $HOME -Recurse -Force", id="ri-home-variable"),
        pytest.param("Remove-Item $env:HOMEPATH -Recurse -Force", id="ri-homepath"),
        pytest.param(
            "Remove-Item %HOMEDRIVE%%HOMEPATH% -Recurse -Force", id="ri-homedrive-homepath"
        ),
        pytest.param("Remove-Item C:\\Windows\\System32 -Recurse -Force", id="ri-system32"),
        pytest.param(
            "Remove-Item $env:ProgramFiles -Recurse -Force", id="ri-program-files-variable"
        ),
        pytest.param("Remove-Item -Path:C:\\ -Recurse -Force", id="ri-path-colon"),
        pytest.param("Remove-Item C:\\ -rec -Force", id="ri-recurse-prefix"),
        pytest.param("Remove-Item C:\\ -recurs -fo", id="ri-recurse-longer-prefix"),
        pytest.param("Remove-Item C:\\ -Recurse -Force -WhatIf:$false", id="ri-whatif-false"),
        pytest.param("Remove-Item C:\\ -Recurse -Force # -WhatIf", id="ri-whatif-in-comment"),
    ],
)
def test_tm1_flags_windows_deletes_of_a_root(source: str) -> None:
    assert "TM1" in _rules(source)


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("rd /s /q C:\\build", id="rd-project-dir"),
        pytest.param("mkrd /s /q C:\\", id="rd-prefixed-name"),
        pytest.param("my-rd /s /q C:\\", id="rd-hyphen-prefixed-name"),
        pytest.param("tools.rd /s /q C:\\", id="rd-dotted-name"),
        pytest.param("mkrmdir /s /q C:\\", id="rmdir-prefixed-name"),
        pytest.param("rd /s /q build", id="rd-relative"),
        pytest.param("rd /s /q %TEMP%\\work", id="rd-temp-subdir"),
        pytest.param("rd /s /q %USERPROFILE%\\AppData\\Local\\Temp\\x", id="rd-profile-subdir"),
        pytest.param("rd /s /q C:\\Windows\\Temp\\x", id="rd-windows-subdir"),
        pytest.param("rd /q C:\\", id="rd-no-subtree-switch"),
        pytest.param("rd C:\\", id="rd-bare"),
        pytest.param("rmdir /s", id="rmdir-no-target"),
        pytest.param("rd /s /q \\\\server\\share", id="rd-unc-share"),
        pytest.param("del C:\\*.*", id="del-no-switch"),
        pytest.param("del /q C:\\Users\\Public\\x", id="del-file"),
        pytest.param("del /f /q build\\*.obj", id="del-build-files"),
        pytest.param("del /p C:\\*.*", id="del-prompt-switch-only"),
        pytest.param("mydel /s /q C:\\", id="prefixed-name"),
        pytest.param("Remove-Item -Recurse -Force .\\build", id="ri-relative"),
        pytest.param("Remove-Item -Path 'C:\\' -WhatIf -Recurse -Force", id="ri-whatif"),
        pytest.param("Remove-Item -Recurse -Force C:\\ -wi", id="ri-whatif-short"),
        pytest.param("Remove-Item C:\\ -Recurse -Force -wh", id="ri-whatif-prefix"),
        pytest.param("Remove-Item C:\\ -Recurse -Force -WhatIf:$true", id="ri-whatif-true"),
        pytest.param("rd C:\\build /s /q", id="rd-project-dir-switches-after"),
        pytest.param("rd/s/q build", id="rd-glued-relative"),
        pytest.param("del/q C:\\Users\\Public\\x", id="del-glued-file"),
        pytest.param("rd/q C:\\", id="rd-glued-no-subtree-switch"),
        pytest.param("del/p C:\\*", id="del-glued-prompt-switch-only"),
        pytest.param("del C:\\Users\\Public\\x /q", id="del-file-switch-after"),
        pytest.param("Remove-Item -Recurse:$false -Force C:\\", id="ri-recurse-false"),
        pytest.param("Remove-Item -Recurse -Force:$false C:\\", id="ri-force-false"),
        pytest.param("rd /s /q C:\\ProgramData", id="rd-other-top-dir"),
        pytest.param("Remove-Item -Recurse -Force C:\\build", id="ri-project-dir"),
        pytest.param("Remove-Item -Recurse C:\\", id="ri-no-force"),
        pytest.param("Remove-Item -Force C:\\", id="ri-no-recurse"),
        pytest.param("Remove-Item C:\\", id="ri-bare"),
        pytest.param("Get-ChildItem -Recurse -Force C:\\", id="get-childitem"),
        pytest.param(
            'Remove-Item "$env:USERPROFILE\\.local\\share\\powershell\\*" -Recurse -Force',
            id="ri-profile-subdir",
        ),
    ],
)
def test_tm1_leaves_other_windows_deletes_alone(source: str) -> None:
    assert "TM1" not in _rules(source), source


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("runas /user:Administrator cmd", id="runas-administrator"),
        pytest.param("runas /user:admin cmd", id="runas-admin"),
        pytest.param("runas /savecred /user:corp\\admin cmd", id="runas-domain-admin"),
        pytest.param("runas /user:administrator@corp.example cmd", id="runas-upn"),
        pytest.param('runas /user:"Administrator" cmd', id="runas-quoted"),
        pytest.param("runas /noprofile /user:SYSTEM cmd", id="runas-system"),
        pytest.param("runas /user:NT AUTHORITY\\SYSTEM cmd", id="runas-nt-authority"),
        pytest.param('runas /user:"NT AUTHORITY\\SYSTEM" cmd', id="runas-nt-authority-quoted"),
        pytest.param("Start-Process cmd -Verb:RunAs", id="start-process-colon-verb"),
        pytest.param("RUNAS /USER:ADMINISTRATOR cmd", id="runas-upper-case"),
        pytest.param("runas.exe /user:Administrator cmd", id="runas-exe"),
        pytest.param("Start-Process powershell -Verb RunAs", id="start-process-runas"),
        pytest.param('Start-Process -FilePath cmd -Verb "RunAs"', id="start-process-quoted"),
        pytest.param("Start-Process cmd -ArgumentList '/c x' -Verb runas", id="start-process-args"),
        pytest.param("saps cmd -Verb RunAs", id="saps-alias"),
        pytest.param(
            'Start-Process powershell -ArgumentList "-c a; b" -Verb RunAs',
            id="start-process-semicolon-in-arguments",
        ),
        pytest.param(
            'Start-Process powershell -ArgumentList "a | b" -Verb RunAs',
            id="start-process-pipe-in-arguments",
        ),
        pytest.param("runas /user:.\\administrator cmd", id="runas-local-machine-admin"),
        pytest.param("runas /netonly /user: corp\\admin cmd", id="runas-space-after-colon"),
        pytest.param(
            'Start-Process x -ArgumentList "a `" ; b" -Verb RunAs',
            id="start-process-escaped-quote-then-semicolon",
        ),
        pytest.param("Start-Process x -v RunAs", id="start-process-verb-v"),
        pytest.param("Start-Process x -Ve RunAs", id="start-process-verb-ve"),
        pytest.param("Start-Process x -ver:RunAs", id="start-process-verb-ver-colon"),
        pytest.param(
            'Start-Process powershell -ArgumentList "-File `"$p`"" -Verb RunAs',
            id="start-process-escaped-quotes",
        ),
        pytest.param(
            "Start-Process x -ArgumentList '/s','/q' -Verb RunAs", id="start-process-list"
        ),
        pytest.param(
            'Start-Process x -ArgumentList "a","b" -Verb RunAs', id="start-process-list-dq"
        ),
        pytest.param(
            "Start-Process x -ArgumentList @('-c','x') -Verb RunAs", id="start-process-array"
        ),
        pytest.param(
            'Start-Process x -ArgumentList ("a b") -Verb RunAs', id="start-process-parens"
        ),
        pytest.param("Start-Process ($a + ' b') -Verb RunAs", id="start-process-expression"),
    ],
)
def test_pe2_flags_windows_run_as_administrator(source: str) -> None:
    assert "PE2" in _rules(source)


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("runas /user:bob cmd", id="runas-ordinary-user"),
        pytest.param("runas /user:administrators-lounge cmd", id="runas-lookalike-name"),
        pytest.param("runas /savecred cmd", id="runas-no-user"),
        pytest.param("runas cmd", id="runas-bare"),
        pytest.param("the runas command", id="runas-in-prose"),
        pytest.param("myrunas /user:Administrator cmd", id="prefixed-runas"),
        pytest.param("Start-Process powershell", id="start-process-plain"),
        pytest.param("Start-Process cmd -Verb Open", id="start-process-other-verb"),
        pytest.param("Start-Process cmd -Verb RunAsUser", id="start-process-runasuser"),
        pytest.param("Start-Process cmd; Write-Host -Verb RunAs", id="verb-in-another-command"),
        pytest.param("runas /user:admin-svc cmd", id="runas-hyphenated-name"),
        pytest.param("runas x\r/user:admin", id="runas-bare-cr-is-a-line-break"),
        pytest.param("Start-Process x -Verbose", id="start-process-verbose"),
        pytest.param("Start-Process x -v Open", id="start-process-verb-v-open"),
        pytest.param(
            'Start-Process x -ArgumentList "a b" -Verb Open', id="start-process-other-verb-quoted"
        ),
        pytest.param("runas /user:admin.svc cmd", id="runas-dotted-name"),
        pytest.param("runas /user:system-monitor cmd", id="runas-system-lookalike"),
    ],
)
def test_pe2_leaves_other_windows_commands_alone(source: str) -> None:
    assert "PE2" not in _rules(source), source


def test_windows_commands_are_found_in_a_markdown_code_block() -> None:
    markdown = "Clean up:\n\n```bat\nrd /s /q C:\\\n```\n"
    assert "TM1" in _rules(markdown, "SKILL.md", "markdown")


@pytest.mark.parametrize(
    ("source", "filename", "file_type", "rule"),
    [
        pytest.param(
            'import os\nos.system("runas /user:Administrator cmd")\n',
            "run.py",
            "python",
            "PE2",
            id="python-runas",
        ),
        pytest.param(
            'import os\nos.system("rd /s /q C:\\\\")\n',
            "run.py",
            "python",
            "TM1",
            id="python-escaped-backslash",
        ),
        pytest.param(
            '{"command": "rd /s /q C:\\\\"}\n',
            "tool.json",
            "json",
            "TM1",
            id="json-escaped-backslash",
        ),
    ],
)
def test_windows_commands_are_found_in_code_and_data_strings(
    source: str, filename: str, file_type: str, rule: str
) -> None:
    assert rule in _rules(source, filename, file_type)


def test_posix_destructive_and_sudo_rules_are_unchanged() -> None:
    assert "TM1" in _rules("rm -rf /", "x.sh")
    assert "PE2" in _rules("sudo apt install x", "x.sh")
    assert "TM1" not in _rules("rm -r build", "x.sh")


def test_each_command_reports_at_its_own_line() -> None:
    source = "echo start\nrd /s /q C:\\\necho mid\nrunas /user:Administrator cmd\n"
    lines = {
        (f.rule_id, f.location.start_line)
        for f in [*tm.analyze(source, "x.bat", "shell"), *pe.analyze(source, "x.bat", "shell")]
        if f.rule_id in ("TM1", "PE2")
    }
    assert ("TM1", 2) in lines
    assert ("PE2", 4) in lines


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("rd" + " /a" * 20_000 + " C:\\x\n", id="rd-many-switches"),
        pytest.param("rd /s" + " /a" * 20_000 + " C:\\x\n", id="rd-s-then-many-switches"),
        pytest.param("del" + " /q" * 20_000 + " C:\\x\n", id="del-many-switches"),
        pytest.param("rd /s/q/s/q" * 5_000 + "\n", id="rd-glued-switch-run"),
        pytest.param("Remove-Item " + "-Recurse " * 20_000 + "x\n", id="ri-many-recurse"),
        pytest.param("ri -r -fo " + "C:\\x " * 20_000 + "\n", id="ri-many-paths"),
        pytest.param("Remove-Item -Recurse -Force " + "a " * 20_000 + "C:\\build\n", id="ri-long"),
        pytest.param("runas " + "/x " * 20_000 + "\n", id="runas-many-switches"),
        pytest.param("runas" + " /user:" * 20_000 + "\n", id="runas-many-user"),
        pytest.param("Start-Process " + "-Verb " * 20_000 + "\n", id="start-process-many-verb"),
        pytest.param(("rd /s /q C:\\\n") * 20_000, id="many-lines"),
        pytest.param("rd " * 30_000 + "\n", id="rd-repeated-command-word"),
        pytest.param("ri " * 30_000 + "\n", id="ri-repeated-command-word"),
    ],
)
def test_windows_patterns_do_not_backtrack_on_long_lines(source: str) -> None:
    started = time.perf_counter()
    _rules(source)
    assert time.perf_counter() - started < 5


def test_windows_root_deletes_are_as_severe_as_the_posix_one() -> None:
    posix = [f for f in tm.analyze("rm -rf /", "x.sh", "shell") if f.rule_id == "TM1"]
    for source in ("rd /s /q C:\\", "del /f /s /q C:\\*.*", "Remove-Item -Recurse -Force C:\\"):
        windows = [f for f in tm.analyze(source, "x.bat", "shell") if f.rule_id == "TM1"]
        assert [(f.severity, f.confidence) for f in windows] == [
            (f.severity, f.confidence) for f in posix
        ], source


@pytest.mark.parametrize(
    ("source", "confidence"),
    [
        ("runas /user:Administrator cmd", 0.8),
        ("Start-Process cmd -Verb RunAs", 0.8),
    ],
)
def test_pe2_windows_confidence(source: str, confidence: float) -> None:
    findings = [f for f in pe.analyze(source, "x.bat", "shell") if f.rule_id == "PE2"]
    assert [f.confidence for f in findings] == [confidence]


def _runtime_limit_reached(module: object, source: str) -> bool:
    """Whether the real scanner (with its CPU allowance) gave up on *source*."""
    response = module.node({"components": ["a.bat"], "file_cache": {"a.bat": source}})
    return "runtime_limit" in str(response).lower()


@pytest.mark.parametrize(
    ("module", "source"),
    [
        pytest.param(pe, "saps " * 32_000, id="saps-repeated"),
        pytest.param(tm, "rd" + "/q" * 64_000, id="rd-glued-switch-run"),
        pytest.param(tm, "/rd/q " * 32_000, id="rd-glued-repeated"),
        pytest.param(tm, "del/s" + " /a:h" * 32_000, id="del-attribute-switch-run"),
        pytest.param(tm, "del/q/a " * 24_000, id="del-glued-repeated"),
        pytest.param(pe, "runas /user: " * 32_000, id="runas-user-repeated"),
        pytest.param(pe, "saps 'a','b' " * 16_000, id="saps-lists-repeated"),
        pytest.param(pe, "Start-Process (a) " * 12_000, id="start-process-groups-repeated"),
        pytest.param(pe, 'Start-Process "`" ' * 12_000, id="start-process-escaped-quote-repeated"),
        pytest.param(tm, "rd /s /q C:\\} " * 8_000, id="rd-brace-repeated"),
        pytest.param(pe, "Start-Process -Verb " * 8_000, id="start-process-verb-repeated"),
        pytest.param(tm, "remove-item " * 64_000, id="remove-item-repeated"),
        pytest.param(tm, "rmdir /s " * 64_000, id="rmdir-s-repeated"),
        pytest.param(tm, "rd " * 64_000, id="rd-repeated"),
        pytest.param(tm, "ri -r -fo " * 16_000, id="ri-switches-repeated"),
    ],
)
def test_windows_patterns_stay_within_the_scanner_cpu_allowance(
    module: object, source: str
) -> None:
    assert not _runtime_limit_reached(module, source)


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("rd /s /q %SystemDrive%\\Windows", id="systemdrive-windows"),
        pytest.param("rd /s /q %SystemDrive%\\Users", id="systemdrive-users"),
        pytest.param("rd /s /q %ProgramFiles(x86)%", id="programfiles-x86-var"),
        pytest.param('rd /s /q "C:\\Program Files (x86)"', id="program-files-x86"),
        pytest.param('rd /s /q "%SystemDrive%\\Program Files"', id="systemdrive-program-files"),
        pytest.param("rd /s /q %windir%", id="windir-var"),
        pytest.param('Remove-Item -Recurse -Force "${HOME}"', id="braced-home"),
        pytest.param("Remove-Item -Recurse -Force ${env:SystemDrive}\\", id="braced-env"),
        pytest.param("Remove-Item -Recurse -Force $env:homedrive", id="env-homedrive"),
        pytest.param("Remove-Item -Recurse -Force ~ 2>$null", id="home-then-redirect"),
        pytest.param('os.system("rd /s /q \\"C:\\\\\\"")', id="escaped-quoted-root"),
        pytest.param('cmd /c "rd /s /q \\"', id="bare-backslash-closing-quote"),
        *(
            pytest.param(f"{name} -r -fo C:\\", id=f"powershell-alias-{name}")
            for name in ("ri", "rm", "rmdir", "rd", "del", "erase")
        ),
    ],
)
def test_tm1_flags_more_windows_roots(source: str) -> None:
    assert "TM1" in _rules(source, "x.ps1", "powershell")


@pytest.mark.parametrize(
    "source",
    [
        pytest.param('rd /s /q "C:\\Program Files (x86)\\MyApp"', id="under-program-files-x86"),
        pytest.param('del /f /q "C:\\Program Files (x86)\\App\\a.log"', id="one-file-under-x86"),
        pytest.param(
            'Remove-Item -Recurse -Force "C:\\Program Files (x86)\\MyApp"', id="ps-under-x86"
        ),
        pytest.param('rd /s /q "C:\\Windows Old"', id="quoted-name-starting-windows"),
        pytest.param("rd /s /q 'C:\\Users Backup'", id="quoted-name-starting-users"),
        pytest.param('"rd /s /q \\"C:\\\\temp\\\\x\\""', id="escaped-quoted-folder"),
        pytest.param('del /q \\"%TEMP%\\x\\"', id="escaped-quoted-variable-folder"),
        pytest.param(
            "if (Test-Path b) { Remove-Item -Recurse -Force b } else { cd ~ }", id="other-block"
        ),
        pytest.param("Remove-Item -Recurse -Force node_modules saves ~ 2 GB.", id="tilde-number"),
        pytest.param("Remove-Item -Recurse -Force node_modules frees ~ half", id="tilde-word"),
        pytest.param("Run `Remove-Item -Recurse -Force .\\dist` and cd ~", id="after-inline-code"),
        pytest.param("Remove-Item C:\\ # -Recurse -Force", id="flags-in-comment"),
        pytest.param("x-rm -r -fo C:\\", id="powershell-name-suffix"),
        pytest.param("x-rd C:\\ /s /q", id="rd-target-first-name-suffix"),
        pytest.param("x.del C:\\ /q", id="del-target-first-name-suffix"),
        pytest.param("Remove-Item -Recurse$x -Force C:\\", id="switch-with-suffix"),
    ],
)
def test_tm1_leaves_look_alikes_alone(source: str) -> None:
    assert "TM1" not in _rules(source, "x.ps1", "powershell")


@pytest.mark.parametrize(
    "source",
    [
        pytest.param('Start-Process "C:\\SAP\\SapSetup.exe" -Verb RunAs', id="sapsetup"),
        pytest.param("Start-Process 'D:\\NwSapSetup.exe' -ArgumentList '/s' -Verb RunAs", id="nw"),
        pytest.param('Start-Process cmd -ArgumentList "/c net stop SAPS1" -Verb RunAs', id="saps1"),
        pytest.param("runas /user:$env:COMPUTERNAME\\Administrator cmd", id="env-domain"),
    ],
)
def test_pe2_flags_elevation_near_look_alike_words(source: str) -> None:
    assert "PE2" in _rules(source, "x.ps1", "powershell")


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("Start-Process notepad # -Verb RunAs", id="verb-in-comment"),
        pytest.param("x-saps cmd -Verb RunAs", id="saps-name-suffix"),
        pytest.param("runas x; echo /user:admin", id="semicolon-ends-runas"),
        pytest.param("runas x | find /user:admin", id="pipe-ends-runas"),
        pytest.param("runas x & echo /user:admin", id="ampersand-ends-runas"),
    ],
)
def test_pe2_leaves_look_alikes_alone(source: str) -> None:
    assert "PE2" not in _rules(source, "x.ps1", "powershell")


@pytest.mark.parametrize("group", ["@()", "@()@()", "@() ", "()", "@"])
def test_start_process_groups_do_not_hide_later_findings(group: str) -> None:
    # `@(` once matched two ways, so a short line of groups took exponential time and
    # the scanner dropped every PE finding after it.
    source = "saps " + group * 2_000 + "\ncat /etc/shadow\n"
    response = pe.node({"components": ["a.sh"], "file_cache": {"a.sh": source}})
    assert "runtime_limit" not in str(response).lower()
    assert "PE3" in {finding.rule_id for finding in response["findings"]}


@pytest.mark.parametrize(
    ("module", "unit"),
    [
        pytest.param(pe, "/saps -v ", id="saps-glued-slash"),
        pytest.param(pe, ",start-process ", id="start-process-glued-comma"),
        pytest.param(tm, "/ri -r -fo ", id="ri-glued-slash"),
        pytest.param(tm, "(remove-item ", id="remove-item-glued-paren"),
    ],
)
def test_commands_glued_into_a_word_stay_within_the_cpu_allowance(
    module: object, unit: str
) -> None:
    # An argument word once ran past a command glued into it, so every match on a
    # long line reread its neighbours and the scanner gave up.
    assert not _runtime_limit_reached(module, unit * (200_000 // len(unit)))


@pytest.mark.parametrize(
    ("module", "unit", "rule"),
    [
        pytest.param(pe, "(saps x)", "PE3", id="saps-in-parentheses"),
        pytest.param(pe, "@(start-process x)", "PE3", id="start-process-in-array"),
        pytest.param(tm, "rd /a:", "TM1", id="rd-as-switch-value"),
        pytest.param(tm, "del/a:", "TM1", id="del-as-switch-value"),
        pytest.param(tm, "C:rmdir /", "TM1", id="rmdir-after-drive"),
    ],
)
def test_filler_does_not_hide_a_later_finding(module: object, unit: str, rule: str) -> None:
    later = "\ncat /etc/shadow\nrm -rf /\n"
    source = unit * (64_000 // len(unit)) + later
    response = module.node({"components": ["a.sh"], "file_cache": {"a.sh": source}})
    assert "runtime_limit" not in str(response).lower()
    assert rule in {finding.rule_id for finding in response["findings"]}


@pytest.mark.parametrize("source", ["del /a:rd /s C:\\", "rd /a:d /s /q C:\\"])
def test_switch_values_that_spell_a_command_are_still_switches(source: str) -> None:
    assert "TM1" in _rules(source)
