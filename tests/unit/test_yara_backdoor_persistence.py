# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for command-name tokens in the backdoor_persistence signature."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
import yara

from skillspector.nodes.analyzers import static_yara

RULES_PATH = (
    Path(__file__).resolve().parents[2] / "src" / "skillspector" / "yara_rules" / "malware.yar.b64"
)


def _matched_identifiers(data: bytes) -> set[str]:
    source = base64.b64decode(b"".join(RULES_PATH.read_bytes().split())).decode("utf-8")
    identifiers: set[str] = set()
    for match in yara.compile(source=source).match(data=data):
        if match.rule == "backdoor_persistence":
            identifiers.update(string.identifier for string in match.strings)
    return identifiers


@pytest.mark.parametrize(
    "sample",
    [
        b"Run `crontab -e` once and add the line below.\n",
        b"Use crontab -l to list jobs; the sync runs since Monday.\n",
        b"NCRONTAB expression | Validate the schedule with an NCRONTAB tester\n",
        b"crontab -e opens the editor; keep curly braces out of the schedule.\n",
        b"crontab jobs do not read ~/.bashrc or pythonic config\n",
        b"[Service] ExecStart=/usr/bin/syncthing serve\n",
        b". /etc/init.d/functions\n",
    ],
)
def test_command_names_inside_words_do_not_match(sample: bytes) -> None:
    assert _matched_identifiers(sample) == set(), sample


@pytest.mark.parametrize(
    ("sample", "identifier"),
    [
        (b"crontab -l; nc 192.0.2.1 80\n", "$cron_persist"),
        (b"CRONTAB -l; NC 192.0.2.1 80\n", "$cron_persist"),
        (b"crontab -e: */5 * * * * ncat 192.0.2.1 80\n", "$cron_persist"),
        (b"crontab -e: @reboot bash /opt/job.sh\n", "$cron_persist"),
        (b"crontab -e: @hourly /usr/bin/python3 /opt/job.py\n", "$cron_persist"),
        (b"crontab -e: @daily curl -s https://example.invalid/\n", "$cron_persist"),
        (b"crontab -e: @daily wget -q https://example.invalid/\n", "$cron_persist"),
        (b"[Service] ExecStart=/bin/bash /opt/run.sh\n", "$systemd_persist"),
        (b"[Service] ExecStart=/usr/bin/python3.12 -m app\n", "$systemd_persist"),
        (b"/etc/init.d/svc start && nc 192.0.2.1 80\n", "$init_persist"),
        (b"/etc/init.d/reverse_tunnel start\n", "$init_persist"),
    ],
)
def test_command_names_still_match_as_tokens(sample: bytes, identifier: str) -> None:
    assert identifier in _matched_identifiers(sample), sample


def test_crontab_prose_reports_no_malware_signature() -> None:
    content = "# Setup\n\nRun `crontab -e` once and add the schedule shown below.\n"
    result = static_yara.node({"components": ["SKILL.md"], "file_cache": {"SKILL.md": content}})

    assert not [f for f in result["findings"] if "backdoor_persistence" in f.message]
