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

"""Boundary checks for PE2 symbolic chmod setuid and root-execution prose patterns."""

from __future__ import annotations

import pytest

from skillspector.models import AnalyzerFinding
from skillspector.nodes.analyzers import static_patterns_privilege_escalation as pe


def _pe2(source: str) -> list[AnalyzerFinding]:
    return [f for f in pe.analyze(source, "SKILL.md", "markdown") if f.rule_id == "PE2"]


@pytest.mark.parametrize(
    "text",
    [
        "Use chmod symbolic mode (e.g. chmod u+x) for portability.",
        "Run chmod scripts/build.sh after unpacking.",
        "chmod --silent 755 helper.sh",
        "Run with rootless Docker or rootless Podman in CI.",
        "Run as rootless user inside the container.",
        "Execute with rootless mode enabled.",
        "Run with rootfs mounted read-only.",
        "Overrun as root cause of the timeout.",
    ],
)
def test_pe2_ignores_benign_chmod_prose_and_rootless_terms(text: str) -> None:
    assert _pe2(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "chmod u+s helper",
        "chmod g+s helper",
        "chmod +s helper",
        "chmod a+s helper",
        "chmod ug+xs helper",
        "chmod u+sx helper",
        "chmod u=rws helper",
        "chmod u+s,g+x helper",
        "Run as root to bind port 80.",
        "Execute with root privileges.",
        "Go to Settings > CI/CD, then run as root.",
    ],
)
def test_pe2_still_flags_symbolic_setuid_and_root_execution(text: str) -> None:
    assert _pe2(text) != []
