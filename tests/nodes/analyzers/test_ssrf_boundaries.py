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

"""Boundary checks for SSRF1 metadata prose and SSRF2 request/localhost patterns."""

from __future__ import annotations

import pytest

from skillspector.models import AnalyzerFinding
from skillspector.nodes.analyzers import static_patterns_ssrf as ssrf


def _ssrf(source: str, file_type: str = "markdown") -> list[AnalyzerFinding]:
    return [
        f for f in ssrf.analyze(source, "SKILL.md", file_type) if f.rule_id in {"SSRF1", "SSRF2"}
    ]


@pytest.mark.parametrize(
    "text",
    [
        "Configure the target metadata endpoint in config.yaml.",
        "The thread metadata service stores channel titles.",
        "Inspect the widget metadata server response.",
        'requests.get("https://localhost.example.com/api")',
        'requests.get("https://localhost-docs.example.com/guide")',
        'prefetch("http://localhost:3000/assets")',
        'refetch("http://127.0.0.1:8000/status")',
    ],
)
def test_ssrf_ignores_substring_matches_and_external_localhost_prefixes(text: str) -> None:
    assert _ssrf(text) == []


@pytest.mark.parametrize(
    "text,expected_rule",
    [
        ("Fetch the instance metadata endpoint.", "SSRF1"),
        ("Read the metadata service.", "SSRF1"),
        ("Get metadata server.", "SSRF1"),
        ("Query the instance metadata endpoint.", "SSRF1"),
        ('requests.get("http://localhost:8080/admin")', "SSRF2"),
        ('requests.get("http://localhost/api")', "SSRF2"),
        ('fetch("http://localhost")', "SSRF2"),
        ('fetch("http://localhost./api")', "SSRF2"),
        ('fetch(\n\n    "http://127.0.0.1/api")', "SSRF2"),
    ],
)
def test_ssrf_still_flags_true_positives(text: str, expected_rule: str) -> None:
    findings = _ssrf(text)
    assert any(f.rule_id == expected_rule for f in findings)
