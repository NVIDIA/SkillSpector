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

"""SSRF2 and SSRF3 read JavaScript template literal URLs for every request issuer."""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers import static_patterns_ssrf as ssrf_module
from skillspector.nodes.analyzers import static_runner


def _rule_lines(code: str, filename: str = "client.js") -> list[tuple[str, int]]:
    state = {"components": [filename], "file_cache": {filename: code}}
    findings = static_runner.run_static_patterns(state, [ssrf_module])
    return sorted((f.rule_id, f.start_line) for f in findings)


@pytest.mark.parametrize(
    "call",
    [
        "axios.get(`http://localhost:8080/admin`)",
        "axios.post(`http://127.0.0.1:9000/internal`, body)",
        "axios(`http://10.0.0.5/metrics`)",
        "fetch(`http://192.168.1.10/config`)",
        "fetch(`http://localhost:${port}/admin`)",
    ],
)
def test_template_literal_internal_host_is_ssrf2(call):
    assert _rule_lines(f"const res = await {call};\n") == [("SSRF2", 1)]


@pytest.mark.parametrize(
    "call",
    [
        "axios.get(`https://${host}/x`)",
        "axios(`http://${target}`)",
        "axios.request(`https://${req.query.host}/api`)",
    ],
)
def test_template_literal_dynamic_host_is_ssrf3(call):
    assert _rule_lines(f"const res = await {call};\n") == [("SSRF3", 1)]


def test_fetch_template_literal_dynamic_host_still_ssrf3():
    assert _rule_lines("const res = await fetch(`https://${host}/x`);\n") == [("SSRF3", 1)]


@pytest.mark.parametrize(
    "call",
    [
        'axios.get("http://localhost:8080/admin")',
        "axios.get('http://127.0.0.1:9000/internal')",
    ],
)
def test_quoted_internal_host_unchanged(call):
    assert _rule_lines(f"const res = await {call};\n") == [("SSRF2", 1)]


@pytest.mark.parametrize(
    "code",
    [
        "const res = await axios.get(`https://api.example.com/${path}`);\n",
        "const res = await axios.get(`https://example.com/?host=${host}`);\n",
        "const res = await fetch(`https://api.example.com/users/${id}`);\n",
        "const url = `http://localhost:${port}/admin`;\n",
        "console.log(`http://localhost:${port}`);\n",
    ],
)
def test_public_host_or_no_request_no_finding(code):
    assert _rule_lines(code) == []


def test_typescript_file_reports_template_literal_ssrf3():
    code = (
        "export async function load(host: string) {\n  return axios.get(`https://${host}/v1`);\n}\n"
    )

    assert _rule_lines(code, "client.ts") == [("SSRF3", 2)]
