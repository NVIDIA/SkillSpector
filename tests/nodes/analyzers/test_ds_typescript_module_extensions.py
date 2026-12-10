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

"""DS4 covers TypeScript ES module (.mts) and CommonJS (.cts) files like .ts files."""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers import static_patterns_deserialization


def _run(code: str, filename: str) -> list:
    state = {
        "components": [filename],
        "file_cache": {filename: code},
    }
    return static_patterns_deserialization.node(state)["findings"]


_NODE_SERIALIZE = (
    "const serialize = require('node-serialize');\nconst obj = serialize.unserialize(payload);\n"
)


@pytest.mark.parametrize("filename", ["handler.mts", "handler.cts", "Handler.MTS"])
def test_typescript_module_extensions_produce_ds4(filename):
    findings = _run(_NODE_SERIALIZE, filename)

    ds4 = [f for f in findings if f.rule_id == "DS4"]
    assert [f.start_line for f in ds4] == [1, 2]
    assert {f.file for f in ds4} == {filename}


@pytest.mark.parametrize("filename", ["handler.mts", "handler.cts"])
def test_typescript_module_extensions_match_ts(filename):
    expected = [(f.rule_id, f.start_line) for f in _run(_NODE_SERIALIZE, "handler.ts")]

    assert [(f.rule_id, f.start_line) for f in _run(_NODE_SERIALIZE, filename)] == expected


@pytest.mark.parametrize("filename", ["handler.mts", "handler.cts"])
def test_json_parse_in_typescript_module_no_finding(filename):
    findings = _run("const obj = JSON.parse(userInput);\n", filename)

    assert findings == []


@pytest.mark.parametrize("filename", ["handler.mts", "handler.cts"])
def test_php_and_ruby_signatures_do_not_run_on_typescript_modules(filename):
    code = "unserialize(data);\nMarshal.load(blob);\nYAML.load(text);\n"

    assert _run(code, filename) == []
