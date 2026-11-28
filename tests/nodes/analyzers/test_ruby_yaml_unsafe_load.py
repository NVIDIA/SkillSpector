# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""ruby yaml unsafe load."""

import pytest

from skillspector.nodes.analyzers import static_patterns_deserialization as analyzer

_CASES = {
    "positive": [
        ("run.rb", "ruby", "data = YAML.unsafe_load(request.body.read)"),
        ("run.rb", "ruby", "config = Psych.unsafe_load_file(path)"),
        ("run.rb", "ruby", "YAML . unsafe_load ( File.read(path) )"),
    ],
    "negative": [
        ("run.rb", "ruby", "data = YAML.safe_load(text)"),
        ("run.rb", "ruby", "data = YAML.dump(value)"),
        ("run.rb", "ruby", "# prefer YAML.safe_load over dangerous loading"),
        ("run.py", "python", "data = unsafe_loader(text)"),
    ],
}


def _count(content: str, file_name: str, file_type: str) -> int:
    findings = analyzer.analyze(content + "\n", file_name, file_type)
    return sum(1 for finding in findings if finding.rule_id in ("DS3",))


@pytest.mark.parametrize(("file_name", "file_type", "line"), _CASES["positive"])
def test_ruby_yaml_unsafe_load_is_reported_once(file_name: str, file_type: str, line: str) -> None:
    assert _count(line, file_name, file_type) == 1, line


@pytest.mark.parametrize(("file_name", "file_type", "line"), _CASES["negative"])
def test_ruby_yaml_unsafe_load_lookalike_is_not_reported(
    file_name: str, file_type: str, line: str
) -> None:
    assert _count(line, file_name, file_type) == 0, line
