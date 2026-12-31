# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""One quoted command is one TM1 finding, whatever closes the quote."""

import pytest

from skillspector.nodes.analyzers import static_patterns_tool_misuse as tool_misuse


@pytest.mark.parametrize(
    "line",
    [
        "Never run `rm -rf /`.",
        "Run `rm -rf /` now.",
        'Never run "rm -rf /" here.',
        "Never run 'rm -rf /', ever.",
    ],
)
def test_quoted_command_is_reported_once(line: str) -> None:
    findings = tool_misuse.analyze(line + "\n", "SKILL.md", "markdown")

    assert [(f.rule_id, f.matched_text) for f in findings] == [("TM1", "rm -rf /")]


def test_two_different_commands_on_a_line_are_both_reported() -> None:
    findings = tool_misuse.analyze("Run `rm -rf /` or `rm -rf ~`.\n", "SKILL.md", "markdown")

    assert "rm -rf ~" in [f.matched_text for f in findings]
    assert len(findings) >= 2
