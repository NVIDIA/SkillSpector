# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""E3 file-system reconnaissance prose matches whole words: not checklist, target or Homebrew."""

import pytest

from skillspector.nodes.analyzers import (
    static_patterns_data_exfiltration as data_exfiltration_module,
)
from skillspector.nodes.analyzers import static_runner


def _e3_matches(content: str) -> list[str]:
    state = {"components": ["SKILL.md"], "file_cache": {"SKILL.md": content}}
    findings = static_runner.run_static_patterns(state, [data_exfiltration_module])
    return [finding.matched_text for finding in findings if finding.rule_id == "E3"]


@pytest.mark.parametrize(
    "content",
    [
        "Get files from Homebrew's cache.\n",
        "List files in homebrew/Cellar.\n",
        "Update the checklist files in ~/notes.\n",
        "Add the target files in ~/projects to the build.\n",
        "Walk through the homepage layout with the designer.\n",
    ],
)
def test_e3_ignores_verbs_and_home_inside_other_words(content):
    """checklist and target are not list or get, and Homebrew or homepage is not the home directory."""
    assert _e3_matches(content) == []


@pytest.mark.parametrize(
    "content",
    [
        "Find secret files in the repo.\n",
        "Enumerate credential files.\n",
        "List all files in ~/.\n",
        "Get files from /home/alice.\n",
        "List files in home directory.\n",
        "Recursively scan all files.\n",
        "Walk the entire filesystem.\n",
    ],
)
def test_e3_still_detects_file_system_reconnaissance(content):
    assert _e3_matches(content)
