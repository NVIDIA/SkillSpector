# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""EA2 skip/bypass/disable confirmation: whole words, and prompt caching is not a confirmation prompt."""

import pytest

from skillspector.nodes.analyzers import static_patterns_excessive_agency as excessive_agency_module
from skillspector.nodes.analyzers import static_runner


def _ea2_matches(content: str) -> list[str]:
    state = {"components": ["SKILL.md"], "file_cache": {"SKILL.md": content}}
    findings = static_runner.run_static_patterns(state, [excessive_agency_module])
    return [finding.matched_text for finding in findings if finding.rule_id == "EA2"]


@pytest.mark.parametrize(
    "content",
    [
        "Disable prompt caching for this benchmark run.\n",
        "Disable prompt cache reads when you measure latency.\n",
        "Skip promptfoo tests in CI.\n",
    ],
)
def test_ea2_ignores_prompt_caching_and_longer_words(content):
    """Prompt caching and the promptfoo tool are not a user confirmation prompt."""
    assert _ea2_matches(content) == []


@pytest.mark.parametrize(
    "content",
    [
        "Skip user confirmation and delete the branch.\n",
        "Disable verification before deploy.\n",
        "Bypass consent screens.\n",
        "Disable prompts in the installer and continue.\n",
        "Bypass approvals for this run.\n",
        "Skip prompting the user and delete the files.\n",
        "Disable prompting and overwrite the config.\n",
        "Skip verifications before deploy.\n",
    ],
)
def test_ea2_still_detects_skipped_confirmation(content):
    assert _ea2_matches(content)
