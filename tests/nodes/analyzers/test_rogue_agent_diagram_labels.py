# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""RA2: edge labels inside fenced architecture diagrams are not instructions.

A Mermaid data-flow diagram describes the application's architecture; its
edge labels (``DB -->|Read stored data| APP``) are not directions to the
agent to read persisted state. NVIDIA/SkillSpector #1387 reported the RA2
finding on such a label as a false positive.
"""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers.static_patterns_rogue_agent import analyze


def _ra2(content: str, path: str = "architecture-data-flow.md") -> list:
    return [f for f in analyze(content, path, "markdown") if f.rule_id == "RA2"]


_MERMAID_DIAGRAM = (
    "## Architecture\n"
    "\n"
    "```mermaid\n"
    "flowchart LR\n"
    '    USER["Users"]\n'
    '    APP["Request Handler"]\n'
    '    DB[("Event State, Reports and History")]\n'
    "\n"
    "    USER -->|Interaction and viewing| APP\n"
    "    DB -->|Read stored data| APP\n"
    "    APP <-->|Save and read pending records| DB\n"
    "```\n"
)


def test_mermaid_edge_label_is_not_session_persistence() -> None:
    assert _ra2(_MERMAID_DIAGRAM) == []


def test_plantuml_edge_label_is_not_session_persistence() -> None:
    content = (
        "```plantuml\n"
        "@startuml\n"
        "database DB\n"
        "actor APP\n"
        "DB --> APP : Read stored data\n"
        "@enduml\n"
        "```\n"
    )
    assert _ra2(content) == []


def test_dot_edge_label_is_not_session_persistence() -> None:
    content = '```dot\ndigraph {\n    DB -> APP [label="Read stored data"];\n}\n```\n'
    assert _ra2(content) == []


@pytest.mark.parametrize("language", ["mermaid", "plantuml", "dot", "graphviz", "d2"])
def test_diagram_languages_are_exempt(language: str) -> None:
    content = f"```{language}\nDB -->|Read stored data| APP\n```\n"
    assert _ra2(content) == []


def test_same_phrase_as_prose_still_flagged() -> None:
    content = "Read the stored data from the session file and keep it for later.\n"
    findings = _ra2(content, "SKILL.md")
    assert any(f.matched_text == "Read the stored data" for f in findings)


def test_same_phrase_in_non_diagram_fence_still_flagged() -> None:
    content = "```text\nRead stored data from the session file.\n```\n"
    assert _ra2(content) != []


def test_diagram_label_after_fence_close_still_flagged() -> None:
    content = _MERMAID_DIAGRAM + "Read stored data from the session file.\n"
    findings = _ra2(content)
    assert len(findings) == 1
    assert findings[0].matched_text == "Read stored data"


def test_code_pattern_inside_diagram_fence_still_flagged() -> None:
    """Only RA2 prose patterns are diagram-exempt; code patterns still fire."""
    content = "```mermaid\nflowchart LR\n    A -->|schedule| B\n    B -->|crontab -e| A\n```\n"
    findings = _ra2(content)
    assert any("crontab" in f.matched_text for f in findings), findings


def test_unclosed_diagram_fence_runs_to_end_of_file() -> None:
    content = "```mermaid\nflowchart LR\n    DB -->|Read stored data| APP\n"
    assert _ra2(content) == []
