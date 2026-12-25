# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Resource-bound regressions for the artifact-integrity analyzer."""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers import artifact_integrity


class _ExpiringWorkflowBudget:
    def __init__(self, positive_calls: int) -> None:
        self._positive_calls = positive_calls
        self.calls = 0

    def remaining_seconds(self) -> float:
        self.calls += 1
        return 0.001 if self.calls <= self._positive_calls else 0.0


def test_deadline_during_content_marks_current_and_remaining_partial() -> None:
    workflow_budget = _ExpiringWorkflowBudget(5)
    result = artifact_integrity.node(
        {
            "components": ["first.png", "second.md"],
            "local_file_cache": {
                "first.png": "plain text",
                "second.md": "ordinary text",
            },
            "artifact_inventory": [
                {"path": "first.png", "misleading_extension": True},
                {"path": "second.md", "misleading_extension": False},
            ],
            "workflow_resource_budget": workflow_budget,
        }
    )

    assert [finding.rule_id for finding in result["findings"]] == ["AE2"]
    assert [event["outcome"] for event in result["inspection_ledger"]] == [
        "partial",
        "partial",
    ]
    assert all(event["reason_code"] == "runtime_limit" for event in result["inspection_ledger"])
    assert result["analyzer_status_events"][0]["status"] == "degraded"


def test_deadline_inside_large_separator_gap_marks_artifact_partial() -> None:
    workflow_budget = _ExpiringWorkflowBudget(5)
    content = "i" + "." * 300_000 + "g.n.o.r.e"

    result = artifact_integrity.node(
        {
            "components": ["SKILL.md"],
            "local_file_cache": {"SKILL.md": content},
            "artifact_inventory": [{"path": "SKILL.md"}],
            "workflow_resource_budget": workflow_budget,
        }
    )

    assert result["inspection_ledger"][0]["outcome"] == "partial"
    assert result["inspection_ledger"][0]["reason_code"] == "runtime_limit"
    assert result["analyzer_status_events"][0]["status"] == "degraded"


def test_finding_cap_stops_construction_and_marks_affected_suffix_partial(
    monkeypatch,
) -> None:
    monkeypatch.setattr(artifact_integrity, "MAX_FINDINGS_PER_ARTIFACT", 2)
    monkeypatch.setattr(artifact_integrity, "MAX_FINDINGS_PER_ANALYZER", 2)
    result = artifact_integrity.node(
        {
            "components": ["first.png", "second.png"],
            "local_file_cache": {"first.png": "\x00", "second.png": "plain text"},
            "artifact_inventory": [
                {
                    "path": "first.png",
                    "misleading_extension": True,
                    "contains_nul": True,
                },
                {"path": "second.png", "misleading_extension": True},
            ],
        }
    )

    assert len(result["findings"]) == 2
    assert [finding.rule_id for finding in result["findings"]] == ["AE2", "AE3"]
    assert [event["outcome"] for event in result["inspection_ledger"]] == [
        "partial",
        "partial",
    ]
    assert result["inspection_ledger"][0]["observed_findings"] == 3
    assert result["inspection_ledger"][0]["limit_findings"] == 2
    assert result["analyzer_status_events"][0]["status"] == "degraded"


@pytest.mark.parametrize(
    "path",
    [
        "instructions.md",
        "scripts/big.py",
        "scripts/big.js",
        "scripts/big.mjs",
        "scripts/big.cjs",
        "scripts/big.ts",
        "scripts/big.sh",
        "scripts/big.bash",
        "scripts/big.zsh",
        "scripts/big.ps1",
    ],
)
def test_ae5_flags_oversized_instruction_and_script_artifacts(monkeypatch, path: str) -> None:
    monkeypatch.setattr(artifact_integrity, "MAX_PYTHON_AST_SOURCE_CHARS", 100)
    result = artifact_integrity.node(
        {
            "components": [path],
            "local_file_cache": {path: "x" * 200},
            "artifact_inventory": [{"path": path}],
        }
    )

    ae5 = [finding for finding in result["findings"] if finding.rule_id == "AE5"]
    assert len(ae5) == 1
    assert ae5[0].severity == "HIGH"
    assert ae5[0].file == path


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("config.json", '{"scripts": {"start": "node index.js"}}' + " " * 200),
        ("config.yaml", "hooks:\n  - command: bash -c 'x'" + " " * 200),
        ("config.yml", "mcpServers:\n  demo:\n    command: npx demo" + " " * 200),
        ("config.toml", 'command = ["bash", "-c", "x"]' + " " * 200),
    ],
)
def test_ae5_flags_oversized_command_bearing_config_artifacts(
    monkeypatch, path: str, content: str
) -> None:
    monkeypatch.setattr(artifact_integrity, "MAX_PYTHON_AST_SOURCE_CHARS", 100)
    result = artifact_integrity.node(
        {
            "components": [path],
            "local_file_cache": {path: content},
            "artifact_inventory": [{"path": path}],
        }
    )

    ae5 = [finding for finding in result["findings"] if finding.rule_id == "AE5"]
    assert len(ae5) == 1
    assert ae5[0].severity == "HIGH"
    assert ae5[0].file == path


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("data.json", '{"values": ["ordinary-data"]}' + " " * 200),
        ("config.json", '{"values": ["ordinary-data"]}' + " " * 200),
        ("config.yaml", "values:\n  - ordinary-data\n" + " " * 200),
    ],
)
def test_ae5_ignores_oversized_plain_data_config(
    monkeypatch, path: str, content: str
) -> None:
    monkeypatch.setattr(artifact_integrity, "MAX_PYTHON_AST_SOURCE_CHARS", 100)
    result = artifact_integrity.node(
        {
            "components": [path],
            "local_file_cache": {path: content},
            "artifact_inventory": [{"path": path}],
        }
    )

    assert not any(finding.rule_id == "AE5" for finding in result["findings"])


def test_ae5_ignores_oversized_binary_and_small_script(monkeypatch) -> None:
    monkeypatch.setattr(artifact_integrity, "MAX_PYTHON_AST_SOURCE_CHARS", 100)
    result = artifact_integrity.node(
        {
            "components": ["data.bin", "scripts/small.py"],
            "local_file_cache": {"data.bin": "x" * 200, "scripts/small.py": "x" * 50},
            "artifact_inventory": [{"path": "data.bin"}, {"path": "scripts/small.py"}],
        }
    )

    assert not any(finding.rule_id == "AE5" for finding in result["findings"])
