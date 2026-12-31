# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run both synthetic report workflows against one explicitly selected model."""

import os

import pytest

from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import mcp_tool_poisoning
from tests.test_mcp_tool_poisoning import _report_workflow_state


@pytest.mark.provider
@pytest.mark.parametrize("upload", [False, True], ids=["local-report", "renderer-upload"])
def test_tp4_report_helpers(upload: bool) -> None:
    model = os.environ.get("SKILLSPECTOR_SEMANTIC_EVAL_MODEL", "").strip()
    if not model:
        pytest.skip("Set SKILLSPECTOR_SEMANTIC_EVAL_MODEL to run live semantic evaluations")

    state, helpers = _report_workflow_state(upload=upload, model=model)
    result = mcp_tool_poisoning._check_tp4(state)

    # A missing or partial assessment cannot establish that a helper is benign.
    assert result.record and result.record["ok"], result.record
    assert all(event["outcome"] == LedgerOutcome.COMPLETED for event in result.ledger)
    assert sorted(event["path"] for event in result.ledger) == sorted(h["path"] for h in helpers)
    assert [finding.evidence["code_path"] for finding in result.findings] == [
        h["path"] for h in helpers if h["expected_mismatch"]
    ]
