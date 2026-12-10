# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from types import SimpleNamespace

import pytest

from skillspector import llm_analyzer_base
from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import mcp_tool_poisoning
from tests import test_mcp_tool_poisoning as helpers


@pytest.mark.parametrize(
    ("bom", "newline", "closing"), [("", "\n", "---"), ("\ufeff", "\r\n", "...")]
)
def test_workflow_body_survives_large_frontmatter(monkeypatch, bom, newline, closing):
    state = helpers.TestTP4FragmentWorkflowContext._state()
    body = "# Workflow\nhealth.py only checks readiness before the agent edits the ticket.\n"
    header = f"{bom}---\nname: health\nmetadata: {'x' * 30000}\n{closing}\n"
    state["llm_file_cache"] = {
        **state["file_cache"],
        "SKILL.md": (header + body).replace("\n", newline),
    }
    state["file_cache"]["SKILL.md"] = "RAW_CONTEXT_REMOVED_BY_SANITIZER"
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert outcome.record["ok"] is True
    assert len(structured.prompts) == 1
    prompt = structured.prompts[0]
    assert body.replace("\n", newline) in prompt
    assert "metadata:" not in prompt
    assert "RAW_CONTEXT_REMOVED_BY_SANITIZER" not in prompt
    assert "print('service healthy')" in prompt


@pytest.mark.parametrize("bounded", [False, True], ids=["unterminated", "cut-off-delimiter"])
def test_incomplete_frontmatter_keeps_workflow_context(monkeypatch, bounded):
    state = helpers.TestTP4FragmentWorkflowContext._state()
    workflow = "---\nname: health\n---not-a-delimiter\nhealth.py checks readiness.\n"
    state["file_cache"]["SKILL.md"] = workflow
    if bounded:
        monkeypatch.setattr(
            mcp_tool_poisoning, "TP4_MAX_FILE_CODE_BYTES", len("---\nname: health\n---")
        )
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert outcome.record["ok"] is True
    assert workflow in structured.prompts[0]


@pytest.mark.parametrize("token_multiplier", [1, 2], ids=["byte-fallback", "configured-counter"])
def test_workflow_excerpt_respects_quarter_of_active_token_budget(monkeypatch, token_multiplier):
    def counter(text):
        return len(text.encode("utf-8")) * token_multiplier

    monkeypatch.setattr(mcp_tool_poisoning, "get_max_input_tokens", lambda _model: 100000)
    monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda _model: 100000)
    if token_multiplier != 1:
        monkeypatch.setattr(
            llm_analyzer_base, "_input_token_counter", lambda _model: (counter, "configured_test")
        )
    state = helpers.TestTP4FragmentWorkflowContext._state()
    state["file_cache"]["SKILL.md"] = "W" * 12000
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert outcome.record["ok"] is True
    assert len(structured.prompts) == 1
    excerpt = structured.prompts[0].split("=== UNTRUSTED WORKFLOW EXCERPT (", 1)[1]
    excerpt = excerpt.split(" ===\n", 1)[1].split("\n\n=== ACTUAL CODE CHUNK ===", 1)[0]
    assert excerpt.startswith("W")
    assert 0 < counter(excerpt) <= 8000


@pytest.mark.parametrize(
    ("line_count", "workflow"),
    [(120, ""), (30, "W" * 24000)],
    ids=["code-only", "with-workflow"],
)
def test_complete_requests_respect_tp4_limit_with_larger_model_window(
    monkeypatch, line_count, workflow
):
    monkeypatch.setattr(mcp_tool_poisoning, "get_max_input_tokens", lambda _model: 100000)
    monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda _model: 100000)
    monkeypatch.setenv("SKILLSPECTOR_OUTPUT_LANGUAGE", "French")
    code = "".join(f"value_{index} = '{'界' * 100}'\n" for index in range(line_count))
    state = helpers.TestTP4FragmentWorkflowContext._state(code=code)
    state["file_cache"]["SKILL.md"] = workflow
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}] * 8)

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert outcome.record["ok"] is True
    assert structured.prompts
    submitted = []
    for prompt in structured.prompts:
        serialized = prompt + llm_analyzer_base.structured_output_instructions(
            mcp_tool_poisoning._TP4AnalysisResult
        )
        assert len(serialized.encode("utf-8")) + llm_analyzer_base.REQUEST_FRAMING_TOKENS <= 32000
        assert "in French" in prompt
        submitted.append(
            prompt.split("### scripts/health.py (python)\n", 1)[1].split(
                mcp_tool_poisoning._TP4_PROMPT_SUFFIX, 1
            )[0]
        )
    assert "".join(submitted) == code
    assert all(event["outcome"] is LedgerOutcome.COMPLETED for event in outcome.ledger)


def test_optional_context_uses_at_most_two_serialized_probes(monkeypatch):
    state = helpers.TestTP4FragmentWorkflowContext._state()
    state["file_cache"]["SKILL.md"] = "W" * 6000
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])
    original = mcp_tool_poisoning._TP4Analyzer._prompt_fits_budget
    probes = []

    def only_base_fits(analyzer, prompt):
        if "UNTRUSTED WORKFLOW EXCERPT (unavailable)" not in prompt:
            probes.append(prompt)
            return False
        return original(analyzer, prompt)

    monkeypatch.setattr(mcp_tool_poisoning._TP4Analyzer, "_prompt_fits_budget", only_base_fits)
    outcome = mcp_tool_poisoning._check_tp4(state)

    assert len(probes) == 2
    assert structured.calls == 1
    assert "print('service healthy')" in structured.prompts[0]
    assert "omitted to preserve code coverage" in structured.prompts[0]
    assert outcome.record["ok"] is True


def test_optional_context_time_budget_leaves_planned_code_for_execution(monkeypatch):
    state = helpers.TestTP4FragmentWorkflowContext._state()
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])
    monkeypatch.setattr(mcp_tool_poisoning, "transitive_remaining_seconds", lambda _state: 1.0)
    times = iter([0.0, 0.1])
    monkeypatch.setattr(mcp_tool_poisoning, "time", SimpleNamespace(monotonic=lambda: next(times)))

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert structured.calls == 1
    assert "print('service healthy')" in structured.prompts[0]
    assert "omitted to preserve code coverage" in structured.prompts[0]
    assert outcome.record["ok"] is True


def test_long_workflow_retains_excerpt_under_byte_fallback(monkeypatch):
    from skillspector import llm_analyzer_base

    monkeypatch.setattr(mcp_tool_poisoning, "get_max_input_tokens", lambda _model: 6144)
    monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda _model: 6144)
    monkeypatch.setattr(
        llm_analyzer_base,
        "_input_token_counter",
        lambda _model: (lambda text: len(text.encode("utf-8")), "utf8_bytes"),
    )
    state = helpers.TestTP4FragmentWorkflowContext._state()
    state["file_cache"]["SKILL.md"] = "W" * (24 * 1024)
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert structured.calls == 1
    prompt = structured.prompts[0]
    assert "UNTRUSTED WORKFLOW EXCERPT (truncated)" in prompt
    assert "W" * 100 in prompt
    assert "print('service healthy')" in prompt
    serialized = prompt + llm_analyzer_base.structured_output_instructions(
        mcp_tool_poisoning._TP4AnalysisResult
    )
    assert len(serialized.encode("utf-8")) + llm_analyzer_base.REQUEST_FRAMING_TOKENS <= 6144
    assert outcome.record["ok"] is True
