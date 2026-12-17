# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from types import SimpleNamespace

from skillspector.nodes.analyzers import mcp_tool_poisoning
from tests import test_mcp_tool_poisoning as helpers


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
    assert "UNTRUSTED WORKFLOW EXCERPT (unavailable) ===\n\n" in structured.prompts[0]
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
    assert "UNTRUSTED WORKFLOW EXCERPT (unavailable) ===\n\n" in structured.prompts[0]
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


def test_optional_context_cannot_overflow_tp4_on_a_larger_model(monkeypatch):
    from skillspector import llm_analyzer_base

    monkeypatch.setattr(mcp_tool_poisoning, "get_max_input_tokens", lambda _: 64000)
    monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda _: 64000)
    monkeypatch.setattr(
        llm_analyzer_base,
        "_input_token_counter",
        lambda _: (lambda text: len(text.encode("utf-8")), "utf8_bytes"),
    )
    monkeypatch.setattr(llm_analyzer_base, "_cli_max_input_bytes", lambda: None)
    monkeypatch.delenv("SKILLSPECTOR_OUTPUT_LANGUAGE", raising=False)
    code = "LABELS = '" + "x" * 26000 + "'\n"
    state = helpers.TestTP4FragmentWorkflowContext._state(code=code)
    state["file_cache"]["SKILL.md"] = "W" * 8000
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert outcome.record["ok"] is True
    assert len(structured.prompts) == 1
    prompt = structured.prompts[0]
    assert code in prompt
    serialized = prompt + llm_analyzer_base.structured_output_instructions(
        mcp_tool_poisoning._TP4AnalysisResult
    )
    assert len(serialized.encode("utf-8")) + llm_analyzer_base.REQUEST_FRAMING_TOKENS <= 32000
