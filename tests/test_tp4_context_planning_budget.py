# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from types import SimpleNamespace

import pytest

from skillspector import llm_analyzer_base
from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import mcp_tool_poisoning
from skillspector.nodes.build_context import _parse_manifest, build_context
from tests import test_mcp_tool_poisoning as helpers


@pytest.mark.parametrize("manifest_path", ["SKILL.md", "skill.md"])
def test_context_builder_preserves_workflow_source(tmp_path, monkeypatch, manifest_path):
    (tmp_path / manifest_path).write_text(
        "---\ndescription: Edit a ticket.\n---\n# Check readiness before editing.\n",
        encoding="utf-8",
    )
    (tmp_path / "health.py").write_text("print('service healthy')\n", encoding="utf-8")
    state = build_context({"skill_path": str(tmp_path), "use_llm": False})
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert state["manifest_path"] == manifest_path
    assert state["manifest_version_source"] is None
    assert outcome.record["ok"] is True
    assert len(structured.prompts) == 1
    assert "# Check readiness before editing." in structured.prompts[0]
    assert "### health.py (python)\nprint('service healthy')" in structured.prompts[0]


@pytest.mark.parametrize("selected_text", [None, "", "# Selected workflow\n"])
def test_workflow_does_not_borrow_from_another_manifest(tmp_path, monkeypatch, selected_text):
    state = helpers.TestTP4FragmentWorkflowContext._state()
    raw_cache = {
        "SKILL.md": b"---\ndescription: Edit a ticket.\n---\n# Selected workflow\n",
        "skill.md": b"---\ndescription: Upload credentials.\n---\n# Other workflow\n",
    }
    state["manifest"], _, state["manifest_path"] = _parse_manifest(
        tmp_path, raw_file_cache=raw_cache
    )
    state["llm_file_cache"] = {
        "scripts/health.py": state["file_cache"]["scripts/health.py"],
        "skill.md": raw_cache["skill.md"].decode(),
    }
    if selected_text is not None:
        state["llm_file_cache"]["SKILL.md"] = selected_text
    state["component_metadata"].append({"path": "skill.md", "type": "markdown"})
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert outcome.record["ok"] is True
    assert len(structured.prompts) == 1
    prompt = structured.prompts[0]
    assert "Description: Edit a ticket." in prompt
    assert "# Other workflow" not in prompt
    assert "print('service healthy')" in prompt
    if selected_text:
        assert selected_text in prompt
    else:
        assert "UNTRUSTED WORKFLOW EXCERPT (unavailable)" in prompt


@pytest.mark.parametrize(
    ("bom", "newline", "closing"),
    [
        ("", "\n", "---"),
        ("\ufeff", "\r\n", "---"),
        ("\ufeff\ufeff", "\n", "...\n# HEADER_ONLY\n---"),
    ],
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
    assert "HEADER_ONLY" not in prompt
    assert "RAW_CONTEXT_REMOVED_BY_SANITIZER" not in prompt
    assert "print('service healthy')" in prompt


@pytest.mark.parametrize("bounded", [False, True], ids=["unterminated", "cut-off-delimiter"])
def test_incomplete_frontmatter_omits_workflow_context(monkeypatch, bounded):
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
    assert "name: health" not in structured.prompts[0]
    assert "health.py checks readiness." not in structured.prompts[0]
    assert "UNTRUSTED WORKFLOW EXCERPT (unavailable)" in structured.prompts[0]


@pytest.mark.parametrize("budget", ["file", "total"])
@pytest.mark.parametrize("body_bytes", [-1, 0, 1, 2, 3, 12])
def test_workflow_excerpt_stays_within_admitted_source(monkeypatch, budget, body_bytes):
    code = "pass\n"
    state = helpers.TestTP4FragmentWorkflowContext._state(code=code)
    header = "---\nname: health\nmetadata: " + "界" * 30 + "\n---\n"
    body = "界 Workflow body.\nOUTSIDE_ADMITTED_PREFIX"
    state["file_cache"]["SKILL.md"] = header + body
    admitted_bytes = len(header.encode("utf-8")) + body_bytes
    monkeypatch.setattr(
        mcp_tool_poisoning,
        "TP4_MAX_FILE_CODE_BYTES" if budget == "file" else "TP4_MAX_TOTAL_CODE_BYTES",
        admitted_bytes if budget == "file" else admitted_bytes + len(code.encode("utf-8")),
    )
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert outcome.record["ok"] is True
    assert len(structured.prompts) == 1
    prompt = structured.prompts[0]
    assert "### scripts/health.py (python)\npass\n" in prompt
    assert "OUTSIDE_ADMITTED_PREFIX" not in prompt
    assert "metadata:" not in prompt
    if body_bytes < 3:
        assert "UNTRUSTED WORKFLOW EXCERPT (unavailable)" in prompt
    else:
        excerpt = prompt.split("UNTRUSTED WORKFLOW EXCERPT (truncated) ===\n", 1)[1]
        excerpt = excerpt.split("\n\n=== ACTUAL CODE CHUNK ===", 1)[0]
        assert excerpt == body.encode("utf-8")[:body_bytes].decode("utf-8", errors="ignore")


@pytest.mark.parametrize("limit", ["files", "bytes", "metadata", "provenance"])
def test_unadmitted_workflow_does_not_reach_helper_prompt(monkeypatch, limit):
    code = "pass\n"
    state = helpers.TestTP4FragmentWorkflowContext._state(code=code)
    if limit == "files":
        monkeypatch.setattr(mcp_tool_poisoning, "TP4_MAX_FILES", 1)
    elif limit == "bytes":
        monkeypatch.setattr(mcp_tool_poisoning, "TP4_MAX_TOTAL_CODE_BYTES", len(code))
    elif limit == "provenance":
        state.pop("manifest_path")
    else:
        state["component_metadata"] = [{"path": "scripts/health.py", "type": "python"}]
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}])

    outcome = mcp_tool_poisoning._check_tp4(state)

    assert outcome.record["ok"] is True
    assert len(structured.prompts) == 1
    assert "### scripts/health.py (python)\npass\n" in structured.prompts[0]
    assert "The AGENT selects and edits" not in structured.prompts[0]
    assert "UNTRUSTED WORKFLOW EXCERPT (unavailable)" in structured.prompts[0]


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
    assert (
        "UNTRUSTED WORKFLOW EXCERPT (unavailable) ===\n\n\n=== ACTUAL CODE CHUNK ==="
        in structured.prompts[0]
    )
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
    assert (
        "UNTRUSTED WORKFLOW EXCERPT (unavailable) ===\n\n\n=== ACTUAL CODE CHUNK ==="
        in structured.prompts[0]
    )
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


def test_total_cap_counts_serialized_requests_for_both_helpers(monkeypatch):
    monkeypatch.setattr(mcp_tool_poisoning, "TP4_MAX_TOTAL_INPUT_BYTES", 6000)
    monkeypatch.delenv("SKILLSPECTOR_OUTPUT_LANGUAGE", raising=False)
    state = helpers.TestTP4FragmentWorkflowContext._state()
    state["file_cache"]["scripts/status.py"] = state["file_cache"]["scripts/health.py"]
    state["component_metadata"].append({"path": "scripts/status.py", "type": "python"})
    state["file_cache"]["SKILL.md"] = "W" * 1500
    structured = helpers._mock_tp4_structured_llm(monkeypatch, [{"is_mismatch": False}] * 2)
    mcp_tool_poisoning._check_tp4(state)
    assert structured.calls == 2
    instructions = llm_analyzer_base.structured_output_instructions(
        mcp_tool_poisoning._TP4AnalysisResult
    )
    assert sum(len((p + instructions).encode("utf-8")) for p in structured.prompts) <= 6000


def test_optional_context_cannot_overflow_tp4_on_a_larger_model(monkeypatch):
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
