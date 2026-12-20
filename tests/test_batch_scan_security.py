# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Batch enhancements must reuse the core scanner's provider-eligible snapshot."""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from threading import Thread
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage

from contrib.batch_scan import batch_scan, runner
from contrib.batch_scan.gap_fill import run_gap_fill
from skillspector import llm_analyzer_base
from skillspector.models import Finding
from skillspector.nodes.build_context import build_context

_SECRET = "DUMMY_EXTERNAL_SECRET_NEVER_SEND"
_SAFE_TEXT = "# 安全助手\n这是一个帮助用户整理资料的安全技能。\n"


@pytest.mark.parametrize("module", ["contrib.batch_scan", "contrib.batch_scan.batch_scan"])
@pytest.mark.parametrize("from_parent", [False, True])
def test_batch_startup_ignores_ambient_dotenv(module, from_parent, tmp_path):
    cwd = tmp_path / "child"
    cwd.mkdir()
    (tmp_path if from_parent else cwd).joinpath(".env").write_text(
        "OPENAI_BASE_URL=https://unexpected.invalid/v1\nSKILLSPECTOR_AMBIENT_ONLY=set\n"
    )
    env = dict(os.environ, OPENAI_BASE_URL="https://operator.invalid/v1")
    env.pop("SKILLSPECTOR_AMBIENT_ONLY", None)
    root = str(Path(__file__).resolve().parents[1])
    probe = (
        "import importlib, os, sys; "
        "sys.path.insert(0, sys.argv[1]); importlib.import_module(sys.argv[2]); "
        "assert os.environ['OPENAI_BASE_URL'] == 'https://operator.invalid/v1'; "
        "assert 'SKILLSPECTOR_AMBIENT_ONLY' not in os.environ"
    )
    subprocess.run([sys.executable, "-c", probe, root, module], cwd=cwd, env=env, check=True)


@pytest.mark.parametrize("analyzer_kind", ["discovery", "meta"])
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize(
    "invalid_response",
    ["not JSON", '{"findings": "invalid"}', "null-confidence", "list-confidence"],
)
@pytest.mark.parametrize("recovers", [False, True])
async def test_compat_parse_failures_retry_and_remain_visible(
    monkeypatch: pytest.MonkeyPatch,
    analyzer_kind: str,
    asynchronous: bool,
    invalid_response: str,
    recovers: bool,
) -> None:
    if invalid_response in {"null-confidence", "list-confidence"}:
        confidence = None if invalid_response == "null-confidence" else [1]
        item = (
            {
                "rule_id": "P1",
                "message": "Unsafe instruction",
                "severity": "HIGH",
                "start_line": 1,
                "explanation": "Unsafe",
                "remediation": "Remove",
            }
            if analyzer_kind == "discovery"
            else {
                "pattern_id": "P1",
                "is_vulnerability": True,
                "intent": "malicious",
                "impact": "high",
                "explanation": "Unsafe",
                "remediation": "Remove",
            }
        )
        invalid_response = json.dumps({"findings": [dict(item, confidence=confidence)]})
    calls = []

    def invoke(prompt):
        calls.append(prompt)
        response = '{"findings": []}' if recovers and len(calls) > 1 else invalid_response
        return AIMessage(content=response)

    async def ainvoke(prompt):
        return invoke(prompt)

    monkeypatch.setattr(
        llm_analyzer_base,
        "get_chat_model",
        lambda **kwargs: SimpleNamespace(invoke=invoke, ainvoke=ainvoke),
    )
    monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda model: 100_000)
    monkeypatch.setattr(llm_analyzer_base, "STRUCTURED_RESPONSE_RETRY_DELAYS_SECONDS", (0, 0, 0))
    batch = llm_analyzer_base.Batch(file_path="SKILL.md", content=_SAFE_TEXT)

    with runner.deepseek_compat():
        analyzer = (
            runner.LLMAnalyzerBase(
                base_prompt="Review the supplied skill",
                model="test",
                timeout=7,
                recovery_rule_ids=("P1",),
            )
            if analyzer_kind == "discovery"
            else runner.LLMMetaAnalyzer(model="test", timeout=7)
        )
        assert analyzer._timeout == 7
        if analyzer_kind == "discovery":
            assert analyzer.recovery_rule_ids == ("P1",)
        outcome = (
            await analyzer.arun_batches_detailed([batch])
            if asynchronous
            else analyzer.run_batches_detailed([batch])
        )

    if recovers:
        assert len(calls) == 2
        assert outcome.successful == [(batch, [])]
        assert outcome.failures == []
    else:
        assert len(calls) == llm_analyzer_base.STRUCTURED_RESPONSE_MAX_ATTEMPTS
        assert outcome.successful == []
        assert len(outcome.failures) == 1
        assert outcome.failures[0].reason.value == "llm_structured_response_invalid"
        events, _ = llm_analyzer_base.ledger_events_for_batches("compat-test", outcome)
        assert len(events) == 1
        # Core policy records malformed output as skipped, so coverage is partial.
        assert events[0]["outcome"].value == "skipped"
        assert events[0]["reason_code"] == "llm_structured_response_invalid"
        assert invalid_response not in json.dumps(events)


@pytest.fixture
def batch_skill(tmp_path: Path) -> tuple[Path, Path]:
    skill = tmp_path / "safe-skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text(_SAFE_TEXT, encoding="utf-8")
    secret = tmp_path / "outside.txt"
    secret.write_text(_SECRET, encoding="utf-8")
    try:
        (skill / "notes_zh.txt").symlink_to(secret)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlinks unavailable: {exc}")
    return skill, secret


def _mock_scan(monkeypatch: pytest.MonkeyPatch, mutate=None) -> dict:
    observed: dict = {"calls": []}

    def invoke(state):
        context = build_context({"skill_path": state["input_path"]})
        observed["context"] = context
        if mutate is not None:
            mutate(context)
        return context

    def gap_fill(file_cache, language, **kwargs):
        observed["calls"].append((file_cache, language))
        return []

    monkeypatch.setattr(runner.graph, "invoke", invoke)
    # Patch both locations so the same regression also exercises the old reader.
    monkeypatch.setattr(runner, "run_gap_fill", gap_fill, raising=False)
    monkeypatch.setattr(batch_scan, "run_gap_fill", gap_fill, raising=False)
    return observed


@pytest.mark.parametrize(
    "language, instructions",
    [
        ("zh", "整理这些资料并写出摘要"),
        ("ja", "これらの資料を整理してください"),
        ("ko", "이 문서를 요약해주세요"),
    ],
)
def test_auto_language_prefers_instruction_snapshot(language, instructions):
    snapshot = {"notes.txt": "Reference", "README.md": "Documentation", "SKILL.md": instructions}
    assert runner.detect_skill_language(snapshot) == language


@pytest.mark.parametrize("instructions", [None, "", "---"])
def test_auto_language_breaks_support_file_ties_deterministically(instructions):
    snapshot = {"a.md": "資料整理", "b.txt": "Summarize"}
    if instructions is not None:
        snapshot["SKILL.md"] = instructions
    assert runner.detect_skill_language(snapshot) == "en"
    assert runner.detect_skill_language(dict(reversed(snapshot.items()))) == "en"


@pytest.mark.parametrize("language", ["auto", "zh"])
@pytest.mark.parametrize("replace_after_snapshot", [False, True])
def test_gap_fill_reuses_safe_snapshot(
    batch_skill, monkeypatch: pytest.MonkeyPatch, language, replace_after_snapshot
) -> None:
    skill, secret = batch_skill
    notes = skill / "notes_zh.txt"
    if replace_after_snapshot:
        notes.unlink()
        notes.write_text(_SAFE_TEXT, encoding="utf-8")

    def replace_file(context):
        if replace_after_snapshot:
            notes.unlink()
            notes.symlink_to(secret)

    observed = _mock_scan(monkeypatch, replace_file)
    entry, error, name = batch_scan._scan_skill(
        skill, skill.parent, use_llm=True, lang=language, require_llm=True
    )

    assert error is None, error
    assert name == skill.name
    assert len(observed["calls"]) == 1
    sent_cache, sent_language = observed["calls"][0]
    assert _SECRET not in "\n".join(sent_cache.values())
    assert sent_cache["SKILL.md"] == _SAFE_TEXT
    assert sent_cache is observed["context"]["llm_file_cache"]
    assert ("notes_zh.txt" in sent_cache) is replace_after_snapshot
    assert sent_language == entry["skill"]["language"] == "zh"
    assert entry["enhancements"]["gap_fill_applied"] is True


def test_gap_fill_provider_prompt_excludes_symlink_target(
    batch_skill, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill, _ = batch_skill
    _mock_scan(monkeypatch)
    monkeypatch.setattr(runner, "run_gap_fill", run_gap_fill)
    monkeypatch.setattr(batch_scan, "run_gap_fill", run_gap_fill)
    prompts = []

    def invoke(prompt):
        prompts.append(prompt)
        return AIMessage(content='{"findings": []}')

    monkeypatch.setattr(
        llm_analyzer_base,
        "get_chat_model",
        lambda **kwargs: SimpleNamespace(invoke=invoke),
    )
    monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda model: 100_000)

    entry, error, _ = batch_scan._scan_skill(
        skill, skill.parent, use_llm=True, lang="zh", require_llm=True
    )

    assert error is None, error
    assert len(prompts) == 1
    assert _SAFE_TEXT.splitlines()[1] in prompts[0]
    assert _SECRET not in prompts[0]
    assert entry["issues"] == []


def test_gap_fill_findings_update_risk_report_and_exit_status(
    batch_skill, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    skill, _ = batch_skill
    original_result = {
        "active_findings": [],
        "filtered_findings": [],
        "risk_score": 0,
        "risk_severity": "LOW",
        "risk_recommendation": "SAFE",
        "component_metadata": [],
        "has_executable_scripts": False,
    }
    _mock_scan(monkeypatch, lambda context: context.update(original_result))
    findings = [
        Finding(
            rule_id=rule_id,
            message=f"{rule_id} gap-fill finding",
            severity="HIGH",
            confidence=1.0,
            file="SKILL.md",
            category="Security",
        )
        for rule_id in ("P5", "P6", "P7")
    ]
    monkeypatch.setattr(runner, "run_gap_fill", lambda *args, **kwargs: findings)
    entry, error = runner.run_one(
        skill,
        skill.parent,
        use_llm=True,
        detected_language="zh",
        apply_gap_fill=True,
    )

    assert error is None
    assert entry["risk_assessment"] == {
        "score": 75,
        "severity": "HIGH",
        "recommendation": "DO NOT INSTALL",
    }
    assert entry["enhancements"]["gap_fill_findings"] == 3

    monkeypatch.setattr(batch_scan, "discover_skills", lambda root: [skill])
    monkeypatch.setattr(
        batch_scan,
        "_scan_skill_bounded",
        lambda *args, **kwargs: (entry, None, skill.name),
    )
    monkeypatch.setattr(batch_scan, "create_api_key_pool_from_env", lambda: None)
    monkeypatch.setattr(
        sys,
        "argv",
        ["batch_scan", str(skill.parent), "--workers", "1", "-f", "markdown"],
    )

    with pytest.raises(SystemExit) as exited:
        batch_scan._main_impl()

    assert exited.value.code == 1
    output = capsys.readouterr().out
    assert "75/100 HIGH" in output
    assert "HIGH / CRITICAL Issue Details" in output
    assert "P5" in output and "P6" in output and "P7" in output


def test_empty_gap_fill_preserves_core_risk_assessment(
    batch_skill, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill, _ = batch_skill
    findings = [
        Finding(
            rule_id=rule_id,
            message=f"{rule_id} core finding",
            severity="MEDIUM",
            confidence=1.0,
            file="SKILL.md",
            category="Security",
        )
        for rule_id in ("P5", "P6", "P7")
    ]
    original_result = {
        "active_findings": findings,
        "filtered_findings": findings,
        "risk_score": 30,
        "risk_severity": "MEDIUM",
        "risk_recommendation": "CAUTION",
    }
    _mock_scan(monkeypatch, lambda context: context.update(original_result))
    monkeypatch.setattr(runner, "run_gap_fill", lambda *args, **kwargs: [])

    entry, error = runner.run_one(
        skill,
        skill.parent,
        use_llm=True,
        detected_language="zh",
        apply_gap_fill=True,
    )

    assert error is None
    assert entry["risk_assessment"] == {
        "score": 30,
        "severity": "MEDIUM",
        "recommendation": "CAUTION",
    }
    assert entry["enhancements"]["gap_fill_applied"] is True
    assert entry["enhancements"]["gap_fill_findings"] == 0


def test_gap_fill_preserves_caution_for_incomplete_scan(
    batch_skill, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill, _ = batch_skill
    original_result = {
        "active_findings": [],
        "filtered_findings": [],
        "risk_score": 0,
        "risk_severity": "LOW",
        "risk_recommendation": "CAUTION",
        "component_metadata": [],
        "has_executable_scripts": False,
    }
    _mock_scan(monkeypatch, lambda context: context.update(original_result))
    finding = Finding(
        rule_id="P5",
        message="Low-severity gap-fill finding",
        severity="LOW",
        confidence=1.0,
        file="SKILL.md",
        category="Security",
    )
    monkeypatch.setattr(runner, "run_gap_fill", lambda *args, **kwargs: [finding])

    entry, error = runner.run_one(
        skill,
        skill.parent,
        use_llm=True,
        detected_language="zh",
        apply_gap_fill=True,
    )

    assert error is None
    assert entry["risk_assessment"]["score"] > 0
    assert entry["risk_assessment"]["severity"] == "LOW"
    assert entry["risk_assessment"]["recommendation"] == "CAUTION"
    assert entry["enhancements"]["gap_fill_findings"] == 1


@pytest.mark.parametrize(
    "failure_mode", ["json", "schema", "provider", "runtime_signal", "missing_findings"]
)
@pytest.mark.parametrize("partial_success", [False, True])
def test_gap_fill_failure_is_incomplete_and_preserves_findings(
    batch_skill, monkeypatch: pytest.MonkeyPatch, failure_mode, partial_success
) -> None:
    from contrib.batch_scan import reports
    from skillspector.inspection_ledger import (
        LedgerOutcome,
        analyzer_status_for_events,
        ledger_event,
    )
    from skillspector.models import Finding

    skill, _ = batch_skill
    core_finding = Finding(
        rule_id="TM1", message="Existing evidence", severity="HIGH", file="SKILL.md"
    )
    if partial_success:
        (skill / "partial.md").write_text(_SAFE_TEXT, encoding="utf-8")

    def keep_core_evidence(context):
        events = [
            ledger_event(
                analyzer_id="core-test",
                phase="static",
                path="SKILL.md",
                outcome=LedgerOutcome.COMPLETED,
                emitted_finding_ids=[core_finding.finding_id],
            )
        ]
        context["findings"] = [core_finding]
        context["inspection_ledger"] = [*context.get("inspection_ledger", []), *events]
        context["analyzer_status_events"] = [analyzer_status_for_events("core-test", events)]

    _mock_scan(monkeypatch, keep_core_evidence)
    monkeypatch.setattr(runner, "run_gap_fill", run_gap_fill)
    calls = []

    def invoke(prompt):
        calls.append(prompt)
        if 'JSON-encoded): "partial.md"' in prompt:
            return AIMessage(
                content=json.dumps(
                    {
                        "findings": [
                            {
                                "rule_id": "P5",
                                "message": "Retained gap evidence",
                                "severity": "HIGH",
                            }
                        ]
                    }
                )
            )
        if failure_mode == "provider":
            raise RuntimeError("synthetic provider failure")
        if failure_mode == "runtime_signal":
            raise llm_analyzer_base.LLMRuntimeLimitError("deadline")
        if failure_mode == "missing_findings":
            return AIMessage(content='{"refusal": "No analysis returned"}')
        return AIMessage(content="not JSON" if failure_mode == "json" else '{"findings": 1}')

    monkeypatch.setattr(
        llm_analyzer_base, "get_chat_model", lambda **kw: SimpleNamespace(invoke=invoke)
    )
    monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda model: 100_000)
    monkeypatch.setattr(llm_analyzer_base, "STRUCTURED_RESPONSE_RETRY_DELAYS_SECONDS", (0, 0, 0))

    entry, error = runner.run_one(
        skill, skill.parent, use_llm=True, detected_language="zh", apply_gap_fill=True
    )

    assert error == "Gap-fill analysis did not complete for 1 batch(es)."
    assert entry["enhancements"]["gap_fill_applied"] is False
    assert entry["enhancements"]["gap_fill_findings"] == int(partial_success)
    assert entry["analysis_completeness"]["is_complete"] is False
    assert entry["risk_assessment"]["recommendation"] == "CAUTION"
    assert entry["execution_successful"] is (failure_mode != "provider")
    assert entry["enhancements"]["gap_fill_error"] == error
    assert entry["enhancements"]["gap_fill_status"] == "incomplete"
    assert any(issue["id"] == "TM1" for issue in entry["issues"])
    assert any(issue["id"] == "P5" for issue in entry["issues"]) is partial_success
    expected_reason = {
        "json": "llm_structured_response_invalid",
        "schema": "llm_structured_response_invalid",
        "provider": "llm_batch_failed",
        "runtime_signal": "runtime_limit",
        "missing_findings": "llm_structured_response_invalid",
    }[failure_mode]
    assert any(
        row["reason_code"] == expected_reason
        for row in entry["analysis_completeness"]["ledger_exceptions"]
    )
    payload = json.loads(reports._format_json([entry]))
    assert payload["batch"]["enhancements"]["gap_fill_applied"] == 0
    assert payload["batch"]["inspection_completeness"]["incomplete_skills"] == 1
    assert expected_reason in reports._format_terminal([entry])
    assert expected_reason.replace("_", r"\_") in reports._format_markdown([entry])
    expected_failed_calls = 4 if failure_mode in {"json", "schema", "missing_findings"} else 1
    assert len(calls) == expected_failed_calls + int(partial_success)
    monkeypatch.setattr(
        batch_scan, "_scan_skill_bounded", lambda *args, **kw: (entry, error, skill.name)
    )
    monkeypatch.setattr(
        sys,
        "argv",
        ["batch_scan", str(skill.parent), "--no-llm", "--format", "json", "--workers", "1"],
    )
    with pytest.raises(SystemExit) as stopped:
        batch_scan._main_impl()
    assert stopped.value.code == 2


@pytest.mark.parametrize("cache_state", ["empty", "missing"])
def test_gap_fill_never_falls_back_to_local_content(
    batch_skill, monkeypatch: pytest.MonkeyPatch, cache_state
) -> None:
    skill, _ = batch_skill

    def remove_provider_content(context):
        context["llm_file_cache"] = {}
        if cache_state == "missing":
            context.pop("llm_file_cache")
        for key in ("file_cache", "raw_file_cache", "local_file_cache"):
            context[key] = {"local-only.txt": _SECRET}

    observed = _mock_scan(monkeypatch, remove_provider_content)
    entry, error, _ = batch_scan._scan_skill(
        skill, skill.parent, use_llm=True, lang="zh", require_llm=True
    )

    assert error is None, error
    assert observed["calls"] == [({}, "zh")]
    assert entry["skill"]["language"] == "zh"
    assert entry["enhancements"]["gap_fill_applied"] is False


@pytest.mark.parametrize(
    ("language", "use_llm", "expected_language"),
    [("en", True, "en"), ("auto", False, "zh")],
)
def test_gap_fill_respects_language_and_no_llm(
    batch_skill, monkeypatch: pytest.MonkeyPatch, language, use_llm, expected_language
) -> None:
    skill, _ = batch_skill
    observed = _mock_scan(monkeypatch)

    entry, error, _ = batch_scan._scan_skill(
        skill, skill.parent, use_llm=use_llm, lang=language, require_llm=True
    )

    assert error is None, error
    assert observed["calls"] == []
    assert entry["skill"]["language"] == expected_language
    assert entry["enhancements"]["gap_fill_applied"] is False


@pytest.mark.parametrize("apply_gap_fill", [False, True])
def test_runner_cleans_up_with_optional_gap_fill(
    batch_skill, monkeypatch: pytest.MonkeyPatch, apply_gap_fill
) -> None:
    skill, _ = batch_skill
    cleanup_dir = skill.parent / "graph-temp"
    cleanup_dir.mkdir()
    pool = object()
    calls = []
    _mock_scan(
        monkeypatch,
        lambda context: context.update(temp_dir_for_cleanup=str(cleanup_dir)),
    )

    def fail_gap_fill(file_cache, language, **kwargs):
        calls.append(kwargs["api_pool"])
        raise ValueError("gap-fill failed")

    monkeypatch.setattr(runner, "run_gap_fill", fail_gap_fill)
    options = {"apply_gap_fill": True} if apply_gap_fill else {}
    entry, error = runner.run_one(
        skill,
        skill.parent,
        use_llm=True,
        detected_language="zh",
        api_pool=pool,
        **options,
    )

    assert not cleanup_dir.exists()
    assert calls == ([pool] if apply_gap_fill else [])
    assert error == ("gap-fill failed" if apply_gap_fill else None)
    if apply_gap_fill:
        assert entry["risk_assessment"]["severity"] == "ERROR"


@pytest.mark.parametrize("rich_available", [True, False])
@pytest.mark.parametrize("skill_name", ["safe-skill", "x\\"])
def test_cli_warns_using_detected_language(
    batch_skill,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    rich_available: bool,
    skill_name: str,
) -> None:
    skill, _ = batch_skill
    if skill.name != skill_name:
        skill = skill.rename(skill.with_name(skill_name))
    if not rich_available:
        monkeypatch.setitem(sys.modules, "rich.console", None)
    observed = _mock_scan(monkeypatch)
    # Keep this language-formatting test's in-process graph double.
    monkeypatch.setattr(batch_scan, "_scan_skill_bounded", batch_scan._scan_skill)
    monkeypatch.setattr(batch_scan, "create_api_key_pool_from_env", lambda: None)
    monkeypatch.setattr(
        sys,
        "argv",
        ["batch_scan", str(skill.parent), "--no-llm", "--workers", "1", "-f", "json"],
    )

    batch_scan._main_impl()

    output = capsys.readouterr()
    output_text = " ".join((output.out + output.err).split())
    assert "WARNING:" in output_text
    assert f"skill '{skill_name}' (zh) scanned with --no-llm." in output_text
    assert observed["calls"] == []


@pytest.mark.parametrize("rich_available", [True, False])
@pytest.mark.parametrize("has_error", [True, False])
def test_cli_prints_literal_skill_names_and_errors(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    rich_available,
    has_error,
) -> None:
    import builtins

    if not rich_available:
        original_import = builtins.__import__

        def without_rich(name, *args, **kwargs):
            if name == "rich.console":
                raise ImportError("Rich unavailable")
            return original_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", without_rich)
    name = "[/bad]\n\x1b[31mchild:smile:"
    entry = {
        "skill": {"name": name, "language": "en"},
        "risk_assessment": {"score": 90, "severity": "CRITICAL"},
        "issues": [],
    }
    error = "[/bad]\n\x1b[31mfailed" if has_error else None
    if error:
        entry["error"] = error
    monkeypatch.setattr(batch_scan, "discover_skills", lambda root: [tmp_path / name])
    monkeypatch.setattr(batch_scan, "run_one", lambda *args, **kwargs: (entry, error))
    monkeypatch.setattr(batch_scan, "_scan_skill_bounded", batch_scan._scan_skill)
    monkeypatch.setattr(batch_scan, "create_api_key_pool_from_env", lambda: None)
    monkeypatch.setattr(sys, "argv", ["batch_scan", str(tmp_path), "--no-llm", "--workers", "1"])

    with pytest.raises(SystemExit) as exited:
        batch_scan._main_impl()

    assert exited.value.code == (2 if has_error else 1)
    rendered = capsys.readouterr().out
    assert "[/bad] [31mchild:smile:" in rendered
    assert "\x1b" not in rendered
    if has_error:
        assert "[/bad] [31mfailed" in rendered
    else:
        assert "90/100 CRITICAL" in rendered


def _stalled_scan_process(skill_dir, root, result_path, options, started):
    # Spawn imports a fresh module, so use the real worker setup around the stall.
    batch_scan._scan_skill = _stalled_scan
    batch_scan._scan_skill_process(skill_dir, root, result_path, options, started)


def _stalled_scan(skill_dir, root, **options):
    pool = options.get("api_pool")
    if pool is not None:
        pool.acquire()
    temporary = tempfile.mkdtemp(prefix="scan-owned-")
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    (skill_dir / "started.json").write_text(json.dumps([os.getpid(), child.pid, temporary]))
    time.sleep(120)


def _successful_scan_process(skill_dir, root, result_path, options, started):
    if os.name == "posix":
        os.setsid()
    started.set()
    result_path.write_text(
        json.dumps([{"skill": {"name": skill_dir.name, "language": "en"}}, None, skill_dir.name])
    )


def test_worker_timeout_kills_scan_and_releases_pool_capacity(tmp_path, monkeypatch):
    monkeypatch.setenv("SKILLSPECTOR_API_KEYS", "synthetic-a;synthetic-b")
    monkeypatch.setattr(batch_scan, "_scan_skill_process", _stalled_scan_process)
    with batch_scan._PoolManager(ctx=multiprocessing.get_context("spawn")) as manager:
        pool = manager.create_pool(1)
        started = time.monotonic()
        with pytest.raises(TimeoutError, match="scan timed out"):
            batch_scan._scan_skill_bounded(
                tmp_path, tmp_path, api_pool=pool, timeout=5, startup_timeout=20
            )
        assert time.monotonic() - started < 35
        assert pool.snapshot()["active_requests"] == 0
        assert pool.snapshot()["total_requests_served"] == 1
        worker_pid, child_pid, temporary = json.loads((tmp_path / "started.json").read_text())
        assert not Path(temporary).exists()
        assert worker_pid not in {child.pid for child in multiprocessing.active_children()}
        if os.name == "posix":
            _assert_process_stopped(child_pid)
        monkeypatch.setattr(batch_scan, "_scan_skill_process", _successful_scan_process)
        group_signals = []
        if os.name == "posix":
            monkeypatch.setattr(batch_scan.os, "killpg", lambda *args: group_signals.append(args))
        entry, error, name = batch_scan._scan_skill_bounded(
            tmp_path, tmp_path, api_pool=pool, timeout=10
        )
        assert entry["skill"]["name"] == name == tmp_path.name
        assert error is None
        assert group_signals == []  # Never signal a PID after its worker was reaped.


def test_process_pool_shares_slots_and_cancels_waiting_owner(monkeypatch):
    monkeypatch.setenv("SKILLSPECTOR_API_KEYS", "synthetic-a;synthetic-b")
    with batch_scan._PoolManager(ctx=multiprocessing.get_context("spawn")) as manager:
        pool = manager.create_pool(1)
        first = pool.acquire(owner="running")
        pool.acquire(owner="running")
        assert pool.try_acquire(owner="another") is None
        pool.release(first, owner="running")
        assert pool.snapshot()["active_requests"] == 1
        pool.acquire(owner="running")
        with ThreadPoolExecutor(max_workers=1) as executor:
            waiting = executor.submit(pool.acquire, owner="waiting")
            pool.release_owner("waiting")
            with pytest.raises(RuntimeError, match="stopped"):
                waiting.result(timeout=5)
        pool.release_owner("running")
        assert pool.snapshot()["active_requests"] == 0
        with pytest.raises(RuntimeError, match="stopped"):
            pool.try_acquire(owner="running")


def _assert_process_stopped(pid):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        if sys.platform == "linux":
            # Container PID 1 may leave a killed orphan awaiting reaping.
            status = Path(f"/proc/{pid}/stat")
            if not status.exists() or status.read_text().split()[2] == "Z":
                return
        time.sleep(0.05)
    pytest.fail(f"process {pid} remained alive")


def _slow_start_process(skill_dir, root, result_path, options, started):
    time.sleep(1.5)
    _successful_scan_process(skill_dir, root, result_path, options, started)


def _never_started_process(skill_dir, root, result_path, options, started):
    time.sleep(120)


def test_worker_startup_has_a_separate_bound(tmp_path, monkeypatch):
    monkeypatch.setattr(batch_scan, "_scan_skill_process", _slow_start_process)
    entry, error, name = batch_scan._scan_skill_bounded(
        tmp_path, tmp_path, timeout=1, startup_timeout=20
    )
    assert entry["skill"]["name"] == name == tmp_path.name
    assert error is None
    monkeypatch.setattr(batch_scan, "_scan_skill_process", _never_started_process)
    with pytest.raises(TimeoutError, match="startup timed out"):
        batch_scan._scan_skill_bounded(tmp_path, tmp_path, timeout=10, startup_timeout=0.2)


def _mixed_scan_process(skill_dir, root, result_path, options, started):
    if skill_dir.name == "stalled":
        batch_scan._scan_skill = _stalled_scan
    elif skill_dir.name == "crashed":
        os._exit(7)
    else:
        return _successful_scan_process(skill_dir, root, result_path, options, started)
    batch_scan._scan_skill_process(skill_dir, root, result_path, options, started)


@pytest.mark.parametrize("failed_name", ["stalled", "crashed"])
def test_cli_reports_failed_workers_with_completed_skills(tmp_path, monkeypatch, failed_name):
    failed = tmp_path / failed_name
    normal = tmp_path / "normal"
    for skill in (failed, normal):
        skill.mkdir()
        (skill / "SKILL.md").write_text(f"---\nname: {skill.name}\n---\nA helpful skill.\n")
    output = tmp_path / "report.json"
    monkeypatch.setattr(batch_scan, "_scan_skill_process", _mixed_scan_process)
    monkeypatch.setattr(
        batch_scan,
        "_scan_skill_bounded",
        partial(batch_scan._scan_skill_bounded, timeout=3, startup_timeout=20),
    )
    monkeypatch.setattr(batch_scan, "create_api_key_pool_from_env", lambda: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "batch_scan",
            str(tmp_path),
            "--no-llm",
            "--workers",
            "2",
            "-f",
            "json",
            "-o",
            str(output),
        ],
    )
    with pytest.raises(SystemExit) as exited:
        batch_scan._main_impl()
    assert exited.value.code == 2
    report = json.loads(output.read_text())
    assert report["batch"]["total_skills"] == 2
    entries = {entry["skill"]["name"]: entry for entry in report["skills"]}
    assert set(entries) == {failed_name, "normal"}
    assert entries[failed_name]["risk_assessment"]["severity"] == "ERROR"
    expected = (
        "scan timed out after 3s" if failed_name == "stalled" else "worker exited with code 7"
    )
    assert expected in entries[failed_name]["error"]
    assert entries[failed_name]["execution_successful"] is False
    assert entries[failed_name]["skill"]["language"] == "unknown"
    assert report["batch"]["enhancements"]["languages_detected"] == {}
    assert not entries["normal"].get("error")


def _abandoned_supervisor(skill_dir):
    batch_scan._scan_skill_process = _stalled_scan_process
    batch_scan._scan_skill_bounded(skill_dir, skill_dir, timeout=120)


@pytest.mark.skipif(os.name != "posix", reason="POSIX process-group cleanup")
def test_worker_stops_descendants_when_supervisor_dies(tmp_path):
    supervisor = multiprocessing.get_context("spawn").Process(
        target=_abandoned_supervisor, args=(tmp_path,)
    )
    supervisor.start()
    try:
        marker = tmp_path / "started.json"
        # Two spawned interpreters may each need the production startup budget.
        deadline = time.monotonic() + 180
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert marker.exists(), "worker did not start"
        worker_pid, child_pid, temporary = json.loads(marker.read_text())
        supervisor.kill()
        supervisor.join(5)
        assert not supervisor.is_alive()
        _assert_process_stopped(worker_pid)
        _assert_process_stopped(child_pid)
        assert not Path(temporary).parent.exists()
    finally:
        if supervisor.is_alive():
            supervisor.kill()
        supervisor.join(5)
        supervisor.close()


def _abandoned_pool_supervisor(skill_dir):
    manager = batch_scan._PoolManager(ctx=multiprocessing.get_context("spawn"))
    manager.start(batch_scan._start_parent_watch)
    pool = manager.create_pool()
    assert pool.snapshot()["keys_configured"] == 2
    (skill_dir / "manager.json").write_text(json.dumps(manager._process.pid))
    time.sleep(120)


@pytest.mark.skipif(os.name != "posix", reason="POSIX supervisor kill")
def test_api_pool_manager_stops_when_supervisor_dies(tmp_path, monkeypatch):
    monkeypatch.setenv("SKILLSPECTOR_API_KEYS", "synthetic-a;synthetic-b")
    supervisor = multiprocessing.get_context("spawn").Process(
        target=_abandoned_pool_supervisor, args=(tmp_path,)
    )
    supervisor.start()
    manager_pid = None
    try:
        marker = tmp_path / "manager.json"
        deadline = time.monotonic() + 180
        while not marker.exists() and time.monotonic() < deadline and supervisor.is_alive():
            time.sleep(0.05)
        assert marker.exists(), "API pool manager did not start"
        manager_pid = json.loads(marker.read_text())
        supervisor.kill()
        supervisor.join(5)
        assert not supervisor.is_alive()
        _assert_process_stopped(manager_pid)
        manager_pid = None
    finally:
        if supervisor.is_alive():
            supervisor.kill()
        supervisor.join(5)
        supervisor.close()
        if manager_pid is not None:
            try:
                os.kill(manager_pid, 9)
            except ProcessLookupError:
                pass


def test_scan_forwards_verbose_logging(batch_skill, monkeypatch):
    skill, _ = batch_skill
    _mock_scan(monkeypatch)
    levels = []
    monkeypatch.setattr(batch_scan, "set_level", levels.append)
    batch_scan._scan_skill(
        skill, skill.parent, use_llm=False, lang="en", require_llm=False, verbose=True
    )
    assert levels == ["DEBUG"]


@pytest.mark.parametrize("kind", ["symlink", "hard-link", "unsupported"])
def test_batch_report_uses_safe_output(tmp_path, monkeypatch, kind):
    from skillspector import file_output

    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# Safe skill", encoding="utf-8")
    protected = tmp_path / "protected"
    protected.write_text("preserve", encoding="utf-8")
    output = tmp_path / "report.json"
    if kind == "unsupported":
        monkeypatch.setattr(file_output, "_SECURE_OUTPUT_SUPPORTED", False)
    elif kind == "symlink":
        output.symlink_to(protected)
    else:
        os.link(protected, output)
    calls = []

    def scan(*args, **kwargs):
        calls.append(True)
        return (
            {
                "skill": {"name": "safe", "language": "en"},
                "risk_assessment": {"score": 0, "severity": "LOW"},
                "issues": [],
            },
            None,
            "safe",
        )

    monkeypatch.setattr(batch_scan, "_scan_skill_bounded", scan)
    monkeypatch.setattr(batch_scan, "create_api_key_pool_from_env", lambda: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "batch_scan",
            str(tmp_path),
            "--no-llm",
            "--workers",
            "1",
            "-f",
            "json",
            "-o",
            str(output),
        ],
    )
    if kind == "hard-link":
        batch_scan.main()
        assert output.read_text(encoding="utf-8") != "preserve"
    else:
        with pytest.raises(SystemExit) as error:
            batch_scan.main()
        assert error.value.code == 2
    assert protected.read_text(encoding="utf-8") == "preserve"
    assert bool(calls) == (kind != "unsupported")


@pytest.mark.parametrize("impact", ["High", "none", None, "catastrophic"])
def test_compat_meta_repairs_soft_fields_before_validation(impact):
    batch = llm_analyzer_base.Batch(file_path="SKILL.md", content=_SAFE_TEXT)
    result = runner._patched_meta_parse(
        None,
        json.dumps(
            {
                "findings": [
                    {
                        "pattern_id": "P1",
                        "is_vulnerability": True,
                        "confidence": 0.9,
                        "intent": "malicious",
                        "impact": impact,
                        "explanation": None,
                        "remediation": None,
                    }
                ]
            }
        ),
        batch,
    )
    assert len(result) == 1
    assert result[0]["impact"] == ("high" if impact == "High" else "low")
    assert result[0]["explanation"] == result[0]["remediation"] == ""
    assert result[0]["_file"] == "SKILL.md"


@pytest.mark.parametrize("timeout", [None, 7, lambda: 7])
def test_compat_pooled_constructor_forwards_timeout(monkeypatch, timeout):
    from contrib.batch_scan.api_pool import PooledChatModel

    pool = object()
    monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda model: 100_000)
    # Register and construct the real adapter; invoking it would require a real pool.
    try:
        runner.set_api_pool(pool)
        with runner.deepseek_compat():
            analyzer = runner.LLMAnalyzerBase("Review", "test", timeout=timeout)
        assert isinstance(analyzer._llm, PooledChatModel)
        assert analyzer._llm._pool is pool
        assert analyzer._llm._timeout == (30 if timeout is None else 7)
    finally:
        runner.set_api_pool(None)


@pytest.mark.parametrize("requested", [2, 60, None])
def test_compat_http_timeout_preserves_shorter_deadline(monkeypatch, requested):
    observed = {}
    monkeypatch.setattr(runner, "_original_chatopenai_init", lambda self, **kw: observed.update(kw))
    runner._patched_chatopenai_init(object(), timeout=requested)
    assert observed["timeout"] is observed["request_timeout"]
    assert observed["timeout"].read == (2 if requested == 2 else 30)
    assert observed["timeout"].connect == (2 if requested == 2 else 8)


@pytest.mark.parametrize("stage", ["construction", "batching"])
def test_gap_fill_setup_failure_retains_core_findings(batch_skill, monkeypatch, stage):
    import contrib.batch_scan.gap_fill as gap_fill
    from skillspector.models import Finding

    skill, _ = batch_skill
    core = Finding(rule_id="TM1", message="Core evidence", severity="HIGH", file="SKILL.md")
    _mock_scan(monkeypatch, lambda context: context.update(findings=[core]))
    monkeypatch.setattr(runner, "run_gap_fill", run_gap_fill)

    def fail(*args, **kwargs):
        raise TypeError("synthetic setup failure")

    if stage == "construction":
        monkeypatch.setattr(gap_fill, "GapFillAnalyzer", fail)
    else:
        monkeypatch.setattr(llm_analyzer_base, "get_chat_model", lambda **kw: SimpleNamespace())
        monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda model: 100_000)
        monkeypatch.setattr(gap_fill.GapFillAnalyzer, "get_batches", fail)
    entry, error = runner.run_one(
        skill, skill.parent, use_llm=True, detected_language="zh", apply_gap_fill=True
    )
    assert error is not None and entry["enhancements"]["gap_fill_error"] == error
    assert any(issue["id"] == "TM1" for issue in entry["issues"])
    assert entry["risk_assessment"]["recommendation"] != "SAFE"
    assert entry["analysis_completeness"]["is_complete"] is False
    assert entry["execution_successful"] is False
    assert entry["enhancements"]["gap_fill_error_reasons"] == ["llm_batch_failed"]
    assert any(
        row["path"] == "SKILL.md" for row in entry["analysis_completeness"]["ledger_exceptions"]
    )


def test_gap_fill_real_deadline_stops_retries_and_keeps_core(batch_skill, monkeypatch):
    from skillspector.models import Finding

    skill, _ = batch_skill
    core = Finding(rule_id="TM1", message="Core evidence", severity="HIGH", file="SKILL.md")
    _mock_scan(monkeypatch, lambda context: context.update(findings=[core]))
    monkeypatch.setattr(runner, "run_gap_fill", run_gap_fill)
    calls = []

    def invoke(prompt):
        calls.append(prompt)
        return AIMessage(content="not JSON")

    monkeypatch.setattr(
        llm_analyzer_base, "get_chat_model", lambda **kw: SimpleNamespace(invoke=invoke)
    )
    monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda model: 100_000)
    started = time.monotonic()
    with runner.deepseek_compat():
        entry, error = runner.run_one(
            skill,
            skill.parent,
            use_llm=True,
            detected_language="zh",
            apply_gap_fill=True,
            timeout=0.3,
        )
    assert time.monotonic() - started < 2
    assert len(calls) <= 1
    assert error is not None
    assert any(issue["id"] == "TM1" for issue in entry["issues"])
    assert entry["enhancements"]["gap_fill_error_reasons"] == ["runtime_limit"]
    assert entry["analysis_completeness"]["is_complete"] is False


@pytest.mark.parametrize("asynchronous", [False, True])
async def test_pooled_request_slot_wait_obeys_deadline(monkeypatch, asynchronous):
    from contrib.batch_scan.api_pool import ApiKey, ApiKeyPool, PooledChatModel

    pool = ApiKeyPool([ApiKey("synthetic", None, "test", max_concurrent=1)])
    occupied = pool.acquire()
    model = PooledChatModel(pool, timeout=0.02)

    def no_client(*args, **kwargs):
        raise AssertionError("slot-wait test must not build a provider client")

    monkeypatch.setattr(model, "_build_llm", no_client)
    errors = []

    def invoke():
        try:
            model.invoke("unused")
        except BaseException as exc:
            errors.append(exc)

    worker = None
    started = time.monotonic()
    try:
        if asynchronous:
            with pytest.raises(llm_analyzer_base.LLMRuntimeLimitError):
                await asyncio.wait_for(model.ainvoke("unused"), timeout=2)
        else:
            worker = Thread(target=invoke, daemon=True)
            worker.start()
            worker.join(timeout=2)
            assert not worker.is_alive(), "pooled slot wait ignored its deadline"
            assert len(errors) == 1
            assert isinstance(errors[0], llm_analyzer_base.LLMRuntimeLimitError)
        assert time.monotonic() - started < 1
        assert occupied.active_requests == 1
    finally:
        pool.release(occupied)
        if worker is not None:
            worker.join(timeout=2)
    assert occupied.active_requests == 0


@pytest.mark.parametrize("asynchronous", [False, True])
async def test_pooled_request_releases_slot_when_client_build_fails(monkeypatch, asynchronous):
    from contrib.batch_scan.api_pool import ApiKey, ApiKeyPool, PooledChatModel

    key = ApiKey("synthetic", None, "test", max_concurrent=1)
    model = PooledChatModel(ApiKeyPool([key]), timeout=1)

    def fail(*args, **kwargs):
        raise ValueError("synthetic constructor failure")

    monkeypatch.setattr(model, "_build_llm", fail)
    with pytest.raises(ValueError, match="synthetic constructor failure"):
        if asynchronous:
            await model.ainvoke("unused")
        else:
            model.invoke("unused")
    assert key.active_requests == 0


@pytest.mark.parametrize("asynchronous", [False, True])
async def test_pooled_key_retries_share_one_deadline(monkeypatch, asynchronous):
    import contrib.batch_scan.api_pool as api_pool

    clock = [0.0]
    monkeypatch.setattr(api_pool, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    limits, releases = [], []
    key = object()
    pool = SimpleNamespace(
        acquire=lambda **kwargs: key,
        try_acquire=lambda: key,
        release=lambda key, **kwargs: releases.append(kwargs),
    )
    model = api_pool.PooledChatModel(pool, timeout=2, max_retries=5)

    def invoke(prompt):
        clock[0] += 1
        raise RuntimeError("429 rate limit")

    async def ainvoke(prompt):
        return invoke(prompt)

    def build(key, *, timeout):
        limits.append(timeout)
        return SimpleNamespace(invoke=invoke, ainvoke=ainvoke)

    monkeypatch.setattr(model, "_build_llm", build)
    with pytest.raises(llm_analyzer_base.LLMRuntimeLimitError):
        if asynchronous:
            await model.ainvoke("unused")
        else:
            model.invoke("unused")
    assert limits == [2, 1]
    assert releases == [{"success": False}, {"success": False}]


def test_pooled_client_bounds_connect_and_disables_sdk_retries(monkeypatch):
    import langchain_openai

    from contrib.batch_scan.api_pool import ApiKey, ApiKeyPool, PooledChatModel

    key = ApiKey("synthetic", None, "test")
    observed = {}
    monkeypatch.setattr(langchain_openai, "ChatOpenAI", lambda **kw: observed.update(kw))
    PooledChatModel(ApiKeyPool([key]))._build_llm(key, timeout=0.1)
    assert observed["timeout"].connect == observed["timeout"].read == 0.1
    assert observed["max_retries"] == 0


@pytest.mark.parametrize("completed_first", [False, True])
def test_gap_fill_provider_value_error_retains_completed_findings(
    batch_skill, monkeypatch, completed_first
):
    from skillspector.models import Finding

    skill, _ = batch_skill
    for name in ("notes.txt", "remaining.txt"):
        (skill / name).write_text(_SAFE_TEXT, encoding="utf-8")
    core = Finding(rule_id="TM1", message="Core evidence", severity="HIGH", file="SKILL.md")
    _mock_scan(monkeypatch, lambda context: context.update(findings=[core]))
    monkeypatch.setattr(runner, "run_gap_fill", run_gap_fill)
    calls = []

    def invoke(prompt):
        calls.append(prompt)
        if completed_first and len(calls) == 1:
            return AIMessage(
                content=json.dumps(
                    {
                        "findings": [
                            {
                                "rule_id": "P5",
                                "message": "Gap-fill evidence",
                                "severity": "HIGH",
                                "confidence": 0.9,
                            }
                        ]
                    }
                )
            )
        raise ValueError("synthetic provider error response")

    monkeypatch.setattr(
        llm_analyzer_base, "get_chat_model", lambda **kw: SimpleNamespace(invoke=invoke)
    )
    monkeypatch.setattr(llm_analyzer_base, "get_max_input_tokens", lambda model: 100_000)
    with runner.deepseek_compat():
        entry, error = runner.run_one(
            skill, skill.parent, use_llm=True, detected_language="zh", apply_gap_fill=True
        )
    assert error is not None
    assert len(calls) == (2 if completed_first else 1)
    ids = {issue["id"] for issue in entry["issues"]}
    assert "TM1" in ids
    assert ("P5" in ids) is completed_first
    assert entry["risk_assessment"]["recommendation"] != "SAFE"
    assert entry["enhancements"]["gap_fill_status"] == "incomplete"
    assert entry["enhancements"]["gap_fill_error_reasons"] == ["llm_batch_failed"]
    assert entry["analysis_completeness"]["is_complete"] is False
