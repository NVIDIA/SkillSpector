# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Standalone recursive renderer compatibility and work-budget tests."""

import json
from copy import deepcopy
from dataclasses import replace
from unittest.mock import Mock

import pytest

from skillspector import cli
from skillspector.multi_skill import MultiSkillDetectionResult, SkillDirectory
from skillspector.multi_skill_reports import (
    MultiSkillReportCallbacks,
    MultiSkillReportContext,
    _render_multi_skill_report,
)
from skillspector.sarif_models import SARIF_SCHEMA_URI


def body_for(name, fmt):
    if fmt == cli.FormatChoice.json:
        return json.dumps({"name": "wrong", "path": "wrong", "extra": name}, indent=2)
    if fmt == cli.FormatChoice.sarif:
        return json.dumps({"$schema": SARIF_SCHEMA_URI, "version": "2.1.0", "runs": []}, indent=2)
    return f"{fmt.value} body for {name}"


def child(skill, fmt):
    return {
        "skill_name": skill.name,
        "report_body": body_for(skill.name, fmt),
        "risk_score": 12,
        "risk_severity": "LOW",
        "execution_successful": True,
        "findings": [],
        "transitive_finding_count": 1,
        "transitive_sources": [f"{skill.name}-source"],
    }


def callbacks(render=None, parse=None, merge=None):
    return MultiSkillReportCallbacks(
        render_report=render
        or (lambda result, fmt: {"report_body": body_for(result["skill_name"], fmt)}),
        result_body=cli._result_body,
        recursive_json_payload=parse or cli._recursive_json_payload,
        multi_skill_sarif_report=merge or cli._multi_skill_sarif_report,
        mark_recursive_output_limited=cli._mark_recursive_output_limited,
        multi_skill_risk_assessment=cli._multi_skill_risk_assessment,
        multi_skill_text_summary=cli._multi_skill_text_summary,
        ensure_recursive_output_bound=cli._ensure_recursive_output_bound,
        effective_findings=cli.effective_findings,
    )


def make_context(tmp_path, primary=cli.FormatChoice.terminal, count=5, budget=50_000):
    skills = [SkillDirectory(tmp_path / str(i), f"skill-{i}", str(i)) for i in range(count)]
    results = [child(skill, primary) for skill in skills]
    completeness = cli._multi_skill_analysis_completeness(
        total_skills=count,
        complete_skills=count,
        partial_skills=0,
        failed_skills=0,
        omitted_skills=0,
        limitations=[],
    )
    return MultiSkillReportContext(
        detection=MultiSkillDetectionResult(is_multi_skill=True, skills=skills),
        processed_skills=skills,
        results=results,
        primary_format=primary,
        max_report_characters=budget,
        analysis_incomplete=False,
        aggregate_completeness=completeness,
        aggregate_risk_assessment=cli._multi_skill_risk_assessment(
            12, execution_failed=False, analysis_incomplete=False
        ),
        max_score=12,
        execution_failed=False,
        has_critical=False,
        scanned_skill_count=count,
        skills_omitted_total=0,
        output_omitted_skill_count=0,
        unscanned_skill_count=0,
        omitted_symlink_entry_count=0,
        retained_public_records=0,
        retained_report_characters=sum(len(cli._result_body(result)) for result in results),
        transitive_finding_count=count,
        transitive_sources={f"{s.name}-source" for s in skills},
    )


@pytest.mark.parametrize("alternative", list(cli.FormatChoice))
def test_output_local_fallback_and_early_stop(tmp_path, monkeypatch, alternative):
    # Keep one direct-module case per format. The CLI regression matrix covers
    # both output orders, exact child limits, and single-child overflow.
    child_size = 16_667
    budget = 50_000
    monkeypatch.setattr(cli, "_MULTI_SKILL_MAX_REPORT_CHARACTERS", budget)
    primary = (
        cli.FormatChoice.json if alternative != cli.FormatChoice.json else cli.FormatChoice.terminal
    )
    context = make_context(tmp_path, primary, budget=budget)
    original = deepcopy(context)
    render = Mock(
        side_effect=lambda result, fmt: (
            {"report_body": "x" * child_size}
            if fmt == alternative
            else {"report_body": body_for(result["skill_name"], fmt)}
        )
    )
    parse = Mock(wraps=cli._recursive_json_payload)
    merge = Mock(wraps=cli._multi_skill_sarif_report)
    cb = callbacks(render, parse, merge)
    first, first_incomplete = _render_multi_skill_report(context, primary, cb)
    assert not first_incomplete
    parse.reset_mock()
    merge.reset_mock()
    formats = [alternative, primary]
    rendered = {fmt: _render_multi_skill_report(context, fmt, cb) for fmt in formats}
    assert rendered[primary] == (first, False)
    assert rendered[alternative][1]
    assert "recursive serialized report character budget" in rendered[alternative][0]
    assert render.call_count == 3
    if alternative == cli.FormatChoice.json:
        parse.assert_not_called()
    if alternative == cli.FormatChoice.sarif:
        assert merge.call_args.args[:2] == ([], [])
    assert context == original


def test_exact_child_boundary_and_final_size_check(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_MULTI_SKILL_MAX_REPORT_CHARACTERS", 10_000)
    context = make_context(tmp_path, count=2, budget=10_000)
    render = Mock(return_value={"report_body": "é" * 5_000})
    cb = callbacks(render=render)
    content, incomplete = _render_multi_skill_report(context, cli.FormatChoice.markdown, cb)
    assert render.call_count == 2  # Exactly 10,000 characters is not an early overflow.
    assert incomplete  # Section headers exceed the final serialized bound.
    assert "recursive serialized report character budget" in content


def test_exact_final_text_boundary_passes(tmp_path, monkeypatch):
    context = make_context(tmp_path, count=1)
    prefix = "--- 0 ---\n\n"
    budget = 2_000
    monkeypatch.setattr(cli, "_MULTI_SKILL_MAX_REPORT_CHARACTERS", budget)
    context = replace(context, max_report_characters=budget)
    render = Mock(return_value={"report_body": "é" * (budget - len(prefix))})
    content, incomplete = _render_multi_skill_report(
        context, cli.FormatChoice.markdown, callbacks(render=render)
    )
    assert content == prefix + "é" * (budget - len(prefix))
    assert len(content) == budget
    assert not incomplete


def test_json_reports_errors_and_each_omission_reason(tmp_path):
    context = make_context(tmp_path, primary=cli.FormatChoice.json, count=3)
    context.detection.omitted_symlink_entries = 1
    completeness = cli._multi_skill_analysis_completeness(
        total_skills=4,
        complete_skills=1,
        partial_skills=0,
        failed_skills=1,
        omitted_skills=3,
        limitations=["output limit reached"],
    )
    context = replace(
        context,
        processed_skills=context.processed_skills[:1],
        results=[{"error": "child scan failed"}],
        scanned_skill_count=2,
        retained_report_characters=0,
        analysis_incomplete=True,
        execution_failed=True,
        aggregate_completeness=completeness,
        aggregate_risk_assessment=cli._multi_skill_risk_assessment(
            12,
            execution_failed=True,
            analysis_incomplete=True,
        ),
        skills_omitted_total=3,
        output_omitted_skill_count=1,
        unscanned_skill_count=1,
        omitted_symlink_entry_count=1,
    )
    content, incomplete = _render_multi_skill_report(context, cli.FormatChoice.json, callbacks())
    assert incomplete
    payload = json.loads(content)
    assert payload["execution_successful"] is False
    assert payload["skills_scanned"] == 2
    assert payload["skills_output_omitted"] == 1
    assert payload["skills_omitted"] == 3
    assert payload["skills"] == [
        {"name": "skill-0", "error": "child scan failed"},
        {"omitted": True, "omitted_count": 1, "reason": "aggregate_output_limit"},
        {"omitted": True, "omitted_count": 1, "reason": "aggregate_scan_limit"},
        {"omitted": True, "omitted_count": 1, "reason": "symlink_not_followed"},
    ]


def test_json_child_identity_and_verdict_override_embedded_payload(tmp_path):
    context = make_context(tmp_path, primary=cli.FormatChoice.json, count=1)
    # The payload deliberately disagrees with the authoritative scan result.
    context.results[0]["report_body"] = json.dumps(
        {
            "name": "wrong",
            "path": "wrong",
            "risk_score": 99,
            "finding_count": 99,
            "extra": "kept",
        }
    )
    content, incomplete = _render_multi_skill_report(context, cli.FormatChoice.json, callbacks())
    assert not incomplete
    entry = json.loads(content)["skills"][0]
    assert (entry["name"], entry["path"], entry["risk_score"], entry["finding_count"]) == (
        "skill-0",
        "0",
        12,
        0,
    )
    assert entry["extra"] == "kept"
