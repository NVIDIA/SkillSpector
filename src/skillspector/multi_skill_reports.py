# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Render one bounded recursive report from already collected scan results.

The context is a frozen container, not a deep-frozen copy of the scan state. Its
contents and the callbacks' inputs are read-only by contract; ownership and
cleanup of child results remain with the caller.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, cast

from skillspector.multi_skill import MultiSkillDetectionResult, SkillDirectory

if TYPE_CHECKING:
    from skillspector.cli import FormatChoice
    from skillspector.models import Finding


class RiskAssessment(Protocol):
    def __call__(
        self,
        max_score: int,
        *,
        execution_failed: bool,
        analysis_incomplete: bool,
        has_critical: bool = False,
    ) -> dict[str, object]: ...


@dataclass(frozen=True, slots=True)
class MultiSkillReportContext:
    """Aggregate values computed by the scan, including primary retention counts."""

    detection: MultiSkillDetectionResult
    processed_skills: list[SkillDirectory]
    results: list[dict[str, object]]
    primary_format: FormatChoice
    max_report_characters: int
    analysis_incomplete: bool
    aggregate_completeness: dict[str, object]
    aggregate_risk_assessment: dict[str, object]
    max_score: int
    execution_failed: bool
    has_critical: bool
    scanned_skill_count: int
    skills_omitted_total: int
    output_omitted_skill_count: int
    unscanned_skill_count: int
    omitted_symlink_entry_count: int
    retained_public_records: int
    retained_report_characters: int
    transitive_finding_count: int
    transitive_sources: set[str]


@dataclass(frozen=True, slots=True)
class MultiSkillReportCallbacks:
    """Existing CLI collaborators, resolved by the caller at invocation time."""

    render_report: Callable[[dict[str, object], FormatChoice], dict[str, object]]
    result_body: Callable[[dict[str, object]], str]
    recursive_json_payload: Callable[[dict[str, object]], dict[str, object] | None]
    multi_skill_sarif_report: Callable[
        [list[SkillDirectory], list[dict[str, object]], dict[str, object], dict[str, object]],
        dict[str, object],
    ]
    mark_recursive_output_limited: Callable[
        [dict[str, object]], tuple[dict[str, object], list[str]]
    ]
    multi_skill_risk_assessment: RiskAssessment
    multi_skill_text_summary: Callable[[dict[str, object], dict[str, object]], str]
    ensure_recursive_output_bound: Callable[[str], None]
    effective_findings: Callable[[Mapping[str, object]], list[Finding]]


def _render_multi_skill_report(
    context: MultiSkillReportContext,
    report_format: FormatChoice,
    callbacks: MultiSkillReportCallbacks,
) -> tuple[str, bool]:
    """Render one format and return its content and output-local incompleteness.

    The caller must use the same budget as the bound/limitation callbacks and
    retain the first call's incompleteness for primary-output exit decisions.
    """
    incomplete = context.analysis_incomplete
    completeness = context.aggregate_completeness
    risk = context.aggregate_risk_assessment
    report_results: list[dict[str, object]] = []
    report_characters = 0
    output_limited = False
    for result in context.results:
        report_result = (
            result
            if "error" in result or report_format == context.primary_format
            else {**result, **callbacks.render_report(result, report_format)}
        )
        if report_format != context.primary_format:
            report_characters += len(callbacks.result_body(report_result))
            if report_characters > context.max_report_characters:
                # Never parse or merge this format's over-budget child bodies.
                output_limited = True
                report_results.clear()
                break
        report_results.append(report_result)
    report_skills = [] if output_limited else context.processed_skills

    if report_format == "json":
        combined: dict[str, object] = {
            "multi_skill": True,
            "skill_count": len(context.detection.skills),
            "max_risk_score": context.max_score,
            "risk_severity": risk["severity"],
            "execution_successful": not context.execution_failed,
            "risk_recommendation": risk["recommendation"],
            "analysis_completeness": completeness,
            "skills_scanned": context.scanned_skill_count,
            "skills_omitted": context.skills_omitted_total,
            "skills_output_omitted": context.output_omitted_skill_count,
            "public_finding_records": context.retained_public_records,
            "report_characters": context.retained_report_characters,
            "transitive_finding_count": context.transitive_finding_count,
            "transitive_sources": sorted(context.transitive_sources),
            "skills": [],
        }
        combined_skills = cast(list[dict[str, object]], combined["skills"])
        for skill, result in zip(report_skills, report_results, strict=True):
            if "error" in result:
                combined_skills.append({"name": skill.name, "error": result["error"]})
            else:
                payload = callbacks.recursive_json_payload(result) or {}
                finding_count = len(callbacks.effective_findings(result))
                entry = {
                    "name": skill.name,
                    "path": skill.relative_path,
                    "risk_score": result.get("risk_score", 0),
                    "risk_severity": result.get("risk_severity", "LOW"),
                    "finding_count": finding_count,
                    "execution_successful": result.get("execution_successful", True),
                    "transitive_finding_count": result.get("transitive_finding_count", 0),
                    "transitive_sources": result.get("transitive_sources", []),
                }
                entry.update(payload)
                entry["name"] = skill.name
                entry["path"] = skill.relative_path
                entry["risk_score"] = result.get("risk_score", 0)
                entry["risk_severity"] = result.get("risk_severity", "LOW")
                entry["finding_count"] = finding_count
                entry["execution_successful"] = result.get("execution_successful", True)
                combined_skills.append(entry)
                entry["transitive_finding_count"] = result.get("transitive_finding_count", 0)
                entry["transitive_sources"] = result.get("transitive_sources", [])
        for count, reason in (
            (context.output_omitted_skill_count, "aggregate_output_limit"),
            (context.unscanned_skill_count, "aggregate_scan_limit"),
            (context.omitted_symlink_entry_count, "symlink_not_followed"),
        ):
            if count:
                combined_skills.append({"omitted": True, "omitted_count": count, "reason": reason})
        rendered = "" if output_limited else json.dumps(combined, indent=2)
        if output_limited or len(rendered) > context.max_report_characters:
            incomplete = True
            completeness, _ = callbacks.mark_recursive_output_limited(completeness)
            combined = {
                "multi_skill": True,
                "skill_count": len(context.detection.skills),
                "max_risk_score": context.max_score,
                "risk_severity": risk["severity"],
                "execution_successful": not context.execution_failed,
                "risk_recommendation": callbacks.multi_skill_risk_assessment(
                    context.max_score,
                    has_critical=context.has_critical,
                    execution_failed=context.execution_failed,
                    analysis_incomplete=True,
                )["recommendation"],
                "analysis_completeness": completeness,
                "skills_scanned": context.scanned_skill_count,
                "skills_omitted": context.unscanned_skill_count,
                "skills_output_omitted": context.scanned_skill_count,
                "public_finding_records": 0,
                "transitive_finding_count": context.transitive_finding_count,
                "transitive_sources": [],
                "skills": [
                    {
                        "omitted": True,
                        "omitted_count": context.scanned_skill_count,
                        "reason": "aggregate_output_limit",
                    }
                ],
            }
            rendered = json.dumps(combined, indent=2)
    elif report_format == "sarif":
        rendered = ""
        if not output_limited:
            merged = callbacks.multi_skill_sarif_report(
                report_skills, report_results, completeness, risk
            )
            rendered = json.dumps(merged, indent=2)
        if output_limited or len(rendered) > context.max_report_characters:
            incomplete = True
            completeness, _ = callbacks.mark_recursive_output_limited(completeness)
            risk = callbacks.multi_skill_risk_assessment(
                context.max_score,
                has_critical=context.has_critical,
                execution_failed=context.execution_failed,
                analysis_incomplete=True,
            )
            merged = callbacks.multi_skill_sarif_report([], [], completeness, risk)
            rendered = json.dumps(merged, indent=2)
    else:
        sections: list[str] = []
        for skill, result in zip(report_skills, report_results, strict=True):
            if "error" not in result:
                sections.append(f"--- {skill.relative_path} ---\n\n{callbacks.result_body(result)}")
        if incomplete or context.detection.excluded_root_paths:
            sections.append(callbacks.multi_skill_text_summary(completeness, risk))
        rendered = "\n\n".join(sections)
        if output_limited or len(rendered) > context.max_report_characters:
            incomplete = True
            completeness, _ = callbacks.mark_recursive_output_limited(completeness)
            risk = callbacks.multi_skill_risk_assessment(
                context.max_score,
                has_critical=context.has_critical,
                execution_failed=context.execution_failed,
                analysis_incomplete=True,
            )
            rendered = callbacks.multi_skill_text_summary(completeness, risk)
    callbacks.ensure_recursive_output_bound(rendered)
    return rendered, incomplete
