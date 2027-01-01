# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Batch report formatters — terminal (Rich), JSON, and Markdown.

All three formatters accept the same ``list[dict]`` result list and
produce a string.  The entry shape is defined by
:func:`~contrib.batch_scan.runner.entry_from_result`.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime
from io import StringIO

from skillspector import __version__ as _skillspector_version
from skillspector.nodes.report import _markdown_cell as _markdown_text
from skillspector.nodes.report import _markdown_code
from skillspector.nodes.report import _markdown_plain_text as _markdown_plain_text


def sorted_results(results: list[dict[str, object]]) -> list[dict[str, object]]:
    """Return *results* sorted by risk score descending."""
    return sorted(
        results,
        key=lambda x: x.get("risk_assessment", {}).get("score", 0),  # type: ignore[no-any-return]
        reverse=True,
    )


def _completeness(entry: dict[str, object]) -> dict[str, object]:
    """Return a child scan's public completeness projection, never its raw ledger."""
    value = entry.get("analysis_completeness")
    return value if isinstance(value, dict) else {}


def _inspection_summary(results: list[dict[str, object]]) -> dict[str, int]:
    """Aggregate public child completeness while keeping transport errors separate."""
    completed_results = [result for result in results if not result.get("error")]
    return {
        "failed_executions": sum(
            1 for result in completed_results if result.get("execution_successful") is False
        ),
        "incomplete_skills": sum(
            1 for result in completed_results if not _completeness(result).get("is_complete", True)
        ),
        "partially_inspected_files": sum(
            int(_completeness(result).get("partially_inspected_files", 0) or 0)
            for result in completed_results
        ),
        "entirely_uninspected_files": sum(
            int(_completeness(result).get("entirely_uninspected_files", 0) or 0)
            for result in completed_results
        ),
    }


def _exception_groups(results: list[dict[str, object]]) -> list[tuple[str, list[dict[str, object]]]]:
    """Collect every public exception by child skill, without sampling rows."""
    groups: list[tuple[str, list[dict[str, object]]]] = []
    for result in sorted_results(results):
        exceptions = _completeness(result).get("ledger_exceptions", [])
        if not isinstance(exceptions, list) or not exceptions:
            continue
        safe_exceptions = [exception for exception in exceptions if isinstance(exception, dict)]
        if safe_exceptions:
            name = str(result.get("skill", {}).get("name", "unknown"))
            groups.append((name, safe_exceptions))
    return groups


# ═══════════════════════════════════════════════════════════════════
#  Terminal (Rich)
# ═══════════════════════════════════════════════════════════════════


def _language_counts(results: list[dict[str, object]]) -> dict[str, int]:
    """Count detected languages only for scans that produced a usable result."""
    counts: dict[str, int] = defaultdict(int)
    for result in results:
        language = result.get("skill", {}).get("language", "en")
        if "error" not in result and language not in (None, "", "auto", "unknown"):
            counts[language] += 1
    return counts


def _format_terminal(results: list[dict[str, object]]) -> str:
    try:
        from rich.console import Console
        from rich.markup import escape
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
    except ImportError:
        return _format_terminal_plain(results)

    capture = Console(record=True, force_terminal=True, width=80, file=StringIO(), emoji=False)
    total = len(results)

    critical = _count_sev(results, "CRITICAL")
    high = _count_sev(results, "HIGH")
    medium = _count_sev(results, "MEDIUM")
    low_count = _count_sev(results, "LOW")
    errs = sum(1 for r in results if r.get("error"))
    completed = total - errs

    # ── Enhancement summary (for multilingual-enhanced mode) ────
    non_en = sum(count for lang, count in _language_counts(results).items() if lang != "en")
    gap_fill_total = sum(
        r.get("enhancements", {}).get("gap_fill_findings", 0) for r in results
    )
    gap_fill_skills = sum(
        1 for r in results if r.get("enhancements", {}).get("gap_fill_applied")
    )

    capture.print()
    capture.print(
        Panel(
            "[bold]SkillSpector Batch Scan Report[/bold]",
            subtitle=(
                f"v{_skillspector_version}  |  "
                "[green]Multilingual Enhanced[/green]"
            ),
        )
    )
    capture.print()
    capture.print(f"[bold]Total:[/bold] {total} skill(s) scanned")
    if errs:
        capture.print(f"[red]Errors:[/red] {errs}")
    inspection = _inspection_summary(results)
    capture.print(
        "[bold]Inspection:[/bold] "
        f"{inspection['failed_executions']} failed execution(s), "
        f"{inspection['incomplete_skills']} incomplete skill(s), "
        f"{inspection['partially_inspected_files']} partial file(s), "
        f"{inspection['entirely_uninspected_files']} entirely uninspected file(s)"
    )
    if non_en:
        capture.print(
            f"[bold]Multilingual:[/bold] {non_en} non-English skill(s) "
            f"({gap_fill_skills} gap-fill applied, "
            f"{gap_fill_total} gap-fill finding(s))"
        )
    capture.print(
        "[dim]Compare with standard scan: "
        "skillspector scan <skill> -f json[/dim]"
    )
    capture.print()

    # ── Source breakdown ─────────────────────────────────────────
    _print_source_breakdown(capture, results)
    # ── Language breakdown ───────────────────────────────────────
    _print_language_breakdown(capture, results)

    severity_colors: dict[str, str] = {
        "LOW": "green",
        "MEDIUM": "yellow",
        "HIGH": "red",
        "CRITICAL": "bold red",
        "ERROR": "red",
    }

    table = Table(title=f"Skills by Risk Score ({completed} completed)")
    table.add_column("Skill", style="cyan")
    table.add_column("LR")
    table.add_column("Score", justify="right")
    table.add_column("Severity")
    table.add_column("Rec")
    table.add_column("Issues", justify="right")
    table.add_column("Lang")

    recommendation_colors: dict[str, str] = {
        "SAFE": "green",
        "CAUTION": "yellow",
        "DO NOT INSTALL": "bold red",
        "ERROR": "red",
    }

    for r in sorted_results(results):
        skill = r.get("skill", {})
        risk = r.get("risk_assessment", {})
        name = skill.get("name", "?")
        score = risk.get("score", 0)
        sev = risk.get("severity", "LOW")
        color = severity_colors.get(sev, "")
        recommendation = risk.get("recommendation")
        issues = len(r.get("issues", []))
        lang = skill.get("language", "en")
        lr = _lr_icon(sev, lang)

        if r.get("error"):
            table.add_row(
                Text(_terminal_text(name)),
                "-",
                "ERR",
                "[red]ERROR[/red]",
                "-",
                "—",
                Text(_terminal_text(lang)),
            )
        else:
            rec_color = recommendation_colors.get(str(recommendation), "")
            table.add_row(
                Text(_terminal_text(name)),
                lr,
                f"[{color}]{score}/100[/{color}]",
                f"[{color}]{escape(_terminal_text(sev))}[/{color}]",
                f"[{rec_color}]{escape(_terminal_text(str(recommendation)))}[/{rec_color}]"
                if recommendation
                else "-",
                str(issues),
                Text(_terminal_text(lang)),
            )
    capture.print(table)
    capture.print()

    if critical + high > 0:
        capture.print(
            f"[bold red]{critical + high} skill(s)[/bold red] "
            "with HIGH or CRITICAL risk — review immediately"
        )
    if medium > 0:
        capture.print(
            f"[yellow]{medium} skill(s)[/yellow] "
            "with MEDIUM risk — review before installing"
        )
    if low_count > 0:
        low_not_safe = _count_low_not_safe(results)
        if low_not_safe:
            capture.print(
                f"[green]{low_count} skill(s)[/green] with LOW risk — "
                f"[yellow]{low_not_safe} not rated safe[/yellow], check the recommendation column"
            )
        else:
            capture.print(f"[green]{low_count} skill(s)[/green] with LOW risk — likely safe")
    for skill_name, exceptions in _exception_groups(results):
        capture.print(f"[bold]Ledger exceptions — {escape(_terminal_text(skill_name))}[/bold]")
        for exception in exceptions:
            capture.print(
                "  - "
                f"{_terminal_text(exception.get('reason_code', 'unknown'))} "
                f"{_terminal_text(exception.get('path', ''))}: {_terminal_text(exception.get('message', ''))}",
                markup=False,
            )
    capture.print()

    return capture.export_text()


def _count_sev(results: list[dict[str, object]], severity: str) -> int:
    return sum(
        1
        for r in results
        if r.get("risk_assessment", {}).get("severity") == severity
    )


def _count_low_not_safe(results: list[dict[str, object]]) -> int:
    """Count LOW-risk skills whose recorded recommendation is not SAFE."""
    return sum(
        1
        for r in results
        if not r.get("error")
        and r.get("risk_assessment", {}).get("severity") == "LOW"
        and r.get("risk_assessment", {}).get("recommendation") not in (None, "SAFE")
    )


def _lr_icon(severity: str, language: str) -> str:
    """Language Reliability indicator for the LR column."""
    if language == "en":
        return "[green]✓[/green]"  # ✓
    return "[yellow]⚠[/yellow]"  # ⚠


def _print_source_breakdown(c, results: list[dict[str, object]]) -> None:
    from rich.text import Text

    group_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )
    for r in results:
        group = r.get("skill", {}).get("source_group", ".")
        sev = r.get("risk_assessment", {}).get("severity", "LOW")
        group_stats[group]["total"] += 1
        if sev in group_stats[group]:
            group_stats[group][sev] += 1

    if len(group_stats) > 1:
        c.print("[bold]Source Breakdown:[/bold]")
        for group in sorted(group_stats):
            st = group_stats[group]
            prefix = Text(f"  {_terminal_text(group):<30s} {st['total']:>4d} skills")
            parts = []
            if st["CRITICAL"]:
                parts.append(f"[bold red]{st['CRITICAL']} CRITICAL[/bold red]")
            if st["HIGH"]:
                parts.append(f"[red]{st['HIGH']} HIGH[/red]")
            if st["MEDIUM"]:
                parts.append(f"[yellow]{st['MEDIUM']} MEDIUM[/yellow]")
            c.print(prefix + Text.from_markup((", " + ", ".join(parts)) if parts else ""))
        c.print()


def _print_language_breakdown(c, results: list[dict[str, object]]) -> None:
    from rich.text import Text

    lang_stats = _language_counts(results)

    if len(lang_stats) > 1:
        c.print("[bold]Language Breakdown:[/bold]")
        for lang in sorted(lang_stats):
            count = lang_stats[lang]
            if lang == "en":
                c.print(f"  {lang:<6s} {count:>4d} skills  (static + LLM coverage: full)")
            else:
                c.print(
                    Text(f"  {_terminal_text(lang):<6s} {count:>4d} skills  ")
                    + Text("(static: partial, LLM: full)", style="yellow")
                )
        c.print()


def _terminal_text(value: object) -> str:
    """Keep an untrusted console field on one line without terminal controls."""
    return " ".join("".join(c for c in str(value) if c.isprintable() or c.isspace()).split())


def _format_terminal_plain(results: list[dict[str, object]]) -> str:
    lines: list[str] = []
    for r in sorted_results(results):
        risk = r.get("risk_assessment", {})
        skill = r.get("skill", {})
        recommendation = risk.get("recommendation")
        lines.append(
            f"  {_terminal_text(skill.get('name', '?')):40s} "
            f"{risk.get('score', 0):>3}/100 {_terminal_text(risk.get('severity', 'LOW')):<8s} "
            + (f"{_terminal_text(str(recommendation))}" if recommendation else "")
        )
    for skill_name, exceptions in _exception_groups(results):
        lines.append(f"Ledger exceptions — {_terminal_text(skill_name)}")
        for exception in exceptions:
            lines.append(
                f"  - {_terminal_text(exception.get('reason_code', 'unknown'))} "
                f"{_terminal_text(exception.get('path', ''))}: {_terminal_text(exception.get('message', ''))}"
            )
    return "\n".join(lines)


# ═══════════════════════════════════════════════════════════════════
#  JSON
# ═══════════════════════════════════════════════════════════════════


def _format_json(results: list[dict[str, object]]) -> str:
    entries: list[dict[str, object]] = []
    for r in sorted_results(results):
        skill = r.get("skill", {})
        entry: dict[str, object] = {
            "skill": {
                "name": skill.get("name"),
                "source": skill.get("source"),
                "source_group": skill.get("source_group"),
                "language": skill.get("language"),
                "scanned_at": skill.get("scanned_at"),
            },
            "risk_assessment": r.get("risk_assessment", {}),
            "components": r.get("components", []),
            "issues": r.get("issues", []),
            "execution_successful": r.get("execution_successful", "error" not in r),
            "analysis_completeness": _completeness(r),
            "scan_mode": r.get("scan_mode", "multilingual-enhanced"),
            "enhancements": r.get("enhancements", {}),
        }
        if r.get("error"):
            entry["error"] = r["error"]
        entries.append(entry)

    # Aggregate enhancement stats for the batch envelope
    languages = _language_counts(results)
    gap_fill_total = 0
    gap_fill_skills = 0
    for r in results:
        enhancements = r.get("enhancements", {})
        gap_fill_total += enhancements.get("gap_fill_findings", 0)
        if enhancements.get("gap_fill_applied"):
            gap_fill_skills += 1

    data: dict[str, object] = {
        "batch": {
            "scanned_at": datetime.now(UTC).isoformat(),
            "total_skills": len(results),
            "scan_mode": "multilingual-enhanced",
            "enhancements": {
                "language_detection": "unicode-script-ratio",
                "languages_detected": {
                    lang: languages[lang] for lang in sorted(languages) if lang != "en"
                },
                "gap_fill_applied": gap_fill_skills,
                "gap_fill_findings": gap_fill_total,
            },
            "inspection_completeness": _inspection_summary(results),
        },
        "skills": entries,
        "metadata": {
            "skillspector_version": _skillspector_version,
        },
    }
    return json.dumps(data, indent=2)


# ═══════════════════════════════════════════════════════════════════
#  Markdown
# ═══════════════════════════════════════════════════════════════════


def _format_markdown(results: list[dict[str, object]]) -> str:
    lines: list[str] = []
    total = len(results)

    # ── Enhancement summary ─────────────────────────────────────
    non_en = sum(count for lang, count in _language_counts(results).items() if lang != "en")
    gap_fill_total = sum(
        r.get("enhancements", {}).get("gap_fill_findings", 0) for r in results
    )
    gap_fill_skills = sum(
        1 for r in results if r.get("enhancements", {}).get("gap_fill_applied")
    )

    lines.append("# SkillSpector Batch Scan Report\n")
    lines.append(
        f"**Scan mode:** Multilingual Enhanced  \n"
        f"**Version:** v{_skillspector_version}  \n"
    )
    if non_en:
        lines.append(
            f"**Enhancements:** {non_en} non-English skill(s) — "
            f"{gap_fill_skills} gap-fill applied, "
            f"{gap_fill_total} gap-fill finding(s)  \n"
        )
    lines.append(
        "**Compare with:** `skillspector scan <skill> -f json` "
        "for standard single-skill output  \n"
    )
    lines.append(f"**Skills scanned:** {total}  ")
    lines.append(
        f"**Scanned at:** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}  \n"
    )

    critical = _count_sev(results, "CRITICAL")
    high = _count_sev(results, "HIGH")
    medium = _count_sev(results, "MEDIUM")
    low_count = _count_sev(results, "LOW")

    lines.append("## Summary\n")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    lines.append(f"| 🔴 CRITICAL | {critical} |")
    lines.append(f"| 🔴 HIGH | {high} |")
    lines.append(f"| 🟡 MEDIUM | {medium} |")
    lines.append(f"| 🟢 LOW | {low_count} |")
    inspection = _inspection_summary(results)
    lines.append(f"| Failed executions | {inspection['failed_executions']} |")
    lines.append(f"| Incomplete skills | {inspection['incomplete_skills']} |")
    lines.append(f"| Partially inspected files | {inspection['partially_inspected_files']} |")
    lines.append(f"| Entirely uninspected files | {inspection['entirely_uninspected_files']} |")
    lines.append("")

    lines.append("## Skills by Risk Score\n")
    lines.append("| Skill | Score | Severity | Issues | Lang |")
    lines.append("|-------|-------|----------|--------|------|")
    for r in sorted_results(results):
        skill = r.get("skill", {})
        risk = r.get("risk_assessment", {})
        name = skill.get("name", "?")
        score = risk.get("score", 0)
        sev = risk.get("severity", "LOW")
        issues = len(r.get("issues", []))
        lang = skill.get("language", "en")

        if r.get("error"):
            lines.append(f"| {_markdown_code(name, table_cell=True)} | ERR | ERROR | — | {_markdown_text(lang)} |")
        else:
            lines.append(
                f"| {_markdown_code(name, table_cell=True)} | {score}/100 | {_markdown_text(sev)} | "
                f"{issues} | {_markdown_text(lang)} |"
            )
    lines.append("")

    # ── Issue details for HIGH / CRITICAL ────────────────────────
    high_critical = [
        r
        for r in sorted_results(results)
        if r.get("risk_assessment", {}).get("severity") in ("HIGH", "CRITICAL")
        and not r.get("error")
    ]
    if high_critical:
        severity_emoji = {"HIGH": "\U0001f534", "CRITICAL": "\U0001f534"}
        lines.append("## 🔴 HIGH / CRITICAL Issue Details\n")
        for r in high_critical:
            skill = r.get("skill", {})
            risk = r.get("risk_assessment", {})
            name = skill.get("name", "?")
            lines.append(
                f"### {_markdown_text(name)} — {risk.get('score', 0)}/100 "
                f"{_markdown_text(risk.get('severity', 'HIGH'))}\n"
            )
            for issue in r.get("issues", []):
                sev = str(issue.get("severity", "LOW")).upper()
                emoji = severity_emoji.get(sev, "")
                loc = issue.get("location", {})
                loc_start = loc.get("start_line", "?") if isinstance(loc, dict) else "?"
                loc_file = loc.get("file", "") if isinstance(loc, dict) else ""
                rule_id = issue.get("id", "?")
                explanation = issue.get("explanation", issue.get("message", ""))
                lines.append(f"- **{emoji} {_markdown_text(rule_id)}**: {_markdown_text(explanation)}")
                if loc_file:
                    lines.append(f"  - Location: {_markdown_code(f'{loc_file}:{loc_start}')}")
                conf = issue.get("confidence", 0)
                lines.append(f"  - Confidence: {float(conf):.0%}")
                rem = issue.get("remediation")
                if rem:
                    lines.append(f"  - Remediation: {_markdown_text(rem)}")
                lines.append("")
        lines.append("")

    exception_groups = _exception_groups(results)
    if exception_groups:
        lines.append("## Ledger Exceptions\n")
        for skill_name, exceptions in exception_groups:
            lines.append(f"### {_markdown_text(skill_name)}\n")
            for exception in exceptions:
                lines.append(
                    f"- **{_markdown_text(exception.get('reason_code', 'unknown'))}** "
                    f"{_markdown_code(exception.get('path', ''))}: "
                    f"{_markdown_text(exception.get('message', ''))}"
                )
            lines.append("")

    lines.append(f"\n*Generated by SkillSpector v{_skillspector_version}*")
    return "\n".join(lines)
