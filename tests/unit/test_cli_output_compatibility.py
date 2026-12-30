# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Characterize the public scan CLI with an offline, deterministic scan boundary."""

import json
import socket
from datetime import UTC, datetime
from importlib import import_module
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from skillspector import cli
from skillspector.models import Finding
from skillspector.nodes.report import report
from skillspector.sarif_models import validate_sarif_report


@pytest.fixture
def offline_scan(tmp_path, monkeypatch):
    """Stub collection only; keep real assessment, renderers, CLI and writer."""

    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 11, 12, tzinfo=UTC)

    monkeypatch.setattr(import_module("skillspector.nodes.report"), "datetime", FixedDatetime)
    monkeypatch.setattr(cli.console, "_width", 300)
    monkeypatch.setattr(cli.err_console, "_width", 300)
    monkeypatch.setattr(socket.socket, "connect", Mock(side_effect=AssertionError("network")))
    monkeypatch.setattr(socket, "create_connection", Mock(side_effect=AssertionError("network")))
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_bytes(b"# Example\r\n")
    overrides = {}
    states = []

    def collect(input_path, format, no_llm, **kwargs):
        assert no_llm is True
        state = {
            "skill_path": str(input_path),
            "manifest": {"name": "example", "description": "Offline example"},
            "findings": [
                Finding(
                    rule_id="TEST",
                    finding_id="test-finding",
                    severity="LOW",
                    message="Example finding",
                    file="SKILL.md",
                )
            ],
            "use_llm": False,
            "llm_requested": False,
            "output_format": format.value,
            **overrides,
        }
        result = {**state, **report(state)}
        states.append(result)
        return result

    scan = Mock(side_effect=collect)
    monkeypatch.setattr(cli, "_scan_skill", scan)
    return skill, scan, overrides, states


def invoke(skill, *args):
    return CliRunner().invoke(cli.app, ["scan", str(skill), "--no-llm", *map(str, args)])


def assert_body(format_name, body):
    if format_name == "json":
        payload = json.loads(body)
        assert payload["skill"]["name"] == "example"
        assert payload["issues"][0]["explanation"] == "Example finding"
        assert payload["metadata"]["llm_requested"] is False
    elif format_name == "sarif":
        payload = json.loads(body)
        validate_sarif_report(payload)
        assert payload["runs"][0]["results"]
    else:
        assert "example" in body
        assert "Example finding" in body


@pytest.mark.parametrize("primary", ["terminal", "json", "markdown", "sarif"])
@pytest.mark.parametrize("primary_file", [False, True])
def test_explicit_format_streams_and_repeated_reports(
    tmp_path, offline_scan, primary, primary_file
):
    skill, scan, _, _ = offline_scan
    output = tmp_path / "primary"
    repeated = [tmp_path / "repeat1", tmp_path / "repeat2"]
    options = ["--format", primary]
    if primary_file:
        options += ["--output", output]
    for path in repeated:
        options += ["--report", f"{primary}={path}"]
    result = invoke(skill, *options)
    assert result.exit_code == 0, result.output
    assert scan.call_count == 1
    first = repeated[0].read_bytes()
    assert first == repeated[1].read_bytes()
    assert_body(primary, first.decode())
    if primary_file:
        assert output.read_bytes() == first
        assert (
            result.stdout
            == ("\n" if primary == "terminal" else "") + f"Report saved to: {output}\n"
        )
    else:
        assert result.stdout == first.decode() + "\n"
    assert result.stderr == "".join(f"Report saved to: {path}\n" for path in repeated)
    assert (skill / "SKILL.md").read_bytes() == b"# Example\r\n"


def test_implicit_terminal_with_no_options_and_only_report(tmp_path, offline_scan):
    skill, scan, _, _ = offline_scan
    plain = invoke(skill)
    additional = tmp_path / "additional.json"
    with_report = invoke(skill, "--report", f"json={additional}")
    assert plain.exit_code == with_report.exit_code == 0
    assert plain.stdout == with_report.stdout
    assert_body("terminal", plain.stdout)
    assert plain.stderr == ""
    assert with_report.stderr == f"Report saved to: {additional}\n"
    assert_body("json", additional.read_text())
    assert scan.call_count == 2  # One collection per invocation, not one per format.


def test_all_formats_preserve_order_and_stdout(tmp_path, offline_scan):
    skill, scan, _, _ = offline_scan
    formats = ["json", "sarif", "markdown", "terminal"]
    paths = [tmp_path / name for name in formats]
    options = []
    for name, path in zip(formats, paths, strict=True):
        options += ["--report", f"{name}={path}"]
    result = invoke(skill, *options)
    assert result.exit_code == 0, result.output
    assert scan.call_count == 1
    assert_body("terminal", result.stdout)
    assert result.stdout == paths[-1].read_text() + "\n"
    for name, path in zip(formats, paths, strict=True):
        assert_body(name, path.read_text())
    assert result.stderr == "".join(f"Report saved to: {path}\n" for path in paths)


@pytest.mark.parametrize("primary", ["json", "terminal"])
@pytest.mark.parametrize("primary_file", [False, True])
def test_recursive_progress_and_save_streams(tmp_path, offline_scan, primary, primary_file):
    skill, scan, _, _ = offline_scan
    root = tmp_path / "collection"
    root.mkdir()
    for name in ("one", "two"):
        child = root / name
        child.mkdir()
        (child / "SKILL.md").write_text("# Example\n")
    extra = tmp_path / "extra.json"
    output = tmp_path / "combined"
    options = ["--recursive", "--format", primary, "--report", f"json={extra}"]
    if primary_file:
        options += ["--output", output]
    result = invoke(root, *options)
    assert result.exit_code == 0, result.output
    assert scan.call_count == 2
    payload = json.loads(extra.read_text())
    assert payload["multi_skill"] is True
    assert len(payload["skills"]) == 2
    progress = result.stderr if primary == "json" and not primary_file else result.stdout
    assert "Multi-skill directory detected: 2 skills found" in progress
    assert "[1/2] Scanning one (one/)" in progress
    assert "[2/2] Scanning two (two/)" in progress
    assert f"Combined report saved to: {extra}" in progress
    if primary_file:
        assert f"Combined report saved to: {output}" in result.stdout
        assert result.stderr == ""
    elif primary == "json":
        assert json.loads(result.stdout) == payload
    else:
        assert "Example finding" in result.stdout
        assert result.stderr == ""


@pytest.mark.parametrize("failure", ["render", "write"])
def test_additional_failure_is_incremental_and_cleans_up(
    tmp_path, monkeypatch, offline_scan, failure
):
    skill, scan, overrides, _ = offline_scan
    temp_dir = tmp_path / "scan-temp"
    temp_dir.mkdir()
    (temp_dir / "temp").write_text("temporary")
    overrides["temp_dir_for_cleanup"] = str(temp_dir)
    primary, first, failed, later = (
        tmp_path / name for name in ("primary", "first", "failed", "later")
    )
    later.write_bytes(b"untouched\r\n")
    events = []
    render = cli._render_report
    writer = cli.write_text_no_follow

    def track_render(state, format):
        events.append(f"render:{format.value}")
        if failure == "render" and format == cli.FormatChoice.sarif:
            raise ValueError("injected render failure")
        return render(state, format)

    def track_write(path, body):
        events.append(f"write:{path.name}")
        if failure == "write" and path == failed:
            raise OSError("injected write failure")
        return writer(path, body)

    monkeypatch.setattr(cli, "_render_report", track_render)
    monkeypatch.setattr(cli, "write_text_no_follow", track_write)
    result = invoke(
        skill,
        "-f",
        "json",
        "-o",
        primary,
        "--report",
        f"markdown={first}",
        "--report",
        f"sarif={failed}",
        "--report",
        f"json={later}",
        "--fail-on-findings",
    )
    assert result.exit_code == 2
    assert scan.call_count == 1
    assert_body("json", primary.read_text())
    assert_body("markdown", first.read_text())
    assert not failed.exists()
    assert later.read_bytes() == b"untouched\r\n"
    assert not temp_dir.exists()
    assert result.stdout == f"Report saved to: {primary}\n"
    assert result.stderr == f"Report saved to: {first}\nError: injected {failure} failure\n"
    assert events == ["write:primary", "render:markdown", "write:first", "render:sarif"] + (
        ["write:failed"] if failure == "write" else []
    )


@pytest.mark.parametrize(
    "overrides,options,expected",
    [
        ({}, [], 0),
        ({}, ["--fail-on-findings"], 1),
        ({"execution_successful": False}, ["--fail-on-findings"], 2),
        ({"analysis_completeness": {"is_complete": False, "coverage_percent": 50}}, [], 0),
        (
            {"analysis_completeness": {"is_complete": False, "coverage_percent": 50}},
            ["--fail-on-incomplete"],
            1,
        ),
        (
            {"analysis_completeness": {"is_complete": False, "coverage_percent": 50}},
            ["--min-coverage", "75"],
            1,
        ),
        (
            {
                "execution_successful": False,
                "analysis_completeness": {"is_complete": False, "coverage_percent": 50},
            },
            ["--min-coverage", "75", "--fail-on-findings", "--fail-on-incomplete"],
            2,
        ),
    ],
)
def test_exit_decision_occurs_after_all_outputs(
    tmp_path, offline_scan, overrides, options, expected
):
    skill, scan, state_overrides, _ = offline_scan
    state_overrides.update(overrides)
    primary = tmp_path / "primary.json"
    additional = tmp_path / "additional.md"
    result = invoke(
        skill, "-f", "json", "-o", primary, "--report", f"markdown={additional}", *options
    )
    assert result.exit_code == expected, result.output
    assert scan.call_count == 1
    assert_body("json", primary.read_text())
    assert_body("markdown", additional.read_text())
    assert result.stdout == f"Report saved to: {primary}\n"
    assert result.stderr == f"Report saved to: {additional}\n"


def test_format_and_report_order_do_not_change_bytes(tmp_path, offline_scan):
    skill, scan, _, _ = offline_scan
    formats = ["terminal", "json", "sarif", "markdown"]
    results = []
    for index, primary in enumerate(("json", "sarif")):
        paths = {name: tmp_path / f"{index}-{name}" for name in formats}
        options = ["-f", primary, "-o", paths[primary]]
        for name in formats if index == 0 else reversed(formats):
            if name != primary:
                options += ["--report", f"{name}={paths[name]}"]
        result = invoke(skill, *options)
        assert result.exit_code == 0, result.output
        results.append({name: path.read_bytes() for name, path in paths.items()})
    assert scan.call_count == 2
    assert results[0] == results[1]


def test_primary_stdout_survives_a_later_write_failure(tmp_path, offline_scan):
    skill, scan, overrides, _ = offline_scan
    temp_dir = tmp_path / "scan-temp"
    temp_dir.mkdir()
    overrides["temp_dir_for_cleanup"] = str(temp_dir)
    first, later = tmp_path / "first.md", tmp_path / "later.json"
    result = invoke(
        skill,
        "-f",
        "json",
        "--report",
        f"markdown={first}",
        "--report",
        f"sarif={tmp_path / 'missing' / 'report'}",
        "--report",
        f"json={later}",
        "--fail-on-findings",
    )
    assert result.exit_code == 2
    assert scan.call_count == 1
    assert_body("json", result.stdout)
    assert_body("markdown", first.read_text())
    assert result.stderr.startswith(f"Report saved to: {first}\nError:")
    assert "missing" in result.stderr
    assert not later.exists()
    assert not temp_dir.exists()


def test_primary_write_failure_prevents_additional_outputs(tmp_path, offline_scan):
    skill, scan, overrides, _ = offline_scan
    temp_dir = tmp_path / "scan-temp"
    temp_dir.mkdir()
    overrides["temp_dir_for_cleanup"] = str(temp_dir)
    additional = tmp_path / "additional.json"
    result = invoke(
        skill,
        "-f",
        "json",
        "-o",
        tmp_path / "missing" / "primary",
        "--report",
        f"json={additional}",
    )
    assert result.exit_code == 2
    assert scan.call_count == 1
    assert result.stdout == ""
    assert result.stderr.startswith("Error:")
    assert "missing" in result.stderr
    assert not additional.exists()
    assert not temp_dir.exists()


def test_collection_failure_prevents_all_outputs(tmp_path, offline_scan):
    skill, scan, _, _ = offline_scan
    scan.side_effect = ValueError("injected scan failure")
    primary, additional = tmp_path / "primary", tmp_path / "additional"
    result = invoke(skill, "-f", "json", "-o", primary, "--report", f"sarif={additional}")
    assert result.exit_code == 2
    assert scan.call_count == 1
    assert result.stdout == ""
    assert result.stderr == "Error: injected scan failure\n"
    assert not primary.exists() and not additional.exists()


@pytest.mark.parametrize("failure", ["render", "write"])
def test_recursive_additional_failure_preserves_primary_and_cleans_children(
    tmp_path, monkeypatch, offline_scan, failure
):
    _, scan, overrides, _ = offline_scan
    root = tmp_path / "collection"
    root.mkdir()
    child = root / "one"
    child.mkdir()
    (child / "SKILL.md").write_text("# Example\n")
    temp_dir = tmp_path / "scan-temp"
    temp_dir.mkdir()
    overrides["temp_dir_for_cleanup"] = str(temp_dir)
    primary, failed, later = (tmp_path / name for name in ("primary", "failed", "later"))
    renderer, writer = cli._render_report, cli.write_text_no_follow

    def render(state, format):
        if failure == "render" and format == cli.FormatChoice.markdown:
            raise ValueError("injected render failure")
        return renderer(state, format)

    def write(path, body):
        if failure == "write" and path == failed:
            raise OSError("injected write failure")
        return writer(path, body)

    monkeypatch.setattr(cli, "_render_report", render)
    monkeypatch.setattr(cli, "write_text_no_follow", write)
    result = invoke(
        root,
        "--recursive",
        "-f",
        "json",
        "-o",
        primary,
        "--report",
        f"markdown={failed}",
        "--report",
        f"json={later}",
    )
    assert result.exit_code == 2, result.output
    assert scan.call_count == 1
    assert json.loads(primary.read_text())["multi_skill"] is True
    assert not failed.exists() and not later.exists()
    assert not temp_dir.exists()
    assert f"Combined report saved to: {primary}" in result.stdout
    assert result.stderr == f"Error: injected {failure} failure\n"


def test_implicit_terminal_with_primary_file(tmp_path, offline_scan):
    skill, scan, _, _ = offline_scan
    output = tmp_path / "primary"
    additional = tmp_path / "terminal-copy"
    result = invoke(skill, "-o", output, "--report", f"terminal={additional}")
    assert result.exit_code == 0, result.output
    assert scan.call_count == 1
    assert output.read_bytes() == additional.read_bytes()
    assert_body("terminal", output.read_text())
    assert result.stdout == f"\nReport saved to: {output}\n"
    assert result.stderr == f"Report saved to: {additional}\n"


@pytest.mark.parametrize("severity,count", [("CRITICAL", 1), ("HIGH", 10)])
def test_critical_or_high_risk_exit_after_writing(tmp_path, offline_scan, severity, count):
    skill, scan, overrides, states = offline_scan
    overrides["findings"] = [
        Finding(
            rule_id=f"TEST-{i}",
            finding_id=f"finding-{i}",
            severity=severity,
            message="Example finding",
            file="SKILL.md",
        )
        for i in range(count)
    ]
    output, extra = tmp_path / "primary", tmp_path / "extra"
    result = invoke(skill, "-f", "json", "-o", output, "--report", f"markdown={extra}")
    assert result.exit_code == 1, result.output
    assert scan.call_count == 1
    if severity == "HIGH":
        assert states[0]["risk_score"] > cli.RISK_THRESHOLD
    assert_body("json", output.read_text())
    assert_body("markdown", extra.read_text())
    assert result.stdout == f"Report saved to: {output}\n"
    assert result.stderr == f"Report saved to: {extra}\n"
