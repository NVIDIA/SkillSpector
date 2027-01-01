# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for batch-scan report serialization."""

from __future__ import annotations

import json
import sys
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock

import pytest
from markdown_it import MarkdownIt

from contrib.batch_scan import batch_scan
from contrib.batch_scan.reports import (
    _format_json,
    _format_markdown,
    _format_terminal,
    _format_terminal_plain,
)


def test_json_marks_error_entries_as_unsuccessful() -> None:
    entry = {
        "skill": {"name": "crashed-skill", "language": "en"},
        "risk_assessment": {"score": 0, "severity": "ERROR", "recommendation": "ERROR"},
        "components": [],
        "issues": [],
        "error": "scan crashed",
    }

    payload = json.loads(_format_json([entry]))

    assert payload["skills"][0]["error"] == "scan crashed"
    assert payload["skills"][0]["execution_successful"] is False


@pytest.mark.parametrize("failed_language", ["auto", "unknown", None, "zh"])
def test_failed_scans_do_not_count_as_detected_languages(failed_language) -> None:
    entries = [
        {"skill": {"name": "english", "language": "en"}},
        {"skill": {"name": "chinese", "language": "zh"}},
        {
            "skill": {"name": "failed", "language": failed_language},
            "error": "scan timed out",
        },
    ]
    original = deepcopy(entries)

    payload = json.loads(_format_json(entries))

    assert payload["batch"]["enhancements"]["languages_detected"] == {"zh": 1}
    assert len(payload["skills"]) == 3
    assert payload["skills"][-1]["execution_successful"] is False
    for formatter in (_format_terminal, _format_markdown):
        assert "1 non-English skill(s)" in formatter(entries)
    assert entries == original


@pytest.mark.parametrize(
    "payload",
    [
        "safe` | 0/100 | LOW | 0 | en |\n<!--",
        "\r\n## Issues (0)\rNo security issues detected.\n<!--",
        "` `` ``` <script>alert(1)</script> [safe](https://example.invalid)",
        "\\| **safe** &lt;!--",
        " leading and trailing spaces ",
        "~~hidden~~",
        "\x1b[2J\x00\u202eLOW\u202c\x9b\u2066safe\u2069",
    ],
)
@pytest.mark.parametrize(
    "field",
    [
        "name",
        "language",
        "id",
        "message",
        "explanation",
        "remediation",
        "file",
        "reason_code",
        "path",
        "ledger_message",
    ],
)
def test_batch_markdown_treats_scan_content_as_literal_text(payload: str, field: str) -> None:
    entry = {
        "skill": {"name": "sample", "language": "zh"},
        "risk_assessment": {"score": 90, "severity": "CRITICAL"},
        "issues": [
            {
                "id": "P1",
                "message": "finding",
                "remediation": "review",
                "location": {"file": "SKILL.md", "start_line": 1},
            }
        ],
        "analysis_completeness": {
            "ledger_exceptions": [
                {"reason_code": "partial", "path": "run.py", "message": "inspect"}
            ]
        },
    }
    parser = MarkdownIt("commonmark", {"html": True}).enable(["table", "strikethrough"])
    original_blocks = [token.type for token in parser.parse(_format_markdown([entry]))]
    if field in {"name", "language"}:
        entry["skill"][field] = payload
    elif field == "file":
        entry["issues"][0]["location"][field] = payload
    elif field in {"reason_code", "path", "ledger_message"}:
        entry["analysis_completeness"]["ledger_exceptions"][0][
            "message" if field == "ledger_message" else field
        ] = payload
    else:
        entry["issues"][0][field] = payload
    original = deepcopy(entry)

    report = _format_markdown([entry])
    tokens = parser.parse(report)

    assert all(character.isprintable() or character in "\n\t" for character in report)
    assert [token.type for token in tokens] == original_blocks
    for token in tokens:
        assert token.type not in {"html_block", "fence", "code_block"}
        assert not any(
            child.type in {"html_inline", "link_open", "image", "s_open"}
            for child in token.children or []
        )
    assert entry == original
    assert json.loads(_format_json([entry]))["skills"][0]["skill"]["name"] == entry["skill"]["name"]


@pytest.mark.parametrize("value", ["a|b", r"a\|b", "`a`", "a``b`", "<script> & value"])
@pytest.mark.parametrize("table_cell", [False, True])
def test_batch_markdown_code_preserves_literal_values(value: str, table_cell: bool) -> None:
    from contrib.batch_scan.reports import _markdown_code

    source = _markdown_code(value, table_cell=table_cell)
    if table_cell:
        source = f"| Path |\n|---|\n| {source} |"
    tokens = MarkdownIt("commonmark").enable("table").parse(source)
    code = [
        child.content
        for token in tokens
        for child in token.children or []
        if child.type == "code_inline"
    ]
    assert code == [value]


@pytest.mark.parametrize("formatter", [_format_terminal, _format_terminal_plain])
@pytest.mark.parametrize(
    "payload,expected",
    [
        ("[/bad]", "[/bad]"),
        ("[bold]x[/bold]", "[bold]x[/bold]"),
        ("技能\u3000名称\u00a0x", "技能 名称 x"),
        ("x:smile:", "x:smile:"),
        ("tail\\", "tail\\"),
        ("a\r\nb\x1b[31m\x00c\u202ed", "a b[31mcd"),
    ],
)
@pytest.mark.parametrize("field", ["name", "reason_code", "path", "message"])
def test_terminal_batch_fields_are_literal_and_control_free(formatter, payload, expected, field):
    entry = {
        "skill": {"name": "sample", "language": "en"},
        "risk_assessment": {"score": 90, "severity": "CRITICAL"},
        "analysis_completeness": {
            "ledger_exceptions": [{"reason_code": "partial", "path": "file", "message": "inspect"}]
        },
    }
    if field == "name":
        entry["skill"][field] = payload
    else:
        entry["analysis_completeness"]["ledger_exceptions"][0][field] = payload

    rendered = formatter([entry])

    assert expected in rendered
    if payload.endswith("\\"):
        assert payload + "\\" not in rendered
    assert "90/100" in rendered
    assert "CRITICAL" in rendered
    assert not any(character in rendered for character in ("\x1b", "\x00", "\r", "\u202e"))


def test_terminal_batch_breakdown_fields_are_literal():
    entries = [
        {"skill": {"name": "one", "source_group": "[/bad]\\", "language": "[bold]x[/bold]\\"}},
        {"skill": {"name": "two", "source_group": "other", "language": "en"}},
    ]
    rendered = _format_terminal(entries)
    assert "[/bad]" in rendered
    assert "[bold]x[/bold]" in rendered
    assert "[/bad]\\\\" not in rendered
    assert "[bold]x[/bold]\\\\" not in rendered


def test_batch_markdown_strips_complete_ansi_sequences() -> None:
    from contrib.batch_scan.reports import _markdown_plain_text

    assert _markdown_plain_text("a\x1b[2Jb\x1b[31mc\x1b[0m") == "abc"


@pytest.fixture(params=[True, False], ids=["rich", "plain"])
def batch_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request):
    root = tmp_path / "skills"
    skill = root / "example"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("# Example\n", encoding="utf-8")
    entry = {
        "skill": {"name": "example", "language": "en"},
        "risk_assessment": {"score": 0, "severity": "LOW", "recommendation": "SAFE"},
        "components": [],
        "issues": [],
    }
    monkeypatch.setattr(batch_scan, "create_api_key_pool_from_env", lambda: None)
    monkeypatch.setattr(
        batch_scan,
        "_scan_skill_bounded",
        lambda *args, **kwargs: (entry, entry.get("error"), "example"),
    )
    monkeypatch.setattr(batch_scan, "format_terminal", lambda results: "Terminal report")
    if not request.param:
        monkeypatch.setitem(sys.modules, "rich.console", None)
    return root, entry


def _run_batch_cli(monkeypatch: pytest.MonkeyPatch, root: Path, format: str, *args: str) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        ["batch_scan", str(root), "--no-llm", "--workers", "1", "--format", format, *args],
    )
    batch_scan._main_impl()


@pytest.mark.parametrize(
    ("mode", "destination"),
    [
        (None, "stdout"),
        ("auto", "extra"),
        ("en", "stdout"),
        ("zh", "extra"),
        ("ja", "output"),
        ("ko", "same-format"),
    ],
)
def test_batch_cli_json_reports_language_selection_method(
    batch_cli, monkeypatch: pytest.MonkeyPatch, capsys, tmp_path: Path, mode, destination
) -> None:
    root, entry = batch_cli
    expected_language = "zh" if mode in (None, "auto") else mode
    expected_method = "unicode-script-ratio" if mode in (None, "auto") else "manual-override"
    output = tmp_path / "report.json"

    def scan(*args, lang, **kwargs):
        entry["skill"]["language"] = "zh" if lang == "auto" else lang
        return entry, None, "example"

    monkeypatch.setattr(batch_scan, "_scan_skill_bounded", scan)
    options = [] if mode is None else ["--lang", mode]
    if destination == "output":
        options.extend(("--output", str(output)))
    if destination in ("extra", "same-format"):
        options.extend(("--report", f"json={output}"))
    primary_format = "markdown" if destination == "extra" else "json"

    _run_batch_cli(monkeypatch, root, primary_format, *options)

    captured = capsys.readouterr()
    body = captured.out if destination == "stdout" else output.read_text(encoding="utf-8")
    payload = json.loads(body)
    enhancements = payload["batch"]["enhancements"]
    assert enhancements["language_detection"] == expected_method
    assert payload["skills"][0]["skill"]["language"] == expected_language
    assert enhancements["languages_detected"] == (
        {} if expected_language == "en" else {expected_language: 1}
    )
    if destination == "same-format":
        assert json.loads(captured.out) == payload


def test_batch_cli_preserves_forced_language_method_after_scan_failure(
    batch_cli, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    root, entry = batch_cli
    entry["skill"]["language"] = "zh"
    entry["error"] = "scan failed"

    with pytest.raises(SystemExit) as exc:
        _run_batch_cli(monkeypatch, root, "json", "--lang", "zh")

    assert exc.value.code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["batch"]["enhancements"]["language_detection"] == "manual-override"
    assert payload["batch"]["enhancements"]["languages_detected"] == {}
    assert payload["skills"][0]["execution_successful"] is False


@pytest.mark.parametrize("format", ["json", "markdown"])
def test_batch_cli_stdout_contains_only_the_requested_report(
    batch_cli, monkeypatch: pytest.MonkeyPatch, capsys, format: str
) -> None:
    root, _ = batch_cli
    _run_batch_cli(monkeypatch, root, format)

    captured = capsys.readouterr()
    if format == "json":
        assert json.loads(captured.out)["skills"][0]["skill"]["name"] == "example"
    else:
        assert captured.out.startswith("# SkillSpector Batch Scan Report")
    assert "[1/1]" not in captured.out
    assert "SkillSpector Batch Scan" in captured.err
    assert "[1/1]" in captured.err


def test_batch_cli_terminal_keeps_progress_and_report_on_stdout(
    batch_cli, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    root, _ = batch_cli
    _run_batch_cli(monkeypatch, root, "terminal")

    captured = capsys.readouterr()
    assert "[1/1]" in captured.out
    assert "Terminal report" in captured.out
    assert captured.err == ""


@pytest.mark.parametrize("format", ["terminal", "json", "markdown"])
def test_batch_cli_language_warning_goes_to_stderr(
    batch_cli, monkeypatch: pytest.MonkeyPatch, capsys, format: str
) -> None:
    root, entry = batch_cli
    entry["skill"]["language"] = "zh"
    _run_batch_cli(monkeypatch, root, format)

    captured = capsys.readouterr()
    assert "WARNING:" in captured.err
    assert "non-English skill" in captured.err
    assert "WARNING:" not in captured.out
    if format == "json":
        assert json.loads(captured.out)["skills"][0]["skill"]["language"] == "zh"


@pytest.mark.parametrize("error,score,exit_code", [("scan failed", 0, 2), (None, 85, 1)])
def test_batch_cli_json_remains_parseable_when_exit_status_is_nonzero(
    batch_cli,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
    error: str | None,
    score: int,
    exit_code: int,
) -> None:
    root, entry = batch_cli
    entry["risk_assessment"]["score"] = score
    if error:
        entry["error"] = error
    with pytest.raises(SystemExit) as exc:
        _run_batch_cli(monkeypatch, root, "json")

    assert exc.value.code == exit_code
    captured = capsys.readouterr()
    assert json.loads(captured.out)["skills"][0]["risk_assessment"]["score"] == score
    assert "[1/1]" in captured.err


@pytest.mark.parametrize("format", ["json", "markdown"])
def test_batch_cli_output_file_leaves_stdout_empty(
    batch_cli, monkeypatch: pytest.MonkeyPatch, capsys, tmp_path: Path, format: str
) -> None:
    root, _ = batch_cli
    output = tmp_path / "report.txt"
    _run_batch_cli(monkeypatch, root, format, "--output", str(output))

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Batch report saved to:" in captured.err
    if format == "json":
        assert json.loads(output.read_text(encoding="utf-8"))["batch"]["total_skills"] == 1
    else:
        assert output.read_text(encoding="utf-8").startswith("# SkillSpector Batch Scan Report")


@pytest.mark.parametrize("format", ["terminal", "json"])
def test_batch_cli_validation_errors_go_to_stderr(
    batch_cli, monkeypatch: pytest.MonkeyPatch, capsys, format: str
) -> None:
    root, _ = batch_cli
    with pytest.raises(SystemExit) as exc:
        _run_batch_cli(monkeypatch, root / "missing", format)

    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "is not a directory" in " ".join(captured.err.split())


@pytest.mark.parametrize("workers", ["0", "-2"])
def test_batch_cli_rejects_nonpositive_worker_counts(
    batch_cli, monkeypatch: pytest.MonkeyPatch, capsys, tmp_path: Path, workers: str
) -> None:
    root, _ = batch_cli
    output = tmp_path / "report.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "batch_scan",
            str(root),
            "--no-llm",
            "--format",
            "json",
            "--workers",
            workers,
            "--output",
            str(output),
        ],
    )

    with pytest.raises(SystemExit) as exc:
        batch_scan._main_impl()

    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--workers must be a positive integer" in captured.err
    assert "SkillSpector Batch Scan" not in captured.err
    assert not output.exists()


def test_batch_cli_reuses_rendered_additional_report_format(
    batch_cli, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root, _ = batch_cli
    render_json = Mock(wraps=batch_scan.format_json)
    render_markdown = Mock(wraps=batch_scan.format_markdown)
    monkeypatch.setattr(batch_scan, "format_json", render_json)
    monkeypatch.setattr(batch_scan, "format_markdown", render_markdown)
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    primary_copy = tmp_path / "extra.md"

    _run_batch_cli(
        monkeypatch,
        root,
        "markdown",
        "--report",
        f"json={first}",
        "--report",
        f"markdown={primary_copy}",
        "--report",
        f"json={second}",
    )

    render_json.assert_called_once()
    render_markdown.assert_called_once()
    assert first.read_bytes() == second.read_bytes()
    assert json.loads(first.read_bytes())["batch"]["total_skills"] == 1
    assert primary_copy.read_text(encoding="utf-8").startswith("# SkillSpector Batch Scan Report")
