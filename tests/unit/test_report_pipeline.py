# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Standalone contracts for incremental report rendering and writing."""

from copy import deepcopy
from io import StringIO
from unittest.mock import Mock

import pytest
from rich.console import Console

from skillspector import cli
from skillspector.file_output import write_text_no_follow
from skillspector.nodes import report as report_module
from skillspector.report_pipeline import _render_reports, _write_report, _write_reports
from skillspector.state import PreparedReport


def _consoles():
    out, err = StringIO(), StringIO()
    return (
        Console(file=out, force_terminal=False, width=200),
        Console(file=err, force_terminal=False, width=200),
        out,
        err,
    )


def _body(result):
    return result["report_body"]


def test_render_is_incremental_and_same_format_uses_result_without_snapshot(tmp_path):
    result = {"report_body": "registry JSON"}  # Registry has no PreparedReport.
    render = Mock(side_effect=lambda source, choice: {"report_body": f"{choice} body"})
    body = Mock(side_effect=_body)
    reports = [("json", tmp_path / "same"), ("markdown", tmp_path / "other")]
    iterator = _render_reports(result, "json", None, reports, render=render, body=body)
    render.assert_not_called()
    body.assert_not_called()
    assert next(iterator) == ("json", None, "registry JSON", True)
    render.assert_not_called()
    assert next(iterator) == ("json", tmp_path / "same", "registry JSON", False)
    render.assert_not_called()
    assert next(iterator) == ("markdown", tmp_path / "other", "markdown body", False)
    render.assert_called_once_with(result, "markdown")
    assert body.call_args_list[0].args[0] is result
    assert body.call_args_list[1].args[0] is result
    with pytest.raises(StopIteration):
        next(iterator)


@pytest.mark.parametrize("format", ["terminal", "json"])
@pytest.mark.parametrize("file_output", [False, True])
def test_writer_preserves_literal_content_and_notification_streams(
    format, file_output, tmp_path, capsys
):
    # Nonterminal formats share a writer branch; the CLI suite covers all four.
    content = "[red]literal[/red] :smile: ä\nsecond line\n"
    primary = tmp_path / "primary [red] :smile:" if file_output else None
    extra = tmp_path / "extra [red] :smile:\x1b"
    console, err_console, out, err = _consoles()
    stream = _render_reports(
        {"report_body": content},
        format,
        primary,
        [(format, extra)],
        render=Mock(side_effect=AssertionError("same format must not render again")),
        body=_body,
    )
    _write_reports(
        stream,
        console=console,
        err_console=err_console,
        writer=write_text_no_follow,
        literal_line=cli._literal_line,
    )
    stdout = capsys.readouterr().out
    assert extra.read_bytes() == content.encode()
    assert err.getvalue() == f"Report saved to: {extra!s}".replace("\x1b", "\\x1b") + "\n"
    if file_output:
        assert primary.read_bytes() == content.encode()
        assert (
            out.getvalue()
            == ("\n" if format == "terminal" else "") + f"Report saved to: {primary}\n"
        )
        assert stdout == ""
    elif format == "terminal":
        assert out.getvalue() == content + "\n" and stdout == ""
    else:
        assert out.getvalue() == "" and stdout == content + "\n"


@pytest.mark.parametrize("failure", ["render", "write"])
def test_failure_preserves_prior_outputs_and_stops_later_work(tmp_path, failure):
    primary, first, failed, later = (
        tmp_path / name for name in ("primary", "first", "failed", "later")
    )
    events = []

    def render(result, format):
        events.append(("render", format))
        if failure == "render" and format == "sarif":
            raise ValueError("render failed")
        return {"report_body": format}

    def writer(path, content):
        events.append(("write", path, content))
        if failure == "write" and path == failed:
            raise OSError("write failed")
        write_text_no_follow(path, content)

    console, err_console, out, err = _consoles()
    stream = _render_reports(
        {"report_body": "primary"},
        "json",
        primary,
        [("markdown", first), ("sarif", failed), ("terminal", later)],
        render=render,
        body=_body,
    )
    with pytest.raises(ValueError if failure == "render" else OSError, match=f"{failure} failed"):
        _write_reports(
            stream,
            console=console,
            err_console=err_console,
            writer=writer,
            literal_line=cli._literal_line,
        )
    assert events == [
        ("write", primary, "primary"),
        ("render", "markdown"),
        ("write", first, "markdown"),
        ("render", "sarif"),
    ] + ([("write", failed, "sarif")] if failure == "write" else [])
    assert primary.read_bytes() == b"primary" and first.read_bytes() == b"markdown"
    assert not failed.exists() and not later.exists()
    assert out.getvalue() == f"Report saved to: {primary}\n"
    assert err.getvalue() == f"Report saved to: {first}\n"


def test_no_follow_failure_preserves_primary_and_target(tmp_path):
    primary, target, link = (tmp_path / name for name in ("primary", "target", "link"))
    target.write_bytes(b"untouched")
    link.symlink_to(target)
    console, err_console, out, err = _consoles()
    reports = [("json", primary, "first", True), ("json", link, "bad", False)]
    with pytest.raises(ValueError, match="non-regular"):
        _write_reports(
            reports,
            console=console,
            err_console=err_console,
            writer=write_text_no_follow,
            literal_line=cli._literal_line,
        )
    assert primary.read_bytes() == b"first"
    assert target.read_bytes() == b"untouched"
    assert link.is_symlink()
    assert out.getvalue() == f"Report saved to: {primary}\n" and err.getvalue() == ""


def test_writer_direct_stdout_print_is_injectable():
    console, err_console, out, err = _consoles()
    print_fn = Mock()
    writer = Mock()
    _write_report(
        "json",
        None,
        '{"x": 1}',
        True,
        console=console,
        err_console=err_console,
        writer=writer,
        literal_line=cli._literal_line,
        stdout_print=print_fn,
    )
    print_fn.assert_called_once_with('{"x": 1}')
    writer.assert_not_called()
    assert out.getvalue() == err.getvalue() == ""


def test_primary_write_failure_does_not_render_any_alternatives(tmp_path):
    render = Mock(side_effect=AssertionError("unexpected render"))
    writer = Mock(side_effect=OSError("primary failed"))
    console, err_console, out, err = _consoles()
    stream = _render_reports(
        {"report_body": "primary"},
        "json",
        tmp_path / "primary",
        [("markdown", tmp_path / "alternative")],
        render=render,
        body=_body,
    )
    with pytest.raises(OSError, match="primary failed"):
        _write_reports(
            stream,
            console=console,
            err_console=err_console,
            writer=writer,
            literal_line=cli._literal_line,
        )
    render.assert_not_called()
    assert out.getvalue() == err.getvalue() == ""


def test_cli_body_fallback_is_applied_independently_and_lazily(tmp_path):
    result = {"sarif_report": {"version": "2.1.0"}}
    rendered = {"sarif_report": {"runs": []}}
    render = Mock(return_value=rendered)
    stream = _render_reports(
        result,
        cli.FormatChoice.sarif,
        None,
        [(cli.FormatChoice.json, tmp_path / "json")],
        render=render,
        body=cli._result_body,
    )
    assert next(stream)[2] == '{\n  "version": "2.1.0"\n}'
    render.assert_not_called()
    assert next(stream)[2] == '{\n  "runs": []\n}'
    render.assert_called_once_with(result, cli.FormatChoice.json)


@pytest.mark.parametrize(
    "result",
    [
        {"report_body": "", "prepared_report": "invalid", "sarif_report": {"version": "2.1.0"}},
        {"prepared_report": "invalid", "sarif_report": {"version": "2.1.0"}},
        {"sarif_report": {"version": "2.1.0"}},
        {
            "report_body": "",
            "prepared_report": PreparedReport(b"snapshot"),
            "sarif_report": {"version": "2.1.0"},
        },
    ],
)
def test_legacy_sarif_fallback_does_not_trigger_primary_render(result, tmp_path):
    render = Mock(side_effect=AssertionError("unexpected render"))
    stream = _render_reports(
        result,
        "sarif",
        None,
        [("sarif", tmp_path / "same")],
        render=render,
        body=cli._result_body,
    )
    assert [entry[2] for entry in stream] == ['{\n  "version": "2.1.0"\n}'] * 2
    render.assert_not_called()


def test_snapshot_primary_render_failure_prevents_all_writes(tmp_path):
    render = Mock(side_effect=ValueError("primary render failed"))
    writer = Mock()
    console, err_console, out, err = _consoles()
    stream = _render_reports(
        {"prepared_report": PreparedReport(b"snapshot")},
        "json",
        tmp_path / "primary",
        [("markdown", tmp_path / "extra")],
        render=render,
        body=_body,
    )
    with pytest.raises(ValueError, match="primary render failed"):
        _write_reports(
            stream,
            console=console,
            err_console=err_console,
            writer=writer,
            literal_line=cli._literal_line,
        )
    render.assert_called_once()
    writer.assert_not_called()
    assert out.getvalue() == err.getvalue() == ""


@pytest.mark.parametrize("format", list(cli.FormatChoice))
def test_real_snapshot_can_render_primary_after_body_removal(format, tmp_path):
    state = {
        "skill_path": str(tmp_path),
        "manifest": {"name": "offline"},
        "findings": [],
        "use_llm": False,
        "llm_requested": False,
        "output_format": format.value,
    }
    prepared = report_module.report(state)
    expected_body = prepared["report_body"]
    result = {**state, **prepared}
    del result["report_body"]
    original = deepcopy(result)
    render = Mock(wraps=cli._render_report)
    stream = _render_reports(
        result,
        format,
        None,
        [(format, tmp_path / "same")],
        render=render,
        body=cli._result_body,
    )
    assert [entry[2] for entry in stream] == [expected_body, expected_body]
    render.assert_called_once_with(result, format)
    assert result == original


def test_snapshot_primary_render_write_and_alternative_render_are_interleaved(tmp_path):
    events = []
    original = {"prepared_report": PreparedReport(b"snapshot"), "sarif_report": {}}
    primary = tmp_path / "primary"
    same = tmp_path / "same"
    other = tmp_path / "other"

    def render(result, format):
        assert result is original
        events.append(("render", format))
        return {"report_body": format}

    def writer(path, content):
        events.append(("write", path, content))
        write_text_no_follow(path, content)

    console, err_console, _, _ = _consoles()
    stream = _render_reports(
        original,
        "json",
        primary,
        [("json", same), ("markdown", other)],
        render=render,
        body=_body,
    )
    _write_reports(
        stream,
        console=console,
        err_console=err_console,
        writer=writer,
        literal_line=cli._literal_line,
    )
    assert events == [
        ("render", "json"),
        ("write", primary, "json"),
        ("write", same, "json"),
        ("render", "markdown"),
        ("write", other, "markdown"),
    ]
