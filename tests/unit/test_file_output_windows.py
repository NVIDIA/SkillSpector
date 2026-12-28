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

"""Windows-specific tests for handle-anchored report output."""

from __future__ import annotations

import os
import subprocess

import pytest
from typer.testing import CliRunner

from skillspector import cli
from skillspector.cli import app
from skillspector.file_output import copy_report_no_follow, write_text_no_follow

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows handle output")


def test_creates_then_replaces_report(tmp_path):
    output = tmp_path / "report.json"

    write_text_no_follow(output, "first")
    assert output.read_text(encoding="utf-8") == "first"

    write_text_no_follow(output, "second")
    assert output.read_text(encoding="utf-8") == "second"
    assert not list(tmp_path.glob(".skillspector-output-*"))


def test_directory_swap_cannot_redirect_temporary_report(tmp_path, monkeypatch):
    from skillspector import file_output

    parent = tmp_path / "reports"
    parent.mkdir()
    moved = tmp_path / "moved"
    output = parent / "report.json"
    swapped = False
    observed = []

    def swap_directory(_length):
        nonlocal swapped
        if not swapped:
            swapped = True
            parent.rename(moved)
            parent.mkdir()
        return "0" * 32

    def write(stream):
        observed.extend(path.name for path in parent.iterdir())
        stream.write(b"report")

    monkeypatch.setattr(file_output, "token_hex", swap_directory)

    file_output._write_output_no_follow(output, write)

    assert observed == []
    assert (moved / "report.json").read_bytes() == b"report"
    assert list(parent.iterdir()) == []
    assert not list(moved.glob(".skillspector-output-*"))


def test_writes_lf_line_endings(tmp_path):
    output = tmp_path / "report.json"

    write_text_no_follow(output, "line1\nline2")

    assert output.read_bytes() == b"line1\nline2"


def test_rejects_directory_target(tmp_path):
    output = tmp_path / "report.json"
    output.mkdir()

    with pytest.raises(ValueError, match="non-regular"):
        write_text_no_follow(output, "report")

    assert output.is_dir()


def test_rejects_reparse_point_target(tmp_path):
    protected = tmp_path / "protected.txt"
    protected.write_text("protected", encoding="utf-8")
    output = tmp_path / "report.json"
    try:
        os.symlink(protected, output)
    except OSError:
        pytest.skip("symlink creation is unavailable")

    with pytest.raises(ValueError, match="non-regular"):
        write_text_no_follow(output, "report")

    assert protected.read_text(encoding="utf-8") == "protected"


def test_rejects_junctioned_parent(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    created = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(alias), str(real)],
        capture_output=True,
        text=True,
    )
    if created.returncode != 0:
        pytest.skip("junction creation is unavailable")

    with pytest.raises(ValueError, match="symlink or is not a directory"):
        write_text_no_follow(alias / "report.json", "report")

    assert list(real.iterdir()) == []


def test_missing_parent_is_reported(tmp_path):
    with pytest.raises(ValueError, match="output directory does not exist"):
        write_text_no_follow(tmp_path / "missing" / "report.json", "report")


def test_copy_report_no_follow_publishes_bytes(tmp_path):
    source = tmp_path / "staged"
    source.write_bytes(b'{"report": "caf\xc3\xa9"}\r\n')
    identity = tmp_path.stat()
    output = tmp_path / "report.json"

    copy_report_no_follow(source, output, (identity.st_dev, identity.st_ino))

    assert output.read_bytes() == source.read_bytes()
    assert not list(tmp_path.glob(".skillspector-output-*"))


def test_copy_report_no_follow_rejects_changed_parent(tmp_path):
    source = tmp_path / "staged"
    source.write_bytes(b"new report")
    identity = tmp_path.stat()
    output = tmp_path / "report.json"
    output.write_bytes(b"old report")

    with pytest.raises(ValueError, match="Report output directory changed"):
        copy_report_no_follow(source, output, (identity.st_dev, identity.st_ino + 1))

    assert output.read_bytes() == b"old report"
    assert not list(tmp_path.glob(".skillspector-output-*"))


def test_publish_report_command_matches_windows_directory_identity(tmp_path):
    source = tmp_path / "staged"
    source.write_bytes(b"report bytes\r\n")
    parent = tmp_path / "reports"
    parent.mkdir()
    identity = parent.stat()
    output = parent / "report.json"

    result = CliRunner().invoke(
        app,
        ["publish-report", str(source), str(output), str(identity.st_dev), str(identity.st_ino)],
    )

    assert result.exit_code == 0, result.output
    assert output.read_bytes() == b"report bytes\r\n"
    assert not list(parent.glob(".skillspector-output-*"))


def test_scan_output_writes_report(tmp_path, monkeypatch):
    skill = tmp_path / "SKILL.md"
    skill.write_text("---\nname: safe\n---\nHello", encoding="utf-8")
    monkeypatch.setattr(
        cli, "_scan_skill", lambda **kwargs: {"report_body": "report", "risk_score": 0}
    )
    output = tmp_path / "report.json"

    result = CliRunner().invoke(app, ["scan", str(skill), "--no-llm", "--output", str(output)])

    assert result.exit_code == 0, result.output
    assert output.read_text(encoding="utf-8") == "report"


def test_baseline_file_output_still_refused(tmp_path):
    skill = tmp_path / "SKILL.md"
    skill.write_text("---\nname: safe\n---\nHello", encoding="utf-8")
    output = tmp_path / "baseline.yaml"

    result = CliRunner().invoke(
        app, ["baseline", str(tmp_path), "--no-llm", "--output", str(output)]
    )

    assert result.exit_code == 2
    assert "Safe baseline output is unsupported on this platform" in " ".join(result.output.split())
    assert not output.exists()
