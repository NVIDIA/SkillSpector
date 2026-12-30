# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline checks for the extracted, stage-local destination policies."""

import os
import zipfile
from unittest.mock import Mock

import pytest

from skillspector import report_destinations as destinations
from skillspector.file_output import write_text_no_follow
from skillspector.multi_skill import (
    MultiSkillDetectionLimitation,
    MultiSkillDetectionResult,
    SkillDirectory,
)
from skillspector.report_outputs import parse_reports


@pytest.fixture
def skill(tmp_path):
    root = tmp_path / "skill"
    root.mkdir()
    (root / "SKILL.md").write_bytes(b"# manifest\r\n")
    (root / "helper.py").write_bytes(b"print('helper')\r\n")
    return root


def _reports(path):
    return parse_reports([f"json={path}"], ("json",))


@pytest.mark.parametrize("filename", ["SKILL.md", "helper.py"])
@pytest.mark.parametrize("alias", ["direct", "missing", "hardlink"])
@pytest.mark.parametrize("primary", [False, True])
def test_input_aliases_preserve_bytes(skill, tmp_path, filename, alias, primary):
    source = skill / filename
    original = source.read_bytes()
    path = source
    if alias == "missing":
        path = skill / "missing" / ".." / filename
    elif alias == "hardlink":
        path = tmp_path / "hardlink"
        os.link(source, path)
    # Production normalizes the primary before validation and uses parse_reports
    # for the additional destinations.
    reports = _reports(path)
    normalized = reports[0][1]
    with pytest.raises(ValueError, match="--output points to the input file"):
        destinations._validate_report_destinations(
            skill, normalized if primary else None, [] if primary else reports
        )
    assert source.read_bytes() == original


@pytest.mark.parametrize("kind", ["file", "zip"])
@pytest.mark.parametrize("primary", [False, True])
def test_file_and_zip_input_identity(tmp_path, kind, primary):
    source = tmp_path / ("skill.zip" if kind == "zip" else "SKILL.md")
    if kind == "zip":
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("SKILL.md", "# skill\n")
    else:
        source.write_bytes(b"# skill\r\n")
    original = source.read_bytes()
    link = tmp_path / "input-hardlink"
    os.link(source, link)
    reports = _reports(link)
    with pytest.raises(ValueError, match="--output points to the input file"):
        destinations._validate_report_destinations(
            source, reports[0][1] if primary else None, [] if primary else reports
        )
    assert source.read_bytes() == original


def test_scan_destinations_protect_regular_files_but_baseline_stage_is_separate(skill):
    ordinary = skill / "notes.txt"
    ordinary.write_bytes(b"old\r\n")
    for output, reports in ((ordinary, []), (None, [("json", ordinary)])):
        with pytest.raises(ValueError, match="--output points to the input file"):
            destinations._validate_report_destinations(skill, output, reports)
    # Baseline generation deliberately excludes its own output from scan input.
    destinations._validate_report_destination(skill, ordinary)
    assert ordinary.read_bytes() == b"old\r\n"


def test_existing_directory_diagnostic_precedes_input_collision(skill):
    with pytest.raises(ValueError) as exc:
        destinations._validate_report_destinations(skill, skill, [("json", skill / "SKILL.md")])
    assert str(exc.value) == (
        f"--output points to a non-regular path {str(skill)!r}. "
        "Choose a regular file path for the report."
    )


def test_original_symlink_dotdot_identity_is_checked(tmp_path):
    source = tmp_path / "original" / "SKILL.md"
    source.parent.mkdir()
    source.write_bytes(b"preserve\r\n")
    (source.parent / "child").mkdir()
    output_root = tmp_path / "output"
    output_root.mkdir()
    (output_root / "linked").symlink_to(source.parent / "child", target_is_directory=True)
    raw = output_root / "linked" / ".." / source.name
    with pytest.raises(ValueError, match="--output points to the input file"):
        destinations._validate_report_destination(source, raw)
    assert source.read_bytes() == b"preserve\r\n"


@pytest.mark.parametrize("kind", ["leaf", "parent"])
def test_parser_retains_untrusted_symlink_for_no_follow_writer(skill, tmp_path, kind):
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    protected = target_dir / "report.json"
    protected.write_bytes(b"protected\r\n")
    link = tmp_path / "link"
    if kind == "leaf":
        link.symlink_to(protected)
        output = link
    else:
        link.symlink_to(target_dir, target_is_directory=True)
        output = link / protected.name
    reports = _reports(output)
    assert reports[0][1] == output
    destinations._validate_report_destinations(skill, None, reports)
    with pytest.raises(ValueError, match="symlink|non-regular output"):
        write_text_no_follow(reports[0][1], "new")
    assert protected.read_bytes() == b"protected\r\n"
    assert (skill / "SKILL.md").read_bytes() == b"# manifest\r\n"


def test_replaceable_and_new_files_are_allowed(skill, tmp_path):
    old = tmp_path / "existing.json"
    old.write_bytes(b"old")
    new = tmp_path / "new.json"
    destinations._validate_report_destinations(skill, old, [("json", new)])
    write_text_no_follow(old, "new primary")
    write_text_no_follow(new, "new extra")
    assert old.read_bytes() == b"new primary"
    assert new.read_bytes() == b"new extra"
    assert (skill / "SKILL.md").read_bytes() == b"# manifest\r\n"


def _detection(children, *, complete):
    limitations = () if complete else (MultiSkillDetectionLimitation("limit", "entries"),)
    return MultiSkillDetectionResult(
        is_multi_skill=True,
        skills=[SkillDirectory(path, path.name, path.name) for path in children],
        limitations=limitations,
    )


@pytest.mark.parametrize("complete", [True, False])
def test_recursive_checks_all_children_before_budget_or_incomplete_fallback(
    skill, tmp_path, complete
):
    other = tmp_path / "later"
    other.mkdir()
    manifest = other / "SKILL.md"
    manifest.write_bytes(b"later child\r\n")
    detection = _detection([skill, other], complete=complete)
    # The second child represents one that max-skills would later omit.
    with pytest.raises(ValueError, match="--output points to the input file"):
        destinations._validate_recursive_report_destinations(
            detection, None, _reports(other / "missing" / ".." / "SKILL.md")
        )
    assert manifest.read_bytes() == b"later child\r\n"


def test_incomplete_discovery_fails_closed_only_for_existing_paths(skill, tmp_path):
    detection = _detection([skill], complete=False)
    existing = tmp_path / "existing"
    existing.write_bytes(b"existing\r\n")
    message = "Cannot verify --output is separate from skill inputs. Choose a new output path."
    with pytest.raises(ValueError) as exc:
        destinations._validate_recursive_report_destinations(detection, None, _reports(existing))
    assert str(exc.value) == message
    destinations._validate_recursive_report_destinations(
        detection, tmp_path / "new", [("json", tmp_path / "new-extra")]
    )
    destinations._validate_recursive_report_destinations(
        _detection([skill], complete=True), existing, []
    )
    assert existing.read_bytes() == b"existing\r\n"


def test_remote_stage_skips_local_checks_but_baseline_stage_remains_independent(tmp_path):
    baseline = tmp_path / "baseline.yaml"
    baseline.write_bytes(b"baseline\r\n")
    reports = _reports(baseline)
    destinations._validate_report_destinations(None, None, reports)
    with pytest.raises(ValueError, match="--output points to the input file"):
        destinations._validate_report_destinations(
            baseline, None, reports, additional_directory_rule=False
        )
    assert baseline.read_bytes() == b"baseline\r\n"


def test_alias_discovery_failure_propagates_before_later_checks(skill, tmp_path, monkeypatch):
    first = tmp_path / "first"
    first.write_bytes(b"first")
    later = skill / "SKILL.md"
    message = "Cannot verify --output is separate from skill inputs. Choose a new output path."
    probe = Mock(side_effect=ValueError(message))
    monkeypatch.setattr(destinations, "is_skill_input_alias", probe)
    with pytest.raises(ValueError) as exc:
        destinations._validate_report_destinations(skill, first, [("json", later)])
    assert str(exc.value) == message
    probe.assert_called_once_with(skill, first, include_helpers=True)
    assert first.read_bytes() == b"first"
    assert later.read_bytes() == b"# manifest\r\n"


def test_destinations_validate_primary_then_each_additional_path(skill, tmp_path):
    primary, first, later = (tmp_path / name for name in ("primary", "first", "later"))
    calls = []

    def validate(source, destination):
        assert source == skill
        calls.append(destination)
        if destination == first:
            raise ValueError("first additional refused")

    with pytest.raises(ValueError, match="first additional refused"):
        destinations._validate_report_destinations(
            skill,
            primary,
            [("json", first), ("sarif", later)],
            validate_destination=validate,
            validate_additional=validate,
        )
    assert calls == [primary, first]
