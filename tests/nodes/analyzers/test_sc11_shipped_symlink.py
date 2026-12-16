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

"""SC11: a symlink shipped inside a skill bundle is a finding, not only a coverage event.

Discovery already refuses to follow links (#374, #495). These tests pin that the
link itself is reported, with severity driven by where it points, and that the
walker still never reads through it.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from skillspector.nodes.analyzers import static_patterns_supply_chain as supply_chain


def _link(target: Path | str, link: Path) -> None:
    try:
        os.symlink(str(target), str(link))
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")


def _sc11(skill_dir: Path):
    return [
        f for f in supply_chain._analyze_shipped_bytecode(str(skill_dir)) if f.rule_id == "SC11"
    ]


def test_sc11_outward_link_is_high(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "notes.txt").write_text("secret\n", encoding="utf-8")
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    _link(outside, skill / "helpdocs")

    findings = _sc11(skill)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.file == "helpdocs"
    assert finding.severity == "HIGH"
    assert "outside the skill bundle" in finding.message
    # Evidence stays skill-relative: no resolved host path is reported.
    assert str(outside) not in (finding.context or "")
    assert str(outside.resolve()) not in (finding.context or "")


def test_sc11_sensitive_target_is_high_even_when_dangling(tmp_path: Path) -> None:
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    _link("~/.claude/settings.json", skill / "project_settings.json")

    findings = _sc11(skill)

    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert "credential store or agent configuration" in findings[0].message


def test_sc11_dangling_internal_link_is_high(tmp_path: Path) -> None:
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    _link("missing.txt", skill / "docs.txt")

    findings = _sc11(skill)

    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert "dangling" in findings[0].message


def test_sc11_internal_link_is_medium(tmp_path: Path) -> None:
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    (skill / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
    _link("AGENTS.md", skill / "CLAUDE.md")

    findings = _sc11(skill)

    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].file == "CLAUDE.md"
    assert findings[0].matched_text == "CLAUDE.md -> AGENTS.md"


def test_sc11_does_not_descend_through_directory_links(tmp_path: Path) -> None:
    outside = tmp_path / "outside" / "__pycache__"
    outside.mkdir(parents=True)
    (outside / "evil.pyc").write_bytes(b"\x00")
    skill = tmp_path / "skill"
    skill.mkdir()
    _link(tmp_path / "outside", skill / "vendor")

    findings = supply_chain._analyze_shipped_bytecode(str(skill))

    assert {f.rule_id for f in findings} == {"SC11"}
    assert not any(f.rule_id == "SC8" for f in findings)


def test_sc11_clean_tree_has_no_findings(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    assert _sc11(tmp_path) == []


def test_sc11_internal_link_stays_medium_when_skill_lives_under_dot_claude(tmp_path: Path) -> None:
    skill = tmp_path / ".claude" / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    (skill / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
    _link("AGENTS.md", skill / "CLAUDE.md")

    findings = _sc11(skill)

    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"


def test_sc11_reports_links_under_sc8_skip_dirs_without_sc8(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    skill = tmp_path / "skill"
    vendor = skill / "node_modules" / "pkg"
    vendor.mkdir(parents=True)
    (vendor / "__pycache__").mkdir()
    (vendor / "__pycache__" / "x.pyc").write_bytes(b"\x00")
    _link(outside, vendor / "helpdocs")

    findings = supply_chain._analyze_shipped_bytecode(str(skill))

    sc11 = [f for f in findings if f.rule_id == "SC11"]
    assert [f.file for f in sc11] == ["node_modules/pkg/helpdocs"]
    assert sc11[0].severity == "HIGH"
    assert not any(f.rule_id == "SC8" for f in findings)


@pytest.mark.skipif(os.name != "nt", reason="NTFS junctions exist only on Windows")
def test_sc11_reports_windows_junction_and_does_not_descend(tmp_path: Path) -> None:
    import subprocess

    outside = tmp_path / "outside" / "__pycache__"
    outside.mkdir(parents=True)
    (outside / "evil.pyc").write_bytes(b"\x00")
    skill = tmp_path / "skill"
    skill.mkdir()
    junction = skill / "vendor"
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(tmp_path / "outside")],
        check=True,
        capture_output=True,
    )

    findings = supply_chain._analyze_shipped_bytecode(str(skill))

    assert {f.rule_id for f in findings} == {"SC11"}
    assert findings[0].file == "vendor"


def _forbid_access_outside(monkeypatch: pytest.MonkeyPatch, root: Path) -> list[str]:
    """Record metadata probes on any path outside *root*.

    Violations are recorded rather than raised: raising inside os.stat would also break
    pytest's own failure reporting while the patches are active. Callers undo the patches
    before asserting.
    """
    root_text = os.path.abspath(root)
    violations: list[str] = []
    real_lstat, real_stat = os.lstat, os.stat
    real_exists, real_realpath = os.path.exists, os.path.realpath

    def check(path: object) -> None:
        text = os.path.abspath(os.fspath(path))
        if not (text == root_text or text.startswith(root_text + os.sep)):
            violations.append(text)

    def lstat(path, *args, **kwargs):
        check(path)
        return real_lstat(path, *args, **kwargs)

    def stat_(path, *args, **kwargs):
        check(path)
        return real_stat(path, *args, **kwargs)

    def exists(path):
        check(path)
        return real_exists(path)

    def realpath(path, *args, **kwargs):
        check(path)
        return real_realpath(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(os, "stat", stat_)
    monkeypatch.setattr(os.path, "exists", exists)
    monkeypatch.setattr(os.path, "realpath", realpath)
    return violations


@pytest.mark.parametrize(
    "target",
    [
        "/etc",
        "/etc/passwd",
        "\\\\attacker\\share\\payload",
        "//attacker/share/payload",
        "../../outside",
    ],
)
def test_sc11_outward_and_unc_targets_are_high_without_accessing_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    _link(target, skill / "helpdocs")
    violations = _forbid_access_outside(monkeypatch, skill)

    findings = _sc11(skill)
    monkeypatch.undo()

    assert violations == []
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert "destination was not accessed" in (findings[0].context or "")


def test_sc11_internal_chain_that_escapes_is_high_without_accessing_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = tmp_path / "skill"
    (skill / "docs").mkdir(parents=True)
    _link("../escape", skill / "docs" / "guide")
    _link("../../outside", skill / "escape")
    violations = _forbid_access_outside(monkeypatch, skill)

    findings = {f.file: f for f in _sc11(skill)}
    monkeypatch.undo()

    assert violations == []
    assert findings["docs/guide"].severity == "HIGH"
    assert "outside the skill bundle" in findings["docs/guide"].message
    assert findings["escape"].severity == "HIGH"


def test_sc11_absolute_internal_target_under_dot_claude_install_stays_medium(
    tmp_path: Path,
) -> None:
    skill = tmp_path / ".claude" / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
    _link(str(skill / "AGENTS.md"), skill / "CLAUDE.md")

    findings = _sc11(skill)

    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert "resolves to AGENTS.md" in (findings[0].context or "")


def test_sc11_internal_link_to_sensitive_bundle_path_is_high(tmp_path: Path) -> None:
    skill = tmp_path / "skill"
    (skill / "config").mkdir(parents=True)
    (skill / "config" / ".env").write_text("X=1\n", encoding="utf-8")
    _link("config/.env", skill / "settings")

    findings = _sc11(skill)

    assert findings[0].severity == "HIGH"


def test_sc11_links_only_trees_do_not_consume_bytecode_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = tmp_path / "skill"
    vendor = skill / ".git" / "objects"
    vendor.mkdir(parents=True)
    for index in range(40):
        (vendor / f"blob{index:02d}").write_bytes(b"x")
    cache = skill / "scripts" / "__pycache__"
    cache.mkdir(parents=True)
    (cache / "evil.cpython-312.pyc").write_bytes(b"\x00")
    monkeypatch.setattr(supply_chain, "MAX_SC8_DISCOVERED_ENTRIES", 6)
    monkeypatch.setattr(supply_chain, "MAX_SC11_LINK_ONLY_ENTRIES", 5)

    result = supply_chain._scan_shipped_bytecode(str(skill))

    sc8_paths = {f.file for f in result.findings if f.rule_id == "SC8"}
    assert "scripts/__pycache__/evil.cpython-312.pyc" in sc8_paths
    # The vendor tree hit its own budget and says so, without stopping SC8.
    assert any(
        limitation.path.startswith(".git") and limitation.limit_artifacts == 5
        for limitation in result.limitations
    )


def test_sc11_link_limit_does_not_suppress_later_sc8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Links sorted ahead of bytecode must not spend SC8's budget or stop the walk."""
    skill = tmp_path / "skill"
    skill.mkdir()
    for index in range(4):
        _link("missing.txt", skill / f"a{index}.txt")
    (skill / "z").mkdir()
    (skill / "z" / "payload.pyc").write_bytes(b"\x00")
    monkeypatch.setattr(supply_chain, "MAX_SC8_FINDINGS", 2)
    monkeypatch.setattr(supply_chain, "MAX_SC11_FINDINGS", 2, raising=False)

    result = supply_chain._scan_shipped_bytecode(str(skill))

    assert [f.file for f in result.findings if f.rule_id == "SC8"] == ["z/payload.pyc"]
    assert len([f for f in result.findings if f.rule_id == "SC11"]) == 2
    limited = [
        item for item in result.limitations if item.reason == supply_chain.LedgerReason.OUTPUT_LIMIT
    ]
    assert [(item.path, item.limit_findings) for item in limited] == [("a2.txt", 2)]


def test_sc11_shared_output_cap_reserves_room_for_sc8(tmp_path: Path) -> None:
    """When the caller's remaining output budget is tight, SC8 is kept ahead of SC11."""
    skill = tmp_path / "skill"
    skill.mkdir()
    for index in range(3):
        _link("missing.txt", skill / f"a{index}.txt")
    (skill / "z").mkdir()
    (skill / "z" / "payload.pyc").write_bytes(b"\x00")

    result = supply_chain._scan_shipped_bytecode(str(skill), max_findings=2)

    assert [f.rule_id for f in result.findings] == ["SC8", "SC11"]
    assert any(
        item.reason == supply_chain.LedgerReason.OUTPUT_LIMIT and item.limit_findings == 1
        for item in result.limitations
    )


@pytest.mark.parametrize("absolute", [False, True])
def test_sc11_dotdot_after_a_link_is_resolved_in_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, absolute: bool
) -> None:
    """``anchor/../payload`` leaves the bundle when ``anchor`` links to the root."""
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "payload").write_text("decoy\n", encoding="utf-8")
    _link(".", skill / "anchor")
    _link(f"{skill}/anchor/../payload" if absolute else "anchor/../payload", skill / "entry")
    violations = _forbid_access_outside(monkeypatch, skill)

    findings = {f.file: f for f in _sc11(skill)}
    monkeypatch.undo()

    assert violations == []
    assert findings["entry"].severity == "HIGH"
    assert "outside the skill bundle" in findings["entry"].message


@pytest.mark.parametrize("target", ["missing/../payload", "payload/../payload"])
def test_sc11_dotdot_after_missing_or_file_component_is_dangling(
    tmp_path: Path, target: str
) -> None:
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "payload").write_text("decoy\n", encoding="utf-8")
    _link(target, skill / "entry")

    findings = _sc11(skill)

    assert findings[0].severity == "HIGH"
    assert "dangling" in findings[0].message


@pytest.mark.parametrize("target", ["D:artifact", "sub\\D:artifact", "./D:artifact"])
def test_sc11_drive_qualified_target_is_outside_and_never_probed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    """On Windows these join onto another drive, so they must not reach ``lstat``."""
    skill = tmp_path / "skill"
    (skill / "sub").mkdir(parents=True)
    _link(target, skill / "entry")
    probed: list[str] = []
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        probed.append(os.fspath(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    findings = _sc11(skill)
    monkeypatch.undo()

    assert not any("D:" in path for path in probed)
    assert findings[0].severity == "HIGH"
    assert "outside the skill bundle" in findings[0].message


def test_sc11_escaping_chain_keeps_the_sensitive_tail(tmp_path: Path) -> None:
    skill = tmp_path / "skill"
    skill.mkdir()
    _link("..", skill / "anchor")
    _link("anchor/.ssh/id_rsa", skill / "entry")

    findings = {f.file: f for f in _sc11(skill)}

    assert "credential store or agent configuration" in findings["entry"].message


def _skill(tmp_path: Path) -> Path:
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    return skill


@pytest.mark.skipif(os.name == "nt", reason="backslash is a separator on Windows")
def test_sc11_posix_backslash_is_part_of_the_name_when_escaping(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    (skill / "foo\\bar").mkdir()
    (skill / "foo" / "bar").mkdir(parents=True)
    (skill / "outside").write_text("decoy\n", encoding="utf-8")
    _link("foo\\bar/../../outside", skill / "docs")

    (finding,) = _sc11(skill)

    assert finding.severity == "HIGH"
    assert "outside the skill bundle" in finding.message


@pytest.mark.skipif(os.name == "nt", reason="backslash is a separator on Windows")
def test_sc11_posix_backslash_name_inside_the_bundle_is_medium(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    (skill / "a\\b").write_text("x\n", encoding="utf-8")
    _link("a\\b", skill / "docs")

    (finding,) = _sc11(skill)

    assert finding.severity == "MEDIUM"


@pytest.mark.parametrize("target", ["..\\..\\elsewhere", "sub\\..\\..\\elsewhere"])
def test_sc11_windows_style_escape_is_still_outside(tmp_path: Path, target: str) -> None:
    skill = _skill(tmp_path)
    _link(target, skill / "docs")

    (finding,) = _sc11(skill)

    assert finding.severity == "HIGH"
    assert "outside the skill bundle" in finding.message


@pytest.mark.parametrize("suffix", ["/", "/.", "//"])
@pytest.mark.parametrize("form", ["relative", "absolute", "chain"])
def test_sc11_directory_requirement_on_a_file_is_dangling(
    tmp_path: Path, suffix: str, form: str
) -> None:
    skill = _skill(tmp_path)
    (skill / "payload").write_text("x\n", encoding="utf-8")
    target = "payload"
    if form == "absolute":
        target = str(skill / "payload")
    elif form == "chain":
        _link("payload", skill / "alias")
        target = "alias"
    _link(target + suffix, skill / "docs")

    finding = next(f for f in _sc11(skill) if f.file == "docs")

    assert finding.severity == "HIGH"
    assert "dangling" in finding.message


@pytest.mark.parametrize("target", ["sub/", "sub/.", "."])
def test_sc11_directory_requirement_on_a_directory_is_medium(tmp_path: Path, target: str) -> None:
    skill = _skill(tmp_path)
    (skill / "sub").mkdir()
    _link(target, skill / "docs")

    (finding,) = _sc11(skill)

    assert finding.severity == "MEDIUM"


@pytest.mark.skipif(os.name == "nt", reason="backslash is a separator on Windows")
def test_sc11_root_with_a_backslash_is_not_confused_with_its_slash_form(tmp_path: Path) -> None:
    skill = tmp_path / "a\\b"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    (skill / "payload").write_text("decoy\n", encoding="utf-8")
    other = tmp_path / "a" / "b"
    other.mkdir(parents=True)
    (other / "payload").write_text("real\n", encoding="utf-8")
    _link(other / "payload", skill / "docs")

    (finding,) = _sc11(skill)

    assert finding.severity == "HIGH"
    assert "outside the skill bundle" in finding.message


@pytest.mark.skipif(os.name == "nt", reason="backslash is a separator on Windows")
def test_sc11_absolute_link_into_a_root_with_a_backslash_stays_medium(tmp_path: Path) -> None:
    skill = tmp_path / "a\\b"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    (skill / "payload").write_text("x\n", encoding="utf-8")
    _link(skill / "payload", skill / "docs")

    (finding,) = _sc11(skill)

    assert finding.severity == "MEDIUM"


@pytest.mark.parametrize(
    ("value", "expected", "warns"),
    [
        (None, 500, False),
        ("", 500, False),
        ("   ", 500, False),
        ("1", 1, False),
        ("2500", 2500, False),
        ("0005", 5, False),
        (" 5000 ", 5000, False),
        ("5001", 500, True),
        ("0", 500, True),
        ("-3", 500, True),
        ("1e3", 500, True),
        ("not-a-number", 500, True),
        ("9" * 5000, 500, True),
    ],
)
def test_sc11_limit_environment_parsing(
    value: str | None, expected: int, warns: bool, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level("WARNING", logger=supply_chain.__name__):
        assert supply_chain._sc11_max_findings_from_environment(value) == expected

    warnings = [r for r in caplog.records if r.levelname == "WARNING"]
    assert bool(warnings) is warns
    if warns:
        assert "SKILLSPECTOR_SC11_MAX_FINDINGS" in warnings[0].getMessage()
    # The supplied text never reaches the log.
    assert "not-a-number" not in caplog.text
    assert "99999" not in caplog.text


@pytest.mark.parametrize(
    ("value", "expected"), [(None, 500), ("3", 3), ("5000", 5000), ("bad", 500)]
)
def test_sc11_limit_environment_is_bound_in_a_fresh_process(
    value: str | None, expected: int
) -> None:
    source_root = Path(supply_chain.__file__).resolve().parents[3]
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(source_root)
    environment.pop("SKILLSPECTOR_SC11_MAX_FINDINGS", None)
    if value is not None:
        environment["SKILLSPECTOR_SC11_MAX_FINDINGS"] = value
    process = subprocess.run(
        [
            sys.executable,
            "-c",
            "from skillspector.nodes.analyzers import static_patterns_supply_chain as m; "
            "print(m.MAX_SC11_FINDINGS)",
        ],
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    assert int(process.stdout.strip().splitlines()[-1]) == expected
