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

needs_pinning = pytest.mark.skipif(
    not supply_chain._sc11_can_pin(),
    reason=(
        "SC11 resolves links through directory handles; without them (Windows) every "
        "shipped link fails closed as unverified, which the unpinned tests cover"
    ),
)


def _link(target: Path | str, link: Path) -> None:
    try:
        os.symlink(str(target), str(link))
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")


def _sc11(skill_dir: Path):
    return [
        f for f in supply_chain._analyze_shipped_bytecode(str(skill_dir)) if f.rule_id == "SC11"
    ]


@needs_pinning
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


@needs_pinning
def test_sc11_sensitive_target_is_high_even_when_dangling(tmp_path: Path) -> None:
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    _link("~/.claude/settings.json", skill / "project_settings.json")

    findings = _sc11(skill)

    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert "credential store or agent configuration" in findings[0].message


@needs_pinning
def test_sc11_dangling_internal_link_is_high(tmp_path: Path) -> None:
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    _link("missing.txt", skill / "docs.txt")

    findings = _sc11(skill)

    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert "dangling" in findings[0].message


@needs_pinning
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


@needs_pinning
def test_sc11_internal_link_stays_medium_when_skill_lives_under_dot_claude(tmp_path: Path) -> None:
    skill = tmp_path / ".claude" / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    (skill / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
    _link("AGENTS.md", skill / "CLAUDE.md")

    findings = _sc11(skill)

    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"


@needs_pinning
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


def _directory_of(fd: int) -> str:
    """Return the path a directory handle refers to."""
    if sys.platform == "darwin":
        import fcntl

        return os.fsdecode(fcntl.fcntl(fd, fcntl.F_GETPATH, b"\0" * 1024)).rstrip("\0")
    return os.readlink(f"/proc/self/fd/{fd}")


def _forbid_access_outside(monkeypatch: pytest.MonkeyPatch, root: Path) -> list[str]:
    """Record metadata probes on any path outside *root*.

    Violations are recorded rather than raised: raising inside os.stat would also break
    pytest's own failure reporting while the patches are active. Callers undo the patches
    before asserting.
    """
    roots = {os.path.abspath(root), os.path.realpath(root)}
    violations: list[str] = []
    real_lstat, real_stat = os.lstat, os.stat
    real_exists, real_realpath = os.path.exists, os.path.realpath

    def check(path: object, dir_fd: int | None = None) -> None:
        text = os.fspath(path)
        if dir_fd is not None:
            # A name relative to a directory handle is judged by that directory.
            text = os.path.join(_directory_of(dir_fd), text)
        text = os.path.abspath(text)
        if not any(text == base or text.startswith(base + os.sep) for base in roots):
            violations.append(text)

    def lstat(path, *args, dir_fd=None, **kwargs):
        check(path, dir_fd)
        return real_lstat(path, *args, dir_fd=dir_fd, **kwargs)

    def stat_(path, *args, dir_fd=None, **kwargs):
        check(path, dir_fd)
        return real_stat(path, *args, dir_fd=dir_fd, **kwargs)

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
@needs_pinning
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


@needs_pinning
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


@needs_pinning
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


@needs_pinning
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
@needs_pinning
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
@needs_pinning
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
@needs_pinning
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


@needs_pinning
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
@needs_pinning
def test_sc11_windows_style_escape_is_still_outside(tmp_path: Path, target: str) -> None:
    skill = _skill(tmp_path)
    _link(target, skill / "docs")

    (finding,) = _sc11(skill)

    assert finding.severity == "HIGH"
    assert "outside the skill bundle" in finding.message


@pytest.mark.parametrize("suffix", ["/", "/.", "//"])
@pytest.mark.parametrize("form", ["relative", "absolute", "chain"])
@needs_pinning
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
@needs_pinning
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


def _swap_parent_after_first_check(monkeypatch: pytest.MonkeyPatch, skill: Path, outside: Path):
    """Replace ``skill/nested`` with a link to *outside* right after it is first checked."""
    real_lstat, real_stat = os.lstat, os.stat
    state = {"swapped": False}
    touched: list[str] = []

    def hook(real):
        def probe(path, *args, **kwargs):
            result = real(path, *args, **kwargs)
            name = os.fspath(path)
            touched.append(name)
            if not state["swapped"] and name.rstrip("/").endswith("nested"):
                state["swapped"] = True
                (skill / "nested").rename(skill / "nested-moved")
                os.symlink(str(outside), str(skill / "nested"))
            return result

        return probe

    # Probes use os.stat(..., follow_symlinks=False); os.lstat covers the path-based form.
    monkeypatch.setattr(supply_chain.os, "lstat", hook(real_lstat))
    monkeypatch.setattr(supply_chain.os, "stat", hook(real_stat))
    return state, touched


@pytest.mark.skipif(os.name == "nt", reason="needs directory handles")
def test_sc11_parent_directory_swapped_between_checks_is_never_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "payload").write_text("secret\n", encoding="utf-8")
    skill = _skill(tmp_path)
    (skill / "nested").mkdir()
    (skill / "nested" / "payload").write_text("inside\n", encoding="utf-8")
    _link("nested/payload", skill / "entry")
    state, touched = _swap_parent_after_first_check(monkeypatch, skill, outside)

    findings = [f for f in _sc11(skill) if f.file == "entry"]

    assert state["swapped"]
    (finding,) = findings
    assert finding.severity == "HIGH"
    assert "could not be confined" in finding.message
    # Nothing was probed through the swapped path.
    assert not any(str(outside) in name for name in touched)
    assert "payload" not in touched[touched.index("nested") + 1 :]


@pytest.mark.skipif(os.name == "nt", reason="needs directory handles")
def test_sc11_swapped_parent_is_recorded_as_a_limitation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    skill = _skill(tmp_path)
    (skill / "nested").mkdir()
    (skill / "nested" / "payload").write_text("inside\n", encoding="utf-8")
    _link("nested/payload", skill / "entry")
    _swap_parent_after_first_check(monkeypatch, skill, outside)

    result = supply_chain._scan_shipped_bytecode(str(skill))

    # The link is reported, and so is the directory the walker could not enter.
    assert {
        (item.path, item.reason, item.error_class)
        for item in result.limitations
        if item.error_class == "DirectoryChanged"
    } >= {("entry", supply_chain.LedgerReason.STAT_ERROR, "DirectoryChanged")}


def test_sc11_without_directory_handles_reports_incomplete_confinement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    (skill / "payload").write_text("x\n", encoding="utf-8")
    _link("payload", skill / "a")
    _link("payload", skill / "b")
    monkeypatch.setattr(supply_chain, "_sc11_can_pin", lambda: False)

    result = supply_chain._scan_shipped_bytecode(str(skill))

    sc11 = [f for f in result.findings if f.rule_id == "SC11"]
    assert sorted(f.file for f in sc11) == ["a", "b"]
    # Without handles nothing can be confined, so every link fails closed.
    assert {f.severity for f in sc11} == {"HIGH"}
    assert all("could not be confined" in f.message for f in sc11)
    assert all("->" not in f.matched_text for f in sc11)
    assert [
        (item.reason, item.error_class)
        for item in result.limitations
        if item.error_class == "UnpinnedTraversal"
    ] == [(supply_chain.LedgerReason.STAT_ERROR, "UnpinnedTraversal")]


@pytest.mark.skipif(not Path("/dev/fd").is_dir(), reason="needs /dev/fd")
def test_sc11_does_not_leak_directory_handles(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    (skill / "a" / "b" / "c").mkdir(parents=True)
    (skill / "a" / "b" / "c" / "payload").write_text("x\n", encoding="utf-8")
    for index in range(20):
        _link("a/b/c/payload", skill / f"l{index}")
        _link("a/missing/../b/c", skill / f"d{index}")
    deep = skill.joinpath(*["d"] * 80)
    deep.mkdir(parents=True)
    for index in range(20):
        _link("/".join(["d"] * 80), skill / f"deep{index}")
    before = len(os.listdir("/dev/fd"))

    for _ in range(5):
        assert len(_sc11(skill)) == 60

    assert len(os.listdir("/dev/fd")) == before


@pytest.mark.skipif(os.name == "nt", reason="needs directory handles")
def test_sc11_target_deeper_than_the_handle_limit_is_unverified(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    deep = skill.joinpath(*["d"] * 80)
    deep.mkdir(parents=True)
    _link("/".join(["d"] * 80), skill / "entry")

    (finding,) = [f for f in _sc11(skill) if f.file == "entry"]

    assert finding.severity == "HIGH"
    assert "could not be confined" in finding.message


@needs_pinning
def test_sc11_has_its_own_time_budget_and_records_what_it_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    (skill / "payload").write_text("x\n", encoding="utf-8")
    for index in range(50):
        _link("payload", skill / f"l{index:02d}")
    (skill / "z").mkdir()
    (skill / "z" / "payload.pyc").write_bytes(b"\x00")
    monkeypatch.setattr(supply_chain, "MAX_SC11_ANALYSIS_SECONDS", 1e-12)

    result = supply_chain._scan_shipped_bytecode(str(skill))

    sc11 = [f for f in result.findings if f.rule_id == "SC11"]
    assert 1 <= len(sc11) < 50
    # SC8 is untouched by SC11 running out of time.
    assert [f.file for f in result.findings if f.rule_id == "SC8"] == ["z/payload.pyc"]
    (limit,) = [
        item
        for item in result.limitations
        if item.reason == supply_chain.LedgerReason.RUNTIME_LIMIT
    ]
    assert limit.limit_seconds == 1e-12
    assert limit.observed_seconds is not None and limit.observed_seconds >= 1e-12


@pytest.mark.skipif(os.name == "nt", reason="needs directory handles")
def test_sc11_pins_directories_on_posix() -> None:
    # os.lstat is not listed in os.supports_dir_fd before Python 3.13; probes must still pin.
    assert supply_chain._sc11_can_pin()


@pytest.mark.skipif(os.name == "nt", reason="needs directory handles")
def test_sc11_shipped_link_is_read_through_its_pinned_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A parent swapped after enumeration must not redirect reading the link itself."""
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink("/etc/passwd", outside / "link")
    skill = _skill(tmp_path)
    (skill / "nested").mkdir()
    _link("payload", skill / "nested" / "link")
    real_classify = supply_chain._sc11_classify_link
    real_readlink = os.readlink
    reads: list[tuple[str, int | None]] = []

    def swapping(*args, **kwargs):
        if args[2] == "nested/link":
            (skill / "nested").rename(skill / "nested-moved")
            os.symlink(str(outside), str(skill / "nested"))
        return real_classify(*args, **kwargs)

    def readlink(path, *args, dir_fd=None, **kwargs):
        reads.append((os.fspath(path), dir_fd))
        return real_readlink(path, *args, dir_fd=dir_fd, **kwargs)

    monkeypatch.setattr(supply_chain, "_sc11_classify_link", swapping)
    monkeypatch.setattr(supply_chain.os, "readlink", readlink)

    findings = [f for f in _sc11(skill) if f.file == "nested/link"]

    (finding,) = findings
    assert finding.severity == "HIGH"
    assert "could not be confined" in finding.message
    # The swapped path was never read: no full-path read, and nothing named like it.
    assert all(dir_fd is not None for _, dir_fd in reads)
    assert "/etc/passwd" not in finding.matched_text


def test_sc11_without_directory_handles_fails_closed_and_touches_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    calls: list[str] = []
    names = ("lstat", "stat", "readlink", "scandir")
    real = {name: getattr(os, name) for name in names}

    # Recorded, not raised: raising inside os.stat would also break pytest's own failure
    # reporting while the patches are active.
    def recording(name):
        def probe(path, *args, **kwargs):
            calls.append(f"{name}:{os.fspath(path)}")
            return real[name](path, *args, **kwargs)

        return probe

    for name in names:
        monkeypatch.setattr(supply_chain.os, name, recording(name))

    result = supply_chain._sc11_classify_link(
        skill, os.path.abspath(skill), "docs/entry", pinned=False
    )
    monkeypatch.undo()

    # Not even the shipped link is read: its parent cannot be pinned.
    assert result == ("unverified", "docs", None)
    assert calls == []


@pytest.mark.skipif(os.name == "nt", reason="needs directory handles")
@pytest.mark.parametrize("vendor", ["node_modules", ".git"])
def test_sc11_queued_vendor_directory_swapped_before_its_scan_is_not_enumerated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, vendor: str
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink("/etc", outside / "evil")
    skill = _skill(tmp_path)
    (skill / vendor).mkdir()
    _link("../SKILL.md", skill / vendor / "inside")
    real_open, real_scandir = os.open, os.scandir
    state = {"swapped": False}

    def swap() -> None:
        if not state["swapped"]:
            state["swapped"] = True
            (skill / vendor).rename(skill / "moved")
            os.symlink(str(outside), str(skill / vendor))

    def opening(path, *args, **kwargs):
        if os.fspath(path) == vendor:
            swap()
        return real_open(path, *args, **kwargs)

    def scanning(path=".", *args, **kwargs):
        if isinstance(path, (str, os.PathLike)) and os.fspath(path).endswith(vendor):
            swap()
        return real_scandir(path, *args, **kwargs)

    monkeypatch.setattr(supply_chain.os, "open", opening)
    monkeypatch.setattr(supply_chain.os, "scandir", scanning)

    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert state["swapped"]
    files = {f.file for f in result.findings if f.rule_id == "SC11"}
    assert f"{vendor}/evil" not in files
    assert any(
        item.error_class == "DirectoryChanged" and item.path == vendor
        for item in result.limitations
    )


@pytest.mark.skipif(os.name == "nt", reason="needs directory handles")
def test_sc11_opens_the_skill_root_once_and_reuses_the_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    for name in ("a", "a/b", "c"):
        (skill / name).mkdir()
    for index, parent in enumerate(("", "a", "a/b", "c", "c")):
        _link("SKILL.md", skill / parent / f"link{index}")
    real_open = os.open
    root_opens: list[str] = []

    def opening(path, *args, **kwargs):
        if kwargs.get("dir_fd") is None and os.fspath(path) == str(skill):
            root_opens.append(os.fspath(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(supply_chain.os, "open", opening)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert len([f for f in result.findings if f.rule_id == "SC11"]) == 5
    assert root_opens == [str(skill)]


@pytest.mark.skipif(os.name == "nt", reason="needs directory handles")
def test_sc11_root_replaced_during_the_scan_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    (outside / "sub").mkdir(parents=True)
    os.symlink("/etc", outside / "sub" / "evil")
    skill = _skill(tmp_path)
    (skill / "sub").mkdir()
    _link("../SKILL.md", skill / "sub" / "inside")
    real_open = os.open
    state = {"swapped": False}

    def opening(path, *args, **kwargs):
        fd = real_open(path, *args, **kwargs)
        if not state["swapped"] and os.fspath(path) == str(skill):
            # Right after the root handle is taken, put an outward link in its place.
            state["swapped"] = True
            skill.rename(tmp_path / "moved")
            os.symlink(str(outside), str(skill))
        return fd

    monkeypatch.setattr(supply_chain.os, "open", opening)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert state["swapped"]
    files = {f.file for f in result.findings if f.rule_id == "SC11"}
    assert "sub/evil" not in files
    assert "sub/inside" in files


def test_sc11_unpinned_vendor_trees_are_not_enumerated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    (skill / "node_modules").mkdir()
    _link("../SKILL.md", skill / "node_modules" / "inside")
    monkeypatch.setattr(supply_chain, "_sc11_can_pin", lambda: False)
    real_scandir = os.scandir
    scanned: list[str] = []

    def scanning(path=".", *args, **kwargs):
        scanned.append(os.fspath(path))
        return real_scandir(path, *args, **kwargs)

    monkeypatch.setattr(supply_chain.os, "scandir", scanning)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert not any(path.endswith("node_modules") for path in scanned)
    assert any(
        item.error_class == "UnpinnedTraversal" and item.path == "node_modules"
        for item in result.limitations
    )
    assert "node_modules/inside" not in {f.file for f in result.findings}


@needs_pinning
def test_sc11_chain_longer_than_the_hop_limit_is_truncated_not_dangling(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    for index in range(10):
        _link("SKILL.md" if index == 9 else f"l{index + 1}", skill / f"l{index}")

    result = supply_chain._scan_shipped_bytecode(str(skill))
    sc11 = {f.file: f for f in result.findings if f.rule_id == "SC11"}

    # l0 reaches a real internal file, but only through more links than the hop limit.
    assert sc11["l0"].severity == "HIGH"
    assert "hop" in sc11["l0"].message
    assert "dangling" not in sc11["l0"].message
    assert any(
        item.path == "l0" and item.reason == supply_chain.LedgerReason.TRAVERSAL_DEPTH_LIMIT
        for item in result.limitations
    )
    # A chain that fits inside the limit is still just an internal link.
    assert sc11["l5"].severity == "MEDIUM"


@needs_pinning
def test_sc11_link_that_cannot_be_read_is_still_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    _link("SKILL.md", skill / "readable")
    _link("SKILL.md", skill / "unreadable")
    real_readlink = os.readlink

    def failing(path, *args, **kwargs):
        if os.fspath(path) == "unreadable":
            raise PermissionError(13, "denied")
        return real_readlink(path, *args, **kwargs)

    monkeypatch.setattr(supply_chain.os, "readlink", failing)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    sc11 = {f.file: f for f in result.findings if f.rule_id == "SC11"}
    assert set(sc11) == {"readable", "unreadable"}
    assert sc11["unreadable"].severity == "HIGH"
    assert "could not be confined" in sc11["unreadable"].message
    assert "SKILL.md" not in sc11["unreadable"].matched_text
    assert any(
        item.path == "unreadable" and item.error_class == "PermissionError"
        for item in result.limitations
    )


@pytest.mark.skipif(os.name == "nt", reason="needs directory handles")
def test_sc11_root_replaced_by_a_file_after_opening_is_still_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    (skill / "sub").mkdir()
    _link("../SKILL.md", skill / "sub" / "inside")
    real_open = os.open
    state = {"swapped": False}

    def opening(path, *args, **kwargs):
        fd = real_open(path, *args, **kwargs)
        if not state["swapped"] and os.fspath(path) == str(skill):
            state["swapped"] = True
            skill.rename(tmp_path / "moved")
            skill.write_text("not a directory", encoding="utf-8")
        return fd

    monkeypatch.setattr(supply_chain.os, "open", opening)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert state["swapped"]
    # The pinned handle, not the pathname, decides what the bundle is.
    assert "sub/inside" in {f.file for f in result.findings if f.rule_id == "SC11"}


@needs_pinning
def test_sc11_link_through_a_sensitive_link_keeps_the_sensitive_path(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    (skill / ".claude").mkdir()
    (skill / "payload.json").write_text("{}", encoding="utf-8")
    # entry -> .claude/settings.json -> ../payload.json: the final file is an ordinary
    # bundled file, but writes through entry change what .claude/settings.json serves.
    _link("../payload.json", skill / ".claude" / "settings.json")
    _link(".claude/settings.json", skill / "entry")
    _link("payload.json", skill / "plain")

    result = supply_chain._scan_shipped_bytecode(str(skill))
    sc11 = {f.file: f for f in result.findings if f.rule_id == "SC11"}

    assert sc11["entry"].severity == "HIGH"
    assert "credential store or agent configuration" in sc11["entry"].message
    # The sensitive link itself ends at an ordinary bundled file, and so does a plain link.
    assert sc11[".claude/settings.json"].severity == "MEDIUM"
    assert sc11["plain"].severity == "MEDIUM"
