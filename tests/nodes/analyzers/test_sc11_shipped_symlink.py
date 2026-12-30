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

import errno
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath

import pytest

from skillspector import input_handler
from skillspector.graph import graph
from skillspector.input_handler import InputHandler
from skillspector.nodes.analyzers import sc11_windows
from skillspector.nodes.analyzers import static_patterns_supply_chain as supply_chain

needs_pinning = pytest.mark.skipif(
    not supply_chain._sc11_can_pin(),
    reason=(
        "SC11 resolves links through directory handles; without them every shipped link "
        "fails closed as unverified, which the unpinned tests cover"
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
    if os.name == "nt":
        pytest.skip("Windows collapses '..' lexically; see the Windows test below")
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
    if os.name == "nt":
        pytest.skip("Windows collapses '..' lexically; see the Windows test below")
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
    if os.name == "nt" and form == "absolute" and suffix == "/.":
        pytest.skip("Windows drops a trailing '.' when it rewrites an absolute target")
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


def _swap_directory_for_link(path: Path, moved: Path, target: Path | str) -> None:
    """Move *path* aside and put a directory link to *target* where it was."""
    try:
        path.rename(moved)
    except PermissionError:
        pytest.skip("Windows refuses to rename a directory that is held open")
    try:
        os.symlink(str(target), str(path), target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")


def _swap_parent_after_first_check(monkeypatch: pytest.MonkeyPatch, skill: Path, outside: Path):
    """Replace ``skill/nested`` with a link to *outside* right after it is first checked."""
    handles = supply_chain._SC11_HANDLES
    real_lstat = handles.lstat
    state = {"swapped": False}
    touched: list[str] = []

    def lstat(parent, name):
        result = real_lstat(parent, name)
        touched.append(name)
        if not state["swapped"] and name == "nested":
            state["swapped"] = True
            _swap_directory_for_link(skill / "nested", skill / "nested-moved", outside)
        return result

    # Probes go through the handle backend; the swap lands between check and open.
    monkeypatch.setattr(handles, "lstat", lstat)
    return state, touched


@needs_pinning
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
    # Nothing was probed through the swapped path (probes are single names, never paths).
    assert not any(str(outside) in name for name in touched)
    assert "payload" not in touched[touched.index("nested") + 1 :]


@needs_pinning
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


def _open_handle_count() -> int:
    if os.name != "nt":
        return len(os.listdir("/dev/fd"))
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.GetProcessHandleCount.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong))
    count = ctypes.c_ulong()
    assert kernel32.GetProcessHandleCount(kernel32.GetCurrentProcess(), ctypes.byref(count))
    return count.value


@pytest.mark.skipif(
    os.name != "nt" and not Path("/dev/fd").is_dir(), reason="cannot count open handles"
)
def test_sc11_does_not_leak_directory_handles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(supply_chain, "MAX_SC8_TRAVERSAL_DEPTH", 6)
    skill = _skill(tmp_path)
    (skill / "a" / "b" / "c").mkdir(parents=True)
    (skill / "a" / "b" / "c" / "payload").write_text("x\n", encoding="utf-8")
    for index in range(20):
        _link("a/b/c/payload", skill / f"l{index}")
        _link("a/missing/../b/c", skill / f"d{index}")
    skill.joinpath(*["d"] * 10).mkdir(parents=True)
    for index in range(20):
        _link("/".join(["d"] * 10), skill / f"deep{index}")
    assert len([f for f in _sc11(skill) if f.file != "SKILL.md"]) == 60  # warm-up
    before = _open_handle_count()

    for _ in range(5):
        assert len(_sc11(skill)) == 60

    assert _open_handle_count() == before


def test_sc11_target_deeper_than_the_handle_limit_is_unverified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(supply_chain, "MAX_SC8_TRAVERSAL_DEPTH", 6)
    skill = _skill(tmp_path)
    skill.joinpath(*["d"] * 10).mkdir(parents=True)
    _link("/".join(["d"] * 10), skill / "entry")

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
    # A stepping clock: the real thread clock ticks coarsely on Windows, which would let
    # fifty fast links finish inside one tick and never reach the budget.
    ticks = iter(range(10**9))
    with monkeypatch.context() as patch:
        patch.setattr(supply_chain.time, "thread_time", lambda: next(ticks) * 1e-6)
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


@needs_pinning
def test_sc11_time_budget_charges_building_and_converting_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The budget SC8 shares must be charged for the whole per-link step, not only the
    # filesystem reads: here reading costs nothing and converting a finding costs 0.1 s.
    skill = _skill(tmp_path)
    (skill / "payload").write_text("x\n", encoding="utf-8")
    for index in range(10):
        _link("payload", skill / f"l{index:02d}")
    now = [0.0]
    convert = supply_chain.analyzer_finding_to_finding

    def slow_convert(finding: object) -> object:
        now[0] += 0.1
        return convert(finding)

    monkeypatch.setattr(supply_chain, "MAX_SC11_ANALYSIS_SECONDS", 0.15)
    monkeypatch.setattr(supply_chain, "analyzer_finding_to_finding", slow_convert)
    monkeypatch.setattr(supply_chain.time, "thread_time", lambda: now[0])
    result = supply_chain._scan_shipped_bytecode(str(skill))

    assert len([f for f in result.findings if f.rule_id == "SC11"]) == 2
    (limit,) = [
        item
        for item in result.limitations
        if item.reason == supply_chain.LedgerReason.RUNTIME_LIMIT
    ]
    assert limit.observed_seconds == pytest.approx(0.2)


def test_sc11_pins_directories() -> None:
    # os.lstat is not listed in os.supports_dir_fd before Python 3.13; probes must still pin.
    # On Windows this holds only when the ntdll bindings loaded.
    assert supply_chain._sc11_can_pin()


@needs_pinning
def test_sc11_shipped_link_is_read_through_its_pinned_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A parent swapped after enumeration must not redirect reading the link itself."""
    outside = tmp_path / "outside"
    outside.mkdir()
    _link("/etc/passwd", outside / "link")
    skill = _skill(tmp_path)
    (skill / "nested").mkdir()
    _link("payload", skill / "nested" / "link")
    real_classify = supply_chain._sc11_classify_link
    handles = supply_chain._SC11_HANDLES
    real_readlink = handles.readlink
    reads: list[tuple[object, str]] = []

    def swapping(*args, **kwargs):
        if args[2] == "nested/link":
            _swap_directory_for_link(skill / "nested", skill / "nested-moved", outside)
        return real_classify(*args, **kwargs)

    def readlink(parent, name):
        reads.append((parent, name))
        return real_readlink(parent, name)

    monkeypatch.setattr(supply_chain, "_sc11_classify_link", swapping)
    monkeypatch.setattr(handles, "readlink", readlink)

    findings = [f for f in _sc11(skill) if f.file == "nested/link"]

    (finding,) = findings
    assert finding.severity == "HIGH"
    assert "could not be confined" in finding.message
    # Every read is relative to a handle, and the swapped directory was never entered.
    assert all(isinstance(parent, int) for parent, _ in reads)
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


@pytest.mark.parametrize("vendor", ["node_modules", ".git"])
@needs_pinning
def test_sc11_queued_vendor_directory_swapped_before_its_scan_is_not_enumerated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, vendor: str
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    _link("/etc", outside / "evil")
    skill = _skill(tmp_path)
    (skill / vendor).mkdir()
    _link("../SKILL.md", skill / vendor / "inside")
    handles = supply_chain._SC11_HANDLES
    real_open_child = handles.open_child
    state = {"swapped": False}

    def opening(parent, name):
        if name == vendor and not state["swapped"]:
            state["swapped"] = True
            _swap_directory_for_link(skill / vendor, skill / "moved", outside)
        return real_open_child(parent, name)

    monkeypatch.setattr(handles, "open_child", opening)

    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert state["swapped"]
    files = {f.file for f in result.findings if f.rule_id == "SC11"}
    assert f"{vendor}/evil" not in files
    assert any(
        item.error_class == "DirectoryChanged" and item.path == vendor
        for item in result.limitations
    )


def _deep_bundle(tmp_path: Path, depth: int, leaves: int) -> tuple[Path, str]:
    skill = _skill(tmp_path)
    relative = "/".join(f"d{index:02d}" for index in range(depth))
    deep = skill / relative
    deep.mkdir(parents=True)
    for index in range(leaves):
        (deep / f"n{index:02d}").mkdir()
    late = f"n{leaves - 1:02d}/late.pyc"
    (deep / late).write_bytes(b"x")
    return skill, f"{relative}/{late}"


@needs_pinning
def test_sc11_walk_opens_each_directory_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill, late = _deep_bundle(tmp_path, depth=30, leaves=20)
    (skill / late).parent.parent.joinpath("node_modules").mkdir()
    handles = supply_chain._SC11_HANDLES
    real_open_child = handles.open_child
    opened: list[str] = []

    def opening(parent, name, **kwargs):
        if not kwargs:
            opened.append(name)
        return real_open_child(parent, name, **kwargs)

    monkeypatch.setattr(handles, "open_child", opening)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert late in {f.file for f in result.findings if f.rule_id == "SC8"}
    assert len(opened) == 30 + 20 + 1


def _track_walk_handles(
    monkeypatch: pytest.MonkeyPatch, budget: int
) -> tuple[list[int], list[int], list[str]]:
    handles = supply_chain._SC11_HANDLES
    real_open_root, real_dup = handles.open_root, handles.dup
    real_open_child, real_close = handles.open_child, handles.close
    real_scandir = handles.scandir
    live: list[int] = []
    peak = [0]
    refused: list[str] = []

    def take(call: str, needed: int) -> None:
        if len(live) + needed > budget:
            refused.append(call)
            raise OSError(errno.EMFILE, "too many open files", call)

    def track(handle: int) -> int:
        live.append(handle)
        peak[0] = max(peak[0], len(live))
        return handle

    def opening(parent, name, **kwargs):
        if kwargs:
            return real_open_child(parent, name, **kwargs)
        take("open_child", 1)
        return track(real_open_child(parent, name))

    def scanning(handle):
        take("scandir", 1)
        return real_scandir(handle)

    def closing(handle: int) -> None:
        if handle in live:
            live.remove(handle)
        real_close(handle)

    monkeypatch.setattr(handles, "open_root", lambda path: track(real_open_root(path)))
    monkeypatch.setattr(handles, "dup", lambda handle: track(real_dup(handle)))
    monkeypatch.setattr(handles, "open_child", opening)
    monkeypatch.setattr(handles, "scandir", scanning)
    monkeypatch.setattr(handles, "close", closing)
    return live, peak, refused


@needs_pinning
@pytest.mark.parametrize("budget", [4, 5, 8])
def test_sc11_walk_keeps_going_when_it_cannot_hold_every_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, budget: int
) -> None:
    skill, late = _deep_bundle(tmp_path, depth=8, leaves=3)
    live, _, refused = _track_walk_handles(monkeypatch, budget)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert refused
    assert late in {f.file for f in result.findings if f.rule_id == "SC8"}
    assert not result.limitations
    assert live == []


@needs_pinning
def test_sc11_walk_holds_no_ancestors_while_a_link_is_classified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill, _ = _deep_bundle(tmp_path, depth=8, leaves=3)
    deep = skill / "/".join(f"d{index:02d}" for index in range(8))
    _link("n00", deep / "inside")
    live, _, _ = _track_walk_handles(monkeypatch, 1000)
    real_classify = supply_chain._sc11_classify_link
    held: list[int] = []

    def classifying(*args, **kwargs):
        held.append(len(live))
        return real_classify(*args, **kwargs)

    monkeypatch.setattr(supply_chain, "_sc11_classify_link", classifying)
    supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert held == [1]


@needs_pinning
@pytest.mark.parametrize(
    ("limit_name", "limit", "links_read"),
    [("MAX_SC11_FINDINGS", 1, 1), ("MAX_SC11_ANALYSIS_SECONDS", 0.0, 0)],
)
def test_sc11_links_past_the_limit_do_not_make_the_walk_reopen_ancestors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limit_name: str,
    limit: float,
    links_read: int,
) -> None:
    skill, late = _deep_bundle(tmp_path, depth=20, leaves=10)
    deep = skill / "/".join(f"d{index:02d}" for index in range(20))
    for index in range(10):
        _link("gone", deep / f"n{index:02d}" / "extra")
    monkeypatch.setattr(supply_chain, limit_name, limit)
    handles = supply_chain._SC11_HANDLES
    real_open_child = handles.open_child
    real_classify = supply_chain._sc11_classify_link
    opened: list[str] = []
    classified: list[int] = []

    def opening(parent, name, **kwargs):
        if not kwargs:
            opened.append(name)
        return real_open_child(parent, name, **kwargs)

    def classifying(*args, **kwargs):
        before = len(opened)
        result = real_classify(*args, **kwargs)
        classified.append(len(opened) - before)
        del opened[before:]
        return result

    monkeypatch.setattr(handles, "open_child", opening)
    monkeypatch.setattr(supply_chain, "_sc11_classify_link", classifying)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert late in {f.file for f in result.findings if f.rule_id == "SC8"}
    assert len([f for f in result.findings if f.rule_id == "SC11"]) == links_read
    assert len(classified) == links_read
    assert len(opened) == 20 + 10 + 20 * links_read


@needs_pinning
def test_sc11_walk_bounds_held_handles_and_reopens_what_it_released(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    late = {"a/b/c/d/e/f/late.pyc", "a/z/late.pyc"}
    for relative in late:
        (skill / relative).parent.mkdir(parents=True, exist_ok=True)
        (skill / relative).write_bytes(b"x")
    monkeypatch.setattr(supply_chain, "MAX_SC11_HELD_DIRECTORIES", 2)
    live, peak, _ = _track_walk_handles(monkeypatch, 1000)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert {f.file for f in result.findings if f.rule_id == "SC8"} == late
    assert not result.limitations
    assert peak[0] == 4
    assert live == []


@needs_pinning
def test_sc11_held_ancestor_swapped_for_a_link_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    (outside / "b").mkdir(parents=True)
    (outside / "b" / "outside.pyc").write_bytes(b"x")
    skill = _skill(tmp_path)
    (skill / "a" / "b").mkdir(parents=True)
    (skill / "a" / "b" / "inside.pyc").write_bytes(b"x")
    handles = supply_chain._SC11_HANDLES
    real_open_child = handles.open_child
    state = {"swapped": False}

    def opening(parent, name, **kwargs):
        if name == "b" and not kwargs and not state["swapped"]:
            state["swapped"] = True
            _swap_directory_for_link(skill / "a", skill / "moved", outside)
        return real_open_child(parent, name, **kwargs)

    monkeypatch.setattr(handles, "open_child", opening)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert state["swapped"]
    assert {f.file for f in result.findings if f.rule_id == "SC8"} == {"a/b/inside.pyc"}


@needs_pinning
def test_sc11_opens_the_skill_root_once_and_reuses_the_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    for name in ("a", "a/b", "c"):
        (skill / name).mkdir()
    for index, parent in enumerate(("", "a", "a/b", "c", "c")):
        _link("SKILL.md", skill / parent / f"link{index}")
    handles = supply_chain._SC11_HANDLES
    real_open_root = handles.open_root
    root_opens: list[str] = []

    def opening(path):
        root_opens.append(os.fspath(path))
        return real_open_root(path)

    monkeypatch.setattr(handles, "open_root", opening)
    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    assert len([f for f in result.findings if f.rule_id == "SC11"]) == 5
    assert root_opens == [str(skill)]


@needs_pinning
def test_sc11_root_replaced_during_the_scan_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    (outside / "sub").mkdir(parents=True)
    _link("/etc", outside / "sub" / "evil")
    skill = _skill(tmp_path)
    (skill / "sub").mkdir()
    _link("../SKILL.md", skill / "sub" / "inside")
    handles = supply_chain._SC11_HANDLES
    real_open_root = handles.open_root
    state = {"swapped": False}

    def opening(path):
        handle = real_open_root(path)
        if not state["swapped"] and os.fspath(path) == str(skill):
            # Right after the root handle is taken, put an outward link in its place.
            state["swapped"] = True
            _swap_directory_for_link(skill, tmp_path / "moved", outside)
        return handle

    monkeypatch.setattr(handles, "open_root", opening)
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


def test_sc11_link_that_cannot_be_read_is_still_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    _link("SKILL.md", skill / "readable")
    _link("SKILL.md", skill / "unreadable")
    handles = supply_chain._SC11_HANDLES
    real_readlink = handles.readlink

    def failing(parent, name):
        if name == "unreadable":
            raise PermissionError(13, "denied")
        return real_readlink(parent, name)

    monkeypatch.setattr(handles, "readlink", failing)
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


@needs_pinning
def test_sc11_root_replaced_by_a_file_after_opening_is_still_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    (skill / "sub").mkdir()
    _link("../SKILL.md", skill / "sub" / "inside")
    handles = supply_chain._SC11_HANDLES
    real_open_root = handles.open_root
    state = {"swapped": False}

    def opening(path):
        handle = real_open_root(path)
        if not state["swapped"] and os.fspath(path) == str(skill):
            state["swapped"] = True
            try:
                skill.rename(tmp_path / "moved")
            except PermissionError:
                pytest.skip("Windows refuses to rename a directory that is held open")
            skill.write_text("not a directory", encoding="utf-8")
        return handle

    monkeypatch.setattr(handles, "open_root", opening)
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


def _directory_link(target: str, link: Path) -> None:
    try:
        os.symlink(target, str(link), target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")


@pytest.mark.skipif(os.name != "nt", reason="Windows-only link semantics")
@pytest.mark.parametrize(
    "target",
    [
        "missing\\..\\payload",
        "payload\\..\\payload",
        "anchor\\..\\payload",
        "anchor\\sub\\..\\payload",
    ],
)
def test_sc11_windows_collapses_dotdot_in_a_link_target_lexically(
    tmp_path: Path, target: str
) -> None:
    """Measured on Windows 11: these open ``payload``, whatever the parts in front are."""
    skill = _skill(tmp_path)
    (skill / "payload").write_text("x\n", encoding="utf-8")
    (skill / "sub").mkdir()
    _directory_link(".", skill / "anchor")
    _link(target, skill / "entry")

    finding = next(f for f in _sc11(skill) if f.file == "entry")

    assert finding.severity == "MEDIUM"
    assert "stays inside" in finding.message


@pytest.mark.skipif(os.name != "nt", reason="Windows-only link semantics")
def test_sc11_windows_link_to_the_parent_directory_is_outside(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    _directory_link("..", skill / "up")
    _link("up\\payload", skill / "entry")

    finding = next(f for f in _sc11(skill) if f.file == "entry")

    assert finding.severity == "HIGH"
    assert "outside the skill bundle" in finding.message


def _short_name(path: Path) -> str | None:
    import ctypes

    buffer = ctypes.create_unicode_buffer(1024)
    if not ctypes.windll.kernel32.GetShortPathNameW(str(path), buffer, 1024):  # type: ignore[attr-defined]
        return None
    return Path(buffer.value).name


@pytest.mark.skipif(os.name != "nt", reason="8.3 short names exist only on Windows")
def test_sc11_windows_short_name_does_not_hide_a_sensitive_path(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    (skill / ".ssh").mkdir()
    (skill / ".ssh" / "id_rsa").write_text("k", encoding="utf-8")
    short = _short_name(skill / ".ssh")
    if short is None or short.lower() == ".ssh":
        pytest.skip("8.3 short names are disabled on this volume")
    _link(f"{short}\\id_rsa", skill / "entry")

    finding = next(f for f in _sc11(skill) if f.file == "entry")

    assert finding.severity == "HIGH"
    assert "credential store or agent configuration" in finding.message


@pytest.mark.skipif(os.name != "nt", reason="Windows resolves names without regard to case")
def test_sc11_windows_case_differences_do_not_make_a_link_dangling(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    (skill / "payload").write_text("x\n", encoding="utf-8")
    (skill / ".ssh").mkdir()
    (skill / ".ssh" / "id_rsa").write_text("k", encoding="utf-8")
    _link("PAYLOAD", skill / "entry")
    _link(".SSH\\ID_RSA", skill / "sensitive")

    findings = {f.file: f for f in _sc11(skill)}

    assert findings["entry"].severity == "MEDIUM"
    assert findings["sensitive"].severity == "HIGH"
    assert "credential store or agent configuration" in findings["sensitive"].message


@pytest.mark.skipif(os.name != "nt", reason="NTFS stream syntax exists only on Windows")
@pytest.mark.parametrize(
    "target",
    ["payload::$DATA", "payload:stream", "sub::$INDEX_ALLOCATION", ".ssh::$INDEX_ALLOCATION"],
)
def test_sc11_windows_stream_syntax_in_a_target_is_not_reported_as_internal(
    tmp_path: Path, target: str
) -> None:
    skill = _skill(tmp_path)
    (skill / "payload").write_text("x\n", encoding="utf-8")
    (skill / "sub").mkdir()
    (skill / ".ssh").mkdir()
    _link(target, skill / "entry")

    finding = next(f for f in _sc11(skill) if f.file == "entry")

    # ``name::$DATA`` opens ``name`` itself, so the name must never be judged by its parts.
    assert finding.severity == "HIGH"
    assert "stays inside" not in finding.message


def _lookup_fails_for(monkeypatch: pytest.MonkeyPatch, name: str, code: int) -> None:
    handles = supply_chain._SC11_HANDLES
    real_lstat = handles.lstat

    def failing(parent, entry):
        if entry == name:
            raise OSError(code, os.strerror(code), entry)
        return real_lstat(parent, entry)

    monkeypatch.setattr(handles, "lstat", failing)


@needs_pinning
@pytest.mark.parametrize("code", [errno.EACCES, errno.EIO])
def test_sc11_lookup_error_that_is_not_a_missing_name_is_unverified_not_dangling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    skill = _skill(tmp_path)
    (skill / "target").write_text("x", encoding="utf-8")
    _link("target", skill / "entry")
    _lookup_fails_for(monkeypatch, "target", code)

    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    finding = next(f for f in result.findings if f.rule_id == "SC11" and f.file == "entry")
    assert "could not be confined" in finding.message
    assert "dangling" not in finding.message
    assert any(
        item.path == "entry"
        and item.reason == supply_chain.LedgerReason.STAT_ERROR
        and item.error_class in {"PermissionError", "OSError"}
        for item in result.limitations
    )


def _read_fails_for(monkeypatch: pytest.MonkeyPatch, name: str, code: int) -> None:
    handles = supply_chain._SC11_HANDLES
    real_readlink = handles.readlink

    def failing(parent, entry):
        if entry == name:
            raise OSError(code, os.strerror(code), entry)
        return real_readlink(parent, entry)

    monkeypatch.setattr(handles, "readlink", failing)


@needs_pinning
@pytest.mark.parametrize("code", [errno.EINVAL, errno.EIO])
def test_sc11_chained_link_that_cannot_be_read_is_unverified_not_dangling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    skill = _skill(tmp_path)
    _link("SKILL.md", skill / "middle")
    _link("middle", skill / "entry")
    _read_fails_for(monkeypatch, "middle", code)

    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    finding = next(f for f in result.findings if f.rule_id == "SC11" and f.file == "entry")
    assert "could not be confined" in finding.message
    assert "dangling" not in finding.message
    assert any(
        item.path == "entry"
        and item.reason == supply_chain.LedgerReason.STAT_ERROR
        and item.error_class == "OSError"
        for item in result.limitations
    )


@needs_pinning
def test_sc11_chained_link_that_vanished_while_read_is_dangling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    _link("SKILL.md", skill / "middle")
    _link("middle", skill / "entry")
    _read_fails_for(monkeypatch, "middle", errno.ENOENT)

    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    finding = next(f for f in result.findings if f.rule_id == "SC11" and f.file == "entry")
    assert "dangling" in finding.message
    assert not any(item.path == "entry" for item in result.limitations)


@needs_pinning
@pytest.mark.parametrize("code", [errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG])
def test_sc11_name_that_cannot_exist_is_still_dangling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    skill = _skill(tmp_path)
    (skill / "target").write_text("x", encoding="utf-8")
    _link("target", skill / "entry")
    _lookup_fails_for(monkeypatch, "target", code)

    result = supply_chain._scan_shipped_bytecode(str(skill))
    monkeypatch.undo()

    finding = next(f for f in result.findings if f.rule_id == "SC11" and f.file == "entry")
    assert "dangling" in finding.message
    assert not any(item.path == "entry" for item in result.limitations)


@needs_pinning
@pytest.mark.skipif(
    os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="needs a POSIX user that directory permissions apply to",
)
def test_sc11_directory_that_cannot_be_searched_is_unverified_not_dangling(
    tmp_path: Path,
) -> None:
    skill = _skill(tmp_path)
    locked = skill / "locked"
    locked.mkdir()
    (locked / "file").write_text("x", encoding="utf-8")
    _link("locked/file", skill / "entry")
    _link("missing/file", skill / "gone")
    locked.chmod(0o400)  # listable, but its entries cannot be looked up
    try:
        result = supply_chain._scan_shipped_bytecode(str(skill))
    finally:
        locked.chmod(0o700)

    sc11 = {f.file: f for f in result.findings if f.rule_id == "SC11"}
    assert "could not be confined" in sc11["entry"].message
    assert "dangling" in sc11["gone"].message
    assert any(
        item.path == "entry" and item.error_class == "PermissionError"
        for item in result.limitations
    )


@needs_pinning
@pytest.mark.skipif(os.name != "nt", reason="Windows names are UTF-16")
def test_sc11_windows_names_outside_the_basic_plane_are_found(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    emoji = "\U0001f600"
    try:
        (skill / f"t{emoji}.txt").write_text("x", encoding="utf-8")
        (skill / f"d{emoji}").mkdir()
        (skill / f"d{emoji}" / "f").write_text("x", encoding="utf-8")
    except (OSError, UnicodeError):
        pytest.skip("this volume cannot hold names outside the basic plane")
    _link(f"t{emoji}.txt", skill / "to_file")
    _link(f"d{emoji}\\f", skill / "to_nested")
    _link("SKILL.md", skill / f"l{emoji}")

    findings = {f.file: f for f in _sc11(skill)}

    assert set(findings) == {"to_file", "to_nested", f"l{emoji}"}
    for finding in findings.values():
        assert finding.severity == "MEDIUM", finding.matched_text


@needs_pinning
@pytest.mark.skipif(os.name != "nt", reason="Windows directory queries keep state on the handle")
def test_sc11_windows_name_lookup_leaves_the_handle_listing_whole(tmp_path: Path) -> None:
    for name in ("alpha.txt", "beta.txt", "gamma.txt"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    handles = supply_chain._SC11_HANDLES
    root = handles.open_root(tmp_path)
    copy = handles.dup(root)
    try:
        assert handles.real_name(copy, "ALPHA.TXT") == "alpha.txt"
        assert handles.real_name(root, "gamma.txt") == "gamma.txt"

        for handle in (root, copy):
            with handles.scandir(handle) as scanner:
                assert sorted(entry.name for entry in scanner) == [
                    "alpha.txt",
                    "beta.txt",
                    "gamma.txt",
                ]
    finally:
        handles.close(copy)
        handles.close(root)


@needs_pinning
def test_sc11_truncated_chain_does_not_claim_the_link_points_outside(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    count = supply_chain.MAX_SC11_LINK_HOPS + 2
    for index in range(count):
        _link("SKILL.md" if index == count - 1 else f"l{index + 1}", skill / f"l{index}")

    result = supply_chain._scan_shipped_bytecode(str(skill))
    finding = next(f for f in result.findings if f.rule_id == "SC11" and f.file == "l0")

    assert (finding.severity, finding.confidence) == ("HIGH", 0.8)
    assert "(hop limit)" in finding.message
    # The scan stopped before it knew where the chain leads.
    assert "outside the skill bundle" not in (finding.context or "")
    assert "not resolved within the hop limit" in (finding.context or "")


@needs_pinning
def test_sc11_outward_link_context_still_says_it_points_outside(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    (tmp_path / "outside.txt").write_text("x", encoding="utf-8")
    _link("../outside.txt", skill / "outward")

    finding = next(f for f in _sc11(skill) if f.file == "outward")

    assert "points outside the skill bundle" in (finding.context or "")


@needs_pinning
@pytest.mark.skipif(os.name != "nt", reason="8.3 short names exist only on Windows")
def test_sc11_windows_root_given_as_a_short_path_still_matches_inside_links(
    tmp_path: Path,
) -> None:
    import ctypes

    skill = tmp_path / "a_long_skill_directory_name"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    (skill / "doc.txt").write_text("x", encoding="utf-8")
    _link(skill / "doc.txt", skill / "absolute_inside")
    _link("C:\\Windows\\win.ini", skill / "absolute_outside")
    buffer = ctypes.create_unicode_buffer(1024)
    if not ctypes.windll.kernel32.GetShortPathNameW(str(skill), buffer, 1024):  # type: ignore[attr-defined]
        pytest.skip("8.3 short names are disabled on this volume")
    short_root = buffer.value
    if Path(short_root).name.lower() == skill.name.lower():
        pytest.skip("8.3 short names are disabled on this volume")

    # A target written in the short form of the same root (Windows keeps it as written).
    short_target = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(  # type: ignore[attr-defined]
        str(skill / "doc.txt"), short_target, 1024
    )
    _link(short_target.value, skill / "absolute_inside_short")

    sibling = tmp_path / (skill.name + "2")
    sibling.mkdir()
    (sibling / "doc.txt").write_text("x", encoding="utf-8")
    _link(sibling / "doc.txt", skill / "absolute_sibling")

    findings = {f.file: f for f in _sc11(Path(short_root))}

    assert {name: f.severity for name, f in findings.items()} == {
        "absolute_inside": "MEDIUM",
        "absolute_inside_short": "MEDIUM",
        "absolute_outside": "HIGH",
        "absolute_sibling": "HIGH",
    }
    assert findings["absolute_inside"].severity == "MEDIUM"
    assert findings["absolute_inside_short"].severity == "MEDIUM"
    assert findings["absolute_outside"].severity == "HIGH"
    assert "outside the skill bundle" in findings["absolute_outside"].message


@needs_pinning
@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("{root}/doc.txt", "internal"),
        ("{root}/sub/../doc.txt", "internal"),
        ("{root}2/doc.txt", "outside"),
        ("{root}/../doc.txt", "outside"),
        ("{root}/sub/../../doc.txt", "outside"),
        ("{root}_evil/doc.txt", "outside"),
    ],
    ids=[
        "inside",
        "dotdot-inside",
        "sibling-prefix",
        "dotdot-out",
        "deep-dotdot-out",
        "sibling-suffix",
    ],
)
def test_sc11_root_spellings_match_whole_components_only(
    tmp_path: Path, target: str, expected: str
) -> None:
    skill = _skill(tmp_path)
    (skill / "doc.txt").write_text("x", encoding="utf-8")
    (skill / "sub").mkdir()
    spelled = str(skill).replace("\\", "/")
    _link(target.format(root=spelled), skill / "entry")

    without = supply_chain._sc11_classify_link(skill, "/elsewhere/skill", "entry")
    with_spellings = supply_chain._sc11_classify_link(
        skill,
        "/elsewhere/skill",
        "entry",
        root_spellings=supply_chain._sc11_spellings(spelled),
    )

    assert without[0] == "outside"
    assert with_spellings[0] == expected


@needs_pinning
def test_sc11_scan_passes_the_root_spellings_to_the_classifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    (skill / "doc.txt").write_text("x", encoding="utf-8")
    _link(str(skill / "doc.txt"), skill / "entry")
    spelled = str(skill).replace("\\", "/")

    assert next(f for f in _sc11(skill) if f.file == "entry").severity == "MEDIUM"
    monkeypatch.setattr(
        supply_chain, "_sc11_root_texts", lambda _path, _fd=None: ("/elsewhere/skill", None)
    )
    assert next(f for f in _sc11(skill) if f.file == "entry").severity == "HIGH"
    monkeypatch.setattr(
        supply_chain,
        "_sc11_root_texts",
        lambda _path, _fd=None: ("/elsewhere/skill", supply_chain._sc11_spellings(spelled)),
    )
    assert next(f for f in _sc11(skill) if f.file == "entry").severity == "MEDIUM"


def test_sc11_spellings_are_per_component_and_ignore_a_different_shape() -> None:
    spellings = supply_chain._sc11_spellings(
        "C:/Users/Alexander/Skill", "C:/Users/ALEXAN~1/Skill", "C:/Users/Alexander/SKILL~1/x"
    )

    # The third text has a different number of components, so it is not used.
    assert spellings is not None
    assert len(spellings) == 4
    assert spellings[2] == frozenset({"Alexander", "ALEXAN~1"})
    assert spellings[3] == frozenset({"Skill"})
    assert supply_chain._sc11_spellings() is None
    assert supply_chain._sc11_spellings("/") is None


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("C:/Users/Alexander/Skill/doc.txt", ["doc.txt"]),
        ("C:/Users/ALEXAN~1/Skill/doc.txt", ["doc.txt"]),
        ("C:/Users/ALEXAN~1/Skill/a/../b", ["a", "..", "b"]),
        ("C:/Users/ALEXAN~2/Skill/doc.txt", None),
        ("C:/Users/Alexander/Skill2/doc.txt", None),
        ("C:/Users/Alexander", None),
        ("C:/Users/Alexander/Skill", []),
        ("C:/Users/Other/Skill/doc.txt", None),
    ],
    ids=[
        "long",
        "short",
        "short-and-dotdot",
        "other-short-name",
        "sibling-prefix",
        "shorter-than-root",
        "root-itself",
        "other-directory",
    ],
)
def test_sc11_parts_below_root_matches_each_spelling_of_each_component(target, expected) -> None:
    spellings = supply_chain._sc11_spellings("C:/Users/Alexander/Skill", "C:/Users/ALEXAN~1/Skill")

    assert supply_chain._sc11_parts_below_root(target, "/unused", spellings) == expected


@needs_pinning
@pytest.mark.skipif(os.name != "nt", reason="8.3 short names exist only on Windows")
def test_sc11_windows_long_root_matches_links_written_in_short_or_mixed_form(
    tmp_path: Path,
) -> None:
    import ctypes

    def short_of(path: Path) -> str:
        buffer = ctypes.create_unicode_buffer(1024)
        if not ctypes.windll.kernel32.GetShortPathNameW(str(path), buffer, 1024):  # type: ignore[attr-defined]
            pytest.skip("8.3 short names are disabled on this volume")
        return buffer.value

    skill = tmp_path / "a_long_skill_directory_name"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    (skill / "doc.txt").write_text("x", encoding="utf-8")
    short_skill_name = Path(short_of(skill)).name
    short_parent = short_of(tmp_path)
    if (
        short_skill_name.lower() == skill.name.lower()
        or short_parent.lower() == str(tmp_path).lower()
    ):
        pytest.skip("8.3 short names are disabled on this volume")

    written = {
        "all_short": short_of(skill / "doc.txt"),
        "short_ancestors_long_name": f"{short_parent}\\{skill.name}\\doc.txt",
        "long_ancestors_short_name": f"{tmp_path}\\{short_skill_name}\\doc.txt",
        "long": str(skill / "doc.txt"),
    }
    for name, target in written.items():
        _link(target, skill / name)
    sibling = tmp_path / (skill.name + "2")
    sibling.mkdir()
    (sibling / "doc.txt").write_text("x", encoding="utf-8")
    _link(f"{tmp_path}\\{Path(short_of(sibling)).name}\\doc.txt", skill / "sibling_short")
    _link(f"{short_parent}\\{sibling.name}\\doc.txt", skill / "sibling_long")

    for root in (skill, Path(short_of(skill))):
        findings = {f.file: f.severity for f in _sc11(root)}

        assert findings == {
            "all_short": "MEDIUM",
            "short_ancestors_long_name": "MEDIUM",
            "long_ancestors_short_name": "MEDIUM",
            "long": "MEDIUM",
            "sibling_short": "HIGH",
            "sibling_long": "HIGH",
        }, root


def test_sc11_root_texts_keeps_the_given_spelling_when_the_short_lookup_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with monkeypatch.context() as patched:
        patched.setattr(supply_chain.os, "name", "nt")
        patched.setattr(supply_chain.os.path, "abspath", lambda path: path)
        patched.setattr(
            supply_chain.sc11_windows,
            "expand_short_names",
            lambda _path: "C:\\Users\\Alexander\\skill",
        )
        patched.setattr(supply_chain.sc11_windows, "short_names", lambda path: path)
        root_text, spellings = supply_chain._sc11_root_texts("C:\\Users\\ALEXAN~1\\skill")

    assert root_text == "C:/Users/Alexander/skill"
    assert spellings is not None
    assert spellings[2] == frozenset({"Alexander", "ALEXAN~1"})
    assert supply_chain._sc11_parts_below_root(
        "C:/Users/ALEXAN~1/skill/doc.txt", root_text, spellings
    ) == ["doc.txt"]


@pytest.mark.parametrize(
    ("root", "target", "expected"),
    [
        ("C:/Users/a/skill", "C:/Users/a/skill/x", ["x"]),
        ("C:/Users/a/skill", "/Users/a/skill/x", None),
        ("//srv/share/skill", "/srv/share/skill/x", None),
        ("//srv/share/skill", "//srv/share/skill/x", ["x"]),
        ("//srv/share/skill", "//srv/share/skill2/x", None),
        ("//srv/share/skill", "//other/share/skill/x", None),
        ("C:/skill", "//srv/share/skill/x", None),
        ("//srv/share/skill", "//./srv/share/skill/x", None),
        ("//srv/share/skill", "//?/srv/share/skill/x", None),
        ("//./srv/share/skill", "//./srv/share/skill/x", None),
        ("/tmp/skill", "/tmp/skill/x", ["x"]),
    ],
    ids=[
        "drive-root",
        "drive-root-single-slash-target",
        "unc-root-single-slash-target",
        "unc-root-unc-target",
        "unc-root-sibling-prefix",
        "unc-root-other-server",
        "drive-root-unc-target",
        "device-namespace-target",
        "question-mark-namespace-target",
        "device-namespace-root",
        "posix-root",
    ],
)
def test_sc11_parts_below_root_reads_the_target_the_way_windows_does(
    root, target, expected
) -> None:
    spellings = supply_chain._sc11_spellings(root)

    assert supply_chain._sc11_parts_below_root(target, root, spellings) == expected
    assert supply_chain._sc11_parts_below_root(target, root) == expected


@pytest.mark.parametrize(
    ("given", "root_text", "looks_up_names"),
    [
        ("C:\\skill", "C:/skill", True),
        ("\\\\?\\C:\\skill", "C:/skill", True),
        ("\\\\srv\\share\\skill", "//srv/share/skill", False),
        ("\\\\?\\UNC\\srv\\share\\skill", "//srv/share/skill", False),
    ],
    ids=["drive", "extended-drive", "unc", "extended-unc"],
)
def test_sc11_root_texts_read_extended_and_unc_roots_like_their_targets(
    monkeypatch: pytest.MonkeyPatch, given: str, root_text: str, looks_up_names: bool
) -> None:
    asked: list[str] = []
    with monkeypatch.context() as patched:
        patched.setattr(supply_chain.os, "name", "nt")
        patched.setattr(supply_chain.os.path, "abspath", lambda path: path)
        patched.setattr(
            supply_chain.sc11_windows, "expand_short_names", lambda path: asked.append(path) or path
        )
        patched.setattr(
            supply_chain.sc11_windows, "short_names", lambda path: asked.append(path) or path
        )
        text, spellings = supply_chain._sc11_root_texts(given)

    assert text == root_text
    assert spellings is not None
    # A network root is never looked up: a scan must not make a round trip to a server.
    assert bool(asked) is looks_up_names
    # Targets are stored without the extended prefix, so the root must match without it.
    inside = root_text + "/doc.txt"
    assert supply_chain._sc11_parts_below_root(inside, text, spellings) == ["doc.txt"]


@needs_pinning
@pytest.mark.skipif(os.name != "nt", reason="extended-length and UNC roots exist only on Windows")
@pytest.mark.parametrize("form", ["extended", "unc-admin-share"])
def test_sc11_windows_extended_and_unc_roots_match_inside_links(tmp_path: Path, form: str) -> None:
    skill = _skill(tmp_path)
    (skill / "doc.txt").write_text("x", encoding="utf-8")
    _link(skill / "doc.txt", skill / "absolute_inside")
    _link("doc.txt", skill / "relative_inside")
    _link("C:\\Windows\\win.ini", skill / "absolute_outside")
    if form == "extended":
        root = "\\\\?\\" + str(skill)
        expected_inside = "MEDIUM"
    else:
        root = "\\\\localhost\\" + str(skill).replace(":", "$", 1)
        if not os.path.isdir(root):
            pytest.skip("the administrative share is not available")
        # A drive-letter target cannot be matched to a share path lexically; it is
        # reported outside, which is the safe direction.
        expected_inside = "HIGH"

    # A target written in the same form as the root names the same directory.
    _link(root + "\\doc.txt", skill / "same_form_inside")

    findings = {f.file: f.severity for f in _sc11(Path(root))}

    assert findings == {
        "absolute_inside": expected_inside,
        "same_form_inside": "MEDIUM",
        "relative_inside": "MEDIUM",
        "absolute_outside": "HIGH",
    }


@needs_pinning
@pytest.mark.skipif(os.name != "nt", reason="NTFS name folding exists only on Windows")
def test_sc11_windows_a_directory_whose_name_only_casefolds_equal_is_outside(
    tmp_path: Path,
) -> None:
    """``casefold`` equates names that NTFS keeps apart; such a target is another directory."""
    root_parent = tmp_path / "stra\u00dfe"
    other_parent = tmp_path / "STRASSE"
    root_parent.mkdir()
    if other_parent.exists():
        pytest.skip("this volume folds the two names together")
    other_parent.mkdir()
    skill = root_parent / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    (skill / "doc.txt").write_text("inside", encoding="utf-8")
    (other_parent / "skill").mkdir()
    (other_parent / "skill" / "doc.txt").write_text("outside", encoding="utf-8")
    _link(other_parent / "skill" / "doc.txt", skill / "other_directory")
    _link(
        str(skill / "doc.txt").replace("skill", "SKILL").replace("doc.txt", "DOC.TXT"),
        skill / "same_directory_other_case",
    )
    _link(skill / "doc.txt", skill / "same_directory")

    findings = {f.file: f.severity for f in _sc11(skill)}

    assert findings == {
        "other_directory": "HIGH",
        "same_directory_other_case": "MEDIUM",
        "same_directory": "MEDIUM",
    }


def test_sc11_parts_below_root_without_spellings_uses_the_windows_name_rule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: list[tuple[str, str]] = []

    def names_equal(first: str, second: str) -> bool:
        asked.append((first, second))
        return first.lower() == second.lower()

    with monkeypatch.context() as patched:
        patched.setattr(supply_chain.os, "name", "nt")
        patched.setattr(supply_chain.sc11_windows, "names_equal", names_equal)
        inside = supply_chain._sc11_parts_below_root("C:/Users/A/Skill/x", "C:/users/a/skill")
        other = supply_chain._sc11_parts_below_root("C:/Users/B/Skill/x", "C:/users/a/skill")

    assert inside == ["x"]
    assert other is None
    assert asked


def test_sc11_parts_below_root_defers_name_equality_to_windows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Names that ``casefold`` equates but the filesystem keeps apart must not match."""
    spellings = supply_chain._sc11_spellings("C:/Users/Stra\u00dfe/skill")
    assert (
        supply_chain._sc11_parts_below_root("C:/Users/STRASSE/skill/x", "C:/x", spellings) is None
    )
    with monkeypatch.context() as patched:
        patched.setattr(
            supply_chain.sc11_windows, "names_equal", lambda a, b: a.casefold() == b.casefold()
        )
        assert supply_chain._sc11_parts_below_root(
            "C:/Users/STRASSE/skill/x", "C:/x", spellings
        ) == ["x"]
        patched.setattr(supply_chain.sc11_windows, "names_equal", lambda a, b: a == b)
        assert (
            supply_chain._sc11_parts_below_root("C:/Users/STRASSE/skill/x", "C:/x", spellings)
            is None
        )


def test_sc11_exact_components_match_exactly_and_the_others_fold(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A component in a case sensitive directory is matched exactly, the rest as Windows folds."""
    spellings = supply_chain._sc11_spellings("C:/Users/Alexander/skill")
    assert spellings is not None
    spellings[2] = supply_chain._Sc11ExactNames(spellings[2])
    with monkeypatch.context() as patched:
        patched.setattr(
            supply_chain.sc11_windows, "names_equal", lambda a, b: a.lower() == b.lower()
        )
        folded = "c:/USERS/Alexander/skill/x"
        assert supply_chain._sc11_parts_below_root(folded, "/unused", spellings) == ["x"]
        other = "C:/Users/ALEXANDER/skill/x"
        assert supply_chain._sc11_parts_below_root(other, "/unused", spellings) is None


def _fake_root_lookups(patched: pytest.MonkeyPatch, sensitive: set[int]) -> list[list[str]]:
    """Fake the root lookups; *sensitive* are the indexes of the case sensitive ancestors."""
    asked: list[list[str]] = []

    def answer(parts: list[str], pinned_root: int | None = None) -> list[bool]:
        asked.append([*parts, pinned_root])
        return [index in sensitive for index in range(len(parts) - 1)]

    patched.setattr(supply_chain.os, "name", "nt")
    patched.setattr(supply_chain.os.path, "abspath", lambda path: path)
    patched.setattr(supply_chain.sc11_windows, "expand_short_names", lambda path: path)
    patched.setattr(supply_chain.sc11_windows, "short_names", lambda path: path)
    patched.setattr(supply_chain.sc11_windows, "case_sensitive_ancestors", answer)
    return asked


def test_sc11_root_texts_ask_only_the_parent_of_each_component(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with monkeypatch.context() as patched:
        asked = _fake_root_lookups(patched, {1})
        _text, spellings = supply_chain._sc11_root_texts("C:\\Users\\Alexander\\skill", 42)

    # One question for the whole root: the directory ``C:\Users`` (index 1) is the case
    # sensitive one, so ``Alexander``, which lives in it, is matched exactly. The drive
    # letter has no parent and the root's own contents are not asked about.
    # and the walk is checked against the pinned root handle (42 here).
    assert asked == [["C:", "Users", "Alexander", "skill", 42]]
    assert spellings is not None
    kinds = [isinstance(names, supply_chain._Sc11ExactNames) for names in spellings]
    assert kinds == [False, False, True, False]
    assert supply_chain._sc11_parts_below_root(
        "C:/Users/Alexander/skill/doc", "unused", spellings
    ) == ["doc"]
    assert (
        supply_chain._sc11_parts_below_root("C:/Users/ALEXANDER/skill/doc", "unused", spellings)
        is None
    )


def test_sc11_root_texts_do_not_ask_about_network_roots(monkeypatch: pytest.MonkeyPatch) -> None:
    with monkeypatch.context() as patched:
        asked = _fake_root_lookups(patched, set())
        supply_chain._sc11_root_texts("\\\\server\\share\\skill")

    assert asked == []


def _enable_case_sensitivity(directory: Path) -> None:
    """Make *directory* case sensitive; skip where Windows will not let this run."""
    try:
        done = subprocess.run(
            ["fsutil", "file", "setCaseSensitiveInfo", str(directory), "enable"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pytest.skip("fsutil is unavailable")
    if done.returncode != 0:
        pytest.skip(f"cannot mark a directory case sensitive here: {done.stdout.strip()}")


def _drive_and_names(path: Path) -> list[str]:
    drive, rest = os.path.splitdrive(str(path))
    return [drive, *[part for part in rest.split(os.sep) if part]]


@pytest.mark.skipif(os.name != "nt", reason="per-directory case sensitivity exists only on Windows")
def test_sc11_case_sensitive_ancestors_read_the_real_flag(tmp_path: Path) -> None:
    sensitive = tmp_path / "sensitive"
    sensitive.mkdir()
    _enable_case_sensitivity(sensitive)
    (sensitive / "child").mkdir()
    above = _drive_and_names(tmp_path)

    flags = sc11_windows.case_sensitive_ancestors([*above, "sensitive", "child", "leaf"])

    n = len(above)
    # Everything down to and including tmp_path is an ordinary directory; the marked
    # directory and the one it contains are case sensitive.
    assert flags[:n] == [False] * n
    assert flags[n:] == [True, True]


@pytest.mark.skipif(os.name != "nt", reason="handles exist only on Windows")
def test_sc11_case_sensitive_ancestors_must_end_at_the_pinned_root(tmp_path: Path) -> None:
    root = tmp_path / "a" / "skill"
    other = tmp_path / "b" / "skill"
    root.mkdir(parents=True)
    other.mkdir(parents=True)
    handles = sc11_windows.load()
    assert handles is not None
    pinned = handles.open_root(str(root))
    wrong = handles.open_root(str(other))
    try:
        parts = _drive_and_names(root)
        ancestors = len(parts) - 1

        assert sc11_windows.case_sensitive_ancestors(parts, pinned) == [False] * ancestors
        # The names lead to ``a\skill``; the pinned directory is ``b\skill``.
        assert sc11_windows.case_sensitive_ancestors(parts, wrong) == [True] * ancestors
    finally:
        handles.close(pinned)
        handles.close(wrong)


@pytest.mark.skipif(os.name != "nt", reason="NTFS junctions exist only on Windows")
def test_sc11_case_sensitive_ancestors_are_not_read_through_a_junction(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    (plain / "inner").mkdir(parents=True)
    junction = tmp_path / "jn"
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(plain)],
        check=True,
        capture_output=True,
    )
    above = _drive_and_names(tmp_path)

    flags = sc11_windows.case_sensitive_ancestors([*above, "jn", "inner", "leaf"])

    n = len(above)
    # The directories above the junction are read; the junction is refused, not followed
    # to ``plain`` (which would have answered "not marked"), and so is everything below.
    assert flags[:n] == [False] * n
    assert flags[n:] == [True, True]


@pytest.mark.skipif(os.name != "nt", reason="per-directory case sensitivity exists only on Windows")
@needs_pinning
def test_sc11_link_into_a_differently_cased_sibling_is_outside_in_a_case_sensitive_parent(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "cs"
    parent.mkdir()
    _enable_case_sensitivity(parent)
    skill = parent / "skill"
    other = parent / "SKILL"
    skill.mkdir()
    other.mkdir()
    (skill / "doc").write_text("x\n", encoding="utf-8")
    (other / "doc").write_text("y\n", encoding="utf-8")
    _link(other / "doc", skill / "to_other")
    _link(skill / "doc", skill / "to_self")

    severity = {
        Path(f.file).name: f.severity
        for f in supply_chain._analyze_shipped_bytecode(str(skill))
        if f.rule_id == "SC11"
    }

    assert severity == {"to_other": "HIGH", "to_self": "MEDIUM"}


@pytest.mark.parametrize(
    "text",
    ["//?/Volume{1234}/skill", "C:/a/skill/extra", "/skill"],
    ids=["not-a-drive", "different-depth", "no-drive"],
)
def test_sc11_a_root_that_cannot_be_read_as_a_drive_path_is_compared_exactly(text: str) -> None:
    spellings = [frozenset({"C:"}), frozenset({"a"}), frozenset({"skill"})]
    marked = supply_chain._sc11_mark_case_sensitive(text, spellings)

    assert marked is not None
    assert [isinstance(names, supply_chain._Sc11ExactNames) for names in marked] == [
        False,
        True,
        True,
    ]
    assert supply_chain._sc11_mark_case_sensitive(text, None) is None


@pytest.mark.parametrize("answer", [[], [False], [False] * 4], ids=["none", "short", "long"])
def test_sc11_an_answer_of_the_wrong_length_is_compared_exactly(
    monkeypatch: pytest.MonkeyPatch, answer: list[bool]
) -> None:
    spellings = [frozenset({"C:"}), frozenset({"Users"}), frozenset({"skill"})]
    with monkeypatch.context() as patched:
        patched.setattr(
            supply_chain.sc11_windows, "case_sensitive_ancestors", lambda _p, _r=None: answer
        )
        marked = supply_chain._sc11_mark_case_sensitive("C:/Users/skill", spellings)

    assert marked is not None
    assert [isinstance(names, supply_chain._Sc11ExactNames) for names in marked] == [
        False,
        True,
        True,
    ]


def test_sc11_walk_reads_the_root_spelling_through_the_pinned_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "skill").mkdir()
    seen: list[int | None] = []

    def fake_root_texts(skill_path: str, root_fd: int | None = None):
        seen.append(root_fd)
        return skill_path, None

    monkeypatch.setattr(supply_chain, "_sc11_root_texts", fake_root_texts)
    handles = sc11_windows.load() if os.name == "nt" else None
    if handles is not None:
        root_fd = handles.open_root(str(tmp_path / "skill"))
    else:
        root_fd = os.open(tmp_path / "skill", os.O_RDONLY)
    chain = supply_chain._Sc11DirectoryChain(root_fd)
    try:
        supply_chain._scan_shipped_bytecode_walk(
            str(tmp_path / "skill"), root_fd=root_fd, chain=chain, git_links={}
        )
    finally:
        chain.close()
        if handles is not None:
            handles.close(root_fd)
        else:
            os.close(root_fd)

    assert seen == [root_fd]


def _git(repo: Path, *args: str, data: bytes | None = None) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        input=data,
        capture_output=True,
        check=True,
    )
    return completed.stdout.decode().strip()


def _git_repo(tmp_path: Path, files: dict[str, str], links: dict[str, str]) -> Path:
    repo = tmp_path / "origin"
    repo.mkdir()
    _git(repo, "init", "--quiet")
    for name, content in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(content, encoding="utf-8")
        _git(repo, "add", "--", name)
    for name, target in links.items():
        blob = _git(repo, "hash-object", "-w", "--stdin", data=target.encode())
        _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},{name}")
    if files or links:
        _git(repo, "commit", "--quiet", "-m", "fixture")
    return repo


def _scan_git_url(
    monkeypatch: pytest.MonkeyPatch, repo: Path, url: str = "https://github.com/o/r.git"
) -> dict[str, tuple[str, str]]:
    monkeypatch.setattr(
        InputHandler, "_git_invocation", lambda self, _url: (["git"], None, repo.as_uri())
    )
    monkeypatch.setattr(InputHandler, "_validate_url_host", lambda self, _url, _hosts: "")
    result = graph.invoke({"input_path": url, "use_llm": False, "output_format": "json"})
    temp_dir = result["temp_dir_for_cleanup"]
    try:
        assert not [path for path in Path(temp_dir).rglob("*") if path.is_symlink()]
        return {
            f.file: (str(f.severity), f.message)
            for f in result["filtered_findings"]
            if f.rule_id == "SC11"
        }
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@needs_pinning
def test_sc11_git_url_reports_committed_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _git_repo(
        tmp_path,
        {"SKILL.md": "# demo\n", "docs/a.md": "a\n", "not_a_link.txt": "/etc/passwd"},
        {
            "passwd": "/etc/passwd",
            "up": "../../elsewhere.txt",
            "gone": "missing.txt",
            "inside": "docs/a.md",
            "first": "second",
            "second": "../elsewhere.txt",
            "dirlink": "..",
            "through": "dirlink/elsewhere.txt",
            "docs/key": "~/.ssh/id_rsa",
        },
    )

    found = _scan_git_url(monkeypatch, repo)

    assert {name: severity for name, (severity, _) in found.items()} == {
        "passwd": "HIGH",
        "up": "HIGH",
        "gone": "HIGH",
        "inside": "MEDIUM",
        "first": "HIGH",
        "second": "HIGH",
        "dirlink": "HIGH",
        "through": "HIGH",
        "docs/key": "HIGH",
    }
    assert "dangling" in found["gone"][1]
    assert "outside the skill bundle" in found["first"][1]
    assert "outside the skill bundle" in found["through"][1]
    assert "credential store or agent configuration" in found["docs/key"][1]


@needs_pinning
def test_sc11_git_url_matches_a_scan_of_the_same_links_on_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    links = {
        "a": "b/c",
        "b": "docs",
        "loop": "loop",
        "slash": "SKILL.md/",
        "dots": "docs/../SKILL.md",
        "out": "docs/../../x",
        "upper": "SKILL.MD",
        "via_upper": "A/c",
    }
    repo = _git_repo(tmp_path, {"SKILL.md": "# demo\n", "docs/c": "c\n"}, links)
    on_disk = tmp_path / "on_disk"
    (on_disk / "docs").mkdir(parents=True)
    (on_disk / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    (on_disk / "docs" / "c").write_text("c\n", encoding="utf-8")
    for name, target in links.items():
        _link(target, on_disk / name)
    expected = {f.file: (str(f.severity), f.message) for f in _sc11(on_disk)}

    assert _scan_git_url(monkeypatch, repo) == expected


@needs_pinning
def test_sc11_github_tree_url_reports_links_below_the_subdirectory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _git_repo(
        tmp_path,
        {"skills/demo/SKILL.md": "# demo\n", "skills/other/SKILL.md": "# other\n"},
        {
            "skills/demo/out": "../other/SKILL.md",
            "skills/demo/in": "SKILL.md",
            "skills/other/ignored": "/etc/passwd",
            "root_link": "/etc/passwd",
        },
    )
    branch = _git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    monkeypatch.setattr(
        InputHandler,
        "_github_tree_target",
        lambda self, url: (url, branch, PurePosixPath("skills/demo")),
    )

    found = _scan_git_url(monkeypatch, repo)

    assert {name: severity for name, (severity, _) in found.items()} == {
        "out": "HIGH",
        "in": "MEDIUM",
    }


@needs_pinning
def test_sc11_git_url_link_with_an_oversized_target_is_unverified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _git_repo(tmp_path, {"SKILL.md": "# demo\n"}, {"long": "a/" * 3000, "empty": ""})

    found = _scan_git_url(monkeypatch, repo)

    assert {name: severity for name, (severity, _) in found.items()} == {
        "long": "HIGH",
        "empty": "HIGH",
    }
    assert all("could not be confined" in message for _, message in found.values())


def test_sc11_git_url_empty_repository_has_no_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _scan_git_url(monkeypatch, _git_repo(tmp_path, {}, {})) == {}


def test_local_directory_scan_drops_git_links_from_earlier_state(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")

    result = graph.invoke(
        {
            "skill_path": str(tmp_path),
            "shipped_git_links": {"ghost": "/etc/passwd"},
            "use_llm": False,
            "output_format": "json",
        }
    )

    assert not [f for f in result["filtered_findings"] if f.rule_id == "SC11"]


@needs_pinning
@pytest.mark.parametrize("output_format", ["json", "sarif", "markdown", "terminal"])
def test_sc11_git_url_link_target_that_is_not_utf8_still_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output_format: str
) -> None:
    repo = _git_repo(tmp_path, {"SKILL.md": "# demo\n"}, {})
    blob = _git(repo, "hash-object", "-w", "--stdin", data=b"../\xff\xfe\x1b[31m")
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},odd")
    _git(repo, "commit", "--quiet", "-m", "odd")
    monkeypatch.setattr(
        InputHandler, "_git_invocation", lambda self, _url: (["git"], None, repo.as_uri())
    )
    monkeypatch.setattr(InputHandler, "_validate_url_host", lambda self, _url, _hosts: "")

    result = graph.invoke(
        {
            "input_path": "https://github.com/o/r.git",
            "use_llm": False,
            "output_format": output_format,
        }
    )

    shutil.rmtree(result["temp_dir_for_cleanup"], ignore_errors=True)
    assert [f.file for f in result["filtered_findings"] if f.rule_id == "SC11"] == ["odd"]
    result["report_body"].encode("utf-8")


@pytest.mark.parametrize(
    ("failing", "returncode", "stdout", "error"),
    [
        ("rev-parse", 128, b"", "Failed to list repository links"),
        ("cat-file", 128, b"", "Failed to list repository links"),
        ("cat-file", 0, b"", "Failed to list repository links"),
        ("rev-parse", None, b"", "time"),
    ],
)
def test_sc11_git_link_listing_failure_is_an_error_not_an_empty_list(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failing: str,
    returncode: int | None,
    stdout: bytes,
    error: str,
) -> None:
    listing = b"120000 blob 0123456789012345678901234567890123456789       3\tlink\0"

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if failing in argv:
            if returncode is None:
                raise subprocess.TimeoutExpired(argv, 1)
            return subprocess.CompletedProcess(argv, returncode, stdout)
        batch = b"0123456789012345678901234567890123456789 blob 3\nabc\n"
        return subprocess.CompletedProcess(argv, 0, batch if "cat-file" in argv else b"")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(InputHandler, "_list_tree", lambda self, *_args: listing)

    with pytest.raises(ValueError, match=error):
        InputHandler()._committed_links(["git"], None, tmp_path, 0.0)


@needs_pinning
def test_sc11_on_disk_link_target_that_is_not_utf8_does_not_abort_the_scan(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    try:
        os.symlink(b"../\xff\xfe", os.fsencode(tmp_path / "odd"))
    except (OSError, NotImplementedError, UnicodeError):
        pytest.skip("this platform cannot store a link target that is not UTF-8")

    result = graph.invoke({"input_path": str(tmp_path), "use_llm": False, "output_format": "json"})

    assert [f.file for f in result["filtered_findings"] if f.rule_id == "SC11"] == ["odd"]
    result["report_body"].encode("utf-8")


@needs_pinning
def test_sc11_link_path_that_is_not_utf8_is_reported_in_printable_form(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")

    scan = supply_chain._scan_shipped_bytecode(
        str(tmp_path), git_links={"n\udcff": "../x\udcfe", "u\udcff": None}
    )

    assert [f.file for f in scan.findings] == ["n\\udcff", "u\\udcff"]
    for finding in scan.findings:
        f"{finding.file}{finding.matched_text}{finding.context}".encode()
    assert [limitation.path for limitation in scan.limitations] == ["u\\udcff"]


@needs_pinning
def test_sc11_git_url_follows_a_link_spelled_the_way_the_filesystem_allows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    links = {
        "up": "/etc/passwd",
        "to_up": "UP",
        "docs/k": "../../elsewhere",
        "to_docs": "DOCS/k",
        "d": "..",
        "through_d": "D/elsewhere",
        "caf\u00e9": "~/.ssh/id_rsa",
        "to_cafe": "cafe\u0301",
    }
    repo = _git_repo(tmp_path, {"SKILL.md": "# demo\n", "docs/a": "a\n"}, links)
    on_disk = tmp_path / "on_disk"
    (on_disk / "docs").mkdir(parents=True)
    (on_disk / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    (on_disk / "docs" / "a").write_text("a\n", encoding="utf-8")
    for name, target in links.items():
        _link(target, on_disk / name)
    expected = {f.file: str(f.severity) for f in _sc11(on_disk)}

    found = _scan_git_url(monkeypatch, repo)

    assert {name: severity for name, (severity, _) in found.items()} == expected


@pytest.mark.parametrize("levels", [1, 3])
def test_sc11_git_url_tree_with_repeated_entries_is_rejected_at_the_entry_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, levels: int
) -> None:
    repo = _git_repo(tmp_path, {"SKILL.md": "# demo\n"}, {})
    blob = _git(repo, "hash-object", "-w", "--stdin", data=b"/etc/passwd")

    def tree(entries: list[tuple[str, str, str]]) -> str:
        body = b"".join(
            f"{mode} {name}".encode() + b"\0" + bytes.fromhex(oid) for mode, name, oid in entries
        )
        return _git(repo, "hash-object", "-t", "tree", "--literally", "-w", "--stdin", data=body)

    count = 20_000 if levels == 1 else 30
    node = tree([("120000", "l", blob)] * count)
    for _ in range(levels - 1):
        node = tree([("40000", "d", node)] * count)
    root = tree([("40000", "d", node)])
    _git(repo, "update-ref", "HEAD", _git(repo, "commit-tree", root, "-m", "repeated"))

    with pytest.raises(ValueError, match="entry|budget|truncated"):
        _scan_git_url(monkeypatch, repo)


def test_sc11_git_tree_listing_stops_at_the_deadline() -> None:
    command = [sys.executable, "-c", "import time; time.sleep(30)"]
    started_at = time.monotonic()

    with pytest.raises(ValueError, match="time limit"):
        InputHandler()._list_tree(command, None, 0.0)

    assert time.monotonic() - started_at < 15


def test_sc11_git_tree_listing_failure_is_an_error() -> None:
    command = [sys.executable, "-c", "raise SystemExit(128)"]

    with pytest.raises(ValueError, match="Failed to list repository links"):
        InputHandler()._list_tree(command, None, time.monotonic() + 30)


@pytest.mark.parametrize(
    ("files", "links"),
    [
        (["d/keep", "a/b/c/keep", "a/secret"], {"D": "a/b/c", "x": "d/../../secret"}),
        (["d", "a/secret"], {"D": "a", "x": "d/../../secret"}),
        (["D/keep", "a/secret"], {"d": "a", "x": "d/../../secret"}),
        (["Sub/keep", "sub/keep"], {"x": "SKILL.md"}),
        (["caf\u00e9", "cafe\u0301"], {"x": "SKILL.md"}),
        pytest.param(
            ["name"],
            {"name.": "SKILL.md"},
            marks=pytest.mark.skipif(
                os.name == "nt", reason="Git for Windows refuses names that end in a dot"
            ),
        ),
    ],
)
def test_sc11_git_url_colliding_names_leave_every_link_unverified(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: list[str],
    links: dict[str, str],
) -> None:
    repo = _git_repo(tmp_path, {}, {})
    blob = _git(repo, "hash-object", "-w", "--stdin", data=b"data\n")
    entries = [f"100644 {blob}\t{name}" for name in ["SKILL.md", *files]]
    for name, target in links.items():
        oid = _git(repo, "hash-object", "-w", "--stdin", data=target.encode())
        entries.append(f"120000 {oid}\t{name}")
    _git(
        repo,
        "-c",
        "core.ignorecase=false",
        "-c",
        "core.precomposeunicode=false",
        "update-index",
        "-z",
        "--index-info",
        data="".join(f"{entry}\0" for entry in entries).encode(),
    )
    _git(repo, "commit", "--quiet", "-m", "collide")

    found = _scan_git_url(monkeypatch, repo)

    assert {name: severity for name, (severity, _) in found.items()} == dict.fromkeys(links, "HIGH")


def test_sc11_committed_link_is_found_by_another_name_for_the_same_file(tmp_path: Path) -> None:
    (tmp_path / "up").write_text("/etc/passwd", encoding="utf-8")
    try:
        os.link(tmp_path / "up", tmp_path / "other")
    except (OSError, NotImplementedError):
        pytest.skip("hard links are unavailable on this filesystem")
    links = supply_chain._Sc11CommittedLinks(tmp_path, {"up": "/etc/passwd"})

    assert links.find("other") == "up"
    assert links.find("missing") is None


def test_sc11_git_link_listing_uses_the_given_git_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    oid = b"0123456789012345678901234567890123456789"
    calls: list[tuple[list[str], object]] = []

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append((argv, kwargs.get("env")))
        batch = oid + b" blob 3\nabc\n"
        return subprocess.CompletedProcess(argv, 0, batch if "cat-file" in argv else b"")

    real_popen = subprocess.Popen

    def popen(argv: list[str], **kwargs: object) -> object:
        calls.append((argv, kwargs.get("env")))
        record = b"120000 blob " + oid + b"       3\tlink\0"
        script = f"import sys; sys.stdout.buffer.write({record!r})"
        return real_popen([sys.executable, "-c", script], stdout=subprocess.PIPE)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(subprocess, "Popen", popen)
    policy = ["git", "-c", "credential.helper="]
    env = {"HOME": str(tmp_path)}

    found = InputHandler()._committed_links(policy, env, tmp_path, time.monotonic() + 30)

    assert found == {"link": "abc"}
    assert [argv[: len(policy)] for argv, _ in calls] == [policy] * 3
    assert [used for _, used in calls] == [env] * 3


@pytest.mark.parametrize("link_first", [True, False])
def test_sc11_git_url_name_listed_as_link_and_directory_leaves_every_link_unverified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, link_first: bool
) -> None:
    repo = _git_repo(tmp_path, {"SKILL.md": "# demo\n"}, {})

    def blob(data: bytes) -> str:
        return _git(repo, "hash-object", "-w", "--stdin", data=data)

    def tree(entries: list[tuple[str, str, str]]) -> str:
        body = b"".join(
            f"{mode} {name}".encode() + b"\0" + bytes.fromhex(oid) for mode, name, oid in entries
        )
        return _git(repo, "hash-object", "-t", "tree", "--literally", "-w", "--stdin", data=body)

    keep = blob(b"data\n")
    nested = tree([("40000", "b", tree([("40000", "c", tree([("100644", "keep", keep)]))]))])
    link = ("120000", "d", blob(b"a/b/c"))
    directory = ("40000", "d", tree([("100644", "keep", keep)]))
    twice = [link, directory] if link_first else [directory, link]
    root = tree(
        [
            ("100644", "SKILL.md", blob(b"# demo\n")),
            ("40000", "a", nested),
            *twice,
            ("120000", "x", blob(b"d/../../secret")),
        ]
    )
    _git(repo, "update-ref", "HEAD", _git(repo, "commit-tree", root, "-m", "twice"))

    found = _scan_git_url(monkeypatch, repo)

    assert {name: severity for name, (severity, _) in found.items()} == {"d": "HIGH", "x": "HIGH"}


@pytest.mark.parametrize(
    ("paths", "collide"),
    [
        (["a/x", "a/y", "b/a/x", "A"], True),
        (["a/x", "a/y", "b/a/x"], False),
        (["a/x", "A/y"], True),
        (["a/x", "a/x"], True),
        (["a", "a/x"], True),
        (["a/x", "a"], True),
        (["a/b/c", "a/b"], True),
        ([], False),
        (["a/" * 2100 + "x"], True),
        ([f"f{number}" for number in range(10_000)], False),
        ([f"f{number}" for number in range(10_001)], True),
    ],
    ids=lambda value: str(value)[:40],
)
def test_sc11_git_colliding_names(paths: list[str], collide: bool) -> None:
    assert input_handler._has_colliding_names(paths) is collide


def test_sc11_git_links_below_skips_a_link_whose_directory_is_not_on_disk(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    links = {"sub/link": "a", "gone/link": "b", "top": "c"}

    selected = InputHandler._links_below(tmp_path, tmp_path / "sub", links)

    assert selected == {"link": "a"}
