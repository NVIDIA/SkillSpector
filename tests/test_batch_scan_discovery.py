# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for batch skill discovery."""

from pathlib import Path

import pytest

from contrib.batch_scan.discovery import discover_skills


def test_discovers_only_child_skills_with_manifest_files(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").touch()
    (tmp_path / "malformed" / "SKILL.md").mkdir(parents=True)

    nested = tmp_path / "group" / "nested"
    nested.mkdir(parents=True)
    (nested / "SKILL.md").touch()

    direct = tmp_path / "direct"
    direct.mkdir()
    (direct / "SKILL.md").touch()

    assert discover_skills(tmp_path) == [direct, nested]


@pytest.mark.parametrize("target", ["missing", "directory", "file"])
def test_manifest_symlink_keeps_the_skill(tmp_path: Path, target: str) -> None:
    skill = tmp_path / "linked"
    skill.mkdir()
    if target == "directory":
        (skill / target).mkdir()
    elif target == "file":
        (skill / target).touch()
    (skill / "SKILL.md").symlink_to(target, target_is_directory=target == "directory")

    assert discover_skills(tmp_path) == [skill]


@pytest.mark.parametrize(
    ("error", "keep"),
    [(FileNotFoundError, False), (NotADirectoryError, False), (PermissionError, True)],
)
def test_manifest_lstat_error_keeps_other_skills_in_the_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: type[OSError], keep: bool
) -> None:
    inaccessible = tmp_path / "inaccessible"
    accessible = tmp_path / "accessible"
    for skill in (inaccessible, accessible):
        skill.mkdir()
        (skill / "SKILL.md").touch()

    original_lstat = Path.lstat
    injected = False

    def lstat(path: Path):
        nonlocal injected
        if path == inaccessible / "SKILL.md":
            injected = True
            raise error("Cannot inspect manifest metadata")
        return original_lstat(path)

    monkeypatch.setattr(Path, "lstat", lstat)

    assert discover_skills(tmp_path) == ([accessible, inaccessible] if keep else [accessible])
    assert injected
