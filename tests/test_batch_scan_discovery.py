# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for batch skill discovery."""

from pathlib import Path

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
