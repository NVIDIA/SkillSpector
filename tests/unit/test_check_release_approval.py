# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check peer approval and source provenance for both release entry points."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/release/public/check_release_approval.py"
REPOSITORY = "NVIDIA/SkillSpector"
ENDPOINT = f"repos/{REPOSITORY}"
HEAD = "1" * 40
MERGE = "2" * 40
TREE = "3" * 40
TAG = "v2.13.9"
MAIN_COMPARISON = f"{ENDPOINT}/compare/{MERGE}...refs/heads/main?per_page=1"


def _review(login: str = "peer", **overrides: object) -> dict:
    return {
        "user": {"login": login, "type": "User"},
        "author_association": "MEMBER",
        "commit_id": HEAD,
        "state": "APPROVED",
        "submitted_at": "2026-12-02T04:30:00Z",
        **overrides,
    }


@pytest.fixture
def api() -> dict:
    pull = {
        "number": 42,
        "merged": True,
        "merged_at": "2026-12-02T04:41:00Z",
        "merge_commit_sha": MERGE,
        "head": {"sha": HEAD, "repo": {"full_name": REPOSITORY}},
        "base": {"ref": "main"},
        "labels": [{"name": "release:publish"}],
        "user": {"login": "author"},
    }
    commit = {"sha": MERGE, "commit": {"tree": {"sha": TREE}}}
    return {
        f"{ENDPOINT}/commits/{MERGE}": commit,
        f"{ENDPOINT}/commits/{HEAD}": {"sha": HEAD, "commit": {"tree": {"sha": TREE}}},
        f"{ENDPOINT}/commits/refs/tags/{TAG}": commit,
        f"{ENDPOINT}/commits/{MERGE}/pulls?per_page=100": [[{"number": 42}]],
        MAIN_COMPARISON: {"status": "ahead", "merge_base_commit": {"sha": MERGE}},
        f"{ENDPOINT}/pulls/42": pull,
        f"{ENDPOINT}/pulls/42/reviews?per_page=100": [[_review()]],
    }


def _check(tmp_path: Path, api: dict, *arguments: str) -> subprocess.CompletedProcess[str]:
    (tmp_path / "api.json").write_text(json.dumps(api), encoding="utf-8")
    gh = tmp_path / "gh"
    gh.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "assert sys.argv[1:6] == ['api', '--hostname', 'github.com', '--method', 'GET']\n"
        "data = json.loads(Path('api.json').read_text())\n"
        "print(json.dumps(data[sys.argv[6]]))\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--repository", REPOSITORY, *arguments],
        cwd=tmp_path,
        env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("mode", ["merged", "tag"])
def test_qualifies_reviewed_release(tmp_path: Path, api: dict, mode: str) -> None:
    arguments = ("--commit", MERGE, "--pull-request", "42") if mode == "merged" else ("--tag", TAG)
    if mode == "merged":
        api[MAIN_COMPARISON]["status"] = "identical"
    commit_file = tmp_path / "commit.txt"
    result = _check(tmp_path, api, *arguments, "--commit-output", str(commit_file))

    assert result.returncode == 0, result.stderr
    assert "#42" in result.stdout
    assert "peer" in result.stdout
    assert commit_file.read_text(encoding="utf-8").strip() == MERGE


@pytest.mark.parametrize(
    "reviews",
    [
        [],
        [_review("AUTHOR")],
        [_review(commit_id="4" * 40)],
        [_review(author_association="CONTRIBUTOR")],
        [_review(user={"login": "robot[bot]", "type": "Bot"})],
        [_review(submitted_at="2026-12-02T04:45:00Z")],
        [_review(), _review(state="CHANGES_REQUESTED")],
        [_review(), _review(state="DISMISSED")],
    ],
)
def test_rejects_unqualified_approval(tmp_path: Path, api: dict, reviews: list[dict]) -> None:
    api[f"{ENDPOINT}/pulls/42/reviews?per_page=100"] = [reviews]

    result = _check(tmp_path, api, "--commit", MERGE, "--pull-request", "42")

    assert result.returncode != 0
    assert "peer approval" in result.stderr


def test_a_comment_does_not_replace_peer_approval(tmp_path: Path, api: dict) -> None:
    api[f"{ENDPOINT}/pulls/42/reviews?per_page=100"] = [[_review()], [_review(state="COMMENTED")]]

    result = _check(tmp_path, api, "--tag", TAG)

    assert result.returncode == 0, result.stderr


def test_rejects_merge_with_a_different_tree(tmp_path: Path, api: dict) -> None:
    api[f"{ENDPOINT}/commits/{HEAD}"]["commit"]["tree"]["sha"] = "5" * 40

    result = _check(tmp_path, api, "--commit", MERGE, "--pull-request", "42")

    assert result.returncode != 0
    assert "source tree" in result.stderr


def test_dispatch_cannot_bypass_the_release_pull_request_label(tmp_path: Path, api: dict) -> None:
    api[f"{ENDPOINT}/pulls/42"]["labels"] = []

    result = _check(tmp_path, api, "--tag", TAG)

    assert result.returncode != 0
    assert "release:publish" in result.stderr


@pytest.mark.parametrize("mode", ["merged", "tag"])
def test_rejects_prs_merged_to_a_maintenance_branch(tmp_path: Path, api: dict, mode: str) -> None:
    pull = api[f"{ENDPOINT}/pulls/42"]
    pull["base"]["ref"] = "release/2.13.x"
    arguments = ("--commit", MERGE, "--pull-request", "42") if mode == "merged" else ("--tag", TAG)
    commit_file = tmp_path / "commit.txt"

    result = _check(tmp_path, api, *arguments, "--commit-output", str(commit_file))

    assert result.returncode != 0
    assert "main" in result.stderr
    assert not commit_file.exists()


@pytest.mark.parametrize("mode", ["merged", "tag"])
def test_requires_the_exact_merge_to_still_be_on_main(tmp_path: Path, api: dict, mode: str) -> None:
    api[MAIN_COMPARISON] = {"status": "diverged", "merge_base_commit": {"sha": HEAD}}
    arguments = ("--commit", MERGE, "--pull-request", "42") if mode == "merged" else ("--tag", TAG)
    commit_file = tmp_path / "commit.txt"

    result = _check(tmp_path, api, *arguments, "--commit-output", str(commit_file))

    assert result.returncode != 0
    assert "reachable from main" in result.stderr
    assert not commit_file.exists()
