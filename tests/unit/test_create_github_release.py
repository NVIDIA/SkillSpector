# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Coverage for the public GitHub release helper."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PUBLIC_RELEASE_SCRIPT = REPO_ROOT / "scripts" / "release" / "public" / "create_github_release.py"
TARGET = "a" * 40
WHEEL_NAME = "skillspector-2.4.3-py3-none-any.whl"
SDIST_NAME = "skillspector-2.4.3.tar.gz"
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
APPROVAL_API = """
    if endpoint.endswith('/compare/' + 'a' * 40 + '...refs/heads/main?per_page=1'):
        print(json.dumps({'status': 'ahead', 'merge_base_commit': {'sha': 'a' * 40}}))
        raise SystemExit(0)
    if '/commits/' in endpoint:
        sha = endpoint.rsplit('/', 1)[1]
        print(json.dumps({'sha': sha, 'commit': {'tree': {'sha': 'stable-tree'}}}))
        raise SystemExit(0)
    if endpoint.endswith('/pulls/42'):
        print(json.dumps({
            'number': 42,
            'merged': True,
            'merged_at': '2026-12-02T04:41:00Z',
            'merge_commit_sha': 'a' * 40,
            'head': {'sha': 'b' * 40, 'repo': {'full_name': 'NVIDIA/SkillSpector'}},
            'base': {'ref': 'main'},
            'labels': [{'name': 'release:publish'}],
            'user': {'login': 'author'},
        }))
        raise SystemExit(0)
    if endpoint.endswith('/pulls/42/reviews?per_page=100'):
        print(json.dumps([] if os.environ.get('NO_PEER_APPROVAL') else [[{
            'user': {'login': 'peer', 'type': 'User'},
            'state': 'APPROVED',
            'author_association': 'MEMBER',
            'commit_id': 'b' * 40,
            'submitted_at': '2026-12-02T04:30:00Z',
        }]]))
        raise SystemExit(0)
"""


def _write_release_notes(root: Path, version: str = "2.4.3") -> Path:
    release_notes = root / "docs" / "release" / f"skillspector-{version}.md"
    release_notes.parent.mkdir(parents=True)
    release_notes.write_text("# SkillSpector release notes\n", encoding="utf-8")
    return release_notes


def _write_existing_release_gh(
    root: Path, target: str = TARGET, *, draft: bool = True, assets: list[dict] | None = None
) -> tuple[dict[str, str], Path]:
    """Create a fake gh CLI that records mutations for an existing release."""
    bin_dir = root / "bin"
    bin_dir.mkdir()
    calls_file = root / "gh-calls.jsonl"
    release = root / "github-release.json"
    release.write_text(json.dumps({"id": 5, "draft": draft, "assets": assets or []}))
    gh = bin_dir / "gh"
    gh.write_text(
        "#!/usr/bin/env python3\n"
        "import json\n"
        "import os\n"
        "import sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "if args[:1] == ['api']:\n"
        "    endpoint = next((arg.lstrip('/') for arg in args if arg.lstrip('/').startswith('repos/')), '')\n"
        "    if endpoint == 'repos/NVIDIA/SkillSpector/git/ref/tags/v2.4.3':\n"
        f"        print(json.dumps({{'object': {{'type': 'commit', 'sha': {target!r}}}}}))\n"
        "        raise SystemExit(0)\n"
        f"{APPROVAL_API}"
        "    if endpoint == 'repos/NVIDIA/SkillSpector/releases/5':\n"
        "        print(Path('github-release.json').read_text())\n"
        "        raise SystemExit(0)\n"
        "if args[:2] == ['release', 'view']:\n"
        "    release = json.loads(Path('github-release.json').read_text())\n"
        "    print(json.dumps({'isDraft': release['draft'], 'databaseId': release['id']}))\n"
        "    raise SystemExit(0)\n"
        "with Path(os.environ['GH_CALLS_FILE']).open('a', encoding='utf-8') as calls:\n"
        "    calls.write(json.dumps(sys.argv[1:]) + '\\n')\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["GH_CALLS_FILE"] = str(calls_file)
    return env, calls_file


def _passed_report(root: Path, wheel: Path, sdist: Path) -> Path:
    report = root / "results.json"
    report.write_text(
        json.dumps(
            {
                "passed": True,
                "artifacts": {
                    role: {
                        "name": path.name,
                        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    }
                    for role, path in {"candidate-wheel": wheel, "candidate-sdist": sdist}.items()
                },
            }
        ),
        encoding="utf-8",
    )
    return report


def test_dry_run_derives_public_tag_from_project_version(tmp_path: Path) -> None:
    """A dry run reports the exact GitHub release that would be created."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "skillspector"\nversion = "2.4.3"\n',
        encoding="utf-8",
    )
    _write_release_notes(tmp_path)

    result = subprocess.run(
        [
            sys.executable,
            str(PUBLIC_RELEASE_SCRIPT),
            "--repository",
            "NVIDIA/SkillSpector",
            "--target",
            "deadbeef",
            "--dry-run",
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert "v2.4.3" in result.stdout
    assert "NVIDIA/SkillSpector" in result.stdout
    assert "deadbeef" in result.stdout


def test_creates_github_release_with_supported_distribution_artifacts(tmp_path: Path) -> None:
    """The helper attaches the wheel and sdist to the GitHub release."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "skillspector"\nversion = "2.4.3"\n',
        encoding="utf-8",
    )
    release_notes = _write_release_notes(tmp_path)
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    wheel = dist_dir / "skillspector-2.4.3-py3-none-any.whl"
    wheel.touch()
    source_distribution = dist_dir / "skillspector-2.4.3.tar.gz"
    source_distribution.touch()
    report = _passed_report(tmp_path, wheel, source_distribution)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    arguments_file = tmp_path / "gh-arguments.txt"
    tag_lookup_file = tmp_path / "tag-looked-up"
    gh = bin_dir / "gh"
    gh.write_text(
        "#!/usr/bin/env python3\n"
        "import json\n"
        "import os\n"
        "import sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "if args[:1] == ['api']:\n"
        "    endpoint = next((arg.lstrip('/') for arg in args if arg.lstrip('/').startswith('repos/')), '')\n"
        "    tag_lookup = Path(os.environ['GH_TAG_LOOKUP_FILE'])\n"
        "    if endpoint == 'repos/NVIDIA/SkillSpector/git/ref/tags/v2.4.3':\n"
        "        if not tag_lookup.exists():\n"
        "            tag_lookup.touch()\n"
        "            print('gh: Not Found (HTTP 404)', file=sys.stderr)\n"
        "            raise SystemExit(1)\n"
        f"        print(json.dumps({{'object': {{'type': 'commit', 'sha': {TARGET!r}}}}}))\n"
        "        raise SystemExit(0)\n"
        "    if endpoint == 'repos/NVIDIA/SkillSpector/git/refs':\n"
        "        print(json.dumps({'ref': 'refs/tags/v2.4.3'}))\n"
        "        raise SystemExit(0)\n"
        f"{APPROVAL_API}"
        "if args[:2] == ['release', 'view']:\n"
        "    print('release not found', file=sys.stderr)\n"
        "    raise SystemExit(1)\n"
        "Path(os.environ['GH_ARGUMENTS_FILE']).write_text('\\n'.join(sys.argv[1:]))\n"
        "print('https://github.com/NVIDIA/SkillSpector/releases/tag/v2.4.3')\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["GH_ARGUMENTS_FILE"] = str(arguments_file)
    env["GH_TAG_LOOKUP_FILE"] = str(tag_lookup_file)

    result = subprocess.run(
        [
            sys.executable,
            str(PUBLIC_RELEASE_SCRIPT),
            "--repository",
            "NVIDIA/SkillSpector",
            "--target",
            TARGET,
            "--pull-request",
            "42",
            "--release-report",
            str(report),
            "--asset",
            str(wheel),
            "--asset",
            str(source_distribution),
        ],
        cwd=tmp_path,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert arguments_file.read_text(encoding="utf-8").splitlines() == [
        "release",
        "create",
        "v2.4.3",
        "--repo",
        "NVIDIA/SkillSpector",
        "--verify-tag",
        "--title",
        "SkillSpector v2.4.3",
        "--notes-file",
        str(release_notes.relative_to(tmp_path)),
        str(wheel),
        str(source_distribution),
    ]
    assert "https://github.com/NVIDIA/SkillSpector/releases/tag/v2.4.3" in result.stdout


@pytest.mark.parametrize(
    ("case", "added", "edit"),
    [
        ("empty-draft", [WHEEL_NAME, SDIST_NAME], True),
        ("one-matching", [SDIST_NAME], True),
        ("already-published", [], False),
        ("conflict", [], False),
    ],
)
def test_reconciles_without_replacing_uploaded_assets(
    tmp_path: Path, case: str, added: list[str], edit: bool
) -> None:
    """A retry restores artifacts and publishes an interrupted draft release."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "skillspector"\nversion = "2.4.3"\n',
        encoding="utf-8",
    )
    _write_release_notes(tmp_path)
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    wheel = dist_dir / WHEEL_NAME
    wheel.touch()
    source_distribution = dist_dir / SDIST_NAME
    source_distribution.touch()
    report = _passed_report(tmp_path, wheel, source_distribution)
    assets = []
    if case in {"one-matching", "already-published"}:
        assets.append({"name": WHEEL_NAME, "state": "uploaded", "digest": f"sha256:{EMPTY_SHA}"})
    if case == "already-published":
        assets.append({"name": SDIST_NAME, "state": "uploaded", "digest": f"sha256:{EMPTY_SHA}"})
    if case == "conflict":
        assets.append({"name": SDIST_NAME, "state": "uploaded", "digest": f"sha256:{'e' * 64}"})
    env, calls_file = _write_existing_release_gh(
        tmp_path, draft=case != "already-published", assets=assets
    )
    result = subprocess.run(
        [
            sys.executable,
            str(PUBLIC_RELEASE_SCRIPT),
            "--repository",
            "NVIDIA/SkillSpector",
            "--target",
            TARGET,
            "--pull-request",
            "42",
            "--release-report",
            str(report),
            "--asset",
            str(wheel),
            "--asset",
            str(source_distribution),
        ],
        cwd=tmp_path,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )

    if case == "conflict":
        assert result.returncode != 0
        assert SDIST_NAME in result.stderr
        assert not calls_file.exists()
        return
    assert result.returncode == 0, result.stderr
    expected_calls = []
    if added:
        expected_calls.append(
            [
                "release",
                "upload",
                "v2.4.3",
                "--repo",
                "NVIDIA/SkillSpector",
                *(str(dist_dir / asset) for asset in added),
            ]
        )
    if edit:
        expected_calls.append(
            [
                "release",
                "edit",
                "v2.4.3",
                "--repo",
                "NVIDIA/SkillSpector",
                "--notes-file",
                "docs/release/skillspector-2.4.3.md",
                "--draft=false",
            ]
        )
    calls = calls_file.read_text(encoding="utf-8").splitlines() if calls_file.exists() else []
    assert [json.loads(line) for line in calls] == expected_calls


def test_rejects_an_existing_version_tag_at_another_commit(tmp_path: Path) -> None:
    """A labeled PR cannot overwrite or release an already-used version tag."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "skillspector"\nversion = "2.4.3"\n',
        encoding="utf-8",
    )
    _write_release_notes(tmp_path)
    wheel = tmp_path / "skillspector-2.4.3-py3-none-any.whl"
    sdist = tmp_path / "skillspector-2.4.3.tar.gz"
    wheel.touch()
    sdist.touch()
    report = _passed_report(tmp_path, wheel, sdist)
    env, _ = _write_existing_release_gh(tmp_path, target="other-commit")

    result = subprocess.run(
        [
            sys.executable,
            str(PUBLIC_RELEASE_SCRIPT),
            "--repository",
            "NVIDIA/SkillSpector",
            "--target",
            TARGET,
            "--pull-request",
            "42",
            "--release-report",
            str(report),
            "--asset",
            str(wheel),
            "--asset",
            str(sdist),
        ],
        cwd=tmp_path,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert "v2.4.3" in result.stderr
    assert "other-commit" in result.stderr
    assert TARGET in result.stderr


@pytest.mark.parametrize("case", ["missing", "failed", "changed", "missing-peer"])
def test_rejects_unqualified_release_before_mutating_github(tmp_path: Path, case: str) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "2.4.3"\n', encoding="utf-8")
    _write_release_notes(tmp_path)
    wheel = tmp_path / "skillspector-2.4.3-py3-none-any.whl"
    sdist = tmp_path / "skillspector-2.4.3.tar.gz"
    wheel.touch()
    sdist.touch()
    report = _passed_report(tmp_path, wheel, sdist)
    env, calls = _write_existing_release_gh(tmp_path)

    report_arguments = ["--release-report", str(report)]
    expected = "release report"
    match case:
        case "missing":
            report_arguments = []
        case "failed":
            report.write_text('{"passed": false}', encoding="utf-8")
        case "changed":
            wheel.write_bytes(b"changed")
            expected = "SHA-256"
        case "missing-peer":
            env["NO_PEER_APPROVAL"] = "true"
            expected = "peer approval"

    result = subprocess.run(
        [
            sys.executable,
            str(PUBLIC_RELEASE_SCRIPT),
            "--repository",
            "NVIDIA/SkillSpector",
            "--target",
            TARGET,
            "--pull-request",
            "42",
            *report_arguments,
            "--asset",
            str(wheel),
            "--asset",
            str(sdist),
        ],
        cwd=tmp_path,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert expected in result.stderr
    assert not calls.exists()


def test_rejects_a_release_when_its_versioned_notes_are_missing(tmp_path: Path) -> None:
    """The release body must come from the matching versioned release note."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "skillspector"\nversion = "2.4.3"\n',
        encoding="utf-8",
    )

    result = subprocess.run(
        [
            sys.executable,
            str(PUBLIC_RELEASE_SCRIPT),
            "--repository",
            "NVIDIA/SkillSpector",
            "--target",
            "deadbeef",
            "--dry-run",
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert "docs/release/skillspector-2.4.3.md" in result.stderr
