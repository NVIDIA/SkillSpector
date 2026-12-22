#!/usr/bin/env python3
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

"""Create a public GitHub release for the version in ``pyproject.toml``."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import tomllib
from pathlib import Path
from urllib.parse import quote

from check_release_approval import require_release_approval


def _project_version(path: Path) -> str:
    with path.open("rb") as pyproject:
        project = tomllib.load(pyproject)["project"]
    return str(project["version"])


def _release_notes_path(version: str) -> Path:
    """Return the versioned release notes used for the GitHub release body."""
    return Path("docs") / "release" / f"skillspector-{version}.md"


def _github_api_json(endpoint: str) -> dict[str, object] | None:
    """Return a GitHub API object, or ``None`` when *endpoint* is absent."""
    result = subprocess.run(
        ["gh", "api", endpoint],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        if "HTTP 404" in result.stderr:
            return None
        result.check_returncode()

    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"GitHub API returned invalid JSON for {endpoint}") from error
    if not isinstance(payload, dict):
        raise RuntimeError(f"GitHub API returned an unexpected response for {endpoint}")
    return payload


def _git_object(payload: dict[str, object], source: str) -> tuple[str, str]:
    """Extract a Git object type and SHA from a GitHub API response."""
    object_payload = payload.get("object")
    if not isinstance(object_payload, dict):
        raise RuntimeError(f"GitHub API returned no Git object for {source}")

    object_type = object_payload.get("type")
    object_sha = object_payload.get("sha")
    if not isinstance(object_type, str) or not isinstance(object_sha, str):
        raise RuntimeError(f"GitHub API returned an invalid Git object for {source}")
    return object_type, object_sha


def _resolve_tag_target(repository: str, tag: str) -> str | None:
    """Resolve *tag* to its commit SHA, recursively peeling annotated tags."""
    escaped_repository = quote(repository, safe="/")
    escaped_tag = quote(tag, safe="")
    reference = _github_api_json(f"repos/{escaped_repository}/git/ref/tags/{escaped_tag}")
    if reference is None:
        return None

    object_type, object_sha = _git_object(reference, f"tag {tag}")
    seen_tag_objects: set[str] = set()
    while object_type == "tag":
        if object_sha in seen_tag_objects:
            raise RuntimeError(f"GitHub tag {tag} contains an annotated-tag cycle")
        seen_tag_objects.add(object_sha)

        tag_object = _github_api_json(f"repos/{escaped_repository}/git/tags/{object_sha}")
        if tag_object is None:
            raise RuntimeError(f"GitHub tag object {object_sha} disappeared while resolving {tag}")
        object_type, object_sha = _git_object(tag_object, f"tag object {object_sha}")

    if object_type != "commit":
        raise RuntimeError(f"GitHub tag {tag} resolves to unsupported object type {object_type!r}")
    return object_sha


def _create_tag_ref(repository: str, tag: str, target: str) -> bool:
    """Atomically create *tag* at *target*, returning ``False`` on a collision."""
    escaped_repository = quote(repository, safe="/")
    result = subprocess.run(
        [
            "gh",
            "api",
            "--method",
            "POST",
            f"repos/{escaped_repository}/git/refs",
            "-f",
            f"ref=refs/tags/{tag}",
            "-f",
            f"sha={target}",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        return True
    if "HTTP 422" in result.stderr:
        return False
    result.check_returncode()
    raise AssertionError("unreachable")


def _ensure_tag_at_target(repository: str, tag: str, target: str) -> None:
    """Ensure *tag* exists at *target* before a release can use it."""
    tag_target = _resolve_tag_target(repository, tag)
    if tag_target is None:
        _create_tag_ref(repository, tag, target)
        tag_target = _resolve_tag_target(repository, tag)
        if tag_target is None:
            raise RuntimeError(f"GitHub tag {tag} was not found after its creation attempt")

    if tag_target != target:
        raise RuntimeError(
            f"Refusing to create GitHub release {tag}: existing tag resolves to "
            f"{tag_target}, not requested target {target}"
        )


def _existing_release(repository: str, tag: str) -> dict[str, object] | None:
    """Read GitHub’s asset metadata for a published or draft release."""
    result = subprocess.run(
        [
            "gh",
            "release",
            "view",
            tag,
            "--repo",
            repository,
            "--json",
            "databaseId",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        error_message = result.stderr.lower()
        if "release not found" in error_message or "http 404" in error_message:
            return None
        result.check_returncode()

    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"GitHub CLI returned invalid release JSON for {tag}") from error
    release_id = payload.get("databaseId") if isinstance(payload, dict) else None
    if type(release_id) is not int or release_id < 1:
        raise RuntimeError(f"GitHub CLI returned an unexpected release response for {tag}")
    escaped_repository = quote(repository, safe="/")
    release = _github_api_json(f"repos/{escaped_repository}/releases/{release_id}")
    if release is None or type(release.get("draft")) is not bool:
        raise RuntimeError(f"GitHub API returned an unexpected release response for {tag}")
    return release


def _missing_asset_paths(
    release: dict[str, object], assets: list[Path], digests: dict[str, str]
) -> list[str]:
    """Reject a same-name conflict before uploading anything to the existing release."""
    existing = release.get("assets")
    if not isinstance(existing, list) or not all(isinstance(asset, dict) for asset in existing):
        raise RuntimeError("GitHub release did not provide asset metadata")
    missing = []
    for asset in assets:
        matches = [record for record in existing if record.get("name") == asset.name]
        if not matches:
            missing.append(str(asset))
        elif (
            len(matches) != 1
            or matches[0].get("state") != "uploaded"
            or matches[0].get("digest") != f"sha256:{digests[asset.name]}"
        ):
            raise RuntimeError(f"GitHub release already has a conflicting asset: {asset.name}")
    return missing


def _reconcile_existing_release(
    repository: str,
    tag: str,
    release_notes: Path,
    missing_assets: list[str],
    *,
    draft: bool,
) -> None:
    """Upload only missing artifacts, then finish publishing a draft if needed."""
    if missing_assets:
        subprocess.run(
            [
                "gh",
                "release",
                "upload",
                tag,
                "--repo",
                repository,
                *missing_assets,
            ],
            check=True,
        )
    if draft:
        subprocess.run(
            [
                "gh",
                "release",
                "edit",
                tag,
                "--repo",
                repository,
                "--notes-file",
                str(release_notes),
                "--draft=false",
            ],
            check=True,
        )


def _require_distribution_evidence(
    report: Path, assets: list[Path], version: str
) -> dict[str, str]:
    evidence = json.loads(report.read_text(encoding="utf-8"))
    if not isinstance(evidence, dict) or evidence.get("passed") is not True:
        raise ValueError("release report must record a passing regression gate")
    records = evidence.get("artifacts")
    roles = {
        f"skillspector-{version}-py3-none-any.whl": "candidate-wheel",
        f"skillspector-{version}.tar.gz": "candidate-sdist",
    }
    if len(assets) != 2 or {asset.name for asset in assets} != roles.keys():
        raise ValueError("release assets must be the tested wheel and source distribution")
    if not isinstance(records, dict):
        raise ValueError("release report is missing distribution evidence")
    digests = {}
    for asset in assets:
        record = records.get(roles[asset.name])
        with asset.open("rb") as distribution:
            actual = hashlib.file_digest(distribution, "sha256").hexdigest()
        if (
            not isinstance(record, dict)
            or record.get("name") != asset.name
            or record.get("sha256") != actual
        ):
            raise ValueError(f"release report SHA-256 does not match {asset.name}")
        digests[asset.name] = actual
    return digests


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, help="GitHub repository (OWNER/REPO)")
    parser.add_argument("--target", required=True, help="Commit SHA for the release tag")
    parser.add_argument("--pull-request", type=int, help="Peer-approved merged release PR number")
    parser.add_argument("--release-report", type=Path, help="Passing installed-artifact report")
    parser.add_argument(
        "--asset",
        action="append",
        type=Path,
        default=[],
        help="Release artifact to attach (may be provided more than once)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Report without creating a release")
    args = parser.parse_args()

    version = _project_version(Path("pyproject.toml"))
    tag = f"v{version}"
    release_notes = _release_notes_path(version)

    if not release_notes.is_file():
        parser.error(f"Release notes must be an existing file: {release_notes}")

    if args.dry_run:
        print(f"Would create GitHub release {tag} in {args.repository} at {args.target}")
        return

    if args.release_report is None or args.pull_request is None:
        parser.error("publishing requires a release report and its merged release pull request")

    missing_assets = [asset for asset in args.asset if not asset.is_file()]
    if missing_assets:
        parser.error(
            "Release assets must be existing files: "
            + ", ".join(str(asset) for asset in missing_assets)
        )
    try:
        digests = _require_distribution_evidence(args.release_report, args.asset, version)
        require_release_approval(
            args.repository, commit=args.target, pull_request=args.pull_request
        )
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
    release = _existing_release(args.repository, tag)
    if release is not None:
        missing = _missing_asset_paths(release, args.asset, digests)
        _ensure_tag_at_target(args.repository, tag, args.target)
        _reconcile_existing_release(
            args.repository, tag, release_notes, missing, draft=release["draft"] is True
        )
        return

    asset_paths = [str(asset) for asset in args.asset]
    _ensure_tag_at_target(args.repository, tag, args.target)
    subprocess.run(
        [
            "gh",
            "release",
            "create",
            tag,
            "--repo",
            args.repository,
            "--verify-tag",
            "--title",
            f"SkillSpector {tag}",
            "--notes-file",
            str(release_notes),
            *asset_paths,
        ],
        check=True,
    )


if __name__ == "__main__":
    main()
