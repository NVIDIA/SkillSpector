#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Require a peer-approved source tree before publishing a SkillSpector release."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from datetime import datetime
from pathlib import Path

from download_release_distributions import _GITHUB_GET, _REPOSITORY, _STABLE_TAG

_COMMIT = re.compile(r"[0-9a-f]{40}")
_PEER_ASSOCIATIONS = {"MEMBER", "OWNER", "COLLABORATOR"}
_DECISIONS = {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}


def _github_json(endpoint: str, *, paginate: bool = False) -> dict | list:
    arguments = [*_GITHUB_GET, endpoint]
    if paginate:
        arguments.extend(["--paginate", "--slurp"])
    response = subprocess.run(arguments, check=True, capture_output=True, text=True)
    body = json.loads(response.stdout)
    if paginate:
        return [entry for page in body for entry in page]
    return body


def _merged_release_problem(pull: dict, repository: str, commit: str) -> str | None:
    if pull["merged"] is not True or pull["merge_commit_sha"] != commit:
        return "must be merged at the requested release commit"
    if pull["base"]["ref"] != "main":
        return "must be merged into main"
    if (pull["head"]["repo"] or {}).get("full_name", "").casefold() != repository.casefold():
        return "must originate from a branch in the release repository"
    if not any(label["name"] == "release:publish" for label in pull["labels"]):
        return "must have the release:publish label"
    return None


def _approved_reviewers(reviews: list[dict], pull: dict) -> list[str]:
    head = pull["head"]["sha"]
    author = pull["user"]["login"].casefold()
    merged_at = datetime.fromisoformat(pull["merged_at"])
    latest = {}
    # GitHub returns reviews in chronological order. Comments leave a decision in force.
    for review in reviews:
        user = review.get("user") or {}
        if (
            user.get("type") == "User"
            and review["state"] in _DECISIONS
            and review.get("submitted_at")
            and datetime.fromisoformat(review["submitted_at"]) <= merged_at
        ):
            latest[user["login"].casefold()] = review
    return sorted(
        login
        for login, review in latest.items()
        if login != author
        and review["state"] == "APPROVED"
        and review["commit_id"] == head
        and review["author_association"] in _PEER_ASSOCIATIONS
    )


def require_release_approval(
    repository: str,
    *,
    commit: str | None = None,
    pull_request: int | None = None,
    tag: str | None = None,
) -> tuple[int, list[str], str]:
    """Return the release PR, approving peers and approved merge commit."""
    if not _REPOSITORY.fullmatch(repository) or repository.split("/")[1] in {".", ".."}:
        raise ValueError("--repository must be a GitHub OWNER/REPO")
    if tag is not None:
        if not _STABLE_TAG.fullmatch(tag) or commit is not None or pull_request is not None:
            raise ValueError("provide --tag as a stable vX.Y.Z release tag by itself")
    elif commit is None or not _COMMIT.fullmatch(commit) or not pull_request or pull_request < 1:
        raise ValueError("provide a full --commit SHA and a positive --pull-request number")

    prefix = f"repos/{repository}"
    ref = f"refs/tags/{tag}" if tag is not None else commit
    merged = _github_json(f"{prefix}/commits/{ref}")
    merged_sha = merged["sha"]
    if not _COMMIT.fullmatch(merged_sha) or (commit is not None and merged_sha != commit):
        raise ValueError("GitHub resolved an unexpected release commit")

    if pull_request is not None:
        pull = _github_json(f"{prefix}/pulls/{pull_request}")
        problem = _merged_release_problem(pull, repository, merged_sha)
        if problem:
            raise ValueError(f"pull request #{pull_request} {problem}")
    else:
        associated = _github_json(
            f"{prefix}/commits/{merged_sha}/pulls?per_page=100", paginate=True
        )
        pulls = [
            _github_json(f"{prefix}/pulls/{number}")
            for number in sorted({entry["number"] for entry in associated})
        ]
        qualifying = [
            pr for pr in pulls if _merged_release_problem(pr, repository, merged_sha) is None
        ]
        if len(qualifying) != 1:
            raise ValueError(
                "release tag must match exactly one release:publish pull request merged into main "
                "at the tagged commit"
            )
        pull = qualifying[0]
        pull_request = pull["number"]

    comparison = _github_json(f"{prefix}/compare/{merged_sha}...refs/heads/main?per_page=1")
    if (
        comparison["status"] not in {"ahead", "identical"}
        or comparison["merge_base_commit"]["sha"] != merged_sha
    ):
        raise ValueError(f"release commit {merged_sha} is no longer reachable from main")

    reviewed_sha = pull["head"]["sha"]
    if not _COMMIT.fullmatch(reviewed_sha):
        raise ValueError(f"pull request #{pull_request} has an invalid head commit")
    reviewed = _github_json(f"{prefix}/commits/{reviewed_sha}")
    if reviewed["sha"] != reviewed_sha or reviewed["commit"]["tree"] != merged["commit"]["tree"]:
        raise ValueError(
            f"pull request #{pull_request} reviewed source tree differs from the release commit"
        )

    reviews = _github_json(f"{prefix}/pulls/{pull_request}/reviews?per_page=100", paginate=True)
    approvers = _approved_reviewers(reviews, pull)
    if not approvers:
        raise ValueError(
            f"pull request #{pull_request} needs a peer approval on its final head before merge"
        )
    return pull_request, approvers, merged_sha


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--commit")
    source.add_argument("--tag")
    parser.add_argument("--pull-request", type=int)
    parser.add_argument("--commit-output", type=Path, help="Write the approved commit SHA here")
    args = parser.parse_args()
    try:
        number, peers, commit = require_release_approval(
            args.repository, commit=args.commit, pull_request=args.pull_request, tag=args.tag
        )
        if args.commit_output is not None:
            args.commit_output.write_text(f"{commit}\n", encoding="utf-8")
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
    print(
        f"Verified release source and approval for pull request #{number}. Reviewers: {', '.join(peers)}"
    )


if __name__ == "__main__":
    main()
