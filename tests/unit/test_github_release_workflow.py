# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Contract coverage for the label-gated GitHub release workflow."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"


def test_release_workflow_pins_actions_to_immutable_commits() -> None:
    """Actions with release write permissions must not follow mutable tags."""
    workflow = WORKFLOW.read_text(encoding="utf-8")
    action_refs = re.findall(r"\buses:\s*([^\s#]+)", workflow)

    assert action_refs
    assert all(re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref) for ref in action_refs)


def test_read_only_gate_runs_on_labeled_prs_to_main() -> None:
    workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    trigger = workflow["on"]["pull_request"]
    assert trigger["branches"] == ["main"]
    assert {"opened", "reopened", "synchronize", "labeled", "closed"} <= set(trigger["types"])
    assert "pull_request_target" not in workflow["on"]

    preparation = workflow["jobs"]["prepare-release"]
    assert "github.event.pull_request.labels.*.name, 'release:publish'" in preparation["if"]
    assert "github.event.pull_request.head.repo.full_name == github.repository" in preparation["if"]
    assert preparation["permissions"] == {"contents": "read", "pull-requests": "read"}
    approval = next(step for step in preparation["steps"] if "approval.py" in step.get("run", ""))
    assert "github.event.action == 'closed'" in approval["if"]
    assert "github.event_name == 'workflow_dispatch'" in approval["if"]
    assert ' --pull-request "$PULL_REQUEST"' in approval["run"]
    assert ' --tag "$RELEASE_TAG"' in approval["run"]

    checkout = preparation["steps"][1]["with"]
    assert "github.event.pull_request.head.sha" in checkout["ref"]
    assert "github.event.pull_request.merge_commit_sha" in checkout["ref"]
    assert checkout["persist-credentials"] == "false"


def test_gate_checks_both_distributions_and_keeps_failed_evidence() -> None:
    workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    preparation = workflow["jobs"]["prepare-release"]
    steps = preparation["steps"]
    check = next(step for step in steps if "check_release_regressions.py" in step.get("run", ""))
    assert check["shell"] == "bash"
    assert "--wheel dist/*.whl --sdist dist/*.tar.gz" in check["run"]
    assert "uv export --locked --no-default-groups --no-emit-project --no-hashes" in check["run"]
    assert '--constraints "$RUNNER_TEMP/release-evidence/runtime-constraints.txt"' in check["run"]
    assert "sha256sum --check dist/SHA256SUMS" in check["run"]
    assert "results.json" in check["run"]
    evidence = next(step for step in steps if step.get("name") == "Upload release evidence")
    assert evidence["if"] == "always()"
    assert "release-evidence" in evidence["with"]["path"]
    upload = next(
        step for step in steps if step.get("name") == "Save qualified release distributions"
    )
    assert upload["with"]["name"] == preparation["outputs"]["distribution-artifact"]
    assert "github.run_attempt" in upload["with"]["name"]
    assert upload["with"]["path"].splitlines() == [
        "dist/*.whl",
        "dist/*.tar.gz",
        "dist/SHA256SUMS",
        "dist/results.json",
    ]
    assert "github.event.action == 'closed'" in upload["if"]
    assert "github.event_name == 'workflow_dispatch'" in upload["if"]
    assert steps.index(check) < steps.index(upload)


def test_github_release_uploads_the_qualified_artifact_after_merge() -> None:
    workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    publisher = workflow["jobs"]["publish"]
    assert publisher["needs"] == "prepare-release"
    assert publisher["permissions"] == {"contents": "write", "pull-requests": "read"}
    assert "github.event.action == 'closed'" in publisher["if"]
    assert "github.event.pull_request.merged == true" in publisher["if"]
    steps = publisher["steps"]
    assert steps[0]["with"]["ref"] == "${{ github.event.pull_request.merge_commit_sha }}"
    assert steps[0]["with"]["persist-credentials"] == "false"
    assert steps[1]["with"] == {
        "name": "${{ needs.prepare-release.outputs.distribution-artifact }}",
        "path": "dist",
    }
    command = steps[-1]["run"]
    assert "sha256sum --check dist/SHA256SUMS" in command
    assert '--target "$MERGE_SHA"' in command
    assert '--pull-request "$PULL_REQUEST"' in command
    assert "--release-report dist/results.json" in command
    assert "--asset dist/*.whl" in command
    assert "--asset dist/*.tar.gz" in command
    assert "python -m build" not in command


def test_release_workflow_uses_skillspectors_locked_uv_environment() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert "astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86 # v5" in workflow
    assert 'UV_VERSION: "0.10.10"' in workflow
    assert 'python-version: "${{ env.PYTHON_VERSION }}"' in workflow
    assert "uv sync --locked --extra dev --no-install-project" in workflow
    assert "uv run --no-sync python -m build --no-isolation" in workflow
    assert "uv run --no-sync twine check dist/*" in workflow
    assert "check_distribution_assets.py dist/*.whl dist/*.tar.gz" in workflow
    assert "python -m pip install" not in workflow


def test_only_index_job_can_publish_the_same_qualified_bytes_to_pypi() -> None:
    workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    jobs = workflow["jobs"]
    assert "id-token" not in workflow["permissions"]
    for name, job in jobs.items():
        if name != "publish-index":
            assert "id-token" not in job["permissions"]

    index_job = jobs["publish-index"]
    assert index_job["needs"] == ["prepare-release", "publish"]
    assert index_job["permissions"] == {"id-token": "write"}
    assert "!cancelled()" in index_job["if"]
    assert "needs.prepare-release.result == 'success'" in index_job["if"]
    assert "needs.publish.result == 'success'" in index_job["if"]
    assert "github.repository == 'NVIDIA/SkillSpector'" in index_job["if"]
    assert "pypi-production" in index_job["environment"]["name"]
    assert "pypi-test" in index_job["environment"]["name"]
    assert all("actions/checkout@" not in step.get("uses", "") for step in index_job["steps"])
    assert index_job["steps"][0]["with"]["name"] == (
        "${{ needs.prepare-release.outputs.distribution-artifact }}"
    )
    command = index_job["steps"][-1]["run"]
    assert "sha256sum --check dist/SHA256SUMS" in command
    assert "--trusted-publishing always" in command
    assert "--check-url" in command
    assert "dist/*.whl dist/*.tar.gz" in command


def test_index_retry_keeps_the_index_selected_for_the_release_artifacts() -> None:
    workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    prepare = workflow["jobs"]["prepare-release"]
    index_job = workflow["jobs"]["publish-index"]

    selected_index = "needs.prepare-release.outputs.distribution-index"
    index_setting = "vars.SKILLSPECTOR_PUBLISH_INDEX"
    assert index_setting in prepare["outputs"]["distribution-index"]
    assert "inputs.index" in prepare["outputs"]["distribution-index"]
    assert f"{index_setting} == {selected_index}" in index_job["if"]
    endpoints = index_job["steps"][-1]["env"]
    for selection in (*index_job["environment"].values(), *endpoints.values()):
        assert selected_index in selection
        assert index_setting not in selection


def test_manual_publish_qualifies_pinned_github_assets_before_publication() -> None:
    workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    inputs = workflow["on"]["workflow_dispatch"]["inputs"]
    assert set(inputs) == {"release_tag", "index", "wheel_sha256", "sdist_sha256"}
    assert all(value["required"] == "true" for value in inputs.values())
    assert inputs["index"]["options"] == ["testpypi", "pypi"]

    prepare = workflow["jobs"]["prepare-release"]
    assert "github.ref == 'refs/heads/main'" in prepare["if"]
    assert "github.repository == 'NVIDIA/SkillSpector'" in prepare["if"]
    steps = prepare["steps"]
    fetch = next(
        step for step in steps if "download_release_distributions.py" in step.get("run", "")
    )
    check = next(step for step in steps if "check_release_regressions.py" in step.get("run", ""))
    assert fetch["if"] == "github.event_name == 'workflow_dispatch'"
    assert steps.index(fetch) < steps.index(check)
    assert "${{" not in fetch["run"]
    assert fetch["env"]["REQUESTED_INDEX"] == "${{ inputs.index }}"
    assert fetch["env"]["CONFIGURED_INDEX"] == "${{ vars.SKILLSPECTOR_PUBLISH_INDEX }}"
    assert '[[ "$REQUESTED_INDEX" != "$CONFIGURED_INDEX" ]]' in fetch["run"]
    assert "commits/refs/tags/$RELEASE_TAG" in fetch["run"]
    assert "source-commit.txt" in fetch["run"]
    assert fetch["run"].index("download_release_distributions.py") < fetch["run"].index(
        "commits/refs/tags/"
    )
    for name in ("release_tag", "wheel_sha256", "sdist_sha256"):
        assert fetch["env"][name.upper()] == "${{ inputs." + name + " }}"
        assert '"$' + name.upper() + '"' in fetch["run"]
