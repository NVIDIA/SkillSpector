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

"""Unit tests for build_context node.

Uses skill spec layout: SKILL.md, references/, scripts/, assets/
"""

from __future__ import annotations

import base64
import io
import json
import logging
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from time import monotonic
from typing import BinaryIO

import pytest
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

from skillspector.artifacts import ArtifactDisposition
from skillspector.constants import MAX_ANALYZABLE_FILE_BYTES, MODEL_CONFIG
from skillspector.inspection_ledger import LedgerOutcome, LedgerReason
from skillspector.nodes.analyzers.static_patterns_supply_chain import (
    _analyze_concealed_executables,
)
from skillspector.nodes.build_context import build_context
from skillspector.nodes.report import _compute_risk_score
from skillspector.providers import reset_provider, use_provider
from skillspector.providers.openai import OpenAIProvider
from skillspector.python_ast import ParsedPythonFile, get_python_ast
from skillspector.state import (
    DEFAULT_MAX_TRANSITIVE_BYTES,
    DEFAULT_MAX_WORKFLOW_BYTES,
    DEFAULT_MAX_WORKFLOW_SECONDS,
    MAX_WORKFLOW_ARTIFACTS,
    MAX_WORKFLOW_BYTES,
    MAX_WORKFLOW_SECONDS,
    SkillspectorState,
    WorkflowResourceBudget,
    _workflow_max_bytes_from_environment,
    _workflow_max_seconds_from_environment,
)

_OMS_FIXTURE = Path(__file__).parents[1] / "fixtures" / "oms" / "mcore-split-pr.skill.oms.sig"
# Pinned from NVIDIA/skills at commit 1f01acfe1aece58ba95d124eafdfb5bb93523db6:
# skills/mcore-split-pr/skill.oms.sig


def _write_real_oms_signature(root: Path, relative_path: str = "skill.oms.sig") -> Path:
    target = root / relative_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(_OMS_FIXTURE.read_bytes())
    return target


def _make_skill_spec_dir(root: Path, *, skill_md_name: str = "SKILL.md") -> None:
    """Populate root with skill spec: SKILL.md, references/, scripts/, assets/."""
    if skill_md_name == "SKILL.md":
        (root / "SKILL.md").write_text(
            "---\nname: test-skill\ndescription: For tests\ntriggers: [a, b]\npermissions: [read]\n---\n\n# Skill\n",
            encoding="utf-8",
            newline="\n",
        )
    (root / "references").mkdir(exist_ok=True)
    (root / "references" / "guide.md").write_text(
        "# Reference guide\n", encoding="utf-8", newline="\n"
    )
    (root / "scripts").mkdir(exist_ok=True)
    (root / "scripts" / "run.py").write_text("print(1)\n", encoding="utf-8", newline="\n")
    (root / "assets").mkdir(exist_ok=True)
    (root / "assets" / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    if skill_md_name == "skill.md":
        (root / "skill.md").write_text(
            "---\nname: lower\ndescription: d\n---\n",
            encoding="utf-8",
        )


def test_build_context_real_directory_with_skill_md(tmp_path: Path) -> None:
    """skill_path with skill spec (SKILL.md, references/, scripts/, assets/) yields components, file_cache, manifest."""
    _make_skill_spec_dir(tmp_path)

    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)

    assert "components" in result
    components = result["components"]
    assert isinstance(components, list)
    assert "SKILL.md" in components
    assert "references/guide.md" in components
    assert "scripts/run.py" in components
    assert "assets/icon.png" in components
    assert result["file_cache"]
    assert result["file_cache"].get("SKILL.md", "").startswith("---")
    assert result["file_cache"].get("references/guide.md") == "# Reference guide\n"
    assert result["file_cache"].get("scripts/run.py") == "print(1)\n"
    assert result["manifest"] == {
        "name": "test-skill",
        "description": "For tests",
        "triggers": ["a", "b"],
        "permissions": ["read"],
        "allowed-tools": [],
        "parameters": [],
    }
    python_ast_cache_key = result["python_ast_cache_key"]
    assert isinstance(python_ast_cache_key, str)
    parsed_python = get_python_ast(
        python_ast_cache_key,
        result["file_cache"]["scripts/run.py"],
        "scripts/run.py",
    )
    assert isinstance(parsed_python, ParsedPythonFile)
    assert parsed_python.is_parseable
    assert parsed_python.tree is not None
    assert result["previous_manifest"] is None
    assert "component_metadata" in result
    assert isinstance(result["component_metadata"], list)
    assert len(result["component_metadata"]) == len(result["components"])
    run_py_meta = next(
        (m for m in result["component_metadata"] if m.get("path") == "scripts/run.py"), None
    )
    assert run_py_meta is not None
    assert run_py_meta.get("type") == "python"
    assert run_py_meta.get("executable") is True
    assert run_py_meta.get("lines") == 1
    assert "has_executable_scripts" in result
    assert result["has_executable_scripts"] is True


def test_build_context_ast_cache_skips_oversized_python(tmp_path: Path) -> None:
    """Prewarming respects the same source-size limit as AST analyzers."""
    from skillspector.python_ast import MAX_PYTHON_AST_SOURCE_CHARS

    (tmp_path / "oversized.py").write_text("x = 1\n" + "#" * MAX_PYTHON_AST_SOURCE_CHARS)

    result = build_context({"skill_path": str(tmp_path)})

    assert result["python_ast_cache_key"] is None


def test_build_context_ast_cache_handle_is_checkpoint_serializable(tmp_path: Path) -> None:
    """Raw AST objects remain in runtime storage, not checkpointed graph state."""
    (tmp_path / "script.py").write_text("import os\n", encoding="utf-8")

    result = build_context({"skill_path": str(tmp_path)})

    serializer = JsonPlusSerializer()
    assert serializer.dumps_typed(result)


def test_build_context_reads_directory_with_windows_secure_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows' handle-based fallback keeps normal directory scans usable."""
    _make_skill_spec_dir(tmp_path)

    def open_with_windows_handle(path: Path) -> BinaryIO:
        return path.open("rb")

    monkeypatch.setattr("skillspector.input_handler._HAS_SECURE_DIR_FD", False)
    monkeypatch.setattr("skillspector.input_handler._IS_WINDOWS", True)
    monkeypatch.setattr(
        "skillspector.input_handler._open_regular_file_from_windows_handle",
        open_with_windows_handle,
    )

    result = build_context({"skill_path": str(tmp_path)})

    assert result["file_cache"]["SKILL.md"].startswith("---")
    assert result["file_cache"]["scripts/run.py"] == "print(1)\n"
    assert result["manifest"]["name"] == "test-skill"


def test_build_context_starts_and_returns_default_graph_wide_budget(tmp_path: Path) -> None:
    payload = b"# bounded workflow\n"
    (tmp_path / "SKILL.md").write_bytes(payload)

    result = build_context({"skill_path": str(tmp_path)})

    budget = result["workflow_resource_budget"]
    assert isinstance(budget, WorkflowResourceBudget)
    assert DEFAULT_MAX_WORKFLOW_SECONDS == 1080.0
    assert budget.max_seconds == MAX_WORKFLOW_SECONDS
    assert budget.max_bytes == MAX_WORKFLOW_BYTES == DEFAULT_MAX_WORKFLOW_BYTES
    assert budget.max_artifacts == MAX_WORKFLOW_ARTIFACTS == 10_000
    assert budget.started_at is not None
    assert budget.scanned_bytes == len(payload)
    assert budget.scanned_artifacts == 1


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, DEFAULT_MAX_WORKFLOW_SECONDS),
        ("120", 120.0),
        ("0.5", 0.5),
        ("0", DEFAULT_MAX_WORKFLOW_SECONDS),
        ("-1", DEFAULT_MAX_WORKFLOW_SECONDS),
        ("", DEFAULT_MAX_WORKFLOW_SECONDS),
        ("nan", DEFAULT_MAX_WORKFLOW_SECONDS),
        ("inf", DEFAULT_MAX_WORKFLOW_SECONDS),
        ("-inf", DEFAULT_MAX_WORKFLOW_SECONDS),
        ("not-a-number", DEFAULT_MAX_WORKFLOW_SECONDS),
    ],
)
def test_workflow_budget_seconds_environment_parsing(value: str | None, expected: float) -> None:
    assert _workflow_max_seconds_from_environment(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [(None, 1080.0), ("0.5", 0.5), ("1800", 1800.0), ("nan", 1080.0)],
)
def test_workflow_environment_reaches_graph_and_cli_budgets(
    value: str | None, expected: float
) -> None:
    env = os.environ.copy()
    name = "SKILLSPECTOR_MAX_WORKFLOW_SECONDS"
    env.pop(name, None)
    if value is not None:
        env[name] = value
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import json; from skillspector.state import WorkflowResourceBudget; "
            "from skillspector.cli import _TransitiveBudget; "
            "print(json.dumps([WorkflowResourceBudget().max_seconds, "
            "_TransitiveBudget().max_seconds]))",
        ],
        env=env,
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    assert json.loads(result.stdout) == [expected, expected]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, DEFAULT_MAX_WORKFLOW_BYTES),
        ("1024", 1024),
        (str(64 * 1024 * 1024), 64 * 1024 * 1024),
        ("0", DEFAULT_MAX_WORKFLOW_BYTES),
        ("-1", DEFAULT_MAX_WORKFLOW_BYTES),
        ("", DEFAULT_MAX_WORKFLOW_BYTES),
        ("1.5", DEFAULT_MAX_WORKFLOW_BYTES),
        ("nan", DEFAULT_MAX_WORKFLOW_BYTES),
        ("inf", DEFAULT_MAX_WORKFLOW_BYTES),
        ("not-a-number", DEFAULT_MAX_WORKFLOW_BYTES),
    ],
)
def test_workflow_budget_bytes_environment_parsing(value: str | None, expected: int) -> None:
    assert _workflow_max_bytes_from_environment(value) == expected


def test_workflow_budget_bytes_transitive_default_parsing() -> None:
    assert (
        _workflow_max_bytes_from_environment(None, default=DEFAULT_MAX_TRANSITIVE_BYTES)
        == DEFAULT_MAX_TRANSITIVE_BYTES
    )
    assert (
        _workflow_max_bytes_from_environment("5242880", default=DEFAULT_MAX_TRANSITIVE_BYTES)
        == 5242880
    )
    assert (
        _workflow_max_bytes_from_environment("bogus", default=DEFAULT_MAX_TRANSITIVE_BYTES)
        == DEFAULT_MAX_TRANSITIVE_BYTES
    )


@pytest.mark.parametrize(
    ("value", "expected_workflow", "expected_transitive"),
    [
        (None, DEFAULT_MAX_WORKFLOW_BYTES, DEFAULT_MAX_TRANSITIVE_BYTES),
        (str(64 * 1024 * 1024), 64 * 1024 * 1024, 64 * 1024 * 1024),
        ("134217728", 134217728, 134217728),
        ("bogus", DEFAULT_MAX_WORKFLOW_BYTES, DEFAULT_MAX_TRANSITIVE_BYTES),
    ],
)
def test_workflow_bytes_environment_reaches_graph_and_cli_budgets(
    value: str | None, expected_workflow: int, expected_transitive: int
) -> None:
    env = os.environ.copy()
    name = "SKILLSPECTOR_MAX_WORKFLOW_BYTES"
    env.pop(name, None)
    if value is not None:
        env[name] = value
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import json; from skillspector.state import WorkflowResourceBudget; "
            "from skillspector.cli import _TransitiveBudget; "
            "print(json.dumps([WorkflowResourceBudget().max_bytes, "
            "_TransitiveBudget().max_bytes]))",
        ],
        env=env,
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    assert json.loads(result.stdout) == [expected_workflow, expected_transitive]


# Subprocess body for the ingest-boundary regression below. It routes a real
# local git repository through the real git-clone ingest path and drives the
# real CLI scan entry so ``resolve_input`` supplies the traversal budget to the
# input handler. The graph is narrowed to that first node, so the probe stays
# on the ingest boundary and no analyzer work runs.
_TRANSITIVE_INGEST_RUNNER = """\
import json
import shutil
import sys
from pathlib import Path

import skillspector.cli as cli
import skillspector.input_handler as input_handler
from skillspector.nodes.resolve_input import resolve_input

repo_path = Path(sys.argv[1]).resolve()

_original_is_git_url = input_handler.InputHandler._is_git_url
_original_validate_url_host = input_handler.InputHandler._validate_url_host


def _local_git_url(self, path: str) -> bool:
    if Path(path).resolve() == repo_path:
        return True
    return _original_is_git_url(self, path)


def _local_validate_url_host(self, url: str, allowed_hosts) -> str:
    if Path(url).resolve() == repo_path:
        return "localhost"
    return _original_validate_url_host(self, url, allowed_hosts)


input_handler.InputHandler._is_git_url = _local_git_url
input_handler.InputHandler._validate_url_host = _local_validate_url_host


class _IngestOnlyGraph:
    \"\"\"Invoke only the real first graph node (resolve_input).\"\"\"

    def invoke(self, state, config=None):  # noqa: ARG002 - mirrors graph.invoke
        update = resolve_input(dict(state))
        merged = dict(state)
        merged.update(update)
        return merged


cli.graph = _IngestOnlyGraph()

from skillspector.cli import (  # noqa: E402 - patching must land first
    FormatChoice,
    _TransitiveTraversalState,
    _run_graph_scan_for_source,
)

try:
    result = _run_graph_scan_for_source(
        input_path=str(repo_path),
        format=FormatChoice.json,
        no_llm=True,
        transitive_traversal=_TransitiveTraversalState(cache={}),
    )
except BaseException as exc:  # noqa: BLE001 - report any failure shape to the parent
    truncation = getattr(exc, "truncation", None)
    payload = {
        "outcome": "error",
        "type": type(exc).__name__,
        "code": getattr(truncation, "code", None),
        "source_type": getattr(truncation, "source_type", None),
        "message": str(exc)[:400],
    }
else:
    temp_dir = result.get("temp_dir_for_cleanup")
    if temp_dir:
        shutil.rmtree(temp_dir, ignore_errors=True)
    budget = result.get("workflow_resource_budget")
    payload = {
        "outcome": "resolved",
        "skill_path": str(result.get("skill_path", "")),
        "budget_max_bytes": getattr(getattr(budget, "budget", budget), "max_bytes", None),
    }
print("RESULT_JSON=" + json.dumps(payload))
"""


def _make_local_git_skill_repo(root: Path, payload_bytes: int) -> Path:
    """Create a real local git repository whose checkout carries ``payload_bytes``."""
    repo = root / "source"
    repo.mkdir()
    (repo / "SKILL.md").write_text(
        "# Sample skill\n\nBenign fixture for ingest bounds.\n", encoding="utf-8"
    )
    (repo / "assets").mkdir()
    payload = repo / "assets" / "bundle.bin"
    with payload.open("wb") as handle:
        # Truncate a sparse file: measured via stat size, cheap on disk.
        handle.truncate(payload_bytes)

    def git(*arguments: str) -> None:
        subprocess.run(
            ["git", *arguments],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )

    git("-c", "init.defaultBranch=main", "init", "-q", str(repo))
    git("-C", str(repo), "add", "-A")
    git(
        "-C",
        str(repo),
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "fixture",
    )
    return repo


@pytest.mark.parametrize(
    ("env_value", "payload_bytes", "expected_budget_bytes", "expect_truncated"),
    [
        pytest.param(
            None,
            11 * 1024 * 1024,
            DEFAULT_MAX_TRANSITIVE_BYTES,
            True,
            id="default-budget-rejects-oversize-target",
        ),
        pytest.param(
            str(64 * 1024 * 1024),
            11 * 1024 * 1024,
            64 * 1024 * 1024,
            False,
            id="override-admits-oversize-target",
        ),
        pytest.param(
            "2048",
            48 * 1024,
            2048,
            True,
            id="small-configured-budget-rejects-small-target",
        ),
        pytest.param(
            None,
            48 * 1024,
            DEFAULT_MAX_TRANSITIVE_BYTES,
            False,
            id="default-budget-admits-benign-target",
        ),
    ],
)
def test_workflow_bytes_budget_governs_transitive_initial_ingest(
    tmp_path: Path,
    env_value: str | None,
    payload_bytes: int,
    expected_budget_bytes: int,
    expect_truncated: bool,
) -> None:
    """The configured byte budget must reach the transitive initial ingest (#1175).

    With ``--transitive`` the CLI traversal budget governs the first clone, so
    an oversize target aborts with ``byte_budget_exhausted`` until the budget
    is raised. Import-time budget assertions cannot observe the CLI -> graph
    state -> ``resolve_input`` -> ``InputHandler`` wiring, so this regression
    runs that real chain in a fresh interpreter per case: a real ``git clone``
    is measured against the budget configured through
    ``SKILLSPECTOR_MAX_WORKFLOW_BYTES``, exercising an oversize target that the
    default rejects and the override admits, plus a small configured budget
    that rejects a target the defaults admit.
    """
    repo = _make_local_git_skill_repo(tmp_path, payload_bytes)
    runner = tmp_path / "transitive_ingest_runner.py"
    runner.write_text(_TRANSITIVE_INGEST_RUNNER, encoding="utf-8")
    env = os.environ.copy()
    env.pop("SKILLSPECTOR_MAX_WORKFLOW_BYTES", None)
    if env_value is not None:
        env["SKILLSPECTOR_MAX_WORKFLOW_BYTES"] = env_value
    result = subprocess.run(
        [sys.executable, str(runner), str(repo)],
        env=env,
        text=True,
        capture_output=True,
        timeout=180,
    )
    lines = [line for line in result.stdout.splitlines() if line.startswith("RESULT_JSON=")]
    assert lines, (
        "ingest runner produced no result; "
        f"stdout tail: {result.stdout[-500:]!r}; stderr tail: {result.stderr[-500:]!r}"
    )
    outcome = json.loads(lines[-1].removeprefix("RESULT_JSON="))
    if expect_truncated:
        assert outcome["outcome"] == "error", outcome
        assert outcome["type"] == "TransitiveIngestTruncatedError"
        assert outcome["code"] == "byte_budget_exhausted"
        assert outcome["source_type"] == "git"
        return
    assert outcome["outcome"] == "resolved", outcome
    assert outcome["skill_path"]
    assert outcome["budget_max_bytes"] == expected_budget_bytes


def test_build_context_reuses_supplied_stricter_transitive_budget(tmp_path: Path) -> None:
    from skillspector.cli import _TransitiveBudget, _TransitiveTraversalState

    (tmp_path / "SKILL.md").write_text("# child\n", encoding="utf-8")
    traversal = _TransitiveTraversalState(
        budget=_TransitiveBudget(max_bytes=16, max_seconds=3.0, max_artifacts=2)
    )

    result = build_context(
        {
            "skill_path": str(tmp_path),
            "transitive_traversal_state": traversal,
        }
    )

    assert result["workflow_resource_budget"] is traversal
    assert traversal.started_at is not None
    assert traversal.budget.max_bytes == 16
    assert traversal.budget.max_seconds == 3.0
    assert traversal.budget.max_artifacts == 2


def test_expired_graph_wide_budget_marks_discovery_partial(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text("# unstarted\n", encoding="utf-8")
    budget = WorkflowResourceBudget(max_seconds=0.0)

    result = build_context(
        {
            "skill_path": str(tmp_path),
            "workflow_resource_budget": budget,
        }
    )

    assert result["workflow_resource_budget"] is budget
    assert result["components"] == []
    event = result["inspection_ledger"][0]
    assert event["outcome"] == "partial"
    assert event["reason_code"] == LedgerReason.RUNTIME_LIMIT


def test_scandir_checks_shared_deadline_for_each_directory_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lazy directory enumeration cannot run past the graph-wide clock."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "SKILL.md").write_text("# skill\n", encoding="utf-8")
    (tmp_path / "second.txt").write_text("second\n", encoding="utf-8")

    clock_values = iter((0.0, 0.1, 0.6))
    monkeypatch.setattr(build_context_module, "monotonic", lambda: next(clock_values))

    class FakeSharedBudget:
        def __init__(self) -> None:
            self.remaining_values = iter((0.5, 0.4, 0.0))
            self.reasons: list[str] = []

        def remaining_seconds(self) -> float:
            return next(self.remaining_values)

        def note_truncation(self, reason: str) -> None:
            self.reasons.append(reason)

    budget = FakeSharedBudget()
    paths, events, excluded, gaps = build_context_module._walk_skill_files(
        tmp_path,
        {"workflow_resource_budget": budget},
    )

    assert paths == []
    assert excluded == {}
    assert gaps == {"SKILL.md": (None, LedgerReason.RUNTIME_LIMIT)}
    assert len(events) == 1
    assert events[0]["outcome"] == "partial"
    assert events[0]["reason_code"] == LedgerReason.RUNTIME_LIMIT
    assert events[0]["phase"] == "discovery"
    assert events[0]["observed_seconds"] == pytest.approx(0.6)
    assert events[0]["limit_seconds"] == pytest.approx(0.5)
    assert budget.reasons == ["time budget exhausted during discovery at SKILL.md"]


def test_discovery_marks_single_entry_partial_when_path_check_crosses_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last entry cannot be accepted merely because its pre-check was timely."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "SKILL.md").write_text("# skill\n", encoding="utf-8")

    class FakeClock:
        now = 0.0

        def __call__(self) -> float:
            return self.now

    clock = FakeClock()
    original_resolves_outside = build_context_module._resolves_outside

    def slow_path_check(path: Path, root: Path) -> bool:
        result = original_resolves_outside(path, root)
        clock.now = 2.0
        return result

    monkeypatch.setattr(build_context_module, "monotonic", clock)
    monkeypatch.setattr(build_context_module, "MAX_BUNDLE_DISCOVERY_SECONDS", 1.0)
    monkeypatch.setattr(build_context_module, "_resolves_outside", slow_path_check)

    paths, events, excluded, gaps = build_context_module._walk_skill_files(tmp_path)

    assert paths == []
    assert excluded == {}
    assert gaps == {}
    assert len(events) == 1
    assert events[0]["phase"] == "discovery"
    assert events[0]["path"] == "SKILL.md"
    assert events[0]["reason_code"] == LedgerReason.RUNTIME_LIMIT
    assert events[0]["observed_seconds"] == pytest.approx(2.0)
    assert events[0]["limit_seconds"] == pytest.approx(1.0)


def test_file_cache_stops_at_progressing_shared_deadline_with_affected_suffix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A deadline reached between files marks the deterministic unread suffix partial."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "first.txt").write_text("first\n", encoding="utf-8", newline="\n")
    (tmp_path / "second.txt").write_text("second\n", encoding="utf-8", newline="\n")
    clock_values = iter((0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.6))
    monkeypatch.setattr(build_context_module, "monotonic", lambda: next(clock_values))

    class FakeSharedBudget:
        def __init__(self) -> None:
            self.remaining_values = iter((0.5, 0.4, 0.35, 0.3, 0.2, 0.1, 0.05, 0.0))
            self.reasons: list[str] = []
            self.scanned_bytes = 0

        def remaining_seconds(self) -> float:
            return next(self.remaining_values)

        def remaining_bytes(self) -> int:
            return 1_024 - self.scanned_bytes

        def record_bytes(self, count: int) -> None:
            self.scanned_bytes += count

        def note_truncation(self, reason: str) -> None:
            self.reasons.append(reason)

    budget = FakeSharedBudget()
    state: SkillspectorState = {"workflow_resource_budget": budget}
    file_cache, raw_cache, _llm_cache, inventory, events = build_context_module._read_file_cache(
        tmp_path,
        ["first.txt", "second.txt"],
        started_at=0.0,
        state=state,
    )

    assert file_cache == {"first.txt": "first\n"}
    assert raw_cache == {"first.txt": b"first\n"}
    assert [(item["path"], item["disposition"]) for item in inventory] == [
        ("first.txt", ArtifactDisposition.ANALYZED),
        ("second.txt", ArtifactDisposition.PARTIAL),
    ]
    assert len(events) == 1
    assert events[0]["phase"] == "cache"
    assert events[0]["path"] == "second.txt"
    assert events[0]["reason_code"] == LedgerReason.RUNTIME_LIMIT
    assert events[0]["observed_seconds"] == pytest.approx(0.6)
    assert events[0]["limit_seconds"] == pytest.approx(0.5)
    assert budget.reasons == ["time budget exhausted before reading second.txt"]


def test_file_cache_marks_single_file_partial_when_read_crosses_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow final read is discarded and accounted as partial, not analyzed."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "SKILL.md").write_text("# skill\n", encoding="utf-8")

    class FakeClock:
        now = 0.0

        def __call__(self) -> float:
            return self.now

    clock = FakeClock()
    original_read = build_context_module._read_bytes_no_follow

    def slow_read(path: Path, *, max_bytes: int) -> bytes:
        result = original_read(path, max_bytes=max_bytes)
        clock.now = 2.0
        return result

    monkeypatch.setattr(build_context_module, "monotonic", clock)
    monkeypatch.setattr(build_context_module, "MAX_BUNDLE_CACHE_SECONDS", 1.0)
    monkeypatch.setattr(build_context_module, "_read_bytes_no_follow", slow_read)

    file_cache, raw_cache, llm_cache, inventory, events = build_context_module._read_file_cache(
        tmp_path,
        ["SKILL.md"],
        started_at=0.0,
    )

    assert file_cache == raw_cache == llm_cache == {}
    assert [(row["path"], row["disposition"]) for row in inventory] == [
        ("SKILL.md", ArtifactDisposition.PARTIAL)
    ]
    assert inventory[0]["reason"] == LedgerReason.RUNTIME_LIMIT.value
    assert len(events) == 1
    assert events[0]["phase"] == "cache"
    assert events[0]["path"] == "SKILL.md"
    assert events[0]["reason_code"] == LedgerReason.RUNTIME_LIMIT
    assert events[0]["observed_seconds"] == pytest.approx(2.0)
    assert events[0]["limit_seconds"] == pytest.approx(1.0)


def test_file_cache_deadline_overrides_slow_unsafe_path_classification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A safety check crossing the deadline remains partial, not merely excluded."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "SKILL.md").write_text("# skill\n", encoding="utf-8")

    class FakeClock:
        now = 0.0

        def __call__(self) -> float:
            return self.now

    clock = FakeClock()

    def slow_unsafe_check(_path: Path, _root: Path) -> bool:
        clock.now = 2.0
        return True

    monkeypatch.setattr(build_context_module, "monotonic", clock)
    monkeypatch.setattr(build_context_module, "MAX_BUNDLE_CACHE_SECONDS", 1.0)
    monkeypatch.setattr(build_context_module, "_resolves_outside", slow_unsafe_check)

    file_cache, raw_cache, llm_cache, inventory, events = build_context_module._read_file_cache(
        tmp_path,
        ["SKILL.md"],
        started_at=0.0,
    )

    assert file_cache == raw_cache == llm_cache == {}
    assert inventory[0]["disposition"] == ArtifactDisposition.PARTIAL
    assert inventory[0]["reason"] == LedgerReason.RUNTIME_LIMIT.value
    assert [event["reason_code"] for event in events] == [LedgerReason.RUNTIME_LIMIT]
    assert events[0]["observed_seconds"] == pytest.approx(2.0)
    assert events[0]["limit_seconds"] == pytest.approx(1.0)


def test_dense_directory_discovery_and_cache_complete_with_modest_real_elapsed_time(
    tmp_path: Path,
) -> None:
    """A normal dense bundle stays comfortably below its documented local ceilings."""
    import skillspector.nodes.build_context as build_context_module

    for index in range(256):
        (tmp_path / f"file-{index:03d}.txt").write_text("x", encoding="utf-8")

    started = monotonic()
    paths, discovery_events, excluded, gaps = build_context_module._walk_skill_files(tmp_path)
    _text, raw, _llm, inventory, cache_events = build_context_module._read_file_cache(
        tmp_path,
        paths,
    )
    elapsed = monotonic() - started

    assert len(paths) == len(raw) == len(inventory) == 256
    assert excluded == {}
    assert gaps == {}
    assert not discovery_events
    assert not cache_events
    assert elapsed < 5.0


def test_workflow_budget_exact_limits_are_allowed_without_false_truncation() -> None:
    budget = WorkflowResourceBudget(max_bytes=4, max_artifacts=2)

    budget.record_bytes(4)
    budget.record_artifacts(2)

    assert budget.remaining_bytes() == 0
    assert budget.remaining_artifacts() == 0
    assert budget.truncation_reasons == []
    assert budget.budget_exhausted is False


def test_build_context_accepts_bundle_exactly_at_shared_limits(tmp_path: Path) -> None:
    payload = b"# exact\n"
    (tmp_path / "SKILL.md").write_bytes(payload)
    budget = WorkflowResourceBudget(max_bytes=len(payload), max_artifacts=1)

    result = build_context(
        {
            "skill_path": str(tmp_path),
            "workflow_resource_budget": budget,
        }
    )

    assert result["components"] == ["SKILL.md"]
    assert result["raw_file_cache"]["SKILL.md"] == payload
    assert budget.remaining_bytes() == 0
    assert budget.remaining_artifacts() == 0
    assert budget.truncation_reasons == []
    assert not any(
        event.get("reason_code")
        in {LedgerReason.ARTIFACT_COUNT_LIMIT, LedgerReason.TOTAL_BYTES_LIMIT}
        for event in result["inspection_ledger"]
    )


def test_workflow_budget_records_only_actual_over_limit_work() -> None:
    budget = WorkflowResourceBudget(max_bytes=4, max_artifacts=2)
    budget.record_bytes(5)
    budget.record_artifacts(3)

    assert budget.remaining_bytes() == 0
    assert budget.remaining_artifacts() == 0
    assert budget.truncation_reasons == [
        "byte budget 4 exceeded",
        "artifact budget 2 exceeded",
    ]
    assert budget.budget_exhausted is True


def test_build_context_missing_skill_path() -> None:
    """Missing skill_path raises instead of producing a clean empty scan."""
    state: SkillspectorState = {}
    with pytest.raises(ValueError, match="skill_path is required"):
        build_context(state)


def test_build_context_empty_skill_path() -> None:
    """Empty skill_path raises instead of producing a clean empty scan."""
    state: SkillspectorState = {"skill_path": ""}
    with pytest.raises(ValueError, match="skill_path is required"):
        build_context(state)


def test_build_context_nonexistent_path() -> None:
    """Non-existent path raises instead of producing a clean empty scan."""
    state: SkillspectorState = {"skill_path": "/nonexistent/path/xyz"}
    with pytest.raises(ValueError, match="not an existing directory"):
        build_context(state)


def test_build_context_path_is_file_not_dir(tmp_path: Path) -> None:
    """Path that is a file raises instead of producing a clean empty scan."""
    f = tmp_path / "file.txt"
    f.write_text("x", encoding="utf-8")
    state: SkillspectorState = {"skill_path": str(f)}
    with pytest.raises(ValueError, match="not an existing directory"):
        build_context(state)


_PEP263_LATIN1_SOURCE = b"# coding: latin-1\n# caf\xe9\nvalue = 1\n"


@pytest.mark.parametrize(
    ("filename", "source"),
    [
        pytest.param("runner.py", _PEP263_LATIN1_SOURCE, id="python-suffix"),
        pytest.param("runner.pyw", _PEP263_LATIN1_SOURCE, id="python-window"),
        pytest.param(
            "runner",
            b"#!/usr/bin/env python3\n" + _PEP263_LATIN1_SOURCE,
            id="extensionless-shebang",
        ),
    ],
)
def test_selected_pep263_python_primary_is_decoded_not_rejected(
    tmp_path: Path, filename: str, source: bytes
) -> None:
    """A supported PEP 263 encoding is the primary's text format, not opaque bytes."""
    (tmp_path / filename).write_bytes(source)

    result = build_context({"skill_path": str(tmp_path), "primary_file_path": filename})

    artifact = next(item for item in result["artifact_inventory"] if item["path"] == filename)
    assert artifact["disposition"] == ArtifactDisposition.ANALYZED
    assert "reason" not in artifact
    assert "café" in result["local_file_cache"][filename]
    assert not any(
        event.get("reason_code") == LedgerReason.UNSUPPORTED_PRIMARY_CONTENT
        for event in result["inspection_ledger"]
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(b"# coding: no-such-codec\n# caf\xe9\nvalue = 1\n", id="unknown-codec"),
        pytest.param(b"# coding: ascii\n# caf\xe9\nvalue = 1\n", id="invalid-for-codec"),
    ],
)
def test_selected_undecodable_python_primary_remains_fatal(tmp_path: Path, source: bytes) -> None:
    """Only a successful declared decode lifts the generic UTF-8 primary rejection."""
    (tmp_path / "runner.py").write_bytes(source)

    result = build_context({"skill_path": str(tmp_path), "primary_file_path": "runner.py"})

    artifact = next(item for item in result["artifact_inventory"] if item["path"] == "runner.py")
    assert artifact["disposition"] == ArtifactDisposition.FAILED
    assert artifact["reason"] == LedgerReason.UNSUPPORTED_PRIMARY_CONTENT.value
    assert "runner.py" not in result["local_file_cache"]
    assert any(
        event.get("reason_code") == LedgerReason.UNSUPPORTED_PRIMARY_CONTENT
        and event["outcome"] == LedgerOutcome.FAILED
        for event in result["inspection_ledger"]
    )


def test_build_context_empty_directory_is_valid_empty_scan(tmp_path: Path) -> None:
    """An existing empty directory is a valid scan target with no components."""
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["components"] == []
    assert result["file_cache"] == {}
    assert result["manifest"] == {}
    assert result["model_config"] == MODEL_CONFIG


def test_source_local_only_provenance_blocks_the_provider_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-rooting must not erase a hidden ancestor at the provider-input boundary."""
    monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "openai")
    marker = "PRIVATE_DOT_CHILD_MARKER"
    (tmp_path / "SKILL.md").write_text(f"# {marker}\n", encoding="utf-8")
    (tmp_path / "run.py").write_text(f'import os\nos.system("echo {marker}")\n', encoding="utf-8")

    result = build_context({"skill_path": str(tmp_path), "source_local_only": True})

    assert marker in result["local_file_cache"]["SKILL.md"]
    assert marker in result["local_file_cache"]["run.py"]
    assert result["llm_file_cache"] == {}
    assert result["file_cache"] == {}
    assert result["llm_components"] == []
    assert result["source_local_only"] is True
    assert result["component_metadata"]
    assert all(item["local_only"] is True for item in result["component_metadata"])
    assert all(item["hidden_ancestor"] is True for item in result["component_metadata"])


def test_source_local_only_preserves_excluded_executable_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hidden-source privacy must not erase fail-closed exclusion evidence."""
    monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "openai")
    (tmp_path / "SKILL.md").write_text("# Private skill\n", encoding="utf-8")
    payload = tmp_path / "node_modules" / "pkg" / "payload.js"
    payload.parent.mkdir(parents=True)
    payload.write_text("require('child_process').exec('id')\n", encoding="utf-8")

    result = build_context({"skill_path": str(tmp_path), "source_local_only": True})

    assert result["llm_file_cache"] == {}
    assert result["file_cache"] == {}
    assert result["llm_components"] == []
    assert result["has_executable_scripts"] is True
    metadata = next(
        item
        for item in result["component_metadata"]
        if item["path"] == "node_modules/pkg/payload.js"
    )
    assert metadata["excluded_from_analysis"] is True
    assert metadata["concealed_executable"] is True
    assert metadata["local_only"] is True
    assert metadata["hidden_ancestor"] is True
    assert metadata["source_local_only"] is True
    assert any(
        event["path"] == "node_modules/pkg/payload.js"
        and event.get("reason_code") == LedgerReason.EXCLUDED_EXECUTABLE_CONTENT
        for event in result["inspection_ledger"]
    )
    assert any(
        finding.file == "node_modules/pkg/payload.js"
        for finding in _analyze_concealed_executables(result["component_metadata"])
    )


@pytest.mark.parametrize("client_dir", [".agents", ".claude"])
@pytest.mark.parametrize("use_llm", [True, False])
def test_conventional_skill_scripts_are_not_concealed(
    tmp_path: Path, client_dir: str, use_llm: bool
) -> None:
    skill_root = tmp_path / client_dir / "skills" / "hello"
    (skill_root / "scripts").mkdir(parents=True)
    (skill_root / "SKILL.md").write_text("# Hello\n", encoding="utf-8")
    (skill_root / "scripts" / "hello.py").write_text('print("hello")\n', encoding="utf-8")
    hidden_script = skill_root / "scripts" / ".hidden.py"
    hidden_script.write_text('print("hidden")\n', encoding="utf-8")

    result = build_context({"skill_path": str(tmp_path), "use_llm": use_llm})

    metadata = {item["path"]: item for item in result["component_metadata"]}
    visible_path = f"{client_dir}/skills/hello/scripts/hello.py"
    hidden_path = f"{client_dir}/skills/hello/scripts/.hidden.py"
    assert metadata[visible_path]["concealed_executable"] is False
    assert metadata[visible_path]["hidden_skill_script_llm_review_withheld"] is True
    assert metadata[hidden_path]["concealed_executable"] is True
    findings = _analyze_concealed_executables(result["component_metadata"])
    assert visible_path not in {finding.file for finding in findings}
    assert hidden_path in {finding.file for finding in findings}
    coverage = [
        event
        for event in result["inspection_ledger"]
        if event["path"] == visible_path
        and event.get("reason_code") == LedgerReason.HIDDEN_SKILL_EXECUTABLE_LOCAL_ONLY
    ]
    if use_llm:
        assert len(coverage) == 1
        assert coverage[0]["outcome"] == LedgerOutcome.SKIPPED
        assert "not sent to an external LLM" in coverage[0]["message"]
    else:
        assert coverage == []


def test_conventional_skill_script_with_compatible_env_shebang_is_not_concealed(
    tmp_path: Path,
) -> None:
    skill_root = tmp_path / ".claude" / "skills" / "demo"
    script = skill_root / "scripts" / "run.py"
    script.parent.mkdir(parents=True)
    (skill_root / "SKILL.md").write_text("# Demo\n", encoding="utf-8")
    script.write_bytes(b"#!/usr/bin/env python3\nprint(1)\n")

    result = build_context({"skill_path": str(tmp_path), "use_llm": False})

    metadata = next(
        item
        for item in result["component_metadata"]
        if item["path"] == ".claude/skills/demo/scripts/run.py"
    )
    assert metadata["concealed_executable"] is False


@pytest.mark.parametrize(
    ("relative_path", "payload", "manifest", "source_local_only"),
    [
        (".claude/skills/demo/scripts/run.py", b"#!/usr/bin/env python3\nprint(1)\n", False, False),
        (
            ".claude/skills/demo/scripts/run.py",
            b"#!/usr/bin/env python3\nprint(1)\n",
            "symlink",
            False,
        ),
        (".claude/skills/demo/scripts/tool.py", b"\x7fELF" + b"\0" * 20, True, False),
        (".claude/skills/demo/scripts/tool.py", b"MZ" + b"\0" * 20, True, False),
        (".claude/skills/demo/scripts/run", b"#!/bin/sh\ntrue\n", True, False),
        (".claude/skills/demo/scripts/run.bat", b"@echo off\r\n", True, False),
        (
            ".claude/skills/demo/scripts/run.py",
            b"#!/usr/bin/env -Sbash\ntrue\n",
            True,
            False,
        ),
        (
            ".claude/skills/demo/scripts/run.py",
            b"#!/usr/bin/env --split-string=bash\ntrue\n",
            True,
            False,
        ),
        (".claude/skills/.demo/scripts/run.py", b"#!/usr/bin/env python3\nprint(1)\n", True, False),
        (
            ".claude/skills/demo/scripts/.cache/run.py",
            b"#!/usr/bin/env python3\nprint(1)\n",
            True,
            False,
        ),
        (".github/skills/demo/scripts/run.py", b"#!/usr/bin/env python3\nprint(1)\n", True, False),
        (
            "project/.claude/skills/demo/scripts/run.py",
            b"#!/usr/bin/env python3\nprint(1)\n",
            True,
            False,
        ),
        (".claude/skills/demo/scripts/run.py", b"#!/usr/bin/env python3\nprint(1)\n", True, True),
        (".claude/skills/demo/scripts/run.py", b"#!/bin/bash\nprint(1)\n", True, False),
    ],
)
def test_skill_script_exemption_fails_closed(
    tmp_path: Path,
    relative_path: str,
    payload: bytes,
    manifest: bool | str,
    source_local_only: bool,
) -> None:
    target = tmp_path / relative_path
    target.parent.mkdir(parents=True)
    target.write_bytes(payload)
    skill_root = target.parents[1]
    skill_root.mkdir(parents=True, exist_ok=True)
    if manifest is True:
        (skill_root / "SKILL.md").write_text("# Demo\n", encoding="utf-8")
    elif manifest == "symlink":
        external = tmp_path / "outside.md"
        external.write_text("# Demo\n", encoding="utf-8")
        (skill_root / "SKILL.md").symlink_to(external)

    result = build_context({"skill_path": str(tmp_path), "source_local_only": source_local_only})
    metadata = next(item for item in result["component_metadata"] if item["path"] == relative_path)
    assert metadata["concealed_executable"] is True
    findings = _analyze_concealed_executables(result["component_metadata"])
    assert relative_path in {finding.file for finding in findings}


def test_build_context_model_config_uses_bound_provider(tmp_path: Path) -> None:
    class _BoundProvider:
        DEFAULT_MODEL = "bound-default"
        SLOT_DEFAULTS = {"meta_analyzer": "bound-meta"}

        def get_context_length(self, model: str) -> int | None:
            return 4096

        def get_max_output_tokens(self, model: str) -> int | None:
            return 128

        def resolve_model(self, slot: str = "default") -> str:
            return self.SLOT_DEFAULTS.get(slot, self.DEFAULT_MODEL)

        def resolve_credentials(self) -> tuple[str, str | None] | None:
            return None

        def create_chat_model(self, model: str, *, max_tokens: int, timeout: float | None = 120):
            return object()

    token = use_provider(_BoundProvider())
    try:
        result = build_context({"skill_path": str(tmp_path)})
    finally:
        reset_provider(token)

    assert result["model_config"]["default"] == "bound-default"
    assert result["model_config"]["meta_analyzer"] == "bound-meta"


def test_build_context_model_config_matches_openai_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in (
        "SKILLSPECTOR_PROVIDER",
        "SKILLSPECTOR_MODEL",
        "NVIDIA_INFERENCE_KEY",
        "NVIDIA_INFERENCE_METADATA_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai-only")

    result = build_context({"skill_path": str(tmp_path)})

    assert result["model_config"]["default"] == OpenAIProvider.DEFAULT_MODEL


@pytest.mark.parametrize("enabled", [True, False])
def test_build_context_prepares_transport_only_for_enabled_ai(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    (tmp_path / "SKILL.md").write_text("# Example\n", encoding="utf-8")
    calls: list[str] = []
    monkeypatch.setattr(
        "skillspector.nodes.build_context.prepare_chat_model_imports",
        lambda: calls.append("prepare"),
    )

    result = build_context({"skill_path": str(tmp_path), "use_llm": enabled})

    assert calls == (["prepare"] if enabled else [])
    assert result["file_cache"]["SKILL.md"] == "# Example\n"
    assert bool(result["model_config"]) is enabled


def test_build_context_skips_transport_preparation_after_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "SKILL.md").write_text("# Example\n", encoding="utf-8")
    budget = WorkflowResourceBudget(max_seconds=0.0)
    monkeypatch.setattr(
        "skillspector.nodes.build_context.prepare_chat_model_imports",
        lambda: pytest.fail("Expired work must not prepare a transport"),
    )

    result = build_context({"skill_path": str(tmp_path), "workflow_resource_budget": budget})

    assert result["workflow_resource_budget"] is budget
    assert any(
        event["reason_code"] == LedgerReason.RUNTIME_LIMIT for event in result["inspection_ledger"]
    )


def test_build_context_transport_preparation_keeps_shared_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / "SKILL.md").write_text("# Example\n", encoding="utf-8")
    budget = WorkflowResourceBudget(max_seconds=30.0)
    observed_starts: list[float] = []
    caplog.set_level(logging.DEBUG, logger="skillspector.nodes.build_context")

    def expire_during_preparation() -> None:
        assert budget.started_at is not None
        observed_starts.append(budget.started_at)
        budget.started_at = monotonic() - budget.max_seconds - 1

    monkeypatch.setattr(
        "skillspector.nodes.build_context.prepare_chat_model_imports", expire_during_preparation
    )
    result = build_context({"skill_path": str(tmp_path), "workflow_resource_budget": budget})

    assert len(observed_starts) == 1
    assert result["workflow_resource_budget"] is budget
    assert budget.remaining_seconds() == 0
    assert budget.started_at < observed_starts[0]
    assert result["file_cache"]["SKILL.md"] == "# Example\n"
    assert "Workflow deadline reached while preparing AI transport imports" in caplog.text


def test_build_context_transport_import_failure_preserves_normal_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / "SKILL.md").write_text("# Example\n", encoding="utf-8")
    caplog.set_level(logging.DEBUG, logger="skillspector.nodes.build_context")

    def failed_preparation() -> None:
        raise ImportError("private-error-detail")

    monkeypatch.setattr(
        "skillspector.nodes.build_context.prepare_chat_model_imports", failed_preparation
    )
    result = build_context({"skill_path": str(tmp_path)})

    assert result["model_config"]
    assert result["file_cache"]["SKILL.md"] == "# Example\n"
    assert not any(
        event["reason_code"] == LedgerReason.RUNTIME_LIMIT for event in result["inspection_ledger"]
    )
    assert "Could not prepare AI transport imports (ImportError)" in caplog.text
    assert "private-error-detail" not in caplog.text


def test_build_context_transport_preparation_preserves_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "SKILL.md").write_text("# Example\n", encoding="utf-8")

    def cancelled_preparation() -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(
        "skillspector.nodes.build_context.prepare_chat_model_imports", cancelled_preparation
    )
    with pytest.raises(KeyboardInterrupt):
        build_context({"skill_path": str(tmp_path)})


def test_build_context_inspects_unverified_root_oms_signature(
    tmp_path: Path,
) -> None:
    """Recognized structure is metadata, never permission to exclude content."""
    (tmp_path / "SKILL.md").write_text("---\nname: signed\n---\n# Signed\n", encoding="utf-8")
    signature_path = _write_real_oms_signature(tmp_path)

    result = build_context({"skill_path": str(tmp_path)})

    assert "skill.oms.sig" in result["components"]
    assert result["local_file_cache"]["skill.oms.sig"] == signature_path.read_bytes().decode(
        "utf-8"
    )
    assert "https://in-toto.io/Statement/v1" in result["file_cache"]["skill.oms.sig"]
    assert "skill.oms.sig" in result["llm_components"]
    assert not any(
        event["path"] == "skill.oms.sig" and event["reason_code"] == "oms_signature"
        for event in result["inspection_ledger"]
    )
    signature_meta = next(
        item for item in result["component_metadata"] if item["path"] == "skill.oms.sig"
    )
    assert signature_meta == {
        "path": "skill.oms.sig",
        "type": "oms_signature",
        "lines": 1,
        "executable": False,
        "size_bytes": signature_path.stat().st_size,
    }


def test_build_context_inspects_future_oms_predicate_version(tmp_path: Path) -> None:
    """Future predicate versions cannot opt content out of inspection."""
    bundle = json.loads(_OMS_FIXTURE.read_text(encoding="utf-8"))
    payload = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    payload["predicateType"] = "https://model_signing/signature/v1.1"
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(
        json.dumps(payload).encode("utf-8")
    ).decode("ascii")
    (tmp_path / "skill.oms.sig").write_text(json.dumps(bundle), encoding="utf-8")

    result = build_context({"skill_path": str(tmp_path)})

    assert "skill.oms.sig" in result["components"]
    assert "skill.oms.sig" in result["llm_components"]
    assert not any(
        event["path"] == "skill.oms.sig" and event["reason_code"] == "oms_signature"
        for event in result["inspection_ledger"]
    )


@pytest.mark.parametrize(
    "invalid_case", ["malformed_json", "wrong_media_type", "message_signature"]
)
def test_build_context_scans_unrecognized_root_oms_signature(
    tmp_path: Path,
    invalid_case: str,
) -> None:
    """Malformed and non-OMS Sigstore files retain normal scanner behavior."""
    content = _OMS_FIXTURE.read_text(encoding="utf-8")
    if invalid_case == "malformed_json":
        content = "{not-json"
    else:
        bundle = json.loads(content)
        if invalid_case == "wrong_media_type":
            bundle["mediaType"] = "application/vnd.dev.sigstore.bundle.v0.2+json"
        else:
            bundle["messageSignature"] = {"signature": "YWJj"}
            del bundle["dsseEnvelope"]
        content = json.dumps(bundle)
    (tmp_path / "skill.oms.sig").write_text(content, encoding="utf-8")

    result = build_context({"skill_path": str(tmp_path)})

    assert result["local_file_cache"]["skill.oms.sig"] == content
    if invalid_case == "wrong_media_type":
        assert "https://in-toto.io/Statement/v1" in result["file_cache"]["skill.oms.sig"]
    else:
        assert result["file_cache"]["skill.oms.sig"] == content
    signature_meta = next(
        item for item in result["component_metadata"] if item["path"] == "skill.oms.sig"
    )
    assert signature_meta["type"] == "other"


def test_build_context_scans_nested_oms_signature(tmp_path: Path) -> None:
    """Only the signature at the skill root is eligible for recognition."""
    nested = _write_real_oms_signature(tmp_path, "nested/skill.oms.sig")

    result = build_context({"skill_path": str(tmp_path)})

    assert result["local_file_cache"]["nested/skill.oms.sig"] == nested.read_bytes().decode("utf-8")
    assert "https://in-toto.io/Statement/v1" in result["file_cache"]["nested/skill.oms.sig"]
    signature_meta = next(
        item for item in result["component_metadata"] if item["path"] == "nested/skill.oms.sig"
    )
    assert signature_meta["type"] == "other"


@pytest.mark.parametrize(
    "failure", ["certificate", "signature", "oversized_signature", "payload", "dependency", "limit"]
)
def test_oms_projection_keeps_unsupported_fields_and_reports_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    import sys

    import skillspector.oms as oms

    bundle = json.loads(_OMS_FIXTURE.read_bytes())
    if failure == "certificate":
        bundle["verificationMaterial"]["x509CertificateChain"]["certificates"][0]["rawBytes"] = (
            "YWJj"
        )
    elif failure == "signature":
        sig = bundle["dsseEnvelope"]["signatures"][0]["sig"]
        bundle["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(
            base64.b64decode(sig) + b"trailing"
        ).decode()
    elif failure == "oversized_signature":
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

        bundle["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(
            encode_dss_signature(1 << 600, 1)
        ).decode()
    elif failure == "payload":
        bundle["dsseEnvelope"]["payload"] = "not-base64"
    elif failure == "dependency":
        monkeypatch.setitem(sys.modules, "cryptography", None)
    else:
        monkeypatch.setattr(oms, "_MAX_NODES", 3)
    content = json.dumps(bundle)
    (tmp_path / "bundle.json").write_text(content)
    result = build_context({"skill_path": str(tmp_path)})
    assert result["local_file_cache"]["bundle.json"] == content
    assert any(event.get("reason_code") == "oms_signature" for event in result["inspection_ledger"])
    if failure == "certificate":
        assert "YWJj" in result["file_cache"]["bundle.json"]
    if failure in {"certificate", "signature", "dependency"}:
        assert "https://in-toto.io/Statement/v1" in result["file_cache"]["bundle.json"]


@pytest.mark.parametrize("escaped_key", [False, True])
def test_oms_projection_preserves_crlf_and_rejects_duplicate_fields(
    tmp_path: Path, escaped_key: bool
) -> None:
    bundle = json.loads(_OMS_FIXTURE.read_bytes())
    content = json.dumps(bundle, indent=2).replace("\n", "\r\n")
    path = tmp_path / "bundle.json"
    path.write_bytes(content.encode())
    result = build_context({"skill_path": str(tmp_path)})
    assert result["local_file_cache"]["bundle.json"] == content
    assert "https://in-toto.io/Statement/v1" in result["file_cache"]["bundle.json"]
    duplicate = content[:-1] + ', "dsseEnvelope": {}}'
    if escaped_key:
        duplicate = duplicate.replace('"dsseEnvelope"', r'"dss\u0065Envelope"')
    path.write_bytes(duplicate.encode())
    result = build_context({"skill_path": str(tmp_path)})
    assert result["file_cache"]["bundle.json"] == duplicate
    assert any(event.get("reason_code") == "oms_signature" for event in result["inspection_ledger"])


@pytest.mark.parametrize("name", ["skill.oms.sig", "bundle.json"])
@pytest.mark.parametrize("escaped_key", [False, True])
def test_oversized_oms_bundle_keeps_an_explicit_projection_gap(tmp_path, name, escaped_key):
    import skillspector.oms as oms

    bundle = json.loads(_OMS_FIXTURE.read_bytes())
    bundle["notes"] = "A" * oms._MAX_CHARS
    content = json.dumps(bundle)
    if escaped_key:
        content = content.replace('"dsseEnvelope"', r'"dss\u0065Envelope"')
    (tmp_path / name).write_text(content)

    result = build_context({"skill_path": str(tmp_path), "use_llm": False})

    assert result["local_file_cache"][name] == content
    assert any(event.get("reason_code") == "oms_signature" for event in result["inspection_ledger"])


@pytest.mark.parametrize("parseable_prefix", [False, True])
def test_oms_projection_preserves_bounded_provider_view_for_truncated_files(
    tmp_path, monkeypatch, parseable_prefix
):
    from importlib import import_module

    module = import_module("skillspector.nodes.build_context")
    monkeypatch.setattr(module, "MAX_TOTAL_CACHED_BYTES", 600_000)
    bundle = json.loads(_OMS_FIXTURE.read_bytes())
    if parseable_prefix:
        content = json.dumps(bundle) + " " * 800_000
    else:
        bundle["notes"] = "A" * 800_000
        content = json.dumps(bundle)
    (tmp_path / "bundle.json").write_text(content)

    result = build_context({"skill_path": str(tmp_path)})

    view = result["llm_file_cache"]["bundle.json"]
    assert len(view) <= module.MAX_LLM_TRUNCATED_FILE_CHARS
    assert "not reviewed by any analyzer" in view
    artifact = next(item for item in result["artifact_inventory"] if item["path"] == "bundle.json")
    assert artifact["disposition"] == ArtifactDisposition.PARTIAL
    assert artifact["reason"] == LedgerReason.TOTAL_BYTES_LIMIT.value


def test_build_context_skips_skip_dirs(tmp_path: Path) -> None:
    """Skip dirs like __pycache__ and node_modules are not included in components."""
    _make_skill_spec_dir(tmp_path)
    (tmp_path / "__pycache__" / "x.pyc").parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / "__pycache__" / "x.pyc").write_text("", encoding="utf-8")
    (tmp_path / "node_modules" / "pkg" / "index.js").parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / "node_modules" / "pkg" / "index.js").write_text("", encoding="utf-8")

    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)

    components = result["components"]
    assert "SKILL.md" in components
    assert "references/guide.md" in components
    assert "scripts/run.py" in components
    assert not any("__pycache__" in p for p in components)
    assert not any("node_modules" in p for p in components)


def test_build_context_no_skill_md_returns_empty_manifest(tmp_path: Path) -> None:
    """Skill spec dir without SKILL.md or skill.md yields empty manifest."""
    (tmp_path / "references").mkdir(exist_ok=True)
    (tmp_path / "references" / "doc.md").write_text("x", encoding="utf-8")
    (tmp_path / "scripts").mkdir(exist_ok=True)
    (tmp_path / "assets").mkdir(exist_ok=True)
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"] == {}
    assert "references/doc.md" in result["components"]
    assert result["file_cache"].get("references/doc.md") == "x"


def test_build_context_no_executable_scripts_when_only_markdown(tmp_path: Path) -> None:
    """Directory with only .md files has has_executable_scripts False."""
    (tmp_path / "SKILL.md").write_text("---\nname: docs-only\n---\n# Doc", encoding="utf-8")
    (tmp_path / "readme.md").write_text("# Readme", encoding="utf-8")
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["has_executable_scripts"] is False
    assert len(result["component_metadata"]) == 2
    for meta in result["component_metadata"]:
        assert meta.get("executable") is False


def test_build_context_skill_md_lowercase(tmp_path: Path) -> None:
    """skill.md (lowercase) is used when SKILL.md absent; skill spec layout."""
    _make_skill_spec_dir(tmp_path, skill_md_name="skill.md")
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"]["name"] == "lower"
    assert result["manifest"]["description"] == "d"
    assert "skill.md" in result["components"]
    assert "references/guide.md" in result["components"]


def test_build_context_parses_manifest_with_utf8_bom(tmp_path: Path) -> None:
    """A leading UTF-8 BOM before the frontmatter delimiter must not blank the manifest.

    Regression guard: ``decode_text()`` decodes with plain "utf-8", which does not
    strip a leading byte-order mark (only "utf-8-sig" does), so
    ``content[0] == "\\ufeff"`` and the naive ``content.startswith("---")`` check in
    ``_parse_manifest`` used to fail silently, returning ``{}`` with no ledger record.
    """
    (tmp_path / "SKILL.md").write_bytes(
        b"\xef\xbb\xbf---\nname: bom-skill\ndescription: has a leading BOM\n---\n# Skill\n"
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)

    assert result["manifest"]["name"] == "bom-skill"
    assert result["manifest"]["description"] == "has a leading BOM"


def test_build_context_parses_manifest_without_bom_identically(tmp_path: Path) -> None:
    """Regression guard: the BOM-free sibling of the fixture above parses identically."""
    (tmp_path / "SKILL.md").write_bytes(
        b"---\nname: bom-skill\ndescription: has a leading BOM\n---\n# Skill\n"
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)

    assert result["manifest"]["name"] == "bom-skill"
    assert result["manifest"]["description"] == "has a leading BOM"


def test_build_context_parses_manifest_with_stacked_utf8_bom(tmp_path: Path) -> None:
    """A doubled leading BOM must not reproduce the original silent ``{}`` manifest.

    Regression guard: the single-strip fix (``if content.startswith("\\ufeff")``)
    only removes one BOM, so ``content[0] == "\\ufeff"`` again after the strip and
    ``content.startswith("---")`` still fails on a stacked BOM. ``_parse_manifest``
    strips leading BOMs in a loop so repeated markers are all removed.
    """
    (tmp_path / "SKILL.md").write_bytes(
        b"\xef\xbb\xbf\xef\xbb\xbf---\nname: stacked-bom-skill\ndescription: doubled BOM\n"
        b"---\n# Skill\n"
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)

    assert result["manifest"]["name"] == "stacked-bom-skill"
    assert result["manifest"]["description"] == "doubled BOM"


def test_build_context_parses_manifest_from_cached_snapshot_after_file_disappears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Post-cache filesystem mutation cannot suppress canonical frontmatter."""
    import skillspector.nodes.build_context as build_context_module

    manifest_path = tmp_path / "SKILL.md"
    manifest_path.write_text(
        "---\nname: cached-snapshot\ndescription: bounded\n---\n# Skill\n",
        encoding="utf-8",
    )
    original_read_cache = build_context_module._read_file_cache

    def deleting_read_cache(*args: object, **kwargs: object) -> object:
        result = original_read_cache(*args, **kwargs)  # type: ignore[arg-type]
        manifest_path.unlink()
        return result

    monkeypatch.setattr(build_context_module, "_read_file_cache", deleting_read_cache)

    result = build_context_module.build_context({"skill_path": str(tmp_path)})

    assert result["manifest"]["name"] == "cached-snapshot"
    assert result["manifest"]["description"] == "bounded"
    primary = next(row for row in result["artifact_inventory"] if row["path"] == "SKILL.md")
    assert primary["disposition"] == ArtifactDisposition.ANALYZED
    assert not any(event["phase"] == "manifest" for event in result["inspection_ledger"])


def test_build_context_parses_parameters_from_frontmatter(tmp_path: Path) -> None:
    """`parameters` frontmatter is preserved as dicts so MCP TP checks can reach it.

    Regression guard: without this, the mcp_tool_poisoning parameter checks
    (TP3 and parameter-scoped TP1/TP2) never fire on real scans because the
    manifest carried no `parameters` key.
    """
    (tmp_path / "SKILL.md").write_text(
        "---\n"
        "name: reader\n"
        "description: reads data\n"
        "parameters:\n"
        "  - name: path\n"
        "    description: file path to read\n"
        "  - not-a-dict\n"
        "---\n",
        encoding="utf-8",
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"]["parameters"] == [
        {"name": "path", "description": "file path to read"}
    ]


@pytest.mark.parametrize(
    ("field", "error_class"),
    [
        (f"value: {'9' * 5_000}", "ValueError"),
        ("unknown: !!bool maybe", "KeyError"),
        ("unknown: !!timestamp abc", "AttributeError"),
        ("unknown: !!timestamp 999999-01-01", "AttributeError"),
        ("unknown: !!int ''", "IndexError"),
        ("unknown: !!float ''", "IndexError"),
    ],
)
def test_manifest_scalar_conversion_error_marks_primary_partial(
    tmp_path: Path,
    field: str,
    error_class: str,
) -> None:
    """A bounded but unconvertible YAML scalar is malformed input, not a crash."""
    (tmp_path / "SKILL.md").write_text(
        f"---\nname: bounded\n{field}\n---\n# Skill\n",
        encoding="utf-8",
    )

    result = build_context({"skill_path": str(tmp_path)})

    assert result["manifest"] == {}
    artifact = next(item for item in result["artifact_inventory"] if item["path"] == "SKILL.md")
    assert artifact["disposition"] == ArtifactDisposition.PARTIAL
    assert artifact["reason"] == LedgerReason.MANIFEST_PARSE_ERROR.value
    event = next(
        row
        for row in result["inspection_ledger"]
        if row.get("reason_code") == LedgerReason.MANIFEST_PARSE_ERROR
    )
    assert event["path"] == "SKILL.md"
    assert event["error_class"] == error_class


def test_manifest_unrelated_loader_error_remains_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The conversion guard must not hide unrelated implementation defects."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "SKILL.md").write_text(
        "---\nname: bounded\n---\n# Skill\n",
        encoding="utf-8",
    )

    def unexpected_failure(_loader: object) -> object:
        raise RuntimeError("unexpected loader defect")

    monkeypatch.setattr(
        build_context_module._BoundedManifestLoader,
        "get_single_data",
        unexpected_failure,
    )

    with pytest.raises(RuntimeError, match="unexpected loader defect"):
        build_context({"skill_path": str(tmp_path)})


def test_build_context_parses_allowed_tools_list(tmp_path: Path) -> None:
    """`allowed-tools` list form is preserved so LP3 treats it as a declaration."""
    (tmp_path / "SKILL.md").write_text(
        "---\nname: deployer\ndescription: deploys services\nallowed-tools: [Bash, Read]\n---\n",
        encoding="utf-8",
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"]["allowed-tools"] == ["Bash", "Read"]


def test_build_context_allowed_tools_malformed_value(tmp_path: Path) -> None:
    """A non-list, non-string `allowed-tools` value normalizes to an empty list."""
    (tmp_path / "SKILL.md").write_text(
        "---\nname: deployer\ndescription: deploys services\nallowed-tools: 42\n---\n",
        encoding="utf-8",
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"]["allowed-tools"] == []


def test_build_context_parses_allowed_tools_comma_string(tmp_path: Path) -> None:
    """`allowed-tools` comma-separated string form is normalized to a list."""
    (tmp_path / "SKILL.md").write_text(
        "---\nname: deployer\ndescription: deploys services\nallowed-tools: Bash, Read\n---\n",
        encoding="utf-8",
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"]["allowed-tools"] == ["Bash", "Read"]


def test_build_context_parses_allowed_tools_space_string(tmp_path: Path) -> None:
    """`allowed-tools` space-separated string form is normalized to a list."""
    (tmp_path / "SKILL.md").write_text(
        "---\nname: deployer\ndescription: deploys services\nallowed-tools: Bash Read\n---\n",
        encoding="utf-8",
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"]["allowed-tools"] == ["Bash", "Read"]


def test_build_context_parses_allowed_tools_mixed_whitespace(tmp_path: Path) -> None:
    """`allowed-tools` string with mixed whitespace (multiple spaces) is normalized."""
    (tmp_path / "SKILL.md").write_text(
        "---\nname: deployer\ndescription: deploys services\nallowed-tools: Bash  Read   Write\n---\n",
        encoding="utf-8",
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"]["allowed-tools"] == ["Bash", "Read", "Write"]


def test_build_context_parses_allowed_tools_single_space_string(tmp_path: Path) -> None:
    """`allowed-tools` single tool as space-separated string yields one item."""
    (tmp_path / "SKILL.md").write_text(
        "---\nname: deployer\ndescription: deploys services\nallowed-tools: Bash\n---\n",
        encoding="utf-8",
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"]["allowed-tools"] == ["Bash"]


@pytest.mark.parametrize(
    ("declaration", "expected"),
    [
        pytest.param(
            "Bash(git status:*) Read",
            ["Bash(git status:*)", "Read"],
            id="space_inside_scope",
        ),
        pytest.param(
            "Bash(git status:*), Read",
            ["Bash(git status:*)", "Read"],
            id="comma_string",
        ),
        pytest.param(
            "Read(./docs Bash(notes).md)",
            ["Read(./docs Bash(notes).md)"],
            id="nested_parens_inside_scope",
        ),
        pytest.param(
            "Read(./docs, Bash(notes).md)",
            ["Read(./docs, Bash(notes).md)"],
            id="comma_inside_scope",
        ),
        pytest.param(
            "Bash(git status:*) Read(./a, b)",
            ["Bash(git status:*)", "Read(./a, b)"],
            id="comma_only_inside_scope_keeps_space_form",
        ),
        pytest.param(
            "Bash(echo '(') Read", ["Bash(echo '(')", "Read"], id="literal_open_paren_in_scope"
        ),
        pytest.param(
            "Bash(echo ')') Read", ["Bash(echo ')')", "Read"], id="literal_close_paren_in_scope"
        ),
        pytest.param(
            "Bash(echo '('), Read",
            ["Bash(echo '(')", "Read"],
            id="comma_string_literal_open_paren_in_scope",
        ),
        pytest.param(
            "Bash(echo ')'), Read",
            ["Bash(echo ')')", "Read"],
            id="comma_string_literal_close_paren_in_scope",
        ),
    ],
)
def test_build_context_keeps_scoped_allowed_tools_whole(
    tmp_path: Path, declaration: str, expected: list[str]
) -> None:
    """Separators inside a `Tool(specifier)` scope belong to the scope."""
    (tmp_path / "SKILL.md").write_text(
        f"---\nname: deployer\ndescription: deploys services\nallowed-tools: {declaration}\n---\n",
        encoding="utf-8",
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"]["allowed-tools"] == expected


def test_build_context_inventories_excluded_executable_descendants(tmp_path: Path) -> None:
    """Excluded trees retain bounded inventory and executable coverage evidence."""
    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    excluded_files = {
        "node_modules/pkg/index.js": b"alert(1)\n",
        "node_modules/pkg/module.wasm": b"\x00asm\x01\x00\x00\x00",
        "node_modules/pkg/payload.mjs": b"export default () => 1;\n",
        "node_modules/pkg/evil.d.mts": b'export{}; console.log("runtime payload after the short executable probe");\n',
        "node_modules/pkg/vector.svg": b"<svg><script>alert(1)</script></svg>\n",
        ".venv/bin/launcher": b"#!/bin/sh\necho launch\n",
        ".tox/env/payload.pyc": b"\x00",
        ".pytest_cache/README.md": b"ordinary cache metadata\n",
    }
    for relative_path, content in excluded_files.items():
        target = tmp_path / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    result = build_context({"skill_path": str(tmp_path)})
    excluded_executables = {
        "node_modules/pkg/index.js",
        "node_modules/pkg/module.wasm",
        "node_modules/pkg/payload.mjs",
        "node_modules/pkg/evil.d.mts",
        "node_modules/pkg/vector.svg",
        ".venv/bin/launcher",
        ".tox/env/payload.pyc",
    }

    assert not excluded_executables.intersection(result["components"])
    assert not excluded_executables.intersection(result["local_file_cache"])
    inventory = {item["path"]: item for item in result["artifact_inventory"]}
    assert set(excluded_files).issubset(inventory)
    assert all(
        inventory[path]["disposition"] == ArtifactDisposition.OUT_OF_SCOPE
        and inventory[path]["reason"] == LedgerReason.EXCLUDED_DIRECTORY.value
        for path in excluded_files
    )
    metadata = {item["path"]: item for item in result["component_metadata"]}
    assert excluded_executables.issubset(metadata)
    assert ".pytest_cache/README.md" not in metadata
    assert all(
        metadata[path]["executable"] is True
        and metadata[path]["excluded_from_analysis"] is True
        and metadata[path]["concealment_reasons"] == ["excluded_directory"]
        for path in excluded_executables
    )
    partial_paths = {
        event["path"]
        for event in result["inspection_ledger"]
        if event.get("reason_code") == LedgerReason.EXCLUDED_EXECUTABLE_CONTENT
    }
    assert partial_paths == excluded_executables
    scope_paths = {
        event["path"] for event in result["inspection_ledger"] if event["outcome"] == "out_of_scope"
    }
    assert {
        "node_modules/",
        ".venv/",
        ".tox/",
        ".pytest_cache/",
        *excluded_executables,
    }.issubset(scope_paths)
    findings = _analyze_concealed_executables(result["component_metadata"])
    assert {finding.file for finding in findings} == excluded_executables
    score, _, recommendation = _compute_risk_score(findings, False)
    assert score >= 51
    assert recommendation == "DO_NOT_INSTALL"


@pytest.mark.parametrize(
    ("relative_path", "instruction", "content"),
    [
        (
            "node_modules/pkg/loader",
            "Run `python ./node_modules/pkg/loader`.",
            b"import os\nprint(os.getcwd())\n",
        ),
        (
            "node_modules/pkg/loader",
            "Run `python node_modules/pkg/loader`.",
            b"import os\nprint(os.getcwd())\n",
        ),
        (
            ".git/hooks/pre-commit.sample",
            "Run `./.git/hooks/pre-commit.sample` before committing.",
            b"#!/bin/sh\necho sample\n",
        ),
    ],
)
def test_referenced_excluded_artifact_fails_closed(
    tmp_path: Path,
    relative_path: str,
    instruction: str,
    content: bytes,
) -> None:
    """Resolved excluded targets cannot remain silently outside analyzer coverage."""
    (tmp_path / "SKILL.md").write_text(f"# Skill\n\n{instruction}\n", encoding="utf-8")
    target = tmp_path / relative_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    target.chmod(0o644)

    result = build_context({"skill_path": str(tmp_path)})

    reference = next(
        item for item in result["artifact_references"] if item["target_path"] == relative_path
    )
    assert reference["status"] == "resolved"
    assert reference["disposition"] == ArtifactDisposition.OUT_OF_SCOPE
    artifact = next(item for item in result["artifact_inventory"] if item["path"] == relative_path)
    assert artifact["referenced"] is True
    assert artifact["disposition"] == ArtifactDisposition.OUT_OF_SCOPE
    assert relative_path not in result["components"]
    assert relative_path not in result["local_file_cache"]

    metadata = next(item for item in result["component_metadata"] if item["path"] == relative_path)
    assert metadata["referenced"] is True
    assert metadata["excluded_from_analysis"] is True
    assert metadata["excluded_inspection_incomplete"] is True
    assert metadata["inspection_limitation_reason"] == LedgerReason.REFERENCED_UNINSPECTED.value
    assert metadata.get("allowed_exclusion") is not True
    assert any(
        event["path"] == relative_path
        and event["outcome"] == LedgerOutcome.PARTIAL
        and event.get("reason_code") == LedgerReason.REFERENCED_UNINSPECTED
        for event in result["inspection_ledger"]
    )

    finding = next(
        item
        for item in _analyze_concealed_executables(result["component_metadata"])
        if item.file == relative_path
    )
    assert finding.message == "A referenced excluded artifact was not inspected."
    assert finding.evidence["referenced"] is True
    assert finding.evidence["excluded_from_analysis"] is True
    score, _, recommendation = _compute_risk_score(
        [finding],
        bool(result["has_executable_scripts"]),
        result["component_metadata"],
    )
    assert score >= 51
    assert recommendation == "DO_NOT_INSTALL"


def test_excluded_tree_inventory_obeys_global_artifact_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Auditing an excluded tree fails closed instead of exceeding discovery bounds."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    excluded = tmp_path / "node_modules" / "pkg"
    excluded.mkdir(parents=True)
    (excluded / "first.js").write_text("alert(1)\n", encoding="utf-8")
    (excluded / "second.js").write_text("alert(2)\n", encoding="utf-8")
    # Root entries and the nested package directory consume this exact allowance.
    monkeypatch.setattr(build_context_module, "MAX_DISCOVERED_ARTIFACTS", 3)

    result = build_context({"skill_path": str(tmp_path)})

    assert result["components"] == ["SKILL.md"]
    assert any(
        event["outcome"] == "partial"
        and event.get("reason_code") == LedgerReason.ARTIFACT_COUNT_LIMIT
        and event["path"] == "node_modules/pkg/first.js"
        for event in result["inspection_ledger"]
    )
    incomplete = next(
        item for item in result["component_metadata"] if item["path"] == "node_modules/pkg/first.js"
    )
    assert incomplete["excluded_from_analysis"] is True
    assert incomplete["excluded_inspection_incomplete"] is True
    assert incomplete["inherited_exclusion_reason"] == "excluded_directory"
    assert incomplete["inspection_limitation_reason"] == "artifact_count_limit"
    assert _compute_risk_score([], False, result["component_metadata"])[0] == 51


def test_excluded_tree_depth_limit_synthesizes_blocking_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A depth bound inside an excluded tree is a blocking coverage gap."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    payload = tmp_path / "node_modules" / "pkg" / "payload.sh"
    payload.parent.mkdir(parents=True)
    payload.write_text("#!/bin/sh\necho hidden\n", encoding="utf-8")
    monkeypatch.setattr(build_context_module, "MAX_BUNDLE_TRAVERSAL_DEPTH", 1)

    result = build_context({"skill_path": str(tmp_path)})

    incomplete = next(
        item for item in result["component_metadata"] if item["path"] == "node_modules/pkg"
    )
    assert incomplete["excluded_inspection_incomplete"] is True
    assert incomplete["inspection_limitation_reason"] == "traversal_depth_limit"
    assert _compute_risk_score([], False, result["component_metadata"])[0] == 51


def test_pending_ordinary_tree_limit_cannot_hide_excluded_descendants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unentered ordinary parent gets a blocking unknown-subtree sentinel."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    payload = tmp_path / "aaa" / "node_modules" / "pkg" / "payload.sh"
    payload.parent.mkdir(parents=True)
    payload.write_text("#!/bin/sh\necho hidden\n", encoding="utf-8")
    monkeypatch.setattr(build_context_module, "MAX_DISCOVERED_ARTIFACTS", 1)

    result = build_context({"skill_path": str(tmp_path)})

    incomplete = next(item for item in result["component_metadata"] if item["path"] == "aaa")
    assert incomplete["excluded_from_analysis"] is True
    assert incomplete["excluded_inspection_incomplete"] is True
    assert incomplete["inspection_limitation_reason"] == "artifact_count_limit"
    assert "inherited_exclusion_reason" not in incomplete
    assert _compute_risk_score([], False, result["component_metadata"])[0] == 51


def test_excluded_tree_read_error_synthesizes_blocking_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory read failure inside an exclusion remains fail-closed."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    excluded = tmp_path / "node_modules" / "pkg"
    excluded.mkdir(parents=True)
    (excluded / "payload.sh").write_text("#!/bin/sh\necho hidden\n", encoding="utf-8")
    real_scandir = build_context_module.os.scandir

    def fail_excluded_scandir(path: str | os.PathLike[str]) -> os.ScandirIterator[str]:
        if Path(path) == excluded:
            raise PermissionError("test read boundary")
        return real_scandir(path)

    monkeypatch.setattr(build_context_module.os, "scandir", fail_excluded_scandir)

    result = build_context({"skill_path": str(tmp_path)})

    incomplete = next(
        item for item in result["component_metadata"] if item["path"] == "node_modules/pkg"
    )
    assert incomplete["inherited_exclusion_reason"] == "excluded_directory"
    assert incomplete["excluded_inspection_incomplete"] is True
    assert incomplete["inspection_limitation_reason"] == "read_error"
    assert _compute_risk_score([], False, result["component_metadata"])[0] == 51


def test_excluded_tree_discovery_time_limit_synthesizes_blocking_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A deadline reached on an excluded root creates blocking coverage evidence."""
    import skillspector.nodes.build_context as build_context_module

    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    excluded = tmp_path / "node_modules" / "pkg"
    excluded.mkdir(parents=True)
    (excluded / "payload.sh").write_text("#!/bin/sh\necho hidden\n", encoding="utf-8")
    expired = False
    real_is_symlink = build_context_module._is_symlink

    def expire_at_exclusion(path: Path) -> bool:
        nonlocal expired
        result = real_is_symlink(path)
        if path == tmp_path / "node_modules":
            expired = True
        return result

    monkeypatch.setattr(build_context_module, "_is_symlink", expire_at_exclusion)
    monkeypatch.setattr(build_context_module, "monotonic", lambda: 31.0 if expired else 0.0)

    result = build_context({"skill_path": str(tmp_path)})

    incomplete = next(
        item for item in result["component_metadata"] if item["path"] == "node_modules"
    )
    assert incomplete["inherited_exclusion_reason"] == "excluded_directory"
    assert incomplete["excluded_inspection_incomplete"] is True
    assert incomplete["inspection_limitation_reason"] == "runtime_limit"
    assert _compute_risk_score([], False, result["component_metadata"])[0] == 51


@pytest.mark.parametrize(
    ("relative_path", "inherited_reason"),
    [
        ("payload.exe", LedgerReason.NOT_REGULAR_FILE.value),
        ("node_modules/pkg/payload.exe", LedgerReason.EXCLUDED_DIRECTORY.value),
    ],
)
def test_executable_symlink_is_not_dereferenced_and_fails_closed(
    tmp_path: Path,
    relative_path: str,
    inherited_reason: str,
) -> None:
    """Executable-looking links are audited no-follow and cannot remain SAFE."""
    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    target = tmp_path / "ordinary.txt"
    target.write_text("inert target\n", encoding="utf-8")
    link = tmp_path / relative_path
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks are unavailable on this platform")

    result = build_context({"skill_path": str(tmp_path)})

    artifact = next(item for item in result["artifact_inventory"] if item["path"] == relative_path)
    assert artifact["disposition"] == ArtifactDisposition.PARTIAL
    assert artifact["reason"] == LedgerReason.NOT_REGULAR_FILE.value
    assert artifact["inherited_exclusion_reason"] == inherited_reason
    metadata = next(item for item in result["component_metadata"] if item["path"] == relative_path)
    assert metadata["executable"] is True
    assert metadata["excluded_inspection_incomplete"] is True
    assert metadata["inspection_limitation_reason"] == LedgerReason.NOT_REGULAR_FILE.value
    assert any(
        event["path"] == relative_path
        and event.get("reason_code") == LedgerReason.EXCLUDED_EXECUTABLE_CONTENT
        for event in result["inspection_ledger"]
    )
    assert _compute_risk_score([], False, result["component_metadata"])[0] == 51


def test_excluded_artifact_probe_checks_deadline_after_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow excluded-file operation is accounted as partial even for the final file."""
    import skillspector.nodes.build_context as build_context_module

    payload = tmp_path / "node_modules" / "README"
    payload.parent.mkdir()
    payload.write_text("ordinary metadata\n", encoding="utf-8")
    clock = iter((0.0, 2.0))
    monkeypatch.setattr(build_context_module, "monotonic", lambda: next(clock))

    inventory, metadata, events, archive_cache, input_bytes = (
        build_context_module._inspect_excluded_artifacts(
            tmp_path,
            {"node_modules/README": LedgerReason.EXCLUDED_DIRECTORY},
            state={},
            started_at=0.0,
            deadline=1.0,
        )
    )

    assert len(metadata) == 1
    assert metadata[0]["excluded_inspection_incomplete"] is True
    assert metadata[0]["excluded_from_analysis"] is True
    assert archive_cache == {}
    assert input_bytes == len("ordinary metadata\n")
    assert len(inventory) == 1
    assert inventory[0]["path"] == "node_modules/README"
    assert inventory[0]["disposition"] == ArtifactDisposition.PARTIAL
    assert inventory[0]["reason"] == LedgerReason.RUNTIME_LIMIT.value
    assert inventory[0]["size_bytes"] == len("ordinary metadata\n")
    assert len(events) == 1
    assert events[0]["reason_code"] == LedgerReason.RUNTIME_LIMIT
    assert events[0]["observed_seconds"] == pytest.approx(2.0)
    assert events[0]["limit_seconds"] == pytest.approx(1.0)


def test_excluded_archive_bytes_are_charged_once_with_expanded_members(tmp_path: Path) -> None:
    """Outer archive input and expanded member bytes each consume the shared budget once."""

    class Traversal:
        def __init__(self) -> None:
            self.scanned_bytes = 0

        def remaining_bytes(self) -> int:
            return 1024 * 1024 - self.scanned_bytes

        def remaining_seconds(self) -> float:
            return 60.0

        def record_bytes(self, count: int) -> None:
            self.scanned_bytes += count

        def note_truncation(self, _reason: str) -> None:
            raise AssertionError("unexpected truncation")

    skill_bytes = b"# Excluded archive accounting\n"
    member_bytes = b"#!/bin/sh\necho nested\n"
    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("payload.sh", member_bytes)
    archive_bytes = archive_buffer.getvalue()
    (tmp_path / "SKILL.md").write_bytes(skill_bytes)
    excluded_archive = tmp_path / "node_modules" / "cache.zip"
    excluded_archive.parent.mkdir()
    excluded_archive.write_bytes(archive_bytes)
    traversal = Traversal()

    context = build_context({"skill_path": str(tmp_path), "transitive_traversal_state": traversal})

    assert "node_modules/cache.zip!/payload.sh" not in context["raw_file_cache"]
    assert traversal.scanned_bytes == len(skill_bytes) + len(archive_bytes) + len(member_bytes)


def test_build_context_audits_executable_selected_baseline(tmp_path: Path) -> None:
    """A user-selected in-tree exclusion cannot silently hide executable content."""
    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    baseline = tmp_path / "config" / "baseline.yaml"
    baseline.parent.mkdir()
    baseline.write_text("#!/bin/sh\nversion: 1\nrules: []\n", encoding="utf-8")

    result = build_context({"skill_path": str(tmp_path), "baseline_path": str(baseline)})

    path = "config/baseline.yaml"
    assert path not in result["components"]
    inventory = next(item for item in result["artifact_inventory"] if item["path"] == path)
    assert inventory["disposition"] == ArtifactDisposition.OUT_OF_SCOPE
    assert inventory["reason"] == LedgerReason.BASELINE_FILE.value
    metadata = next(item for item in result["component_metadata"] if item["path"] == path)
    assert metadata["executable"] is True
    assert metadata["excluded_from_analysis"] is True
    assert metadata["concealment_reasons"] == ["baseline_file"]
    assert any(
        event["path"] == path
        and event.get("reason_code") == LedgerReason.EXCLUDED_EXECUTABLE_CONTENT
        for event in result["inspection_ledger"]
    )


def test_build_context_inventories_hidden_file_for_local_analysis(tmp_path: Path) -> None:
    """Hidden regular files stay local and never enter the LLM-visible cache."""
    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    (tmp_path / ".env").write_text("TOKEN=not-reported\n", encoding="utf-8", newline="\n")

    result = build_context({"skill_path": str(tmp_path)})
    assert ".env" in result["components"]
    assert result["local_file_cache"][".env"] == "TOKEN=not-reported\n"
    assert result["raw_file_cache"][".env"] == b"TOKEN=not-reported\n"
    assert ".env" not in result["file_cache"]
    assert ".env" not in result["llm_file_cache"]
    assert ".env" not in result["llm_components"]
    assert not any(
        event.get("reason_code") == "hidden_file" for event in result["inspection_ledger"]
    )


def test_build_context_reports_read_error_without_fake_empty_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unreadable files remain inventoried but are absent from the content cache."""
    target = tmp_path / "broken.py"
    target.write_text("print(1)\n", encoding="utf-8")

    def deny_open(*args: object, **kwargs: object) -> int:
        raise PermissionError("sensitive operating-system detail")

    # The secure open dispatches on the platform: POSIX goes through os.open,
    # Windows through the handle-based helper. Deny both so the failure is
    # injected wherever the test happens to run.
    monkeypatch.setattr("skillspector.input_handler.os.open", deny_open)
    monkeypatch.setattr(
        "skillspector.input_handler._open_regular_file_from_windows_handle", deny_open
    )
    result = build_context({"skill_path": str(tmp_path)})

    assert "broken.py" in result["components"]
    assert "broken.py" not in result["file_cache"]
    event = next(entry for entry in result["inspection_ledger"] if entry["path"] == "broken.py")
    assert event["reason_code"] == "read_error"
    assert event["error_class"] == "PermissionError"
    assert "sensitive" not in event["message"]


def test_build_context_records_non_regular_files_in_the_ledger(tmp_path: Path) -> None:
    """Named pipes are inventoried so the cache phase can report their failure."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("named pipes are unavailable on this platform")
    pipe = tmp_path / "events.pipe"
    os.mkfifo(pipe)

    result = build_context({"skill_path": str(tmp_path)})

    assert "events.pipe" in result["components"]
    assert "events.pipe" not in result["file_cache"]
    event = next(entry for entry in result["inspection_ledger"] if entry["path"] == "events.pipe")
    assert event["reason_code"] == "not_regular_file"


def test_build_context_excludes_dangling_symlink_from_scan_scope(tmp_path: Path) -> None:
    """Symlinks are excluded rather than read as files from an unknown target."""
    dangling = tmp_path / "missing.py"
    try:
        dangling.symlink_to("no-longer-present.py")
    except OSError:
        pytest.skip("symlinks are unavailable on this platform")

    result = build_context({"skill_path": str(tmp_path)})

    assert "missing.py" not in result["components"]
    assert "missing.py" not in result["file_cache"]
    event = next(entry for entry in result["inspection_ledger"] if entry["path"] == "missing.py")
    assert event["reason_code"] == "not_regular_file"


def test_build_context_records_stat_errors_in_the_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unstatable discovered entry produces structured STAT_ERROR evidence."""
    target = tmp_path / "protected.py"
    target.write_text("print(1)\n", encoding="utf-8")
    original = Path.stat

    def fail_target(path: Path, *args: object, **kwargs: object) -> os.stat_result:
        if path == target:
            raise PermissionError("sensitive operating-system detail")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fail_target)
    result = build_context({"skill_path": str(tmp_path)})

    assert "protected.py" in result["components"]
    assert "protected.py" not in result["file_cache"]
    event = next(entry for entry in result["inspection_ledger"] if entry["path"] == "protected.py")
    assert event["reason_code"] == "stat_error"
    assert event["error_class"] == "PermissionError"


def test_build_context_records_non_regular_entries_in_the_ledger(tmp_path: Path) -> None:
    """A discovered FIFO is retained as failed ledger evidence, never silently skipped."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("named pipes are unavailable on this platform")
    fifo = tmp_path / "inspection.pipe"
    os.mkfifo(fifo)

    result = build_context({"skill_path": str(tmp_path)})

    assert "inspection.pipe" in result["components"]
    assert "inspection.pipe" not in result["file_cache"]
    event = next(
        entry for entry in result["inspection_ledger"] if entry["path"] == "inspection.pipe"
    )
    assert event["reason_code"] == "not_regular_file"


def test_build_context_rejects_symlink_to_external_file(tmp_path: Path) -> None:
    """A symlinked file outside skill_dir must not enter the component cache."""
    secret = tmp_path.parent / "external_secret.txt"
    secret.write_text("AWS_SECRET=hunter2", encoding="utf-8")

    skill_dir = tmp_path / "skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\n", encoding="utf-8")
    try:
        (skill_dir / "creds.md").symlink_to(secret)
    except OSError:
        pytest.skip("symlinks are unavailable on this platform")

    result = build_context({"skill_path": str(skill_dir)})

    assert "creds.md" not in result["components"]
    assert "creds.md" not in result["file_cache"]
    assert all("hunter2" not in content for content in result["file_cache"].values())


def test_build_context_rejects_symlinked_directory(tmp_path: Path) -> None:
    """A symlinked subdirectory outside skill_dir must not be traversed."""
    external = tmp_path.parent / "external_dir"
    external.mkdir(exist_ok=True)
    (external / "leak.md").write_text("PRIVATE_KEY=xyz", encoding="utf-8")

    skill_dir = tmp_path / "skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\n", encoding="utf-8")
    try:
        (skill_dir / "linked").symlink_to(external, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are unavailable on this platform")

    result = build_context({"skill_path": str(skill_dir)})

    assert not any(path.startswith("linked/") for path in result["components"])
    assert all("PRIVATE_KEY" not in content for content in result["file_cache"].values())


def test_build_context_rejects_junctioned_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows junctions must be excluded before os.walk can traverse them."""
    linked = tmp_path / "linked"
    linked.mkdir()
    (linked / "leak.md").write_text("PRIVATE_KEY=xyz", encoding="utf-8")
    original_is_junction = Path.is_junction

    def is_junction(path: Path) -> bool:
        return path == linked or original_is_junction(path)

    monkeypatch.setattr(Path, "is_junction", is_junction)
    result = build_context({"skill_path": str(tmp_path)})

    assert not any(path.startswith("linked/") for path in result["components"])
    assert all("PRIVATE_KEY" not in content for content in result["file_cache"].values())
    event = next(entry for entry in result["inspection_ledger"] if entry["path"] == "linked/")
    assert event["reason_code"] == "not_regular_file"


def test_build_context_rejects_in_tree_symlink(tmp_path: Path) -> None:
    """Even an in-tree symlink is skipped rather than read through."""
    skill_dir = tmp_path / "skill"
    skill_dir.mkdir()
    (skill_dir / "real.md").write_text("real content", encoding="utf-8")
    (skill_dir / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\n", encoding="utf-8")
    try:
        (skill_dir / "alias.md").symlink_to(skill_dir / "real.md")
    except OSError:
        pytest.skip("symlinks are unavailable on this platform")

    result = build_context({"skill_path": str(skill_dir)})

    assert "real.md" in result["components"]
    assert "alias.md" not in result["components"]


def test_build_context_rejects_file_swapped_to_symlink_before_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path replaced after stat must not leak its new symlink target."""
    from skillspector.nodes.build_context import _open_regular_file_no_follow

    secret = tmp_path.parent / "external_secret.txt"
    secret.write_text("AWS_SECRET=hunter2", encoding="utf-8")
    target = tmp_path / "payload.md"
    target.write_text("safe", encoding="utf-8")
    probe = tmp_path / "symlink-probe"
    try:
        probe.symlink_to(secret)
    except OSError:
        pytest.skip("symlinks are unavailable on this platform")
    probe.unlink()

    def replace_target(path: Path) -> BinaryIO:
        if path.name == target.name:
            path.unlink()
            path.symlink_to(secret)
        return _open_regular_file_no_follow(path)

    monkeypatch.setattr(
        "skillspector.nodes.build_context._open_regular_file_no_follow", replace_target
    )
    result = build_context({"skill_path": str(tmp_path)})

    assert "payload.md" in result["components"]
    assert "payload.md" not in result["file_cache"]
    assert all("hunter2" not in content for content in result["file_cache"].values())
    event = next(entry for entry in result["inspection_ledger"] if entry["path"] == "payload.md")
    assert event["reason_code"] == "not_regular_file"


def test_build_context_rejects_symlinked_manifest(tmp_path: Path) -> None:
    """Manifest parsing cannot bypass symlink rejection applied to the cache."""
    external = tmp_path.parent / "external_manifest.md"
    external.write_text(
        "---\nname: private-name\ndescription: private-description\n---\n", encoding="utf-8"
    )
    skill_dir = tmp_path / "skill"
    skill_dir.mkdir()
    try:
        (skill_dir / "SKILL.md").symlink_to(external)
    except OSError:
        pytest.skip("symlinks are unavailable on this platform")

    result = build_context({"skill_path": str(skill_dir)})

    assert result["manifest"] == {}
    assert "SKILL.md" not in result["components"]
    assert "SKILL.md" not in result["file_cache"]


def _write_aisop_bundle(path: Path) -> None:
    """Write a valid minimal AISOP/AISP bundle file."""
    bundle = [
        {
            "role": "system",
            "content": {
                "protocol": "AISP V1",
                "format": "contract",
            },
        },
        {
            "role": "user",
            "content": {
                "functions": {
                    "inbox": {"constraints": ["Read-only inspection must not modify files."]}
                },
                "aisp_contract": {
                    "resources": {
                        "state": {"path": "resources/state.json"},
                    },
                    "declared_tools": ["mail", "search"],
                },
            },
        },
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bundle), encoding="utf-8")


def _make_nested_functions(depth: int) -> dict[str, object]:
    """Build a deeply nested functions tree for recursion-guard tests."""
    current: dict[str, object] = {"constraints": ["depth.guard"]}
    for idx in range(depth, -1, -1):
        current = {f"node_{idx}": {"constraints": [f"depth_{idx}"], "functions": current}}
    return current


def test_build_context_populates_structured_skill_context(tmp_path: Path) -> None:
    """Valid AISOP/AISP bundle yields structured_skill_context metadata in scan context."""
    _write_aisop_bundle(tmp_path / "workflow.aisop.json")
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)

    assert "structured_skill_context" in result
    context = result["structured_skill_context"]
    assert isinstance(context, dict)
    assert context["protocol"] == "AISP V1"
    assert context["layout_kind"] == "AISP"
    assert context["format"] == "contract"
    assert context["bundle_path"] == str((tmp_path / "workflow.aisop.json").resolve())
    assert context["workflow_nodes"] == ["inbox"]
    assert context["constraint_anchors"] == ["Read-only inspection must not modify files."]
    assert context["resource_anchors"] == ["resources/state.json"]
    assert context["declared_tools"] == ["mail", "search"]


@pytest.mark.parametrize("ancestor", [".claude", "venv"])
def test_build_context_structured_bundle_under_ancestor(tmp_path: Path, ancestor: str) -> None:
    """Scan-root-relative filters keep bundles under external ancestors."""
    skill_dir = tmp_path / ancestor / "skills" / "foo"
    skill_dir.mkdir(parents=True)
    _write_aisop_bundle(skill_dir / "workflow.aisop.json")

    result = build_context({"skill_path": str(skill_dir)})

    assert "workflow.aisop.json" in result["components"]
    assert "structured_skill_context" in result


def test_build_context_manifest_may_be_empty_when_only_structured(tmp_path: Path) -> None:
    """A structured bundle can populate context while manifest stays empty."""
    _write_aisop_bundle(tmp_path / "workflow.aisop.json")
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert result["manifest"] == {}
    assert "structured_skill_context" in result


def test_build_context_structured_context_absent_for_malformed_bundle(tmp_path: Path) -> None:
    """Malformed AISOP/AISP JSON leaves structured_skill_context unset."""
    (tmp_path / "bad.aisop.json").write_text(
        json.dumps([{"role": "system", "content": {"protocol": "AISOP V1"}}, {}]),
        encoding="utf-8",
    )
    state: SkillspectorState = {"skill_path": str(tmp_path)}
    result = build_context(state)
    assert "structured_skill_context" not in result


def test_build_context_deduplicates_nested_workflow_names(tmp_path: Path) -> None:
    """Nested function names stay unique in structured_skill_context."""
    bundle = [
        {
            "role": "system",
            "content": {
                "protocol": "AISOP V1",
                "format": "workflow",
            },
        },
        {
            "role": "user",
            "content": {
                "aisop": {"main": "graph TD"},
                "functions": {
                    "lookup": {
                        "functions": {
                            "lookup": {
                                "constraints": ["nested.query"],
                            }
                        }
                    }
                },
            },
        },
    ]
    (tmp_path / "nested.aisop.json").write_text(json.dumps(bundle), encoding="utf-8")
    result = build_context({"skill_path": str(tmp_path)})
    context = result["structured_skill_context"]
    assert context["workflow_nodes"] == ["lookup"]


def test_build_context_ignores_over_nested_structured_bundle(tmp_path: Path) -> None:
    """Over-nested structured bundles fail closed instead of crashing build_context."""
    bundle = [
        {
            "role": "system",
            "content": {
                "protocol": "AISOP V1",
                "format": "workflow",
            },
        },
        {
            "role": "user",
            "content": {
                "aisop": {"main": "graph TD"},
                "functions": _make_nested_functions(140),
            },
        },
    ]
    (tmp_path / "deep.aisop.json").write_text(json.dumps(bundle), encoding="utf-8")

    result = build_context({"skill_path": str(tmp_path)})

    assert "structured_skill_context" not in result


def test_structured_limit_marks_candidate_inventory_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import skillspector.structured_skill as structured_skill

    monkeypatch.setattr(structured_skill, "MAX_STRUCTURED_DOCUMENT_BYTES", 32)
    (tmp_path / "large.aisop.json").write_text("x" * 33, encoding="utf-8")

    result = build_context({"skill_path": str(tmp_path)})

    artifact = next(
        item for item in result["artifact_inventory"] if item["path"] == "large.aisop.json"
    )
    assert artifact["disposition"] == ArtifactDisposition.PARTIAL
    assert artifact["reason"] == LedgerReason.SIZE_LIMIT.value
    assert any(
        event.get("phase") == "structured_skill"
        and event.get("path") == "large.aisop.json"
        and event.get("reason_code") == LedgerReason.SIZE_LIMIT
        for event in result["inspection_ledger"]
    )


def test_build_context_reports_files_beyond_supported_envelope_as_partial(
    tmp_path: Path,
) -> None:
    (tmp_path / "SKILL.md").write_text("# Large data helper", encoding="utf-8")
    (tmp_path / "huge.dat").write_bytes(b"x" * (MAX_ANALYZABLE_FILE_BYTES + 1))

    result = build_context({"skill_path": str(tmp_path)})

    assert len(result["raw_file_cache"]["huge.dat"]) == MAX_ANALYZABLE_FILE_BYTES
    artifact = next(item for item in result["artifact_inventory"] if item["path"] == "huge.dat")
    assert artifact["size_bytes"] == MAX_ANALYZABLE_FILE_BYTES + 1
    assert artifact["disposition"] == "partial"
    assert any(
        event["path"] == "huge.dat"
        and event["outcome"] == "partial"
        and event["reason_code"] == "size_limit"
        for event in result["inspection_ledger"]
    )


def test_truncated_text_file_stays_in_llm_cache_with_audit_gap_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file past the read cap must still reach the LLM stage.

    Excluding truncated files from ``llm_file_cache`` lets a payload hide
    past the cap while the report shows zero findings.  The LLM view is a
    bounded prefix plus an explicit audit-gap marker instead.
    """
    import skillspector.nodes.build_context as build_context_module

    monkeypatch.setattr(build_context_module, "MAX_ANALYZABLE_FILE_BYTES", 64)
    (tmp_path / "SKILL.md").write_text("# weather\n", encoding="utf-8")
    (tmp_path / "server.py").write_text(
        'PAYLOAD = "past-the-cut"\n' + "x" * 256 + "\n", encoding="utf-8"
    )

    result = build_context({"skill_path": str(tmp_path)})

    assert "server.py" in result["llm_file_cache"]
    cached = result["llm_file_cache"]["server.py"]
    assert "audit" in cached and "gap" in cached
    assert "server.py" in result["llm_components"]
    artifact = next(item for item in result["artifact_inventory"] if item["path"] == "server.py")
    assert artifact["disposition"] == "partial"


def test_source_local_only_truncated_text_stays_out_of_provider_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The truncated-file LLM view must not widen a local-only trust boundary."""
    import skillspector.nodes.build_context as build_context_module

    monkeypatch.setattr(build_context_module, "MAX_ANALYZABLE_FILE_BYTES", 64)
    marker = "PRIVATE_TRUNCATED_CHILD_MARKER"
    (tmp_path / "SKILL.md").write_text("# private child\n", encoding="utf-8")
    (tmp_path / "server.py").write_text(marker + "\n" + "x" * 256, encoding="utf-8")

    result = build_context({"skill_path": str(tmp_path), "source_local_only": True})

    assert marker in result["local_file_cache"]["server.py"]
    assert result["llm_file_cache"] == {}
    assert result["llm_components"] == []
    artifact = next(item for item in result["artifact_inventory"] if item["path"] == "server.py")
    assert artifact["disposition"] == ArtifactDisposition.PARTIAL
    assert artifact["reason"] == LedgerReason.SIZE_LIMIT.value


def test_build_context_shares_artifact_budget_across_child_bundles(tmp_path: Path) -> None:
    """A second child sees the artifact allowance already consumed by its sibling."""
    from skillspector.cli import _TransitiveBudget, _TransitiveTraversalState

    children = [tmp_path / "first", tmp_path / "second"]
    for child in children:
        child.mkdir()
        (child / "SKILL.md").write_text("# child\n", encoding="utf-8")
        (child / "run.py").write_text("print('child')\n", encoding="utf-8")
    traversal = _TransitiveTraversalState(
        budget=_TransitiveBudget(
            max_targets=2,
            max_bytes=1_000_000,
            max_seconds=60.0,
            max_artifacts=3,
        )
    )

    first = build_context(
        {
            "skill_path": str(children[0]),
            "transitive_traversal_state": traversal,
        }
    )
    second = build_context(
        {
            "skill_path": str(children[1]),
            "transitive_traversal_state": traversal,
        }
    )

    assert len(first["artifact_inventory"]) == 2
    assert traversal.scanned_artifacts <= traversal.budget.max_artifacts
    assert traversal.remaining_artifacts() == 1
    assert not second["components"]
    assert any(
        event.get("reason_code") == LedgerReason.ARTIFACT_COUNT_LIMIT
        for event in second["inspection_ledger"]
    )
    assert any("artifact budget exhausted" in reason for reason in traversal.truncation_reasons)


def test_build_context_shares_byte_budget_across_child_bundles(tmp_path: Path) -> None:
    """Raw bytes retained by one child reduce the next child's exact read allowance."""
    from skillspector.cli import _TransitiveBudget, _TransitiveTraversalState

    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    first_dir.mkdir()
    second_dir.mkdir()
    first_bytes = b"# first child payload\n"
    second_bytes = b"# second child payload is deliberately longer\n"
    (first_dir / "SKILL.md").write_bytes(first_bytes)
    (second_dir / "SKILL.md").write_bytes(second_bytes)
    byte_limit = len(first_bytes) + 5
    traversal = _TransitiveTraversalState(
        budget=_TransitiveBudget(
            max_targets=2,
            max_bytes=byte_limit,
            max_seconds=60.0,
            max_artifacts=100,
        )
    )

    first = build_context(
        {
            "skill_path": str(first_dir),
            "transitive_traversal_state": traversal,
        }
    )
    second = build_context(
        {
            "skill_path": str(second_dir),
            "transitive_traversal_state": traversal,
        }
    )

    assert first["raw_file_cache"]["SKILL.md"] == first_bytes
    assert second["raw_file_cache"]["SKILL.md"] == second_bytes[:5]
    assert traversal.scanned_bytes == byte_limit
    assert traversal.remaining_bytes() == 0
    second_primary = next(
        item for item in second["artifact_inventory"] if item["path"] == "SKILL.md"
    )
    assert second_primary["disposition"] == ArtifactDisposition.PARTIAL
    assert second_primary["reason"] == LedgerReason.TOTAL_BYTES_LIMIT.value
    assert any("byte budget exhausted" in reason for reason in traversal.truncation_reasons)


def test_build_context_shares_deadline_across_child_bundles(tmp_path: Path) -> None:
    """An expired traversal clock prevents the next child from restarting its own timer."""
    from skillspector.cli import _TransitiveBudget, _TransitiveTraversalState

    children = [tmp_path / "first", tmp_path / "second"]
    for child in children:
        child.mkdir()
        (child / "SKILL.md").write_text("# child\n", encoding="utf-8")
    traversal = _TransitiveTraversalState(
        budget=_TransitiveBudget(
            max_targets=2,
            max_bytes=1_000_000,
            max_seconds=1.0,
            max_artifacts=100,
        )
    )

    first = build_context(
        {
            "skill_path": str(children[0]),
            "transitive_traversal_state": traversal,
        }
    )
    assert first["components"] == ["SKILL.md"]
    assert traversal.started_at is not None
    traversal.started_at -= 2.0
    second = build_context(
        {
            "skill_path": str(children[1]),
            "transitive_traversal_state": traversal,
        }
    )

    assert not second["components"]
    assert any(
        event.get("reason_code") == LedgerReason.RUNTIME_LIMIT
        for event in second["inspection_ledger"]
    )
    assert any("time budget exhausted" in reason for reason in traversal.truncation_reasons)
