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

"""Resolve-input node: normalizes input_path or skill_path to a local directory (skill_path).

Runs as the first graph node. When input_path is a URL, zip, or single file,
resolves to a temp directory and sets temp_dir_for_cleanup so the caller (CLI/API)
can clean up after the graph completes.
"""

from __future__ import annotations

from pathlib import Path

from skillspector.input_handler import (
    InputHandler,
    TransitiveIngestTruncatedError,
    selected_source_identity_for_input,
    validate_local_input_path,
)
from skillspector.input_origin import input_origin
from skillspector.logging_config import get_logger
from skillspector.state import (
    SkillspectorState,
    ensure_workflow_resource_budget,
)
from skillspector.suppression import discover_baseline, load_baseline

logger = get_logger(__name__)


def resolve_input(state: SkillspectorState) -> dict[str, object]:
    """
    Resolve input to a scannable directory.

    - If state has non-empty input_path: resolve it (Git URL, file URL, zip, file, or directory)
      and set skill_path. If resolution created a temp dir, set temp_dir_for_cleanup.
    - Else if state has skill_path: normalize to absolute path and set skill_path.
    - Else: set skill_path to None (build_context will raise a user-facing error).
    """
    input_path = state.get("input_path")
    skill_path = state.get("skill_path")
    # The graph-wide clock starts before network, clone, archive, or local-path
    # materialization. Build-context and every downstream analyzer reuse this
    # exact object instead of restarting their own aggregate allowance.
    workflow_budget = ensure_workflow_resource_budget(state)

    if input_path and isinstance(input_path, str):
        handler = InputHandler(
            transitive_budget=workflow_budget,
            allow_git_credentials=state.get("allow_git_credentials", True),
        )
        try:
            resolved, source_type = handler.resolve(input_path)
            temp_dir = handler.temp_dir_for_cleanup()
            update: dict[str, object] = {
                "skill_path": str(resolved),
                "shipped_git_links": handler.git_links,
                "input_origin": input_origin(input_path, source_type),
                "primary_file_path": handler.primary_file_path,
                "primary_file_parent_path": handler.primary_file_parent_path,
                "selected_source_identity": selected_source_identity_for_input(
                    input_path,
                    source_type=source_type,
                    resolved_path=resolved,
                    temp_dir=temp_dir,
                ),
                "workflow_resource_budget": workflow_budget,
            }
            if temp_dir is not None:
                update["temp_dir_for_cleanup"] = str(temp_dir)
            else:
                update["temp_dir_for_cleanup"] = None
            if (
                source_type == "zip"
                and state.get("use_shipped_baseline")
                and state.get("baseline") is None
                and not state.get("baseline_path")
            ):
                shipped = discover_baseline(resolved)
                if shipped is not None:
                    update["baseline"] = load_baseline(shipped)
                    update["baseline_path"] = str(shipped)
            return update
        except TransitiveIngestTruncatedError as exc:
            # The graph has no directory to scan. Propagate a typed, sanitized
            # signal instead of fabricating an empty directory (which would be
            # indistinguishable from a successfully inspected empty input).
            handler.cleanup()
            logger.warning(
                "Transitive input ingest truncated: %s/%s",
                exc.truncation.source_type,
                exc.truncation.code,
            )
            raise
        except BaseException:
            # The graph fails before returning temp_dir_for_cleanup, so no caller
            # can remove a partial download or extraction directory afterwards.
            # BaseException, not Exception: an interrupt or a cancellation that
            # lands after the temp directory was allocated must clean up too.
            handler.cleanup()
            raise

    if skill_path and isinstance(skill_path, str):
        try:
            resolved = validate_local_input_path(Path(skill_path))
            return {
                "skill_path": str(resolved),
                "shipped_git_links": None,
                "input_origin": input_origin(skill_path, "directory"),
                "primary_file_path": None,
                "selected_source_identity": resolved.name or None,
                "temp_dir_for_cleanup": None,
                "workflow_resource_budget": workflow_budget,
            }
        except (OSError, RuntimeError) as e:
            logger.warning("Could not resolve skill_path: %s", e)
            return {
                "skill_path": None,
                "shipped_git_links": None,
                "input_origin": None,
                "primary_file_path": None,
                "selected_source_identity": None,
                "temp_dir_for_cleanup": None,
                "workflow_resource_budget": workflow_budget,
            }

    return {
        "skill_path": None,
        "shipped_git_links": None,
        "input_origin": None,
        "primary_file_path": None,
        "selected_source_identity": None,
        "temp_dir_for_cleanup": None,
        "workflow_resource_budget": workflow_budget,
    }
