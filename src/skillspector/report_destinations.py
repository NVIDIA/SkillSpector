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

"""Stage-local report/input collision checks; parsing and writing remain separate."""

from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from functools import partial
from pathlib import Path
from stat import S_ISDIR

from skillspector.input_handler import _normalize_root_owned_alias
from skillspector.multi_skill import MultiSkillDetectionResult, is_skill_input_alias


def _existing_report_destinations(
    output: Path | None,
    *,
    normalize: Callable[[Path], Path] | None = None,
) -> tuple[Path, ...]:
    # The writer collapses lexical aliases (including missing/..). Retain the
    # original-path check too: a symlink followed by .. can name a different file.
    if output is None:
        return ()
    normalize_path = normalize or _normalize_root_owned_alias
    return tuple(
        candidate
        for candidate in dict.fromkeys((output, normalize_path(output)))
        if candidate.exists()
    )


def _validate_report_destination(
    input_path: Path,
    output: Path | None,
    *,
    include_helpers: bool = False,
    alias_check: Callable[[Path, Path], bool] | None = None,
    existing_destinations: Callable[[Path | None], tuple[Path, ...]] | None = None,
) -> None:
    """Reject reports that would overwrite an input, including path aliases."""
    if output is None:
        return
    # Only existing directories are rejected here. Other non-regular paths and
    # symlinks remain visible to the writer's more specific no-follow checks.
    try:
        mode = os.lstat(output).st_mode
    except FileNotFoundError:
        pass
    else:
        if S_ISDIR(mode):
            raise ValueError(
                f"--output points to a non-regular path {str(output)!r}. "
                "Choose a regular file path for the report."
            )
    existing = existing_destinations or _existing_report_destinations
    check_alias = alias_check or partial(is_skill_input_alias, include_helpers=include_helpers)
    for candidate in existing(output):
        aliases_input = (
            check_alias(input_path, candidate)
            if input_path.is_dir()
            else input_path.is_file() and candidate.samefile(input_path)
        )
        if aliases_input:
            raise ValueError("--output points to the input file. Choose a different output path.")


def _validate_additional_report(
    input_path: Path,
    output: Path,
    *,
    validate_destination: Callable[[Path, Path | None], None] | None = None,
) -> None:
    validate = validate_destination or partial(_validate_report_destination, include_helpers=True)
    validate(input_path, output)
    if (
        input_path.is_dir()
        and output.exists()
        and output.resolve().is_relative_to(input_path.resolve())
    ):
        raise ValueError("--report must not overwrite an existing file in the scan input.")


def _validate_report_destinations(
    input_path: Path | None,
    output: Path | None,
    reports: Sequence[tuple[object, Path]],
    *,
    additional_directory_rule: bool = True,
    validate_destination: Callable[[Path, Path | None], None] | None = None,
    validate_additional: Callable[[Path, Path], None] | None = None,
) -> None:
    """Validate one stage's input against the primary and then additional paths.

    Pass a local scan input for the normal additional-report directory rule, or
    a baseline with that rule disabled. ``None`` skips this stage entirely, as
    for a remote input: callers must still check an explicit local baseline in
    its own earlier stage. Paths must already be normalized by the CLI/parser;
    this function neither parses declarations nor changes paths for the writer.
    """
    if input_path is None:
        return
    validate = validate_destination or partial(
        _validate_report_destination, include_helpers=additional_directory_rule
    )
    validate_extra = validate_additional or _validate_additional_report
    validate(input_path, output)
    for _, destination in reports:
        if additional_directory_rule:
            validate_extra(input_path, destination)
        else:
            validate(input_path, destination)


def _validate_recursive_report_destinations(
    detection: MultiSkillDetectionResult,
    output: Path | None,
    reports: Sequence[tuple[object, Path]] | None,
    *,
    validate_destinations: Callable[[Path, Path | None, Sequence[tuple[object, Path]]], None]
    | None = None,
    existing_destinations: Callable[[Path | None], tuple[Path, ...]] | None = None,
) -> None:
    """Check every discovered child before the incomplete-discovery fallback."""
    additional_reports = reports or ()
    # Include all discovered children, even those a later scan budget may omit.
    validate = validate_destinations or _validate_report_destinations
    existing = existing_destinations or _existing_report_destinations
    for skill in detection.skills:
        validate(skill.path, output, additional_reports)
    if not detection.complete and any(
        existing(destination) for destination in (output, *(path for _, path in additional_reports))
    ):
        raise ValueError(
            "Cannot verify --output is separate from skill inputs. Choose a new output path."
        )
