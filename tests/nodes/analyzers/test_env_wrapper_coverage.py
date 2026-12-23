# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Coverage of shell functions that forward arguments to env."""

from pathlib import Path

import pytest

from skillspector import bash_syntax
from skillspector.cli import FormatChoice, _scan_state
from skillspector.inspection_ledger import LedgerOutcome, ParserCheck
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.build_context import build_context
from skillspector.nodes.resolve_input import resolve_input

WRAPPER = """#!/usr/bin/env bash
run_example() {
  env -i PATH="$PATH" "$@" bash ./print-label.sh
}
"""


def scan_sources(tmp_path: Path, files: dict[str, str]) -> dict:
    for name, source in files.items():
        (tmp_path / name).write_text(source, encoding="utf-8")
    state = _scan_state(str(tmp_path), FormatChoice.json, no_llm=True)
    state.update(resolve_input(state))
    state.update(build_context(state))
    return {event["path"]: event for event in tm.node(state)["inspection_ledger"]}


def test_env_wrapper_with_literal_calls_is_fully_inspected(tmp_path: Path) -> None:
    source = WRAPPER + "run_example\nrun_example LABEL=sample\n"

    event = scan_sources(tmp_path, {"run.sh": source})["run.sh"]
    assert event["outcome"] is LedgerOutcome.COMPLETED


def test_env_wrapper_without_path_assignment_accepts_empty_calls(tmp_path: Path) -> None:
    source = WRAPPER.replace('PATH="$PATH" ', "") + "run_example\nrun_example\n"

    event = scan_sources(tmp_path, {"run.sh": source})["run.sh"]

    assert event["outcome"] is LedgerOutcome.COMPLETED


def test_env_wrapper_with_shebang_options_remains_partial(tmp_path: Path) -> None:
    source = WRAPPER.replace("#!/usr/bin/env bash", "#!/bin/bash -x") + "run_example\n"

    event = scan_sources(tmp_path, {"run.sh": source})["run.sh"]

    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["parser_diagnostic"]["check"] is ParserCheck.COMMAND_IDENTITY


@pytest.mark.parametrize(
    "call",
    [
        'run_example "$@"\n',
        'run_example "LABEL=$label"\n',
        "run_example --help\n",
        "run_example BASH_ENV=helper.sh\n",
    ],
)
def test_env_wrapper_with_unknown_arguments_reports_partial_inspection(
    tmp_path: Path, call: str
) -> None:
    event = scan_sources(tmp_path, {"run.sh": WRAPPER + call})["run.sh"]
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["parser_diagnostic"]["check"] is ParserCheck.COMMAND_IDENTITY


def test_env_wrapper_with_other_possible_callers_remains_partial(tmp_path: Path) -> None:
    source = WRAPPER + "run_example LABEL=sample\n"
    ledger = scan_sources(
        tmp_path, {"run.sh": source, "caller.sh": 'source ./run.sh\nrun_example "$@"\n'}
    )
    assert ledger["run.sh"]["outcome"] is LedgerOutcome.PARTIAL


def test_env_wrapper_without_source_inventory_remains_partial() -> None:
    diagnostic = tm.bounded_parse_diagnostic(
        WRAPPER + "run_example LABEL=sample\n", lambda: None, file_type="shell"
    )
    assert diagnostic is not None and diagnostic.check is ParserCheck.COMMAND_IDENTITY


MANIFEST = """---
name: sample-label
description: Print a sample label.
---

Run `bash run.sh` to print the sample label.
"""
OUTPUT = """#!/usr/bin/env bash
printf '%s\\n' "${LABEL:-default}"
"""


def test_env_wrapper_with_output_only_companion_is_fully_inspected(tmp_path: Path) -> None:
    ledger = scan_sources(
        tmp_path,
        {
            "SKILL.md": MANIFEST,
            "run.sh": WRAPPER + "run_example\nrun_example LABEL=sample\n",
            "print-label.sh": OUTPUT,
        },
    )
    assert len(ledger) == 3
    assert all(event["outcome"] is LedgerOutcome.COMPLETED for event in ledger.values())


@pytest.mark.parametrize(
    ("manifest", "companion", "filename"),
    [
        (MANIFEST, OUTPUT + "source ./run.sh\n", "print-label.sh"),
        (MANIFEST + "Run `source run.sh`.\n", OUTPUT, "print-label.sh"),
        (MANIFEST, OUTPUT, "different.sh"),
    ],
)
def test_unknown_bundle_callers_keep_the_warning(
    tmp_path: Path, manifest: str, companion: str, filename: str
) -> None:
    ledger = scan_sources(
        tmp_path,
        {
            "SKILL.md": manifest,
            "run.sh": WRAPPER + "run_example LABEL=sample\n",
            filename: companion,
        },
    )
    assert ledger["run.sh"]["outcome"] is LedgerOutcome.PARTIAL


def test_unavailable_shell_parse_keeps_the_env_coverage_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def parser_unavailable(*_args: object) -> None:
        raise ValueError("parse deadline")

    monkeypatch.setattr(bash_syntax, "_tree", parser_unavailable)
    start = WRAPPER.index('"$@"')
    source = WRAPPER + "run_example LABEL=sample\n"
    assert bash_syntax.literal_env_wrapper_calls(source, start, start + 4, lambda: None) is None
