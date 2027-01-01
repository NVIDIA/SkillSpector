# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""An exec after a tool selection must account for every reachable argv."""

import pytest

from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner

_GUIDE = """#!/usr/bin/env bash
# café
set -euo pipefail
if command -v writer >/dev/null 2>&1; then
    LAUNCH=(writer)
elif command -v runner >/dev/null 2>&1; then
    if [ -n "${VERSION:-}" ]; then
        SPEC="writer==${VERSION}"
    else
        SPEC="writer"
    fi
    LAUNCH=(
       runner --from "${SPEC}" writer
    )
else
    echo "No tool found" >&2
    exit 1
fi
exec "${LAUNCH[@]}" render "$@"
"""


@pytest.mark.parametrize(
    "source", [_GUIDE, _GUIDE.replace('echo "No tool found" >&2\n    exit 1', "LAUNCH=(fallback)")]
)
def test_all_command_choices_are_static(source):
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["tool.sh"], "file_cache": {"tool.sh": source}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.COMPLETED
    assert not result["findings"]


@pytest.mark.parametrize(
    "old,new",
    [
        ("LAUNCH=(writer)", "LAUNCH=($DYNAMIC)"),
        ("LAUNCH=(writer)", 'LAUNCH=(bash -c "$CMD")'),
        ("LAUNCH=(writer)", "LAUNCH=(rm -rf /)"),
        ("LAUNCH=(writer)", "LAUNCH=()"),
        ("LAUNCH=(writer)", "LAUNCH+=(writer)"),
        ("LAUNCH=(writer)", "LAUNCH=(writer) &"),
        ("LAUNCH=(writer)", "LAUNCH=(writer) && other"),
        ("LAUNCH=(writer)", "OTHER=(writer)"),
        ("LAUNCH=(writer)", "LAUNCH=(writer); LAUNCH[0]=$NEW"),
        ("LAUNCH=(writer)", "LAUNCH=(writer)\n    trap job EXIT"),
        ("runner --from", "exec --from"),
        ("runner --from", "python3.12 --from"),
        ("runner --from", "runner $(build) --from"),
        ("exit 1", "echo failed"),
        ("exit 1", "exit 1 &"),
        ("exit 1", 'exit "$STATUS"'),
        ("set -euo pipefail", "declare -n LAUNCH=VALUE"),
        ("set -euo pipefail", 'alias writer="sh"'),
        ("set -euo pipefail", "source config"),
        ("set -euo pipefail", 'writer() { eval "$@"; }'),
        ("fi\nexec", "fi &\nexec"),
        ("fi\nexec", 'fi\nLAUNCH[0]="$NEXT"\nexec'),
        ("fi\nexec", "fi\nexport LAUNCH\nexec"),
        ('"${LAUNCH[@]}"', "${LAUNCH[@]}"),
        ('"${LAUNCH[@]}"', '"${LAUNCH[*]}"'),
        ('"${LAUNCH[@]}"', '"${LAUNCH[@]}suffix"'),
    ],
)
def test_unproven_branch_does_not_grant_completion(old, new):
    source = _GUIDE.replace(old, new)
    assert old in _GUIDE
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is not None


def test_partial_context_is_not_resolved():
    assert (
        tm.bounded_parse_diagnostic(_GUIDE, lambda: None, file_type="shell", complete_context=False)
        is not None
    )


@pytest.mark.parametrize("prefix", ["if true; then LAUNCH=(unknown); fi\n", "# documentation\n"])
def test_failure_in_another_branch_still_prevents_completion(prefix):
    source = _GUIDE.replace("if command -v writer", prefix + "if command -v writer")
    source = source.replace("runner --from", "sudo --from")
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is not None


def test_unrelated_finding_survives_selection():
    source = _GUIDE.replace("set -euo pipefail", "rm -rf /")
    assert any(i.rule_id == "TM1" for i in tm.analyze(source, "tool.sh", "shell"))
