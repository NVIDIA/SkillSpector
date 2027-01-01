# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Data arguments of a native shell logger and a field selector."""

import pytest

from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner

_SCRIPT = r"""#!/usr/bin/env bash
# report café
set -euo pipefail
START='\033[0;34m'; RESET='\033[0m'
note() { printf "${START}[LOG]${RESET} %s\n" "$*"; }
report() {
  note "  $(printf '%-12s' "$item")  status=$status"
}
report
"""
_FIELDS = """first=$(echo "$line" | cut -d' ' -f1)
second=$(echo "$line" | cut -d' ' -f2)
"""


@pytest.mark.parametrize(
    "body",
    [
        _SCRIPT,
        _SCRIPT + _FIELDS,
        _SCRIPT.replace("%-12s", "%8s"),
        _SCRIPT.replace("${START}[LOG]${RESET}", "[LOG]"),
    ],
)
def test_plain_display_is_fully_inspected(body):
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["demo.sh"], "file_cache": {"demo.sh": body}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.COMPLETED
    assert not result["findings"]


@pytest.mark.parametrize(
    "old,new",
    [
        ("%-12s", "%*s"),
        ("%-12s", "%999999s"),
        ("%-12s", "%n"),
        ("%-12s", "%-12d"),
        ("$item", "$(pick)"),
        ("$item", "$item $more"),
        ('"$item"', "$item"),
        ("note()", "other()"),
        ('"$*"', '"$*"; eval "$*"'),
        ('note "', 'eval "'),
        ('  status=$status"', '  status=$status" | sh'),
        ("\nreport\n", "\nreport | sh\n"),
        ("\nreport\n", "\noutput=$(report)\n"),
        ("\nreport\n", "\nreport > out\n"),
        ("}\nreport\n", "} > out\nreport\n"),
        ("report() {", "source settings\nreport() {"),
        ("report() {", 'note() { eval "$1"; }\nreport() {'),
        ("report() {", "START=$UNKNOWN\nreport() {"),
        ("report() {", "printf() { do_it; }\nreport() {"),
        ("report() {", "alias note=eval\nreport() {"),
    ],
)
def test_uncertain_display_remains_partial(old, new):
    assert old in _SCRIPT
    assert (
        tm.bounded_parse_diagnostic(_SCRIPT.replace(old, new), lambda: None, file_type="shell")
        is not None
    )


def test_unrelated_command_retains_location():
    source = _SCRIPT + _FIELDS + 'exec "$DYNAMIC"\n'
    issue = tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell")
    assert issue and source[issue.start : issue.end] == '"$DYNAMIC"'
    assert any(
        f.rule_id == "TM1" for f in tm.analyze(_SCRIPT + _FIELDS + "rm -rf /\n", "demo.sh", "shell")
    )


@pytest.mark.parametrize(
    "before", ["read -r START", "declare -n other=START", "trap refresh DEBUG", "unset -f note"]
)
def test_dynamic_bindings_keep_the_original_diagnostic(before):
    source = _SCRIPT.replace("report() {", before + "\nreport() {")
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is not None


def test_only_the_native_cut_delimiter_is_a_closer():
    from skillspector.bash_syntax import bash_syntax

    source = "#!/bin/bash\n# é\n" + _FIELDS + "value=$(echo text | odd -d' ' -f2)\n"
    syntax = bash_syntax(source, lambda: None)
    assert syntax and syntax.delimiter_closers == {
        source.index("-d' '") + 4,
        source.index("-d' '", source.index("second=")) + 4,
    }
