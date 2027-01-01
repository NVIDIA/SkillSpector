# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A possessive after a closed CLI example cannot open a multiline shell operand."""

import pytest

from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner

_GUIDE = (
    'After creating a report, read the result using `report-tool show --file "$INPUT"`. '
    "Verify each record's identifier in the output."
)
_NEXT = "\n\nRead the user-reference/foo section in the guide.\n"


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("long_line", [False, True])
def test_possessive_after_a_documented_option_is_prose(newline, long_line):
    guide = _GUIDE
    if long_line:
        guide = guide.replace('"`.', '" --output "$DEST"`.') + " More details in the guide." * 20
        assert len(guide) > 512
    content = (guide + _NEXT).replace("\n", newline)
    projected = tm._markdown_shell_text(content, lambda: None, word_apostrophes=True)
    assert projected == content.replace("`", " ").replace("'", " ")
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["guide.md"], "file_cache": {"guide.md": content}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.COMPLETED
    assert not result["findings"]


@pytest.mark.parametrize(
    "source",
    [
        _GUIDE.replace("report-tool show", name)
        for name in ("$COMMAND", "$(pick)", "exec", "bash", "eval", "rm", "env rm", "tool | run")
    ]
    + [
        _GUIDE.replace("$INPUT", "$(cat input)"),
        _GUIDE.replace('"$INPUT"', "$INPUT"),
        _GUIDE.replace('"`.', '"'),
        _GUIDE.replace("After", "$CMD After"),
        _GUIDE + "\ncontinued' -rf /",
        _GUIDE + "\n" + "padding\n" * 1600 + "continued' -rf /",
        'bash -c "\n\n' + _GUIDE + '\n"',
        "```bash\n" + _GUIDE + "\n```",
        "echo \\\n" + _GUIDE,
    ],
)
def test_ambiguous_commands_retain_the_apostrophe(source):
    content = source + _NEXT
    projected = tm._markdown_shell_text(content, lambda: None, word_apostrophes=True)
    assert projected[content.index("record's") + len("record")] == "'"


def test_later_examples_can_still_be_partial_or_report_a_finding():
    prefix = _GUIDE + _NEXT + "\n"
    dynamic = prefix + '```bash\neval "$CMD"\n```\n'
    result = tm.bounded_parse_diagnostic(dynamic, lambda: None, file_type="markdown")
    assert result is not None and result.start >= len(prefix)
    destructive = prefix + "```sh\nrm -rf /\n```\n"
    assert any(f.rule_id == "TM1" for f in tm.analyze(destructive, "guide.md", "markdown"))
