# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Examples of punctuation in prose must keep executable examples visible."""

import pytest

from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner

_LIST = "- Code blocks (inside ``` fences)\n"
_SENTENCE = "A renderer handles fenced ``` blocks, inline `code`, and lists.\n"
_TABLE = (
    "| Syntax | First | Second |\n"
    "|---|---|---|\n"
    "| Inline code | `` `code` `` | (same) |\n"
    "| Code block | ` ```block``` ` | (same) |\n"
)
_EXAMPLES = [_LIST, _SENTENCE, _TABLE]


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("example", _EXAMPLES)
def test_markdown_syntax_examples_preserve_coverage(example, newline):
    content = (example + "\n" + "Details from the user-guide document.\n" * 150).replace(
        "\n", newline
    )
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["guide.md"], "file_cache": {"guide.md": content}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.COMPLETED
    assert not result["findings"]


@pytest.mark.parametrize(
    "example",
    [
        _TABLE.replace("`code`", "`run`"),
        _TABLE.replace("block```", "task```"),
        _TABLE.replace("(same)", "(other)"),
    ],
)
def test_unproved_examples_stay_partial(example):
    assert tm.bounded_parse_diagnostic(example, lambda: None, file_type="markdown") is not None


@pytest.mark.parametrize("example", _EXAMPLES)
def test_syntax_examples_do_not_claim_following_shell_commands(example):
    prefix = example + "\n"
    dynamic = prefix + '```sh\neval "$CMD"\n```\n'
    diagnostic = tm.bounded_parse_diagnostic(dynamic, lambda: None, file_type="markdown")
    assert diagnostic is not None and diagnostic.start >= len(prefix)
    dangerous = prefix + "```sh\nsudo rm -rf /\n```\n"
    assert any(f.rule_id == "TM1" for f in tm.analyze(dangerous, "guide.md", "markdown"))


@pytest.mark.parametrize("example", [_LIST, _TABLE, _SENTENCE])
def test_previous_shell_word_retains_markers(example):
    source = 'bash -c "\n' + example + '"\n'
    assert "```" in tm._markdown_shell_text(source, lambda: None)
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is not None


def test_fence_description_inside_inline_code_is_not_independent():
    source = "Start ````literal\n" + _SENTENCE + "end````\n"
    assert "```" in tm._markdown_shell_text(source, lambda: None)
