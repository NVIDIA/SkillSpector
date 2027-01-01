# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A directory separator in a quoted Markdown example cannot escape its closing tick."""

import pytest

from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner

_GUIDE = "\n\n> The `flag` is set.\n\n" + "A long observation about the reader - " * 160
_NETWORK = r"> **Network path:** `\\build-host\shared\images\` (archive)"


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize(
    "example",
    [
        _NETWORK,
        r"> **Path:** `C:\data\images\`",
        r"> A reader can inspect the `images\` listing above.",
    ],
)
def test_literal_directory_preserves_the_next_markdown_span(example, newline):
    source = (example + _GUIDE).replace("\n", newline)
    projected = tm._markdown_shell_text(source, lambda: None)
    assert projected == source.replace("`", " ")
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["guide.md"], "file_cache": {"guide.md": source}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.COMPLETED
    assert not result["findings"]


@pytest.mark.parametrize(
    "example",
    [
        r"> **Path:** `$ROOT\data\`",
        r"> **Path:** `$(cat source)\`",
        r"> **Path:** `images\` && run",
        "> **Path:** `images\\",
        r"> Run `images\` now.",
        r"> **Path:** `images\`" + (" " * 128) + "&& run",
        r"> **Path:** `" + "a" * 512 + "\\`",
        'bash -c "\n' + _NETWORK + '\n"',
        "```sh\n" + _NETWORK + "\n```",
    ],
)
def test_directory_requires_a_complete_native_display_context(example):
    assert "`" in tm._markdown_shell_text(example, lambda: None)


def test_later_executable_examples_still_get_checked():
    prefix = _NETWORK + "\n\n"
    dynamic = prefix + '```sh\neval "$CMD"\n```\n'
    diagnostic = tm.bounded_parse_diagnostic(dynamic, lambda: None, file_type="markdown")
    assert diagnostic is not None and diagnostic.start >= len(prefix)
    destructive = prefix + "```sh\nsudo rm -rf /\n```\n"
    assert any(f.rule_id == "TM1" for f in tm.analyze(destructive, "guide.md", "markdown"))
