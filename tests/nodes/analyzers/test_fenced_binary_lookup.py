# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Require every fenced search alternative to agree with a literal fallback."""

import pytest

from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner

_GUIDE = """# Install café
```bash
for bin in /opt/local/bin/writer /usr/bin/writer "$HOME/.local/bin/writer"; do
  [ -x "$bin" ] && exec "$bin" check
done
exec writer check
```
"""


@pytest.mark.parametrize("body", [_GUIDE, _GUIDE.replace(' "$HOME/.local/bin/writer"', "")])
def test_all_paths_are_the_same_invocation(body):
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["README.md"], "file_cache": {"README.md": body}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.COMPLETED
    assert not result["findings"]


@pytest.mark.parametrize(
    "old,new",
    [
        ("/usr/bin/writer", "/usr/bin/other"),
        ("/usr/bin/writer", "/usr/bin/../bin/writer"),
        ("/usr/bin/writer", "/usr/bin/*/writer"),
        ("$HOME", "$ROOT"),
        ("$HOME", "$(pick)"),
        ("do\n", "do\n  bin=$CHOICE\n"),
        ("exec writer check", "exec writer different"),
        ("exec writer check", ""),
        ("writer", "rm"),
        ("writer", "curl"),
        (" check", " -c"),
        (" check", " $args"),
        (" check", " check > out"),
        ("# Install", "```sh\ndeclare -n bin=other\n```\n# Install"),
        ("# Install", "`declare -n bin=other`\n# Install"),
        ("; do", " /a/writer" * 9 + "; do"),
        ("\n```\n", "\n"),
    ],
)
def test_ambiguous_search_stays_partial(old, new):
    body = _GUIDE.replace(old, new)
    assert tm.bounded_parse_diagnostic(body, lambda: None, file_type="markdown") is not None


def test_later_command_retains_original_location_and_finding():
    body = _GUIDE + "Also run `x=$($OTHER check)`.\n"
    issue = tm.bounded_parse_diagnostic(body, lambda: None, file_type="markdown")
    assert issue and body[issue.start : issue.end] == "$OTHER"
    body = _GUIDE + "```bash\nrm -rf /\n```\n"
    assert any(f.rule_id == "TM1" for f in tm.analyze(body, "README.md", "markdown"))
