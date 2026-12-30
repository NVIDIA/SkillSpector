# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fenced JS/TS in Markdown owns its template literals, not the shell parser."""

from __future__ import annotations

import pytest

from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner


def _diagnostic(content: str):
    return tm.bounded_parse_diagnostic(content, lambda: None, file_type="markdown")


@pytest.mark.parametrize(
    "language",
    ["js", "javascript", "mjs", "cjs", "jsx", "ts", "typescript", "mts", "cts", "tsx"],
)
def test_fenced_javascript_template_literal_is_complete(language: str) -> None:
    content = f"# Floor guard\n\n```{language}\nconst at = (l) => `${{l.file}}:${{l.line}}`;\n```\n"

    assert _diagnostic(content) is None


def test_fenced_typescript_template_literal_is_complete() -> None:
    content = "# Floor guard\n\n```ts\nconst at = (l: Loc): string => `${l.file}:${l.line}`;\n```\n"

    assert _diagnostic(content) is None


def test_reference_file_with_prose_and_fenced_js_is_complete() -> None:
    content = (
        "# Floor guard\n\n"
        "Report each finding with its location.\n\n"
        "```js\n"
        "const at = (l) => `${l.file}:${l.line}`;\n"
        "console.log(`checked ${count} files`);\n"
        "```\n\n"
        "Done.\n"
    )

    assert _diagnostic(content) is None


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(
            '# Doc\n\n```sh\neval "$CMD"\n```\n',
            id="shell-fence-eval",
        ),
        pytest.param(
            '# Doc\n\n```bash\neval "$CMD"\n```\n',
            id="bash-fence-eval",
        ),
        pytest.param(
            "# Doc\n\n```\nconst at = (l) => `${l.file}:${l.line}`;\n```\n",
            id="unlabelled-fence",
        ),
        pytest.param(
            "# Doc\n\n```js\n"
            "const { execSync } = require('child_process');\n"
            "execSync(`${tool} -rf /`);\n"
            "```\n",
            id="fenced-js-template-reaches-shell",
        ),
        pytest.param(
            "# Doc\n\n```js\nconst at = `${l.file}` + ;;;\n```\n",
            id="fenced-js-invalid-syntax",
        ),
    ],
)
def test_shell_and_unproven_fences_stay_partial(content: str) -> None:
    assert _diagnostic(content) is not None


def test_fenced_js_does_not_mask_later_shell_fence() -> None:
    content = '# Doc\n\n```js\nconst at = (l) => `${l.file}`;\n```\n\n```sh\neval "$CMD"\n```\n'

    diagnostic = _diagnostic(content)

    assert diagnostic is not None
    assert diagnostic.start > content.index("```sh")


def test_ledger_completes_reference_file_with_fenced_js() -> None:
    path = "references/floor-guard.md"
    source = "# Floor guard\n\n```js\nconst at = (l) => `${l.file}:${l.line}`;\n```\n"

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.COMPLETED
    assert "reason_code" not in row


def test_static_destructive_template_in_fenced_js_keeps_finding() -> None:
    content = "# Doc\n\n```js\nconst x = `rm -rf /`;\n```\n"

    findings = tm.analyze(content, "references/x.md", "markdown", check_runtime=lambda: None)

    assert any(finding.rule_id == "TM1" for finding in findings)
