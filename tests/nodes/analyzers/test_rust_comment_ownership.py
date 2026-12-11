# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest

from skillspector import rust_tokens
from skillspector.artifacts import SecurityTextView
from skillspector.inspection_ledger import LedgerOutcome, LedgerReason
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner

_COMMENT = "// SAFETY: `offset` is always included between 0 and `buf`'s length."
_TAIL = "// ordinary padding\n" * 500
_RUST = f"// café\nfn main() {{\n    {_COMMENT}\n}}\n{_TAIL}"


def _row(source: str) -> dict:
    path = "src/lib.rs"
    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "local_file_cache": {path: source}, "file_cache": {path: source}},
        [tm],
    )
    (row,) = result["inspection_ledger"]
    return row


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_possessive_after_inline_identifier_completes_rust_file(newline: str) -> None:
    assert _row(_RUST.replace("\n", newline))["outcome"] == LedgerOutcome.COMPLETED


@pytest.mark.parametrize(
    "source",
    [
        f'const EXAMPLE: &str = r#"\n{_COMMENT}\n{_TAIL}$TOOL -rf /\n"#;\n',
        f"/*\n{_COMMENT}\n*/\n{_TAIL}",
        f"fn broken( {{\n{_COMMENT}\n}}\n{_TAIL}",
        f"#!/bin/sh\n{_COMMENT}\n{_TAIL}",
        f"// header\n#!/bin/sh\n{_COMMENT}\n{_TAIL}",
    ],
    ids=["raw-string", "block-comment", "invalid-source", "foreign-shebang", "late-shebang"],
)
def test_unproved_comment_stays_partial(source: str) -> None:
    assert _row(source)["reason_code"] == LedgerReason.STATIC_PARSE_LIMIT


def test_fragment_and_derived_text_do_not_claim_rust_comments() -> None:
    assert tm.has_bounded_parse_exhaustion(
        _RUST, lambda: None, file_type="rust", complete_context=False
    )
    assert tm.has_bounded_parse_exhaustion(
        _RUST, lambda: None, file_type="rust", source_view=SecurityTextView("normalized", _RUST)
    )


def test_later_command_in_rust_string_still_reports_a_limit() -> None:
    source = _RUST + 'const COMMAND: &str = "$(resolve_tool) -rf /";\n'
    row = _row(source)
    assert row["reason_code"] == LedgerReason.STATIC_PARSE_LIMIT
    assert row["parser_diagnostic"]["source_start_offset"] >= source.index("const COMMAND")


def test_padded_nonprose_comments_preserve_compact_view_findings() -> None:
    padding = ("//" + " " * 4000 + "`x`'s bad!\n") * 20
    source = _RUST + padding + 'const CMD: &str = "r\u00a0m -rf /";\n'
    path = "src/lib.rs"
    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "local_file_cache": {path: source}, "file_cache": {path: source}},
        [tm],
    )
    assert any(finding.rule_id == "TM1" for finding in result["findings"])


def test_dense_rust_comments_keep_original_diagnostic_and_compact_view_findings(
    monkeypatch,
) -> None:
    def unexpected_parse(*args, **kwargs):
        pytest.fail("Large inputs should not spend finding budget on optional Rust parsing")

    monkeypatch.setattr(rust_tokens, "Parser", unexpected_parse)
    source = _RUST + 'const CMD: &str = "r\u00a0m -rf /";\n' + "// `field`'s length.\n" * 24000
    path = "src/lib.rs"
    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "local_file_cache": {path: source}, "file_cache": {path: source}},
        [tm],
    )
    (row,) = result["inspection_ledger"]
    assert row["reason_code"] == LedgerReason.STATIC_PARSE_LIMIT
    assert row["parser_diagnostic"]["source_start_offset"] < source.index("const CMD")
    assert any(finding.rule_id == "TM1" for finding in result["findings"])
