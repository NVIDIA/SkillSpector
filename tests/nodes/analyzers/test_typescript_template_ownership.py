# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""TypeScript template literals must not be mistaken for shell backticks."""

from __future__ import annotations

import pytest

from skillspector.inspection_ledger import LedgerOutcome, LedgerReason
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner
from skillspector.typescript_tokens import typescript_template_spans

_PADDING = "\n// ordinary padding\n" * 400


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "export const label = (n: number): string => `${format(n)}`;",
            id="typed-arrow-call",
        ),
        pytest.param("const value = `${item.name}`;", id="member-expression"),
        pytest.param("const value = `${ item }`;", id="spaced-identifier"),
        pytest.param("const value = `${left ?? right}`;", id="nullish-expression"),
        pytest.param("const value = `${items[0]}`;", id="computed-member"),
        pytest.param("const value = `outer ${`inner ${item.name}`}`;", id="nested-template"),
        pytest.param("type Value = `prefix-${string}`;", id="template-literal-type"),
        pytest.param(
            "function identity<T>(value: T): T { return value; }\n"
            "const label = `${identity('x')}`;",
            id="generic-function",
        ),
    ],
)
def test_benign_typescript_templates_do_not_exhaust_shell_parser(source: str) -> None:
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is False
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("exec(`${command} -rf /`);", id="direct-exec"),
        pytest.param(
            "const child = require('child_process'); child.exec(`${tool} -rf /`);",
            id="child-process-alias",
        ),
        pytest.param(
            "import { spawnSync } from 'node:child_process'; spawnSync(`${tool} -rf /`);",
            id="node-child-process-import",
        ),
        pytest.param("import { $ } from 'zx'; $`rm -rf /`;", id="zx-tagged-template"),
        pytest.param("const value = `unterminated;", id="unterminated-template"),
        pytest.param("const = `malformed ${value}`;", id="malformed-declaration"),
    ],
)
def test_unproven_typescript_keeps_conservative_parse_result(source: str) -> None:
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


def test_tagged_template_without_shell_surface_is_not_owned() -> None:
    assert typescript_template_spans("String.raw`${value}`;", lambda: None) is None


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("tag<string>`rm -rf /`;", id="generic-tag"),
        pytest.param("tag!`rm -rf /`;", id="postfix-tag"),
    ],
)
def test_typed_tags_are_not_owned(source: str) -> None:
    assert typescript_template_spans(source, lambda: None) is None


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("#!/bin/sh\nvalue=`rm -rf /`;\n", id="shell"),
        pytest.param("#!/usr/bin/env python\nvalue=`rm -rf /`;\n", id="python"),
    ],
)
def test_non_host_shebang_is_not_owned(source: str) -> None:
    assert typescript_template_spans(source, lambda: None) is None


def test_host_shebang_allows_templates() -> None:
    source = "#!/usr/bin/env -S tsx\nconst value = `${item.name}`;\n"

    assert typescript_template_spans(source, lambda: None) is not None


def test_unclosed_code_delimiters_are_not_owned() -> None:
    assert typescript_template_spans("foo(`${value}`;", lambda: None) is None


def test_interpolation_cannot_close_outer_delimiters() -> None:
    assert typescript_template_spans("foo(`${bar)}`;", lambda: None) is None


def test_regex_literal_backtick_is_not_owned_as_template() -> None:
    source = "if (ok) /`/.test(value); const label = `${item.name}`;"

    starts, _ = typescript_template_spans(source, lambda: None) or ((), ())
    assert starts == (source.index("`", source.index("const label")),)


def test_division_before_template_is_not_mistaken_for_regex() -> None:
    source = "const ratio = left / right; const label = `${item.name}`;"

    assert typescript_template_spans(source, lambda: None) is not None


def test_template_ownership_requires_complete_context() -> None:
    source = "const label = `${item.name}`;" + _PADDING

    assert (
        tm.has_bounded_parse_exhaustion(
            source, lambda: None, file_type="typescript", complete_context=False
        )
        is True
    )


def test_destructive_command_in_executable_template_still_has_tm1() -> None:
    findings = tm.analyze("exec(`rm -rf /`);", "install.ts", "typescript")

    assert any(finding.rule_id == "TM1" for finding in findings)


def test_ledger_completes_benign_templates_and_preserves_dynamic_partial_result() -> None:
    benign_path = "scripts/render.ts"
    benign_source = "const label = `frame ${index}.png`;" + _PADDING
    benign = static_runner.run_static_patterns_with_ledger(
        {"components": [benign_path], "file_cache": {benign_path: benign_source}}, [tm]
    )
    benign_row = benign["inspection_ledger"][0]
    assert benign_row["outcome"] is LedgerOutcome.COMPLETED
    assert "reason_code" not in benign_row

    dynamic_path = "scripts/run.ts"
    dynamic_source = "exec(`${command} -rf /`);" + _PADDING
    dynamic = static_runner.run_static_patterns_with_ledger(
        {"components": [dynamic_path], "file_cache": {dynamic_path: dynamic_source}}, [tm]
    )
    dynamic_row = dynamic["inspection_ledger"][0]
    assert dynamic_row["outcome"] is LedgerOutcome.PARTIAL
    assert dynamic_row["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


def test_tsx_paths_use_the_typescript_ownership_path() -> None:
    path = "scripts/render.tsx"
    source = "const label = `${format(index)}`;" + _PADDING

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.COMPLETED
    assert "reason_code" not in row


def test_tsx_paths_parse_in_the_tsx_dialect() -> None:
    path = "scripts/render.tsx"

    assert static_runner._infer_file_type(path) == "typescript"
    assert static_runner._parser_source_type(path, "typescript", tm) == "tsx"
    assert static_runner._parser_source_type("scripts/render.ts", "typescript", tm) == "typescript"


def test_tsx_jsx_element_with_template_attribute_is_complete() -> None:
    path = "scripts/render.tsx"
    source = "const el = <div title={`label ${name}`}>content</div>;" + _PADDING

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.COMPLETED
    assert "reason_code" not in row


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "const el = <div title={`x ${eval(input)} y`}>content</div>;",
            id="jsx-attribute-execution-surface",
        ),
        pytest.param(
            "function label() { const await = 12; return `value ${await / eval(input) / 2}`; }",
            id="contextual-await-script-identifier",
        ),
        pytest.param(
            "function* label() { const yield_ = 12; return `value ${yield_ / eval(input) / 2}`; }",
            id="contextual-yield-script-identifier",
        ),
    ],
)
def test_tsx_jsx_and_contextual_keywords_stay_partial(source: str) -> None:
    path = "scripts/render.tsx"

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source + _PADDING}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.PARTIAL
    assert row["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            'import * as cp from "node:child_\\x70rocess";\ncp["exec"](`rm -rf / ${tool}`);',
            id="hex-escaped-module",
        ),
        pytest.param(
            'import * as cp from "node:child_\\u0070rocess";\ncp["execSync"](`rm -rf / ${tool}`);',
            id="unicode-escaped-module",
        ),
        pytest.param(
            'import cp from "node:child_\\u{70}rocess";\ncp.spawn(`rm -rf / ${site}`);',
            id="braced-unicode-escaped-module",
        ),
        pytest.param(
            'const cp = require("child_\\x70rocess");\ncp.exec(`rm -rf / ${site}`);',
            id="escaped-require-module",
        ),
        pytest.param(
            'import cp from "node:child_\\x70rocess";\ncp[`exec`](`rm -rf / ${tool}`);',
            id="escaped-module-direct-call",
        ),
    ],
)
def test_escaped_module_spellings_keep_the_execution_surface(source: str) -> None:
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param('const cp = load();\ncp["exec"](`rm -rf / ${tool}`);', id="string-exec"),
        pytest.param(
            "const cp = load();\ncp[`spawnSync`](`rm -rf / ${tool}`);", id="template-exec"
        ),
        pytest.param('const cp = load();\ncp["EXEC"](`rm -rf / ${tool}`);', id="upper-case-exec"),
    ],
)
def test_computed_execution_members_keep_the_execution_surface(source: str) -> None:
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            'import cp from "node:child_\\x7";\ncp.exec(`rm -rf / ${tool}`);', id="truncated-hex"
        ),
        pytest.param(
            'import cp from "node:child_\\xZZrocess";\ncp.exec(`rm -rf / ${tool}`);',
            id="bad-hex",
        ),
        pytest.param(
            'import cp from "node:child_\\u{d800}rocess";\ncp.spawn(`rm -rf / ${tool}`);',
            id="surrogate",
        ),
        pytest.param(
            'import cp from "node:child_\\u{110000}rocess";\ncp.execSync(`rm -rf / ${tool}`);',
            id="out-of-range",
        ),
    ],
)
def test_an_undecodable_specifier_with_a_shell_call_fails_closed(source: str) -> None:
    # Decoding fails, so the specifier cannot be compared with the allowlist. A shell
    # execution call in the same file keeps the conservative read.
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


def test_an_undecodable_benign_string_does_not_claim_ownership() -> None:
    # Nothing destructive is reachable, so no conservative evidence is due; an undecodable
    # escape must also not be read as a shell surface.
    source = 'const label = "node:child_\\uD800"; const value = `${label}`;'

    assert typescript_template_spans(source, lambda: None) is not None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is False
    )


def test_simple_escapes_resolve_before_a_member_is_matched() -> None:
    # The computed member resolves to a tab, which is not a shell call; the raw spelling
    # ``\\t`` tells a substring matcher nothing on its own.
    source = 'const cp = load(); cp["\\t"](`rm -rf / ${x}`);'

    assert typescript_template_spans(source, lambda: None) is not None


def test_decoded_computed_member_on_a_non_module_receiver_is_not_a_shell_call() -> None:
    source = 'const labels = { kind: "x" };\nconst kind = labels["kind"];\nconst value = `${kind}`;'

    assert typescript_template_spans(source, lambda: None) is not None


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            'import * as cp from "node:child_\\x70rocess";\ncp["exec"](`rm -rf / ${tool}`);',
            id="hex-escaped-module",
        ),
        pytest.param(
            "const cp = load();\ncp[`exec`](`rm -rf / ${tool}`);", id="template-exec-member"
        ),
    ],
)
def test_ledger_keeps_partial_status_for_escaped_execution_surfaces(source: str) -> None:
    path = "scripts/run.ts"
    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source + _PADDING}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.PARTIAL
    assert row["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


def test_declaration_keywords_do_not_read_as_execution_calls() -> None:
    # ``function`` is a call name in the shared JavaScript list but a
    # declaration keyword here, so a generic function body stays benign.
    source = (
        "function identity<T>(value: T): T { return value; }\nconst label = `${identity('x')}`;"
    )

    assert typescript_template_spans(source, lambda: None) is not None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is False
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("const code = new Function(`rm -rf / ${payload}`)();", id="new-operator"),
        pytest.param("const code = Function(`return ${payload}`)();", id="bare-call"),
    ],
)
def test_the_function_constructor_stays_a_shell_execution_surface(source: str) -> None:
    # The shared call list is compared casefolded, so ``function`` is excluded
    # by exact spelling; ``Function``, which builds code the template supplies,
    # must still be rejected.
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "const cp = await import('node:child_process');\nconst label = `${command}`;",
            id="static-import",
        ),
        pytest.param(
            "const cp = await import(`node:child_process`);\nconst label = `${command}`;",
            id="template-import",
        ),
    ],
)
def test_module_loaders_checked_through_the_call_parens_keep_ownership(
    source: str,
) -> None:
    # ``require(...)`` and ``import(...)`` are calls, so the module string sits
    # after ``(``; the callee name must survive that token for the check.
    assert typescript_template_spans(source, lambda: None) is None


def test_a_loaded_execution_module_keeps_its_samples_unowned() -> None:
    source = "const launch = require('execa');\nlaunch(`${command.name}`);"

    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


def test_shell_execution_module_loaded_without_reaching_a_sink_is_not_claimed() -> None:
    # The module string alone is not destructive; a member call is. Loading
    # ``fs`` is plain code, so the template stays owned.
    source = "const fs = require('node:fs');\nconst label = `${file}`;"

    assert typescript_template_spans(source, lambda: None) is not None


def test_postfix_increment_before_a_slash_does_not_open_a_regex() -> None:
    # A collided ``+`` used to leave ``+`` as the last token, so
    # ``/ eval(payload) /`` read as a regex and hid the ``eval`` guard.
    source = "const n = counter++ / eval(payload) / 2;\nconst label = `${item.name}`;"

    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize("keyword", ["return", "delete", "typeof"])
def test_a_keyword_property_before_a_slash_does_not_open_a_regex(keyword: str) -> None:
    # ``return`` is a keyword and also a legal property name. After a dot the
    # identifier is a member, so the slash divides; reading it as a regex ran
    # past the ``eval`` call that must keep the sample unproven.
    source = (
        f"const node = {{ {keyword}: 4 }};\n"
        f"const label = `${{node.{keyword} / eval(payload) / 2}}`;"
    )

    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize("keyword", ["return", "delete", "typeof"])
def test_ledger_keeps_partial_status_for_a_keyword_property_division(keyword: str) -> None:
    path = "scripts/run.ts"
    source = (
        f"const node = {{ {keyword}: 4 }};\n"
        f"const label = `${{node.{keyword} / eval(payload) / 2}}`;"
    )

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source + _PADDING}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.PARTIAL
    assert row["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


def test_a_member_control_name_before_a_slash_does_not_open_a_regex() -> None:
    # ``obj.if()`` is a method call, not a statement head. Its closing paren
    # must not make the following slash open a regex that skips ``eval``.
    source = "const label = `${obj.if() / eval(input) / 2}`;"

    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


def test_ledger_keeps_partial_status_for_a_member_control_call_division() -> None:
    path = "scripts/run.ts"
    source = "const label = `${obj.if() / eval(input) / 2}`;"

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source + _PADDING}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.PARTIAL
    assert row["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("const label = `${If() / eval(input) / 2}`;", id="If-control-head"),
        pytest.param("const label = `${Return / eval(input) / 2}`;", id="Return-expression-prefix"),
    ],
)
def test_mixed_case_keyword_before_a_slash_does_not_open_a_regex(source: str) -> None:
    # ``If`` and ``Return`` are ordinary identifiers, not lowercase TypeScript
    # keywords. A casefolded keyword role would read the first slash as a regex
    # and skip the ``eval`` call that must keep this template unproven.
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("const label = `${If() / eval(input) / 2}`;", id="If-control-head"),
        pytest.param("const label = `${Return / eval(input) / 2}`;", id="Return-expression-prefix"),
    ],
)
def test_ledger_keeps_partial_status_for_a_mixed_case_keyword_division(source: str) -> None:
    path = "scripts/run.ts"

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source + _PADDING}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.PARTIAL
    assert row["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "if (ok) /`/.test(value);\nconst label = `${item.name}`;", id="lowercase-if-control"
        ),
        pytest.param(
            "function f() { return /`/.test(value); }\nconst label = `${item.name}`;",
            id="lowercase-return-regex",
        ),
    ],
)
def test_lowercase_keywords_still_open_a_regex(source: str) -> None:
    # Exact-case roles must not stop real lowercase keywords from opening a
    # regex. The backtick inside that regex is not a template, so only the
    # later genuine template is owned.
    starts, _ = typescript_template_spans(source, lambda: None) or ((), ())
    assert starts == (source.index("`", source.index("const label")),)
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is False
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "function label() { const await = 12; return `value ${await / eval(input) / 2}`; }",
            id="await-script-identifier",
        ),
        pytest.param(
            "function label() { const yield = 12; return `value ${yield / eval(input) / 2}`; }",
            id="yield-script-identifier",
        ),
    ],
)
def test_contextual_await_or_yield_identifier_division_keeps_template_unowned(
    source: str,
) -> None:
    # ``await`` and ``yield`` can name local values in ordinary CommonJS script
    # functions. A keyword-only regex reading would skip the ``eval`` call, so
    # the scanner must keep ownership conservative when that role is unproven.
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "function label() { const await = 12; return `value ${await / eval(input) / 2}`; }",
            id="await-script-identifier",
        ),
        pytest.param(
            "function label() { const yield = 12; return `value ${yield / eval(input) / 2}`; }",
            id="yield-script-identifier",
        ),
    ],
)
def test_ledger_keeps_partial_status_for_contextual_await_or_yield_identifier_division(
    source: str,
) -> None:
    path = "scripts/run.ts"

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source + _PADDING}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.PARTIAL
    assert row["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


@pytest.mark.parametrize(
    "source,regex_text",
    [
        pytest.param(
            "async function f() { const x = await /ab+c/g; const label = `${x}`; }",
            "/ab+c/g",
            id="await-regex-expression",
        ),
        pytest.param(
            "function* g() { const x = yield /ab+c/g; const label = `${x}`; }",
            "/ab+c/g",
            id="yield-regex-expression",
        ),
    ],
)
def test_genuine_await_and_yield_regex_expressions_have_exact_regex_spans(
    source: str, regex_text: str
) -> None:
    # A proven async function makes ``await`` a keyword and a proven generator
    # makes ``yield`` one. The slash must therefore be scanned as a regex token,
    # not as division, and the later template must remain owned.
    regex_spans: list[tuple[int, int]] = []
    result = typescript_template_spans(source, lambda: None, regex_spans=regex_spans)

    assert result is not None
    start = source.index(regex_text)
    assert regex_spans == [(start, start + len(regex_text))]
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is False
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "async function f() { const x = await /ab+c/g; const label = `${x}`; }",
            id="await-regex-expression",
        ),
        pytest.param(
            "function* g() { const x = yield /ab+c/g; const label = `${x}`; }",
            id="yield-regex-expression",
        ),
    ],
)
def test_ledger_keeps_completed_status_for_genuine_await_or_yield_regex_contexts(
    source: str,
) -> None:
    path = "scripts/render.ts"

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source + _PADDING}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.COMPLETED
    assert "reason_code" not in row


@pytest.mark.parametrize(
    "source,regex_text",
    [
        pytest.param(
            "function outer() { async function inner() { const x = await /ab+c/g; "
            "return `x ${x}`; } return `y`; }",
            "/ab+c/g",
            id="async-function-inside-script-function",
        ),
        pytest.param(
            "function outer() { const inner = async () => { const x = await /ab+c/g; "
            "return `x ${x}`; }; return `y`; }",
            "/ab+c/g",
            id="async-arrow-inside-script-function",
        ),
        pytest.param(
            "function outer() { function* inner() { const x = yield /ab+c/g; "
            "return `x ${x}`; } return `y`; }",
            "/ab+c/g",
            id="generator-inside-script-function",
        ),
    ],
)
def test_nested_async_or_generator_function_establishes_its_own_regex_context(
    source: str, regex_text: str
) -> None:
    regex_spans: list[tuple[int, int]] = []
    result = typescript_template_spans(source, lambda: None, regex_spans=regex_spans)

    assert result is not None
    start = source.index(regex_text)
    assert regex_spans == [(start, start + len(regex_text))]


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "async function outer() { function inner() { const await = 1; "
            "return `x ${await / eval(input) / 2}`; } return `y`; }",
            id="script-function-inside-async-function",
        ),
        pytest.param(
            "function* outer() { function inner() { const yield = 1; "
            "return `x ${yield / eval(input) / 2}`; } yield 1; }",
            id="script-function-inside-generator",
        ),
        pytest.param(
            "async function outer() { const inner = () => { const await = 1; "
            "return `x ${await / eval(input) / 2}`; }; return `y`; }",
            id="script-arrow-inside-async-function",
        ),
    ],
)
def test_enclosing_async_or_generator_context_does_not_leak_into_nested_script_function(
    source: str,
) -> None:
    # An ordinary nested function or arrow must not inherit the enclosing async
    # or generator role. ``await`` and ``yield`` stay identifiers, so the slash
    # divides and the ``eval`` call keeps the template unowned.
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


def test_async_generator_recognizes_both_await_and_yield_regex_expressions() -> None:
    source = (
        "async function* stream() { const a = await /ab+c/g; const b = yield /de+f/i; "
        "const label = `${a}${b}`; }"
    )
    regex_spans: list[tuple[int, int]] = []
    result = typescript_template_spans(source, lambda: None, regex_spans=regex_spans)

    assert result is not None
    first = source.index("/ab+c/g")
    second = source.index("/de+f/i")
    assert regex_spans == [(first, first + len("/ab+c/g")), (second, second + len("/de+f/i"))]


def test_nested_expression_arrows_end_before_enclosing_async_await() -> None:
    # Two expression-bodied arrows at the same depth both end at the semicolon.
    # Neither may leave an unproven context behind that masks the genuine
    # ``await`` regex in the enclosing async function.
    source = (
        "async function f() { const g = () => () => 1; const x = await /ab+c/g; return `x ${x}`; }"
    )
    regex_spans: list[tuple[int, int]] = []
    result = typescript_template_spans(source, lambda: None, regex_spans=regex_spans)

    assert result is not None
    start = source.index("/ab+c/g")
    assert regex_spans == [(start, start + len("/ab+c/g"))]


def test_async_prefix_before_a_line_break_is_not_a_function_modifier() -> None:
    # A line terminator after ``async`` makes it an identifier statement, so the
    # following declaration is an ordinary function and ``await`` stays a local
    # identifier. The division expression must keep its execution call visible.
    source = (
        "async\nfunction label() { const await = 12; return `value ${await / eval(input) / 2}`; }"
    )
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "async function outer() { class C { m() { const await = 1; "
            "return `x ${await / eval(input) / 2}`; } } return `y`; }",
            id="class-method",
        ),
        pytest.param(
            "async function outer() { const o = { m() { const await = 1; "
            "return `x ${await / eval(input) / 2}`; } }; return `y`; }",
            id="object-method",
        ),
        pytest.param(
            "async function outer() { const o = { if(x) { const await = 1; "
            "return `x ${await / eval(input) / 2}`; } }; return `y`; }",
            id="object-method-named-if",
        ),
        pytest.param(
            "async function outer() { class C { if(x) { const await = 1; "
            "return `x ${await / eval(input) / 2}`; } } return `y`; }",
            id="class-method-named-if",
        ),
    ],
)
def test_method_body_does_not_inherit_enclosing_async_context(source: str) -> None:
    # A class or object method is its own function scope. Its async or generator
    # role is not proven here, so it must fail closed instead of inheriting the
    # enclosing async context and treating ``await / eval(input) /`` as a regex.
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


def test_control_block_inside_async_keeps_genuine_await_regex() -> None:
    # A control statement body is not a new function scope, so it must keep the
    # enclosing async context and classify the slash as a regex.
    source = (
        "async function f() { if (ready) { const x = await /ab+c/g; "
        "return `x ${x}`; } return `y`; }"
    )
    regex_spans: list[tuple[int, int]] = []
    result = typescript_template_spans(source, lambda: None, regex_spans=regex_spans)

    assert result is not None
    start = source.index("/ab+c/g")
    assert regex_spans == [(start, start + len("/ab+c/g"))]


def test_for_await_control_block_keeps_genuine_await_regex() -> None:
    source = (
        "async function f() { for await (const item of items) { "
        "const x = await /ab+c/g; } return `x`; }"
    )
    regex_spans: list[tuple[int, int]] = []
    result = typescript_template_spans(source, lambda: None, regex_spans=regex_spans)

    assert result is not None
    start = source.index("/ab+c/g")
    assert regex_spans == [(start, start + len("/ab+c/g"))]


def test_async_arrow_class_field_keeps_genuine_await_regex() -> None:
    source = "class C { task = async () => { const x = await /ab+c/g; return `x ${x}`; }; }"
    regex_spans: list[tuple[int, int]] = []
    result = typescript_template_spans(source, lambda: None, regex_spans=regex_spans)

    assert result is not None
    start = source.index("/ab+c/g")
    assert regex_spans == [(start, start + len("/ab+c/g"))]


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "async function outer() {\n"
            "  function inner(): { value: string } {\n"
            "    const await = 12;\n"
            "    return `value ${await / eval(input) / 2}`;\n"
            "  }\n"
            "  return `outer`;\n"
            "}",
            id="function-return-type-object",
        ),
        pytest.param(
            "async function outer() {\n"
            "  const o = {\n"
            "    m(): { value: string } {\n"
            "      const await = 12;\n"
            "      return `value ${await / eval(input) / 2}`;\n"
            "    }\n"
            "  };\n"
            "  return `outer`;\n"
            "}",
            id="object-method-return-type-object",
        ),
        pytest.param(
            "async function outer() {\n"
            "  class C {\n"
            "    m(): { value: string } {\n"
            "      const await = 12;\n"
            "      return `value ${await / eval(input) / 2}`;\n"
            "    }\n"
            "  }\n"
            "  return `outer`;\n"
            "}",
            id="class-method-return-type-object",
        ),
    ],
)
def test_return_type_object_literal_does_not_leak_async_context(source: str) -> None:
    # A TypeScript return type may contain an object literal type. That brace is
    # not the function body; the nested ordinary function must keep its own
    # script context so ``await`` stays an identifier and division is visible.
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "async function outer() {\n"
            "  function inner(): { value: string } {\n"
            "    const await = 12;\n"
            "    return `value ${await / eval(input) / 2}`;\n"
            "  }\n"
            "  return `outer`;\n"
            "}",
            id="function-return-type-object",
        ),
        pytest.param(
            "async function outer() {\n"
            "  const o = {\n"
            "    m(): { value: string } {\n"
            "      const await = 12;\n"
            "      return `value ${await / eval(input) / 2}`;\n"
            "    }\n"
            "  };\n"
            "  return `outer`;\n"
            "}",
            id="object-method-return-type-object",
        ),
        pytest.param(
            "async function outer() {\n"
            "  class C {\n"
            "    m(): { value: string } {\n"
            "      const await = 12;\n"
            "      return `value ${await / eval(input) / 2}`;\n"
            "    }\n"
            "  }\n"
            "  return `outer`;\n"
            "}",
            id="class-method-return-type-object",
        ),
    ],
)
def test_ledger_keeps_partial_status_for_return_type_object_literal_scope_boundary(
    source: str,
) -> None:
    path = "scripts/run.ts"

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source + _PADDING}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.PARTIAL
    assert row["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


@pytest.mark.parametrize(
    "source,regex_text",
    [
        pytest.param(
            "async function outer(): { value: string } {\n"
            "  const x = await /ab+c/g;\n"
            "  return { value: `x ${x}` };\n"
            "}",
            "/ab+c/g",
            id="async-function-return-type-object",
        ),
        pytest.param(
            "function* outer(): { value: string } {\n"
            "  const x = yield /ab+c/g;\n"
            "  return { value: `x ${x}` };\n"
            "}",
            "/ab+c/g",
            id="generator-return-type-object",
        ),
    ],
)
def test_genuine_async_or_generator_with_object_return_type_keeps_regex_context(
    source: str, regex_text: str
) -> None:
    regex_spans: list[tuple[int, int]] = []
    result = typescript_template_spans(source, lambda: None, regex_spans=regex_spans)

    assert result is not None
    start = source.index(regex_text)
    assert regex_spans == [(start, start + len(regex_text))]
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is False
    )


@pytest.mark.parametrize(
    "source,regex_text",
    [
        pytest.param(
            "async function f() { const x = await /re/.test(y); return `x ${x}`; }",
            "/re/",
            id="await-regex-test-call",
        ),
        pytest.param(
            "function* f() { const x = yield /re/.test(y); return `x ${x}`; }",
            "/re/",
            id="yield-regex-test-call",
        ),
    ],
)
def test_genuine_await_and_yield_regex_test_calls_have_exact_spans(
    source: str, regex_text: str
) -> None:
    regex_spans: list[tuple[int, int]] = []
    result = typescript_template_spans(source, lambda: None, regex_spans=regex_spans)

    assert result is not None
    start = source.index(regex_text)
    assert regex_spans == [(start, start + len(regex_text))]
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is False
    )


@pytest.mark.parametrize(
    "source,regex_text",
    [
        pytest.param(
            "async function outer(): { value: string } | { other: number } {\n"
            "  const x = await /ab+c/g;\n"
            "  return `x ${x}`;\n"
            "}",
            "/ab+c/g",
            id="async-function-union-return-type-objects",
        ),
        pytest.param(
            "function* outer(): { value: string } | { other: number } {\n"
            "  const x = yield /ab+c/g;\n"
            "  return `x ${x}`;\n"
            "}",
            "/ab+c/g",
            id="generator-union-return-type-objects",
        ),
    ],
)
def test_genuine_async_or_generator_with_union_return_type_objects_keeps_regex_context(
    source: str, regex_text: str
) -> None:
    regex_spans: list[tuple[int, int]] = []
    result = typescript_template_spans(source, lambda: None, regex_spans=regex_spans)

    assert result is not None
    start = source.index(regex_text)
    assert regex_spans == [(start, start + len(regex_text))]
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is False
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "function label(await) { return `value ${await / eval(input) / 2}`; }",
            id="await-parameter-name",
        ),
        pytest.param(
            "function label(yield) { return `value ${yield / eval(input) / 2}`; }",
            id="yield-parameter-name",
        ),
        pytest.param(
            "function label() { return `value ${obj.await / eval(input) / 2}`; }",
            id="await-member-name",
        ),
        pytest.param(
            "function label() { return `value ${obj.yield / eval(input) / 2}`; }",
            id="yield-member-name",
        ),
    ],
)
def test_await_and_yield_as_parameter_or_member_names_keep_template_unowned(
    source: str,
) -> None:
    # A parameter or member spelling is a value, not the contextual keyword,
    # so the slash divides and the execution call stays visible.
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "async function outer() { const f = () => cond ? "
            "{ m() { const await = 1; return 1; } } : await / eval(input) / 2; "
            "return `y`; }",
            id="method-in-expression-arrow-branch",
        ),
        pytest.param(
            "async function outer() { const f = () => cond ? "
            "async <T>() => { const await = 1; return 1; } : await / eval(input) / 2; "
            "return `y`; }",
            id="unproven-arrow-in-expression-arrow-branch",
        ),
        pytest.param(
            "function* outer() { const f = () => cond ? "
            "{ m() { const yield = 1; return 1; } } : yield / eval(input) / 2; "
            "yield 1; return `y`; }",
            id="method-in-expression-arrow-branch-generator",
        ),
    ],
)
def test_expression_arrow_nested_brace_separator_does_not_expose_enclosing_context(
    source: str,
) -> None:
    # A separator inside a nested method or arrow body in an expression
    # bodied arrow must not close the arrow context. The tail of the arrow
    # body is ordinary scope, so await and yield divide there and the
    # execution call keeps the template unowned.
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "async function outer() { const f = () => cond ? "
            "{ m() { const await = 1; return 1; } } : `x ${await / eval(input) / 2}`; "
            "return `y`; }",
            id="method-in-expression-arrow-branch",
        ),
        pytest.param(
            "async function outer() { const f = () => cond ? "
            "async <T>() => { const await = 1; return 1; } : await / eval(input) / 2; "
            "return `y`; }",
            id="unproven-arrow-in-expression-arrow-branch",
        ),
        pytest.param(
            "function* outer() { const f = () => cond ? "
            "{ m() { const yield = 1; return 1; } } : yield / eval(input) / 2; "
            "yield 1; return `y`; }",
            id="method-in-expression-arrow-branch-generator",
        ),
    ],
)
def test_ledger_keeps_partial_status_for_expression_arrow_nested_brace_separator(
    source: str,
) -> None:
    path = "scripts/run.ts"

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source + _PADDING}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.PARTIAL
    assert row["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "async function outer() {\n"
            "  function inner(): { m(): void; value: string } {\n"
            "    const await = 1;\n"
            "    return `value ${await / eval(input) / 2}`;\n"
            "  }\n"
            "  return `outer`;\n"
            "}",
            id="function-return-object-with-method-signature",
        ),
        pytest.param(
            "async function outer() {\n"
            "  function inner(): { value: string } | { m(): void } {\n"
            "    const await = 1;\n"
            "    return `value ${await / eval(input) / 2}`;\n"
            "  }\n"
            "  return `outer`;\n"
            "}",
            id="function-union-return-objects-with-method-signature",
        ),
        pytest.param(
            "function* outer() {\n"
            "  function inner(): { m(): void } {\n"
            "    const yield = 1;\n"
            "    return `value ${yield / eval(input) / 2}`;\n"
            "  }\n"
            "  yield 1;\n"
            "}",
            id="generator-return-object-with-method-signature",
        ),
    ],
)
def test_return_type_object_method_signature_does_not_consume_function_body(
    source: str,
) -> None:
    # A method signature inside a return type object type is not a method
    # definition. Its closing paren and member separator must not replace
    # the pending nested function, or the real body would inherit the
    # enclosing async or generator context.
    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "async function outer() {\n"
            "  function inner(): { m(): void; value: string } {\n"
            "    const await = 1;\n"
            "    return `value ${await / eval(input) / 2}`;\n"
            "  }\n"
            "  return `outer`;\n"
            "}",
            id="function-return-object-with-method-signature",
        ),
        pytest.param(
            "async function outer() {\n"
            "  function inner(): { value: string } | { m(): void } {\n"
            "    const await = 1;\n"
            "    return `value ${await / eval(input) / 2}`;\n"
            "  }\n"
            "  return `outer`;\n"
            "}",
            id="function-union-return-objects-with-method-signature",
        ),
        pytest.param(
            "function* outer() {\n"
            "  function inner(): { m(): void } {\n"
            "    const yield = 1;\n"
            "    return `value ${yield / eval(input) / 2}`;\n"
            "  }\n"
            "  yield 1;\n"
            "}",
            id="generator-return-object-with-method-signature",
        ),
    ],
)
def test_ledger_keeps_partial_status_for_return_type_object_method_signature(source: str) -> None:
    path = "scripts/run.ts"

    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source + _PADDING}}, [tm]
    )

    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.PARTIAL
    assert row["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


def test_a_genuine_control_head_still_opens_a_regex() -> None:
    # The member-role check must not suppress the regex after a real
    # ``if (...)`` statement head.
    source = "if (ok) /`/.test(value);\nconst label = `${item.name}`;"

    starts, _ = typescript_template_spans(source, lambda: None) or ((), ())
    assert starts == (source.index("`", source.index("const label")),)
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is False
    )


def test_a_private_keyword_property_before_a_slash_does_not_open_a_regex() -> None:
    # A private name sits after ``#`` instead of ``.`` but is still a property,
    # so the same division rule applies to ``this.#return``.
    source = (
        "class Counter { #return = 2; #label = this.#return / eval(payload) / 2; }\n"
        "const label = `${item.name}`;"
    )

    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("const label = `${obj.return / 2}`;", id="member-division"),
        pytest.param(
            "function f() { return /`/.test(value); }\nconst label = `${item.name}`;",
            id="keyword-regex",
        ),
    ],
)
def test_member_context_does_not_disturb_genuine_slashes(source: str) -> None:
    # The division still leaves the benign template owned, and a regex after a
    # real keyword is still a regex: its backtick is not read as a template.
    starts, _ = typescript_template_spans(source, lambda: None) or ((), ())
    assert starts == (source.index("`", source.index("const label")),)


def test_an_incomplete_block_does_not_claim_ownership() -> None:
    # The host block is never closed, so the source is incomplete and the
    # conservative shell reading must survive.
    source = "if (ok) { const label = `${item.name}`;"

    assert typescript_template_spans(source, lambda: None) is None
    assert (
        tm.has_bounded_parse_exhaustion(source + _PADDING, lambda: None, file_type="typescript")
        is True
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("const label = `${x}`};\n", id="extra-close-brace"),
        pytest.param("const label = `${fn([)]}`;", id="crossed-square-parens"),
    ],
)
def test_delimiters_must_nest_in_the_matching_order(source: str) -> None:
    assert typescript_template_spans(source, lambda: None) is None


def test_closing_blocks_keep_later_templates_owned() -> None:
    # Balance tracking must survive ordinary closed blocks, not only reject
    # incomplete ones.
    source = "if (ok) { render(); }\nfor (const x of xs) { use(x); }\nconst label = `${item.name}`;"

    assert typescript_template_spans(source, lambda: None) is not None
