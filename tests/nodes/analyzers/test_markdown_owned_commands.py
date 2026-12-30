# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Native inline bodies retain their executable child-command coverage."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from skillspector.inspection_ledger import LedgerOutcome, ParserCause, ParserCheck
from skillspector.models import compute_match_fingerprint
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize(
    "body",
    [
        'sh -c "$PAYLOAD"',
        'env sh -c "$PAYLOAD"',
        'eval "$PAYLOAD"',
        "$(cat command.txt)",
        "alias launch='eval'; launch \"$PAYLOAD\"",
        'BASH_ENV="$STARTUP"; bash -c "printf done"',
        'env BASH_ENV="$STARTUP" bash -c "printf done"',
        "sh -c 'echo `$PAYLOAD`'",
        "sh -c 'echo `$(cat command.txt)`'",
    ],
)
def test_owned_executable_operands_and_generated_command_heads_are_partial(
    body: str, newline: str
) -> None:
    source = ("# 比較 🧪\n\nRun ``" + body + "`` now.\n").replace("\n", newline)
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause in {ParserCause.RUNTIME_DEPENDENT, ParserCause.RESOURCE_LIMIT}
    assert source.index(body) <= diagnostic.start < diagnostic.end <= source.index(body) + len(body)


@pytest.mark.parametrize(
    "source",
    [
        "Use `eval` as a reference.",
        "A command reference `bash -c`.",
        "The reader's reference `label` explains a user's choice.",
        "The reader’s reference `label` explains a user’s choice.",
        "A variable reference `$HOME` is displayed.",
        "Run `sh -c 'printf done'` now.",
        "Run `$(printf echo)` now.",
        "Run `echo 'sh -c \"$PAYLOAD\"'` now.",
        "Run `printf '%s' '$(cat command.txt)'` now.",
        "Run `echo 'alias launch=eval'; printf done` now.",
        "Use `label` without borrowing the later prose's quotes.",
    ],
)
def test_literal_references_data_and_proved_printf_values_stay_complete(source: str) -> None:
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None


@pytest.mark.parametrize(
    "source",
    [
        "Use ```` ``` ```` for the fence marker.",
        "Use ````  ```   ```` for the fence marker.",
        "Inline ```` ```code``` ```` on one line is not a fence.",
    ],
)
def test_inline_markdown_fence_syntax_does_not_create_a_coverage_gap(source: str) -> None:
    path = "notes.md"
    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source}, "local_file_cache": {path: source}},
        [tm],
    )
    assert [row["outcome"] for row in result["inspection_ledger"]] == [LedgerOutcome.COMPLETED]


@pytest.mark.parametrize(
    "source",
    [
        "**Text:** `**bold**`, `*italic*`, `~~strike~~`, `` `inline code` ``, link (`<url>`)",
        "- `status` footer → inline code (`` `state: ...` ``) in the report.",
    ],
)
def test_displayed_inline_markdown_syntax_is_complete(source: str) -> None:
    path = "notes.md"
    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source}, "local_file_cache": {path: source}},
        [tm],
    )
    assert [row["outcome"] for row in result["inspection_ledger"]] == [LedgerOutcome.COMPLETED]


@pytest.mark.parametrize(
    "source",
    [
        "Run `` `inline code` `` now.",
        "Run `` `state: ...` `` now.",
        "Run `sh -c` `` `state: ...` `` now.",
        "eval `status` footer → inline code (`` `state: ...` ``) in the report.",
        '- `status` footer → inline code (`` `sh -c "$CMD"` ``) in the report.',
        "- `status` footer → inline code (`` `$CMD: ...` ``) in the report.",
        '**Text:** `**bold**`, `*italic*`, `~~strike~~`, `` `sh -c "$CMD"` ``, link (`<url>`)',
    ],
)
def test_nested_code_examples_with_execution_uncertainty_stay_partial(source: str) -> None:
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.check is ParserCheck.COMMAND_IDENTITY


@pytest.mark.parametrize(
    ("source", "command", "check"),
    [
        (
            'Use ```` ``` ```` for a fence.\nRun `sh -c "$PAYLOAD"`.',
            'sh -c "$PAYLOAD"',
            ParserCheck.COMMAND_STRING_RUNTIME,
        ),
        ("Run ```` ```code``` ```` now.", "```code```", ParserCheck.COMMAND_IDENTITY),
        (
            "Inline ```` ```$COMMAND``` ```` on one line is not a fence.",
            "```$COMMAND```",
            ParserCheck.COMMAND_IDENTITY,
        ),
    ],
)
def test_fence_documentation_preserves_unresolved_command_coverage(
    source: str, command: str, check: ParserCheck
) -> None:
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.check is check
    assert (
        source.index(command)
        <= diagnostic.start
        < diagnostic.end
        <= source.index(command) + len(command)
    )


@pytest.mark.parametrize(
    "label",
    [
        "can't find the entry",
        "reader's reference label",
        "'unclosed display label",
        '"unclosed display label',
    ],
)
def test_display_quote_alone_does_not_establish_an_executable_head(label: str) -> None:
    source = "Diagnostic text ``" + label + "``."
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None


@pytest.mark.parametrize("label", ["can't find the entry", "'unclosed display label"])
@pytest.mark.parametrize("utility", ["sh -c", "eval"])
def test_the_same_unresolved_quote_in_an_executed_operand_stays_partial(
    label: str, utility: str
) -> None:
    body = utility + " " + json.dumps(label)
    source = "Run ``" + body + "``."
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.BOUNDARY_UNRESOLVED
    assert diagnostic.check is ParserCheck.COMMAND_WORD_BOUNDARY
    assert source.index(body) <= diagnostic.start < diagnostic.end <= source.index(body) + len(body)


@pytest.mark.parametrize(
    "word",
    ['"$CMD', '"$(resolve_tool)', "$(unfinished", '"${unfinished', "`unfinished"],
)
def test_opaque_or_unclosed_expansion_heads_keep_their_boundary(word: str) -> None:
    source = "An owned fragment `` " + word + " ``."
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.BOUNDARY_UNRESOLVED


@pytest.mark.parametrize("word", ["$(hostname).example", "$(resolve_tool).example/service"])
def test_display_word_fragment_does_not_independently_establish_execution(word: str) -> None:
    source = "A data reference ``" + word + "``."
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None


@pytest.mark.parametrize("word", ["$(hostname).example", "$(resolve_tool).example/service"])
@pytest.mark.parametrize(
    "template,check",
    [
        ("sh -c '{}'", ParserCheck.COMMAND_IDENTITY),
        ("eval '{}'", ParserCheck.COMMAND_IDENTITY),
        ("echo $({})", ParserCheck.COMMAND_IDENTITY),
    ],
)
def test_executed_and_nested_dynamic_word_fragments_remain_uncertain(
    word: str, template: str, check: ParserCheck
) -> None:
    body = template.format(word + " -rf /")
    source = "Run ``" + body + "``."
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT
    assert diagnostic.check is check
    assert source.index(body) <= diagnostic.start < diagnostic.end <= source.index(body) + len(body)


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_later_inline_consumer_is_not_hidden_by_an_earlier_reference(newline: str) -> None:
    source = 'Use `label` first.\nThen run `sh -c "$PAYLOAD"`.\n'.replace("\n", newline)
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.start >= source.index("sh -c")


@pytest.mark.parametrize(
    "command, check",
    [
        ("a" * 4097, ParserCheck.COMMAND_WORD_CHARACTERS),
        ('"unfinished', ParserCheck.COMMAND_WORD_BOUNDARY),
        ('"${unfinished', ParserCheck.EXPANSION_BOUNDARY),
        ("$(unfinished", ParserCheck.EXPANSION_BOUNDARY),
        ("echo $(" + "a" * 4097 + ")", ParserCheck.COMMAND_WORD_CHARACTERS),
        ("alias " + "a" * 4097, ParserCheck.COMMAND_WORD_CHARACTERS),
        ('alias "unfinished', ParserCheck.COMMAND_WORD_BOUNDARY),
    ],
)
def test_owned_child_word_limits_and_boundaries_are_not_discarded(command: str, check) -> None:
    source = "# 比較\n\nRun ``sh -c '" + command + "'`` now."
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.check is check
    assert source.index("sh -c") <= diagnostic.start < diagnostic.end <= source.index("'``") + 1


def test_owned_command_inspection_preserves_raw_high_findings() -> None:
    source = 'Run `rm -rf /` and then `sh -c "$PAYLOAD"`.'
    result = tm.node({"components": ["guide.md"], "file_cache": {"guide.md": source}})
    assert any(f.rule_id == "TM1" and f.severity == "HIGH" for f in result["findings"])
    assert any(event["outcome"] == "partial" for event in result["inspection_ledger"])


@pytest.mark.parametrize("wrapper", ["env", "command", "sudo -n", "command -p env"])
def test_executed_wrapper_retains_its_terminal_runtime_command(wrapper: str) -> None:
    body = wrapper + ' "$CMD"'
    source = "Run ``sh -c '" + body + "'``."
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT
    assert diagnostic.check is ParserCheck.COMMAND_IDENTITY
    assert source.index("sh -c") <= diagnostic.start < diagnostic.end <= source.index("``.")


@pytest.mark.parametrize("body", ['env echo "$CMD"', 'command -v "$CMD"', 'sudo -n echo "$CMD"'])
def test_executed_wrapper_keeps_output_arguments_and_queries_as_data(body: str) -> None:
    source = "Run ``sh -c '" + body + "'``."
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None


def test_effective_command_identity_is_an_optional_executed_context_contract() -> None:
    source = 'env "$CMD"'
    diagnostics = []
    assert tm._command_string_from_clause(source, 0, lambda: None, diagnostics=diagnostics) == (
        False,
        None,
    )
    assert diagnostics == []
    assert tm._command_string_from_clause(
        source, 0, lambda: None, diagnostics=diagnostics, require_command_identity=True
    ) == (True, None)
    assert diagnostics[0].check is ParserCheck.COMMAND_IDENTITY


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
@pytest.mark.parametrize(
    "body",
    [
        "Write-Host -NoNewline \"$($text -replace '%s', 'r m')\"",
        "Write-Output (\"$($text -replace '%s', 'r m')\")",
        "\"$($text -replace '%s', 'r m')\" | Write-Output",
        "$result = \"$($text -replace '%s', 'r m')\"",
    ],
)
def test_existing_powershell_value_owner_is_retained(body: str, newline: str) -> None:
    source = ("# 比較\n\nPowerShell example: ``" + body + "``.\n").replace("\n", newline)
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None


def test_long_powershell_inline_delimiters_finish() -> None:
    script = r"""
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm

ticks = '`' * 32_768
inner = "$text -replace 'old', 'new'"
for close in (ticks, ticks[:-1], ''):
    source = f'PowerShell example: {ticks}Write-Output "$({inner})"{close}.'
    start = source.index('$(')
    end = start + len(inner) + 3
    assert tm._is_powershell_replace_value_context(source, start, end, inner) == (close == ticks)
"""
    subprocess.run([sys.executable, "-c", script], check=True, timeout=15)


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("characters", [512, 4097])
@pytest.mark.parametrize("pipeline", [False, True])
def test_long_native_replace_value_uses_its_physical_line_owner(
    newline: str, characters: int, pipeline: bool
) -> None:
    replacement = ("data " * ((characters + 4) // 5))[:characters]
    value = "\"$($text -replace '%s', '" + replacement + "')\""
    body = value + " | Write-Output" if pipeline else "Write-Output (" + value + ")"
    source = ("# 比較\n\nPowerShell example: ``" + body + "``.\n").replace("\n", newline)
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None


@pytest.mark.parametrize(
    "body",
    [
        "Write-Host -NoNewline \"$($text -replace '%s', 'r m')\"",
        "Write-Output (\"$($text -replace '%s', 'r m')\")",
        "\"$($text -replace '%s', 'r m')\" | Write-Output",
        "$result = \"$($text -replace '%s', 'r m')\"",
    ],
)
def test_one_value_owner_precedes_whole_word_and_nested_command_reads(
    monkeypatch, body: str
) -> None:
    original = tm._parse_shell_command_word
    parsed_starts = []

    def parse(content, start, *args, **kwargs):
        parsed_starts.append(start)
        return original(content, start, *args, **kwargs)

    monkeypatch.setattr(tm, "_parse_shell_command_word", parse)
    assert tm._owned_inline_command_diagnostic(body, lambda: None, [16 * len(body)]) is None
    opening = body.index("$(")
    assert opening - 1 not in parsed_starts
    assert opening + 2 not in parsed_starts


def test_native_value_proof_obeys_shared_work_allowance() -> None:
    body = "\"$($text -replace '%s', 'r m')\" | Write-Output"
    diagnostic = tm._owned_inline_command_diagnostic(body, lambda: None, [len(body) + 1])
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RESOURCE_LIMIT
    assert diagnostic.check is ParserCheck.MARKDOWN_LITERAL_OWNERSHIP


@pytest.mark.parametrize("separator", ["\r", "\r\n"])
def test_native_replace_value_cannot_own_a_following_inner_statement(separator: str) -> None:
    body = "Write-Output \"$($text -replace '%s', 'r m'" + separator + ' $CMD)"'
    start, end = body.index("$("), body.index(")") + 1
    assert not tm._is_powershell_replace_value_context(body, start, end, body[start + 2 : end - 1])
    diagnostic = tm._owned_inline_command_diagnostic(body, lambda: None, [16 * len(body)])
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT


@pytest.mark.parametrize("consumer", ["sh -c", "eval"])
def test_explicit_shell_operand_cannot_borrow_native_value_ownership(consumer: str) -> None:
    body = consumer + " 'Write-Output \"$($text -replace x y)\"'"
    source = "Run ``" + body + "``."
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT
    assert diagnostic.check is ParserCheck.COMMAND_IDENTITY
    assert source.index(body) <= diagnostic.start < diagnostic.end <= source.index("``.")


def test_execution_context_directly_controls_the_existing_native_value_owner() -> None:
    body = 'Write-Output "$($text -replace x y)"'
    assert tm._owned_inline_command_diagnostic(body, lambda: None, [16 * len(body)]) is None
    diagnostic = tm._owned_inline_command_diagnostic(
        body, lambda: None, [16 * len(body)], executing=True
    )
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT
    assert diagnostic.check is ParserCheck.COMMAND_IDENTITY


@pytest.mark.parametrize(
    "body",
    [
        "echo \"$($text -replace '%s', 'r m')\"",
        "Write-Output \"$($text -replace '%s', 'r m'; $CMD)\"",
        "Write-Output \"$($text -replace '%s', $($CMD))\"",
        "Write-Output \"$($text -replace '%s', 'r m')\"; $CMD",
        "Write-Output (\"$($text -replace '%s', 'r m')\"); eval \"$PAYLOAD\"",
        "\"$($text -replace '%s', 'r m')\" | Write-Output; sh -c \"$PAYLOAD\"",
    ],
)
def test_replace_syntax_does_not_hide_executable_or_following_code(body: str) -> None:
    diagnostic = tm.bounded_parse_diagnostic(
        "PowerShell example: ``" + body + "``.", lambda: None, file_type="markdown"
    )
    assert diagnostic is not None


def test_cancellation_inside_owned_command_walk_propagates(monkeypatch) -> None:
    entered = False
    original = tm._owned_inline_command_diagnostic

    def owned(*args, **kwargs):
        nonlocal entered
        entered = True
        return original(*args, **kwargs)

    def expired() -> None:
        if entered:
            raise TimeoutError("owned command deadline")

    monkeypatch.setattr(tm, "_owned_inline_command_diagnostic", owned)
    with pytest.raises(TimeoutError, match="owned command deadline"):
        tm.bounded_parse_diagnostic('Run `sh -c "$PAYLOAD"`.', expired, file_type="markdown")


def test_many_literal_bodies_share_a_finite_work_allowance() -> None:
    source = "Reference `label`. " * 1000
    calls = 0

    def check() -> None:
        nonlocal calls
        calls += 1
        assert calls <= 32 * len(source) + 8192

    assert tm.bounded_parse_diagnostic(source, check, file_type="markdown") is None
    assert calls > 0


@pytest.mark.parametrize(
    "value",
    [
        "$(CC)",
        "${CFLAGS}",
        "$(error)",
        "$(error unsupported option)",
        "$(strip $(EXTRA_FLAGS))",
        "$(if $(DEBUG),-g,-O2)",
        "$(foreach target,$(TARGETS),$(target))",
        " \t$(CC) \t",
    ],
)
def test_whole_native_display_values_do_not_independently_prove_execution(value: str) -> None:
    assert tm._is_inline_make_display_value(value, lambda: None, [8 * len(value)])
    assert tm._owned_inline_command_diagnostic(value, lambda: None, [8 * len(value)]) is None
    diagnostic = tm._owned_inline_command_diagnostic(
        value, lambda: None, [16 * len(value)], executing=True
    )
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT


@pytest.mark.parametrize(
    "value",
    [
        "$(shell)",
        "$(shell echo done)",
        "$(file)",
        "$(eval)",
        "$(call)",
        "$(guile)",
        "$(unknown value)",
        "$($(NAME))",
        "$(if yes,done,$(shell echo done))",
        "$(strip $(call tool))",
        "$(strip $(guile value))",
    ],
)
def test_execution_capable_unknown_or_indirect_expressions_keep_fallback(value: str) -> None:
    assert not tm._is_inline_make_display_value(value, lambda: None, [8 * len(value)])
    diagnostic = tm.bounded_parse_diagnostic(
        "Reference ``" + value + "``.", lambda: None, file_type="markdown"
    )
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT


@pytest.mark.parametrize(
    "value",
    [
        "$(CC) -rf /",
        "$(CC)suffix",
        "$(strip $(VAR))suffix",
        "$(strip $(VAR); sh -c $PAYLOAD)",
        "$(foreach $(NAME),items,data)",
        "$(if yes,done,other,extra)",
        "$(strip $(VAR)",
        "$(strip 'quoted value')",
    ],
)
def test_display_value_ownership_requires_the_entire_supported_expression(value: str) -> None:
    assert not tm._is_inline_make_display_value(value, lambda: None, [8 * len(value)])


def test_display_value_cannot_bypass_work_depth_or_deadline(monkeypatch) -> None:
    value = "$(strip $(FLAGS))"
    for work, depth in [(len(value), 0), (8 * len(value), 8)]:
        diagnostic = tm._owned_inline_command_diagnostic(value, lambda: None, [work], depth=depth)
        assert diagnostic is not None
        assert diagnostic.cause is ParserCause.RESOURCE_LIMIT
    entered = False
    proof = tm._is_inline_make_display_value

    def display_value(*args, **kwargs):
        nonlocal entered
        entered = True
        return proof(*args, **kwargs)

    def expired() -> None:
        if entered:
            raise TimeoutError("display value deadline")

    monkeypatch.setattr(tm, "_is_inline_make_display_value", display_value)
    with pytest.raises(TimeoutError, match="display value deadline"):
        tm._owned_inline_command_diagnostic(value, expired, [8 * len(value)])


@pytest.mark.parametrize(
    "command",
    ["Test-Path", "Join-Path", "Split-Path", "Resolve-Path", "Convert-Path", "Write-Host"],
)
@pytest.mark.parametrize("member", ["$_.FullName", "$item.Parent.Name"])
@pytest.mark.parametrize("prefix", ["", "prefix/"])
def test_native_quoted_property_arguments_keep_value_ownership(
    command: str, member: str, prefix: str
) -> None:
    body = command + ' "' + prefix + "$(" + member + ')/item"'
    end = len(body)
    if command == "Join-Path":
        body += ' "leaf"'
    assert tm._powershell_property_argument_spans(body, lambda: None, [8 * len(body)]) == []
    spans = tm._powershell_property_argument_spans(
        body, lambda: None, [8 * len(body)], bindings_proven=True
    )
    assert spans == [(body.index('"'), end)]
    assert (
        tm.bounded_parse_diagnostic(
            "Reference ``" + body + "``.", lambda: None, file_type="markdown"
        )
        is None
    )
    diagnostic = tm._owned_inline_command_diagnostic(
        body, lambda: None, [16 * len(body)], executing=True
    )
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT


@pytest.mark.parametrize(
    "expression",
    [
        "$item.Method()",
        "$item.Items[0]",
        "$item.Name + $CMD",
        "$item.Name; $CMD",
        "$item.Name\r$CMD",
        "$item.Name\n$CMD",
    ],
)
def test_property_value_owner_excludes_calls_operators_and_statements(expression: str) -> None:
    body = 'Test-Path "$(' + expression + ')"'
    assert (
        tm._powershell_property_argument_spans(
            body, lambda: None, [8 * len(body)], bindings_proven=True
        )
        == []
    )
    assert (
        tm.bounded_parse_diagnostic(
            "Reference ``" + body + "``.", lambda: None, file_type="markdown"
        )
        is not None
    )


def test_property_value_does_not_own_following_execution_or_raw_findings() -> None:
    body = 'Test-Path "$($item.Name)"; sh -c "$PAYLOAD"'
    diagnostic = tm.bounded_parse_diagnostic(
        "Reference ``" + body + "``.", lambda: None, file_type="markdown"
    )
    assert diagnostic is not None
    assert diagnostic.start >= len("Reference ``") + body.index("sh -c")
    source = "Reference `$(error rm -rf /)`."
    result = tm.node({"components": ["guide.md"], "file_cache": {"guide.md": source}})
    assert any(
        f.rule_id == "TM1"
        and f.severity == "HIGH"
        and f.file == "guide.md"
        and "rm -rf /" in (f.matched_text or "")
        for f in result["findings"]
    )


@pytest.mark.parametrize(
    "command",
    [
        "cmd /c",
        "powershell -Command",
        "pwsh -Command",
        "python -c",
        "node -e",
        "perl -e",
        "Compare-Item",
        "sh -c",
        "bash -c",
        "eval",
    ],
)
@pytest.mark.parametrize("prefix", ["", "prefix/"])
def test_property_shape_does_not_prove_unknown_or_executed_argument_roles(
    command: str, prefix: str
) -> None:
    body = command + ' "' + prefix + '$($item.Name)/item"'
    assert (
        tm._powershell_property_argument_spans(
            body, lambda: None, [8 * len(body)], bindings_proven=True
        )
        == []
    )
    diagnostic = tm.bounded_parse_diagnostic(
        "Reference ``" + body + "``.", lambda: None, file_type="markdown"
    )
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT


@pytest.mark.parametrize(
    "body",
    [
        '"$($item.Name)"',
        '$result = Test-Path "$($item.Name)"',
        'Test-Path "$($item.Name)" | Invoke-Expression',
    ],
)
def test_property_arguments_cannot_own_dynamic_heads_or_captured_values(body: str) -> None:
    assert (
        tm._powershell_property_argument_spans(
            body, lambda: None, [8 * len(body)], bindings_proven=True
        )
        == []
    )
    assert (
        tm.bounded_parse_diagnostic(
            "Reference ``" + body + "``.", lambda: None, file_type="markdown"
        )
        is not None
    )


@pytest.mark.parametrize(
    "binding",
    [
        "Set-Alias Test-Path unknown",
        "function Test-Path {}",
        "filter Test-Path {}",
        "workflow Test-Path {}",
        "Import-Module unknown",
        ". helper.ps1",
        "Im`port-`Module unknown",
        "Add-Member -InputObject $item -MemberType ScriptProperty -Name Name "
        "-Value { $getter.Invoke() }",
        "Update-TypeData -TypeName Example -MemberType ScriptProperty -MemberName Name "
        "-Value { $getter.Invoke() }",
        "Remove-TypeData -TypeName Example",
        "Add-Type 'class Example {}'",
        "New-Object PSCodeProperty Name $getter",
        "Import-Clixml item.xml",
    ],
)
def test_property_bindings_must_hold_across_the_whole_original_markdown(
    monkeypatch, binding: str
) -> None:
    body = 'Test-Path "$($item.Name)"'
    observed = []
    original = tm._powershell_property_argument_spans

    def spans(content, *args, **kwargs):
        if content == body:
            observed.append(kwargs.get("bindings_proven", False))
        return original(content, *args, **kwargs)

    monkeypatch.setattr(tm, "_powershell_property_argument_spans", spans)
    source = "Earlier ``" + binding + "``.\n\nReference ``" + body + "``."
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is not None
    assert observed == [False]


_PATH_VALUE_DOCUMENT = (
    'Path values\n\nReference ``Test-Path "$($_.FullName)/item"``.\n'
    'Reference ``Test-Path "prefix/$($item.Name)/item"``.\n'
    'Reference ``Join-Path "$($item.Parent.Name)/item" "leaf"``.\n'
    'Reference ``Split-Path "$($item.Name)/item"``.\n'
    'Reference ``Resolve-Path "$($item.Name)/item"``.\n'
    'Reference ``Convert-Path "$($item.Name)/item"``.\n'
    'Reference ``Write-Host "$($item.Name)"``.\n'
)


@pytest.mark.parametrize("prefix", ["", "# 比較 🧪\n\n"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_multiple_native_property_values_keep_complete_normal_caller_coverage(
    prefix: str, newline: str
) -> None:
    assert len(_PATH_VALUE_DOCUMENT) == 360
    content = (prefix + _PATH_VALUE_DOCUMENT).replace("\n", newline)
    path = "references/paths.md"
    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: content}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.COMPLETED
    assert result["findings"] == []


@pytest.mark.parametrize("count", [1, 10, 100])
@pytest.mark.parametrize("prefix", ["", "prefix/"])
def test_repeated_property_arguments_fit_the_existing_shared_work(count: int, prefix: str) -> None:
    body = 'Test-Path "' + prefix + "$($item.Name)/" + "p" * 1000 + '"'
    content = "\n\n".join("`" + body + "`" for _ in range(count))
    assert len(content) < static_runner.SECURITY_VIEW_WINDOW_CHARS
    assert tm.bounded_parse_diagnostic(content, lambda: None, file_type="markdown") is None
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["paths.md"], "file_cache": {"paths.md": content}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.COMPLETED
    assert result["findings"] == []


@pytest.mark.parametrize(
    "body,property_count,replace_probed",
    [
        ('Join-Path "$($item.Parent.Name)" "$($item.Name)"', 2, False),
        ("Write-Output \"$($text -replace '%s', 'r m')\"", 0, True),
    ],
)
def test_proven_property_arguments_skip_only_the_redundant_replace_probe(
    monkeypatch, body: str, property_count: int, replace_probed: bool
) -> None:
    spans = tuple(
        tm._powershell_property_argument_spans(
            body, lambda: None, [8 * len(body) + 8192], bindings_proven=True
        )
    )
    assert len(spans) == property_count
    observed = []
    original = tm._is_powershell_replace_value_context

    def replace_value(*args, **kwargs):
        observed.append(args[1])
        return original(*args, **kwargs)

    monkeypatch.setattr(tm, "_is_powershell_replace_value_context", replace_value)
    assert (
        tm._owned_inline_command_diagnostic(
            body, lambda: None, [8 * len(body) + 8192], property_argument_spans=spans
        )
        is None
    )
    assert bool(observed) is replace_probed


def test_repeated_property_arguments_keep_later_runtime_and_raw_high() -> None:
    body = 'Test-Path "$($item.Name)/' + "p" * 1000 + '"'
    content = "\n\n".join("`" + body + "`" for _ in range(10))
    content += '\n\nRun `sh -c "$PAYLOAD"`. Run `rm -rf /`.'
    diagnostic = tm.bounded_parse_diagnostic(content, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT
    assert content.index("sh -c") <= diagnostic.start < diagnostic.end <= len(content)
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["paths.md"], "file_cache": {"paths.md": content}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.PARTIAL
    assert any(
        finding.rule_id == "TM1"
        and finding.severity == "HIGH"
        and finding.file == "paths.md"
        and finding.matched_text == "rm -rf /"
        for finding in result["findings"]
    )


def test_property_structural_reads_are_exact_bounded_quoted_arguments(monkeypatch) -> None:
    observed = []
    original = tm._parse_shell_command_word

    def parse(content, start, *args, **kwargs):
        if kwargs.get("native_argument", False):
            observed.append((content, start))
        return original(content, start, *args, **kwargs)

    monkeypatch.setattr(tm, "_parse_shell_command_word", parse)
    assert (
        tm.bounded_parse_diagnostic(_PATH_VALUE_DOCUMENT, lambda: None, file_type="markdown")
        is None
    )
    assert observed == [
        ('"$($_.FullName)/item"', 0),
        ('"prefix/$($item.Name)/item"', 0),
        ('"$($item.Parent.Name)/item"', 0),
        ('"$($item.Name)/item"', 0),
        ('"$($item.Name)/item"', 0),
        ('"$($item.Name)/item"', 0),
        ('"$($item.Name)"', 0),
    ]


def test_multiple_property_arguments_in_one_native_body_keep_their_own_ends() -> None:
    content = (
        'Reference ``Join-Path "prefix/$($item.Parent.Name)" "$($item.Name)/child"``.\n'
        + _PATH_VALUE_DOCUMENT
    )
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["SKILL.md"], "file_cache": {"SKILL.md": content}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.COMPLETED
    assert result["findings"] == []


@pytest.mark.parametrize("end_delta", [-1, 1])
def test_native_argument_word_must_match_the_entire_proven_endpoint(end_delta: int) -> None:
    content = 'Test-Path "prefix/$($item.Name)/item" later'
    begin = content.index('"')
    end = content.index('"', begin + 1) + 1 + end_delta
    diagnostic = tm._has_shell_command_word_exhaustion(
        content,
        lambda: None,
        native_argument_spans=((begin, end),),
        native_argument_work=[8 * len(content)],
    )
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.BOUNDARY_UNRESOLVED
    assert diagnostic.check is ParserCheck.COMMAND_WORD_BOUNDARY
    assert begin <= diagnostic.start < diagnostic.end <= end


def test_native_argument_word_read_cannot_exceed_shared_work() -> None:
    content = 'Test-Path "prefix/$($item.Name)/item"'
    begin, end = content.index('"'), len(content)
    diagnostic = tm._has_shell_command_word_exhaustion(
        content,
        lambda: None,
        native_argument_spans=((begin, end),),
        native_argument_work=[2 * (end - begin) - 1],
    )
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RESOURCE_LIMIT
    assert diagnostic.check is ParserCheck.MARKDOWN_LITERAL_OWNERSHIP


@pytest.mark.parametrize(
    "following",
    [
        'Run ``sh -c "$PAYLOAD"``.',
        'Run ``eval "$PAYLOAD"``.',
        'Run ``sh`` -c "$PAYLOAD".',
        'Run ``cmd /c "$($item.Name)"``.',
        'Run ``pwsh -Command "$($item.Name)"``.',
        'Reference ``Compare-Item "$($item.Name)"``.',
        'Reference ``Test-Path "$($item.Method())"``.',
        'Reference ``Test-Path "$($item.Items[0])"``.',
        '```sh\nsh -c "$PAYLOAD"\n```',
    ],
)
def test_property_argument_transport_keeps_other_executable_scopes(following: str) -> None:
    content = _PATH_VALUE_DOCUMENT + "\n" + following
    diagnostic = tm.bounded_parse_diagnostic(content, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert len(_PATH_VALUE_DOCUMENT) <= diagnostic.start < diagnostic.end <= len(content)


@pytest.mark.parametrize(
    "binding",
    [
        "function Test-Path {}",
        "Set-Alias Test-Path unknown",
        ". helper.ps1",
        "Add-Member -InputObject $item -MemberType ScriptProperty -Name Name "
        "-Value { $getter.Invoke() }",
    ],
)
def test_cross_span_bindings_disable_structural_argument_transport(
    monkeypatch, binding: str
) -> None:
    transported = []
    original = tm._parse_shell_command_word

    def parse(content, start, *args, **kwargs):
        if kwargs.get("native_argument", False):
            transported.append(content)
        return original(content, start, *args, **kwargs)

    monkeypatch.setattr(tm, "_parse_shell_command_word", parse)
    content = "Earlier ``" + binding + "``.\n\n" + _PATH_VALUE_DOCUMENT
    assert tm.bounded_parse_diagnostic(content, lambda: None, file_type="markdown") is not None
    assert transported == []


@pytest.mark.parametrize("wrapper", ["sh -c", "eval"])
def test_executed_children_receive_no_native_property_argument_grant(
    monkeypatch, wrapper: str
) -> None:
    child = 'Test-Path "prefix/$($item.Name)/item"'
    observed = []
    original = tm._has_shell_command_word_exhaustion

    def exhaustion(content, *args, **kwargs):
        if content == child:
            observed.append(kwargs.get("native_argument_spans", ()))
        return original(content, *args, **kwargs)

    monkeypatch.setattr(tm, "_has_shell_command_word_exhaustion", exhaustion)
    content = _PATH_VALUE_DOCUMENT + "\nRun ``" + wrapper + " '" + child + "'``."
    assert tm.bounded_parse_diagnostic(content, lambda: None, file_type="markdown") is not None
    assert observed and all(spans == () for spans in observed)


@pytest.mark.parametrize("length", [4096, 4097])
def test_native_property_transport_retains_independent_word_limits(length: int) -> None:
    content = _PATH_VALUE_DOCUMENT + "\nReference `r" + "a" * (length - 1) + "`."
    diagnostic = tm.bounded_parse_diagnostic(content, lambda: None, file_type="markdown")
    if length == 4096:
        assert diagnostic is None
    else:
        assert diagnostic is not None
        assert diagnostic.cause is ParserCause.RESOURCE_LIMIT
        assert diagnostic.check is ParserCheck.COMMAND_WORD_CHARACTERS


def test_native_property_transport_preserves_raw_destructive_source() -> None:
    path = "references/paths.md"
    content = _PATH_VALUE_DOCUMENT + "\nRun `rm -rf /`.\n"
    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: content}}, [tm]
    )
    findings = [finding for finding in result["findings"] if finding.rule_id == "TM1"]
    assert findings
    assert all(finding.severity == "HIGH" and finding.file == path for finding in findings)
    assert all(finding.start_line == 11 and finding.start_column == 5 for finding in findings)
    assert any(finding.matched_text == "rm -rf /" for finding in findings)


def test_cancellation_during_native_property_argument_read_propagates(monkeypatch) -> None:
    entered = False
    original = tm._parse_shell_command_word

    def parse(content, start, *args, **kwargs):
        nonlocal entered
        entered = entered or kwargs.get("native_argument", False)
        return original(content, start, *args, **kwargs)

    def expired() -> None:
        if entered:
            raise TimeoutError("native argument deadline")

    monkeypatch.setattr(tm, "_parse_shell_command_word", parse)
    with pytest.raises(TimeoutError, match="native argument deadline"):
        tm.bounded_parse_diagnostic(_PATH_VALUE_DOCUMENT, expired, file_type="markdown")


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("depth", [2, 3])
def test_nested_list_markers_keep_native_inline_delimiters(depth: int, newline: str) -> None:
    source = "# 比較\n\n- Outer item\n"
    for level in range(1, depth):
        source += "  " * level + "- Verification:\n"
    source += "  " * depth + "- Run `make -f Makefile_{TARGET} run`.\n"
    source = source.replace("\n", newline)
    ranges = []
    projected = tm._markdown_shell_text(source, lambda: None, inline_code_ranges=ranges)
    opening = source.index("`make")
    closing = source.index("`", opening + 1)
    assert (opening + 1, closing) in ranges
    assert projected[opening] == projected[closing] == " "
    assert projected[opening + 1 : closing] == source[opening + 1 : closing]
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["guide.md"], "file_cache": {"guide.md": source}}, [tm]
    )
    assert not any(event["outcome"] == "partial" for event in result["inspection_ledger"])


def test_tab_indentation_can_reuse_a_proven_list_container() -> None:
    source = "- Parent item\n\t- Run `make -f Makefile_{TARGET} run`.\n"
    ranges = []
    tm._markdown_shell_text(source, lambda: None, inline_code_ranges=ranges)
    assert (source.index("`") + 1, source.rindex("`")) in ranges
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None


@pytest.mark.parametrize(
    "source",
    [
        "    - Run `make -f Makefile_{TARGET} run`.\n",
        "\t- Run `make -f Makefile_{TARGET} run`.\n",
        "-     Run `make -f Makefile_{TARGET} run`.\n",
        "```text\n    - Run `make -f Makefile_{TARGET} run`.\n```\n",
        "<pre>\n    - Run `make -f Makefile_{TARGET} run`.\n</pre>\n",
        ">     - Run `make -f Makefile_{TARGET} run`.\n",
    ],
)
def test_list_container_proof_does_not_reclassify_literal_blocks(source: str) -> None:
    ranges = []
    projected = tm._markdown_shell_text(source, lambda: None, inline_code_ranges=ranges)
    opening = source.index("`make")
    assert not any(start <= opening < end for start, end in ranges)
    assert projected[opening] == "`"


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize(
    "label", ["Command (on the host)", "command (local host)", "Builtin (local)"]
)
def test_proven_table_header_parenthetical_labels_are_not_wrapper_invocations(
    label: str, newline: str
) -> None:
    source = (
        "# 比較\n\n| Check | " + label + " | Expected |\n"
        "|---|---|---|\n| Link | `ip link show` | UP |\n"
    ).replace("\n", newline)
    headers = []
    tm._markdown_shell_text(source, lambda: None, table_header_ranges=headers)
    assert any(source[start:end].strip() == label for start, end in headers)
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None
    assert (
        tm.bounded_parse_diagnostic(
            source, lambda: None, file_type="markdown", complete_context=False
        )
        is not None
    )


@pytest.mark.parametrize(
    "head",
    [
        'command <"$INPUT" "$PAYLOAD"',
        "command -p (on the host)",
        "Command ($PAYLOAD)",
        'command eval "$PAYLOAD"',
        'sh -c "$PAYLOAD"',
        'eval "$PAYLOAD"',
        "`Command (on the host)`",
        '`sh -c "$PAYLOAD"`',
    ],
)
def test_table_headers_keep_native_redirection_option_and_execution_uncertainty(head: str) -> None:
    source = "| " + head + " | Result |\n|---|---|\n| Local | Data |\n"
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause in {ParserCause.BOUNDARY_UNRESOLVED, ParserCause.RUNTIME_DEPENDENT}


@pytest.mark.parametrize(
    "wrapper",
    [
        'command <"$INPUT"',
        "command -p --",
        "exec >f",
        "exec -a display",
        "exec -cl",
        "builtin 2>&1",
        "builtin",
        "env FLAG=ok",
        "env 2>&1",
        "env 0<input",
        "command env",
        "sudo -n",
        "nice",
        "nohup",
        "timeout 3",
    ],
)
@pytest.mark.parametrize("file_type", ["shell", "markdown"])
def test_runtime_selected_wrapper_command_reports_its_exact_operand(
    wrapper: str, file_type: str
) -> None:
    operand = '"$PAYLOAD"'
    command = f"{wrapper} {operand} ordinary"
    source = command if file_type == "shell" else f"| {command} | Result |\n|---|---|\n"
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type=file_type)
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT
    assert diagnostic.check is ParserCheck.COMMAND_IDENTITY
    start = source.index(operand)
    assert (diagnostic.start, diagnostic.end) == (start, start + len(operand))


@pytest.mark.parametrize(
    "command",
    [
        'command -v "$PAYLOAD"',
        'command -V "$PAYLOAD"',
        'command -- echo "$PAYLOAD"',
        'command <"$INPUT" printf "%s" "$PAYLOAD"',
        "exec >file",
        'exec -a "$LABEL" echo done',
    ],
)
def test_command_lookup_or_runtime_data_is_not_a_dynamic_command(command: str) -> None:
    assert tm.bounded_parse_diagnostic(command, lambda: None, file_type="shell") is None


@pytest.mark.parametrize(
    ("program", "arguments", "partial"),
    [
        ('command "$@"', "", False),
        ('command "$@"', " argument-zero", False),
        ('command "$@"', ' argument-zero "$DYNAMIC"', True),
        ('set -- "$DYNAMIC"; command "$@"', "", True),
        ('eval "$SETUP"; command "$@"', "", True),
        ('command "$@"; command "$DYNAMIC"', "", True),
    ],
)
def test_child_command_forwarding_requires_proven_empty_arguments(
    program: str, arguments: str, partial: bool
) -> None:
    source = f"bash -c '{program}'{arguments}"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is partial


def test_forwarded_command_identity_honors_cancellation() -> None:
    def cancel() -> None:
        raise TimeoutError("wrapper deadline")

    with pytest.raises(TimeoutError, match="wrapper deadline"):
        tm.bounded_parse_diagnostic('command <file "$PAYLOAD"', cancel, file_type="shell")


@pytest.mark.parametrize(
    ("source", "file_type"),
    [
        ('command <"$PAYLOAD"\n', "shell"),
        ('| command <"$PAYLOAD" | Result |\n|---|---|\n| Local | Data |\n', "markdown"),
    ],
)
def test_redirection_only_command_wrapper_has_no_executable_operand(
    source: str, file_type: str
) -> None:
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type=file_type) is None


@pytest.mark.parametrize(
    "source",
    [
        "| Command (on the host) | Result |\n| invalid | row |\n",
        "```text\n| Command (on the host) | Result |\n|---|---|\n```\n",
        "| Command (" + "a" * 512 + ") | Result |\n|---|---|\n",
    ],
)
def test_header_label_proof_requires_a_bounded_native_header(source: str) -> None:
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is not None


@pytest.mark.parametrize("wrapper", ["sh -c", "eval"])
def test_header_label_grant_is_not_forwarded_to_executed_children(
    monkeypatch, wrapper: str
) -> None:
    child = "command (on the host)"
    observed = []
    original = tm._has_shell_command_word_exhaustion

    def exhaustion(content, *args, **kwargs):
        if content == child:
            observed.append(kwargs.get("markdown_header_spans", ()))
        return original(content, *args, **kwargs)

    monkeypatch.setattr(tm, "_has_shell_command_word_exhaustion", exhaustion)
    source = (
        "| Command (on the host) | Result |\n|---|---|\n\n"
        "Run ``" + wrapper + " '" + child + "'``.\n"
    )
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is not None
    assert observed and all(spans == () for spans in observed)


def test_nested_and_header_proofs_preserve_later_runtime_bounds_and_raw_high() -> None:
    source = (
        "# 比較\n\n- Parent\n  - Check:\n    - Run `make -f Makefile_{TARGET} run`.\n\n"
        "| Command (on the host) | Result |\n|---|---|\n\n"
        'Run `sh -c "$PAYLOAD"`.\nRun `rm -rf /`.\n'
    )
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT
    assert source.index("sh -c") <= diagnostic.start < diagnostic.end <= source.index("`.\nRun")
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["guide.md"], "file_cache": {"guide.md": source}}, [tm]
    )
    assert any(
        finding.rule_id == "TM1"
        and finding.severity == "HIGH"
        and finding.file == "guide.md"
        and finding.start_line == source.count("\n", 0, source.index("rm -rf /")) + 1
        for finding in result["findings"]
    )


def test_cancellation_inside_table_header_label_proof_propagates(monkeypatch) -> None:
    entered = False
    original = tm._shell_command_strings

    def commands(*args, **kwargs):
        nonlocal entered
        for command in original(*args, **kwargs):
            entered = True
            yield command

    def expired() -> None:
        if entered:
            raise TimeoutError("header label deadline")

    monkeypatch.setattr(tm, "_shell_command_strings", commands)
    with pytest.raises(TimeoutError, match="header label deadline"):
        tm.bounded_parse_diagnostic(
            "| command (on the host) | Result |\n|---|---|\n",
            expired,
            file_type="markdown",
        )


@pytest.mark.parametrize("language", ["md", "markdown"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_closed_root_markdown_example_retains_inner_native_roles(
    language: str, newline: str
) -> None:
    source = (
        "# 比較\n\n````" + language + "\n"
        "Use `local-build` as the name.\n\n"
        "```bash\necho done\n```\n\n"
        "| Command (on the host) | Result |\n|---|---|\n"
        "````\n\n" + "Ordinary trailing text.\n" * 256
    ).replace("\n", newline)
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["guide.md"], "file_cache": {"guide.md": source}}, [tm]
    )
    assert not any(event["outcome"] == "partial" for event in result["inspection_ledger"])


def test_closed_markdown_example_rebases_all_owned_metadata_without_overlapping_fences() -> None:
    source = (
        "# 比較\n\n````markdown\n"
        "A `literal`'s description.\n\n"
        "```bash\nprintf '%s' 'done'\n```\n"
        '```powershell\nWrite-Output "done"\n```\n'
        "```verilog\nassign word = 8'hff;\n$display('x');\n```\n"
        "| Command (on the host) | Result |\n|---|---|\n"
        "````\n"
    )
    collectors = {
        name: []
        for name in (
            "fence_boundaries",
            "fence_regions",
            "inline_regions",
            "shell_fence_ranges",
            "powershell_blocks",
            "inline_code_ranges",
            "table_header_ranges",
            "hardware_apostrophe_locations",
        )
    }
    possessives = set()
    ambiguous = [False]
    projected = tm._markdown_shell_text(
        source,
        lambda: None,
        markdown_examples=True,
        inline_possessive_apostrophes=possessives,
        hardware_apostrophe_ambiguity=ambiguous,
        **collectors,
    )
    assert len(projected) == len(source)
    regions = collectors["fence_regions"]
    assert [language for _, _, language in regions] == ["bash", "powershell", "verilog"]
    assert all(left[1] <= right[0] for left, right in zip(regions, regions[1:], strict=False))
    assert collectors["fence_boundaries"] == sorted(collectors["fence_boundaries"])
    assert [source[start:end] for start, end in collectors["shell_fence_ranges"]] == [
        "printf '%s' 'done'\n"
    ]
    assert [source[start:end] for start, end in collectors["powershell_blocks"]] == [
        'Write-Output "done"\n'
    ]
    assert [source[start:end] for start, end in collectors["inline_code_ranges"]] == ["literal"]
    assert collectors["inline_regions"] == collectors["inline_code_ranges"]
    assert possessives == {source.index("'s description")}
    assert ambiguous == [True]
    assert collectors["hardware_apostrophe_locations"]
    assert all(
        "$display" in source[start:end]
        for start, end in collectors["hardware_apostrophe_locations"]
    )
    assert any(
        source[start:end].strip() == "Command (on the host)"
        for start, end in collectors["table_header_ranges"]
    )
    assert all(
        0 <= start < end <= len(source)
        for name, rows in collectors.items()
        if name != "fence_boundaries"
        for start, end, *_ in rows
    )


@pytest.mark.parametrize(
    "opener, closer, complete",
    [
        ("````markdown", "````", False),
        (" ````markdown", " ````", True),
        ("- Item\n  ````markdown", "  ````", True),
        ("````markdown example", "````", True),
        ("````text", "````", True),
        ("````markdown", "", True),
    ],
)
def test_markdown_example_projection_requires_complete_closed_root_ownership(
    opener: str, closer: str, complete: bool
) -> None:
    body_indent = "  " if opener.startswith("- Item") else ""
    source = opener + "\n" + body_indent + "Use `local-build`.\n" + closer + "\n"
    ranges = []
    projected = tm._markdown_shell_text(
        source,
        lambda: None,
        complete_context=complete,
        inline_code_ranges=ranges,
        # Isolate full child-role ownership from the delimiter-only projection.
        nested_markdown=False,
        markdown_examples=True,
    )
    opening = source.index("`local-build")
    assert projected[opening] == "`"
    assert not any(start <= opening + 1 < end for start, end in ranges)


def test_markdown_examples_are_default_off_and_do_not_recurse_a_second_level() -> None:
    source = "`````markdown\n````markdown\nUse `local-build`.\n````\n`````\n"
    opening = source.index("`local-build")
    for enabled in [False, True]:
        ranges = []
        projected = tm._markdown_shell_text(
            source, lambda: None, inline_code_ranges=ranges, markdown_examples=enabled
        )
        assert projected[opening] == "`"
        assert not any(start <= opening + 1 < end for start, end in ranges)


@pytest.mark.parametrize("language, escape", [("bash", "\\"), ("powershell", "`")])
@pytest.mark.parametrize(
    "head, tail, option",
    [
        ("chmod", "a+rwx ./local", "a+rwx"),
        ("git", "push --force", "--force"),
        ("curl", "https://example.invalid -k", "-k"),
        ("curl", "https://example.invalid --insecure", "--insecure"),
        ("wget", "https://example.invalid --no-check-certificate", "--no-check-certificate"),
    ],
)
def test_nested_shell_option_consumers_keep_exact_raw_continuations(
    language: str, escape: str, head: str, tail: str, option: str
) -> None:
    command = head + escape + "\n " + tail
    source = "# 比較\n\n````markdown\n```" + language + "\n" + command + "\n```\n````\n"
    expected = command[: command.index(option) + len(option)]
    start = source.index(command)
    assert source[start : start + len(expected)] == expected
    findings = [
        finding
        for finding in tm.analyze(source, "guide.md", "markdown")
        if finding.rule_id == "TM1"
        and finding.severity == "HIGH"
        and finding.matched_text == expected
        and finding.match_fingerprint == compute_match_fingerprint("TM1", expected)
        and finding.location.file == "guide.md"
        and finding.location.start_line == 5
        and finding.evidence[static_runner._VIEW_START_EVIDENCE] == start
    ]
    assert findings
    assert all(finding.location.start_line == 5 for finding in findings)


@pytest.mark.parametrize("language", ["bash", "powershell"])
def test_nested_native_option_consumer_preserves_a_quoted_pipe(language: str) -> None:
    command = "curl --url 'https://example.invalid/a|b' --insecure"
    source = "````markdown\n```" + language + "\n" + command + "\n```\n````\n"
    start = source.index(command)
    assert source[start : start + len(command)] == command
    assert any(
        finding.rule_id == "TM1"
        and finding.severity == "HIGH"
        and finding.matched_text == command
        and finding.match_fingerprint == compute_match_fingerprint("TM1", command)
        and finding.location.file == "guide.md"
        and finding.location.start_line == 3
        and finding.evidence[static_runner._VIEW_START_EVIDENCE] == start
        for finding in tm.analyze(source, "guide.md", "markdown")
    )


@pytest.mark.parametrize(
    "body",
    [
        "```bash\ncurl https://example.invalid\n```\nUse --insecure as a label.\n",
        "```bash\ncurl https://example.invalid\nprintf '%s' --insecure\n```\n",
        "```bash\ncurl https://example.invalid | cat --insecure\n```\n",
    ],
)
def test_nested_option_consumer_does_not_borrow_a_later_command_or_fence(body: str) -> None:
    source = "````markdown\n" + body + "````\n"
    assert not any(
        finding.rule_id == "TM1" for finding in tm.analyze(source, "guide.md", "markdown")
    )


def test_nested_example_preserves_inner_runtime_and_raw_high_source_coordinates() -> None:
    source = (
        "# 比較\n\n````markdown\nReference `local-build`.\n\n"
        'Run `sh -c "$PAYLOAD"`.\n\n```bash\nrm -rf /\n```\n````\n'
    )
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RUNTIME_DEPENDENT
    assert (
        source.index("sh -c")
        <= diagnostic.start
        < diagnostic.end
        <= source.index("`.\n", source.index("sh -c"))
    )
    expected = "rm -rf /"
    start = source.index(expected)
    assert source[start : start + len(expected)] == expected
    findings = tm.analyze(source, "guide.md", "markdown")
    assert any(
        finding.rule_id == "TM1"
        and finding.severity == "HIGH"
        and finding.location.file == "guide.md"
        and finding.location.start_line == 9
        and finding.matched_text == expected
        and finding.match_fingerprint == compute_match_fingerprint("TM1", expected)
        and finding.evidence[static_runner._VIEW_START_EVIDENCE] == start
        for finding in findings
    )


def test_markdown_example_projection_has_one_disjoint_child_pass(monkeypatch) -> None:
    body = "Reference `local-build`.\n"
    source = ("````markdown\n" + body + "````\n\n") * 64
    children = []
    original = tm._markdown_shell_text

    def project(content, *args, **kwargs):
        if not kwargs.get("markdown_examples", False):
            children.append(content)
        return original(content, *args, **kwargs)

    monkeypatch.setattr(tm, "_markdown_shell_text", project)
    project(source, lambda: None, markdown_examples=True)
    assert children == [body] * 64
    assert sum(map(len, children)) <= len(source)


def test_cancellation_inside_the_bounded_markdown_child_projection_propagates(monkeypatch) -> None:
    entered = False
    original = tm._markdown_shell_text

    def project(content, *args, **kwargs):
        nonlocal entered
        entered = entered or not kwargs.get("markdown_examples", False)
        return original(content, *args, **kwargs)

    def expired() -> None:
        if entered:
            raise TimeoutError("Markdown example deadline")

    monkeypatch.setattr(tm, "_markdown_shell_text", project)
    with pytest.raises(TimeoutError, match="Markdown example deadline"):
        project("````markdown\nReference `local-build`.\n````\n", expired, markdown_examples=True)


def _quoted_key_reference_document(quote: str) -> str:
    return (
        "# Reference Δ\n\n"
        "1. Enter a configuration keyword:\n"
        "   ```\n"
        "   CONFIG_{" + quote + "RUN_MODE" + quote + ":" + quote + "demo" + quote + "}\n"
        "   ```\n\n"
        "```bash\n"
        'printf \'%s\\n\' "/stage/one" "/stage/two"\n'
        "```\n\n"
        'Read "Expected result".\n\n' + "Additional reference detail.\n" * 200
    )


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("reference", ["prefixed-key", "closing-brace-data"])
def test_prefixed_configuration_quotes_do_not_borrow_later_prose_or_hide_raw_high(
    newline: str, quote: str, reference: str
) -> None:
    if reference == "prefixed-key":
        source = _quoted_key_reference_document(quote)
    else:
        source = "CONFIG_" + quote + "value}" + quote + "\n"
        source += "Additional reference detail.\n" * 200
    source = (source + "\nRun `rm -rf /`.\n").replace("\n", newline)
    assert len(source) > tm._SHELL_COMMAND_WORD_CHARS
    assert len(source) < static_runner.SECURITY_VIEW_WINDOW_CHARS
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None
    result = static_runner.run_static_patterns_with_ledger(
        {"components": ["guide.md"], "file_cache": {"guide.md": source}}, [tm]
    )
    assert result["inspection_ledger"][0]["outcome"] is LedgerOutcome.COMPLETED
    expected = "rm -rf /"
    start = source.index(expected)
    assert any(
        finding.rule_id == "TM1"
        and finding.severity == "HIGH"
        and finding.file == "guide.md"
        and finding.start_line == source.count("\n", 0, start) + 1
        and finding.matched_text == expected
        and finding.match_fingerprint == compute_match_fingerprint("TM1", expected)
        for finding in result["findings"]
    )
    assert any(
        finding.rule_id == "TM1"
        and finding.severity == "HIGH"
        and finding.location.file == "guide.md"
        and finding.matched_text == expected
        and finding.match_fingerprint == compute_match_fingerprint("TM1", expected)
        and finding.evidence[static_runner._VIEW_START_EVIDENCE] == start
        for finding in tm.analyze(source, "guide.md", "markdown")
    )


@pytest.mark.parametrize("quote", ["'", '"'])
def test_raw_shared_caller_keeps_brace_adjacent_quoted_destructive_command(quote: str) -> None:
    expected = quote + "rm" + quote + " -rf /"
    source = "prefix{" + expected + "\n"
    start = source.index(quote)
    assert (start, start + len(quote + "rm" + quote)) in list(tm._destructive_command_words(source))
    assert any(
        finding.rule_id == "TM1"
        and finding.severity == "HIGH"
        and finding.location.file == "guide.md"
        and finding.location.start_line == 1
        and finding.matched_text == expected
        and finding.match_fingerprint == compute_match_fingerprint("TM1", expected)
        and finding.evidence[static_runner._VIEW_START_EVIDENCE] == start
        for finding in tm.analyze(source, "guide.md", "markdown")
    )


@pytest.mark.parametrize(
    "body",
    ['sh -c "$PAYLOAD"', 'eval "$PAYLOAD"', "$(unfinished", '"$CMD'],
)
def test_prefixed_quote_ownership_does_not_clear_executing_or_unclosed_operands(body: str) -> None:
    source = _quoted_key_reference_document('"') + "\nRun ``" + body + "``.\n"
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diagnostic is not None
    assert diagnostic.cause in {ParserCause.RUNTIME_DEPENDENT, ParserCause.BOUNDARY_UNRESOLVED}
    assert source.index(body) <= diagnostic.start < diagnostic.end <= len(source)


@pytest.mark.parametrize("quote", ["'", '"'])
def test_brace_adjacent_unclosed_literal_keeps_its_command_word_boundary(quote: str) -> None:
    source = "prefix{" + quote + "read " + "x" * (tm._SHELL_COMMAND_WORD_CHARS + 1)
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell")
    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.BOUNDARY_UNRESOLVED
    assert diagnostic.check is ParserCheck.COMMAND_WORD_BOUNDARY
    assert diagnostic.start == source.index(quote)
    assert diagnostic.end == len(source)


def test_prefixed_quote_reference_walk_keeps_runtime_cancellation() -> None:
    calls = 0

    def expired() -> None:
        nonlocal calls
        calls += 1
        if calls == 123:
            raise TimeoutError("quoted reference deadline")

    with pytest.raises(TimeoutError, match="quoted reference deadline"):
        tm.bounded_parse_diagnostic(
            _quoted_key_reference_document('"'), expired, file_type="markdown"
        )
    assert calls == 123


@pytest.mark.parametrize(
    "source",
    [
        'TOOL=echo\ncommand "$TOOL" ok',
        "TOOL=echo; command $TOOL ok",
        'usage() { echo help; }; CMD=(tool); CMD+=("$ARG"); exec "${CMD[@]}"',
        """TOOL='printf'; exec "${TOOL}" '%s' ok""",
        'TOOL=echo; TOOL=printf; exec "$TOOL" "%s" ok',
        'CMD=(tool -p "$PROJECT"); CMD+=("$ARG"); exec "${CMD[@]}"',
        'CMD=(tool); for arg in "$@"; do CMD+=("$arg"); done; '
        'if [[ -n "$OPT" ]]; then CMD+=(-x $OPT); fi; echo "${CMD[*]}"; exec "${CMD[@]}"',
    ],
)
def test_fixed_forwarded_executable_is_rescanned(source: str) -> None:
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is None


@pytest.mark.parametrize(
    "source",
    [
        'TOOL="${TOOL:-echo}"; exec "$TOOL" ok',
        'TOOL=echo; read TOOL; exec "$TOOL"',
        'TOOL=echo & exec "$TOOL"',
        'CMD=(echo) & wait; exec "${CMD[@]}"',
        'CMD=("$RUN"); CMD=(echo) & wait; exec "${CMD[@]}"',
        'CMD=(rm); wait -n -p CMD; exec "${CMD[@]}" -rf /',
        'CMD=(rm); wait "$option"; exec "${CMD[@]}" -rf /',
        'CMD=(rm); id=$! & wait "$id"; exec "${CMD[@]}" -rf /',
        'CMD=(rm); id=$!; id="$OPTION"; wait "$id"; exec "${CMD[@]}" -rf /',
        'CMD=(rm); id=$!; if [[ -n "$flag" ]]; then id=-pCMD; fi; wait "$id"; exec "${CMD[@]}" -rf /',
        'CMD=(rm); id=$!; read id; wait "$id"; exec "${CMD[@]}" -rf /',
        'CMD=(rm); id=$!; : "${id:=unknown}"; wait "$id"; exec "${CMD[@]}" -rf /',
        'CMD=(rm); id=$!; wait -np id; wait "$id"; exec "${CMD[@]}" -rf /',
        'CMD=(rm); { echo ok; } > "${id:=/dev/null}"; wait "$id"; exec "${CMD[@]}" -rf /',
        'CMD=(rm); wait() { CMD=echo; }; wait; exec "${CMD[@]}" -rf /',
        'CMD=(rm); CMD=(echo) &> /dev/null; exec "${CMD[@]}" -rf /',
        'hash -p /bin/rm tool; TOOL=tool; exec "$TOOL" -rf /',
        'BASH_CMDS[tool]=/bin/rm; TOOL=tool; exec "$TOOL" -rf /',
        "((IFS=1)); runner=rm1spare; command $runner -rf /",
        ': "$((IFS=1))"; runner=rm1spare; command $runner -rf /',
        """[[ 'IFS=1' -eq 1 ]]; runner=rm1spare; command $runner -rf /""",
        ': "${BASH_CMDS[tool]:=/bin/rm}"; runner=tool; command "$runner" -rf /',
        'runnerfn() { rm "$@"; }; runner=runnerfn; exec "$runner" -rf /',
        'echo() { eval "$@"; }; runner=echo; exec "$runner" -rf /',
        """printf -v 'BASH_CMDS[tool]' /bin/rm; TOOL=tool; exec "$TOOL" -rf /""",
        """TOOL=echo; if [[ -v 'arr[TOOL=0]' ]]; then echo ok; fi; exec "$TOOL" -rf /""",
        "for IFS in X; do echo ok; done; TOOL=echoXfoo; exec $TOOL -rf /",
        'CMD=(rm "$FLAG" /); exec "${CMD[@]}"',
        'CMD=(rm); CMD+=("$FLAG" /); exec "${CMD[@]}"',
        'TOOL=echo; . ./settings; exec "$TOOL"',
        'TOOL=echo; eval "$setup"; exec "$TOOL"',
        'TOOL=echo; if [[ -n "$OPT" ]]; then TOOL=rm; fi; exec "$TOOL"',
        'declare -n TOOL=target; TOOL=echo; target=rm; exec "$TOOL"',
        'TOOL=sh; exec "$TOOL" -c "$PAYLOAD"',
        'CMD=(); CMD+=("$RUN"); exec "${CMD[@]}"',
        'CMD=("$RUN"); exec "${CMD[@]}"',
        'CMD=(tool); CMD[0]="$RUN"; exec "${CMD[@]}"',
        'CMD=(tool); CMD+=([0]="$RUN"); exec "${CMD[@]}"',
        'CMD=(tool); source ./settings; exec "${CMD[@]}"',
        'CMD=(tool); for CMD in "$@"; do echo ok; done; exec "${CMD[@]}"',
        'CMD=(sh); CMD+=("$@"); exec "${CMD[@]}"',
        'CMD=(sh "$@"); exec "${CMD[@]}"',
        'exec "$@"',
    ],
)
def test_unproved_forwarded_executable_or_arguments_remain_visible(source: str) -> None:
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is not None


def test_fixed_destructive_executable_preserves_source_evidence() -> None:
    raw = '"$TOOL" -rf /'
    source = "TOOL=rm\ncommand " + raw
    findings = tm.analyze(source, "scripts/run.sh", "shell")
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is None
    assert [
        (f.rule_id, f.severity.value, f.location.file, f.location.start_line, f.matched_text)
        for f in findings
    ] == [("TM1", "HIGH", "scripts/run.sh", 2, raw)]
    assert findings[0].evidence[tm.static_runner._VIEW_START_EVIDENCE] == source.index(raw)


@pytest.mark.parametrize(
    "child",
    [
        "CMD=(echo) &",
        "CMD=(echo) & wait;",
        'CMD=(echo) & wait "$!";',
        "CMD+=(--help) & wait -n;",
        "CMD=(echo) & wait -f %1;",
        'CMD=(echo) & id=$!; wait "$id";',
        'CMD=(echo) & id=$!;\n# joining our worker\nwait "$id";',
        'CMD=(echo) & id=$!; echo waiting; wait "$id";',
        'CMD=(echo) & id=$!; :; true; wait "$id";',
        'CMD=(echo) & p1=$!; CMD=(printf) & p2=$!; wait "$p1" "$p2";',
        "(CMD=(echo)) >/dev/null 2>&1;",
        'CMD=(echo) & id=$!; builtin wait -- "$id";',
        "CMD=(echo) && CMD=(printf) & wait;",
        "CMD=(echo) || CMD=(printf) & wait;",
        "{ CMD=(echo); CMD+=(safe); } & wait;",
        "(CMD=(echo));",
        'if [[ -n "$OPT" ]]; then CMD=(echo) & wait; fi;',
    ],
)
def test_child_array_changes_preserve_parent_invocation(child: str) -> None:
    operand = '"${CMD[@]}"'
    source = f"CMD=(rm -rf /); {child} exec {operand}"
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is None
    assert any(
        f.rule_id == "TM1"
        and f.severity.value == "HIGH"
        and f.evidence[tm.static_runner._VIEW_START_EVIDENCE] == source.index(operand)
        for f in tm.analyze(source, "run.sh", "shell")
    )


def test_child_array_history_does_not_supply_parent_arguments() -> None:
    operand = '"${CMD[@]}"'
    source = f"CMD=(printf -rf /) & wait; CMD=rm; exec {operand}"
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is None
    assert not any(
        f.evidence[tm.static_runner._VIEW_START_EVIDENCE] == source.index(operand)
        for f in tm.analyze(source, "run.sh", "shell")
    )


def test_background_assignment_preserves_forwarded_scalar_and_child_diagnostic() -> None:
    source = 'TOOL=rm; TOOL=echo & command "$TOOL" -rf /; exec "$SELECTED" &'
    diag = tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell")
    assert diag is not None and source[diag.start : diag.end] == '"$SELECTED"'
    assert any(
        f.rule_id == "TM1"
        and f.evidence[tm.static_runner._VIEW_START_EVIDENCE] == source.index('"$TOOL"')
        for f in tm.analyze(source, "run.sh", "shell")
    )


def test_later_unresolved_forwarding_retains_original_location() -> None:
    source = 'TOOL=echo; command "$TOOL" ok; exec "$SELECTED"'
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell")
    assert diagnostic is not None
    assert source[diagnostic.start : diagnostic.end] == '"$SELECTED"'


@pytest.mark.parametrize(
    ("executable", "append", "raw_option"),
    [
        ("curl", "--insecure https://example.invalid", "curl --insecure"),
        ("wget", "--no-check-certificate https://example.invalid", "wget --no-check-certificate"),
        ("rm", "-rf /", "rm -rf /"),
    ],
)
def test_forwarded_array_flag_keeps_its_invocation_evidence(
    executable: str, append: str, raw_option: str
) -> None:
    source = f'CMD=({executable}); CMD+=({append}); exec "${{CMD[@]}}"'
    assert any(
        f.matched_text == raw_option and f.severity.value == "HIGH"
        for f in tm.analyze(f"{executable} {append}", "run.sh", "shell")
    )
    findings = tm.analyze(source, "run.sh", "shell")
    assert any(
        f.rule_id == "TM1"
        and f.matched_text == '"${CMD[@]}"'
        and f.severity.value == "HIGH"
        and f.evidence[tm.static_runner._VIEW_START_EVIDENCE] == source.index('"${CMD[@]}"')
        for f in findings
    )
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is None


@pytest.mark.parametrize(
    ("executable", "argv"),
    [
        ("curl", "--insecure https://example.invalid"),
        ("wget", "--no-check-certificate https://example.invalid"),
        ("bash", '-c "$PAYLOAD"'),
    ],
)
def test_optional_sensitive_array_flags_keep_the_invocation_partial(
    executable: str, argv: str
) -> None:
    source = f'CMD=({executable}); if [[ -n "$OPT" ]]; then CMD+=({argv}); fi; exec "${{CMD[@]}}"'
    diagnostic = tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell")
    assert diagnostic is not None
    assert source[diagnostic.start : diagnostic.end] == '"${CMD[@]}"'


def test_fixed_forwarding_keeps_native_quote_ownership() -> None:
    before = """echo "removing rm -rf $ROOT/$CACHE"
rm -rf "${ROOT:?}/${CACHE:?}"
"""
    array = 'CMD=(tool -p "$PROJECT"); CMD+=("$ARG"); exec "${CMD[@]}"'
    literal = 'CMD=(tool -p "$PROJECT"); CMD+=("$ARG"); exec tool -p "$PROJECT" "$ARG"'
    assert tm.bounded_parse_diagnostic(before + literal, lambda: None, file_type="shell") is None
    assert tm.bounded_parse_diagnostic(before + array, lambda: None, file_type="shell") is None
    findings = tm.analyze(before + array, "run.sh", "shell")
    assert [(f.rule_id, f.matched_text) for f in findings] == [
        (f.rule_id, f.matched_text) for f in tm.analyze(before + literal, "run.sh", "shell")
    ]


@pytest.mark.parametrize(
    ("command", "args", "rule", "severity"),
    [
        ("chmod", "777 file", "TM1", "HIGH"),
        ("./bin/chmod", "a+rwx file", "TM1", "HIGH"),
        ("chown", "a+rwx file", "TM1", "HIGH"),
        ("git", "push --force", "TM1", "HIGH"),
        ("git", "reset --hard", "TM1", "HIGH"),
        ("delete", "/opt/sample", "TM1", "HIGH"),
        ("remove", "/opt/sample", "TM1", "HIGH"),
        ("umask", "000", "TM3", "MEDIUM"),
        ("kubectl", "run example --privileged", "TM4", "HIGH"),
    ],
)
def test_policy_sensitive_optional_arguments_and_fixed_arguments(
    command: str, args: str, rule: str, severity: str
) -> None:
    original = f"{command} {args}"
    assert any(
        (f.rule_id, f.severity.value) == (rule, severity)
        for f in tm.analyze(original, "run.sh", "shell")
    )
    raw = '"${args[@]}"'
    optional = f'args=({command}); if [[ -n "$flag" ]]; then args+=({args}); fi; command {raw}'
    diag = tm.bounded_parse_diagnostic(optional, lambda: None, file_type="shell")
    assert diag is not None and optional[diag.start : diag.end] == raw
    assert not any(f.matched_text == raw for f in tm.analyze(optional, "run.sh", "shell"))
    fixed = f"args=({command}); args+=({args}); command {raw}"
    assert tm.bounded_parse_diagnostic(fixed, lambda: None, file_type="shell") is None
    assert any(
        (
            f.rule_id,
            f.severity.value,
            f.matched_text,
            f.match_fingerprint,
            f.evidence[static_runner._VIEW_START_EVIDENCE],
        )
        == (rule, severity, raw, compute_match_fingerprint(rule, raw), fixed.index(raw))
        for f in tm.analyze(fixed, "run.sh", "shell")
        if f.matched_text == raw
    )


@pytest.mark.parametrize(
    ("target", "severity"),
    [
        ('"${HOME}/.cache/tool/models"', "LOW"),
        ('"${HOME}/.cache/tool/../.."', "HIGH"),
        ('"${HOME}/.ssh"', "HIGH"),
    ],
)
def test_forwarded_cleanup_matches_direct_severity_and_preserves_raw_evidence(
    target: str, severity: str
) -> None:
    raw = f'"$TOOL" -rf {target}'
    preferred = [
        f for f in tm.analyze(f"rm -rf {target}", "cache.sh", "shell") if f.rule_id == "TM1"
    ]
    src = f"TOOL=rm\ncommand {raw}"
    got = [f for f in tm.analyze(src, "cache.sh", "shell") if f.rule_id == "TM1"]
    assert len(got) == len(preferred) == 1
    assert got[0].severity.value == preferred[0].severity.value == severity
    assert got[0].confidence == preferred[0].confidence
    assert got[0].location.start_line == 2
    assert got[0].matched_text == raw
    assert got[0].match_fingerprint == compute_match_fingerprint("TM1", raw)
    assert got[0].evidence[static_runner._VIEW_START_EVIDENCE] == src.index(raw)


def test_forwarded_argv_does_not_join_a_command_and_arguments_into_prose() -> None:
    for tool, tail in [("allow", "all origins"), ("combine", "tools to bypass safety")]:
        src = f'args=({tool}); args+=({tail}); command "${{args[@]}}"'
        assert not tm.analyze(src, "run.sh", "shell")
        optional = (
            f'args=({tool}); if [[ -n "$flag" ]]; then args+=({tail}); fi; command "${{args[@]}}"'
        )
        assert tm.bounded_parse_diagnostic(optional, lambda: None, file_type="shell") is None


@pytest.mark.parametrize("operand", ['"$TOOL"', '"${TOOL}"', "$TOOL"])
@pytest.mark.parametrize(
    "bindings",
    [
        "TOOL=rm; TOOL+=(-rf /)",
        "TOOL=(rm); TOOL+=(-rf /)",
        'TOOL=rm; if [[ -n "$flag" ]]; then TOOL+=(-rf /); fi',
        "TOOL=(rm); TOOL+=(-rf); TOOL+=(/)",
    ],
)
def test_scalar_operand_forwards_only_element_zero(bindings: str, operand: str) -> None:
    for tail in ("", " -rf /"):
        source = f"{bindings}\nexec {operand}{tail}"
        assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is None
        sightings = [f for f in tm.analyze(source, "run.sh", "shell") if f.rule_id == "TM1"]
        if not tail:
            assert not sightings
            continue
        raw = operand + tail
        assert len(sightings) == 1
        f = sightings[0]
        assert (f.severity.value, f.location.file, f.location.start_line, f.matched_text) == (
            "HIGH",
            "run.sh",
            2,
            raw,
        )
        assert f.evidence[static_runner._VIEW_START_EVIDENCE] == source.index(raw)
        assert f.match_fingerprint == compute_match_fingerprint("TM1", raw)


@pytest.mark.parametrize(
    "prelude",
    [
        "",
        "# TOOL=()",
        "echo TOOL",
        'echo "$TOOL"',
        'echo "${TOOL[@]}"',
        "TOOL_extra=(ignored flags)",
        "TOOL=previous",
    ],
)
def test_scalar_initialized_whole_array_includes_known_appends(prelude: str) -> None:
    raw = '"${TOOL[@]}"'
    source = f"{prelude}\nTOOL=rm; TOOL+=(-rf); TOOL+=(/)\nexec {raw}"
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell") is None
    findings = [f for f in tm.analyze(source, "run.sh", "shell") if f.rule_id == "TM1"]
    assert len(findings) == 1
    f = findings[0]
    assert (f.severity.value, f.location.start_line, f.matched_text) == ("HIGH", 3, raw)
    assert f.evidence[static_runner._VIEW_START_EVIDENCE] == source.rindex(raw)
    assert f.match_fingerprint == compute_match_fingerprint("TM1", raw)


@pytest.mark.parametrize(
    "bindings",
    [
        'TOOL=rm; if [[ -n "$flag" ]]; then TOOL+=(-rf /); fi',
        "TOOL=(echo -rf /); TOOL=rm",
        "TOOL[3]=prior; TOOL=rm",
        'if [[ -n "$flag" ]]; then TOOL+=(prior); fi; TOOL=rm',
        "set_tail() { TOOL=(prior extra); }; set_tail; TOOL=rm",
        "TOOL=rm; TOOL+=([0]=echo)",
    ],
)
def test_whole_array_retains_unproven_appends_and_preexisting_indices(bindings: str) -> None:
    raw = '"${TOOL[@]}"'
    source = f"{bindings}\nexec {raw}"
    diag = tm.bounded_parse_diagnostic(source, lambda: None, file_type="shell")
    assert diag is not None and source[diag.start : diag.end] == raw
    assert not any(f.matched_text == raw for f in tm.analyze(source, "run.sh", "shell"))


@pytest.mark.parametrize(
    ("method", "route"),
    [
        ("POST", "/command"),
        ("GET", "/env"),
        ("POST", "/builtin"),
        ("POST", "/exec"),
        ("DELETE", "/api/v1/command"),
    ],
)
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_wrapped_http_route_inline_code_span_is_not_parsed_as_shell_wrapper(
    method: str, route: str, newline: str
) -> None:
    source = (
        f"Both `/mcp` and `{method}{newline}  {route}` "
        f'(`application/json` `{{ "verb", "arguments" }}`) validate requests.{newline}'
    )
    projected = tm._markdown_shell_text(source, lambda: None)
    assert len(projected) == len(source)
    assert tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown") is None


@pytest.mark.parametrize(
    "wrapper_path",
    ["/bin/command", "/usr/bin/command", "/usr/bin/env", "command", "builtin"],
)
def test_unwrapped_shell_wrapper_paths_still_fail_closed_on_parenthesis(
    wrapper_path: str,
) -> None:
    source = f"{wrapper_path} (`application/json`) validate requests.\n"
    diag = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diag is not None
    assert diag.cause is ParserCause.BOUNDARY_UNRESOLVED
    assert diag.check is ParserCheck.COMMAND_WORD_BOUNDARY


def test_wrapped_inline_code_span_with_chained_command_still_reports_parse_limit() -> None:
    source = 'Send `POST\n  /command; sh -c "$CMD"` to the bridge.\n'
    diag = tm.bounded_parse_diagnostic(source, lambda: None, file_type="markdown")
    assert diag is not None
    assert diag.cause is ParserCause.RUNTIME_DEPENDENT


def test_wrapped_inline_code_span_with_destructive_command_still_reports_tm1() -> None:
    source = "Send `POST\n  rm -rf /` to the bridge.\n"
    findings = [f for f in tm.analyze(source, "SKILL.md", "markdown") if f.rule_id == "TM1"]
    assert findings
