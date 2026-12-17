# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A quoted ``$(printf ... | ...)`` argument must not look partially inspected.

Issue #1107: a POSIX shell ``printf`` whose argument is a double-quoted
command substitution piping ``printf '%s' "$1"`` into another command made
``static_patterns_tool_misuse`` record ``static_parse_limit``
(``printf_format`` / ``unsupported_syntax``), so the file counted as
partially inspected. The inner substitution's output comes from the
downstream command, not from ``printf``, so it is runtime-dependent data in
an argument position of the outer ``printf``, exactly as for the ``echo``
and assignment variants. The quoted-result branch of
``_static_printf_substitution`` failed whenever a quoted substitution
started with ``printf`` and its arguments were not literal, even when the
substitution was a pipeline whose output another command produces.
"""

from __future__ import annotations

import pytest

from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner

# Verbatim "quote a value for sh/cron" idiom from the issue report.
_CRONQ = (
    "#!/bin/sh\n"
    "cronq() { printf \"'%s'\" \"$(printf '%s' \"$1\" | sed -e \"s/'/'\\\\''/g\" -e 's/%/\\\\%/g')\"; }\n"
)

# The five line variants from the issue table: the two printf-inner cases
# must complete, and the three controls must stay complete.
_ISSUE_VARIANTS = [
    pytest.param(
        """printf "'%s'" "$(printf '%s' "$1" | sed 's/a/b/')" """,
        id="printf-inner-single-quoted-format",
    ),
    pytest.param(
        """printf '%s\\n' "$(printf '%s' "$1" | sed 's/a/b/')" """,
        id="printf-inner-newline-format",
    ),
    pytest.param(
        """printf "'%s'" "$(echo "$1" | sed 's/a/b/')" """,
        id="echo-inner-control",
    ),
    pytest.param(
        """x="$(printf '%s' "$1" | sed 's/a/b/')" """,
        id="assignment-control",
    ),
    pytest.param(
        """printf "'%s'" "$1" """,
        id="plain-parameter-control",
    ),
]


@pytest.mark.parametrize("line", _ISSUE_VARIANTS)
def test_issue_variants_complete_static_analysis(line: str) -> None:
    source = "#!/bin/sh\n" + line.strip() + "\n"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is False


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(
            """printf "'%s'" "$(printf '%s' "$1" | sed 's/a/b/')" """,
            id="printf-inner-single-quoted-format",
        ),
        pytest.param(
            """printf '%s\\n' "$(printf '%s' "$1" | sed 's/a/b/')" """,
            id="printf-inner-newline-format",
        ),
    ],
)
def test_issue_reproducer_reaches_completed_ledger_outcome(line: str) -> None:
    path = "scripts/cron.sh"
    source = "#!/bin/sh\n" + line.strip() + "\n"
    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: source}}, [tm]
    )
    row = result["inspection_ledger"][0]
    assert row["path"] == path
    assert row["analyzer_id"] == "static_patterns_tool_misuse"
    assert row["outcome"] is LedgerOutcome.COMPLETED
    assert "reason_code" not in row


def test_cronq_idiom_reaches_completed_ledger_outcome() -> None:
    path = "scripts/cron.sh"
    result = static_runner.run_static_patterns_with_ledger(
        {"components": [path], "file_cache": {path: _CRONQ}}, [tm]
    )
    row = result["inspection_ledger"][0]
    assert row["outcome"] is LedgerOutcome.COMPLETED
    assert "reason_code" not in row


@pytest.mark.parametrize(
    "definition",
    [
        pytest.param("function printf { :; }\n", id="function-printf-no-parens"),
        pytest.param("function sed { :; }\n", id="function-sed-no-parens"),
        pytest.param("function sed\n{ :; }\n", id="function-sed-newline-before-brace"),
    ],
)
def test_function_keyword_redefinition_keeps_coverage_warning(definition: str) -> None:
    """Review #1109 (rng1995): Bash allows ``function name { ...; }``.

    The parentheses are optional when the ``function`` keyword is
    present, so that declaration form redefines the command just like
    ``name() { ...; }`` and must disqualify the data-only exemption:
    the runner keeps the incomplete-coverage diagnostic. The same
    line with the ordinary built-in commands still completes.
    """
    path = "scripts/cron.sh"
    line = """printf "'%s'" "$(printf '%s' "$1" | sed 's/a/b/')" """
    cases = [
        ("#!/bin/bash\n" + definition + line.strip() + "\n", LedgerOutcome.PARTIAL),
        ("#!/bin/bash\n" + line.strip() + "\n", LedgerOutcome.COMPLETED),
    ]
    for source, outcome in cases:
        result = static_runner.run_static_patterns_with_ledger(
            {"components": [path], "file_cache": {path: source}}, [tm]
        )
        row = result["inspection_ledger"][0]
        assert row["outcome"] is outcome
        assert ("reason_code" in row) is (outcome is LedgerOutcome.PARTIAL)


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(
            """$(printf '%s%s' r 'm -rf /' | cat) """,
            id="executable-printf-pipeline",
        ),
        pytest.param(
            """$(command printf '%s' x | cat) """,
            id="executable-wrapper-printf-pipeline",
        ),
    ],
)
def test_executable_printf_pipeline_keeps_coverage_warning(line: str) -> None:
    """Review #1109: the exemption is for proven quoted data arguments only.

    An unquoted printf pipeline in command position supplies the command
    and its arguments through word splitting, so the reconstruction
    diagnostic must stay: the outer-operand check has nothing left to
    inspect once the substitution is treated as resolved data.
    """
    source = "#!/bin/sh\n" + line.strip() + "\n"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is True


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(
            """\"$(printf '%s' \"$tool_name\" | cat)\" """,
            id="quoted-command-printf-pipeline",
        ),
        pytest.param(
            """\"$(printf '%s%s' r 'm -rf /' | cat)\" """,
            id="quoted-command-printf-pipeline-rm",
        ),
        pytest.param(
            """\"$(command printf '%s' \"$1\" | sed 's/a/b/')\" """,
            id="quoted-command-wrapper-printf-pipeline",
        ),
        pytest.param(
            """echo hi; \"$(printf '%s' \"$tool_name\" | cat)\" """,
            id="quoted-command-after-semicolon",
        ),
        pytest.param(
            """echo hi | \"$(printf '%s' \"$tool_name\" | cat)\" """,
            id="quoted-command-after-pipe",
        ),
        pytest.param(
            """FOO=bar \"$(printf '%s' \"$tool_name\" | cat)\" """,
            id="quoted-command-after-assignment-prefix",
        ),
        pytest.param(
            """FOO=bar BAZ=qux \"$(printf '%s' \"$tool_name\" | cat)\" """,
            id="quoted-command-after-two-assignment-prefixes",
        ),
        pytest.param(
            """FOO=bar \"$(printf '%s' \"$1\" | sed 's/a/b/')\" """,
            id="quoted-command-after-assignment-bounded-pipeline",
        ),
        pytest.param(
            """FOO=bar \"$(command printf '%s' \"$1\" | sed 's/a/b/')\" """,
            id="quoted-command-wrapper-after-assignment-prefix",
        ),
    ],
)
def test_quoted_command_printf_pipeline_keeps_coverage_warning(line: str) -> None:
    """Review #1109 (rng1995): a quoted substitution can name the command.

    A shell executes a double-quoted substitution in command position as
    the executable, including after assignment prefixes, so quoting alone
    never proves a data argument: the reconstruction diagnostic must
    stay, as for the unquoted case. The outer-printf fixture still
    completes (see the #1107 tests above).
    """
    source = "#!/bin/sh\n" + line.strip() + "\n"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is True


def test_quoted_wrapper_printf_pipeline_still_completes() -> None:
    """Review #1109: the quoted wrapper case keeps the #1107 exemption."""
    line = """printf "'%s'" "$(command printf '%s' "$1" | sed 's/a/b/')" """
    source = "#!/bin/sh\n" + line.strip() + "\n"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is False


def test_assignment_prefix_before_printf_still_completes() -> None:
    """Review #1109: an assignment prefix before printf keeps the exemption.

    The prefix sets the printf environment; the substitution remains a
    value argument of a bounded printf consumer, unlike a quoted word
    that itself follows the prefix as the command name.
    """
    line = """FOO=bar printf "'%s'" "$(printf '%s' "$1" | sed 's/a/b/')" """
    source = "#!/bin/sh\n" + line.strip() + "\n"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is False


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(
            """env PATH=./tools printf '%s' "$(printf '%s' "$value" | sed 's/x/y/g')" """,
            id="env-path-assignment",
        ),
        pytest.param(
            """env PATH+=./tools printf '%s' "$(printf '%s' "$value" | sed 's/x/y/g')" """,
            id="env-path-append",
        ),
        pytest.param(
            """FOO=bar PATH=./tools printf '%s' "$(printf '%s' "$value" | sed 's/x/y/g')" """,
            id="path-after-benign-prefix",
        ),
    ],
)
def test_lookup_override_before_printf_keeps_coverage_warning(line: str) -> None:
    """Review #1109: a PATH assignment before printf changes command lookup.

    ``env`` applies its assignments before resolving the command, and a
    prefix assignment runs in the command environment, so either form
    can substitute a different program for ``printf``. The consumer
    proof must reject lookup-affecting assignments instead of skipping
    every assignment word.
    """
    source = "#!/bin/sh\n" + line.strip() + "\n"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is True


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(
            """env printf '%s' "$(printf '%s' "$value" | sed 's/x/y/g')" """,
            id="env-plain",
        ),
        pytest.param(
            """env FOO=bar printf '%s' "$(printf '%s' "$value" | sed 's/x/y/g')" """,
            id="env-benign-assignment",
        ),
        pytest.param(
            """env -i printf '%s' "$(printf '%s' "$value" | sed 's/x/y/g')" """,
            id="env-clear-environment",
        ),
    ],
)
def test_env_wrapper_printf_still_completes(line: str) -> None:
    """Review #1109: a normal env wrapper keeps the #1107 exemption."""
    source = "#!/bin/sh\n" + line.strip() + "\n"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is False


def test_printf_clause_beyond_lookback_keeps_coverage_warning() -> None:
    """The data-consumer proof looks back a bounded window for the clause.

    A clause whose start lies further back than the lookback cannot be
    proven, so the substitution keeps its coverage diagnostic instead
    of scanning to the start of the file for every candidate word. A
    separator inside the window still proves the same clause on an
    equally long line.
    """
    substitution = "\"$(printf '%s' \"$1\" | sed 's/a/b/')\""
    long_clause = "printf '%s' '" + "a" * 9000 + "' " + substitution
    source = "#!/bin/sh\n" + long_clause + "\n"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is True

    separated = "echo '" + "a" * 9000 + "'; printf '%s' " + substitution
    source = "#!/bin/sh\n" + separated + "\n"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is False


def test_repeated_printf_candidates_reuse_source_facts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review #1109: redefinition facts are computed once per source.

    A file with many copies of the supported cron argument must not
    rescan the whole source for every candidate that reaches the role
    proof. Behavior is unchanged (every copy completes) while the
    fact computation count stays flat as copies are added.
    """
    line = """printf '%s' "$(printf '%s' "$1" | sed 's/a/b/')" """
    counts: list[int] = []
    original = tm._printf_redefinition_facts

    def counted(content: str) -> tm._PrintfRedefinitionFacts:
        counts.append(len(content))
        return original(content)

    monkeypatch.setattr(tm, "_printf_redefinition_facts", counted)
    for copies in (1, 20):
        counts.clear()
        source = "#!/bin/sh\n" + "\n".join([line.strip()] * copies) + "\n"
        assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is False
        if copies == 1:
            single = len(counts)
        else:
            assert len(counts) == single


def test_redefinition_facts_stay_linear_on_whitespace_source() -> None:
    """CI #1109: the redefinition scan must not backtrack over blank lines.

    The anchor whitespace in the facts patterns is horizontal only, so a
    whitespace-only source at the full window size stays linear instead
    of rescanning the whole run at every newline anchor. Redefinitions
    after blank lines still match through the last newline anchor.
    """
    import time

    started = time.thread_time()
    facts = tm._printf_redefinition_facts("\n" * 256_000)
    assert time.thread_time() - started < 2
    assert facts.redefined is False
    assert tm._printf_redefinition_facts(";\n\n  PATH=/x\n").path_assignment is True
    assert tm._printf_redefinition_facts("function printf() { :; }\n").function_definition is True
    assert tm._printf_redefinition_facts("function printf { :; }\n").function_definition is True
    assert tm._printf_redefinition_facts("function sed\n{ :; }\n").function_definition is True
    assert (
        tm._printf_redefinition_facts("function printf-foo { :; }\n").function_definition is False
    )
    assert tm._printf_redefinition_facts("function helper { :; }\n").function_definition is False
    assert tm._printf_redefinition_facts("alias grep=rg\n").alias_definition is True


def test_clause_start_lookup_stays_fast_on_separator_dense_source() -> None:
    """CI #1109: the clause-start lookup must not walk every separator.

    The proof runs for every candidate word, and only the last separator
    before the target opens its clause. Scanning the whole lookback
    window forwards per candidate made separator-dense documents (the
    repeated root-glob documentation fixture) miss its time bound. The
    backward lookup keeps the same clause boundaries: a printf consumer
    after dense separators still proves, and other commands still do not.
    """
    import time

    dense = "echo a; echo b; " * 500
    printf_clause = dense + "printf '%s' VALUE"
    assert tm._is_printf_data_consumer_position(printf_clause, printf_clause.index("VALUE"))
    cat_clause = dense + "cat VALUE"
    assert not tm._is_printf_data_consumer_position(cat_clause, cat_clause.index("VALUE"))

    content = "The rm command accepts -r and -f while * denotes a wildcard; " * 2_000
    started = time.thread_time()
    findings = tm.analyze(content, "README.md", "markdown")
    assert time.thread_time() - started < 2
    assert findings == []


def test_operator_scan_honors_runtime_check() -> None:
    """Review #1109: the operator scan must not bypass cancellation.

    A long quoted argument has no _SHELL_COMMAND_WORD_CHARS cap, so the
    added full pass over the substitution must invoke the caller's runtime
    check (cancellation and the analyzer deadline) instead of lambda: None.
    """
    long_argument = "'" + "a" * 9000 + "'"
    inner = "printf '%s' " + long_argument + " | cat"

    def cancelled() -> None:
        raise RuntimeError("cancelled")

    with pytest.raises(RuntimeError, match="cancelled"):
        tm._printf_invocation_has_following_operator(inner, check_runtime=cancelled)


def test_literal_elf_probe_behavior_is_unchanged() -> None:
    """Issue #694: a literal ``$(printf '\\177ELF\\001')`` still resolves."""
    probe = "$(printf '\\177ELF\\001')"
    assert tm._static_printf_substitution(probe, 0, len(probe)) == "\x7fELF\x01"
    source = (
        "#!/bin/sh\n"
        'if [ "$_current_exe_head" = "$(printf \'\\177ELF\\001\')" ]; then\n'
        "    echo elf\n"
        "fi\n"
    )
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is False


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(
            """printf "'%s'" "$(printf '%s' "$1")" """,
            id="bare-printf-with-runtime-argument",
        ),
        pytest.param(
            """printf "'%s'" "$(printf '%s' "$1" 'a|b')" """,
            id="quoted-pipe-inside-printf-argument",
        ),
    ],
)
def test_non_pipeline_printf_stays_partial(line: str) -> None:
    """Scope guard: only a real operator after the printf words exempts it.

    A bare ``printf`` with a runtime argument is still fail-closed, and a
    pipe character quoted inside a printf argument is not a pipeline.
    """
    source = "#!/bin/sh\n" + line.strip() + "\n"
    assert tm.has_bounded_parse_exhaustion(source, lambda: None, file_type="shell") is True
