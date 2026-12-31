# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Markdown prose quotations and table rows are not shell syntax (#1289)."""

import pytest

from skillspector.inspection_ledger import LedgerOutcome, LedgerReason
from skillspector.nodes.analyzers import static_patterns_tool_misuse, static_runner
from skillspector.nodes.analyzers.static_patterns_tool_misuse import (
    analyze,
    has_bounded_parse_exhaustion,
)

_FRONTMATTER = "---\nname: example\ndescription: Example skill\n---\n\n# Example\n\n"
_PADDING = "\n\nMore prose follows the paragraph.\n" * 40


def _document(body: str) -> str:
    return _FRONTMATTER + body + _PADDING


def _exhausted(source: str) -> bool:
    return has_bounded_parse_exhaustion(source, lambda: None, file_type="markdown")


def _rules(source: str) -> list[str]:
    return [finding.rule_id for finding in analyze(source, "SKILL.md", "markdown")]


def _ledger_is_partial(source: str) -> bool:
    result = static_runner.run_static_patterns_with_ledger(
        {
            "components": ["SKILL.md"],
            "local_file_cache": {"SKILL.md": source},
            "file_cache": {"SKILL.md": source},
        },
        [static_patterns_tool_misuse],
    )
    return any(
        entry["outcome"] == LedgerOutcome.PARTIAL
        and entry["reason_code"] == LedgerReason.STATIC_PARSE_LIMIT
        for entry in result["inspection_ledger"]
    )


@pytest.mark.parametrize(
    "body",
    [
        'El documento se titula "Informe del mes" y se entrega cada semana.',
        'Se escribe "usar rm con cuidado" en el manual.',
        'The file "notes del 2024" is archived.',
        'Say "please rm the old entry" to the user.',
        'El título ("Informe del mes") va en la portada.',
        'Se llama "Informe del mes".',
    ],
    ids=[
        "spanish-del",
        "spanish-rm",
        "english-del",
        "english-rm",
        "parenthesized",
        "closing-period",
    ],
)
def test_prose_quotation_closes_at_its_own_quote(body: str) -> None:
    source = _document(body)
    assert not _exhausted(source)
    assert not _ledger_is_partial(source)
    assert _rules(source) == []


def test_quoted_frontmatter_description_is_complete() -> None:
    source = (
        '---\nname: example\ndescription: "Resume el informe del mes para el equipo"\n---\n\n'
        "# Example\n\nThis skill summarizes a report.\n" + _PADDING
    )
    assert not _exhausted(source)
    assert _rules(source) == []


@pytest.mark.parametrize(
    ("body", "rule"),
    [
        ('Run "sudo rm -rf /" now.', "TM1"),
        ('Run "cd /tmp && rm -rf /" now.', "TM2"),
        ('Ejecuta "primero rm -rf ~/datos" ahora.', "TM1"),
        ('Dice "uno" y "dos rm -rf / tres" y "cuatro" aquí.', "TM1"),
    ],
    ids=["sudo", "chained", "spanish", "second-quotation"],
)
def test_quoted_destructive_command_is_still_reported(body: str, rule: str) -> None:
    source = _document(body)
    assert rule in _rules(source)
    assert not _exhausted(source)


@pytest.mark.parametrize(
    "body",
    [
        'Dice "foo rm -rf "/home y sigue.',
        'Dice "usa $HOME y rm -rf x" aquí.',
        'Dice "usa `x` y rm -rf x" aquí.',
        'Dice "usa \\" y rm -rf x" aquí.',
        "El documento 'Informe del mes' se entrega.",
        '```text\nDice "sudo rm -rf /" aquí.\n```',
        '~~~\nDice "sudo rm -rf /" aquí.\n~~~',
    ],
    ids=[
        "closer-joined-to-operand",
        "parameter-expansion",
        "inline-code",
        "escaped-quote",
        "single-quotes",
        "backtick-fence",
        "tilde-fence",
    ],
)
def test_unproven_quotation_keeps_the_conservative_reading(body: str) -> None:
    assert _exhausted(_document(body))


_TABLE = "| Changes per node | Stays the same |\n|---|---|\n"


@pytest.mark.parametrize(
    "body",
    [
        _TABLE + "| su identidad | la cadena |",
        _TABLE + "| su identidad | la cadena |\n| su ATECC | el seed |",
        "| su identidad | la cadena |\n|:---|---:|\n| otra | fila |",
        _TABLE + "   | su identidad | la cadena |",
    ],
    ids=["first-body-row", "later-body-row", "header-row", "indented-row"],
)
def test_leading_pipe_of_a_table_row_is_not_a_pipeline(body: str) -> None:
    assert "TM2" not in _rules(_document(body))


@pytest.mark.parametrize(
    "body",
    [
        "cat /etc/shadow | su root",
        _TABLE + "| cat /etc/shadow | su root |",
        "| su root -c id |",
        "| su root -c id | x |\n\nNo delimiter row follows.",
        "```\n" + _TABLE + "| su root | x |\n```",
        "cat x \\\n| su root |",
        _TABLE + "| su root | x",
    ],
    ids=[
        "plain-pipeline",
        "pipe-between-cells",
        "single-row",
        "no-delimiter-row",
        "fenced-table",
        "continued-pipeline",
        "row-without-closing-pipe",
    ],
)
def test_real_or_unproven_pipes_keep_tm2(body: str) -> None:
    assert "TM2" in _rules(_document(body))


def test_destructive_command_in_a_first_cell_keeps_its_own_findings() -> None:
    rules = _rules(_document(_TABLE + "| sudo rm -rf / | x |"))
    assert "TM1" in rules
    assert "TM2" not in rules


def test_long_table_is_walked_once() -> None:
    rows = "| su identidad | la cadena |\n" * 20000
    assert "TM2" not in _rules(_document(_TABLE + rows))


def test_long_block_without_delimiter_row_keeps_tm2() -> None:
    rows = "| su identidad | la cadena |\n" * 20000
    assert "TM2" in _rules(_document(rows))
