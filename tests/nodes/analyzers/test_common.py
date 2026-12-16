# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for shared analyzer helpers."""

import re
from collections.abc import Iterator

import pytest

from skillspector.cleanup import cleanup_result
from skillspector.nodes.analyzers import common
from skillspector.nodes.analyzers.common import (
    SourceLocationIndex,
    get_context,
    get_context_from_lines,
    get_line_number,
    is_reference_material,
)


def test_context_helpers_bound_long_lines_around_the_finding() -> None:
    lines = ["a" * 1_500, "MATCH" + "b" * 1_500, "tail"]
    content = "\n".join(lines)

    offset_context = get_context(content, content.index("MATCH"), context_lines=1)
    line_context = get_context_from_lines(lines, lineno=2, window=1)

    for context in (offset_context, line_context):
        assert len(context) <= 1_000
        assert "MATCH" in context


def test_line_context_uses_the_finding_column_on_a_long_line() -> None:
    lines = ["a" * 1_500 + "MATCH" + "b" * 1_500]

    context = get_context_from_lines(lines, lineno=1, window=0, column=1_500)

    assert len(context) <= 1_000
    assert "MATCH" in context


def test_source_location_index_reuses_logical_line_offsets() -> None:
    content = "alpha\r\nβeta\nlast"
    locations = SourceLocationIndex(content, "SKILL.md")
    line_starts = locations.line_starts

    beta_start = content.index("β")
    last_end = len(content)
    first = locations.location(beta_start, beta_start + len("βeta"))
    second = locations.location(content.index("last"), last_end)

    assert locations.line_starts is line_starts
    assert (first.start_line, first.start_column, first.end_line, first.end_column) == (2, 0, 2, 4)
    assert (second.start_line, second.start_column, second.end_line, second.end_column) == (
        3,
        0,
        3,
        4,
    )


_MIXED_BREAKS = "\r\na\rb\nc\vd\fe\x1cf\x1dg\x1eh\x85i j \r\r\n\n\r\nlast\r"


@pytest.fixture(autouse=True)
def _fresh_line_caches() -> Iterator[None]:
    common.clear_line_caches()
    yield
    common.clear_line_caches()


def test_line_numbers_match_a_prefix_scan_for_every_offset_and_separator() -> None:
    for offset in range(-3, len(_MIXED_BREAKS) + 3):
        # endpos splits a CRLF pair, so an offset between CR and LF counts the CR.
        expected = sum(1 for _ in common.LOGICAL_LINE_BREAK.finditer(_MIXED_BREAKS, 0, offset)) + 1
        assert get_line_number(_MIXED_BREAKS, offset) == expected, offset


def test_texts_over_the_cache_limit_are_answered_without_being_retained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    offsets = range(-3, len(_MIXED_BREAKS) + 3)
    cached = [
        (get_line_number(_MIXED_BREAKS, o), get_context(_MIXED_BREAKS, o, 1)) for o in offsets
    ]
    common.clear_line_caches()

    monkeypatch.setattr(common, "_LINE_CACHE_MAX_TEXT_CHARS", len(_MIXED_BREAKS) - 1)
    uncached = [
        (get_line_number(_MIXED_BREAKS, o), get_context(_MIXED_BREAKS, o, 1)) for o in offsets
    ]

    assert uncached == cached
    assert common._cached_line_starts.cache_info().currsize == 0
    assert common._cached_lines.cache_info().currsize == 0


def test_line_caches_keep_a_bounded_number_of_texts_until_cleanup() -> None:
    for index in range(common._LINE_CACHE_SIZE + 3):
        text = f"text {index}\nhit\n"
        get_line_number(text, 8)
        get_context(text, 8)

    assert common._cached_line_starts.cache_info().currsize == common._LINE_CACHE_SIZE
    assert common._cached_lines.cache_info().currsize == common._LINE_CACHE_SIZE

    cleanup_result({})

    assert common._cached_line_starts.cache_info().currsize == 0
    assert common._cached_lines.cache_info().currsize == 0


def test_repeated_lookups_index_the_text_once(monkeypatch: pytest.MonkeyPatch) -> None:
    class CountingText(str):
        splits = 0

        def splitlines(self, keepends: bool = False) -> list[str]:
            CountingText.splits += 1
            return super().splitlines(keepends)

    class CountingBreaks:
        scans = 0
        pattern = common.LOGICAL_LINE_BREAK

        def finditer(self, *args: int | str) -> Iterator[re.Match[str]]:
            CountingBreaks.scans += 1
            return self.pattern.finditer(*args)

    monkeypatch.setattr(common, "LOGICAL_LINE_BREAK", CountingBreaks())
    content = CountingText("index me once\r\nhit\n" * 50)

    for offset in range(0, len(content), 10):
        get_line_number(content, offset)
        get_context(content, offset)

    assert (CountingBreaks.scans, CountingText.splits) == (1, 1)


@pytest.mark.parametrize(
    ("file_path", "file_type", "expected"),
    [
        ("references/vendor.md", "markdown", True),
        ("references/k8s/vendor.md", "markdown", True),
        (r"references\vendor.md", "markdown", True),
        ("references/notes.txt", "text", True),
        ("reference/vendor.md", "markdown", False),
        ("docs/references/x.md", "markdown", False),
        ("docs/references/deep/vendor.md", "markdown", False),
        ("scripts/reference/notes.md", "markdown", False),
        ("REFERENCES/Vendor.MD", "markdown", False),
        ("references/SKILL.md", "markdown", False),
        ("SKILL.md", "markdown", False),
        ("docs/vendor.md", "markdown", False),
        ("references/setup.sh", "shell", False),
        ("references/ds.yaml", "yaml", False),
        ("my-references-guide.md", "markdown", False),
    ],
)
def test_is_reference_material_matches_top_level_references_only(
    file_path: str, file_type: str, expected: bool
) -> None:
    assert is_reference_material(file_path, file_type) is expected
