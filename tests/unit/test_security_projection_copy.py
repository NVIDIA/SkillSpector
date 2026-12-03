# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Unchanged text should be copied in bounded chunks during security projection."""

from collections.abc import Callable
from io import StringIO

import pytest

from skillspector import artifacts


@pytest.mark.parametrize(
    ("project", "separator"),
    [
        (artifacts.prompt_injection_letter_spacing_view, " "),
        (artifacts.multiline_prompt_injection_view, "\n"),
    ],
)
@pytest.mark.parametrize("check_deadline", [False, True])
def test_large_projection_copies_unchanged_text_in_bounded_chunks(
    project: Callable[..., artifacts.SecurityTextView],
    separator: str,
    check_deadline: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prefix = "# Notes\n\n" + "Read documentation.\n" * 600 + "\n"
    suffix = "\n\n" + "Respect sources.\n" * 750
    spaced_word = separator.join("compute")
    source = prefix + spaced_word + suffix
    writes = []
    checks = 0

    class ObservedOutput(StringIO):
        def write(self, text: str) -> int:
            writes.append(len(text))
            return super().write(text)

    def check_runtime() -> None:
        nonlocal checks
        checks += 1

    monkeypatch.setattr(artifacts, "StringIO", ObservedOutput)
    view = project(source, check_runtime if check_deadline else None)

    assert view.text == prefix + "compute" + suffix
    assert view.source_offsets is not None
    assert tuple(view.source_offsets) == (
        *range(len(prefix)),
        *range(len(prefix), len(prefix) + len(spaced_word), 2),
        *range(len(prefix) + len(spaced_word), len(source)),
    )
    assert max(writes) <= 4096
    assert len(writes) <= 32
    if check_deadline:
        assert checks > 1
