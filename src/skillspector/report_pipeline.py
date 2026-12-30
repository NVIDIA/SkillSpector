# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Incremental report presentation, independent of scanning and cleanup."""

from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from rich.console import Console
from rich.text import Text


def _render_reports[Format: str](
    result: dict[str, object],
    format: Format,
    output: Path | None,
    reports: Iterable[tuple[Format, Path]],
    *,
    render: Callable[[dict[str, object], Format], dict[str, object]],
    body: Callable[[dict[str, object]], str],
    include_primary: bool = True,
) -> Iterator[tuple[Format, Path | None, str, bool]]:
    """Yield one output at a time, reusing the primary rendering where possible.

    The caller's renderer owns snapshot validation and isolation. Legacy results,
    including registry results without a snapshot, keep their existing fallback.
    """
    primary = result
    if include_primary:
        if "report_body" not in result and "prepared_report" in result:
            # Do not load the scan-state module for legacy or registry-only output.
            from skillspector.state import PreparedReport

            if isinstance(result["prepared_report"], PreparedReport):
                primary = render(result, format)
        yield format, output, body(primary), True
    for report_format, destination in reports:
        rendered = primary if report_format == format else render(result, report_format)
        yield report_format, destination, body(rendered), False


def _write_report(
    format: str,
    destination: Path | None,
    body: str,
    is_primary: bool,
    *,
    console: Console,
    err_console: Console,
    writer: Callable[[Path, str], None],
    literal_line: Callable[[str, str, object], Text],
    stdout_print: Callable[[str], None] | None = None,
) -> None:
    """Write an already rendered report with the CLI's existing notifications."""
    if is_primary:
        if destination:
            writer(destination, body)
            if format == "terminal":
                console.print(
                    Text.assemble("\n", literal_line("Report saved to", "green", destination))
                )
            else:
                console.print(literal_line("Report saved to", "", destination))
        elif format == "terminal":
            console.print(body, markup=False, emoji=False)
        else:
            (stdout_print or print)(body)
    else:
        # Additional reports are file destinations, validated by the caller.
        if destination is None:
            raise ValueError("An additional report requires a file destination.")
        writer(destination, body)
        err_console.print(literal_line("Report saved to", "", destination))


def _write_reports(
    reports: Iterable[tuple[str, Path | None, str, bool]],
    *,
    console: Console,
    err_console: Console,
    writer: Callable[[Path, str], None],
    literal_line: Callable[[str, str, object], Text],
    stdout_print: Callable[[str], None] | None = None,
    write_one: Callable[[str, Path | None, str, bool], None] | None = None,
) -> None:
    """Consume and write each report before requesting the next one."""
    for format, destination, body, is_primary in reports:
        if write_one is not None:
            write_one(format, destination, body, is_primary)
            continue
        _write_report(
            format,
            destination,
            body,
            is_primary,
            console=console,
            err_console=err_console,
            writer=writer,
            literal_line=literal_line,
            stdout_print=stdout_print,
        )
