# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Lightweight console entry point; load scan dependencies only when needed.

This only defers command loading. Static scans still use the normal workflow;
they are not a separate scanner or a provider-free execution path.
"""

from __future__ import annotations

from typing import Annotated, Any

import click
import typer
from rich.console import Console
from typer.core import TyperGroup
from typer.main import get_group

from skillspector import __version__


class _VerbatimArgsGroup(TyperGroup):
    """Receive arguments exactly as the shell passed them, as on POSIX."""

    def main(self, *args: Any, **kwargs: Any) -> Any:
        # On Windows, Click expands globs, ~ and environment variables in sys.argv by
        # default, turning a quoted --exclude 'tests/*' into the matching file names.
        kwargs.setdefault("windows_expand_args", False)
        return super().main(*args, **kwargs)


class _LazyCommandGroup(_VerbatimArgsGroup):
    """Let eager root options finish before importing the command implementation."""

    def _load_commands(self) -> None:
        if not self.commands:
            from skillspector.cli import app as command_app

            # Reuse the real command definitions, including help, completion and
            # typo suggestions, rather than maintaining a second option schema.
            self.commands.update(get_group(command_app).commands)

    def list_commands(self, ctx: click.Context) -> list[str]:
        self._load_commands()
        return super().list_commands(ctx)

    def get_command(self, ctx: click.Context, cmd_name: str) -> click.Command | None:
        self._load_commands()
        return super().get_command(ctx, cmd_name)


def version_callback(value: bool) -> None:
    """Print version and exit without importing the scanner or its providers."""
    if value:
        Console().print(f"SkillSpector v{__version__}")
        raise typer.Exit()


def _pi_path_interpreter(value: bool) -> None:
    """Identify this CLI's local Python without loading the scanner or inspecting a scan input."""
    if value:
        import json
        import sys

        from skillspector.windows_path import classify

        if sys.platform != "win32" or classify(sys.executable) != "file":
            raise typer.Exit(1)
        typer.echo(json.dumps(["skillspector.pi.python.v1", sys.executable], ensure_ascii=True))
        raise typer.Exit()


def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-v",
            help="Show version and exit.",
            callback=version_callback,
            is_eager=True,
        ),
    ] = None,
    pi_path_interpreter: Annotated[
        bool | None,
        typer.Option(
            "--pi-path-interpreter", hidden=True, callback=_pi_path_interpreter, is_eager=True
        ),
    ] = None,
) -> None:
    """
    SkillSpector - Security scanner for AI agent skills (LangGraph).

    Analyze skill bundles to detect vulnerabilities and security risks.
    Supports: Git URL, file URL, .zip file, .md file, or directory.
    """


def create_app(*, cls: type[_VerbatimArgsGroup] = _VerbatimArgsGroup) -> typer.Typer:
    """Share root options, help and argv handling between the console and implementation apps."""
    application = typer.Typer(
        name="skillspector",
        help="Security scanner for AI agent skills (LangGraph). Detect vulnerabilities before installation.",
        add_completion=False,
        no_args_is_help=True,
        cls=cls,
    )
    application.callback()(main)
    return application


app = create_app(cls=_LazyCommandGroup)
