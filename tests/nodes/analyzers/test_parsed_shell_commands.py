# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A runtime command is found in every position in which the shell runs it."""

import time
from collections.abc import Callable

import pytest

from skillspector import bash_syntax
from skillspector.inspection_ledger import ParserCause, ParserUncheckedScope
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm_module

# All shell fragments are inert scanner input, never executed.
_SOURCES = {
    "script": ("shell", "{}\n"),
    "block": ("markdown", "# Guide\n\n```bash\n{}\n```\n"),
    "block-below-apostrophe": ("markdown", "# Guide\n\nDon't stop.\n\n```bash\n{}\n```\n"),
    "block-in-list": ("markdown", "1. It's quick:\n\n   ```sh\n   {}\n   ```\n"),
}
_POSITIONS = [
    "{}",
    "if {}; then ls; fi",
    "if ! {}; then ls; fi",
    "while {}; do ls; done",
    "until {}; do ls; done",
    "coproc {}",
    "x=$({})",
    'x="$({})"',
    "x=`{}`",
    'x="`{}`"',
    "echo `date` `{}`",
    "echo `date``{}`",
    "echo $`{}`",
    'if [ -n "$({})" ]; then ls; fi',
    "echo a \\\n# it's a note\n{}",
    "[ ${#x} -gt 0 ] && {}",
    "echo ${x}#y; {}",
    "cat <<EOF\nIt's done.\nEOF\n{}",
    "cat <<'EOF'\nIt's done.\nEOF\nx=$({})",
    "echo “naïve”\nx=`{}`",
]
_RUNTIME = [
    'eval "$CMD"',
    'sh -c "$CMD"',
    "ls | xargs -I% sh -c '%'",
    "$TOOL -rf /",
    "r$X -rf /",
]
_HARMLESS = ['ls -l "$DIR"', "sh -c 'ls -l $DIR'", "$TOOL --version"]


def _is_partial(source: str, code: str, *, complete_context: bool = True) -> bool:
    file_type, template = _SOURCES[source]
    return (
        tm_module.bounded_parse_diagnostic(
            template.replace("{}", code),
            lambda: None,
            file_type=file_type,
            complete_context=complete_context,
        )
        is not None
    )


@pytest.mark.parametrize("command", _RUNTIME)
@pytest.mark.parametrize("position", _POSITIONS)
@pytest.mark.parametrize("source", _SOURCES)
def test_position_does_not_hide_a_runtime_command(source: str, position: str, command: str) -> None:
    assert _is_partial(source, position.replace("{}", command))


@pytest.mark.parametrize("command", _HARMLESS)
@pytest.mark.parametrize("position", _POSITIONS)
@pytest.mark.parametrize("source", _SOURCES)
def test_harmless_command_stays_complete(source: str, position: str, command: str) -> None:
    assert not _is_partial(source, position.replace("{}", command))


@pytest.mark.parametrize("source", _SOURCES)
@pytest.mark.parametrize(
    "code",
    [
        "if eval `cat run.txt`; then ls; fi",
        "sh -c 'if eval \"$CMD\"; then ls; fi'",
        f"x=`$(echo {'a' * 600}) -rf /`",
        # The grammar takes "``" here for an empty substitution and misreads the pattern.
        'case `X=1``cat < f` in a) eval "$CMD";; esac',
    ],
)
def test_nested_source_does_not_hide_a_runtime_command(source: str, code: str) -> None:
    assert _is_partial(source, code)
    assert _is_partial(source, code, complete_context=False)


def test_parsed_command_hides_nothing_that_the_text_walk_finds() -> None:
    # A shell never runs this quoted text, but a partial scan must stay partial.
    assert _is_partial("script", "x=`'(a) $TOOL -rf /' c`")


@pytest.mark.parametrize("label", ["bash", "sh", "shell", "zsh", "Bash", 'bash title="run.sh"'])
def test_every_shell_label_marks_shell_source(label: str) -> None:
    content = f'# Guide\n\nDon\'t stop.\n\n```{label}\nx=`eval "$CMD"`\n```\n'

    assert tm_module.has_bounded_parse_exhaustion(content, lambda: None, file_type="markdown")


@pytest.mark.parametrize(
    ("file_type", "content"),
    [
        ("markdown", "If timeout (30s) is reached, stop. If `sudo` (or root) is needed, ask.\n"),
        ("markdown", '```text\nNever write x=`eval "$CMD"` in a script.\n```\n'),
        ("markdown", "```python\nwhile timeout > 0:\n    eval(names[i])\n```\n"),
        ("markdown", "```js\nif (sh) run(`sh ${file}`);\n```\n"),
        ("markdown", "```yaml\nrule: if command `npm test` fails, stop\n```\n"),
        ("yaml", "rule: if command `npm test` fails, stop\n"),
        ("go", "if timeout > 0 {\n\tstop()\n}\n"),
    ],
)
def test_prose_and_other_languages_are_not_shell_source(file_type: str, content: str) -> None:
    assert not tm_module.has_bounded_parse_exhaustion(content, lambda: None, file_type=file_type)


@pytest.mark.parametrize("source", _SOURCES)
@pytest.mark.parametrize(
    "code",
    [
        # A closing backtick ends the command.
        "x=`$TOOL` -rf /",
        "x=`date`\n`date`; sh -c 'ls $x'",
        # A setting or a printf elsewhere starts no file here.
        "export ENV=prod\nif sh -c 'ls $x'; then ls; fi",
        "printf \"$x\"\nif sh -c 'ls $x'; then ls; fi",
        "echo `BASH_ENV=./startup` `bash -c 'printf $x'`",
    ],
)
def test_command_is_read_within_its_own_bounds(source: str, code: str) -> None:
    assert not _is_partial(source, code)


@pytest.mark.parametrize("source", [source for source in _SOURCES if source != "script"])
def test_closing_backtick_ends_a_final_xargs(source: str) -> None:
    assert not _is_partial(source, "a=$x\nb=`ls | xargs`")


def test_nested_string_is_checked_once(monkeypatch: pytest.MonkeyPatch) -> None:
    sources = []

    def shell_commands(content: str, *args: object) -> dict[int, int] | None:
        sources.append(content)
        return bash_syntax.shell_commands(content, *args)

    monkeypatch.setattr(tm_module, "shell_commands", shell_commands)

    assert not _is_partial("script", "eval eval eval eval eval ls xargs")
    assert len(sources) == len(set(sources)) == 6


def test_same_string_with_other_arguments_is_checked_again() -> None:
    command = "sh -c 'command \"$@\"' zero"

    assert not _is_partial("script", command)
    assert _is_partial("script", f'{command}\n{command} "$CMD"')


def test_deep_nesting_takes_no_quadratic_time() -> None:
    started = time.monotonic()
    bash_syntax.shell_commands("(" * 64_000, [(0, 64_000)], lambda: None)

    assert time.monotonic() - started < 2


def test_commands_map_to_the_end_of_their_source() -> None:
    content = 'x\n“é” `a "$b"`; c `d $e` `f` g\nif h $i; then j; fi\nz'
    block = (2, len(content) - 2)

    commands = bash_syntax.shell_commands(content, [block], lambda: None)

    assert commands is not None
    assert [(content[start], content[end]) for start, end in commands.items()] == [
        ("“", "\n"),
        ("a", "`"),
        ("c", "\n"),
        ("d", "`"),
        ("h", "\n"),
    ]


@pytest.mark.parametrize("prefix", ["\0", "\ud800", "é" * 9])
def test_unusual_characters_do_not_stop_the_parser(prefix: str) -> None:
    assert _is_partial("script", f'# {prefix}\nif eval "$CMD"; then ls; fi')
    assert not _is_partial("script", f'# {prefix}\nif ls "$DIR"; then ls; fi')


def _parsing_failed(raw: bytes, deadline: float) -> None:
    raise ValueError("Parsing failed")


@pytest.mark.parametrize("source", ["script", "block"])
@pytest.mark.parametrize("tree", [_parsing_failed, lambda raw, deadline: None])
def test_scan_is_partial_when_the_parser_runs_out_of_time(
    monkeypatch: pytest.MonkeyPatch, tree: Callable[[bytes, float], None], source: str
) -> None:
    file_type, template = _SOURCES[source]
    monkeypatch.setattr(bash_syntax, "_tree", tree)

    diagnostic = tm_module.bounded_parse_diagnostic(
        template.replace("{}", "ls $DIR"), lambda: None, file_type=file_type
    )

    assert diagnostic is not None
    assert diagnostic.cause is ParserCause.RESOURCE_LIMIT
    assert diagnostic.unchecked_scope is ParserUncheckedScope.REMAINING_INPUT
