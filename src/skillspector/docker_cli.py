# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Bounded Docker CLI option and image operand recognition."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

# Options that take a separate value and boolean options, from docker/cli
# (cli/command/container/opts.go, run.go and create.go; cli/command/image/pull.go),
# including hidden and deprecated ones. `docker create` accepts the `docker run`
# options except -d, --detach-keys and --sig-proxy; sharing one table only changes
# how commands that docker itself rejects are read.
_DOCKER_RUN_VALUE_OPTIONS = frozenset(
    """
    -a -c -e -h -l -m -p -u -v -w
    --add-host --annotation --attach --blkio-weight --blkio-weight-device --cap-add
    --cap-drop --cgroup-parent --cgroupns --cidfile --cpu-count --cpu-percent --cpu-period
    --cpu-quota --cpu-rt-period --cpu-rt-runtime --cpu-shares --cpus --cpuset-cpus
    --cpuset-mems --detach-keys --device --device-cgroup-rule --device-read-bps
    --device-read-iops --device-write-bps --device-write-iops --dns --dns-opt --dns-option
    --dns-search --domainname --entrypoint --env --env-file --expose --gpus --group-add
    --health-cmd --health-interval --health-retries --health-start-interval
    --health-start-period --health-timeout --hostname --io-maxbandwidth --io-maxiops --ip
    --ip6 --ipc --isolation --kernel-memory --label --label-file --link --link-local-ip
    --log-driver --log-opt --mac-address --memory --memory-reservation --memory-swap
    --memory-swappiness --mount --name --net --net-alias --network --network-alias
    --oom-score-adj --pid --pids-limit --platform --publish --pull --restart --runtime
    --security-opt --shm-size --stop-signal --stop-timeout --storage-opt --sysctl --tmpfs
    --ulimit --umask --user --userns --uts --volume --volume-driver --volumes-from --workdir
    """.split()
)
_DOCKER_RUN_FLAG_OPTIONS = frozenset(
    """
    -P -d -i -q -t
    --detach --disable-content-trust --help --init --interactive --no-healthcheck
    --oom-kill-disable --privileged --publish-all --quiet --read-only --rm --sig-proxy --tty
    --use-api-socket
    """.split()
)
_DOCKER_OPTIONS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "run": (_DOCKER_RUN_VALUE_OPTIONS, _DOCKER_RUN_FLAG_OPTIONS),
    "create": (_DOCKER_RUN_VALUE_OPTIONS, _DOCKER_RUN_FLAG_OPTIONS),
    "pull": (
        frozenset({"--platform"}),
        frozenset({"-a", "-q", "--all-tags", "--disable-content-trust", "--help", "--quiet"}),
    ),
}
# One shell word: unquoted text, $(...), backslash escapes (including a line
# continuation) and complete quoted strings. The alternatives start with distinct
# characters, so matching is linear; an unterminated quote ends the word, and so
# does a redirection operator (alpine>log).
_SHELL_WORD_RE = re.compile(
    r"""(?:[^\s"'\\|&;()<>`$]+|\$(?:\([^()\n]*\))?|\\(?:\r?\n|.)|"(?:[^"\\\n]|\\(?:\r?\n|.))*"|'[^'\n]*')+"""
)
# A literal optionally enclosed in one pair of matching quotes needs no shell expansion.
_SHELL_LITERAL_WORD_RE = re.compile(r"""(["']?)(?P<word>[A-Za-z0-9_./:@%+=,-]+)\1""")
_SHELL_WORD_GAP_RE = re.compile(r"(?:[ \t]+|\\\r?\n)+")
# A redirection operator with its optional file descriptor (2>, >>, 2>&, <<<, {fd}>).
# `&>` and `&>>` take none: in `2&>log` the shell passes `2` as an argument. The
# shell removes a redirection and its target word wherever they appear in the command.
_SHELL_REDIRECTION_RE = re.compile(
    r"&>>?|(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?(?:<<<|<<-?|<>|<&|>&|>>|>\||[<>])"
)
# A command substitution of plain words. Unless it runs `case`, its closing `)` or
# backquote is the one matched here; quotes, escapes, nesting or a comment could move it.
_SHELL_PLAIN_SUBSTITUTION_RE = re.compile(r"\$\(([\w \t.,:=+%/-]*)\)|`([\w \t.,:=+%/-]*)`")
# A parameter name or a special parameter after `$` ($HOME, $1, $?). `$@` is not
# one of them here: it expands to several words even in double quotes.
_SHELL_PARAMETER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9*#?$!-]")
# Bound on the text read after `docker <subcommand>` to find the image operand.
DOCKER_OPERAND_MAX_CHARS = 1024


def _next_shell_word(
    text: str, pos: int, truncated: bool, closing_backtick: bool
) -> re.Match[str] | None:
    """Read one complete word, stopping at comments and unresolved suffixes."""
    gap = _SHELL_WORD_GAP_RE.match(text, pos)
    start = gap.end() if gap else pos
    if text.startswith("#", start):
        return None
    word = _SHELL_WORD_RE.match(text, start)
    if word is None:
        return None
    end = word.end()
    if truncated and end == len(text):
        return None
    if end < len(text) and (
        text[end] in ("'", '"', "\\") or (text[end] == "`" and not closing_backtick)
    ):
        return None
    return word


def _unquote_word(word: str, *, in_double_quotes: bool = False) -> str:
    """Remove shell syntax while retaining literal quote and backslash characters."""
    quote = '"' if in_double_quotes else ""
    literal = []
    index = 0
    while index < len(word):
        char = word[index]
        if char == quote:
            quote = ""
        elif not quote and char in ("'", '"'):
            quote = char
        elif char == "\\" and quote != "'" and index + 1 < len(word):
            following = word[index + 1]
            if following == "\r" and word[index + 2 : index + 3] == "\n":
                index += 2
            elif following == "\n":
                index += 1
            elif not quote or following in '\\"$`':
                literal.append(following)
                index += 1
            else:
                literal.append(char)
        else:
            literal.append(char)
        index += 1
    return "".join(literal)


def _expansion_end(word: str, start: int) -> int | None:
    """Return where the parameter expansion at ``word[start]`` ends.

    None when the expansion cannot be read safely:

    - a command substitution or arithmetic (a backquote, ``$(...)``, ``$[...]``),
      whose closing character can sit in a ``case`` pattern or a comment;
    - ``$@`` or a ``${...}`` with ``@`` or ``[``, since ``"$@"`` and
      ``"${arr[@]}"`` expand to several words even in double quotes;
    - a ``${...}`` that is unclosed or holds quoting, escapes or a nested
      substitution, any of which can hide its closing brace.
    """
    if word[start] == "`" or word[start + 1 : start + 2] in ("(", "[", "@"):
        return None
    if word.startswith("${", start):
        depth = 0
        for index in range(start + 1, len(word)):
            char = word[index]
            if char in "\\'\"`()[]@":
                return None
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return index + 1
        return None
    # A `$` that starts no expansion ("$" at the end of a string) is literal.
    parameter = _SHELL_PARAMETER_RE.match(word, start + 1)
    return parameter.end() if parameter else start + 1


@dataclass(frozen=True)
class _DockerImage:
    literal: str
    repository_before_suffix: bool
    has_expansion: bool


def _docker_image_known_text(word: str, *, may_be_option: bool) -> _DockerImage | None:
    """Return the part of an image word whose value is known, without quoting.

    An expansion (``$IMAGE``, ``${IMAGE:-alpine:3.20}``) has a value the scan
    does not know. The tag or digest is still known when every expansion is
    double-quoted and the literal text after the last one holds it: that text
    contains a ``/``, so the last path component is literal
    (``"${REGISTRY}/tool:1.4"``), or it starts with ``:`` or ``@``
    (``"${IMAGE}:1.4"``), which with no ``/`` after it can only begin a tag or
    digest. A leading expansion must also be known to occupy the image position.
    That literal text is returned. Otherwise None is returned and the
    command is reported. An unquoted expansion or brace expansion
    (``{alpine,alpine:3.20}``) is never resolved, because it can change which
    word is the image, and neither is a command substitution (see
    ``_expansion_end``).
    """
    known_from = 0
    in_double_quotes = False
    brace_depth = 0
    index = 0
    while index < len(word):
        char = word[index]
        if char == "\\":
            index += 2
            continue
        if char == "'" and not in_double_quotes:
            close = word.find("'", index + 1)
            if close < 0:
                return None
            index = close + 1
            continue
        if char in "$`":
            end = _expansion_end(word, index) if in_double_quotes else None
            if end is None:
                return None
            # A leading expansion can turn an apparent tagged image into an
            # option such as --name=demo:3.20. A later word may be the image.
            if may_be_option and not known_from and not _unquote_word(word[:index]):
                return None
            index = known_from = end
            continue
        if char == '"':
            in_double_quotes = not in_double_quotes
        elif not in_double_quotes and char == "{":
            brace_depth += 1
        elif not in_double_quotes and char == "}" and brace_depth:
            brace_depth -= 1
        elif not in_double_quotes and char in "*?[":
            return None
        elif not in_double_quotes and brace_depth and (char == "," or word.startswith("..", index)):
            return None
        index += 1
    known = _unquote_word(word[known_from:], in_double_quotes=bool(known_from))
    if known_from and "/" not in known and not known.startswith((":", "@")):
        return None
    return _DockerImage(known, bool(known_from) and known.startswith((":", "@")), bool(known_from))


def _shell_word_is_one_argument(word: str) -> bool:
    """Return whether the shell word *word* is certain to stay one argument.

    Outside quotes, an expansion (``$X``, ``$(pwd)``), brace expansion
    (``{a,b}``, ``{1..3}``) or a pattern (``*``, ``?``, ``[``) can produce
    several arguments or none, and so can ``"$@"`` or ``"${arr[@]}"`` in double
    quotes (see ``_expansion_end``). A command substitution in double quotes
    counts only when it is plain words: a quote inside it ends the double-quoted
    string early here, so the shell's word may be longer than *word*.
    """
    in_double_quotes = False
    brace_depth = 0
    index = 0
    while index < len(word):
        char = word[index]
        if char == "\\":
            index += 2
            continue
        if char == "'" and not in_double_quotes:
            close = word.find("'", index + 1)
            if close < 0:
                return False
            index = close + 1
            continue
        if char in "$`":
            if not in_double_quotes:
                return False
            plain = _SHELL_PLAIN_SUBSTITUTION_RE.match(word, index)
            if plain is not None and "case" not in plain[plain.lastindex].split():
                index = plain.end()
                continue
            end = _expansion_end(word, index)
            if end is None:
                return False
            index = end
            continue
        if char == '"':
            in_double_quotes = not in_double_quotes
        elif not in_double_quotes and char in "*?[":
            return False
        elif not in_double_quotes and char == "{":
            brace_depth += 1
        elif not in_double_quotes and char == "}" and brace_depth:
            brace_depth -= 1
        elif not in_double_quotes and brace_depth and (char == "," or word.startswith("..", index)):
            return False
        index += 1
    return True


@dataclass
class DockerRunOptions:
    """Effective Docker options, without recording user-supplied values."""

    privileged: bool = False
    host_pid: bool = False
    help_requested: bool = False
    # None means no override, an empty string means a non-shell entrypoint.
    shell_entrypoint: str | None = None
    privileged_offsets: set[int] = field(default_factory=set)
    coalesced_offsets: set[int] = field(default_factory=set)

    def observe(self, name: str, value: str | None, option: re.Match[str]) -> None:
        """Retain literal positions of actual Docker options that can own the PE5 finding."""
        raw = option.group()
        prefix = len(raw) - len(raw.lstrip("\"'"))
        offset = option.start() + prefix if raw.startswith(name, prefix) else None
        if name == "--privileged":
            self.privileged = value is None or value in {"1", "t", "T", "TRUE", "true", "True"}
            if not self.privileged:
                self.privileged_offsets.clear()
            elif offset is not None:
                self.privileged_offsets.add(offset)
        elif name == "--help":
            # Only an explicit false value permits the container to run.
            self.help_requested = value not in {"0", "f", "F", "FALSE", "false", "False"}
        elif name == "--entrypoint":
            self.shell_entrypoint = _CONTAINER_SHELLS.get(value, "") if value else None
        elif name == "--pid":
            self.host_pid = value == "host"
        elif (
            offset is not None
            and value
            and (
                name == "--cap-add"
                and value.upper() in {"SYS_ADMIN", "ALL", "SYS_PTRACE", "NET_ADMIN"}
                or name in {"-v", "--volume"}
                and value.startswith("/:")
                or name == "--security-opt"
                and value
                in {
                    "seccomp=unconfined",
                    "apparmor=unconfined",
                    "systempaths=unconfined",
                    "seccomp:unconfined",
                }
            )
        ):
            self.coalesced_offsets.add(offset)


# Existing privilege corroboration callers use the same option reader.
DockerRunPrivileges = DockerRunOptions


_CONTAINER_SHELLS = {
    prefix + shell: shell
    for shell in ("sh", "bash", "dash", "ash", "ksh", "zsh")
    for prefix in ("", "/bin/", "/usr/bin/")
}


class DockerShellOptionsError(ValueError):
    """The selected shell has an option whose script operand cannot be located."""


def docker_shell_script(args: list[str]) -> tuple[int, str] | None:
    """Return the selected -c operand and its shell without retaining Docker option data."""
    if not args or args[0] not in {"run", "create"}:
        return None
    words = []
    ends = {}
    size = 0
    truncated = False
    for index in range(1, len(args)):
        arg = args[index]
        if len(arg) > DOCKER_OPERAND_MAX_CHARS:
            truncated = True
            break
        word = shlex.quote(arg)
        size += len(word) + bool(words)
        if size > DOCKER_OPERAND_MAX_CHARS:
            truncated = True
            break
        words.append(word)
        ends[size] = index
    options = DockerRunOptions()
    # A space after the final captured argument certifies that it ended before
    # the omitted argv entry. A large script after the image need not fit here.
    text = " ".join(words) + (" " if truncated else "")
    image, end = docker_image_operand(
        args[0], text, truncated, closing_backtick=False, privileges=options
    )
    if image is None or end not in ends or options.help_requested or options.shell_entrypoint == "":
        return None
    index = ends[end] + 1
    shell = options.shell_entrypoint
    if shell is None:
        if index >= len(args) or args[index] not in _CONTAINER_SHELLS:
            return None
        shell = _CONTAINER_SHELLS[args[index]]
        index += 1
    command_option = False
    noexec = False
    shell_option_chars = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            index += 1
            break
        if not arg.startswith(("-", "+")) or arg in {"-", "+"}:
            break
        shell_option_chars += len(arg)
        if shell_option_chars > DOCKER_OPERAND_MAX_CHARS:
            raise DockerShellOptionsError()
        index += 1
        if arg in {"--help", "--version", "--dump-strings", "--pretty-print"}:
            return None
        if arg in {"--norc", "--noprofile", "--posix", "--login", "--noediting"}:
            continue
        if arg in {"--rcfile", "--init-file"}:
            if index == len(args):
                raise DockerShellOptionsError()
            index += 1
            continue
        # The last o/O consumes a separate option name, including in -euo pipefail.
        flags = arg[1:]
        option = flags[-1] if flags.endswith(("o", "O")) else None
        if option:
            flags = flags[:-1]
            if index == len(args):
                raise DockerShellOptionsError()
        if not re.fullmatch(r"[acefilnuvxCE]*", flags):
            raise DockerShellOptionsError()
        if "c" in flags:
            command_option = arg.startswith("-")
        if "n" in flags:
            noexec = arg.startswith("-")
        if option:
            if option == "o" and args[index] == "noexec":
                noexec = arg.startswith("-")
            index += 1
    return (index, shell) if command_option and not noexec and index < len(args) else None


def docker_image_operand(
    subcommand: str,
    text: str,
    truncated: bool,
    *,
    closing_backtick: bool,
    privileges: DockerRunOptions | None = None,
) -> tuple[_DockerImage | None, int]:
    """Return the image operand of a docker command and where reading stopped.

    *text* starts at the first argument after ``docker run|create|pull``. Options
    and their values are skipped using docker's option table, and redirections
    (``2>log``, ``<<<x``) are skipped with their targets. The image is None when
    it cannot be identified (an unknown option, a missing value or redirection
    target, a word before the image that may not be one argument, the end of the
    command, a word cut off by the read bound) or when its tag depends on an
    expansion, so the caller still reports the command. For an image whose value
    is partly known, only the known part is returned.
    """
    value_options, flag_options = _DOCKER_OPTIONS[subcommand.lower()]
    pos = 0
    value_for = ""
    option_match = None
    end_of_options = False
    while True:
        gap = _SHELL_WORD_GAP_RE.match(text, pos)
        redirection = _SHELL_REDIRECTION_RE.match(text, gap.end() if gap else pos)
        if redirection is not None:
            target = _next_shell_word(text, redirection.end(), truncated, closing_backtick)
            # A target that may not be one argument can also end later than the
            # word read here (2>${LOG:-a b}).
            if target is None or not _shell_word_is_one_argument(target.group(0)):
                return None, target.end() if target else redirection.end()
            pos = target.end()
            continue
        word_match = _next_shell_word(text, pos, truncated, closing_backtick)
        if word_match is None:
            return None, pos
        pos = word_match.end()
        raw_word = word_match.group(0)
        literal = _SHELL_LITERAL_WORD_RE.fullmatch(raw_word)
        word = literal["word"] if literal else _unquote_word(raw_word)
        if not value_for and (end_of_options or not word.startswith("-") or word == "-"):
            if literal:
                return _DockerImage(word, False, False), pos
            # If this is the last argument, any successful invocation must use
            # it as the image. Otherwise a leading expansion may hide an option.
            gap = _SHELL_WORD_GAP_RE.match(text, pos)
            next_pos = gap.end() if gap else pos
            following = text[next_pos : next_pos + 1]
            if following == "&":
                next_char = text[next_pos + 1 : next_pos + 2]
                at_end = next_char != ">" and (bool(next_char) or not truncated)
            elif following:
                at_end = following in "\r\n|;#)" or (closing_backtick and following == "`")
            else:
                at_end = not truncated
            return _docker_image_known_text(
                raw_word, may_be_option=not end_of_options and not at_end
            ), pos
        # An option or value that splits into several arguments, or none, moves the
        # image to another word (-e $ENV with ENV='A=1 ubuntu').
        if not literal and not _shell_word_is_one_argument(raw_word):
            return None, pos
        if value_for:
            if privileges is not None and option_match is not None:
                privileges.observe(value_for, word, option_match)
            value_for = ""
        elif word == "--":
            end_of_options = True
        elif word.startswith("--"):
            name, has_value, value = word.partition("=")
            if name in value_options and not has_value:
                value_for = name
                option_match = word_match
            elif privileges is not None and (name in value_options or name in flag_options):
                privileges.observe(name, value if has_value else None, word_match)
            elif name not in flag_options and name not in value_options:
                return None, pos
        else:
            # Short options combine (-it). The first one that takes a value uses
            # the rest of the word (-p8080:80) or, if nothing is left, the next word.
            for index, letter in enumerate(word[1:], start=1):
                if "-" + letter in value_options:
                    value_for = "-" + letter if index == len(word) - 1 else ""
                    option_match = word_match
                    if privileges is not None and not value_for:
                        privileges.observe(
                            "-" + letter, word[index + 1 :].removeprefix("="), word_match
                        )
                    break
                if "-" + letter not in flag_options:
                    return None, pos
