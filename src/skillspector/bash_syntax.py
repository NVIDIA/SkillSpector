# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exact Bash comment and quoted-operand bounds for the diagnostic reader."""

from __future__ import annotations

import re
import shlex
import time
from array import array
from bisect import bisect_left
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field

import tree_sitter_bash
from tree_sitter import Language, Node, Parser, Tree

from skillspector.shell_helper_argv import is_managed_shell_variable
from skillspector.shell_sources import bundled_script_sibling

_LANGUAGE = Language(tree_sitter_bash.language())
_SHEBANG = re.compile(r"^#![ \t]*(?:/[^ \t\r\n]*/|/)(?:env[ \t]+)?(?:bash|sh)(?:[ \t\r\n]|$)")
_CANDIDATES = re.compile(r"""[rRdDeE$'"`\\]""")


@dataclass(frozen=True, slots=True)
class BashSyntax:
    comments: tuple[tuple[int, int], ...]
    quote_limits: dict[int, int]
    delimiter_closers: frozenset[int] = frozenset()
    display_substitutions: tuple[tuple[int, int], ...] = ()


def _tree(raw: bytes, deadline: float) -> Tree | None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    # The pinned binding's progress callback is unsafe on supported CPython
    # versions. Use the native timeout and a fresh parser for each attempt.
    return Parser(_LANGUAGE, timeout_micros=max(1, int(remaining * 1e6))).parse(raw)


# A Markdown example can start by supplying an angle-bracket metavar as
# its command or assignment value. Only the syntax check gets a stand-in.
# The diagnostic reader still sees every original byte, command and operand.
_EXAMPLE_METAVAR = re.compile(
    rb"^(?:(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*=)?"
    rb"(<[A-Za-z_][A-Za-z0-9_ .-]{0,63}>)(?=[\s/]|$)"
)


def complete_shell_fences(
    content: str, ranges: list[tuple[int, int]], check_runtime: Callable[[], None]
) -> tuple[tuple[int, int], ...]:
    """Grant a local EOF only to closed, syntax-checked shell examples."""
    proven = []
    deadline = time.monotonic() + 2.0
    remaining = 1_000_000
    for start, end in ranges:
        check_runtime()
        remaining -= end - start
        if remaining < 0 or time.monotonic() >= deadline:
            break
        try:
            raw = content[start:end].encode()
            if b"\0" in raw:
                continue
            tree = _tree(raw, deadline)
            if (
                tree is not None
                and tree.root_node.has_error
                and (marker := _EXAMPLE_METAVAR.match(raw))
            ):
                left, right = marker.span(1)
                # Leave closing markers, quoted here-doc delimiters and every
                # other operator intact; invalid syntax elsewhere remains invalid.
                tree = _tree(raw[:left] + b"_" * (right - left) + raw[right:], deadline)
        except (UnicodeError, ValueError, TypeError, OverflowError):
            continue
        if (
            tree is not None
            and tree.root_node.type == "program"
            and tree.root_node.end_byte == len(raw)
            and not tree.root_node.has_error
        ):
            proven.append((start, end))
    check_runtime()
    return tuple(proven)


def _arithmetic_base_markers(
    root: Node, source: bytes, check_runtime: Callable[[], None]
) -> list[tuple[int, int]]:
    """The grammar omits Bash's base# prefix before an expanded arithmetic value."""
    markers = []
    pending = [root]
    remaining = 100_000
    while pending:
        check_runtime()
        node = pending.pop()
        remaining -= 1
        if remaining < node.child_count + len(pending) or node.is_missing:
            return []
        if node.is_error:
            start, end = node.start_byte, node.end_byte
            if (
                end - start > 3
                or re.fullmatch(rb"(?:[2-9]|[1-5][0-9]|6[0-4])#", source[start:end]) is None
                or source[end : end + 1] != b"$"
            ):
                return []
            parent = node.parent
            while parent is not None and parent.type in {
                "binary_expression",
                "parenthesized_expression",
            }:
                parent = parent.parent
            if parent is None or parent.type != "arithmetic_expansion":
                return []
            markers.append((start, end))
        else:
            pending.extend(child for child in node.children if child.has_error or child.is_missing)
    return markers


_LOGGER = re.compile(
    rb'(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\(\)[ \t]*\{[ \t]*printf[ \t]+"'
    rb"(?P<label>(?:[A-Za-z0-9 \[\]:_-]|\$\{[A-Za-z_][A-Za-z0-9_]*\}){0,80})"
    rb'%s\\n"[ \t]+"\$\*";[ \t]*\}'
)
_LOGGED_WIDTH = re.compile(
    rb'(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)[ \t]+"[A-Za-z0-9 _:=-]*'
    rb"""(?P<value>\$\(printf[ \t]+'%-?[1-9][0-9]{0,2}s'[ \t]+"\$[A-Za-z_][A-Za-z0-9_]*"\))"""
    rb'(?:[A-Za-z0-9 _:=-]|\$[A-Za-z_]){0,100}"'
)


def _display_substitutions(
    root: Node, check_runtime: Callable[[], None]
) -> tuple[tuple[int, int], ...]:
    """Prove a width-formatted scalar is used only for a plain output message."""
    if root.descendant_count > 20000:
        return ()
    # A logger must be installed unconditionally. In the format prefix admit
    # only literal labels and constant terminal colour sequences.
    colours = set()
    logger = None
    for statement in root.named_children:
        check_runtime()
        if statement.type == "comment":
            continue
        if _child_shell_statement(statement):
            return ()
        if statement.type == "command" and re.fullmatch(
            rb"set -[eu]+(?:o pipefail)?", statement.text
        ):
            continue
        if statement.type == "variable_assignment":
            colour = re.fullmatch(
                rb"([A-Za-z_][A-Za-z0-9_]*)='\\033\[[0-9;]{1,12}m'", statement.text
            )
            if not colour or colour[1] in colours:
                return ()
            colours.add(colour[1])
            continue
        if statement.type == "function_definition":
            logger = _LOGGER.fullmatch(statement.text)
        break
    if not logger or logger["name"] in {b"printf", b"eval", b"exec", b"command", b"builtin"}:
        return ()
    used = set(re.findall(rb"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", logger["label"]))
    if not used <= colours:
        return ()
    definition = statement
    pending = [root]
    candidates = []
    calls = {}
    helpers = set()
    while pending:
        node = pending.pop()
        check_runtime()
        pending.extend(node.named_children)
        if node.type == "unset_command":
            return ()
        if node.type == "declaration_command" and not re.match(
            rb"(?:local|declare|export)[ \t]+(?:-a[ \t]+)?[a-zA-Z_]", node.text
        ):
            return ()
        if node.type == "variable_name" and node.text in used:
            parent = node.parent
            if not parent or not (
                parent.type == "expansion"
                and parent.text == b"${" + node.text + b"}"
                or parent.type == "variable_assignment"
                and parent.end_byte <= definition.start_byte
            ):
                return ()
        if node.type == "function_definition":
            name = node.child_by_field_name("name")
            if not name or name.text == b"printf" or name.text in helpers:
                return ()
            helpers.add(name.text)
        if node.type != "command":
            continue
        head = node.child_by_field_name("name")
        if not head or not re.fullmatch(rb"[a-zA-Z0-9_./-]+", head.text):
            return ()
        if head.text in {
            b".",
            b"eval",
            b"source",
            b"alias",
            b"enable",
            b"unset",
            b"builtin",
            b"readarray",
            b"mapfile",
            b"getopts",
            b"let",
        }:
            return ()
        if head.text == b"read" and (
            not re.fullmatch(rb"(?:IFS=\$'\\t' )?read -r(?: [A-Za-z_][A-Za-z0-9_]*)+", node.text)
            or used.intersection(node.text.split())
        ):
            return ()
        if head.text == b"exec" and (node.parent != root or node != root.named_children[-1]):
            return ()
        if head.text == b"command" and not re.fullmatch(rb"command -v [A-Za-z0-9_.-]+", node.text):
            return ()
        if head.text == b"trap" and not re.fullmatch(
            rb"trap [a-zA-Z_][a-zA-Z0-9_]* EXIT", node.text
        ):
            return ()
        calls.setdefault(head.text, []).append(node)
        if head.text == logger["name"] and node.end_byte - node.start_byte <= 512:
            message = _LOGGED_WIDTH.fullmatch(node.text)
            if message and message["name"] == logger["name"]:
                candidates.append((node, message))
    if len(candidates) > 16:
        return ()
    # Check callers too. A function can be redirected or piped even when
    # its body contains an ordinary print statement.
    result = []
    for node, match in candidates:
        pending = [node]
        seen = set()
        while pending:
            call = pending.pop()
            check_runtime()
            if call.start_byte in seen or len(seen) >= 128:
                return ()
            seen.add(call.start_byte)
            if call.start_byte < definition.end_byte:
                return ()
            parent = call.parent
            while parent and parent.type in {
                "compound_statement",
                "do_group",
                "for_statement",
                "while_statement",
                "if_statement",
                "elif_clause",
                "else_clause",
            }:
                parent = parent.parent
            if parent and parent.type == "function_definition":
                name = parent.child_by_field_name("name")
                if parent.named_child_count != 2 or not name or name.text not in calls:
                    return ()
                if len(pending) + len(calls[name.text]) > 128:
                    return ()
                pending.extend(calls[name.text])
            elif not parent or parent.type != "program":
                return ()
        result.append(
            (node.start_byte + match.start("value"), node.start_byte + match.end("value"))
        )
    return tuple(result)


def bash_syntax(content: str, check_runtime: Callable[[], None]) -> BashSyntax | None:
    """Prove source locations, without deciding what a command does at runtime."""
    check_runtime()
    if len(content) > 1_000_000 or "\x00" in content:
        return None
    if not _SHEBANG.match(content):
        return None
    deadline = time.monotonic() + 2.0
    try:
        raw = content.encode()
        tree = _tree(raw, min(deadline, time.monotonic() + 1.0))
        if tree is not None and tree.root_node.has_error:
            markers = _arithmetic_base_markers(tree.root_node, raw, check_runtime)
            if not markers or time.monotonic() >= deadline:
                return None
            # This spelling is opaque to the shell-ownership view. Keep the
            # original expansion, command text, offsets and findings unchanged.
            grammar_view = bytearray(raw)
            for start, end in markers:
                grammar_view[start:end] = b" " * (end - start)
            tree = _tree(bytes(grammar_view), deadline)
    except (UnicodeError, ValueError, TypeError, OverflowError):
        return None
    check_runtime()
    if tree is None or time.monotonic() >= deadline:
        return None
    root = tree.root_node
    if root.type != "program" or root.has_error or root.end_byte != len(raw):
        return None

    # UTF-8 byte offsets differ from the scanner's Python character offsets.
    boundaries = array("I")
    if not content.isascii():
        count = 0
        for index, character in enumerate(content):
            if not index % 4096:
                check_runtime()
                if time.monotonic() >= deadline:
                    return None
            boundaries.append(count)
            ordinal = ord(character)
            count += 1 + (ordinal > 0x7F) + (ordinal > 0x7FF) + (ordinal > 0xFFFF)
        boundaries.append(count)

    def offset(pos: int) -> int:
        return bisect_left(boundaries, pos) if boundaries else pos

    closers = set()
    comments: list[tuple[int, int]] = []
    limits: dict[int, int] = {}
    pending = [(root, 0)]
    visited = 0
    while pending:
        node, depth = pending.pop()
        visited += 1
        if not visited % 128:
            check_runtime()
            if time.monotonic() >= deadline:
                return None
        if depth > 128 or visited + len(pending) + node.child_count > 100_000:
            return None
        if node.type == "comment":
            comments.append((offset(node.start_byte), offset(node.end_byte)))
        elif node.type == "raw_string" and node.text == b"' '" and node.parent is not None:
            # In "-d' '" the second tick is a closing delimiter, never the
            # beginning of a word reaching into an unrelated later command.
            operand = node.parent
            command = operand.parent
            if (
                operand.type == "concatenation"
                and operand.text == b"-d' '"
                and command
                and command.type == "command"
                and command.text.startswith(b"cut ")
                and operand in command.children_by_field_name("argument")
            ):
                closers.add(offset(node.end_byte) - 1)
        elif node.type == "string" and node.parent is not None:
            # Only direct, final argv values can end at this quote. In particular
            # this is never a command name, adjacent shell word or joined value.
            parent = node.parent
            if parent.type == "command" and parent.end_byte == node.end_byte:
                end = offset(node.end_byte) - 1
                if content[end : end + 1] == '"':
                    for child in node.named_children:
                        if child.type in {"string_content", "simple_expansion", "expansion"}:
                            start, stop = offset(child.start_byte), offset(child.end_byte)
                            # Parameter operators may contain an executable substitution.
                            # Their inner bytes retain their separate lexical owner.
                            if child.type == "expansion":
                                stop = min(start + 1, stop)
                            for match in _CANDIDATES.finditer(content, start, stop):
                                limits[match.start()] = end
                                if len(limits) > 100_000:
                                    return None
                                if not len(limits) % 1024:
                                    check_runtime()
                                    if time.monotonic() >= deadline:
                                        return None
        pending.extend((child, depth + 1) for child in reversed(node.named_children))
    substitutions = ()
    if b"$(printf" in raw and tree.root_node.text == raw:
        substitutions = tuple(
            (offset(a), offset(b)) for a, b in _display_substitutions(root, check_runtime)
        )
    return BashSyntax(tuple(comments), limits, frozenset(closers), substitutions)


_PATH_OPERAND = re.compile(rb"/[a-zA-Z0-9_./-]+")
# A plain external command cannot change shell bindings in its parent.
# Ambiguous shell syntax or a process-mutating builtin in another example
# leaves the original diagnostic intact.
_BINDING_BUILTINS = frozenset(
    "alias bg bind break builtin caller cd command compgen complete compopt continue coproc declare "
    "dirs disown enable eval exec exit export fc fg getopts hash help history jobs kill let local "
    "logout mapfile popd pushd read readarray readonly return set shift shopt source suspend test "
    "times trap type typeset ulimit umask unalias unset wait printf case do done elif else esac fi for "
    "function if in select then time until while".split()
)
_SCOPE_HEAD = re.compile(r"[A-Za-z_][A-Za-z_0-9.-]{0,127}")
_SCOPE_ARG = re.compile(
    r"""(?:[a-zA-Z0-9_./:+=,%*@-]+|<[a-zA-Z_][a-zA-Z_0-9]*>|'[^'\r\n]*'|"[^"\\$`\r\n]*"|"\$[A-Za-z_][A-Za-z_0-9]*")(?=[ \t]|$)"""
)


def _ordinary_binding(name: str) -> bool:
    # Multi-character environment controls can affect shell startup or the
    # dynamic loader used by external utilities (LD_*, DYLD_*, LC_*, etc.).
    return (len(name) == 1 or name.islower()) and not is_managed_shell_variable(name)


def plain_shell_neighbor(content: str, check_runtime: Callable[[], None]) -> bool:
    """Accept simple external argv and literal scalar assignments in a neighboring example."""
    if len(content) > 16_384 or not content.isascii():
        return False
    for raw_line in content.split("\n"):
        check_runtime()
        line = raw_line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        head = _SCOPE_HEAD.match(line)
        if head is None or head.group() in _BINDING_BUILTINS:
            return False
        end = head.end()
        if line[end : end + 1] == "=":
            if (
                not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", head.group())
                or not _ordinary_binding(head.group())
                or _PATH_OPERAND.fullmatch(line[end + 1 :].encode()) is None
            ):
                return False
            continue
        while end < len(line):
            if line[end] not in " \t":
                return False
            while end < len(line) and line[end] in " \t":
                end += 1
            if line[end : end + 1] == "#":
                break
            arg = _SCOPE_ARG.match(line, end)
            if arg is None:
                return False
            end = arg.end()
    return True


_NATURAL = re.compile(rb"(?:0|[1-9][0-9]{0,8}|0[xX][0-9A-Fa-f]{1,8})")
# Space padding can split an unquoted result into words. A literal numeric
# prefix, the radix flag and up to 32 zero-padded digits produce one operand.
_INTEGER_FORMAT = re.compile(
    rb"(?P<prefix>0[xX]?)?%(?P<radix>#)?(?:0(?:[1-9]|[12][0-9]|3[0-2]))?(?P<conversion>[diuxXo])"
)


def may_have_formatted_loop(content: str) -> bool:
    """Cheap trigger only; the complete native shell tree proves the role."""
    return len(content) <= 1_000_000 and all(
        marker in content for marker in ("for", "$(", "printf", "%")
    )


def _integer_format(node: Node) -> bool:
    raw = node.text
    if node.type in {"raw_string", "string"}:
        quote = b"'" if node.type == "raw_string" else b'"'
        if not (raw.startswith(quote) and raw.endswith(quote)):
            return False
        raw = raw[1:-1]
    elif node.type != "word":
        return False
    match = _INTEGER_FORMAT.fullmatch(raw)
    if match is None:
        return False
    prefix, radix, conversion = match.groups()
    if prefix and radix:
        return False
    if prefix in (b"0x", b"0X"):
        return conversion in (b"x", b"X")
    if prefix == b"0":
        return conversion == b"o"
    return not radix or conversion in (b"x", b"X", b"o")


def _unquote_expansion(node: Node) -> Node:
    if node.type == "string" and node.named_child_count == 1:
        inner = node.named_children[0]
        if node.text == b'"' + inner.text + b'"':
            return inner
    return node


def _bounded_integer_operand(node: Node, bounds: dict[bytes, tuple[int, int]]) -> bool:
    operand = _unquote_expansion(node)
    if operand.type in {"simple_expansion", "expansion"} and operand.named_child_count == 1:
        name = operand.named_children[0]
        return (
            name.type == "variable_name"
            and name.text in bounds
            and operand.text in (b"$" + name.text, b"${" + name.text + b"}")
        )
    return (
        operand.type in {"arithmetic_expansion", "number"}
        and _numeric_range(operand, bounds) is not None
    )


def _numeric_range(
    node: Node, bounds: dict[bytes, tuple[int, int]], depth: int = 0
) -> tuple[int, int] | None:
    """Bound pure integer arithmetic without Bash's recursive evaluation of strings."""
    if depth > 16:
        return None
    if node.type == "number" and _NATURAL.fullmatch(node.text):
        number = int(node.text, 0)
        return (number, number) if number <= 0x7FFFFFFF else None
    if node.type == "variable_name":
        return bounds.get(node.text)
    if node.type == "arithmetic_expansion" and node.named_child_count == 1:
        return _numeric_range(node.named_children[0], bounds, depth + 1)
    if node.type != "binary_expression" or node.child_count != 3:
        return None
    left, operator, right = node.children
    a, b = _numeric_range(left, bounds, depth + 1), _numeric_range(right, bounds, depth + 1)
    if a is None or b is None:
        return None
    if operator.type == "+":
        lo, hi = a[0] + b[0], a[1] + b[1]
    elif operator.type == "-":
        lo, hi = a[0] - b[1], a[1] - b[0]
    elif operator.type == "*":
        lo, hi = a[0] * b[0], a[1] * b[1]
    else:
        return None
    return (lo, hi) if 0 <= lo <= hi <= 0x7FFFFFFF else None


def _substitution_command(node: Node) -> Node | None:
    if node.type != "command_substitution" or node.child_count not in (3, 4):
        return None
    opener, command, *terminator, closer = node.children
    if opener.type != "$(" or closer.type != ")" or (terminator and terminator[0].type != ";"):
        return None
    return command if command.type == "command" else None


def _loop_domain(node: Node) -> tuple[int, int] | None:
    values = node.children_by_field_name("value")
    if len(values) == 1 and values[0].type == "command_substitution":
        command = _substitution_command(values[0])
        if command is None or command.named_child_count != 3:
            return None
        head, first, last = command.named_children
        if (
            head.type == "command_name"
            and head.text == b"seq"
            and all(
                part.type == "number" and re.fullmatch(rb"0|[1-9][0-9]{0,6}", part.text)
                for part in (first, last)
            )
        ):
            low, high = int(first.text), int(last.text)
            if 0 <= high - low < 128:
                return low, high
    elif 0 < len(values) <= 128 and all(
        node.type == "number" and _NATURAL.fullmatch(node.text) for node in values
    ):
        # Loop words are strings. Only spellings that Bash itself reads as
        # plain integers may feed arithmetic expansion.
        numbers = [int(node.text, 0) for node in values]
        if max(numbers) <= 0x7FFFFFFF:
            return min(numbers), max(numbers)
    return None


def finite_numeric_operands(
    content: str, check_runtime: Callable[[], None]
) -> list[tuple[int, int]]:
    """Prove formatted numeric argv in a complete, bounded sequence of display/read loops."""
    if (
        len(content) > 16_384
        or not may_have_formatted_loop(content)
        or not content.isascii()
        or (content.startswith("#!") and _SHEBANG.match(content) is None)
    ):
        return []
    if "\\" + "\n" in content or "\r" in content or "\0" in content:
        return []
    check_runtime()
    try:
        tree = _tree(content.encode(), time.monotonic() + 0.25)
    except (ValueError, TypeError, OverflowError):
        return []
    if tree is None or tree.root_node.has_error or tree.root_node.end_byte != len(content):
        return []
    operands = []
    definitions: set[bytes] = set()
    paths: set[bytes] = set()

    def bind(name: Node | None) -> bool:
        if (
            name is None
            or name.type != "variable_name"
            or name.text in definitions
            or not _ordinary_binding(name.text.decode())
        ):
            return False
        definitions.add(name.text)
        return True

    def walk(node: Node, bounds: dict[bytes, tuple[int, int]], depth: int) -> bool:
        check_runtime()
        if depth > 16:
            return False
        kind = node.type
        if kind in {"program", "do_group"}:
            # Background lists do not establish a dominating assignment.
            return all(
                walk(child, bounds, depth + 1)
                if child.is_named
                else child.type in {"do", "done", ";"}
                for child in node.children
            )
        if kind == "comment":
            return True
        if kind == "for_statement":
            variable, body = node.child_by_field_name("variable"), node.child_by_field_name("body")
            domain = _loop_domain(node)
            return (
                body is not None
                and domain is not None
                and bind(variable)
                and walk(body, bounds | {variable.text: domain}, depth + 1)
            )
        if kind == "variable_assignment":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            if not bind(name) or value is None or node.text != name.text + b"=" + value.text:
                return False
            if value.type == "word" and _PATH_OPERAND.fullmatch(value.text):
                if depth != 1:
                    return False
                paths.add(name.text)
                return True
            domain = _numeric_range(value, bounds)
            if domain is None:
                return False
            bounds[name.text] = domain
            return True
        if kind == "pipeline":
            # An outer display may translate line breaks from the inner loop.
            return (
                node.child_count == 3
                and node.children[1].type == "|"
                and node.children[0].type == "for_statement"
                and re.fullmatch(
                    rb"tr[ \t]+'[^'\r\n]{1,16}'[ \t]+'[^'\r\n]{1,16}'", node.children[2].text
                )
                is not None
                and walk(node.children[0], bounds.copy(), depth + 1)
            )
        if kind != "command":
            return False
        name = node.child_by_field_name("name")
        args = node.children_by_field_name("argument")
        if name is None or node.named_child_count != len(args) + 1:
            return False
        if name.text == b"echo" and len(args) == 1 and args[0].type == "string":
            for part in args[0].named_children:
                if part.type == "string_content":
                    continue
                if part.type == "simple_expansion" and part.text[1:] in bounds:
                    continue
                if (
                    part.type != "command_substitution"
                    or part.named_child_count != 1
                    or not walk(part.named_children[0], bounds.copy(), depth + 1)
                ):
                    return False
            return True
        # A fully spelled external utility consumes a fixed pathname and a
        # numeric operand. Neither can select the executable or add an option.
        if (
            name.text == b"sudo"
            and len(args) == 3
            and re.fullmatch(rb"[A-Za-z0-9_][A-Za-z0-9_.-]*", args[0].text)
        ):
            args = args[1:]
        elif not _PATH_OPERAND.fullmatch(name.text) or len(args) != 2:
            return False
        path, scalar = args
        if not (
            (path.type == "word" and _PATH_OPERAND.fullmatch(path.text))
            or (path.type == "simple_expansion" and path.text[1:] in paths)
        ):
            return False
        command = _substitution_command(_unquote_expansion(scalar))
        if command is None or command.named_child_count != 3:
            return False
        parts = command.named_children
        if (
            parts[0].type != "command_name"
            or parts[0].text != b"printf"
            or not _integer_format(parts[1])
            or not _bounded_integer_operand(parts[2], bounds)
        ):
            return False
        operands.append((scalar.start_byte, scalar.end_byte))
        return True

    return operands if walk(tree.root_node, {}, 0) else []


@dataclass(frozen=True, slots=True)
class ShellProgramCaller:
    start: int
    end: int
    program: str | None


@dataclass(frozen=True, slots=True)
class ShellProgramForwarding:
    argument: tuple[int, int]
    callers: tuple[ShellProgramCaller, ...]
    scopes: tuple[tuple[int, int], ...]
    closed: bool


def _literal_argument(node: Node) -> str | None:
    raw = node.text
    if len(raw) > 2048:
        return None
    if node.type == "raw_string" and raw[:1] == raw[-1:] == b"'":
        return raw[1:-1].decode()
    if node.type == "string" and raw[:1] == raw[-1:] == b'"':
        if (
            all(child.type == "string_content" for child in node.named_children)
            and b"\\" not in raw
        ):
            return raw[1:-1].decode()
    if node.type in {"word", "number", "command_name"} and re.fullmatch(
        rb"[a-zA-Z0-9_./:+-]+", raw
    ):
        return raw.decode()
    return None


_DURATION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,3})?[smhd]?")


def _single_argv_slot(word: Node) -> bool:
    if _literal_argument(word) is not None:
        return True
    if word.type != "string":
        return False
    for child in word.named_children:
        if child.type in {"string_content", "command_substitution", "arithmetic_expansion"}:
            continue
        if child.type in {"expansion", "simple_expansion"} and re.fullmatch(
            rb"\$(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]|\{(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+)\})", child.text
        ):
            continue
        return False
    return True


@dataclass(frozen=True, slots=True)
class ForwardedCommand:
    start: int
    end: int
    command_end: int
    value: str


_FORWARDED_VAR = re.compile(
    rb'(?P<quote>"?)(?:\$(?P<short>[A-Za-z_][A-Za-z_0-9]*)|'
    rb"\$\{(?P<long>[A-Za-z_][A-Za-z_0-9]*)(?P<array>\[@\])?\})(?P=quote)"
)

_FORWARD_PREFIX = re.compile(
    rb"(?:command(?:[ \t]+-p)?(?:[ \t]+--)?|exec(?:[ \t]+--)?|env(?:[ \t]+--)?|"
    rb"builtin[ \t]+command(?:[ \t]+-p)?(?:[ \t]+--)?)"
    rb"[ \t]+"
)
_ARGV_CONSUMERS = frozenset(
    "sh bash ash dash zsh ksh yash eval env exec command builtin sudo xargs find "
    "python python3 perl ruby node pwsh powershell ssh scp rsync openssl".split()
)


_BINDING_NEUTRAL_COMMANDS = frozenset(": true false echo pwd basename dirname grep sed rm".split())
_READONLY_COMMANDS = _BINDING_NEUTRAL_COMMANDS | {"shift", "exit"}
_BINDING_GRAMMAR = frozenset(
    "comment case_statement case_item while_statement if_statement else_clause do_group "
    "redirected_statement pipeline command_substitution array unary_expression test_command "
    "variable_name command_name word number string string_content raw_string simple_expansion "
    "special_variable_name extglob_pattern".split()
)


def _child_shell_statement(node: Node) -> bool:
    """A parenthesized command or an entire asynchronous list has its own bindings."""
    if node.type == "subshell":
        return True
    if node.type == "redirected_statement":
        body = node.child_by_field_name("body")
        if body is not None and body.type == "subshell":
            # Redirections attached to ( ... ) are expanded in its child shell.
            return True
    following = node.next_sibling
    return (
        following is not None
        and following.type == "&"
        and node.parent is not None
        and node.parent.type
        in {
            "program",
            "compound_statement",
            "do_group",
            "if_statement",
            "elif_clause",
            "else_clause",
            "while_statement",
            "case_item",
        }
    )


def _saved_job_pid(node: Node) -> bytes | None:
    if node.type != "variable_assignment" or _child_shell_statement(node):
        return None
    name = node.child_by_field_name("name")
    if (
        name is not None
        and name.type == "variable_name"
        and node.text
        in {
            name.text + b"=$!",
            name.text + b'="$!"',
        }
    ):
        return name.text
    return None


def _readonly_wait(node: Node, job_pids: set[bytes] | None) -> bool:
    """Exclude wait -p, including an option supplied through an unknown expansion."""
    if node.type != "command" or not 1 <= node.named_child_count <= 256:
        return False
    words = node.named_children
    if words[0].type != "command_name":
        return False
    if words[0].text in {b"builtin", b"command"}:
        words = words[1:]
    if not words or words[0].text != b"wait":
        return False
    options_done = False
    for arg in words[1:]:
        if arg.text == b"--":
            options_done = True
        elif re.fullmatch(rb'-[fn]+|[0-9]+|%[-+%A-Za-z0-9_./]+|\$!|"\$!"', arg.text):
            continue
        elif match := _FORWARDED_VAR.fullmatch(arg.text):
            # Before --, an arbitrary PID variable could actually contain "-pVAR".
            # A live scalar binding captured from $! cannot supply such an option.
            if not options_done and (
                match["array"]
                or job_pids is None
                or (match["short"] or match["long"]) not in job_pids
            ):
                return False
        else:
            return False
    return True


@dataclass
class _ForwardingHistory:
    helpers: set[str] = field(default_factory=set)
    first_array_write: dict[bytes, int] = field(default_factory=dict)
    job_pids: set[bytes] = field(default_factory=set)
    readonly_waits: set[int] = field(default_factory=set)


def _preserves_binding_rules(
    statement: Node,
    history: _ForwardingHistory,
    check_runtime: Callable[[], None],
) -> bool:
    """Admit only prelude syntax whose execution cannot change how variables or commands resolve."""
    pending = [statement]
    while pending:
        check_runtime()
        node = pending.pop()
        if _child_shell_statement(node):
            continue
        if node.type == "command":
            if _readonly_wait(node, history.job_pids if node == statement else None):
                history.readonly_waits.add(node.start_byte)
                continue
            name = node.child_by_field_name("name")
            command = _literal_argument(name) if name is not None else None
            if command == "set":
                if re.fullmatch(rb"set[ \t]+-[eu]+(?:o[ \t]+pipefail)?", node.text) is None:
                    return False
            elif command in history.helpers:
                # A helper can reassign a captured PID, including conditionally.
                history.job_pids.clear()
            elif command not in _READONLY_COMMANDS:
                return False
        elif node.type == "function_definition":
            name = node.child_by_field_name("name")
            helper = _literal_argument(name) if name is not None else None
            if (
                not helper
                or helper in _READONLY_COMMANDS
                or helper
                in {
                    "set",
                    "command",
                    "exec",
                    "env",
                    "builtin",
                    "wait",
                }
            ):
                return False
            # Also inspect the entire definition before granting trust to any call.
            history.helpers.add(helper)
        elif node.type in {"variable_assignment", "for_statement"}:
            field = "name" if node.type == "variable_assignment" else "variable"
            target = node.child_by_field_name(field)
            if (
                target is None
                or target.type != "variable_name"
                or is_managed_shell_variable(target.text.decode())
            ):
                return False
            history.job_pids.discard(target.text)
            value = node.child_by_field_name("value")
            if node.type == "variable_assignment" and value is not None and value.type == "array":
                # Nested or conditional writes can also leave indexed elements.
                history.first_array_write.setdefault(target.text, statement.start_byte)
        elif node.type == "array":
            # An explicitly indexed element can evaluate an arithmetic index.
            if any(element.text.startswith(b"[") for element in node.named_children):
                return False
        elif node.type == "subscript":
            index = node.child_by_field_name("index")
            if index is None or index.text not in {b"@", b"*"}:
                return False
        elif node.type == "expansion":
            # Assignment, indirection, substring arithmetic and recursive index
            # evaluations can write to the parent even within a quoted value.
            if any(
                c.type not in {"${", "}", "variable_name", "subscript", "+", ":?", "string"}
                for c in node.children
            ):
                return False
        elif node.type == "test_operator":
            if node.text in {b"-eq", b"-ne", b"-lt", b"-le", b"-gt", b"-ge"}:
                parent = node.parent
                if (
                    parent is None
                    or parent.type != "binary_expression"
                    or any(
                        v.type != "number" and v.text != b"$#"
                        for v in parent.named_children
                        if v != node
                    )
                ):
                    return False
            elif node.text not in {b"-n", b"-z", b"-f", b"-d", b"-e", b"-r", b"-x"}:
                return False
        elif node.type == "binary_expression":
            if not any(c.type in {"test_operator", "&&", "||", "==", "!="} for c in node.children):
                return False
        elif node.type == "compound_statement":
            if not node.children or node.children[0].type != "{":
                return False
        elif node.type == "file_redirect":
            if re.fullmatch(rb"(?:[12])?>&[12]", node.text) is None:
                return False
        elif node.type not in _BINDING_GRAMMAR:
            return False
        pending.extend(node.named_children)
    if pid := _saved_job_pid(statement):
        history.job_pids.add(pid)
    return True


def _may_append(
    node: Node, variable: bytes, readonly_waits: set[int], check_runtime: Callable[[], None]
) -> bool | None:
    """Return whether a parent append is possible, or None for an unproved effect."""
    appends = False
    pending = [node]
    while pending:
        check_runtime()
        child = pending.pop()
        if _child_shell_statement(child) or (
            child.type == "command" and child.start_byte in readonly_waits
        ):
            continue
        if child.type == "variable_assignment":
            pid_name = _saved_job_pid(child)
            if pid_name is not None and pid_name != variable:
                continue
            name = child.child_by_field_name("name")
            value = child.child_by_field_name("value")
            if (
                name is None
                or name.text != variable
                or value is None
                or value.type != "array"
                or child.children[1].type != "+="
            ):
                return None
            appends = True
        elif child.type == "for_statement":
            loopvar = child.child_by_field_name("variable")
            if loopvar is None or loopvar.text == variable:
                return None
        elif child.type == "array":
            if re.search(rb"(?:^|[ (\t\n])\[[^\n]{0,128}\]\+?=", child.text):
                return None
        elif child.type == "expansion":
            if any(
                c.type not in {"${", "}", "variable_name", "subscript", "+", "string"}
                for c in child.children
            ):
                return None
        elif child.type == "subscript":
            index = child.child_by_field_name("index")
            if index is None or index.text not in {b"@", b"*"}:
                return None
        elif child.type == "command":
            name = child.child_by_field_name("name")
            if name is None or _literal_argument(name) not in _BINDING_NEUTRAL_COMMANDS:
                return None
        elif child.type not in {
            "comment",
            "if_statement",
            "elif_clause",
            "else_clause",
            "compound_statement",
            "do_group",
            "test_command",
            "unary_expression",
            "test_operator",
            "variable_name",
            "array",
            "word",
            "string",
            "string_content",
            "raw_string",
            "simple_expansion",
            "special_variable_name",
            "command_name",
            "number",
        }:
            return None
        if child.type != "comment":
            pending.extend(child.named_children)
    return appends


def literal_forwarded_commands(
    content: str,
    check_runtime: Callable[[], None],
    *,
    argument_policy: Callable[[str, Callable[[], None]], bool],
) -> list[ForwardedCommand]:
    """Trace top-level wrapper operands back to ordinary unconditional assignments."""
    if (
        len(content) > 131_072
        or "\0" in content
        or (content.startswith("#!") and not _SHEBANG.match(content))
        or "=" not in content
        or "$" not in content
        or not re.search(r"\b(?:command|exec|env|builtin)\s", content)
    ):
        return []
    check_runtime()
    deadline = time.monotonic() + 0.35
    try:
        raw = content.encode()
        tree = _tree(raw, deadline)
    except (UnicodeError, ValueError, TypeError, OverflowError):
        return []
    if tree is None or tree.root_node.has_error or tree.root_node.descendant_count > 20_000:
        return []
    nodes = tree.root_node.named_children
    results = []
    work = 0
    history = _ForwardingHistory()
    for position, cmd in enumerate(nodes):
        check_runtime()
        if position and not _preserves_binding_rules(nodes[position - 1], history, check_runtime):
            break
        if cmd.type != "command" or not 2 <= cmd.named_child_count <= 256:
            continue
        prefix = _FORWARD_PREFIX.match(raw, cmd.start_byte, cmd.end_byte)
        if prefix is None:
            continue
        operand = next(
            (
                arg
                for arg in cmd.children_by_field_name("argument")
                if arg.start_byte == prefix.end()
            ),
            None,
        )
        if operand is None or not (match := _FORWARDED_VAR.fullmatch(operand.text)):
            continue
        name = match["short"] or match["long"]
        is_array = bool(match["array"])
        if (is_array and not match["quote"]) or is_managed_shell_variable(name.decode()):
            continue
        appended_args = []
        optional_tail = False
        for i in range(position - 1, -1, -1):
            check_runtime()
            statement = nodes[i]
            work += 1 + statement.descendant_count
            if work > 40_000 or time.monotonic() >= deadline:
                return results
            if statement.type == "comment" or _child_shell_statement(statement):
                continue
            identifier = statement.child_by_field_name("name")
            if (
                statement.type == "variable_assignment"
                and identifier is not None
                and identifier.text == name
                and statement.children[1].type == "="
            ):
                value = statement.child_by_field_name("value")
                if value is None:
                    break
                if value.type == "array":
                    if _may_append(value, name, history.readonly_waits, check_runtime) is None:
                        break
                    args = value.named_children
                    if not is_array:
                        # "$var" selects index zero even when var is an array.
                        args = args[:1]
                else:
                    # Assigning a scalar replaces index zero, but need not clear
                    # older indices. Without their history, do not project all argv.
                    if (
                        is_array
                        and history.first_array_write.get(name, statement.start_byte)
                        < statement.start_byte
                    ):
                        break
                    args = [value]
                if (
                    not args
                    or (executable := _literal_argument(args[0])) is None
                    or not re.fullmatch(r"[A-Za-z0-9_./+-]+", executable)
                    or executable.startswith("-")
                    or executable in history.helpers
                ):
                    break
                # Unknown optional tails can introduce an interpreter payload or a
                # destructive option. Keep those consumers partial until argv is known.
                uncertain_options = optional_tail or (
                    is_array
                    and (
                        any(_literal_argument(arg) is None for arg in args[1:])
                        or any(re.search(r"[$*?\[\x60]", arg) for arg in appended_args)
                    )
                )
                basename = executable.rsplit("/", 1)[-1]
                if uncertain_options and (
                    basename in _ARGV_CONSUMERS
                    or argument_policy(basename, check_runtime)
                    or re.fullmatch(r"(?:python|perl|ruby)[0-9.]+", basename)
                ):
                    break
                resolved = executable
                if len(args) > 1:
                    resolved += " " + raw[args[1].start_byte : args[-1].end_byte].decode()
                for args_source in reversed(appended_args):
                    resolved += " " + args_source
                if optional_tail:
                    resolved += ' "$@"'
                if len(resolved) > 4096:
                    break
                results.append(
                    ForwardedCommand(
                        len(raw[: operand.start_byte].decode()),
                        len(raw[: operand.end_byte].decode()),
                        len(raw[: cmd.end_byte].decode()),
                        resolved,
                    )
                )
                break
            appends = _may_append(statement, name, history.readonly_waits, check_runtime)
            if appends is None:
                break
            if not appends or not is_array:
                # Non-indexed +=(...) preserves the existing element zero.
                # Its new elements are passed only by the whole-array operand.
                continue
            if statement.type == "variable_assignment":
                value = statement.child_by_field_name("value")
                if value is None or value.type != "array":
                    break
                if value.named_child_count:
                    first = value.named_children[0]
                    last = value.named_children[-1]
                    if len(appended_args) >= 64 or last.end_byte - first.start_byte > 4096:
                        break
                    appended_args.append(raw[first.start_byte : last.end_byte].decode())
            else:
                optional_tail = True
    return results


def empty_positional_forwarding(
    content: str, body_start: int, body_end: int, check_runtime: Callable[[], None]
) -> str | None:
    """Project a literal child's empty "$@" only at a proven command operand."""
    if len(content) > 16_384 or not 1 <= body_start < body_end < len(content) or body_start > 512:
        return None
    check_runtime()
    deadline = time.monotonic() + 0.25
    try:
        encoded = content.encode()
        outer = _tree(encoded, deadline)
    except (UnicodeError, TypeError, ValueError, OverflowError):
        return None
    if outer is None or outer.root_node.has_error:
        return None
    start = len(content[:body_start].encode())
    end = len(content[:body_end].encode())
    body = outer.root_node.named_descendant_for_byte_range(start - 1, end + 1)
    command = body.parent
    if body.type != "raw_string" or command is None or command.type != "command":
        return None
    args = command.children_by_field_name("argument")
    name = command.child_by_field_name("name")
    if (
        command.parent != outer.root_node
        or command != next((n for n in outer.root_node.named_children if n.type != "comment"), None)
        or name is None
        or name.text not in {b"bash", b"sh", b"/bin/bash", b"/bin/sh"}
        or len(args) not in {2, 3}
        or args[0].text != b"-c"
        or args[1] != body
        or (len(args) == 3 and not _single_argv_slot(args[2]))
    ):
        return None
    raw = body.text[1:-1]
    try:
        tree = _tree(raw, deadline)
    except (TypeError, ValueError, OverflowError):
        return None
    if tree is None or tree.root_node.has_error or tree.root_node.descendant_count > 2048:
        return None
    # Only simple guards and output/return builtins can precede this forwarding.
    # Source, eval, functions, substitutions, assignments and loops can change argv.
    pending = [tree.root_node]
    spans = []
    while pending:
        check_runtime()
        node = pending.pop()
        if node.type == "command":
            name = node.child_by_field_name("name")
            args = node.children_by_field_name("argument")
            if name is None:
                return None
            if name.text == b"command" and len(args) == 1 and args[0].text == b'"$@"':
                spans.append((args[0].start_byte, args[0].end_byte))
            elif not (
                (name.text == b"return" and all(a.type == "number" for a in args))
                or (
                    name.text == b"printf"
                    and args
                    and args[0].text.strip(b"'\x22").startswith(b"%s")
                    and b"%n" not in args[0].text
                )
            ):
                return None
        elif node.type == "simple_expansion":
            # Bash's grammar includes a preceding gap for adjacent expansions
            # in one double-quoted word, as in "$1 $2".
            if not re.fullmatch(rb"[ \t]*\$(?:[0-9]|[@*])", node.text):
                return None
        elif node.type not in {
            "program",
            "comment",
            "if_statement",
            "test_command",
            "binary_expression",
            "word",
            "string",
            "string_content",
            "command_name",
            "number",
            "special_variable_name",
            "variable_name",
            "extglob_pattern",
            "raw_string",
        }:
            return None
        pending.extend(node.named_children)
    if not spans:
        return None
    result = bytearray(raw)
    for lo, hi in spans:
        result[lo:hi] = b" " * (hi - lo)
    return result.decode()


def _forwarding_parameters(command: Node) -> tuple[Node, int, int, str] | None:
    """Recognize a single positional script, optionally behind a fixed timeout."""
    if command.type != "command" or not 3 <= command.named_child_count <= 10:
        return None
    words = command.named_children
    if (
        command.child_by_field_name("name") != words[0]
        or len(command.children_by_field_name("argument")) != len(words) - 1
    ):
        return None
    duration_index, default = 0, ""
    if _literal_argument(words[0]) in {"timeout", "/bin/timeout", "/usr/bin/timeout"}:
        opts = words[1:-3]
        if not opts:
            return None
        duration = opts[-1]
        options = [_literal_argument(word) for word in opts[:-1]]
        while options:
            flag = options.pop(0)
            if flag in {"--foreground", "--preserve-status"}:
                continue
            if (
                flag in {"-s", "--signal"}
                and options
                and re.fullmatch(r"[A-Z]{1,12}|[0-9]{1,2}", options.pop(0) or "")
            ):
                continue
            return None
        if not _DURATION.fullmatch(_literal_argument(duration) or ""):
            number = re.fullmatch(
                rb'"\$([1-9])"|"\$\{([1-9])(?::-([0-9]{1,6}[smhd]?))?\}"', duration.text
            )
            if number is None:
                return None
            duration_index = int(number[1] or number[2])
            default = (number[3] or b"").decode()
        words = words[-3:]
    if (
        len(words) != 3
        or _literal_argument(words[0])
        not in {"sh", "bash", "/bin/sh", "/bin/bash", "/usr/bin/bash", "/usr/bin/sh"}
        or _literal_argument(words[1]) != "-c"
    ):
        return None
    number = re.fullmatch(rb'"\$([1-9])"|"\$\{([1-9])\}"', words[2].text)
    if number is None:
        return None
    return words[2], int(number[1] or number[2]), duration_index, default


def _forwarded_argument(
    command: Node, index: int, duration_index: int, default: str
) -> tuple[Node, str | None, bool] | None:
    args = command.children_by_field_name("argument")
    if len(args) > 32 or command.named_child_count != len(args) + 1 or index > len(args):
        return None
    if any(not _single_argv_slot(word) for word in args[: max(index, duration_index)]):
        return None
    if duration_index:
        duration = (
            _literal_argument(args[duration_index - 1]) if duration_index <= len(args) else default
        )
        if duration is None or not _DURATION.fullmatch(duration or default):
            return None
    operand = args[index - 1]
    program = _literal_argument(operand)
    if program is None:
        # A quoted scalar has one argv position. Locate the expansion that
        # actually supplies unknown command text in that position.
        if operand.type != "string":
            return None
        origin = next(
            (child for child in operand.named_children if child.type in _SHELL_EXPANSIONS), None
        )
        if origin is None:
            return None
    else:
        origin = operand
    # An unrelated expansion can execute another command or change shell state
    # (e.g. in arithmetic). A quoted scalar read still occupies exactly one slot.
    other_args = [arg for arg in args if arg != operand]
    inert = all(
        _literal_argument(arg) is not None
        or (
            _single_argv_slot(arg)
            and all(
                c.type in {"string_content", "simple_expansion", "expansion"}
                for c in arg.named_children
            )
        )
        for arg in other_args
    )
    return origin, program, inert


_SHELL_EXPANSIONS = {
    "expansion",
    "simple_expansion",
    "command_substitution",
    "arithmetic_expansion",
}
_BINDING_COMMANDS = frozenset(
    ". alias builtin complete declare enable eval exec export hash mapfile read readarray "
    "readonly shopt source trap typeset unalias unset".split()
)


def positional_shell_callers(
    content: str, start: int, end: int, check_runtime: Callable[[], None]
) -> ShellProgramForwarding | None:
    """Trace an ordinary function forwarding one quoted positional shell program."""
    if (
        len(content) > 131_072
        or "-c" not in content
        or ("(" not in content and "function" not in content)
        or "\0" in content
        or (
            content.startswith("#!")
            and not re.fullmatch(
                r"#![ \t]*(?:/bin/(?:ba)?sh|/usr/bin/(?:ba)?sh|/usr/bin/env[ \t]+(?:ba)?sh)[ \t]*",
                content.partition("\n")[0],
            )
        )
    ):
        return None
    deadline = time.monotonic() + 0.5
    try:
        raw = content.encode()
        tree = _tree(raw, deadline)
    except (UnicodeError, TypeError, ValueError, OverflowError):
        return None
    if (
        tree is None
        or tree.root_node.has_error
        or tree.root_node.descendant_count > 65_536
        or tree.root_node.end_byte != len(raw)
    ):
        return None
    begin, finish = len(content[:start].encode()), len(content[:end].encode())
    if not begin < finish:
        return None
    node = tree.root_node.descendant_for_byte_range(begin, finish)
    while node is not None and node.type != "function_definition":
        node = node.parent
    if node is None or node.parent != tree.root_node:
        return None
    owner = node
    named, body = owner.child_by_field_name("name"), owner.child_by_field_name("body")
    if (
        named is None
        or owner.child_by_field_name("redirect") is not None
        or not re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]{0,63}", named.text)
        or body is None
        or body.type != "compound_statement"
        or body.named_child_count != 1
        or any(not child.is_named and child.type not in {"{", "}", ";"} for child in body.children)
    ):
        return None
    command = body.named_children[0]
    if command.type == "redirected_statement":
        for redirect in command.children_by_field_name("redirect"):
            if redirect.type != "file_redirect" or not re.fullmatch(
                rb"(?:[12]?>[ \t]*/dev/null|[12]?>&[12])", redirect.text
            ):
                return None
        command = command.child_by_field_name("body")
    if command is None or not (command.start_byte <= begin < finish <= command.end_byte):
        return None
    params = _forwarding_parameters(command)
    if params is None:
        return None
    argument, index, duration_index, default = params
    if not begin <= argument.start_byte < argument.end_byte <= finish:
        return None
    name = named.text.decode()
    protected = {name, "bash", "sh", "timeout"}
    if name in {"sh", "bash", "timeout", "command_not_found_handle"} or name in _BINDING_BUILTINS:
        return None
    # Only the lexical calls in an entirely closed top-level script can clear
    # a declaration. In a larger script a demonstrably dynamic direct call may
    # refine its location, even when other possible callers remain unknown.
    calls: list[ShellProgramCaller] = []
    known_commands = set()
    scopes = [(owner.start_byte, owner.end_byte)]
    uncertain_scopes: list[tuple[int, int]] = []
    closed = True
    pending = [tree.root_node]

    def offset(byte: int) -> int:
        return byte if len(raw) == len(content) else len(raw[:byte].decode())

    while pending:
        check_runtime()
        n = pending.pop()
        pending.extend(reversed(n.named_children))
        if time.monotonic() >= deadline:
            return None
        if n.type == "function_definition" and n != owner:
            fn = n.child_by_field_name("name")
            if fn is None or fn.text.decode() in protected:
                return None
        if n.type in {"word", "raw_string", "string", "concatenation"} and n.text in {
            named.text,
            b"'" + named.text + b"'",
            b'"' + named.text + b'"',
        }:
            parent = n.parent
            direct = parent is not None and parent.type == "command_name"
            if not direct and n != named:
                closed = False
        if n.type in {"command", "variable_assignment"} and n != command:
            target = n.child_by_field_name("name")
            if target is None:
                return None
            spelling = _literal_argument(target)
            if n.type == "variable_assignment":
                var = target.text.decode()
                hazard = is_managed_shell_variable(var) or var.startswith(("LD_", "DYLD_"))
            else:
                hazard = spelling is None or spelling in _BINDING_COMMANDS
                if spelling == "command":
                    first = n.child_by_field_name("argument")
                    hazard = first is None or _literal_argument(first) not in {"-v", "-V"}
            if hazard:
                closed = False
                scope = n.parent
                while scope is not None and scope.type not in {
                    "command_substitution",
                    "subshell",
                    "program",
                }:
                    scope = scope.parent
                if scope is not None:
                    if len(uncertain_scopes) >= 128:
                        return None
                    uncertain_scopes.append((n.start_byte, scope.end_byte))
            if n.type == "command" and spelling == name:
                if target.text != named.text or n.start_byte < owner.end_byte or len(calls) >= 128:
                    return None
                if any(a < n.start_byte < b for a, b in uncertain_scopes):
                    # A later binding change cannot invalidate an earlier,
                    # independently established unresolved call, but it does
                    # prevent a closed-world claim on subsequent calls.
                    closed = False
                    continue
                caller = _forwarded_argument(n, index, duration_index, default)
                if caller is None:
                    return None
                span, literal, fixed_other_args = caller
                closed = closed and fixed_other_args
                calls.append(
                    ShellProgramCaller(offset(span.start_byte), offset(span.end_byte), literal)
                )
                known_commands.add(n.id)
                scopes.append((n.start_byte, n.end_byte))
    if not calls:
        return None

    def accounted_statement(statement: Node) -> bool:
        if statement == owner or statement.type == "comment" or statement.id in known_commands:
            return True
        if statement.type != "variable_assignment":
            return False
        binding = statement.child_by_field_name("name")
        value = statement.child_by_field_name("value")
        if binding is None or value is None or not _ordinary_binding(binding.text.decode()):
            return False
        captured = _substitution_command(_unquote_expansion(value))
        return captured is not None and captured.id in known_commands

    closed = closed and all(accounted_statement(child) for child in tree.root_node.named_children)
    return ShellProgramForwarding(
        (offset(argument.start_byte), offset(argument.end_byte)),
        tuple(calls),
        tuple((offset(low), offset(high)) for low, high in scopes),
        closed,
    )


@dataclass(frozen=True, slots=True)
class SourcedEval:
    caller_span: tuple[int, int]
    definition_path: str
    eval_span: tuple[int, int]
    script_relative: bool


def _forwarded_eval(
    body: Node, supplied: list[Node], check_runtime: Callable[[], None]
) -> tuple[int, Node] | None:
    """Prove a straight-line positional argument reaches eval in the selected arm."""
    variables: dict[bytes, tuple[int, bytes | None]] = {}
    positional = rb'(?:"\$([1-9])"|"\$\{([1-9])(?::-([A-Za-z0-9_.-]+))?\}")'
    statements = [node for node in body.named_children if node.type != "comment"]
    if not 1 <= len(statements) <= 16 or body.type != "compound_statement":
        return None
    for node in statements[:-1]:
        check_runtime()
        if node.type != "declaration_command" or node.children[0].type != "local":
            return None
        for binding in node.named_children:
            name = binding.child_by_field_name("name")
            value = binding.child_by_field_name("value")
            if name is None or value is None or binding.type != "variable_assignment":
                return None
            match = re.fullmatch(positional, value.text)
            if not match or name.text in variables or not _ordinary_binding(name.text.decode()):
                return None
            variables[name.text] = (int(match[1] or match[2]), match[3])
    node = statements[-1]
    if node.type == "case_statement":
        selector = node.child_by_field_name("value")
        var = re.fullmatch(rb'"\$([A-Za-z_]\w*)"', selector.text) if selector is not None else None
        if not var or var[1] not in variables:
            return None
        position, default = variables[var[1]]
        value = _literal_argument(supplied[position - 1]) if position <= len(supplied) else ""
        if value is None:
            return None
        selected_value = value.encode() or default or b""
        for case in node.named_children:
            check_runtime()
            if case.type != "case_item":
                continue
            labels = case.children_by_field_name("value")
            if not labels or any(
                not re.fullmatch(rb"[A-Za-z0-9_.-]+|\*", label.text) for label in labels
            ):
                return None
            if any(label.text in {b"*", selected_value} for label in labels):
                actions = [item for item in case.named_children if item not in labels]
                if len(actions) != 1 or not case.text.rstrip().endswith(b";;"):
                    return None
                node = actions[0]
                break
    if node.type == "subshell" and node.named_child_count == 1:
        node = node.named_children[0]
    if (
        node.type != "command"
        or node.named_child_count != 2
        or node.named_children[0].text != b"eval"
    ):
        return None
    argument = node.child_by_field_name("argument")
    if argument is None:
        return None
    match = re.fullmatch(positional, argument.text)
    if match is not None:
        return int(match[1] or match[2]), argument
    var = re.fullmatch(rb'"\$([A-Za-z_]\w*)"', argument.text)
    return (variables[var[1]][0], argument) if var and var[1] in variables else None


def _script_directory(value: Node) -> bool:
    """Match a directory derived from the original script's positional identity."""
    value = _unquote_expansion(value)
    if value.type != "command_substitution" or value.named_child_count != 1:
        return False
    sequence = value.named_children[0]
    if sequence.type != "list" or [n.type for n in sequence.children] != [
        "command",
        "&&",
        "command",
    ]:
        return False
    cd, pwd = sequence.named_children
    cd_words, pwd_words = cd.named_children, pwd.named_children
    if [word.text for word in pwd_words] not in ([b"pwd"], [b"pwd", b"-P"]):
        return False
    if [word.text for word in cd_words[:-1]] not in ([b"cd"], [b"cd", b"--"]):
        return False
    directory = cd_words[-1]
    if directory.type != "string" or directory.named_child_count != 1:
        return False
    command = _substitution_command(directory.named_children[0])
    if command is None:
        return False
    words = command.named_children
    return [word.text for word in words[:-1]] in ([b"dirname"], [b"dirname", b"--"]) and words[
        -1
    ].text == b'"${BASH_SOURCE[0]}"'


def sourced_eval_argument(
    caller: str, path: str, sources: Mapping[str, str], check_runtime: Callable[[], None]
) -> SourcedEval | None:
    """Find an original script-relative library function consuming a runtime shell program.

    Only declarative libraries and a straight-line caller prefix establish a binding.
    A working-directory-relative include establishes only a possible callable identity.
    This adds an uncertainty witness without granting any completion or removing findings.
    """
    if (
        len(caller) > 131_072
        or sources.get(path) != caller
        or not re.search(r"(?m)(?:^|;)[ \t]*(?:source|\.)[ \t]", caller)
    ):
        return None
    deadline = time.monotonic() + 0.3
    remaining_bytes = 256_000

    def parse(text: str) -> Node | None:
        nonlocal remaining_bytes
        check_runtime()
        if len(text) > remaining_bytes or (
            text.startswith("#!")
            and not re.fullmatch(
                r"#![ \t]*(?:/bin/(?:ba)?sh|/usr/bin/(?:ba)?sh|/usr/bin/env[ \t]+(?:ba)?sh)[ \t]*",
                text.partition("\n")[0],
            )
        ):
            return None
        raw = text.encode()
        remaining_bytes -= len(raw)
        if remaining_bytes < 0 or time.monotonic() >= deadline or b"\0" in raw:
            return None
        try:
            tree = _tree(raw, deadline)
        except (ValueError, OverflowError):
            return None
        if tree is None or tree.root_node.has_error or tree.root_node.end_byte != len(raw):
            return None
        if tree.root_node.descendant_count > 65_536:
            return None
        return tree.root_node

    root = parse(caller)
    if root is None or root.child_count > 512:
        return None
    directories: set[bytes] = set()
    assigned: set[bytes] = set()
    definitions: dict[bytes, dict[str, Node]] = {}
    all_sources_script_relative = True
    imported_count = 0
    loaded: dict[str, dict[bytes, Node]] = {}
    for node in root.children:
        check_runtime()
        if time.monotonic() >= deadline:
            return None
        if node.type in {"comment", ";"}:
            continue
        if node.type == "variable_assignment":
            name = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if (
                name is None
                or value is None
                or not re.fullmatch(rb"[A-Za-z_]\w*", name.text)
                or is_managed_shell_variable(name.text.decode())
                or name.text.startswith((b"LD_", b"DYLD_"))
            ):
                return None
            if name.text in directories or name.text in assigned:
                return None
            assigned.add(name.text)
            if _script_directory(value):
                directories.add(name.text)
            elif _literal_argument(value) is None:
                return None
            continue
        if node.type != "command" or node.named_children[0] != node.child_by_field_name("name"):
            return None
        name = node.named_children[0].text
        args = node.children_by_field_name("argument")
        # Backgrounded imports, pipeline segments and conditional substitutions
        # cannot introduce a function into the current shell unconditionally.
        following = node.next_sibling
        if following is not None and following.type == "&":
            return None
        if name == b":" and not args and node.named_child_count == 1:
            continue
        if name in {b"source", b"."}:
            imported_count += 1
            if imported_count > 12 or len(args) != 1:
                return None
            ref = re.fullmatch(
                rb'"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})/([\w./-]+)"', args[0].text
            )
            script_relative = bool(ref and (ref[1] or ref[2]) in directories)
            literal = _literal_argument(args[0])
            if script_relative and ref:
                suffix = ref[3].decode()
            elif literal and literal.startswith("./"):
                suffix = literal[2:]
            else:
                # An unknown source can change previous bindings or leave them
                # intact. It supplies no candidate definition of its own.
                all_sources_script_relative = False
                continue
            source_path = bundled_script_sibling(path, suffix)
            if source_path is None or (
                not script_relative and suffix != source_path and suffix in sources
            ):
                all_sources_script_relative = False
                continue
            library = sources.get(source_path)
            if library is None:
                all_sources_script_relative = False
                continue
            all_sources_script_relative = all_sources_script_relative and script_relative
            if source_path not in loaded:
                imported = parse(library)
                if imported is None or imported.child_count > 512:
                    return None
                local: dict[bytes, Node] = {}
                for item in imported.children:
                    check_runtime()
                    if item.type in {"comment", ";"}:
                        continue
                    symbol = item.child_by_field_name("name")
                    body = item.child_by_field_name("body")
                    if (
                        item.type != "function_definition"
                        or symbol is None
                        or body is None
                        or not re.fullmatch(rb"[A-Za-z_]\w*", symbol.text)
                        or symbol.text
                        in {
                            b"source",
                            b"eval",
                            b"cd",
                            b"dirname",
                            b"pwd",
                            b"local",
                        }
                    ):
                        if all_sources_script_relative:
                            return None
                        # The runtime source may be different. Its opaque effects
                        # cannot prove any new definition or discard an older one.
                        local.clear()
                        break
                    # Later definitions in one declarative source always win
                    # when that source is loaded.
                    local[symbol.text] = body
                loaded[source_path] = local
            for symbol_name, body in loaded[source_path].items():
                candidates = definitions.setdefault(symbol_name, {})
                if all_sources_script_relative:
                    candidates.clear()
                # An uncertain load can replace the old function or leave it
                # bound. Keep both candidates until a proven replacement.
                candidates[source_path] = body
            continue
        if (
            name not in definitions
            or len(args) > 16
            or not all(_single_argv_slot(arg) for arg in args)
        ):
            return None
        for source_path, body in definitions[name].items():
            reached = _forwarded_eval(body, args, check_runtime)
            if reached is not None:
                slot, sink = reached
                if slot <= len(args):
                    argument = args[slot - 1]
                    var = re.fullmatch(rb'"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})"', argument.text)
                    if var and (var[1] or var[2]) not in assigned:
                        raw = caller.encode()
                        source_raw = sources[source_path].encode()
                        witness = (
                            argument if all_sources_script_relative else node.named_children[0]
                        )
                        return SourcedEval(
                            (
                                len(raw[: witness.start_byte].decode()),
                                len(raw[: witness.end_byte].decode()),
                            ),
                            source_path,
                            (
                                len(source_raw[: sink.start_byte].decode()),
                                len(source_raw[: sink.end_byte].decode()),
                            ),
                            all_sources_script_relative,
                        )
        # An intervening function may change the current shell's bindings.
        return None
    return None


@dataclass(frozen=True, slots=True)
class _DockerShellWord:
    start: int
    end: int
    literal: str | None
    single_slot: bool


def _docker_shell_words(raw: bytes, nodes: list[Node]) -> Iterator[_DockerShellWord]:
    """Join AST atoms only when the shell removes the complete gap between them."""
    index = 0
    while index < len(nodes):
        atom = nodes[index]
        start, end = atom.start_byte, atom.end_byte
        literal = _shell_command_word(atom)
        single_slot = literal is not None or _single_argv_slot(atom)
        index += 1
        while index < len(nodes):
            atom = nodes[index]
            if not re.fullmatch(rb"(?:\\\n)+", raw[end : atom.start_byte]):
                break
            end = atom.end_byte
            part = _shell_command_word(atom)
            single_slot &= part is not None or _single_argv_slot(atom)
            literal = (
                literal + part
                if literal is not None and part is not None and end - start <= 2048
                else None
            )
            index += 1
        yield _DockerShellWord(start, end, literal, single_slot)


def _docker_wrapper_target(
    wrapper: str, args: Iterator[_DockerShellWord], shell: str
) -> _DockerShellWord | None:
    """Consume known wrapper options, leaving the iterator at the target's arguments."""
    for operand in args:
        value = operand.literal
        if value is None:
            raise ValueError("Unresolved shell wrapper operand.")
        if wrapper == "exec" and value.startswith("-") and value != "-" and shell != "bash":
            if shell == "dash":
                return None  # dash selects this literal as the executable, even for "--".
            raise ValueError("Shell-specific exec option in an unresolved dialect.")
        if value == "--":
            operand = next(args, None)
            if operand is None:
                return None
            value = operand.literal
            if value is None:
                raise ValueError("Unresolved shell wrapper command.")
        elif value.startswith("-") and value != "-":
            if value == "--help":
                return None
            flags = value[1:]
            if wrapper == "command" and re.fullmatch(r"[pvV]+", flags):
                if "v" in flags or "V" in flags:
                    return None  # These modes report the command's identity.
                continue
            if wrapper == "exec":
                match = re.fullmatch(r"[cl]*(?:a(.*))?", flags, re.DOTALL)
                if match:
                    if match[1] == "":
                        label = next(args, None)
                        if label is None:
                            return None
                        if not label.single_slot:
                            raise ValueError("Unresolved exec argument boundary.")
                    continue
            raise ValueError("Unrecognized shell wrapper option.")
        if wrapper == "command" and value in {"command", "exec"}:
            wrapper = value
            continue
        return operand
    return None


def docker_shell_commands(content: str, deadline: float, shell: str) -> Iterator[tuple[str, str]]:
    """Locate Docker command references, including pipelines and conditional shell branches."""
    raw = content.encode("utf-8")
    tree = _tree(raw, deadline)
    if tree is None:
        raise TimeoutError("Docker command inspection reached its shell parser deadline.")
    root = tree.root_node
    if root.has_error or root.end_byte != len(raw) or root.descendant_count > 65_536:
        raise ValueError("Incomplete Docker shell command syntax.")
    pending = [root]
    first = len(raw) - len(raw.lstrip())
    unresolved = False
    while pending:
        if time.monotonic() >= deadline:
            raise TimeoutError("Docker command inspection reached its shell parser deadline.")
        node = pending.pop()
        if node.type == "list" and node.child_count == 3:
            left, operator, _ = node.children
            # A literal initial builtin has no preceding shell definition that
            # could change its status. Unknown guards retain both possible paths.
            if left.start_byte == first and left.end_byte - first <= 5:
                if (left.text, operator.type) in {(b"false", "&&"), (b"true", "||"), (b":", "||")}:
                    pending.append(left)
                    continue
        pending.extend(reversed(node.named_children))
        if node.type != "command":
            continue
        name = node.child_by_field_name("name")
        if name is None:
            continue
        words = _docker_shell_words(raw, [name, *node.children_by_field_name("argument")])
        command = next(words)
        if command.literal in {"command", "exec"}:
            try:
                command = _docker_wrapper_target(command.literal, words, shell)
            except ValueError:
                command = None
            else:
                if command is None:
                    continue  # A query or a wrapper without an executable.
        if command is None or command.literal is None:
            # Keep independent findings while recording ambiguous Docker-shaped argv.
            unresolved |= b"docker" in node.text or any(
                word.literal in {"run", "pull", "create"} for word in words
            )
            continue
        executable = command.literal
        if executable == "docker" or executable.startswith("/") and executable.endswith("/docker"):
            verb = next(words, None)
            if verb is None:
                continue
            if verb.literal is None:
                unresolved = True
            elif verb.literal in {"run", "pull", "create"}:
                original = raw[command.start : verb.end].decode()
                yield "docker " + verb.literal + raw[verb.end : node.end_byte].decode(), original
    if unresolved:
        raise ValueError("Incomplete Docker shell wrapper inspection.")


_SHELL_BARRIERS = {b"eval", b"source", b".", b"exit", b"return", b"exec"}


def _literal_guard(node: Node, bindings: set[str], functions: dict[bytes, Node]) -> bool | None:
    """Only a bare, unshadowed builtin establishes a constant short circuit."""
    if node.type != "command" or node.named_child_count != 1:
        return None
    word = node.text
    if word not in {b"false", b"true", b":"} or word in functions:
        return None
    if "aliases-disabled" not in bindings and "alias:" + word.decode() in bindings:
        return None
    return word != b"false"


def _shell_command_word(node: Node) -> str | None:
    """Decode a bounded literal command name without expanding shell variables."""
    word = node.named_children[0] if node.type == "command_name" else node
    literal = _literal_argument(word)
    if literal is not None:
        return literal
    raw = node.text
    if len(raw) > 256 or not re.fullmatch(rb"""[a-zA-Z0-9./:_'"\\\n-]+""", raw):
        return None
    decoded = bytearray()
    quote = 0
    chars = iter(raw)
    for char in chars:
        if char == ord("\\") and quote != ord("'"):
            escaped = next(chars, None)
            if escaped is None:
                return None
            if escaped == ord("\n"):
                continue
            if quote == ord('"') and escaped not in b'"\\':
                decoded.append(char)
            decoded.append(escaped)
        elif char == quote:
            quote = 0
        elif not quote and char in (ord("'"), ord('"')):
            quote = char
        elif not quote and char == ord("\n"):
            return None
        else:
            decoded.append(char)
    return None if quote else decoded.decode()


def _shell_builtin_target(wrapper: str, args: Iterator[_DockerShellWord]) -> tuple[str | None, int]:
    """Resolve command/builtin dispatch. An empty target has no shell effect."""
    options = True
    for index, arg in enumerate(args):
        if index >= 256:
            return None, arg.end
        value = arg.literal
        if value is None:
            return None, arg.end
        if options and value == "--":
            options = False
            continue
        if options and value.startswith("-") and value != "-":
            if wrapper == "command" and re.fullmatch(r"-p+", value):
                continue
            # -v/-V only query command names; an invalid literal option also
            # fails without running its operands. No remaining argv is needed.
            return "", arg.end
        if value not in {"command", "builtin"}:
            return value, arg.end
        wrapper, options = value, True
    return "", 0


def _update_docker_bindings(
    statement: Node, raw: bytes, bindings: set[str], functions: dict[bytes, Node], deadline: float
) -> None:
    """Track local definitions that can shadow bare docker before the next statement."""
    pending: list[tuple[Node, bool, tuple[bytes, ...]]] = [(statement, True, ())]
    while pending:
        if time.monotonic() >= deadline:
            raise TimeoutError
        node, certain, calls = pending.pop()
        if node.next_sibling is not None and node.next_sibling.type == "&":
            continue  # An asynchronous command cannot terminate or mutate its parent shell.
        if node.type == "function_definition":
            name = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name is not None and body is not None:
                if name.text == b"docker":
                    bindings.add("function")
                else:
                    functions[name.text] = body
                    marker = "maybe-function:" + name.text.decode()
                    if certain:
                        bindings.discard(marker)
                    else:
                        bindings.add(marker)
            continue  # A definition alone does not execute its body.
        if node.type == "subshell":
            continue
        if node.type == "list" and node.child_count == 3:
            left, operator, right = node.children
            status = _literal_guard(left, bindings, functions)
            if (status, operator.type) not in {(False, "&&"), (True, "||")}:
                pending.append((right, certain and status is not None, calls))
            pending.append((left, certain, calls))
            continue
        if node.type == "if_statement":
            conditions = [n for n in node.children_by_field_name("condition") if n.is_named]
            if len(conditions) == 1:
                status = _literal_guard(conditions[0], bindings, functions)
                if status is not None:
                    for child in reversed(node.named_children):
                        alternative = child.type in {"elif_clause", "else_clause"}
                        if child != conditions[0] and alternative != status:
                            pending.append((child, certain, calls))
                    continue
        if node.type not in {"command", "unset_command"}:
            if node.type in {
                "compound_statement",
                "redirected_statement",
                "if_statement",
                "list",
                "while_statement",
                "for_statement",
                "case_statement",
                "case_item",
                "elif_clause",
                "else_clause",
            }:
                certain = certain and node.type in {"compound_statement", "redirected_statement"}
                pending.extend((n, certain, calls) for n in reversed(node.named_children))
            continue
        name = (
            node.children[0] if node.type == "unset_command" else node.child_by_field_name("name")
        )
        if name is None:
            continue
        args = [n for n in node.named_children if n.start_byte >= name.end_byte]
        words = _docker_shell_words(raw, [name, *args])
        command = next(words)
        literal = "unset" if node.type == "unset_command" else command.literal
        if literal is None:
            continue
        head = literal.encode()
        if command.end != name.end_byte:
            args = [arg for arg in args if arg.start_byte >= command.end]
        if (
            raw[command.start : command.end].replace(b"\\\n", b"") == head
            and "aliases-disabled" not in bindings
            and "alias:" + literal in bindings
        ):
            # An invoked local alias may expand to a shell control command.
            bindings.add("uncertain-shell")
            return
        if head in functions:
            if "maybe-function:" + literal in bindings or head in calls or len(calls) >= 32:
                bindings.add("uncertain-shell")
                return
            pending.append((functions[head], certain, (*calls, head)))
            continue
        if head in {b"command", b"builtin"}:
            target, target_end = _shell_builtin_target(literal, words)
            if target is None:
                bindings.add("uncertain-shell")
                return
            head = target.encode()
            args = [arg for arg in args if arg.start_byte >= target_end]
        # Sourced or evaluated code may change the next command's identity or
        # stop the shell. A conditional barrier is sufficient to lose proof.
        if head in _SHELL_BARRIERS:
            if head == b"return" and calls:
                # After a possible return, later statements in this invocation
                # can no longer prove that a previous binding was cleared.
                remaining = []
                for child, definite, frame in pending:
                    if frame[: len(calls)] != calls:
                        remaining.append((child, definite, frame))
                    elif not certain:
                        remaining.append((child, False, frame))
                pending = remaining
            elif args or head in {b"exit", b"return"}:
                bindings.add("uncertain-shell")
                return
            continue
        if head not in {b"alias", b"unalias", b"unset", b"shopt"}:
            continue
        if head == b"alias":
            for arg in args:
                # shlex only removes shell quoting. A dynamic assignment name
                # could name docker; a literal unrelated alias value cannot.
                if arg.end_byte - arg.start_byte > 2048:
                    bindings.add("alias:docker")
                    continue
                try:
                    words = shlex.split(arg.text.decode())
                except ValueError:
                    bindings.add("alias:docker")
                    continue
                for word in words:
                    key, sep, _ = word.partition("=")
                    if sep and re.fullmatch(r"[A-Za-z_][\w-]*|:", key):
                        bindings.add("alias:" + key)
                    elif "$" in key or "`" in key:
                        bindings.add("alias:docker")
        else:
            words = [
                arg.text.decode() if arg.type == "variable_name" else _literal_argument(arg)
                for arg in args
            ]
            if head == b"shopt" and words == ["-s", "expand_aliases"]:
                bindings.discard("aliases-disabled")
            if not certain:
                if head == b"unset" and words[:1] == ["-f"]:
                    bindings.update("maybe-function:" + symbol for symbol in words[1:] if symbol)
                continue
            if head == b"shopt" and words == ["-u", "expand_aliases"]:
                bindings.add("aliases-disabled")
            elif head == b"unalias":
                for word in words:
                    if word == "-a":
                        bindings.difference_update({b for b in bindings if b.startswith("alias:")})
                    elif word:
                        bindings.discard("alias:" + word)
            elif head == b"unset" and words[:1] == ["-f"]:
                for symbol in words[1:]:
                    if symbol == "docker":
                        bindings.discard("function")
                    elif symbol:
                        functions.pop(symbol.encode(), None)
                        bindings.discard("maybe-function:" + symbol)


def top_level_docker_runs(
    content: str, deadline: float | None = None
) -> list[tuple[int, int, str]]:
    """Return literal top-level Docker run statements from a complete shell source."""
    raw = content.encode("utf-8")
    deadline = deadline if deadline is not None else time.monotonic() + 2.0
    tree = _tree(raw, deadline)
    if tree is None:
        raise TimeoutError("Docker command proof exhausted its shell parser budget.")
    if tree.root_node.has_error or tree.root_node.end_byte != len(raw):
        return []
    runs = []
    bindings: set[str] = set()
    functions: dict[bytes, Node] = {}
    for statement in tree.root_node.named_children:
        if "uncertain-shell" in bindings:
            break  # Earlier commands keep their witnesses.
        shadowed = "function" in bindings or (
            "alias:docker" in bindings and "aliases-disabled" not in bindings
        )
        _update_docker_bindings(statement, raw, bindings, functions, deadline)
        if shadowed:
            continue
        # Only the leftmost command in a top-level &&/|| chain always runs.
        # A command after an unresolved guard must not supply this proof.
        while statement.type == "list" and statement.named_children:
            statement = statement.named_children[0]
        command = (
            statement.child_by_field_name("body")
            if statement.type == "redirected_statement"
            else statement
        )
        if command is None or command.type != "command":
            continue
        name = command.child_by_field_name("name")
        if name is None or name.start_byte != command.start_byte or name.text != b"docker":
            continue
        # Include redirections when they precede the image; the Docker reader
        # must own their targets before it can certify the option boundary.
        if statement.start_byte != command.start_byte:
            continue
        runs.append(
            (
                command.start_point.row,
                len(
                    raw[
                        statement.start_byte - command.start_point.column : statement.start_byte
                    ].decode()
                ),
                raw[statement.start_byte : statement.end_byte].decode(),
            )
        )
    return runs
