# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Bounded lexical ownership for TypeScript template literals.

This is not a TypeScript parser or a shell-sink/dataflow model. It proves
only template-literal byte ranges in complete TypeScript source, and it
keeps the original conservative shell reading for anything it cannot prove.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from skillspector.javascript_callables import _is_shell_execution_module
from skillspector.javascript_tokens import (
    _SHELL_EXECUTION_CALLS as _JAVASCRIPT_EXECUTION_CALLS,
)
from skillspector.javascript_tokens import JavaScriptTemplateSpans
from skillspector.python_ast import MAX_PYTHON_AST_SOURCE_CHARS

_MAX_NESTING = 128
_MAX_TEMPLATES = 100_000
_LINE_ENDS = "\r\n\u2028\u2029"
_TYPESCRIPT_SHEBANG = re.compile(
    r"#![ \t]*(?:\S*/)?(?:env[ \t]+(?:-S[ \t]+)?)?"
    r"(?:node|nodejs|ts-node|tsx|bun|deno)(?=[ \t\r\n]|$)",
    re.IGNORECASE,
)
# One identifier character, literal or written as ``\`` plus an escape. Names
# are matched whole so that an escape inside a word cannot split it.
_IDENTIFIER_ESCAPE = r"\\u\{[0-9a-fA-F]{1,6}\}|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\[^\r\n]"
_ESCAPED_IDENTIFIER = re.compile(
    rf"(?:[A-Za-z_$]|{_IDENTIFIER_ESCAPE})(?:[A-Za-z0-9_$]|{_IDENTIFIER_ESCAPE})*"
)
# ``await`` and ``yield`` are contextual in JavaScript and TypeScript: inside
# ordinary CommonJS script functions they can name local values. Treating them
# as regex-opening keywords would let a slash after such an identifier hide an
# execution call from the conservative guard, so the scanner keeps them out of
# the prefix list and preserves the diagnostic when their keyword role cannot be
# proven from this bounded lexical pass.
_EXPRESSION_PREFIX_WORDS = frozenset(
    {
        "return",
        "throw",
        "case",
        "delete",
        "void",
        "typeof",
        "new",
        "in",
        "instanceof",
        "else",
        "do",
    }
)
_CONTROL_WORDS = frozenset({"if", "while", "for", "with", "switch", "catch"})
_INVALID_ASSIGNMENT_KEYWORDS = frozenset(
    {
        "const",
        "let",
        "var",
        "function",
        "class",
        "interface",
        "type",
        "enum",
        "namespace",
        "declare",
        "abstract",
    }
)
_REGEX_DIVISION_PUNCTUATION = frozenset("([{,;:?=<>!~+-*%&|^") | {">=", "=>"}
_TAG_PUNCTUATION = frozenset({")", "]", ".", ">", "!"})
_MAX_UNICODE_ESCAPE = 0x10FFFF
_SURROGATE_START = 0xD800
_SURROGATE_END = 0xDFFF
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_MODULE_KEYWORDS = frozenset({"from", "import", "require"})
_FORM_KEYWORDS = frozenset({"import", "from", "as"})
_SHELL_EXECUTION_CALLS = _JAVASCRIPT_EXECUTION_CALLS
# Lowercase ``function`` is the declaration keyword; ``Function``, which the
# casefolded comparison would otherwise fold together with it, is the
# constructor an executable template can reach.
_DECLARATION_KEYWORD = "function"


def _decode_string_source(source: str, check_runtime: Callable[[], None]) -> str | None:
    """Return the value a quoted source slice spells, or ``None`` when it cannot
    be decoded completely.

    Escape sequences are resolved here, never evaluated: ``\\xNN``, ``\\uNNNN``,
    ``\\u{...}``, the single-character escapes, a line continuation, and an
    escaped quote or backslash. Malformed, truncated, lone-surrogate, or
    unknown escapes return ``None`` so the caller keeps the conservative read.
    """
    output: list[str] = []
    cursor = 0
    length = len(source)
    while cursor < length:
        character = source[cursor]
        if character != "\\":
            output.append(character)
            cursor += 1
            continue
        cursor += 1
        if cursor >= length:
            return None
        mark = source[cursor]
        # ``\r`` opens the CRLF continuation below, not the simple map.
        if mark in "\r\n\u2028\u2029":
            if mark == "\r" and cursor + 1 < length and source[cursor + 1] == "\n":
                cursor += 1
            cursor += 1
            continue
        if mark == "0":
            following = source[cursor + 1] if cursor + 1 < length else ""
            if following.isdigit():
                return None
            output.append("\0")
            cursor += 1
            continue
        if mark in _HEX_DIGITS and mark not in "xu":
            return None
        if mark == "x":
            digits = source[cursor + 1 : cursor + 3]
            if len(digits) != 2 or not all(d in _HEX_DIGITS for d in digits):
                return None
            output.append(chr(int(digits, 16)))
            cursor += 3
            continue
        if mark == "u":
            if source.startswith("{", cursor + 1):
                close = source.find("}", cursor + 2)
                if close < 0:
                    return None
                digits = source[cursor + 2 : close]
                if not 1 <= len(digits) <= 6 or not all(d in _HEX_DIGITS for d in digits):
                    return None
                code = int(digits, 16)
                if code > _MAX_UNICODE_ESCAPE or _SURROGATE_START <= code <= _SURROGATE_END:
                    return None
                output.append(chr(code))
                cursor = close + 1
                continue
            digits = source[cursor + 1 : cursor + 5]
            if len(digits) != 4 or not all(d in _HEX_DIGITS for d in digits):
                return None
            code = int(digits, 16)
            if _SURROGATE_START <= code <= _SURROGATE_END:
                return None
            output.append(chr(code))
            cursor += 5
            continue
        output.append(mark)
        cursor += 1
    check_runtime()
    return "".join(output)


def typescript_template_spans(
    content: str,
    check_runtime: Callable[[], None],
    *,
    regex_spans: list[tuple[int, int]] | None = None,
) -> JavaScriptTemplateSpans | None:
    """Return proven template literal ranges for complete TypeScript source.

    ``regex_spans`` is an optional test hook that records the byte ranges the
    bounded pass classified as regex literals.
    """
    if "`" not in content or len(content) > MAX_PYTHON_AST_SOURCE_CHARS:
        return None
    check_runtime()
    templates: list[tuple[int, int]] = []
    next_check = 0
    last_kind: str | None = None
    last_value = ""
    last_closed_control = False
    # An identifier written after ``.`` or ``#`` is a property, even when it
    # spells a keyword; ``obj.return / 2`` divides, it does not open a regex.
    last_member = False
    paren_stack: list[bool] = []
    square_stack: list[int] = []
    # Paired openers and closers, so the closer that ends a scope is known
    # rather than relying on full-stack counts, which cost time per token.
    delimiters: list[tuple[str, str]] = []
    spans: list[tuple[int, int]] = []
    values: dict[int, str | None] = {}
    callee: str | None = None
    # Function context is tracked lexically, only far enough to prove whether an
    # ``await`` or ``yield`` spelling is a keyword. Each entry is
    # ``(is_async, is_generator)`` for a function whose role is proven, or
    # ``None`` when the body exists but its role cannot be proven (for example
    # an expression-bodied arrow). An empty stack means the top-level context,
    # where the role is never assumed.
    function_stack: list[tuple[bool, bool] | None] = []
    # For each ``{`` delimiter, whether it opened a tracked function body, so
    # the matching ``}`` pops exactly one context.
    brace_function_stack: list[bool] = []
    # Whether each ``{`` delimiter opened an object literal or class body. A
    # ``)`` followed by ``{`` inside one of those is a method body, not a
    # control statement.
    brace_object_stack: list[bool] = []
    # Expression-bodied arrows introduce an unproven context that ends at the
    # first statement separator or closing delimiter at the arrow's depth. The
    # scan depth is recorded so an interpolation cannot close an outer context.
    expression_arrow_depths: list[tuple[int, int, int, int]] = []
    class_header_active = False
    class_header_phase = ""
    class_header_paren_depth = 0
    class_header_square_depth = 0
    function_header_active = False
    function_header_async = False
    function_header_generator = False
    function_header_phase = ""
    function_header_paren_depth = 0
    function_header_square_depth = 0
    pending_function: tuple[bool, bool] | None = None
    pending_function_paren_depth = 0
    pending_function_square_depth = 0
    pending_function_depth = 0
    pending_function_from_arrow = False
    pending_function_unknown = False
    pending_function_has_return_type = False
    pending_function_return_type_object_depth: int | None = None
    pending_function_return_type_top_level_seen = False
    last_was_async = False
    last_was_for = False
    pending_for_await = False
    paren_async: list[bool] = []
    last_closed_async_paren = False
    pending_async_arrow_param = False
    async_arrow_uncertain = False
    saw_line_break = False

    def check(position: int) -> None:
        nonlocal next_check
        if position >= next_check:
            check_runtime()
            next_check = position + 4096

    def execution_name(word: str) -> bool:
        """Whether *word*, as written, names a shell execution call.

        The list is lowercase, so the comparison folds case; only the exact
        lowercase ``function`` keyword is read as a declaration instead.
        """
        return word.casefold() in _SHELL_EXECUTION_CALLS and word != _DECLARATION_KEYWORD

    def keyword_role(word: str | None, keywords: frozenset[str]) -> bool:
        """Whether *word* is an exact-case keyword, independent of execution names.

        TypeScript keywords are case-sensitive. A mixed-case spelling such as
        ``If`` or ``Return`` is an ordinary identifier, even though execution
        names are compared case-insensitively above.
        """
        return word is not None and word in keywords

    def brace_member() -> bool | None:
        """Whether a template right after ``{`` sits where a command runs.

        Returns None when the brace is not proven to belong to an execution
        call, which keeps the template unproven rather than owned.
        """
        if last_kind == "identifier":
            return execution_name(last_value) or None
        if last_kind == "punct" and last_value == ".":
            return True
        return None

    def regex_allowed() -> bool | None:
        if last_kind is None:
            return True
        if last_kind == "identifier":
            if last_member:
                return False
            if last_value in {"await", "yield"}:
                # These are contextual keywords. A proven async function makes
                # ``await`` a keyword, a proven generator makes ``yield`` one,
                # and an ordinary function makes both identifiers. With no
                # proven context, the slash is ambiguous and fails closed.
                if not function_stack:
                    return None
                context = function_stack[-1]
                if context is None:
                    return None
                is_async, is_generator = context
                return is_async if last_value == "await" else is_generator
            return keyword_role(last_value, _EXPRESSION_PREFIX_WORDS)
        if last_kind in {"number", "string", "template", "regex", "postfix"}:
            return False
        if last_kind != "punct":
            return True
        if last_value == ")":
            return last_closed_control
        if last_value == "]":
            return False
        if last_value == "}":
            # A brace ends an expression far more often than a statement, so
            # the slash after it divides rather than opening a regex.
            return False
        if last_value == ".":
            return False
        if last_value == ">":
            return False
        return last_value in _REGEX_DIVISION_PUNCTUATION

    def string_value(span: tuple[int, int]) -> str | None:
        start, end = span
        if start not in values:
            values[start] = _decode_string_source(content[start:end], check_runtime)
        return values[start]

    def shell_execution_member(span: tuple[int, int]) -> bool:
        """Whether a member name, computed or dotted, names a shell execution call."""
        if last_kind == "punct" and last_value == ".":
            return content[span[0] : span[1]].casefold() in _SHELL_EXECUTION_CALLS
        value = string_value(span)
        return value is None or execution_name(value)

    def template_member_value(span: tuple[int, int]) -> str | None:
        start, end = span
        if start + 1 == end:
            return ""
        return _decode_string_source(content[start + 1 : end - 1], check_runtime)

    def module_string(span: tuple[int, int]) -> bool:
        # An undecodable specifier keeps the execution surface: the raw text may
        # spell a module name, so it can never be read as an ordinary string.
        value = string_value(span)
        return value is None or _is_shell_execution_module(value)

    def tagged_template() -> bool:
        # ``import ... from`` is a module clause, not a tag; ``import()`` and a
        # bare ``import`` tag are not.
        if last_kind == "identifier" and last_value not in _FORM_KEYWORDS:
            return not keyword_role(last_value, _EXPRESSION_PREFIX_WORDS)
        if last_kind in {"number", "string", "template", "regex", "postfix"}:
            return True
        return last_kind == "punct" and last_value in _TAG_PUNCTUATION

    def skip_string(cursor: int, quote: str) -> int | None:
        value_start = cursor + 1
        cursor = value_start
        while cursor < len(content):
            check(cursor)
            character = content[cursor]
            if character == "\\":
                cursor += 2
                continue
            if character == quote:
                spans.append((value_start, cursor))
                return cursor + 1
            if character in _LINE_ENDS:
                return None
            cursor += 1
        return None

    def skip_regex(cursor: int) -> int | None:
        cursor += 1
        in_class = False
        while cursor < len(content):
            check(cursor)
            character = content[cursor]
            if character in _LINE_ENDS:
                return None
            if character == "\\":
                if cursor + 1 >= len(content) or content[cursor + 1] in _LINE_ENDS:
                    return None
                cursor += 2
                continue
            if character == "[":
                if in_class:
                    return None
                in_class = True
            elif character == "]":
                in_class = False
            elif character == "/" and not in_class:
                cursor += 1
                while (
                    cursor < len(content)
                    and content[cursor].isascii()
                    and content[cursor].isalpha()
                ):
                    check(cursor)
                    cursor += 1
                return cursor
            cursor += 1
        return None

    def skip_template(cursor: int, depth: int) -> int | None:
        nonlocal callee
        if depth >= _MAX_NESTING or len(templates) >= _MAX_TEMPLATES:
            return None
        start = cursor
        cursor += 1
        while cursor < len(content):
            check(cursor)
            character = content[cursor]
            if character == "\\":
                cursor += 2
                continue
            if character == "`":
                end = cursor + 1
                templates.append((start, end))
                return end
            if content.startswith("${", cursor):
                # The substitution brace is recorded on the shared delimiter
                # stack so a later top-level ``}`` cannot close it.
                delimiters.append(("{", "}"))
                next_cursor = scan_code(cursor + 2, depth + 1, interpolation=True)
                if next_cursor is None:
                    return None
                cursor = next_cursor
                callee = None
                continue
            cursor += 1
        return None

    def scan_code(cursor: int, depth: int, *, interpolation: bool = False) -> int | None:
        nonlocal last_kind, last_value, last_closed_control, last_member, callee
        nonlocal function_header_active, function_header_async, function_header_generator
        nonlocal function_header_phase, function_header_paren_depth
        nonlocal function_header_square_depth
        nonlocal pending_function, pending_function_paren_depth, pending_function_square_depth
        nonlocal pending_function_depth, pending_function_from_arrow
        nonlocal last_was_async, last_closed_async_paren, pending_async_arrow_param
        nonlocal last_was_for, pending_for_await
        nonlocal class_header_active, class_header_phase
        nonlocal class_header_paren_depth, class_header_square_depth
        nonlocal pending_function_unknown, pending_function_has_return_type
        nonlocal pending_function_return_type_object_depth
        nonlocal pending_function_return_type_top_level_seen
        nonlocal async_arrow_uncertain, saw_line_break
        if depth >= _MAX_NESTING:
            return None
        outer_callee = callee
        callee = None
        braces = 0
        paren_boundary = 0
        paren_floor = 0
        square_floor = 0
        if interpolation:
            paren_boundary = paren_floor = len(paren_stack)
            square_floor = len(square_stack)
        while cursor < len(content):
            check(cursor)
            character = content[cursor]
            if character.isspace():
                if character in _LINE_ENDS:
                    saw_line_break = True
                cursor += 1
                continue
            if content.startswith("//", cursor):
                while cursor < len(content) and content[cursor] not in _LINE_ENDS:
                    check(cursor)
                    cursor += 1
                continue
            if content.startswith("/*", cursor):
                cursor += 2
                while cursor < len(content) and not content.startswith("*/", cursor):
                    if content[cursor] in _LINE_ENDS:
                        saw_line_break = True
                    check(cursor)
                    cursor += 1
                if cursor == len(content):
                    return None
                cursor += 2
                continue
            if saw_line_break:
                # A line terminator ends an ``async`` prefix: ``async`` on its
                # own line is an identifier statement, not a function modifier.
                last_was_async = False
                last_was_for = False
                pending_for_await = False
                last_closed_async_paren = False
                pending_async_arrow_param = False
                saw_line_break = False
            if (
                function_header_active
                and len(paren_stack) == function_header_paren_depth
                and len(square_stack) == function_header_square_depth
                and not (
                    character == "*"
                    or character == "("
                    or _ESCAPED_IDENTIFIER.match(content, cursor) is not None
                )
            ):
                # Only ``function``, ``*``, an optional name, and ``(`` belong
                # to a header. Anything else means this ``function`` spelling
                # was not a declaration, so the context stays unproven.
                function_header_active = False
                function_header_phase = ""
            if (
                class_header_active
                and class_header_phase == "name"
                and len(paren_stack) == class_header_paren_depth
                and len(square_stack) == class_header_square_depth
                and not (
                    character == "{"
                    or character == "<"
                    or _ESCAPED_IDENTIFIER.match(content, cursor) is not None
                )
            ):
                # A ``class`` spelling followed by anything other than a name,
                # type parameters, or a body was a property or method name.
                class_header_active = False
                class_header_phase = ""
            while expression_arrow_depths:
                arrow_parens, arrow_squares, arrow_depth, arrow_delimiters = (
                    expression_arrow_depths[-1]
                )
                if not (
                    arrow_depth == depth
                    and character in {";", ",", ")", "]", "}"}
                    and len(paren_stack) == arrow_parens
                    and len(square_stack) == arrow_squares
                    and len(delimiters) == arrow_delimiters
                    and function_stack
                    and function_stack[-1] is None
                ):
                    break
                # Nested expression-bodied arrows that start at this depth all
                # end at the same separator, so close every unproven context
                # that is still on top of the stack. The delimiter depth must
                # also match: a separator inside a nested brace (a method body
                # or an unknown arrow body in the expression) is not at the
                # arrow level, and closing the arrow context there would pop
                # the nested context and expose the enclosing scope.
                expression_arrow_depths.pop()
                function_stack.pop()
            was_async = last_was_async
            last_was_async = False
            was_for = last_was_for
            last_was_for = False
            for_await_head = pending_for_await
            pending_for_await = False
            closed_async = last_closed_async_paren
            last_closed_async_paren = False
            async_arrow_param = pending_async_arrow_param
            pending_async_arrow_param = False
            if (
                pending_function is not None
                and not pending_function_from_arrow
                and pending_function_return_type_object_depth is None
                and pending_function_depth == depth
                and len(paren_stack) == pending_function_paren_depth
                and len(square_stack) == pending_function_square_depth
                and character == ":"
            ):
                # A declared function/method return type can contain object
                # literal types; do not mistake them for the function body.
                pending_function_has_return_type = True
                pending_function_return_type_object_depth = 0
                pending_function_return_type_top_level_seen = False
            if (closed_async and character == ":") or (
                (was_async or async_arrow_param) and character == "<"
            ):
                # An ``async`` arrow head interrupted by a return type or type
                # parameters cannot be proven async or ordinary by this bounded
                # pass. Keep the arrow body unproven instead of guessing.
                async_arrow_uncertain = True
            if pending_function is not None and pending_function_from_arrow and character != "{":
                # An arrow with an expression body still introduces a function
                # scope. Its role is not proven here, so it becomes a
                # conservative context instead of inheriting an enclosing async
                # or generator role.
                function_stack.append(None)
                expression_arrow_depths.append(
                    (
                        pending_function_paren_depth,
                        pending_function_square_depth,
                        depth,
                        len(delimiters),
                    )
                )
                pending_function = None
                pending_function_unknown = False
                pending_function_has_return_type = False
                pending_function_return_type_object_depth = None
                pending_function_return_type_top_level_seen = False
            if character in "'\"":
                end = skip_string(cursor, character)
                if end is None:
                    return None
                span = spans[-1]
                if last_kind == "punct" and last_value in {"[", "."}:
                    if shell_execution_member(span):
                        return None
                elif (
                    last_kind == "identifier"
                    and last_value.casefold() in _MODULE_KEYWORDS
                    and module_string(span)
                ):
                    return None
                elif (
                    last_kind == "punct"
                    and last_value == "("
                    and callee is not None
                    and callee.casefold() in _MODULE_KEYWORDS
                    and module_string(span)
                ):
                    return None
                cursor = end
                last_kind, last_value, last_closed_control = "string", "", False
                continue
            if character == "`":
                if tagged_template():
                    return None
                end = skip_template(cursor, depth + 1)
                if end is None:
                    return None
                if last_kind == "punct" and last_value == "[":
                    template_member = template_member_value((cursor, end))
                    if template_member is None or execution_name(template_member):
                        return None
                elif (
                    last_kind == "punct"
                    and last_value == "("
                    and callee is not None
                    and callee.casefold() in _MODULE_KEYWORDS
                ):
                    module = template_member_value((cursor, end))
                    if module is None or _is_shell_execution_module(module):
                        return None
                elif last_kind == "punct" and last_value == "{":
                    # A brace body such as ``cp.exec({ command: `...` })`` is a
                    # call argument; one we cannot place stays unproven.
                    brace_is_member = brace_member()
                    if not brace_is_member:
                        return None
                cursor = end
                last_kind, last_value, last_closed_control = "template", "", False
                continue
            if character == "/":
                if last_kind == "punct" and last_value == ">":
                    return None
                allowed = regex_allowed()
                if allowed is None:
                    # A contextual ``await`` or ``yield`` has no proven function
                    # role here, so the slash could be division or a regex. Keep
                    # the conservative reading instead of guessing.
                    return None
                if allowed:
                    end = skip_regex(cursor)
                    if end is None:
                        return None
                    if regex_spans is not None:
                        regex_spans.append((cursor, end))
                    cursor = end
                    last_kind, last_value, last_closed_control = "regex", "", False
                    continue
                cursor += 1
                last_kind, last_value, last_closed_control = "punct", "/", False
                continue
            if character == "(":
                if (
                    function_header_active
                    and function_header_phase in {"start", "star", "name"}
                    and len(paren_stack) == function_header_paren_depth
                    and len(square_stack) == function_header_square_depth
                ):
                    function_header_phase = "params"
                # A keyword member call such as ``obj.if()`` is not a statement
                # head; its closing paren must not make the following slash a
                # regex opener.
                paren_stack.append(
                    for_await_head
                    or (
                        last_kind == "identifier"
                        and not last_member
                        and keyword_role(last_value, _CONTROL_WORDS)
                    )
                )
                paren_async.append(was_async)
                callee = last_value if last_kind == "identifier" else None
                delimiters.append(("(", ")"))
                cursor += 1
                last_kind, last_value, last_closed_control = "punct", "(", False
                continue
            if character == ")":
                if len(paren_stack) <= paren_floor or not delimiters or delimiters[-1][1] != ")":
                    return None
                delimiters.pop()
                last_closed_control = paren_stack.pop()
                if paren_async.pop():
                    last_closed_async_paren = True
                if (
                    function_header_active
                    and function_header_phase == "params"
                    and len(paren_stack) == function_header_paren_depth
                    and len(square_stack) == function_header_square_depth
                ):
                    pending_function = (function_header_async, function_header_generator)
                    pending_function_paren_depth = function_header_paren_depth
                    pending_function_square_depth = function_header_square_depth
                    pending_function_depth = depth
                    pending_function_from_arrow = False
                    pending_function_unknown = False
                    pending_function_has_return_type = False
                    pending_function_return_type_object_depth = None
                    pending_function_return_type_top_level_seen = False
                    async_arrow_uncertain = False
                    function_header_active = False
                    function_header_phase = ""
                elif (
                    brace_object_stack
                    and brace_object_stack[-1]
                    and not (
                        pending_function is not None
                        and not pending_function_from_arrow
                        and pending_function_has_return_type
                        and pending_function_depth == depth
                    )
                ):
                    # A parameter list closed directly inside an object literal or
                    # class body is a method, constructor, getter, or setter. Its
                    # role is unproven here; keep it pending so a TypeScript return
                    # type object is not mistaken for the method body. A closing
                    # paren inside an already pending return annotation (a method
                    # signature in an object type, or a function type) belongs to
                    # that annotation and must not replace the pending function.
                    pending_function = (False, False)
                    pending_function_paren_depth = len(paren_stack)
                    pending_function_square_depth = len(square_stack)
                    pending_function_depth = depth
                    pending_function_from_arrow = False
                    pending_function_unknown = True
                    pending_function_has_return_type = False
                    pending_function_return_type_object_depth = None
                    pending_function_return_type_top_level_seen = False
                callee = None
                cursor += 1
                last_kind, last_value = "punct", ")"
                continue
            if character == "{":
                braces += 1
                opened_function = False
                object_like = False
                if (
                    pending_function is not None
                    and pending_function_depth == depth
                    and len(paren_stack) == pending_function_paren_depth
                    and len(square_stack) == pending_function_square_depth
                ):
                    if pending_function_has_return_type and not pending_function_from_arrow:
                        in_return_type_object = (
                            pending_function_return_type_object_depth is not None
                            and pending_function_return_type_object_depth > 0
                        )
                        return_type_object_start = (
                            last_kind == "punct"
                            and last_value
                            in {
                                ":",
                                "|",
                                "&",
                                "(",
                                ",",
                                "<",
                                "=",
                                "[",
                                "=>",
                                "?",
                            }
                        ) or (last_kind == "identifier" and last_value == "extends")
                        if in_return_type_object or return_type_object_start:
                            # A TypeScript function or method may have an object type
                            # in its return annotation. That brace is not the body;
                            # keep the pending function until the real body opens.
                            object_like = True
                            pending_function_return_type_object_depth = (
                                pending_function_return_type_object_depth or 0
                            ) + 1
                            if pending_function_return_type_object_depth == 1:
                                pending_function_return_type_top_level_seen = True
                        else:
                            function_stack.append(
                                None if pending_function_unknown else pending_function
                            )
                            pending_function = None
                            pending_function_unknown = False
                            pending_function_has_return_type = False
                            pending_function_return_type_object_depth = None
                            pending_function_return_type_top_level_seen = False
                            opened_function = True
                    else:
                        if (
                            pending_function_has_return_type
                            and pending_function_return_type_top_level_seen
                        ):
                            pending_function_has_return_type = False
                            pending_function_return_type_object_depth = None
                            pending_function_return_type_top_level_seen = False
                        function_stack.append(
                            None if pending_function_unknown else pending_function
                        )
                        pending_function = None
                        pending_function_unknown = False
                        pending_function_has_return_type = False
                        pending_function_return_type_object_depth = None
                        pending_function_return_type_top_level_seen = False
                        opened_function = True
                elif (
                    class_header_active
                    and len(paren_stack) == class_header_paren_depth
                    and len(square_stack) == class_header_square_depth
                ):
                    object_like = True
                    class_header_active = False
                    class_header_phase = ""
                elif (
                    last_kind == "punct"
                    and last_value == ")"
                    and (not last_closed_control or (brace_object_stack and brace_object_stack[-1]))
                ):
                    # A brace after a parameter list is a method body when the
                    # list is not a control head, or when the enclosing brace is
                    # an object literal or class body (a method named ``if`` or
                    # ``for`` is still a method). The body is a function scope,
                    # but its async or generator role is not proven here, so it
                    # becomes an unproven context rather than inheriting an
                    # enclosing async or generator role.
                    function_stack.append(None)
                    opened_function = True
                elif (
                    (last_kind == "punct" and last_value in {"=", "(", "[", ",", "?"})
                    or (
                        last_kind == "punct"
                        and last_value == ":"
                        and brace_object_stack
                        and brace_object_stack[-1]
                    )
                    or (last_kind == "identifier" and last_value in {"return", "yield"})
                ):
                    # A colon starts an object property only inside an object or
                    # class body. At statement level it is a label or type
                    # annotation, so treating it as an object literal would turn
                    # later control blocks into false method bodies.
                    object_like = True
                async_arrow_uncertain = False
                brace_function_stack.append(opened_function)
                brace_object_stack.append(object_like)
                delimiters.append(("{", "}"))
                callee = None
                cursor += 1
                last_kind, last_value, last_closed_control = "punct", "{", False
                continue
            if character == "}":
                if not delimiters or delimiters[-1][1] != "}":
                    return None
                if interpolation and braces == 0:
                    if len(paren_stack) != paren_boundary or len(square_stack) != square_floor:
                        return None
                    delimiters.pop()
                    callee = outer_callee
                    return cursor + 1
                delimiters.pop()
                if not brace_function_stack or not brace_object_stack:
                    return None
                if brace_function_stack.pop():
                    function_stack.pop()
                was_return_type_object = brace_object_stack.pop()
                if pending_function_return_type_object_depth is not None and was_return_type_object:
                    pending_function_return_type_object_depth -= 1
                    if (
                        pending_function_return_type_object_depth == 0
                        and pending_function_return_type_top_level_seen
                    ):
                        # A top-level return-type object has closed. Keep the
                        # return annotation pending: a union, intersection, or
                        # generic argument list can contain further object
                        # types, and only a brace that does not continue the
                        # annotation is the real function body.
                        pending_function_return_type_object_depth = None
                async_arrow_uncertain = False
                class_header_active = False
                class_header_phase = ""
                if interpolation:
                    braces -= 1
                else:
                    if len(square_stack) != square_floor:
                        return None
                    braces = 0
                callee = None
                cursor += 1
                last_kind, last_value, last_closed_control = "punct", "}", False
                continue
            if character == "[":
                square_stack.append(cursor)
                delimiters.append(("[", "]"))
                callee = None
                cursor += 1
                last_kind, last_value, last_closed_control = "punct", "[", False
                continue
            if character == "]":
                if len(square_stack) <= square_floor or not delimiters or delimiters[-1][1] != "]":
                    return None
                delimiters.pop()
                square_stack.pop()
                callee = None
                cursor += 1
                last_kind, last_value, last_closed_control = "punct", "]", False
                continue
            if character == ",":
                cursor += 1
                last_kind, last_value, last_closed_control = "punct", ",", False
                continue
            if character == ".":
                cursor += 1
                last_kind, last_value, last_closed_control = "punct", ".", False
                continue
            if character == "!":
                cursor += 1
                if cursor < len(content) and content[cursor] == "=":
                    cursor += 1
                    if cursor < len(content) and content[cursor] == "=":
                        cursor += 1
                    last_kind, last_value, last_closed_control = "punct", "!", False
                    continue
                postfix = last_kind in {"identifier", "number", "string", "template", "regex"} or (
                    last_kind == "punct" and last_value in {")", "]", "}"}
                )
                last_kind, last_value, last_closed_control = (
                    ("postfix", "!", False) if postfix else ("punct", "!", False)
                )
                continue
            if character in "+-" and cursor + 1 < len(content) and content[cursor + 1] == character:
                postfix = last_kind in {"identifier", "number", "string", "template", "regex"} or (
                    last_kind == "punct" and last_value in {")", "]"}
                )
                cursor += 2
                callee = None
                last_kind, last_value, last_closed_control = (
                    ("postfix", character * 2, False)
                    if postfix
                    else ("punct", character * 2, False)
                )
                continue
            if character == "=" and cursor + 1 < len(content) and content[cursor + 1] == ">":
                cursor += 2
                if async_arrow_uncertain:
                    pending_function = (False, False)
                    pending_function_unknown = True
                else:
                    pending_function = (closed_async or async_arrow_param, False)
                    pending_function_unknown = False
                pending_function_paren_depth = len(paren_stack)
                pending_function_square_depth = len(square_stack)
                pending_function_depth = depth
                pending_function_from_arrow = True
                pending_function_has_return_type = False
                pending_function_return_type_object_depth = None
                pending_function_return_type_top_level_seen = False
                async_arrow_uncertain = False
                if (
                    function_header_active
                    and len(paren_stack) == function_header_paren_depth
                    and len(square_stack) == function_header_square_depth
                ):
                    # An arrow at the header's own depth cannot belong to the
                    # parameter list, so the header was not a declaration.
                    function_header_active = False
                    function_header_phase = ""
                last_kind, last_value, last_closed_control = "punct", "=>", False
                continue
            if character == ">" and cursor + 1 < len(content) and content[cursor + 1] == "=":
                cursor += 2
                last_kind, last_value, last_closed_control = "punct", ">=", False
                continue
            if character in _REGEX_DIVISION_PUNCTUATION:
                if (
                    character == "="
                    and last_kind == "identifier"
                    and last_value.casefold() in _INVALID_ASSIGNMENT_KEYWORDS
                ):
                    return None
                if (
                    character == "*"
                    and function_header_active
                    and function_header_phase == "start"
                    and len(paren_stack) == function_header_paren_depth
                    and len(square_stack) == function_header_square_depth
                ):
                    function_header_generator = True
                    function_header_phase = "star"
                if character == ";":
                    if (
                        function_header_active
                        and len(paren_stack) == function_header_paren_depth
                        and len(square_stack) == function_header_square_depth
                    ):
                        function_header_active = False
                        function_header_phase = ""
                    if (
                        pending_function is not None
                        and pending_function_depth == depth
                        and len(paren_stack) == pending_function_paren_depth
                        and len(square_stack) == pending_function_square_depth
                        and not pending_function_return_type_object_depth
                    ):
                        pending_function = None
                        pending_function_unknown = False
                        pending_function_has_return_type = False
                        pending_function_return_type_object_depth = None
                        pending_function_return_type_top_level_seen = False
                    async_arrow_uncertain = False
                    class_header_active = False
                    class_header_phase = ""
                cursor += 1
                last_kind, last_value, last_closed_control = "punct", character, False
                continue
            identifier = _ESCAPED_IDENTIFIER.match(content, cursor)
            if identifier is not None:
                # Names may be spelled with escapes, so the word is decoded
                # before it is classified; a source that cannot be decoded
                # keeps its conservative reading because a hidden call is
                # exactly what the decode is there to find.
                raw = identifier.group(0)
                word = raw if "\\" not in raw else _decode_string_source(raw, check_runtime)
                if word is None:
                    return None
                # ``if (...)`` reaches a statement head, so only a control
                # keyword followed by an argument list is a call here.
                if execution_name(word) and not (
                    keyword_role(word, _CONTROL_WORDS) and content.startswith("(", identifier.end())
                ):
                    return None
                member = last_kind == "punct" and last_value in {".", "#"}
                header_position = (
                    function_header_active
                    and not member
                    and len(paren_stack) == function_header_paren_depth
                    and len(square_stack) == function_header_square_depth
                )
                if word == "async" and not member:
                    last_was_async = True
                elif word == "for" and not member:
                    last_was_for = True
                elif word == "await" and was_for and not member:
                    # ``for await (...)`` is a control head, so the following
                    # brace is a block in the same function scope.
                    pending_for_await = True
                elif word == "class" and not member:
                    class_header_active = True
                    class_header_phase = "name"
                    class_header_paren_depth = len(paren_stack)
                    class_header_square_depth = len(square_stack)
                elif (
                    class_header_active
                    and class_header_phase == "name"
                    and not member
                    and len(paren_stack) == class_header_paren_depth
                    and len(square_stack) == class_header_square_depth
                ):
                    # The class name (or ``extends``) moves the header past the
                    # point where a property or method name could be mistaken
                    # for a class declaration.
                    class_header_phase = "heritage"
                elif word == "function" and not member:
                    function_header_active = True
                    function_header_async = was_async
                    function_header_generator = False
                    function_header_phase = "start"
                    function_header_paren_depth = len(paren_stack)
                    function_header_square_depth = len(square_stack)
                elif header_position and function_header_phase in {"start", "star"}:
                    function_header_phase = "name"
                elif header_position:
                    # A second name is not part of a function header.
                    function_header_active = False
                    function_header_phase = ""
                elif was_async and not member:
                    # ``async value => ...``: remember the async role until the
                    # arrow token, where it becomes the function context.
                    pending_async_arrow_param = True
                callee = None
                cursor = identifier.end()
                last_kind, last_value, last_closed_control = "identifier", word, False
                last_member = member
                continue
            if character.isdigit():
                cursor += 1
                while cursor < len(content) and (
                    content[cursor].isalnum() or content[cursor] in "._"
                ):
                    check(cursor)
                    cursor += 1
                last_kind, last_value, last_closed_control = "number", "", False
                continue
            cursor += 1
            last_kind, last_value, last_closed_control = "punct", character, False
        if interpolation or braces or delimiters:
            return None
        return cursor

    cursor = 0
    if content.startswith("#!"):
        if _TYPESCRIPT_SHEBANG.match(content) is None:
            return None
        newline = content.find("\n")
        if newline < 0:
            return None
        cursor = newline + 1
    if scan_code(cursor, 0) is None:
        return None
    if paren_stack or square_stack:
        return None
    if not templates:
        return None
    starts: list[int] = []
    ends: list[int] = []
    for start, end in sorted(templates):
        if starts and start < ends[-1]:
            if end <= ends[-1]:
                continue
            return None
        starts.append(start)
        ends.append(end)
    return tuple(starts), tuple(ends)
