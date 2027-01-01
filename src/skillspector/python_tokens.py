# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tokenizer-verified string and comment ownership for complete Python modules.

Static analyzers read Python source as text. In a module that the Python parser
accepts, every quote character is a string delimiter, string content, or
comment text, and the tokenizer says which. Lexical scanners can borrow that
ownership instead of guessing quote pairs. Fragments, malformed source, and
polyglots prove nothing and keep each caller's conservative path.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
import warnings
from bisect import bisect_right
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
from string import Formatter
from threading import Lock

from skillspector.javascript_ast import parse_javascript_source
from skillspector.javascript_tokens import browser_escaped_list_shell_text, browser_markup_witness
from skillspector.python_ast import MAX_PYTHON_AST_SOURCE_CHARS, parse_python_source

# The tokenizer and the compiler disagree about a carriage return that does
# not start CRLF, so such source never acquires token ownership.
_LONE_CARRIAGE_RETURN_RE = re.compile(r"\r(?!\n)")
# A shebang that names another interpreter (for example a shell polyglot)
# makes the Python host ambiguous. Without a shebang, ``.py`` source is Python.
_PYTHON_SHEBANG_RE = re.compile(
    r"#![ \t]*+(?:\S*/)?(?:env[ \t]++(?:-\S*[ \t]++)*(?:\S*/)?)?"
    r"(?:python[0-9.]*|pypy[0-9.]*|uv)(?=[ \t\r\n]|$)"
)
# ``warnings.catch_warnings`` swaps the process-global filter list, and analyzer
# nodes run on concurrent graph worker threads. Two such blocks that exit out of
# order can leave their ``ignore`` filter installed for the whole process, so
# the ownership parse serializes its block.
_PYTHON_OWNERSHIP_PARSE_LOCK = Lock()
_PYTHON_TEMPLATE_STRING_STARTS = frozenset(
    {tokenize.FSTRING_START, getattr(tokenize, "TSTRING_START", tokenize.FSTRING_START)}
)
_PYTHON_TEMPLATE_STRING_ENDS = frozenset(
    {tokenize.FSTRING_END, getattr(tokenize, "TSTRING_END", tokenize.FSTRING_END)}
)

# Start offsets and matching end offsets of a module's outermost string and
# comment tokens, in source order. Results are shared, so they are immutable.
PythonLiteralSpans = tuple[tuple[int, ...], tuple[int, ...]]

# Three consumers ask for a module's spans during one scan: the declared-marker
# pass proves string closers, the tool-misuse shell parser proves token
# ownership, and AR2 proves comment ownership. Recent results are remembered so
# they share one parse. Entries are keyed by length and hash and confirmed by
# string equality, which is an identity check when the callers hold the same
# file-cache string.
#
# The consumers run in different analyzer nodes (the marker pass in every
# static-pattern node). The graph starts all analyzer nodes together on worker
# threads; the CLI and MCP server set no ``max_concurrency``, so the pool has
# Python's default size, min(32, CPUs + 4). Every node walks the components in
# the same order but at its own pace, so requests for other modules arrive
# between a module's first and last consumer. An entry holds one module however
# many consumers ask, so eight entries keep a result while up to seven other
# modules are requested in that gap. A wider gap only repeats the parse.
# Oversized source is never stored, so eight entries hold at most eight times
# MAX_PYTHON_AST_SOURCE_CHARS, which equals one scan's AST cache budget
# (MAX_PYTHON_AST_CACHE_SOURCE_CHARS), and eviction bounds how long that text
# outlives its scan. This lock guards only the entries, so a lookup never waits
# for another thread's parse.
_PYTHON_LITERAL_SPANS_CACHE_SIZE = 8
_PYTHON_LITERAL_SPANS_CACHE_LOCK = Lock()
_PYTHON_LITERAL_SPANS_CACHE: OrderedDict[tuple[int, int], tuple[str, PythonLiteralSpans | None]] = (
    OrderedDict()
)

_HTML_SCRIPT_OPEN_RE = re.compile(r"<script[ \t\r\n]*>", re.IGNORECASE)
_HTML_SCRIPT_CLOSE_RE = re.compile(r"</script[ \t\r\n]*>", re.IGNORECASE)


def python_literal_spans(
    content: str,
    check_runtime: Callable[[], None],
) -> PythonLiteralSpans | None:
    """Return outermost string and comment token spans of valid Python source.

    Return ``None`` unless the whole text is accepted by the Python parser,
    so a fragment, malformed file, or shell-shebang polyglot cannot borrow
    host ownership. Every span is checked against the exact source text.
    Results, including ``None``, are memoized for the most recent sources.
    """
    if len(content) > MAX_PYTHON_AST_SOURCE_CHARS:
        return None
    key = (len(content), hash(content))
    with _PYTHON_LITERAL_SPANS_CACHE_LOCK:
        entry = _PYTHON_LITERAL_SPANS_CACHE.get(key)
        if entry is not None and entry[0] == content:
            _PYTHON_LITERAL_SPANS_CACHE.move_to_end(key)
        else:
            entry = None
    if entry is not None:
        # A shared result skips the parse, not the caller's runtime bound.
        check_runtime()
        return entry[1]
    # A runtime-limit exception propagates from here, so a proof that the
    # bound interrupted is never stored.
    spans = _python_literal_spans_uncached(content, check_runtime)
    with _PYTHON_LITERAL_SPANS_CACHE_LOCK:
        _PYTHON_LITERAL_SPANS_CACHE[key] = (content, spans)
        _PYTHON_LITERAL_SPANS_CACHE.move_to_end(key)
        while len(_PYTHON_LITERAL_SPANS_CACHE) > _PYTHON_LITERAL_SPANS_CACHE_SIZE:
            _PYTHON_LITERAL_SPANS_CACHE.popitem(last=False)
    return spans


def _python_literal_spans_uncached(
    content: str,
    check_runtime: Callable[[], None],
) -> PythonLiteralSpans | None:
    """Parse and tokenize ``content`` for :func:`python_literal_spans`."""
    # A leading U+FEFF byte-order mark fails the module parse below and keeps
    # every conservative bound. The file cache decodes with ``utf-8``, not
    # ``utf-8-sig``, so the AST analyzers already report such a file as a
    # syntax error; stripping the mark belongs with that decoding fix.
    if _LONE_CARRIAGE_RETURN_RE.search(content) is not None or (
        content.startswith("#!") and _PYTHON_SHEBANG_RE.match(content) is None
    ):
        return None
    check_runtime()
    try:
        # The lenient tokenizer accepts bytes such as ``$`` and a backtick as
        # operators. Requiring a module parse proves that every byte outside
        # the spans below is Python syntax, never a shell quote or expansion.
        # The scanned module's own parse already reports its compiler warnings
        # (for example an invalid ``"\d"`` escape). Repeating them here would
        # duplicate that output, and ``-W error`` would turn them into a
        # ``SyntaxError`` that silently drops ownership.
        with _PYTHON_OWNERSHIP_PARSE_LOCK, warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return None
    check_runtime()
    line_starts = [0]
    line_starts.extend(match.end() for match in re.finditer("\n", content))
    starts: list[int] = []
    ends: list[int] = []
    template_depth = 0
    template_start = 0

    def offset(position: tuple[int, int]) -> int:
        return line_starts[position[0] - 1] + position[1]

    try:
        for index, token in enumerate(tokenize.generate_tokens(io.StringIO(content).readline)):
            if index % 256 == 0:
                check_runtime()
            if token.type in _PYTHON_TEMPLATE_STRING_STARTS:
                if template_depth == 0:
                    template_start = offset(token.start)
                    if not content.startswith(token.string, template_start):
                        return None
                template_depth += 1
            elif token.type in _PYTHON_TEMPLATE_STRING_ENDS:
                template_depth -= 1
                end = offset(token.end)
                if template_depth < 0 or not content.endswith(token.string, 0, end):
                    return None
                if template_depth == 0:
                    starts.append(template_start)
                    ends.append(end)
            elif not template_depth and token.type in (tokenize.STRING, tokenize.COMMENT):
                # Inside a replacement field, nested strings and comments
                # belong to the enclosing f-string or t-string span.
                start, end = offset(token.start), offset(token.end)
                if content[start:end] != token.string:
                    return None
                starts.append(start)
                ends.append(end)
    except (tokenize.TokenError, SyntaxError, ValueError, IndexError):
        return None
    if template_depth or any(ends[index] > starts[index + 1] for index in range(len(starts) - 1)):
        return None
    return tuple(starts), tuple(ends)


def python_fstring_literal_spans(
    content: str,
    start: int,
    end: int,
    check_runtime: Callable[[], None],
    *,
    owners: PythonLiteralSpans | None = None,
    field_ends: dict[int, int] | None = None,
) -> PythonLiteralSpans | None:
    """Return exact constant-text runs of one proven outer f-string token.

    Replacement expressions and their format specifications never gain literal
    ownership. Doubled braces keep both original source bytes in their run.
    """
    if owners is None:
        owners = python_literal_spans(content, check_runtime)
    if owners is None:
        return None
    owner_index = bisect_right(owners[0], start) - 1
    if owner_index < 0 or (owners[0][owner_index], owners[1][owner_index]) != (start, end):
        return None
    source = content[start:end]
    line_starts = [0, *(match.end() for match in re.finditer("\n", source))]
    starts: list[int] = []
    ends: list[int] = []
    template_depth = field_depth = 0
    complete = False
    field_start = 0
    fields: dict[int, int] = {}

    def offset(position: tuple[int, int]) -> int:
        return start + line_starts[position[0] - 1] + position[1]

    try:
        for index, token in enumerate(tokenize.generate_tokens(io.StringIO(source).readline)):
            if index % 256 == 0:
                check_runtime()
            if token.type in _PYTHON_TEMPLATE_STRING_STARTS:
                if not template_depth and (
                    token.type != tokenize.FSTRING_START or offset(token.start) != start
                ):
                    return None
                template_depth += 1
            elif token.type in _PYTHON_TEMPLATE_STRING_ENDS:
                template_depth -= 1
                if template_depth == 0:
                    complete = offset(token.end) == end and field_depth == 0
            elif template_depth == 1 and token.type == tokenize.OP:
                if token.string == "{":
                    if not field_depth:
                        field_start = offset(token.start)
                    field_depth += 1
                elif token.string == "}":
                    field_depth -= 1
                    if not field_depth:
                        fields[field_start] = offset(token.end)
            elif template_depth == 1 and not field_depth and token.type == tokenize.FSTRING_MIDDLE:
                literal_start, literal_end = offset(token.start), offset(token.end)
                if (
                    token.string.endswith(("{", "}"))
                    and content[literal_end : literal_end + 1] == token.string[-1]
                ):
                    literal_end += 1
                raw = content[literal_start:literal_end]
                if raw.replace("{{", "{").replace("}}", "}") != token.string:
                    return None
                if ends and ends[-1] == literal_start:
                    ends[-1] = literal_end
                else:
                    starts.append(literal_start)
                    ends.append(literal_end)
    except (tokenize.TokenError, SyntaxError, ValueError, IndexError):
        return None
    if not complete or template_depth or field_depth:
        return None
    if field_ends is not None:
        field_ends.update(fields)
    return tuple(starts), tuple(ends)


def python_literal_field_text(field: str, *, raw: bool, limit: int) -> str | None:
    """Render one bounded native replacement with no user-provided conversion hooks."""
    if len(field) > limit or not re.match(
        r"""\{\s*(?:[rubRUB]{0,2}['"]|[0-9.(+-]|(?:True|False|None)\b)""", field
    ):
        return None
    # The caller has already proved the extent of this outer field. Parsing it
    # as a complete f-string preserves Python's conversion and format grammar.
    delimiter = '"""'
    try:
        joined = ast.parse(("rf" if raw else "f") + delimiter + field + delimiter, mode="eval").body
    except (ValueError, SyntaxError, RecursionError):
        return None
    if not isinstance(joined, ast.JoinedStr) or len(joined.values) != 1:
        return None
    part = joined.values[0]
    if not isinstance(part, ast.FormattedValue):
        return None
    if isinstance(part.value, ast.Constant):
        value = part.value.value
    elif (
        isinstance(part.value, ast.UnaryOp)
        and isinstance(part.value.op, (ast.UAdd, ast.USub))
        and isinstance(part.value.operand, ast.Constant)
        and type(part.value.operand.value) in (int, float)
    ):
        number = part.value.operand.value
        value = -number if isinstance(part.value.op, ast.USub) else number
    else:
        return None
    if type(value) not in (str, int, bool, float, bytes, type(None)):
        return None
    if isinstance(value, int) and value.bit_length() > limit:
        return None
    spec = ""
    if part.format_spec is not None:
        if not isinstance(part.format_spec, ast.JoinedStr) or any(
            not isinstance(chunk, ast.Constant) or not isinstance(chunk.value, str)
            for chunk in part.format_spec.values
        ):
            return None
        spec = "".join(
            chunk.value for chunk in part.format_spec.values if isinstance(chunk, ast.Constant)
        )
    if (
        len(spec) > 64
        or spec.endswith("n")  # Depends on the caller's locale.
        or any(len(digits) > 4 or int(digits) > limit for digits in re.findall(r"\d+", spec))
    ):
        return None
    try:
        if part.conversion == ord("r"):
            value = repr(value)
        elif part.conversion == ord("s"):
            value = str(value)
        elif part.conversion == ord("a"):
            value = ascii(value)
        result = format(value, spec)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if len(result) <= limit else None


def _browser_html_fields(
    literal: ast.JoinedStr,
    field_kind: Callable[[ast.AST], str | None],
    check_runtime: Callable[[], None],
) -> bool:
    """Accept one ordinary HTML document with inert, escaped Python fields."""
    marker = "__skillspector_python_html_field_"
    fields: dict[str, str | None] = {}
    chunks: list[str] = []
    for index, value in enumerate(literal.values):
        check_runtime()
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            if marker in value.value:
                return False
            chunks.append(value.value)
        elif (
            isinstance(value, ast.FormattedValue)
            and value.conversion == -1
            and value.format_spec is None
        ):
            key = f"{marker}{index}__"
            fields[key] = field_kind(value.value)
            chunks.append(key)
        else:
            return False
    if any(kind is None for kind in fields.values()):
        return False

    class Document(HTMLParser):
        valid = True
        context = ""
        executable_scripts = 0

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            check_runtime()
            if tag not in {
                "html",
                "head",
                "title",
                "meta",
                "style",
                "body",
                "div",
                "span",
                "aside",
                "main",
                "section",
                "input",
                "button",
                "strong",
                "ul",
                "li",
                "h1",
                "h2",
                "h3",
                "p",
                "script",
            }:
                self.valid = False
            names = [name for name, _ in attrs]
            if len(names) != len(set(names)):
                self.valid = False
            for name, value in attrs:
                if name not in {
                    "id",
                    "class",
                    "title",
                    "lang",
                    "charset",
                    "name",
                    "content",
                    "type",
                    "placeholder",
                } and not name.startswith("data-"):
                    self.valid = False
                if value is not None and marker in value:
                    self.valid = False
            attributes = dict(attrs)
            if tag == "meta" and not (
                set(attributes) == {"charset"}
                or attributes.get("name") == "viewport"
                and set(attributes) == {"name", "content"}
            ):
                self.valid = False
            if tag == "script":
                if not attrs:
                    self.executable_scripts += 1
                    self.context = "script"
                elif attributes.get("type") == "application/json" and set(attributes) <= {
                    "id",
                    "type",
                }:
                    self.context = "json"
                else:
                    self.valid = False
            elif tag in {"style", "title"}:
                self.context = tag

        def handle_endtag(self, tag: str) -> None:
            if tag in {"script", "style", "title"}:
                self.context = ""

        def handle_data(self, data: str) -> None:
            check_runtime()
            if self.context == "style" and re.search(
                r"(?:@import|url\s*\(|expression\s*\(|\\)", data, re.IGNORECASE
            ):
                self.valid = False
            if marker not in data:
                return
            if self.context == "json":
                if fields.pop(data.strip(), None) != "json":
                    self.valid = False
            elif self.context in {"script", "style"}:
                self.valid = False
            else:
                for key in re.findall(marker + r"[0-9]+__", data):
                    if fields.pop(key, None) != "text":
                        self.valid = False

        def handle_comment(self, data: str) -> None:
            if marker in data:
                self.valid = False

    parser = Document(convert_charrefs=False)
    parser.feed("".join(chunks))
    parser.close()
    return parser.valid and parser.executable_scripts == 1 and not fields


def _python_browser_strings(
    content: str, check_runtime: Callable[[], None]
) -> set[tuple[int, int]]:
    """Prove explicit pathlib consumers and escaped HTML field boundaries.

    Only direct write_text arguments and direct returns from unaliased local
    functions used exclusively by those writes qualify. Unknown consumers,
    rebinding, mutation and unsupported scope forms retain the shell reading.
    Ordinary pathlib/JSON/text protocols are assumed, as with Node assertions;
    explicit local protocol overrides fall back. This is not a proof against
    arbitrary runtime getters or monkeypatching outside the inspected source.
    """
    with _PYTHON_OWNERSHIP_PARSE_LOCK, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        parsed = parse_python_source(content, "<browser ownership>")
    tree = parsed.tree
    if tree is None:
        return set()
    parents: dict[ast.AST, ast.AST] = {}
    scopes: dict[ast.AST, ast.AST] = {}
    bindings: dict[tuple[ast.AST, str], list[ast.AST]] = {}
    returns: dict[ast.AST, list[ast.Return]] = {}
    references: dict[str, list[ast.Name]] = {}
    nodes: list[ast.AST] = []
    pending: list[tuple[ast.AST, ast.AST]] = [(tree, tree)]
    while pending:
        node, scope = pending.pop()
        if len(nodes) >= 100_000:
            return set()
        if len(nodes) % 256 == 0:
            check_runtime()
        nodes.append(node)
        scopes[node] = scope
        if isinstance(node, ast.Return):
            returns.setdefault(scope, []).append(node)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            references.setdefault(node.id, []).append(node)
        names: list[str] = []
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names = [node.id]
        elif isinstance(node, ast.arg):
            names = [node.arg]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [node.name]
            if node.name in {
                "replace",
                "__str__",
                "__format__",
                "__fspath__",
                "__html__",
                "__getattribute__",
                "__getattr__",
                "__getitem__",
            }:
                return set()
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [alias.asname or alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names = [node.name]
        elif isinstance(node, (ast.Global, ast.Nonlocal, ast.NamedExpr, ast.Match)):
            return set()
        if (
            "*" in names
            or isinstance(node, ast.Attribute)
            and isinstance(node.ctx, (ast.Store, ast.Del))
            and node.attr
            in {
                "Path",
                "write_text",
                "resolve",
                "cwd",
                "home",
                "escape",
                "dumps",
                "replace",
                "__code__",
                "__defaults__",
                "__kwdefaults__",
            }
        ):
            return set()
        if (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in {"eval", "exec", "setattr", "delattr", "globals", "locals", "vars"}
            or isinstance(node, ast.Attribute)
            and node.attr in {"setattr", "delattr", "__dict__", "__setattr__"}
        ):
            return set()
        for name in names:
            if name in {
                "replace",
                "__str__",
                "__format__",
                "__fspath__",
                "__html__",
                "__getattribute__",
                "__getattr__",
                "__getitem__",
            }:
                return set()
            bindings.setdefault((scope, name), []).append(node)
        child_scope = (
            node
            if isinstance(
                node,
                (
                    ast.FunctionDef,
                    ast.AsyncFunctionDef,
                    ast.ClassDef,
                    ast.Lambda,
                    ast.ListComp,
                    ast.SetComp,
                    ast.DictComp,
                    ast.GeneratorExp,
                ),
            )
            else scope
        )
        for child in ast.iter_child_nodes(node):
            parents[child] = node
            pending.append((child, child_scope))

    budget = 100_000

    def binding(name: ast.Name) -> ast.AST | None:
        nonlocal budget
        budget -= 1
        if budget <= 0:
            return None
        if budget % 256 == 0:
            check_runtime()
        scope = scopes[name]
        first = True
        while True:
            # Methods do not close over class-local bindings. Function closures
            # and comprehension bindings do shadow a module import.
            candidates = (
                []
                if not first and isinstance(scope, ast.ClassDef)
                else bindings.get((scope, name.id), [])
            )
            if candidates:
                return candidates[0] if len(candidates) == 1 else None
            if scope is tree:
                return None
            scope = scopes[scope]
            first = False
            budget -= 1
            if budget <= 0:
                return None

    def imported(node: ast.AST, module: str, name: str | None = None) -> bool:
        if not isinstance(node, ast.Name):
            return False
        owner = binding(node)
        if isinstance(owner, ast.Import) and name is None:
            return any(
                alias.name == module and alias.asname is None and node.id == module
                for alias in owner.names
            )
        if isinstance(owner, ast.ImportFrom) and owner.module == module and owner.level == 0:
            return any(
                alias.name == name and alias.asname is None and node.id == name
                for alias in owner.names
            )
        return False

    def assigned(node: ast.Name) -> ast.AST | None:
        owner = binding(node)
        parent = parents.get(owner) if owner is not None else None
        if isinstance(parent, ast.Assign) and parent.targets == [owner]:
            return parent.value
        if isinstance(parent, ast.AnnAssign) and parent.target is owner:
            return parent.value
        return None

    def annotation(node: ast.AST) -> bool:
        parent = parents.get(node)
        return bool(
            isinstance(parent, ast.arg)
            and parent.annotation is node
            or isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef))
            and parent.returns is node
            or isinstance(parent, ast.AnnAssign)
            and parent.annotation is node
        )

    # Audit every explicit use of the trusted imports, including aliases that
    # could let another call replace a constructor or escaping implementation.
    for name in ("Path", "json", "escape"):
        for reference in references.get(name, []):
            check_runtime()
            if annotation(reference):
                continue
            module, member = {
                "Path": ("pathlib", "Path"),
                "json": ("json", None),
                "escape": ("html", "escape"),
            }[name]
            if not imported(reference, module, member):
                return set()
            parent = parents.get(reference)
            if (
                name in {"Path", "escape"}
                and isinstance(parent, ast.Call)
                and parent.func is reference
            ):
                continue
            if isinstance(parent, ast.Attribute) and isinstance(parent.ctx, ast.Load):
                allowed = {"Path": {"cwd", "home"}, "json": {"loads", "dumps"}, "escape": set()}[
                    name
                ]
                call = parents.get(parent)
                if parent.attr in allowed and isinstance(call, ast.Call) and call.func is parent:
                    continue
            return set()

    path_bindings: set[ast.AST] = set()
    path_functions: set[ast.FunctionDef] = set()

    def path(node: ast.AST, depth: int = 0) -> bool:
        if depth >= 16 or budget <= 0:
            return False
        if isinstance(node, ast.Name):
            value = assigned(node)
            owner = binding(node)
            if owner is not None:
                path_bindings.add(owner)
            return value is not None and path(value, depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            # An arbitrary RHS can run __rtruediv__ and replace the receiver.
            native_text = isinstance(node.right, ast.JoinedStr) or (
                isinstance(node.right, ast.Constant) and isinstance(node.right.value, str)
            )
            return native_text and path(node.left, depth + 1)
        if not isinstance(node, ast.Call):
            return False
        if imported(node.func, "pathlib", "Path"):
            return True
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in {"cwd", "home"} and imported(node.func.value, "pathlib", "Path"):
                return not node.args and not node.keywords
            if node.func.attr == "resolve":
                return path(node.func.value, depth + 1)
        if isinstance(node.func, ast.Name):
            function = binding(node.func)
            if (
                isinstance(function, ast.FunctionDef)
                and scopes[function] is tree
                and not function.decorator_list
            ):
                path_functions.add(function)
                values = returns.get(function, [])
                return bool(values) and all(
                    part.value is not None and path(part.value, depth + 1) for part in values
                )
        return False

    def written(node: ast.AST) -> bool:
        scope = scopes[node]
        if scope is not tree and (
            not isinstance(scope, ast.FunctionDef) or scopes[scope] is not tree
        ):
            return False
        parent = parents.get(node)
        return bool(
            isinstance(parent, ast.Call)
            and len(parent.args) == 1
            and parent.args[0] is node
            and len(parent.keywords) == 1
            and parent.keywords[0].arg == "encoding"
            and isinstance(parent.keywords[0].value, ast.Constant)
            and parent.keywords[0].value.value in {"utf-8", "utf8", "UTF-8", "UTF8"}
            and isinstance(parent.func, ast.Attribute)
            and parent.func.attr == "write_text"
            and path(parent.func.value)
        )

    def path_use(node: ast.AST, depth: int = 0) -> bool:
        """A selected Path receiver cannot escape through a bound method/property."""
        if depth >= 16:
            return False
        parent = parents.get(node)
        if isinstance(parent, ast.FormattedValue):
            return True
        if not isinstance(parent, ast.Attribute) or not isinstance(parent.ctx, ast.Load):
            return False
        if parent.attr == "parent":
            return path_use(parent, depth + 1)
        call = parents.get(parent)
        if not isinstance(call, ast.Call) or call.func is not parent:
            return False
        if parent.attr in {"write_text", "mkdir", "as_uri"}:
            # These return native scalar/None values, not the selected receiver.
            return True
        if parent.attr == "resolve" and not call.args and not call.keywords:
            return path_use(call, depth + 1)
        return False

    def field_kind(node: ast.AST, depth: int = 0) -> str | None:
        if depth >= 16 or budget <= 0:
            return None
        if isinstance(node, ast.Name):
            value = assigned(node)
            return None if value is None else field_kind(value, depth + 1)
        if not isinstance(node, ast.Call):
            return None
        if (
            imported(node.func, "html", "escape")
            and len(node.args) == 1
            and not node.keywords
            and isinstance(node.args[0], (ast.Constant, ast.Name, ast.Subscript))
        ):
            return "text"
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "replace"
            and len(node.args) == 2
            and not node.keywords
        ):
            before, after = node.args
            value = node.func.value
            if (
                isinstance(before, ast.Constant)
                and before.value == "</"
                and isinstance(after, ast.Constant)
                and after.value == "<\\/"
                and isinstance(value, ast.Call)
                and isinstance(value.func, ast.Attribute)
                and value.func.attr == "dumps"
                and imported(value.func.value, "json")
                and len(value.args) == 1
                and not isinstance(value.args[0], ast.Starred)
                and all(
                    keyword.arg == "separators"
                    and isinstance(keyword.value, ast.Tuple)
                    and len(keyword.value.elts) == 2
                    and all(
                        isinstance(item, ast.Constant) and isinstance(item.value, str)
                        for item in keyword.value.elts
                    )
                    for keyword in value.keywords
                )
            ):
                return "json"
        return None

    result: set[tuple[int, int]] = set()
    for node in nodes:
        if (
            not isinstance(node, ast.JoinedStr)
            or not node.values
            or not isinstance(node.values[0], ast.Constant)
            or not isinstance(node.values[0].value, str)
            or not node.values[0].value.lstrip().lower().startswith("<!doctype html>")
        ):
            continue
        check_runtime()
        consumed = written(node)
        parent = parents.get(node)
        function = scopes[node]
        if (
            isinstance(parent, ast.Return)
            and isinstance(function, ast.FunctionDef)
            and scopes[function] is tree
            and not function.decorator_list
            and returns.get(function) == [parent]
        ):
            uses = references.get(function.name, [])
            consumed = bool(uses) and all(
                binding(part) is function
                and isinstance(parents[part], ast.Call)
                and parents[part].func is part
                and written(parents[part])
                for part in uses
            )
        if consumed and _browser_html_fields(node, field_kind, check_runtime):
            start_column = parsed.character_column(node.lineno, node.col_offset)
            end_column = parsed.character_column(node.end_lineno, node.end_col_offset)
            if start_column is not None and end_column is not None:
                result.add(
                    (
                        parsed.line_character_starts[node.lineno - 1] + start_column,
                        parsed.line_character_starts[node.end_lineno - 1] + end_column,
                    )
                )
    for reference_nodes in references.values():
        for reference in reference_nodes:
            check_runtime()
            owner = binding(reference)
            if budget <= 0:
                return set()
            parent = parents.get(reference)
            if owner in path_functions:
                if not isinstance(parent, ast.Call) or parent.func is not reference:
                    return set()
            if owner in path_bindings:
                if not path_use(reference):
                    return set()
    return result if budget > 0 else set()


def generated_script_markup_span(
    content: str, position: int, check_runtime: Callable[[], None]
) -> tuple[int, int] | None:
    """Locate a dynamic markup write in a Python-rendered JavaScript program.

    Refine an existing incomplete shell reading of a JavaScript interpolation.
    No byte acquires an exemption and this function cannot declare an input clean.
    """
    if "innerHTML" not in content or "<!doctype html>" not in content.lower():
        return None
    spans = python_literal_spans(content, check_runtime)
    if spans is None:
        return None
    idx = bisect_right(spans[0], position) - 1
    if idx < 0 or position >= spans[1][idx]:
        return None
    start, end = spans[0][idx], spans[1][idx]
    if content[start].lower() != "r":
        return None
    lo, hi = python_string_body(content, start, end)
    body = content[lo:hi]
    if not body.lstrip().lower().startswith(
        "<!doctype html>"
    ) or not body.rstrip().lower().endswith("</html>"):
        return None
    with _PYTHON_OWNERSHIP_PARSE_LOCK, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        parsed = parse_python_source(content, "<generated script>")
    if parsed.tree is None:
        return None
    # Only trace an exact module-level string with one ordinary render consumer.
    binding = next(
        (
            stmt.targets[0].id
            for stmt in parsed.tree.body
            if isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value == body
            and parsed.line_character_starts[stmt.value.lineno - 1]
            + (parsed.character_column(stmt.value.lineno, stmt.value.col_offset) or 0)
            == start
        ),
        None,
    )
    if binding is None:
        return None
    uses = []
    rendered = []
    for index, node in enumerate(ast.walk(parsed.tree)):
        if index % 256 == 0:
            check_runtime()
        if index >= 100_000:
            return None
        if isinstance(node, ast.Name) and node.id == binding:
            uses.append(node)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "write_text"
            and len(node.args) == 1
            and isinstance(replacement := node.args[0], ast.Call)
            and isinstance(replacement.func, ast.Attribute)
            and replacement.func.attr == "replace"
            and isinstance(receiver := replacement.func.value, ast.Name)
            and receiver.id == binding
            and len(replacement.args) == 2
            and not replacement.keywords
            and isinstance(marker := replacement.args[0], ast.Constant)
            and isinstance(marker.value, str)
            and marker.value
        ):
            rendered.append((receiver, marker.value))
    if (
        len(uses) != 2
        or len(rendered) != 1
        or rendered[0][0] not in uses
        or body.count(rendered[0][1]) != 1
    ):
        return None
    # The HTML tokenizer supplies the actual plain script, excluding markup in
    # comments and script-looking text in attributes. Keep original coordinates.
    lines = [0, *(match.end() for match in re.finditer("\n", body))]
    scripts: list[tuple[int, str]] = []

    class Script(HTMLParser):
        active = False

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            self.active = tag == "script" and not attrs

        def handle_endtag(self, tag: str) -> None:
            self.active = False

        def handle_data(self, data: str) -> None:
            check_runtime()
            if self.active:
                line, column = self.getpos()
                scripts.append((lo + lines[line - 1] + column, data))

    html = Script(convert_charrefs=False)
    try:
        html.feed(body)
        html.close()
    except (ValueError, AssertionError):
        return None
    for origin, script in scripts:
        check_runtime()
        if not origin <= position < origin + len(script) or rendered[0][1] not in script:
            continue
        markup = browser_markup_witness(script, position - origin, check_runtime)
        return None if markup is None else (origin + markup[0], origin + markup[1])
    return None


def python_browser_template_shell_text(content: str, check_runtime: Callable[[], None]) -> str:
    """Project display delimiters in constant browser scripts of HTML f-strings.

    Neither Python replacement fields nor escape decoding may establish a
    script boundary. Original lengths and every non-delimiter byte survive.
    """
    if "`" not in content or "<!doctype html>" not in content.lower():
        return content
    owners = python_literal_spans(content, check_runtime)
    if owners is None:
        return content
    browser_strings = _python_browser_strings(content, check_runtime)
    if not browser_strings:
        return content
    output: list[str] | None = None
    for start, end in zip(*owners, strict=True):
        check_runtime()
        if (start, end) not in browser_strings:
            continue
        if content[start] == "#":
            continue
        body_start, body_end = python_string_body(content, start, end)
        if "f" not in content[start:body_start].lower():
            continue
        body = content[body_start:body_end]
        if not body.lstrip().lower().startswith(
            "<!doctype html>"
        ) or not body.rstrip().lower().endswith("</html>"):
            continue
        runs = python_fstring_literal_spans(content, start, end, check_runtime)
        if runs is None:
            continue
        for literal_start, literal_end in zip(*runs, strict=True):
            search_start = literal_start
            while (
                script := _HTML_SCRIPT_OPEN_RE.search(content, search_start, literal_end)
            ) is not None:
                check_runtime()
                closing = _HTML_SCRIPT_CLOSE_RE.search(content, script.end(), literal_end)
                if closing is None:
                    break
                script_start, script_end = script.end(), closing.start()
                search_start = closing.end()
                raw = content[script_start:script_end]
                if "\\" in raw:
                    continue
                decoded: list[str] = []
                source_spans: list[tuple[int, int]] = []
                cursor = script_start
                while cursor < script_end:
                    if len(decoded) % 4096 == 0:
                        check_runtime()
                    width = 2 if content[cursor : cursor + 2] in {"{{", "}}"} else 1
                    decoded.append(content[cursor])
                    source_spans.append((cursor, cursor + width))
                    cursor += width
                source = "".join(decoded)
                projected = browser_escaped_list_shell_text(source, check_runtime)
                if projected == source:
                    continue
                if output is None:
                    output = list(content)
                for position, (original, replacement) in enumerate(
                    zip(source, projected, strict=True)
                ):
                    if position % 4096 == 0:
                        check_runtime()
                    if original != replacement:
                        lower, upper = source_spans[position]
                        output[lower:upper] = " " * (upper - lower)
    check_runtime()
    return content if output is None else "".join(output)


def python_text_assignment_script(
    content: str, start: int, end: int, check_runtime: Callable[[], None]
) -> tuple[tuple[int, int], str] | None:
    """Find the constant JavaScript text assignment owning exact f-string bytes."""
    if start < 1 or content[start - 1] != "`" or content[end : end + 1] != "`":
        return None
    spans = python_literal_spans(content, check_runtime)
    if spans is None:
        return None
    index = bisect_right(spans[0], start) - 1
    if index < 0 or end >= spans[1][index]:
        return None
    owner = spans[0][index], spans[1][index]
    literal_runs = python_fstring_literal_spans(content, *owner, check_runtime)
    if literal_runs is None:
        return None
    index = bisect_right(literal_runs[0], start - 1) - 1
    if index < 0 or end >= literal_runs[1][index]:
        return None
    # A complete script inside a single constant-text run has exactly
    # one source transformation here: Python collapses doubled braces.
    run_start, run_end = literal_runs[0][index], literal_runs[1][index]
    opening = content.rfind("<script>", run_start, start)
    closing = content.find("</script>", end, run_end)
    if opening < 0 or closing < 0:
        return None
    script_start = opening + len("<script>")
    raw = content[script_start:closing]
    if "\\" in raw or "<script>" in raw or "</script>" in raw:
        return None

    def decoded(text: str) -> str:
        return text.replace("{{", "{").replace("}}", "}")

    js_source = decoded(raw)
    script = parse_javascript_source(js_source, check_runtime)
    if script is None:
        return None
    at = len(decoded(content[script_start : start - 1]))
    stop = at + len(decoded(content[start - 1 : end + 1]))
    for node in script.nodes:
        check_runtime()
        if node.type != "template_string" or script.span(node) != (at, stop):
            continue
        parent = node.parent
        if (
            parent is None
            or parent.type != "assignment_expression"
            or parent.child_by_field_name("right") != node
        ):
            return None
        left = parent.child_by_field_name("left")
        if left is None or left.type != "member_expression":
            return None
        prop = left.child_by_field_name("property")
        receiver = left.child_by_field_name("object")
        if (
            receiver is None
            or receiver.type != "identifier"
            or prop is None
            or prop.type != "property_identifier"
            or script.text(prop) != "textContent"
        ):
            return None
        # A text setter can receive the result of arbitrary code. Keep the JS
        # expression as the witness for calls, computed properties, updates,
        # nesting, and every field outside simple display formatting.
        fields = [child for child in node.named_children if child.type == "template_substitution"]
        if not fields or any(
            not re.fullmatch(
                r"\$\{[ \t]*[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,8}(?:\.toLocaleString\(\))?[ \t]*\}",
                script.text(child),
            )
            for child in fields
        ):
            return None
        break
    else:
        return None

    return owner, js_source


def html_template_contains_script(
    template: ast.JoinedStr, script: str, check_runtime: Callable[[], None]
) -> bool:
    """Check the literal document layout. Dynamic fields keep the output uncertain."""
    parts = [
        part.value if isinstance(part, ast.Constant) and isinstance(part.value, str) else "\ufffc"
        for part in template.values
    ]
    html = "".join(parts)
    if not html.lstrip().lower().startswith(
        "<!doctype html>"
    ) or not html.rstrip().lower().endswith("</html>"):
        return False

    class Document(HTMLParser):
        active = False
        count = 0

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            self.active = tag == "script" and not attrs

        def handle_endtag(self, tag: str) -> None:
            self.active = False

        def handle_data(self, data: str) -> None:
            check_runtime()
            if self.active and data == script:
                self.count += 1

    if html.count(script) != 1:
        return False
    parser = Document(convert_charrefs=False)
    try:
        parser.feed(html)
        parser.close()
    except (AssertionError, ValueError):
        return False
    return parser.count == 1


class PythonStringClosers:
    """Lazily proven closing delimiters of one complete module's string literals.

    :meth:`closes_string` reports whether a source offset lies in the closing
    delimiter of an outermost string, f-string, or t-string token. Such a quote
    is Python syntax that ends a literal; it never opens text. The module is
    parsed and tokenized at most once, on the first query, so a caller that
    never asks pays nothing. Source that :func:`python_literal_spans` cannot
    prove answers ``False`` everywhere, which keeps the caller's lexical path.
    """

    def __init__(self, content: str, check_runtime: Callable[[], None]) -> None:
        self._content = content
        self._check_runtime = check_runtime
        self._spans: PythonLiteralSpans | None = None
        self._spans_computed = False

    def closes_string(self, offset: int) -> bool:
        """Return whether ``offset`` is in a proven string literal's closing delimiter."""
        if not self._spans_computed:
            self._spans = python_literal_spans(self._content, self._check_runtime)
            self._spans_computed = True
        if self._spans is None:
            return False
        starts, ends = self._spans
        index = bisect_right(starts, offset) - 1
        if index < 0 or offset >= ends[index]:
            return False
        content = self._content
        start, end = starts[index], ends[index]
        if content[start] == "#":
            return False
        return offset >= python_string_body(content, start, end)[1]


def python_string_body(content: str, start: int, end: int) -> tuple[int, int]:
    """Return the body offsets of the string token at ``content[start:end]``."""
    # Skip a string prefix such as ``rb``, ``f`` or ``t`` to the opening
    # quote. The closing delimiter repeats it, three times when tripled.
    opener = start
    while content[opener] not in "'\"":
        opener += 1
    width = 3 if content.startswith(content[opener] * 3, opener, end) else 1
    return opener + width, end - width


def python_string_value_bounds_allowed(
    content: str,
    check_runtime: Callable[[], None],
    *,
    allow_dynamic_subprocess: bool = True,
    allow_literal_subprocess_argv: bool = False,
) -> bool:
    """Allow isolated string-value bounds only without a recognized shell path.

    This is a module-wide syntax guard, not a claim of whole-program inertness.
    Any recognized shell sink, escaping sink/module alias, reflection, dynamic
    import, or ambiguous subprocess shell mode keeps the original whole-source
    fallback. Direct subprocess calls with default/false shell mode are eligible
    unless their literal argv names a shell. Unknown application calls
    and nonliteral argv retain the scanner's existing interprocedural limits.
    For backtick operands, a direct call with fully literal argv and keyword
    values cannot receive the transformed Python string through those arguments.
    """
    if len(content) > MAX_PYTHON_AST_SOURCE_CHARS:
        return False
    check_runtime()
    with _PYTHON_OWNERSHIP_PARSE_LOCK, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            tree = ast.parse(content)
        except (SyntaxError, ValueError, RecursionError):
            return False
    check_runtime()
    known_modules = {
        name: name for name in ("os", "sys", "subprocess", "asyncio", "builtins", "importlib")
    }
    known_modules.update(
        posix="os", nt="os", __builtins__="builtins", posixpath="os.path", ntpath="os.path"
    )
    modules = dict(known_modules)
    imported: dict[str, tuple[str, str]] = {}
    nodes = []
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        check_runtime()
        nodes.append(node)
        parents.update((child, node) for child in ast.iter_child_nodes(node))
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in known_modules:
                    modules[alias.asname or root] = (
                        "os.path"
                        if alias.asname and alias.name == "os.path"
                        else known_modules[root]
                    )
        elif isinstance(node, ast.ImportFrom):
            if any(alias.name == "*" for alias in node.names):
                return False
            root = (node.module or "").split(".")[0]
            if root in known_modules:
                if node.module != root:
                    return False  # Module descendants may expose their shell-capable parent.
                for alias in node.names:
                    imported[alias.asname or alias.name] = (known_modules[root], alias.name)

    reflection = {
        "exec",
        "eval",
        "compile",
        "__import__",
        "getattr",
        "setattr",
        "globals",
        "locals",
        "vars",
    }
    subprocess_calls = {"run", "Popen", "call", "check_call", "check_output"}
    subprocess_values = {
        "CompletedProcess",
        "CalledProcessError",
        "SubprocessError",
        "TimeoutExpired",
        "PIPE",
        "STDOUT",
        "DEVNULL",
    }
    os_values = {
        "environ",
        "getenv",
        "name",
        "path",
        "fspath",
        "PathLike",
        "sep",
        "altsep",
        "pathsep",
        "linesep",
        "curdir",
        "pardir",
        "devnull",
        "getcwd",
        "getcwdb",
        "cpu_count",
        "listdir",
        "scandir",
        "walk",
        "stat",
        "lstat",
        "access",
        "F_OK",
        "R_OK",
        "W_OK",
        "X_OK",
    }
    shells = {
        "sh",
        "bash",
        "dash",
        "ksh",
        "zsh",
        "fish",
        "ash",
        "csh",
        "tcsh",
        "pwsh",
        "powershell",
        "cmd",
        "cmd.exe",
    }

    module_names_shell = any(
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe") in shells
        for node in nodes
    )
    path_calls = {
        "abspath",
        "basename",
        "commonpath",
        "commonprefix",
        "dirname",
        "exists",
        "expanduser",
        "expandvars",
        "getatime",
        "getctime",
        "getmtime",
        "getsize",
        "isabs",
        "isdir",
        "isfile",
        "islink",
        "ismount",
        "join",
        "lexists",
        "normcase",
        "normpath",
        "realpath",
        "relpath",
        "samefile",
        "sameopenfile",
        "samestat",
        "split",
        "splitdrive",
        "splitext",
        "splitroot",
    }

    def safe_path_call(attribute: str, node: ast.AST) -> bool:
        parent = parents.get(node)
        return attribute in path_calls and isinstance(parent, ast.Call) and parent.func is node

    def safe_subprocess_call(node: ast.AST) -> bool:
        if module_names_shell and not allow_literal_subprocess_argv:
            return False  # Indirect argv may refer to an explicit local shell literal.
        parent = parents.get(node)
        if not isinstance(parent, ast.Call) or parent.func is not node:
            return False  # An assigned/passed callable can acquire later operands.
        if len(parent.args) > 1 or any(isinstance(arg, ast.Starred) for arg in parent.args):
            return False
        for keyword in parent.keywords:
            if keyword.arg is None or keyword.arg == "executable":
                return False
            if keyword.arg == "shell" and not (
                isinstance(keyword.value, ast.Constant) and keyword.value.value is False
            ):
                return False
        argv = (
            parent.args[0]
            if parent.args
            else next((keyword.value for keyword in parent.keywords if keyword.arg == "args"), None)
        )
        if (
            allow_literal_subprocess_argv
            and isinstance(argv, (ast.List, ast.Tuple))
            and argv.elts
            and all(
                isinstance(item, ast.Constant) and isinstance(item.value, str) for item in argv.elts
            )
            and all(
                keyword.arg == "args" or isinstance(keyword.value, ast.Constant)
                for keyword in parent.keywords
            )
        ):
            return True
        if module_names_shell:
            return False
        if not allow_dynamic_subprocess and not (
            isinstance(argv, (ast.List, ast.Tuple))
            and argv.elts
            and isinstance(argv.elts[0], ast.Constant)
            and isinstance(argv.elts[0].value, str)
        ):
            return False  # A bundled helper can receive shell argv from its caller.
        # A shell may accept -c after other flags or through argv concatenation.
        # Keep the entire module conservative whenever literal argv names one;
        # there is no need to emulate each shell's argument parser here.
        for item in ast.walk(argv) if argv is not None else ():
            check_runtime()
            if isinstance(item, ast.Constant) and isinstance(item.value, str):
                if (
                    item.value.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
                    in shells
                ):
                    return False
                if re.search(
                    r"(?:^|\s)(?:\S*/)?(?:sh|bash|dash|ksh|zsh|fish|ash|csh|tcsh|pwsh|powershell|cmd)(?:\.exe)?(?:\s|$)",
                    item.value,
                    re.IGNORECASE,
                ):
                    return False
        return True

    def safe_attribute(module: str, attribute: str, node: ast.AST) -> bool:
        if module == "os":
            if allow_literal_subprocess_argv and attribute == "environ":
                return False
            if attribute == "path":
                parent = parents.get(node)
                # os.path is a module, not an inert value: only audited terminal
                # path calls may use it. Unknown descendants/escapes keep fallback.
                return (
                    isinstance(parent, ast.Attribute)
                    and parent.value is node
                    and safe_path_call(parent.attr, parent)
                )
            return attribute in os_values
        if module == "os.path":
            return safe_path_call(attribute, node)
        if module == "sys":
            return attribute in {
                "argv",
                "executable",
                "exit",
                "path",
                "platform",
                "version",
                "version_info",
                "stdin",
                "stdout",
                "stderr",
                "maxsize",
                "byteorder",
            }
        if module == "subprocess":
            return attribute in subprocess_values or (
                attribute in subprocess_calls and safe_subprocess_call(node)
            )
        if module == "asyncio":
            # Loop methods can execute shell commands through chained accesses.
            return False
        # builtins/importlib expose dynamic execution and module descendants.
        return False

    for node in nodes:
        check_runtime()
        if isinstance(node, ast.Name):
            if node.id in reflection:
                return False
            if node.id in modules:
                parent = parents.get(node)
                if (
                    not isinstance(parent, ast.Attribute)
                    or parent.value is not node
                    or not safe_attribute(modules[node.id], parent.attr, parent)
                ):
                    return False
            if node.id in imported and not safe_attribute(*imported[node.id], node):
                return False
        elif isinstance(node, ast.Attribute):
            # A safe first attribute does not own the rest of a chain, e.g.
            # os.path.os.system or an event loop's subprocess_shell method.
            if (
                (node.attr.startswith("__") and node.attr.endswith("__"))
                or node.attr in reflection
                or node.attr
                in {
                    "system",
                    "popen",
                    "create_subprocess_shell",
                    "subprocess_shell",
                    "subprocess_exec",
                    "__dict__",
                    "execl",
                    "execle",
                    "execlp",
                    "execlpe",
                    "execv",
                    "execve",
                    "execvp",
                    "execvpe",
                    "spawnl",
                    "spawnle",
                    "spawnlp",
                    "spawnlpe",
                    "spawnv",
                    "spawnve",
                    "spawnvp",
                    "spawnvpe",
                    "posix_spawn",
                    "posix_spawnp",
                }
            ):
                return False
        elif isinstance(node, ast.ImportFrom) and node.module in known_modules:
            # Imported shell sinks are unsafe even if an alias is later rebound.
            if known_modules[node.module] == "os" and any(
                alias.name not in os_values for alias in node.names
            ):
                return False
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in modules or node.name in imported:
                return False
        elif isinstance(node, ast.arg) and (node.arg in modules or node.arg in imported):
            return False
    return True


_MAX_NONVALUE_AST_NODES = 100_000
_DOCSTRING_DYNAMIC_IMPORT_MODULES = frozenset(
    {
        "__builtins__",
        "bdb",
        "builtins",
        "code",
        "codeop",
        "ctypes",
        "gc",
        "importlib",
        "inspect",
        "pdb",
        "pkgutil",
        "runpy",
        "zipimport",
    }
)
_DOCSTRING_INTROSPECTION_MODULES = _DOCSTRING_DYNAMIC_IMPORT_MODULES | frozenset(
    {
        "ast",
        "dis",
        "docopt",
        "doctest",
        "fire",
        "linecache",
        "marshal",
        "operator",
        "pydoc",
        "string",
        "tokenize",
        "trace",
        "traceback",
        "types",
    }
)
_DOCSTRING_FORBIDDEN_NAMES = frozenset(
    {
        "__builtins__",
        "__doc__",
        "__import__",
        "__loader__",
        "__spec__",
        "attrgetter",
        "breakpoint",
        "cleandoc",
        "delattr",
        "eval",
        "exec",
        "getdoc",
        "globals",
        "help",
        "locals",
        "setattr",
        "vars",
    }
)
_DOCSTRING_FORBIDDEN_IMPORT_NAMES = frozenset(
    {
        "__doc__",
        "attrgetter",
        "cleandoc",
        "currentframe",
        "getdoc",
        "getmembers",
        "getsource",
    }
)
_DOCSTRING_FORBIDDEN_ATTRS = frozenset(
    {
        "ag_code",
        "ag_frame",
        "attrgetter",
        "cleandoc",
        "co_consts",
        "cr_code",
        "cr_frame",
        "currentframe",
        "delattr",
        "eval",
        "exec",
        "f_back",
        "f_builtins",
        "f_code",
        "f_globals",
        "f_locals",
        "get_objects",
        "get_referents",
        "getattr",
        "getdoc",
        "getmembers",
        "getsource",
        "gi_code",
        "gi_frame",
        "globals",
        "help",
        "locals",
        "setattr",
        "tb_frame",
        "vars",
    }
)
_DOCSTRING_ALLOWED_DUNDERS = frozenset(
    {
        "__file__",
        "__module__",
        "__name__",
        "__qualname__",
    }
)
_DOCSTRING_SAFE_SYS_ATTRS = frozenset(
    {
        "argv",
        "byteorder",
        "executable",
        "exit",
        "maxsize",
        "path",
        "platform",
        "stderr",
        "stdin",
        "stdout",
        "version",
        "version_info",
    }
)
_DOCSTRING_GETATTR_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_STRING_FORMATTER = Formatter()


@dataclass(frozen=True)
class _ModuleAstIndex:
    nodes: tuple[ast.AST, ...]
    parents: dict[ast.AST, ast.AST]
    load_names: dict[str, list[ast.Name]]
    attributes: dict[str, list[ast.Attribute]]
    rebound_names: frozenset[str]
    all_import_bindings: frozenset[str]
    re_module_candidates: frozenset[str]
    re_compile_candidates: frozenset[str]
    other_import_bindings: frozenset[str]
    sys_aliases: frozenset[str]
    has_wildcard_import: bool
    has_introspection_import: bool
    has_dynamic_import_module: bool
    has_unsafe_sys_import: bool
    docstring_owner_names: frozenset[str]


def _index_python_module(
    tree: ast.Module,
    check_runtime: Callable[[], None],
    *,
    max_nodes: int = _MAX_NONVALUE_AST_NODES,
) -> _ModuleAstIndex | None:
    """Walk *tree* once within *max_nodes* and collect bindings and parents."""
    nodes: list[ast.AST] = []
    parents: dict[ast.AST, ast.AST] = {}
    load_names: dict[str, list[ast.Name]] = {}
    attributes: dict[str, list[ast.Attribute]] = {}
    rebound_names: set[str] = set()
    all_import_bindings: set[str] = set()
    re_module_candidates: set[str] = set()
    re_compile_candidates: set[str] = set()
    other_import_bindings: set[str] = set()
    sys_aliases: set[str] = set()
    docstring_owner_names: set[str] = set()
    has_wildcard_import = False
    has_introspection_import = False
    has_dynamic_import_module = False
    has_unsafe_sys_import = False

    stack: list[ast.AST] = [tree]
    while stack:
        if len(nodes) % 256 == 0:
            check_runtime()
        if len(nodes) >= max_nodes:
            return None
        node = stack.pop()
        nodes.append(node)
        children = list(ast.iter_child_nodes(node))
        for child in children:
            parents[child] = node
        stack.extend(reversed(children))

        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load):
                load_names.setdefault(node.id, []).append(node)
            else:
                rebound_names.add(node.id)
        elif isinstance(node, ast.Attribute):
            attributes.setdefault(node.attr, []).append(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            rebound_names.add(node.name)
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and type(node.body[0].value.value) is str
            ):
                docstring_owner_names.add(node.name)
        elif isinstance(node, ast.arg):
            rebound_names.add(node.arg)
        elif isinstance(node, ast.ExceptHandler):
            if node.name:
                rebound_names.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)):
            if node.name:
                rebound_names.add(node.name)
        elif isinstance(node, ast.MatchMapping):
            if node.rest:
                rebound_names.add(node.rest)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                bound = alias.asname or root
                all_import_bindings.add(bound)
                if root in _DOCSTRING_DYNAMIC_IMPORT_MODULES:
                    has_dynamic_import_module = True
                if root in _DOCSTRING_INTROSPECTION_MODULES:
                    has_introspection_import = True
                if alias.name == "re":
                    re_module_candidates.add(bound)
                elif alias.name == "sys":
                    sys_aliases.add(bound)
                    other_import_bindings.add(bound)
                else:
                    if root == "sys":
                        has_unsafe_sys_import = True
                    other_import_bindings.add(bound)
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".", 1)[0]
            if root in _DOCSTRING_DYNAMIC_IMPORT_MODULES:
                has_dynamic_import_module = True
            if root in _DOCSTRING_INTROSPECTION_MODULES:
                has_introspection_import = True
            for alias in node.names:
                if alias.name == "*":
                    has_wildcard_import = True
                    continue
                bound = alias.asname or alias.name
                all_import_bindings.add(bound)
                if alias.name in _DOCSTRING_FORBIDDEN_IMPORT_NAMES:
                    has_introspection_import = True
                if node.level == 0 and node.module == "re" and alias.name == "compile":
                    re_compile_candidates.add(bound)
                elif node.level == 0 and node.module == "sys":
                    if alias.name not in _DOCSTRING_SAFE_SYS_ATTRS:
                        has_unsafe_sys_import = True
                    other_import_bindings.add(bound)
                else:
                    if node.level == 0 and root == "sys":
                        has_unsafe_sys_import = True
                    other_import_bindings.add(bound)

    return _ModuleAstIndex(
        nodes=tuple(nodes),
        parents=parents,
        load_names=load_names,
        attributes=attributes,
        rebound_names=frozenset(rebound_names),
        all_import_bindings=frozenset(all_import_bindings),
        re_module_candidates=frozenset(re_module_candidates),
        re_compile_candidates=frozenset(re_compile_candidates),
        other_import_bindings=frozenset(other_import_bindings),
        sys_aliases=frozenset(sys_aliases),
        has_wildcard_import=has_wildcard_import,
        has_introspection_import=has_introspection_import,
        has_dynamic_import_module=has_dynamic_import_module,
        has_unsafe_sys_import=has_unsafe_sys_import,
        docstring_owner_names=frozenset(docstring_owner_names),
    )


def _is_direct_call(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    parent = parents.get(node)
    return isinstance(parent, ast.Call) and parent.func is node


def _is_safe_getattr_call(
    node: ast.Name,
    parent: ast.AST | None,
    *,
    unshadowed: bool,
    forbidden_attr_names: frozenset[str],
) -> bool:
    if not unshadowed:
        return False
    if not isinstance(parent, ast.Call) or parent.func is not node:
        return False
    if parent.keywords or len(parent.args) not in (2, 3):
        return False
    if any(isinstance(arg, ast.Starred) for arg in parent.args):
        return False
    attr_arg = parent.args[1]
    if not isinstance(attr_arg, ast.Constant) or type(attr_arg.value) is not str:
        return False
    attr_name = attr_arg.value
    return (
        _DOCSTRING_GETATTR_NAME_RE.fullmatch(attr_name) is not None
        and attr_name not in forbidden_attr_names
    )


def _is_safe_format_call(node: ast.Attribute, parent: ast.AST | None) -> bool:
    if not isinstance(parent, ast.Call) or parent.func is not node:
        return False
    if not isinstance(node.value, ast.Constant) or type(node.value.value) is not str:
        return False
    try:
        parsed = list(_STRING_FORMATTER.parse(node.value.value))
    except ValueError:
        return False
    for _literal, field_name, format_spec, _conversion in parsed:
        if field_name is not None and ("." in field_name or "[" in field_name):
            return False
        if format_spec is not None and "{" in format_spec:
            return False
    return True


def _is_safe_super_init_call(
    node: ast.Attribute,
    parent: ast.AST | None,
    *,
    super_unshadowed: bool,
) -> bool:
    if not super_unshadowed or node.attr != "__init__":
        return False
    if not isinstance(parent, ast.Call) or parent.func is not node:
        return False
    receiver = node.value
    if not isinstance(receiver, ast.Call):
        return False
    if not isinstance(receiver.func, ast.Name) or receiver.func.id != "super":
        return False
    if receiver.keywords or len(receiver.args) not in (0, 2):
        return False
    return not any(isinstance(arg, ast.Starred) for arg in receiver.args)


def _is_super_init_arg(
    node: ast.Name,
    parents: dict[ast.AST, ast.AST],
    *,
    arg_index: int,
    super_unshadowed: bool,
) -> bool:
    if not super_unshadowed:
        return False
    super_call = parents.get(node)
    if (
        not isinstance(super_call, ast.Call)
        or len(super_call.args) != 2
        or super_call.args[arg_index] is not node
    ):
        return False
    init_attr = parents.get(super_call)
    if not isinstance(init_attr, ast.Attribute) or init_attr.value is not super_call:
        return False
    return _is_safe_super_init_call(
        init_attr, parents.get(init_attr), super_unshadowed=super_unshadowed
    )


def _proven_re_aliases(
    index: _ModuleAstIndex,
    check_runtime: Callable[[], None],
    stdlib_check: Callable[[str, Callable[[], None]], bool] | None,
) -> tuple[frozenset[str], frozenset[str]]:
    if not index.re_module_candidates and not index.re_compile_candidates:
        return frozenset(), frozenset()
    if stdlib_check is not None and stdlib_check("re", check_runtime) is not True:
        return frozenset(), frozenset()
    re_modules = frozenset(
        name
        for name in index.re_module_candidates
        if name not in index.rebound_names
        and name not in index.other_import_bindings
        and name not in index.re_compile_candidates
    )
    re_compiles = frozenset(
        name
        for name in index.re_compile_candidates
        if name not in index.rebound_names
        and name not in index.other_import_bindings
        and name not in index.re_module_candidates
    )
    return re_modules, re_compiles


def _module_has_no_docstring_readback(
    index: _ModuleAstIndex,
    check_runtime: Callable[[], None],
    *,
    stdlib_check: Callable[[str, Callable[[], None]], bool] | None = None,
) -> bool:
    """Prove conservatively that a module cannot introspect or read docstrings."""
    if index.has_wildcard_import or index.has_introspection_import or index.has_unsafe_sys_import:
        return False
    re_modules, re_compiles = _proven_re_aliases(index, check_runtime, stdlib_check)
    getattr_unshadowed = (
        "getattr" not in index.rebound_names and "getattr" not in index.all_import_bindings
    )
    super_unshadowed = (
        "super" not in index.rebound_names and "super" not in index.all_import_bindings
    )
    forbidden_getattr_names = (
        _DOCSTRING_FORBIDDEN_ATTRS
        | {"compile", "format", "format_map"}
        | index.docstring_owner_names
    )

    for offset, node in enumerate(index.nodes):
        if offset % 256 == 0:
            check_runtime()
        parent = index.parents.get(node)
        if isinstance(node, ast.Constant):
            if type(node.value) is str and node.value == "__doc__":
                return False
        elif isinstance(node, ast.Name):
            if node.id in _DOCSTRING_FORBIDDEN_NAMES:
                return False
            if node.id == "getattr":
                if not _is_safe_getattr_call(
                    node,
                    parent,
                    unshadowed=getattr_unshadowed,
                    forbidden_attr_names=forbidden_getattr_names,
                ):
                    return False
            elif node.id == "compile" or node.id in index.re_compile_candidates:
                if not (
                    node.id in re_compiles
                    and isinstance(node.ctx, ast.Load)
                    and isinstance(parent, ast.Call)
                    and parent.func is node
                ):
                    return False
            if node.id in index.sys_aliases and isinstance(node.ctx, ast.Load):
                if (
                    not isinstance(parent, ast.Attribute)
                    or parent.value is not node
                    or parent.attr not in _DOCSTRING_SAFE_SYS_ATTRS
                ):
                    return False
        elif isinstance(node, ast.Attribute):
            if node.attr == "compile":
                if not (
                    isinstance(node.value, ast.Name)
                    and node.value.id in re_modules
                    and isinstance(parent, ast.Call)
                    and parent.func is node
                ):
                    return False
            elif node.attr in ("format", "format_map"):
                if not _is_safe_format_call(node, parent):
                    return False
            elif node.attr in _DOCSTRING_FORBIDDEN_ATTRS:
                return False
            elif node.attr.startswith("__") and node.attr.endswith("__"):
                if node.attr in _DOCSTRING_ALLOWED_DUNDERS and isinstance(node.ctx, ast.Load):
                    continue
                if _is_safe_super_init_call(node, parent, super_unshadowed=super_unshadowed):
                    continue
                return False
    return True


def python_module_no_docstring_readback(
    tree: ast.Module,
    check_runtime: Callable[[], None],
    *,
    stdlib_check: Callable[[str, Callable[[], None]], bool] | None = None,
    max_nodes: int = _MAX_NONVALUE_AST_NODES,
) -> bool:
    """Return whether parsed Python *tree* has no docstring readback mechanisms."""
    index = _index_python_module(tree, check_runtime, max_nodes=max_nodes)
    if index is None:
        return False
    return _module_has_no_docstring_readback(index, check_runtime, stdlib_check=stdlib_check)


def python_module_has_dynamic_import_or_exec(
    tree: ast.Module,
    check_runtime: Callable[[], None],
    *,
    stdlib_check: Callable[[str, Callable[[], None]], bool] | None = None,
    max_nodes: int = _MAX_NONVALUE_AST_NODES,
) -> bool:
    """Return whether parsed Python *tree* can dynamically import or execute code."""
    index = _index_python_module(tree, check_runtime, max_nodes=max_nodes)
    if index is None:
        return True
    if index.has_wildcard_import or index.has_dynamic_import_module or index.has_unsafe_sys_import:
        return True
    re_modules, re_compiles = _proven_re_aliases(index, check_runtime, stdlib_check)
    dynamic_names = frozenset(
        {"__builtins__", "__import__", "__loader__", "__spec__", "eval", "exec"}
    )
    for offset, node in enumerate(index.nodes):
        if offset % 256 == 0:
            check_runtime()
        parent = index.parents.get(node)
        if isinstance(node, ast.Name):
            if node.id in dynamic_names:
                return True
            if (node.id == "compile" or node.id in index.re_compile_candidates) and not (
                node.id in re_compiles
                and isinstance(node.ctx, ast.Load)
                and isinstance(parent, ast.Call)
                and parent.func is node
            ):
                return True
            if node.id in index.sys_aliases and isinstance(node.ctx, ast.Load):
                if (
                    not isinstance(parent, ast.Attribute)
                    or parent.value is not node
                    or parent.attr not in _DOCSTRING_SAFE_SYS_ATTRS
                ):
                    return True
        elif isinstance(node, ast.Attribute):
            if node.attr in ("__import__", "eval", "exec"):
                return True
            if node.attr == "compile" and not (
                isinstance(node.value, ast.Name)
                and node.value.id in re_modules
                and isinstance(parent, ast.Call)
                and parent.func is node
            ):
                return True
    return False


def _function_contains_yield(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    stack: list[ast.AST] = list(fn.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(node))
    return False


def _is_literal_constant_expr(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
        and isinstance(node.operand, ast.Constant)
    ):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_is_literal_constant_expr(item) for item in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            key is not None and _is_literal_constant_expr(key) and _is_literal_constant_expr(value)
            for key, value in zip(node.keys, node.values, strict=True)
        )
    return False


def _non_escaping_call_result(
    call: ast.Call,
    parents: dict[ast.AST, ast.AST],
    *,
    is_async: bool,
    is_generator: bool,
) -> bool:
    call_parent = parents.get(call)
    if is_async:
        return isinstance(call_parent, ast.Await) and call_parent.value is call
    if is_generator:
        return isinstance(call_parent, ast.For) and call_parent.iter is call
    return True


def _enclosing_scope_owner(
    node: ast.AST, parents: dict[ast.AST, ast.AST]
) -> ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | None:
    current = parents.get(node)
    while current is not None:
        if isinstance(current, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return current
        current = parents.get(current)
    return None


def _class_owner_isolated(
    cls: ast.ClassDef,
    index: _ModuleAstIndex,
    *,
    object_unshadowed: bool,
    super_unshadowed: bool,
    memo: dict[ast.AST, bool],
) -> bool:
    if cls in memo:
        return memo[cls]
    if cls.decorator_list or cls.keywords:
        memo[cls] = False
        return False
    for base in cls.bases:
        if not (isinstance(base, ast.Name) and base.id == "object" and object_unshadowed):
            memo[cls] = False
            return False
    enclosing = _enclosing_scope_owner(cls, index.parents)
    if isinstance(enclosing, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if not _function_owner_isolated(
            enclosing,
            index,
            object_unshadowed=object_unshadowed,
            super_unshadowed=super_unshadowed,
            memo=memo,
        ):
            memo[cls] = False
            return False
    elif isinstance(enclosing, ast.ClassDef):
        memo[cls] = False
        return False

    method_map: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    methods: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for stmt in cls.body:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            if type(stmt.value.value) is str or stmt.value.value is Ellipsis:
                continue
            memo[cls] = False
            return False
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.decorator_list:
                memo[cls] = False
                return False
            method_map[stmt.name] = stmt
            methods.append(stmt)
            continue
        if isinstance(stmt, ast.AnnAssign) and (
            stmt.value is None or _is_literal_constant_expr(stmt.value)
        ):
            continue
        if isinstance(stmt, ast.Assign) and _is_literal_constant_expr(stmt.value):
            continue
        # Arbitrary class-body values can invoke ``__set_name__(self, owner, name)``.
        memo[cls] = False
        return False

    def _safe_method_attr(attr_node: ast.Attribute) -> bool:
        target_method = method_map.get(attr_node.attr)
        if target_method is None:
            return True
        if not _is_direct_call(attr_node, index.parents):
            return False
        method_call = index.parents[attr_node]
        assert isinstance(method_call, ast.Call)
        return _non_escaping_call_result(
            method_call,
            index.parents,
            is_async=isinstance(target_method, ast.AsyncFunctionDef),
            is_generator=_function_contains_yield(target_method),
        )

    for method in methods:
        positional = method.args.posonlyargs + method.args.args
        if not positional:
            continue
        self_name = positional[0].arg
        stack: list[ast.AST] = list(method.body)
        while stack:
            node = stack.pop()
            if (
                isinstance(node, ast.Name)
                and node.id == self_name
                and isinstance(node.ctx, ast.Load)
            ):
                parent = index.parents.get(node)
                if isinstance(parent, ast.Attribute) and parent.value is node:
                    if not _safe_method_attr(parent):
                        memo[cls] = False
                        return False
                elif _is_super_init_arg(
                    node, index.parents, arg_index=1, super_unshadowed=super_unshadowed
                ):
                    pass
                else:
                    memo[cls] = False
                    return False
            stack.extend(ast.iter_child_nodes(node))

    for name_node in index.load_names.get(cls.name, ()):
        if _is_super_init_arg(
            name_node, index.parents, arg_index=0, super_unshadowed=super_unshadowed
        ):
            continue
        if not _is_direct_call(name_node, index.parents):
            memo[cls] = False
            return False
        call = index.parents[name_node]
        assert isinstance(call, ast.Call)
        call_parent = index.parents.get(call)
        if isinstance(call_parent, ast.Expr):
            continue
        bound_var: str | None = None
        if (
            isinstance(call_parent, ast.Assign)
            and len(call_parent.targets) == 1
            and isinstance(call_parent.targets[0], ast.Name)
        ):
            bound_var = call_parent.targets[0].id
        elif isinstance(call_parent, ast.AnnAssign) and isinstance(call_parent.target, ast.Name):
            bound_var = call_parent.target.id
        if bound_var is None:
            memo[cls] = False
            return False
        for var_use in index.load_names.get(bound_var, ()):
            var_parent = index.parents.get(var_use)
            if not (isinstance(var_parent, ast.Attribute) and var_parent.value is var_use):
                memo[cls] = False
                return False
            if not _safe_method_attr(var_parent):
                memo[cls] = False
                return False

    memo[cls] = True
    return True


def _function_owner_isolated(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    index: _ModuleAstIndex,
    *,
    object_unshadowed: bool,
    super_unshadowed: bool,
    memo: dict[ast.AST, bool],
) -> bool:
    if fn in memo:
        return memo[fn]
    if fn.decorator_list:
        memo[fn] = False
        return False
    is_async = isinstance(fn, ast.AsyncFunctionDef)
    is_generator = _function_contains_yield(fn)
    enclosing = _enclosing_scope_owner(fn, index.parents)
    if isinstance(enclosing, ast.ClassDef):
        if not _class_owner_isolated(
            enclosing,
            index,
            object_unshadowed=object_unshadowed,
            super_unshadowed=super_unshadowed,
            memo=memo,
        ):
            memo[fn] = False
            return False
        for attr_node in index.attributes.get(fn.name, ()):
            if not _is_direct_call(attr_node, index.parents):
                memo[fn] = False
                return False
            call = index.parents[attr_node]
            assert isinstance(call, ast.Call)
            if not _non_escaping_call_result(
                call, index.parents, is_async=is_async, is_generator=is_generator
            ):
                memo[fn] = False
                return False
        for name_node in index.load_names.get(fn.name, ()):
            if not _is_direct_call(name_node, index.parents):
                memo[fn] = False
                return False
            call = index.parents[name_node]
            assert isinstance(call, ast.Call)
            if not _non_escaping_call_result(
                call, index.parents, is_async=is_async, is_generator=is_generator
            ):
                memo[fn] = False
                return False
        memo[fn] = True
        return True
    if isinstance(enclosing, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if not _function_owner_isolated(
            enclosing,
            index,
            object_unshadowed=object_unshadowed,
            super_unshadowed=super_unshadowed,
            memo=memo,
        ):
            memo[fn] = False
            return False
    for name_node in index.load_names.get(fn.name, ()):
        if not _is_direct_call(name_node, index.parents):
            memo[fn] = False
            return False
        call = index.parents[name_node]
        assert isinstance(call, ast.Call)
        if not _non_escaping_call_result(
            call, index.parents, is_async=is_async, is_generator=is_generator
        ):
            memo[fn] = False
            return False
    memo[fn] = True
    return True


def _module_docstring_isolated(
    index: _ModuleAstIndex,
    *,
    object_unshadowed: bool,
    super_unshadowed: bool,
    memo: dict[ast.AST, bool],
) -> bool:
    for node in index.nodes:
        if isinstance(node, ast.Lambda):
            return False
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not _function_owner_isolated(
                node,
                index,
                object_unshadowed=object_unshadowed,
                super_unshadowed=super_unshadowed,
                memo=memo,
            ):
                return False
        elif isinstance(node, ast.ClassDef):
            if not _class_owner_isolated(
                node,
                index,
                object_unshadowed=object_unshadowed,
                super_unshadowed=super_unshadowed,
                memo=memo,
            ):
                return False
    return True


def _local_help_text(
    index: _ModuleAstIndex,
    check_runtime: Callable[[], None],
    stdlib_check: Callable[[str, Callable[[], None]], bool] | None,
) -> list[ast.Constant]:
    """Identify literal help arguments on a local, non-escaping stdlib parser."""
    if (
        "argparse" not in index.all_import_bindings
        or "argparse" in index.rebound_names
        or index.has_dynamic_import_module
        or (stdlib_check is not None and not stdlib_check("argparse", check_runtime))
    ):
        return []
    imports = [
        node
        for node in index.nodes
        if isinstance(node, ast.alias)
        and (node.name.split(".", 1)[0] == "argparse" or node.asname == "argparse")
    ]
    if len(imports) != 1 or imports[0].name != "argparse" or imports[0].asname:
        return []
    statement = index.parents[imports[0]]
    if not isinstance(statement, ast.Import) or not isinstance(
        index.parents[statement], ast.Module
    ):
        return []
    constructors = []
    for ref in index.load_names.get("argparse", ()):
        check_runtime()
        attr = index.parents[ref]
        if not isinstance(attr, ast.Attribute) or not isinstance(attr.ctx, ast.Load):
            return []
        if attr.attr == "ArgumentParser" and _is_direct_call(attr, index.parents):
            constructors.append(index.parents[attr])
        elif attr.attr != "Namespace":
            return []
    if len(constructors) != 1:
        return []
    call = constructors[0]
    assignment = index.parents[call]
    if not (
        isinstance(call, ast.Call)
        and not call.args
        and all(
            kw.arg in {"description", "prog"} and isinstance(kw.value, ast.Constant)
            for kw in call.keywords
        )
        and isinstance(assignment, ast.Assign)
        and len(assignment.targets) == 1
        and isinstance(assignment.targets[0], ast.Name)
        and isinstance(fn := index.parents[assignment], ast.FunctionDef)
        and isinstance(index.parents[fn], ast.Module)
        and not fn.decorator_list
    ):
        return []
    target = assignment.targets[0]
    if target.id in index.all_import_bindings:
        return []
    # Limit all uses to direct statements in this scope. Retaining the parser
    # or even a returned Action could expose the text to a shell later.
    statements = set(fn.body)
    texts = []
    for offset, node in enumerate(index.nodes):
        if offset % 256 == 0:
            check_runtime()
        if isinstance(node, (ast.Global, ast.Nonlocal)) and target.id in node.names:
            return []
        if (
            isinstance(node, ast.Attribute)
            and node.attr in {"ArgumentParser", "add_argument", "parse_args", "error"}
            and not isinstance(node.ctx, ast.Load)
        ):
            return []
        if not isinstance(node, ast.Name) or node.id != target.id or node is target:
            continue
        attr = index.parents[node]
        if not isinstance(attr, ast.Attribute) or not _is_direct_call(attr, index.parents):
            return []
        use = index.parents[attr]
        assert isinstance(use, ast.Call)
        parent = index.parents[use]
        if parent not in statements or node.lineno <= assignment.lineno:
            return []
        if (
            attr.attr == "parse_args"
            and not use.keywords
            and isinstance(parent, (ast.Assign, ast.Expr))
        ):
            continue
        if attr.attr != "add_argument" or not isinstance(parent, ast.Expr):
            return []
        if any(not isinstance(arg, ast.Constant) for arg in use.args):
            return []
        for option in use.keywords:
            value = option.value
            if (
                option.arg == "type"
                and isinstance(value, ast.Name)
                and value.id in {"int", "str", "float"}
                and value.id not in index.rebound_names | index.all_import_bindings
            ):
                continue
            if option.arg == "default" and isinstance(value, ast.List) and not value.elts:
                continue
            if not isinstance(value, ast.Constant) or option.arg is None:
                return []
            if option.arg == "action" and value.value not in {
                "store_true",
                "store_false",
                "store",
                "append",
                "count",
                "store_const",
            }:
                return []
            if option.arg == "help" and type(value.value) is str and "`" in value.value:
                texts.append(value)
    return texts


def python_nonvalue_string_spans(
    content: str,
    check_runtime: Callable[[], None],
    *,
    stdlib_check: Callable[[str, Callable[[], None]], bool] | None = None,
    docstring_import_check: Callable[[Callable[[], None]], bool] | None = None,
) -> PythonLiteralSpans | None:
    """Bound discarded strings, isolated docstrings and literal CLI help text.

    Genuinely discarded bare-string statements (not at ``body[0]`` of a module,
    function, or class) are dropped by the Python compiler and are never stored
    in ``__doc__`` or ``co_consts``. Retrievable docstrings qualify only when
    neither this module nor any bundle importer can introspect, escape, or read
    them.
    """
    if len(content) > MAX_PYTHON_AST_SOURCE_CHARS:
        return None
    if _LONE_CARRIAGE_RETURN_RE.search(content) is not None or (
        content.startswith("#!") and _PYTHON_SHEBANG_RE.match(content) is None
    ):
        return None
    check_runtime()
    with _PYTHON_OWNERSHIP_PARSE_LOCK, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            parsed = parse_python_source(content, "<nonvalue-strings>")
        except UnicodeEncodeError:
            return None
    if parsed.tree is None:
        return None
    check_runtime()
    index = _index_python_module(parsed.tree, check_runtime)
    if index is None:
        return None

    docstring_expr_owners: dict[ast.Expr, ast.AST] = {}
    for node in index.nodes:
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and type(node.body[0].value.value) is str
            ):
                docstring_expr_owners[node.body[0]] = node

    discarded: list[ast.Constant] = []
    docstrings: list[tuple[ast.AST, ast.Constant]] = []
    for node in index.nodes:
        if (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and type(node.value.value) is str
        ):
            owner = docstring_expr_owners.get(node)
            if owner is None:
                discarded.append(node.value)
            else:
                docstrings.append((owner, node.value))

    proven: list[ast.Constant] = list(discarded)
    help_text = _local_help_text(index, check_runtime, stdlib_check)
    if (docstrings or help_text) and _module_has_no_docstring_readback(
        index, check_runtime, stdlib_check=stdlib_check
    ):
        if docstring_import_check is None or docstring_import_check(check_runtime):
            proven.extend(help_text)
            object_unshadowed = (
                "object" not in index.rebound_names and "object" not in index.all_import_bindings
            )
            super_unshadowed = (
                "super" not in index.rebound_names and "super" not in index.all_import_bindings
            )
            owner_memo: dict[ast.AST, bool] = {}
            module_ok: bool | None = None
            for owner, const_node in docstrings:
                check_runtime()
                if isinstance(owner, ast.Module):
                    if module_ok is None:
                        module_ok = _module_docstring_isolated(
                            index,
                            object_unshadowed=object_unshadowed,
                            super_unshadowed=super_unshadowed,
                            memo=owner_memo,
                        )
                    if module_ok:
                        proven.append(const_node)
                elif isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if _function_owner_isolated(
                        owner,
                        index,
                        object_unshadowed=object_unshadowed,
                        super_unshadowed=super_unshadowed,
                        memo=owner_memo,
                    ):
                        proven.append(const_node)
                elif isinstance(owner, ast.ClassDef):
                    if _class_owner_isolated(
                        owner,
                        index,
                        object_unshadowed=object_unshadowed,
                        super_unshadowed=super_unshadowed,
                        memo=owner_memo,
                    ):
                        proven.append(const_node)

    if not proven:
        return (), ()

    spans: list[tuple[int, int]] = []
    for const_node in proven:
        lineno = const_node.lineno
        end_lineno = const_node.end_lineno
        if end_lineno is None:
            continue
        start_col = parsed.character_column(lineno, const_node.col_offset)
        end_col = parsed.character_column(end_lineno, const_node.end_col_offset)
        if start_col is None or end_col is None:
            continue
        start = parsed.line_character_starts[lineno - 1] + start_col
        end = parsed.line_character_starts[end_lineno - 1] + end_col
        if 0 <= start < end <= len(content):
            spans.append((start, end))

    spans.sort()
    if any(spans[i][1] > spans[i + 1][0] for i in range(len(spans) - 1)):
        return None
    return tuple(start for start, _ in spans), tuple(end for _, end in spans)
