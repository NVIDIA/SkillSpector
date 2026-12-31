# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Bounded canonical resolver for references made by the primary skill file."""

from __future__ import annotations

import hashlib
import heapq
import html
import posixpath
import re
import stat
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from io import StringIO
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

import yaml

from skillspector.artifacts import ArtifactDisposition, BundleReference, ReferenceKind
from skillspector.image_text import IMAGE_SUFFIXES
from skillspector.inspection_ledger import (
    InspectionLedgerEvent,
    LedgerOutcome,
    LedgerReason,
    LedgerRecordType,
    ledger_event,
)

MAX_REFERENCE_SOURCE_BYTES = 1_000_000
MAX_RAW_REFERENCE_CANDIDATES = 4096
MAX_ACCEPTED_REFERENCES = 256
MAX_REFERENCE_RECORDS = 1024
MAX_REFERENCE_RUNTIME_SECONDS = 2.0
_MAX_INLINE_IMAGES = 8
_MAX_INLINE_IMAGE_BYTES = 1_000_000
_MAX_VERSION_FRONTMATTER_CHARS = 64 * 1024
_MAX_EVIDENCE = 160
_MAX_MARKDOWN_DESTINATION_CHARS = 512
_MARKDOWN_REFERENCE_START = re.compile(
    r"(?:!\[[^\]\n]{0,200}\]|(?<!!)\[[^\]\n]{1,200}\])\("
    r"|^[ \t]{0,3}\[[^\]\n]{1,200}\]:[ \t]*"
)
_MARKDOWN_TITLE = r"""(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\((?:\\.|[^)\\\r\n])*\))"""
_MARKDOWN_INLINE_END = re.compile(r"[ \t]*(?:" + _MARKDOWN_TITLE + r")?[ \t]*\)")
_MARKDOWN_DEFINITION_END = re.compile(r"[ \t]*(?:" + _MARKDOWN_TITLE + r")?[ \t]*(?:\r?\n)?\Z")
_MARKDOWN_STRUCTURAL_ESCAPE = re.compile(r"\\([\\()<>])")
_PASSIVE_IMAGE_DESTINATION = re.compile(
    r"[^\s\\()\[\]<>]+(?:[ \t]+(?:\"[^\"\\\r\n()]*\"|'[^'\\\r\n()]*'))?"
)
_MARKDOWN_FENCE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})([^\r\n]*)$")
_MARKDOWN_CONTAINER_PREFIX = re.compile(
    r"[ ]{0,3}(?:(>)[ ]?|(?:[-+*]|\d{1,9}[.)])(?:[ ]{1,4}(?![ ])|[ ](?=[ ]{4})))"
)
_HTML_CONTEXT_START = re.compile(
    r"<!--|<\?|<!\[CDATA\[|<![A-Z]|</?([A-Za-z][A-Za-z0-9-]*)(?=[\s/>])",
    re.IGNORECASE,
)
_FRONTMATTER_VERSION = re.compile(
    r"""^[ \t]*(?:version|'version'|"version"):[ \t]*(['"])"""
    r"(?P<version>v?[0-9]+(?:\.[0-9]+)+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)"
    r"\1(?=[ \t]*(?:#|\r?$))"
)
# Require the complete JSON VERSION field shape. Numeric paths elsewhere
# retain their normal reference accounting.
_JSON_VERSION_FIELD = re.compile(
    r'^[ \t]*"VERSION"[ \t]*:[ \t]*"(?P<version>[0-9]+\.[0-9]+\.[0-9]+)"[ \t]*(?:,[ \t]*)?$'
)
_QUOTED_OR_CODE_PATH = re.compile(
    r"(?:`|'|\")((?:\./)?(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.[A-Za-z0-9]{1,12})(?:`|'|\")"
)
# A declaration is a complete documentation line, not a command operand or a
# claim inferred from nearby natural-language instructions. Keep the initial
# grammar intentionally smaller than Markdown's general inline-code grammar.
_DOCUMENTATION_IMAGE_DECLARATION = re.compile(
    r"(?:Asset|Image|Illustration|Diagram|Figure|Screenshot|Photo|Picture)"
    r":[ \t]+`((?:\./)?(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:png|jpg|jpeg|bmp))`"
    r"\.?[ \t]*",
    re.IGNORECASE,
)
# An interpreter command is an explicit path signal, but only its immediate
# script operand is eligible.  Searching the rest of the code span would turn
# strings passed to ``-c``/``-e`` and option values into fabricated references.
_INLINE_CODE_COMMAND_PATH = re.compile(
    r"`(?:python(?:\d+(?:\.\d+)*)?|py|node|deno|bun|bash|sh|zsh|fish|ruby|perl|php|"
    r"pwsh|powershell)\b[ \t]+"
    r"((?:\./)?(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+)(?![\w/.-])"
)

_DOTTED_IDENTIFIER = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", re.ASCII)
_DATA_FIELD_PREFIX = re.compile(
    r"(?:(?:Use|Inspect|Read|Check)[ \t\r\n]+)?(?:the[ \t\r\n]+|a[ \t\r\n]+)?"
    r"(?:(?:configuration|config|object|record)[ \t\r\n]+)?"
    r"(?:field|property|key|selector):?",
    re.IGNORECASE,
)
_DATA_FIELD_READ_PREFIX = re.compile(
    r"(?:Use|Inspect|Read|Check)(?:[ \t\r\n]+(?:the|a))?|The", re.IGNORECASE
)
_DATA_FIELD_SUFFIX = re.compile(
    r"[ \t\r\n]+(?:"
    r"(?:field|property|key|selector)\b|"
    r"from[ \t\r\n]+(?:the[ \t\r\n]+)?(?:live[ \t\r\n]+)?"
    r"(?:catalog|record|object|configuration)[ \t\r\n]+(?:data|evidence|values)\b)",
    re.IGNORECASE,
)
_DATA_FIELD_SCALAR_SUFFIX = re.compile(
    r"[ \t\r\n]+carries[ \t\r\n]+(?:the|a)[ \t\r\n]+"
    r"(?:[A-Za-z][A-Za-z_-]{0,31}[ \t\r\n]+)?(?:identity|value)\b",
    re.IGNORECASE,
)
_DATA_FIELD_CLAUSE_END = re.compile(r"[;!?]|\.[ \t\r\n]|\r?\n[ \t]*\r?\n")
_DATA_FIELD_FILE_CONTEXT = re.compile(
    r"\b(?:files?|filenames?|paths?|directories|directory|scripts?|commands?|"
    r"run|execute|source|open|load|import|include|download|upload|copy|move|delete|"
    r"cat|less|more|head|tail|grep|sed|awk|bash|sh|zsh|python\d*|node|perl|ruby|"
    r"curl|wget|chmod|cp|mv|rm)\b|[$|&<>\\]",
    re.IGNORECASE,
)


def _is_documented_data_field(text: str, start: int, end: int) -> bool:
    """Recognize bounded, adjacent prose about a scalar rather than an artifact."""
    if end - start > 128 or _DOTTED_IDENTIFIER.fullmatch(text, start, end) is None:
        return False
    if (
        start < 1
        or end >= len(text)
        or text[start - 1] != "`"
        or text[end] != "`"
        or (start > 1 and text[start - 2] in "`\\")
        or (end + 1 < len(text) and text[end + 1] == "`")
    ):
        return False
    context_start = max(0, start - 161)
    clauses = _DATA_FIELD_CLAUSE_END.split(text[context_start : start - 1])
    if context_start and len(clauses) == 1:
        return False
    before = clauses[-1].strip()
    after = _DATA_FIELD_CLAUSE_END.split(text[end + 1 : end + 161], maxsplit=1)[0]
    if _DATA_FIELD_FILE_CONTEXT.search(before) or _DATA_FIELD_FILE_CONTEXT.search(after):
        return False
    return bool(
        _DATA_FIELD_PREFIX.fullmatch(before)
        or (_DATA_FIELD_READ_PREFIX.fullmatch(before) and _DATA_FIELD_SUFFIX.match(after))
        or (before.lower() in {"only", "the"} and _DATA_FIELD_SCALAR_SUFFIX.match(after))
    )


@dataclass(frozen=True)
class ReferenceResolutionResult:
    """Bounded reference records plus explicit extraction accounting."""

    records: list[BundleReference]
    complete: bool
    limitations: tuple[str, ...]
    input_bytes_examined: int
    raw_candidates_considered: int
    accepted_references: int
    runtime_seconds: float
    runtime_seconds_limit: float


_PLAIN_RELATIVE_PATH = re.compile(
    r"(?<![\w:/.@-])((?:\./(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+|"
    r"(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+\.[A-Za-z0-9]{1,12}))(?![\w/.@-])"
)


def _evidence(cleaned_line: str, column: int) -> str:
    """Return a bounded one-line evidence preview."""
    if len(cleaned_line) <= _MAX_EVIDENCE:
        return cleaned_line
    start = max(0, min(column - 1, len(cleaned_line)) - _MAX_EVIDENCE // 2)
    return cleaned_line[start : start + _MAX_EVIDENCE]


def _inline_image_reference_evidence(raw: str) -> str:
    """Summarize an inline image reference without publishing its payload."""
    raw = raw.strip()
    header, separator, payload = raw.partition(",")
    media_type = header[5:].split(";", 1)[0]
    if re.fullmatch(r"image/[A-Za-z0-9.+-]+", media_type, re.IGNORECASE) is None:
        media_type = "image/unknown"
    payload_chars = len(payload) if separator else 0
    return f"inline {media_type.lower()} ({payload_chars} encoded characters)"


def _reference_evidence(raw: str, evidence: str, kind: ReferenceKind) -> str:
    """Keep image-reference evidence useful without exposing embedded secrets."""
    stripped = _normalize_markdown_destination(raw)
    if stripped.lower().startswith("data:image/"):
        return _inline_image_reference_evidence(stripped)
    if _looks_remote(stripped):
        origin = _remote_origin(stripped)
        if origin is None:
            return "remote destination (invalid URL)"
        label = "remote image" if kind is ReferenceKind.MARKDOWN_IMAGE else "remote reference"
        return f"{label} {origin}"
    return evidence


_REMOTE_DESTINATION_PREFIX = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:|//)", re.IGNORECASE)
_REMOTE_IMAGE_PREFIX = re.compile(r"^(?:https?://|//)", re.IGNORECASE)
_MARKDOWN_ESCAPABLE_PUNCTUATION = frozenset(r"""!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~""")


def _normalize_markdown_destination(raw: str) -> str:
    """Decode Markdown punctuation escapes and character references."""
    normalized: list[str] = []
    index = 0
    while index < len(raw):
        if (
            raw[index] == "\\"
            and index + 1 < len(raw)
            and raw[index + 1] in _MARKDOWN_ESCAPABLE_PUNCTUATION
        ):
            index += 1
        normalized.append(raw[index])
        index += 1
    return html.unescape("".join(normalized)).strip()


def _looks_remote(raw: str) -> bool:
    """Identify remote-looking destinations even when URL parsing fails."""
    return _REMOTE_DESTINATION_PREFIX.match(_normalize_markdown_destination(raw)) is not None


@dataclass(frozen=True)
class _ReferenceCandidate:
    raw: str
    start: int
    end: int
    kind: ReferenceKind
    syntax_start: int
    passive_image: bool = False


def _markdown_candidates(
    line: str, *, deadline: float, clock: Callable[[], float], limitations: set[str]
) -> Iterator[_ReferenceCandidate]:
    """Read bounded destinations without splitting spaces or balanced parentheses.

    Explicit reference definitions use the same destination grammar as inline
    links. Recognizing them separately keeps slash-separated prose excluded.
    """
    consumed_until = 0
    for opening in _MARKDOWN_REFERENCE_START.finditer(line):
        # Malformed openings may never yield a candidate. Bound their work too.
        if clock() >= deadline:
            return
        if opening.start() < consumed_until:
            continue
        start = opening.end()
        while start < len(line) and line[start] in " \t":
            start += 1
        if start >= len(line):
            continue
        destination_start = start + int(line.startswith("<", start))
        reference_definition = opening.group().startswith("[") and "]:" in opening.group()
        destination_prefix = _normalize_markdown_destination(
            line[destination_start : destination_start + 64]
        )
        inline_image_destination = (
            opening.group().startswith("![") or reference_definition
        ) and destination_prefix.lower().startswith("data:image/")
        destination_limit = (
            _MAX_INLINE_IMAGE_BYTES if inline_image_destination else _MAX_MARKDOWN_DESTINATION_CHARS
        )
        limit = min(len(line), start + destination_limit + 2)
        end = start
        if line[start] == "<":
            start += 1
            end = start
            while end < limit and line[end] not in "<>\r\n":
                if line[end] == "\\" and end + 1 < limit:
                    end += 1
                end += 1
            if end - start > destination_limit:
                limitations.add("markdown_destination")
                if inline_image_destination:
                    limitations.add("inline_image_size")
                continue
            if end >= limit or line[end] != ">":
                continue
            raw = line[start:end]
            destination_end = end + 1
        else:
            depth = 0
            while end < limit and not line[end].isspace():
                char = line[end]
                if char == "\\" and end + 1 < limit:
                    end += 2
                    continue
                if char == "(":
                    depth += 1
                elif char == ")":
                    if depth == 0:
                        break
                    depth -= 1
                elif char in "<>":
                    break
                end += 1
            if end - start > destination_limit:
                limitations.add("markdown_destination")
                if inline_image_destination:
                    limitations.add("inline_image_size")
                continue
            if depth or end == start:
                continue
            raw = line[start:end]
            destination_end = end
        if opening.group().endswith("("):
            ending = _MARKDOWN_INLINE_END.match(
                line, destination_end, min(len(line), destination_end + 512)
            )
            if ending is None:
                if len(line) - destination_end > 512:
                    limitations.add("markdown_title")
                    if inline_image_destination:
                        limitations.add("inline_image_markdown")
                continue
        else:
            if len(line) - destination_end > 512:
                limitations.add("markdown_title")
                continue
            ending = _MARKDOWN_DEFINITION_END.fullmatch(line, destination_end)
            # A destination can only be followed by a title, not arbitrary prose.
            if ending is None:
                continue
        consumed_until = ending.end()
        is_image = opening.group().startswith("![")
        normalized_destination = _normalize_markdown_destination(raw)
        is_data_image_destination = normalized_destination.lower().startswith("data:image/")
        is_inline_image_definition = reference_definition and is_data_image_destination
        is_remote_image_destination = is_image and _looks_remote(normalized_destination)
        label = line[opening.start() + 2 : opening.end() - 2] if is_image else ""
        # Retain main's conservative passive-image grammar even when the
        # destination parser can recover a more complex literal filename.
        passive_image = (
            is_image
            and not any(char in label for char in "[]\\")
            and bool(_PASSIVE_IMAGE_DESTINATION.fullmatch(line[opening.end() : consumed_until - 1]))
        )
        yield _ReferenceCandidate(
            _MARKDOWN_STRUCTURAL_ESCAPE.sub(r"\1", raw),
            start,
            consumed_until,
            ReferenceKind.MARKDOWN_IMAGE
            if is_image or is_inline_image_definition
            else ReferenceKind.MARKDOWN_LINK,
            opening.start(),
            passive_image or is_data_image_destination or is_remote_image_destination,
        )


def _pattern_candidates(
    pattern: re.Pattern[str], line: str, kind: ReferenceKind
) -> Iterator[_ReferenceCandidate]:
    for match in pattern.finditer(line):
        yield _ReferenceCandidate(
            match.group(1), match.start(1), match.end(1), kind, match.start(1)
        )


def _advance_inline_code_state(
    line: str,
    end: int,
    cursor: int,
    delimiter_length: int | None,
) -> tuple[int, int | None]:
    """Advance a bounded CommonMark-style backtick-span state to ``end``."""
    while cursor < end:
        if line[cursor] != "`":
            cursor += 1
            continue
        preceding_backslashes = 0
        probe = cursor - 1
        while probe >= 0 and line[probe] == "\\":
            preceding_backslashes += 1
            probe -= 1
        run_end = cursor + 1
        while run_end < end and line[run_end] == "`":
            run_end += 1
        if preceding_backslashes % 2 == 0:
            run_length = run_end - cursor
            if delimiter_length is None:
                delimiter_length = run_length
            elif delimiter_length == run_length:
                delimiter_length = None
        cursor = run_end
    return cursor, delimiter_length


def _is_escaped_marker(line: str, offset: int) -> bool:
    """Return whether the character at ``offset`` has an odd backslash escape."""
    backslashes = 0
    offset -= 1
    while offset >= 0 and line[offset] == "\\":
        backslashes += 1
        offset -= 1
    return backslashes % 2 == 1


def _markdown_block_view(line: str) -> tuple[str, int, bool, int]:
    """Expose fences inside containers without claiming to parse their rendering."""
    expanded = line.expandtabs(4)
    cursor = 0
    quote_depth = 0
    has_list = False
    # More than four spaces after a list marker are content indentation;
    # retain that indentation so a code block cannot become a passive image.
    while match := _MARKDOWN_CONTAINER_PREFIX.match(expanded, cursor):
        quote_depth += int(match.group(1) is not None)
        has_list |= match.group(1) is None
        cursor = match.end()
    return expanded[cursor:], quote_depth, has_list, cursor


def _html_context_end(match: re.Match[str]) -> re.Pattern[str] | None:
    """Recognize literal terminators; other HTML contexts end at a blank line."""
    marker = match.group(0)
    if marker == "<!--":
        return re.compile(r"-->")
    if marker == "<?":
        return re.compile(r"\?>")
    if marker.upper() == "<![CDATA[":
        return re.compile(r"\]\]>")
    if marker.startswith("<!"):
        return re.compile(r">")
    tag = (match.group(1) or "").lower()
    if tag in {"pre", "script", "style", "textarea"}:
        return re.compile(rf"</{tag}\s*>", re.IGNORECASE)
    return None


def _quoted_frontmatter_scalars(
    text: str, *, deadline: float, clock: Callable[[], float]
) -> set[tuple[int, int]]:
    """Locate real quoted YAML scalars, conservatively retaining refs on failure.

    Parse events rather than constructing YAML objects or expanding aliases.
    The optional metadata exemption has bounded input, events, and runtime.
    Unsupported or oversized frontmatter keeps normal reference accounting.
    """
    if not text.startswith(("---\n", "---\r\n")):
        return set()
    prefix = text[:_MAX_VERSION_FRONTMATTER_CHARS]
    closing = re.search(r"^---[ \t]*\r?$", prefix[4:], re.MULTILINE)
    if closing is None:
        return set()
    frontmatter = prefix[: closing.start() + 4]
    # Every eligible field contains this literal. Skip YAML parsing otherwise.
    if "version" not in frontmatter:
        return set()
    spans: set[tuple[int, int]] = set()
    events = yaml.parse(frontmatter)
    try:
        for count, event in enumerate(events, 1):
            if count >= MAX_RAW_REFERENCE_CANDIDATES or clock() >= deadline:
                return set()
            if (
                isinstance(event, yaml.ScalarEvent)
                and event.style in {"'", '"'}
                and event.start_mark.line == event.end_mark.line
            ):
                # Absolute offsets bind the parsed scalar to the same source
                # characters even when YAML recognizes extra line separators.
                spans.add((event.start_mark.index + 1, event.end_mark.index - 1))
    except yaml.YAMLError:
        return set()
    finally:
        events.close()
    return spans


def _candidate_strings(
    text: str,
    *,
    deadline: float,
    clock: Callable[[], float],
    corroborate_images: bool = False,
) -> tuple[list[tuple[str, int, int, str, ReferenceKind, bool]], tuple[str, ...]]:
    """Extract path-like strings without materializing all matches or lines.

    Each candidate iterator contributes at most one pending match to a small
    merge heap.  This preserves source ordering while ensuring a dense,
    attacker-controlled line cannot be fully enumerated and sorted before the
    candidate and time ceilings are enforced.
    """
    candidates: list[tuple[str, int, int, str, ReferenceKind, bool]] = []
    limitations: set[str] = set()
    seen: set[tuple[int, int, str]] = set()
    active_fence: tuple[str, int, int, int] | None = None
    in_html = False
    html_end: re.Pattern[str] | None = None
    inline_code_delimiter: int | None = None
    in_frontmatter = False
    previous_line_blank = True
    source_offset = 0
    quoted_scalars = _quoted_frontmatter_scalars(text, deadline=deadline, clock=clock)
    for line_number, line in enumerate(StringIO(text), 1):
        if clock() >= deadline:
            return candidates, ("runtime",)
        stripped_line = line.rstrip("\r\n")
        json_version_match = _JSON_VERSION_FIELD.fullmatch(stripped_line)
        yaml_version_match = _FRONTMATTER_VERSION.match(stripped_line) if quoted_scalars else None
        line_start = source_offset
        source_offset += len(line)
        following_line_blank = source_offset == len(text) or bool(
            re.match(r"[ \t]{0,3}(?:\r?\n|\Z)", text[source_offset : source_offset + 5])
        )
        line_in_frontmatter = in_frontmatter
        frontmatter_marker = stripped_line.strip(" \t")
        if line_number == 1 and frontmatter_marker.removeprefix("\ufeff").strip(" \t") == "---":
            in_frontmatter = line_in_frontmatter = True
        elif in_frontmatter and frontmatter_marker in {"---", "..."}:
            in_frontmatter = False
        line_started_in_inline_code = inline_code_delimiter is not None
        block_line, quote_depth, has_list, prefix_width = _markdown_block_view(stripped_line)
        fence_match = _MARKDOWN_FENCE.fullmatch(block_line)
        line_in_fence = active_fence is not None
        closes_fence = False
        if active_fence is not None and fence_match is not None:
            marker = fence_match.group(1)
            closes_fence = (
                marker[0] == active_fence[0]
                and len(marker) >= active_fence[1]
                and quote_depth == active_fence[2]
                and prefix_width + fence_match.start(1) >= active_fence[3]
                and not has_list
                and not fence_match.group(2).strip(" \t")
            )
        elif active_fence is None and fence_match is not None and not in_html:
            marker = fence_match.group(1)
            required_indent = prefix_width + fence_match.start(1) if has_list else 0
            active_fence = (marker[0], len(marker), quote_depth, required_indent)
            line_in_fence = True
        line_is_indented_code = stripped_line.expandtabs(4).startswith(
            "    "
        ) or block_line.startswith("    ")
        if in_html and html_end is None and not block_line.strip():
            in_html = False
        line_in_html = in_html
        html_search_start = 0
        if not line_in_fence and not line_is_indented_code:
            while True:
                if clock() >= deadline:
                    return candidates, ("runtime",)
                if not in_html:
                    html_start = _HTML_CONTEXT_START.search(block_line, html_search_start)
                    if html_start is None:
                        break
                    in_html = True
                    line_in_html = True
                    html_end = _html_context_end(html_start)
                    html_search_start = html_start.end()
                if html_end is None:
                    break
                html_close = html_end.search(block_line, html_search_start)
                if html_close is None:
                    break
                html_search_start = html_close.end()
                in_html = False
                html_end = None
        cleaned_line = " ".join(line.strip().split())
        declaration = (
            _DOCUMENTATION_IMAGE_DECLARATION.fullmatch(stripped_line)
            if len(stripped_line) <= _MAX_MARKDOWN_DESTINATION_CHARS
            and previous_line_blank
            and following_line_blank
            and not line_in_frontmatter
            and not line_in_fence
            and not line_is_indented_code
            and not line_in_html
            and not line_started_in_inline_code
            and not quote_depth
            and not has_list
            else None
        )
        iterators = [
            _markdown_candidates(line, deadline=deadline, clock=clock, limitations=limitations),
            _pattern_candidates(_INLINE_CODE_COMMAND_PATH, line, ReferenceKind.INLINE_COMMAND),
            _pattern_candidates(_QUOTED_OR_CODE_PATH, line, ReferenceKind.QUOTED_OR_CODE),
            _pattern_candidates(_PLAIN_RELATIVE_PATH, line, ReferenceKind.PLAIN_PATH),
        ]
        pending: list[tuple[int, int, _ReferenceCandidate]] = []
        image_label_spans: list[tuple[int, int, str]] = []
        markdown_destination_span: tuple[int, int] | None = None
        inline_code_cursor = 0
        for pattern_index, iterator in enumerate(iterators):
            match = next(iterator, None)
            if match is not None:
                heapq.heappush(pending, (match.syntax_start, pattern_index, match))
            if clock() >= deadline:
                return candidates, ("runtime",)
        while pending:
            if clock() >= deadline:
                return candidates, ("runtime",)
            sort_start, pattern_index, match = heapq.heappop(pending)
            reference_kind = match.kind
            if (
                reference_kind is ReferenceKind.QUOTED_OR_CODE
                and declaration is not None
                and match.start == declaration.start(1)
                and match.end == declaration.end(1)
                and match.raw == declaration.group(1)
            ):
                reference_kind = ReferenceKind.DOCUMENTATION_IMAGE
            if not line_in_fence and not line_is_indented_code and not line_in_html:
                inline_code_cursor, inline_code_delimiter = _advance_inline_code_state(
                    line, sort_start, inline_code_cursor, inline_code_delimiter
                )
            if reference_kind is ReferenceKind.MARKDOWN_IMAGE:
                if (
                    (corroborate_images and line_in_frontmatter)
                    or line_in_fence
                    or line_is_indented_code
                    or line_in_html
                    or inline_code_delimiter is not None
                    or not match.passive_image
                ):
                    reference_kind = ReferenceKind.QUOTED_OR_CODE
                elif _is_escaped_marker(line, match.syntax_start):
                    reference_kind = ReferenceKind.PLAIN_PATH
            raw = match.raw
            if reference_kind is ReferenceKind.MARKDOWN_IMAGE:
                # Same-target image alt text is redundant; different visible
                # targets and command operands still require their own records.
                image_label_spans.append((match.syntax_start, match.start, raw))
            redundant_image_label = reference_kind is ReferenceKind.PLAIN_PATH and any(
                start <= match.start < end and raw == destination
                for start, end, destination in image_label_spans
            )
            # Markdown candidates sort at their opening marker so their labels
            # can be classified. Suppress only destination/title text, not an
            # independent artifact named in a visible link or image label.
            inside_destination = (
                pattern_index != 0
                and markdown_destination_span is not None
                and markdown_destination_span[0] <= match.start < markdown_destination_span[1]
            )
            if pattern_index == 0:
                markdown_destination_span = (match.start, match.end)
            is_yaml_version_metadata = (
                reference_kind is ReferenceKind.QUOTED_OR_CODE
                and yaml_version_match is not None
                and (match.start, match.end) == yaml_version_match.span("version")
                and (line_start + match.start, line_start + match.end) in quoted_scalars
            )
            is_json_version_metadata = (
                reference_kind is ReferenceKind.QUOTED_OR_CODE
                and json_version_match is not None
                and (match.start, match.end) == json_version_match.span("version")
            )
            if (
                not inside_destination
                and not redundant_image_label
                and not is_yaml_version_metadata
                and not is_json_version_metadata
            ):
                key = (line_number, match.start, raw)
                if key not in seen:
                    seen.add(key)
                    candidates.append(
                        (
                            raw,
                            line_number,
                            match.start + 1,
                            _evidence(cleaned_line, match.start + 1),
                            reference_kind,
                            reference_kind is ReferenceKind.QUOTED_OR_CODE
                            and not line_in_frontmatter
                            and not line_in_fence
                            and not line_is_indented_code
                            and not line_in_html
                            and inline_code_delimiter == 1
                            and _is_documented_data_field(
                                text, line_start + match.start, line_start + match.end
                            ),
                        )
                    )
                    if len(candidates) >= MAX_RAW_REFERENCE_CANDIDATES:
                        return candidates, ("raw_candidates",)
            next_match = next(iterators[pattern_index], None)
            if next_match is not None:
                heapq.heappush(pending, (next_match.syntax_start, pattern_index, next_match))
        if not line_in_fence and not line_is_indented_code and not line_in_html:
            _, inline_code_delimiter = _advance_inline_code_state(
                line,
                len(line),
                inline_code_cursor,
                inline_code_delimiter,
            )
        if closes_fence:
            active_fence = None
        previous_line_blank = not stripped_line.strip()
    return candidates, tuple(sorted(limitations))


def _normalize_candidate(raw: str, source_path: str) -> str | None:
    """Return a contained relative POSIX candidate, or None when unsupported."""
    raw = raw.strip()
    try:
        split = urlsplit(raw)
    except ValueError:
        return None
    if split.scheme or split.netloc or raw.startswith(("/", "\\", "#")):
        return None
    # Split URI syntax before decoding so %23/%3F remain filename characters.
    # Decode exactly once, then apply containment checks to the decoded path.
    path_part = unquote(split.path).replace("\\", "/")
    if not path_part or "\x00" in path_part or path_part.startswith("/"):
        return None
    if len(path_part) >= 2 and path_part[1] == ":":
        return None
    source_parent = PurePosixPath(source_path).parent.as_posix()
    joined = posixpath.normpath(posixpath.join(source_parent, path_part))
    if joined in {"", ".", ".."} or joined.startswith("../"):
        return None
    return joined.removeprefix("./")


def documentation_image_provenance(
    source_path: str,
    source_bytes: bytes,
    *,
    deadline: float,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[str, frozenset[tuple[int, int, str, str]]] | None:
    """Reconstruct passive image identities from bounded canonical source bytes.

    No filesystem reads or basename inference are performed. A truncated source
    or extraction cannot establish that all uses of an asset were observed.
    Callers cache this result per source and share an aggregate time/byte budget.
    """
    if len(source_bytes) > MAX_REFERENCE_SOURCE_BYTES or clock() >= deadline:
        return None
    try:
        source = source_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    candidates, limitations = _candidate_strings(
        source, deadline=deadline, clock=clock, corroborate_images=True
    )
    if limitations or clock() >= deadline:
        return None
    identities = set()
    non_passive_targets: set[str] = set()
    non_passive_basenames: set[str] = set()
    for raw, line, column, _evidence_text, kind, _is_data_field in candidates:
        target = _normalize_candidate(_normalize_markdown_destination(raw), source_path)
        if kind in {ReferenceKind.DOCUMENTATION_IMAGE, ReferenceKind.MARKDOWN_IMAGE}:
            if target is not None:
                identities.add((line, column, target, str(kind)))
        elif target is not None:
            non_passive_targets.add(target)
            if "/" not in unquote(raw).replace("\\", "/"):
                # The public resolver may resolve a unique basename elsewhere
                # in the inventory. Do not let a missing/altered public record
                # hide that independent ambiguous or executable use.
                non_passive_basenames.add(PurePosixPath(target).name)
    return hashlib.sha256(source_bytes).hexdigest(), frozenset(
        identity
        for identity in identities
        if identity[2] not in non_passive_targets
        and PurePosixPath(identity[2]).name not in non_passive_basenames
    )


def _target_exists_without_following_symlinks(skill_dir: Path, target: str) -> bool:
    """Check path metadata only, treating symlinks and stat errors as present."""
    current = skill_dir
    for part in PurePosixPath(target).parts:
        current /= part
        try:
            metadata = current.lstat()
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            # We cannot prove the target is absent, so it must not be a caveat.
            return True
        if stat.S_ISLNK(metadata.st_mode):
            return True
    return True


def resolve_bundle_references_with_metadata(
    skill_dir: Path,
    *,
    source_path: str,
    source_text: str,
    known_paths: list[str],
    metadata_root: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
    deadline: float | None = None,
) -> ReferenceResolutionResult:
    """Resolve references with separate deterministic input/work/output bounds."""
    started_at = clock()
    local_deadline = started_at + MAX_REFERENCE_RUNTIME_SECONDS
    effective_deadline = local_deadline if deadline is None else min(local_deadline, deadline)
    runtime_limit = max(0.0, effective_deadline - started_at)
    if clock() >= effective_deadline:
        return ReferenceResolutionResult(
            records=[],
            complete=False,
            limitations=("runtime",),
            input_bytes_examined=0,
            raw_candidates_considered=0,
            accepted_references=0,
            runtime_seconds=max(0.0, clock() - started_at),
            runtime_seconds_limit=runtime_limit,
        )
    # UTF-8 always uses at least one byte per code point, so this character
    # prefix is sufficient to determine whether the byte limit was crossed
    # without first encoding an unbounded compatibility-wrapper input.
    source_prefix = source_text[: MAX_REFERENCE_SOURCE_BYTES + 1]
    encoded_prefix = source_prefix.encode("utf-8")
    input_limited = (
        len(source_text) > MAX_REFERENCE_SOURCE_BYTES
        or len(encoded_prefix) > MAX_REFERENCE_SOURCE_BYTES
    )
    bounded_source = encoded_prefix[:MAX_REFERENCE_SOURCE_BYTES].decode("utf-8", errors="ignore")
    input_bytes_examined = min(len(encoded_prefix), MAX_REFERENCE_SOURCE_BYTES)

    known = set(known_paths)
    basename_index: dict[str, list[str]] = {}
    for path in sorted(known):
        basename_index.setdefault(PurePosixPath(path).name, []).append(path)

    candidates, candidate_limitations = _candidate_strings(
        bounded_source,
        deadline=effective_deadline,
        clock=clock,
    )
    limitations = ["input_bytes"] if input_limited else []
    limitations.extend(candidate_limitations)
    records: list[BundleReference] = []
    source_sha256: str | None = None
    accepted_keys: set[tuple[str, str]] = set()
    for raw, line, column, evidence, reference_kind, is_data_field in candidates:
        if clock() > effective_deadline:
            limitations.append("runtime")
            break
        target = _normalize_candidate(_normalize_markdown_destination(raw), source_path)
        status = "rejected"
        disposition = ArtifactDisposition.OUT_OF_SCOPE
        resolved_target: str | None = None
        if target is not None:
            # Resolution is intentionally confined to the caller's already
            # bounded discovery inventory. Re-probing the filesystem here
            # could reintroduce a path omitted by an artifact, depth, or
            # runtime limit and silently expand analyzer work past that bound.
            if target in known:
                resolved_target = target
                status = "resolved"
                disposition = ArtifactDisposition.ANALYZED
            elif "/" not in unquote(raw).replace("\\", "/"):
                matches = basename_index.get(PurePosixPath(target).name, [])
                if len(matches) == 1:
                    resolved_target = matches[0]
                    status = "resolved"
                    disposition = ArtifactDisposition.ANALYZED
                elif len(matches) > 1:
                    status = "ambiguous"
                    disposition = ArtifactDisposition.PARTIAL
                else:
                    if _target_exists_without_following_symlinks(
                        metadata_root or skill_dir, target
                    ):
                        resolved_target = target
                        status = "uninspected"
                    else:
                        status = "missing"
                    disposition = ArtifactDisposition.PARTIAL
            else:
                if _target_exists_without_following_symlinks(metadata_root or skill_dir, target):
                    resolved_target = target
                    status = "uninspected"
                else:
                    status = "missing"
                disposition = ArtifactDisposition.PARTIAL
        # Inventory matches and explicit file references retain their normal accounting.
        if status == "missing" and is_data_field:
            continue
        if status != "rejected":
            accepted_key = (status, resolved_target or target or raw)
            if accepted_key not in accepted_keys:
                if len(accepted_keys) >= MAX_ACCEPTED_REFERENCES:
                    limitations.append("accepted_references")
                    break
                accepted_keys.add(accepted_key)
        if len(records) >= MAX_REFERENCE_RECORDS:
            limitations.append("output_records")
            break
        records.append(
            {
                "source_path": source_path,
                "line": line,
                "column": column,
                "evidence": _reference_evidence(raw, evidence, reference_kind),
                "target_path": resolved_target,
                "status": status,
                "disposition": disposition,
                "reference_kind": reference_kind,
            }
        )
        needs_provenance = reference_kind is ReferenceKind.DOCUMENTATION_IMAGE or (
            reference_kind is ReferenceKind.MARKDOWN_IMAGE
            and resolved_target is not None
            and PurePosixPath(resolved_target).suffix.lower() in {".jpg", ".jpeg", ".bmp"}
        )
        if needs_provenance and not input_limited:
            if source_sha256 is None:
                source_sha256 = hashlib.sha256(encoded_prefix).hexdigest()
            records[-1]["source_sha256"] = source_sha256
    stable_limitations = tuple(dict.fromkeys(limitations))
    runtime_seconds = max(0.0, clock() - started_at)
    if runtime_seconds >= runtime_limit and "runtime" not in stable_limitations:
        stable_limitations = (*stable_limitations, "runtime")
    return ReferenceResolutionResult(
        records=records,
        complete=not stable_limitations,
        limitations=stable_limitations,
        input_bytes_examined=input_bytes_examined,
        raw_candidates_considered=len(candidates),
        accepted_references=len(accepted_keys),
        runtime_seconds=runtime_seconds,
        runtime_seconds_limit=runtime_limit,
    )


def resolve_bundle_references(
    skill_dir: Path,
    *,
    source_path: str,
    source_text: str,
    known_paths: list[str],
    clock: Callable[[], float] = time.monotonic,
    deadline: float | None = None,
) -> list[BundleReference]:
    """Compatibility wrapper returning bounded reference records."""
    return resolve_bundle_references_with_metadata(
        skill_dir,
        source_path=source_path,
        source_text=source_text,
        known_paths=known_paths,
        clock=clock,
        deadline=deadline,
    ).records


_MAX_IMAGE_INVENTORY_LINES = 4096
_MAX_IMAGE_INVENTORY_ENTRIES = 1024


def _remote_origin(raw: str) -> str | None:
    """Return a safe absolute or protocol-relative origin, or None.

    Paths, queries, fragments, and userinfo never reach ledger or
    report output. Invalid ports are omitted while the validated host is
    retained; malformed authorities return None instead of raising.
    """
    try:
        stripped = _normalize_markdown_destination(raw)
        split = urlsplit(stripped)
        if split.scheme and split.netloc:
            prefix = f"{split.scheme.lower()}://"
        elif stripped.startswith("//") and split.netloc:
            prefix = "//"
        else:
            return None
        hostname = split.hostname
        if not hostname:
            return None
        hostname = hostname.lower()
        display_host = f"[{hostname}]" if ":" in hostname else hostname
        try:
            parsed_port = split.port
        except ValueError:
            parsed_port = None
        port = f":{parsed_port}" if parsed_port is not None else ""
        return f"{prefix}{display_host}{port}"
    except ValueError:
        return None


def collect_image_inventory(
    source_text: str,
    source_path: str,
    known_paths: list[str],
    records: Sequence[BundleReference],
    *,
    clock: Callable[[], float],
    deadline: float,
    limitations: set[str] | None = None,
) -> tuple[dict[str, list[str]], bool]:
    """Inventory per-skill image references, reporting truncation.

    Local images come from resolved ``markdown_image`` reference records
    (which already apply fence, code, and HTML state) intersected with
    known paths, plus loose image files anywhere in the skill tree.
    The known-membership check is what excludes phantom entries for
    missing files; the records add citation provenance on top.
    Remote HTTP(S) and protocol-relative targets are cited as origins and
    never retrieved; ``data:`` image URIs are kept inline for bounded decoding
    downstream (at most 8 per skill, 1 MB each; anything beyond reports
    truncation). Ordinary Markdown destinations stay capped at 512
    characters; data:image destinations use the 1 MB inline URI cap and
    report longer candidates as a ``markdown_destination`` limitation.
    Shares the caller's deadline: an expired budget stops parsing and
    reports truncation instead of blocking the scan. Returns
    ``(inventory, truncated)``.
    """
    known = set(known_paths)
    local: set[str] = set()
    remote: set[str] = set()
    inline: list[str] = []
    truncated = False

    def mark_limit(reason: str) -> None:
        nonlocal truncated
        truncated = True
        if limitations is not None:
            limitations.add(reason)

    for record in records:
        if record.get("reference_kind") != ReferenceKind.MARKDOWN_IMAGE:
            continue
        if record.get("status") != "resolved":
            continue
        target = record.get("target_path")
        if (
            isinstance(target, str)
            and target in known
            and PurePosixPath(target).suffix.lower() in IMAGE_SUFFIXES
        ):
            if target in local:
                continue
            if len(local) + len(remote) + len(inline) >= _MAX_IMAGE_INVENTORY_ENTRIES:
                mark_limit("inventory_entries")
                continue
            local.add(target)
    for path in known_paths:
        if PurePosixPath(path).suffix.lower() not in IMAGE_SUFFIXES or path in local:
            continue
        if len(local) + len(remote) + len(inline) >= _MAX_IMAGE_INVENTORY_ENTRIES:
            mark_limit("inventory_entries")
            break
        local.add(path)
    bounded_lines: list[str] = []
    for line_number, line in enumerate(StringIO(source_text)):
        if line_number >= _MAX_IMAGE_INVENTORY_LINES:
            mark_limit("inventory_lines")
            break
        if clock() >= deadline:
            mark_limit("runtime")
            break
        bounded_lines.append(line)
    candidates, candidate_limitations = _candidate_strings(
        "".join(bounded_lines), deadline=deadline, clock=clock
    )
    # Raw candidate limits are emitted by reference resolution for this same
    # source. Re-emitting them as an image output limit changes the public
    # budget-limit contract without adding coverage information.
    if set(candidate_limitations) & {
        "inline_image_size",
        "inline_image_markdown",
        "input_bytes",
        "runtime",
    }:
        for reason in set(candidate_limitations) & {
            "inline_image_size",
            "inline_image_markdown",
            "input_bytes",
            "runtime",
        }:
            mark_limit(reason)
    for raw, _line, _column, _evidence, kind, _is_data_field in candidates:
        if kind is not ReferenceKind.MARKDOWN_IMAGE:
            continue
        raw = _normalize_markdown_destination(raw)
        if not raw:
            continue
        if raw.lower().startswith("data:"):
            if raw.lower().startswith("data:image/") and "," in raw:
                if len(raw) > _MAX_INLINE_IMAGE_BYTES:
                    mark_limit("inline_image_size")
                    continue
                if len(inline) >= _MAX_INLINE_IMAGES:
                    mark_limit("inline_images")
                    continue
                if len(local) + len(remote) + len(inline) >= _MAX_IMAGE_INVENTORY_ENTRIES:
                    mark_limit("inventory_entries")
                else:
                    inline.append(raw)
            else:
                mark_limit("inline_image_invalid")
            continue
        if _REMOTE_IMAGE_PREFIX.match(raw) is None:
            continue
        origin = _remote_origin(raw)
        if origin is not None and origin not in remote:
            if len(local) + len(remote) + len(inline) >= _MAX_IMAGE_INVENTORY_ENTRIES:
                mark_limit("inventory_entries")
                continue
            remote.add(origin)
    return (
        {
            "local_images": sorted(local),
            "remote_images": sorted(remote),
            "inline_images": inline,
        },
        truncated,
    )


def image_inventory_ledger_events(
    image_inventory: Mapping[str, list[str]],
    source_path: str,
    truncated: bool = False,
    limitations: set[str] | None = None,
) -> list[InspectionLedgerEvent]:
    """Surface image presence in the ledger with COMPLETED rows and no verdicts.

    One row per local image; a remote-only inventory leaves a single row on
    the citing source so the citation itself remains accounted for. A
    truncated inventory appends a PARTIAL row naming the entry limit, so a
    bound reads as incomplete analysis, never silent success.
    """
    local_images = [str(path) for path in image_inventory.get("local_images", [])]
    remote_images = [str(path) for path in image_inventory.get("remote_images", [])]
    events: list[InspectionLedgerEvent] = []
    for path in sorted(set(local_images)):
        try:
            events.append(
                ledger_event(
                    outcome=LedgerOutcome.COMPLETED,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="image_inventory",
                    path=path,
                )
            )
        except ValueError:
            continue
    if not events and remote_images:
        events.append(
            ledger_event(
                outcome=LedgerOutcome.COMPLETED,
                record_type=LedgerRecordType.SYSTEM,
                phase="image_inventory",
                path=source_path,
            )
        )
    if truncated:
        causes = limitations or set()
        if "runtime" in causes:
            reason = LedgerReason.RUNTIME_LIMIT
        elif "inline_image_size" in causes:
            reason = LedgerReason.SIZE_LIMIT
        elif {
            "inventory_entries",
            "inventory_lines",
            "inline_images",
            "raw_candidates",
        } & causes:
            reason = LedgerReason.OUTPUT_LIMIT
        elif "inline_image_invalid" in causes:
            reason = LedgerReason.INLINE_IMAGE_DECODE_ERROR
        else:
            reason = LedgerReason.OUTPUT_LIMIT
        metrics: dict[str, int] = {}
        if "inventory_entries" in causes:
            metrics = {
                "observed_records": min(
                    _MAX_IMAGE_INVENTORY_ENTRIES + 1,
                    len(local_images)
                    + len(remote_images)
                    + len(image_inventory.get("inline_images", []))
                    + 1,
                ),
                "limit_records": _MAX_IMAGE_INVENTORY_ENTRIES,
            }
        elif "inline_images" in causes:
            metrics = {
                "observed_records": _MAX_INLINE_IMAGES + 1,
                "limit_records": _MAX_INLINE_IMAGES,
            }
        events.append(
            ledger_event(
                outcome=LedgerOutcome.PARTIAL,
                record_type=LedgerRecordType.SYSTEM,
                phase="image_inventory",
                path=source_path,
                reason=reason,
                **metrics,
            )
        )
    return events
