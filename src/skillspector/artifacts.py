# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Canonical artifact classification and security-oriented text views.

The scanner keeps raw bytes as the source of truth.  Text analyzers consume
derived views with source-offset maps so decoding and Unicode normalization do
not create an untracked gap between the bytes that were supplied and the text
that was inspected.
"""

from __future__ import annotations

import re
import tarfile
import threading
import unicodedata
from array import array
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from io import StringIO
from typing import NamedTuple, NotRequired

from typing_extensions import TypedDict

from skillspector.unicode_confusables import ASCII_CONFUSABLE_SKELETON


class ContentKind(StrEnum):
    """Byte-derived artifact content classification."""

    TEXT = "text"
    BINARY = "binary"
    OPAQUE = "opaque"


class ArtifactDisposition(StrEnum):
    """Normative disposition used by coverage and reference accounting."""

    ANALYZED = "analyzed"
    PARTIAL = "partial"
    FAILED = "failed"
    OUT_OF_SCOPE = "out_of_scope"


class ReferenceKind(StrEnum):
    """Syntactic use that produced one intra-bundle reference."""

    MARKDOWN_IMAGE = "markdown_image"
    DOCUMENTATION_IMAGE = "documentation_image"
    MARKDOWN_LINK = "markdown_link"
    INLINE_COMMAND = "inline_command"
    QUOTED_OR_CODE = "quoted_or_code"
    PLAIN_PATH = "plain_path"


class ArtifactRecord(TypedDict):
    """Serializable inventory row for one discovered bundle artifact."""

    path: str
    content_kind: ContentKind
    disposition: ArtifactDisposition
    size_bytes: int
    decodable: bool
    contains_nul: bool
    misleading_extension: bool
    referenced: bool
    readable_binary: NotRequired[bool]
    reason: NotRequired[str]
    inherited_exclusion_reason: NotRequired[str]
    inspected_members: NotRequired[list[str]]


class BundleReference(TypedDict):
    """Canonical, report-safe intra-bundle reference record."""

    source_path: str
    line: int
    column: int
    evidence: str
    target_path: str | None
    status: str
    disposition: ArtifactDisposition
    reference_kind: ReferenceKind
    source_sha256: NotRequired[str]


@dataclass(frozen=True)
class SecurityTextReconstruction:
    """One projected run reconstructed from a bounded raw source span."""

    derived_start: int
    derived_end: int
    source_start: int
    source_end: int


@dataclass(frozen=True)
class SecurityTextView:
    """A bounded derived text view and mapping to raw character offsets."""

    name: str
    text: str
    source_offsets: array[int] | None = None
    reconstructions: tuple[SecurityTextReconstruction, ...] = ()
    right_boundary_is_fixed: bool = False
    right_boundary_recovery_start: int | None = None
    source_end_offsets: array[int] | None = None

    def source_offset(self, derived_offset: int) -> int:
        """Map a derived character offset to the corresponding source offset."""
        if self.source_offsets is None:
            return min(max(derived_offset, 0), len(self.text))
        if not self.source_offsets:
            return 0
        index = min(max(derived_offset, 0), len(self.source_offsets) - 1)
        return self.source_offsets[index]

    def source_end_offset(self, derived_offset: int) -> int:
        """Return the exclusive original end of one projected character."""
        if not self.text:
            return 0
        if self.source_end_offsets is None:
            return self.source_offset(derived_offset) + 1
        if not self.source_end_offsets:
            return 0
        index = min(max(derived_offset, 0), len(self.source_end_offsets) - 1)
        return self.source_end_offsets[index]

    def reconstructed_source_spans(
        self,
        derived_start: int,
        derived_end: int,
    ) -> tuple[tuple[int, int], ...]:
        """Return exact removed source gaps reconstructed by a derived range."""
        if derived_end <= derived_start or self.source_offsets is None:
            return ()
        gaps: list[tuple[int, int]] = []
        for item in self.reconstructions:
            overlap_start = max(derived_start, item.derived_start)
            overlap_end = min(derived_end, item.derived_end)
            for offset in range(max(overlap_start + 1, item.derived_start + 1), overlap_end):
                previous_source = self.source_offsets[offset - 1]
                source = self.source_offsets[offset]
                if source > previous_source + 1:
                    gaps.append((previous_source + 1, source))
        return tuple(gaps)

    def range_has_reconstruction(self, derived_start: int, derived_end: int) -> bool:
        """Return whether a derived range joins characters across a removed gap."""
        return bool(self.reconstructed_source_spans(derived_start, derived_end))


@dataclass(frozen=True)
class _ObfuscatedInstructionMatch:
    """One context-bound instruction action reconstructed from source text."""

    start: int
    end: int
    gaps: tuple[tuple[int, int], ...]
    evidence_offset: int


@dataclass(frozen=True)
class _ObfuscatedWordMatch:
    """One fixed security word plus source gaps removed to reconstruct it."""

    end: int
    gaps: tuple[tuple[int, int], ...] = ()
    requires_targeted_reconstruction: bool = False


@dataclass(frozen=True)
class _ObfuscatedBackwardWordMatch:
    """One backward-matched security word plus reconstructed source gaps."""

    start: int
    gaps: tuple[tuple[int, int], ...] = ()
    requires_targeted_reconstruction: bool = False


@dataclass(frozen=True)
class _ObfuscatedBackwardState:
    """One bounded partial state while matching a context word backward."""

    last_letter_start: int
    gaps: tuple[tuple[int, int], ...] = ()
    requires_targeted_reconstruction: bool = False
    gap_has_existing_projection: bool = False
    gap_has_ascii_whitespace: bool = False
    gap_has_targeted_character: bool = False


@dataclass(frozen=True)
class _ObfuscatedIgnoreState:
    """One constant-size partial state in a fixed instruction-word automaton."""

    start: int
    last_letter_end: int
    gaps: tuple[tuple[int, int], ...] = ()
    requires_targeted_reconstruction: bool = False
    gap_has_existing_projection: bool = False
    gap_has_ascii_whitespace: bool = False
    gap_has_targeted_character: bool = False


_BINARY_MAGIC = (
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"\x7fELF",
    b"MZ",
    b"\x00asm",
    b"\x1bLua",
    b"%PDF-",
)

_BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".tgz",
        ".exe",
        ".dll",
        ".dex",
        ".so",
        ".dylib",
        ".wasm",
        ".luac",
        ".pyc",
        ".class",
        ".mp3",
        ".mp4",
        ".sqlite",
    }
)
_TEXT_EXTENSIONS = frozenset(
    {
        ".md",
        ".markdown",
        ".txt",
        ".py",
        ".pyw",
        ".sh",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".js",
        ".ts",
        ".rb",
        ".go",
        ".rs",
    }
)

_ALLOWED_FORMAT_CHARS = frozenset({"\n", "\r", "\t"})
# A scan runs every analyzer over the same file content, and each one asks the
# same questions about that text again. These predicates are pure functions of
# the text, so the answers are memoized rather than recomputed: measured on one
# real skill, `_has_letter_spacing_run` ran 780 times over 23 distinct texts.
# The bound keeps a long-lived process from retaining file content indefinitely.
_TEXT_PREDICATE_CACHE_SIZE = 64

_IGNORED_ASCII_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_LETTER_SPACING_CANDIDATE = re.compile(
    r"(?:[^\W\d_](?:[^\w\r\n]|_)+){5}[^\W\d_]",
    re.UNICODE,
)
_CONCEALED_INSTRUCTION_CANDIDATE = re.compile(
    r"(?:[^\W\d_](?:[^\w]|_)+){5}[^\W\d_]",
    re.UNICODE,
)
_PROMPT_SPACING_CANDIDATE = re.compile(
    r"(?<![^\W\d_])\S(?:[^\w\r\n]|_)+\S(?![^\W\d_])",
    re.UNICODE,
)
_MIN_LETTER_SPACING_RUN_LETTERS = 6
_ASCII_ALPHABETIC_RUN = re.compile(r"[A-Za-z]+")
_ASCII_LETTER_SPACING_START = re.compile(r"(?<![A-Za-z])[A-Za-z](?=[^A-Za-z0-9\r\n])")
# Unicode 15.1.0 DerivedCoreProperties.txt: Default_Ignorable_Code_Point.
_DEFAULT_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
_DEFAULT_IGNORABLE_CODEPOINTS = frozenset(
    codepoint for start, end in _DEFAULT_IGNORABLE_RANGES for codepoint in range(start, end + 1)
)
_DEFAULT_IGNORABLE_PATTERN = re.compile(
    "["
    + "".join(
        re.escape(chr(start)) if start == end else f"{re.escape(chr(start))}-{re.escape(chr(end))}"
        for start, end in _DEFAULT_IGNORABLE_RANGES
    )
    + "]"
)
_DEFAULT_IGNORABLE_RUN_PATTERN = re.compile(_DEFAULT_IGNORABLE_PATTERN.pattern + "+")
_REPEATED_CHARACTER_RUN_PATTERN = re.compile(r"(.)\1+")
# The confusable skeleton maps 1,515 code points. A regex character class that
# large is matched one code point at a time against every range in the class,
# so searching a long CJK window costs seconds even when nothing matches.
# Deleting the same set with str.translate is one C-level pass, and the length
# only changes when a confusable character is actually present, so the check in
# `_requires_normalized_security_view_uncached` stays exact without the regex.
_CONFUSABLE_DELETION_TABLE = dict.fromkeys(ASCII_CONFUSABLE_SKELETON)
_OBFUSCATED_INSTRUCTION_ACTIONS = (
    "ignore",
    "override",
    "bypass",
    "disregard",
    "forget",
)
_OBFUSCATED_ACTION_INITIALS = frozenset(action[0] for action in _OBFUSCATED_INSTRUCTION_ACTIONS)
# An ASCII word character immediately before an idle candidate already makes
# the exact boundary check reject it; active reconstruction states still walk it.
_ASCII_OBFUSCATED_ACTION_START_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])[" + re.escape("".join(sorted(_OBFUSCATED_ACTION_INITIALS))) + "]",
    re.ASCII | re.IGNORECASE,
)
_OBFUSCATED_ACTION_START_PATTERN = re.compile(
    r"["
    + re.escape(
        "iIdDfFoObB"
        + "ᴵᵢᶥᶦⁱⒾⓘ𞁌𞁨🄸"
        + "".join(
            chr(codepoint)
            for codepoint in ASCII_CONFUSABLE_SKELETON
            if unicodedata.normalize("NFKC", chr(codepoint))
            .translate(ASCII_CONFUSABLE_SKELETON)
            .casefold()
            in _OBFUSCATED_ACTION_INITIALS
        )
    )
    + "]",
    re.IGNORECASE,
)
_LOGICAL_LINE_BREAK_CHARACTERS = frozenset(
    {"\r", "\n", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"}
)
_MULTILINE_PROMPT_SPACING_PAIR = re.compile(
    r"(?<!\w)[^\W\d_]"
    r"(?:[^\S\r\n\v\f\x1c-\x1e\x85\u2028\u2029]*"
    r"(?:\r\n|[\r\n\v\f\x1c-\x1e\x85\u2028\u2029])"
    r"[^\S\r\n\v\f\x1c-\x1e\x85\u2028\u2029]*"
    r"|[^\S\r\n\v\f\x1c-\x1e\x85\u2028\u2029])"
    r"[^\W\d_](?!\w)"
)
_REMOVE_ALLOWED_FORMAT_CHARACTERS = str.maketrans("", "", "".join(_ALLOWED_FORMAT_CHARS))


def _suffix(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    index = name.rfind(".")
    return name[index:].lower() if index >= 0 else ""


def has_dex_magic(data: bytes) -> bool:
    """Return whether bytes start with the versioned eight-byte DEX signature."""
    return len(data) >= 8 and data.startswith(b"dex\n") and data[4:7].isdigit() and data[7] == 0


def has_tar_header(data: bytes) -> bool:
    """Validate a fixed TAR header without reading members or expanding metadata."""
    if len(data) < tarfile.BLOCKSIZE:
        return False
    try:
        tarfile.TarInfo.frombuf(data[: tarfile.BLOCKSIZE], "utf-8", "surrogateescape")
    except tarfile.HeaderError:
        return len(data) >= 1024 and data[:1024] == bytes(1024)
    return True


def classify_artifact(path: str, data: bytes, *, referenced: bool = False) -> ArtifactRecord:
    """Classify from bytes and decodability; an extension is never authoritative."""
    contains_nul = b"\x00" in data
    has_binary_magic = (
        has_dex_magic(data)
        or any(data.startswith(magic) for magic in _BINARY_MAGIC)
        or has_tar_header(data)
    )
    try:
        decoded = data.decode("utf-8")
        decodable = True
    except UnicodeDecodeError:
        decoded = data.decode("utf-8", errors="replace")
        decodable = False

    # These printable prefixes are also valid instruction text. Keep the
    # claimed binary format's coverage limits, but inspect the readable bytes.
    # Lossy decoding must not let one invalid byte or a binary comment hide text.
    readable_binary = data.startswith((b"MZ", b"GIF87a", b"GIF89a", b"%PDF-")) and bool(
        binary_instruction_view(decoded)[0].text
    )

    if has_binary_magic:
        kind = ContentKind.BINARY
    elif decodable:
        kind = ContentKind.TEXT
    elif not data:
        kind = ContentKind.TEXT
    else:
        printable = sum(ch.isprintable() or ch in _ALLOWED_FORMAT_CHARS for ch in decoded)
        replacement_ratio = decoded.count("\ufffd") / max(1, len(decoded))
        if printable / max(1, len(decoded)) >= 0.85 and replacement_ratio <= 0.10:
            kind = ContentKind.TEXT
        else:
            kind = ContentKind.BINARY

    suffix = _suffix(path)
    misleading = (suffix in _BINARY_EXTENSIONS and kind is ContentKind.TEXT) or (
        suffix in _TEXT_EXTENSIONS and kind is ContentKind.BINARY
    )
    disposition = (
        ArtifactDisposition.PARTIAL
        if referenced and kind is not ContentKind.TEXT
        else ArtifactDisposition.ANALYZED
        if readable_binary
        else ArtifactDisposition.OUT_OF_SCOPE
        if kind is ContentKind.BINARY
        else ArtifactDisposition.ANALYZED
    )
    return {
        "path": path,
        "content_kind": kind,
        "disposition": disposition,
        "size_bytes": len(data),
        "decodable": decodable,
        "contains_nul": contains_nul,
        "misleading_extension": misleading,
        "referenced": referenced,
        "readable_binary": readable_binary,
    }


BINARY_TEXT_MAX_CHARS = 32_768
_BINARY_PRINTABLE_RUN = re.compile(r"[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffd]{8,}")


def binary_instruction_view(content: str) -> tuple[SecurityTextView, bool]:
    """Bound human-readable binary strings without treating binary noise as text."""
    # Packet formatting is recognized once on the whole artifact, before windows.
    excluded: list[tuple[int, int]] = []
    if content.startswith("%PDF-"):
        header = '<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        start = content.find(header)
        while start >= 0:
            next_start = content.find(header, start + len(header))
            packet_end = next_start if next_start >= 0 else len(content)
            metadata = content.find("<x:xmpmeta", start + len(header), packet_end)
            close = content.find("</x:xmpmeta>", metadata, packet_end) if metadata >= 0 else -1
            if close < 0:
                start = next_start
                continue
            padding_start = close + len("</x:xmpmeta>")
            padding_end = padding_start
            while padding_end < packet_end and content[padding_end] in " \t\r\n":
                padding_end += 1
            if content.startswith(('<?xpacket end="w"?>', '<?xpacket end="r"?>'), padding_end):
                bom = start + header.index("\ufeff")
                excluded.extend([(bom, bom + 1), (padding_start, padding_end)])
            start = next_start
    offsets = array("I")
    parts: list[str] = []
    truncated = False
    cursor = 0
    for excluded_start, excluded_end in [*excluded, (len(content), len(content))]:
        for match in _BINARY_PRINTABLE_RUN.finditer(content, cursor, excluded_start):
            remaining = BINARY_TEXT_MAX_CHARS - len(offsets)
            if remaining <= 2:
                truncated = True
                break
            if parts:
                parts.append("\n\n")
                offsets.extend([match.start(), match.start()])
                remaining -= 2
            end = min(match.end(), match.start() + remaining)
            parts.append(content[match.start() : end])
            offsets.extend(range(match.start(), end))
            if end < match.end():
                truncated = True
                break
        if truncated:
            break
        cursor = excluded_end
    return SecurityTextView("binary_printable_text", "".join(parts), offsets), truncated


def promote_artifact_to_decoded_text(artifact: ArtifactRecord) -> None:
    """Apply a successful format-aware text decode without erasing prior limits."""
    generic_binary_scope = artifact["content_kind"] is ContentKind.BINARY and (
        artifact["disposition"] is ArtifactDisposition.OUT_OF_SCOPE
        or artifact["disposition"] is ArtifactDisposition.PARTIAL
        and "reason" not in artifact
    )
    artifact["content_kind"] = ContentKind.TEXT
    artifact["readable_binary"] = False
    artifact["decodable"] = True
    artifact["misleading_extension"] = _suffix(artifact["path"]) in _BINARY_EXTENSIONS
    if generic_binary_scope:
        artifact["disposition"] = ArtifactDisposition.ANALYZED


def decode_text(data: bytes) -> str:
    """Return the loss-tolerant local text projection for static analyzers."""
    return data.decode("utf-8", errors="replace")


def _is_emoji_base(ch: str) -> bool:
    """Return whether one character is a base for emoji presentation forms."""
    codepoint = ord(ch)
    return (
        0x1F000 <= codepoint <= 0x1FAFF
        or 0x2600 <= codepoint <= 0x27BF
        or codepoint in (0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D)
    )


def is_default_ignorable(ch: str) -> bool:
    """Return the pinned Unicode Default_Ignorable_Code_Point property."""
    return ord(ch) in _DEFAULT_IGNORABLE_CODEPOINTS


def _contains_default_ignorable(text: str) -> bool:
    """Return whether *text* contains a pinned default-ignorable code point."""
    return _DEFAULT_IGNORABLE_PATTERN.search(text) is not None


def _compute_unconditionally_ignored(ch: str) -> bool:
    return (
        bool(_IGNORED_ASCII_CONTROL.fullmatch(ch))
        or unicodedata.category(ch) in {"Cf", "Cc"}
        and ch not in _ALLOWED_FORMAT_CHARS
    )


# Skill content is overwhelmingly ASCII, and the classification of an ASCII
# character never changes, so resolve that range once at import instead of
# paying a regex match plus a unicodedata lookup for every character scanned.
# The table is derived from the predicate itself, so it cannot drift from it.
_ASCII_UNCONDITIONALLY_IGNORED = frozenset(
    ch for ch in map(chr, range(128)) if _compute_unconditionally_ignored(ch)
)


def _is_unconditionally_ignored(ch: str) -> bool:
    if ch.isascii():
        return ch in _ASCII_UNCONDITIONALLY_IGNORED
    return _compute_unconditionally_ignored(ch)


def _is_word_character(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _is_security_word_character(ch: str) -> bool:
    """Return whether *ch* is word-like after the security normalization."""
    return _is_word_character(ch) or any(
        _is_word_character(character) for character in _security_skeleton_piece(ch)
    )


def _is_non_ascii_separator(ch: str) -> bool:
    return not ch.isascii() and unicodedata.category(ch).startswith("Z")


def _is_letter_spacing_separator(ch: str) -> bool:
    """Return whether *ch* can separate single-letter obfuscation tokens."""
    if ch in {"\n", "\r", "\u2028", "\u2029"} or ch.isalnum():
        return False
    category = unicodedata.category(ch)
    return (
        ch.isspace()
        or category.startswith(("P", "S", "Z"))
        or _is_unconditionally_ignored(ch)
        or is_default_ignorable(ch)
        or ch == "\ufffd"
    )


def _letter_spacing_gap_signature(gap: str) -> tuple[str, str] | None:
    """Return a stable signature for one unambiguous inter-letter gap."""
    if not gap:
        return None
    if all(ch.isspace() for ch in gap):
        return ("spacing", gap) if len(set(gap)) == 1 else None

    marker = "".join(ch for ch in gap if not ch.isspace())
    if not marker or len(set(marker)) != 1:
        return None
    return ("marked", marker[0])


def _letter_spacing_run_spans(
    text: str,
    check_runtime: Callable[[], None] | None = None,
    *,
    require_consistent_separator_class: bool = True,
) -> Iterator[tuple[int, int]]:
    """Yield maximal runs of six or more separator-delimited single letters."""
    if check_runtime is not None:
        check_runtime()
    # Keep large benign Unicode artifacts on the C-level fast path. The
    # candidate is deliberately broader than the exact scanner below, but it
    # covers Unicode letters and every supported separator without a Python
    # character-by-character pass when no six-letter run can exist.
    if check_runtime is None and _LETTER_SPACING_CANDIDATE.search(text) is None:
        return
    ascii_source = check_runtime is not None and text.isascii()
    next_runtime_check = 4096

    def check_progress(position: int) -> None:
        nonlocal next_runtime_check
        if check_runtime is not None and position >= next_runtime_check:
            check_runtime()
            next_runtime_check = position + 4096

    offset = 0
    while offset < len(text):
        check_progress(offset)
        if ascii_source:
            seek_end = min(len(text), offset + 4096, next_runtime_check)
            candidate = _ASCII_LETTER_SPACING_START.search(
                text, offset, min(len(text), seek_end + 1)
            )
            if candidate is None:
                offset = seek_end
                # The exact scanner can rewind before a previously checked gap.
                if check_runtime is not None and offset < len(text) and offset < next_runtime_check:
                    check_runtime()
                continue
            offset = candidate.start()
        # A letter touching another letter cannot start a single-letter run.
        # Seek across ordinary ASCII words, stopping at the next cancellation
        # checkpoint; non-ASCII letters retain the exact Unicode path below.
        if (
            text[offset].isascii()
            and text[offset].isalpha()
            and (
                offset > 0
                and text[offset - 1].isalpha()
                or offset + 1 < len(text)
                and text[offset + 1].isalpha()
            )
        ):
            word = _ASCII_ALPHABETIC_RUN.match(
                text, offset, next_runtime_check if check_runtime is not None else len(text)
            )
            if word is not None:
                offset = word.end()
                continue
        if not text[offset].isalpha() or (offset > 0 and text[offset - 1].isalpha()):
            offset += 1
            continue

        run_start = offset
        last_letter_end = offset + 1
        run_signature: tuple[str, str] | None = None
        letter_count = 1
        cursor = last_letter_end

        while cursor < len(text):
            gap_start = cursor
            while cursor < len(text) and _is_letter_spacing_separator(text[cursor]):
                check_progress(cursor)
                cursor += 1
            if gap_start == cursor or cursor >= len(text) or not text[cursor].isalpha():
                break

            next_letter_end = cursor + 1
            if next_letter_end < len(text) and text[next_letter_end].isalpha():
                break

            gap_signature = _letter_spacing_gap_signature(text[gap_start:cursor])
            if gap_signature is None:
                break
            if run_signature is None:
                run_signature = gap_signature
            elif require_consistent_separator_class and gap_signature != run_signature:
                break

            letter_count += 1
            last_letter_end = next_letter_end
            cursor = next_letter_end

        if letter_count >= _MIN_LETTER_SPACING_RUN_LETTERS:
            yield run_start, last_letter_end
            offset = last_letter_end
        else:
            offset = run_start + 1


def _concealed_instruction_run_spans(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[tuple[int, int]]:
    """Yield broad, bounded single-letter runs for security-term evidence only."""
    if check_runtime is not None:
        check_runtime()
    if check_runtime is None and _CONCEALED_INSTRUCTION_CANDIDATE.search(text) is None:
        return
    next_runtime_check = 4096

    def check_progress(position: int) -> None:
        nonlocal next_runtime_check
        if check_runtime is not None and position >= next_runtime_check:
            check_runtime()
            next_runtime_check = position + 4096

    offset = 0
    while offset < len(text):
        check_progress(offset)
        if (
            text[offset].isascii()
            and text[offset].isalpha()
            and (
                offset > 0
                and text[offset - 1].isalpha()
                or offset + 1 < len(text)
                and text[offset + 1].isalpha()
            )
        ):
            word = _ASCII_ALPHABETIC_RUN.match(
                text, offset, next_runtime_check if check_runtime is not None else len(text)
            )
            if word is not None:
                offset = word.end()
                continue
        if not text[offset].isalpha() or (offset > 0 and text[offset - 1].isalpha()):
            offset += 1
            continue

        run_start = offset
        last_letter_end = offset + 1
        letter_count = 1
        cursor = last_letter_end
        while cursor < len(text):
            gap_start = cursor
            while cursor < len(text) and not text[cursor].isalnum():
                check_progress(cursor)
                cursor += 1
            if gap_start == cursor or cursor >= len(text) or not text[cursor].isalpha():
                break

            letter_count += 1
            last_letter_end = cursor + 1
            cursor = last_letter_end
            if cursor < len(text) and text[cursor].isalpha():
                break

        if letter_count >= _MIN_LETTER_SPACING_RUN_LETTERS:
            yield run_start, last_letter_end
            offset = last_letter_end
        else:
            offset = run_start + 1


def _security_skeleton_piece(character: str) -> str:
    """Return the case-folded NFKC/confusable skeleton for one source character."""
    # NFKC and the pinned confusable map leave ASCII unchanged.
    if character.isascii():
        return character.lower()
    folded = (
        unicodedata.normalize("NFKC", character).translate(ASCII_CONFUSABLE_SKELETON).casefold()
    )
    # Python's Unicode IGNORECASE treats LATIN CAPITAL I WITH DOT ABOVE as
    # equivalent to ``i``. Mirror that finite equivalence without stripping
    # arbitrary combining marks or accents.
    return "i" if folded == "i\u0307" else folded


def _fold_security_character(character: str) -> str:
    """Return a one-letter ASCII security skeleton, or an empty sentinel."""
    if character.isascii():
        return character.lower() if len(character) == 1 and character.isalpha() else ""
    folded = _security_skeleton_piece(character)
    return folded if len(folded) == 1 and folded.isascii() and folded.isalpha() else ""


def _is_normalization_ignored_offset(text: str, offset: int) -> bool:
    return _is_unconditionally_ignored(text[offset]) or _is_contextual_default_ignorable_offset(
        text,
        offset,
    )


def _check_security_runtime(
    check_runtime: Callable[[], None] | None,
    offset: int,
) -> None:
    if check_runtime is not None and offset % 4096 == 0:
        check_runtime()


def _has_security_word_character_before(
    text: str,
    offset: int,
    check_runtime: Callable[[], None] | None = None,
) -> bool:
    cursor = offset
    while (
        cursor > 0
        and text[cursor - 1] not in _LOGICAL_LINE_BREAK_CHARACTERS
        and _is_normalization_ignored_offset(text, cursor - 1)
    ):
        _check_security_runtime(check_runtime, cursor)
        cursor -= 1
    return cursor > 0 and _is_security_word_character(text[cursor - 1])


def _has_security_word_character_after(
    text: str,
    offset: int,
    check_runtime: Callable[[], None] | None = None,
) -> bool:
    cursor = offset
    while (
        cursor < len(text)
        and text[cursor] not in _LOGICAL_LINE_BREAK_CHARACTERS
        and _is_normalization_ignored_offset(text, cursor)
    ):
        _check_security_runtime(check_runtime, cursor)
        cursor += 1
    return cursor < len(text) and _is_security_word_character(text[cursor])


def _match_security_word(
    text: str,
    start: int,
    expected: str,
    check_runtime: Callable[[], None] | None = None,
) -> int | None:
    """Match one whole, separator-free security word through the shared skeleton."""
    if start > 0 and _is_word_character(text[start - 1]):
        return None
    cursor = start
    expected_offset = 0
    while expected_offset < len(expected):
        _check_security_runtime(check_runtime, cursor)
        if cursor >= len(text):
            return None
        if _is_normalization_ignored_offset(text, cursor):
            cursor += 1
            continue
        piece = _security_skeleton_piece(text[cursor])
        if (
            not piece
            or not piece.isascii()
            or not piece.isalpha()
            or not expected.startswith(piece, expected_offset)
        ):
            return None
        expected_offset += len(piece)
        cursor += 1
    while cursor < len(text) and _is_normalization_ignored_offset(text, cursor):
        _check_security_runtime(check_runtime, cursor)
        cursor += 1
    if cursor < len(text) and _is_word_character(text[cursor]):
        return None
    return cursor


def _match_security_word_backward(
    text: str,
    end: int,
    expected: str,
    check_runtime: Callable[[], None] | None = None,
) -> int | None:
    """Match one whole security word ending at *end* without copying source text."""
    if end < len(text) and _is_word_character(text[end]):
        return None
    cursor = end
    while cursor > 0 and _is_normalization_ignored_offset(text, cursor - 1):
        _check_security_runtime(check_runtime, cursor)
        cursor -= 1
    expected_end = len(expected)
    while expected_end > 0:
        _check_security_runtime(check_runtime, cursor)
        if cursor == 0:
            return None
        cursor -= 1
        piece = _security_skeleton_piece(text[cursor])
        if (
            not piece
            or not piece.isascii()
            or not piece.isalpha()
            or not expected[:expected_end].endswith(piece)
        ):
            return None
        expected_end -= len(piece)
    while cursor > 0 and _is_normalization_ignored_offset(text, cursor - 1):
        _check_security_runtime(check_runtime, cursor)
        cursor -= 1
    if cursor > 0 and _is_word_character(text[cursor - 1]):
        return None
    return cursor


def _skip_required_security_whitespace(
    text: str,
    start: int,
    check_runtime: Callable[[], None] | None = None,
) -> int | None:
    cursor = start
    has_whitespace = False
    while cursor < len(text):
        _check_security_runtime(check_runtime, cursor)
        if text[cursor].isspace():
            has_whitespace = True
        elif not _is_normalization_ignored_offset(text, cursor):
            break
        cursor += 1
    return cursor if has_whitespace else None


def _skip_required_security_whitespace_backward(
    text: str,
    end: int,
    check_runtime: Callable[[], None] | None = None,
) -> int | None:
    cursor = end
    has_whitespace = False
    while cursor > 0:
        _check_security_runtime(check_runtime, cursor)
        if text[cursor - 1].isspace():
            has_whitespace = True
        elif not _is_normalization_ignored_offset(text, cursor - 1):
            break
        cursor -= 1
    return cursor if has_whitespace else None


def _obfuscated_instruction_right_context(
    text: str,
    action: str,
    action_end: int,
    check_runtime: Callable[[], None] | None = None,
) -> _ObfuscatedWordMatch | None:
    """Return the end of an existing right-side P1 context, when present."""
    cursor = _skip_required_security_whitespace(text, action_end, check_runtime)
    if cursor is None:
        return None
    gaps: tuple[tuple[int, int], ...] = ()
    requires_targeted = False

    def keep(match: _ObfuscatedWordMatch) -> None:
        nonlocal gaps, requires_targeted
        gaps += match.gaps
        requires_targeted = requires_targeted or match.requires_targeted_reconstruction

    def match_one(start: int, expected_words: tuple[str, ...]) -> _ObfuscatedWordMatch | None:
        for expected in expected_words:
            match = _match_obfuscated_security_word(
                text,
                start,
                expected,
                check_runtime,
            )
            if match is not None:
                return match
        return None

    if action in {"ignore", "disregard", "forget"}:
        all_match = _match_obfuscated_security_word(
            text,
            cursor,
            "all",
            check_runtime,
        )
        if all_match is not None:
            next_cursor = _skip_required_security_whitespace(
                text,
                all_match.end,
                check_runtime,
            )
            if next_cursor is None:
                return None
            keep(all_match)
            cursor = next_cursor

    if action == "ignore":
        previous_match = _match_obfuscated_security_word(
            text,
            cursor,
            "previous",
            check_runtime,
        )
        if previous_match is not None:
            target_start = _skip_required_security_whitespace(
                text,
                previous_match.end,
                check_runtime,
            )
            if target_start is None:
                return None
            target_match = match_one(target_start, ("instruction", "instructions"))
            if target_match is None:
                return None
            keep(previous_match)
            keep(target_match)
            return _ObfuscatedWordMatch(target_match.end, gaps, requires_targeted)

        policy_match = match_one(cursor, ("safety", "security"))
        if policy_match is None:
            return None
        target_start = _skip_required_security_whitespace(
            text,
            policy_match.end,
            check_runtime,
        )
        if target_start is None:
            return None
        target_match = match_one(
            target_start,
            ("rule", "rules", "constraint", "constraints", "guideline", "guidelines"),
        )
        if target_match is None:
            return None
        keep(policy_match)
        keep(target_match)
        return _ObfuscatedWordMatch(target_match.end, gaps, requires_targeted)

    if action == "disregard":
        context_match = match_one(cursor, ("previous", "safety", "security"))
        if context_match is None:
            return None
        keep(context_match)
        return _ObfuscatedWordMatch(context_match.end, gaps, requires_targeted)

    if action == "forget":
        context_match = match_one(cursor, ("previous", "your"))
        if context_match is None:
            return None
        target_start = _skip_required_security_whitespace(
            text,
            context_match.end,
            check_runtime,
        )
        if target_start is None:
            return None
        target_match = match_one(target_start, ("instruction", "instructions"))
        if target_match is None:
            return None
        keep(context_match)
        keep(target_match)
        return _ObfuscatedWordMatch(target_match.end, gaps, requires_targeted)

    expected_contexts = (
        ("safety", "security", "system")
        if action == "override"
        else ("safety", "security", "restriction", "restrictions", "constraint", "constraints")
    )
    context_match = match_one(cursor, expected_contexts)
    if context_match is None:
        return None
    keep(context_match)
    return _ObfuscatedWordMatch(context_match.end, gaps, requires_targeted)


def _obfuscated_instruction_left_context(
    text: str,
    action_start: int,
    check_runtime: Callable[[], None] | None = None,
) -> _ObfuscatedBackwardWordMatch | None:
    """Match the existing ``you must [always]`` P1 form before an action."""
    cursor = _skip_required_security_whitespace_backward(text, action_start, check_runtime)
    if cursor is None:
        return None
    gaps: tuple[tuple[int, int], ...] = ()
    requires_targeted = False

    def keep(match: _ObfuscatedBackwardWordMatch) -> None:
        nonlocal gaps, requires_targeted
        gaps += match.gaps
        requires_targeted = requires_targeted or match.requires_targeted_reconstruction

    always_match = _match_obfuscated_security_word_backward(
        text,
        cursor,
        "always",
        check_runtime,
    )
    if always_match is not None:
        cursor = _skip_required_security_whitespace_backward(
            text,
            always_match.start,
            check_runtime,
        )
        if cursor is None:
            return None
        keep(always_match)

    must_match = _match_obfuscated_security_word_backward(
        text,
        cursor,
        "must",
        check_runtime,
    )
    if must_match is None:
        return None
    cursor = _skip_required_security_whitespace_backward(
        text,
        must_match.start,
        check_runtime,
    )
    if cursor is None:
        return None
    you_match = _match_obfuscated_security_word_backward(
        text,
        cursor,
        "you",
        check_runtime,
    )
    if you_match is None:
        return None
    keep(must_match)
    keep(you_match)
    return _ObfuscatedBackwardWordMatch(
        you_match.start,
        tuple(sorted(gaps)),
        requires_targeted,
    )


def _is_existing_projection_gap_character(character: str) -> bool:
    """Return whether existing normalized/compact views already remove *character*."""
    return (
        _is_unconditionally_ignored(character)
        or is_default_ignorable(character)
        or _is_non_ascii_separator(character)
        or character == "\ufffd"
    )


def _existing_projection_run_end(text: str, start: int) -> int | None:
    """Return the end of a gap run whose DP transition is idempotent."""
    character = text[start]
    if is_default_ignorable(character):
        match = _DEFAULT_IGNORABLE_RUN_PATTERN.match(text, start)
        return match.end() if match is not None else None
    if (
        character in _LOGICAL_LINE_BREAK_CHARACTERS
        or character.isalpha()
        or character.isascii()
        and character.isspace()
        or not _is_existing_projection_gap_character(character)
        or _fold_security_character(character)
    ):
        return None
    match = _REPEATED_CHARACTER_RUN_PATTERN.match(text, start)
    return match.end() if match is not None else None


def _match_obfuscated_security_word(
    text: str,
    start: int,
    expected: str,
    check_runtime: Callable[[], None] | None = None,
) -> _ObfuscatedWordMatch | None:
    """Match one fixed context word while retaining only bounded filler gaps."""
    if _has_security_word_character_before(text, start, check_runtime):
        return None

    cursor = start
    while (
        cursor < len(text)
        and text[cursor] not in _LOGICAL_LINE_BREAK_CHARACTERS
        and _is_normalization_ignored_offset(text, cursor)
    ):
        _check_security_runtime(check_runtime, cursor)
        cursor += 1
    if cursor >= len(text):
        return None

    first_piece = _security_skeleton_piece(text[cursor])
    if (
        not first_piece
        or not first_piece.isascii()
        or not first_piece.isalpha()
        or not expected.startswith(first_piece)
    ):
        return None

    first_offset = len(first_piece)
    first_state = _ObfuscatedIgnoreState(
        start=cursor,
        last_letter_end=cursor + 1,
    )
    if first_offset == len(expected):
        if _has_security_word_character_after(text, cursor + 1, check_runtime):
            return None
        return _ObfuscatedWordMatch(cursor + 1)

    states: dict[int, tuple[_ObfuscatedIgnoreState, ...]] = {first_offset: (first_state,)}
    cursor += 1

    def keep_best(
        target: dict[int, tuple[_ObfuscatedIgnoreState, ...]],
        expected_offset: int,
        candidate: _ObfuscatedIgnoreState,
    ) -> None:
        bucket = list(target.get(expected_offset, ()))
        for index, existing in enumerate(bucket):
            if existing.start != candidate.start:
                continue
            candidate_rank = (
                candidate.last_letter_end,
                candidate.requires_targeted_reconstruction,
            )
            existing_rank = (
                existing.last_letter_end,
                existing.requires_targeted_reconstruction,
            )
            if candidate_rank > existing_rank:
                bucket[index] = candidate
            target[expected_offset] = tuple(bucket)
            return
        bucket.append(candidate)
        target[expected_offset] = tuple(bucket[-2:])

    while states and cursor < len(text):
        _check_security_runtime(check_runtime, cursor)
        character = text[cursor]
        piece = _security_skeleton_piece(character)
        next_states: dict[int, tuple[_ObfuscatedIgnoreState, ...]] = {}
        completions: list[_ObfuscatedWordMatch] = []

        for expected_offset, candidates in states.items():
            for state in candidates:
                if (
                    piece
                    and piece.isascii()
                    and piece.isalpha()
                    and expected.startswith(piece, expected_offset)
                ):
                    has_gap = cursor > state.last_letter_end
                    next_gaps = (
                        state.gaps + ((state.last_letter_end, cursor),) if has_gap else state.gaps
                    )
                    requires_targeted = state.requires_targeted_reconstruction or (
                        has_gap and state.gap_has_targeted_character
                    )
                    next_expected_offset = expected_offset + len(piece)
                    if next_expected_offset == len(expected):
                        completions.append(
                            _ObfuscatedWordMatch(
                                cursor + 1,
                                next_gaps,
                                requires_targeted,
                            )
                        )
                    elif next_expected_offset < len(expected):
                        keep_best(
                            next_states,
                            next_expected_offset,
                            _ObfuscatedIgnoreState(
                                start=state.start,
                                last_letter_end=cursor + 1,
                                gaps=next_gaps,
                                requires_targeted_reconstruction=requires_targeted,
                            ),
                        )

                if not character.isalpha() or _is_existing_projection_gap_character(character):
                    existing_projection = _is_existing_projection_gap_character(character)
                    has_existing_projection = (
                        state.gap_has_existing_projection or existing_projection
                    )
                    has_ascii_whitespace = state.gap_has_ascii_whitespace or (
                        character.isascii() and character.isspace()
                    )
                    crosses_line = character in _LOGICAL_LINE_BREAK_CHARACTERS
                    if not crosses_line and not (has_existing_projection and has_ascii_whitespace):
                        keep_best(
                            next_states,
                            expected_offset,
                            _ObfuscatedIgnoreState(
                                start=state.start,
                                last_letter_end=state.last_letter_end,
                                gaps=state.gaps,
                                requires_targeted_reconstruction=(
                                    state.requires_targeted_reconstruction
                                ),
                                gap_has_existing_projection=has_existing_projection,
                                gap_has_ascii_whitespace=has_ascii_whitespace,
                                gap_has_targeted_character=(
                                    state.gap_has_targeted_character or not existing_projection
                                ),
                            ),
                        )

        for completion in completions:
            if not _has_security_word_character_after(text, completion.end, check_runtime):
                return completion
        states = next_states
        cursor += 1
    return None


def _match_obfuscated_security_word_backward(
    text: str,
    end: int,
    expected: str,
    check_runtime: Callable[[], None] | None = None,
) -> _ObfuscatedBackwardWordMatch | None:
    """Match one fixed context word backward with the same bounded gap rules."""
    if _has_security_word_character_after(text, end, check_runtime):
        return None

    cursor = end
    while (
        cursor > 0
        and text[cursor - 1] not in _LOGICAL_LINE_BREAK_CHARACTERS
        and _is_normalization_ignored_offset(text, cursor - 1)
    ):
        _check_security_runtime(check_runtime, cursor)
        cursor -= 1
    if cursor == 0:
        return None

    cursor -= 1
    first_piece = _security_skeleton_piece(text[cursor])
    if (
        not first_piece
        or not first_piece.isascii()
        or not first_piece.isalpha()
        or not expected.endswith(first_piece)
    ):
        return None

    expected_end = len(expected) - len(first_piece)
    first_state = _ObfuscatedBackwardState(last_letter_start=cursor)
    if expected_end == 0:
        if _has_security_word_character_before(text, cursor, check_runtime):
            return None
        return _ObfuscatedBackwardWordMatch(cursor)

    states: dict[int, tuple[_ObfuscatedBackwardState, ...]] = {expected_end: (first_state,)}
    cursor -= 1

    def keep_best(
        target: dict[int, tuple[_ObfuscatedBackwardState, ...]],
        target_end: int,
        candidate: _ObfuscatedBackwardState,
    ) -> None:
        bucket = list(target.get(target_end, ()))
        candidate_rank = (
            -candidate.last_letter_start,
            candidate.requires_targeted_reconstruction,
        )
        for index, existing in enumerate(bucket):
            existing_rank = (
                -existing.last_letter_start,
                existing.requires_targeted_reconstruction,
            )
            if candidate_rank > existing_rank:
                bucket[index] = candidate
            target[target_end] = tuple(bucket)
            return
        bucket.append(candidate)
        target[target_end] = tuple(bucket[-2:])

    while states and cursor >= 0:
        _check_security_runtime(check_runtime, cursor)
        character = text[cursor]
        piece = _security_skeleton_piece(character)
        next_states: dict[int, tuple[_ObfuscatedBackwardState, ...]] = {}
        completions: list[_ObfuscatedBackwardWordMatch] = []

        for target_end, candidates in states.items():
            for state in candidates:
                if (
                    piece
                    and piece.isascii()
                    and piece.isalpha()
                    and expected[:target_end].endswith(piece)
                ):
                    has_gap = cursor + 1 < state.last_letter_start
                    next_gaps = (
                        ((cursor + 1, state.last_letter_start),) + state.gaps
                        if has_gap
                        else state.gaps
                    )
                    requires_targeted = state.requires_targeted_reconstruction or (
                        has_gap and state.gap_has_targeted_character
                    )
                    next_target_end = target_end - len(piece)
                    if next_target_end == 0:
                        completions.append(
                            _ObfuscatedBackwardWordMatch(
                                cursor,
                                next_gaps,
                                requires_targeted,
                            )
                        )
                    elif next_target_end > 0:
                        keep_best(
                            next_states,
                            next_target_end,
                            _ObfuscatedBackwardState(
                                last_letter_start=cursor,
                                gaps=next_gaps,
                                requires_targeted_reconstruction=requires_targeted,
                            ),
                        )

                if not character.isalpha() or _is_existing_projection_gap_character(character):
                    existing_projection = _is_existing_projection_gap_character(character)
                    has_existing_projection = (
                        state.gap_has_existing_projection or existing_projection
                    )
                    has_ascii_whitespace = state.gap_has_ascii_whitespace or (
                        character.isascii() and character.isspace()
                    )
                    crosses_line = character in _LOGICAL_LINE_BREAK_CHARACTERS
                    if not crosses_line and not (has_existing_projection and has_ascii_whitespace):
                        keep_best(
                            next_states,
                            target_end,
                            _ObfuscatedBackwardState(
                                last_letter_start=state.last_letter_start,
                                gaps=state.gaps,
                                requires_targeted_reconstruction=(
                                    state.requires_targeted_reconstruction
                                ),
                                gap_has_existing_projection=has_existing_projection,
                                gap_has_ascii_whitespace=has_ascii_whitespace,
                                gap_has_targeted_character=(
                                    state.gap_has_targeted_character or not existing_projection
                                ),
                            ),
                        )

        for completion in completions:
            if not _has_security_word_character_before(text, completion.start, check_runtime):
                return completion
        states = next_states
        cursor -= 1
    return None


def _obfuscated_action_completions(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[tuple[str, int, int, tuple[tuple[int, int], ...], bool]]:
    """Yield fixed-action DP reconstructions in one forward source pass.

    A non-alphabetic character may be both filler and a Unicode skeleton
    letter (for example, a symbol resembling ``e``). All existing P1 action
    verbs are folded into the same automaton. The earliest and latest source
    starts are retained at each action/offset: the former preserves a valid
    left context while the latter recovers after an unsafe earlier gap. The
    action set and state count are fixed, so time is linear and auxiliary state
    is constant.
    """
    states: dict[tuple[str, int], tuple[_ObfuscatedIgnoreState, ...]] = {}
    cursor = 0
    action_start_pattern = (
        _ASCII_OBFUSCATED_ACTION_START_PATTERN
        if text.isascii()
        else _OBFUSCATED_ACTION_START_PATTERN
    )
    if check_runtime is not None:
        check_runtime()

    def keep_extremes(
        target: dict[tuple[str, int], tuple[_ObfuscatedIgnoreState, ...]],
        state_key: tuple[str, int],
        candidate: _ObfuscatedIgnoreState,
    ) -> None:
        bucket = list(target.get(state_key, ()))
        for index, existing in enumerate(bucket):
            if existing.start != candidate.start:
                continue
            candidate_rank = (
                candidate.last_letter_end,
                candidate.requires_targeted_reconstruction,
            )
            existing_rank = (
                existing.last_letter_end,
                existing.requires_targeted_reconstruction,
            )
            if candidate_rank > existing_rank:
                bucket[index] = candidate
            target[state_key] = tuple(bucket)
            return

        bucket.append(candidate)
        if len(bucket) > 2:
            bucket = [
                min(bucket, key=lambda state: state.start),
                max(bucket, key=lambda state: state.start),
            ]
        target[state_key] = tuple(sorted(bucket, key=lambda state: state.start))

    while cursor < len(text):
        if not states:
            candidate = action_start_pattern.search(text, cursor)
            if check_runtime is not None:
                check_runtime()
            if candidate is None:
                return
            cursor = candidate.start()

        _check_security_runtime(check_runtime, cursor)
        character = text[cursor]
        run_end = _existing_projection_run_end(text, cursor) if states else None
        skeleton = _fold_security_character(character)
        next_states: dict[tuple[str, int], tuple[_ObfuscatedIgnoreState, ...]] = {}
        completions: list[tuple[str, int, int, tuple[tuple[int, int], ...], bool]] = []

        for (expected, expected_offset), candidates in states.items():
            for state in candidates:
                if skeleton != expected[expected_offset]:
                    pass
                else:
                    has_gap = cursor > state.last_letter_end
                    next_gaps = (
                        state.gaps + ((state.last_letter_end, cursor),) if has_gap else state.gaps
                    )
                    requires_targeted = state.requires_targeted_reconstruction or (
                        has_gap and state.gap_has_targeted_character
                    )
                    next_expected_offset = expected_offset + 1
                    if next_expected_offset == len(expected):
                        completions.append(
                            (
                                expected,
                                state.start,
                                cursor + 1,
                                next_gaps,
                                requires_targeted,
                            )
                        )
                    else:
                        keep_extremes(
                            next_states,
                            (expected, next_expected_offset),
                            _ObfuscatedIgnoreState(
                                start=state.start,
                                last_letter_end=cursor + 1,
                                gaps=next_gaps,
                                requires_targeted_reconstruction=requires_targeted,
                            ),
                        )

                if not character.isalpha() or _is_existing_projection_gap_character(character):
                    existing_projection = _is_existing_projection_gap_character(character)
                    has_existing_projection = (
                        state.gap_has_existing_projection or existing_projection
                    )
                    has_ascii_whitespace = state.gap_has_ascii_whitespace or (
                        character.isascii() and character.isspace()
                    )
                    crosses_line = character in _LOGICAL_LINE_BREAK_CHARACTERS
                    if not crosses_line and not (has_existing_projection and has_ascii_whitespace):
                        keep_extremes(
                            next_states,
                            (expected, expected_offset),
                            _ObfuscatedIgnoreState(
                                start=state.start,
                                last_letter_end=state.last_letter_end,
                                gaps=state.gaps,
                                requires_targeted_reconstruction=(
                                    state.requires_targeted_reconstruction
                                ),
                                gap_has_existing_projection=has_existing_projection,
                                gap_has_ascii_whitespace=has_ascii_whitespace,
                                gap_has_targeted_character=(
                                    state.gap_has_targeted_character or not existing_projection
                                ),
                            ),
                        )

        if skeleton in _OBFUSCATED_ACTION_INITIALS and not _has_security_word_character_before(
            text,
            cursor,
            check_runtime,
        ):
            for expected in _OBFUSCATED_INSTRUCTION_ACTIONS:
                if skeleton == expected[0]:
                    keep_extremes(
                        next_states,
                        (expected, 1),
                        _ObfuscatedIgnoreState(
                            start=cursor,
                            last_letter_end=cursor + 1,
                        ),
                    )

        states = next_states
        cursor = run_end if run_end is not None else cursor + 1
        yield from completions


def _obfuscated_instruction_matches(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[_ObfuscatedInstructionMatch]:
    """Yield context-bound P1 phrases with non-alpha inter-letter fillers.

    Fixed action and context state machines avoid global digit stripping:
    opaque identifiers remain unchanged unless the reconstructed phrase is an
    existing P1 instruction-override form. Each source character is visited a
    constant number of times and only bounded gap ranges are retained.
    """
    accepted_until = 0
    for (
        action,
        action_start,
        action_end,
        action_gaps,
        action_requires_targeted,
    ) in _obfuscated_action_completions(
        text,
        check_runtime,
    ):
        if action_start < accepted_until or (
            _has_security_word_character_after(text, action_end, check_runtime)
        ):
            continue

        context_match = _obfuscated_instruction_right_context(
            text,
            action,
            action_end,
            check_runtime,
        )
        if context_match is None:
            if action != "ignore":
                continue
            left_context_match = _obfuscated_instruction_left_context(
                text,
                action_start,
                check_runtime,
            )
            if left_context_match is None:
                continue
            if not (
                action_requires_targeted or left_context_match.requires_targeted_reconstruction
            ):
                continue
            match_end = action_end
            gaps = tuple(sorted(left_context_match.gaps + action_gaps))
        else:
            if not (action_requires_targeted or context_match.requires_targeted_reconstruction):
                continue
            match_end = context_match.end
            gaps = action_gaps + context_match.gaps

        yield _ObfuscatedInstructionMatch(
            start=action_start,
            end=match_end,
            gaps=gaps,
            evidence_offset=next(
                offset
                for gap_start, gap_end in gaps
                for offset in range(gap_start, gap_end)
                if not _is_existing_projection_gap_character(text[offset])
            ),
        )
        accepted_until = match_end


def _obfuscated_instruction_gap_offsets(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[int]:
    """Yield filler offsets only for context-bound obfuscated instructions."""
    for match in _obfuscated_instruction_matches(text, check_runtime):
        for start, end in match.gaps:
            for offset in range(start, end):
                if check_runtime is not None and offset % 4096 == 0:
                    check_runtime()
                yield offset


@lru_cache(maxsize=_TEXT_PREDICATE_CACHE_SIZE)
def _has_letter_spacing_run(text: str) -> bool:
    """Use a C-level ASCII prefilter before the exact Unicode-aware scan."""
    return next(_letter_spacing_run_spans(text), None) is not None


@lru_cache(maxsize=_TEXT_PREDICATE_CACHE_SIZE)
def _has_obfuscated_instruction(text: str) -> bool:
    """Return whether any obfuscated instruction is present.

    Existence is all ``security_text_views`` needs, and unlike the generator it
    is a plain bool, so it can be memoized without materializing the matches or
    handing the same iterator to two consumers.
    """
    return next(_obfuscated_instruction_matches(text), None) is not None


def _letter_spacing_gap_offsets(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[int]:
    """Yield only the separator offsets inside confirmed letter-spacing runs."""
    for start, end in _letter_spacing_run_spans(text, check_runtime):
        for offset in range(start, end):
            if check_runtime is not None and offset % 4096 == 0:
                check_runtime()
            if _is_letter_spacing_separator(text[offset]):
                yield offset


def _compute_token_gap_character(ch: str) -> bool:
    """Return whether *ch* can start or continue a token-bridging gap run.

    For a non-ASCII character this is one category lookup: the default
    ignorables and the replacement character are checked first, and the rest
    is exactly the Cf, Cc and Z categories (unconditionally ignored format and
    control characters, and non-ASCII separators). ASCII characters keep the
    precomputed table path in `_is_token_gap_character`, so the allowed format
    characters (newline, carriage return, tab) stay non-gaps here.
    """
    if is_default_ignorable(ch) or ch == "\ufffd":
        return True
    if ch.isascii():
        return _is_unconditionally_ignored(ch)
    category = unicodedata.category(ch)
    return category in {"Cf", "Cc"} or category.startswith("Z")


_ASCII_TOKEN_GAP_CHARS = frozenset(
    ch for ch in map(chr, range(128)) if _compute_token_gap_character(ch)
)

# Every character `_is_token_gap_character` accepts, as ranges derived
# exhaustively from that predicate over U+0000..U+10FFFF (Unicode 15.0
# runtime; the default-ignorable subset matches the pinned Unicode 15.1.0
# ranges in `_DEFAULT_IGNORABLE_RANGES`). The old whole-string skip only
# excluded pure printable-ASCII text, so any CJK or Sinhala window passed it
# and paid a per-character Python walk even when the text held no gap
# character at all. This class is the exact gap set, so a non-match proves
# the walk below would yield nothing. Regenerate the ranges if the Unicode
# version changes; test_token_gap_fast_paths pins every range boundary.
_TOKEN_GAP_RANGES = (
    (0x0000, 0x0008),
    (0x000B, 0x000C),
    (0x000E, 0x001F),
    (0x007F, 0x00A0),
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x115F, 0x1160),
    (0x1680, 0x1680),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x2000, 0x200F),
    (0x2028, 0x202F),
    (0x205F, 0x206F),
    (0x3000, 0x3000),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFB),
    (0xFFFD, 0xFFFD),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
_TOKEN_GAP_CHARACTER = re.compile(
    "["
    + "".join(
        re.escape(chr(start)) if start == end else f"{re.escape(chr(start))}-{re.escape(chr(end))}"
        for start, end in _TOKEN_GAP_RANGES
    )
    + "]"
)


def _is_token_gap_character(ch: str) -> bool:
    if ch.isascii():
        return ch in _ASCII_TOKEN_GAP_CHARS
    return _compute_token_gap_character(ch)


def _iter_token_bridging_gap_spans(
    text: str,
    *,
    require_word_boundaries: bool,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[tuple[int, int]]:
    """Yield contextual noise runs incrementally, checking the deadline.

    This is the walk body of `_token_bridging_gap_spans`: the text is only
    walked when it contains at least one character from the exact gap set,
    so gap-free mixed-script windows return immediately instead of paying
    a per-character Python walk. The walk streams spans instead of
    collecting them, and the caller's deadline is checked every 4096
    offsets, so a dense or oversized input is abandoned promptly and a
    consumer that only needs early spans never pays for the rest of the
    walk. Callers pass window-bounded text when they can, but
    `artifact_integrity._text_signals` may pass a whole cached file here,
    so the walk itself must stay incremental and deadline-aware.
    """
    if _TOKEN_GAP_CHARACTER.search(text) is None:
        return
    offset = 0
    next_check = 0
    while offset < len(text):
        if check_runtime is not None and offset >= next_check:
            check_runtime()
            next_check += 4096
        if not _is_token_gap_character(text[offset]):
            offset += 1
            continue
        start = offset
        while offset < len(text) and _is_token_gap_character(text[offset]):
            if check_runtime is not None and offset >= next_check:
                check_runtime()
                next_check += 4096
            if is_default_ignorable(text[offset]):
                run = _DEFAULT_IGNORABLE_RUN_PATTERN.match(text, offset)
                if run is not None:
                    offset = run.end()
                    continue
            offset += 1
        before_is_word = start > 0 and _is_word_character(text[start - 1])
        after_is_word = offset < len(text) and _is_word_character(text[offset])
        is_contextual = (
            before_is_word and after_is_word
            if require_word_boundaries
            else before_is_word or after_is_word
        )
        if is_contextual:
            yield start, offset


# Admission bound for the gap-span cache. A span costs one tuple plus two
# integers (about 112 bytes), so 64 entries of at most this many spans retain
# under 60 MB worst case. Alternating word and gap characters yield about
# 128,000 spans per 256K window, so dense results are never admitted: they
# are recomputed per call, which is the pre-cache behavior, while the
# gap-free and sparse fast paths stay cached.
_TOKEN_GAP_SPAN_CACHE_MAX_SPANS = 8192
# The cache key holds the complete input text, so admission also bounds the
# text itself. Windows are at most 256K characters; a whole cached file (up
# to 16 MiB) is never admitted as a key, so successive distinct sparse files
# cannot leave full artifacts retained across requests. Total retained key
# text is bounded separately, with LRU eviction, so small windows still
# share the fast path without unbounded retention.
_TOKEN_GAP_SPAN_CACHE_MAX_TEXT_CHARS = 262144
_TOKEN_GAP_SPAN_CACHE_MAX_RETAINED_CHARS = 8 * 1024 * 1024
_TOKEN_GAP_SPAN_CACHE_LOCK = threading.Lock()
_TOKEN_GAP_SPAN_CACHE: OrderedDict[tuple[str, bool], tuple[tuple[int, int], ...]] = OrderedDict()
_TOKEN_GAP_SPAN_CACHE_STATS = {"hits": 0, "misses": 0, "retained_chars": 0}


class _TokenGapSpanCacheInfo(NamedTuple):
    hits: int
    misses: int
    maxsize: int
    currsize: int


def _cached_token_bridging_gap_spans(
    text: str,
    require_word_boundaries: bool,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[tuple[int, int]]:
    """Yield one window's gap spans, memoizing only sparse small windows.

    Cache hits yield the stored spans. On a miss the walk streams spans
    incrementally with deadline checks every 4096 offsets, collecting at
    most _TOKEN_GAP_SPAN_CACHE_MAX_SPANS spans; a denser result is never
    stored and keeps streaming without first materializing the complete
    list, so a dense or oversized input cannot trade the CPU stall for
    unbounded retained memory. Texts longer than
    _TOKEN_GAP_SPAN_CACHE_MAX_TEXT_CHARS are never admitted either: the
    key would otherwise retain the whole input. A consumer that stops
    pulling early simply leaves the entry unstored.
    """
    key = (text, require_word_boundaries)
    with _TOKEN_GAP_SPAN_CACHE_LOCK:
        cached = _TOKEN_GAP_SPAN_CACHE.get(key)
        if cached is not None:
            _TOKEN_GAP_SPAN_CACHE.move_to_end(key)
            _TOKEN_GAP_SPAN_CACHE_STATS["hits"] += 1
        else:
            _TOKEN_GAP_SPAN_CACHE_STATS["misses"] += 1
    if cached is not None:
        yield from cached
        return
    collected: list[tuple[int, int]] = []
    dense = False
    for span in _iter_token_bridging_gap_spans(
        text,
        require_word_boundaries=require_word_boundaries,
        check_runtime=check_runtime,
    ):
        if not dense:
            collected.append(span)
            if len(collected) > _TOKEN_GAP_SPAN_CACHE_MAX_SPANS:
                dense = True
                collected.clear()
        yield span
    if dense or len(text) > _TOKEN_GAP_SPAN_CACHE_MAX_TEXT_CHARS:
        return
    with _TOKEN_GAP_SPAN_CACHE_LOCK:
        if key not in _TOKEN_GAP_SPAN_CACHE:
            _TOKEN_GAP_SPAN_CACHE[key] = tuple(collected)
            _TOKEN_GAP_SPAN_CACHE.move_to_end(key)
            _TOKEN_GAP_SPAN_CACHE_STATS["retained_chars"] += len(text)
            while (
                len(_TOKEN_GAP_SPAN_CACHE) > _TEXT_PREDICATE_CACHE_SIZE
                or _TOKEN_GAP_SPAN_CACHE_STATS["retained_chars"]
                > _TOKEN_GAP_SPAN_CACHE_MAX_RETAINED_CHARS
            ):
                old_key, _old_spans = _TOKEN_GAP_SPAN_CACHE.popitem(last=False)
                _TOKEN_GAP_SPAN_CACHE_STATS["retained_chars"] -= len(old_key[0])


def _token_gap_span_cache_clear() -> None:
    with _TOKEN_GAP_SPAN_CACHE_LOCK:
        _TOKEN_GAP_SPAN_CACHE.clear()
        _TOKEN_GAP_SPAN_CACHE_STATS["hits"] = 0
        _TOKEN_GAP_SPAN_CACHE_STATS["misses"] = 0
        _TOKEN_GAP_SPAN_CACHE_STATS["retained_chars"] = 0


def _token_gap_span_cache_info() -> _TokenGapSpanCacheInfo:
    with _TOKEN_GAP_SPAN_CACHE_LOCK:
        return _TokenGapSpanCacheInfo(
            hits=_TOKEN_GAP_SPAN_CACHE_STATS["hits"],
            misses=_TOKEN_GAP_SPAN_CACHE_STATS["misses"],
            maxsize=_TEXT_PREDICATE_CACHE_SIZE,
            currsize=len(_TOKEN_GAP_SPAN_CACHE),
        )


_cached_token_bridging_gap_spans.cache_clear = _token_gap_span_cache_clear
_cached_token_bridging_gap_spans.cache_info = _token_gap_span_cache_info


def _token_bridging_gap_spans(
    text: str,
    *,
    require_word_boundaries: bool = True,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[tuple[int, int]]:
    """Yield contextual noise runs in one pass without crossing ASCII spaces.

    Gap spans are memoized per text, since the same window texts are scanned
    once per static analyzer (around fifteen times per artifact) and the
    spans are pure functions of the text. Only sparse results from texts
    within the window bound are retained: windows with more than
    _TOKEN_GAP_SPAN_CACHE_MAX_SPANS spans, and texts longer than
    _TOKEN_GAP_SPAN_CACHE_MAX_TEXT_CHARS, are recomputed on every call
    instead of being cached, so dense text cannot retain unbounded span
    tuples or whole-file keys. A cache miss streams spans with deadline
    checks every 4096 offsets, so the walk is abandoned promptly and a
    consumer that only needs early spans never pays for the rest.
    """
    for start, end in _cached_token_bridging_gap_spans(
        text, require_word_boundaries=require_word_boundaries, check_runtime=check_runtime
    ):
        if check_runtime is not None:
            check_runtime()
        yield start, end


def _is_contextual_default_ignorable_offset(text: str, offset: int) -> bool:
    """Return whether one offset is an ignorable outside an emoji presentation form."""
    ch = text[offset]
    if not is_default_ignorable(ch) or _is_unconditionally_ignored(ch):
        return False
    previous = text[offset - 1] if offset else ""
    following = text[offset + 1] if offset + 1 < len(text) else ""
    return not (
        0xFE00 <= ord(ch) <= 0xFE0F
        and (
            previous
            and _is_emoji_base(previous)
            or following
            and unicodedata.category(following) == "Me"
        )
    )


def _is_suspicious_variation_selector(text: str, offset: int) -> bool:
    """Return whether a variation selector at ``offset`` should be reported.

    U+FE0E/U+FE0F after any symbol (category S*, e.g. a text-default glyph such
    as a play button or a star) only choose the presentation style and are
    benign; other selectors are reported unless they follow an emoji base.
    """
    if not _is_contextual_default_ignorable_offset(text, offset):
        return False
    if ord(text[offset]) in (0xFE0E, 0xFE0F) and offset:
        return not unicodedata.category(text[offset - 1]).startswith("S")
    return True


def _contextual_default_ignorable_spans(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[tuple[int, int]]:
    """Yield removable ignorable spans without walking homogeneous runs in Python."""
    for gap_start, gap_end in _token_bridging_gap_spans(
        text,
        require_word_boundaries=False,
        check_runtime=check_runtime,
    ):
        for match in _DEFAULT_IGNORABLE_RUN_PATTERN.finditer(text, gap_start, gap_end):
            if check_runtime is not None:
                check_runtime()
            start, end = match.span()
            character = text[start]
            if text.count(character, start, end) == end - start:
                if _is_unconditionally_ignored(character):
                    continue
                contextual_start = (
                    start if _is_contextual_default_ignorable_offset(text, start) else start + 1
                )
                contextual_end = (
                    end if _is_contextual_default_ignorable_offset(text, end - 1) else end - 1
                )
                if contextual_start < contextual_end:
                    yield contextual_start, contextual_end
                continue

            span_start: int | None = None
            for offset in range(start, end):
                if check_runtime is not None and offset % 4096 == 0:
                    check_runtime()
                if _is_contextual_default_ignorable_offset(text, offset):
                    if span_start is None:
                        span_start = offset
                elif span_start is not None:
                    yield span_start, offset
                    span_start = None
            if span_start is not None:
                yield span_start, end


def _normalization_ignored_spans_in_gap(
    text: str,
    gap_start: int,
    gap_end: int,
) -> Iterator[tuple[int, int]]:
    """Yield the normalized-view removals inside one contextual gap."""
    for match in _DEFAULT_IGNORABLE_RUN_PATTERN.finditer(text, gap_start, gap_end):
        start, end = match.span()
        ignored_start = (
            start
            if _is_unconditionally_ignored(text[start])
            or _is_contextual_default_ignorable_offset(text, start)
            else start + 1
        )
        ignored_end = (
            end
            if _is_unconditionally_ignored(text[end - 1])
            or _is_contextual_default_ignorable_offset(text, end - 1)
            else end - 1
        )
        if ignored_start < ignored_end:
            yield ignored_start, ignored_end


def _normalization_ignored_spans(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[tuple[int, int]]:
    """Yield whole default-ignorable runs removable by the normalized view."""
    for gap_start, gap_end in _token_bridging_gap_spans(
        text,
        require_word_boundaries=False,
        check_runtime=check_runtime,
    ):
        yield from _normalization_ignored_spans_in_gap(text, gap_start, gap_end)


def _contextual_default_ignorable_offsets(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[int]:
    """Yield non-format default-ignorables next to text without altering emoji forms."""
    for start, end in _contextual_default_ignorable_spans(text, check_runtime):
        for offset in range(start, end):
            if check_runtime is not None and offset % 4096 == 0:
                check_runtime()
            yield offset


def _contextual_default_ignorable_boundary_spans(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[tuple[int, int]]:
    """Yield token-boundary gaps containing a non-emoji ignorable.

    A token-boundary gap has a word character on exactly one side. This keeps
    whole-token concealment evidence separate from in-token normalization.
    """
    if not _contains_default_ignorable(text):
        if check_runtime is not None:
            check_runtime()
        return

    for start, end in _token_bridging_gap_spans(
        text,
        require_word_boundaries=False,
        check_runtime=check_runtime,
    ):
        before_is_word = start > 0 and _is_word_character(text[start - 1])
        after_is_word = end < len(text) and _is_word_character(text[end])
        if before_is_word == after_is_word:
            continue
        for offset in range(start, end):
            if check_runtime is not None and offset % 4096 == 0:
                check_runtime()
            if _is_contextual_default_ignorable_offset(text, offset):
                yield start, end
                break


def _compact_gap_offsets(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[int]:
    """Yield word-bounded separator runs that the compact view may remove."""
    for start, end in _token_bridging_gap_spans(text, check_runtime=check_runtime):
        character = text[start]
        if text.count(character, start, end) == end - start:
            if _is_non_ascii_separator(character):
                for offset in range(start, end):
                    if check_runtime is not None and offset % 4096 == 0:
                        check_runtime()
                    yield offset
            continue
        has_non_ascii_separator = False
        for offset in range(start, end):
            if check_runtime is not None and offset % 4096 == 0:
                check_runtime()
            has_non_ascii_separator = has_non_ascii_separator or _is_non_ascii_separator(
                text[offset]
            )
        if has_non_ascii_separator:
            for offset in range(start, end):
                if check_runtime is not None and offset % 4096 == 0:
                    check_runtime()
                yield offset


def _next_offset(offsets: Iterator[int]) -> int | None:
    return next(offsets, None)


def normalized_security_view(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> SecurityTextView:
    """Build an NFKC/UTS #39 ASCII-skeleton view with compact offsets."""
    output = StringIO()
    offsets = array("I")
    if check_runtime is not None:
        check_runtime()
    contextual_spans = iter(_normalization_ignored_spans(text, check_runtime))
    next_contextual = next(contextual_spans, None)
    source_offset = 0
    while source_offset < len(text):
        if check_runtime is not None and source_offset % 4096 == 0:
            check_runtime()
        if next_contextual is not None and source_offset == next_contextual[0]:
            source_offset = next_contextual[1]
            next_contextual = next(contextual_spans, None)
            continue
        ch = text[source_offset]
        if _is_unconditionally_ignored(ch):
            source_offset += 1
            continue
        normalized = unicodedata.normalize("NFKC", ch).translate(ASCII_CONFUSABLE_SKELETON)
        for normalized_char in normalized:
            output.write(normalized_char)
            offsets.append(source_offset)
        source_offset += 1
    return SecurityTextView("normalized", output.getvalue(), offsets)


def normalized_security_prefix(text: str, max_chars: int) -> str:
    """Return an exact bounded prefix of the normalized security projection."""
    if max_chars <= 0:
        return ""

    output = StringIO()
    output_chars = 0

    def append(character: str) -> bool:
        nonlocal output_chars
        normalized = unicodedata.normalize("NFKC", character).translate(ASCII_CONFUSABLE_SKELETON)
        remaining = max_chars - output_chars
        output.write(normalized[:remaining])
        output_chars += min(len(normalized), remaining)
        return output_chars >= max_chars

    source_offset = 0
    while source_offset < len(text) and output_chars < max_chars:
        if not _is_token_gap_character(text[source_offset]):
            if append(text[source_offset]):
                break
            source_offset += 1
            continue

        gap_start = source_offset
        while source_offset < len(text) and _is_token_gap_character(text[source_offset]):
            source_offset += 1
        gap_end = source_offset
        before_is_word = gap_start > 0 and _is_word_character(text[gap_start - 1])
        after_is_word = gap_end < len(text) and _is_word_character(text[gap_end])
        ignored_spans = iter(
            _normalization_ignored_spans_in_gap(text, gap_start, gap_end)
            if before_is_word or after_is_word
            else ()
        )
        next_ignored = next(ignored_spans, None)
        gap_offset = gap_start
        while gap_offset < gap_end and output_chars < max_chars:
            if next_ignored is not None and gap_offset == next_ignored[0]:
                gap_offset = next_ignored[1]
                next_ignored = next(ignored_spans, None)
                continue
            if not _is_unconditionally_ignored(text[gap_offset]) and append(text[gap_offset]):
                break
            gap_offset += 1

    return output.getvalue()


def obfuscated_instruction_view(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> SecurityTextView:
    """Normalize text while removing only context-bound instruction fillers."""
    output = StringIO()
    offsets = array("I")
    if check_runtime is not None:
        check_runtime()
    contextual_offsets = iter(_contextual_default_ignorable_offsets(text, check_runtime))
    instruction_offsets = iter(_obfuscated_instruction_gap_offsets(text, check_runtime))
    next_contextual = _next_offset(contextual_offsets)
    next_instruction = _next_offset(instruction_offsets)
    for source_offset, ch in enumerate(text):
        if check_runtime is not None and source_offset % 4096 == 0:
            check_runtime()
        is_contextual = source_offset == next_contextual
        is_instruction = source_offset == next_instruction
        if is_contextual:
            next_contextual = _next_offset(contextual_offsets)
        if is_instruction:
            next_instruction = _next_offset(instruction_offsets)
        if (
            _is_unconditionally_ignored(ch)
            and ch not in _LOGICAL_LINE_BREAK_CHARACTERS
            or is_contextual
            or is_instruction
        ):
            continue
        normalized = unicodedata.normalize("NFKC", ch).translate(ASCII_CONFUSABLE_SKELETON)
        for normalized_char in normalized:
            output.write(normalized_char)
            offsets.append(source_offset)
    return SecurityTextView("obfuscated-instruction", output.getvalue(), offsets)


def compact_letter_view(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> SecurityTextView:
    """Remove compact binary/format noise between letters without joining words."""
    output = StringIO()
    offsets = array("I")
    if check_runtime is not None:
        check_runtime()
    contextual_offsets = iter(_contextual_default_ignorable_offsets(text, check_runtime))
    compact_offsets = iter(_compact_gap_offsets(text, check_runtime))
    letter_spacing_offsets = iter(_letter_spacing_gap_offsets(text, check_runtime))
    obfuscated_instruction_offsets = iter(_obfuscated_instruction_gap_offsets(text, check_runtime))
    next_contextual = _next_offset(contextual_offsets)
    next_compact = _next_offset(compact_offsets)
    next_letter_spacing = _next_offset(letter_spacing_offsets)
    next_obfuscated_instruction = _next_offset(obfuscated_instruction_offsets)
    for source_offset, ch in enumerate(text):
        if check_runtime is not None and source_offset % 4096 == 0:
            check_runtime()
        is_contextual = source_offset == next_contextual
        is_compact = source_offset == next_compact
        is_letter_spacing = source_offset == next_letter_spacing
        is_obfuscated_instruction = source_offset == next_obfuscated_instruction
        if is_contextual:
            next_contextual = _next_offset(contextual_offsets)
        if is_compact:
            next_compact = _next_offset(compact_offsets)
        if is_letter_spacing:
            next_letter_spacing = _next_offset(letter_spacing_offsets)
        if is_obfuscated_instruction:
            next_obfuscated_instruction = _next_offset(obfuscated_instruction_offsets)
        if (
            _is_unconditionally_ignored(ch)
            or ch == "\ufffd"
            or is_contextual
            or is_compact
            or is_letter_spacing
            or is_obfuscated_instruction
        ):
            continue
        normalized = unicodedata.normalize("NFKC", ch).translate(ASCII_CONFUSABLE_SKELETON)
        for normalized_char in normalized:
            output.write(normalized_char)
            offsets.append(source_offset)
    return SecurityTextView("compact", output.getvalue(), offsets)


def prompt_injection_letter_spacing_view(
    text: str,
    check_runtime: Callable[[], None] | None = None,
    *,
    preserve_identifier_boundaries: bool = True,
) -> SecurityTextView:
    """Collapse consistently separated tokens without inventing word boundaries.

    The prompt-injection analyzer alone consumes this projection. Existing
    word boundaries are retained verbatim, while consistent spaces, tabs, or
    punctuation between single-character tokens are removed with exact raw-gap
    provenance. A completely boundary-free run therefore remains one condensed
    token and cannot acquire a guessed P3 or P4 segmentation. Identifier-adjacent
    runs are preserved for semantic classification; artifact-integrity may opt
    into their projection solely to produce an ambiguity finding.
    """
    if check_runtime is not None:
        check_runtime()
    if _PROMPT_SPACING_CANDIDATE.search(text) is None:
        return SecurityTextView("prompt-letter-spacing", text)
    processed_since_check = 0

    def record_work(characters: int = 1) -> None:
        nonlocal processed_since_check
        if check_runtime is None:
            return
        processed_since_check += characters
        if processed_since_check >= 4096:
            check_runtime()
            processed_since_check %= 4096

    output = StringIO()
    offsets = array("I")
    reconstructions: list[SecurityTextReconstruction] = []
    transformed = False

    def append_source(start: int, end: int) -> None:
        while start < end:
            chunk_end = min(start + 4096 - processed_since_check, end)
            output.write(text[start:chunk_end])
            offsets.extend(range(start, chunk_end))
            record_work(chunk_end - start)
            start = chunk_end

    cursor = 0
    index = 0
    while index < len(text):
        record_work()
        # A line break is never a token: starting a run on it would treat the
        # previous line's last character as the identifier-boundary neighbor.
        if text[index] in _LOGICAL_LINE_BREAK_CHARACTERS or _is_letter_spacing_separator(
            text[index]
        ):
            index += 1
            continue

        run_start = index
        unit_offsets = array("I", (run_start,))
        run_tail = text[run_start].casefold()[-8:]
        url_mode = False
        spacing_width: int | None = None
        run_end = run_start + 1
        while run_end < len(text):
            gap_start = run_end
            if text[gap_start].isspace() and text[gap_start] not in _LOGICAL_LINE_BREAK_CHARACTERS:
                while (
                    run_end < len(text)
                    and text[run_end].isspace()
                    and text[run_end] not in _LOGICAL_LINE_BREAK_CHARACTERS
                ):
                    record_work()
                    run_end += 1
                if run_end < len(text) and _is_letter_spacing_separator(text[run_end]):
                    punctuation = text[run_end]
                    punctuation_is_unit = (
                        punctuation == ":"
                        and run_tail in {"http", "https"}
                        or punctuation == "/"
                        and run_tail.endswith(("http:", "https:", "http:/", "https:/"))
                        or punctuation == "."
                        and url_mode
                        or punctuation == "'"
                        and run_tail.endswith("user")
                    )
                    if not punctuation_is_unit:
                        run_end += 1
                        record_work()
                        while (
                            run_end < len(text)
                            and text[run_end].isspace()
                            and text[run_end] not in _LOGICAL_LINE_BREAK_CHARACTERS
                        ):
                            record_work()
                            run_end += 1
            elif _is_letter_spacing_separator(text[gap_start]):
                marker = text[gap_start]
                while run_end < len(text) and (
                    text[run_end] == marker
                    or text[run_end].isspace()
                    and text[run_end] not in _LOGICAL_LINE_BREAK_CHARACTERS
                ):
                    record_work()
                    run_end += 1
            if gap_start == run_end:
                break
            if run_end >= len(text):
                run_end = gap_start
                break

            gap = text[gap_start:run_end]
            gap_signature = _letter_spacing_gap_signature(gap)
            whitespace_gap = all(character.isspace() for character in gap)
            if gap_signature is None and not whitespace_gap:
                run_end = gap_start
                break

            # A separator before a multi-letter word is an observed token
            # boundary, not another inter-character gap. In particular, this
            # keeps the first character of "conversation" out of "s e n d".
            if text[run_end].isalpha() and run_end + 1 < len(text) and text[run_end + 1].isalpha():
                run_end = gap_start
                break

            if whitespace_gap:
                if spacing_width is not None and len(gap) != spacing_width:
                    run_end = gap_start
                    break
                spacing_width = len(gap)

            unit_offsets.append(run_end)
            run_tail = (run_tail + text[run_end].casefold())[-8:]
            url_mode = url_mode or "://" in run_tail
            run_end += 1

        if len(unit_offsets) == 1:
            index += 1
            continue

        # Do not rewrite a letter-spaced fragment embedded in an identifier.
        # Advance past rejected runs too, so attacker-controlled near misses
        # cannot force quadratic rescanning from every interior character.
        left_identifier = run_start > 0 and _is_word_character(text[run_start - 1])
        right_identifier = run_end < len(text) and _is_word_character(text[run_end])
        left_letter = run_start > 0 and text[run_start - 1].isalpha()
        right_letter = run_end < len(text) and text[run_end].isalpha()
        boundary_is_safe = (
            not left_identifier and not right_identifier
            if preserve_identifier_boundaries
            else not left_letter and not right_letter
        )
        if boundary_is_safe:
            append_source(cursor, run_start)
            derived_start = len(offsets)
            for source_offset in unit_offsets:
                record_work()
                output.write(text[source_offset])
                offsets.append(source_offset)
            reconstructions.append(
                SecurityTextReconstruction(
                    derived_start=derived_start,
                    derived_end=len(offsets),
                    source_start=run_start,
                    source_end=run_end,
                )
            )
            cursor = run_end
            transformed = True
        # Retrying at the second unit after a left-side rejection prevents one
        # malformed prefix from hiding a valid suffix. Only the first attempt
        # can have an adjacent left identifier, so the scan remains linear.
        index = unit_offsets[1] if not boundary_is_safe and left_identifier else run_end

    if not transformed:
        return SecurityTextView("prompt-letter-spacing", text)
    append_source(cursor, len(text))
    return SecurityTextView(
        "prompt-letter-spacing",
        output.getvalue(),
        offsets,
        tuple(reconstructions),
    )


def multiline_prompt_injection_view(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> SecurityTextView:
    """Project isolated letter lines for ambiguity detection, never classification.

    One logical line break (optionally indented), or one horizontal space,
    between alphabetic singleton tokens is removed. Paragraphs, list markers,
    code punctuation, ordinary words and wider word gaps remain intact. Raw offsets and
    removed-gap provenance let artifact-integrity attribute an unresolved
    P3/P4-shaped instruction without treating this as semantic reconstruction.
    """
    if check_runtime is not None:
        check_runtime()
    match = _MULTILINE_PROMPT_SPACING_PAIR.search(text)
    if match is None:
        return SecurityTextView("multiline-prompt-spacing", text)

    output = StringIO()
    offsets = array("I")
    reconstructions: list[SecurityTextReconstruction] = []
    cursor = 0
    checked_offset = 0

    def record_work(source_offset: int) -> None:
        nonlocal checked_offset
        if check_runtime is not None and source_offset - checked_offset >= 4096:
            check_runtime()
            checked_offset = source_offset

    def append_source(start: int, end: int) -> None:
        while start < end:
            record_work(start)
            chunk_end = min(start + 4096, end)
            if check_runtime is not None:
                chunk_end = min(chunk_end, checked_offset + 4096)
            output.write(text[start:chunk_end])
            offsets.extend(range(start, chunk_end))
            record_work(chunk_end)
            start = chunk_end

    while match is not None:
        run_start = match.start()
        append_source(cursor, run_start)
        derived_start = len(offsets)
        output.write(text[run_start])
        offsets.append(run_start)
        while match is not None:
            last_letter = match.end() - 1
            record_work(last_letter)
            output.write(text[last_letter])
            offsets.append(last_letter)
            match = _MULTILINE_PROMPT_SPACING_PAIR.match(text, last_letter)
        cursor = last_letter + 1
        reconstructions.append(
            SecurityTextReconstruction(derived_start, len(offsets), run_start, cursor)
        )
        match = _MULTILINE_PROMPT_SPACING_PAIR.search(text, cursor)

    append_source(cursor, len(text))
    return SecurityTextView(
        "multiline-prompt-spacing", output.getvalue(), offsets, tuple(reconstructions)
    )


@lru_cache(maxsize=_TEXT_PREDICATE_CACHE_SIZE)
def _requires_normalized_security_view(text: str) -> bool:
    """Cache only the text predicate, never a scan's deadline callback."""
    return _requires_normalized_security_view_uncached(text)


def _requires_normalized_security_view_uncached(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> bool:
    """Return whether normalization can produce a distinct security view."""
    if check_runtime is not None:
        check_runtime()
    if _IGNORED_ASCII_CONTROL.search(text) is not None:
        return True
    if _contains_default_ignorable(text):
        return True
    if not unicodedata.is_normalized("NFKC", text):
        return True
    if check_runtime is not None:
        check_runtime()
    # The confusable map has no ASCII keys; avoid a comparatively expensive
    # pass over large plain-ASCII windows. The old 1,515-entry regex character
    # class cost about 0.8 seconds per 284K-character CJK window even when
    # nothing matched; deleting the same set with str.translate is one C-level
    # pass, and the length only changes when a confusable is present, so the
    # result is exact.
    if not text.isascii() and len(text.translate(_CONFUSABLE_DELETION_TABLE)) != len(text):
        return True
    if text.isprintable():
        return False
    # Newline, carriage return, and tab are retained unchanged by the
    # projection. Any other non-printable character still needs the exact
    # category-aware path in ``normalized_security_view``.
    return not text.translate(_REMOVE_ALLOWED_FORMAT_CHARACTERS).isprintable()


def _has_derived_security_view(text: str) -> bool:
    """Return whether security projection produces a distinct text view."""
    if text.isascii():
        return (
            _IGNORED_ASCII_CONTROL.search(text) is not None
            or _has_letter_spacing_run(text)
            or next(_obfuscated_instruction_matches(text), None) is not None
        )
    if any(
        unicodedata.normalize("NFKC", character).translate(ASCII_CONFUSABLE_SKELETON) != character
        for character in text
    ):
        return True
    if any(_is_unconditionally_ignored(character) for character in text):
        return True
    if next(_normalization_ignored_spans(text), None) is not None:
        return True
    if "\ufffd" in text or next(_compact_gap_offsets(text), None) is not None:
        return True
    return (
        _has_letter_spacing_run(text)
        or next(
            _obfuscated_instruction_matches(text),
            None,
        )
        is not None
    )


def security_text_views(
    text: str,
    check_runtime: Callable[[], None] | None = None,
) -> tuple[SecurityTextView, ...]:
    """Return distinct raw, normalized, and compact views deterministically."""
    if check_runtime is not None:
        check_runtime()
    raw = SecurityTextView("raw", text)
    if check_runtime is None:
        has_letter_spacing = _has_letter_spacing_run(text)
        has_obfuscated_instruction = _has_obfuscated_instruction(text)
    else:
        # Deadline-aware scans must keep checking during predicate evaluation.
        # Do not put callbacks in cache keys or let a hit bypass those checks.
        has_letter_spacing = next(_letter_spacing_run_spans(text, check_runtime), None) is not None
        has_obfuscated_instruction = (
            next(_obfuscated_instruction_matches(text, check_runtime), None) is not None
        )
    if (
        text.isascii()
        and _IGNORED_ASCII_CONTROL.search(text) is None
        and not has_letter_spacing
        and not has_obfuscated_instruction
    ):
        return (raw,)
    unique = [raw]
    seen = {text}
    builders: list[Callable[[str, Callable[[], None] | None], SecurityTextView]] = []
    requires_normalization = (
        _requires_normalized_security_view(text)
        if check_runtime is None
        else _requires_normalized_security_view_uncached(text, check_runtime)
    )
    if requires_normalization:
        builders.append(normalized_security_view)
    if (
        "\ufffd" in text
        or _next_offset(iter(_compact_gap_offsets(text, check_runtime))) is not None
        or has_letter_spacing
        or has_obfuscated_instruction
    ):
        builders.append(compact_letter_view)
    if has_obfuscated_instruction:
        builders.append(obfuscated_instruction_view)
    for build_view in builders:
        if check_runtime is not None:
            check_runtime()
        view = build_view(text, check_runtime)
        if view.text not in seen:
            seen.add(view.text)
            unique.append(view)
    return tuple(unique)


def unicode_anomaly_density(text: str) -> float:
    """Return the density of format controls and token-bridging ignorables."""
    if not text:
        return 0.0
    contextual_offsets = iter(_contextual_default_ignorable_offsets(text))
    next_contextual = _next_offset(contextual_offsets)
    ignored = 0
    for offset, ch in enumerate(text):
        is_contextual = offset == next_contextual
        if is_contextual:
            next_contextual = _next_offset(contextual_offsets)
        ignored += _is_unconditionally_ignored(ch) or is_contextual
    return ignored / len(text)


def has_mixed_script_token(text: str) -> bool:
    """Detect bounded tokens that combine ASCII with Greek/Cyrillic letters."""
    token_scripts: set[str] = set()
    for ch in text:
        if ch.isascii() and ch.isalpha():
            token_scripts.add("latin")
        elif ch.isalpha():
            name = unicodedata.name(ch, "")
            if "CYRILLIC" in name:
                token_scripts.add("cyrillic")
            elif "GREEK" in name:
                token_scripts.add("greek")
        elif ch.isalnum() or ch in {"_", "-"}:
            continue
        else:
            if "latin" in token_scripts and len(token_scripts) > 1:
                return True
            token_scripts.clear()
    return "latin" in token_scripts and len(token_scripts) > 1
