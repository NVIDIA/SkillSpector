# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Stdlib-only text extraction from raster image containers.

Extracts human/tool-readable text layers without decoding pixels: PNG
``tEXt``/``iTXt``/``zTXt``/``eXIf`` chunks, JPEG ``COM`` segments and EXIF
``UserComment``/``ImageDescription``/``XPComment``, and GIF comment
extensions. No OCR engine, no third-party decoder, no Pillow, no
network. Never raises: unparseable input yields ``""``.

Every cap that may hide text and detected malformed text/EXIF fields report
``truncated = True``, so callers mark the metadata scan ``PARTIAL``. Text
chunk bytes and extracted characters are bounded, and GIF walks have a
sub-block budget, so padding cannot hide a later payload. Oversized text
yields its bounded prefix. An overrun in a PNG text or EXIF chunk, missing
required PNG text separators, unsupported text compression flags/methods,
or a malformed EXIF TIFF header/IFD offset reports truncation. EOF inside
non-text PNG structure alone does not make the metadata scan incomplete;
trailing bytes after IEND do, because the walk stops at that marker.
Nested-manifest inline
``data:`` URIs are routed through the shared bounded decode/extract/scan
flow in ``build_context`` and ``nested_artifacts``.
"""

from __future__ import annotations

import codecs
import re
import struct
import zlib
from time import monotonic
from typing import Final

IMAGE_SUFFIXES: Final[frozenset[str]] = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}
)
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
IMAGE_MAGIC_PREFIXES: Final[tuple[bytes, ...]] = (
    _PNG_SIGNATURE,
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
)

MAX_IMAGE_TEXT_CHARS: Final = 256_000
# Bound aggregate expanded metadata cached and scanned by one graph run.
# The 4,000,000-character ceiling is at most 16 MiB of text payload even
# when every Python character uses four bytes.
MAX_IMAGE_TEXT_TOTAL_CHARS: Final = 4_000_000
_MAX_CHUNK_BYTES: Final = 1_000_000
# Sub-block walks are byte-wise Python: 16 MiB of 1-byte blocks costs
# ~2 s. A 1 MiB comment needs ~4,120 full-size blocks, so 16,384 blocks
# keeps any legitimate comment while stopping a crafted walk in ~2 ms.
_MAX_SUB_BLOCKS: Final = 16_384
# Skipped GIF data is bounded by sub-block count, not absolute bytes: a
# benign 16 MiB frame needs ~66k full-size sub-blocks, while a crafted
# walk of one-byte blocks stops at 2,000,000 (~0.4 s) and reports it.
_MAX_GIF_SUB_BLOCKS: Final = 2_000_000
_PRINTABLE_ASCII_BYTES_RE = re.compile(rb"[\x20-\x7e]*")

_IFD_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 7: 1}


def has_image_magic(data: bytes) -> bool:
    """Return whether *data* opens with supported image magic bytes."""
    return data.startswith(IMAGE_MAGIC_PREFIXES)


def _decode(payload: bytes) -> str:
    """Decode a text payload without ever raising."""
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return payload.decode("latin-1")


def _decompress(payload: bytes) -> tuple[bytes, bool]:
    """Bounded zlib inflate returning ``(prefix, truncated)``.

    Oversized output yields its bounded prefix with ``truncated`` set.
    Incomplete streams and trailing bytes are flagged even when zlib
    returns a readable prefix, since compressed input may have been lost
    or ignored.
    """
    if not payload:
        return b"", True
    if len(payload) > _MAX_CHUNK_BYTES:
        payload = payload[: _MAX_CHUNK_BYTES + 1]
        skipped_input = True
    else:
        skipped_input = False
    try:
        decoder = zlib.decompressobj()
        result = decoder.decompress(payload, MAX_IMAGE_TEXT_CHARS + 1)
        if len(result) > MAX_IMAGE_TEXT_CHARS or decoder.unconsumed_tail:
            return result[:MAX_IMAGE_TEXT_CHARS], True
        return result, skipped_input or not decoder.eof or bool(decoder.unused_data)
    except zlib.error:
        return b"", True


def _collect(parts: list[str], total: int, text: str) -> tuple[int, bool]:
    """Append *text* within the global budget, reporting lost characters.

    The returned total includes separators because the caller joins parts
    with newlines. Callers continue to the container terminator after an
    exact fit so they can distinguish a complete boundary-sized layer from
    text actually omitted by the cap.
    """
    separator_chars = int(bool(parts))
    available = MAX_IMAGE_TEXT_CHARS - total - separator_chars
    if text and available > 0:
        piece = text[:available]
        parts.append(piece)
        return total + separator_chars + len(piece), len(piece) < len(text)
    return total, bool(text)


def _png_text_chunk(chunk_type: bytes, payload: bytes) -> tuple[str, bool]:
    """Return ``(text, truncated)`` carried by one PNG ancillary text chunk."""
    if chunk_type == b"tEXt":
        if len(payload) > _MAX_CHUNK_BYTES:
            _, separator, text = payload[: _MAX_CHUNK_BYTES + 1].partition(b"\x00")
            return (_decode(text) if separator else ""), True
        _, separator, text = payload.partition(b"\x00")
        return (_decode(text) if separator else ""), not separator
    if chunk_type == b"zTXt":
        keyword, separator, rest = payload.partition(b"\x00")
        if not separator or len(rest) < 1 or rest[0] != 0:
            return "", True
        decompressed, truncated = _decompress(rest[1:])
        return (_decode(decompressed) if decompressed else ""), truncated
    if chunk_type == b"iTXt":
        keyword, separator, rest = payload.partition(b"\x00")
        if not separator or len(rest) < 2:
            return "", True
        compressed, method, rest = rest[0], rest[1], rest[2:]
        _, separator, rest = rest.partition(b"\x00")
        if not separator:
            return "", True
        _, separator, text = rest.partition(b"\x00")
        if not separator:
            return "", True
        invalid_compression_flag = compressed not in (0, 1)
        if compressed:
            if method != 0:
                return "", True
            decompressed, truncated = _decompress(text)
            return (
                _decode(decompressed) if decompressed else ""
            ), truncated or invalid_compression_flag
        if len(text) > _MAX_CHUNK_BYTES:
            return _decode(text[: _MAX_CHUNK_BYTES + 1]), True
        return _decode(text), invalid_compression_flag
    return "", False


def _png_text(data: bytes) -> tuple[str, bool]:
    parts: list[str] = []
    total = 0
    truncated = False
    offset = len(_PNG_SIGNATURE)
    while True:
        if offset + 8 > len(data):
            break
        length = int.from_bytes(data[offset : offset + 4], "big")
        chunk_type = data[offset + 4 : offset + 8]
        end = offset + 12 + length
        if end > len(data):
            # Only a text-bearing chunk can hide image text. Truncated pixel
            # or container structure alone does not affect metadata coverage.
            if chunk_type in (b"tEXt", b"zTXt", b"iTXt", b"eXIf"):
                truncated = True
            break
        payload = data[offset + 8 : offset + 8 + length]
        if chunk_type in (b"tEXt", b"zTXt", b"iTXt"):
            text, capped = _png_text_chunk(chunk_type, payload)
            total, lost = _collect(parts, total, text)
            truncated = truncated or capped or lost
        elif chunk_type == b"eXIf":
            # Unlike JPEG, the eXIf payload is a bare TIFF header.
            text, capped = _exif_user_comment(payload)
            total, lost = _collect(parts, total, text)
            truncated = truncated or capped or lost
        # Non-text chunks of any in-bounds size are skipped, never breaking:
        # text after a large IDAT is valid (optimizers emit single large IDATs).
        if chunk_type == b"IEND":
            if end != len(data):
                truncated = True
            break
        offset = end
    return "\n".join(part for part in parts if part), truncated


def _ifd_field(
    data: bytes,
    order: str,
    ifd_offset: int,
    tag: int,
    *,
    expected_type: int | None = None,
    expected_count: int | None = None,
) -> tuple[bytes | None, bool]:
    """Return ``(value bytes, capped)`` for one TIFF IFD entry.

    Oversized fields yield their bounded prefix with ``capped`` set
    (memory-DoS guard without silent loss); unreadable offsets are
    reported, so a large EXIF payload cannot silently vanish.
    """
    if ifd_offset < 0 or ifd_offset + 2 > len(data):
        return None, True
    count = struct.unpack(order + "H", data[ifd_offset : ifd_offset + 2])[0]
    if count > 256:
        return None, True
    for index in range(count):
        entry = ifd_offset + 2 + index * 12
        if entry + 12 > len(data):
            return None, True
        entry_tag, field_type, field_count = struct.unpack(order + "HHI", data[entry : entry + 8])
        if entry_tag != tag:
            continue
        if (expected_type is not None and field_type != expected_type) or (
            expected_count is not None and field_count != expected_count
        ):
            return None, True
        size = _IFD_TYPE_SIZES.get(field_type, 0)
        if not size:
            return None, True
        total = field_count * size
        value = data[entry + 8 : entry + 12]
        if total <= 4:
            return value[:total], False
        value_offset = struct.unpack(order + "I", value)[0]
        if value_offset > len(data):
            return None, True
        if total > _MAX_CHUNK_BYTES:
            return data[value_offset : value_offset + _MAX_CHUNK_BYTES], True
        if value_offset + total > len(data):
            return None, True
        return data[value_offset : value_offset + total], False
    return None, False


def _exif_text_field(tiff: bytes, order: str, exif_offset: int, tag: int) -> tuple[str, bool]:
    """Return ``(text, truncated)`` for one decoded EXIF text field."""
    comment, capped = _ifd_field(tiff, order, exif_offset, tag)
    if not comment:
        return "", capped
    if tag == 0x9286:
        if len(comment) < 8:
            return "", capped
        encoding, text = comment[:8], comment[8:]
        if encoding == b"UNICODE\0":
            if text.startswith((codecs.BOM_UTF16_BE, codecs.BOM_UTF16_LE)):
                codec = "utf-16"
            elif order == ">":
                codec = "utf-16-be"
            else:
                codec = "utf-16-le"
            try:
                return text.decode(codec, errors="replace").strip("\x00").strip(), capped
            except (UnicodeDecodeError, ValueError):
                return "", capped
        return _decode(text).strip("\x00").strip(), capped
    if tag == 0x9C9C:
        # XPComment: UTF-16LE bytes without an encoding prefix.
        try:
            return comment.decode("utf-16-le", errors="replace").strip("\x00").strip(), capped
        except (UnicodeDecodeError, ValueError):
            return "", capped
    return _decode(comment).strip("\x00").strip(), capped


def _exif_user_comment(tiff: bytes) -> tuple[str, bool]:
    """Return ``(text, truncated)`` for EXIF display-text fields."""
    if len(tiff) < 8:
        return "", True
    if tiff[:2] == b"II":
        order = "<"
    elif tiff[:2] == b"MM":
        order = ">"
    else:
        return "", True
    if struct.unpack(order + "H", tiff[2:4])[0] != 42:
        return "", True
    ifd_offset = struct.unpack(order + "I", tiff[4:8])[0]
    pointer, truncated = _ifd_field(
        tiff, order, ifd_offset, 0x8769, expected_type=4, expected_count=1
    )
    parts: list[str] = []
    # ImageDescription and XPComment live in IFD0 (exiftool EXIF table;
    # Windows writes XPComment there), so they read without the ExifIFD
    # pointer; only UserComment needs the sub-IFD.
    for offset, tag in ((ifd_offset, 0x010E), (ifd_offset, 0x9C9C)):
        text, capped = _exif_text_field(tiff, order, offset, tag)
        truncated = truncated or capped
        if text:
            parts.append(text)
    if pointer is None:
        return "\n".join(parts), truncated
    if len(pointer) != 4:
        return "\n".join(parts), True
    exif_offset = struct.unpack(order + "I", pointer)[0]
    text, capped = _exif_text_field(tiff, order, exif_offset, 0x9286)
    truncated = truncated or capped
    if text:
        parts.append(text)
    return "\n".join(parts), truncated


def _jpeg_text(data: bytes, *, deadline: float | None = None) -> tuple[str, bool]:
    parts: list[str] = []
    total = 0
    truncated = False
    saw_eoi = False
    offset = 2
    iterations = 0
    while True:
        if deadline is not None and iterations % 1024 == 0 and monotonic() >= deadline:
            truncated = True
            break
        iterations += 1
        if offset + 2 > len(data):
            # Truncated tail: bytes remain but no marker fits.
            truncated = truncated or offset < len(data)
            break
        if data[offset] != 0xFF:
            # Junk between segments: resync to the next marker the way
            # libjpeg's next_marker() does. Junk itself carries no text
            # layer, so the skip is silent; stopping with no marker
            # ahead is reported.
            resync = data.find(b"\xff", offset)
            if resync < 0:
                truncated = True
                break
            offset = resync
            continue
        marker = data[offset + 1]
        if marker == 0xD9:
            saw_eoi = True
            if offset + 2 != len(data):
                truncated = True
            break
        if marker in (0x01, 0xD8) or 0xD0 <= marker <= 0xD7:
            offset += 2
            continue
        if marker == 0x00:
            # Stuffed byte: not a marker, skip both bytes like Pillow.
            offset += 2
            continue
        if marker == 0xFF:
            # Fill byte before a marker: consume one and re-examine, so
            # FF FF FE parses as fill + COM marker (libjpeg next_marker).
            offset += 1
            continue
        if marker == 0xDA:
            if offset + 4 > len(data):
                truncated = True
                break
            length = int.from_bytes(data[offset + 2 : offset + 4], "big")
            if length < 2 or offset + 2 + length > len(data):
                truncated = True
                break
            offset += 2 + length
            # Entropy-coded bytes escape 0xFF as FF00. Restart markers are
            # standalone; any other unstuffed marker returns to segment mode,
            # where later scans and COM/EXIF segments remain discoverable.
            scan_iterations = 0
            while offset < len(data):
                if deadline is not None and scan_iterations % 1024 == 0 and monotonic() >= deadline:
                    truncated = True
                    offset = len(data)
                    break
                scan_iterations += 1
                marker_offset = data.find(b"\xff", offset)
                if marker_offset < 0:
                    truncated = True
                    offset = len(data)
                    break
                marker_end = marker_offset
                fill_iterations = 0
                while marker_end < len(data) and data[marker_end] == 0xFF:
                    if (
                        deadline is not None
                        and fill_iterations % 1024 == 0
                        and monotonic() >= deadline
                    ):
                        truncated = True
                        offset = len(data)
                        break
                    fill_iterations += 1
                    marker_end += 1
                if truncated:
                    break
                if marker_end >= len(data):
                    truncated = True
                    offset = len(data)
                    break
                scan_marker = data[marker_end]
                if scan_marker == 0x00 or 0xD0 <= scan_marker <= 0xD7:
                    offset = marker_end + 1
                    continue
                offset = marker_offset
                break
            if truncated:
                break
            continue
        if offset + 4 > len(data):
            truncated = True
            break
        length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        if length < 2 or offset + 2 + length > len(data):
            truncated = True
            break
        payload = data[offset + 4 : offset + 2 + length]
        # Segment lengths are 16-bit, so payloads are structurally capped
        # near 64 KB and always fit the text bounds below.
        if marker == 0xFE:
            total, lost = _collect(parts, total, _decode(payload).strip("\x00").strip())
            truncated = truncated or lost
        elif marker == 0xE1 and payload.startswith(b"Exif\x00\x00"):
            text, capped = _exif_user_comment(payload[6:])
            total, lost = _collect(parts, total, text)
            truncated = truncated or capped or lost
        offset += 2 + length
    if not saw_eoi:
        truncated = True
    return "\n".join(part for part in parts if part), truncated


def _read_sub_blocks(data: bytes, offset: int) -> tuple[bytes, int, bool]:
    """Consume GIF data sub-blocks, reporting whether a cap engaged."""
    collected = bytearray()
    capped = False
    blocks = 0
    terminated = False
    while offset < len(data):
        size = data[offset]
        offset += 1
        if size == 0:
            terminated = True
            break
        blocks += 1
        if offset + size > len(data):
            # Declared block overruns the file: truncated, not clean.
            capped = True
            break
        if blocks > _MAX_SUB_BLOCKS or len(collected) + size > _MAX_CHUNK_BYTES:
            capped = True
            break
        collected += data[offset : offset + size]
        offset += size
    if not terminated:
        capped = True
    return bytes(collected), offset, capped


def _skip_sub_blocks(data: bytes, offset: int, budget: int) -> tuple[int, bool, int]:
    """Advance past GIF data sub-blocks within the shared walk budget.

    Pixel data and non-comment extensions are skipped by offset
    arithmetic only: collecting them would let padding-sized frames
    hide a later comment or force a false PARTIAL. Reports whether the
    walk tripped the sub-block budget or a truncated tail, plus the
    budget left for the rest of the walk.
    """
    capped = False
    terminated = False
    while offset < len(data):
        if budget <= 0:
            capped = True
            break
        size = data[offset]
        offset += 1
        budget -= 1
        if size == 0:
            terminated = True
            break
        if offset + size > len(data):
            capped = True
            break
        offset += size
    if not terminated:
        capped = True
    return offset, capped, budget


def _gif_text(data: bytes) -> tuple[str, bool]:
    parts: list[str] = []
    total = 0
    truncated = False
    offset = 13
    if offset > len(data):
        return "", True
    packed = data[10]
    if packed & 0x80:
        offset += 3 * (2 ** ((packed & 0x07) + 1))
    budget = _MAX_GIF_SUB_BLOCKS
    saw_trailer = False
    saw_block = False
    while True:
        if offset >= len(data):
            truncated = True
            break
        separator = data[offset]
        if separator == 0x3B:
            saw_trailer = True
            break
        if separator == 0x21:
            if offset + 2 > len(data):
                truncated = True
                break
            label = data[offset + 1]
            offset += 2
            saw_block = True
            if label == 0xFE:
                comment, offset, capped = _read_sub_blocks(data, offset)
                truncated = truncated or capped
                total, lost = _collect(parts, total, _decode(comment).strip("\x00").strip())
                truncated = truncated or lost
            else:
                offset, capped, budget = _skip_sub_blocks(data, offset, budget)
                truncated = truncated or capped
        elif separator == 0x2C:
            if offset + 10 > len(data):
                truncated = True
                break
            packed = data[offset + 9]
            offset += 10
            saw_block = True
            if packed & 0x80:
                offset += 3 * (2 ** ((packed & 0x07) + 1))
            if offset >= len(data):
                truncated = True
                break
            offset += 1
            offset, capped, budget = _skip_sub_blocks(data, offset, budget)
            truncated = truncated or capped
        else:
            # A GIF signature alone is not enough to classify a lookalike as
            # an image. Preserve passive-file behavior when its first block
            # byte is invalid; once a real block was recognized, an invalid
            # following byte means the remainder was not inspected.
            if (
                not saw_block
                and not parts
                and _PRINTABLE_ASCII_BYTES_RE.fullmatch(data, offset) is not None
            ):
                return "", False
            truncated = True
            break
    if not saw_trailer:
        truncated = True
    return "\n".join(part for part in parts if part), truncated


def extract_image_text_detailed(data: bytes, *, deadline: float | None = None) -> tuple[str, bool]:
    """Return ``(text, truncated)`` for PNG/JPEG/GIF bytes.

    Only metadata text chunks are read; pixels are never decoded (no
    OCR). BMP/WebP carry no stdlib-readable text layer and yield
    ``("", False)``. ``truncated`` reports bounded loss or malformed
    container structure, so callers record ``PARTIAL``; corrupt input
    recovers what parses.
    """
    try:
        if data.startswith(_PNG_SIGNATURE):
            return _png_text(data)
        if data.startswith(b"\xff\xd8\xff"):
            return _jpeg_text(data, deadline=deadline)
        if data.startswith((b"GIF87a", b"GIF89a")):
            return _gif_text(data)
        return "", False
    except Exception:
        return "", True


def extract_image_text(data: bytes) -> str:
    """Return embedded text from PNG/JPEG/GIF bytes, or ``""`` when none."""
    text, _ = extract_image_text_detailed(data)
    return text
