# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Bounded, local-only inspection of ZIP, TAR and GZIP nested artifacts.

The inspector never extracts members to disk and never renders, imports, or
executes their contents.  It recognizes supported content by bytes, gives
every member a stable virtual path, and returns text projections solely for
deterministic analyzers.
"""

from __future__ import annotations

import io
import posixpath
import stat
import struct
import tarfile
import time
import zipfile
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from xml.parsers import expat

import regex  # type: ignore[import-untyped]

from skillspector.artifacts import (
    ArtifactDisposition,
    ArtifactRecord,
    ContentKind,
    ReferenceKind,
    classify_artifact,
    has_dex_magic,
    has_tar_header,
)
from skillspector.constants import MAX_ANALYZABLE_FILE_BYTES, MAX_FILE_BYTES
from skillspector.input_handler import (
    _FileOpenError,
    _open_regular_file_no_follow,
    _UnsafeFileError,
)
from skillspector.inspection_ledger import (
    InspectionLedgerEvent,
    LedgerOutcome,
    LedgerReason,
    LedgerRecordType,
    ledger_event,
)
from skillspector.passive_svg import is_structurally_valid_passive_svg
from skillspector.python_ast import (
    MAX_PYTHON_SHEBANG_CHARS,
    PythonSourceClassification,
    classify_python_source,
)
from skillspector.references import (
    _MAX_INLINE_IMAGE_BYTES,
    _MAX_INLINE_IMAGES,
    _candidate_strings,
    _normalize_markdown_destination,
)
from skillspector.resource_limits import bounded_capacity

ARCHIVE_MAX_DEPTH = 3
ARCHIVE_MAX_MEMBERS = bounded_capacity("SKILLSPECTOR_ARCHIVE_MAX_MEMBERS", 4_096, 10_000)
ARCHIVE_MAX_MEMBER_BYTES = bounded_capacity(
    "SKILLSPECTOR_ARCHIVE_MAX_MEMBER_BYTES", MAX_FILE_BYTES, MAX_ANALYZABLE_FILE_BYTES
)
ARCHIVE_MAX_WORKSHEET_BYTES = bounded_capacity(
    "SKILLSPECTOR_ARCHIVE_MAX_MEMBER_BYTES", MAX_ANALYZABLE_FILE_BYTES, MAX_ANALYZABLE_FILE_BYTES
)
ARCHIVE_MAX_UNCOMPRESSED_BYTES = 25 * 1024 * 1024
ARCHIVE_MAX_CENTRAL_DIRECTORY_BYTES = 4 * 1024 * 1024
ARCHIVE_MAX_COMPRESSION_RATIO = 100
ARCHIVE_MAX_SECONDS = 5.0
ARCHIVE_MAX_METADATA_DEPTH = 32
ARCHIVE_MAX_VIRTUAL_PATH_BYTES = 65535
_MAX_INLINE_IMAGE_CANDIDATE_MATCHES = 1024

PYTHON_ZIPAPP_SUFFIXES = frozenset({".pyz", ".pyzw"})
_ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_EXECUTABLE_SUFFIXES = frozenset(
    {
        ".app",
        ".bash",
        ".bat",
        ".bin",
        ".cmd",
        ".com",
        ".cjs",
        ".class",
        ".cts",
        ".dll",
        ".dex",
        ".dylib",
        ".exe",
        ".go",
        ".js",
        ".jsx",
        ".luac",
        ".mjs",
        ".msi",
        ".mts",
        ".php",
        ".php3",
        ".php4",
        ".php5",
        ".pl",
        ".phtml",
        ".ps1",
        ".py",
        ".pyw",
        ".pyc",
        ".pyo",
        ".rb",
        ".rake",
        ".rs",
        ".sh",
        ".so",
        ".svg",
        ".ts",
        ".tsx",
        ".wasm",
        ".zsh",
    }
)
_OOXML_MARKERS: tuple[tuple[str, str], ...] = (
    ("word/", "docx"),
    ("xl/", "xlsx"),
    ("ppt/", "pptx"),
)
_EXPECTED_SUFFIXES: dict[str, frozenset[str]] = {
    "docx": frozenset({".docx", ".docm", ".dotx", ".dotm"}),
    "xlsx": frozenset({".xlsx", ".xlsm", ".xltx", ".xltm"}),
    "pptx": frozenset({".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm"}),
    # Wheels and Python zipapps use standard ZIP suffixes (PEPs 427 and 441).
    "zip": frozenset({".zip", ".whl"}) | PYTHON_ZIPAPP_SUFFIXES,
    "tar": frozenset({".tar"}),
    "gzip": frozenset({".gz", ".tgz"}),
}


def _extract_data_image_uris(
    text: str,
    *,
    clock: Callable[[], float] = time.monotonic,
    deadline: float = float("inf"),
    limitations: set[str] | None = None,
) -> tuple[list[str], bool]:
    """Extract bounded active Markdown image data URIs from one text member.

    Reuse the root reference parser so fenced code, inline code, frontmatter,
    and HTML contexts follow the same inventory rules. This also supports
    balanced literal parentheses in percent-encoded URL payloads. Candidate,
    URI byte, and per-member image-count limits remain bounded.
    """
    uris: list[str] = []
    candidates, candidate_limitations = _candidate_strings(text, deadline=deadline, clock=clock)
    limit_causes = set(candidate_limitations) & {
        "inline_image_size",
        "inline_image_markdown",
        "raw_candidates",
        "runtime",
    }
    if limitations is not None:
        limitations.update(limit_causes)
    truncated = bool(limit_causes)
    raw_matches = 0
    for raw, _line, _column, _evidence, kind, _is_data_field in candidates:
        if kind is not ReferenceKind.MARKDOWN_IMAGE:
            continue
        uri = _normalize_markdown_destination(raw)
        if not uri.lower().startswith("data:image/"):
            continue
        raw_matches += 1
        if raw_matches > _MAX_INLINE_IMAGE_CANDIDATE_MATCHES:
            if limitations is not None:
                limitations.add("raw_candidates")
            return uris, True
        header, separator, _payload = uri.partition(",")
        if not separator:
            if limitations is not None:
                limitations.add("inline_image_invalid")
            truncated = True
            continue
        if len(header) - len("data:image/") > 256:
            if limitations is not None:
                limitations.add("inline_image_size")
            truncated = True
            continue
        if len(uri) > _MAX_INLINE_IMAGE_BYTES:
            if limitations is not None:
                limitations.add("inline_image_size")
            truncated = True
            continue
        if len(uris) >= _MAX_INLINE_IMAGES:
            if limitations is not None:
                limitations.add("inline_images")
            return uris, True
        uris.append(uri)
    return uris, truncated


_OFFICE_CONTENT_TYPES_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
_OFFICE_RELATIONSHIPS_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
_OFFICE_RELATIONSHIP_PREFIXES = (
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/",
)
_SPREADSHEET_NAMESPACES = (
    "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "http://purl.oclc.org/ooxml/spreadsheetml/main",
)
_WORKSHEET_CONTENT_TYPE = (
    "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"
)
_PRINTER_CONTENT_TYPE = (
    "application/vnd.openxmlformats-officedocument.spreadsheetml.printerSettings"
)
_WORKBOOK_CONTENT_TYPES = frozenset(
    {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
        "application/vnd.ms-excel.sheet.macroEnabled.main+xml",
        "application/vnd.ms-excel.template.macroEnabled.main+xml",
    }
)


@dataclass
class NestedInspectionResult:
    """Virtual inventory and local-only content derived from nested artifacts."""

    components: list[str] = field(default_factory=list)
    file_cache: dict[str, str] = field(default_factory=dict)
    raw_file_cache: dict[str, bytes] = field(default_factory=dict)
    # Classify with the archive member's execution path, while retaining the
    # virtual path as the stable cache/report key used by downstream analyzers.
    python_source_classifications: dict[str, PythonSourceClassification] = field(
        default_factory=dict
    )
    artifact_inventory: list[ArtifactRecord] = field(default_factory=list)
    metadata: list[dict[str, object]] = field(default_factory=list)
    outer_metadata: dict[str, dict[str, object]] = field(default_factory=dict)
    # Byte-recognized ZIPs at every depth, including ones stopped by a limit.
    # Expected extensions and format mismatches are not content recognition.
    recognized_zip_paths: set[str] = field(default_factory=set)
    recognized_container_paths: set[str] = field(default_factory=set)
    # Only complete bounded traversals, including every nested member read.
    inspected_containers: dict[str, list[str]] = field(default_factory=dict)
    ledger_events: list[InspectionLedgerEvent] = field(default_factory=list)
    # Keep the actual event objects: disk and virtual paths can share both a
    # spelling and a work ID, so neither identifies which input produced it.
    disk_container_events: list[InspectionLedgerEvent] = field(default_factory=list)
    _active_disk_path: str | None = None
    uncompressed_bytes: int = 0
    # Inline data:image/ URIs keyed by the member virtual path that carries
    # them (provenance), plus members whose URI list hit the root's bounds.
    inline_data_images: dict[str, list[str]] = field(default_factory=dict)
    inline_data_images_truncated: set[str] = field(default_factory=set)
    inline_data_images_limitations: dict[str, set[str]] = field(default_factory=dict)
    # Exceptions can target a top-level container before a virtual artifact row
    # exists. Preserve their canonical disposition so build_context can apply
    # the same accounting to the outer bundle inventory.
    inventory_overrides: dict[str, tuple[ArtifactDisposition, str]] = field(default_factory=dict)


@dataclass
class _Budget:
    clock: Callable[[], float]
    max_members: int
    max_uncompressed_bytes: int
    max_central_directory_bytes: int
    max_member_bytes: int
    max_depth: int
    max_compression_ratio: int
    deadline: float
    started_at: float
    runtime_limit: float
    last_checked_at: float
    members: int = 0
    uncompressed_bytes: int = 0
    metadata_fields: int = 0
    gzip_metadata_bytes: int = 0
    virtual_identity_bytes: int = 0
    outer_path: str = ""
    halted: bool = False

    def expired(self) -> bool:
        self.last_checked_at = self.clock()
        return self.last_checked_at > self.deadline

    @property
    def elapsed(self) -> float:
        return max(0.0, self.last_checked_at - self.started_at)


@dataclass(frozen=True)
class _CentralDirectory:
    """Preflighted central-directory bounds read without constructing ZipInfo objects."""

    declared_entries: int
    size_bytes: int
    start: int
    end: int


_PARTIAL_INVENTORY_REASONS = frozenset(
    {
        LedgerReason.ARCHIVE_AMBIGUOUS_MEMBER_PATH,
        LedgerReason.ARCHIVE_COMPRESSION_RATIO,
        LedgerReason.ARCHIVE_DEPTH_LIMIT,
        LedgerReason.ARCHIVE_FORMAT_MISMATCH,
        LedgerReason.ARCHIVE_MEMBER_LIMIT,
        LedgerReason.ARCHIVE_MEMBER_INCOMPLETE,
        LedgerReason.ARCHIVE_MEMBER_SIZE_LIMIT,
        LedgerReason.ARCHIVE_SIZE_LIMIT,
        LedgerReason.ARCHIVE_TIME_LIMIT,
        LedgerReason.ARCHIVE_UNSAFE_MEMBER_PATH,
    }
)
_FAILED_INVENTORY_REASONS = frozenset(
    {
        LedgerReason.ARCHIVE_ENCRYPTED,
        LedgerReason.ARCHIVE_LINK_MEMBER,
        LedgerReason.ARCHIVE_MALFORMED,
        LedgerReason.ARCHIVE_TRUNCATED,
        LedgerReason.ARCHIVE_UNSUPPORTED_COMPRESSION,
        LedgerReason.ARCHIVE_UNSUPPORTED_MEMBER,
        LedgerReason.OPAQUE_CONTENT,
    }
)


_EOCD_SIGNATURE = b"PK\x05\x06"
_ZIP64_EOCD_SIGNATURE = b"PK\x06\x06"
_ZIP64_LOCATOR_SIGNATURE = b"PK\x06\x07"
_CENTRAL_FILE_SIGNATURE = b"PK\x01\x02"
_CENTRAL_DIGITAL_SIGNATURE = b"PK\x05\x05"
_MAX_EOCD_SEARCH = 22 + 65_535


def _find_eocd(data: bytes) -> int | None:
    """Return the terminal EOCD offset, rejecting signatures embedded in comments."""
    lower_bound = max(0, len(data) - _MAX_EOCD_SEARCH)
    search_end = len(data)
    while search_end > lower_bound:
        offset = data.rfind(_EOCD_SIGNATURE, lower_bound, search_end)
        if offset < 0:
            return None
        if offset + 22 <= len(data):
            comment_length = struct.unpack_from("<H", data, offset + 20)[0]
            if offset + 22 + comment_length == len(data):
                return offset
        search_end = offset
    return None


def _zip64_record_offset(data: bytes, *, locator_offset: int) -> int | None:
    """Resolve a ZIP64 EOCD record, including archives with a prepended stub."""
    if locator_offset < 0 or data[locator_offset : locator_offset + 4] != _ZIP64_LOCATOR_SIGNATURE:
        return None
    raw_locator = struct.unpack_from("<IQI", data, locator_offset + 4)
    locator_disk = int(raw_locator[0])
    reported_offset = int(raw_locator[1])
    total_disks = int(raw_locator[2])
    if locator_disk != 0 or total_disks != 1:
        return None
    candidates = [reported_offset]
    fallback = data.rfind(_ZIP64_EOCD_SIGNATURE, 0, locator_offset)
    if fallback >= 0 and fallback != reported_offset:
        candidates.append(fallback)
    for offset in candidates:
        if offset < 0 or offset + 56 > locator_offset:
            continue
        if data[offset : offset + 4] != _ZIP64_EOCD_SIGNATURE:
            continue
        record_size = int(struct.unpack_from("<Q", data, offset + 4)[0])
        if record_size >= 44 and offset + 12 + record_size <= locator_offset:
            return offset
    return None


def _central_directory_bounds(data: bytes) -> _CentralDirectory | None:
    """Read EOCD/ZIP64 counts and byte bounds without invoking ``zipfile``."""
    eocd_offset = _find_eocd(data)
    if eocd_offset is None:
        return None
    (
        disk_number,
        directory_disk,
        entries_on_disk,
        declared_entries,
        directory_size,
        directory_offset,
    ) = struct.unpack_from("<HHHHII", data, eocd_offset + 4)
    central_end = eocd_offset
    needs_zip64 = (
        entries_on_disk == 0xFFFF
        or declared_entries == 0xFFFF
        or directory_size == 0xFFFFFFFF
        or directory_offset == 0xFFFFFFFF
    )
    # ZIP64 records can be present even when the classic fields have not overflowed.
    if needs_zip64 or (
        eocd_offset >= 20 and data[eocd_offset - 20 : eocd_offset - 16] == _ZIP64_LOCATOR_SIGNATURE
    ):
        zip64_offset = _zip64_record_offset(data, locator_offset=eocd_offset - 20)
        if zip64_offset is None:
            return None
        (
            disk_number,
            directory_disk,
            entries_on_disk,
            declared_entries,
            directory_size,
            directory_offset,
        ) = struct.unpack_from("<IIQQQQ", data, zip64_offset + 16)
        central_end = zip64_offset
    if disk_number != 0 or directory_disk != 0 or entries_on_disk != declared_entries:
        return None
    if directory_size > central_end:
        return None
    central_start = central_end - directory_size
    # The recorded offset may omit a prepended executable stub, but it cannot
    # point beyond the actual central-directory start.
    if directory_offset > central_start:
        return None
    return _CentralDirectory(
        declared_entries=declared_entries,
        size_bytes=directory_size,
        start=central_start,
        end=central_end,
    )


def _count_central_directory_entries(
    data: bytes,
    directory: _CentralDirectory,
    *,
    stop_after: int,
) -> int | None:
    """Count central headers with constant memory, stopping once a limit is exceeded."""
    offset = directory.start
    count = 0
    while offset < directory.end:
        signature = data[offset : offset + 4]
        if signature == _CENTRAL_DIGITAL_SIGNATURE:
            if offset + 6 > directory.end:
                return None
            signature_size = struct.unpack_from("<H", data, offset + 4)[0]
            offset += 6 + signature_size
            return count if offset == directory.end else None
        if signature != _CENTRAL_FILE_SIGNATURE or offset + 46 > directory.end:
            return None
        name_length, extra_length, comment_length = struct.unpack_from("<HHH", data, offset + 28)
        record_size = 46 + name_length + extra_length + comment_length
        if record_size < 46 or offset + record_size > directory.end:
            return None
        offset += record_size
        count += 1
        if count > stop_after:
            return count
    return count if offset == directory.end else None


def is_zip_content(data: bytes) -> bool:
    """Recognize a ZIP signature, optionally preceded by a Python shebang."""
    if data.startswith(_ZIP_SIGNATURES):
        return True
    if not data.startswith(b"#!"):
        return False
    newline = data.find(b"\n", 2, MAX_PYTHON_SHEBANG_CHARS + 1)
    if newline < 0 or not data.startswith(_ZIP_SIGNATURES, newline + 1):
        return False
    shebang = data[: newline + 1]
    return (
        b"\0" not in shebang
        and classify_python_source("", shebang) is PythonSourceClassification.PYTHON
    )


def _archive_type(data: bytes) -> str | None:
    if is_zip_content(data):
        return "zip"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if has_tar_header(data):
        return "tar"
    return None


def is_archive_content(data: bytes) -> bool:
    """Recognize supported archives without opening or expanding their contents."""
    return _archive_type(data) is not None


def _is_hidden_path(path: str) -> bool:
    return any(part.startswith(".") for part in path.replace("\\", "/").split("/") if part)


def _container_type(names: list[str]) -> str:
    normalized = [name.replace("\\", "/").lower() for name in names]
    if "[content_types].xml" in normalized:
        for marker, container_type in _OOXML_MARKERS:
            if any(name.startswith(marker) for name in normalized):
                return container_type
    return "zip"


def expected_container_type(path: str) -> str | None:
    """Return the supported container type implied by a filename, if any."""
    suffix = Path(path).suffix.lower()
    return next(
        (
            container_type
            for container_type, suffixes in _EXPECTED_SUFFIXES.items()
            if suffix in suffixes
        ),
        None,
    )


_expected_container_type = expected_container_type


def _safe_member_name(name: str) -> str | None:
    normalized = name.replace("\\", "/")
    if (
        not normalized
        or "\x00" in normalized
        or any(0xD800 <= ord(character) <= 0xDFFF for character in normalized)
        or "!/" in normalized
        or normalized.startswith(("/", "//"))
    ):
        return None
    if len(normalized) >= 2 and normalized[1] == ":":
        return None
    parts = PurePosixPath(normalized).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None
    return PurePosixPath(*parts).as_posix()


def _member_name(
    name: str, *, directory: bool, seen: dict[str, bool], container: str, budget: _Budget
) -> tuple[str | None, LedgerReason | None]:
    """Share path and namespace validation across archive formats."""
    if directory and name.rstrip("/") == ".":
        return None, None
    try:
        _member_identity_size(container, name, budget)
    except UnicodeEncodeError:
        return None, LedgerReason.ARCHIVE_UNSAFE_MEMBER_PATH
    safe = _safe_member_name(name)
    if safe is None:
        return None, LedgerReason.ARCHIVE_UNSAFE_MEMBER_PATH
    for existing, existing_directory in seen.items():
        _check_archive_time(budget)
        parent_file = (
            not existing_directory
            and len(existing) < len(safe)
            and safe.startswith(existing)
            and safe[len(existing)] == "/"
        )
        existing_child = (
            not directory
            and len(safe) < len(existing)
            and existing.startswith(safe)
            and existing[len(safe)] == "/"
        )
        if safe == existing or parent_file or existing_child:
            return safe, LedgerReason.ARCHIVE_AMBIGUOUS_MEMBER_PATH
    seen[safe] = directory
    return safe, None


def _zip_member_is_link(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return bool(mode and stat.S_ISLNK(mode))


def _reject_office_xml(*_args: object) -> None:
    raise ValueError("Unsupported Office package XML")


def _parse_office_xml(
    data: bytes,
    *,
    budget: _Budget,
    max_bytes: int,
    start: Callable[[str, dict[str, str]], None],
    end: Callable[[str], None] | None = None,
    characters: Callable[[str], None] | None = None,
) -> bool:
    if len(data) > max_bytes or budget.expired():
        return False
    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = characters
    parser.StartDoctypeDeclHandler = _reject_office_xml
    parser.EntityDeclHandler = _reject_office_xml
    parser.ExternalEntityRefHandler = lambda *_args: 0
    try:
        for offset in range(0, len(data), 65_536):
            if budget.expired():
                return False
            parser.Parse(data[offset : offset + 65_536], False)
        parser.Parse(b"", True)
    except (expat.ExpatError, ValueError):
        return False
    return not budget.expired()


def _office_xml_records(
    data: bytes, *, relationships: bool, budget: _Budget
) -> list[tuple[str, dict[str, str]]] | None:
    """Read bounded OPC metadata without DTDs, entities, or an XML object tree."""
    namespace = _OFFICE_RELATIONSHIPS_NS if relationships else _OFFICE_CONTENT_TYPES_NS
    root = "Relationships" if relationships else "Types"
    records: list[tuple[str, dict[str, str]]] = []
    depth = 0

    def start(name: str, attributes: dict[str, str]) -> None:
        nonlocal depth
        if budget.expired():
            _reject_office_xml()
        depth += 1
        if depth == 1 and name == f"{namespace}}}{root}" and not attributes:
            return
        allowed = {"Relationship"} if relationships else {"Default", "Override"}
        local_name = name.removeprefix(f"{namespace}}}")
        if (
            depth != 2
            or not name.startswith(f"{namespace}}}")
            or local_name not in allowed
            or len(records) >= ARCHIVE_MAX_MEMBERS
        ):
            _reject_office_xml()
        records.append((local_name, attributes))

    def end(_name: str) -> None:
        nonlocal depth
        depth -= 1

    def characters(text: str) -> None:
        if text.strip():
            _reject_office_xml()

    if _parse_office_xml(
        data, budget=budget, max_bytes=MAX_FILE_BYTES, start=start, end=end, characters=characters
    ):
        return records
    return None


def _office_spreadsheet_xml(data: bytes, root: str, budget: _Budget) -> bool:
    """Establish a well-formed workbook or worksheet without building a tree."""
    allowed_roots = {f"{namespace}}}{root}" for namespace in _SPREADSHEET_NAMESPACES}
    saw_root = False

    def start(name: str, _attributes: dict[str, str]) -> None:
        nonlocal saw_root
        if not saw_root:
            if name not in allowed_roots:
                _reject_office_xml()
            saw_root = True

    return (
        _parse_office_xml(data, budget=budget, max_bytes=MAX_ANALYZABLE_FILE_BYTES, start=start)
        and saw_root
    )


def _office_content_types(data: bytes, budget: _Budget) -> dict[str, str] | None:
    records = _office_xml_records(data, relationships=False, budget=budget)
    if records is None:
        return None
    content_types: dict[str, str] = {}
    seen: set[str] = set()
    for kind, attributes in records:
        field = "Extension" if kind == "Default" else "PartName"
        if set(attributes) != {field, "ContentType"}:
            return None
        name = attributes[field]
        if kind == "Default":
            if not name or not name.isascii() or not name.isalnum():
                return None
            key = "." + name.lower()
        else:
            if not name.startswith("/") or _safe_member_name(name[1:]) != name[1:]:
                return None
            key = name
        canonical = key.casefold()
        if canonical in seen:
            return None
        seen.add(canonical)
        content_types[key] = attributes["ContentType"]
    return content_types


def _office_relationships(
    data: bytes, *, source: str, budget: _Budget
) -> dict[str, tuple[str, str]] | None:
    records = _office_xml_records(data, relationships=True, budget=budget)
    if records is None:
        return None
    relationships: dict[str, tuple[str, str]] = {}
    for _kind, attributes in records:
        if not {"Id", "Type", "Target"}.issubset(attributes) or set(attributes) - {
            "Id",
            "Type",
            "Target",
            "TargetMode",
        }:
            return None
        identifier = attributes["Id"]
        if not identifier or identifier in relationships:
            return None
        target = attributes["Target"]
        mode = attributes.get("TargetMode", "Internal")
        if mode not in {"Internal", "External"}:
            return None
        if mode == "External":
            relationships[identifier] = (attributes["Type"], "")
            continue
        if not target or any(character in target for character in "\\%?#:"):
            return None
        resolved = posixpath.normpath(
            target[1:]
            if target.startswith("/")
            else posixpath.join(posixpath.dirname(source), target)
        )
        if _safe_member_name(resolved) != resolved:
            return None
        relationships[identifier] = (attributes["Type"], resolved)
    return relationships


def _office_part_type(path: str, content_types: dict[str, str] | None) -> str | None:
    if content_types is None:
        return None
    return content_types.get("/" + path, content_types.get(Path(path).suffix.lower()))


def _office_related_parts(relationships: dict[str, tuple[str, str]] | None, kind: str) -> set[str]:
    if relationships is None:
        return set()
    return {
        target
        for relation_type, target in relationships.values()
        if target and relation_type in {prefix + kind for prefix in _OFFICE_RELATIONSHIP_PREFIXES}
    }


def _is_office_devmode(data: bytes, mode: int) -> bool:
    """Recognize the complete DEVMODEW envelope, not the safety of driver-private bytes."""
    if (
        len(data) < 220
        or mode & 0o111
        or data.startswith(b"#!")
        or has_binary_executable_magic(data)
    ):
        return False
    version, _driver, size, extra = struct.unpack_from("<HHHH", data, 64)
    if version != 0x0401 or size != 220 or len(data) != size + extra:
        return False
    for start, required in ((0, True), (102, False)):
        try:
            field = data[start : start + 64].decode("utf-16-le")
        except UnicodeDecodeError:
            return False
        name, separator, padding = field.partition("\x00")
        if not separator or (required and not name) or padding.strip("\x00"):
            return False
        if not all(character.isprintable() for character in name):
            return False
    return True


def _zipapp_has_root_entry_point(infos: list[zipfile.ZipInfo], budget: _Budget) -> bool:
    """Check the bounded member table for an unambiguous regular Python entry point."""
    entry_name = "__main__.py"
    found = False
    for info in infos:
        _check_archive_time(budget)
        member_name = _safe_member_name(info.filename) or ""
        if member_name.startswith(f"{entry_name}/"):
            return False
        if member_name != entry_name:
            continue
        mode = info.external_attr >> 16
        if (
            found
            or info.orig_filename != entry_name
            or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
            or info.external_attr & 0x10  # DOS directory attribute
            or info.flag_bits & 0x1  # Encrypted member
        ):
            return False
        found = True
    return found


_BINARY_EXECUTABLE_MAGICS = (
    b"MZ",
    b"\x7fELF",
    b"\x00asm",
    b"\x1bLua",
    b"\xfe\xed\xfa",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
)

_TYPESCRIPT_DECLARATION_SUFFIXES = (".d.ts", ".d.cts", ".d.mts")
_TYPESCRIPT_DECLARATION_TIMEOUT_SECONDS = 0.05
_TYPESCRIPT_AMBIENT_MEMBER = (
    r"(?:export\s+)?(?:"
    r"interface\s+[A-Za-z_$][\w$]*(?:\s*<[^\r\n{}]*>)?\s*\{[^\r\n{}]*\}|"
    r"type\s+[A-Za-z_$][\w$]*(?:\s*<[^\r\n;{}]*>)?\s*=\s*[^\r\n;{}]+;|"
    r"(?:const|let|var)\s+[A-Za-z_$][\w$]*(?:\s*:\s*[^\r\n;{}]+)?\s*;|"
    r"function\s+[A-Za-z_$][\w$]*\s*\([^\r\n{}]*\)\s*:\s*[^\r\n;{}]+;|"
    r"class\s+[A-Za-z_$][\w$]*\s*\{[^\r\n{}]*\}"
    r")"
)
_TYPESCRIPT_DECLARATION_FILE = regex.compile(
    r"\A\s*(?:(?:"
    r"(?:(?:export\s+)?declare\s+(?:const|let|var|function|class)\b[^\r\n;{}]*;)|"
    rf"(?:declare\s+(?:export\s+)?namespace\s+[A-Za-z_$][\w$]*\s*\{{(?:\s*{_TYPESCRIPT_AMBIENT_MEMBER})*\s*\}}\s*;?)|"
    rf"(?:declare\s+module\s+(?:[\"'][^\"']+[\"']|[A-Za-z_$][\w$]*)\s*\{{(?:\s*{_TYPESCRIPT_AMBIENT_MEMBER})*\s*\}}\s*;?)|"
    r"(?:(?:export\s+)?interface\s+[A-Za-z_$][\w$]*(?:\s*<[^\r\n{}]*>)?\s*\{[^\r\n{}]*\}\s*;?)|"
    r"(?:(?:export\s+)?type\s+[A-Za-z_$][\w$]*(?:\s*<[^;{}]*>)?\s*=\s*[^;\r\n{}]+;)|"
    r"(?:import\s+type\s+(?:[A-Za-z_$][\w$]*(?:\s*,\s*\{[^{}]*\})?|\{[^{}]*\}|\*\s+as\s+[A-Za-z_$][\w$]*)\s+from\s+[\"'][^\"'\r\n]+[\"']\s*;)|"
    r"(?:export\s*\{[^{}]*\}\s*;?)"
    r")\s*)+\Z",
    regex.DOTALL,
)


def _strip_typescript_comments(text: str) -> str | None:
    """Remove comments without interpreting comment markers inside literals."""
    result: list[str] = []
    index = 0
    while index < len(text):
        character = text[index]
        if character in "'\"`":
            quote = character
            start = index
            index += 1
            while index < len(text):
                if text[index] == "\\":
                    index += 2
                    continue
                if quote == "`" and text.startswith("${", index):
                    # Interpolated templates need a JavaScript parser to prove
                    # inert; fail closed rather than hide their expression.
                    return None
                if text[index] == quote:
                    index += 1
                    break
                index += 1
            else:
                return None
            result.append(text[start:index])
            continue
        if text.startswith("//", index):
            while index < len(text) and text[index] not in "\r\n":
                result.append(" ")
                index += 1
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            if end < 0:
                return None
            comment = text[index : end + 2]
            result.extend(
                "\n" if char == "\n" else "\r" if char == "\r" else " " for char in comment
            )
            index = end + 2
            continue
        result.append(character)
        index += 1
    return "".join(result)


def _looks_like_typescript_declaration(path: str, data: bytes, *, complete_content: bool) -> bool:
    """Recognize clearly inert TypeScript declaration content conservatively.

    Declaration suffixes alone are not trusted: a file named ``evil.d.cts``
    can still contain executable CommonJS. Unknown or non-text content stays
    executable so this check cannot create a name-based security bypass.
    """
    name = Path(path).name.lower()
    if not complete_content or not name.endswith(_TYPESCRIPT_DECLARATION_SUFFIXES) or not data:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    uncommented = _strip_typescript_comments(text)
    if not uncommented or not uncommented.strip():
        return False
    try:
        return (
            _TYPESCRIPT_DECLARATION_FILE.fullmatch(
                uncommented, timeout=_TYPESCRIPT_DECLARATION_TIMEOUT_SECONDS
            )
            is not None
        )
    except TimeoutError:
        # When declaration status cannot be proven in time, classify as executable.
        return False


def has_binary_executable_magic(data: bytes) -> bool:
    """Return whether canonical bytes begin with supported executable magic."""
    return has_dex_magic(data) or data.startswith(_BINARY_EXECUTABLE_MAGICS)


def is_executable_content(
    path: str, data: bytes, mode: int = 0, *, complete_content: bool = False
) -> bool:
    """Classify content; exemptions require complete, bounded structure proofs."""
    suffix = Path(path).suffix.lower()
    executable_magic = data.startswith(b"#!") or has_binary_executable_magic(data)
    declaration_only = _looks_like_typescript_declaration(
        path, data, complete_content=complete_content
    )
    passive_svg = suffix == ".svg" and complete_content and is_structurally_valid_passive_svg(data)
    return (
        (suffix in _EXECUTABLE_SUFFIXES and not declaration_only and not passive_svg)
        or executable_magic
        or bool(mode & 0o111)
    )


def _nested_path(outer_path: str, virtual_path: str) -> str:
    prefix = f"{outer_path}!/"
    return virtual_path[len(prefix) :] if virtual_path.startswith(prefix) else virtual_path


def _sorted_infos(infos: list[zipfile.ZipInfo]) -> list[zipfile.ZipInfo]:
    return sorted(infos, key=lambda item: item.filename)


def _record_outer_metadata(
    result: NestedInspectionResult,
    *,
    path: str,
    container_type: str,
    hidden: bool,
    disguised: bool,
) -> None:
    result.outer_metadata[path] = {
        "type": container_type,
        "container_type": container_type,
        "container_ancestry": [container_type],
        "hidden": hidden,
        "disguised": disguised,
        # Recognized and expected containers are never provider input,
        # including when their bytes cannot be fully inspected.
        "local_only": True,
    }


def _virtual_type(
    path: str,
    data: bytes,
    nested_type: str | None,
    source_classification: PythonSourceClassification,
) -> str:
    if nested_type is not None:
        return nested_type
    if source_classification is PythonSourceClassification.PYTHON:
        return "python"
    suffix = Path(path).suffix.lower()
    return {
        ".md": "markdown",
        ".mdc": "markdown",
        ".markdown": "markdown",
        ".py": "python",
        ".pyw": "python",
        ".sh": "shell",
        ".bash": "shell",
        ".zsh": "shell",
        ".json": "json",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".toml": "toml",
        ".txt": "text",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".rb": "ruby",
        ".go": "go",
        ".rs": "rust",
        ".xml": "xml",
    }.get(suffix, "binary" if b"\x00" in data[:8192] else "text")


def _mark_inventory_exception(
    result: NestedInspectionResult,
    *,
    path: str,
    reason: LedgerReason,
) -> None:
    """Apply a container-inspection exception to an existing virtual artifact row."""
    disposition = (
        ArtifactDisposition.PARTIAL
        if reason in _PARTIAL_INVENTORY_REASONS
        else ArtifactDisposition.FAILED
        if reason in _FAILED_INVENTORY_REASONS
        else None
    )
    if disposition is None:
        return
    result.inventory_overrides[path] = (disposition, reason.value)


def _apply_inventory_overrides(result: NestedInspectionResult) -> None:
    """Reconcile all exception dispositions in one linear inventory pass."""
    for artifact in result.artifact_inventory:
        override = result.inventory_overrides.get(artifact["path"])
        if override is not None:
            artifact["disposition"], artifact["reason"] = override


def _exception(
    result: NestedInspectionResult,
    *,
    path: str,
    reason: LedgerReason,
    observed_bytes: int | None = None,
    limit_bytes: int | None = None,
    observed_artifacts: int | None = None,
    limit_artifacts: int | None = None,
    observed_depth: int | None = None,
    limit_depth: int | None = None,
    observed_seconds: float | None = None,
    limit_seconds: float | None = None,
) -> None:
    _mark_inventory_exception(result, path=path, reason=reason)
    event = ledger_event(
        outcome=(
            LedgerOutcome.PARTIAL if reason in _PARTIAL_INVENTORY_REASONS else LedgerOutcome.SKIPPED
        ),
        record_type=LedgerRecordType.SYSTEM,
        phase="nested_artifact_inspection",
        path=path,
        reason=reason,
        observed_bytes=observed_bytes,
        limit_bytes=limit_bytes,
        observed_artifacts=observed_artifacts,
        limit_artifacts=limit_artifacts,
        observed_depth=observed_depth,
        limit_depth=limit_depth,
        observed_seconds=observed_seconds,
        limit_seconds=limit_seconds,
    )
    result.ledger_events.append(event)
    if path == result._active_disk_path:
        result.disk_container_events.append(event)


def _time_exception(
    result: NestedInspectionResult,
    *,
    path: str,
    budget: _Budget,
) -> None:
    """Record elapsed time and the effective bound from the last deadline check."""
    _exception(
        result,
        path=path,
        reason=LedgerReason.ARCHIVE_TIME_LIMIT,
        observed_seconds=budget.elapsed,
        limit_seconds=budget.runtime_limit,
    )


def _add_unreadable_component(
    result: NestedInspectionResult,
    *,
    virtual_path: str,
    outer_path: str,
    member_path: str,
    container_type: str,
    container_ancestry: tuple[str, ...],
    concealment_reasons: tuple[str, ...],
    depth: int,
    reason: LedgerReason,
    size_bytes: int,
) -> None:
    if virtual_path not in result.file_cache:
        result.components.append(virtual_path)
        # A binary sentinel lets ordinary analyzers account for the component
        # without pretending that inaccessible bytes were inspected as text.
        result.file_cache[virtual_path] = "\x00"
        disposition = (
            ArtifactDisposition.PARTIAL
            if reason in _PARTIAL_INVENTORY_REASONS
            else ArtifactDisposition.FAILED
        )
        artifact: ArtifactRecord = {
            "path": virtual_path,
            "content_kind": ContentKind.OPAQUE,
            "disposition": disposition,
            "size_bytes": max(size_bytes, 0),
            "decodable": False,
            "contains_nul": False,
            "misleading_extension": False,
            "referenced": False,
            "reason": reason.value,
        }
        result.artifact_inventory.append(artifact)
        result.metadata.append(
            {
                "path": virtual_path,
                "type": "binary",
                "lines": 0,
                "executable": False,
                "size_bytes": max(size_bytes, 0),
                "outer_path": outer_path,
                "nested_path": member_path,
                "container_type": container_type,
                "container_ancestry": list(container_ancestry),
                "container_depth": depth,
                "hidden": _is_hidden_path(member_path),
                "local_only": True,
                "concealed_executable": False,
                "concealment_reasons": list(concealment_reasons),
            }
        )


def _record_member(
    data: bytes,
    *,
    name: str,
    mode: int,
    outer_path: str,
    container_virtual_path: str,
    container_type: str,
    container_ancestry: tuple[str, ...],
    depth: int,
    outer_hidden: bool,
    outer_disguised: bool,
    concealment_reasons: tuple[str, ...],
    budget: _Budget,
    result: NestedInspectionResult,
    complete_content: bool = True,
    virtual_path: str | None = None,
) -> str:
    """Publish one validated member through the same inventory and local-only route."""
    if virtual_path is None:
        virtual_path = _member_path(container_virtual_path, name, budget)
    if virtual_path in result.file_cache:
        result.inspected_containers.pop(container_virtual_path, None)
        _exception(
            result,
            path=container_virtual_path,
            reason=LedgerReason.ARCHIVE_AMBIGUOUS_MEMBER_PATH,
        )
        return virtual_path
    nested_type = _archive_type(data)
    executable = is_executable_content(name, data, mode, complete_content=complete_content)
    source_classification = classify_python_source(name, data)
    virtual_type = _virtual_type(name, data, nested_type, source_classification)
    result.components.append(virtual_path)
    result.file_cache[virtual_path] = data.decode("utf-8", errors="replace")
    result.raw_file_cache[virtual_path] = data
    # Inline URIs from text members only; containers and binaries are never
    # folded by the runner. Same 8-per-source / 1 MB caps as the root manifest.
    if virtual_type != "binary" and nested_type is None:
        inline_limitations: set[str] = set()
        uris, header_truncated = _extract_data_image_uris(
            result.file_cache[virtual_path],
            clock=budget.clock,
            deadline=budget.deadline,
            limitations=inline_limitations,
        )
        kept = [uri for uri in uris if len(uri) <= _MAX_INLINE_IMAGE_BYTES][:_MAX_INLINE_IMAGES]
        truncated_inline = header_truncated or len(kept) != len(uris)
        if kept or truncated_inline:
            result.inline_data_images[virtual_path] = kept
        if truncated_inline:
            result.inline_data_images_truncated.add(virtual_path)
            result.inline_data_images_limitations[virtual_path] = inline_limitations
    result.python_source_classifications[virtual_path] = source_classification
    result.artifact_inventory.append(classify_artifact(virtual_path, data))
    if not complete_content:
        _exception(result, path=virtual_path, reason=LedgerReason.ARCHIVE_MEMBER_INCOMPLETE)
    result.metadata.append(
        {
            "path": virtual_path,
            "type": virtual_type,
            "lines": 0
            if virtual_type == "binary"
            else len(result.file_cache[virtual_path].splitlines()),
            "executable": executable,
            "size_bytes": len(data),
            "outer_path": outer_path,
            "nested_path": _nested_path(outer_path, virtual_path),
            "container_type": container_type,
            "container_ancestry": list(container_ancestry),
            "container_depth": depth,
            "hidden": _is_hidden_path(name),
            "outer_hidden": outer_hidden,
            "outer_disguised": outer_disguised,
            "local_only": True,
            "concealed_executable": executable and bool(concealment_reasons),
            "concealment_reasons": list(concealment_reasons),
        }
    )
    if nested_type is None:
        return virtual_path
    result.recognized_container_paths.add(virtual_path)
    if nested_type == "zip":
        result.recognized_zip_paths.add(virtual_path)
    if depth >= budget.max_depth:
        _exception(
            result,
            path=virtual_path,
            reason=LedgerReason.ARCHIVE_DEPTH_LIMIT,
            observed_depth=depth + 1,
            limit_depth=budget.max_depth,
        )
        return virtual_path
    _inspect_archive_bytes(
        data,
        outer_path=outer_path,
        container_virtual_path=virtual_path,
        depth=depth + 1,
        outer_hidden=outer_hidden,
        outer_disguised=outer_disguised,
        outer_expected_type=None,
        ancestor_container_types=container_ancestry,
        budget=budget,
        result=result,
    )
    return virtual_path


def _inspect_zip_bytes(
    data: bytes,
    *,
    outer_path: str,
    container_virtual_path: str,
    depth: int,
    outer_hidden: bool,
    outer_disguised: bool | None,
    outer_expected_type: str | None,
    ancestor_container_types: tuple[str, ...],
    budget: _Budget,
    result: NestedInspectionResult,
) -> None:
    initial_exceptions = len(result.ledger_events)
    member_paths: list[str] = []
    if budget.expired():
        budget.halted = True
        _time_exception(result, path=container_virtual_path, budget=budget)
        return
    malformed_reason = (
        LedgerReason.ARCHIVE_MALFORMED if depth == 1 else LedgerReason.ARCHIVE_TRUNCATED
    )
    directory = _central_directory_bounds(data)
    if directory is None:
        _exception(result, path=container_virtual_path, reason=malformed_reason)
        return
    remaining_members = budget.max_members - budget.members
    if directory.declared_entries > remaining_members:
        budget.halted = True
        _exception(
            result,
            path=container_virtual_path,
            reason=LedgerReason.ARCHIVE_MEMBER_LIMIT,
            observed_artifacts=budget.members + directory.declared_entries,
            limit_artifacts=budget.max_members,
        )
        return
    if directory.size_bytes > budget.max_central_directory_bytes:
        budget.halted = True
        _exception(
            result,
            path=container_virtual_path,
            reason=LedgerReason.ARCHIVE_SIZE_LIMIT,
            observed_bytes=directory.size_bytes,
            limit_bytes=budget.max_central_directory_bytes,
        )
        return
    actual_entries = _count_central_directory_entries(
        data,
        directory,
        stop_after=remaining_members,
    )
    if actual_entries is None:
        _exception(result, path=container_virtual_path, reason=malformed_reason)
        return
    if actual_entries > remaining_members:
        budget.halted = True
        _exception(
            result,
            path=container_virtual_path,
            reason=LedgerReason.ARCHIVE_MEMBER_LIMIT,
            observed_artifacts=budget.members + actual_entries,
            limit_artifacts=budget.max_members,
        )
        return
    if actual_entries != directory.declared_entries:
        _exception(result, path=container_virtual_path, reason=malformed_reason)
        return
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError):
        _exception(result, path=container_virtual_path, reason=malformed_reason)
        return

    with archive:
        if budget.expired():
            budget.halted = True
            _time_exception(result, path=container_virtual_path, budget=budget)
            return

        # ZipFile has already parsed the central directory. Enforce the cumulative
        # entry budget before sorting or inspecting any attacker-controlled names.
        infos = archive.filelist
        remaining_members = budget.max_members - budget.members
        if len(infos) > remaining_members:
            budget.halted = True
            _exception(
                result,
                path=container_virtual_path,
                reason=LedgerReason.ARCHIVE_MEMBER_LIMIT,
                observed_artifacts=budget.members + len(infos),
                limit_artifacts=budget.max_members,
            )
            return
        if len(infos) != actual_entries:
            _exception(result, path=container_virtual_path, reason=malformed_reason)
            return
        budget.members += len(infos)
        infos = _sorted_infos(infos)
        current_type = _container_type([info.filename for info in infos])
        office_infos: dict[str, zipfile.ZipInfo] = {}
        office_content_types: dict[str, str] | None = None
        office_relationships: dict[str, dict[str, tuple[str, str]] | None] = {}
        worksheet_parts: set[str] = set()
        workbook_part_valid = False
        name_counts: dict[str, int] = {}
        if current_type == "xlsx":
            for info in infos:
                name = _safe_member_name(info.filename)
                if name is not None:
                    canonical = name.casefold()
                    name_counts[canonical] = name_counts.get(canonical, 0) + 1
            office_infos = {
                info.filename: info
                for info in infos
                if name_counts.get(info.filename.casefold()) == 1
                and not info.is_dir()
                and stat.S_IFMT(info.external_attr >> 16) in {0, stat.S_IFREG}
                and not info.flag_bits & 0x1
            }
            # Inspect metadata and its owning workbook before worksheet data.
            infos.sort(
                key=lambda info: (
                    0
                    if info.filename == "[Content_Types].xml"
                    else 1
                    if info.filename.endswith(".rels")
                    else 2
                    if info.filename == "xl/workbook.xml"
                    else 3
                )
            )
        effective_outer_disguised = (
            outer_disguised
            if outer_disguised is not None
            else outer_expected_type is None or outer_expected_type != current_type
        )
        if depth == 1:
            if (
                not effective_outer_disguised
                and Path(outer_path).suffix.lower() in PYTHON_ZIPAPP_SUFFIXES
            ):
                effective_outer_disguised = not _zipapp_has_root_entry_point(infos, budget)
            _record_outer_metadata(
                result,
                path=outer_path,
                container_type=current_type,
                hidden=outer_hidden,
                disguised=effective_outer_disguised,
            )
        container_ancestry = (*ancestor_container_types, current_type)
        inherited_reason_list: list[str] = []
        if any(item in {"docx", "xlsx", "pptx"} for item in container_ancestry):
            inherited_reason_list.append("document_container")
        if outer_hidden:
            inherited_reason_list.append("hidden_artifact")
        if effective_outer_disguised:
            inherited_reason_list.append("disguised_container")
        inherited_reasons = tuple(inherited_reason_list)
        seen_names: dict[str, bool] = {}
        owned_parts: set[str] = set()

        for info in infos:
            if budget.expired():
                budget.halted = True
                _time_exception(result, path=container_virtual_path, budget=budget)
                return
            directory_member = info.is_dir() and not _zip_member_is_link(info)
            safe_name, name_reason = _member_name(
                info.filename,
                directory=directory_member,
                seen=seen_names,
                container=container_virtual_path,
                budget=budget,
            )
            virtual_path = (
                _member_path(container_virtual_path, safe_name, budget)
                if safe_name is not None
                else container_virtual_path
            )
            if name_reason is not None:
                _exception(
                    result,
                    path=virtual_path,
                    reason=name_reason,
                )
                continue
            if safe_name is None or directory_member:
                continue
            if virtual_path in result.file_cache:
                _exception(
                    result,
                    # A different disk container may already own this path.
                    # Attribute that skipped copy to its current container.
                    path=container_virtual_path,
                    reason=LedgerReason.ARCHIVE_AMBIGUOUS_MEMBER_PATH,
                )
                continue
            member_path = _nested_path(outer_path, virtual_path)
            concealment_reasons = tuple(
                dict.fromkeys(
                    (
                        *inherited_reasons,
                        *(("hidden_artifact",) if _is_hidden_path(safe_name) else ()),
                    )
                )
            )

            if _zip_member_is_link(info):
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_LINK_MEMBER,
                    size_bytes=info.file_size,
                )
                _exception(result, path=virtual_path, reason=LedgerReason.ARCHIVE_LINK_MEMBER)
                continue
            if info.flag_bits & 0x1:
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_ENCRYPTED,
                    size_bytes=info.file_size,
                )
                _exception(result, path=virtual_path, reason=LedgerReason.ARCHIVE_ENCRYPTED)
                continue

            compressed = max(info.compress_size, 1)
            if info.file_size > compressed * budget.max_compression_ratio:
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_COMPRESSION_RATIO,
                    size_bytes=info.file_size,
                )
                _exception(
                    result,
                    path=virtual_path,
                    reason=LedgerReason.ARCHIVE_COMPRESSION_RATIO,
                    observed_bytes=info.file_size,
                    limit_bytes=compressed * budget.max_compression_ratio,
                )
                continue
            if budget.uncompressed_bytes + info.file_size > budget.max_uncompressed_bytes:
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_SIZE_LIMIT,
                    size_bytes=info.file_size,
                )
                _exception(
                    result,
                    path=virtual_path,
                    reason=LedgerReason.ARCHIVE_SIZE_LIMIT,
                    observed_bytes=budget.uncompressed_bytes + info.file_size,
                    limit_bytes=budget.max_uncompressed_bytes,
                )
                continue
            member_limit = (
                min(ARCHIVE_MAX_WORKSHEET_BYTES, MAX_ANALYZABLE_FILE_BYTES)
                if safe_name in worksheet_parts and workbook_part_valid
                else budget.max_member_bytes
            )
            if info.file_size > member_limit:
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_MEMBER_SIZE_LIMIT,
                    size_bytes=info.file_size,
                )
                _exception(
                    result,
                    path=virtual_path,
                    reason=LedgerReason.ARCHIVE_MEMBER_SIZE_LIMIT,
                    observed_bytes=info.file_size,
                    limit_bytes=member_limit,
                )
                continue

            try:
                with archive.open(info) as source:
                    member_data = source.read(member_limit + 1)
            except NotImplementedError:
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_UNSUPPORTED_COMPRESSION,
                    size_bytes=info.file_size,
                )
                _exception(
                    result,
                    path=virtual_path,
                    reason=LedgerReason.ARCHIVE_UNSUPPORTED_COMPRESSION,
                )
                continue
            except RuntimeError as exc:
                reason = (
                    LedgerReason.ARCHIVE_UNSUPPORTED_COMPRESSION
                    if "compress" in str(exc).lower() or "not supported" in str(exc).lower()
                    else LedgerReason.ARCHIVE_TRUNCATED
                )
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=reason,
                    size_bytes=info.file_size,
                )
                _exception(result, path=virtual_path, reason=reason)
                continue
            except (zipfile.BadZipFile, EOFError, OSError, ValueError):
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_TRUNCATED,
                    size_bytes=info.file_size,
                )
                _exception(result, path=virtual_path, reason=LedgerReason.ARCHIVE_TRUNCATED)
                continue

            if len(member_data) != info.file_size:
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_TRUNCATED,
                    size_bytes=info.file_size,
                )
                _exception(result, path=virtual_path, reason=LedgerReason.ARCHIVE_TRUNCATED)
                continue
            if len(member_data) > member_limit:
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_MEMBER_SIZE_LIMIT,
                    size_bytes=len(member_data),
                )
                _exception(
                    result,
                    path=virtual_path,
                    reason=LedgerReason.ARCHIVE_MEMBER_SIZE_LIMIT,
                    observed_bytes=len(member_data),
                    limit_bytes=member_limit,
                )
                continue

            if budget.expired():
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_TIME_LIMIT,
                    size_bytes=len(member_data),
                )
                budget.halted = True
                _time_exception(result, path=virtual_path, budget=budget)
                return
            if budget.uncompressed_bytes + len(member_data) > budget.max_uncompressed_bytes:
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_SIZE_LIMIT,
                    size_bytes=len(member_data),
                )
                _exception(
                    result,
                    path=virtual_path,
                    reason=LedgerReason.ARCHIVE_SIZE_LIMIT,
                    observed_bytes=budget.uncompressed_bytes + len(member_data),
                    limit_bytes=budget.max_uncompressed_bytes,
                )
                return
            if len(member_data) > compressed * budget.max_compression_ratio:
                _add_unreadable_component(
                    result,
                    virtual_path=virtual_path,
                    outer_path=outer_path,
                    member_path=member_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    concealment_reasons=concealment_reasons,
                    depth=depth,
                    reason=LedgerReason.ARCHIVE_COMPRESSION_RATIO,
                    size_bytes=len(member_data),
                )
                _exception(
                    result,
                    path=virtual_path,
                    reason=LedgerReason.ARCHIVE_COMPRESSION_RATIO,
                    observed_bytes=len(member_data),
                    limit_bytes=compressed * budget.max_compression_ratio,
                )
                continue

            budget.uncompressed_bytes += len(member_data)
            member_paths.append(
                _record_member(
                    member_data,
                    name=safe_name,
                    mode=info.external_attr >> 16,
                    outer_path=outer_path,
                    container_virtual_path=container_virtual_path,
                    container_type=current_type,
                    container_ancestry=container_ancestry,
                    depth=depth,
                    outer_hidden=outer_hidden,
                    outer_disguised=effective_outer_disguised,
                    concealment_reasons=concealment_reasons,
                    budget=budget,
                    result=result,
                    virtual_path=virtual_path,
                )
            )
            owned_parts.add(safe_name)
            if safe_name in office_infos:
                metadata_changed = False
                metadata_parsed = False
                if safe_name == "[Content_Types].xml":
                    office_content_types = _office_content_types(member_data, budget)
                    metadata_changed = True
                    metadata_parsed = True
                elif safe_name == "xl/workbook.xml" and worksheet_parts:
                    workbook_part_valid = _office_spreadsheet_xml(member_data, "workbook", budget)
                    metadata_parsed = True
                elif safe_name.endswith(".rels"):
                    parent, _, filename = safe_name.rpartition("/")
                    if parent.endswith("/_rels"):
                        relationship_source = parent[:-6] + "/" + filename[:-5]
                        if relationship_source in office_infos:
                            office_relationships[relationship_source] = _office_relationships(
                                member_data, source=relationship_source, budget=budget
                            )
                            metadata_changed = relationship_source == "xl/workbook.xml"
                            metadata_parsed = True
                if metadata_changed:
                    worksheet_parts = (
                        {
                            target
                            for target in _office_related_parts(
                                office_relationships.get("xl/workbook.xml"), "worksheet"
                            )
                            if target in office_infos
                            and _office_part_type(target, office_content_types)
                            == _WORKSHEET_CONTENT_TYPE
                        }
                        if _office_part_type("xl/workbook.xml", office_content_types)
                        in _WORKBOOK_CONTENT_TYPES
                        else set()
                    )
                if metadata_parsed and budget.expired():
                    budget.halted = True
                    _time_exception(result, path=virtual_path, budget=budget)
                    return

            if budget.halted:
                return

        if not workbook_part_valid:
            if len(result.ledger_events) == initial_exceptions:
                result.inspected_containers[container_virtual_path] = member_paths
            return
        metadata_by_path = {str(item["path"]): item for item in result.metadata}
        inventory_by_path = {item["path"]: item for item in result.artifact_inventory}
        for worksheet in sorted(worksheet_parts):
            if budget.expired():
                budget.halted = True
                _time_exception(result, path=container_virtual_path, budget=budget)
                return
            worksheet_path = f"{container_virtual_path}!/{worksheet}"
            worksheet_data = result.raw_file_cache.get(worksheet_path)
            if worksheet not in owned_parts or worksheet_data is None:
                continue
            printer_parts = _office_related_parts(
                office_relationships.get(worksheet), "printerSettings"
            )
            if len(printer_parts) != 1:
                continue
            printer_part = next(iter(printer_parts))
            printer_path = f"{container_virtual_path}!/{printer_part}"
            printer_info = office_infos.get(printer_part)
            printer_data = result.raw_file_cache.get(printer_path)
            printer_parent, _, printer_name = printer_part.rpartition("/")
            printer_relations = posixpath.join(printer_parent, "_rels", printer_name + ".rels")
            if (
                printer_info is None
                or printer_data is None
                or printer_part not in owned_parts
                or Path(printer_part).suffix.lower() != ".bin"
                or printer_relations.casefold() in name_counts
                or _office_part_type(printer_part, office_content_types) != _PRINTER_CONTENT_TYPE
                or not _is_office_devmode(printer_data, printer_info.external_attr >> 16)
            ):
                continue
            # The worksheet is already admitted and scanned under the archive limits.
            # Parse its XML only for the optional printer classification.
            worksheet_valid = _office_spreadsheet_xml(worksheet_data, "worksheet", budget)
            if budget.expired():
                budget.halted = True
                _time_exception(result, path=worksheet_path, budget=budget)
                return
            if not worksheet_valid:
                continue
            metadata = metadata_by_path[printer_path]
            metadata["executable"] = False
            metadata["concealed_executable"] = False
            metadata["office_printer_settings"] = True
            # Preserve full text inspection when already supported. Otherwise
            # retain raw YARA and an explicit bounded binary-projection scope.
            artifact = inventory_by_path[printer_path]
            if artifact["content_kind"] == ContentKind.BINARY:
                artifact["readable_binary"] = True

    if len(result.ledger_events) == initial_exceptions:
        result.inspected_containers[container_virtual_path] = member_paths


class _ArchiveInspectionError(Exception):
    def __init__(
        self, reason: LedgerReason, *, report_path: str | None = None, **metrics: int | float
    ) -> None:
        self.reason = reason
        self.metrics = metrics
        self.report_path = report_path


def _member_identity_size(container: str, name: str, budget: _Budget) -> int:
    """Bound raw and canonical spellings before normalization or concatenation."""

    def byte_size(value: str) -> int:
        if value.isascii():
            return len(value)
        count = 0
        for offset in range(0, len(value), 65536):
            _check_archive_time(budget)
            count += len(value[offset : offset + 65536].encode("utf-8"))
        return count

    size = byte_size(container) + 2 + byte_size(name)
    per_path_limit = min(ARCHIVE_MAX_VIRTUAL_PATH_BYTES, budget.max_central_directory_bytes)
    if size > per_path_limit:
        budget.halted = True
        raise _ArchiveInspectionError(
            LedgerReason.ARCHIVE_SIZE_LIMIT,
            report_path=budget.outer_path,
            observed_bytes=size,
            limit_bytes=per_path_limit,
        )
    return size


def _member_path(container: str, name: str, budget: _Budget) -> str:
    """Reserve exact identities before concatenating attacker-controlled ancestors."""
    size = _member_identity_size(container, name, budget)
    observed = budget.virtual_identity_bytes + size
    if observed > budget.max_central_directory_bytes:
        budget.halted = True
        raise _ArchiveInspectionError(
            LedgerReason.ARCHIVE_SIZE_LIMIT,
            report_path=budget.outer_path,
            observed_bytes=observed,
            limit_bytes=budget.max_central_directory_bytes,
        )
    budget.virtual_identity_bytes += size
    return f"{container}!/{name}"


def _check_archive_time(budget: _Budget) -> None:
    if budget.expired():
        budget.halted = True
        raise _ArchiveInspectionError(
            LedgerReason.ARCHIVE_TIME_LIMIT,
            observed_seconds=budget.elapsed,
            limit_seconds=budget.runtime_limit,
        )


def _charge_archive_member(budget: _Budget) -> None:
    _check_archive_time(budget)
    if budget.members >= budget.max_members:
        budget.halted = True
        raise _ArchiveInspectionError(
            LedgerReason.ARCHIVE_MEMBER_LIMIT,
            observed_artifacts=budget.members + 1,
            limit_artifacts=budget.max_members,
        )
    budget.members += 1


class _TarReader(io.BytesIO):
    """Bound stdlib header processing before reads, allocation and chained metadata."""

    def __init__(self, data: bytes, budget: _Budget) -> None:
        super().__init__(data)
        self.data = data
        self.budget = budget
        self.metadata_bytes = 0
        self.metadata_depth = 0

    def read(self, size: int = -1) -> bytes:
        _check_archive_time(self.budget)
        if size < 0 or self.metadata_bytes + size > self.budget.max_central_directory_bytes:
            raise _ArchiveInspectionError(
                LedgerReason.ARCHIVE_SIZE_LIMIT,
                observed_bytes=self.metadata_bytes + (len(self.data) if size < 0 else size),
                limit_bytes=self.budget.max_central_directory_bytes,
            )
        content = super().read(size)
        self.metadata_bytes += len(content)
        return content

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        _check_archive_time(self.budget)
        absolute = offset + (
            self.tell() if whence == io.SEEK_CUR else len(self.data) if whence == io.SEEK_END else 0
        )
        if absolute < 0 or absolute > len(self.data):
            raise _ArchiveInspectionError(LedgerReason.ARCHIVE_TRUNCATED)
        return super().seek(offset, whence)

    def check_pax(self, size: int) -> None:
        """Bound field expansion and reject sparse semantics before stdlib builds them."""
        if size < 0 or self.metadata_bytes + size > self.budget.max_central_directory_bytes:
            raise _ArchiveInspectionError(
                LedgerReason.ARCHIVE_SIZE_LIMIT,
                observed_bytes=self.metadata_bytes + max(size, 0),
                limit_bytes=self.budget.max_central_directory_bytes,
            )
        start = self.tell()
        end = start + size
        if end > len(self.data):
            raise _ArchiveInspectionError(LedgerReason.ARCHIVE_TRUNCATED)
        while start < end:
            _check_archive_time(self.budget)
            separator = self.data.find(b" ", start, min(end, start + 12))
            if separator < 0:
                raise _ArchiveInspectionError(LedgerReason.ARCHIVE_MALFORMED)
            digits = self.data[start:separator]
            if not digits.isdigit():
                raise _ArchiveInspectionError(LedgerReason.ARCHIVE_MALFORMED)
            length = int(digits)
            stop = start + length
            equals = self.data.find(b"=", separator + 1, min(stop, end))
            if length < 5 or stop > end or equals <= separator + 1 or self.data[stop - 1] != 10:
                raise _ArchiveInspectionError(LedgerReason.ARCHIVE_MALFORMED)
            self.budget.metadata_fields += 1
            if self.budget.metadata_fields > self.budget.max_members:
                raise _ArchiveInspectionError(
                    LedgerReason.ARCHIVE_MEMBER_LIMIT,
                    observed_artifacts=self.budget.metadata_fields,
                    limit_artifacts=self.budget.max_members,
                )
            key = self.data[separator + 1 : equals]
            if key.startswith(b"GNU.sparse.") or key == b"SCHILY.realsize":
                raise _ArchiveInspectionError(LedgerReason.ARCHIVE_UNSUPPORTED_MEMBER)
            start = stop


class _BoundedTarInfo(tarfile.TarInfo):
    def _proc_member(self, archive: tarfile.TarFile) -> _BoundedTarInfo:
        """Guard both stdlib header readers and their metadata continuations."""
        reader = archive.fileobj
        if not isinstance(reader, _TarReader):
            raise TypeError("TAR inspection requires a bounded metadata reader")
        _charge_archive_member(reader.budget)
        if self.size < 0:
            raise _ArchiveInspectionError(LedgerReason.ARCHIVE_MALFORMED)
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise _ArchiveInspectionError(LedgerReason.ARCHIVE_UNSUPPORTED_MEMBER)
        reader.metadata_depth += 1
        try:
            if reader.metadata_depth > ARCHIVE_MAX_METADATA_DEPTH:
                raise _ArchiveInspectionError(
                    LedgerReason.ARCHIVE_DEPTH_LIMIT,
                    observed_depth=reader.metadata_depth,
                    limit_depth=ARCHIVE_MAX_METADATA_DEPTH,
                )
            if self.type in {tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE}:
                reader.check_pax(self.size)
            return super()._proc_member(archive)
        finally:
            reader.metadata_depth -= 1


def _container_concealment(
    ancestry: tuple[str, ...], *, hidden: bool, disguised: bool
) -> tuple[str, ...]:
    return (
        *(
            ("document_container",)
            if any(kind in {"docx", "xlsx", "pptx"} for kind in ancestry)
            else ()
        ),
        *(("hidden_artifact",) if hidden else ()),
        *(("disguised_container",) if disguised else ()),
    )


def _inspect_tar_bytes(
    data: bytes,
    *,
    outer_path: str,
    container_virtual_path: str,
    depth: int,
    outer_hidden: bool,
    outer_disguised: bool | None,
    outer_expected_type: str | None,
    ancestor_container_types: tuple[str, ...],
    budget: _Budget,
    result: NestedInspectionResult,
) -> None:
    initial_exceptions = len(result.ledger_events)
    disguised = outer_disguised if outer_disguised is not None else outer_expected_type != "tar"
    ancestry = (*ancestor_container_types, "tar")
    inherited = _container_concealment(ancestry, hidden=outer_hidden, disguised=disguised)
    names: dict[str, bool] = {}
    member_paths: list[str] = []
    try:
        with (
            _TarReader(data, budget) as reader,
            tarfile.open(
                fileobj=reader,
                mode="r:",
                tarinfo=_BoundedTarInfo,
                encoding="utf-8",
                errors="surrogateescape",
            ) as archive,
        ):
            for info in archive:
                _check_archive_time(budget)
                safe_name, name_reason = _member_name(
                    info.name,
                    directory=info.isdir(),
                    seen=names,
                    container=container_virtual_path,
                    budget=budget,
                )
                virtual_path = (
                    _member_path(container_virtual_path, safe_name, budget)
                    if safe_name is not None
                    else container_virtual_path
                )
                if name_reason is not None:
                    _exception(result, path=virtual_path, reason=name_reason)
                    continue
                if safe_name is None:
                    continue
                if virtual_path in result.file_cache:
                    _exception(
                        result,
                        path=container_virtual_path,
                        reason=LedgerReason.ARCHIVE_AMBIGUOUS_MEMBER_PATH,
                    )
                    continue
                if info.isdir():
                    continue
                concealment = (
                    *inherited,
                    *(
                        ("hidden_artifact",)
                        if _is_hidden_path(safe_name) and "hidden_artifact" not in inherited
                        else ()
                    ),
                )
                reason: LedgerReason | None = None
                metrics: dict[str, int] = {}
                end = info.offset_data + info.size
                if (
                    info.type in {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE}
                    and info.size >= 0
                ):
                    # Apply effective PAX size overrides to the next header too.
                    archive.offset = info.offset_data + ((info.size + 511) // 512) * 512
                if info.issym() or info.islnk():
                    reason = LedgerReason.ARCHIVE_LINK_MEMBER
                elif (
                    info.type not in {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE}
                    or info.sparse is not None
                ):
                    reason = LedgerReason.ARCHIVE_UNSUPPORTED_MEMBER
                elif info.size < 0 or info.offset_data < 0 or end > len(data):
                    reason = LedgerReason.ARCHIVE_TRUNCATED
                elif info.size > budget.max_member_bytes:
                    reason = LedgerReason.ARCHIVE_MEMBER_SIZE_LIMIT
                    metrics = {"observed_bytes": info.size, "limit_bytes": budget.max_member_bytes}
                elif budget.uncompressed_bytes + info.size > budget.max_uncompressed_bytes:
                    reason = LedgerReason.ARCHIVE_SIZE_LIMIT
                    metrics = {
                        "observed_bytes": budget.uncompressed_bytes + info.size,
                        "limit_bytes": budget.max_uncompressed_bytes,
                    }
                if reason is not None:
                    _add_unreadable_component(
                        result,
                        virtual_path=virtual_path,
                        outer_path=outer_path,
                        member_path=_nested_path(outer_path, virtual_path),
                        container_type="tar",
                        container_ancestry=ancestry,
                        concealment_reasons=concealment,
                        depth=depth,
                        reason=reason,
                        size_bytes=info.size,
                    )
                    _exception(result, path=virtual_path, reason=reason, **metrics)
                    continue
                budget.uncompressed_bytes += info.size
                member_paths.append(
                    _record_member(
                        data[info.offset_data : end],
                        name=safe_name,
                        mode=info.mode,
                        outer_path=outer_path,
                        container_virtual_path=container_virtual_path,
                        container_type="tar",
                        container_ancestry=ancestry,
                        depth=depth,
                        outer_hidden=outer_hidden,
                        outer_disguised=disguised,
                        concealment_reasons=concealment,
                        budget=budget,
                        result=result,
                        virtual_path=virtual_path,
                    )
                )
                if budget.halted:
                    return
            # TarFile.next() accepts missing trailers and malformed later headers.
            # Only two terminal blocks plus zero padding prove the suffix inspected.
            trailer = archive.offset
            if len(data) - trailer < 1024 or len(data) % tarfile.BLOCKSIZE:
                raise _ArchiveInspectionError(LedgerReason.ARCHIVE_TRUNCATED)
            for offset in range(trailer, len(data), 65536):
                _check_archive_time(budget)
                if any(memoryview(data)[offset : offset + 65536]):
                    raise _ArchiveInspectionError(LedgerReason.ARCHIVE_MALFORMED)
    except _ArchiveInspectionError as exc:
        _exception(
            result, path=exc.report_path or container_virtual_path, reason=exc.reason, **exc.metrics
        )
        return
    except (tarfile.TarError, EOFError, OSError, ValueError, OverflowError):
        _exception(
            result,
            path=container_virtual_path,
            reason=LedgerReason.ARCHIVE_MALFORMED if depth == 1 else LedgerReason.ARCHIVE_TRUNCATED,
        )
        return
    if len(result.ledger_events) == initial_exceptions:
        result.inspected_containers[container_virtual_path] = member_paths


def _gzip_header_end(data: bytes, start: int, budget: _Budget) -> int:
    """Preflight RFC 1952 metadata before handing any header to zlib."""
    _check_archive_time(budget)

    def consume(size: int) -> None:
        observed = budget.gzip_metadata_bytes + size
        if observed > budget.max_central_directory_bytes:
            raise _ArchiveInspectionError(
                LedgerReason.ARCHIVE_SIZE_LIMIT,
                observed_bytes=observed,
                limit_bytes=budget.max_central_directory_bytes,
            )
        budget.gzip_metadata_bytes = observed

    if len(data) - start < 10:
        raise _ArchiveInspectionError(LedgerReason.ARCHIVE_TRUNCATED)
    consume(10)
    if data[start : start + 2] != b"\x1f\x8b" or data[start + 2] != 8 or data[start + 3] & 0xE0:
        raise _ArchiveInspectionError(LedgerReason.ARCHIVE_MALFORMED)
    flags = data[start + 3]
    cursor = start + 10
    if flags & 4:
        if len(data) - cursor < 2:
            raise _ArchiveInspectionError(LedgerReason.ARCHIVE_TRUNCATED)
        consume(2)
        size = struct.unpack_from("<H", data, cursor)[0]
        cursor += 2
        if size > len(data) - cursor:
            raise _ArchiveInspectionError(LedgerReason.ARCHIVE_TRUNCATED)
        consume(size)
        cursor += size
    for flag in (8, 16):
        if not flags & flag:
            continue
        while True:
            _check_archive_time(budget)
            remaining = budget.max_central_directory_bytes - budget.gzip_metadata_bytes
            stop = min(len(data), cursor + min(65536, remaining + 1))
            terminator = data.find(b"\x00", cursor, stop)
            end = terminator + 1 if terminator >= 0 else stop
            consume(end - cursor)
            cursor = end
            if terminator >= 0:
                break
            if cursor == len(data):
                raise _ArchiveInspectionError(LedgerReason.ARCHIVE_TRUNCATED)
    if flags & 2:
        if len(data) - cursor < 2:
            raise _ArchiveInspectionError(LedgerReason.ARCHIVE_TRUNCATED)
        consume(2)
        cursor += 2
    return cursor


def _inspect_gzip_bytes(
    data: bytes,
    *,
    outer_path: str,
    container_virtual_path: str,
    depth: int,
    outer_hidden: bool,
    outer_disguised: bool | None,
    outer_expected_type: str | None,
    ancestor_container_types: tuple[str, ...],
    budget: _Budget,
    result: NestedInspectionResult,
) -> None:
    initial_exceptions = len(result.ledger_events)
    expanded = bytearray()
    cursor = 0
    verified_length = 0
    try:
        while cursor < len(data):
            _check_archive_time(budget)
            if data[cursor] == 0:
                padding = data[cursor : cursor + 65536]
                cursor += len(padding) - len(padding.lstrip(b"\x00"))
                continue
            if not data.startswith(b"\x1f\x8b", cursor):
                raise _ArchiveInspectionError(LedgerReason.ARCHIVE_MALFORMED)
            _charge_archive_member(budget)
            _gzip_header_end(data, cursor, budget)
            frame_start, expanded_start = cursor, len(expanded)
            decoder = zlib.decompressobj(wbits=31)
            while not decoder.eof:
                _check_archive_time(budget)
                stop = min(len(data), cursor + 65536)
                if stop == cursor:
                    raise _ArchiveInspectionError(LedgerReason.ARCHIVE_TRUNCATED)
                remaining = budget.max_uncompressed_bytes - budget.uncompressed_bytes
                block = decoder.decompress(data[cursor:stop], min(65536, remaining + 1))
                cursor = stop - len(decoder.unused_data if decoder.eof else decoder.unconsumed_tail)
                if len(block) > remaining:
                    raise _ArchiveInspectionError(
                        LedgerReason.ARCHIVE_SIZE_LIMIT,
                        observed_bytes=budget.uncompressed_bytes + len(block),
                        limit_bytes=budget.max_uncompressed_bytes,
                    )
                expanded.extend(block)
                budget.uncompressed_bytes += len(block)
            compressed = max(1, cursor - frame_start)
            if len(expanded) - expanded_start > compressed * budget.max_compression_ratio:
                raise _ArchiveInspectionError(
                    LedgerReason.ARCHIVE_COMPRESSION_RATIO,
                    observed_bytes=len(expanded) - expanded_start,
                    limit_bytes=compressed * budget.max_compression_ratio,
                )
            verified_length = len(expanded)
    except _ArchiveInspectionError as exc:
        _exception(
            result, path=exc.report_path or container_virtual_path, reason=exc.reason, **exc.metrics
        )
        if not verified_length:
            return
        del expanded[verified_length:]
    except (zlib.error, OverflowError, ValueError):
        _exception(result, path=container_virtual_path, reason=LedgerReason.ARCHIVE_MALFORMED)
        if not verified_length:
            return
        del expanded[verified_length:]
    disguised = outer_disguised if outer_disguised is not None else outer_expected_type != "gzip"
    ancestry = (*ancestor_container_types, "gzip")
    content = bytes(expanded)
    if _archive_type(content) is not None:
        if depth >= budget.max_depth:
            _exception(
                result,
                path=container_virtual_path,
                reason=LedgerReason.ARCHIVE_DEPTH_LIMIT,
                observed_depth=depth + 1,
                limit_depth=budget.max_depth,
            )
            return
        _inspect_archive_bytes(
            content,
            outer_path=outer_path,
            container_virtual_path=container_virtual_path,
            depth=depth + 1,
            outer_hidden=outer_hidden,
            outer_disguised=disguised,
            outer_expected_type=None,
            ancestor_container_types=ancestry,
            budget=budget,
            result=result,
        )
        if len(result.ledger_events) != initial_exceptions:
            result.inspected_containers.pop(container_virtual_path, None)
        return
    if len(content) > budget.max_member_bytes:
        _exception(
            result,
            path=container_virtual_path,
            reason=LedgerReason.ARCHIVE_MEMBER_SIZE_LIMIT,
            observed_bytes=len(content),
            limit_bytes=budget.max_member_bytes,
        )
        return
    name = container_virtual_path.rsplit("/", 1)[-1]
    name = name[:-3] if name.lower().endswith(".gz") else "content"
    name = _safe_member_name(name) or "content"
    path = _record_member(
        content,
        name=name,
        mode=0,
        outer_path=outer_path,
        container_virtual_path=container_virtual_path,
        container_type="gzip",
        container_ancestry=ancestry,
        depth=depth,
        outer_hidden=outer_hidden,
        outer_disguised=disguised,
        concealment_reasons=_container_concealment(
            ancestry, hidden=outer_hidden, disguised=disguised
        ),
        budget=budget,
        result=result,
        complete_content=len(result.ledger_events) == initial_exceptions,
    )
    if len(result.ledger_events) == initial_exceptions:
        result.inspected_containers[container_virtual_path] = [path]


def _inspect_archive_bytes(
    data: bytes,
    *,
    outer_path: str,
    container_virtual_path: str,
    depth: int,
    outer_hidden: bool,
    outer_disguised: bool | None,
    outer_expected_type: str | None,
    ancestor_container_types: tuple[str, ...],
    budget: _Budget,
    result: NestedInspectionResult,
) -> None:
    kind = _archive_type(data)
    if kind is None:
        _exception(result, path=container_virtual_path, reason=LedgerReason.ARCHIVE_FORMAT_MISMATCH)
        return
    result.recognized_container_paths.add(container_virtual_path)
    if kind == "zip":
        result.recognized_zip_paths.add(container_virtual_path)
    if depth == 1:
        _record_outer_metadata(
            result,
            path=outer_path,
            container_type=kind,
            hidden=outer_hidden,
            disguised=outer_expected_type != kind,
        )
    inspector = {"zip": _inspect_zip_bytes, "tar": _inspect_tar_bytes, "gzip": _inspect_gzip_bytes}[
        kind
    ]
    try:
        inspector(
            data,
            outer_path=outer_path,
            container_virtual_path=container_virtual_path,
            depth=depth,
            outer_hidden=outer_hidden,
            outer_disguised=outer_disguised,
            outer_expected_type=outer_expected_type,
            ancestor_container_types=ancestor_container_types,
            budget=budget,
            result=result,
        )
    except _ArchiveInspectionError as exc:
        _exception(
            result, path=exc.report_path or container_virtual_path, reason=exc.reason, **exc.metrics
        )


def inspect_nested_artifacts(
    skill_dir: Path,
    components: list[str],
    *,
    clock: Callable[[], float] = time.monotonic,
    raw_file_cache: Mapping[str, bytes] | None = None,
    max_members: int | None = None,
    max_uncompressed_bytes: int | None = None,
    max_seconds: float | None = None,
    absolute_deadline: float | None = None,
) -> NestedInspectionResult:
    """Inspect supported components under one bundle-wide archive budget.

    ``raw_file_cache`` may provide bytes already read under the caller's bundle
    limits. Supplying it avoids a second filesystem read without weakening the
    archive-specific member, expansion, or deadline bounds. Callers may pass
    their remaining aggregate member/expanded-byte budgets and an absolute
    deadline in the same clock domain. ``None`` preserves the module defaults.
    """
    result = NestedInspectionResult()
    member_limit = (
        ARCHIVE_MAX_MEMBERS
        if max_members is None
        else min(ARCHIVE_MAX_MEMBERS, max(0, max_members))
    )
    byte_limit = (
        ARCHIVE_MAX_UNCOMPRESSED_BYTES
        if max_uncompressed_bytes is None
        else min(ARCHIVE_MAX_UNCOMPRESSED_BYTES, max(0, max_uncompressed_bytes))
    )
    started_at = clock()
    local_seconds = (
        ARCHIVE_MAX_SECONDS
        if max_seconds is None
        else min(ARCHIVE_MAX_SECONDS, max(0.0, max_seconds))
    )
    local_deadline = started_at + local_seconds
    deadline = (
        local_deadline if absolute_deadline is None else min(local_deadline, absolute_deadline)
    )
    budget = _Budget(
        clock=clock,
        max_members=member_limit,
        max_uncompressed_bytes=byte_limit,
        max_central_directory_bytes=ARCHIVE_MAX_CENTRAL_DIRECTORY_BYTES,
        max_member_bytes=ARCHIVE_MAX_MEMBER_BYTES,
        max_depth=ARCHIVE_MAX_DEPTH,
        max_compression_ratio=ARCHIVE_MAX_COMPRESSION_RATIO,
        deadline=deadline,
        started_at=started_at,
        runtime_limit=max(0.0, deadline - started_at),
        last_checked_at=started_at,
    )
    for path in dict.fromkeys(components):
        result._active_disk_path = path
        budget.outer_path = path
        if budget.halted:
            break
        if budget.expired():
            budget.halted = True
            _time_exception(result, path=path, budget=budget)
            break
        full_path = skill_dir / path
        expected_type = _expected_container_type(path)
        hidden = _is_hidden_path(path)

        supplied = raw_file_cache is not None and path in raw_file_cache
        if raw_file_cache is not None and path in raw_file_cache:
            data = raw_file_cache[path]
            size = len(data)
        else:
            try:
                size = full_path.stat().st_size
            except OSError:
                continue
        if not supplied and size > budget.max_uncompressed_bytes:
            # Only classify content that begins like an archive; avoid reading arbitrary
            # large files merely to decide whether they are containers. Caller-
            # supplied bytes were already bounded and charged by the caller;
            # ``max_uncompressed_bytes`` applies to newly expanded members.
            try:
                with _open_regular_file_no_follow(full_path) as source:
                    signature = source.read(1024)
            except (OSError, _FileOpenError, _UnsafeFileError):
                continue
            if (kind := _archive_type(signature)) is not None:
                result.recognized_container_paths.add(path)
                if kind == "zip":
                    result.recognized_zip_paths.add(path)
                _record_outer_metadata(
                    result,
                    path=path,
                    container_type=kind,
                    hidden=hidden,
                    disguised=expected_type is None,
                )
                _exception(
                    result,
                    path=path,
                    reason=LedgerReason.ARCHIVE_SIZE_LIMIT,
                    observed_bytes=size,
                    limit_bytes=budget.max_uncompressed_bytes,
                )
            elif expected_type is not None:
                _record_outer_metadata(
                    result,
                    path=path,
                    container_type=expected_type,
                    hidden=hidden,
                    disguised=False,
                )
                _exception(
                    result,
                    path=path,
                    reason=LedgerReason.ARCHIVE_FORMAT_MISMATCH,
                )
            continue
        if not supplied:
            try:
                with _open_regular_file_no_follow(full_path) as source:
                    data = source.read(budget.max_uncompressed_bytes + 1)
            except (OSError, _FileOpenError, _UnsafeFileError):
                continue
        if not is_archive_content(data):
            if expected_type is not None:
                _record_outer_metadata(
                    result,
                    path=path,
                    container_type=expected_type,
                    hidden=hidden,
                    disguised=False,
                )
                _exception(
                    result,
                    path=path,
                    reason=LedgerReason.ARCHIVE_FORMAT_MISMATCH,
                )
            continue
        _inspect_archive_bytes(
            data,
            outer_path=path,
            container_virtual_path=path,
            depth=1,
            outer_hidden=hidden,
            outer_disguised=None,
            outer_expected_type=expected_type,
            ancestor_container_types=(),
            budget=budget,
            result=result,
        )

    result._active_disk_path = None
    result.components = list(dict.fromkeys(result.components))
    result.uncompressed_bytes = budget.uncompressed_bytes
    _apply_inventory_overrides(result)
    return result
