# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""MCP Registry acquisition, normalized snapshots, and posture checks."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from contextlib import AbstractContextManager, nullcontext
from dataclasses import asdict, dataclass, fields
from datetime import UTC, datetime
from pathlib import Path
from stat import S_ISREG
from typing import Any, TypedDict
from urllib.parse import quote

import httpx

REGISTRY_URL = "https://registry.modelcontextprotocol.io/v0.1/servers"
LEGACY_REGISTRY_URL = "https://registry.modelcontextprotocol.io/v0/servers"
OFFICIAL_META_KEY = "io.modelcontextprotocol.registry/official"
MAX_REGISTRY_BYTES = 16 * 1024 * 1024
MAX_REGISTRY_DEPTH = 64
MAX_REGISTRY_RECORDS = 10_000
MAX_REGISTRY_PAGES = 200
MAX_REGISTRY_REQUEST_SECONDS = 30.0
MAX_REGISTRY_SECONDS = 120.0
_DEFAULT_HTTPX_GET = httpx.get
_DEFAULT_HTTPX_STREAM = httpx.stream
FILE_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
MUTABLE_VERSION_TAGS = frozenset(
    {
        "latest",
        "next",
        "beta",
        "alpha",
        "stable",
        "canary",
        "edge",
        "main",
        "master",
        "dev",
        "nightly",
        "preview",
    }
)
RANGE_SYNTAX_RE = re.compile(r"[\^~*><=|]|\s")
WILDCARD_SEGMENT_RE = re.compile(r"(?:^|\.)[xX*](?:\.|$)")
NPM_EXACT_VERSION_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


class RegistryFinding(TypedDict):
    id: str
    target: str
    message: str
    severity: str
    evidence: str
    risk_score: int


class RegistryServerReport(TypedDict):
    snapshot: dict[str, Any]
    findings: list[RegistryFinding]


@dataclass(frozen=True)
class RepositoryReference:
    url: str | None = None
    source: str | None = None
    id: str | None = None
    subfolder: str | None = None


@dataclass(frozen=True)
class PackageReference:
    registry_type: str | None = None
    identifier: str | None = None
    version: str | None = None
    file_sha256: str | None = None
    transport_type: str | None = None
    transport_url: str | None = None


@dataclass(frozen=True)
class RemoteReference:
    type: str | None = None
    url: str | None = None


@dataclass(frozen=True)
class RegistryServerSnapshot:
    source: str
    name: str
    title: str | None
    description: str | None
    version: str | None
    website_url: str | None
    repository: RepositoryReference | None
    packages: tuple[PackageReference, ...]
    remotes: tuple[RemoteReference, ...]
    status: str | None
    published_at: str | None
    updated_at: str | None
    is_latest: bool | None
    record_hash: str
    scanned_at: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["packages"] = [asdict(package) for package in self.packages]
        data["remotes"] = [asdict(remote) for remote in self.remotes]
        return data


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_hash(record: dict[str, Any]) -> str:
    """Hash a normalized owner record independently of JSON object key order."""
    return hashlib.sha256(_canonical_json(record).encode("utf-8")).hexdigest()


def _optional_string(value: Any) -> str | None:
    # The registry owns field semantics; non-string values are recorded as
    # absent so checks report unavailable evidence instead of failing the scan.
    return value if isinstance(value, str) else None


def _official_meta(record: dict[str, Any]) -> dict[str, Any]:
    meta = record.get("_meta", {})
    official = meta.get(OFFICIAL_META_KEY, {}) if isinstance(meta, dict) else {}
    return official if isinstance(official, dict) else {}


def _is_specific_package_version(registry_type: str | None, version: str | None) -> bool:
    if version is None:
        return False
    if version.casefold() in MUTABLE_VERSION_TAGS:
        return False
    if not any(char.isdigit() for char in version):
        return False
    if registry_type == "npm":
        return NPM_EXACT_VERSION_RE.fullmatch(version) is not None
    # Prerelease/build suffixes like 1.0.0-linux-x64 are exact versions; only
    # range operators and whole x/* segments (1.x, 1.*) mark a mutable range.
    return not (RANGE_SYNTAX_RE.search(version) or WILDCARD_SEGMENT_RE.search(version))


def _is_valid_file_sha256(file_sha256: str | None) -> bool:
    return file_sha256 is not None and FILE_SHA256_RE.fullmatch(file_sha256) is not None


def _record_dict_list(
    record: dict[str, Any], field_name: str, *, source: str, server_name: str
) -> list[dict[str, Any]]:
    if field_name not in record:
        return []
    value = record[field_name]
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError(
            f"MCP Registry payload has an invalid {field_name} collection for {server_name} from {source}"
        )
    return value


def _normalize_package_reference(package: dict[str, Any]) -> PackageReference:
    transport = package.get("transport")
    transport = transport if isinstance(transport, dict) else {}
    return PackageReference(
        registry_type=_optional_string(package.get("registryType")),
        identifier=_optional_string(package.get("identifier")),
        version=_optional_string(package.get("version")),
        file_sha256=_optional_string(package.get("fileSha256")),
        transport_type=_optional_string(transport.get("type")),
        transport_url=_optional_string(transport.get("url")),
    )


def normalize_server(
    entry: dict[str, Any], *, source: str, scanned_at: str | None = None
) -> RegistryServerSnapshot:
    if not isinstance(entry, dict) or not isinstance(entry.get("server"), dict):
        raise ValueError(f"MCP Registry payload has an invalid server record from {source}")
    record = entry["server"]
    name = _optional_string(record.get("name"))
    if not name:
        raise ValueError(f"MCP Registry payload has a server without a name from {source}")
    repository_data = record.get("repository")
    repository = None
    if repository_data is not None and not isinstance(repository_data, dict):
        raise ValueError(
            f"MCP Registry payload has an invalid repository object for {name} from {source}"
        )
    if isinstance(repository_data, dict):
        repository = RepositoryReference(
            url=_optional_string(repository_data.get("url")),
            source=_optional_string(repository_data.get("source")),
            id=_optional_string(repository_data.get("id")),
            subfolder=_optional_string(repository_data.get("subfolder")),
        )
    packages = tuple(
        _normalize_package_reference(package)
        for package in _record_dict_list(record, "packages", source=source, server_name=name)
    )
    remotes = tuple(
        RemoteReference(
            type=_optional_string(remote.get("type")),
            url=_optional_string(remote.get("url")),
        )
        for remote in _record_dict_list(record, "remotes", source=source, server_name=name)
    )
    official = _official_meta(entry)
    return RegistryServerSnapshot(
        source=source,
        name=name,
        title=_optional_string(record.get("title")),
        description=_optional_string(record.get("description")),
        version=_optional_string(record.get("version")),
        website_url=_optional_string(record.get("websiteUrl")),
        repository=repository,
        packages=packages,
        remotes=remotes,
        status=_optional_string(official.get("status")),
        published_at=_optional_string(official.get("publishedAt")),
        updated_at=_optional_string(official.get("updatedAt")),
        is_latest=official.get("isLatest") if isinstance(official.get("isLatest"), bool) else None,
        record_hash=record_hash({"server": record, OFFICIAL_META_KEY: official}),
        scanned_at=scanned_at or datetime.now(UTC).isoformat(),
    )


def _count_registry_records(servers: list[Any], *, initial: int = 0, source: str) -> int:
    records = initial + len(servers)
    if records <= MAX_REGISTRY_RECORDS:
        for entry in servers:
            record = entry.get("server") if isinstance(entry, dict) else None
            if isinstance(record, dict):
                records += sum(
                    len(record[field])
                    for field in ("packages", "remotes")
                    if isinstance(record.get(field), list)
                )
            if records > MAX_REGISTRY_RECORDS:
                break
    if records > MAX_REGISTRY_RECORDS:
        raise ValueError(
            f"MCP Registry payload from {source} exceeds {MAX_REGISTRY_RECORDS} records "
            "(servers, packages, and remotes)"
        )
    return records


def normalize_payload(payload: dict[str, Any], *, source: str) -> list[RegistryServerSnapshot]:
    if not isinstance(payload, dict) or not isinstance(payload.get("servers"), list):
        raise ValueError(f"MCP Registry payload from {source} must contain a servers list")
    # Check the full expansion before constructing any snapshots or findings.
    _count_registry_records(payload["servers"], source=source)
    scanned_at = datetime.now(UTC).isoformat()
    return [
        normalize_server(entry, source=source, scanned_at=scanned_at)
        for entry in payload["servers"]
    ]


def _finding(
    rule: str,
    message: str,
    target: str,
    *,
    severity: str,
    evidence: str,
    risk_score: int,
) -> RegistryFinding:
    return {
        "id": rule,
        "target": target,
        "message": message,
        "severity": severity,
        "evidence": evidence,
        "risk_score": risk_score,
    }


def _unavailable(rule: str, message: str, target: str) -> RegistryFinding:
    return _finding(
        rule,
        message,
        target,
        severity="info",
        evidence="unavailable",
        risk_score=0,
    )


def _registry_assertion(
    rule: str, message: str, target: str, *, severity: str, risk_score: int
) -> RegistryFinding:
    return _finding(
        rule,
        message,
        target,
        severity=severity,
        evidence="registry_assertion",
        risk_score=risk_score,
    )


def posture_findings(snapshot: RegistryServerSnapshot) -> list[RegistryFinding]:
    findings: list[RegistryFinding] = []
    for index, package in enumerate(snapshot.packages):
        target = package.identifier or f"package[{index}]"
        if package.version is None:
            findings.append(
                _unavailable("MCP-PACKAGE-VERSION", "Package version is unavailable", target)
            )
        elif not _is_specific_package_version(package.registry_type, package.version):
            findings.append(
                _registry_assertion(
                    "MCP-PACKAGE-VERSION",
                    "Package version is not pinned",
                    target,
                    severity="high",
                    risk_score=30,
                )
            )
        if package.file_sha256 is None:
            findings.append(
                _unavailable("MCP-PACKAGE-SHA256", "Package fileSha256 is unavailable", target)
            )
        elif not _is_valid_file_sha256(package.file_sha256):
            findings.append(
                _registry_assertion(
                    "MCP-PACKAGE-SHA256",
                    "Package fileSha256 is invalid",
                    target,
                    severity="high",
                    risk_score=25,
                )
            )
    if snapshot.repository is None or not snapshot.repository.url:
        findings.append(
            _unavailable("MCP-REPOSITORY", "Repository reference is unavailable", snapshot.name)
        )
    if snapshot.status is None:
        findings.append(
            _unavailable("MCP-OFFICIAL-STATUS", "Official status is unavailable", snapshot.name)
        )
    elif snapshot.status != "active":
        findings.append(
            _registry_assertion(
                "MCP-OFFICIAL-STATUS",
                f"Official status is {snapshot.status}",
                snapshot.name,
                severity="medium",
                risk_score=20,
            )
        )
    for remote in snapshot.remotes:
        if remote.url and remote.url.lower().startswith("http://"):
            findings.append(
                _registry_assertion(
                    "MCP-PLAIN-HTTP",
                    "Remote endpoint uses plain HTTP",
                    remote.url,
                    severity="high",
                    risk_score=25,
                )
            )
    return findings


def _dict_payload(payload: object, *, source: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError(f"MCP Registry source failed: {source}: payload must be a JSON object")
    return payload


def _parse_registry_json(raw: bytes, *, source: str) -> dict[str, Any]:
    # Local captures and comparison reports may carry a UTF-8 signature.
    # Count it in the raw byte budget, then strip only that leading signature.
    text = raw.decode("utf-8-sig")
    # The JSON decoder owns syntax validation; only bound nesting here, while
    # ignoring delimiters in strings, before its recursive parser runs.
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_REGISTRY_DEPTH:
                raise ValueError(f"JSON nesting exceeds {MAX_REGISTRY_DEPTH} levels")
        elif char in "]}":
            depth -= 1
    return _dict_payload(json.loads(text), source=source)


def _load_local_registry(path: Path) -> dict[str, Any]:
    with open(
        path,
        "rb",
        opener=lambda path, flags: os.open(path, flags | getattr(os, "O_NONBLOCK", 0)),
    ) as source_file:
        if not S_ISREG(os.fstat(source_file.fileno()).st_mode):
            raise ValueError(f"Registry input must be a regular file: {path}")
        raw = source_file.read(MAX_REGISTRY_BYTES + 1)
    if len(raw) > MAX_REGISTRY_BYTES:
        raise ValueError(f"input exceeds {MAX_REGISTRY_BYTES} bytes")
    return _parse_registry_json(raw, source=str(path))


def _load_payload(input_path: str) -> dict[str, Any]:
    source = input_path
    try:
        if Path(input_path).is_file():
            return _load_local_registry(Path(input_path))
        if input_path.startswith(("http://", "https://")):
            if input_path not in {REGISTRY_URL, LEGACY_REGISTRY_URL}:
                raise ValueError(
                    f"MCP Registry source failed: {input_path}: only the official registry URL is supported"
                )
            return _load_paginated_registry(input_path)
        # Keep the entire name in one path component, including its namespace.
        # quote() leaves dots intact, so reject names that normalize as path segments.
        if input_path in {"", ".", ".."}:
            raise ValueError(f"MCP Registry server identifier was not found: {source}")
        named_url = f"{REGISTRY_URL}/{quote(input_path, safe='')}/versions"
        try:
            payload = _load_paginated_registry(named_url)
        except httpx.HTTPStatusError as exc:
            # Only an initial 404 means the name is absent; a later page failure
            # must not discard records already acquired or hide a source error.
            if exc.response.status_code == 404 and exc.request.url == httpx.URL(named_url):
                raise ValueError(f"MCP Registry server identifier was not found: {source}") from exc
            raise
        matches = [
            entry
            for entry in payload.get("servers", [])
            if isinstance(entry, dict)
            and isinstance(entry.get("server"), dict)
            and entry["server"].get("name") == input_path
        ]
        if not matches:
            raise ValueError(f"MCP Registry server identifier was not found: {source}")
        # The registry lists every published version of a server; a name scan
        # assesses the owner's latest record, not the historical tail.
        latest = [entry for entry in matches if _official_meta(entry).get("isLatest") is True]
        return {"servers": latest or matches}
    except (OSError, httpx.HTTPError, ValueError, RecursionError) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith("MCP Registry source"):
            raise
        raise ValueError(f"MCP Registry source failed: {source}: {exc}") from exc


def _check_declared_content_length(headers: Any, *, url: str, remaining_bytes: int) -> None:
    content_length = headers.get("content-length") if headers is not None else None
    if isinstance(content_length, str):
        stripped = content_length.strip()
        if stripped.isdigit() and int(stripped) > remaining_bytes:
            raise ValueError(
                f"MCP Registry source failed: {url}: response exceeds {MAX_REGISTRY_BYTES} bytes"
            )


def _read_stream_bytes(
    response: httpx.Response, *, url: str, remaining_bytes: int, deadline: float
) -> bytes:
    response.raise_for_status()
    _check_declared_content_length(response.headers, url=url, remaining_bytes=remaining_bytes)
    body = bytearray()
    for chunk in response.iter_bytes():
        if time.monotonic() >= deadline:
            raise ValueError(
                f"MCP Registry source failed: {url}: pagination exceeded {MAX_REGISTRY_SECONDS}s time budget"
            )
        if len(body) + len(chunk) > remaining_bytes:
            raise ValueError(
                f"MCP Registry source failed: {url}: response exceeds {MAX_REGISTRY_BYTES} bytes"
            )
        body.extend(chunk)
    return bytes(body)


def _fetch_registry_page(
    url: str,
    *,
    client: httpx.Client | None,
    params: dict[str, str] | None,
    remaining_bytes: int,
    deadline: float,
) -> tuple[dict[str, Any], int]:
    remaining_seconds = deadline - time.monotonic()
    if remaining_seconds <= 0:
        raise ValueError(
            f"MCP Registry source failed: {url}: pagination exceeded {MAX_REGISTRY_SECONDS}s time budget"
        )
    request_timeout = min(MAX_REGISTRY_REQUEST_SECONDS, remaining_seconds)
    try:
        if httpx.get is not _DEFAULT_HTTPX_GET:
            response = httpx.get(url, params=params, timeout=request_timeout)
            response.raise_for_status()
            if isinstance(response, httpx.Response):
                _check_declared_content_length(
                    response.headers, url=url, remaining_bytes=remaining_bytes
                )
                raw = response.content
                if len(raw) > remaining_bytes:
                    raise ValueError(
                        f"MCP Registry source failed: {url}: response exceeds {MAX_REGISTRY_BYTES} bytes"
                    )
                return _parse_registry_json(raw, source=url), len(raw)
            raw_payload = response.json()
            encoded = json.dumps(raw_payload, separators=(",", ":"), ensure_ascii=False).encode(
                "utf-8"
            )
            if len(encoded) > remaining_bytes:
                raise ValueError(
                    f"MCP Registry source failed: {url}: response exceeds {MAX_REGISTRY_BYTES} bytes"
                )
            return _dict_payload(raw_payload, source=url), len(encoded)
        if client is not None and httpx.stream is _DEFAULT_HTTPX_STREAM:
            with client.stream("GET", url, params=params, timeout=request_timeout) as response:
                raw = _read_stream_bytes(
                    response, url=url, remaining_bytes=remaining_bytes, deadline=deadline
                )
        else:
            with httpx.stream("GET", url, params=params, timeout=request_timeout) as response:
                raw = _read_stream_bytes(
                    response, url=url, remaining_bytes=remaining_bytes, deadline=deadline
                )
    except httpx.TimeoutException as exc:
        if time.monotonic() >= deadline:
            raise ValueError(
                f"MCP Registry source failed: {url}: pagination exceeded {MAX_REGISTRY_SECONDS}s time budget"
            ) from exc
        raise
    return _parse_registry_json(raw, source=url), len(raw)


def _load_paginated_registry(url: str) -> dict[str, Any]:
    servers: list[Any] = []
    seen_cursors: set[str] = set()
    cursor: str | None = None
    pages_fetched = 0
    total_bytes = 0
    total_records = 0
    last_metadata: Any = {}
    deadline = time.monotonic() + MAX_REGISTRY_SECONDS
    use_client = httpx.get is _DEFAULT_HTTPX_GET and httpx.stream is _DEFAULT_HTTPX_STREAM
    client_cm: AbstractContextManager[httpx.Client | None] = (
        httpx.Client(timeout=MAX_REGISTRY_REQUEST_SECONDS) if use_client else nullcontext(None)
    )

    with client_cm as client:
        while True:
            if pages_fetched >= MAX_REGISTRY_PAGES:
                raise ValueError(
                    f"MCP Registry source failed: {url}: pagination exceeds {MAX_REGISTRY_PAGES} pages"
                )
            params = {"cursor": cursor} if cursor is not None else None
            payload, page_bytes = _fetch_registry_page(
                url,
                client=client,
                params=params,
                remaining_bytes=MAX_REGISTRY_BYTES - total_bytes,
                deadline=deadline,
            )
            total_bytes += page_bytes
            page_servers = payload.get("servers")
            if not isinstance(page_servers, list):
                raise ValueError(f"MCP Registry payload from {url} must contain a servers list")
            total_records = _count_registry_records(page_servers, initial=total_records, source=url)
            servers.extend(page_servers)
            pages_fetched += 1
            last_metadata = payload.get("metadata", {})

            metadata = payload.get("metadata")
            next_cursor = metadata.get("nextCursor") if isinstance(metadata, dict) else None
            if not isinstance(next_cursor, str) or not next_cursor:
                break
            if next_cursor in seen_cursors:
                raise ValueError(f"MCP Registry source failed: {url}: repeated pagination cursor")
            seen_cursors.add(next_cursor)
            cursor = next_cursor

    return {
        "servers": servers,
        "metadata": last_metadata,
    }


def _comparison_index(report: dict[str, Any]) -> dict[tuple[str, str | None], dict[str, Any]]:
    """Validate normalized report snapshots before comparing untrusted input."""
    snapshots = report.get("snapshots")
    if report.get("mcp_registry") is not True or not isinstance(snapshots, list):
        raise ValueError("comparison input must be an MCP Registry JSON report")
    record_count = len(snapshots)
    if record_count > MAX_REGISTRY_RECORDS:
        raise ValueError(f"comparison input exceeds {MAX_REGISTRY_RECORDS} records")
    expected = {field.name for field in fields(RegistryServerSnapshot)}
    structured = {"repository", "packages", "remotes", "is_latest"}
    index: dict[tuple[str, str | None], dict[str, Any]] = {}
    for snapshot in snapshots:
        if not isinstance(snapshot, dict) or set(snapshot) != expected:
            raise ValueError("comparison snapshot has invalid fields")
        if (
            any(
                value is not None and not isinstance(value, str)
                for key, value in snapshot.items()
                if key not in structured
            )
            or not isinstance(snapshot["name"], str)
            or not snapshot["name"]
        ):
            raise ValueError("comparison snapshot has invalid text fields")
        if snapshot["is_latest"] is not None and not isinstance(snapshot["is_latest"], bool):
            raise ValueError("comparison snapshot has invalid is_latest")
        for key, model in (
            ("repository", RepositoryReference),
            ("packages", PackageReference),
            ("remotes", RemoteReference),
        ):
            value = snapshot[key]
            records = [] if value is None and key == "repository" else [value]
            if key != "repository":
                if not isinstance(value, list):
                    raise ValueError(f"comparison snapshot has invalid {key}")
                record_count += len(value)
                if record_count > MAX_REGISTRY_RECORDS:
                    raise ValueError(f"comparison input exceeds {MAX_REGISTRY_RECORDS} records")
                records = value
            nested_fields = {field.name for field in fields(model)}
            if any(
                not isinstance(record, dict)
                or set(record) != nested_fields
                or any(item is not None and not isinstance(item, str) for item in record.values())
                for record in records
            ):
                raise ValueError(f"comparison snapshot has invalid {key}")
        identity = (snapshot["name"], snapshot["version"])
        if identity in index:
            raise ValueError(f"comparison has duplicate server identity: {identity!r}")
        # Preserve the raw hash separately from normalized field differences.
        normalized = {
            key: value for key, value in snapshot.items() if key not in {"source", "scanned_at"}
        }
        for key in ("packages", "remotes"):
            normalized[key] = sorted(normalized[key], key=_canonical_json)
        index[identity] = normalized
    return index


def compare_registry_reports(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Describe snapshot changes without changing findings or risk assessment."""
    before = _comparison_index(previous)
    after = _comparison_index(current)

    def ordered(keys: set[tuple[str, str | None]]) -> list[tuple[str, str | None]]:
        return sorted(keys, key=lambda key: (key[0], key[1] is not None, key[1] or ""))

    def identity(key: tuple[str, str | None]) -> dict[str, Any]:
        return {"name": key[0], "version": key[1]}

    changed = []
    unmodeled_changes = []
    for key in ordered(before.keys() & after.keys()):
        differences = {
            field: {"before": before[key][field], "after": value}
            for field, value in after[key].items()
            if field != "record_hash" and before[key][field] != value
        }
        if differences:
            changed.append({**identity(key), "fields": differences})
        elif before[key]["record_hash"] != after[key]["record_hash"]:
            unmodeled_changes.append(identity(key))
    return {
        "added": [identity(key) for key in ordered(after.keys() - before.keys())],
        "removed": [identity(key) for key in ordered(before.keys() - after.keys())],
        "changed": changed,
        "unmodeled_changes": unmodeled_changes,
        "unchanged_count": len(before.keys() & after.keys())
        - len(changed)
        - len(unmodeled_changes),
    }


def scan_registry(
    input_path: str = REGISTRY_URL, *, compare_path: Path | None = None
) -> dict[str, Any]:
    """Acquire, normalize, and assess one MCP Registry payload."""
    previous = _load_local_registry(compare_path) if compare_path is not None else None
    if previous is not None:
        _comparison_index(previous)
    snapshots = normalize_payload(_load_payload(input_path), source=input_path)
    per_server: list[RegistryServerReport] = [
        {"snapshot": snapshot.to_dict(), "findings": posture_findings(snapshot)}
        for snapshot in snapshots
    ]
    findings = [finding for server in per_server for finding in server["findings"]]
    risk_score = min(sum(finding["risk_score"] for finding in findings), 100)
    max_risk_score = max((finding["risk_score"] for finding in findings), default=0)
    report = {
        "mcp_registry": True,
        "source": input_path,
        "server_count": len(snapshots),
        "risk_score": risk_score,
        "max_risk_score": max_risk_score,
        "findings": findings,
        "snapshots": [snapshot.to_dict() for snapshot in snapshots],
        "servers": per_server,
    }
    if previous is not None:
        report["comparison"] = compare_registry_reports(previous, report)
    return report
