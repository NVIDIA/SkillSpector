# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the MCP Registry owner and posture checks."""

import http.server
import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from io import BufferedReader
from pathlib import Path
from typing import Any

import httpx
import pytest

from skillspector import mcp_registry
from skillspector.mcp_registry import (
    OFFICIAL_META_KEY,
    REGISTRY_URL,
    normalize_payload,
    posture_findings,
    record_hash,
    scan_registry,
)

OFFICIAL_URLS = (
    "https://registry.modelcontextprotocol.io/v0.1/servers",
    "https://registry.modelcontextprotocol.io/v0/servers",
)

FIXTURES = Path(__file__).parents[1] / "fixtures" / "mcp_registry"


def payload() -> dict:
    return json.loads((FIXTURES / "mcp_registry.json").read_text(encoding="utf-8"))


def one_server(server: dict[str, Any], official: dict[str, Any] | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {"server": server}
    if official is not None:
        entry["_meta"] = {OFFICIAL_META_KEY: official}
    return {"servers": [entry]}


def pinned_package(**overrides: Any) -> dict[str, Any]:
    package: dict[str, Any] = {
        "registryType": "npm",
        "identifier": "example",
        "version": "1.0.0",
        "fileSha256": "a" * 64,
        "transport": {"type": "stdio"},
    }
    package.update(overrides)
    return package


def pinned_server(**overrides: Any) -> dict[str, Any]:
    server: dict[str, Any] = {
        "name": "safe/example",
        "repository": {"url": "https://github.com/example/project", "source": "github"},
        "packages": [pinned_package()],
        "remotes": [{"type": "streamable-http", "url": "https://example.invalid/mcp"}],
    }
    server.update(overrides)
    return server


class _Response:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self._payload


def test_snapshot_normalizes_owner_fields_and_serializes() -> None:
    first = normalize_payload(payload(), source="fixture")[0]
    data = first.to_dict()
    assert data.pop("record_hash") == first.record_hash
    assert data.pop("scanned_at") == first.scanned_at
    assert data == {
        "source": "fixture",
        "name": "ac.tandem/docs-mcp",
        "title": "Tandem Docs",
        "description": "Remote MCP server for Tandem docs.",
        "version": "0.3.2",
        "website_url": "https://tandem.ac/docs-mcp",
        "repository": {
            "url": "https://github.com/frumu-ai/tandem",
            "source": "github",
            "id": None,
            "subfolder": None,
        },
        "packages": [],
        "remotes": [{"type": "streamable-http", "url": "https://tandem.ac/mcp"}],
        "status": "active",
        "published_at": "2026-04-22T21:06:34.500049Z",
        "updated_at": "2026-04-22T21:06:34.500049Z",
        "is_latest": True,
    }


def test_snapshot_preserves_package_transport() -> None:
    server = pinned_server(
        packages=[
            pinned_package(
                transport={"type": "streamable-http", "url": "https://example.invalid/mcp"}
            )
        ]
    )
    package = normalize_payload(one_server(server), source="fixture")[0].packages[0]
    assert package.transport_type == "streamable-http"
    assert package.transport_url == "https://example.invalid/mcp"


def test_snapshot_preserves_template_transport_url() -> None:
    server = pinned_server(
        packages=[pinned_package(transport={"type": "streamable-http", "url": "{baseUrl}/mcp"})]
    )
    snapshot = normalize_payload(
        one_server(server, official={"status": "active"}), source="fixture"
    )[0]
    assert snapshot.packages[0].transport_url == "{baseUrl}/mcp"
    assert posture_findings(snapshot) == []


def test_snapshot_treats_wrong_typed_optional_fields_as_absent() -> None:
    server = pinned_server(packages=[pinned_package(version=7, fileSha256=7)])
    snapshot = normalize_payload(one_server(server, official={"status": 0}), source="fixture")[0]
    package = snapshot.packages[0]
    assert package.version is None
    assert package.file_sha256 is None
    assert snapshot.status is None
    assert all(finding["evidence"] == "unavailable" for finding in posture_findings(snapshot))


def test_contract_isolation_uses_normalized_snapshots() -> None:
    report = scan_registry(str(FIXTURES / "mcp_registry.json"))
    assert report["mcp_registry"] is True
    assert report["snapshots"][0]["repository"]["url"].startswith("https://")
    assert all("server" not in server["snapshot"] for server in report["servers"])


@pytest.mark.parametrize("url", OFFICIAL_URLS)
def test_registry_url_scan_follows_next_cursor(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    page_one = {
        "servers": [{"server": {"name": "page/one"}}],
        "metadata": {"nextCursor": "cursor-2"},
    }
    page_two = {"servers": [{"server": {"name": "page/two"}}], "metadata": {}}
    calls: list[tuple[str, dict[str, str] | None]] = []

    def fake_get(url: str, *, params: dict[str, str] | None = None, timeout: int) -> _Response:
        calls.append((url, params))
        return _Response(page_one if params is None else page_two)

    monkeypatch.setattr("skillspector.mcp_registry.httpx.get", fake_get)

    report = scan_registry(url)

    assert report["source"] == url
    assert all(snapshot["source"] == url for snapshot in report["snapshots"])
    assert report["server_count"] == 2
    assert [server["snapshot"]["name"] for server in report["servers"]] == ["page/one", "page/two"]
    assert calls == [(url, None), (url, {"cursor": "cursor-2"})]


def test_registry_defaults_and_named_lookups_use_stable_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def fake_get(url: str, **kwargs: Any) -> _Response:
        calls.append(url)
        return _Response(one_server(pinned_server()))

    monkeypatch.setattr(mcp_registry.httpx, "get", fake_get)
    assert scan_registry()["server_count"] == 1
    assert scan_registry("safe/example")["server_count"] == 1
    assert calls == [OFFICIAL_URLS[0], f"{OFFICIAL_URLS[0]}/safe%2Fexample/versions"]


@pytest.mark.parametrize("url", OFFICIAL_URLS)
@pytest.mark.parametrize(
    "change",
    [
        lambda url: url + "/",
        lambda url: url + "/extra",
        lambda url: url + "?limit=1",
        lambda url: url + "?",
        lambda url: url + "#fragment",
        lambda url: url + "#",
        lambda url: url.replace("https:", "http:"),
        lambda url: url.replace(".io/", ".io:443/"),
        lambda url: url.replace(".io/", ".io:8443/"),
        lambda url: url.replace("https://", "https://user@"),
        lambda url: url.replace(".io/", ".io.evil.invalid/"),
        lambda url: url.replace(".io/", ".io./"),
        lambda url: url.replace("/servers", "/%73ervers"),
        lambda url: url.replace("/servers", "/other/../servers"),
    ],
)
def test_official_registry_url_neighbors_are_rejected_before_http(
    monkeypatch: pytest.MonkeyPatch, url: str, change: Any
) -> None:
    monkeypatch.setattr(mcp_registry.httpx, "get", lambda *a, **kw: pytest.fail("must not fetch"))
    with pytest.raises(ValueError, match="only the official registry URL is supported"):
        scan_registry(change(url))


@pytest.mark.parametrize("url", OFFICIAL_URLS)
@pytest.mark.parametrize("response", [[], {"servers": {}}, {"servers": [None]}])
def test_official_registry_urls_preserve_invalid_response_errors(
    monkeypatch: pytest.MonkeyPatch, url: str, response: Any
) -> None:
    monkeypatch.setattr(mcp_registry.httpx, "get", lambda *a, **kw: _Response(response))
    with pytest.raises(ValueError, match="MCP Registry"):
        scan_registry(url)


def test_untrusted_registry_url_is_rejected() -> None:
    with pytest.raises(ValueError, match="only the official registry URL is supported"):
        scan_registry("https://untrusted.invalid/servers")


def test_server_identifier_scan_follows_next_cursor(monkeypatch: pytest.MonkeyPatch) -> None:
    page_one = {
        "servers": [{"server": {"name": "page/one"}}],
        "metadata": {"nextCursor": "cursor-2"},
    }
    page_two = {"servers": [{"server": {"name": "page/two"}}], "metadata": {}}
    calls: list[tuple[str, dict[str, str] | None]] = []

    def fake_get(url: str, *, params: dict[str, str] | None = None, timeout: int) -> _Response:
        calls.append((url, params))
        return _Response(page_one if params is None else page_two)

    monkeypatch.setattr("skillspector.mcp_registry.httpx.get", fake_get)

    report = scan_registry("page/two")

    assert report["server_count"] == 1
    assert report["servers"][0]["snapshot"]["name"] == "page/two"
    assert report["source"] == "page/two"
    assert report["snapshots"][0]["source"] == "page/two"
    assert calls == [
        (f"{REGISTRY_URL}/page%2Ftwo/versions", None),
        (f"{REGISTRY_URL}/page%2Ftwo/versions", {"cursor": "cursor-2"}),
    ]


@pytest.mark.parametrize(
    "name, encoded",
    [
        ("org.example/server", "org.example%2Fserver"),
        ("//other.invalid/a?x=1#%", "%2F%2Fother.invalid%2Fa%3Fx%3D1%23%25"),
        ("org.example/../工具", "org.example%2F..%2F%E5%B7%A5%E5%85%B7"),
    ],
)
def test_server_identifier_is_one_official_url_component(
    monkeypatch: pytest.MonkeyPatch, name: str, encoded: str
) -> None:
    calls: list[str] = []

    def fake_get(url: str, *, params: dict[str, str] | None = None, timeout: int) -> _Response:
        calls.append(url)
        return _Response(one_server(pinned_server(name=name)))

    monkeypatch.setattr(mcp_registry.httpx, "get", fake_get)
    report = scan_registry(name)
    assert calls == [f"{REGISTRY_URL}/{encoded}/versions"]
    assert report["snapshots"][0]["name"] == name


@pytest.mark.parametrize("name", ["", ".", ".."])
def test_server_identifier_rejects_empty_or_dot_segments_without_fetching(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(mcp_registry.httpx, "get", lambda *a, **kw: pytest.fail("must not fetch"))
    with pytest.raises(ValueError, match="server identifier was not found"):
        scan_registry(name)


@pytest.mark.parametrize("official", [{"status": "deprecated"}, {"isLatest": False}])
def test_server_identifier_without_latest_retains_all_matching_versions(
    monkeypatch: pytest.MonkeyPatch, official: dict[str, Any]
) -> None:
    page = {
        "servers": [
            one_server(pinned_server(name="same/server", version=version), official)["servers"][0]
            for version in ["2.0.0", "1.0.0"]
        ]
        + one_server(pinned_server(name="other/server"), {"isLatest": True})["servers"]
    }
    monkeypatch.setattr(mcp_registry.httpx, "get", lambda *a, **kw: _Response(page))
    report = scan_registry("same/server")
    assert [s["version"] for s in report["snapshots"]] == ["2.0.0", "1.0.0"]
    assert all(s["name"] == "same/server" for s in report["snapshots"])
    if official.get("status") == "deprecated":
        assert sum(f["id"] == "MCP-OFFICIAL-STATUS" for f in report["findings"]) == 2


@pytest.mark.parametrize("entries", [[], [{"server": {"name": "other/server"}}], [None]])
def test_server_identifier_rejects_response_without_requested_identity(
    monkeypatch: pytest.MonkeyPatch, entries: list[Any]
) -> None:
    monkeypatch.setattr(mcp_registry.httpx, "get", lambda *a, **kw: _Response({"servers": entries}))
    with pytest.raises(ValueError, match="server identifier was not found"):
        scan_registry("missing/server")


@pytest.mark.parametrize("status", [404, 429, 503])
def test_server_identifier_http_errors_do_not_fall_back_to_catalog(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    calls: list[str] = []

    def fake_get(url: str, *, params: dict[str, str] | None = None, timeout: int) -> httpx.Response:
        calls.append(url)
        return httpx.Response(status, request=httpx.Request("GET", url, params=params))

    monkeypatch.setattr(mcp_registry.httpx, "get", fake_get)
    match = "server identifier was not found" if status == 404 else f"{status}"
    with pytest.raises(ValueError, match=match):
        scan_registry("missing/server")
    assert calls == [f"{REGISTRY_URL}/missing%2Fserver/versions"]


def test_server_identifier_later_page_404_remains_acquisition_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_get(url: str, *, params: dict[str, str] | None = None, timeout: int) -> httpx.Response:
        page = one_server(pinned_server(name="page/two"))
        page["metadata"] = {"nextCursor": "next"}
        return httpx.Response(
            404 if params else 200, json=page, request=httpx.Request("GET", url, params=params)
        )

    monkeypatch.setattr(mcp_registry.httpx, "get", fake_get)
    with pytest.raises(ValueError, match="404") as failure:
        scan_registry("page/two")
    assert "server identifier was not found" not in str(failure.value)


def test_server_identifier_scan_selects_latest_version(monkeypatch: pytest.MonkeyPatch) -> None:
    page = {
        "servers": [
            {
                "server": {"name": "dup/example", "version": "1.0.0"},
                "_meta": {OFFICIAL_META_KEY: {"status": "deprecated", "isLatest": False}},
            },
            {
                "server": {"name": "dup/example", "version": "1.1.0"},
                "_meta": {OFFICIAL_META_KEY: {"status": "active", "isLatest": True}},
            },
        ],
        "metadata": {},
    }

    def fake_get(url: str, *, params: dict[str, str] | None = None, timeout: int) -> _Response:
        return _Response(page)

    monkeypatch.setattr("skillspector.mcp_registry.httpx.get", fake_get)

    report = scan_registry("dup/example")

    assert report["server_count"] == 1
    assert report["servers"][0]["snapshot"]["version"] == "1.1.0"
    assert all(finding["id"] != "MCP-OFFICIAL-STATUS" for finding in report["findings"])


def test_record_hash_is_stable_when_record_keys_are_reordered() -> None:
    left = {
        "server": {
            "name": "example",
            "version": "1",
            "remotes": [{"url": "https://example.invalid"}],
        },
        OFFICIAL_META_KEY: {"status": "active"},
    }
    right = {
        OFFICIAL_META_KEY: {"status": "active"},
        "server": {
            "remotes": [{"url": "https://example.invalid"}],
            "version": "1",
            "name": "example",
        },
    }
    assert record_hash(left) == record_hash(right)


def test_record_hash_includes_official_metadata() -> None:
    server = {
        "name": "example",
        "version": "1",
        "remotes": [{"url": "https://example.invalid"}],
    }
    active = {"server": server, OFFICIAL_META_KEY: {"status": "active"}}
    deprecated = {"server": server, OFFICIAL_META_KEY: {"status": "deprecated"}}
    assert record_hash(active) != record_hash(deprecated)


def test_posture_findings_cover_registry_boundaries() -> None:
    findings = [
        finding
        for snapshot in normalize_payload(payload(), source="fixture")
        for finding in posture_findings(snapshot)
    ]
    ids = {finding["id"] for finding in findings}
    assert {"MCP-REPOSITORY", "MCP-OFFICIAL-STATUS", "MCP-PLAIN-HTTP"} <= ids


def test_posture_flags_unrecognized_status_instead_of_failing() -> None:
    snapshot = normalize_payload(
        one_server(pinned_server(), official={"status": "suspended"}), source="fixture"
    )[0]
    findings = posture_findings(snapshot)
    assert [finding["id"] for finding in findings] == ["MCP-OFFICIAL-STATUS"]
    assert findings[0]["message"] == "Official status is suspended"
    assert findings[0]["risk_score"] > 0


def test_posture_flags_unpinned_package_and_missing_hash() -> None:
    server = pinned_server(packages=[pinned_package(version="latest")])
    del server["packages"][0]["fileSha256"]
    snapshot = normalize_payload(
        one_server(server, official={"status": "active"}), source="fixture"
    )[0]
    findings = posture_findings(snapshot)
    by_id = {finding["id"]: finding for finding in findings}
    assert by_id["MCP-PACKAGE-VERSION"]["evidence"] == "registry_assertion"
    assert by_id["MCP-PACKAGE-SHA256"]["evidence"] == "unavailable"


def test_posture_flags_missing_status_as_unavailable() -> None:
    snapshot = normalize_payload(one_server(pinned_server()), source="fixture")[0]
    findings = posture_findings(snapshot)
    assert [finding["id"] for finding in findings] == ["MCP-OFFICIAL-STATUS"]
    assert findings[0]["evidence"] == "unavailable"
    assert findings[0]["risk_score"] == 0


def test_negative_space_pinned_active_server_has_no_findings() -> None:
    snapshot = normalize_payload(
        one_server(pinned_server(), official={"status": "active"}), source="fixture"
    )[0]
    assert posture_findings(snapshot) == []


def test_negative_space_absent_optional_facts_are_unavailable() -> None:
    snapshot = normalize_payload(
        {"servers": [{"server": {"name": "unknown/example"}}]}, source="fixture"
    )[0]
    findings = posture_findings(snapshot)
    assert findings
    assert all(finding["evidence"] == "unavailable" for finding in findings)
    assert all(finding["risk_score"] == 0 for finding in findings)


@pytest.mark.parametrize(
    "version, file_sha256",
    [("latest", "not-a-sha256"), ("", "")],
)
def test_negative_space_asserted_bad_version_and_hash_are_flagged(
    version: str, file_sha256: str
) -> None:
    server = pinned_server(packages=[pinned_package(version=version, fileSha256=file_sha256)])
    snapshot = normalize_payload(
        one_server(server, official={"status": "active"}), source="fixture"
    )[0]
    findings = posture_findings(snapshot)
    ids = {finding["id"] for finding in findings}
    assert {"MCP-PACKAGE-VERSION", "MCP-PACKAGE-SHA256"} <= ids
    assert {finding["evidence"] for finding in findings} == {"registry_assertion"}


@pytest.mark.parametrize(
    "version",
    ["latest", "LATEST", "next", "beta", "1", "1.2", "1.x", "1.0.0||2.0.0"],
)
def test_negative_space_mutable_version_tags_are_flagged(version: str) -> None:
    server = pinned_server(packages=[pinned_package(version=version)])
    snapshot = normalize_payload(
        one_server(server, official={"status": "active"}), source="fixture"
    )[0]
    ids = {finding["id"] for finding in posture_findings(snapshot)}
    assert "MCP-PACKAGE-VERSION" in ids


@pytest.mark.parametrize(
    "registry_type, version",
    [("npm", "1.0.0-experimental"), ("npm", "1.0.0+linux-x64"), ("oci", "1.0.0-linux-x64")],
)
def test_negative_space_exact_versions_with_suffixes_are_pinned(
    registry_type: str, version: str
) -> None:
    server = pinned_server(packages=[pinned_package(registryType=registry_type, version=version)])
    snapshot = normalize_payload(
        one_server(server, official={"status": "active"}), source="fixture"
    )[0]
    assert posture_findings(snapshot) == []


def test_negative_space_empty_repository_url_is_unavailable() -> None:
    server = pinned_server(repository={"url": "", "source": "github"})
    snapshot = normalize_payload(
        one_server(server, official={"status": "active"}), source="fixture"
    )[0]
    findings = posture_findings(snapshot)
    assert [finding["id"] for finding in findings] == ["MCP-REPOSITORY"]
    assert findings[0]["evidence"] == "unavailable"


def test_error_on_malformed_payload() -> None:
    with pytest.raises(ValueError, match="MCP Registry"):
        scan_registry(str(FIXTURES / "malformed.json"))


def test_error_on_missing_servers_list() -> None:
    with pytest.raises(ValueError, match="servers list"):
        normalize_payload({}, source="fixture")


@pytest.mark.parametrize(
    "field_name, value", [("packages", {}), ("packages", None), ("remotes", {})]
)
def test_error_on_invalid_collection_shapes(field_name: str, value: object) -> None:
    with pytest.raises(ValueError, match="invalid .* collection"):
        normalize_payload(
            {"servers": [{"server": {"name": "broken/example", field_name: value}}]},
            source="fixture",
        )


def test_error_on_invalid_repository_shape() -> None:
    with pytest.raises(ValueError, match="invalid repository object"):
        normalize_payload(
            {"servers": [{"server": {"name": "broken/example", "repository": []}}]},
            source="fixture",
        )


@pytest.mark.parametrize("url", OFFICIAL_URLS)
def test_error_on_repeated_next_cursor(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    page = {"servers": [{"server": {"name": "page/one"}}], "metadata": {"nextCursor": "cursor-1"}}

    def fake_get(url: str, *, params: dict[str, str] | None = None, timeout: int) -> _Response:
        return _Response(page)

    monkeypatch.setattr("skillspector.mcp_registry.httpx.get", fake_get)

    with pytest.raises(ValueError, match="repeated pagination cursor"):
        scan_registry(url)


@pytest.mark.parametrize("url", OFFICIAL_URLS)
def test_error_on_http_failure(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    def fake_get(url: str, *, params: dict[str, str] | None = None, timeout: int) -> _Response:
        raise httpx.HTTPError("network down")

    monkeypatch.setattr("skillspector.mcp_registry.httpx.get", fake_get)

    with pytest.raises(ValueError, match="MCP Registry source failed"):
        scan_registry(url)


def test_scan_registry_scans_partial_paginated_capture(tmp_path: Path) -> None:
    capture = tmp_path / "registry.json"
    capture.write_text(
        json.dumps(
            {
                "servers": [{"server": {"name": "page/one"}}],
                "metadata": {"nextCursor": "page-2"},
            }
        ),
        encoding="utf-8",
    )
    report = scan_registry(str(capture))
    assert report["server_count"] == 1
    assert report["servers"][0]["snapshot"]["name"] == "page/one"


def test_scan_registry_aggregates_risk_score() -> None:
    report = scan_registry(str(FIXTURES / "mcp_registry.json"))
    assert report["risk_score"] == 45
    assert report["max_risk_score"] == 25


def test_local_registry_bounds_read_before_parsing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "registry.json"
    capture.write_bytes(b" " * 64)
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_BYTES", 32, raising=False)
    read_sizes: list[int] = []

    class Source(BufferedReader):
        def read(self, size: int = -1) -> bytes:
            read_sizes.append(size)
            return super().read(size)

    def unexpected_parse(*args: Any, **kwargs: Any) -> None:
        pytest.fail("oversized JSON must be rejected before parsing")

    monkeypatch.setattr(
        mcp_registry,
        "open",
        lambda *args, **kwargs: Source(open(*args, **kwargs, buffering=0)),
        raising=False,
    )
    monkeypatch.setattr(mcp_registry.json, "loads", unexpected_parse)
    with pytest.raises(ValueError, match="MCP Registry source failed.*exceeds 32 bytes"):
        scan_registry(str(capture))
    assert read_sizes == [33]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires POSIX FIFO support")
def test_local_registry_rejects_fifo_swap_without_blocking(tmp_path: Path) -> None:
    capture = tmp_path / "registry.json"
    capture.write_text('{"servers": []}', encoding="utf-8")
    # Keep a regressed blocking open contained in a child with a hard timeout.
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            """
import os
import sys
from pathlib import Path
from unittest.mock import patch

from skillspector.mcp_registry import scan_registry

capture = Path(sys.argv[1])
original_is_file = Path.is_file

def swap_after_check(path):
    is_file = original_is_file(path)
    if path == capture and is_file:
        path.unlink()
        os.mkfifo(path)
    return is_file

with patch.object(Path, "is_file", swap_after_check):
    try:
        scan_registry(str(capture))
    except ValueError as exc:
        assert "MCP Registry source failed" in str(exc), str(exc)
        assert "regular file" in str(exc), str(exc)
    else:
        raise AssertionError("swapped FIFO must be rejected")
""",
            str(capture),
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_local_registry_accepts_exact_byte_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "registry.json"
    raw = json.dumps(one_server({"name": "example/ü"}), ensure_ascii=False).encode("utf-8")
    capture.write_bytes(raw)
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_BYTES", len(raw), raising=False)
    assert scan_registry(str(capture))["server_count"] == 1


@pytest.mark.parametrize("prefix", [b"", b"\xef\xbb\xbf"])
def test_local_registry_utf8_signature_preserves_snapshot_and_comparison(
    tmp_path: Path, prefix: bytes
) -> None:
    capture = tmp_path / "registry.json"
    data = one_server(pinned_server(name="example/ü", description="keep\ufeffthis"))
    raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
    capture.write_bytes(raw)
    original = scan_registry(str(capture))
    previous = tmp_path / "previous.json"
    previous.write_bytes(prefix + json.dumps(original, ensure_ascii=False).encode("utf-8"))
    capture.write_bytes(prefix + raw)
    current = scan_registry(str(capture), compare_path=previous)
    assert current["comparison"] == {
        "added": [],
        "removed": [],
        "changed": [],
        "unmodeled_changes": [],
        "unchanged_count": 1,
    }
    assert current["findings"] == original["findings"]
    assert current["risk_score"] == original["risk_score"]
    assert current["snapshots"][0]["description"] == "keep\ufeffthis"
    assert current["snapshots"][0]["record_hash"] == original["snapshots"][0]["record_hash"]


def test_local_registry_utf8_signature_counts_toward_byte_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "registry.json"
    raw = b'\xef\xbb\xbf{"servers": []}'
    capture.write_bytes(raw)
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_BYTES", len(raw))
    assert scan_registry(str(capture))["server_count"] == 0
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_BYTES", len(raw) - 1)
    with pytest.raises(ValueError, match="input exceeds"):
        scan_registry(str(capture))


@pytest.mark.parametrize(
    "raw",
    [
        b'\xef\xbb\xbf\xef\xbb\xbf{"servers": []}',
        b' \xef\xbb\xbf{"servers": []}',
        b'\xef\xbb{"servers": []}',
        b'\xef\xbb\xbf{"servers": []}\xff',
        '{"servers": []}'.encode("utf-16"),
        '{"servers": []}'.encode("utf-32"),
    ],
)
def test_local_registry_rejects_other_signatures_and_invalid_utf8(
    tmp_path: Path, raw: bytes
) -> None:
    capture = tmp_path / "registry.json"
    capture.write_bytes(raw)
    with pytest.raises(ValueError):
        scan_registry(str(capture))


def test_local_registry_utf8_signature_keeps_depth_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "registry.json"
    capture.write_bytes(b'\xef\xbb\xbf{"servers": [], "extra": [[[]]]}')
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_DEPTH", 3)
    with pytest.raises(ValueError, match="nesting exceeds 3 levels"):
        scan_registry(str(capture))


def test_local_registry_bounds_depth_before_parsing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "registry.json"
    capture.write_text('{"servers": [], "extra": [[[]]]}', encoding="utf-8")
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_DEPTH", 3, raising=False)

    def unexpected_parse(*args: Any, **kwargs: Any) -> None:
        pytest.fail("deep JSON must be rejected before parsing")

    monkeypatch.setattr(mcp_registry.json, "loads", unexpected_parse)
    with pytest.raises(ValueError, match="MCP Registry source failed.*nesting exceeds 3 levels"):
        scan_registry(str(capture))


def test_local_registry_depth_ignores_escaped_string_contents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "registry.json"
    server = {"name": "example/safe", "description": '[[[{{{\\"\\\\'}
    capture.write_text(json.dumps(one_server(server)), encoding="utf-8")
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_DEPTH", 4, raising=False)
    assert scan_registry(str(capture))["snapshots"][0]["description"] == server["description"]


@pytest.mark.parametrize("field", ["servers", "packages", "remotes"])
def test_registry_bounds_record_expansion_before_normalization(
    field: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = one_server({"name": "example/safe"})
    if field == "servers":
        data["servers"] *= 4
    else:
        data["servers"][0]["server"][field] = [{}, {}, {}]
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_RECORDS", 3, raising=False)

    def unexpected_normalize(*args: Any, **kwargs: Any) -> None:
        pytest.fail("record budget must be checked before constructing snapshots")

    monkeypatch.setattr(mcp_registry, "normalize_server", unexpected_normalize)
    with pytest.raises(ValueError, match="exceeds 3 records"):
        normalize_payload(data, source="fixture")


def test_registry_record_budget_is_aggregate_and_accepts_exact_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "registry.json"
    data = one_server(pinned_server())
    data["servers"].append({"server": pinned_server(name="example/second")})
    capture.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_RECORDS", 6, raising=False)
    report = scan_registry(str(capture))
    assert report["server_count"] == 2
    assert len(report["snapshots"]) == len(report["servers"]) == 2
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_RECORDS", 5)
    with pytest.raises(ValueError, match="exceeds 5 records"):
        scan_registry(str(capture))


def test_registry_comparison_reports_changes_without_changing_risk(tmp_path: Path) -> None:
    original = tmp_path / "registry.json"
    original.write_text(
        json.dumps(
            {
                "servers": [
                    {
                        "server": pinned_server(
                            name="example/changed", version="1", description="old"
                        )
                    },
                    {"server": pinned_server(name="example/removed", version="1")},
                    {"server": pinned_server(name="example/stable", version="1")},
                ]
            }
        )
    )
    previous = scan_registry(str(original))
    saved = tmp_path / "report.json"
    saved.write_text(json.dumps(previous))
    original.write_text(
        json.dumps(
            {
                "servers": [
                    {
                        "server": pinned_server(
                            name="example/changed", version="1", description="new"
                        )
                    },
                    {"server": pinned_server(name="example/added", version="2")},
                    {"server": pinned_server(name="example/stable", version="1")},
                ]
            }
        )
    )
    plain = scan_registry(str(original))
    compared = scan_registry(str(original), compare_path=saved)
    comparison = compared.pop("comparison")
    assert comparison == {
        "added": [{"name": "example/added", "version": "2"}],
        "removed": [{"name": "example/removed", "version": "1"}],
        "changed": [
            {
                "name": "example/changed",
                "version": "1",
                "fields": {"description": {"before": "old", "after": "new"}},
            }
        ],
        "unmodeled_changes": [],
        "unchanged_count": 1,
    }
    for key in ["findings", "risk_score", "max_risk_score", "server_count"]:
        assert compared[key] == plain[key]


def test_comparison_ignores_provenance_and_collection_order() -> None:
    from copy import deepcopy

    report = {
        "mcp_registry": True,
        "snapshots": [
            normalize_payload(
                one_server(
                    pinned_server(packages=[pinned_package(), pinned_package(identifier="other")])
                ),
                source="first.json",
            )[0].to_dict()
        ],
    }
    current = deepcopy(report)
    current["snapshots"][0].update(source="second.json", scanned_at="later")
    current["snapshots"][0]["packages"].reverse()
    assert mcp_registry.compare_registry_reports(report, current) == {
        "added": [],
        "removed": [],
        "changed": [],
        "unmodeled_changes": [],
        "unchanged_count": 1,
    }


def test_comparison_version_change_is_added_and_removed() -> None:
    before = {
        "mcp_registry": True,
        "snapshots": [
            normalize_payload(one_server(pinned_server(version="1")), source="fixture")[0].to_dict()
        ],
    }
    after = {
        "mcp_registry": True,
        "snapshots": [
            normalize_payload(one_server(pinned_server(version="2")), source="fixture")[0].to_dict()
        ],
    }
    result = mcp_registry.compare_registry_reports(before, after)
    assert result["added"] == [{"name": "safe/example", "version": "2"}]
    assert result["removed"] == [{"name": "safe/example", "version": "1"}]
    assert result["changed"] == []


@pytest.mark.parametrize(
    "mutation",
    [
        "not_report",
        "missing_field",
        "duplicate",
        "bad_name",
        "bad_repository",
        "bad_packages",
        "bad_latest",
    ],
)
def test_registry_comparison_rejects_ambiguous_baseline_before_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    snapshot = normalize_payload(one_server(pinned_server()), source="fixture")[0].to_dict()
    report = {"mcp_registry": True, "snapshots": [snapshot]}
    if mutation == "not_report":
        report["mcp_registry"] = False
    elif mutation == "missing_field":
        snapshot.pop("name")
    elif mutation == "duplicate":
        report["snapshots"].append(snapshot.copy())
    elif mutation == "bad_name":
        snapshot["name"] = 42
    elif mutation == "bad_repository":
        snapshot["repository"] = {"url": ["invalid"]}
    elif mutation == "bad_packages":
        snapshot["packages"] = None
    else:
        snapshot["is_latest"] = "yes"
    saved = tmp_path / "report.json"
    saved.write_text(json.dumps(report))
    monkeypatch.setattr(
        mcp_registry, "_load_payload", lambda _: pytest.fail("must reject before fetch")
    )
    with pytest.raises(ValueError, match="comparison"):
        scan_registry(compare_path=saved)


def test_registry_comparison_rejects_duplicate_current_identity(tmp_path: Path) -> None:
    snapshot = normalize_payload(one_server(pinned_server()), source="fixture")[0].to_dict()
    report = {"mcp_registry": True, "snapshots": [snapshot]}
    with pytest.raises(ValueError, match="duplicate"):
        mcp_registry.compare_registry_reports(
            report, {"mcp_registry": True, "snapshots": [snapshot, snapshot]}
        )


@pytest.mark.parametrize("limit", ["bytes", "depth", "records"])
def test_registry_comparison_input_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    saved = tmp_path / "report.json"
    snapshot = normalize_payload(one_server(pinned_server()), source="fixture")[0].to_dict()
    saved.write_text(json.dumps({"mcp_registry": True, "snapshots": [snapshot]}))
    monkeypatch.setattr(
        mcp_registry,
        {
            "bytes": "MAX_REGISTRY_BYTES",
            "depth": "MAX_REGISTRY_DEPTH",
            "records": "MAX_REGISTRY_RECORDS",
        }[limit],
        1,
    )
    monkeypatch.setattr(
        mcp_registry, "_load_payload", lambda _: pytest.fail("must reject before fetch")
    )
    with pytest.raises(ValueError, match="exceeds"):
        scan_registry(compare_path=saved)


def test_cli_registry_comparison_and_mode_guard(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from skillspector.cli import app

    source = tmp_path / "registry.json"
    source.write_text(json.dumps(one_server(pinned_server())))
    baseline = tmp_path / "previous.json"
    baseline.write_text(json.dumps(scan_registry(str(source))))
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "scan",
            str(source),
            "--mcp-registry",
            "--format",
            "json",
            "--mcp-registry-compare",
            str(baseline),
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["comparison"]["unchanged_count"] == 1
    result = runner.invoke(app, ["scan", str(source), "--mcp-registry-compare", str(baseline)])
    assert result.exit_code == 2
    assert "requires --mcp-registry" in result.output
    baseline.write_text('{"mcp_registry": true, "snapshots": [null]}')
    result = runner.invoke(
        app,
        [
            "scan",
            str(source),
            "--mcp-registry",
            "--format",
            "json",
            "--mcp-registry-compare",
            str(baseline),
        ],
    )
    assert result.exit_code == 2


def test_comparison_record_budget_counts_nested_collections_across_servers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshots = normalize_payload(
        {
            "servers": [
                {"server": pinned_server(name="one")},
                {"server": pinned_server(name="two")},
            ]
        },
        source="fixture",
    )
    report = {"mcp_registry": True, "snapshots": [item.to_dict() for item in snapshots]}
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_RECORDS", 6)
    assert mcp_registry.compare_registry_reports(report, report)["unchanged_count"] == 2
    monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_RECORDS", 5)
    with pytest.raises(ValueError, match="exceeds 5 records"):
        mcp_registry.compare_registry_reports(report, report)


@pytest.mark.parametrize(
    "field,value",
    [
        ("registryBaseUrl", "https://other.example"),
        ("runtimeArguments", [{"value": "--mount=/host"}]),
    ],
)
def test_comparison_surfaces_unmodeled_same_version_changes(field: str, value: object) -> None:
    from copy import deepcopy

    server = pinned_server(version="1", packages=[pinned_package()])
    edited = deepcopy(server)
    edited["packages"][0][field] = value
    previous = {
        "mcp_registry": True,
        "snapshots": [normalize_payload(one_server(server), source="fixture")[0].to_dict()],
    }
    current = {
        "mcp_registry": True,
        "snapshots": [normalize_payload(one_server(edited), source="fixture")[0].to_dict()],
    }
    result = mcp_registry.compare_registry_reports(previous, current)
    assert result["changed"] == []
    assert result["unmodeled_changes"] == [{"name": "safe/example", "version": server["version"]}]
    assert result["unchanged_count"] == 0


@contextmanager
def _loopback_registry(
    respond: Callable[[http.server.BaseHTTPRequestHandler, int], None],
) -> Iterator[tuple[str, list[int]]]:
    requests = [0]

    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return None

        def do_GET(self) -> None:
            requests[0] += 1
            try:
                respond(self, requests[0])
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v0.1/servers", requests
    finally:
        server.shutdown()
        server.server_close()


def _send_json_page(
    handler: http.server.BaseHTTPRequestHandler,
    payload: dict[str, Any],
    *,
    send_content_length: bool = True,
) -> bytes:
    raw = json.dumps(payload).encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    if send_content_length:
        handler.send_header("Content-Length", str(len(raw)))
    else:
        handler.send_header("Connection", "close")
    handler.end_headers()
    handler.wfile.write(raw)
    return raw


def test_paginated_registry_streams_normal_multipage_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pages = [
        {
            "servers": [{"server": pinned_server(name="page/one")}],
            "metadata": {"nextCursor": "cursor-2"},
        },
        {
            "servers": [{"server": pinned_server(name="page/two")}],
            "metadata": {"nextCursor": "cursor-3"},
        },
        {
            "servers": [{"server": pinned_server(name="page/three")}],
            "metadata": {"count": 3},
        },
    ]

    def respond(handler: http.server.BaseHTTPRequestHandler, idx: int) -> None:
        _send_json_page(handler, pages[idx - 1])

    with _loopback_registry(respond) as (url, requests):
        monkeypatch.setattr(mcp_registry, "REGISTRY_URL", url)
        report = scan_registry(url)

    assert requests == [3]
    assert report["server_count"] == 3
    assert [server["snapshot"]["name"] for server in report["servers"]] == [
        "page/one",
        "page/two",
        "page/three",
    ]


def test_paginated_registry_bounds_page_count_before_fetching_extra_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def respond(handler: http.server.BaseHTTPRequestHandler, idx: int) -> None:
        meta = {"nextCursor": f"cursor-{idx}"} if idx < 5 else {}
        _send_json_page(
            handler,
            {"servers": [{"server": {"name": f"page/{idx}"}}], "metadata": meta},
        )

    with _loopback_registry(respond) as (url, requests):
        monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_PAGES", 2)
        with pytest.raises(ValueError, match="exceeds 2 pages"):
            mcp_registry._load_paginated_registry(url)
    assert requests == [2]

    def two_exact_pages(handler: http.server.BaseHTTPRequestHandler, idx: int) -> None:
        meta = {"nextCursor": "cursor-2"} if idx == 1 else {}
        _send_json_page(
            handler,
            {"servers": [{"server": {"name": f"exact/{idx}"}}], "metadata": meta},
        )

    with _loopback_registry(two_exact_pages) as (url, requests):
        monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_PAGES", 2)
        payload = mcp_registry._load_paginated_registry(url)
    assert requests == [2]
    assert [entry["server"]["name"] for entry in payload["servers"]] == ["exact/1", "exact/2"]


def test_paginated_registry_bounds_running_record_count_during_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def respond(handler: http.server.BaseHTTPRequestHandler, idx: int) -> None:
        # Each pinned_server contributes 3 records: 1 server + 1 package + 1 remote.
        meta = {"nextCursor": f"cursor-{idx}"} if idx < 5 else {}
        _send_json_page(
            handler,
            {"servers": [{"server": pinned_server(name=f"srv/{idx}")}], "metadata": meta},
        )

    with _loopback_registry(respond) as (url, requests):
        monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_RECORDS", 5)
        with pytest.raises(ValueError, match="exceeds 5 records"):
            mcp_registry._load_paginated_registry(url)
    assert requests == [2]

    def two_pages(handler: http.server.BaseHTTPRequestHandler, idx: int) -> None:
        meta = {"nextCursor": "cursor-2"} if idx == 1 else {}
        _send_json_page(
            handler,
            {"servers": [{"server": pinned_server(name=f"srv/{idx}")}], "metadata": meta},
        )

    with _loopback_registry(two_pages) as (url, requests):
        monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_RECORDS", 6)
        payload = mcp_registry._load_paginated_registry(url)
    assert requests == [2]
    assert len(payload["servers"]) == 2


def test_paginated_registry_rejects_oversized_content_length_before_reading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    page_one = json.dumps(
        {"servers": [{"server": {"name": "page/one"}}], "metadata": {"nextCursor": "c2"}}
    ).encode("utf-8")
    page_two = json.dumps({"servers": [{"server": {"name": "page/two"}}], "metadata": {}}).encode(
        "utf-8"
    )
    parsed_calls = 0
    original_loads = mcp_registry.json.loads

    def tracking_loads(text: str, *args: Any, **kwargs: Any) -> Any:
        nonlocal parsed_calls
        parsed_calls += 1
        return original_loads(text, *args, **kwargs)

    def respond(handler: http.server.BaseHTTPRequestHandler, idx: int) -> None:
        raw = page_one if idx == 1 else page_two
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        handler.wfile.write(raw)

    with _loopback_registry(respond) as (url, requests):
        monkeypatch.setattr(mcp_registry.json, "loads", tracking_loads)
        monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_BYTES", len(page_one) + len(page_two) - 1)
        with pytest.raises(ValueError, match="exceeds .* bytes"):
            mcp_registry._load_paginated_registry(url)
    assert requests == [2]
    assert parsed_calls == 1


def test_paginated_registry_bounds_cumulative_stream_bytes_without_content_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    page_one = json.dumps(
        {"servers": [{"server": {"name": "page/one"}}], "metadata": {"nextCursor": "c2"}}
    ).encode("utf-8")
    chunks_sent_page_two = 0

    def respond(handler: http.server.BaseHTTPRequestHandler, idx: int) -> None:
        nonlocal chunks_sent_page_two
        if idx == 1:
            _send_json_page(
                handler,
                {"servers": [{"server": {"name": "page/one"}}], "metadata": {"nextCursor": "c2"}},
                send_content_length=False,
            )
            return
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Connection", "close")
        handler.end_headers()
        prefix = b'{"servers": [{"server": {"name": "page/two", "description": "'
        handler.wfile.write(prefix)
        handler.wfile.flush()
        for _ in range(50):
            handler.wfile.write(b"a" * 64)
            handler.wfile.flush()
            chunks_sent_page_two += 1
            time.sleep(0.005)
        handler.wfile.write(b'"}}], "metadata": {}}')

    with _loopback_registry(respond) as (url, requests):
        monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_BYTES", len(page_one) + 128)
        with pytest.raises(ValueError, match="exceeds .* bytes"):
            mcp_registry._load_paginated_registry(url)
    assert requests == [2]
    assert chunks_sent_page_two < 50


def test_paginated_registry_enforces_total_wall_clock_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def respond(handler: http.server.BaseHTTPRequestHandler, idx: int) -> None:
        time.sleep(0.08)
        meta = {"nextCursor": f"cursor-{idx}"} if idx < 5 else {}
        _send_json_page(
            handler,
            {"servers": [{"server": {"name": f"slow/{idx}"}}], "metadata": meta},
        )

    with _loopback_registry(respond) as (url, requests):
        monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_SECONDS", 0.15)
        with pytest.raises(ValueError, match="time budget"):
            mcp_registry._load_paginated_registry(url)
    assert requests[0] < 5


def test_paginated_registry_enforces_wall_clock_budget_during_slow_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chunks_sent = 0

    def respond(handler: http.server.BaseHTTPRequestHandler, idx: int) -> None:
        nonlocal chunks_sent
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.wfile.write(b'{"servers": [{"server": {"name": "slow/stream", "description": "')
        handler.wfile.flush()
        for _ in range(20):
            time.sleep(0.04)
            handler.wfile.write(b"x")
            handler.wfile.flush()
            chunks_sent += 1
        handler.wfile.write(b'"}}], "metadata": {}}')

    with _loopback_registry(respond) as (url, _requests):
        monkeypatch.setattr(mcp_registry, "MAX_REGISTRY_SECONDS", 0.15)
        with pytest.raises(ValueError, match="time budget"):
            mcp_registry._load_paginated_registry(url)
    assert chunks_sent < 20
