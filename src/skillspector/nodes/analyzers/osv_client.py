# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""OSV.dev API and local snapshot lookups (SC4).

Queries the OSV.dev batch API to check whether dependencies have known
vulnerabilities.  Falls back to a small static list when the API is
unreachable (network error, timeout, air-gapped environment).

See https://google.github.io/osv.dev/post-v1-querybatch/ for API docs.
"""

from __future__ import annotations

import json
import os
import re
import time
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from skillspector.inspection_ledger import LedgerReason
from skillspector.logging_config import get_logger

from .osv_local_db import (
    SNAPSHOT_ERRORS,
    SnapshotIndex,
    SnapshotLimitation,
    SnapshotLimitError,
    SnapshotMetadata,
    matches_version,
    open_snapshot,
    validate_version,
)

logger = get_logger(__name__)

_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
_REQUEST_TIMEOUT: float = 30.0
if (env_val := os.environ.get("SKILLSPECTOR_OSV_TIMEOUT")) is not None:
    try:
        _REQUEST_TIMEOUT = float(env_val)
    except ValueError:
        logger.warning(
            "SKILLSPECTOR_OSV_TIMEOUT=%r is not numeric, using default %.1fs",
            env_val,
            _REQUEST_TIMEOUT,
        )

# All OSV limits are aggregate for one ``OsvQueryBudget``.  The supply-chain
# node creates one budget and shares it across every dependency manifest, so a
# bundle containing many manifests cannot multiply any of these ceilings.
MAX_OSV_PACKAGES = 256
MAX_OSV_QUERY_BATCHES = 4
MAX_OSV_QUERIES_PER_BATCH = 64
MAX_OSV_DETAIL_REQUESTS = 64
MAX_OSV_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_OSV_RESULTS = 256
# Per-package advisories retained for one locked version. Widely used packages
# can carry more than a dozen advisories for one release, and truncating them
# makes the manifest partial; the aggregate detail and result budgets above
# still apply.
MAX_OSV_VULNS_PER_PACKAGE = 64
MAX_OSV_LIMITATIONS = 16
MAX_OSV_CACHE_ENTRIES = 4_096
MAX_OSV_PACKAGE_NAME_CHARS = 256
MAX_OSV_PACKAGE_VERSION_CHARS = 128
MAX_OSV_ID_CHARS = 256
MAX_OSV_SUMMARY_CHARS = 512
MAX_OSV_ALIASES = 16

# Tracks whether the last query_batch() API call succeeded.
# Used by the supply-chain analyzer to surface fallback warnings.
_last_query_ok: bool = True

# Ecosystem identifiers expected by OSV.dev (case-sensitive).
ECOSYSTEM_PYPI = "PyPI"
ECOSYSTEM_NPM = "npm"


@dataclass(frozen=True)
class VulnResult:
    """A single vulnerability found for a package."""

    vuln_id: str
    summary: str
    severity: str
    aliases: tuple[str, ...]


@dataclass(frozen=True)
class OsvQueryLimitation:
    """Content-free metadata describing an intentionally incomplete lookup."""

    reason: LedgerReason
    observed_records: int | None = None
    limit_records: int | None = None
    observed_bytes: int | None = None
    limit_bytes: int | None = None
    observed_characters: int | None = None
    limit_characters: int | None = None
    observed_seconds: float | None = None
    limit_seconds: float | None = None
    error_class: str | None = None


class QueryBatchResults(list[list[VulnResult]]):
    """Bounded list result carrying non-fatal lookup limitations."""

    def __init__(
        self,
        values: list[list[VulnResult]],
        *,
        limitations: tuple[OsvQueryLimitation, ...] = (),
        local_checked: frozenset[int] | None = None,
    ) -> None:
        super().__init__(values)
        self.limitations = limitations
        self.local_checked = local_checked


@dataclass
class OsvQueryBudget:
    """Aggregate request, response, result, and deadline budget for OSV."""

    started_at: float
    deadline: float
    limit_seconds: float
    max_packages: int
    max_batches: int
    max_queries_per_batch: int
    max_detail_requests: int
    max_response_bytes: int
    max_results: int
    packages_seen: int = 0
    batches_sent: int = 0
    detail_requests: int = 0
    response_bytes: int = 0
    results_retained: int = 0
    limitations: list[OsvQueryLimitation] | None = None
    limitation_generation: int = 0
    last_limitation: OsvQueryLimitation | None = None
    # Call-scoped reachability for this budget's own query_batch() calls, so
    # concurrent scans (same process, different budgets) can't overwrite each
    # other's reachability outcome. See was_osv_reachable().
    query_ok: bool | None = None
    local_db_path: str | None = field(default_factory=lambda: os.getenv("SKILLSPECTOR_OSV_DB_PATH"))
    # Scan-local prefetch results: (name, version, ecosystem) key -> (results,
    # limitations recorded while the prefetch looked that coordinate up). A
    # partial result is never cached, so this is the only copy the later
    # per-file lookup can read. See prefetch().
    prefetched: dict[
        tuple[str, str | None, str],
        tuple[list[VulnResult], tuple[OsvQueryLimitation, ...]],
    ] = field(default_factory=dict)
    _snapshots: dict[str, SnapshotIndex | OsvQueryLimitation] = field(default_factory=dict)
    _stack: ExitStack = field(default_factory=ExitStack)

    def close(self) -> None:
        self._stack.close()
        self._snapshots.clear()

    def snapshot_metadata(self) -> list[SnapshotMetadata]:
        return [
            snapshot.metadata
            for snapshot in self._snapshots.values()
            if isinstance(snapshot, SnapshotIndex)
        ]

    def get_snapshot(self, ecosystem: str) -> SnapshotIndex | OsvQueryLimitation:
        if not self.local_db_path:
            return OsvQueryLimitation(
                LedgerReason.OPAQUE_CONTENT, error_class="InvalidOsvDatabasePath"
            )
        if ecosystem not in (ECOSYSTEM_PYPI, ECOSYSTEM_NPM):
            return OsvQueryLimitation(
                LedgerReason.OPAQUE_CONTENT, error_class="UnsupportedOsvEcosystem"
            )
        if ecosystem not in self._snapshots:
            try:
                with ExitStack() as opened:
                    index = open_snapshot(Path(self.local_db_path), ecosystem, opened)
                    index.build(self.remaining_seconds)
                    self._stack.enter_context(opened.pop_all())
                self._snapshots[ecosystem] = index
            except SnapshotLimitError as exc:
                self._snapshots[ecosystem] = _snapshot_limitation(exc.limitation)
            except SNAPSHOT_ERRORS as exc:
                self._snapshots[ecosystem] = OsvQueryLimitation(
                    LedgerReason.ANALYZER_RUNTIME_ERROR, error_class=type(exc).__name__
                )
        return self._snapshots[ecosystem]

    @classmethod
    def create(cls, timeout_seconds: float | None = None) -> OsvQueryBudget:
        """Create a budget capped by both OSV and the shared workflow deadline."""
        started_at = time.monotonic()
        requested = max(0.0, _REQUEST_TIMEOUT)
        if timeout_seconds is not None:
            requested = min(requested, max(0.0, timeout_seconds))
        return cls(
            started_at=started_at,
            deadline=started_at + requested,
            limit_seconds=requested,
            max_packages=max(0, MAX_OSV_PACKAGES),
            max_batches=max(0, MAX_OSV_QUERY_BATCHES),
            max_queries_per_batch=max(1, MAX_OSV_QUERIES_PER_BATCH),
            max_detail_requests=max(0, MAX_OSV_DETAIL_REQUESTS),
            max_response_bytes=max(0, MAX_OSV_RESPONSE_BYTES),
            max_results=max(0, MAX_OSV_RESULTS),
            limitations=[],
        )

    def remaining_seconds(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def note(self, limitation: OsvQueryLimitation) -> None:
        """Record bounded, deduplicated limitation metadata."""
        self.limitation_generation += 1
        self.last_limitation = limitation
        if self.limitations is None:
            self.limitations = []
        if limitation in self.limitations:
            return
        if len(self.limitations) < max(1, MAX_OSV_LIMITATIONS):
            self.limitations.append(limitation)
            return
        self.limitations[-1] = OsvQueryLimitation(
            reason=LedgerReason.OUTPUT_LIMIT,
            observed_records=len(self.limitations) + 1,
            limit_records=max(1, MAX_OSV_LIMITATIONS),
        )

    def note_runtime_limit(self) -> None:
        self.note(
            OsvQueryLimitation(
                reason=LedgerReason.RUNTIME_LIMIT,
                observed_seconds=max(0.0, time.monotonic() - self.started_at),
                limit_seconds=self.limit_seconds,
            )
        )


def _limitations_since(
    budget: OsvQueryBudget,
    *,
    start_index: int,
    start_generation: int,
) -> tuple[OsvQueryLimitation, ...]:
    """Return at least one limitation when this call recorded an omitted work item."""
    retained = tuple((budget.limitations or [])[start_index:])
    if retained or budget.limitation_generation == start_generation:
        return retained
    return (budget.last_limitation,) if budget.last_limitation is not None else ()


# ---------------------------------------------------------------------------
# In-memory cache: (name, version, ecosystem) -> list[VulnResult]
# ---------------------------------------------------------------------------
_cache: dict[tuple[str, str | None, str], tuple[float, list[VulnResult]]] = {}
_CACHE_TTL_SECS = 3600.0  # 1 hour


def _cache_key(name: str, version: str | None, ecosystem: str) -> tuple[str, str | None, str]:
    return (name.lower().replace("_", "-"), version, ecosystem)


def _get_cached(key: tuple[str, str | None, str]) -> list[VulnResult] | None:
    entry = _cache.get(key)
    if entry is None:
        return None
    ts, results = entry
    if (time.monotonic() - ts) > _CACHE_TTL_SECS:
        del _cache[key]
        return None
    return list(results[:MAX_OSV_VULNS_PER_PACKAGE])


def _put_cache(key: tuple[str, str | None, str], results: list[VulnResult]) -> None:
    # The cache is process-global, so keep both its keys and values bounded.
    if key not in _cache and len(_cache) >= max(1, MAX_OSV_CACHE_ENTRIES):
        del _cache[next(iter(_cache))]
    _cache[key] = (time.monotonic(), list(results[:MAX_OSV_VULNS_PER_PACKAGE]))


def clear_cache() -> None:
    """Clear the in-memory vulnerability cache."""
    _cache.clear()


# ---------------------------------------------------------------------------
# OSV API helpers
# ---------------------------------------------------------------------------


def _build_query(name: str, version: str | None, ecosystem: str) -> dict:
    q: dict = {"package": {"name": name, "ecosystem": ecosystem}}
    if version:
        q["version"] = version
    return q


_CVSS_VECTOR_RE = re.compile(r"CVSS:[34][.\d]*/(.+)")

# Worst-case metric values used to estimate severity from a CVSS vector.
# Not a full CVSS calculator — intentionally coarse for triage purposes.
_CVSS_HIGH_METRICS = {
    # v3 base metrics
    "AV:N",
    "AC:L",
    "PR:N",
    "UI:N",
    "S:C",
    "C:H",
    "I:H",
    "A:H",
    # v4 additions (vulnerable & subsequent system impact)
    "AT:N",
    "VC:H",
    "VI:H",
    "VA:H",
    "SC:H",
    "SI:H",
    "SA:H",
}


def _estimate_cvss_severity(vector: str) -> str | None:
    """Estimate severity from a CVSS v3 or v4 vector string.

    Counts how many base metrics are at their most-severe value.
    This avoids adding a CVSS library dependency while giving a reasonable
    approximation for triage purposes.
    """
    m = _CVSS_VECTOR_RE.match(vector)
    if not m:
        return None
    metrics = m.group(1).split("/")
    high_count = sum(1 for metric in metrics if metric in _CVSS_HIGH_METRICS)
    total = len(metrics)
    if total == 0:
        return None
    ratio = high_count / total
    if ratio >= 0.75:
        return "CRITICAL"
    if ratio >= 0.5:
        return "HIGH"
    if ratio >= 0.25:
        return "MEDIUM"
    return "LOW"


# GHSA's four severity levels are LOW/MODERATE/HIGH/CRITICAL (GitHub's own
# term is "moderate", not "medium" — see the Advisory Database UI and the
# `severity` enum in https://docs.github.com/en/rest/security-advisories).
# Every downstream table in static_patterns_supply_chain.py (_SEVERITY_ORDER,
# _osv_severity_to_app, _SEVERITY_CONFIDENCE) only recognises the app's own
# LOW/MEDIUM/HIGH/CRITICAL vocabulary, so an un-normalized "MODERATE" silently
# fell through every one of them to the LOW default.
_EXTERNAL_SEVERITY_ALIASES = {"MODERATE": "MEDIUM"}


def _severity_from_vuln(vuln: dict) -> str:
    """Extract the highest severity string from an OSV vulnerability object.

    Priority order:
    1. database_specific.severity — GHSA sets this reliably (e.g. "HIGH").
    2. affected[].ecosystem_specific.severity — set by some ecosystems.
    3. severity[].score CVSS vector — parsed to estimate severity band.
    4. Default to "HIGH" when no severity info is available.
    """
    db_specific = vuln.get("database_specific", {})
    ghsa_severity = db_specific.get("severity", "") if isinstance(db_specific, dict) else ""
    if isinstance(ghsa_severity, str) and ghsa_severity:
        normalized = ghsa_severity[:32].upper()
        return _EXTERNAL_SEVERITY_ALIASES.get(normalized, normalized)
    raw_affected = vuln.get("affected", [])
    for affected in raw_affected if isinstance(raw_affected, list) else []:
        if not isinstance(affected, dict):
            continue
        eco_specific = affected.get("ecosystem_specific", {})
        sev = eco_specific.get("severity", "") if isinstance(eco_specific, dict) else ""
        if isinstance(sev, str) and sev:
            normalized = sev[:32].upper()
            return _EXTERNAL_SEVERITY_ALIASES.get(normalized, normalized)
    raw_severity = vuln.get("severity", [])
    for severity_entry in raw_severity if isinstance(raw_severity, list) else []:
        if not isinstance(severity_entry, dict):
            continue
        score_str = severity_entry.get("score", "")
        if isinstance(score_str, str) and score_str:
            estimated = _estimate_cvss_severity(score_str[:1_024])
            if estimated:
                return estimated
    return "HIGH"


def _parse_vuln(vuln: dict) -> VulnResult:
    raw_aliases = vuln.get("aliases", [])
    aliases = (
        tuple(
            alias[:MAX_OSV_ID_CHARS]
            for alias in raw_aliases[:MAX_OSV_ALIASES]
            if isinstance(alias, str)
        )
        if isinstance(raw_aliases, list)
        else ()
    )
    vuln_id = vuln.get("id", "UNKNOWN")
    if not isinstance(vuln_id, str):
        vuln_id = "UNKNOWN"
    summary = vuln.get("summary")
    if not isinstance(summary, str):
        details = vuln.get("details", "")
        summary = details if isinstance(details, str) else ""
    return VulnResult(
        vuln_id=vuln_id[:MAX_OSV_ID_CHARS],
        summary=summary[:MAX_OSV_SUMMARY_CHARS],
        severity=_severity_from_vuln(vuln),
        aliases=aliases,
    )


class _OsvLimitReachedError(RuntimeError):
    """Private control-flow exception for a recorded resource limit."""


def _fallback_vuln(vuln_id: str) -> VulnResult:
    """Retain a vulnerability signal when bounded detail enrichment is omitted."""
    return VulnResult(
        vuln_id=vuln_id[:MAX_OSV_ID_CHARS],
        summary="",
        severity="HIGH",
        aliases=(),
    )


def _request_json_bounded(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    budget: OsvQueryBudget,
    payload: dict[str, object] | None = None,
) -> Any:
    """Read and parse one response without exceeding the shared byte/deadline cap."""
    remaining_seconds = budget.remaining_seconds()
    if remaining_seconds <= 0:
        budget.note_runtime_limit()
        raise _OsvLimitReachedError("runtime")

    remaining_bytes = budget.max_response_bytes - budget.response_bytes
    if remaining_bytes <= 0:
        budget.note(
            OsvQueryLimitation(
                reason=LedgerReason.TOTAL_BYTES_LIMIT,
                observed_bytes=budget.response_bytes + 1,
                limit_bytes=budget.max_response_bytes,
            )
        )
        raise _OsvLimitReachedError("response_bytes")

    # Real httpx responses are streamed, so an oversized provider body is
    # stopped before it is materialized.  The fallback branch keeps support
    # for lightweight response doubles used by downstream callers.
    response_double: object | None = None
    with client.stream(
        method,
        url,
        json=payload,
        timeout=remaining_seconds,
    ) as response:
        if isinstance(response, httpx.Response):
            response.raise_for_status()
            content_length = response.headers.get("content-length")
            if content_length and content_length.isdigit():
                declared = int(content_length)
                if declared > remaining_bytes:
                    budget.note(
                        OsvQueryLimitation(
                            reason=LedgerReason.TOTAL_BYTES_LIMIT,
                            observed_bytes=budget.response_bytes + declared,
                            limit_bytes=budget.max_response_bytes,
                        )
                    )
                    raise _OsvLimitReachedError("response_bytes")
            body = bytearray()
            for chunk in response.iter_bytes():
                if len(body) + len(chunk) > remaining_bytes:
                    budget.note(
                        OsvQueryLimitation(
                            reason=LedgerReason.TOTAL_BYTES_LIMIT,
                            observed_bytes=budget.response_bytes + len(body) + len(chunk),
                            limit_bytes=budget.max_response_bytes,
                        )
                    )
                    raise _OsvLimitReachedError("response_bytes")
                body.extend(chunk)
                if budget.remaining_seconds() <= 0:
                    budget.note_runtime_limit()
                    raise _OsvLimitReachedError("runtime")
            budget.response_bytes += len(body)
            return json.loads(body)
        response_double = response

    # ``MagicMock``-style clients historically supplied ``post``/``get``
    # response doubles rather than a streaming response.  Bound their parsed
    # representation too; production always takes the streaming branch above.
    if response_double is not None:
        if method == "POST":
            fallback_response = client.post(
                url,
                json=payload,
                timeout=remaining_seconds,
            )
        else:
            fallback_response = client.get(url, timeout=remaining_seconds)
        fallback_response.raise_for_status()
        parsed = fallback_response.json()
        encoded = json.dumps(parsed, separators=(",", ":")).encode("utf-8")
        if len(encoded) > remaining_bytes:
            budget.note(
                OsvQueryLimitation(
                    reason=LedgerReason.TOTAL_BYTES_LIMIT,
                    observed_bytes=budget.response_bytes + len(encoded),
                    limit_bytes=budget.max_response_bytes,
                )
            )
            raise _OsvLimitReachedError("response_bytes")
        budget.response_bytes += len(encoded)
        return parsed
    raise ValueError("OSV response was unavailable")


def _fetch_vuln_details(
    vuln_ids: list[str],
    *,
    client: httpx.Client | None = None,
    budget: OsvQueryBudget | None = None,
) -> list[VulnResult]:
    """Fetch vulnerability details under one aggregate request/result budget."""
    active_budget = budget or OsvQueryBudget.create()
    owns_client = client is None
    active_client = client or httpx.Client(timeout=active_budget.remaining_seconds())
    results: list[VulnResult] = []
    try:
        for vuln_id in vuln_ids[:MAX_OSV_VULNS_PER_PACKAGE]:
            if active_budget.results_retained >= active_budget.max_results:
                active_budget.note(
                    OsvQueryLimitation(
                        reason=LedgerReason.OUTPUT_LIMIT,
                        observed_records=active_budget.results_retained + 1,
                        limit_records=active_budget.max_results,
                    )
                )
                break
            if active_budget.detail_requests >= active_budget.max_detail_requests:
                active_budget.note(
                    OsvQueryLimitation(
                        reason=LedgerReason.OUTPUT_LIMIT,
                        observed_records=active_budget.detail_requests + 1,
                        limit_records=active_budget.max_detail_requests,
                    )
                )
                result = _fallback_vuln(vuln_id)
            elif active_budget.remaining_seconds() <= 0:
                active_budget.note_runtime_limit()
                result = _fallback_vuln(vuln_id)
            else:
                active_budget.detail_requests += 1
                try:
                    payload = _request_json_bounded(
                        active_client,
                        "GET",
                        f"{_OSV_VULN_URL}/{quote(vuln_id, safe='')}",
                        budget=active_budget,
                    )
                    result = (
                        _parse_vuln(payload)
                        if isinstance(payload, dict)
                        else _fallback_vuln(vuln_id)
                    )
                except _OsvLimitReachedError:
                    result = _fallback_vuln(vuln_id)
                except httpx.TimeoutException:
                    active_budget.note_runtime_limit()
                    result = _fallback_vuln(vuln_id)
                except (
                    httpx.HTTPError,
                    ValueError,
                    KeyError,
                    TypeError,
                    RecursionError,
                ) as exc:
                    active_budget.note(
                        OsvQueryLimitation(
                            reason=LedgerReason.ANALYZER_RUNTIME_ERROR,
                            error_class=type(exc).__name__,
                        )
                    )
                    result = _fallback_vuln(vuln_id)
            results.append(result)
            active_budget.results_retained += 1
    finally:
        if owns_client:
            active_client.close()
    return results


def _snapshot_limitation(limit: SnapshotLimitation) -> OsvQueryLimitation:
    if limit.reason in (LedgerReason.ARCHIVE_MEMBER_LIMIT, LedgerReason.OUTPUT_LIMIT):
        return OsvQueryLimitation(
            limit.reason, observed_records=limit.observed, limit_records=limit.limit
        )
    return OsvQueryLimitation(limit.reason, observed_bytes=limit.observed, limit_bytes=limit.limit)


def _query_snapshot(
    packages: list[tuple[int, str, str | None]],
    ecosystem: str,
    results: list[list[VulnResult]],
    budget: OsvQueryBudget,
) -> frozenset[int]:
    """Match retained coordinates without consulting HTTP or the remote cache."""
    if budget.remaining_seconds() <= 0:
        budget.note_runtime_limit()
        return frozenset()
    snapshot = budget.get_snapshot(ecosystem)
    if isinstance(snapshot, OsvQueryLimitation):
        budget.note(snapshot)
        budget.query_ok = False
        return frozenset()
    if not _snapshot_unchanged(snapshot, budget):
        return frozenset()
    complete_index = not (
        snapshot.malformed
        or snapshot.ecosystem_mismatch
        or snapshot.limitation
        or snapshot.timed_out
    )
    budget.query_ok = complete_index
    if snapshot.ecosystem_mismatch:
        budget.note(
            OsvQueryLimitation(
                LedgerReason.DEPENDENCY_PARSE_ERROR, error_class="OsvSnapshotEcosystemMismatch"
            )
        )
    if snapshot.malformed:
        budget.note(
            OsvQueryLimitation(LedgerReason.DEPENDENCY_PARSE_ERROR, error_class="InvalidOsvRecord")
        )
    if snapshot.limitation is not None:
        budget.note(_snapshot_limitation(snapshot.limitation))
    if snapshot.timed_out:
        budget.note_runtime_limit()
        return frozenset()

    checked = set()
    for index, name, version in packages:
        if budget.remaining_seconds() <= 0:
            budget.note_runtime_limit()
            break
        complete = complete_index and version is not None
        if version is None:
            budget.note(
                OsvQueryLimitation(
                    LedgerReason.OPAQUE_CONTENT, error_class="UnresolvedOsvPackageVersion"
                )
            )
        else:
            try:
                validate_version(version, ecosystem)
            except ValueError:
                budget.note(
                    OsvQueryLimitation(
                        LedgerReason.OPAQUE_CONTENT, error_class="UnsupportedOsvPackageVersion"
                    )
                )
                continue
        try:
            seen_ids: set[str] = set()
            for record, entries in snapshot.records(name):
                if budget.remaining_seconds() <= 0:
                    budget.note_runtime_limit()
                    complete = False
                    break
                if version is not None:
                    matched, supported = matches_version(entries, version, ecosystem)
                    if not supported:
                        budget.note(
                            OsvQueryLimitation(
                                LedgerReason.OPAQUE_CONTENT, error_class="UnsupportedOsvRecord"
                            )
                        )
                        complete = False
                    if not matched:
                        continue
                if record["id"] in seen_ids:
                    continue
                count, limit = (
                    (len(results[index]), MAX_OSV_VULNS_PER_PACKAGE)
                    if len(results[index]) >= MAX_OSV_VULNS_PER_PACKAGE
                    else (budget.results_retained, budget.max_results)
                )
                if count >= limit:
                    budget.note(
                        OsvQueryLimitation(
                            LedgerReason.OUTPUT_LIMIT,
                            observed_records=count + 1,
                            limit_records=limit,
                        )
                    )
                    complete = False
                    break
                seen_ids.add(record["id"])
                results[index].append(_parse_vuln(record))
                budget.results_retained += 1
        except SnapshotLimitError as exc:
            budget.note(_snapshot_limitation(exc.limitation))
            complete = False
        except SNAPSHOT_ERRORS as exc:
            budget.note(
                OsvQueryLimitation(
                    LedgerReason.DEPENDENCY_PARSE_ERROR, error_class=type(exc).__name__
                )
            )
            complete = False
        if complete and budget.remaining_seconds() > 0:
            checked.add(index)
        elif budget.remaining_seconds() <= 0:
            budget.note_runtime_limit()
            break
    if _snapshot_unchanged(snapshot, budget):
        return frozenset(checked)
    budget.results_retained -= sum(map(len, results))
    for matches in results:
        matches.clear()
    return frozenset()


def _snapshot_unchanged(snapshot: SnapshotIndex, budget: OsvQueryBudget) -> bool:
    try:
        if snapshot.unchanged():
            return True
        error = "OsvSnapshotChanged"
    except OSError as exc:
        error = type(exc).__name__
    budget.note(OsvQueryLimitation(LedgerReason.ANALYZER_RUNTIME_ERROR, error_class=error))
    budget.query_ok = False
    return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def query_batch(
    packages: list[tuple[str, str | None]],
    ecosystem: str,
    *,
    timeout_seconds: float | None = None,
    budget: OsvQueryBudget | None = None,
) -> QueryBatchResults:
    """Query the configured OSV source for vulnerabilities across a batch of packages.

    Args:
        packages: List of (name, version_or_None) tuples.
        ecosystem: ``"PyPI"`` or ``"npm"``.

    Returns:
        A bounded list parallel to the retained prefix of *packages* where
        each element is a (possibly empty) list of :class:`VulnResult`.
        ``result.limitations`` describes omitted work. For local lookups,
        ``result.local_checked`` identifies which input indices were fully
        checked, including coordinates with no matching advisories.

    A scan-owned budget should be closed after its last lookup. If a lookup
    fails, the caller can use static fallback for uncovered packages.
    """
    owned = budget is None
    active_budget = budget or OsvQueryBudget.create(timeout_seconds)
    try:
        return _query_packages(
            [(name, version, ecosystem) for name, version in packages],
            active_budget,
        )
    finally:
        if owned:
            active_budget.close()


def prefetch(
    packages: list[tuple[str, str | None, str]],
    *,
    budget: OsvQueryBudget,
) -> None:
    """Look up (name, version, ecosystem) packages in shared batches for later calls.

    One scan calls :func:`query_batch` once per dependency file and ecosystem,
    and a batch is never shared across calls. Prefetching every file's packages
    first packs them into mixed-ecosystem batches. Each looked-up coordinate is
    held in ``budget.prefetched`` with the limitations recorded for it, so a
    later call reads the same results, partial ones included, and reports the
    same limitations without a second request. Package accounting
    (``max_packages``) stays with those later calls; the prefetch itself is
    bounded by the same budget. Local snapshot lookups need no prefetch.
    """
    if budget.local_db_path is not None:
        return
    unique: dict[tuple[str, str | None, str], tuple[str, str | None, str]] = {}
    for name, version, ecosystem in packages:
        if isinstance(name, str) and (version is None or isinstance(version, str)):
            unique.setdefault(_cache_key(name, version, ecosystem), (name, version, ecosystem))
    packages_seen = budget.packages_seen
    try:
        _query_packages(list(unique.values()), budget, prefetching=True)
    finally:
        budget.packages_seen = packages_seen


def _query_packages(
    packages: list[tuple[str, str | None, str]],
    active_budget: OsvQueryBudget,
    *,
    prefetching: bool = False,
) -> QueryBatchResults:
    """Run the bounded OSV batch lookup for (name, version, ecosystem) packages."""
    global _last_query_ok

    limitations_start = len(active_budget.limitations or [])
    limitations_generation = active_budget.limitation_generation
    # Limitations a prefetch recorded for coordinates this call reads back.
    replayed: list[OsvQueryLimitation] = []

    def call_limitations() -> tuple[OsvQueryLimitation, ...]:
        own = _limitations_since(
            active_budget,
            start_index=limitations_start,
            start_generation=limitations_generation,
        )
        return tuple(dict.fromkeys((*replayed, *own)))

    if not packages:
        return QueryBatchResults([])

    remaining_packages = max(0, active_budget.max_packages - active_budget.packages_seen)
    retained_packages = packages[:remaining_packages]
    if len(packages) > remaining_packages:
        active_budget.note(
            OsvQueryLimitation(
                reason=LedgerReason.OUTPUT_LIMIT,
                observed_records=active_budget.packages_seen + len(packages),
                limit_records=active_budget.max_packages,
            )
        )
    active_budget.packages_seen += len(retained_packages)
    all_results: list[list[VulnResult]] = [[] for _ in retained_packages]
    if not retained_packages:
        return QueryBatchResults(
            all_results,
            local_checked=frozenset() if active_budget.local_db_path is not None else None,
            limitations=call_limitations(),
        )

    uncached_indices: list[int] = []
    uncached_queries: list[dict] = []
    local_packages: list[tuple[int, str, str | None]] = []

    for i, (name, version, ecosystem) in enumerate(retained_packages):
        if not isinstance(name, str) or (version is not None and not isinstance(version, str)):
            active_budget.note(
                OsvQueryLimitation(
                    reason=LedgerReason.OPAQUE_CONTENT,
                    error_class="InvalidPackageCoordinate",
                )
            )
            continue
        if len(name) > MAX_OSV_PACKAGE_NAME_CHARS:
            active_budget.note(
                OsvQueryLimitation(
                    reason=LedgerReason.SIZE_LIMIT,
                    observed_characters=len(name),
                    limit_characters=MAX_OSV_PACKAGE_NAME_CHARS,
                )
            )
            continue
        if version is not None and len(version) > MAX_OSV_PACKAGE_VERSION_CHARS:
            active_budget.note(
                OsvQueryLimitation(
                    reason=LedgerReason.SIZE_LIMIT,
                    observed_characters=len(version),
                    limit_characters=MAX_OSV_PACKAGE_VERSION_CHARS,
                )
            )
            continue
        if active_budget.local_db_path is not None:
            local_packages.append((i, name, version or None))
            continue
        key = _cache_key(name, version, ecosystem)
        held = active_budget.prefetched.get(key)
        if held is not None:
            all_results[i] = list(held[0])
            replayed.extend(held[1])
            continue
        cached = _get_cached(key)
        if cached is not None:
            all_results[i] = cached
            if prefetching:
                # A cache hit is a finished lookup: hold it like a fetched one, so
                # a later deadline in this prefetch cannot drop its manifest.
                active_budget.prefetched[key] = (list(cached), ())
        else:
            uncached_indices.append(i)
            uncached_queries.append(_build_query(name, version, ecosystem))

    if active_budget.local_db_path is not None:
        checked = (
            _query_snapshot(local_packages, ecosystem, all_results, active_budget)
            if local_packages
            else frozenset()
        )
        return QueryBatchResults(
            all_results,
            limitations=call_limitations(),
            local_checked=checked,
        )

    if not uncached_queries:
        return QueryBatchResults(
            all_results,
            limitations=call_limitations(),
        )

    successful_batches = 0
    # This call's own outcome. Never derived from _last_query_ok, which other
    # scans in the same process can overwrite at any time.
    query_ok = False
    try:
        with httpx.Client(timeout=max(0.001, active_budget.remaining_seconds())) as client:
            for start in range(0, len(uncached_queries), active_budget.max_queries_per_batch):
                if active_budget.remaining_seconds() <= 0:
                    active_budget.note_runtime_limit()
                    break
                if active_budget.batches_sent >= active_budget.max_batches:
                    active_budget.note(
                        OsvQueryLimitation(
                            reason=LedgerReason.OUTPUT_LIMIT,
                            observed_records=active_budget.batches_sent + 1,
                            limit_records=active_budget.max_batches,
                        )
                    )
                    break
                query_chunk = uncached_queries[start : start + active_budget.max_queries_per_batch]
                index_chunk = uncached_indices[start : start + active_budget.max_queries_per_batch]
                active_budget.batches_sent += 1
                payload = _request_json_bounded(
                    client,
                    "POST",
                    _OSV_BATCH_URL,
                    budget=active_budget,
                    payload={"queries": query_chunk},
                )
                if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
                    raise ValueError("OSV batch response shape is invalid")
                successful_batches += 1
                batch_results = payload["results"]
                if len(batch_results) > len(index_chunk):
                    active_budget.note(
                        OsvQueryLimitation(
                            reason=LedgerReason.OUTPUT_LIMIT,
                            observed_records=len(batch_results),
                            limit_records=len(index_chunk),
                        )
                    )
                if len(batch_results) < len(index_chunk):
                    active_budget.note(
                        OsvQueryLimitation(
                            reason=LedgerReason.ANALYZER_RUNTIME_ERROR,
                            error_class="IncompleteBatchResponse",
                        )
                    )
                for batch_item, idx in zip(
                    batch_results[: len(index_chunk)], index_chunk, strict=False
                ):
                    if not isinstance(batch_item, dict):
                        active_budget.note(
                            OsvQueryLimitation(
                                reason=LedgerReason.ANALYZER_RUNTIME_ERROR,
                                error_class="InvalidBatchResult",
                            )
                        )
                        continue
                    vulns_raw = batch_item.get("vulns", [])
                    if not isinstance(vulns_raw, list):
                        active_budget.note(
                            OsvQueryLimitation(
                                reason=LedgerReason.ANALYZER_RUNTIME_ERROR,
                                error_class="InvalidVulnerabilityList",
                            )
                        )
                        continue
                    name, version, ecosystem = retained_packages[idx]
                    if not vulns_raw:
                        _put_cache(_cache_key(name, version, ecosystem), [])
                        if prefetching:
                            active_budget.prefetched[_cache_key(name, version, ecosystem)] = (
                                [],
                                (),
                            )
                        logger.info(
                            "OSV.dev: no vulnerabilities found for %s==%s (passed)",
                            name,
                            version or "unspecified",
                        )
                        continue
                    package_generation = active_budget.limitation_generation
                    package_start = len(active_budget.limitations or [])
                    if len(vulns_raw) > MAX_OSV_VULNS_PER_PACKAGE:
                        active_budget.note(
                            OsvQueryLimitation(
                                reason=LedgerReason.OUTPUT_LIMIT,
                                observed_records=len(vulns_raw),
                                limit_records=MAX_OSV_VULNS_PER_PACKAGE,
                            )
                        )
                    vuln_ids: list[str] = []
                    for raw_vuln in vulns_raw[:MAX_OSV_VULNS_PER_PACKAGE]:
                        if not isinstance(raw_vuln, dict):
                            active_budget.note(
                                OsvQueryLimitation(
                                    reason=LedgerReason.OPAQUE_CONTENT,
                                    error_class="InvalidVulnerabilityRecord",
                                )
                            )
                            continue
                        vuln_id = raw_vuln.get("id")
                        if not isinstance(vuln_id, str) or not vuln_id:
                            active_budget.note(
                                OsvQueryLimitation(
                                    reason=LedgerReason.OPAQUE_CONTENT,
                                    error_class="InvalidVulnerabilityId",
                                )
                            )
                            continue
                        if len(vuln_id) > MAX_OSV_ID_CHARS:
                            active_budget.note(
                                OsvQueryLimitation(
                                    reason=LedgerReason.SIZE_LIMIT,
                                    observed_characters=len(vuln_id),
                                    limit_characters=MAX_OSV_ID_CHARS,
                                )
                            )
                            continue
                        if vuln_id not in vuln_ids:
                            vuln_ids.append(vuln_id)
                    vuln_details = _fetch_vuln_details(
                        vuln_ids,
                        client=client,
                        budget=active_budget,
                    )
                    all_results[idx] = vuln_details
                    if active_budget.limitation_generation == package_generation:
                        _put_cache(_cache_key(name, version, ecosystem), vuln_details)
                    if prefetching:
                        # Partial results stay uncached; hold them with their
                        # limitations so the per-file call reports both.
                        active_budget.prefetched[_cache_key(name, version, ecosystem)] = (
                            vuln_details,
                            _limitations_since(
                                active_budget,
                                start_index=package_start,
                                start_generation=package_generation,
                            ),
                        )

        query_ok = successful_batches > 0
    except _OsvLimitReachedError:
        # The exact limit is already recorded on the result.  Keep completed
        # prefix results and let static fallback cover the remainder.
        query_ok = successful_batches > 0
    except httpx.TimeoutException:
        logger.warning("OSV.dev API request timed out, falling back to static data")
        active_budget.note_runtime_limit()
        query_ok = False
    except (
        httpx.InvalidURL,
        httpx.HTTPError,
        ValueError,
        KeyError,
        TypeError,
        RecursionError,
    ) as exc:
        logger.warning("OSV.dev API request failed, falling back to static data: %s", exc)
        active_budget.note(
            OsvQueryLimitation(
                reason=LedgerReason.ANALYZER_RUNTIME_ERROR,
                error_class=type(exc).__name__,
            )
        )
        query_ok = False

    active_budget.query_ok = query_ok
    _last_query_ok = query_ok  # legacy fallback only; written, never read here
    return QueryBatchResults(
        all_results,
        limitations=call_limitations(),
    )


def is_available() -> bool:
    """Check the configured snapshot or probe the live OSV.dev API."""
    budget = OsvQueryBudget.create(timeout_seconds=15.0)
    if budget.local_db_path is not None:
        try:
            # A single ecosystem may be provisioned for a Python- or npm-only scan.
            for ecosystem in (ECOSYSTEM_PYPI, ECOSYSTEM_NPM):
                checked = query_batch(
                    [("skillspector-osv-availability-probe", "1.0.0")], ecosystem, budget=budget
                )
                if checked.local_checked:
                    return True
            return False
        finally:
            budget.close()
    try:
        with httpx.Client(timeout=max(0.001, budget.remaining_seconds())) as client:
            payload = _request_json_bounded(
                client,
                "POST",
                _OSV_BATCH_URL,
                budget=budget,
                payload={"queries": [{"package": {"name": "pip", "ecosystem": ECOSYSTEM_PYPI}}]},
            )
            return isinstance(payload, dict) and isinstance(payload.get("results"), list)
    except (
        _OsvLimitReachedError,
        httpx.InvalidURL,
        httpx.HTTPError,
        httpx.TimeoutException,
        ValueError,
        TypeError,
        RecursionError,
    ):
        return False


def was_osv_reachable(budget: OsvQueryBudget | None = None) -> bool:
    """Return True unless the provider lookup for this scan failed.

    With a ``budget`` the answer is call-scoped: it reflects only the
    ``query_batch()`` calls made with that budget, so concurrent scans in one
    process cannot affect each other.  A budget whose calls never reached the
    provider (nothing to look up, everything cached, or a budget limit hit
    first) has no failed lookup, so it reports True.

    Without a budget it falls back to the module-level flag of the most recent
    call, which is shared across scans and therefore only reliable when a
    single scan runs at a time.

    Callers can use this to decide whether to surface a fallback warning
    when query_batch returns empty results.
    """
    if budget is not None:
        return budget.query_ok is not False
    return _last_query_ok
