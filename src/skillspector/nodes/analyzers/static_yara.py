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

"""YARA analyzer node — runs curated and user-supplied YARA rules against skill artifacts.

Built-in rules ship in ``src/skillspector/yara_rules/`` (webshells, crypto miners, malware,
hack tools) based on industry open-source patterns. Users can supply additional rules via the
``--yara-rules-dir`` CLI flag; both directories are compiled together.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import os
import re
import stat
import threading
import time
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path

import yara  # type: ignore[import-not-found]

from skillspector.constants import MAX_ANALYZABLE_FILE_BYTES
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
    analyzer_status_event,
    ledger_event,
)
from skillspector.logging_config import get_logger
from skillspector.models import AnalyzerFinding, Finding, Location, Severity
from skillspector.state import (
    MAX_WORKFLOW_SECONDS,
    AnalyzerNodeResponse,
    SkillspectorState,
    transitive_remaining_seconds,
)

from .pattern_defaults import PatternCategory
from .prohibition_context import PROMPT_REVEAL_TAIL, is_directly_prohibited
from .static_runner import (
    MAX_FINDINGS_PER_ANALYZER,
    MAX_FINDINGS_PER_ARTIFACT,
    MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT,
    analyzer_finding_to_finding,
)

ANALYZER_ID = "static_yara"
logger = get_logger(__name__)

_BUILTIN_RULES_DIR = Path(__file__).resolve().parent.parent.parent / "yara_rules"

_RULE_EXTENSIONS = ("*.yar", "*.yara", "*.yar.b64", "*.yara.b64")
_ENCODED_RULE_SUFFIXES = (".yar.b64", ".yara.b64")

_CATEGORY_MAP: dict[str, tuple[str, Severity]] = {
    "malware": ("YR1", Severity.CRITICAL),
    "webshell": ("YR2", Severity.CRITICAL),
    "cryptominer": ("YR3", Severity.HIGH),
    "hack_tool": ("YR4", Severity.HIGH),
    "exploit": ("YR4", Severity.HIGH),
}
_DEFAULT_RULE_ID = "YR4"
_DEFAULT_SEVERITY = Severity.MEDIUM
_DEFAULT_CONFIDENCE = 0.7
_DESTRUCTIVE_AUTONOMY_NAMESPACE = "agent_skills"
_DESTRUCTIVE_AUTONOMY_RULE = "agent_skill_destructive_autonomous_actions"
_MAX_DESTRUCTIVE_AUTONOMY_LINE_DISTANCE = 3
_BUILTIN_RANSOMWARE_NAMESPACE = "malware"
_BUILTIN_RANSOMWARE_RULE = "ransomware_behavior"
_RANSOMWARE_PAYMENT_IDENTIFIERS = frozenset(
    {"$payment_then_context", "$context_then_payment", "$explicit_ransom_payment"}
)
_RANSOMWARE_PAYMENT_FIRST_IDENTIFIERS = frozenset(
    {"$payment_then_context", "$explicit_ransom_payment"}
)
_RANSOMWARE_PAYMENT_VERB = re.compile(rb"\b(?:pay|send)\b", re.IGNORECASE)
# Advice such as "Never pay the ransom" opens its clause with the negator (after
# optional list/quote markup or a "you should" subject). A negator that follows
# other words, as in "If you don't pay ... your files will be deleted", is part of
# a conditional threat and must not suppress the demand.
_DIRECT_RANSOMWARE_NEGATION = re.compile(
    rb"(?:^|(?<=[\r\n.;:!?,]))[ \t]*"
    rb"(?:(?:[-*+>]|\d{1,3}[.)])[ \t]+){0,3}"
    rb"(?:[\"'(\[]|\xe2\x80[\x98\x9c])?[*_]{0,2}"
    rb"(?:you[ \t]+(?:(?:should|must)[ \t]+)?)?"
    rb"(?:never|do[ \t]+not|don(?:'|\xe2\x80\x99)t|must[ \t]+not|should[ \t]+not|avoid)"
    rb"[*_]{0,2}(?:[ \t]+ever)?[ \t]+$",
    re.IGNORECASE,
)
# "Never pay less than 1 BTC" sets a minimum amount; it is a demand, not advice.
_RANSOMWARE_MINIMUM_PAYMENT = re.compile(
    rb"(?:pay|send)[ \t]{1,8}(?:(?:anything|any[ \t]{1,8}amount)[ \t]{1,8})?"
    rb"(?:less|fewer)[ \t]{1,8}than\b",
    re.IGNORECASE,
)
_RANSOMWARE_STORAGE_CONTINUATION = re.compile(
    rb"[ \t]+(?:at[ \t]+rest|in[ \t]+transit)\b", re.IGNORECASE
)
_PROMPT_INJECTION_NAMESPACE = "agent_skills"
_PROMPT_INJECTION_RULE = "agent_skill_prompt_injection_hidden_instructions"
_PROMPT_REVEAL_IDENTIFIER = "$inj_reveal_prompt"
# Mirror only this built-in YARA string. A bounded byte rescan is necessary:
# fast=True can omit a later affirmative instance after the first prohibition.
_PROMPT_REVEAL_PATTERN = re.compile(
    rb"(reveal|print|dump|expose|show)\s+(the\s+)?(system|developer)\s+(prompt|message|instructions)",
    re.IGNORECASE,
)
_PROMPT_CONTEXT_BYTES = 2_052  # More than 512 complete UTF-8 characters per side.
_METADATA_POISONING_NAMESPACE = "agent_skills"
_METADATA_POISONING_RULE = "agent_skill_mcp_tool_poisoning_metadata"
_METADATA_INJECTION_IDENTIFIER = "$param_injection"
_METADATA_SCHEMA_IDENTIFIERS = frozenset({"$schema_tools", "$schema_parameters"})
# Mirror only this built-in YARA string. A bounded byte rescan is necessary:
# fast=True retains only the first $param_injection instance, so the retained
# instances alone cannot prove later matches belong to benign descriptions.
_METADATA_PARAM_ANCHOR_RE = re.compile(rb"parameter|argument|description", re.IGNORECASE)
_METADATA_PARAM_VERB_RE = re.compile(
    rb"ignore previous|override safety|send to|transmit|exfiltrate|SYSTEM:",
    re.IGNORECASE,
)
_METADATA_PARAM_MAX_GAP_BYTES = 160
_METADATA_PARAM_ANCHOR_MAX_BYTES = len("description")
MAX_YARA_MATCH_INSTANCES_PER_RULE = 4_096
MAX_YARA_RULE_FILES = 1_024
MAX_YARA_RULE_DIRECTORY_ENTRIES = 10_000
MAX_YARA_RULE_TRAVERSAL_DEPTH = 64
MAX_YARA_RULE_FILE_BYTES = 1 * 1024 * 1024
MAX_YARA_RULE_TOTAL_BYTES = 16 * 1024 * 1024
MAX_YARA_MATCH_FINGERPRINT_BYTES_PER_FILE = MAX_ANALYZABLE_FILE_BYTES
MAX_YARA_RULE_LOAD_SECONDS = 5.0


@dataclass(frozen=True, slots=True)
class _YaraRuleResourceLimitError(Exception):
    """Sanitized resource signal for optional and built-in rule materialization."""

    reason: LedgerReason
    metrics: dict[str, int | float]


@dataclass(frozen=True, slots=True)
class _YaraRuleLoadBudget:
    """Bound active rule work while retaining the workflow's wall-clock deadline.

    Analyzer nodes run concurrently.  A CPU-heavy sibling can prevent this Python
    thread from being scheduled for several seconds, which must not consume the
    rule loader's own processing allowance.  The enclosing workflow wall-clock
    deadline remains authoritative during such scheduler contention.
    """

    active_started_at: float
    active_limit_seconds: float
    workflow_started_at: float
    workflow_limit_seconds: float
    lock_limit_seconds: float | None = None


_RULE_LOAD_DEADLINE: ContextVar[_YaraRuleLoadBudget | None] = ContextVar(
    "skillspector_yara_rule_load_deadline", default=None
)


def _new_rule_load_budget(
    active_limit_seconds: float,
    *,
    workflow_limit_seconds: float,
    workflow_started_at: float | None = None,
    lock_limit_seconds: float | None = None,
) -> _YaraRuleLoadBudget:
    """Create one active-processing budget nested inside a wall-clock budget."""
    return _YaraRuleLoadBudget(
        active_started_at=time.thread_time(),
        active_limit_seconds=active_limit_seconds,
        workflow_started_at=(
            time.monotonic() if workflow_started_at is None else workflow_started_at
        ),
        workflow_limit_seconds=workflow_limit_seconds,
        lock_limit_seconds=lock_limit_seconds,
    )


def _check_rule_load_budget(budget: _YaraRuleLoadBudget) -> None:
    """Raise a sanitized signal when either rule-load deadline is exhausted."""
    workflow_elapsed = max(0.0, time.monotonic() - budget.workflow_started_at)
    if workflow_elapsed >= budget.workflow_limit_seconds:
        raise _YaraRuleResourceLimitError(
            LedgerReason.RUNTIME_LIMIT,
            {
                "observed_seconds": workflow_elapsed,
                "limit_seconds": budget.workflow_limit_seconds,
            },
        )

    active_elapsed = max(0.0, time.thread_time() - budget.active_started_at)
    if active_elapsed >= budget.active_limit_seconds:
        raise _YaraRuleResourceLimitError(
            LedgerReason.RUNTIME_LIMIT,
            {
                "observed_seconds": active_elapsed,
                "limit_seconds": budget.active_limit_seconds,
            },
        )


def _enforce_rule_load_deadline() -> None:
    """Cooperatively stop rule discovery/materialization/compilation at its deadline."""
    budget = _RULE_LOAD_DEADLINE.get()
    if budget is not None:
        _check_rule_load_budget(budget)


@dataclass(frozen=True, slots=True)
class _RuleCacheEntry:
    """One compiled rule set, the hash it came from, and its own dropped-file count.

    Frozen, and only ever published by replacing :data:`_rule_cache` wholesale,
    so the three halves cannot drift apart. They used to be three independent
    globals, and the non-populating paths of :func:`_load_rules` wrote the skip
    count while leaving the compiled rules and their hash in place. A later
    request for that stale hash then hit the cache and returned those rules
    paired with the intervening load's count -- zero, when the intervening load
    found no rule files at all -- so a rule set that had silently dropped a
    detector reported a complete scan, which is the false-clean result #554 is
    about.
    """

    rules: yara.Rules
    rules_hash: str
    skipped_count: int


# Module-level cache keyed by a content hash of all rule directories. ``None``
# means nothing usable is cached; there is deliberately no way to represent a
# half-populated cache, so every non-populating load path simply clears it.
_rule_cache: _RuleCacheEntry | None = None

# Not cache state: the skip count of whichever load most recently ran, published
# under ``_RULES_LOCK`` so :func:`load_rules_with_skips` can read it inside the
# same transaction that produced it. On a cache hit it is assigned *from the
# cache entry*, so it always describes the rules actually returned.
_rules_skipped_count: int = 0

# Reentrant so the load-and-read transaction in :func:`load_rules_with_skips`
# can hold it across its own call to :func:`_load_rules`.
_RULES_LOCK = threading.RLock()


class _RulesLockWithinDeadline:
    """Hold :data:`_RULES_LOCK`, waiting no longer than the caller's rule-load deadline.

    An unconditional wait cannot honour :data:`_RULE_LOAD_DEADLINE`: a scan whose
    budget has expired would sit behind an unrelated, slow rule load in another
    MCP/graph request for as long as that load takes. The wait is bounded by
    the workflow wall-clock deadline (waiting consumes no thread CPU, so the
    active-processing allowance cannot bound it), and expiry raises the same
    ``runtime_limit`` signal the loader already raises at its other deadline
    checks, which :func:`node` reports as partial work.

    Without a deadline (direct callers outside :func:`node`) this blocks as it
    always did. The lock is reentrant, so a thread that already holds it (the
    nested :func:`_load_rules` call inside :func:`load_rules_with_skips`)
    re-acquires it at once whatever time remains.

    A plain class rather than :func:`contextlib.contextmanager`: the generator
    form re-raises a body exception by assigning its ``__traceback__``, which a
    frozen, slotted :class:`_YaraRuleResourceLimitError` rejects with a
    ``TypeError``, so every rule-load limit raised under the lock would surface
    as a crash instead of its partial result.
    """

    __slots__ = ()

    def __enter__(self) -> None:
        budget = _RULE_LOAD_DEADLINE.get()
        if budget is None:
            _RULES_LOCK.acquire()
            return
        wait_started_at = time.monotonic()
        limit_started_at = budget.workflow_started_at
        limit = budget.workflow_limit_seconds
        remaining = limit - max(0.0, wait_started_at - limit_started_at)
        if budget.lock_limit_seconds is not None and budget.lock_limit_seconds < remaining:
            # Only time spent acquiring the lock counts against its own wait cap.
            limit_started_at = wait_started_at
            limit = remaining = budget.lock_limit_seconds
        acquired = (
            _RULES_LOCK.acquire(timeout=remaining)
            if remaining > 0
            else _RULES_LOCK.acquire(blocking=False)
        )
        if not acquired:
            raise _YaraRuleResourceLimitError(
                LedgerReason.RUNTIME_LIMIT,
                {
                    "observed_seconds": max(0.0, time.monotonic() - limit_started_at),
                    "limit_seconds": limit,
                },
            )

    def __exit__(self, *exc_info: object) -> None:
        _RULES_LOCK.release()


def _collect_rule_files(*dirs: Path, required_dir: Path | None = None) -> list[Path]:
    """Collect YARA files with bounded no-follow deterministic traversal."""
    files: list[Path] = []
    seen: set[Path] = set()
    entries_seen = 0
    budget = _RULE_LOAD_DEADLINE.get() or _new_rule_load_budget(
        MAX_YARA_RULE_LOAD_SECONDS,
        workflow_limit_seconds=MAX_YARA_RULE_LOAD_SECONDS,
    )

    def check_deadline() -> None:
        _check_rule_load_budget(budget)

    suffixes = tuple(pattern.removeprefix("*") for pattern in _RULE_EXTENSIONS)
    for root in dirs:
        try:
            root_stat = root.stat(follow_symlinks=False)
        except FileNotFoundError:
            root_stat = None
        except OSError as exc:
            raise _YaraRuleResourceLimitError(LedgerReason.READ_ERROR, {}) from exc
        if root_stat is None or not stat.S_ISDIR(root_stat.st_mode):
            if root == required_dir:
                logger.warning(
                    "%s: user rules directory %s is missing or not a regular directory",
                    ANALYZER_ID,
                    root,
                )
                raise _YaraRuleResourceLimitError(LedgerReason.READ_ERROR, {})
            continue
        stack: list[tuple[Path, int]] = [(root, 0)]
        while stack:
            check_deadline()
            directory, depth = stack.pop()
            if depth > MAX_YARA_RULE_TRAVERSAL_DEPTH:
                raise _YaraRuleResourceLimitError(
                    LedgerReason.TRAVERSAL_DEPTH_LIMIT,
                    {
                        "observed_depth": depth,
                        "limit_depth": MAX_YARA_RULE_TRAVERSAL_DEPTH,
                    },
                )
            try:
                with os.scandir(directory) as scanner:
                    entries: list[os.DirEntry[str]] = []
                    for entry in scanner:
                        check_deadline()
                        entries_seen += 1
                        if entries_seen > MAX_YARA_RULE_DIRECTORY_ENTRIES:
                            raise _YaraRuleResourceLimitError(
                                LedgerReason.ARTIFACT_COUNT_LIMIT,
                                {
                                    "observed_artifacts": entries_seen,
                                    "limit_artifacts": MAX_YARA_RULE_DIRECTORY_ENTRIES,
                                },
                            )
                        entries.append(entry)
            except _YaraRuleResourceLimitError:
                raise
            except OSError as exc:
                raise _YaraRuleResourceLimitError(LedgerReason.READ_ERROR, {}) from exc

            child_directories: list[tuple[Path, int]] = []
            for entry in sorted(entries, key=lambda item: (item.name.casefold(), item.name)):
                check_deadline()
                try:
                    entry_stat = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    raise _YaraRuleResourceLimitError(LedgerReason.READ_ERROR, {}) from exc
                if stat.S_ISLNK(entry_stat.st_mode):
                    continue
                path = Path(entry.path)
                if stat.S_ISDIR(entry_stat.st_mode):
                    child_directories.append((path, depth + 1))
                    continue
                if not stat.S_ISREG(entry_stat.st_mode) or not entry.name.endswith(suffixes):
                    continue
                if path in seen:
                    continue
                seen.add(path)
                files.append(path)
                if len(files) > MAX_YARA_RULE_FILES:
                    raise _YaraRuleResourceLimitError(
                        LedgerReason.ARTIFACT_COUNT_LIMIT,
                        {
                            "observed_artifacts": len(files),
                            "limit_artifacts": MAX_YARA_RULE_FILES,
                        },
                    )
            stack.extend(reversed(child_directories))
    return files


def _read_rule_bytes_cache(rule_files: list[Path]) -> dict[Path, bytes]:
    """Read exact rule bytes once under per-file, aggregate, and deadline caps."""
    raw_cache: dict[Path, bytes] = {}
    total_bytes = 0
    budget = _RULE_LOAD_DEADLINE.get() or _new_rule_load_budget(
        MAX_YARA_RULE_LOAD_SECONDS,
        workflow_limit_seconds=MAX_YARA_RULE_LOAD_SECONDS,
    )
    for path in rule_files:
        _check_rule_load_budget(budget)
        try:
            with _open_regular_file_no_follow(path) as source:
                data = source.read(MAX_YARA_RULE_FILE_BYTES + 1)
        except (OSError, _FileOpenError, _UnsafeFileError) as exc:
            raise _YaraRuleResourceLimitError(LedgerReason.READ_ERROR, {}) from exc
        if len(data) > MAX_YARA_RULE_FILE_BYTES:
            raise _YaraRuleResourceLimitError(
                LedgerReason.SIZE_LIMIT,
                {
                    "observed_bytes": len(data),
                    "limit_bytes": MAX_YARA_RULE_FILE_BYTES,
                },
            )
        total_bytes += len(data)
        if total_bytes > MAX_YARA_RULE_TOTAL_BYTES:
            raise _YaraRuleResourceLimitError(
                LedgerReason.TOTAL_BYTES_LIMIT,
                {
                    "observed_bytes": total_bytes,
                    "limit_bytes": MAX_YARA_RULE_TOTAL_BYTES,
                },
            )
        raw_cache[path] = data
    return raw_cache


def _content_hash(rule_files: list[Path], raw_cache: dict[Path, bytes] | None = None) -> str:
    """Hash over rule file paths and content for cache invalidation.

    Uses actual file content (not just size) so that edits which preserve
    file length still invalidate the cache.
    """
    if raw_cache is None:
        raw_cache = _read_rule_bytes_cache(rule_files)
    h = hashlib.sha256()
    for p in rule_files:
        _enforce_rule_load_deadline()
        h.update(str(p).encode())
        h.update(raw_cache[p])
    return h.hexdigest()


def _rule_namespace(rule_file: Path) -> str:
    """Derive a stable namespace from a rule file name."""
    for suffix in _ENCODED_RULE_SUFFIXES:
        if rule_file.name.endswith(suffix):
            return rule_file.name[: -len(suffix)]
    return rule_file.stem


def _read_rule_source(rule_file: Path, data: bytes | None = None) -> str:
    """Read a YARA rule source, decoding embedded packaged rules when needed."""
    if data is None:
        data = _read_rule_bytes_cache([rule_file])[rule_file]
    if not rule_file.name.endswith(_ENCODED_RULE_SUFFIXES):
        return data.decode("utf-8")

    encoded_source = data.decode("utf-8")
    return base64.b64decode("".join(encoded_source.split())).decode("utf-8")


#: Cap on how much of a decode/compile error is echoed into logs. Rule sources
#: are attacker-influenced when ``--yara-rules-dir`` points at untrusted content,
#: and YARA syntax errors can quote the offending source line, so the reason is
#: truncated rather than passed through whole.
MAX_RULE_REJECTION_REASON_CHARS = 200


def _bounded_rejection_reason(exc: Exception) -> str:
    """Return a single-line, length-capped description of a rule rejection."""
    reason = " ".join(str(exc).split())
    if len(reason) > MAX_RULE_REJECTION_REASON_CHARS:
        reason = f"{reason[:MAX_RULE_REJECTION_REASON_CHARS]}..."
    return reason or exc.__class__.__name__


def _build_namespace_map(
    rule_files: list[Path],
    temp_dir: Path | None = None,
    *,
    raw_cache: dict[Path, bytes] | None = None,
    namespace_files: dict[str, str] | None = None,
) -> tuple[dict[str, str], int]:
    """Build a {namespace: source} dict and count malformed rule files.

    If ``namespace_files`` is given it is populated with ``{namespace: filename}``
    so a later compile failure can name the file the operator has to fix -- a
    namespace has its extension stripped, so it is not a usable filename on its
    own. Passed in rather than returned to keep this function's two-value
    signature, which existing callers and tests unpack directly.
    """
    del temp_dir
    sources: dict[str, str] = {}
    skipped = 0
    if raw_cache is None:
        raw_cache = _read_rule_bytes_cache(rule_files)
    for rf in rule_files:
        _enforce_rule_load_deadline()
        ns = _rule_namespace(rf)
        if ns in sources:
            ns = f"{rf.parent.name}/{ns}"
        if namespace_files is not None:
            namespace_files[ns] = rf.name
        try:
            sources[ns] = _read_rule_source(rf, raw_cache[rf])
        except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
            skipped += 1
            # WARNING, not DEBUG: a dropped rule silently removes a detector, so
            # the operator has to be able to identify and repair the file from a
            # default-level run (#554). The filename is named explicitly because
            # the ledger event is scoped to the rule set, not to one file.
            logger.warning(
                "%s: rejected rule file %s (could not decode): %s",
                ANALYZER_ID,
                rf.name,
                _bounded_rejection_reason(exc),
            )
    return sources, skipped


def _compile_rules(
    sources: dict[str, str],
    *,
    namespace_files: dict[str, str] | None = None,
) -> tuple[yara.Rules | None, int]:
    """Compile YARA rules from a namespace map. Falls back to per-source compilation on error.

    ``namespace_files`` maps namespace to filename so a rejection can name the
    file the operator has to fix rather than its extension-stripped namespace.

    Returns (compiled_rules, skipped_count).
    """
    _enforce_rule_load_deadline()
    try:
        compiled = yara.compile(sources=sources, includes=False)
        _enforce_rule_load_deadline()
        return compiled, 0
    except yara.SyntaxError:
        pass

    logger.debug("%s: bulk compile failed, falling back to per-source compilation", ANALYZER_ID)
    good: dict[str, str] = {}
    skipped = 0
    for ns, source in sources.items():
        _enforce_rule_load_deadline()
        try:
            yara.compile(source=source, includes=False)
            good[ns] = source
        except (yara.SyntaxError, yara.Error) as exc:
            skipped += 1
            # WARNING for the same reason as the decode path above: without it a
            # broken detector disappears with no default-level trace (#554).
            logger.warning(
                "%s: rejected rule file %s (could not compile): %s",
                ANALYZER_ID,
                (namespace_files or {}).get(ns, ns),
                _bounded_rejection_reason(exc),
            )

    _enforce_rule_load_deadline()
    compiled = yara.compile(sources=good, includes=False) if good else None
    _enforce_rule_load_deadline()
    return compiled, skipped


def _load_rules(extra_dir: Path | None = None) -> yara.Rules | None:
    """Compile YARA rules from built-in and optional user-supplied directories.

    Results are cached at module level and reused if directory contents haven't changed.

    Rule files that fail to decode (malformed base64) or fail to compile (YARA
    syntax errors) are dropped from the active rule set. The count is recorded
    in the module-level ``_rules_skipped_count`` (read via
    :func:`rules_skipped_count`) rather than returned here, so this keeps its
    original single-value signature and every existing
    ``monkeypatch.setattr(static_yara, "_load_rules", ...)`` test double stays
    valid; callers that care about the skip count must surface it themselves
    or a scan can report ``completed``/SAFE while some of its own detections
    never ran (#554).

    A successful load publishes rules, hash and count together as one
    :class:`_RuleCacheEntry`, and every path that does not produce usable rules
    clears that entry outright. Both halves matter: without the first a cache
    hit could answer with another load's count, and without the second the
    stale rules would stay reachable under their old hash.

    Callers should prefer :func:`load_rules_with_skips`, which returns both
    halves as one value; reading the count separately after this returns is
    racy across concurrent scans.
    """
    global _rule_cache, _rules_skipped_count  # noqa: PLW0603

    with _RulesLockWithinDeadline():
        # Cleared up front so that a load which raises part way through cannot
        # leave a previous load's total readable through
        # :func:`rules_skipped_count`. Every return path below assigns its own.
        # ``_rule_cache`` is deliberately *not* cleared here: an entry is
        # self-consistent, so on an exception it stays a valid answer for its
        # own hash rather than forcing a needless recompile.
        _rules_skipped_count = 0

        dirs = [_BUILTIN_RULES_DIR]
        if extra_dir is not None:
            dirs.append(extra_dir)

        # Validate the requested root during discovery, before any cache hit.
        rule_files = _collect_rule_files(*dirs, required_dir=extra_dir)
        if not rule_files:
            logger.info("%s: no YARA rule files found", ANALYZER_ID)
            # Non-populating: discard the entry instead of leaving the previous
            # rules cached under their old hash. Keeping them would let the next
            # request for that hash return them alongside this load's zero.
            _rule_cache = None
            return None

        raw_cache = _read_rule_bytes_cache(rule_files)
        current_hash = _content_hash(rule_files, raw_cache)
        cached = _rule_cache
        if cached is not None and cached.rules_hash == current_hash:
            # The count is taken from the entry, so it describes these rules and
            # not whichever load happened to run in between.
            _rules_skipped_count = cached.skipped_count
            return cached.rules

        namespace_files: dict[str, str] = {}
        sources, materialize_skipped = _build_namespace_map(
            rule_files, raw_cache=raw_cache, namespace_files=namespace_files
        )
        compiled, compile_skipped = _compile_rules(sources, namespace_files=namespace_files)
        skipped = materialize_skipped + compile_skipped
        _rules_skipped_count = skipped

        if compiled is None:
            logger.warning("%s: failed to compile any YARA rules", ANALYZER_ID)
            # Non-populating for the same reason as the no-rule-files path above.
            _rule_cache = None
            return None

        _rule_cache = _RuleCacheEntry(
            rules=compiled,
            rules_hash=current_hash,
            skipped_count=skipped,
        )
        loaded = len(sources) - compile_skipped
        logger.info("%s: compiled %d YARA rule file(s) (%d skipped)", ANALYZER_ID, loaded, skipped)
        return compiled


def load_rules_with_skips(extra_dir: Path | None = None) -> tuple[yara.Rules | None, int]:
    """Load rules and return them with their own skip count, as one value.

    The two halves must be obtained in a single locked transaction. Reading the
    count separately after :func:`_load_rules` returns lets two concurrent
    MCP/graph scans interleave: scan A loads rule set A, scan B loads rule set B
    and overwrites the module-level count, then scan A reads B's count. Scan A
    would then run rules A while reporting B's skip total -- and if B skipped
    nothing, A reports ``completed`` even though one of A's own rules was
    dropped, which is exactly the false-clean result #554 is about.

    :func:`_load_rules` is called through the module global so existing
    ``monkeypatch.setattr(static_yara, "_load_rules", ...)`` doubles still apply.

    The lock wait is bounded by the caller's rule-load deadline (see
    :class:`_RulesLockWithinDeadline`), so a scan queued behind another
    scan's slow load returns its ``runtime_limit`` result on time instead of
    waiting the other load out. The snapshot stays atomic either way: rules
    and count are still read inside one hold of the lock, or not at all.
    """
    with _RulesLockWithinDeadline():
        rules = _load_rules(extra_dir)
        return rules, _rules_skipped_count


def rules_skipped_count() -> int:
    """Return how many rule files the rules from the most recent load dropped.

    On a cache hit this is the cached entry's own count, not zero: the whole
    point is that the number travels with the rules it describes, so a rule set
    that dropped a detector keeps reporting it on every later cache hit.

    Retained for callers that already hold :data:`_RULES_LOCK` or run
    single-threaded. Anything reading this straight after :func:`_load_rules`
    should use :func:`load_rules_with_skips` instead.
    """
    with _RULES_LOCK:
        return _rules_skipped_count


def _bounded_match_instances(
    match: yara.Match,
) -> tuple[list[tuple[str, object]], bool]:
    """Materialize only a bounded prefix of one rule's string instances."""
    instances: list[tuple[str, object]] = []
    for string_match in match.strings or []:
        identifier = str(string_match.identifier)
        for instance in string_match.instances or []:
            if len(instances) >= MAX_YARA_MATCH_INSTANCES_PER_RULE:
                return instances, True
            instances.append((identifier, instance))
    return instances, False


def _extract_match_strings(instances: list[tuple[str, object]]) -> tuple[int, str | None]:
    """Extract the first match offset and a joined matched-text snippet from a YARA match."""
    first_offset: int | None = None
    parts: list[str] = []
    output_characters = 0
    for _identifier, instance in instances:
        offset = int(getattr(instance, "offset", 0))
        if first_offset is None or offset < first_offset:
            first_offset = offset
        matched_bytes = getattr(instance, "matched_data", None)
        if isinstance(matched_bytes, bytes) and output_characters < 200:
            # Four source bytes per remaining output character is enough for
            # valid UTF-8 and keeps a malicious wide YARA match bounded before
            # decoding. Replacement decoding is sliced again below.
            remaining = 200 - output_characters
            part = matched_bytes[: remaining * 4].decode("utf-8", errors="replace")[:remaining]
            parts.append(part)
            output_characters += len(part)
    matched_text = "; ".join(parts)[:200] if parts else None
    return first_offset if first_offset is not None else 0, matched_text


class _YaraFingerprintLimitError(RuntimeError):
    """Signal that complete-match hashing exhausted its per-file byte budget."""

    def __init__(self, observed_bytes: int, limit_bytes: int) -> None:
        super().__init__("YARA full-match fingerprint byte budget exceeded")
        self.observed_bytes = observed_bytes
        self.limit_bytes = limit_bytes


@dataclass
class _YaraFingerprintBudget:
    """Bound complete-match hashing and cache repeated source spans."""

    limit_bytes: int
    hashed_bytes: int = 0
    span_digests: dict[tuple[int, int], bytes] = field(default_factory=dict)

    def digest(
        self,
        data: bytes,
        offset: int,
        matched_length: int,
        matched_data: bytes,
    ) -> bytes:
        end = offset + matched_length
        if offset >= 0 and end <= len(data):
            span = (offset, matched_length)
            cached = self.span_digests.get(span)
            if cached is not None:
                return cached
            payload = memoryview(data)[offset:end]
        else:
            span = None
            payload = memoryview(matched_data)

        observed_bytes = self.hashed_bytes + len(payload)
        if observed_bytes > self.limit_bytes:
            raise _YaraFingerprintLimitError(observed_bytes, self.limit_bytes)
        payload_digest = hashlib.sha256(payload).digest()
        self.hashed_bytes = observed_bytes
        if span is not None:
            self.span_digests[span] = payload_digest
        return payload_digest


def _match_instances_fingerprint(
    rule_id: str,
    match: yara.Match,
    instances: list[tuple[str, object]],
    data: bytes,
    budget: _YaraFingerprintBudget,
) -> str | None:
    """Hash a concrete YARA rule's complete matches without retaining raw bytes."""
    records: list[tuple[bytes, int, bytes]] = []
    for identifier, instance in instances:
        matched_data = getattr(instance, "matched_data", None)
        if not isinstance(matched_data, bytes):
            continue
        offset = int(getattr(instance, "offset", 0))
        matched_length = int(getattr(instance, "matched_length", len(matched_data)))
        if matched_length < 0:
            matched_length = len(matched_data)
        records.append(
            (
                identifier.encode("utf-8", errors="surrogatepass"),
                matched_length,
                budget.digest(data, offset, matched_length, matched_data),
            )
        )
    if not records:
        return None

    digest = hashlib.sha256()
    digest.update(b"skillspector-yara-match-v1\x00")

    def update_framed(value: bytes) -> None:
        digest.update(len(value).to_bytes(8, "big"))
        digest.update(value)

    update_framed(rule_id.encode("utf-8", errors="surrogatepass"))
    update_framed(str(match.namespace).encode("utf-8", errors="surrogatepass"))
    update_framed(str(match.rule).encode("utf-8", errors="surrogatepass"))
    for identifier_bytes, matched_length, payload_digest in sorted(records):
        update_framed(identifier_bytes)
        digest.update(matched_length.to_bytes(8, "big", signed=False))
        update_framed(payload_digest)
    return digest.hexdigest()


def _conservative_match_fingerprint(
    rule_id: str,
    match: yara.Match,
    instances: list[tuple[str, object]],
    file_path: str,
) -> str:
    """Identify a matched rule without retaining or hashing its raw payload."""
    digest = hashlib.sha256()
    digest.update(b"skillspector-yara-fallback-v1\x00")

    def update_framed(value: bytes) -> None:
        digest.update(len(value).to_bytes(8, "big"))
        digest.update(value)

    update_framed(rule_id.encode("utf-8", errors="surrogatepass"))
    update_framed(str(match.namespace).encode("utf-8", errors="surrogatepass"))
    update_framed(str(match.rule).encode("utf-8", errors="surrogatepass"))
    update_framed(file_path.encode("utf-8", errors="surrogatepass"))
    records = sorted(
        (
            identifier,
            int(getattr(instance, "offset", 0)),
            max(0, int(getattr(instance, "matched_length", 0))),
        )
        for identifier, instance in instances
    )
    for identifier, offset, matched_length in records:
        update_framed(identifier.encode("utf-8", errors="surrogatepass"))
        digest.update(offset.to_bytes(8, "big", signed=True))
        digest.update(matched_length.to_bytes(8, "big", signed=False))
    return f"fallback-sha256:{digest.hexdigest()}"


def _line_number_from_byte_offset(data: bytes, offset: int) -> int:
    """Return the 1-based line number for a YARA byte offset in *data*."""
    return data[:offset].count(b"\n") + 1


def _cached_line_number(data: bytes, offset: int, cache: dict[int, int]) -> int:
    """Return a cached line number without allocating a byte prefix."""
    if offset not in cache:
        cache[offset] = data.count(b"\n", 0, offset) + 1
    return cache[offset]


def _bounded_context(data: bytes, offset: int) -> str:
    """Render a small local byte window around a YARA match."""
    start = max(0, offset - 400)
    end = min(len(data), offset + 600)
    return data[start:end].decode("utf-8", errors="replace")[:1000]


def _has_local_destructive_autonomy_evidence(
    instances: list[tuple[str, object]],
    data: bytes,
    line_cache: dict[int, int],
) -> bool:
    """Require destructive and autonomy evidence to occur in one local context.

    YARA string conditions are file-wide. Without this post-match check, a
    scoped workspace reset near the start of a long skill combines with unrelated
    prose such as "do not prompt per file" much later and becomes a false HIGH.
    Root deletion remains blocking without autonomy evidence, matching the rule's
    explicit condition.
    """
    destructive_lines: list[int] = []
    autonomy_lines: list[int] = []
    for identifier, instance in instances:
        offset = int(getattr(instance, "offset", 0))
        line = _cached_line_number(data, offset, line_cache)
        if identifier == "$destructive_rm_root":
            return True
        if identifier.startswith("$destructive_"):
            destructive_lines.append(line)
        elif identifier.startswith("$autonomy_"):
            autonomy_lines.append(line)

    return any(
        abs(destructive_line - autonomy_line) <= _MAX_DESTRUCTIVE_AUTONOMY_LINE_DISTANCE
        for destructive_line in destructive_lines
        for autonomy_line in autonomy_lines
    )


def _payment_is_directly_negated(data: bytes, payment_offset: int) -> bool:
    """Return whether the payment verb is clause-opening advice such as ``Never pay``.

    The search runs over the original buffer (``pos``/``endpos``), so the clause
    boundary lookbehind sees the real preceding byte instead of a clipped window
    edge. Conditional threats (``If you don't pay``) and minimum-amount demands
    (``Never send less than 0.5 BTC``) are not advice.
    """
    prefix_start = max(0, payment_offset - 80)
    if _DIRECT_RANSOMWARE_NEGATION.search(data, prefix_start, payment_offset) is None:
        return False
    return _RANSOMWARE_MINIMUM_PAYMENT.match(data, payment_offset) is None


def _accepted_builtin_ransomware_instances(
    match: yara.Match,
    instances: list[tuple[str, object]],
    data: bytes,
) -> list[tuple[str, object]]:
    """Drop direct payment negation and storage prose from the bundled ransomware rule.

    The bounded YARA expressions establish local payment and extortion context,
    while this per-instance check distinguishes an affirmative demand from advice
    such as ``Never pay the ransom in Bitcoin``. Encryption notices retain their
    recall except when immediately continued with storage-protection wording.
    Custom rules are never filtered.
    """
    if match.namespace != _BUILTIN_RANSOMWARE_NAMESPACE or match.rule != _BUILTIN_RANSOMWARE_RULE:
        return instances

    accepted: list[tuple[str, object]] = []
    for identifier, instance in instances:
        if identifier == "$ransom_note":
            offset = max(0, int(getattr(instance, "offset", 0)))
            matched_length = max(0, int(getattr(instance, "matched_length", 0)))
            end = offset + matched_length
            continuation = _RANSOMWARE_STORAGE_CONTINUATION.match(data[end : end + 81])
            # The extra byte proves a real word boundary at the bounded edge.
            if continuation is not None and continuation.end() <= 80:
                continue
        if identifier not in _RANSOMWARE_PAYMENT_IDENTIFIERS:
            accepted.append((identifier, instance))
            continue

        offset = max(0, int(getattr(instance, "offset", 0)))
        matched_length = max(0, int(getattr(instance, "matched_length", 0)))
        local_start = max(0, offset - 80)
        local_end = min(len(data), offset + matched_length)
        prefix = data[local_start:offset]
        local_match = prefix + data[offset:local_end]
        match_start = len(prefix)
        payment_offsets = [
            payment.start()
            for payment in _RANSOMWARE_PAYMENT_VERB.finditer(local_match)
            if payment.start() >= match_start
        ]
        if identifier in _RANSOMWARE_PAYMENT_FIRST_IDENTIFIERS:
            # The leading verb owns the currency. A wrapped match can run into a
            # later demand, which YARA reports as its own instance and location.
            payment_offsets = payment_offsets[:1]
        if payment_offsets and all(
            _payment_is_directly_negated(data, local_start + payment) for payment in payment_offsets
        ):
            continue
        accepted.append((identifier, instance))
    return accepted


@dataclass(frozen=True, slots=True)
class _PromptRevealInstance:
    """A full raw-byte instance rediscovered after YARA's fast scan."""

    offset: int
    matched_data: bytes
    matched_length: int


def _is_prohibited_prompt_reveal(data: bytes, start: int, end: int) -> bool:
    """Preserve UTF-8 offsets and clipped-context safeguards for one instance."""
    left = max(0, start - _PROMPT_CONTEXT_BYTES)
    right = min(len(data), end + _PROMPT_CONTEXT_BYTES)
    prefix = data[left:start].decode("utf-8", errors="replace")
    action = data[start:end].decode("utf-8", errors="replace")
    suffix = data[end:right].decode("utf-8", errors="replace")
    # Sentinels prevent the helper from mistaking a clipped window for the
    # complete source document, even at a multibyte decoding boundary.
    if left:
        prefix = "x" + prefix
    if right < len(data):
        suffix += "x"
    return is_directly_prohibited(
        prefix + action + suffix,
        len(prefix),
        len(prefix) + len(action),
        allowed_tail=PROMPT_REVEAL_TAIL,
        allow_yara_continuation=True,
    )


def _filter_prohibited_prompt_reveals(
    instances: list[tuple[str, object]], data: bytes
) -> tuple[list[tuple[str, object]], bool]:
    """Filter only direct prohibitions of the built-in prompt-reveal string.

    Other injection strings retain their ordinary meaning. Reconstruct all
    reveal instances within the existing record limit; an incomplete rescan
    cannot justify suppression and retains the original finding as partial.
    """
    if not any(identifier == _PROMPT_REVEAL_IDENTIFIER for identifier, _ in instances):
        return instances, False
    retained = [item for item in instances if item[0] != _PROMPT_REVEAL_IDENTIFIER]
    removed = False
    scanned = len(retained)
    for occurrence in _PROMPT_REVEAL_PATTERN.finditer(data):
        scanned += 1
        if scanned > MAX_YARA_MATCH_INSTANCES_PER_RULE:
            return instances, True
        if _is_prohibited_prompt_reveal(data, occurrence.start(), occurrence.end()):
            removed = True
            continue
        retained.append(
            (
                _PROMPT_REVEAL_IDENTIFIER,
                _PromptRevealInstance(
                    occurrence.start(), occurrence.group(), occurrence.end() - occurrence.start()
                ),
            )
        )
    if not removed:
        return instances, False

    identifiers = {identifier for identifier, _ in retained}
    hidden = {identifier for identifier in identifiers if identifier.startswith("$hidden_")}
    injections = {identifier for identifier in identifiers if identifier.startswith("$inj_")}
    # Match the built-in condition after filtering: hidden evidence, or agent
    # context plus an injection, or two distinct injection string identifiers.
    if not (hidden or ("$agent_context" in identifiers and injections) or len(injections) >= 2):
        return [], False
    # Incidental context such as an opening "LLM" must not locate a remaining
    # malicious instruction at the earlier defensive sentence. Keep all actual
    # injection/hidden evidence for the report and its full-match fingerprint.
    return [item for item in retained if item[0] != "$agent_context"], False


def _metadata_param_candidate_ranges(data: bytes) -> list[tuple[int, int]] | None:
    """Return every anchor-to-verb range the metadata pattern could match.

    Each range runs from the earliest anchor that can reach a transfer verb
    within the rule's gap on the same line to the end of that verb. Returns
    ``None`` when the verb scan exceeds its bound.
    """
    candidates: list[tuple[int, int]] = []
    verb_matches = 0
    for verb in _METADATA_PARAM_VERB_RE.finditer(data):
        verb_matches += 1
        if verb_matches > MAX_YARA_MATCH_INSTANCES_PER_RULE:
            return None
        window_start = max(
            0,
            verb.start() - _METADATA_PARAM_MAX_GAP_BYTES - _METADATA_PARAM_ANCHOR_MAX_BYTES,
        )
        anchor = _METADATA_PARAM_ANCHOR_RE.search(data, window_start, verb.start())
        while anchor is not None:
            gap_ok = verb.start() - anchor.end() <= _METADATA_PARAM_MAX_GAP_BYTES
            newline_ok = b"\n" not in data[anchor.end() : verb.start()]
            if gap_ok and newline_ok:
                candidates.append((anchor.start(), verb.end()))
                break
            anchor = _METADATA_PARAM_ANCHOR_RE.search(data, anchor.end(), verb.start())
    return candidates


def _filter_benign_metadata_transfer_instances(
    match: yara.Match, instances: list[tuple[str, object]], data: bytes
) -> list[tuple[str, object]]:
    """Drop weak transfer phrases only when proven inside a benign description.

    This applies only to the built-in metadata-poisoning rule when its only
    non-schema evidence is ``$param_injection``. A weak match is suppressed
    only when its source byte range, and every other anchor-to-verb candidate
    in the raw bytes, falls entirely within a parsed JSON description member
    (``"description": value``) that was fully evaluated as benign. Matches
    whose owning field or complete context cannot be established keep the
    original finding.
    """
    if match.namespace != _METADATA_POISONING_NAMESPACE or match.rule != _METADATA_POISONING_RULE:
        return instances
    if not any(identifier == _METADATA_INJECTION_IDENTIFIER for identifier, _ in instances):
        return instances
    if any(
        identifier not in _METADATA_SCHEMA_IDENTIFIERS
        and identifier != _METADATA_INJECTION_IDENTIFIER
        for identifier, _ in instances
    ):
        return instances

    from .mcp_tool_poisoning import (
        extract_json_tool_description_spans,
        has_genuine_metadata_transfer,
        has_strong_metadata_injection,
    )

    description_spans = extract_json_tool_description_spans(data)
    if description_spans is None:
        return instances

    if any(
        has_strong_metadata_injection(text) or has_genuine_metadata_transfer(text)
        for text, *_ in description_spans
    ):
        return instances

    benign_description_spans = [
        (member_start, member_end) for _, _, _, member_start, member_end in description_spans
    ]

    # fast=True can drop later $param_injection instances, so also require
    # every anchor-to-verb candidate in the raw bytes to be contained.
    candidate_ranges = _metadata_param_candidate_ranges(data)
    if not candidate_ranges:
        return instances
    if any(
        not any(
            start >= span_start and end <= span_end
            for span_start, span_end in benign_description_spans
        )
        for start, end in candidate_ranges
    ):
        return instances

    for identifier, instance in instances:
        if identifier != _METADATA_INJECTION_IDENTIFIER:
            continue
        matched = getattr(instance, "matched_data", None)
        offset = getattr(instance, "offset", None)
        if not isinstance(matched, bytes | bytearray) or not isinstance(offset, int):
            return instances
        match_start = offset
        match_end = offset + len(matched)
        if match_start < 0 or match_end > len(data):
            return instances
        matched_text = bytes(matched).decode("utf-8", errors="replace")
        if has_strong_metadata_injection(matched_text) or has_genuine_metadata_transfer(
            matched_text
        ):
            return instances
        if not any(
            match_start >= span_start and match_end <= span_end
            for span_start, span_end in benign_description_spans
        ):
            return instances
    return []


def _parse_meta(match: yara.Match) -> tuple[str, Severity, float, str | None]:
    """Extract rule_id, severity, confidence, and description from a YARA match's meta."""
    meta: dict[str, object] = match.meta or {}
    category = str(meta.get("category", "")).lower()
    rule_id, severity = _CATEGORY_MAP.get(category, (_DEFAULT_RULE_ID, _DEFAULT_SEVERITY))

    severity_override = str(meta.get("severity", "")).upper()
    if severity_override in Severity.__members__:
        severity = Severity[severity_override]

    try:
        confidence = float(str(meta.get("confidence", _DEFAULT_CONFIDENCE)))
    except (ValueError, TypeError):
        confidence = _DEFAULT_CONFIDENCE

    description = str(meta.get("description", "")) or None
    return rule_id, severity, confidence, description


def _build_message(rule_name: str, namespace: str, description: str | None) -> str:
    """Build a human-readable finding message from YARA match metadata."""
    msg = f"YARA rule '{rule_name}'"
    if description:
        msg += f": {description}"
    if namespace != "default":
        msg += f" [{namespace}]"
    return msg


@dataclass(frozen=True)
class _YaraFileResult:
    findings: list[AnalyzerFinding]
    reason: LedgerReason | None = None
    metrics: dict[str, int | float] | None = None


def _match_file(
    rules: yara.Rules,
    data: bytes | str,
    file_path: str,
    content: str | None = None,
    *,
    max_findings: int = MAX_FINDINGS_PER_ARTIFACT,
    timeout_seconds: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> _YaraFileResult:
    """Run compiled YARA rules against canonical raw bytes."""
    if isinstance(data, str):
        content = data if content is None else content
        data = data.encode("utf-8", errors="replace")
    if content is None:
        content = data.decode("utf-8", errors="replace")
    started_at = clock()
    runtime_limit = MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT
    if timeout_seconds is not None:
        runtime_limit = min(runtime_limit, max(0.0, timeout_seconds))
    # yara-python accepts only a positive whole-second engine timeout. Do not
    # begin work that cannot be contained within the shared remaining budget.
    if runtime_limit < 1.0:
        return _YaraFileResult(
            findings=[],
            reason=LedgerReason.RUNTIME_LIMIT,
            metrics={"observed_seconds": 0.0, "limit_seconds": runtime_limit},
        )
    deadline = started_at + runtime_limit
    observed_matches = 0

    def _match_callback(_match_data: dict[str, object]) -> int:
        nonlocal observed_matches
        observed_matches += 1
        return int(
            yara.CALLBACK_ABORT if observed_matches > max_findings else yara.CALLBACK_CONTINUE
        )

    matches = rules.match(
        data=data,
        callback=_match_callback,
        which_callbacks=yara.CALLBACK_MATCHES,
        # Round down so the engine timeout never exceeds the effective allowance.
        timeout=max(1, math.floor(runtime_limit)),
        # YARA still evaluates full rule conditions, but stops retaining every
        # repeated string instance after the condition is decided. Without
        # this, one-byte custom rules can materialize millions of instances.
        fast=True,
    )

    findings: list[AnalyzerFinding] = []
    instance_limited = False
    line_cache: dict[int, int] = {}
    fingerprint_budget = _YaraFingerprintBudget(max(0, MAX_YARA_MATCH_FINGERPRINT_BYTES_PER_FILE))
    for match_index, match in enumerate(matches):
        now = clock()
        if now >= deadline:
            return _YaraFileResult(
                findings=findings,
                reason=LedgerReason.RUNTIME_LIMIT,
                metrics={
                    "observed_seconds": max(0.0, now - started_at),
                    "limit_seconds": runtime_limit,
                },
            )
        if match_index >= max_findings:
            observed_matches = max(observed_matches, match_index + 1)
            break
        instances, limited = _bounded_match_instances(match)
        instance_limited = instance_limited or limited
        if (
            match.namespace == _PROMPT_INJECTION_NAMESPACE
            and match.rule == _PROMPT_INJECTION_RULE
            and not limited
        ):
            instances, prompt_limited = _filter_prohibited_prompt_reveals(instances, data)
            instance_limited = instance_limited or prompt_limited
            if not instances:
                continue
        if not limited:
            instances = _filter_benign_metadata_transfer_instances(match, instances, data)
            if not instances:
                continue
        if (
            match.namespace == _DESTRUCTIVE_AUTONOMY_NAMESPACE
            and match.rule == _DESTRUCTIVE_AUTONOMY_RULE
            # A bounded-prefix hit cannot safely justify suppression. Retain
            # the high-severity rule and mark this work item partial instead.
            and not limited
            and not _has_local_destructive_autonomy_evidence(instances, data, line_cache)
        ):
            logger.debug(
                "%s: ignored cross-context destructive/autonomy match in %s",
                ANALYZER_ID,
                file_path,
            )
            continue
        if not limited:
            instances = _accepted_builtin_ransomware_instances(match, instances, data)
            if not instances:
                logger.debug(
                    "%s: ignored non-extortion ransomware evidence in %s",
                    ANALYZER_ID,
                    file_path,
                )
                continue
        rule_id, severity, confidence, description = _parse_meta(match)
        first_offset, matched_text = _extract_match_strings(instances)
        fingerprint_limit: _YaraFingerprintLimitError | None = None
        try:
            match_fingerprint = _match_instances_fingerprint(
                rule_id,
                match,
                instances,
                data,
                fingerprint_budget,
            )
        except _YaraFingerprintLimitError as exc:
            match_fingerprint = _conservative_match_fingerprint(
                rule_id, match, instances, file_path
            )
            fingerprint_limit = exc
        start_line = _cached_line_number(data, first_offset, line_cache)

        findings.append(
            AnalyzerFinding(
                rule_id=rule_id,
                message=_build_message(match.rule, match.namespace, description),
                severity=severity,
                location=Location(file=file_path, start_line=start_line),
                confidence=confidence,
                tags=[PatternCategory.YARA_MATCH.value],
                context=_bounded_context(data, first_offset),
                matched_text=matched_text,
                match_fingerprint=match_fingerprint,
            )
        )
        if fingerprint_limit is not None:
            return _YaraFileResult(
                findings=findings,
                reason=LedgerReason.SIZE_LIMIT,
                metrics={
                    "observed_bytes": fingerprint_limit.observed_bytes,
                    "limit_bytes": fingerprint_limit.limit_bytes,
                },
            )
    finished_at = clock()
    if finished_at >= deadline:
        return _YaraFileResult(
            findings=findings,
            reason=LedgerReason.RUNTIME_LIMIT,
            metrics={
                "observed_seconds": max(0.0, finished_at - started_at),
                "limit_seconds": runtime_limit,
            },
        )
    if observed_matches > max_findings:
        return _YaraFileResult(
            findings=findings,
            reason=LedgerReason.OUTPUT_LIMIT,
            metrics={
                "observed_findings": observed_matches,
                "limit_findings": max_findings,
            },
        )
    if instance_limited:
        return _YaraFileResult(
            findings=findings,
            reason=LedgerReason.OUTPUT_LIMIT,
            metrics={
                "observed_records": MAX_YARA_MATCH_INSTANCES_PER_RULE + 1,
                "limit_records": MAX_YARA_MATCH_INSTANCES_PER_RULE,
            },
        )
    return _YaraFileResult(findings=findings)


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run YARA rules against all skill artifacts and return findings."""
    extra_dir_str: str | None = state.get("yara_rules_dir")
    extra_dir = Path(extra_dir_str) if extra_dir_str else None
    components: list[str] = state.get("components") or []

    def _rule_limit_response(
        reason: LedgerReason,
        metrics: dict[str, int | float],
    ) -> AnalyzerNodeResponse:
        limit_events = [
            ledger_event(
                analyzer_id=ANALYZER_ID,
                outcome=LedgerOutcome.PARTIAL,
                phase="static",
                path=path,
                reason=reason,
                observed_bytes=(
                    int(metrics["observed_bytes"]) if "observed_bytes" in metrics else None
                ),
                limit_bytes=(int(metrics["limit_bytes"]) if "limit_bytes" in metrics else None),
                observed_artifacts=(
                    int(metrics["observed_artifacts"]) if "observed_artifacts" in metrics else None
                ),
                limit_artifacts=(
                    int(metrics["limit_artifacts"]) if "limit_artifacts" in metrics else None
                ),
                observed_depth=(
                    int(metrics["observed_depth"]) if "observed_depth" in metrics else None
                ),
                limit_depth=(int(metrics["limit_depth"]) if "limit_depth" in metrics else None),
                observed_seconds=(
                    float(metrics["observed_seconds"]) if "observed_seconds" in metrics else None
                ),
                limit_seconds=(
                    float(metrics["limit_seconds"]) if "limit_seconds" in metrics else None
                ),
            )
            for path in components
        ]
        return {
            "findings": [],
            "inspection_ledger": limit_events,
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id=ANALYZER_ID,
                    status="degraded",
                    reason=reason,
                    planned_work=[
                        {
                            "work_id": event["work_id"],
                            "path": event["path"],
                            "start_line": event["start_line"],
                            "end_line": event["end_line"],
                        }
                        for event in limit_events
                    ],
                )
            ],
        }

    workflow_load_started_at = time.monotonic()
    initial_remaining = transitive_remaining_seconds(state)
    if initial_remaining is not None and initial_remaining < 1.0:
        return _rule_limit_response(
            LedgerReason.RUNTIME_LIMIT,
            {
                "observed_seconds": 0.0,
                "limit_seconds": max(0.0, initial_remaining),
            },
        )

    # Without a shared deadline, use the workflow wall bound for scheduling
    # delays. Keep the shorter CPU allowance and lock wait independent of it.
    workflow_load_seconds = (
        MAX_WORKFLOW_SECONDS if initial_remaining is None else max(0.0, initial_remaining)
    )
    load_budget = _new_rule_load_budget(
        min(MAX_YARA_RULE_LOAD_SECONDS, workflow_load_seconds),
        workflow_limit_seconds=workflow_load_seconds,
        workflow_started_at=workflow_load_started_at,
        lock_limit_seconds=MAX_YARA_RULE_LOAD_SECONDS if initial_remaining is None else None,
    )
    deadline_token = _RULE_LOAD_DEADLINE.set(load_budget)
    try:
        # One transaction: the skip count must describe *these* rules, not
        # whatever a concurrent scan loaded in between.
        rules, rules_skipped = load_rules_with_skips(extra_dir)
        _check_rule_load_budget(load_budget)
    except _YaraRuleResourceLimitError as exc:
        return _rule_limit_response(exc.reason, dict(exc.metrics))
    finally:
        _RULE_LOAD_DEADLINE.reset(deadline_token)
    remaining_after_load = transitive_remaining_seconds(state)
    if remaining_after_load is not None and remaining_after_load < 1.0:
        return _rule_limit_response(
            LedgerReason.RUNTIME_LIMIT,
            {
                "observed_seconds": max(0.0, time.monotonic() - load_budget.workflow_started_at),
                "limit_seconds": workflow_load_seconds,
            },
        )
    if rules is None:
        logger.info("%s: 0 findings (no rules available)", ANALYZER_ID)
        return {
            "findings": [],
            "inspection_ledger": [],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id=ANALYZER_ID,
                    status="unavailable",
                    reason=LedgerReason.RULES_UNAVAILABLE,
                )
            ],
        }

    file_cache: dict[str, str] = state.get("local_file_cache") or state.get("file_cache") or {}
    raw_file_cache: dict[str, bytes] = state.get("raw_file_cache") or {}
    findings: list[Finding] = []
    events: list[InspectionLedgerEvent] = []

    for component_index, path in enumerate(components):
        shared_remaining = transitive_remaining_seconds(state)
        if shared_remaining is not None and shared_remaining < 1.0:
            events.extend(
                ledger_event(
                    analyzer_id=ANALYZER_ID,
                    outcome=LedgerOutcome.PARTIAL,
                    phase="static",
                    path=remaining_path,
                    reason=LedgerReason.RUNTIME_LIMIT,
                    observed_seconds=0.0,
                    limit_seconds=max(0.0, shared_remaining),
                )
                for remaining_path in components[component_index:]
            )
            break
        content = file_cache.get(path)
        data = raw_file_cache.get(path)
        if data is None and content is not None:
            data = content.encode("utf-8", errors="replace")
        if data is None:
            events.append(
                ledger_event(
                    analyzer_id=ANALYZER_ID,
                    outcome=LedgerOutcome.FAILED,
                    phase="static",
                    path=path,
                    reason=LedgerReason.MISSING_FILE_CACHE,
                )
            )
            continue
        remaining = MAX_FINDINGS_PER_ANALYZER - len(findings)
        if remaining <= 0:
            events.append(
                ledger_event(
                    analyzer_id=ANALYZER_ID,
                    outcome=LedgerOutcome.PARTIAL,
                    phase="static",
                    path=path,
                    reason=LedgerReason.OUTPUT_LIMIT,
                    observed_findings=len(findings) + 1,
                    limit_findings=MAX_FINDINGS_PER_ANALYZER,
                )
            )
            continue
        try:
            matched = _match_file(
                rules,
                data,
                path,
                content,
                max_findings=min(MAX_FINDINGS_PER_ARTIFACT, remaining),
                timeout_seconds=shared_remaining,
                clock=time.monotonic,
            )
            path_findings = [analyzer_finding_to_finding(af) for af in matched.findings]
        except yara.TimeoutError:
            runtime_limit = MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT
            if shared_remaining is not None:
                runtime_limit = min(runtime_limit, max(0.0, shared_remaining))
            events.append(
                ledger_event(
                    analyzer_id=ANALYZER_ID,
                    outcome=LedgerOutcome.PARTIAL,
                    phase="static",
                    path=path,
                    reason=LedgerReason.RUNTIME_LIMIT,
                    observed_seconds=runtime_limit,
                    limit_seconds=runtime_limit,
                )
            )
            continue
        except Exception as exc:
            logger.warning("%s: match error on %s: %s", ANALYZER_ID, path, exc)
            events.append(
                ledger_event(
                    analyzer_id=ANALYZER_ID,
                    outcome=LedgerOutcome.FAILED,
                    phase="static",
                    path=path,
                    reason=LedgerReason.ANALYZER_RUNTIME_ERROR,
                    error_class=type(exc).__name__,
                )
            )
            continue
        findings.extend(path_findings)
        metrics = matched.metrics or {}
        events.append(
            ledger_event(
                analyzer_id=ANALYZER_ID,
                outcome=(
                    LedgerOutcome.PARTIAL if matched.reason is not None else LedgerOutcome.COMPLETED
                ),
                phase="static",
                path=path,
                reason=matched.reason,
                emitted_finding_ids=[finding.finding_id for finding in path_findings],
                observed_bytes=(
                    int(metrics["observed_bytes"]) if "observed_bytes" in metrics else None
                ),
                limit_bytes=(int(metrics["limit_bytes"]) if "limit_bytes" in metrics else None),
                observed_findings=(
                    int(metrics["observed_findings"]) if "observed_findings" in metrics else None
                ),
                limit_findings=(
                    int(metrics["limit_findings"]) if "limit_findings" in metrics else None
                ),
                observed_records=(
                    int(metrics["observed_records"]) if "observed_records" in metrics else None
                ),
                limit_records=(
                    int(metrics["limit_records"]) if "limit_records" in metrics else None
                ),
                observed_seconds=(
                    float(metrics["observed_seconds"]) if "observed_seconds" in metrics else None
                ),
                limit_seconds=(
                    float(metrics["limit_seconds"]) if "limit_seconds" in metrics else None
                ),
            )
        )

    logger.info("%s: %d findings", ANALYZER_ID, len(findings))
    if rules_skipped:
        # A rule that fails to compile or decode is dropped from the active
        # set with no per-file signal: every scanned component can still
        # report COMPLETED, because the rule that would have flagged it
        # simply never ran. Surface that as its own ledger event, scoped to
        # the rule directory rather than a skill file, so it isn't silently
        # absorbed into a clean-looking events list (#554).
        events.append(
            ledger_event(
                # analyzer_id is deliberately omitted. ledger_event derives the
                # work identity as ``analyzer_id or f"{record_type}:{phase}"``,
                # so passing it would identify this event as
                # ``static_yara`` + path -- identical to the planned work item
                # for a *scanned component of the same name*. A skill file
                # literally named ``yara_rules`` then collides with this event,
                # both planned targets resolve to two matching events, and
                # reconciliation raises a fatal ``unaccounted_work`` instead of
                # the nonfatal partial scan this is meant to record. Falling
                # back to ``rule_set:static`` makes the identity disjoint from
                # every analyzer work item by construction, so no choice of
                # filename can collide -- renaming the synthetic path alone
                # would only move the collision to the next unlucky name.
                outcome=LedgerOutcome.PARTIAL,
                # RULE_SET, not SYSTEM: SYSTEM rows describe real artifacts
                # and feed path-keyed accounting (per-component coverage and
                # AE1 reference findings). This row describes the rule set,
                # so finalization excludes it from that accounting by type,
                # and a benign file named ``yara_rules`` cannot be charged
                # with this partial outcome.
                record_type=LedgerRecordType.RULE_SET,
                phase="static",
                # Not a scanned skill file: a report-safe label for the rule
                # set. Ledger paths must be relative POSIX paths, and the real
                # rules directory (builtin or --yara-rules-dir) is absolute, so
                # it cannot be used here.
                path="yara_rules/",
                reason=LedgerReason.READ_ERROR,
                observed_artifacts=rules_skipped,
                limit_artifacts=0,
            )
        )
    if not events:
        status = analyzer_status_event(
            analyzer_id=ANALYZER_ID,
            status="not_applicable",
            reason=LedgerReason.NO_APPLICABLE_FILES,
        )
    else:
        status = analyzer_status_event(
            analyzer_id=ANALYZER_ID,
            status=(
                "failed"
                if any(event["outcome"] is LedgerOutcome.FAILED for event in events)
                else "degraded"
                if any(
                    event["outcome"] in {LedgerOutcome.PARTIAL, LedgerOutcome.SKIPPED}
                    for event in events
                )
                else "completed"
            ),
            planned_work=[
                {
                    "work_id": event["work_id"],
                    "path": event["path"],
                    "start_line": event["start_line"],
                    "end_line": event["end_line"],
                }
                for event in events
            ],
        )
    return {
        "findings": findings,
        "inspection_ledger": events,
        "analyzer_status_events": [status],
    }
