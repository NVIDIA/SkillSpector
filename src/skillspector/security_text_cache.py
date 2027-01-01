# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Bounded reuse of completed security views within one scan.

The budget accounts for retained input keys, projections, offset arrays and
conservative entry overhead. It is not a bound on process RSS or build memory.
"""

from __future__ import annotations

import logging
import sys
from array import array
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from threading import Event, RLock
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from skillspector.artifacts import SecurityTextView

logger = logging.getLogger(__name__)
MAX_RETAINED_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 1024
_ENTRY_OVERHEAD = 2048  # OrderedDict slot, entry, Event/Condition/lock and bookkeeping.


def _copy_views(views: tuple[SecurityTextView, ...]) -> tuple[SecurityTextView, ...]:
    """Keep cached offset buffers private, preserving the existing array API."""
    return tuple(
        replace(
            view,
            source_offsets=(
                array(view.source_offsets.typecode, view.source_offsets)
                if view.source_offsets is not None
                else None
            ),
            source_end_offsets=(
                array(view.source_end_offsets.typecode, view.source_end_offsets)
                if view.source_end_offsets is not None
                else None
            ),
        )
        if view.source_offsets is not None or view.source_end_offsets is not None
        else view
        for view in views
    )


def _view_bytes(views: tuple[SecurityTextView, ...]) -> int:
    """Conservatively account for all projection data, including shrinking inputs."""
    size = sys.getsizeof(views)
    for view in views:
        size += sys.getsizeof(view) + sys.getsizeof(vars(view))
        size += sum(sys.getsizeof(value) for value in vars(view).values())
        for reconstruction in view.reconstructions:
            size += sys.getsizeof(reconstruction) + sys.getsizeof(vars(reconstruction))
            size += sum(sys.getsizeof(value) for value in vars(reconstruction).values())
    return size


@dataclass(slots=True)
class _Entry:
    size: int
    ready: Event = field(default_factory=Event)
    views: tuple[SecurityTextView, ...] | None = None


class SecurityTextCache:
    """One scan's LRU, with a single builder per retained exact-text key."""

    def __init__(self, max_bytes: int = MAX_RETAINED_BYTES, max_entries: int = MAX_ENTRIES) -> None:
        self.max_bytes = max_bytes
        self.max_entries = max_entries
        self._entries: OrderedDict[str, _Entry] = OrderedDict()
        self._lock = RLock()
        self._closed = False
        self.hits = self.misses = self.waits = self.evictions = self.bypasses = 0
        self.retained_bytes = self.peak_retained_bytes = self.peak_entries = 0

    def _room(self, size: int, entries: int) -> bool:
        for key, entry in list(self._entries.items()):
            if (
                self.retained_bytes + size <= self.max_bytes
                and len(self._entries) + entries <= self.max_entries
            ):
                return True
            if entry.views is not None:
                self._entries.pop(key)
                self.retained_bytes -= entry.size
                self.evictions += 1
        return (
            self.retained_bytes + size <= self.max_bytes
            and len(self._entries) + entries <= self.max_entries
        )

    def _remove(self, text: str, entry: _Entry) -> None:
        if self._entries.get(text) is entry:
            self._entries.pop(text)
            self.retained_bytes -= entry.size
        entry.ready.set()

    def _record_peak(self) -> None:
        self.peak_retained_bytes = max(self.peak_retained_bytes, self.retained_bytes)
        self.peak_entries = max(self.peak_entries, len(self._entries))

    def get(
        self,
        text: str,
        build: Callable[[str, Callable[[], None] | None], tuple[SecurityTextView, ...]],
        check_runtime: Callable[[], None] | None,
    ) -> tuple[SecurityTextView, ...]:
        def check() -> None:
            if check_runtime is not None:
                check_runtime()

        check()
        reservation = sys.getsizeof(text) + _ENTRY_OVERHEAD
        while True:
            check()
            with self._lock:
                entry = self._entries.get(text)
                if entry is not None and entry.views is not None:
                    self.hits += 1
                    self._entries.move_to_end(text)
                    views = entry.views
                    owner = bypass = False
                elif entry is not None:
                    self.waits += 1
                    views = None
                    owner = bypass = False
                elif (
                    not self._closed
                    and reservation <= self.max_bytes
                    and self.max_entries > 0
                    and self._room(reservation, 1)
                ):
                    self.misses += 1
                    entry = _Entry(reservation)
                    self._entries[text] = entry
                    self.retained_bytes += reservation
                    self._record_peak()
                    owner = True
                    bypass = False
                    views = None
                else:
                    self.misses += 1
                    self.bypasses += 1
                    entry = None
                    views = None
                    owner = False
                    bypass = True
            try:
                check()
            except BaseException:
                if owner:
                    assert entry is not None
                    with self._lock:
                        self._remove(text, entry)
                raise
            if views is not None:
                result = _copy_views(views)
                check()
                return result
            if bypass:
                result = build(text, check_runtime)
                check()
                return result
            if owner:
                break
            assert entry is not None
            # Caller callbacks and waits must never execute under the cache lock.
            while not entry.ready.wait(0.01):
                check()
            check()

        assert entry is not None
        try:
            result = build(text, check_runtime)
            check()
            snapshot = _copy_views(result)
            size = reservation + _view_bytes(snapshot)
            check()
            with self._lock:
                if (
                    not self._closed
                    and self._entries.get(text) is entry
                    and size <= self.max_bytes
                    and self._room(size - entry.size, 0)
                ):
                    self.retained_bytes += size - entry.size
                    entry.size = size
                    entry.views = snapshot
                    self._record_peak()
                else:
                    self.bypasses += 1
                    self._remove(text, entry)
            check()
            return result
        except BaseException:
            with self._lock:
                self._remove(text, entry)
            raise
        finally:
            # Also wake waiters on cancellation, KeyboardInterrupt or teardown.
            with self._lock:
                if entry.views is None:
                    self._remove(text, entry)
                entry.ready.set()

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                name: getattr(self, name)
                for name in (
                    "hits",
                    "misses",
                    "waits",
                    "evictions",
                    "bypasses",
                    "retained_bytes",
                    "peak_retained_bytes",
                    "peak_entries",
                )
            }

    def close(self) -> None:
        with self._lock:
            self._closed = True
            for entry in self._entries.values():
                entry.ready.set()
            self._entries.clear()
            self.retained_bytes = 0


_current_cache: ContextVar[SecurityTextCache | None] = ContextVar(
    "security_text_cache", default=None
)


def current_security_text_cache() -> SecurityTextCache | None:
    return _current_cache.get()


@contextmanager
def security_text_cache_scope() -> Iterator[SecurityTextCache]:
    """Give one graph execution and its inherited workers an isolated cache."""
    cache = SecurityTextCache()
    token = _current_cache.set(cache)
    try:
        yield cache
    finally:
        cache.close()
        _current_cache.reset(token)
        logger.debug("Security text reuse: %s", cache.stats())
