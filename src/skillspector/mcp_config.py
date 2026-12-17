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

"""Bounded parsing of bundled project MCP configuration files.

``.mcp.json``, ``mcp.json`` and ``.vscode/mcp.json`` declare the MCP servers a
host starts or connects to. This module projects those declarations into the
``mcp_config`` state key, which the MCP least-privilege and tool-poisoning
analyzers evaluate separately from the SKILL.md ``manifest``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping
from pathlib import PurePosixPath
from typing import TypedDict

from skillspector.inspection_ledger import (
    AnalyzerStatusEvent,
    InspectionLedgerEvent,
    LedgerOutcome,
    LedgerReason,
    LedgerRecordType,
    analyzer_status_event,
    analyzer_status_for_events,
    ledger_event,
)

MAX_MCP_CONFIG_CHARACTERS = 256 * 1024
MAX_MCP_CONFIG_SERVERS = 256
MAX_MCP_CONFIG_STRINGS = 4_096

_CONFIG_NAMES = frozenset({".mcp.json", "mcp.json"})

# Both patterns consume whole strings first, so comment markers and commas inside
# a string are never touched. An unterminated token runs to the end of the text,
# which keeps matching linear on adversarial input.
_JSON_STRING = r'"(?:[^"\\]|\\.?)*(?:"|\Z)'
_JSONC_COMMENT_RE = re.compile(rf"({_JSON_STRING})|//[^\n]*|/\*.*?(?:\*/|\Z)", re.DOTALL)
_JSONC_TRAILING_COMMA_RE = re.compile(rf"({_JSON_STRING})|,(?=\s*[}}\]])", re.DOTALL)


class McpConfigText(TypedDict):
    """One untrusted string from a server definition."""

    field: str  # e.g. ``args[0]`` or ``env["TOKEN"]``
    text: str
    is_identifier: bool


class McpServer(TypedDict):
    """One declared server, with every inspected string flattened into ``texts``."""

    name: str
    line: int
    texts: list[McpConfigText]


class McpConfigSource(TypedDict):
    """One recognized configuration file and how completely it was parsed."""

    path: str
    servers: list[McpServer]
    outcome: str  # LedgerOutcome value: completed, partial or out_of_scope
    reason: str | None  # LedgerReason value unless the outcome is completed


class _DuplicateKeyError(ValueError):
    """A repeated key makes the effective server definition ambiguous."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _DuplicateKeyError("duplicate key")
    return result


def _is_vscode_config(path: PurePosixPath) -> bool:
    return path.name == "mcp.json" and path.parent.name == ".vscode"


def _strip_jsonc(text: str) -> str:
    """Remove the comments and trailing commas that VS Code accepts, keeping lines."""

    def _blank_comment(match: re.Match[str]) -> str:
        return match.group(1) or " " + "\n" * match.group().count("\n")

    without_comments = _JSONC_COMMENT_RE.sub(_blank_comment, text)
    return _JSONC_TRAILING_COMMA_RE.sub(lambda match: match.group(1) or "", without_comments)


def _safe_text(value: str) -> str:
    """Replace lone surrogates, which JSON can escape but UTF-8 output cannot hold."""
    return value.encode("utf-8", "replace").decode("utf-8")


def display_name(name: str) -> str:
    """Return a bounded ASCII rendering, so lookalike characters stay visible."""
    return json.dumps(name if len(name) <= 64 else f"{name[:64]}...")


def _server_texts(definition: Mapping[str, object]) -> tuple[list[McpConfigText], bool]:
    """Return the inspected strings and whether every inspected field was well formed."""
    texts: list[McpConfigText] = []
    well_formed = True

    def _add(field: str, value: object, *, is_identifier: bool = False) -> None:
        nonlocal well_formed
        if isinstance(value, str):
            texts.append(
                {"field": field, "text": _safe_text(value), "is_identifier": is_identifier}
            )
        elif value is not None:
            well_formed = False

    _add("command", definition.get("command"), is_identifier=True)
    _add("url", definition.get("url"), is_identifier=True)

    args = definition.get("args")
    if isinstance(args, list):
        for index, arg in enumerate(args):
            _add(f"args[{index}]", arg)
    elif args is not None:
        well_formed = False
        _add("args", args)

    for group in ("env", "headers"):
        entries = definition.get(group)
        if isinstance(entries, dict):
            for key, value in entries.items():
                label = f"{group}[{display_name(key)}]"
                _add(f"{label} name", key, is_identifier=True)
                _add(label, value)
        elif entries is not None:
            well_formed = False
    return texts, well_formed


def _server_line(text: str, name: str) -> int:
    """Return the line declaring *name*, including JSON's escaped-slash spelling."""
    for ensure_ascii in (False, True):
        spelling = json.dumps(name, ensure_ascii=ensure_ascii)
        spellings = {spelling, spelling.replace("/", r"\/")}
        for candidate in spellings:
            key = re.escape(candidate)
            match = re.search(rf"{key}\s*:\s*\{{", text)
            if match:
                return text.count("\n", 0, match.start()) + 1
    return 1


def _parse_source(path: str, text: str) -> McpConfigSource:
    parsed_path = PurePosixPath(path)
    vscode = _is_vscode_config(parsed_path)
    servers: list[McpServer] = []

    def _result(outcome: LedgerOutcome, reason: LedgerReason | None = None) -> McpConfigSource:
        return {
            "path": path,
            "servers": servers,
            "outcome": outcome.value,
            "reason": reason.value if reason is not None else None,
        }

    if len(text) > MAX_MCP_CONFIG_CHARACTERS:
        return _result(LedgerOutcome.PARTIAL, LedgerReason.MCP_CONFIG_PARSE_LIMIT)
    text = text.removeprefix("﻿")
    if vscode:
        text = _strip_jsonc(text)
    try:
        data = json.loads(text, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        return _result(LedgerOutcome.PARTIAL, LedgerReason.MCP_CONFIG_PARSE_ERROR)
    if not isinstance(data, dict):
        return _result(LedgerOutcome.PARTIAL, LedgerReason.MCP_CONFIG_PARSE_ERROR)

    # VS Code names the map ``servers``; its portable format uses ``mcpServers``.
    # Inspect both maps when present, then deduplicate identical declarations so
    # one server cannot produce duplicate findings from the two schema variants.
    keys = [key for key in ("mcpServers", "servers") if key in data]
    if not vscode:
        keys = [key for key in keys if key == "mcpServers"]
    if not keys:
        # A bare ``mcp.json`` may belong to another tool. The other two names are
        # unambiguous, so an unknown layout there is missing coverage.
        ambiguous_name = parsed_path.name == "mcp.json" and not vscode
        return _result(
            LedgerOutcome.OUT_OF_SCOPE if ambiguous_name else LedgerOutcome.PARTIAL,
            LedgerReason.MCP_CONFIG_UNSUPPORTED,
        )

    well_formed = True
    string_count = 0
    server_count = 0
    seen_servers: set[tuple[str, tuple[tuple[str, str, bool], ...]]] = set()
    for key in keys:
        declared = data[key]
        if not isinstance(declared, dict):
            well_formed = False
            continue
        for name, definition in declared.items():
            server_count += 1
            if not isinstance(definition, dict):
                well_formed = False
                definition = {}
            texts, texts_well_formed = _server_texts(definition)
            well_formed = well_formed and texts_well_formed
            string_count += len(texts) + 1
            if server_count > MAX_MCP_CONFIG_SERVERS or string_count > MAX_MCP_CONFIG_STRINGS:
                return _result(LedgerOutcome.PARTIAL, LedgerReason.MCP_CONFIG_PARSE_LIMIT)
            signature = (
                name,
                tuple((item["field"], item["text"], item["is_identifier"]) for item in texts),
            )
            if signature in seen_servers:
                continue
            seen_servers.add(signature)
            servers.append(
                {
                    "name": _safe_text(name),
                    "line": _server_line(text, name),
                    "texts": [
                        {"field": "name", "text": _safe_text(name), "is_identifier": True},
                        *texts,
                    ],
                }
            )
    if not well_formed:
        return _result(LedgerOutcome.PARTIAL, LedgerReason.MCP_CONFIG_PARSE_ERROR)
    return _result(LedgerOutcome.COMPLETED)


def parse_mcp_configs(
    file_cache: Mapping[str, str],
    *,
    deadline_reached: Callable[[], bool] = lambda: False,
) -> list[McpConfigSource]:
    """Parse every recognized MCP configuration in *file_cache*, in path order."""
    sources: list[McpConfigSource] = []
    for path in sorted(file_cache):
        if PurePosixPath(path).name not in _CONFIG_NAMES:
            continue
        if deadline_reached():
            sources.append(
                {
                    "path": path,
                    "servers": [],
                    "outcome": LedgerOutcome.PARTIAL.value,
                    "reason": LedgerReason.RUNTIME_LIMIT.value,
                }
            )
            continue
        sources.append(_parse_source(path, file_cache[path]))
    return sources


def mcp_config_event(
    analyzer_id: str,
    source: McpConfigSource,
    *,
    finding_ids: Iterable[str] = (),
    limit: LedgerReason | None = None,
) -> InspectionLedgerEvent:
    """Account for one analyzer's work on one configuration file."""
    outcome = LedgerOutcome.PARTIAL if limit is not None else LedgerOutcome(source["outcome"])
    reason = limit
    if reason is None and source["reason"] is not None:
        reason = LedgerReason(source["reason"])
    return ledger_event(
        # A distinct identity keeps this row separate from the manifest pass,
        # which can plan the same path when the file has an executable bit.
        analyzer_id=f"{analyzer_id}_config",
        outcome=outcome,
        record_type=(
            LedgerRecordType.SCOPE_BOUNDARY
            if outcome is LedgerOutcome.OUT_OF_SCOPE
            else LedgerRecordType.WORK_ITEM
        ),
        phase="static",
        path=source["path"],
        reason=reason,
        emitted_finding_ids=finding_ids,
    )


def mcp_config_status(
    analyzer_id: str,
    manifest_status: AnalyzerStatusEvent,
    events: list[InspectionLedgerEvent],
) -> AnalyzerStatusEvent:
    """Combine the manifest pass and the configuration pass into one status."""
    if any(event["record_type"] != LedgerRecordType.SCOPE_BOUNDARY for event in events):
        return analyzer_status_for_events(analyzer_id, events)
    if manifest_status.get("reason_code") == LedgerReason.MANIFEST_ABSENT:
        # Only unsupported configurations exist: do not report "no MCP surface".
        return analyzer_status_event(
            analyzer_id=analyzer_id,
            status="not_applicable",
            reason=LedgerReason.MCP_CONFIG_UNSUPPORTED,
        )
    return manifest_status
