# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Contract tests for canonical inspection-ledger finalization."""

from __future__ import annotations

import json
import struct
import zlib
from types import MappingProxyType

import pytest

import skillspector.inspection_ledger as inspection_ledger_module
import skillspector.nodes.finalize_inspection_ledger as finalizer_module
import skillspector.nodes.report as report_module
import skillspector.state as state_module
from skillspector.inspection_ledger import (
    InspectionLedgerEvent,
    LedgerOutcome,
    LedgerReason,
    LedgerRecordType,
    analyzer_status_event,
    analyzer_status_for_events,
    finalize_ledger,
    format_recovery_policy_accepted,
    guard_analyzer_node,
    inspection_work_id,
    ledger_event,
)
from skillspector.models import Finding
from skillspector.nodes.finalize_inspection_ledger import finalize_inspection_ledger
from skillspector.nodes.report import report
from skillspector.passive_bmp import is_structurally_valid_passive_bmp
from skillspector.state import AnalyzerNodeResponse, SkillspectorState


def _target(work_id: str, path: str) -> dict[str, str | int | None]:
    return {"work_id": work_id, "path": path, "start_line": None, "end_line": None}


def _png_chunk(kind: bytes, content: bytes) -> bytes:
    return (
        struct.pack(">I", len(content))
        + kind
        + content
        + struct.pack(">I", zlib.crc32(kind + content))
    )


_VALID_PASSIVE_PNG = (
    b"\x89PNG\r\n\x1a\n"
    + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
    + _png_chunk(b"IDAT", zlib.compress(b"\x00\x40\x80\xc0\xff"))
    + _png_chunk(b"IEND", b"")
)

_VALID_PASSIVE_BMP = (
    b"BM"
    + struct.pack("<III", 58, 0, 54)
    + struct.pack("<IiiHHIIiiII", 40, 1, 1, 1, 24, 0, 0, 3780, 3780, 0, 0)
    + b"\xc0\x80\xff\x00"
)


@pytest.mark.parametrize("height,image_size", [(1, 0), (-1, 0), (1, 4), (-1, 4)])
def test_passive_bmp_supports_both_orientations_and_uncompressed_size_conventions(
    height: int, image_size: int
) -> None:
    data = bytearray(_VALID_PASSIVE_BMP)
    struct.pack_into("<i", data, 22, height)
    struct.pack_into("<I", data, 34, image_size)
    assert is_structurally_valid_passive_bmp(bytes(data))


@pytest.mark.parametrize(
    "offset,format_string,value",
    [
        (2, "I", 59),
        (6, "I", 1),
        (10, "I", 55),
        (14, "I", 124),
        (18, "i", 0),
        (18, "i", 100_000),
        (22, "i", 0),
        (26, "H", 2),
        (28, "H", 12),
        (30, "I", 1),
        (34, "I", 3),
        (46, "I", 1),
        (57, "B", 1),
    ],
)
def test_passive_bmp_rejects_invalid_headers_pixels_and_unused_storage(
    offset: int, format_string: str, value: int
) -> None:
    data = bytearray(_VALID_PASSIVE_BMP)
    struct.pack_into("<" + format_string, data, offset, value)
    assert not is_structurally_valid_passive_bmp(bytes(data))


@pytest.mark.parametrize(
    "payload",
    [
        _VALID_PASSIVE_BMP[:-1],
        _VALID_PASSIVE_BMP + b"exec(payload)",
        b"BM\nexec(payload)",
        b"#!/bin/sh\nrm -rf /",
        b"BM",
    ],
)
def test_passive_bmp_rejects_truncated_and_mixed_content(payload: bytes) -> None:
    assert not is_structurally_valid_passive_bmp(payload)


@pytest.mark.parametrize("bits", [1, 4, 8, 16, 24, 32])
def test_passive_bmp_validates_supported_pixel_and_palette_storage(bits: int) -> None:
    colors = 1 << bits if bits <= 8 else 0
    offset = 54 + 4 * colors
    data = (
        b"BM"
        + struct.pack("<III", offset + 4, 0, offset)
        + struct.pack("<IiiHHIIiiII", 40, 1, 1, 1, bits, 0, 4, 0, 0, colors, 0)
        + bytes(4 * colors + 4)
    )
    assert is_structurally_valid_passive_bmp(data)


def test_passive_bmp_corroboration_requires_complete_canonical_bytes() -> None:
    path = "assets/chart.bmp"
    inventory = {"size_bytes": len(_VALID_PASSIVE_BMP)}
    assert finalizer_module._has_verified_passive_raster(
        path, inventory, {path: _VALID_PASSIVE_BMP}
    )
    inventory["size_bytes"] += 1
    assert not finalizer_module._has_verified_passive_raster(
        path, inventory, {path: _VALID_PASSIVE_BMP}
    )


def test_passive_bmp_core_header_and_palette_index_validation() -> None:
    core = (
        b"BM" + struct.pack("<III", 30, 0, 26) + struct.pack("<IHHHH", 12, 1, 1, 1, 24) + bytes(4)
    )
    assert is_structurally_valid_passive_bmp(core)
    indexed = (
        b"BM"
        + struct.pack("<III", 62, 0, 58)
        + struct.pack("<IiiHHIIiiII", 40, 1, 1, 1, 8, 0, 4, 0, 0, 1, 0)
        + bytes(8)
    )
    assert is_structurally_valid_passive_bmp(indexed)
    assert not is_structurally_valid_passive_bmp(indexed[:-4] + b"\x01\x00\x00\x00")


@pytest.mark.parametrize(
    ("path", "payload", "reported_size", "expected"),
    [
        ("assets/diagram.png", _VALID_PASSIVE_PNG, len(_VALID_PASSIVE_PNG), True),
        ("assets/diagram.PNG", _VALID_PASSIVE_PNG, len(_VALID_PASSIVE_PNG), True),
        ("assets/diagram.jpg", _VALID_PASSIVE_PNG, len(_VALID_PASSIVE_PNG), False),
        (
            "assets/diagram.png",
            _VALID_PASSIVE_PNG + b"trailing payload",
            len(_VALID_PASSIVE_PNG) + len(b"trailing payload"),
            False,
        ),
        (
            "assets/diagram.png",
            _VALID_PASSIVE_PNG[:-1] + bytes([_VALID_PASSIVE_PNG[-1] ^ 1]),
            len(_VALID_PASSIVE_PNG),
            False,
        ),
        ("assets/diagram.png", _VALID_PASSIVE_PNG, len(_VALID_PASSIVE_PNG) + 1, False),
    ],
    ids=["png", "uppercase", "wrong-suffix", "trailing", "bad-crc", "size-mismatch"],
)
def test_verified_passive_png_requires_matching_identity_and_complete_bytes(
    path: str,
    payload: bytes,
    reported_size: int,
    expected: bool,
) -> None:
    assert (
        finalizer_module._has_verified_passive_png(
            path,
            {"size_bytes": reported_size},
            {path: payload},
        )
        is expected
    )


def test_completed_work_is_covered_and_resolves_emitted_finding_ids() -> None:
    finding = Finding(rule_id="AST1", message="unsafe call", file="run.py")
    work_id = inspection_work_id("behavioral_ast", "run.py", None, None)
    state: SkillspectorState = {
        "components": ["run.py"],
        "findings": [finding],
        "effective_finding_ids": [finding.finding_id],
        "inspection_ledger": [
            ledger_event(
                outcome=LedgerOutcome.COMPLETED,
                phase="behavioral",
                analyzer_id="behavioral_ast",
                path="run.py",
                emitted_finding_ids=[finding.finding_id],
            )
        ],
        "analyzer_status_events": [
            analyzer_status_event(
                analyzer_id="behavioral_ast",
                status="completed",
                planned_work=[_target(work_id, "run.py")],
            )
        ],
    }

    completeness, effective_ids = finalize_ledger(state)

    assert completeness["execution_successful"] is True
    assert completeness["coverage_percent"] == 100.0
    assert completeness["ledger_exceptions"] == []
    assert effective_ids == [finding.finding_id]


@pytest.mark.parametrize(
    "unit", ["characters", "bytes", "findings", "artifacts", "depth", "records", "seconds"]
)
def test_resource_measurements_survive_finalization_with_findings(unit: str) -> None:
    finding = Finding(rule_id="P1", message="retained evidence", file="SKILL.md")
    measurements = {f"observed_{unit}": 10, f"limit_{unit}": 8}
    event = ledger_event(
        outcome=LedgerOutcome.PARTIAL,
        phase="static",
        analyzer_id="static_test",
        path="SKILL.md",
        reason=LedgerReason.RUNTIME_LIMIT,
        emitted_finding_ids=[finding.finding_id],
        **measurements,
    )
    completeness, effective_ids = finalize_ledger(
        {
            "components": ["SKILL.md"],
            "findings": [finding],
            "effective_finding_ids": [finding.finding_id],
            "inspection_ledger": [event],
            "analyzer_status_events": [analyzer_status_for_events("static_test", [event])],
        }
    )

    exception = completeness["ledger_exceptions"][0]
    assert {key: exception[key] for key in measurements} == measurements
    assert exception["analyzers"] == ["static_test"]
    assert exception["reason_code"] is LedgerReason.RUNTIME_LIMIT
    assert completeness["status"] == "partial"
    assert completeness["is_complete"] is False
    assert completeness["execution_successful"] is True
    assert effective_ids == [finding.finding_id]


def test_exception_grouping_retains_distinct_and_unknown_resource_measurements() -> None:
    events = []
    statuses = []
    for analyzer, observed in [("a", 10), ("b", 10), ("c", 11), ("d", None), ("e", 0)]:
        event = ledger_event(
            outcome=LedgerOutcome.PARTIAL,
            phase="static",
            analyzer_id=analyzer,
            path="SKILL.md",
            reason=LedgerReason.OUTPUT_LIMIT,
            observed_findings=observed,
            limit_findings=8,
        )
        events.append(event)
        statuses.append(analyzer_status_for_events(analyzer, [event]))

    completeness, _ = finalize_ledger(
        {
            "components": ["SKILL.md"],
            "findings": [],
            "inspection_ledger": events,
            "analyzer_status_events": statuses,
        }
    )

    exceptions = completeness["ledger_exceptions"]
    assert len(exceptions) == 4
    assert {row.get("observed_findings"): row["analyzers"] for row in exceptions} == {
        10: ["a", "b"],
        11: ["c"],
        None: ["d"],
        0: ["e"],
    }
    assert all(row["limit_findings"] == 8 for row in exceptions)


def test_finalization_discards_unsafe_measurements_without_hiding_incompleteness() -> None:
    event = ledger_event(
        outcome=LedgerOutcome.PARTIAL,
        phase="static",
        analyzer_id="static_test",
        path="SKILL.md",
        reason=LedgerReason.RUNTIME_LIMIT,
        limit_seconds=1.0,
        stage="private-stage",
    )
    event.update({"observed_seconds": float("nan"), "observed_bytes": True})
    completeness, _ = finalize_ledger(
        {
            "components": ["SKILL.md"],
            "findings": [],
            "inspection_ledger": [event],
            "analyzer_status_events": [analyzer_status_for_events("static_test", [event])],
        }
    )

    exception = completeness["ledger_exceptions"][0]
    assert exception["limit_seconds"] == 1.0
    assert "observed_seconds" not in exception
    assert "observed_bytes" not in exception
    assert "stage" not in exception
    assert completeness["is_complete"] is False
    json.dumps(completeness, allow_nan=False)


def test_parser_diagnostics_survive_projection_and_distinguish_exception_identity() -> None:
    diagnostic = {
        "cause": "resource_limit",
        "check": "command_word_unquoted_characters",
        "source_start_offset": 3,
        "source_end_offset": 4100,
        "start_line": 2,
        "end_line": 2,
        "unchecked_scope": "command_word",
        "location_precision": "source_span",
        "full_input_checked": False,
        "observed_is_lower_bound": True,
        "observed_characters": 4097,
        "limit_characters": 4096,
    }
    events = []
    statuses = []
    for analyzer, observed in [("a", 4097), ("b", 4097), ("c", 4100)]:
        event = ledger_event(
            outcome=LedgerOutcome.PARTIAL,
            phase="static",
            analyzer_id=analyzer,
            path="script.sh",
            reason=LedgerReason.STATIC_PARSE_LIMIT,
            parser_diagnostic={**diagnostic, "observed_characters": observed},
        )
        events.append(event)
        statuses.append(analyzer_status_for_events(analyzer, [event]))
    completeness, _ = finalize_ledger(
        {
            "components": ["script.sh"],
            "findings": [],
            "inspection_ledger": events,
            "analyzer_status_events": statuses,
        }
    )
    exceptions = completeness["ledger_exceptions"]
    assert len(exceptions) == 2
    assert {
        row["parser_diagnostic"]["observed_characters"]: row["analyzers"] for row in exceptions
    } == {4097: ["a", "b"], 4100: ["c"]}
    assert completeness["is_complete"] is False
    assert completeness["execution_successful"] is True


def test_out_of_scope_boundaries_do_not_count_as_analyzer_failures() -> None:
    """Non-fatal scope boundaries are not planned work for an analyzer."""
    analyzer_id = "static_patterns_prompt_injection"
    inspected = ledger_event(
        outcome=LedgerOutcome.COMPLETED,
        phase="static",
        analyzer_id=analyzer_id,
        path="scripts/run.py",
    )
    excluded = ledger_event(
        outcome=LedgerOutcome.OUT_OF_SCOPE,
        record_type=LedgerRecordType.SCOPE_BOUNDARY,
        phase="static",
        analyzer_id=analyzer_id,
        path="assets/font.ttf",
        reason=LedgerReason.BINARY_CONTENT,
    )

    completeness, _ = finalize_ledger(
        {
            "components": ["scripts/run.py", "assets/font.ttf"],
            "findings": [],
            "inspection_ledger": [inspected, excluded],
            "analyzer_status_events": [
                analyzer_status_for_events(analyzer_id, [inspected, excluded])
            ],
            "artifact_inventory": [
                {"path": "scripts/run.py", "disposition": "complete"},
                {
                    "path": "assets/font.ttf",
                    "disposition": "out_of_scope",
                    "content_kind": "binary",
                },
            ],
        }
    )

    status = next(
        row for row in completeness["analyzer_statuses"] if row["analyzer_id"] == analyzer_id
    )
    assert status["status"] == "completed"
    assert status["planned_work"] == 1
    assert status["completed"] == 1
    assert status["failed"] == 0
    assert completeness["scope_exclusions"][0]["path"] == "assets/font.ttf"
    assert completeness["status"] == "complete"
    assert completeness["coverage_percent"] == 100.0


def test_missing_terminal_row_becomes_fatal_unaccounted_work() -> None:
    work_id = inspection_work_id("behavioral_ast", "broken.py", None, None)

    result = finalize_inspection_ledger(
        {
            "components": ["broken.py"],
            "findings": [],
            "inspection_ledger": [],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id="behavioral_ast",
                    status="failed",
                    planned_work=[_target(work_id, "broken.py")],
                )
            ],
        }
    )

    exception = result["analysis_completeness"]["ledger_exceptions"][0]
    assert exception["reason_code"] == LedgerReason.UNACCOUNTED_WORK
    assert exception["path"] == "broken.py"
    assert exception["fatal"] is True
    assert result["execution_successful"] is False


def test_missing_semantic_telemetry_is_canonical_incompleteness() -> None:
    """A requested pass cannot bypass canonical completeness or CLI consumers."""
    result = finalize_inspection_ledger(
        {
            "components": [],
            "findings": [],
            "inspection_ledger": [],
            "analyzer_status_events": [],
            "llm_call_log": [],
            "use_llm": True,
            "llm_requested": True,
        }
    )

    completeness = result["analysis_completeness"]
    assert completeness["is_complete"] is False
    assert completeness["status"] == "partial"
    assert completeness["execution_successful"] is True
    assert any(
        event.get("phase") == "semantic_runtime"
        and event.get("reason_code") == LedgerReason.SEMANTIC_RUNTIME_INCOMPLETE
        and "per-source runtime telemetry" in str(event.get("message"))
        for event in result["inspection_ledger"]
    )


def test_unknown_emitted_finding_id_is_fatal_accounting_error() -> None:
    work_id = inspection_work_id("behavioral_ast", "run.py", None, None)
    completeness, _ = finalize_ledger(
        {
            "components": ["run.py"],
            "findings": [],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.COMPLETED,
                    phase="behavioral",
                    analyzer_id="behavioral_ast",
                    path="run.py",
                    emitted_finding_ids=["finding-missing"],
                )
            ],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id="behavioral_ast",
                    status="completed",
                    planned_work=[_target(work_id, "run.py")],
                )
            ],
        }
    )

    exception = completeness["ledger_exceptions"][0]
    assert exception["reason_code"] == LedgerReason.FINDING_ACCOUNTING_ERROR
    assert exception["fatal"] is True


def test_meta_failure_preserves_primary_coverage_but_fails_execution() -> None:
    finding = Finding(rule_id="P1", message="unsafe", file="SKILL.md")
    producer_work = inspection_work_id("prompt_injection", "SKILL.md", None, None)
    meta_work = inspection_work_id("meta_analyzer", "SKILL.md", None, None)
    completeness, effective_ids = finalize_ledger(
        {
            "components": ["SKILL.md"],
            "findings": [finding],
            "effective_finding_ids": [finding.finding_id],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.COMPLETED,
                    phase="static",
                    analyzer_id="prompt_injection",
                    path="SKILL.md",
                    emitted_finding_ids=[finding.finding_id],
                ),
                ledger_event(
                    outcome=LedgerOutcome.FAILED,
                    phase="meta",
                    analyzer_id="meta_analyzer",
                    reason=LedgerReason.LLM_BATCH_FAILED,
                    path="SKILL.md",
                    input_finding_ids=[finding.finding_id],
                    emitted_finding_ids=[finding.finding_id],
                ),
            ],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id="prompt_injection",
                    status="completed",
                    planned_work=[_target(producer_work, "SKILL.md")],
                ),
                analyzer_status_event(
                    analyzer_id="meta_analyzer",
                    status="failed",
                    planned_work=[_target(meta_work, "SKILL.md")],
                ),
            ],
        }
    )

    assert completeness["coverage_percent"] == 100.0
    assert completeness["is_complete"] is False
    assert completeness["execution_successful"] is False
    assert effective_ids == [finding.finding_id]


def test_skipped_meta_event_that_drops_findings_is_a_fatal_accounting_error() -> None:
    """Finalization rejects malformed skipped meta rows that bypass the factory."""
    finding = Finding(rule_id="P1", message="unsafe", file="SKILL.md")
    skipped_meta = ledger_event(
        outcome=LedgerOutcome.SKIPPED,
        phase="meta",
        analyzer_id="meta_analyzer",
        reason=LedgerReason.LLM_STRUCTURED_RESPONSE_INVALID,
        path="SKILL.md",
        input_finding_ids=[finding.finding_id],
        emitted_finding_ids=[finding.finding_id],
    )
    skipped_meta["emitted_finding_ids"] = []

    completeness, _ = finalize_ledger(
        {
            "components": ["SKILL.md"],
            "findings": [finding],
            "inspection_ledger": [skipped_meta],
        }
    )

    assert completeness["execution_successful"] is False
    assert completeness["ledger_exceptions"][0]["reason_code"] == (
        LedgerReason.FINDING_ACCOUNTING_ERROR
    )
    assert completeness["ledger_exceptions"][0]["fatal"] is True


def test_json_round_trip_keeps_failed_ledger_work_fatal() -> None:
    """Deserialized StrEnum values must retain failure semantics."""
    state = json.loads(
        json.dumps(
            {
                "components": ["SKILL.md"],
                "inspection_ledger": [
                    ledger_event(
                        outcome=LedgerOutcome.FAILED,
                        phase="cache",
                        analyzer_id="cache_reader",
                        reason=LedgerReason.READ_ERROR,
                        path="SKILL.md",
                    )
                ],
                "analyzer_status_events": [
                    analyzer_status_event(analyzer_id="cache_reader", status="failed")
                ],
            }
        )
    )

    completeness, _ = finalize_ledger(state)

    assert completeness["execution_successful"] is False
    assert completeness["ledger_exceptions"][0]["outcome"] == LedgerOutcome.FAILED
    assert completeness["ledger_exceptions"][0]["fatal"] is True


def test_scope_exclusion_does_not_reduce_requested_coverage() -> None:
    completeness, _ = finalize_ledger(
        {
            "components": ["SKILL.md"],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.OUT_OF_SCOPE,
                    record_type=LedgerRecordType.SCOPE_BOUNDARY,
                    phase="discovery",
                    reason=LedgerReason.EXCLUDED_DIRECTORY,
                    path="node_modules/",
                )
            ],
            "analyzer_status_events": [],
        }
    )
    assert completeness["coverage_percent"] == 100.0
    assert completeness["is_complete"] is True


@pytest.mark.parametrize(
    ("disposition", "referenced", "expected_total", "expected_counts"),
    [
        ("partial", False, 1, (0, 1, 0)),
        ("failed", False, 1, (0, 0, 1)),
        ("out_of_scope", True, 1, (0, 0, 1)),
        ("out_of_scope", False, 0, (0, 0, 0)),
    ],
)
def test_inventory_disposition_takes_precedence_over_completed_analyzer_work(
    disposition: str,
    referenced: bool,
    expected_total: int,
    expected_counts: tuple[int, int, int],
) -> None:
    """Opaque inventory facts cannot be promoted by downstream completion."""
    path = "assets/target.bin"
    work_id = inspection_work_id("artifact_integrity", path, None, None)
    references = (
        [
            {
                "source_path": "SKILL.md",
                "line": 1,
                "column": 1,
                "evidence": path,
                "target_path": path,
                "status": "resolved",
                "disposition": disposition,
            }
        ]
        if referenced
        else []
    )

    completeness, _ = finalize_ledger(
        {
            "components": [path],
            "findings": [],
            "artifact_inventory": [
                {
                    "path": path,
                    "disposition": disposition,
                    "content_kind": "opaque",
                }
            ],
            "artifact_references": references,
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.COMPLETED,
                    phase="static",
                    analyzer_id="artifact_integrity",
                    path=path,
                )
            ],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id="artifact_integrity",
                    status="completed",
                    planned_work=[_target(work_id, path)],
                )
            ],
        }
    )

    assert completeness["total_components"] == expected_total
    assert (
        completeness["fully_inspected_files"],
        completeness["partially_inspected_files"],
        completeness["entirely_uninspected_files"],
    ) == expected_counts
    assert completeness["coverage_percent"] == (100.0 if expected_total == 0 else 0.0)


def test_omitted_partial_inventory_row_remains_entirely_uninspected() -> None:
    """A partial disposition does not imply that any omitted bytes were read."""
    completeness, _ = finalize_ledger(
        {
            "components": [],
            "findings": [],
            "artifact_inventory": [
                {
                    "path": "omitted.txt",
                    "disposition": "partial",
                    "content_kind": "opaque",
                }
            ],
            "inspection_ledger": [],
            "analyzer_status_events": [],
        }
    )

    assert completeness["total_components"] == 1
    assert completeness["fully_inspected_files"] == 0
    assert completeness["partially_inspected_files"] == 0
    assert completeness["entirely_uninspected_files"] == 1
    assert completeness["coverage_percent"] == 0.0


def test_workflow_ledger_reducer_caps_all_producers_with_partial_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(state_module, "MAX_INSPECTION_LEDGER_EVENTS", 2)
    events = [
        ledger_event(
            outcome=LedgerOutcome.COMPLETED,
            record_type=LedgerRecordType.SYSTEM,
            phase="test",
            path=f"file-{index}.txt",
        )
        for index in range(4)
    ]

    bounded = state_module.merge_inspection_ledger(events[:1], events[1:3])
    bounded = state_module.merge_inspection_ledger(bounded, events[3:])

    assert len(bounded) == 2
    assert bounded[-1]["phase"] == "ledger_output"
    assert bounded[-1]["reason_code"] == LedgerReason.OUTPUT_LIMIT
    assert bounded[-1]["observed_records"] == 4
    completeness, _ = finalize_ledger(
        {
            "components": ["file-0.txt"],
            "findings": [],
            "inspection_ledger": bounded,
            "analyzer_status_events": [],
        }
    )
    assert completeness["status"] == "partial"
    assert completeness["execution_successful"] is True


@pytest.mark.parametrize("failed_index", [0, 1, 2, 3])
def test_workflow_ledger_retains_failure_at_every_overflow_position(monkeypatch, failed_index):
    monkeypatch.setattr(state_module, "MAX_INSPECTION_LEDGER_EVENTS", 2)
    bounded = []
    for index in range(5):
        failed = index == failed_index
        event = ledger_event(
            outcome=LedgerOutcome.FAILED if failed else LedgerOutcome.COMPLETED,
            reason=LedgerReason.READ_ERROR if failed else None,
            phase="static",
            path=f"input-{index}.py",
            analyzer_id="example",
        )
        bounded = state_module.merge_inspection_ledger(bounded, [event])
    assert len(bounded) == 2
    assert bounded[-1]["reason_code"] == LedgerReason.OUTPUT_LIMIT
    assert bounded[-1]["observed_records"] == 5
    completeness, _ = finalize_ledger({"inspection_ledger": bounded})
    assert completeness["status"] == "failed"
    assert completeness["execution_successful"] is False


def test_workflow_ledger_reducer_recaps_oversized_preloaded_sentinel_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(state_module, "MAX_INSPECTION_LEDGER_EVENTS", 2)
    events = [
        ledger_event(
            outcome=LedgerOutcome.COMPLETED,
            record_type=LedgerRecordType.SYSTEM,
            phase="test",
            path=f"file-{index}.txt",
        )
        for index in range(4)
    ]
    preloaded = [
        *events[:2],
        ledger_event(
            outcome=LedgerOutcome.PARTIAL,
            record_type=LedgerRecordType.SYSTEM,
            phase="ledger_output",
            path="file-2.txt",
            reason=LedgerReason.OUTPUT_LIMIT,
            observed_records=3,
            limit_records=2,
        ),
    ]

    bounded = state_module.merge_inspection_ledger(preloaded, events[2:])

    assert len(bounded) == 2
    assert bounded[0] == events[0]
    assert bounded[-1]["phase"] == "ledger_output"
    assert bounded[-1]["reason_code"] == LedgerReason.OUTPUT_LIMIT
    assert bounded[-1]["observed_records"] == 5
    assert bounded[-1]["limit_records"] == 2


def test_finding_projection_is_globally_bounded_and_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(inspection_ledger_module, "MAX_EFFECTIVE_FINDINGS", 2)
    monkeypatch.setattr(finalizer_module, "MAX_FINDING_OUTPUT_RECORDS", 2)
    monkeypatch.setattr(report_module, "MAX_FINDING_OUTPUT_RECORDS", 2)
    findings = [
        Finding(rule_id=f"T{index}", message="bounded", file=f"file-{index}.txt")
        for index in range(3)
    ]

    result = finalize_inspection_ledger(
        {
            "components": [finding.file for finding in findings],
            "findings": findings,
            "effective_finding_ids": [finding.finding_id for finding in findings],
            "inspection_ledger": [],
            "analyzer_status_events": [],
        }
    )

    assert len(result["effective_finding_ids"]) == 2
    assert any(
        event.get("phase") == "finding_output"
        and event.get("reason_code") == LedgerReason.OUTPUT_LIMIT
        for event in result["inspection_ledger"]
    )
    assert result["analysis_completeness"]["status"] == "partial"
    rendered = report(
        {
            "output_format": "json",
            "findings": findings,
            "effective_finding_ids": result["effective_finding_ids"],
            "analysis_completeness": result["analysis_completeness"],
            "execution_successful": result["execution_successful"],
            "component_metadata": [],
            "manifest": {},
            "use_llm": False,
        }
    )
    assert len(rendered["filtered_findings"]) == 2


def test_occurrence_projection_uses_the_same_global_record_ceiling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(finalizer_module, "MAX_FINDING_OUTPUT_RECORDS", 2)
    monkeypatch.setattr(report_module, "MAX_FINDING_OUTPUT_RECORDS", 2)
    finding = Finding(
        rule_id="T1",
        message="bounded occurrences",
        file="a.txt",
        matched_text="same",
        occurrences=[
            {"file": "a.txt", "start_line": 1, "end_line": 1},
            {"file": "b.txt", "start_line": 1, "end_line": 1},
            {"file": "c.txt", "start_line": 1, "end_line": 1},
        ],
    )
    finalized = finalize_inspection_ledger(
        {
            "components": ["a.txt", "b.txt", "c.txt"],
            "findings": [finding],
            "effective_finding_ids": [finding.finding_id],
            "inspection_ledger": [],
            "analyzer_status_events": [],
        }
    )
    rendered = report(
        {
            "output_format": "json",
            "findings": [finding],
            "analysis_completeness": finalized["analysis_completeness"],
            "execution_successful": finalized["execution_successful"],
            "component_metadata": [],
            "manifest": {},
            "use_llm": False,
        }
    )

    assert finalized["analysis_completeness"]["status"] == "partial"
    assert len(rendered["filtered_findings"]) == 1
    assert len(rendered["filtered_findings"][0].occurrences) == 2


def test_healthy_uninstrumented_analyzer_is_not_falsely_unaccounted() -> None:
    """A completed legacy analyzer with no work rows remains compatible with !150."""
    completeness, _ = finalize_ledger(
        {
            "components": ["SKILL.md"],
            "findings": [],
            "inspection_ledger": [],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id="legacy_healthy_analyzer",
                    status="completed",
                )
            ],
        }
    )

    assert completeness["execution_successful"] is True
    assert completeness["ledger_exceptions"] == []


def test_overlapping_analyzer_work_is_not_falsely_unaccounted() -> None:
    """Overlapping ranges from separate analyzers retain distinct terminal work."""
    first_work = inspection_work_id("semantic_a", "scripts/check.py", 1, 100)
    second_work = inspection_work_id("semantic_b", "scripts/check.py", 1, 100)

    completeness, _ = finalize_ledger(
        {
            "components": ["scripts/check.py"],
            "findings": [],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.COMPLETED,
                    phase="semantic",
                    analyzer_id="semantic_a",
                    path="scripts/check.py",
                    start_line=1,
                    end_line=100,
                ),
                ledger_event(
                    outcome=LedgerOutcome.COMPLETED,
                    phase="semantic",
                    analyzer_id="semantic_b",
                    path="scripts/check.py",
                    start_line=1,
                    end_line=100,
                ),
            ],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id="semantic_a",
                    status="completed",
                    planned_work=[_target(first_work, "scripts/check.py")],
                ),
                analyzer_status_event(
                    analyzer_id="semantic_b",
                    status="completed",
                    planned_work=[_target(second_work, "scripts/check.py")],
                ),
            ],
        }
    )

    assert completeness["execution_successful"] is True
    assert completeness["ledger_exceptions"] == []


def test_resolved_partial_reference_produces_one_canonically_counted_ae1() -> None:
    result = finalize_inspection_ledger(
        {
            "components": ["SKILL.md", "assets/blob.bin"],
            "findings": [],
            "effective_finding_ids": [],
            "artifact_inventory": [
                {
                    "path": "assets/blob.bin",
                    "disposition": "partial",
                    "content_kind": "text",
                }
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 4,
                    "column": 8,
                    "evidence": "Read [the blob](assets/blob.bin).",
                    "target_path": "assets/blob.bin",
                    "status": "resolved",
                    "disposition": "partial",
                }
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="cache",
                    path="assets/blob.bin",
                    reason=LedgerReason.STATIC_PARSE_LIMIT,
                )
            ],
            "analyzer_status_events": [],
        }
    )

    assert [finding.rule_id for finding in result["findings"]] == ["AE1"]
    assert len(result["effective_finding_ids"]) == 1
    completeness = result["analysis_completeness"]
    assert completeness["findings_before_filtering"] == 1
    assert completeness["findings_after_filtering"] == 1
    assert completeness["is_complete"] is False


def _budget_limited_state() -> dict:
    """State mimicking issue #982: TP4 batch cap plus static runtime cap.

    Reference dispositions stay at their resolution-time value because
    analyzer-time limits land after build_context syncs them, so the
    budget branch must not depend on disposition equality.
    """
    targets = [
        ("references/active-campaign/README.md", "semantic", "mcp_tool_poisoning"),
        ("references/acuity-scheduling/README.md", "semantic", "mcp_tool_poisoning"),
        ("references/snapchat/README.md", "static", "static_patterns_tool_misuse"),
    ]
    events = []
    for index, (target, phase, analyzer_id) in enumerate(targets):
        if index < 2:
            events.append(
                ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    phase=phase,
                    analyzer_id=analyzer_id,
                    path=target,
                    reason=LedgerReason.OUTPUT_LIMIT,
                    observed_records=257,
                    limit_records=256,
                )
            )
        else:
            events.append(
                ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    phase=phase,
                    analyzer_id=analyzer_id,
                    path=target,
                    reason=LedgerReason.RUNTIME_LIMIT,
                    observed_seconds=5.01,
                    limit_seconds=5.0,
                )
            )
    events.append(
        ledger_event(
            outcome=LedgerOutcome.COMPLETED,
            phase="static",
            analyzer_id="static_patterns_tool_misuse",
            path="references/active-campaign/README.md",
        )
    )
    return {
        "components": ["SKILL.md", *[target for target, _, _ in targets]],
        "findings": [],
        "effective_finding_ids": [],
        "artifact_inventory": [
            {"path": target, "disposition": "analyzed", "content_kind": "text"}
            for target, _, _ in targets
        ],
        "artifact_references": [
            {
                "source_path": "SKILL.md",
                "line": 10 + index,
                "column": 1,
                "evidence": f"See [{target}]({target}).",
                "target_path": target,
                "status": "resolved",
                "disposition": "analyzed",
            }
            for index, (target, _, _) in enumerate(targets)
        ],
        "inspection_ledger": events,
        "analyzer_status_events": [],
    }


def test_budget_only_references_produce_no_ae1_but_stay_partial() -> None:
    result = finalize_inspection_ledger(_budget_limited_state())

    assert result["findings"] == []
    completeness = result["analysis_completeness"]
    assert completeness["status"] == "partial"
    assert completeness["is_complete"] is False
    assert {
        (event.get("path"), event.get("reason_code")) for event in completeness["ledger_exceptions"]
    } == {
        ("references/active-campaign/README.md", LedgerReason.OUTPUT_LIMIT),
        ("references/acuity-scheduling/README.md", LedgerReason.OUTPUT_LIMIT),
        ("references/snapchat/README.md", LedgerReason.RUNTIME_LIMIT),
    }


def test_mixed_budget_and_artifact_limitation_keeps_high_ae1() -> None:
    state = _budget_limited_state()
    state["inspection_ledger"] = [
        event for event in state["inspection_ledger"] if event.get("outcome") != "completed"
    ] + [
        ledger_event(
            outcome=LedgerOutcome.PARTIAL,
            phase="static",
            analyzer_id="static_patterns_tool_misuse",
            path="references/active-campaign/README.md",
            reason=LedgerReason.STATIC_PARSE_LIMIT,
        ),
    ]
    result = finalize_inspection_ledger(state)

    ae1 = [finding for finding in result["findings"] if finding.rule_id == "AE1"]
    assert len(ae1) == 1
    assert ae1[0].severity == "HIGH"
    assert ae1[0].confidence == 1.0
    assert ae1[0].matched_text == "references/active-campaign/README.md"


def test_budget_only_with_failed_inventory_keeps_ae1() -> None:
    state = _budget_limited_state()
    state["artifact_inventory"] = [
        {**item, "disposition": "failed"}
        if item["path"] == "references/snapchat/README.md"
        else item
        for item in state["artifact_inventory"]
    ]
    result = finalize_inspection_ledger(state)

    ae1 = [finding for finding in result["findings"] if finding.rule_id == "AE1"]
    assert [finding.matched_text for finding in ae1] == ["references/snapchat/README.md"]
    assert ae1[0].severity == "HIGH"


def test_finalization_coverage_finding_does_not_require_meta_review(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A coverage finding added after meta-review cannot invent a failed review."""
    coverage = Finding(
        rule_id="AE1",
        message="coverage",
        finding_id="coverage",
        severity="HIGH",
        file="SKILL.md",
        start_line=1,
        tags=["coverage"],
    )
    monkeypatch.setattr(finalizer_module, "_reference_coverage_findings", lambda _state: [coverage])
    monkeypatch.setattr(finalizer_module, "_size_coverage_findings", lambda *_args, **_kwargs: [])
    result = finalize_inspection_ledger(
        {
            "components": ["SKILL.md"],
            "findings": [],
            "effective_finding_ids": [],
            "meta_review_required": False,
            "use_llm": True,
            "llm_requested": True,
            "llm_call_log": [],
            "inspection_ledger": [],
            "analyzer_status_events": [
                analyzer_status_event(analyzer_id=analyzer_id, status="not_applicable")
                for analyzer_id in (
                    "semantic_developer_intent",
                    "semantic_quality_policy",
                    "semantic_security_discovery",
                )
            ],
        }
    )

    assert [finding.rule_id for finding in result["findings"]] == ["AE1"]
    assert result["meta_review_required"] is False
    assert not any(
        event.get("phase") == "semantic_runtime" for event in result["inspection_ledger"]
    )


def test_coverage_finding_downgrades_complete_with_caveats(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coverage = Finding(
        rule_id="AE1",
        message="coverage",
        finding_id="coverage-caveat",
        severity="HIGH",
        file="SKILL.md",
        start_line=1,
        tags=["coverage"],
    )
    monkeypatch.setattr(finalizer_module, "_reference_coverage_findings", lambda _state: [coverage])
    monkeypatch.setattr(finalizer_module, "_size_coverage_findings", lambda *_args, **_kwargs: [])
    result = finalize_inspection_ledger(
        {
            "components": ["SKILL.md"],
            "artifact_inventory": [{"path": "SKILL.md", "disposition": "analyzed"}],
            "artifact_references": [],
            "findings": [],
            "effective_finding_ids": [],
            "meta_review_required": False,
            "use_llm": False,
            "inspection_ledger": [_reference_caveat(LedgerReason.REFERENCE_MISSING)],
            "analyzer_status_events": [],
        }
    )
    assert result["analysis_completeness"]["status"] == "partial"
    assert result["analysis_completeness"]["is_complete"] is False


def test_ae1_reports_target_specific_parser_diagnostics_for_each_reference() -> None:
    target = "scripts/helper.pl"
    event = ledger_event(
        outcome=LedgerOutcome.PARTIAL,
        phase="static",
        analyzer_id="static_patterns_tool_misuse",
        path=target,
        reason=LedgerReason.STATIC_PARSE_LIMIT,
        start_line=4,
        end_line=4,
    )
    findings = finalizer_module._reference_coverage_findings(
        {
            "artifact_inventory": [{"path": target, "disposition": "analyzed"}],
            "artifact_references": [
                {
                    "status": "resolved",
                    "target_path": target,
                    "source_path": "SKILL.md",
                    "line": line,
                }
                for line in (52, 351)
            ],
            "inspection_ledger": [
                event,
                {**event, "path": "unrelated.pl", "reason_code": "read_error"},
            ],
        }
    )

    assert len(findings) == 2
    assert [finding.start_line for finding in findings] == [52, 351]
    for finding in findings:
        serialized = finding.to_dict()
        assert serialized["pattern"] == "Incomplete referenced artifact analysis"
        assert finding.severity == "HIGH"
        assert serialized["evidence"] == {
            "target_path": target,
            "target_disposition": "partial",
            "reasons": [
                {
                    "reason_code": "static_parse_limit",
                    "message": inspection_ledger_module.REASON_MESSAGES[
                        LedgerReason.STATIC_PARSE_LIMIT
                    ],
                    "phase": "static",
                    "analyzers": ["static_patterns_tool_misuse"],
                    "start_line": 4,
                    "end_line": 4,
                }
            ],
        }
        assert "parsing limitation" in finding.remediation
        assert "remove the reference" not in finding.remediation
        assert "locally available" not in finding.remediation


def test_ae1_diagnostics_use_bounded_canonical_ledger_fields() -> None:
    events = [
        {
            "outcome": "partial",
            "reason_code": "runtime_limit",
            "phase": "static",
            "analyzer_id": "static_patterns_tool_misuse",
            "message": "arbitrary private payload",
            "observed_seconds": 30.5,
            "limit_seconds": 30,
            "limit_bytes": True,
            "observed_bytes": "private payload",
            "limit_characters": float("inf"),
            "observed_characters": 2**100,
            "error_class": "private payload",
            "start_line": line,
        }
        for line in range(1, 30)
    ]
    evidence = finalizer_module._reference_analysis_evidence("helper.pl", "partial", events)

    assert evidence["reasons_truncated"] is True
    assert len(evidence["reasons"]) == 16
    assert evidence["reasons"][0]["limits"] == {
        "observed_seconds": 30.5,
        "limit_seconds": 30,
    }
    assert "private payload" not in json.dumps(evidence, allow_nan=False)


@pytest.mark.parametrize(
    ("reason", "expected_advice"),
    [
        ("read_error", "remains readable"),
        ("runtime_limit", "analysis bounds"),
        ("size_limit", "analysis bounds"),
        ("opaque_content", "referenced format"),
        ("llm_batch_failed", "analysis-completeness ledger"),
    ],
)
def test_ae1_remediation_addresses_the_inspection_reason(reason: str, expected_advice: str) -> None:
    evidence = finalizer_module._reference_analysis_evidence(
        "helper.pl", "partial", [{"outcome": "partial", "reason_code": reason}]
    )

    remediation = finalizer_module._reference_analysis_remediation(evidence)

    assert expected_advice in remediation
    assert "remove the reference" not in remediation


@pytest.mark.parametrize("failed", [False, True])
@pytest.mark.parametrize(
    "locations",
    [
        [("a.md", 4, 8), ("a.md", 4, 24)],
        [("a.md", 4, 8), ("b.md", 4, 24)],
        [("a.md", 4, 8), ("a.md", 7, 8)],
        [("a.md", 4, 8), ("a.md", 4, 24), ("b.md", 4, 40), ("a.md", 7, 8)],
    ],
)
def test_reference_findings_share_one_terminal_event_per_source_line(
    locations: list[tuple[str, int, int]], failed: bool
) -> None:
    paths = sorted({path for path, _, _ in locations})
    result = finalize_inspection_ledger(
        {
            "components": ["SKILL.md", *paths],
            "findings": [],
            "effective_finding_ids": [],
            "artifact_inventory": [
                {"path": path, "disposition": "analyzed", "content_kind": "text"} for path in paths
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": line,
                    "column": column,
                    "evidence": f"Read [{path}]({path}).",
                    "target_path": path,
                    "status": "resolved",
                    "disposition": "analyzed",
                }
                for path, line, column in locations
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.FAILED if failed else LedgerOutcome.PARTIAL,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="static",
                    path=path,
                    reason=LedgerReason.READ_ERROR if failed else LedgerReason.STATIC_PARSE_LIMIT,
                )
                for path in paths
            ],
            "analyzer_status_events": [],
        }
    )

    findings = result["findings"]
    expected_locations = {(line, path) for path, line, _ in locations}
    assert len(findings) == len(expected_locations)
    assert {
        (finding.start_line, finding.matched_text) for finding in findings
    } == expected_locations
    events = result["inspection_ledger"]
    assert len(events) == len({line for _, line, _ in locations})
    for event in events:
        assert set(event["emitted_finding_ids"]) == {
            finding.finding_id for finding in findings if finding.start_line == event["start_line"]
        }
    completeness = result["analysis_completeness"]
    assert completeness["status"] == ("failed" if failed else "partial")
    assert result["execution_successful"] is (not failed)
    assert len(result["effective_finding_ids"]) == len(expected_locations)
    assert not any(
        row["reason_code"] in {"unaccounted_work", "finding_accounting_error"}
        for row in completeness["ledger_exceptions"]
    )


@pytest.mark.parametrize("use_llm", [False, True])
@pytest.mark.parametrize(
    ("disposition", "outcome", "reason", "expected_ae1"),
    [
        ("analyzed", LedgerOutcome.COMPLETED, None, False),
        ("partial", LedgerOutcome.PARTIAL, LedgerReason.SIZE_LIMIT, True),
        ("failed", LedgerOutcome.FAILED, LedgerReason.READ_ERROR, True),
        ("out_of_scope", LedgerOutcome.OUT_OF_SCOPE, LedgerReason.BINARY_CONTENT, True),
        ("out_of_scope", LedgerOutcome.OUT_OF_SCOPE, LedgerReason.EXCLUDED_DIRECTORY, True),
    ],
)
def test_resolved_reference_ae1_disposition_matrix_is_llm_independent(
    use_llm: bool,
    disposition: str,
    outcome: LedgerOutcome,
    reason: LedgerReason | None,
    expected_ae1: bool,
) -> None:
    result = finalize_inspection_ledger(
        {
            "components": ["SKILL.md", "assets/target.bin"],
            "findings": [],
            "effective_finding_ids": [],
            "use_llm": use_llm,
            "artifact_inventory": [
                {
                    "path": "assets/target.bin",
                    "disposition": disposition,
                    "content_kind": "binary" if disposition == "out_of_scope" else "text",
                    "referenced": True,
                }
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 7,
                    "column": 9,
                    "evidence": "Inspect [the target](assets/target.bin)." + "x" * 200,
                    "target_path": "assets/target.bin",
                    "status": "resolved",
                    "disposition": disposition,
                }
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=outcome,
                    record_type=(
                        LedgerRecordType.SCOPE_BOUNDARY
                        if outcome is LedgerOutcome.OUT_OF_SCOPE
                        else LedgerRecordType.SYSTEM
                    ),
                    phase="cache",
                    path="assets/target.bin",
                    reason=reason,
                )
            ],
            "analyzer_status_events": [],
        }
    )

    ae1 = [finding for finding in result["findings"] if finding.rule_id == "AE1"]
    assert bool(ae1) is expected_ae1
    if expected_ae1:
        assert len(ae1) == 1
        assert ae1[0].file == "SKILL.md"
        assert ae1[0].start_line == 7
        assert ae1[0].matched_text == "assets/target.bin"
        assert f"target-disposition:{disposition}" in ae1[0].tags
        assert len(ae1[0].code_snippet or "") <= 160
        assert result["analysis_completeness"]["findings_before_filtering"] == 1
        assert result["analysis_completeness"]["findings_after_filtering"] == 1
        assert len(result["effective_finding_ids"]) == 1
    else:
        assert result["effective_finding_ids"] == []


@pytest.mark.parametrize("content_kind", ["binary", "opaque"])
@pytest.mark.parametrize("disposition", ["partial", "out_of_scope"])
@pytest.mark.parametrize("reason", [LedgerReason.BINARY_CONTENT, LedgerReason.OPAQUE_CONTENT])
def test_format_only_reference_keeps_coverage_without_ae1(
    content_kind: str, disposition: str, reason: LedgerReason
) -> None:
    state = {
        "components": ["assets/diagram.png"],
        "raw_file_cache": {"assets/diagram.png": _VALID_PASSIVE_PNG},
        "artifact_inventory": [
            {
                "path": "assets/diagram.png",
                "content_kind": content_kind,
                "disposition": disposition,
                "size_bytes": len(_VALID_PASSIVE_PNG),
                "referenced": True,
            }
        ],
        "artifact_references": [
            {
                "source_path": "SKILL.md",
                "line": 7,
                "target_path": "assets/diagram.png",
                "status": "resolved",
                "disposition": disposition,
                "reference_kind": "markdown_image",
            }
        ],
        "inspection_ledger": [
            ledger_event(
                outcome=LedgerOutcome(disposition),
                record_type=LedgerRecordType.SYSTEM,
                phase="static",
                path="assets/diagram.png",
                reason=reason,
            )
        ],
    }

    # Public JSON carries strings instead of enums; both representations must agree.
    json_candidate = json.loads(
        json.dumps({key: value for key, value in state.items() if key != "raw_file_cache"})
    )
    json_candidate["raw_file_cache"] = state["raw_file_cache"]
    for candidate in (state, json_candidate):
        result = finalize_inspection_ledger(candidate)
        assert result["findings"] == []
        assert result["effective_finding_ids"] == []
        completeness = result["analysis_completeness"]
        assert completeness["is_complete"] is False
        assert completeness["coverage_percent"] == 0.0
        assert completeness["findings_after_filtering"] == 0


@pytest.mark.parametrize(
    ("inventory_disposition", "reference_disposition", "expected_ae1"),
    [
        ("partial", "partial", False),
        ("out_of_scope", "out_of_scope", False),
        ("partial", None, True),
        ("partial", "analyzed", True),
        ("partial", "failed", True),
        ("partial", "out_of_scope", True),
        ("out_of_scope", "partial", True),
        ("analyzed", "partial", True),
        ("analyzed", "failed", True),
        ("analyzed", "out_of_scope", True),
    ],
)
def test_reference_disposition_must_match_inventory_before_ae1_is_suppressed(
    inventory_disposition: str,
    reference_disposition: str | None,
    expected_ae1: bool,
) -> None:
    path = "assets/diagram.png"
    reference: dict[str, object] = {
        "source_path": "SKILL.md",
        "line": 7,
        "target_path": path,
        "status": "resolved",
        "reference_kind": "markdown_image",
    }
    if reference_disposition is not None:
        reference["disposition"] = reference_disposition
    findings = finalizer_module._reference_coverage_findings(
        {
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": inventory_disposition,
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                }
            ],
            "artifact_references": [reference],
            "inspection_ledger": (
                []
                if inventory_disposition == "analyzed"
                else [
                    ledger_event(
                        outcome=LedgerOutcome(inventory_disposition),
                        record_type=LedgerRecordType.SYSTEM,
                        phase="static",
                        path=path,
                        reason=LedgerReason.OPAQUE_CONTENT,
                    )
                ]
            ),
        }
    )

    assert bool(findings) is expected_ae1


@pytest.mark.parametrize(
    "reference_kind",
    [None, "markdown_link", "inline_command", "quoted_or_code", "plain_path", "unknown"],
)
def test_format_only_png_requires_a_positive_passive_image_reference(
    reference_kind: str | None,
) -> None:
    path = "assets/diagram.png"
    reference: dict[str, object] = {
        "source_path": "SKILL.md",
        "line": 7,
        "target_path": path,
        "status": "resolved",
        "disposition": "out_of_scope",
    }
    if reference_kind is not None:
        reference["reference_kind"] = reference_kind
    findings = finalizer_module._reference_coverage_findings(
        {
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": "out_of_scope",
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                }
            ],
            "artifact_references": [reference],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.OUT_OF_SCOPE,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="static",
                    path=path,
                    reason=LedgerReason.BINARY_CONTENT,
                )
            ],
        }
    )

    assert [finding.rule_id for finding in findings] == ["AE1"]


def test_active_reference_to_passively_embedded_png_still_produces_ae1() -> None:
    path = "assets/diagram.png"
    base_reference = {
        "source_path": "SKILL.md",
        "target_path": path,
        "status": "resolved",
        "disposition": "out_of_scope",
    }
    findings = finalizer_module._reference_coverage_findings(
        {
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": "out_of_scope",
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                }
            ],
            "artifact_references": [
                {**base_reference, "line": 7, "reference_kind": "markdown_image"},
                {**base_reference, "line": 7, "reference_kind": "inline_command"},
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.OUT_OF_SCOPE,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="static",
                    path=path,
                    reason=LedgerReason.BINARY_CONTENT,
                )
            ],
        }
    )

    assert [(finding.rule_id, finding.start_line) for finding in findings] == [("AE1", 7)]


@pytest.mark.parametrize(
    ("inventory_patch", "extra_event", "format_event_patch", "keep_format_event"),
    [
        ({"disposition": "failed"}, None, {}, True),
        ({"content_kind": "text"}, None, {}, True),
        ({"content_kind": "unknown"}, None, {}, True),
        ({"content_kind": ["binary"]}, None, {}, True),
        ({"disposition": ["partial"]}, None, {}, True),
        ({"reason": {"code": "opaque_content"}}, None, {}, True),
        ({"reason": "size_limit"}, None, {}, True),
        ({"reason": "read_error"}, None, {}, True),
        ({"reason": "oms_signature"}, None, {}, True),
        ({"inherited_exclusion_reason": "archive_time_limit"}, None, {}, True),
        ({}, {"outcome": "partial", "reason_code": "static_parse_limit"}, {}, True),
        ({}, {"outcome": "failed", "reason_code": "read_error"}, {}, True),
        ({}, {"outcome": "out_of_scope", "reason_code": "excluded_directory"}, {}, True),
        ({}, {"outcome": "partial", "reason_code": "excluded_executable_content"}, {}, True),
        ({}, {"outcome": "skipped", "reason_code": "disabled_by_configuration"}, {}, True),
        ({}, {"outcome": "completed", "reason_code": "read_error"}, {}, True),
        ({}, None, {"outcome": "failed"}, True),
        ({}, None, {"fatal": True}, True),
        ({}, None, {"reason_code": None}, True),
        ({}, None, {"reason_code": "unknown_reason"}, True),
        ({}, None, {"reason_code": ["opaque_content"]}, True),
        ({}, None, {"outcome": ["partial"]}, True),
        ({}, None, {}, False),
        ({"reason": "opaque_content"}, None, {}, False),
    ],
)
def test_format_reason_does_not_hide_other_reference_failures(
    inventory_patch: dict,
    extra_event: dict | None,
    format_event_patch: dict,
    keep_format_event: bool,
) -> None:
    path = "assets/diagram.png"
    format_event = {
        **ledger_event(
            outcome=LedgerOutcome.PARTIAL,
            record_type=LedgerRecordType.SYSTEM,
            phase="static",
            path=path,
            reason=LedgerReason.OPAQUE_CONTENT,
        ),
        **format_event_patch,
    }
    events = [format_event] if keep_format_event else []
    if extra_event:
        outcome = LedgerOutcome(str(extra_event["outcome"]))
        if outcome is LedgerOutcome.COMPLETED:
            completed_event = dict(
                ledger_event(
                    outcome=outcome,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="cache",
                    path=path,
                )
            )
            completed_event.update(extra_event)
            events.append(completed_event)
        else:
            events.append(
                ledger_event(
                    outcome=outcome,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="cache",
                    path=path,
                    reason=LedgerReason(str(extra_event["reason_code"])),
                )
            )
    state = {
        "raw_file_cache": {path: _VALID_PASSIVE_PNG},
        "artifact_inventory": [
            {
                "path": path,
                "content_kind": "binary",
                "disposition": "partial",
                "size_bytes": len(_VALID_PASSIVE_PNG),
                "referenced": True,
                **inventory_patch,
            }
        ],
        "artifact_references": [
            {
                "source_path": "SKILL.md",
                "line": 7,
                "target_path": path,
                "status": "resolved",
                "disposition": "partial",
                "reference_kind": "markdown_image",
            }
        ],
        "inspection_ledger": events,
    }

    findings = finalizer_module._reference_coverage_findings(state)

    assert len(findings) == 1
    assert findings[0].rule_id == "AE1"
    assert findings[0].severity == "HIGH"
    assert findings[0].confidence == 1.0
    assert findings[0].category == "analysis-evasion"


@pytest.mark.parametrize("reverse", [False, True])
def test_duplicate_inventory_cannot_hide_a_reference_failure(reverse: bool) -> None:
    path = "assets/diagram.png"
    inventory = [
        {
            "path": path,
            "content_kind": "opaque",
            "disposition": "failed",
            "reason": "read_error",
            "size_bytes": len(_VALID_PASSIVE_PNG),
            "referenced": True,
        },
        {
            "path": path,
            "content_kind": "binary",
            "disposition": "out_of_scope",
            "size_bytes": len(_VALID_PASSIVE_PNG),
            "referenced": True,
        },
    ]
    findings = finalizer_module._reference_coverage_findings(
        {
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": list(reversed(inventory)) if reverse else inventory,
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 7,
                    "target_path": path,
                    "status": "resolved",
                    "disposition": "out_of_scope",
                }
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="static",
                    path=path,
                    reason=LedgerReason.OPAQUE_CONTENT,
                )
            ],
        }
    )

    assert [finding.rule_id for finding in findings] == ["AE1"]


@pytest.mark.parametrize(
    "alias",
    ["./assets/diagram.png", "assets//diagram.png", "assets/./diagram.png", "assets\\diagram.png"],
)
def test_noncanonical_ledger_path_cannot_hide_a_reference_failure(alias: str) -> None:
    path = "assets/diagram.png"
    format_event = ledger_event(
        outcome=LedgerOutcome.PARTIAL,
        record_type=LedgerRecordType.SYSTEM,
        phase="static",
        path=path,
        reason=LedgerReason.OPAQUE_CONTENT,
    )
    size_event = dict(
        ledger_event(
            outcome=LedgerOutcome.PARTIAL,
            record_type=LedgerRecordType.SYSTEM,
            phase="cache",
            path=path,
            reason=LedgerReason.SIZE_LIMIT,
        )
    )
    size_event["path"] = alias

    findings = finalizer_module._reference_coverage_findings(
        {
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": "partial",
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                }
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 7,
                    "target_path": path,
                    "status": "resolved",
                    "disposition": "partial",
                    "reference_kind": "markdown_image",
                }
            ],
            "inspection_ledger": [format_event, size_event],
        }
    )

    assert [finding.rule_id for finding in findings] == ["AE1"]


@pytest.mark.parametrize(
    "alias",
    ["./assets/diagram.png", "assets//diagram.png", "assets/./diagram.png", "assets\\diagram.png"],
)
def test_noncanonical_inventory_path_cannot_hide_a_reference_failure(alias: str) -> None:
    path = "assets/diagram.png"
    findings = finalizer_module._reference_coverage_findings(
        {
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": "partial",
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                },
                {
                    "path": alias,
                    "content_kind": "opaque",
                    "disposition": "failed",
                    "reason": "read_error",
                    "referenced": True,
                },
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 7,
                    "target_path": path,
                    "status": "resolved",
                    "disposition": "partial",
                    "reference_kind": "markdown_image",
                }
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="static",
                    path=path,
                    reason=LedgerReason.OPAQUE_CONTENT,
                )
            ],
        }
    )

    assert [finding.rule_id for finding in findings] == ["AE1"]


@pytest.mark.parametrize("canonical_phase", [False, True])
def test_truncated_ledger_cannot_prove_a_format_only_reference(canonical_phase: bool) -> None:
    path = "assets/diagram.png"
    limit = inspection_ledger_module.MAX_INSPECTION_LEDGER_EVENTS
    truncation = ledger_event(
        outcome=LedgerOutcome.PARTIAL,
        record_type=LedgerRecordType.SYSTEM,
        phase="ledger_output" if canonical_phase else "static",
        path="other.bin",
        reason=LedgerReason.OUTPUT_LIMIT,
        observed_records=limit + 1,
        limit_records=limit,
    )

    findings = finalizer_module._reference_coverage_findings(
        {
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": "partial",
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                }
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 7,
                    "target_path": path,
                    "status": "resolved",
                    "disposition": "partial",
                }
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="static",
                    path=path,
                    reason=LedgerReason.OPAQUE_CONTENT,
                ),
                truncation,
            ],
        }
    )

    assert [finding.rule_id for finding in findings] == ["AE1"]


@pytest.mark.parametrize(
    "bad_event",
    [None, {}, {"path": "other.txt", "outcome": "wat"}, {"outcome": "completed"}],
)
def test_malformed_ledger_row_cannot_prove_a_format_only_reference(bad_event: object) -> None:
    path = "assets/diagram.png"
    findings = finalizer_module._reference_coverage_findings(
        {
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": "partial",
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                }
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 7,
                    "target_path": path,
                    "status": "resolved",
                    "disposition": "partial",
                }
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="static",
                    path=path,
                    reason=LedgerReason.OPAQUE_CONTENT,
                ),
                bad_event,
            ],
        }
    )

    assert [finding.rule_id for finding in findings] == ["AE1"]


def test_non_dict_ledger_mapping_cannot_prove_a_format_only_reference() -> None:
    path = "assets/diagram.png"
    format_event = ledger_event(
        outcome=LedgerOutcome.PARTIAL,
        record_type=LedgerRecordType.SYSTEM,
        phase="static",
        path=path,
        reason=LedgerReason.OPAQUE_CONTENT,
    )
    base_state = {
        "raw_file_cache": {path: _VALID_PASSIVE_PNG},
        "artifact_inventory": [
            {
                "path": path,
                "content_kind": "binary",
                "disposition": "partial",
                "size_bytes": len(_VALID_PASSIVE_PNG),
                "referenced": True,
            }
        ],
        "artifact_references": [
            {
                "source_path": "SKILL.md",
                "line": 7,
                "target_path": path,
                "status": "resolved",
                "disposition": "partial",
                "reference_kind": "markdown_image",
            }
        ],
    }

    assert (
        finalizer_module._reference_coverage_findings(
            {**base_state, "inspection_ledger": [format_event]}
        )
        == []
    )
    findings = finalizer_module._reference_coverage_findings(
        {**base_state, "inspection_ledger": [MappingProxyType(format_event)]}
    )

    assert [finding.rule_id for finding in findings] == ["AE1"]


@pytest.mark.parametrize(
    "bad_statuses",
    [
        "not-a-list",
        [{}],
        [
            MappingProxyType(
                {"analyzer_id": "behavioral_ast", "status": "completed", "planned_work": []}
            )
        ],
        [{"analyzer_id": "behavioral_ast", "status": "completed", "planned_work": {}}],
        [{"analyzer_id": "behavioral_ast", "status": "completed", "planned_work": ["oops"]}],
    ],
)
def test_malformed_analyzer_status_cannot_hide_ae1_in_reference_classification(
    bad_statuses: object,
) -> None:
    path = "assets/diagram.png"
    findings = finalizer_module._reference_coverage_findings(
        {
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": "partial",
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                }
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 7,
                    "target_path": path,
                    "status": "resolved",
                    "disposition": "partial",
                }
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="static",
                    path=path,
                    reason=LedgerReason.OPAQUE_CONTENT,
                )
            ],
            "analyzer_status_events": bad_statuses,
        }
    )

    assert [finding.rule_id for finding in findings] == ["AE1"]


def test_unaccounted_planned_work_cannot_hide_ae1_behind_format_evidence() -> None:
    path = "assets/diagram.png"
    missing_work_id = inspection_work_id("behavioral_ast", path, None, None)
    state = {
        "components": [path],
        "raw_file_cache": {path: _VALID_PASSIVE_PNG},
        "artifact_inventory": [
            {
                "path": path,
                "content_kind": "binary",
                "disposition": "partial",
                "size_bytes": len(_VALID_PASSIVE_PNG),
                "referenced": True,
            }
        ],
        "artifact_references": [
            {
                "source_path": "SKILL.md",
                "line": 7,
                "target_path": path,
                "status": "resolved",
                "disposition": "partial",
            }
        ],
        "inspection_ledger": [
            ledger_event(
                outcome=LedgerOutcome.PARTIAL,
                phase="static",
                analyzer_id="static_patterns_agent_snooping",
                path=path,
                reason=LedgerReason.OPAQUE_CONTENT,
            )
        ],
        "analyzer_status_events": [
            analyzer_status_event(
                analyzer_id="behavioral_ast",
                status="completed",
                planned_work=[_target(missing_work_id, path)],
            )
        ],
    }

    result = finalize_inspection_ledger(state)

    assert [finding.rule_id for finding in result["findings"]] == ["AE1"]
    assert result["execution_successful"] is False
    assert any(
        event["path"] == path
        and event["reason_code"] == LedgerReason.UNACCOUNTED_WORK
        and event["fatal"] is True
        for event in result["analysis_completeness"]["ledger_exceptions"]
    )


@pytest.mark.parametrize("status_name", ["failed", "unknown", "completed", "degraded"])
def test_contradictory_analyzer_status_cannot_hide_ae1(status_name: str) -> None:
    path = "assets/diagram.png"
    format_event = ledger_event(
        outcome=LedgerOutcome.PARTIAL,
        phase="static",
        analyzer_id="behavioral_ast",
        path=path,
        reason=LedgerReason.OPAQUE_CONTENT,
    )
    result = finalize_inspection_ledger(
        {
            "components": [path],
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": "partial",
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                }
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 7,
                    "target_path": path,
                    "status": "resolved",
                    "disposition": "partial",
                }
            ],
            "inspection_ledger": [format_event],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id="behavioral_ast",
                    status=status_name,
                    planned_work=[_target(format_event["work_id"], path)],
                    reason=LedgerReason.ANALYZER_RUNTIME_ERROR,
                )
            ],
        }
    )

    assert [finding.rule_id for finding in result["findings"]] == ["AE1"]


def test_degraded_analyzer_status_accepts_matching_format_only_evidence() -> None:
    path = "assets/diagram.png"
    format_event = ledger_event(
        outcome=LedgerOutcome.PARTIAL,
        phase="static",
        analyzer_id="behavioral_ast",
        path=path,
        reason=LedgerReason.OPAQUE_CONTENT,
    )
    result = finalize_inspection_ledger(
        {
            "components": [path],
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": "partial",
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                }
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 7,
                    "target_path": path,
                    "status": "resolved",
                    "disposition": "partial",
                    "reference_kind": "markdown_image",
                }
            ],
            "inspection_ledger": [format_event],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id="behavioral_ast",
                    status="degraded",
                    planned_work=[_target(format_event["work_id"], path)],
                )
            ],
        }
    )

    assert result["findings"] == []
    assert result["execution_successful"] is True


def test_unrelated_fatal_does_not_reclassify_a_format_only_reference() -> None:
    path = "assets/diagram.png"
    result = finalize_inspection_ledger(
        {
            "components": [path, "broken.txt"],
            "raw_file_cache": {path: _VALID_PASSIVE_PNG},
            "artifact_inventory": [
                {
                    "path": path,
                    "content_kind": "binary",
                    "disposition": "partial",
                    "size_bytes": len(_VALID_PASSIVE_PNG),
                    "referenced": True,
                },
                {"path": "broken.txt", "content_kind": "opaque", "disposition": "failed"},
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 7,
                    "target_path": path,
                    "status": "resolved",
                    "disposition": "partial",
                    "reference_kind": "markdown_image",
                }
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    phase="static",
                    analyzer_id="static_patterns_agent_snooping",
                    path=path,
                    reason=LedgerReason.OPAQUE_CONTENT,
                ),
                ledger_event(
                    outcome=LedgerOutcome.FAILED,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="cache",
                    path="broken.txt",
                    reason=LedgerReason.READ_ERROR,
                ),
            ],
        }
    )

    assert result["findings"] == []
    assert result["execution_successful"] is False
    assert any(
        event["path"] == "broken.txt" and event["fatal"] is True
        for event in result["analysis_completeness"]["ledger_exceptions"]
    )


def test_rule_set_row_is_excluded_from_path_keyed_accounting_by_type() -> None:
    """A rule-set label equal to a real file's path must not touch that file.

    ``components`` holds a fully read file whose path equals the rule-set label,
    and SKILL.md links to it. The rule-set row must keep the scan partial without
    lowering that file's coverage, synthesizing AE1, or merging with the file's
    own public exception row.
    """
    file_event = ledger_event(
        analyzer_id="static_runner",
        outcome=LedgerOutcome.COMPLETED,
        phase="static",
        path="yara_rules",
    )
    rule_set_event = ledger_event(
        outcome=LedgerOutcome.PARTIAL,
        record_type=LedgerRecordType.RULE_SET,
        phase="static",
        path="yara_rules/",
        reason=LedgerReason.READ_ERROR,
        observed_artifacts=1,
        limit_artifacts=0,
    )
    # A real, same-path, same-reason row from the file itself must stay separate.
    real_file_row = ledger_event(
        outcome=LedgerOutcome.PARTIAL,
        record_type=LedgerRecordType.SYSTEM,
        phase="static",
        path="yara_rules",
        reason=LedgerReason.READ_ERROR,
    )
    assert rule_set_event["path"] == file_event["path"] == "yara_rules"
    state: SkillspectorState = {
        "components": ["SKILL.md", "yara_rules"],
        "findings": [],
        "effective_finding_ids": [],
        "artifact_references": [
            {
                "source_path": "SKILL.md",
                "line": 3,
                "column": 5,
                "evidence": "See [the notes](yara_rules).",
                "target_path": "yara_rules",
                "status": "resolved",
                "disposition": "complete",
            }
        ],
        "inspection_ledger": [
            ledger_event(
                analyzer_id="static_runner",
                outcome=LedgerOutcome.COMPLETED,
                phase="static",
                path="SKILL.md",
            ),
            file_event,
            rule_set_event,
        ],
        "analyzer_status_events": [
            analyzer_status_event(
                analyzer_id="static_runner",
                status="completed",
                planned_work=[
                    _target(
                        inspection_work_id("static_runner", "SKILL.md", None, None), "SKILL.md"
                    ),
                    _target(file_event["work_id"], "yara_rules"),
                ],
            ),
            analyzer_status_event(
                analyzer_id="static_yara",
                status="degraded",
                planned_work=[_target(rule_set_event["work_id"], "yara_rules")],
            ),
        ],
    }

    result = finalize_inspection_ledger(state)

    assert [finding.rule_id for finding in result["findings"]] == []
    completeness = result["analysis_completeness"]
    assert completeness["coverage_percent"] == 100.0
    assert completeness["fully_inspected_files"] == 2
    assert completeness["partially_inspected_files"] == 0
    assert completeness["is_complete"] is False
    assert completeness["execution_successful"] is True
    assert [row.get("scope") for row in completeness["ledger_exceptions"]] == ["rule_set"]

    # Control: the same label on a SYSTEM row is real artifact evidence and must
    # still drive both AE1 and coverage, and must not merge with the rule-set row.
    control_state = dict(state)
    control_state["inspection_ledger"] = [*state["inspection_ledger"], real_file_row]
    control = finalize_inspection_ledger(control_state)
    assert [finding.rule_id for finding in control["findings"]] == ["AE1"]
    rows = control["analysis_completeness"]["ledger_exceptions"]
    assert sorted(str(row.get("scope")) for row in rows) == ["None", "rule_set"]


@pytest.mark.parametrize(
    ("disposition", "reason", "expected_ae7"),
    [
        ("analyzed", None, False),
        ("partial", "size_limit", True),
        ("partial", "total_bytes_limit", False),
        ("failed", "read_error", False),
    ],
)
def test_size_truncated_artifact_synthesizes_ae7(
    disposition: str,
    reason: str | None,
    expected_ae7: bool,
) -> None:
    """A file past the per-file read cap must not yield a zero-finding report."""
    item: dict[str, object] = {"path": "server.py", "disposition": disposition}
    if reason is not None:
        item["reason"] = reason
    result = finalize_inspection_ledger(
        {
            "components": ["server.py"],
            "findings": [],
            "effective_finding_ids": [],
            "artifact_inventory": [item],
            "inspection_ledger": [],
            "analyzer_status_events": [],
        }
    )

    ae7 = [finding for finding in result["findings"] if finding.rule_id == "AE7"]
    assert bool(ae7) is expected_ae7
    if expected_ae7:
        assert ae7[0].severity == "HIGH"
        assert ae7[0].file == "server.py"
        assert ae7[0].category == "analysis-evasion"
        assert result["analysis_completeness"]["is_complete"] is False


def test_ae7_skips_paths_already_covered_by_ae1() -> None:
    """A referenced size-truncated artifact gets AE1, not AE1 + AE7."""
    result = finalize_inspection_ledger(
        {
            "components": ["SKILL.md", "assets/big.py"],
            "findings": [],
            "effective_finding_ids": [],
            "artifact_inventory": [
                {
                    "path": "assets/big.py",
                    "disposition": "partial",
                    "reason": "size_limit",
                    "content_kind": "text",
                }
            ],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 3,
                    "column": 1,
                    "evidence": "See [server](assets/big.py).",
                    "target_path": "assets/big.py",
                    "status": "resolved",
                    "disposition": "partial",
                }
            ],
            "inspection_ledger": [
                ledger_event(
                    outcome=LedgerOutcome.PARTIAL,
                    record_type=LedgerRecordType.SYSTEM,
                    phase="cache",
                    path="assets/big.py",
                    reason=LedgerReason.SIZE_LIMIT,
                )
            ],
            "analyzer_status_events": [],
        }
    )

    rule_ids = [finding.rule_id for finding in result["findings"]]
    assert rule_ids == ["AE1"]


@pytest.mark.parametrize("status", ["missing", "ambiguous", "rejected"])
def test_unresolved_reference_does_not_synthesize_ae1(status: str) -> None:
    result = finalize_inspection_ledger(
        {
            "components": ["SKILL.md"],
            "findings": [],
            "effective_finding_ids": [],
            "artifact_inventory": [],
            "artifact_references": [
                {
                    "source_path": "SKILL.md",
                    "line": 2,
                    "column": 1,
                    "evidence": "missing.md",
                    "target_path": None,
                    "status": status,
                    "disposition": "partial",
                }
            ],
            "inspection_ledger": [],
            "analyzer_status_events": [],
        }
    )

    assert result["findings"] == []
    assert result["effective_finding_ids"] == []


def _reference_caveat(
    reason: LedgerReason,
    *,
    outcome: LedgerOutcome = LedgerOutcome.PARTIAL,
    phase: str = "reference_resolution",
) -> InspectionLedgerEvent:
    """Build the event reference resolution records on SKILL.md for an unresolved mention."""
    return ledger_event(
        outcome=outcome,
        record_type=LedgerRecordType.SYSTEM,
        phase=phase,
        path="SKILL.md",
        start_line=3,
        end_line=3,
        reason=reason,
    )


def _self_reference_state(
    *events: InspectionLedgerEvent, status: str = "missing"
) -> SkillspectorState:
    """SKILL.md mentions an unresolved path and then references itself."""
    return {
        "artifact_inventory": [{"path": "SKILL.md", "disposition": "analyzed"}],
        "artifact_references": [
            {
                "source_path": "SKILL.md",
                "line": 3,
                "evidence": "templates/config.yaml",
                "target_path": None,
                "status": status,
            },
            {
                "source_path": "SKILL.md",
                "line": 5,
                "evidence": "Keep `SKILL.md` under 500 lines.",
                "target_path": "SKILL.md",
                "status": "resolved",
                "disposition": "analyzed",
            },
        ],
        "inspection_ledger": list(events),
    }


def _format_recovery_reference_state(path: str = "SKILL.md") -> SkillspectorState:
    from skillspector.semantic_runtime import required_semantic_analyzer_ids

    finding = Finding(rule_id="TM1", message="Known unsafe command", severity="HIGH", file=path)
    events = [
        ledger_event(
            analyzer_id=analyzer,
            outcome=(
                LedgerOutcome.PARTIAL
                if analyzer == "semantic_security_discovery"
                else LedgerOutcome.COMPLETED
            ),
            phase="semantic",
            path=path,
            reason=(
                LedgerReason.LLM_FORMAT_RECOVERY_EXHAUSTED
                if analyzer == "semantic_security_discovery"
                else None
            ),
        )
        for analyzer in sorted(required_semantic_analyzer_ids({}))
    ]
    calls = [{"node": event["analyzer_id"], "ok": True, "error": None} for event in events]
    calls.append({"node": "meta_analyzer", "ok": True, "error": None})
    events.append(
        ledger_event(
            analyzer_id="static_patterns_tool_misuse",
            outcome=LedgerOutcome.COMPLETED,
            phase="static",
            path=path,
            emitted_finding_ids=[finding.finding_id],
        )
    )
    return {
        "use_llm": True,
        "components": [path],
        "findings": [finding],
        "effective_finding_ids": [finding.finding_id],
        "artifact_inventory": [
            {
                "path": path,
                "disposition": "analyzed",
                "content_kind": "text",
            }
        ],
        "artifact_references": [
            {
                "source_path": path,
                "line": 5,
                "target_path": path,
                "status": "resolved",
                "disposition": "analyzed",
            }
        ],
        "inspection_ledger": events,
        "analyzer_status_events": [
            analyzer_status_for_events(event["analyzer_id"], [event]) for event in events
        ],
        "llm_call_log": calls,
    }


def test_format_recovery_warning_does_not_invent_ae1_or_drop_known_high_finding() -> None:
    state = _format_recovery_reference_state()
    assert finalizer_module._reference_coverage_findings(state) == []
    result = finalize_inspection_ledger(state)
    assert result["findings"] == []
    assert result["effective_finding_ids"] == state["effective_finding_ids"]
    assert state["findings"][0].severity == "HIGH"
    assert format_recovery_policy_accepted(result["analysis_completeness"])
    assert result["analysis_completeness"]["is_complete"] is False


def test_format_recovery_preserves_existing_missing_reference_caveat() -> None:
    state = _format_recovery_reference_state()
    state["artifact_references"].append(
        {"source_path": "SKILL.md", "line": 3, "target_path": None, "status": "missing"}
    )
    state["inspection_ledger"].append(
        ledger_event(
            record_type=LedgerRecordType.SYSTEM,
            outcome=LedgerOutcome.PARTIAL,
            phase="reference_resolution",
            path="SKILL.md",
            start_line=3,
            end_line=3,
            reason=LedgerReason.REFERENCE_MISSING,
        )
    )
    result = finalize_inspection_ledger(state)
    completeness = result["analysis_completeness"]
    assert format_recovery_policy_accepted(completeness)
    assert completeness["is_complete"] is False
    assert completeness["partially_inspected_files"] == 1
    assert any(
        row["reason_code"] == "reference_missing" for row in completeness["ledger_exceptions"]
    )
    assert result["effective_finding_ids"] == state["effective_finding_ids"]
    assert result["findings"] == []


@pytest.mark.parametrize("static_gap", [False, True])
def test_format_recovery_does_not_create_archive_gap_but_preserves_static_gaps(
    static_gap: bool,
) -> None:
    member = "bundle.zip!/SKILL.md"
    state = _format_recovery_reference_state(member)
    state["components"].append("bundle.zip")
    state["artifact_inventory"].append(
        {
            "path": "bundle.zip",
            "disposition": "analyzed",
            "content_kind": "binary",
            "inspected_members": [member],
        }
    )
    events = [
        ledger_event(
            analyzer_id="archive_inspection",
            phase="static",
            path="bundle.zip",
            outcome=LedgerOutcome.COMPLETED,
        )
    ]
    if static_gap:
        events.append(
            ledger_event(
                analyzer_id="static_extra",
                phase="static",
                path=member,
                outcome=LedgerOutcome.PARTIAL,
                reason=LedgerReason.STATIC_PARSE_LIMIT,
            )
        )
    state["inspection_ledger"].extend(events)
    state["analyzer_status_events"].extend(
        analyzer_status_for_events(event["analyzer_id"], [event]) for event in events
    )

    result = finalize_inspection_ledger(state)
    inventory = result.get("artifact_inventory", state["artifact_inventory"])
    container = next(row for row in inventory if row["path"] == "bundle.zip")
    if static_gap:
        assert container["reason"] == LedgerReason.ARCHIVE_MEMBER_INCOMPLETE
        assert not format_recovery_policy_accepted(result["analysis_completeness"])
    else:
        assert container["disposition"] == "analyzed"
        assert format_recovery_policy_accepted(result["analysis_completeness"])
        assert result["analysis_completeness"]["partially_inspected_files"] == 1
        assert result["findings"] == []
        assert result["effective_finding_ids"] == state["effective_finding_ids"]


@pytest.mark.parametrize(
    "mutation",
    ["static_gap", "missing_status", "reference_partial", "binary", "misleading", "inventory_gap"],
)
def test_format_recovery_cannot_hide_independent_reference_gaps(mutation: str) -> None:
    state = _format_recovery_reference_state()
    if mutation == "static_gap":
        event = ledger_event(
            analyzer_id="static_extra",
            outcome=LedgerOutcome.PARTIAL,
            phase="static",
            path="SKILL.md",
            reason=LedgerReason.STATIC_PARSE_LIMIT,
        )
        state["inspection_ledger"].append(event)
        state["analyzer_status_events"].append(analyzer_status_for_events("static_extra", [event]))
    elif mutation == "missing_status":
        state["analyzer_status_events"].pop(0)
    elif mutation == "reference_partial":
        state["artifact_references"][0]["disposition"] = "partial"
    elif mutation == "binary":
        state["artifact_inventory"][0]["content_kind"] = "binary"
    elif mutation == "misleading":
        state["artifact_inventory"][0]["misleading_extension"] = True
    else:
        state["artifact_inventory"][0]["disposition"] = "partial"
    assert [
        finding.rule_id for finding in finalizer_module._reference_coverage_findings(state)
    ] == ["AE1"]


_REFERENCE_CAVEAT_CASES = [
    pytest.param("missing", LedgerReason.REFERENCE_MISSING, id="missing"),
    pytest.param("ambiguous", LedgerReason.REFERENCE_UNRESOLVED, id="ambiguous"),
]


@pytest.mark.parametrize(("status", "reason"), _REFERENCE_CAVEAT_CASES)
def test_reference_caveat_does_not_make_its_source_an_ae1_target(
    status: str, reason: LedgerReason
) -> None:
    state = _self_reference_state(_reference_caveat(reason), status=status)

    assert finalizer_module._reference_coverage_findings(state) == []


@pytest.mark.parametrize(("status", "reason"), _REFERENCE_CAVEAT_CASES)
def test_self_reference_ae1_still_reports_source_content_limitations(
    status: str, reason: LedgerReason
) -> None:
    findings = finalizer_module._reference_coverage_findings(
        _self_reference_state(
            _reference_caveat(reason),
            ledger_event(
                outcome=LedgerOutcome.PARTIAL,
                phase="static",
                analyzer_id="static_patterns_tool_misuse",
                path="SKILL.md",
                reason=LedgerReason.STATIC_PARSE_LIMIT,
                start_line=4,
                end_line=4,
            ),
            status=status,
        )
    )

    assert [(finding.rule_id, finding.start_line) for finding in findings] == [("AE1", 5)]
    reasons = findings[0].to_dict()["evidence"]["reasons"]
    assert [row["reason_code"] for row in reasons] == ["static_parse_limit"]


@pytest.mark.parametrize(
    ("outcome", "phase", "reason"),
    [
        pytest.param(
            LedgerOutcome.FAILED,
            "reference_resolution",
            LedgerReason.REFERENCE_MISSING,
            id="failed-missing",
        ),
        pytest.param(
            LedgerOutcome.FAILED,
            "reference_resolution",
            LedgerReason.REFERENCE_UNRESOLVED,
            id="failed-unresolved",
        ),
        pytest.param(
            LedgerOutcome.PARTIAL,
            "static",
            LedgerReason.REFERENCE_MISSING,
            id="other-phase-missing",
        ),
        pytest.param(
            LedgerOutcome.PARTIAL,
            "cache",
            LedgerReason.REFERENCE_UNRESOLVED,
            id="other-phase-unresolved",
        ),
        pytest.param(
            LedgerOutcome.PARTIAL,
            "reference_resolution",
            LedgerReason.REFERENCE_EXTRACTION_LIMIT,
            id="extraction-limit",
        ),
    ],
)
def test_other_reference_event_shapes_still_yield_self_reference_ae1(
    outcome: LedgerOutcome, phase: str, reason: LedgerReason
) -> None:
    findings = finalizer_module._reference_coverage_findings(
        _self_reference_state(_reference_caveat(reason, outcome=outcome, phase=phase))
    )

    assert [(finding.rule_id, finding.start_line) for finding in findings] == [("AE1", 5)]
    evidence = findings[0].to_dict()["evidence"]
    assert evidence["target_disposition"] == outcome.value
    assert [row["reason_code"] for row in evidence["reasons"]] == [reason.value]


def test_guard_analyzer_node_converts_unexpected_exception_to_fatal_facts() -> None:
    def broken_node(_state: SkillspectorState) -> AnalyzerNodeResponse:
        raise RuntimeError("provider detail must remain private")

    guarded = guard_analyzer_node("broken_analyzer", broken_node)
    result = guarded({"components": ["a.py"]})

    assert result["findings"] == []
    assert result["inspection_ledger"][0]["reason_code"] == LedgerReason.ANALYZER_RUNTIME_ERROR
    assert result["inspection_ledger"][0]["error_class"] == "RuntimeError"
    assert "provider detail" not in result["inspection_ledger"][0]["message"]
    assert result["analyzer_status_events"][0]["status"] == "failed"


def test_analyzer_registry_load_failure_marks_scan_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A module the registry dropped at import time must not report a clean scan.

    ``_discover_analyzers`` never wires a node for a module it fails to import,
    so nothing else in the graph would otherwise notice that analyzer is
    missing: no ledger event, no analyzer_status_events entry, no limitation.
    """
    monkeypatch.setattr(
        finalizer_module,
        "ANALYZER_LOAD_ERRORS",
        {"static_patterns_data_exfiltration": "ImportError: no module named 'yara'"},
    )

    result = finalize_inspection_ledger(
        {
            "components": ["SKILL.md"],
            "findings": [],
            "effective_finding_ids": [],
            "inspection_ledger": [],
            "analyzer_status_events": [],
        }
    )

    load_error_events = [
        event
        for event in result["inspection_ledger"]
        if event.get("reason_code") == LedgerReason.ANALYZER_LOAD_ERROR
    ]
    assert len(load_error_events) == 1
    assert load_error_events[0]["record_type"] == LedgerRecordType.SYSTEM
    assert load_error_events[0]["outcome"] == LedgerOutcome.PARTIAL
    assert load_error_events[0]["path"] == "analyzer_registry/static_patterns_data_exfiltration"

    completeness = result["analysis_completeness"]
    assert completeness["status"] == "partial"
    assert completeness["is_complete"] is False
    # A dropped analyzer is a coverage gap, not an execution crash: the run
    # must not be forced into `cli.py`'s unconditional exit(2) for
    # execution_successful is False.
    assert completeness["execution_successful"] is True


def test_no_analyzer_load_errors_leaves_completeness_untouched() -> None:
    monkeypatch_free_result = finalize_inspection_ledger(
        {
            "components": ["SKILL.md"],
            "findings": [],
            "effective_finding_ids": [],
            "inspection_ledger": [],
            "analyzer_status_events": [],
        }
    )

    assert monkeypatch_free_result["analysis_completeness"]["status"] == "complete"
    assert not any(
        event.get("reason_code") == LedgerReason.ANALYZER_LOAD_ERROR
        for event in monkeypatch_free_result["inspection_ledger"]
    )
