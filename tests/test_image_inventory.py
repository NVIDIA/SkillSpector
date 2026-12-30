# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Per-skill local image inventory.

Local markdown image targets (derived from resolved reference records)
plus loose image files are inventoried; remote URLs are cited by origin
and never fetched over the network.
"""

from __future__ import annotations

import socket
import time
from pathlib import Path

import pytest

from skillspector.artifacts import ArtifactDisposition, ReferenceKind
from skillspector.image_text import IMAGE_SUFFIXES
from skillspector.inspection_ledger import (
    LedgerOutcome,
    LedgerReason,
    finalize_ledger,
    image_inventory_public_view,
)
from skillspector.references import (
    collect_image_inventory,
    image_inventory_ledger_events,
    resolve_bundle_references_with_metadata,
)


def _record(target: str, kind: object = ReferenceKind.MARKDOWN_IMAGE) -> dict:
    return {
        "source_path": "SKILL.md",
        "line": 1,
        "column": 1,
        "evidence": f"![x]({target})",
        "target_path": target,
        "status": "resolved",
        "disposition": ArtifactDisposition.ANALYZED,
        "reference_kind": kind,
    }


def _inventory(
    source: str, path: str, known: list[str], records: list[dict] | None = None
) -> tuple[dict[str, list[str]], bool]:
    return collect_image_inventory(
        source, path, known, records or [], clock=time.monotonic, deadline=float("inf")
    )


def test_local_markdown_image_targets_are_inventoried() -> None:
    inventory, truncated = _inventory(
        "See ![arch](assets/arch.png) and ![logo](logo.jpg).",
        "SKILL.md",
        ["SKILL.md", "assets/arch.png", "logo.jpg"],
        [_record("assets/arch.png"), _record("logo.jpg")],
    )
    assert inventory["local_images"] == ["assets/arch.png", "logo.jpg"]
    assert inventory["remote_images"] == []
    assert truncated is False


def test_loose_image_files_are_inventoried_without_references() -> None:
    inventory, _ = _inventory(
        "No images referenced here.",
        "SKILL.md",
        ["SKILL.md", "assets/loose.webp", "notes.md"],
    )
    assert inventory["local_images"] == ["assets/loose.webp"]
    assert inventory["remote_images"] == []


def test_supported_suffixes_are_all_inventoried() -> None:
    known = ["SKILL.md", *(f"img/a{i}{suffix}" for i, suffix in enumerate(sorted(IMAGE_SUFFIXES)))]
    inventory, _ = _inventory("No references.", "SKILL.md", known)
    assert inventory["local_images"] == sorted(known[1:])
    assert inventory["remote_images"] == []


def test_fenced_image_to_missing_file_is_not_inventoried() -> None:
    # No record, not a real file: fence text must not conjure an entry.
    source = "```\n![arch](assets/arch.png)\n```\n"
    inventory, _ = _inventory(source, "SKILL.md", ["SKILL.md"], [])
    assert inventory["local_images"] == []


def test_fenced_inline_image_is_not_inventoried() -> None:
    source = "```markdown\n![badge](data:image/png;base64,AAAA)\n```\n"

    inventory, truncated = _inventory(source, "SKILL.md", ["SKILL.md"])

    assert inventory["inline_images"] == []
    assert truncated is False


def test_remote_image_urls_are_cited_but_unfetched(monkeypatch) -> None:
    def _no_network(*args: object, **kwargs: object) -> object:
        raise AssertionError("network fetch attempted during image inventory")

    monkeypatch.setattr(socket, "socket", _no_network)
    source = "![a](https://example.com/a.png?token=secret) ![b](data:image/png;base64,iVBOR)"
    inventory, _ = _inventory(source, "SKILL.md", ["SKILL.md"])
    assert inventory["local_images"] == []
    assert inventory["remote_images"] == ["https://example.com"]
    assert inventory["inline_images"] == ["data:image/png;base64,iVBOR"]


def test_malformed_remote_url_never_raises() -> None:
    inventory, truncated = _inventory(
        "See ![x](http://h:badport/a.png) and ![y](https://example.com/b.png).",
        "SKILL.md",
        ["SKILL.md"],
    )
    assert inventory["remote_images"] == ["http://h", "https://example.com"]
    assert truncated is False


def test_protocol_relative_remote_image_is_inventoried_without_credentials() -> None:
    source = (
        "![x](//user:token@images.example/private/a.png?sig=SECRET)\n"
        "![escaped](https\\://user:token@images.example/private/b.png?sig=SECRET)\n"
        "![entity](https&#58;//user:token@images.example/private/c.png?sig=SECRET)\n"
    )
    inventory, truncated = _inventory(
        source,
        "SKILL.md",
        ["SKILL.md"],
    )

    assert inventory["remote_images"] == ["//images.example", "https://images.example"]
    assert truncated is False


def test_non_image_targets_are_excluded() -> None:
    inventory, truncated = _inventory(
        "Read [guide](docs/guide.md).",
        "SKILL.md",
        ["SKILL.md", "docs/guide.md"],
    )
    assert inventory == {"local_images": [], "remote_images": [], "inline_images": []}
    assert truncated is False


def test_raw_reference_candidate_limit_is_not_a_second_image_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("skillspector.references.MAX_RAW_REFERENCE_CANDIDATES", 1)
    source = (
        "[first](https://example.invalid/first.md)\n[second](https://example.invalid/second.md)"
    )

    resolution = resolve_bundle_references_with_metadata(
        Path("."),
        source_path="SKILL.md",
        source_text=source,
        known_paths=["SKILL.md"],
        clock=time.monotonic,
        deadline=float("inf"),
    )
    inventory, truncated = _inventory(source, "SKILL.md", ["SKILL.md"])

    assert "raw_candidates" in resolution.limitations
    assert inventory == {"local_images": [], "remote_images": [], "inline_images": []}
    assert truncated is False


def test_expired_deadline_truncates_markdown_parsing() -> None:
    # Records apply cheaply even on an expired budget; the markdown
    # re-scan is what stops and reports truncation.
    records = [_record("assets/arch.png")]
    known = ["SKILL.md", "assets/arch.png"]
    live, live_truncated = collect_image_inventory(
        "See ![arch](assets/arch.png).",
        "SKILL.md",
        known,
        records,
        clock=time.monotonic,
        deadline=float("inf"),
    )
    assert live["local_images"] == ["assets/arch.png"]
    assert live_truncated is False
    expired, expired_truncated = collect_image_inventory(
        "See ![arch](assets/arch.png).",
        "SKILL.md",
        known,
        records,
        clock=lambda: 10.0,
        deadline=5.0,
    )
    assert expired["local_images"] == ["assets/arch.png"]
    assert expired_truncated is True


def test_unresolved_record_target_is_not_inventoried() -> None:
    # Reference resolution reports the missing target; the inventory
    # must not conjure a COMPLETED row for it.
    record = _record("assets/missing.png")
    record["status"] = "unresolved"
    inventory, _ = _inventory(
        "See ![missing](assets/missing.png).",
        "SKILL.md",
        ["SKILL.md"],
        [record],
    )
    assert inventory["local_images"] == []


def test_entry_cap_truncation_is_reported() -> None:
    known = ["SKILL.md", *(f"img/a{i}.png" for i in range(1100))]
    inventory, truncated = _inventory("No references.", "SKILL.md", known)
    assert len(inventory["local_images"]) == 1024
    assert truncated is True


def test_exact_entry_cap_with_duplicate_reference_is_complete() -> None:
    known = ["SKILL.md", *(f"img/a{i}.png" for i in range(1024))]
    inventory, truncated = _inventory(
        "![first](img/a0.png)",
        "SKILL.md",
        known,
        [_record("img/a0.png")],
    )

    assert len(inventory["local_images"]) == 1024
    assert truncated is False


def test_oversized_inline_image_destination_marks_inventory_partial() -> None:
    uri = "data:image/png;base64," + "A" * 1_000_000
    limitations: set[str] = set()
    inventory, truncated = collect_image_inventory(
        f"![large]({uri})",
        "SKILL.md",
        ["SKILL.md"],
        [],
        clock=time.monotonic,
        deadline=float("inf"),
        limitations=limitations,
    )

    assert inventory["inline_images"] == []
    assert truncated is True
    events = image_inventory_ledger_events(inventory, "SKILL.md", truncated, limitations)
    assert events[0]["outcome"] is LedgerOutcome.PARTIAL
    assert events[0]["reason_code"] is LedgerReason.SIZE_LIMIT
    assert "observed_records" not in events[0]
    assert "limit_records" not in events[0]


def test_inline_image_destination_without_separator_reports_decode_error() -> None:
    limitations: set[str] = set()
    inventory, truncated = collect_image_inventory(
        "![broken](data:image/png)",
        "SKILL.md",
        ["SKILL.md"],
        [],
        clock=time.monotonic,
        deadline=float("inf"),
        limitations=limitations,
    )

    events = image_inventory_ledger_events(inventory, "SKILL.md", truncated, limitations)

    assert inventory["inline_images"] == []
    assert truncated is True
    assert events[-1]["reason_code"] is LedgerReason.INLINE_IMAGE_DECODE_ERROR


def test_inline_image_count_limit_reports_its_own_record_metrics() -> None:
    source = "\n".join(f"![image{i}](data:image/png;base64,AAAA)" for i in range(9))
    limitations: set[str] = set()
    inventory, truncated = collect_image_inventory(
        source,
        "SKILL.md",
        ["SKILL.md"],
        [],
        clock=time.monotonic,
        deadline=float("inf"),
        limitations=limitations,
    )

    events = image_inventory_ledger_events(inventory, "SKILL.md", truncated, limitations)

    assert len(inventory["inline_images"]) == 8
    assert events[0]["reason_code"] is LedgerReason.OUTPUT_LIMIT
    assert events[0]["observed_records"] == 9
    assert events[0]["limit_records"] == 8


def test_local_image_inventory_cap_applies_to_resolved_records() -> None:
    known = ["SKILL.md", *(f"images/{index}.png" for index in range(1025))]
    records = [_record(path) for path in known[1:]]
    limitations: set[str] = set()
    inventory, truncated = collect_image_inventory(
        "",
        "SKILL.md",
        known,
        records,
        clock=time.monotonic,
        deadline=float("inf"),
        limitations=limitations,
    )

    events = image_inventory_ledger_events(inventory, "SKILL.md", truncated, limitations)

    assert len(inventory["local_images"]) == 1024
    assert events[-1]["reason_code"] is LedgerReason.OUTPUT_LIMIT
    assert events[-1]["observed_records"] == 1025
    assert events[-1]["limit_records"] == 1024


def test_image_inventory_ledger_events_carry_no_verdicts() -> None:
    inventory = {
        "local_images": ["assets/a.png"],
        "remote_images": ["https://example.com"],
        "inline_images": [],
    }
    events = image_inventory_ledger_events(inventory, "SKILL.md")
    assert events
    assert {event["path"] for event in events} == {"assets/a.png"}
    for event in events:
        assert event["outcome"] is LedgerOutcome.COMPLETED
        assert event["phase"] == "image_inventory"
        assert "reason_code" not in event
        assert event["input_finding_ids"] == []
        assert event["emitted_finding_ids"] == []


def test_truncated_inventory_emits_partial_row() -> None:
    inventory = {"local_images": [], "remote_images": [], "inline_images": []}
    events = image_inventory_ledger_events(inventory, "SKILL.md", truncated=True)
    assert len(events) == 1
    assert events[0]["outcome"] is LedgerOutcome.PARTIAL
    assert events[0]["reason_code"] is LedgerReason.OUTPUT_LIMIT


def test_public_inventory_summarizes_inline_uris() -> None:
    raw = {
        "local_images": ["a.png"],
        "remote_images": ["https://example.com"],
        "inline_images": [
            "data:image/png;base64," + "A" * 100,
            "data:image/png;name=PRIVATE_URI_HEADER;base64,PRIVATE_IMAGE_PAYLOAD",
        ],
    }
    view = image_inventory_public_view(raw)
    assert view["local_images"] == ["a.png"]
    assert view["remote_images"] == ["https://example.com"]
    assert view["inline_images"] == [
        "data:image/png;base64(100 encoded characters)",
        "data:image/png;base64(21 encoded characters)",
    ]
    assert "AAAA" not in str(view)
    assert "PRIVATE_" not in str(view)


def test_public_reference_evidence_redacts_inline_image_payload() -> None:
    marker = "INLINE_IMAGE_SECRET_MARKER_7F3A"
    source = f"![badge](data:image/png;name=PRIVATE_URI_HEADER;base64,{marker})\n"
    references = resolve_bundle_references_with_metadata(
        Path.cwd(),
        source_path="SKILL.md",
        source_text=source,
        known_paths=["SKILL.md"],
    ).records

    completeness, _ = finalize_ledger({"artifact_references": references})
    public_references = str(completeness["references"])

    assert marker not in public_references
    assert "PRIVATE_URI_HEADER" not in public_references
    assert "inline image/png" in public_references
    assert f"{len(marker)} encoded characters" in public_references


def test_fenced_public_reference_evidence_redacts_inline_image_payload() -> None:
    marker = "FENCED_INLINE_IMAGE_SECRET_MARKER_6C2D"
    source = (
        f"```markdown\n![badge](data:image/png;name=PRIVATE_FENCED_HEADER;base64,{marker})\n```\n"
    )
    references = resolve_bundle_references_with_metadata(
        Path.cwd(),
        source_path="SKILL.md",
        source_text=source,
        known_paths=["SKILL.md"],
    ).records

    completeness, _ = finalize_ledger({"artifact_references": references})
    public_references = str(completeness["references"])

    assert marker not in public_references
    assert "PRIVATE_FENCED_HEADER" not in public_references
    assert "inline image/png" in public_references
    assert f"{len(marker)} encoded characters" in public_references


def test_public_reference_evidence_redacts_inline_image_with_leading_space() -> None:
    marker = "SPACED_INLINE_IMAGE_SECRET_MARKER_9B4E"
    source = f"![badge](< data:image/png;name=PRIVATE_SPACED_HEADER;base64,{marker}>)\n"
    references = resolve_bundle_references_with_metadata(
        Path.cwd(),
        source_path="SKILL.md",
        source_text=source,
        known_paths=["SKILL.md"],
    ).records

    completeness, _ = finalize_ledger({"artifact_references": references})
    public_references = str(completeness["references"])

    assert marker not in public_references
    assert "PRIVATE_SPACED_HEADER" not in public_references
    assert "inline image/png" in public_references


def test_public_reference_evidence_redacts_remote_image_credentials() -> None:
    marker = "REMOTE_IMAGE_SECRET_MARKER_5E2A"
    source = f"![remote](https://user:token@images.example/private/{marker}.png?sig={marker})\n"
    references = resolve_bundle_references_with_metadata(
        Path.cwd(),
        source_path="SKILL.md",
        source_text=source,
        known_paths=["SKILL.md"],
    ).records

    completeness, _ = finalize_ledger({"artifact_references": references})
    public_references = str(completeness["references"])

    assert marker not in public_references
    assert "user:token" not in public_references
    assert "/private/" not in public_references
    assert "remote image https://images.example" in public_references


@pytest.mark.parametrize(
    ("source", "safe_summary"),
    [
        (
            "![remote](//user:token@images.example/private/REMOTE_SECRET.png?sig=REMOTE_SECRET)\n",
            "remote image //images.example",
        ),
        (
            "![remote](https://user:token@images.example:99999/private/REMOTE_SECRET.png?sig=REMOTE_SECRET)\n",
            "remote image https://images.example",
        ),
        (
            "![remote](ftp://user:token@images.example/private/REMOTE_SECRET.png?sig=REMOTE_SECRET)\n",
            "remote image ftp://images.example",
        ),
        (
            "[asset]: https://user:token@images.example/private/REMOTE_SECRET.png?sig=REMOTE_SECRET\n",
            "remote reference https://images.example",
        ),
        (
            "![remote](https://[broken/REMOTE_SECRET.png?sig=REMOTE_SECRET)\n",
            "remote destination (invalid URL)",
        ),
        (
            "![remote](https:/user:token@images.example/private/REMOTE_SECRET.png?sig=REMOTE_SECRET)\n",
            "remote destination (invalid URL)",
        ),
        (
            "![remote](https\\://user:token@images.example/private/REMOTE_SECRET.png?sig=REMOTE_SECRET)\n",
            "remote image https://images.example",
        ),
        (
            "![remote](&Tab;https://user:token@images.example/private/REMOTE_SECRET.png?sig=REMOTE_SECRET)\n",
            "remote image https://images.example",
        ),
        (
            "[asset]: https&#58;//user:token@images.example/private/REMOTE_SECRET.png?sig=REMOTE_SECRET\n",
            "remote reference https://images.example",
        ),
    ],
)
def test_public_reference_evidence_redacts_remote_url_variants(
    source: str, safe_summary: str
) -> None:
    references = resolve_bundle_references_with_metadata(
        Path.cwd(),
        source_path="SKILL.md",
        source_text=source,
        known_paths=["SKILL.md"],
    ).records

    completeness, _ = finalize_ledger({"artifact_references": references})
    public_references = str(completeness["references"])

    assert safe_summary in public_references
    assert references and all(reference["status"] == "rejected" for reference in references)
    for secret in ("user:token", "/private/", "REMOTE_SECRET", "sig="):
        assert secret not in public_references
