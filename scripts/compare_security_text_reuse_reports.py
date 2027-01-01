# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Compare all report fields after explicit nondeterminism normalization."""

import hashlib
import json
import re
import sys
from pathlib import Path

ID = re.compile(r"finding-[0-9a-f]{32}\Z")


def fingerprint_data(value):
    if isinstance(value, dict):
        return {k: fingerprint_data(v) for k, v in value.items() if k != "finding_id"}
    if isinstance(value, list):
        return [fingerprint_data(v) for v in value]
    return "<generated-id>" if isinstance(value, str) and ID.fullmatch(value) else value


def canonical(report):
    ids = {}

    def collect(value):
        if isinstance(value, dict):
            identity = value.get("finding_id")
            if isinstance(identity, str) and ID.fullmatch(identity):
                content = json.dumps(fingerprint_data(value), sort_keys=True, ensure_ascii=False)
                ids.setdefault(identity, "finding-" + hashlib.sha256(content.encode()).hexdigest())
            for child in value.values():
                collect(child)
        elif isinstance(value, list):
            for child in value:
                collect(child)

    collect(report)

    def replace(value):
        if isinstance(value, dict):
            return {key: replace(child) for key, child in value.items()}
        if isinstance(value, list):
            return [replace(child) for child in value]
        return ids.get(value, value) if isinstance(value, str) else value

    result = replace(report)
    result["skill"]["scanned_at"] = "<scan timestamp>"
    for key in ["issues", "components", "suppressed"]:
        if key in result:
            result[key].sort(key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False))
    for key in [
        "ledger_exceptions",
        "scope_exclusions",
        "analyzer_statuses",
        "references",
        "limitations",
    ]:
        value = result.get("analysis_completeness", {}).get(key)
        if isinstance(value, list):
            value.sort(key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False))
    return result


def differences(left, right, path=""):
    if type(left) is not type(right):
        return [path + " (type)"]
    if isinstance(left, dict):
        rows = []
        for key in left.keys() | right.keys():
            if key not in left or key not in right:
                rows.append(path + "/" + key + " (missing)")
            else:
                rows.extend(differences(left[key], right[key], path + "/" + key))
        return rows
    if isinstance(left, list):
        if len(left) != len(right):
            return [path + " (length)"]
        return [
            row
            for i, (a, b) in enumerate(zip(left, right, strict=True))
            for row in differences(a, b, path + f"/{i}")
        ]
    return [] if left == right else [path]


if __name__ == "__main__":
    left = canonical(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    right = canonical(json.loads(Path(sys.argv[2]).read_text(encoding="utf-8")))
    delta = differences(left, right)
    print(
        json.dumps(
            {"equal": not delta, "different_paths": delta[:60], "count": len(delta)}, indent=2
        )
    )

    raise SystemExit(1 if delta else 0)
