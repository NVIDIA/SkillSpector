# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Shared report policy that does not initialize model providers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable


# Risk score threshold above which a scan is treated as unsafe.
RISK_THRESHOLD = 50


def has_active_critical(findings: Iterable[object]) -> bool:
    """Apply the severity gate to findings after filtering and suppression."""
    for finding in findings:
        severity = (
            finding.get("severity")
            if isinstance(finding, Mapping)
            else getattr(finding, "severity", None)
        )
        if isinstance(severity, str) and severity.upper() == "CRITICAL":
            return True
    return False
