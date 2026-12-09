# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Shared report policy that does not initialize model providers."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable

    from skillspector.models import Finding

# Risk score threshold above which a scan is treated as unsafe.
RISK_THRESHOLD = 50


def has_active_critical(findings: Iterable[Finding]) -> bool:
    """Apply the severity gate to findings after filtering and suppression."""
    return any((finding.severity or "LOW").upper() == "CRITICAL" for finding in findings)
