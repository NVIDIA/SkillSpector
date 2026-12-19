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

"""CVSS v3.x and v4.0 base-score computation (SC4 severity fallback).

Implements the FIRST CVSS specifications directly so that an advisory that
carries only a CVSS vector is banded by its actual base score instead of by
how many metrics happen to sit at their worst value (which rated a
zero-impact vector HIGH and a 9.3 CVSS v4 vector below CRITICAL):

- CVSS v3.0/v3.1: the base-score equations from the specification,
  including its round-up rule.
- CVSS v4.0: MacroVector lookup plus interpolation, per section 8 of the
  specification. The MacroVector scores below are the FIRST lookup table
  (``cvss_lookup.js`` in FIRSTdotorg/cvss-v4-calculator, BSD-2-Clause;
  CVSS is owned by FIRST and used by permission).

Only the base score is computed. For v3 vectors, temporal/environmental
metrics are ignored. For v4 vectors, the threat (``E``) and environmental
metrics are honoured with their specification defaults (``E`` defaults to
``A``; ``CR``/``IR``/``AR`` default to ``H``; a modified base metric
overrides its base counterpart), and supplemental metrics are ignored.
"""

from __future__ import annotations

import math
from itertools import product

__all__ = ["cvss_base_score", "cvss_severity_band"]


def cvss_severity_band(score: float) -> str:
    """Return the CVSS qualitative rating for a base score."""
    if score <= 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def cvss_base_score(vector: str) -> float | None:
    """Compute the CVSS base score for a v3.0/v3.1/v4.0 vector string.

    Returns ``None`` when the vector is not a well-formed CVSS v3/v4 vector
    with every required base metric present exactly once.
    """
    parts = vector.strip().split("/")
    if len(parts) < 2:
        return None
    version = parts[0]
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        name, sep, value = part.partition(":")
        if not sep or not name or not value or name in metrics:
            return None
        metrics[name] = value
    if version in ("CVSS:3.0", "CVSS:3.1"):
        return _cvss3_base_score(metrics)
    if version == "CVSS:4.0":
        return _cvss4_base_score(metrics)
    return None


# ---------------------------------------------------------------------------
# CVSS v3.0 / v3.1
# ---------------------------------------------------------------------------

_V3_VALUES: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privileges Required weights depend on Scope.
_V3_PR_VALUES: dict[str, dict[str, float]] = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
# Temporal/environmental metrics that may ride along on a v3 vector; they do
# not affect the base score.
_V3_NON_BASE_METRICS = frozenset(
    {"E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"}
)


def _round_up_v3(value: float) -> float:
    """Round up to one decimal, per the CVSS v3.1 specification appendix."""
    int_input = int(round(value * 100_000))
    if int_input % 10_000 == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def _cvss3_base_score(metrics: dict[str, str]) -> float | None:
    if set(metrics) - set(_V3_VALUES) - {"PR", "S"} - _V3_NON_BASE_METRICS:
        return None
    scope = metrics.get("S")
    if scope not in ("U", "C"):
        return None
    weights: dict[str, float] = {}
    for name, values in _V3_VALUES.items():
        weight = values.get(metrics.get(name, ""))
        if weight is None:
            return None
        weights[name] = weight
    pr_weight = _V3_PR_VALUES[scope].get(metrics.get("PR", ""))
    if pr_weight is None:
        return None

    iss = 1.0 - (1.0 - weights["C"]) * (1.0 - weights["I"]) * (1.0 - weights["A"])
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weights["AV"] * weights["AC"] * pr_weight * weights["UI"]
    if scope == "U":
        return _round_up_v3(min(impact + exploitability, 10.0))
    return _round_up_v3(min(1.08 * (impact + exploitability), 10.0))


# ---------------------------------------------------------------------------
# CVSS v4.0
# ---------------------------------------------------------------------------

# Valid values per metric. Modified base metrics (M*) override their base
# counterpart when present and not "X"; "S" (Safety) exists only on MSI/MSA.
_V4_VALUES: dict[str, frozenset[str]] = {
    "AV": frozenset("NALP"),
    "AC": frozenset("LH"),
    "AT": frozenset("NP"),
    "PR": frozenset("NLH"),
    "UI": frozenset("NPA"),
    "VC": frozenset("HLN"),
    "VI": frozenset("HLN"),
    "VA": frozenset("HLN"),
    "SC": frozenset("HLN"),
    "SI": frozenset("HLN"),
    "SA": frozenset("HLN"),
    "E": frozenset("XAPU"),
    "CR": frozenset("XHML"),
    "IR": frozenset("XHML"),
    "AR": frozenset("XHML"),
    "MSI": frozenset("XSHLN"),
    "MSA": frozenset("XSHLN"),
}
_V4_BASE_METRICS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
# Supplemental metrics never affect the score.
_V4_SUPPLEMENTAL_METRICS = frozenset({"S", "AU", "R", "V", "RE", "U"})

# Severity-step index of each metric value (higher = less severe), used for
# the interpolation distance from a MacroVector's highest-severity vector.
# SC/SI/SA are offset by one because SI/SA can also take "S" (Safety).
_V4_LEVELS: dict[str, dict[str, int]] = {
    "AV": {"N": 0, "A": 1, "L": 2, "P": 3},
    "PR": {"N": 0, "L": 1, "H": 2},
    "UI": {"N": 0, "P": 1, "A": 2},
    "AC": {"L": 0, "H": 1},
    "AT": {"N": 0, "P": 1},
    "VC": {"H": 0, "L": 1, "N": 2},
    "VI": {"H": 0, "L": 1, "N": 2},
    "VA": {"H": 0, "L": 1, "N": 2},
    "SC": {"H": 1, "L": 2, "N": 3},
    "SI": {"S": 0, "H": 1, "L": 2, "N": 3},
    "SA": {"S": 0, "H": 1, "L": 2, "N": 3},
    "CR": {"H": 0, "M": 1, "L": 2},
    "IR": {"H": 0, "M": 1, "L": 2},
    "AR": {"H": 0, "M": 1, "L": 2},
}

# Highest-severity vectors of each MacroVector equivalence class
# (specification Tables 24-29), as metric-value mappings.
_V4_EQ1_MAXES: dict[int, tuple[dict[str, str], ...]] = {
    0: ({"AV": "N", "PR": "N", "UI": "N"},),
    1: (
        {"AV": "A", "PR": "N", "UI": "N"},
        {"AV": "N", "PR": "L", "UI": "N"},
        {"AV": "N", "PR": "N", "UI": "P"},
    ),
    2: (
        {"AV": "P", "PR": "N", "UI": "N"},
        {"AV": "A", "PR": "L", "UI": "P"},
    ),
}
_V4_EQ2_MAXES: dict[int, tuple[dict[str, str], ...]] = {
    0: ({"AC": "L", "AT": "N"},),
    1: ({"AC": "H", "AT": "N"}, {"AC": "L", "AT": "P"}),
}
_V4_EQ3EQ6_MAXES: dict[tuple[int, int], tuple[dict[str, str], ...]] = {
    (0, 0): ({"VC": "H", "VI": "H", "VA": "H", "CR": "H", "IR": "H", "AR": "H"},),
    (0, 1): (
        {"VC": "H", "VI": "H", "VA": "L", "CR": "M", "IR": "M", "AR": "H"},
        {"VC": "H", "VI": "H", "VA": "H", "CR": "M", "IR": "M", "AR": "M"},
    ),
    (1, 0): (
        {"VC": "L", "VI": "H", "VA": "H", "CR": "H", "IR": "H", "AR": "H"},
        {"VC": "H", "VI": "L", "VA": "H", "CR": "H", "IR": "H", "AR": "H"},
    ),
    (1, 1): (
        {"VC": "L", "VI": "H", "VA": "L", "CR": "H", "IR": "M", "AR": "H"},
        {"VC": "L", "VI": "H", "VA": "H", "CR": "H", "IR": "M", "AR": "M"},
        {"VC": "H", "VI": "L", "VA": "H", "CR": "M", "IR": "H", "AR": "M"},
        {"VC": "H", "VI": "L", "VA": "L", "CR": "M", "IR": "H", "AR": "H"},
        {"VC": "L", "VI": "L", "VA": "H", "CR": "H", "IR": "H", "AR": "M"},
    ),
    (2, 1): ({"VC": "L", "VI": "L", "VA": "L", "CR": "H", "IR": "H", "AR": "H"},),
}
_V4_EQ4_MAXES: dict[int, tuple[dict[str, str], ...]] = {
    0: ({"SC": "H", "SI": "S", "SA": "S"},),
    1: ({"SC": "H", "SI": "H", "SA": "H"},),
    2: ({"SC": "L", "SI": "L", "SA": "L"},),
}

# Depth of each MacroVector (maximum severity distance within the class,
# plus one), per the FIRST reference implementation.
_V4_DEPTH_EQ1 = (1, 4, 5)
_V4_DEPTH_EQ2 = (1, 2)
_V4_DEPTH_EQ3EQ6 = {(0, 0): 7, (0, 1): 6, (1, 0): 8, (1, 1): 8, (2, 1): 10}
_V4_DEPTH_EQ4 = (6, 5, 4)

# FIRST CVSS v4.0 MacroVector scores, multiplied by ten. Ordered by
# (EQ1, EQ2, (EQ3, EQ6), EQ4, EQ5) with (EQ3, EQ6) in
# ((0, 0), (0, 1), (1, 0), (1, 1), (2, 1)) order; EQ3=2/EQ6=0 cannot exist.
_V4_EQ3EQ6_ORDER = ((0, 0), (0, 1), (1, 0), (1, 1), (2, 1))
_V4_MACRO_SCORES_X10: tuple[int, ...] = (
    # EQ1=0, EQ2=0
    100, 98, 95, 100, 93, 91, 93, 89, 81, 99, 95, 92, 96, 87, 81,
    90, 80, 68, 98, 95, 90, 93, 89, 81, 88, 78, 69, 95, 92, 84,
    92, 81, 65, 80, 70, 48, 92, 82, 72, 79, 69, 50, 69, 55, 27,
    # EQ1=0, EQ2=1
    99, 95, 92, 95, 90, 84, 92, 82, 72, 97, 92, 85, 91, 83, 71,
    81, 71, 53, 95, 92, 85, 92, 80, 70, 84, 71, 50, 93, 85, 73,
    82, 72, 59, 70, 52, 30, 86, 75, 52, 71, 52, 29, 63, 29, 17,
    # EQ1=1, EQ2=0
    98, 94, 91, 94, 86, 77, 87, 74, 63, 95, 87, 81, 89, 74, 64,
    75, 63, 49, 94, 88, 76, 86, 74, 59, 72, 57, 52, 89, 77, 67,
    76, 58, 50, 57, 52, 25, 83, 70, 54, 65, 58, 26, 53, 21, 13,
    # EQ1=1, EQ2=1
    95, 88, 76, 90, 75, 61, 77, 68, 52, 90, 76, 70, 77, 62, 53,
    66, 59, 30, 89, 76, 62, 74, 57, 47, 61, 57, 24, 78, 67, 58,
    59, 57, 23, 52, 29, 16, 71, 59, 30, 58, 26, 15, 23, 13, 6,
    # EQ1=2, EQ2=0
    93, 86, 75, 86, 74, 56, 70, 52, 40, 87, 72, 58, 74, 61, 34,
    54, 40, 22, 85, 74, 62, 72, 55, 46, 53, 34, 19, 75, 55, 51,
    57, 41, 19, 36, 19, 8, 64, 51, 20, 47, 21, 11, 24, 9, 4,
    # EQ1=2, EQ2=1
    88, 73, 60, 73, 59, 41, 54, 45, 20, 75, 53, 50, 55, 40, 20,
    43, 22, 11, 75, 58, 40, 61, 48, 20, 46, 17, 8, 55, 45, 21,
    51, 18, 9, 18, 7, 2, 53, 24, 14, 24, 12, 5, 10, 3, 1,
)  # fmt: skip


def _v4_macro_score(eq1: int, eq2: int, eq3: int, eq4: int, eq5: int, eq6: int) -> float | None:
    """Look up a MacroVector score, or ``None`` if that MacroVector cannot exist."""
    if not (0 <= eq1 <= 2 and 0 <= eq2 <= 1 and 0 <= eq4 <= 2 and 0 <= eq5 <= 2):
        return None
    if (eq3, eq6) not in _V4_DEPTH_EQ3EQ6:
        return None
    index = (
        ((eq1 * 2 + eq2) * len(_V4_EQ3EQ6_ORDER) + _V4_EQ3EQ6_ORDER.index((eq3, eq6))) * 3 + eq4
    ) * 3 + eq5
    return _V4_MACRO_SCORES_X10[index] / 10.0


def _cvss4_base_score(metrics: dict[str, str]) -> float | None:
    allowed = set(_V4_VALUES) | _V4_SUPPLEMENTAL_METRICS
    allowed |= {f"M{name}" for name in _V4_BASE_METRICS}
    if set(metrics) - allowed:
        return None
    for name in _V4_BASE_METRICS:
        if metrics.get(name) not in _V4_VALUES[name]:
            return None
    for name, values in _V4_VALUES.items():
        if name in metrics and metrics[name] not in values:
            return None
    for name in _V4_BASE_METRICS:
        modified = metrics.get(f"M{name}")
        if modified is not None and modified != "X" and modified not in _V4_VALUES[name]:
            # MSI/MSA additionally accept "S", validated via _V4_VALUES above.
            if not (name in ("SI", "SA") and modified == "S"):
                return None

    def effective(name: str) -> str:
        modified = metrics.get(f"M{name}")
        if modified is not None and modified != "X":
            return modified
        return metrics[name]

    m = {name: effective(name) for name in _V4_BASE_METRICS}
    # Threat/environmental defaults: E=X means A; CR/IR/AR=X means H.
    exploit_maturity = metrics.get("E", "A")
    if exploit_maturity == "X":
        exploit_maturity = "A"
    requirements = {
        name: ("H" if metrics.get(name, "X") == "X" else metrics[name])
        for name in ("CR", "IR", "AR")
    }
    m.update(requirements)

    if all(m[name] == "N" for name in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0

    # Equivalence classes (specification Tables 24-29).
    if m["AV"] == m["PR"] == m["UI"] == "N":
        eq1 = 0
    elif m["AV"] != "P" and "N" in (m["AV"], m["PR"], m["UI"]):
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if (m["AC"], m["AT"]) == ("L", "N") else 1
    if m["VC"] == m["VI"] == "H":
        eq3 = 0
    elif "H" in (m["VC"], m["VI"], m["VA"]):
        eq3 = 1
    else:
        eq3 = 2
    if "S" in (m["SI"], m["SA"]):
        eq4 = 0
    elif "H" in (m["SC"], m["SI"], m["SA"]):
        eq4 = 1
    else:
        eq4 = 2
    eq5 = {"A": 0, "P": 1, "U": 2}[exploit_maturity]
    eq6 = (
        0
        if (
            (requirements["CR"], m["VC"]) == ("H", "H")
            or (requirements["IR"], m["VI"]) == ("H", "H")
            or (requirements["AR"], m["VA"]) == ("H", "H")
        )
        else 1
    )

    macro_score = _v4_macro_score(eq1, eq2, eq3, eq4, eq5, eq6)
    if macro_score is None:  # pragma: no cover - eq3/eq6 from a real vector always exist
        return None

    # Severity distance from a highest-severity vector of this MacroVector:
    # the first composed maximum that is at least as severe in every metric.
    distances: dict[str, int] | None = None
    for eq1_max, eq2_max, eq3eq6_max, eq4_max in product(
        _V4_EQ1_MAXES[eq1], _V4_EQ2_MAXES[eq2], _V4_EQ3EQ6_MAXES[(eq3, eq6)], _V4_EQ4_MAXES[eq4]
    ):
        highest = {**eq1_max, **eq2_max, **eq3eq6_max, **eq4_max}
        candidate = {
            name: _V4_LEVELS[name][m[name]] - _V4_LEVELS[name][highest[name]] for name in highest
        }
        if all(distance >= 0 for distance in candidate.values()):
            distances = candidate
            break
    if distances is None:  # pragma: no cover - a highest vector always dominates
        return None

    # Next-lower MacroVector in each equivalence class, where one exists.
    if (eq3, eq6) == (0, 0):
        lower_eq3eq6 = [
            score
            for score in (
                _v4_macro_score(eq1, eq2, 0, eq4, eq5, 1),
                _v4_macro_score(eq1, eq2, 1, eq4, eq5, 0),
            )
            if score is not None
        ]
        next_eq3eq6 = max(lower_eq3eq6) if lower_eq3eq6 else None
    elif (eq3, eq6) == (1, 0):
        next_eq3eq6 = _v4_macro_score(eq1, eq2, 1, eq4, eq5, 1)
    elif (eq3, eq6) in ((0, 1), (1, 1)):
        next_eq3eq6 = _v4_macro_score(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    else:  # (2, 1) has no lower MacroVector
        next_eq3eq6 = None

    # (next-lower score, severity distance, depth) per equivalence class.
    # EQ5's distance is always zero: E is itself the whole class.
    classes: list[tuple[float | None, int, int]] = [
        (
            _v4_macro_score(eq1 + 1, eq2, eq3, eq4, eq5, eq6),
            distances["AV"] + distances["PR"] + distances["UI"],
            _V4_DEPTH_EQ1[eq1],
        ),
        (
            _v4_macro_score(eq1, eq2 + 1, eq3, eq4, eq5, eq6),
            distances["AC"] + distances["AT"],
            _V4_DEPTH_EQ2[eq2],
        ),
        (
            next_eq3eq6,
            sum(distances[name] for name in ("VC", "VI", "VA", "CR", "IR", "AR")),
            _V4_DEPTH_EQ3EQ6[(eq3, eq6)],
        ),
        (
            _v4_macro_score(eq1, eq2, eq3, eq4 + 1, eq5, eq6),
            distances["SC"] + distances["SI"] + distances["SA"],
            _V4_DEPTH_EQ4[eq4],
        ),
        (_v4_macro_score(eq1, eq2, eq3, eq4, eq5 + 1, eq6), 0, 1),
    ]
    proportional = [
        (macro_score - next_score) * distance / depth
        for next_score, distance, depth in classes
        if next_score is not None
    ]
    mean_distance = sum(proportional) / len(proportional) if proportional else 0.0
    score = min(max(macro_score - mean_distance, 0.0), 10.0)
    # Round half up to one decimal, as in the FIRST reference implementation.
    return math.floor(score * 10 + 0.5 + 1e-9) / 10.0
