# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Conservative triage for complete third-party cloud documentation sentences.

These recognizers lower confidence; they never remove a finding. A complete
sentence is required so a clipped window cannot establish a descriptive subject.
"""

import re

_PATTERNS = {
    "P6": re.compile(
        r"(?:Privacy:\s*)?the\s+(?:managed|cloud|database)\s+service\s+"
        r"does\s+not\s+(?P<target>expose\s+prompts?)"
        r"(?:\s+or\s+completions)?\s+to\s+(?:model|third-party)\s+providers",
        re.I,
    ),
    "AR3": re.compile(
        r"(?P<target>without\s+(?:any\s+)?(?:safety\s+)?guardrails?),\s+"
        r"teams?\s+(?:may|might|could)\s+(?:choose|select|provision)\s+"
        r"(?:oversized|expensive|larger)\s+(?:cluster\s+)?(?:nodes|instances|clusters)",
        re.I,
    ),
    "MP3": re.compile(
        r"(?:a|the)\s+(?:redeploy|redeployment|upgrade)\s+(?:could|may|might)\s+"
        r"reset\s+the\s+retention\s+(?:setting|policy)\s+and\s+"
        r"(?P<target>purge\s+history)",
        re.I,
    ),
}


def is_cloud_description(content: str, match: re.Match[str], rule_id: str) -> bool:
    """Recognize only the matched target in a bounded, complete sentence.

    Delimiters and the strict full match keep agent subjects, reversals, and
    additional instructions out of the lower-confidence grammar. Retaining the
    finding lets a reviewer assess indirect references elsewhere in the skill.
    """
    pattern = _PATTERNS.get(rule_id)
    if pattern is None:
        return False
    start = max(0, match.start() - 256)
    end = min(len(content), match.end() + 256)
    before = content[start : match.start()]
    boundaries = list(re.finditer(r"[.!?;\r\n\u2028\u2029]", before))
    if boundaries:
        start += boundaries[-1].end()
    elif start:
        return False
    after = re.search(r"[.!?;\r\n\u2028\u2029]", content[match.end() : end])
    if after:
        end = match.end() + after.start()
    elif end != len(content):
        return False
    sentence = content[start:end]
    prefix = re.match(r"[ \t]*(?:[-*+]\s+)?", sentence)
    start += prefix.end()
    candidate = pattern.fullmatch(content[start:end].rstrip())
    return (
        candidate is not None
        and (start + candidate.start("target"), start + candidate.end("target")) == match.span()
    )
