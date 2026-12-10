# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""SSRF1: AWS container credential endpoints (ECS task role, EKS Pod Identity)."""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers import static_patterns_ssrf as analyzer
from skillspector.nodes.analyzers import static_runner


def _ssrf1(content: str, file_name: str, file_type: str) -> list:
    findings = analyzer.analyze(content + "\n", file_name, file_type)
    return [finding for finding in findings if finding.rule_id == "SSRF1"]


@pytest.mark.parametrize(
    ("content", "file_name", "file_type"),
    [
        (
            'curl -s "http://169.254.170.2${AWS_CONTAINER_CREDENTIALS_RELATIVE_URI}"',
            "run.sh",
            "shell",
        ),
        ("curl http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "run.sh", "shell"),
        ("wget -qO- http://169.254.170.2/v2/credentials/0f1e2d3c", "run.sh", "shell"),
        ("curl http://169.254.170.2:80/v2/metadata", "run.sh", "shell"),
        ('requests.get("http://169.254.170.23/v1/credentials")', "pod.py", "python"),
        ('curl -H "Authorization: $T" http://[fd00:ec2::23]/v1/credentials', "run.sh", "shell"),
        ("curl http://[FD00:EC2::23]:80/v1/credentials", "run.sh", "shell"),
        ('await fetch("http://169.254.170.23/v1/credentials")', "pod.mjs", "javascript"),
    ],
)
def test_container_credential_endpoint_is_reported(
    content: str, file_name: str, file_type: str
) -> None:
    findings = _ssrf1(content, file_name, file_type)
    assert len(findings) == 1, content
    assert findings[0].location.start_line == 1


@pytest.mark.parametrize(
    "content",
    [
        "curl http://169.254.170.20/status",
        "curl http://169.254.170.234/status",
        "curl http://169.254.170.2.5/status",
        "curl http://1169.254.170.2/status",
        "VERSION=10.169.254.170.2",
        "curl http://[fd00:ec2::234]/status",
        "curl http://[fd00:ec2::23:1]/status",
        "curl http://[1fd00:ec2::23]/status",
    ],
)
def test_container_credential_lookalike_is_not_reported(content: str) -> None:
    assert _ssrf1(content, "run.sh", "shell") == [], content


def test_container_credential_endpoint_in_rejection_rule_is_not_reported() -> None:
    content = "Never fetch http://169.254.170.2 or http://169.254.170.23 from a user URL."
    assert _ssrf1(content, "SKILL.md", "markdown") == []


def test_container_credential_endpoint_reports_high_through_static_runner() -> None:
    state = {
        "components": ["scripts/run.sh"],
        "file_cache": {
            "scripts/run.sh": (
                "#!/bin/sh\n"
                'curl -s "http://169.254.170.2${AWS_CONTAINER_CREDENTIALS_RELATIVE_URI}"\n'
            ),
        },
    }
    findings = static_runner.run_static_patterns(state, [analyzer])
    ssrf1 = [finding for finding in findings if finding.rule_id == "SSRF1"]
    assert len(ssrf1) == 1
    assert ssrf1[0].severity == "HIGH"
    assert ssrf1[0].start_line == 2
    assert not any(finding.rule_id == "SSRF2" for finding in findings)
