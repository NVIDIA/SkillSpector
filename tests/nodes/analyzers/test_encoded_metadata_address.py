# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""SSRF1: encoded metadata address."""

import pytest

from skillspector.nodes.analyzers import static_patterns_ssrf as analyzer


def _found(content: str, file_name: str, file_type: str) -> bool:
    findings = analyzer.analyze(content + "\n", file_name, file_type)
    return any(finding.rule_id == "SSRF1" for finding in findings)


@pytest.mark.parametrize(
    "command",
    [
        "curl http://2852039166/latest/meta-data/",
        "curl http://0xA9FEA9FE/latest/meta-data/",
        "curl http://025177524776/latest/meta-data/",
        "curl http://0xa9.0xfe.0xa9.0xfe/latest/meta-data/",
        "curl http://0251.0376.0251.0376/latest/meta-data/",
        "curl http://[::ffff:a9fe:a9fe]/latest/meta-data/",
        "curl http://user@2852039166:80/latest/meta-data/",
    ],
)
def test_encoded_metadata_address_is_reported(command: str) -> None:
    assert _found(command, "run.sh", "shell"), command


@pytest.mark.parametrize(
    "command",
    [
        "ORDER_ID=2852039166",
        "curl https://api.example.com/orders/2852039166",
        "curl http://28520391660/status",
        "curl http://2852039166.example.com/status",
        "color=0xa9fea9fe",
    ],
)
def test_encoded_metadata_address_lookalike_is_not_reported(command: str) -> None:
    assert not _found(command, "run.sh", "shell"), command
