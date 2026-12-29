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
        "curl http://2852039166",
        "curl http://2852039166:80",
        "curl 'http://2852039166/'",
        'curl "http://0xa9fea9fe"',
        "curl http://2852039166?x=1",
        "curl http://a@b@2852039166/x",
        "curl http://user:pw@[::ffff:a9fe:a9fe]:8080/",
        "requests.get('http://2852039166')",
        "curl (http://2852039166)",
        "curl http://2852039166./x",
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
        "curl https://2852039166@public.example/status",
        "curl http://0xa9fea9fe@public.example/",
        "curl http://user:pw@public.example@evil/ http://2852039166@public.example",
        "curl http://2852039166-cdn.example.com/status",
        "curl http://0xa9fea9fe-prod.example/",
        "curl http://2852039166_x.example/",
        "curl http://2852039166%2F.example/",
        "curl http://2852039166:80x/",
        "curl http://2852039166:80@public.example/",
    ],
)
def test_encoded_metadata_address_lookalike_is_not_reported(command: str) -> None:
    assert not _found(command, "run.sh", "shell"), command


def test_encoded_metadata_address_pathological_input_is_fast() -> None:
    import time

    for text in ("http://" + "a@" * 5000 + "2852039166@x", "http://" + "a" * 100000 + "@"):
        start = time.perf_counter()
        _found("curl " + text, "run.sh", "shell")
        assert time.perf_counter() - start < 5


@pytest.mark.parametrize("address", ["2852039166", "0xa9fea9fe", "0251.0376.0251.0376"])
@pytest.mark.parametrize("delimiter", [",", ";", "&", "!", "*", "+", "$", "=", ":x"])
@pytest.mark.parametrize("quote", ["'", '"', ""])
def test_userinfo_with_a_sub_delimiter_before_a_public_host_is_not_reported(
    address: str, delimiter: str, quote: str
) -> None:
    url = f"http://{address}{delimiter}x@public.example/status"
    assert not _found(f"curl {quote}{url}{quote}", "run.sh", "shell"), url
    assert not _found(f"requests.get({quote or chr(34)}{url}{quote or chr(34)})", "a.py", "python")


@pytest.mark.parametrize("delimiter", [",", ";"])
@pytest.mark.parametrize("quote", ["'", '"'])
def test_the_encoded_address_as_the_actual_host_is_still_reported(
    delimiter: str, quote: str
) -> None:
    url = f"http://public{delimiter}name@2852039166/latest/meta-data/"
    assert _found(f"curl {quote}{url}{quote}", "run.sh", "shell"), url


@pytest.mark.parametrize(
    "command",
    [
        "curl http://2852039166, then read the output",
        "curl http://2852039166; echo done",
        "echo http://2852039166, email me@example.com",
        "curl 'http://2852039166',x@y",
    ],
)
def test_a_separator_after_the_address_still_ends_the_url(command: str) -> None:
    assert _found(command, "run.sh", "shell"), command
