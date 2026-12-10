# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""PE4: the Docker API socket outside ``/var/run/docker.sock``."""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers import static_patterns_privilege_escalation as pe_module
from skillspector.nodes.analyzers.static_runner import _infer_file_type, run_static_patterns


def _pe4(content: str, path: str) -> list:
    return [
        finding
        for finding in pe_module.analyze(content, path, _infer_file_type(path))
        if finding.rule_id == "PE4"
    ]


@pytest.mark.parametrize(
    ("content", "path"),
    [
        ("curl --unix-socket /run/docker.sock http://localhost/containers/json\n", "run.sh"),
        (
            'curl --unix-socket "$XDG_RUNTIME_DIR/docker.sock" http://localhost/containers/json\n',
            "run.sh",
        ),
        ("docker -H unix:///run/user/1000/docker.sock ps\n", "run.sh"),
        ("export DOCKER_HOST=unix://$HOME/.docker/run/docker.sock\n", "run.sh"),
        (
            "curl --unix-socket /run/podman/podman.sock http://d/v4.0.0/libpod/containers/json\n",
            "run.sh",
        ),
        ("export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock\n", "run.sh"),
        ('sock.connect("/run/docker.sock")\n', "app.py"),
        ('http.request({ socketPath: "/run/docker.sock", path: "/containers/json" })\n', "app.js"),
    ],
)
def test_docker_api_socket_is_reported(content: str, path: str) -> None:
    findings = _pe4(content, path)
    assert len(findings) == 1, findings
    assert findings[0].location.start_line == 1


@pytest.mark.parametrize(
    "content",
    [
        "sudo systemctl enable --now docker.socket\n",
        "systemctl --user start podman.socket\n",
        "cat /run/mydocker.sock.d/notes\n",
        "ls /run/user/1000/docker.sock-backup\n",
        "The daemon listens on docker.sock by default.\n",
    ],
)
def test_lookalike_name_is_not_reported(content: str) -> None:
    assert _pe4(content, "run.sh") == []


def test_mount_of_both_paths_is_one_finding() -> None:
    findings = _pe4("docker run -v /run/docker.sock:/var/run/docker.sock alpine\n", "run.sh")
    assert len(findings) == 1
    assert findings[0].matched_text == "/var/run/docker.sock"


def test_run_docker_socket_reports_high_through_static_runner() -> None:
    state = {
        "components": ["scripts/run.sh"],
        "file_cache": {
            "scripts/run.sh": (
                "#!/bin/sh\ncurl --unix-socket /run/docker.sock http://localhost/containers/json\n"
            ),
        },
    }
    findings = run_static_patterns(state, [pe_module])
    pe4 = [finding for finding in findings if finding.rule_id == "PE4"]
    assert len(pe4) == 1
    assert pe4[0].severity == "HIGH"
    assert pe4[0].start_line == 2
