# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

PUBLIC_SCRIPTS = Path(__file__).resolve().parents[2] / "scripts" / "release" / "public"


@pytest.fixture
def gate(monkeypatch):
    monkeypatch.syspath_prepend(str(PUBLIC_SCRIPTS))
    import check_release_regressions

    return check_release_regressions


def test_cached_control_must_match_published_sha256(gate, tmp_path) -> None:
    data = b"published wheel"
    digest = hashlib.sha256(data).hexdigest()
    asset = gate.PublishedWheel("skillspector-2.13.6-py3-none-any.whl", digest)
    wheel = tmp_path / asset.name
    wheel.write_bytes(b"tampered")

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        gate.fetch_control(asset, tmp_path)

    wheel.write_bytes(data)
    assert gate.fetch_control(asset, tmp_path) == wheel


def test_probe_runs_outside_checkout_and_captures_timeout(gate, tmp_path) -> None:
    module = tmp_path / "example.py"
    module.write_text(
        "from pathlib import Path\n"
        "from time import sleep\n"
        "def quick():\n"
        "    assert not (Path.cwd() / 'example.py').exists()\n"
        "    print('probe output')\n"
        "def slow():\n"
        "    sleep(5)\n"
        "CASES = {'quick': quick, 'slow': slow}\n",
        encoding="utf-8",
    )
    log = tmp_path / "logs"
    log.mkdir()
    quick = gate.run_probe(Path(sys.executable), module, "quick", log, timeout=5)
    slow = gate.run_probe(Path(sys.executable), module, "slow", log, timeout=0.1)

    assert quick["status"] == "pass"
    assert "probe output" in (log / "quick.log").read_text(encoding="utf-8")
    assert slow["status"] == "timeout"
    assert (log / "slow.log").exists()


def test_install_uses_public_index_without_inheriting_credentials(
    gate, tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("UV_INDEX", "https://example.invalid/private")
    monkeypatch.setenv("OPENAI_API_KEY", "fixture-credential")
    monkeypatch.setenv("GH_TOKEN", "fixture-token")
    executions = []

    def capture(command, *, cwd, env, output, timeout):
        executions.append((command, env))
        return 0

    monkeypatch.setattr(gate, "run_command", capture)
    constraints = tmp_path / "runtime-constraints.txt"
    gate.install_distribution(
        tmp_path / "skillspector-2.13.9.tar.gz",
        tmp_path / "env",
        tmp_path,
        constraints=constraints,
    )

    install, env = executions[1]
    assert install[install.index("--default-index") + 1] == "https://pypi.org/simple/"
    assert install[install.index("--constraint") + 1] == str(constraints)
    assert not {"UV_INDEX", "OPENAI_API_KEY", "GH_TOKEN"} & env.keys()


def test_gate_rejects_mismatched_release_versions(gate, tmp_path) -> None:
    with pytest.raises(ValueError, match="same SkillSpector version"):
        gate.check(
            tmp_path / "skillspector-2.13.8-py3-none-any.whl",
            tmp_path / "skillspector-2.13.9.tar.gz",
            tmp_path / "report",
            None,
        )


@pytest.mark.parametrize(
    ("failing_artifact", "required", "expected_exit"),
    [
        (None, True, 0),
        ("2.13.6", True, 1),
        ("candidate-wheel", True, 1),
        ("candidate-sdist", True, 1),
        ("candidate-wheel", False, 0),
    ],
)
def test_gate_requires_both_candidate_formats_and_a_passing_control(
    gate, tmp_path, monkeypatch, failing_artifact, required, expected_exit
) -> None:
    wheel = tmp_path / "skillspector-2.13.9-py3-none-any.whl"
    sdist = tmp_path / "skillspector-2.13.9.tar.gz"
    control = tmp_path / "skillspector-2.13.6-py3-none-any.whl"
    paths = (wheel, sdist, control)
    for path in paths:
        path.write_bytes(path.name.encode())
    monkeypatch.setattr(
        gate, "CASES", (gate.Case("example", "scanner", "2.13.6", required=required),)
    )
    monkeypatch.setattr(gate, "CONTROLS", {"2.13.6": gate.PublishedWheel(control.name, "")})
    monkeypatch.setattr(gate, "fetch_control", lambda *args: control)
    monkeypatch.setattr(
        gate, "install_distribution", lambda artifact, env, log, **kwargs: Path(sys.executable)
    )
    monkeypatch.setattr(
        gate,
        "run_probe",
        lambda python, module, case, log, timeout: {
            "status": "fail" if log.name == failing_artifact else "pass"
        },
    )

    report_dir = tmp_path / "report"
    assert gate.check(wheel, sdist, report_dir, None) == expected_exit
    report = json.loads((report_dir / "results.json").read_text(encoding="utf-8"))
    assert report["passed"] is (expected_exit == 0)
    assert report["results"][0]["case"] == "example"
    assert report["results"][0]["required"] is required
    assert (
        report["artifacts"]["candidate-sdist"]["sha256"]
        == hashlib.sha256(sdist.read_bytes()).hexdigest()
    )
    assert report["open"]
