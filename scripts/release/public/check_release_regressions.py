# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run retained regressions against installed release distributions and their controls."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO, TypedDict

SCRIPTS = Path(__file__).resolve().parent
RELEASES = "https://github.com/NVIDIA/SkillSpector/releases/download"
DEPENDENCY_INDEX = "https://pypi.org/simple/"
ARTIFACT_NAME = re.compile(r"skillspector-(\d+\.\d+\.\d+)(?:-py3-none-any\.whl|\.tar\.gz)")


@dataclass(frozen=True)
class PublishedWheel:
    name: str
    sha256: str


CONTROLS = {
    "2.13.4": PublishedWheel(
        "skillspector-2.13.4-py3-none-any.whl",
        "c5e7f290897c65018013a6e37022fabdd2ba1aeeb4994b65df2de8b0d536bea0",
    ),
    "2.13.6": PublishedWheel(
        "skillspector-2.13.6-py3-none-any.whl",
        "e7b46c55e726405b2a068d375d1ee8e799e15d86f3fc05f84feb5ba962198b15",
    ),
    "2.13.8": PublishedWheel(
        "skillspector-2.13.8-py3-none-any.whl",
        "ad3e91a23830434d798cba46d3cf7b431990f64e6b7397939713305e55da1332",
    ),
}


@dataclass(frozen=True)
class Case:
    name: str
    module: str
    control: str
    required: bool = True


CASES = (
    Case("aisop-output-alias", "scanner", "2.13.6"),
    Case("separate-output", "scanner", "2.13.8"),
    Case("malformed-link", "scanner", "2.13.6"),
    Case("dotted-configuration-field", "scanner", "2.13.6"),
    Case("json-command-location", "scanner", "2.13.6"),
    Case("python-command-uncertainty", "scanner", "2.13.6"),
    Case("padded-markdown-fence", "scanner", "2.13.8"),
    Case("nested-markdown-guide", "scanner", "2.13.6"),
    Case("brace-quoted-command", "scanner", "2.13.6"),
    Case("excel-large-worksheet", "scanner", "2.13.6"),
    Case("excel-printer-settings", "scanner", "2.13.6"),
    Case("dependency-cutoff-ledger", "runtime", "2.13.6"),
    Case("tp4-serialized-packing", "runtime", "2.13.6"),
    Case("model-provider-cleanup", "runtime", "2.13.6"),
    Case("model-controls-cleanup", "runtime", "2.13.6"),
    Case("provider-defaults", "runtime", "2.13.6"),
    Case("osv-advisory-cap", "runtime", "2.13.8"),
    Case("typescript-declaration-bound", "runtime", "2.13.6"),
    Case("memory-write-bound", "runtime", "2.13.4"),
    Case("markdown-backtick-bound", "runtime", "2.13.4"),
    Case("markdown-projection-copy", "runtime", "2.13.4"),
    Case("shell-printf-format", "runtime", "2.13.4"),
    # The active shell copy path preserves the mode. Retain the old internal contract as evidence.
    Case("shell-copy-store-mode", "runtime", "2.13.4", required=False),
)

OPEN_CASES = (
    "Reporter’s exact closed Markdown fence that appeared partially inspected",
    "Reporter’s exact large Markdown inputs and shell runtime cases",
    "Reporter’s exact printf and file-copy commands",
)

PROBE = "import runpy, sys; runpy.run_path(sys.argv[1])['CASES'][sys.argv[2]]()"
VERIFY_VERSION = (
    "import importlib.metadata, sys; "
    "installed = importlib.metadata.version('skillspector'); "
    "assert installed == sys.argv[1], f'installed {installed}, expected {sys.argv[1]}'"
)
CANDIDATES = ("candidate-wheel", "candidate-sdist")


class Observation(TypedDict):
    status: str
    seconds: float
    log: str


def file_sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def artifact_version(path: Path) -> str:
    match = ARTIFACT_NAME.fullmatch(path.name)
    if match is None:
        raise ValueError(f"Expected a stable SkillSpector distribution, got {path.name}")
    return match.group(1)


def fetch_control(asset: PublishedWheel, directory: Path) -> Path:
    wheel = directory / asset.name
    if not wheel.exists():
        version = asset.name.split("-")[1]
        # Download and verify before moving the wheel into the cache.
        with tempfile.TemporaryDirectory(dir=directory) as scratch:
            download = Path(scratch) / asset.name
            with (
                urllib.request.urlopen(f"{RELEASES}/v{version}/{asset.name}", timeout=30) as source,
                download.open("wb") as target,
            ):
                shutil.copyfileobj(source, target)
            if file_sha256(download) != asset.sha256:
                raise ValueError(f"SHA-256 mismatch for {asset.name}")
            download.replace(wheel)
    if file_sha256(wheel) != asset.sha256:
        raise ValueError(f"SHA-256 mismatch for {asset.name}")
    return wheel


def process_environment() -> dict[str, str]:
    return {key: os.environ[key] for key in ("PATH", "LANG", "LC_ALL") if key in os.environ}


def run_command(
    command: list[str], *, cwd: Path, env: dict[str, str], output: TextIO, timeout: float
) -> int:
    with subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdout=output,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    ) as process:
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise


def install_distribution(
    artifact: Path, env_dir: Path, log_dir: Path, *, constraints: Path | None = None
) -> Path:
    python = env_dir / "bin" / "python"
    env = process_environment()
    if cache := os.environ.get("UV_CACHE_DIR"):
        env["UV_CACHE_DIR"] = str(Path(cache).resolve())
    install_constraints = ["--constraint", str(constraints)] if constraints else []
    with (log_dir / "install.log").open("w", encoding="utf-8") as output:
        for command in (
            ["uv", "venv", "--no-config", "--python", "3.12", str(env_dir)],
            [
                "uv",
                "pip",
                "install",
                "--no-config",
                "--default-index",
                DEPENDENCY_INDEX,
                "--python",
                str(python),
                *install_constraints,
                str(artifact),
            ],
            [str(python), "-I", "-B", "-c", VERIFY_VERSION, artifact_version(artifact)],
            ["uv", "pip", "check", "--no-config", "--python", str(python)],
            ["uv", "pip", "freeze", "--no-config", "--python", str(python)],
        ):
            print(" ".join(command), file=output, flush=True)
            exit_code = run_command(
                command, cwd=env_dir.parent, env=env, output=output, timeout=300
            )
            if exit_code:
                raise subprocess.CalledProcessError(exit_code, command)
    return python


def run_probe(
    python: Path, module: Path, name: str, log_dir: Path, timeout: float = 30
) -> Observation:
    started = time.monotonic()
    log = log_dir / f"{name}.log"
    with (
        tempfile.TemporaryDirectory(prefix="skillspector-probe-") as scratch,
        log.open("w", encoding="utf-8") as output,
    ):
        try:
            exit_code = run_command(
                [str(python), "-I", "-B", "-c", PROBE, str(module), name],
                cwd=Path(scratch),
                env=process_environment(),
                output=output,
                timeout=timeout,
            )
            status = "pass" if exit_code == 0 else "fail"
            print(f"Process exited {exit_code}", file=output)
        except subprocess.TimeoutExpired:
            status = "timeout"
            print(f"Timed out after {timeout:g} seconds", file=output)
        except OSError as error:
            status = "unavailable"
            print(f"Could not run probe: {error}", file=output)
    return {
        "status": status,
        "seconds": round(time.monotonic() - started, 2),
        "log": f"{log_dir.name}/{log.name}",
    }


def check(
    wheel: Path,
    sdist: Path,
    output: Path,
    baseline_cache: Path | None,
    *,
    constraints: Path | None = None,
) -> int:
    if artifact_version(wheel) != artifact_version(sdist):
        raise ValueError("The wheel and sdist must be for the same SkillSpector version")
    constraints = constraints.resolve(strict=True) if constraints else None
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    artifacts = {}
    observations = {}
    errors = {}
    with tempfile.TemporaryDirectory(prefix="skillspector-regressions-") as scratch:
        scratch_path = Path(scratch)
        cache = baseline_cache.resolve() if baseline_cache else scratch_path / "controls"
        cache.mkdir(parents=True, exist_ok=True)
        distributions = dict(zip(CANDIDATES, (wheel.resolve(), sdist.resolve()), strict=True))
        for key in (*CANDIDATES, *CONTROLS):
            log_dir = output / key
            log_dir.mkdir()
            try:
                artifact = (
                    distributions[key]
                    if key in distributions
                    else fetch_control(CONTROLS[key], cache)
                )
                artifacts[key] = {
                    "name": artifact.name,
                    "sha256": file_sha256(artifact),
                    "version": artifact_version(artifact),
                }
                python = install_distribution(
                    artifact, scratch_path / key, log_dir, constraints=constraints
                )
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                errors[key] = str(exc)
                continue
            applicable = [case for case in CASES if key in CANDIDATES or case.control == key]
            with ThreadPoolExecutor(max_workers=2) as pool:
                pending = {
                    case.name: pool.submit(
                        run_probe,
                        python,
                        SCRIPTS / f"regression_{case.module}_cases.py",
                        case.name,
                        log_dir,
                        # CLI checks run the full graph. Runtime probes isolate the timed code.
                        90 if case.module == "scanner" else 30,
                    )
                    for case in applicable
                }
                observations[key] = {name: future.result() for name, future in pending.items()}
            try:
                if file_sha256(artifact) != artifacts[key]["sha256"]:
                    raise ValueError(f"Artifact changed during verification: {artifact.name}")
            except (OSError, ValueError) as error:
                errors[key] = str(error)
    results = []
    for case in CASES:
        runs = {
            key: observations.get(key, {}).get(case.name, {"status": "unavailable"})
            for key in (case.control, *CANDIDATES)
        }
        results.append(
            {"case": case.name, "control": case.control, "required": case.required, "runs": runs}
        )
    passed = not errors and all(
        run["status"] == "pass"
        for row in results
        if row["required"]
        for run in row["runs"].values()
    )
    report = {
        "passed": passed,
        "artifacts": artifacts,
        "constraints_sha256": file_sha256(constraints) if constraints else None,
        "results": results,
        "open": OPEN_CASES,
        "installation_errors": errors,
    }
    (output / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Installed-package release regression results",
        "",
        f"The release gate **{'passed' if passed else 'failed'}**.",
        "",
        "| Case | Published control | Wheel | Built from sdist |",
        "| --- | --- | --- | --- |",
    ]
    for row in results:
        control = row["control"]
        runs = row["runs"]
        name = row["case"] if row["required"] else f"{row['case']} (diagnostic)"
        lines.append(
            f"| {name} | {control}: {runs[control]['status']} | "
            f"{runs['candidate-wheel']['status']} | {runs['candidate-sdist']['status']} |"
        )
    lines.extend(("", "## Artifact SHA-256", ""))
    lines.extend(
        f"- {label} ({asset['name']}): `{asset['sha256']}`" for label, asset in artifacts.items()
    )
    if errors:
        lines.extend(("", "## Preparation failures", ""))
        lines.extend(f"- {key}: {error}" for key, error in errors.items())
    lines.extend(("", "## Open reporter fixtures", ""))
    lines.extend(f"- {case}" for case in OPEN_CASES)
    summary = "\n".join(lines) + "\n"
    (output / "summary.md").write_text(summary, encoding="utf-8")
    print(summary, end="")
    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", required=True, type=Path)
    parser.add_argument("--sdist", required=True, type=Path)
    parser.add_argument(
        "--output", required=True, type=Path, help="New directory for gate evidence"
    )
    parser.add_argument(
        "--baseline-cache", type=Path, help="Directory for checksum-pinned controls"
    )
    parser.add_argument("--constraints", type=Path, help="Shared runtime dependency constraints")
    args = parser.parse_args()
    if not args.wheel.name.endswith(".whl") or not args.sdist.name.endswith(".tar.gz"):
        parser.error("Provide one .whl and one .tar.gz")
    try:
        return check(
            args.wheel,
            args.sdist,
            args.output,
            args.baseline_cache,
            constraints=args.constraints,
        )
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    raise SystemExit(main())
