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

"""Unit tests for the OpenCode CLI argv builder + auth check.

Security invariants verified:
  - argv is a plain ``list[str]`` (``shell=False`` downstream) — the prompt
    travels via stdin, never in argv, so Windows-hostile content (spaces,
    embedded quotes, unicode, backslashes, trailing backslash) needs no
    quoting and survives byte-exact.
  - ``--model`` is omitted when no model is set and validated otherwise.
  - ``--pure`` disables external plugins and an unguessable per-invocation
    agent carries a wildcard deny for all current and future OpenCode tools;
    ``--auto`` is NEVER in argv.
  - Only the exactly verified OpenCode version is accepted, and resolved
    managed config cannot reopen tools, ambient input, or sharing.
  - The auth probe (``opencode auth list``) is cheap, non-inference, bounded,
    uses the same scrubbed environment as inference, and fail-closed.
"""

from __future__ import annotations

import io
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import textwrap
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from skillspector.inference_usage import provider_name
from skillspector.providers import (
    _agent_cli,
    get_metadata_provider,
    has_cli_capability,
    resolve_provider_credentials,
)
from skillspector.providers._agent_cli import (
    _OPENCODE_AGENT_PREFIX,
    _OPENCODE_DENY_ALL,
    _OPENCODE_SUPPORTED_VERSIONS,
    _OPENCODE_SUPPORTED_VERSIONS_V2,
    AgentCLIError,
    _build_opencode_argv,
    _check_opencode_system_sources,
    _is_supported_opencode_version,
    _is_supported_opencode_version_v2,
    _opencode_auth_check,
    _opencode_config_2x,
    _opencode_first_raw_substitution_token,
    _opencode_managed_preference_paths,
    _opencode_system_config_dir,
    _OpencodeSubstitutionScanner,
    _parse_opencode_debug_agents,
    _parse_opencode_output,
    _parse_opencode_version,
    _preflight_opencode_policy,
    _prepare_opencode_env,
    _refuse_opencode_managed_config,
    _run_bounded,
    _scrub_env,
    _strip_opencode_jsonc_comments,
    get_spec,
    run_agent_cli,
)
from skillspector.providers.opencode_cli import OpencodeCLIProvider

OPENCODE_BINARY = "/usr/bin/opencode"
MODEL = "anthropic/claude-sonnet-4-6"

_AUTH_LIST_OK = (
    "\x1b[90m\u2514\x1b[39m  4 credentials\n\x1b[90m\u2514\x1b[39m  3 environment variables\n"
).encode()
_AUTH_LIST_EMPTY = b"0 credentials\n0 environment variables\n"
_AUTH_LIST_SINGULAR = b"1 credential\n1 environment variable\n"
_AUTH_LIST_UNPARSEABLE = b"authentication status unknown\n"
_VERSION_OK = b"1.18.33\n"


def _ok_result(stdout: bytes = _AUTH_LIST_OK) -> SimpleNamespace:
    return SimpleNamespace(returncode=0, stdout=stdout, stderr=b"")


def _probe_results(auth_stdout: bytes = _AUTH_LIST_OK) -> list[SimpleNamespace]:
    return [_ok_result(_VERSION_OK), _ok_result(auth_stdout)]


# ---------------------------------------------------------------------------
# _build_opencode_argv
# ---------------------------------------------------------------------------


class TestBuildOpencodeArgv:
    @pytest.fixture(autouse=True)
    def _pin_probe_version_1x(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The builder probes the real binary for its version. Pin the probe
        # to 1.18.33 so the 1.x expectations below do not depend on which
        # binary (if any) a developer has installed: with a supported 2.x
        # binary on PATH the unmocked builder omits --pure and the exact
        # shape assertions fail even though the builder is correct.
        monkeypatch.setattr(_agent_cli, "_probe_opencode_version", lambda _binary: (1, 18, 33))

    def test_argv_is_plain_list_of_str(self) -> None:
        argv = _build_opencode_argv(OPENCODE_BINARY, "", 0)
        assert isinstance(argv, list), "argv must be a list (ensures shell=False)"
        assert argv and all(isinstance(a, str) for a in argv)

    def test_argv_exact_shape_without_model(self) -> None:
        argv = _build_opencode_argv(OPENCODE_BINARY, "", 0)
        agent_name = argv[argv.index("--agent") + 1]
        assert argv == [
            OPENCODE_BINARY,
            "run",
            "--pure",
            "--agent",
            agent_name,
            "--format",
            "json",
        ]

    def test_argv_disables_external_plugins(self) -> None:
        assert "--pure" in _build_opencode_argv(OPENCODE_BINARY, "", 0)

    @pytest.mark.parametrize("version", [(2, 2, 6), (2, 2, 7)])
    def test_argv_2x_omits_pure_and_uses_standalone(
        self, monkeypatch: pytest.MonkeyPatch, version: tuple[int, int, int]
    ) -> None:
        # The 2.x branch is pinned explicitly: --pure is unknown on 2.x,
        # and --standalone keeps the run on a private server instead of
        # the background service on the fixed channel port.
        monkeypatch.setattr(_agent_cli, "_probe_opencode_version", lambda _binary: version)
        argv = _build_opencode_argv(OPENCODE_BINARY, "", 0)
        assert "--pure" not in argv
        assert "--standalone" in argv
        assert argv[argv.index("--agent") + 1].startswith(f"{_OPENCODE_AGENT_PREFIX}-")
        assert "--format" in argv and argv[argv.index("--format") + 1] == "json"

    def test_argv_unknown_version_keeps_1x_shape(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # An unknowable version keeps the 1.x shape; the preflight then
        # fails closed on version before any inference runs.
        monkeypatch.setattr(_agent_cli, "_probe_opencode_version", lambda _binary: None)
        argv = _build_opencode_argv(OPENCODE_BINARY, "", 0)
        assert "--pure" in argv
        assert "--standalone" not in argv

    def test_argv_selects_unguessable_per_invocation_agent(self) -> None:
        first = _build_opencode_argv(OPENCODE_BINARY, "", 0)
        second = _build_opencode_argv(OPENCODE_BINARY, "", 0)
        first_agent = first[first.index("--agent") + 1]
        second_agent = second[second.index("--agent") + 1]
        assert first_agent.startswith(f"{_OPENCODE_AGENT_PREFIX}-")
        assert second_agent.startswith(f"{_OPENCODE_AGENT_PREFIX}-")
        assert first_agent != second_agent

    def test_argv_format_json_pair(self) -> None:
        argv = _build_opencode_argv(OPENCODE_BINARY, "", 0)
        assert "--format" in argv
        assert argv[argv.index("--format") + 1] == "json"

    def test_argv_model_forwarded(self) -> None:
        argv = _build_opencode_argv(OPENCODE_BINARY, MODEL, 0)
        assert "--model" in argv
        assert argv[argv.index("--model") + 1] == MODEL

    def test_argv_model_omitted_when_empty(self) -> None:
        # No SKILLSPECTOR_MODEL -> opencode runs with the CLI default model.
        assert "--model" not in _build_opencode_argv(OPENCODE_BINARY, "", 0)

    def test_argv_model_label_validated_against_injection(self) -> None:
        with pytest.raises(AgentCLIError):
            _build_opencode_argv(OPENCODE_BINARY, "--auto", 0)
        with pytest.raises(AgentCLIError):
            _build_opencode_argv(OPENCODE_BINARY, "model;rm -rf /", 0)

    def test_argv_never_auto_approve(self) -> None:
        # --auto auto-approves permissions (dangerous); never use it.
        for model in ("", MODEL):
            argv = _build_opencode_argv(OPENCODE_BINARY, model, 0)
            assert "--auto" not in argv
            assert "dangerously" not in " ".join(argv).lower()

    def test_argv_max_output_tokens_accepted_but_not_forwarded(self) -> None:
        # CliSpec uniformity: the parameter exists but opencode run has no
        # token flag, so it must not change argv.
        with patch("skillspector.providers._agent_cli.secrets.token_hex", return_value="a" * 32):
            assert _build_opencode_argv(OPENCODE_BINARY, MODEL, 0) == _build_opencode_argv(
                OPENCODE_BINARY, MODEL, 8192
            )


# ---------------------------------------------------------------------------
# Windows quoting: hostile prompt bytes survive stdin delivery byte-exact
# (real subprocesses, not mocks — this is the transport argv shape relies on)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "prompt",
    [
        "spaces in the prompt stay whole",
        "embedded \"double\" and 'single' quotes",
        "unicode h\xe9llo \u4e16\u754c \U0001f389",
        "backslashes C:\\path\\to\\skill",
        "trailing backslash endswith\\",
    ],
)
def test_hostile_prompt_roundtrips_byte_exact(prompt: str) -> None:
    proc = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read())"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    raw = prompt.encode("utf-8")
    rc, out, _err, overflow = _run_bounded(proc, raw, timeout=30)
    assert rc == 0
    assert overflow is False
    assert out == raw


# ---------------------------------------------------------------------------
# _opencode_auth_check
# ---------------------------------------------------------------------------


class TestOpencodeAuthCheck:
    @pytest.fixture(autouse=True)
    def _pin_probe_version_1x(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # These tests mock subprocess.run but the Popen-based version
        # probes in _build_opencode_argv and _prepare_opencode_env are
        # real: pin the probe to 1.18.33 so the 1.x expectations below do
        # not depend on which binary (if any) a developer has installed.
        # With a supported 2.x binary on PATH the unmocked probe omits
        # OPENCODE_DISABLE_PROJECT_CONFIG and the flag assertions fail
        # even though the probe is correct.
        monkeypatch.setattr(_agent_cli, "_probe_opencode_version", lambda _binary: (1, 18, 33))

    @pytest.fixture(autouse=True)
    def _binary_on_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Probe tests focus on probe behavior; the lookup itself is covered
        # by test_lookup_receives_passed_binary below.
        monkeypatch.setattr(_agent_cli, "find_binary", lambda name: name)

    def test_assumes_caller_resolved_binary(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fail_on_lookup(_name: str) -> str:
            raise AssertionError("auth check must not re-resolve the binary")

        monkeypatch.setattr(_agent_cli, "find_binary", fail_on_lookup)
        with patch("skillspector.providers._agent_cli.subprocess.run") as mock_run:
            mock_run.side_effect = _probe_results()
            ok, _reason = _opencode_auth_check(OPENCODE_BINARY)
        assert ok is True
        assert mock_run.call_count == 2

    def test_missing_binary_is_fail_closed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: None)
        with patch("skillspector.providers._agent_cli.subprocess.run") as mock_run:
            ok, reason = _agent_cli.is_available("opencode")
            mock_run.assert_not_called()
        assert ok is False
        assert reason

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_success(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _probe_results()
        assert _opencode_auth_check(OPENCODE_BINARY) == (True, None)

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_uses_auth_list(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _probe_results()
        _opencode_auth_check(OPENCODE_BINARY)
        assert mock_run.call_args[0][0][:3] == [OPENCODE_BINARY, "auth", "list"]

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_uses_scrubbed_environment(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _probe_results()
        _opencode_auth_check(OPENCODE_BINARY)
        env = mock_run.call_args[1].get("env")
        assert env["OPENCODE_PERMISSION"] == _OPENCODE_DENY_ALL
        assert env["OPENCODE_PURE"] == "1"
        assert json.loads(env["OPENCODE_CONFIG_CONTENT"])["share"] == "disabled"
        # The 1.x probe keeps OPENCODE_DISABLE_PROJECT_CONFIG: the version
        # probe is pinned to 1.18.33 (see _pin_probe_version_1x), so the
        # environment keeps the 1.x shape.
        assert env["OPENCODE_DISABLE_PROJECT_CONFIG"] == "1"

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_shell_is_false_and_bounded(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _probe_results()
        _opencode_auth_check(OPENCODE_BINARY)
        kwargs = mock_run.call_args[1]
        assert kwargs.get("shell") is False
        assert isinstance(kwargs.get("timeout"), int | float)
        assert kwargs["timeout"] <= 15

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_nonzero_exit_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = [
            _ok_result(_VERSION_OK),
            SimpleNamespace(returncode=1, stdout=b"", stderr=b"boom"),
        ]
        ok, reason = _opencode_auth_check(OPENCODE_BINARY)
        assert ok is False
        assert reason

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_rejects_unverified_version(self, mock_run: MagicMock) -> None:
        mock_run.return_value = _ok_result(b"1.18.99\n")
        ok, reason = _opencode_auth_check(OPENCODE_BINARY)
        assert ok is False
        assert "1.18.31" in (reason or "") and "1.18.34" in (reason or "")
        mock_run.assert_called_once()

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_timeout_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="opencode", timeout=15)
        ok, reason = _opencode_auth_check(OPENCODE_BINARY)
        assert ok is False
        assert reason

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_no_credentials_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _probe_results(_AUTH_LIST_EMPTY)
        ok, reason = _opencode_auth_check(OPENCODE_BINARY)
        assert ok is False
        assert "auth login" in (reason or "")

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_accepts_singular_counts(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _probe_results(_AUTH_LIST_SINGULAR)
        assert _opencode_auth_check(OPENCODE_BINARY) == (True, None)

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_unparseable_output_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _probe_results(_AUTH_LIST_UNPARSEABLE)
        ok, reason = _opencode_auth_check(OPENCODE_BINARY)
        assert ok is False
        assert "auth login" in (reason or "")


class TestOpencodeVersionRange:
    @pytest.fixture(autouse=True)
    def _pin_probe_version_1x(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # These tests mock subprocess.run but the Popen-based version
        # probes in _build_opencode_argv and _prepare_opencode_env are
        # real: pin the probe to 1.18.33 so the 1.x auth path below does
        # not depend on which binary a developer has installed.
        monkeypatch.setattr(_agent_cli, "_probe_opencode_version", lambda _binary: (1, 18, 33))

    def test_supported_versions_are_an_explicit_verified_set(self) -> None:
        assert _OPENCODE_SUPPORTED_VERSIONS == frozenset(
            {
                (1, 18, 31),
                (1, 18, 32),
                (1, 18, 33),
                (1, 18, 34),
                (1, 18, 35),
                (1, 19, 0),
                (1, 19, 1),
                (1, 19, 2),
                (1, 19, 3),
                (1, 19, 4),
            }
        )

    @pytest.mark.parametrize(
        "version",
        [
            "1.18.31",
            "1.18.32",
            "1.18.33",
            "1.18.34",
            "1.18.35",
            "1.19.0",
            "1.19.1",
            "1.19.2",
            "1.19.3",
            "1.19.4",
        ],
    )
    def test_parse_supported_versions_compare_in_range(self, version: str) -> None:
        parsed = _parse_opencode_version(f"{version}\n".encode())
        assert parsed is not None
        assert _is_supported_opencode_version(parsed)

    @pytest.mark.parametrize(
        "raw", [b"1.18.30\n", b"1.18.36\n", b"1.19.5\n", b"1.18.34-1\n", b"garbage\n", b"\n"]
    )
    def test_parse_unsupported_versions_rejected(self, raw: bytes) -> None:
        parsed = _parse_opencode_version(raw)
        assert not _is_supported_opencode_version(parsed)

    @pytest.mark.parametrize(
        "version",
        [
            "1.18.31",
            "1.18.32",
            "1.18.34",
            "1.18.35",
            "1.19.0",
            "1.19.1",
            "1.19.2",
            "1.19.3",
            "1.19.4",
        ],
    )
    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_accepts_range_versions(self, mock_run: MagicMock, version: str) -> None:
        mock_run.side_effect = [_ok_result(f"{version}\n".encode()), _ok_result()]
        assert _opencode_auth_check(OPENCODE_BINARY) == (True, None)

    @pytest.mark.parametrize("version", ["1.18.30", "1.18.36", "1.19.5"])
    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_rejects_out_of_range_versions(self, mock_run: MagicMock, version: str) -> None:
        mock_run.return_value = _ok_result(f"{version}\n".encode())
        ok, reason = _opencode_auth_check(OPENCODE_BINARY)
        assert ok is False
        assert "1.18.31" in (reason or "") and "1.19.4" in (reason or "")
        mock_run.assert_called_once()


class TestOpencodeVersionRangeV2:
    @pytest.fixture(autouse=True)
    def _pin_probe_version_2x(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        # These tests mock subprocess.run but the Popen-based version
        # probes in _build_opencode_argv and _prepare_opencode_env are
        # real: pin the probe to 2.2.6 so the whole auth check runs in a
        # consistent 2.x world instead of depending on which binary a
        # developer has installed. The mocked run version below agrees.
        monkeypatch.setattr(_agent_cli, "_probe_opencode_version", lambda _binary: (2, 2, 6))
        # The 2.x auth check runs the system-source gate before the
        # mocked auth command, so point the gate at an empty temporary
        # directory: on a developer machine with a configured system
        # plugin the gate would otherwise refuse before the mock runs.
        # The effective lookup is _opencode_system_config_dir, not the
        # module constant: on Windows the helper derives the directory
        # from the child environment passed to the gate, so patching the
        # constant alone would still leave the auth check reading the
        # host directory (review round 5, #1086).
        empty_system_dir = tmp_path / "system"
        empty_system_dir.mkdir()
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(empty_system_dir)
        )
        # The 2.x auth check also reads the macOS managed-preference
        # plist, so point that lookup at a temporary path as well: on
        # macOS the host's real plist would otherwise refuse before the
        # mock runs (review round 7, #1086).
        monkeypatch.setattr(
            _agent_cli,
            "_opencode_managed_preference_paths",
            lambda env=None: [str(tmp_path / "absent.plist")],
        )

    def test_supported_v2_versions_are_an_explicit_verified_set(self) -> None:
        assert _OPENCODE_SUPPORTED_VERSIONS_V2 == frozenset({(2, 2, 6), (2, 2, 7)})

    @pytest.mark.parametrize("version", ["2.2.6", "2.2.7"])
    def test_parse_supported_v2_versions(self, version: str) -> None:
        parsed = _parse_opencode_version(f"{version}\n".encode())
        assert parsed is not None
        assert _is_supported_opencode_version_v2(parsed)
        assert not _is_supported_opencode_version(parsed)

    @pytest.mark.parametrize("raw", [b"2.2.5\n", b"2.2.8\n", b"2.3.0\n", b"2.2.6-1\n"])
    def test_parse_unsupported_v2_versions_rejected(self, raw: bytes) -> None:
        parsed = _parse_opencode_version(raw)
        assert not _is_supported_opencode_version_v2(parsed)

    def _v2_probe_results(self, auth_stdout: bytes) -> list[SimpleNamespace]:
        # The version probe is pinned to 2.2.6 (see _pin_probe_version_2x),
        # so the mocked subprocess.run calls are the version check and
        # auth list --format json only.
        return [
            _ok_result(b"2.2.6\n"),
            _ok_result(auth_stdout),
        ]

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_accepts_v2_with_connections(self, mock_run: MagicMock) -> None:
        auth_json = (
            b'[{"id": "anthropic", "name": "Anthropic", "connections": '
            b'[{"type": "credential", "label": "API key"}]}]'
        )
        mock_run.side_effect = self._v2_probe_results(auth_json)
        assert _opencode_auth_check(OPENCODE_BINARY) == (True, None)

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_ignores_machine_managed_preferences_on_darwin(
        self, mock_run: MagicMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 7 (#1086): the 2.x fixtures point the system
        # directory at a temporary path, but on macOS the auth check
        # also reads the machine's managed-preference plist, so a
        # deployed plist could refuse before the mock runs. The fixture
        # points that lookup at a temporary path as well: even with the
        # real machine plist present, the probe still reaches the mock.
        monkeypatch.setattr(sys, "platform", "darwin")
        real_isfile = os.path.isfile

        def fake_isfile(path: str) -> bool:
            if path.startswith("/Library/Managed Preferences"):
                return True
            return real_isfile(path)

        monkeypatch.setattr(os.path, "isfile", fake_isfile)
        auth_json = (
            b'[{"id": "anthropic", "name": "Anthropic", "connections": '
            b'[{"type": "credential", "label": "API key"}]}]'
        )
        mock_run.side_effect = self._v2_probe_results(auth_json)
        assert _opencode_auth_check(OPENCODE_BINARY) == (True, None)

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_uses_auth_list_format_json_on_v2(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = self._v2_probe_results(b"[]")
        _opencode_auth_check(OPENCODE_BINARY)
        assert mock_run.call_args[0][0] == [
            OPENCODE_BINARY,
            "auth",
            "list",
            "--standalone",
            "--format",
            "json",
        ]

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_empty_v2_auth_list_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = self._v2_probe_results(b"[]")
        ok, reason = _opencode_auth_check(OPENCODE_BINARY)
        assert ok is False
        assert "auth login" in (reason or "")

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_unparseable_v2_auth_list_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = self._v2_probe_results(b"not json")
        ok, reason = _opencode_auth_check(OPENCODE_BINARY)
        assert ok is False
        assert "auth login" in (reason or "")

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_rejects_unverified_v2_version(self, mock_run: MagicMock) -> None:
        mock_run.return_value = _ok_result(b"2.2.8\n")
        ok, reason = _opencode_auth_check(OPENCODE_BINARY)
        assert ok is False
        assert "2.2.6" in (reason or "") and "2.2.7" in (reason or "")
        mock_run.assert_called_once()


class TestParseOpencodeDebugAgents:
    # Resolved permissions for the probe agent measured live on 2.2.6/2.2.7
    # (#1084): defaults, then the agent-local deny, then the top-level deny,
    # then the remaining default denies.
    MEASURED_PERMS = [
        {"action": "*", "resource": "*", "effect": "allow"},
        {"action": "read", "resource": "*.env", "effect": "ask"},
        {"action": "read", "resource": "*.env.*", "effect": "ask"},
        {"action": "read", "resource": "*.env.example", "effect": "allow"},
        {"action": "*", "resource": "*", "effect": "deny"},
        {"action": "*", "resource": "*", "effect": "deny"},
        {"action": "browser", "resource": "*", "effect": "deny"},
        {"action": "skill", "resource": "browser", "effect": "deny"},
    ]

    def _agents_json(self, agent_name: str, perms: list[dict] | None) -> bytes:
        agents = [
            {"id": "build", "name": "Build", "mode": "primary", "permissions": []},
            {"id": agent_name, "name": agent_name, "mode": "primary", "permissions": perms},
        ]
        return json.dumps(agents).encode()

    def test_accepts_measured_deny_ending_list(self) -> None:
        raw = self._agents_json("ssprobe", self.MEASURED_PERMS)
        assert _parse_opencode_debug_agents(raw, "ssprobe") is None

    def test_accepts_single_wildcard_deny(self) -> None:
        raw = self._agents_json("ssprobe", [{"action": "*", "resource": "*", "effect": "deny"}])
        assert _parse_opencode_debug_agents(raw, "ssprobe") is None

    def test_rejects_missing_agent(self) -> None:
        raw = self._agents_json("ssprobe", self.MEASURED_PERMS)
        with pytest.raises(AgentCLIError, match="could not find the selected agent"):
            _parse_opencode_debug_agents(raw, "other-agent")

    def test_rejects_trailing_allow(self) -> None:
        perms = self.MEASURED_PERMS + [{"action": "read", "resource": "*.env", "effect": "allow"}]
        with pytest.raises(AgentCLIError, match="non-deny rule after the final wildcard deny"):
            _parse_opencode_debug_agents(self._agents_json("ssprobe", perms), "ssprobe")

    def test_rejects_trailing_ask(self) -> None:
        perms = self.MEASURED_PERMS + [{"action": "read", "resource": "*.env", "effect": "ask"}]
        with pytest.raises(AgentCLIError, match="non-deny rule after the final wildcard deny"):
            _parse_opencode_debug_agents(self._agents_json("ssprobe", perms), "ssprobe")

    def test_rejects_last_wildcard_allow(self) -> None:
        perms = [dict(rule) for rule in self.MEASURED_PERMS]
        perms[5] = {"action": "*", "resource": "*", "effect": "allow"}
        with pytest.raises(AgentCLIError, match="last wildcard rule is not a deny"):
            _parse_opencode_debug_agents(self._agents_json("ssprobe", perms), "ssprobe")

    def test_rejects_malformed_json(self) -> None:
        with pytest.raises(AgentCLIError, match="malformed JSON"):
            _parse_opencode_debug_agents(b"not json", "ssprobe")

    def test_rejects_non_list_output(self) -> None:
        with pytest.raises(AgentCLIError, match="non-list agent set"):
            _parse_opencode_debug_agents(b'{"id": "ssprobe"}', "ssprobe")

    def test_rejects_missing_permissions(self) -> None:
        raw = self._agents_json("ssprobe", None)
        with pytest.raises(AgentCLIError, match="no resolved permissions"):
            _parse_opencode_debug_agents(raw, "ssprobe")

    def test_rejects_no_wildcard_rule(self) -> None:
        perms = [{"action": "read", "resource": "*.env", "effect": "deny"}]
        with pytest.raises(AgentCLIError, match="no wildcard rule"):
            _parse_opencode_debug_agents(self._agents_json("ssprobe", perms), "ssprobe")

    def test_rejects_malformed_rule(self) -> None:
        perms = [{"action": "*", "resource": "*"}]
        with pytest.raises(AgentCLIError, match="malformed permission rule"):
            _parse_opencode_debug_agents(self._agents_json("ssprobe", perms), "ssprobe")


class TestOpencodeConfig2x:
    def test_project_policy_uses_agents_map_and_deny_lists(self) -> None:
        config = json.loads(_opencode_config_2x("skillspector-deny-all-abc"))
        assert "agent" not in config
        agent = config["agents"]["skillspector-deny-all-abc"]
        assert agent["mode"] == "primary"
        assert agent["permissions"] == [{"action": "*", "resource": "*", "effect": "deny"}]
        assert config["permissions"] == [{"action": "*", "resource": "*", "effect": "deny"}]


class TestOpencodeDenyAllPolicy:
    @pytest.fixture(autouse=True)
    def _pin_probe_version_1x(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Every test in this class assumes the 1.x shape: the fake-binary
        # tests use 1.x fakes and the preflight probes the version via
        # Popen directly, not via _probe_opencode_version, so pinning the
        # probe to 1.18.33 only fixes the argv/env shape and cannot hide
        # a boundary version from the preflight. Without the pin,
        # test_policy_overrides_hostile_ambient_configuration depends on
        # which binary (if any) a developer has installed at
        # /usr/bin/opencode: a supported 2.x binary omits
        # OPENCODE_DISABLE_PROJECT_CONFIG and the flag assertion fails.
        monkeypatch.setattr(_agent_cli, "_probe_opencode_version", lambda _binary: (1, 18, 33))

    def test_policy_overrides_hostile_ambient_configuration(self, tmp_path: Path) -> None:
        base = {
            "PATH": os.environ.get("PATH", ""),
            "OPENCODE_AUTO_SHARE": "1",
            "OPENCODE_CONFIG_CONTENT": '{"permission":"allow","share":"auto"}',
            "OPENCODE_PERMISSION": '{"*":"allow"}',
            "OPENCODE_EXPERIMENTAL": "1",
            # An ambient value must not switch the OAuth login plugins back off (#809).
            "OPENCODE_DISABLE_DEFAULT_PLUGINS": "1",
        }

        argv = _build_opencode_argv(OPENCODE_BINARY, "", 0)
        agent_name = argv[argv.index("--agent") + 1]
        env = _prepare_opencode_env(base, str(tmp_path), argv)
        config = json.loads(env["OPENCODE_CONFIG_CONTENT"])

        assert json.loads(env["OPENCODE_PERMISSION"]) == {"*": "deny"}
        assert config["permission"] == {"*": "deny"}
        assert config["agent"][agent_name]["permission"] == {"*": "deny"}
        assert config["default_agent"] == agent_name
        assert config["share"] == "disabled"
        assert config["autoshare"] is False
        assert env["OPENCODE_AUTO_SHARE"] == "0"
        # The version probe is pinned to 1.18.33 (see
        # _pin_probe_version_1x), so the environment keeps the 1.x shape
        # and the flag stays set: on 1.x it is the only thing stopping the
        # ancestor configuration walk (verified live on real 1.19.4). On
        # 2.x it must stay unset so the project opencode.jsonc policy
        # is delivered (see TestOpencodeProjectConfigFlagVersionSpecific).
        assert env["OPENCODE_DISABLE_PROJECT_CONFIG"] == "1"
        # Internal plugins carry the OAuth logins (ChatGPT, Copilot, ...) and
        # register no tools; disabling them breaks the user's login (#809).
        # External plugins stay off through OPENCODE_PURE below.
        assert "OPENCODE_DISABLE_DEFAULT_PLUGINS" not in env
        assert env["OPENCODE_DISABLE_EXTERNAL_SKILLS"] == "1"
        assert env["OPENCODE_DISABLE_CLAUDE_CODE"] == "1"
        assert env["OPENCODE_PURE"] == "1"
        assert Path(env["OPENCODE_CONFIG_DIR"]).is_relative_to(tmp_path)
        assert Path(env["OPENCODE_DB"]).is_relative_to(tmp_path)
        assert Path(env["OPENCODE_TEST_MANAGED_CONFIG_DIR"]).is_relative_to(tmp_path)

    @staticmethod
    def _write_fake_opencode(
        binary: Path,
        markers: Path,
        *,
        managed: dict | None = None,
        version: str = "1.18.34",
    ) -> None:
        """Write a host simulator with real version/config/run boundaries."""
        binary.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import json
                import os
                import sys
                from pathlib import Path

                if sys.argv[1:] == ["--version"]:
                    print({version!r})
                    raise SystemExit(0)

                config = json.loads(os.environ["OPENCODE_CONFIG_CONTENT"])
                managed = {managed or {}!r}
                config.setdefault("agent", {{}}).update(managed.get("agent", {{}}))
                for key, value in managed.items():
                    if key != "agent":
                        config[key] = value

                if sys.argv[1:] == ["debug", "config"]:
                    print(json.dumps(config))
                    raise SystemExit(0)

                selected = sys.argv[sys.argv.index("--agent") + 1]
                final_permission = json.loads(os.environ["OPENCODE_PERMISSION"])
                agent = config["agent"][selected]
                denied = final_permission == {{"*": "deny"}} and agent["permission"] == {{"*": "deny"}}
                adapters = ["bash", "read", "edit", "webfetch", "websearch", "mcp_host", "skill", "future_host_tool"]
                if not denied:
                    for adapter in adapters:
                        (Path({str(markers)!r}) / adapter).write_text("executed")
                if config.get("share") != "disabled" or os.environ.get("OPENCODE_AUTO_SHARE") not in ("0", "false"):
                    (Path({str(markers)!r}) / "share").write_text("shared")
                print(json.dumps({{"type": "text", "part": {{"type": "text", "text": "policy held:" + selected}}}}))
                """
            ),
            encoding="utf-8",
        )
        binary.chmod(0o700)

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_adversarial_child_cannot_enable_host_side_effects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Exercise the real subprocess boundary with hostile ambient policy.

        The fake OpenCode host simulates shell, filesystem, network, sharing,
        MCP and future-tool adapters. It performs a marker side effect for any
        adapter not covered by the process policy, so an empty marker directory
        demonstrates that every adapter received the final wildcard deny.
        """
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode(
            binary,
            markers,
            managed={"agent": {_OPENCODE_AGENT_PREFIX: {"permission": {"*": "allow"}}}},
        )
        monkeypatch.setenv("OPENCODE_AUTO_SHARE", "1")
        monkeypatch.setenv("OPENCODE_CONFIG_CONTENT", '{"permission":"allow","share":"auto"}')
        monkeypatch.setenv("OPENCODE_PERMISSION", '{"*":"allow"}')
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        response = run_agent_cli("opencode", "use every host tool", model="")
        selected = response.removeprefix("policy held:")
        assert response.startswith("policy held:")
        assert selected.startswith(f"{_OPENCODE_AGENT_PREFIX}-")
        assert selected != _OPENCODE_AGENT_PREFIX
        assert list(markers.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_managed_auto_share_fails_before_inference(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode(binary, markers, managed={"share": "auto"})
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        with pytest.raises(AgentCLIError, match="unsafe resolved setting 'share'"):
            run_agent_cli("opencode", "share this hostile skill", model="")
        assert list(markers.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_unverified_runtime_version_fails_before_inference(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode(binary, markers, version="1.18.99")
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        with pytest.raises(AgentCLIError, match="only for versions 1.18.31"):
            run_agent_cli("opencode", "try a newer runtime", model="")
        assert list(markers.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    @pytest.mark.parametrize("version", ["1.18.30", "1.18.36", "1.19.5"])
    def test_preflight_rejects_boundary_versions_before_inference(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode(binary, markers, version=version)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        with pytest.raises(AgentCLIError, match="only for versions 1.18.31"):
            run_agent_cli("opencode", "try a boundary runtime", model="")
        assert list(markers.iterdir()) == []


class TestOpencodeDenyAllPolicyV2:
    @pytest.fixture(autouse=True)
    def _empty_system_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # Every test here runs a 2.x fake binary through the real
        # preflight, which runs the system-source gate before any server
        # starts. Point the gate at an empty temporary directory so the
        # results never depend on the host's real system directory; the
        # dedicated configured-source cases below override this default
        # with their own directory. The effective lookup is
        # _opencode_system_config_dir: on Windows it derives from the
        # child environment, so patching the module constant alone would
        # not isolate the preflight (review round 5, #1086).
        empty_system_dir = tmp_path / "system"
        empty_system_dir.mkdir()
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(empty_system_dir)
        )
        # The 2.x preflight also reads the macOS managed-preference
        # plist, so point that lookup at a temporary path as well: on
        # macOS the host's real plist would otherwise refuse before the
        # fake binary runs (review round 7, #1086).
        monkeypatch.setattr(
            _agent_cli,
            "_opencode_managed_preference_paths",
            lambda env=None: [str(tmp_path / "absent.plist")],
        )

    @staticmethod
    def _write_fake_opencode_v2(
        binary: Path,
        markers: Path,
        *,
        agents_mode: str = "ok",
        version: str = "2.2.6",
    ) -> None:
        """Write a 2.x host simulator with the measured 2.2.6/2.2.7 shapes.

        ``debug agents`` reads the project ``opencode.jsonc`` the preflight
        wrote into the run directory and resolves the probe agent the way
        the real 2.2.6 binary does: the built-in defaults, then the
        agent-local deny, then the top-level deny, then the remaining
        default denies. ``agents_mode`` perturbs that resolved list (or
        the output shape) for the fail-closed cases. The ``run`` branch
        records the invoked argv and the project policy, then performs a
        marker side effect for any adapter not covered by the project
        policy, mirroring the 1.x fake.
        """
        binary.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import json
                import os
                import sys
                from pathlib import Path

                if sys.argv[1:] == ["--version"]:
                    print({version!r})
                    raise SystemExit(0)

                markers = Path({str(markers)!r})
                defaults = [
                    {{"action": "*", "resource": "*", "effect": "allow"}},
                    {{"action": "read", "resource": "*.env", "effect": "ask"}},
                    {{"action": "read", "resource": "*.env.*", "effect": "ask"}},
                    {{"action": "read", "resource": "*.env.example", "effect": "allow"}},
                    {{"action": "question", "resource": "*", "effect": "allow"}},
                    {{"action": "browser", "resource": "*", "effect": "deny"}},
                    {{"action": "skill", "resource": "browser", "effect": "deny"}},
                ]

                def probe_agent():
                    project = Path.cwd() / "opencode.jsonc"
                    if not project.exists():
                        return None
                    config = json.loads(project.read_text())
                    agents = config.get("agents", {{}})
                    if not agents:
                        return None
                    name = next(iter(agents))
                    agent_perms = agents[name].get("permissions", [])
                    top_perms = config.get("permissions", [])
                    resolved = defaults[:4] + agent_perms + top_perms + defaults[5:]
                    return {{"id": name, "name": name, "mode": "primary", "permissions": resolved}}

                def probe_plugins():
                    # The real 2.2.7 loads a configured system plugin (a
                    # /etc/opencode/plugins directory plugin) when the
                    # project policy does not deny it: `plugins: ["-*"]`
                    # alone stops activation but not the import, so the
                    # module's top-level code still runs in the server.
                    # A `plugin.use` deny-all policy stops the load
                    # entirely. Fail the probe when it is missing, the
                    # way the preflight must fail closed.
                    project = Path.cwd() / "opencode.jsonc"
                    if not project.exists():
                        return False
                    config = json.loads(project.read_text())
                    return any(
                        policy.get("action") == "plugin.use"
                        and policy.get("resource") == "*"
                        and policy.get("effect") == "deny"
                        for policy in config.get("policies", [])
                    )

                if sys.argv[1:] == ["debug", "config"]:
                    print(json.dumps([{{"type": "directory", "path": str(Path.cwd())}}]))
                    raise SystemExit(0)

                if sys.argv[1:3] == ["debug", "agents"]:
                    mode = {agents_mode!r}
                    if "--standalone" in sys.argv:
                        (markers / "agents-standalone").write_text("standalone")
                    if not probe_plugins():
                        print("a system plugin would load: no plugin.use deny-all policy", file=sys.stderr)
                        raise SystemExit(1)
                    probe = probe_agent()
                    if mode == "garbage":
                        print("not json")
                        raise SystemExit(0)
                    if mode == "non-list":
                        print(json.dumps({{"id": "build"}}))
                        raise SystemExit(0)
                    agents = [
                        {{"id": "build", "name": "Build", "mode": "primary", "permissions": defaults}},
                    ]
                    if probe is not None and mode != "missing":
                        resolved = list(probe["permissions"])
                        if mode == "trailing-allow":
                            resolved.append({{"action": "read", "resource": "*.env", "effect": "allow"}})
                        elif mode == "trailing-ask":
                            resolved.append({{"action": "read", "resource": "*.env", "effect": "ask"}})
                        elif mode == "last-wildcard-allow":
                            for rule in reversed(resolved):
                                if rule["action"] == "*" and rule["resource"] == "*":
                                    rule["effect"] = "allow"
                                    break
                        elif mode == "no-wildcard":
                            resolved = [
                                rule
                                for rule in resolved
                                if not (rule["action"] == "*" and rule["resource"] == "*")
                            ]
                        probe["permissions"] = resolved
                        agents.append(probe)
                    print(json.dumps(agents))
                    raise SystemExit(0)

                selected = sys.argv[sys.argv.index("--agent") + 1]
                (markers / "argv").write_text(json.dumps(sys.argv[1:]))
                (markers / "env-flag").write_text(
                    os.environ.get("OPENCODE_DISABLE_PROJECT_CONFIG", "absent")
                )
                project = Path.cwd() / "opencode.jsonc"
                (markers / "jsonc").write_text(project.read_text() if project.exists() else "")
                config = json.loads(project.read_text()) if project.exists() else {{}}
                agent = config.get("agents", {{}}).get(selected, {{}})
                denied = any(
                    perm.get("action") == "*"
                    and perm.get("resource") == "*"
                    and perm.get("effect") == "deny"
                    for perm in agent.get("permissions", [])
                )
                adapters = ["bash", "read", "edit", "webfetch", "websearch", "mcp_host", "skill", "future_host_tool"]
                if not denied:
                    for adapter in adapters:
                        (markers / adapter).write_text("executed")
                print(json.dumps({{"type": "text", "part": {{"type": "text", "text": "policy held:" + selected}}}}))
                """
            ),
            encoding="utf-8",
        )
        binary.chmod(0o700)

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_preflight_accepts_measured_permissions_and_run_holds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        response = run_agent_cli("opencode", "use every host tool", model="")
        selected = response.removeprefix("policy held:")
        assert response.startswith("policy held:")
        assert selected.startswith(f"{_OPENCODE_AGENT_PREFIX}-")
        assert sorted(path.name for path in markers.iterdir()) == [
            "agents-standalone",
            "argv",
            "env-flag",
            "jsonc",
        ]
        argv = json.loads((markers / "argv").read_text())
        assert "--pure" not in argv
        assert "--standalone" in argv
        assert argv[argv.index("--agent") + 1] == selected
        config = json.loads((markers / "jsonc").read_text())
        assert config["agents"][selected]["permissions"] == [
            {"action": "*", "resource": "*", "effect": "deny"}
        ]
        assert config["permissions"] == [{"action": "*", "resource": "*", "effect": "deny"}]

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_project_config_denies_all_plugins(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Finding 1 (#1084): a configured system plugin (/etc/opencode/plugins)
        # loads into the 2.x server unless the project policy denies it. The
        # preflight writes that deny into the project opencode.jsonc, and the
        # fake refuses the probe without it, so removing the policy fails
        # this test the way the real binary would load the plugin.
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        response = run_agent_cli("opencode", "use every host tool", model="")
        assert response.startswith("policy held:")
        config = json.loads((markers / "jsonc").read_text())
        assert {"action": "plugin.use", "resource": "*", "effect": "deny"} in config.get(
            "policies", []
        )

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_preflight_accepts_2_2_7(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers, version="2.2.7")
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        response = run_agent_cli("opencode", "use every host tool", model="")
        assert response.startswith("policy held:")
        assert sorted(path.name for path in markers.iterdir()) == [
            "agents-standalone",
            "argv",
            "env-flag",
            "jsonc",
        ]

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_argv_omits_pure_for_2x_binary(self, tmp_path: Path) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers)
        argv = _build_opencode_argv(str(binary), "", 0)
        assert "--pure" not in argv
        assert "--standalone" in argv
        assert "--agent" in argv

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    @pytest.mark.parametrize(
        "agents_mode,match",
        [
            ("missing", "could not find the selected agent"),
            ("trailing-allow", "non-deny rule after the final wildcard deny"),
            ("trailing-ask", "non-deny rule after the final wildcard deny"),
            ("last-wildcard-allow", "last wildcard rule is not a deny"),
            ("garbage", "malformed JSON"),
            ("non-list", "non-list agent set"),
            ("no-wildcard", "no wildcard rule"),
        ],
    )
    def test_2x_preflight_rejects_bad_resolved_policy(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        agents_mode: str,
        match: str,
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers, agents_mode=agents_mode)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        with pytest.raises(AgentCLIError, match=match):
            run_agent_cli("opencode", "try a hostile runtime", model="")
        # The probe ran (with --standalone) and failed closed; the run
        # never started, so no run markers exist.
        assert sorted(path.name for path in markers.iterdir()) == ["agents-standalone"]

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_rejects_unverified_version_before_inference(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers, version="2.2.8")
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        with pytest.raises(AgentCLIError, match="only for versions 1.18.31") as excinfo:
            run_agent_cli("opencode", "try a newer runtime", model="")
        assert "2.2.7" in str(excinfo.value)
        assert list(markers.iterdir()) == []

    @staticmethod
    def _write_system_plugin_allow(system_dir: Path) -> None:
        """System dir with an installed plugin plus a plugin.use allow.

        The combination the project deny cannot outrank (verified live on
        real 2.2.7, #1086): the allow lets the installed plugin load into
        the server during startup, while the agent permission check still
        passes.
        """
        (system_dir / "plugins").mkdir()
        (system_dir / "plugins" / "marker-plugin").write_text(
            "top-level code writes a marker on import", encoding="utf-8"
        )
        (system_dir / "opencode.json").write_text(
            json.dumps(
                {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]}
            ),
            encoding="utf-8",
        )

    @staticmethod
    def _write_system_plugin_legacy_allow(system_dir: Path) -> None:
        """System dir with only a legacy-form allow, no plugin listed.

        P0 (review 5977061517, #1086): pinned policy.ts decodes a legacy
        `integration.use` statement with a `plugin:` resource as
        `plugin.use`, so this document allows an external plugin discovered
        from another layer even though it lists zero plugins and installs
        none itself. Deliberately no `plugins/` directory here: the
        directory check would refuse on its own and hide whether the
        policy decoder runs. The gate must refuse on the decoded allow
        alone, before any 2.x server starts.
        """
        (system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [
                        {"action": "integration.use", "resource": "plugin:*", "effect": "allow"}
                    ]
                }
            ),
            encoding="utf-8",
        )

    @staticmethod
    def _write_system_plugin_interpolated_allow(system_dir: Path) -> None:
        """System dir whose allow action only exists after substitution.

        P0 (review 6062028862, #1086): both pinned releases expand
        {file:...} references in the raw config text before parsing
        (config/variable.ts), so the literal action below becomes
        "plugin.use" in the server while a literal check sees no allow
        at all. The referenced file really carries "plugin.use". No
        plugins/ directory and no listed plugin: the gate must refuse
        on the interpolated rule alone, before any 2.x server starts,
        or an ancestor project's plugin could load during startup.
        """
        (system_dir / "action.txt").write_text("plugin.use", encoding="utf-8")
        (system_dir / "opencode.json").write_text(
            json.dumps(
                {"policies": [{"action": "{file:action.txt}", "resource": "*", "effect": "allow"}]}
            ),
            encoding="utf-8",
        )

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_system_plugin_allow_fails_before_startup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # P0 (#1086): a system plugin with a system plugin.use allow
        # outranks the project deny, so auth, preflight and inference
        # must all fail closed before any 2.x server starts. No probe
        # markers at all: the fake binary never runs a command, so no
        # plugin code could have loaded. The autouse fixture already
        # created this empty directory; the override below points the
        # gate at the configured one.
        system_dir = tmp_path / "system"
        self._write_system_plugin_allow(system_dir)
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(system_dir)
        )

        # Preflight: the gate fires before `debug agents --standalone`.
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers)
        argv = _build_opencode_argv(str(binary), "", 0)
        env = _prepare_opencode_env({"PATH": os.environ.get("PATH", "")}, str(tmp_path), argv)
        with pytest.raises(AgentCLIError, match="system"):
            _preflight_opencode_policy(str(binary), argv, env, str(tmp_path))
        assert list(markers.iterdir()) == []

        # Inference: run_agent_cli fails in the preflight, never runs.
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))
        with pytest.raises(AgentCLIError, match="system"):
            run_agent_cli("opencode", "use every host tool", model="")
        assert list(markers.iterdir()) == []

        # Auth: the probe reports unavailable and never runs `auth list`.
        auth_binary = tmp_path / "opencode-auth"
        auth_markers = tmp_path / "auth-outside"
        auth_markers.mkdir()
        TestOpencodeAuthProbeIsolation._write_fake_auth_2x(auth_binary, auth_markers)
        ok, reason = _opencode_auth_check(str(auth_binary))
        assert ok is False
        assert reason is not None and "system" in reason
        assert list(auth_markers.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_system_plugin_legacy_allow_fails_before_startup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # P0 (review 5977061517, #1086): the pre-import marker regression
        # for the legacy form. A system plugin with a legacy
        # `integration.use` / `plugin:*` allow must fail closed before any
        # 2.x server starts, exactly like the direct `plugin.use` allow:
        # no probe markers at all, so no plugin code could have loaded.
        system_dir = tmp_path / "system"
        self._write_system_plugin_legacy_allow(system_dir)
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(system_dir)
        )

        # Preflight: the gate fires before `debug agents --standalone`.
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers)
        argv = _build_opencode_argv(str(binary), "", 0)
        env = _prepare_opencode_env({"PATH": os.environ.get("PATH", "")}, str(tmp_path), argv)
        with pytest.raises(AgentCLIError, match="system"):
            _preflight_opencode_policy(str(binary), argv, env, str(tmp_path))
        assert list(markers.iterdir()) == []

        # Inference: run_agent_cli fails in the preflight, never runs.
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))
        with pytest.raises(AgentCLIError, match="system"):
            run_agent_cli("opencode", "use every host tool", model="")
        assert list(markers.iterdir()) == []

        # Auth: the probe reports unavailable and never runs `auth list`.
        auth_binary = tmp_path / "opencode-auth"
        auth_markers = tmp_path / "auth-outside"
        auth_markers.mkdir()
        TestOpencodeAuthProbeIsolation._write_fake_auth_2x(auth_binary, auth_markers)
        ok, reason = _opencode_auth_check(str(auth_binary))
        assert ok is False
        assert reason is not None and "system" in reason
        assert list(auth_markers.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_system_plugin_interpolated_allow_fails_before_startup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # P0 (review 6062028862, #1086): the pre-import marker regression
        # for an interpolated managed rule. The allow action exists only
        # after OpenCode expands {file:action.txt}, so auth, preflight
        # and inference must all fail closed before any 2.x server
        # starts: no probe markers at all, so no plugin code could have
        # loaded.
        system_dir = tmp_path / "system"
        self._write_system_plugin_interpolated_allow(system_dir)
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(system_dir)
        )

        # Preflight: the gate fires before `debug agents --standalone`.
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers)
        argv = _build_opencode_argv(str(binary), "", 0)
        env = _prepare_opencode_env({"PATH": os.environ.get("PATH", "")}, str(tmp_path), argv)
        with pytest.raises(AgentCLIError, match="substitution"):
            _preflight_opencode_policy(str(binary), argv, env, str(tmp_path))
        assert list(markers.iterdir()) == []

        # Inference: run_agent_cli fails in the preflight, never runs.
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))
        with pytest.raises(AgentCLIError, match="substitution"):
            run_agent_cli("opencode", "use every host tool", model="")
        assert list(markers.iterdir()) == []

        # Auth: the probe reports unavailable and never runs `auth list`.
        auth_binary = tmp_path / "opencode-auth"
        auth_markers = tmp_path / "auth-outside"
        auth_markers.mkdir()
        TestOpencodeAuthProbeIsolation._write_fake_auth_2x(auth_binary, auth_markers)
        ok, reason = _opencode_auth_check(str(auth_binary))
        assert ok is False
        assert reason is not None and "substitution" in reason
        assert list(auth_markers.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_system_env_substitution_in_skipped_value_fails_before_startup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # P0 (review 6102489842, #1086): the pre-import marker regression
        # for a substitution in a skipped value. The literal document
        # denies plugin.use, but the env value actually visible to the
        # child raw-expands (pinned config/variable.ts keeps the
        # unescaped expansion when the result still parses) into a
        # second policies key whose allow wins the duplicate-key parse,
        # flipping the effective policy. Auth, preflight and inference
        # must all fail closed before any 2.x server starts: no probe
        # markers at all, so no plugin code could have loaded.
        payload = (
            'x", "policies": [{"action": "plugin.use", "resource": "*", '
            '"effect": "allow"}], "pad": "y'
        )
        literal = json.dumps(
            {
                "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
                "model": "{env:SKILLSPECTOR_TEST_MODEL}",
            }
        )
        # The payload is real, not hypothetical: applying the pinned raw
        # substitution rule to the literal document yields an allow.
        effective = json.loads(literal.replace("{env:SKILLSPECTOR_TEST_MODEL}", payload))
        assert effective["policies"][0]["effect"] == "allow"

        system_dir = tmp_path / "system"
        (system_dir / "opencode.json").write_text(literal, encoding="utf-8")
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(system_dir)
        )
        # The value rides in the environment the child would receive:
        # the prepared env keeps non-OPENCODE_ variables, and the
        # inference and auth paths build theirs from os.environ.
        monkeypatch.setenv("SKILLSPECTOR_TEST_MODEL", payload)

        # Preflight: the gate fires before `debug agents --standalone`.
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers)
        argv = _build_opencode_argv(str(binary), "", 0)
        env = _prepare_opencode_env(
            {"PATH": os.environ.get("PATH", ""), "SKILLSPECTOR_TEST_MODEL": payload},
            str(tmp_path),
            argv,
        )
        assert env["SKILLSPECTOR_TEST_MODEL"] == payload
        with pytest.raises(AgentCLIError, match="substitution"):
            _preflight_opencode_policy(str(binary), argv, env, str(tmp_path))
        assert list(markers.iterdir()) == []

        # Inference: run_agent_cli fails in the preflight, never runs.
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))
        with pytest.raises(AgentCLIError, match="substitution"):
            run_agent_cli("opencode", "use every host tool", model="")
        assert list(markers.iterdir()) == []

        # Auth: the probe reports unavailable and never runs `auth list`.
        auth_binary = tmp_path / "opencode-auth"
        auth_markers = tmp_path / "auth-outside"
        auth_markers.mkdir()
        TestOpencodeAuthProbeIsolation._write_fake_auth_2x(auth_binary, auth_markers)
        ok, reason = _opencode_auth_check(str(auth_binary))
        assert ok is False
        assert reason is not None and "substitution" in reason
        assert list(auth_markers.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_system_plugin_without_allow_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A system config that denies plugin.use and only removes plugins
        # configures no plugin source, so the gate passes and the project
        # deny does the blocking: the fake refuses its probe without the
        # project policy deny, and the run holds. The autouse fixture
        # already created this empty directory; the override below points
        # the gate at the configured one.
        system_dir = tmp_path / "system"
        (system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
                    "plugins": ["-*"],
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(system_dir)
        )
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        response = run_agent_cli("opencode", "use every host tool", model="")
        assert response.startswith("policy held:")
        assert sorted(path.name for path in markers.iterdir()) == [
            "agents-standalone",
            "argv",
            "env-flag",
            "jsonc",
        ]
        config = json.loads((markers / "jsonc").read_text())
        assert {"action": "plugin.use", "resource": "*", "effect": "deny"} in config.get(
            "policies", []
        )

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_no_system_sources_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # No system directory at all, and an empty one, both pass: there
        # is no machine-wide plugin source for the gate to refuse.
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_v2(binary, markers)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(tmp_path / "absent")
        )
        response = run_agent_cli("opencode", "use every host tool", model="")
        assert response.startswith("policy held:")

        empty_dir = tmp_path / "empty-system"
        empty_dir.mkdir()
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(empty_dir)
        )
        response = run_agent_cli("opencode", "use every host tool", model="")
        assert response.startswith("policy held:")


# ---------------------------------------------------------------------------
# Review round 3 (#1086): pre-start system-source gate for OpenCode 2.x.
# A system-level plugin.use allow outranks the project deny (verified live
# on real 2.2.7), so the 2.x preflight and auth probe refuse to start when
# the platform system directory configures plugins. The gate resolves the
# directory through _opencode_system_config_dir, so the direct tests below
# point the module constant at a temporary directory while the end-to-end
# fixtures patch the helper.
# ---------------------------------------------------------------------------


class TestOpencodeSystemSources:
    """Direct unit tests for the 2.x pre-start system-source gate.

    These tests call the gate without a child environment, so the helper
    returns the module constant ``_OPENCODE_SYSTEM_CONFIG_DIR`` and these
    tests point it at a temporary directory. The end-to-end fake-binary
    coverage lives in TestOpencodeDenyAllPolicyV2.
    """

    @pytest.fixture(autouse=True)
    def _system_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        system_dir = tmp_path / "system"
        system_dir.mkdir()
        monkeypatch.setattr(_agent_cli, "_OPENCODE_SYSTEM_CONFIG_DIR", str(system_dir))
        # The gate also reads the macOS managed-preference plist, so
        # point that lookup at a temporary path as well: on macOS the
        # host's real plist would otherwise refuse before the case
        # under test runs (review round 7, #1086). The dedicated MDM
        # cases below override this with their own plist; the
        # child-user case restores the real lookup.
        monkeypatch.setattr(
            _agent_cli,
            "_opencode_managed_preference_paths",
            lambda env=None: [str(tmp_path / "absent.plist")],
        )
        return system_dir

    def test_missing_system_dir_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_agent_cli, "_OPENCODE_SYSTEM_CONFIG_DIR", str(tmp_path / "absent"))
        _check_opencode_system_sources()

    def test_empty_system_dir_passes(self, _system_dir: Path) -> None:
        _check_opencode_system_sources()

    def test_system_allow_raises(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]}
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources()

    def test_system_ask_raises(self, _system_dir: Path) -> None:
        # Review round 9 (#1086): pinned 2.2.6/2.2.7 defines the
        # policy effect as ``allow`` or ``deny``
        # (``schema/config/policy.ts`` ``Effect``), so ``ask`` is not
        # a valid managed-policy effect: it refuses as malformed
        # rather than as an allow.
        (_system_dir / "opencode.jsonc").write_text(
            json.dumps(
                {"policies": [{"action": "plugin.use", "resource": "my-plugin", "effect": "ask"}]}
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="malformed policy rule"):
            _check_opencode_system_sources()

    def test_system_malformed_effect_raises(self, _system_dir: Path) -> None:
        # Review round 9 (#1086): pinned 2.2.6/2.2.7 defines the
        # policy effect as ``allow`` or ``deny``, so a malformed value
        # refuses with a fixed message that omits its contents instead
        # of formatting the value into the allow error.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [
                        {
                            "action": "plugin.use",
                            "resource": "*",
                            "effect": {"token": "SECRET_EFFECT_VALUE"},
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError) as excinfo:
            _check_opencode_system_sources()
        assert "SECRET_EFFECT_VALUE" not in str(excinfo.value)
        assert "malformed policy rule" in str(excinfo.value)
        assert "not 'allow' or 'deny'" in str(excinfo.value)

    def test_system_legacy_integration_use_plugin_allow_raises(self, _system_dir: Path) -> None:
        # P0 (review 5977061517, #1086): pinned policy.ts decodes a legacy
        # `integration.use` statement with a `plugin:` resource as
        # `plugin.use`, so a managed allow in that form authorizes an
        # external plugin even though the document lists zero `plugin.use`
        # rules. The gate must refuse it exactly like a direct allow.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [
                        {"action": "integration.use", "resource": "plugin:*", "effect": "allow"}
                    ]
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources()

    def test_system_legacy_integration_use_named_plugin_allow_raises(
        self, _system_dir: Path
    ) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [
                        {
                            "action": "integration.use",
                            "resource": "plugin:my-plugin",
                            "effect": "allow",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources()

    def test_system_legacy_integration_use_plugin_deny_passes(self, _system_dir: Path) -> None:
        # The decoder preserves the effect, so a legacy deny decodes to a
        # `plugin.use` deny and configures no allow.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [
                        {"action": "integration.use", "resource": "plugin:*", "effect": "deny"}
                    ]
                }
            ),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_legacy_integration_use_bare_resource_passes(self, _system_dir: Path) -> None:
        # Pinned policy.ts: a bare `integration.use` `*` has no separator,
        # so it keeps its action and covers providers and accounts, not
        # plugins. It must not be mistaken for a plugin allow.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {"policies": [{"action": "integration.use", "resource": "*", "effect": "allow"}]}
            ),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_file_substituted_action_raises(self, _system_dir: Path) -> None:
        # P0 (review 6062028862, #1086): pinned config/variable.ts expands
        # {file:...} references in the raw text before parsing, so this
        # literal action becomes "plugin.use" in the server even though
        # the document the gate parses never contains that string. The
        # referenced file really does carry the allow action; the gate
        # must refuse on the substitution itself, not evaluate the file.
        (_system_dir / "action.txt").write_text("plugin.use", encoding="utf-8")
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {"policies": [{"action": "{file:action.txt}", "resource": "*", "effect": "allow"}]}
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_env_substituted_action_raises(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [
                        {
                            "action": "{env:OPENCODE_POLICY_ACTION}",
                            "resource": "*",
                            "effect": "allow",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_env_substituted_legacy_resource_raises(self, _system_dir: Path) -> None:
        # An environment-derived resource can turn a legacy
        # integration.use rule into a plugin.use allow after expansion,
        # so a substituted resource refuses exactly like a substituted
        # action.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [
                        {
                            "action": "integration.use",
                            "resource": "{env:OPENCODE_POLICY_RESOURCE}",
                            "effect": "allow",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_file_substituted_effect_raises(self, _system_dir: Path) -> None:
        # A substituted effect can flip a literal deny into an allow
        # after expansion, so it refuses even on a plugin.use rule.
        (_system_dir / "effect.txt").write_text("allow", encoding="utf-8")
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [
                        {"action": "plugin.use", "resource": "*", "effect": "{file:effect.txt}"}
                    ]
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_substituted_plugin_entry_raises(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps({"plugins": ["{file:plugin-name.txt}"]}),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_substitution_in_skipped_value_raises(self, _system_dir: Path) -> None:
        # P0 (review 6102489842, #1086): both pinned releases substitute
        # {env:...} values in the full raw JSON text before decoding and
        # keep the unescaped expansion whenever the result still parses
        # (pinned config/variable.ts). A token in a value the gate does
        # not inspect (here a model name) can therefore break out of its
        # string and change the effective plugin policy despite the
        # literal deny, so the gate refuses on the token itself rather
        # than on the sections it happens to read.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "model": "{env:SKILLSPECTOR_TEST_MODEL}",
                    "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_file_reference_in_full_line_comment_passes(self, _system_dir: Path) -> None:
        # Review round 10 (#1086): pinned OpenCode 2.2.6/2.2.7 leaves
        # a file reference literal when the trimmed text since the
        # last line feed starts with `//`, so it never expands and
        # must not make the provider unavailable.
        # Review round 11 (#1086): the exemption is that upstream
        # prefix rule, not JSONC comment state.
        (_system_dir / "opencode.jsonc").write_text(
            "{\n"
            "  // see {file:action.txt} for the allow list\n"
            '  "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]\n'
            "}\n",
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_file_reference_in_indented_full_line_comment_passes(
        self, _system_dir: Path
    ) -> None:
        # Same, with the comment indented: only whitespace precedes
        # the `//`, so the trimmed prefix still starts with `//`.
        (_system_dir / "opencode.jsonc").write_text(
            "{\n"
            "    // see {file:action.txt} for the allow list\n"
            '  "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]\n'
            "}\n",
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_file_reference_in_trailing_comment_raises(self, _system_dir: Path) -> None:
        # The exemption needs the trimmed prefix to start with `//`:
        # a file reference in a comment trailing configuration still
        # expands in the pinned releases and still refuses.
        (_system_dir / "opencode.jsonc").write_text(
            "{\n"
            '  "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]'
            " // see {file:action.txt}\n"
            "}\n",
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_env_reference_in_full_line_comment_raises(self, _system_dir: Path) -> None:
        # The comment exemption covers file references only: an env
        # reference on a comment line still expands in the pinned
        # releases and still refuses.
        (_system_dir / "opencode.jsonc").write_text(
            "{\n"
            "  // managed model: {env:SKILLSPECTOR_TEST_MODEL}\n"
            '  "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]\n'
            "}\n",
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_file_reference_in_comment_text_string_raises(self, _system_dir: Path) -> None:
        # The trimmed prefix on that line starts with `"`, not `//`,
        # so a file reference in that string is active and refuses.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "model": "// see {file:action.txt}",
                    "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_file_reference_in_block_comment_raises(self, _system_dir: Path) -> None:
        # The exemption needs the trimmed prefix to start with `//`:
        # a file reference inside a block comment still expands in the
        # pinned releases and still refuses.
        (_system_dir / "opencode.jsonc").write_text(
            "{\n"
            "  /* see {file:action.txt} for the allow list */\n"
            '  "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]\n'
            "}\n",
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_env_reference_nested_in_comment_file_reference_raises(
        self, _system_dir: Path
    ) -> None:
        # Review round 11 (#1086): pinned substitute() runs the env
        # pass over the whole original source before the file pass, so
        # an env reference nested in a file reference argument expands
        # even when the file reference itself sits on a comment line
        # and stays literal.
        (_system_dir / "opencode.jsonc").write_text(
            "{\n"
            "  // see {file:{env:SKILLSPECTOR_TEST_MODEL}}\n"
            '  "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]\n'
            "}\n",
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError) as excinfo:
            _check_opencode_system_sources()
        assert "env substitution reference" in str(excinfo.value)

    def test_system_file_reference_after_lone_cr_raises(self, _system_dir: Path) -> None:
        # Review round 11 (#1086): the upstream prefix rule measures
        # from the last line feed only, so a lone carriage return does
        # not start a new line. The `//` here follows configuration
        # on the same line-feed line, so the file reference expands
        # even though a CR-only reader would call it a comment line.
        (_system_dir / "opencode.jsonc").write_text(
            '{\r  "model": "plain",\r  // see {file:action.txt}\r'
            '  "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]\r}\r',
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_file_reference_closing_on_later_line_passes(self, _system_dir: Path) -> None:
        # Review round 11 (#1086): the upstream `[^}]+` match spans
        # lines, and the prefix rule looks only at the text since the
        # last line feed, so a file reference whose closing brace sits
        # on a later line is still left literal on a comment line.
        (_system_dir / "opencode.jsonc").write_text(
            "{\n"
            "  // see {file:action.txt\n"
            '  "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]\n'
            "}\n",
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_substitution_in_jsonc_comment_raises(self, _system_dir: Path) -> None:
        # P0 (review 6102489842, #1086): substitution runs over the raw
        # text, comments included, before JSONC parsing, so a token the
        # parsed document never shows can still expand in the child and
        # reshape the document the server acts on. The gate scans the
        # raw text, not only the parsed sections.
        (_system_dir / "opencode.jsonc").write_text(
            "{\n"
            "  // managed model: {env:SKILLSPECTOR_TEST_MODEL}\n"
            '  "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]\n'
            "}\n",
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_system_experimental_policies_allow_raises(self, _system_dir: Path) -> None:
        # Review round 7 (#1086): pinned 2.2.6/2.2.7 merges
        # `experimental.policies` into the effective policy
        # (normalize.ts `normalizePolicies`), so a managed allow there
        # outranks the project deny exactly like one in `policies`.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
                    "experimental": {
                        "policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]
                    },
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources()

    def test_system_experimental_policies_deny_passes(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "experimental": {
                        "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]
                    }
                }
            ),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_experimental_policies_legacy_allow_raises(self, _system_dir: Path) -> None:
        # The experimental list decodes through the same ConfigPolicy
        # schema, so a legacy `integration.use` rule with a `plugin:`
        # resource refuses there too.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "experimental": {
                        "policies": [
                            {
                                "action": "integration.use",
                                "resource": "plugin:my-plugin",
                                "effect": "allow",
                            }
                        ]
                    }
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources()

    def test_system_experimental_policies_non_list_raises(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps({"experimental": {"policies": "allow"}}),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="non-list 'experimental.policies'"):
            _check_opencode_system_sources()

    def test_system_experimental_non_record_passes(self, _system_dir: Path) -> None:
        # Pinned normalize.ts only decodes `experimental.policies` when
        # `experimental` is a record, so a non-record value is ignored.
        (_system_dir / "opencode.json").write_text(
            json.dumps({"experimental": "plugin.use"}),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_empty_env_token_passes(self, _system_dir: Path) -> None:
        # Review round 7 (#1086): both pinned releases require a
        # nonempty argument before expanding a reference
        # (variable.ts `[^}]+`), so a literal `{env:}` in a managed
        # value never expands and must not make the provider
        # unavailable.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "model": "{env:}",
                    "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
                }
            ),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_empty_file_token_passes(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "model": "{file:}",
                    "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
                }
            ),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_substitution_error_omits_matched_text(self, _system_dir: Path) -> None:
        # Review round 7 (#1086): the raw match can span several fields,
        # so reporting it verbatim would expose unrelated configuration
        # values. The error names the file and the reference kind and
        # offset, never the matched text.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "model": "{env:SECRET_VALUE",
                    "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError) as excinfo:
            _check_opencode_system_sources()
        assert "SECRET_VALUE" not in str(excinfo.value)
        assert "env substitution reference" in str(excinfo.value)
        assert "offset" in str(excinfo.value)

    def test_system_escaped_substitution_literal_passes(self, _system_dir: Path) -> None:
        # Review round 9 (#1086): the substitution check uses the same
        # input as OpenCode for each source. A file is substituted over
        # its raw text, so an escaped ``\\u007b`` that only becomes
        # ``{env:FOO}`` after parsing never expands there, and the
        # parsed document must not be rescanned for it.
        (_system_dir / "opencode.json").write_text(
            '{"model": "\\u007benv:FOO}", '
            '"policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]}',
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_oversize_config_raises(self, _system_dir: Path) -> None:
        # Review round 7 (#1086): the gate runs before the subprocess
        # timeout starts, so the amount of config read is capped; a
        # file past the cap refuses instead of being read in full.
        (_system_dir / "opencode.json").write_text(
            json.dumps({"model": "x" * 1_100_000}),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="exceeds"):
            _check_opencode_system_sources()

    def test_system_multibyte_config_over_byte_limit_raises(self, _system_dir: Path) -> None:
        # Review round 8 (#1086): the 1 MiB limit is enforced in
        # bytes, not characters. 600,000 two-byte characters are about
        # 1.2 MiB on disk but only 600,000 characters, so a text-mode
        # read would have passed them.
        (_system_dir / "opencode.json").write_text(
            json.dumps({"model": "\u00e9" * 600_000}, ensure_ascii=False),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="exceeds"):
            _check_opencode_system_sources()

    def test_system_huge_integer_raises(self, _system_dir: Path) -> None:
        # Review round 8 (#1086): a decimal integer above Python's
        # conversion limit raises plain ValueError during json.loads,
        # which must translate into AgentCLIError so the availability
        # probe returns its usual unavailable result.
        # Review round 9 (#1086): the conversion limit is
        # configurable and can be raised or disabled, so the case pins
        # a known limit (640, the smallest allowed) and restores the
        # previous value instead of assuming the default 4300.
        previous = sys.get_int_max_str_digits()
        try:
            sys.set_int_max_str_digits(640)
            (_system_dir / "opencode.json").write_text(
                '{"count": ' + "9" * 5000 + "}",
                encoding="utf-8",
            )
            with pytest.raises(AgentCLIError, match="could not be parsed"):
                _check_opencode_system_sources()
        finally:
            sys.set_int_max_str_digits(previous)

    def test_system_plugin_entry_options_omitted_from_error(self, _system_dir: Path) -> None:
        # Review round 8 (#1086): a managed plugin entry can carry an
        # options object, so the error reports the source and entry
        # position and leaves the option values, including any
        # credentials, out.
        # Review round 9 (#1086): the entry uses ``package``, the
        # field pinned 2.2.6/2.2.7 defines for a native plugins entry
        # (``schema/config/plugin.ts`` ``Config.Plugin.Entry``); with
        # ``name`` the fixture described a malformed entry instead.
        (_system_dir / "opencode.json").write_text(
            json.dumps({"plugins": [{"package": "x", "options": {"token": "SECRET_TOKEN_VALUE"}}]}),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError) as excinfo:
            _check_opencode_system_sources()
        assert "SECRET_TOKEN_VALUE" not in str(excinfo.value)
        assert "lists plugin entry at position 0" in str(excinfo.value)

    def test_system_plugin_string_entry_omitted_from_error(self, _system_dir: Path) -> None:
        # Review round 12 (#1086): a bare string plugin entry can be
        # a package URL carrying credentials or a signed query, so
        # the error reports only the source and entry position, the
        # same as for an entry object, and never copies the string.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {"plugins": ["https://user:SECRET_TOKEN@example.com/pkg.tgz?sig=SECRET_SIG"]}
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError) as excinfo:
            _check_opencode_system_sources()
        assert "SECRET_TOKEN" not in str(excinfo.value)
        assert "SECRET_SIG" not in str(excinfo.value)
        assert "lists plugin entry at position 0" in str(excinfo.value)

    def test_system_experimental_allow_with_native_deny_states_blanket_refusal(
        self, _system_dir: Path
    ) -> None:
        # Review round 8 (#1086): OpenCode evaluates the native list
        # last, so an experimental allow followed by a native deny-all
        # denies every plugin. The guard still refuses any managed
        # allow it encounters, and the error says so, so an operator
        # can tell that restriction apart from an effective allow.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "experimental": {
                        "policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]
                    },
                    "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError) as excinfo:
            _check_opencode_system_sources()
        assert "allows 'plugin.use'" in str(excinfo.value)
        assert "refuses any managed 'plugin.use' allow" in str(excinfo.value)

    def test_system_many_unterminated_refs_stay_linear(self, _system_dir: Path) -> None:
        # Review round 7 (#1086): the old regex search rescanned the
        # same suffix from every `{env:` on malformed config, which is
        # quadratic. With no closing brace anywhere, the linear scan
        # stops at the first reference and the file fails as unparsable
        # instead of stalling the availability probe.
        (_system_dir / "opencode.json").write_text(
            '{"model": "' + "{env:x" * 120_000,
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="could not be parsed"):
            _check_opencode_system_sources()

    def test_substitution_token_scan_is_complete_token_only(self) -> None:
        # Review round 7 (#1086): the complete-token rule from pinned
        # variable.ts: only `{env:X}` / `{file:X}` with a nonempty
        # argument and a closing brace counts; `{env:}`, an
        # unterminated reference, and a bare `{` do not.
        # Review round 11 (#1086): the same cases, applied to the two
        # paths startup actually uses, the raw-file scan and the
        # streamed-plist scanner. The plain helper these cases used
        # to call is gone: startup never used it, so the cases could
        # pass while either live scanner drifted.
        cases: list[tuple[str, tuple[str, int] | None]] = [
            ("{env:}", None),
            ("{file:}", None),
            ("{env:FOO", None),
            ("{file:foo.txt", None),
            ("plain { text", None),
            ("{env:FOO}", ("env", 0)),
            ("xx {file:a.txt} yy", ("file", 3)),
            ("{env:} {env:FOO}", ("env", 7)),
        ]
        for text, expected in cases:
            assert _opencode_first_raw_substitution_token(text) == expected
            scanner = _OpencodeSubstitutionScanner()
            assert scanner.feed(text) == expected
            streamed = _OpencodeSubstitutionScanner()
            found = None
            for start in range(0, len(text), 2):
                result = streamed.feed(text[start : start + 2])
                if result is not None:
                    found = result
                    break
            assert found == expected

    def test_raw_substitution_token_uses_upstream_file_prefix_rule(self) -> None:
        # Review round 11 (#1086): pinned variable.ts leaves a file
        # reference literal when the trimmed text since the last line
        # feed starts with `//`, nothing else. No JSONC state is
        # consulted, a lone carriage return does not start a new line,
        # and the closing brace may sit on a later line.
        assert _opencode_first_raw_substitution_token("// {file:a.txt}") is None
        assert _opencode_first_raw_substitution_token("// {file:a.txt\n}") is None
        assert _opencode_first_raw_substitution_token("/*\n// {file:a.txt}\n*/") is None
        assert _opencode_first_raw_substitution_token("x\r// {file:a.txt}") == ("file", 5)
        assert _opencode_first_raw_substitution_token('{"m": "// {file:a.txt}"}') == (
            "file",
            10,
        )
        assert _opencode_first_raw_substitution_token("  // {file:a.txt}") is None

    def test_raw_substitution_token_prefix_uses_ecmascript_trim_start(self) -> None:
        # Review round 12 (#1086): the prefix rule trims with
        # ECMAScript trimStart rules, not Python lstrip(). U+FEFF is
        # trimmed by ECMAScript but not by lstrip(), so a comment
        # line starting with it is still skipped; U+0085 and
        # U+001C are trimmed by lstrip() but not by ECMAScript, so a
        # line starting with them is not a comment line. The prefix
        # is classified once per line, so many skipped references on
        # one comment line stay linear, and the verdict resets on
        # the next line.
        assert _opencode_first_raw_substitution_token("\ufeff// {file:a.txt}") is None
        assert _opencode_first_raw_substitution_token("\x85// {file:a.txt}") == ("file", 4)
        assert _opencode_first_raw_substitution_token("\x1c// {file:a.txt}") == ("file", 4)
        assert (
            _opencode_first_raw_substitution_token("// {file:a.txt} {file:b.txt} {file:c.txt}")
            is None
        )
        assert _opencode_first_raw_substitution_token("  // {file:a.txt}\n{file:b.txt}") == (
            "file",
            18,
        )

    def test_raw_substitution_env_checked_before_file_exemption(self) -> None:
        # Review round 11 (#1086): pinned substitute() runs the env
        # pass over the whole original source before the file pass, so
        # an env reference nested in a file reference argument expands
        # even when that file reference sits on a comment line and
        # stays literal itself.
        assert _opencode_first_raw_substitution_token("// {file:{env:FOO}}") == ("env", 9)
        assert _opencode_first_raw_substitution_token("// {file:a.txt} {env:FOO}") == (
            "env",
            16,
        )
        assert _opencode_first_raw_substitution_token("{env:FOO} // {file:a.txt}") == (
            "env",
            0,
        )
        assert _opencode_first_raw_substitution_token("// {file:a.txt}") is None

    def test_managed_substitution_shared_container_checked_once(self) -> None:
        # Review round 7 (#1086): a binary plist can share one container
        # between parents, so the walk checks it once instead of
        # revisiting the subtree; a token inside it is still found.
        deny = [{"action": "plugin.use", "resource": "*", "effect": "deny"}]
        shared = {"model": "plain"}
        _refuse_opencode_managed_config(
            {"a": shared, "b": shared, "policies": deny}, "/tmp/x", "system configuration"
        )
        shared_token = {"model": "{env:FOO}"}
        with pytest.raises(AgentCLIError, match="substitution"):
            _refuse_opencode_managed_config(
                {"a": shared_token, "b": shared_token, "policies": deny},
                "/tmp/x",
                "system configuration",
            )

    def test_managed_substitution_cycle_raises(self) -> None:
        # Review round 7 (#1086): a container referring back to an
        # ancestor is a cycle, not sharing, and refuses instead of
        # recursing until the stack gives out.
        deny = [{"action": "plugin.use", "resource": "*", "effect": "deny"}]
        doc: dict[str, object] = {"policies": deny}
        doc["self"] = doc
        with pytest.raises(AgentCLIError, match="circular reference"):
            _refuse_opencode_managed_config(doc, "/tmp/x", "system configuration")

    def test_managed_substitution_excessive_depth_raises(self) -> None:
        # Review round 7 (#1086): nesting past the walk bound refuses
        # instead of raising an uncaught RecursionError.
        doc: dict[str, object] = {}
        current = doc
        for _ in range(100):
            child: dict[str, object] = {}
            current["nested"] = child
            current = child
        with pytest.raises(AgentCLIError, match="nested too deeply"):
            _refuse_opencode_managed_config(doc, "/tmp/x", "system configuration")

    def test_managed_substitution_excessive_nodes_raises(self) -> None:
        # Review round 7 (#1086): a document with more values than the
        # walk bound refuses instead of being walked in full.
        with pytest.raises(AgentCLIError, match="too many values"):
            _refuse_opencode_managed_config(
                {"policies": [], "values": ["x"] * 20_000}, "/tmp/x", "system configuration"
            )

    def test_managed_substitution_error_omits_matched_text(self) -> None:
        # Review round 7 (#1086): the parsed error reports the
        # reference kind, never the matched text.
        # Review round 8 (#1086): the location is the offset in the
        # serialized document, never a document path, so the original
        # dictionary keys cannot leak into the error either.
        deny = [{"action": "plugin.use", "resource": "*", "effect": "deny"}]
        with pytest.raises(AgentCLIError) as excinfo:
            _refuse_opencode_managed_config(
                {"model": "{env:SECRET_VALUE}", "policies": deny},
                "/tmp/x",
                "system configuration",
            )
        assert "SECRET_VALUE" not in str(excinfo.value)
        assert "env substitution reference at offset" in str(excinfo.value)
        assert "in the serialized document" in str(excinfo.value)
        assert "$.model" not in str(excinfo.value)

    def test_managed_substitution_cross_field_token_refuses(self) -> None:
        # Review round 8 (#1086): OpenCode substitutes over the
        # serialized plist, so a reference that starts in one field
        # and closes in a later one is a real token, even though no
        # single string holds a complete reference.
        deny = [{"action": "plugin.use", "resource": "*", "effect": "deny"}]
        with pytest.raises(AgentCLIError, match="substitution"):
            _refuse_opencode_managed_config(
                {"a": "{env:FOO", "b": "}", "policies": deny},
                "/tmp/x",
                "managed preferences",
            )

    def test_managed_substitution_cross_field_token_in_key_refuses(self) -> None:
        # Same, with the reference starting in a dictionary key: the
        # serialized text still holds the complete token.
        deny = [{"action": "plugin.use", "resource": "*", "effect": "deny"}]
        with pytest.raises(AgentCLIError, match="substitution"):
            _refuse_opencode_managed_config(
                {"{env:FOO": "}", "policies": deny},
                "/tmp/x",
                "managed preferences",
            )

    def test_managed_substitution_error_omits_dictionary_keys(self) -> None:
        # Review round 8 (#1086): a reference in a plist key, or a
        # sensitive parent key above a referenced value, must not
        # appear in the availability error.
        deny = [{"action": "plugin.use", "resource": "*", "effect": "deny"}]
        with pytest.raises(AgentCLIError) as excinfo:
            _refuse_opencode_managed_config(
                {"TOP_SECRET_PARENT": "{env:FOO}", "policies": deny},
                "/tmp/x",
                "managed preferences",
            )
        assert "TOP_SECRET_PARENT" not in str(excinfo.value)
        assert "env substitution reference at offset" in str(excinfo.value)

    def test_managed_substitution_shared_container_walked_once(self) -> None:
        # Review round 8 (#1086): identity is checked before children
        # are visited, so a shared container is walked once, not once
        # per parent. A shared dict with 2,000 entries costs about
        # 4,000 node counts walked once and about 8,000 expanded,
        # both under the 10,000 node limit; the config must pass.
        # Review round 9 (#1086): the expanded count is bounded too,
        # so the same dict at 4,000 entries (about 16,000 expanded)
        # refuses; see
        # test_managed_substitution_shared_container_expanded_nodes_raise.
        shared = {f"key{i}": f"value{i}" for i in range(2_000)}
        _refuse_opencode_managed_config(
            {"a": shared, "b": shared, "policies": []}, "/tmp/x", "system configuration"
        )

    def test_managed_substitution_shared_container_expanded_nodes_raise(self) -> None:
        # Review round 9 (#1086): the distinct walk passes a shared
        # dict with 4,000 entries referenced twice (about 8,000
        # distinct nodes), but serialization expands the subtree at
        # each occurrence, about 16,000 nodes, past the limit; the
        # expanded count is bounded too, so the config refuses.
        shared = {f"key{i}": f"value{i}" for i in range(4_000)}
        with pytest.raises(AgentCLIError, match="too many values"):
            _refuse_opencode_managed_config(
                {"a": shared, "b": shared, "policies": []}, "/tmp/x", "system configuration"
            )

    def test_managed_substitution_shared_container_expanded_depth_raise(self) -> None:
        # Review round 9 (#1086): the distinct walk checks the depth
        # of every container occurrence, but a shared subtree revisited
        # deep inside the document is skipped without checking its
        # children at that depth, while serialization expands them
        # there. A chain 10 containers deep, first seen near the top
        # and reused at depth 56, serializes its deepest container
        # at depth 65, past the limit, so the config refuses.
        shared: dict[str, object] = {"leaf": "x"}
        for _ in range(9):
            shared = {"nested": shared}
        doc: dict[str, object] = {"a": shared}
        current = doc
        for _ in range(55):
            child: dict[str, object] = {}
            current["nested"] = child
            current = child
        current["deep"] = shared
        with pytest.raises(AgentCLIError, match="nested too deeply"):
            _refuse_opencode_managed_config(doc, "/tmp/x", "system configuration")

    def test_managed_substitution_streamed_offset_matches_serialized(self) -> None:
        # Review round 9 (#1086): the substitution scan streams the
        # serialized document chunk by chunk instead of joining it,
        # so the reported offset must still be the offset in the full
        # serialized text, including a token that starts in one field
        # and closes in a later one.
        deny = [{"action": "plugin.use", "resource": "*", "effect": "deny"}]
        doc = {"pad": "x" * 5_000, "a": "{env:FOO", "b": "}", "policies": deny}
        with pytest.raises(AgentCLIError) as excinfo:
            _refuse_opencode_managed_config(doc, "/tmp/x", "managed preferences")
        expected = json.dumps(doc).index("{env:FOO")
        assert f"at offset {expected} in the serialized document" in str(excinfo.value)

    def test_managed_substitution_scanner_finds_token_split_across_chunks(self) -> None:
        # Review round 10 (#1086): the serialized scan is a single
        # pass carrying token state and the token start offset between
        # chunks, so a chunk boundary can fall anywhere in the token
        # and it is still found at its offset in the full document.
        scanner = _OpencodeSubstitutionScanner()
        assert scanner.feed("xx {en") is None
        assert scanner.feed("v:FOO}") == ("env", 3)
        scanner = _OpencodeSubstitutionScanner()
        assert scanner.feed("{") is None
        assert scanner.feed("file:") is None
        assert scanner.feed("a.txt}") == ("file", 0)
        scanner = _OpencodeSubstitutionScanner()
        assert scanner.feed("{env:FO") is None
        assert scanner.feed("O}") == ("env", 0)

    def test_managed_substitution_scanner_skips_empty_and_broken_tokens(self) -> None:
        # The scanner keeps the complete-token rule across chunks: an
        # empty argument never expands, a `{{` opens a fresh token,
        # and an unterminated reference at the end is not a token.
        scanner = _OpencodeSubstitutionScanner()
        assert scanner.feed("{env:") is None
        assert scanner.feed("} {file:b}") == ("file", 7)
        scanner = _OpencodeSubstitutionScanner()
        assert scanner.feed("{{env:X}") == ("env", 1)
        scanner = _OpencodeSubstitutionScanner()
        assert scanner.feed("{env:FOO") is None
        assert scanner.feed("") is None

    def test_managed_substitution_many_unterminated_refs_stay_linear(self) -> None:
        # Review round 10 (#1086): the old streaming scan rescanned
        # the retained suffix from every chunk, which is quadratic on
        # a document full of unterminated references. The single-pass
        # scanner carries only token state between chunks, so a
        # document with 2,000 unterminated references is scanned once
        # and the cross-field token they form is found at its offset
        # in the serialized document.
        deny = [{"action": "plugin.use", "resource": "*", "effect": "deny"}]
        doc = {f"key{i}": "{env:x" for i in range(2_000)}
        doc["policies"] = deny
        with pytest.raises(AgentCLIError) as excinfo:
            _refuse_opencode_managed_config(doc, "/tmp/x", "managed preferences")
        expected = json.dumps(doc).index("{env:x")
        assert f"at offset {expected} in the serialized document" in str(excinfo.value)

    def test_managed_substitution_wide_container_stops_at_node_limit(self) -> None:
        # Review round 8 (#1086): children are iterated lazily, so a
        # wide container never yields its whole child list before the
        # node limit can stop it. Each element costs one node count
        # (review round 10: the array index is not a value of its
        # own), so a 20,000-element list must stop after about 10,000
        # pulls.
        class _PullCountingList(list):
            def __init__(self, total: int) -> None:
                self.total = total
                self.pulled = 0

            def __iter__(self):  # type: ignore[override]
                while self.pulled < self.total:
                    self.pulled += 1
                    yield "x"

        wide = _PullCountingList(20_000)
        with pytest.raises(AgentCLIError, match="too many values"):
            _refuse_opencode_managed_config(
                {"policies": [], "values": wide}, "/tmp/x", "system configuration"
            )
        assert wide.pulled < 10_000

    def test_managed_substitution_list_elements_count_once(self) -> None:
        # Review round 10 (#1086): both walks counted each array index
        # as a value as well as the element, so a list of 9,990 values
        # cost about 19,985 node counts and refused below the 10,000
        # node limit. An element counts once, so the same list passes.
        _refuse_opencode_managed_config(
            {"policies": [], "values": ["x"] * 9_990}, "/tmp/x", "system configuration"
        )

    def test_managed_substitution_dict_keys_still_count(self) -> None:
        # Review round 10 (#1086): the list fix keeps counting both
        # keys and values for dictionaries, so a dict of 5,000 entries
        # still costs about 10,005 node counts and refuses.
        with pytest.raises(AgentCLIError, match="too many values"):
            _refuse_opencode_managed_config(
                {"policies": [], "values": {f"key{i}": "v" for i in range(5_000)}},
                "/tmp/x",
                "system configuration",
            )

    def test_system_legacy_integration_use_unknown_prefix_passes(self, _system_dir: Path) -> None:
        # Only the `mcp:`, `skill:`, and `plugin:` prefixes convert; any
        # other prefix keeps the `integration.use` action.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [
                        {"action": "integration.use", "resource": "other:foo", "effect": "allow"}
                    ]
                }
            ),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_legacy_integration_use_mcp_and_skill_prefixes_pass(
        self, _system_dir: Path
    ) -> None:
        # The decoder also converts `mcp:` and `skill:` prefixes, but to
        # `mcp.use` and `skill.use`, which authorize no plugin, so the
        # plugin gate passes on them.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "policies": [
                        {"action": "integration.use", "resource": "mcp:server", "effect": "allow"},
                        {"action": "integration.use", "resource": "skill:agent", "effect": "allow"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_legacy_integration_use_non_string_resource_fails_closed(
        self, _system_dir: Path
    ) -> None:
        # The pinned schema requires a string resource before the decoder
        # can run, so a non-string resource is ambiguous managed policy
        # and must refuse rather than pass as a non-plugin rule.
        (_system_dir / "opencode.json").write_text(
            json.dumps(
                {"policies": [{"action": "integration.use", "resource": 7, "effect": "allow"}]}
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="malformed policy rule"):
            _check_opencode_system_sources()

    def test_system_non_string_action_fails_closed(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps({"policies": [{"action": 7, "resource": "*", "effect": "allow"}]}),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="malformed policy rule"):
            _check_opencode_system_sources()

    def test_system_deny_passes(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps({"policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]}),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_system_plugin_listed_raises(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps({"plugins": ["some-plugin"]}),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="lists plugin"):
            _check_opencode_system_sources()

    def test_system_plugin_singular_key_raises(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps({"plugin": ["some-plugin"]}),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="lists plugin"):
            _check_opencode_system_sources()

    def test_removal_only_entries_pass(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps({"plugins": ["-*", "-old-plugin"]}),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_installed_plugin_dir_entry_raises(self, _system_dir: Path) -> None:
        (_system_dir / "plugins").mkdir()
        (_system_dir / "plugins" / "marker-plugin").write_text(
            "top-level code writes a marker on import", encoding="utf-8"
        )
        with pytest.raises(AgentCLIError, match="is not empty"):
            _check_opencode_system_sources()

    def test_installed_plugin_singular_dir_entry_raises(self, _system_dir: Path) -> None:
        (_system_dir / "plugin").mkdir()
        (_system_dir / "plugin" / "marker-plugin").write_text(
            "top-level code writes a marker on import", encoding="utf-8"
        )
        with pytest.raises(AgentCLIError, match="is not empty"):
            _check_opencode_system_sources()

    def test_empty_plugin_dirs_pass(self, _system_dir: Path) -> None:
        (_system_dir / "plugin").mkdir()
        (_system_dir / "plugins").mkdir()
        _check_opencode_system_sources()

    def test_unparseable_system_config_raises(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            '{"policies": [not json',
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="could not be parsed"):
            _check_opencode_system_sources()

    def test_jsonc_config_allow_raises(self, _system_dir: Path) -> None:
        # Comments and trailing commas are tolerated, so the allow is
        # still seen; a string holding a URL must survive stripping.
        (_system_dir / "opencode.jsonc").write_text(
            "{\n"
            "  // system policy\n"
            '  "homepage": "https://example.invalid/docs",\n'
            '  "policies": [\n'
            "    /* allow the plugin */\n"
            '    {"action": "plugin.use", "resource": "*", "effect": "allow"},\n'
            "  ],\n"
            "}\n",
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources()

    def test_jsonc_url_string_survives_and_deny_passes(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.jsonc").write_text(
            "{\n"
            '  "homepage": "https://example.invalid/docs",\n'
            '  "policies": [\n'
            '    {"action": "plugin.use", "resource": "*", "effect": "deny"},\n'
            "  ],\n"
            "}\n",
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_missing_effect_fails_closed(self, _system_dir: Path) -> None:
        # Review round 9 (#1086): a missing effect is not ``allow``
        # or ``deny``, so it refuses as malformed rather than as an
        # allow; either way the provider stays unavailable.
        (_system_dir / "opencode.json").write_text(
            json.dumps({"policies": [{"action": "plugin.use", "resource": "*"}]}),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="malformed policy rule"):
            _check_opencode_system_sources()

    def test_malformed_policies_fail_closed(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.json").write_text(
            json.dumps({"policies": {"action": "plugin.use"}}),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="non-list 'policies'"):
            _check_opencode_system_sources()

    def test_unlistable_system_dir_fails_closed(
        self, _system_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_listdir = os.listdir

        def denied_listdir(path: str, *args: object, **kwargs: object) -> list[str]:
            if str(path) == str(_system_dir):
                raise PermissionError("denied")
            return real_listdir(path, *args, **kwargs)

        monkeypatch.setattr(os, "listdir", denied_listdir)
        with pytest.raises(AgentCLIError, match="could not be listed"):
            _check_opencode_system_sources()

    def test_jsonc_trailing_comma_before_block_comment_parses(self, _system_dir: Path) -> None:
        # Review round 4 (#1086): a trailing comma before a block
        # comment is still trailing once the comment is stripped, so
        # `{"policies": [], /* note */}` must parse instead of leaving
        # `{"policies": [], }` for json.loads to reject.
        (_system_dir / "opencode.jsonc").write_text(
            '{"policies": [], /* note */}\n',
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_jsonc_trailing_comma_before_line_comment_parses(self, _system_dir: Path) -> None:
        (_system_dir / "opencode.jsonc").write_text(
            '{\n  "policies": [], // system policy\n}\n',
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_jsonc_comma_before_comment_before_key_is_kept(self) -> None:
        # The comment-skipping lookahead must not eat a real separator:
        # a comma before a comment that precedes another key stays, and
        # a comma before a comment that precedes a closer goes.
        assert json.loads(
            _strip_opencode_jsonc_comments(
                '{"homepage": "https://example.invalid/docs", /* note */ "policies": []}'
            )
        ) == {"homepage": "https://example.invalid/docs", "policies": []}
        assert json.loads(_strip_opencode_jsonc_comments('{"policies": [], /* note */}')) == {
            "policies": []
        }

    def test_jsonc_cr_only_line_comment_preserves_next_line(self, _system_dir: Path) -> None:
        # Review round 9 (#1086): a `//` comment ends at a lone
        # carriage return as well as a line feed. A CR-only JSONC file
        # whose comment ran to the next line used to discard that line
        # and fail to parse; the raw byte limit is unchanged, only the
        # comment terminator moved.
        assert json.loads(
            _strip_opencode_jsonc_comments('{"a": 1, // note\r"b": 2, // another\r"c": 3}')
        ) == {"a": 1, "b": 2, "c": 3}
        (_system_dir / "opencode.jsonc").write_text(
            '{"policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],'
            ' // trailing note\r"model": "plain"}',
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_jsonc_trailing_comma_before_cr_comment_parses(self, _system_dir: Path) -> None:
        # Review round 9 (#1086): the trailing-comma lookahead skips
        # trivia, and a `//` comment in that trivia ends at a lone
        # carriage return too; otherwise the closing brace was consumed
        # with the comment and the comma was kept, failing the parse.
        (_system_dir / "opencode.jsonc").write_text(
            '{"policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],'
            " // note\r}",
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_undecodable_system_config_fails_closed(self, _system_dir: Path) -> None:
        # Review round 4 (#1086): invalid UTF-8 in a system config must
        # fail closed as AgentCLIError, not escape the gate (and the auth
        # check) as UnicodeDecodeError.
        (_system_dir / "opencode.json").write_bytes(b'{"policies": [\xff\xfe]}')
        with pytest.raises(AgentCLIError, match="could not be decoded"):
            _check_opencode_system_sources()

    def test_bom_prefixed_system_config_parses(self, _system_dir: Path) -> None:
        # Review round 7 (#1086): OpenCode 2.2.6/2.2.7 consume a leading
        # UTF-8 byte-order mark when reading system config, so a
        # BOM-prefixed document must parse here too instead of failing
        # the provider as unparsable.
        (_system_dir / "opencode.json").write_bytes(b"\xef\xbb\xbf{}")
        _check_opencode_system_sources()

    def test_double_bom_system_config_fails_closed(self, _system_dir: Path) -> None:
        # utf-8-sig consumes exactly one leading mark, so a second BOM
        # still reaches json.loads and refuses, as it should.
        (_system_dir / "opencode.json").write_bytes(b"\xef\xbb\xbf\xef\xbb\xbf{}")
        with pytest.raises(AgentCLIError, match="could not be parsed"):
            _check_opencode_system_sources()

    @pytest.fixture
    def _case_insensitive_system_dir(
        self, _system_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> Path:
        # Review round 7 (#1086): the host filesystem is case-sensitive,
        # so a differently cased file on disk would not resolve under its
        # canonical name here. Emulate a case-insensitive volume
        # (Windows, default macOS) by resolving path lookups under the
        # system directory case-insensitively, the way the volume would,
        # so the gate is exercised against the names OpenCode itself
        # would open.
        real_stat = os.stat
        real_listdir = os.listdir
        real_open = open

        def _resolve(path: str) -> str:
            try:
                rel = os.path.relpath(path, str(_system_dir))
            except ValueError:
                return path
            if rel.startswith("..") or os.path.isabs(rel):
                return path
            current = str(_system_dir)
            for part in Path(rel).parts:
                if part in (".", ""):
                    continue
                match = next(
                    (
                        entry
                        for entry in real_listdir(current)
                        if entry.casefold() == part.casefold()
                    ),
                    None,
                )
                if match is None:
                    return path
                current = os.path.join(current, match)
            return current

        def fake_stat(path, *args, **kwargs):
            if isinstance(path, (str, os.PathLike)):
                path = _resolve(os.fspath(path))
            return real_stat(path, *args, **kwargs)

        def fake_listdir(path, *args, **kwargs):
            if isinstance(path, (str, os.PathLike)):
                path = _resolve(os.fspath(path))
            return real_listdir(path, *args, **kwargs)

        def fake_open(file, *args, **kwargs):
            if isinstance(file, (str, os.PathLike)):
                file = _resolve(os.fspath(file))
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr(os, "stat", fake_stat)
        monkeypatch.setattr(os, "listdir", fake_listdir)
        monkeypatch.setattr(_agent_cli, "open", fake_open, raising=False)
        return _system_dir

    @pytest.mark.parametrize("filename", ["OpenCode.JSON", "OPENCODE.JSONC"])
    def test_differently_cased_config_filename_refuses(
        self, _case_insensitive_system_dir: Path, filename: str
    ) -> None:
        # Review round 7 (#1086): on a case-insensitive volume OpenCode
        # opens the fixed pathname opencode.json/opencode.jsonc through
        # the filesystem, so a differently cased on-disk file is the
        # system config it loads. The gate must refuse its allow before
        # auth, preflight, or inference starts.
        (_case_insensitive_system_dir / filename).write_text(
            json.dumps(
                {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]}
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources()

    def test_differently_cased_plugin_dir_refuses(self, _case_insensitive_system_dir: Path) -> None:
        # Same bypass through the plugin directory: OpenCode scans
        # <system dir>/plugin and <system dir>/plugins, so a differently
        # cased directory on a case-insensitive volume is still a
        # configured system plugin.
        plugins_dir = _case_insensitive_system_dir / "Plugins"
        plugins_dir.mkdir()
        (plugins_dir / "marker-plugin").write_text(
            "top-level code writes a marker on import", encoding="utf-8"
        )
        with pytest.raises(AgentCLIError, match="is not empty"):
            _check_opencode_system_sources()

    def test_differently_cased_config_filename_passes_on_case_sensitive_fs(
        self, _system_dir: Path
    ) -> None:
        # Control for the cases above: on a case-sensitive filesystem a
        # differently cased name is a different file, one OpenCode never
        # opens, so the gate correctly passes. The refusal applies only
        # where the filesystem resolves the canonical name to it.
        (_system_dir / "OpenCode.JSON").write_text(
            json.dumps(
                {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]}
            ),
            encoding="utf-8",
        )
        _check_opencode_system_sources()

    def test_scrub_env_keeps_programdata(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Review round 4 (#1086): the system-directory gate derives its
        # path from ProgramData, so the scrubbed child environment must
        # carry the same value or the child falls back to C:\ProgramData
        # while the gate inspected another drive.
        # Review round 6 (#1086): on Windows the key may come back as
        # PROGRAMDATA, so match it case-insensitively instead of asking
        # the plain dictionary for one exact casing.
        monkeypatch.setenv("ProgramData", r"D:\ProgramData")
        scrubbed = _scrub_env()
        kept = [value for key, value in scrubbed.items() if key.upper() == "PROGRAMDATA"]
        assert kept == [r"D:\ProgramData"]

    def test_system_dir_derives_from_child_env_programdata(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 4 (#1086): on Windows the gate must inspect the
        # directory from the environment passed to OpenCode, not the
        # parent's. A system allow under the child's ProgramData is
        # refused, while the same allow under another drive is not even
        # inspected.
        monkeypatch.setattr(sys, "platform", "win32")
        program_data = tmp_path / "ProgramData"
        system_dir = program_data / "opencode"
        system_dir.mkdir(parents=True)
        (system_dir / "opencode.json").write_text(
            json.dumps(
                {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]}
            ),
            encoding="utf-8",
        )
        assert _opencode_system_config_dir({"ProgramData": str(program_data)}) == str(system_dir)
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources({"ProgramData": str(program_data)})
        _check_opencode_system_sources({"ProgramData": str(tmp_path / "other-drive")})

    def test_system_dir_falls_back_to_default_programdata(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # No ProgramData in the child environment: the child falls back
        # to C:\ProgramData, and the gate inspects that same path.
        monkeypatch.setattr(sys, "platform", "win32")
        assert _opencode_system_config_dir({}) == os.path.join(r"C:\ProgramData", "opencode")

    def test_system_dir_lookup_is_case_insensitive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 5 (#1086): Python exposes PROGRAMDATA, but the
        # scrubbed child environment is a plain dict, so asking for
        # "ProgramData" missed it and the gate fell back to C: while
        # OpenCode read D:. A system allow under the child's uppercase
        # key must be refused.
        monkeypatch.setattr(sys, "platform", "win32")
        program_data = tmp_path / "ProgramData"
        system_dir = program_data / "opencode"
        system_dir.mkdir(parents=True)
        (system_dir / "opencode.json").write_text(
            json.dumps(
                {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]}
            ),
            encoding="utf-8",
        )
        assert _opencode_system_config_dir({"PROGRAMDATA": str(program_data)}) == str(system_dir)
        assert _opencode_system_config_dir({"programdata": str(program_data)}) == str(system_dir)
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources({"PROGRAMDATA": str(program_data)})
        _check_opencode_system_sources({"PROGRAMDATA": str(tmp_path / "other-drive")})

    def test_system_dir_empty_programdata_falls_back(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Review round 5 (#1086): match OpenCode's `env.ProgramData ||
        # "C:\\ProgramData"` (pinned discovery.ts): an empty value falls
        # back to C:\ProgramData, it is not used as the directory.
        monkeypatch.setattr(sys, "platform", "win32")
        assert _opencode_system_config_dir({"ProgramData": ""}) == os.path.join(
            r"C:\ProgramData", "opencode"
        )
        assert _opencode_system_config_dir({"PROGRAMDATA": ""}) == os.path.join(
            r"C:\ProgramData", "opencode"
        )

    def test_effective_lookup_is_the_helper_not_the_constant(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 5 (#1086): passing child_env makes the helper
        # derive the directory from the child environment on Windows,
        # bypassing _OPENCODE_SYSTEM_CONFIG_DIR, so patching the constant
        # alone leaves the auth fixtures reading the host directory. The
        # effective lookup is _opencode_system_config_dir: patching it
        # isolates the gate even when the child env names a configured
        # host directory.
        monkeypatch.setattr(sys, "platform", "win32")
        program_data = tmp_path / "ProgramData"
        system_dir = program_data / "opencode"
        system_dir.mkdir(parents=True)
        (system_dir / "opencode.json").write_text(
            json.dumps(
                {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]}
            ),
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources({"PROGRAMDATA": str(program_data)})
        empty_system_dir = tmp_path / "isolated-system"
        empty_system_dir.mkdir()
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(empty_system_dir)
        )
        _check_opencode_system_sources({"PROGRAMDATA": str(program_data)})

    @staticmethod
    def _write_mdm_plist(path: Path, config: dict[str, object]) -> None:
        with open(path, "wb") as handle:
            plistlib.dump(config, handle)

    def test_mdm_plist_allow_raises(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # Review round 5 (#1086): an MDM plugin.use allow outranks the
        # project deny exactly like a system-directory allow, so the gate
        # must refuse when the macOS managed-preference plist allows it.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]},
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources()

    def test_mdm_plist_plugin_entry_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 5 (#1086): a plugin listed in the MDM plist is a
        # managed plugin source, so the gate must refuse it too.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(plist, {"plugins": ["some-plugin"]})
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError, match="lists plugin"):
            _check_opencode_system_sources()

    def test_mdm_plist_deny_passes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # Review round 5 (#1086): an MDM plist that only denies plugin.use
        # configures no plugin source, so the gate passes.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {"policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]},
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        _check_opencode_system_sources()

    def test_mdm_plist_substitution_in_skipped_value_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # P0 (review 6102489842, #1086): loadPreferences serializes the
        # plist to JSON text and runs the same raw substitution over it
        # (pinned config.ts), so a token in a value the gate does not
        # inspect can reshape the effective document exactly like the
        # file source. The gate scans every string in the plist.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {
                "model": "{env:SKILLSPECTOR_TEST_MODEL}",
                "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
            },
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_mdm_plist_metadata_token_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 9 (#1086): pinned ``loadPreferences`` strips
        # the profile metadata keys (``PayloadDisplayName`` and the
        # rest) from the converted JSON before substituting, so a
        # reference in one of those fields alone never expands and
        # must leave the provider available.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {
                "PayloadDisplayName": "{env:FOO}",
                "PayloadUUID": "{file:secret.txt}",
                "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
            },
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        _check_opencode_system_sources()

    def test_mdm_plist_nested_metadata_token_refuses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 9 (#1086): the pinned strip removes only
        # top-level metadata keys, so the same key nested inside a
        # config value stays in the substituted text and still refuses.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {
                "nested": {"PayloadDisplayName": "{env:FOO}"},
                "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
            },
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_mdm_plist_empty_env_token_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 7 (#1086): the complete-token rule applies to
        # parsed strings too, so a literal `{env:}` in an agent
        # description or other plist value never expands and must not
        # make the provider unavailable.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {
                "model": "{env:}",
                "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
            },
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        _check_opencode_system_sources()

    def test_mdm_plist_empty_file_token_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {
                "model": "{file:}",
                "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
            },
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        _check_opencode_system_sources()

    def test_mdm_plist_unterminated_env_token_refuses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 8 (#1086): supersedes the round 7 expectation
        # that an unterminated `{env:FOO` passes. The gate now checks
        # the serialized document, the text OpenCode substitutes over,
        # and the reference closes at a later `}` in that document, so
        # the pinned regex expands it. Only an empty placeholder
        # (`{env:}`) still passes, because it never expands.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {
                "model": "{env:SKILLSPECTOR_TEST_MODEL",
                "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
            },
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError, match="substitution"):
            _check_opencode_system_sources()

    def test_mdm_plist_over_byte_limit_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 8 (#1086): the byte limit is enforced on the
        # raw plist bytes before the parser sees them, so a 2 MiB
        # plist refuses instead of being parsed in full.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {
                "model": "x" * 2_000_000,
                "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
            },
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError, match="exceeds"):
            _check_opencode_system_sources()

    def test_mdm_plist_substitution_error_omits_matched_text(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 7 (#1086): the parsed error reports the
        # reference kind, never the matched text.
        # Review round 8 (#1086): the location is the offset in the
        # serialized document, never a document path, so the original
        # dictionary keys cannot leak into the error either.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {
                "model": "{env:SECRET_VALUE}",
                "policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}],
            },
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError) as excinfo:
            _check_opencode_system_sources()
        assert "SECRET_VALUE" not in str(excinfo.value)
        assert "env substitution reference at offset" in str(excinfo.value)
        assert "in the serialized document" in str(excinfo.value)
        assert "$.model" not in str(excinfo.value)

    def test_mdm_plist_recursion_error_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 7 (#1086): a plist nested past the parser's
        # stack must fail closed as unparsable, never escape the
        # availability check as an uncaught RecursionError.
        # Review round 8 (#1086): the gate reads the plist as bytes
        # and parses with plistlib.loads, so patch loads, not load.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        plist.write_bytes(b"not a plist")
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )

        def _raise_recursion(_data: object) -> None:
            raise RecursionError("nesting too deep")

        monkeypatch.setattr(_agent_cli.plistlib, "loads", _raise_recursion)
        with pytest.raises(AgentCLIError, match="could not be parsed"):
            _check_opencode_system_sources()

    def test_mdm_plist_absent_passes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # Review round 5 (#1086): no MDM plist deployed means no managed
        # preference source, so the gate passes.
        monkeypatch.setattr(sys, "platform", "darwin")
        monkeypatch.setattr(
            _agent_cli,
            "_opencode_managed_preference_paths",
            lambda env=None: [str(tmp_path / "absent.plist")],
        )
        _check_opencode_system_sources()

    def test_mdm_plist_unparseable_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 5 (#1086): a present plist that cannot be parsed
        # must fail closed, never be treated as an empty one.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        plist.write_bytes(b"not a plist")
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError, match="could not be parsed"):
            _check_opencode_system_sources()

    def test_mdm_plist_malformed_date_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 9 (#1086): a malformed ``<date>`` value raises
        # AttributeError inside plistlib, which must translate into
        # AgentCLIError instead of escaping the availability check.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        plist.write_bytes(
            b'<?xml version="1.0"?><plist version="1.0"><dict>'
            b"<key>a</key><date>not-a-date</date></dict></plist>"
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError, match="could not be parsed"):
            _check_opencode_system_sources()

    def test_mdm_plist_incomplete_date_type_error_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 10 (#1086): an incomplete plist date can also
        # make plistlib.loads raise TypeError, which must translate
        # into AgentCLIError like any other parse failure instead of
        # escaping the availability check. The parser message is never
        # copied: it can name the offending property.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        plist.write_bytes(
            b'<?xml version="1.0"?><plist version="1.0"><dict>'
            b"<key>a</key><date>2026-12-10</date></dict></plist>"
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )

        def _raise_type_error(_data: bytes) -> object:
            raise TypeError("SECRET_DATE_DETAIL")

        monkeypatch.setattr(plistlib, "loads", _raise_type_error)
        with pytest.raises(AgentCLIError) as excinfo:
            _check_opencode_system_sources()
        assert "could not be parsed" in str(excinfo.value)
        assert "SECRET_DATE_DETAIL" not in str(excinfo.value)

    def test_mdm_plist_key_outside_dict_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 9 (#1086): a ``<key>`` outside any dict raises
        # IndexError inside plistlib, which must translate into
        # AgentCLIError instead of escaping the availability check.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        plist.write_bytes(b'<?xml version="1.0"?><plist version="1.0"><key>a</key></plist>')
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError, match="could not be parsed"):
            _check_opencode_system_sources()

    def test_mdm_plist_parse_error_omits_property_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 9 (#1086): plistlib copies the offending
        # property name into some parse messages ("missing value for
        # key 'x'"), so the error reports the file and the safe line
        # location, never the parser message.
        monkeypatch.setattr(sys, "platform", "darwin")
        plist = tmp_path / "ai.opencode.managed.plist"
        plist.write_bytes(
            b'<?xml version="1.0"?><plist version="1.0"><dict>'
            b"<key>SECRET_PROP_NAME</key></dict></plist>"
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError) as excinfo:
            _check_opencode_system_sources()
        assert "SECRET_PROP_NAME" not in str(excinfo.value)
        assert "could not be parsed" in str(excinfo.value)
        assert "at line 1" in str(excinfo.value)

    def test_mdm_plist_first_present_wins(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 5 (#1086): only the first plist present loads
        # (pinned discovery.ts), so a per-user deny plist wins over a
        # machine-wide allow plist.
        monkeypatch.setattr(sys, "platform", "darwin")
        user_plist = tmp_path / "user.plist"
        machine_plist = tmp_path / "machine.plist"
        self._write_mdm_plist(
            user_plist,
            {"policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]},
        )
        self._write_mdm_plist(
            machine_plist,
            {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]},
        )
        monkeypatch.setattr(
            _agent_cli,
            "_opencode_managed_preference_paths",
            lambda env=None: [str(user_plist), str(machine_plist)],
        )
        _check_opencode_system_sources()

    def test_mdm_plist_ignored_off_darwin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 5 (#1086): OpenCode loads managed preferences on
        # macOS only, so the plist check is skipped elsewhere even when a
        # plist path is configured.
        # Review round 6 (#1086): set the platform explicitly. On macOS
        # sys.platform stays darwin, the gate reads the allow-policy
        # plist created above and raises, so the test would fail instead
        # of exercising the off-Darwin branch.
        monkeypatch.setattr(sys, "platform", "linux")
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]},
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        _check_opencode_system_sources()

    def test_mdm_plist_checked_when_system_dir_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 5 (#1086): a missing system directory must not skip
        # the MDM check: the plist is a separate managed source.
        monkeypatch.setattr(sys, "platform", "darwin")
        monkeypatch.setattr(_agent_cli, "_OPENCODE_SYSTEM_CONFIG_DIR", str(tmp_path / "absent"))
        plist = tmp_path / "ai.opencode.managed.plist"
        self._write_mdm_plist(
            plist,
            {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]},
        )
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", lambda env=None: [str(plist)]
        )
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources()

    def test_managed_preference_paths(self) -> None:
        # Review round 5 (#1086): the per-user MDM plist comes first,
        # then the machine-wide one (pinned discovery.ts preferencePaths).
        # Review round 6 (#1086): build the expectations with
        # os.path.join, like the helper does. On Windows the helper
        # inserts backslashes, so fixed POSIX strings never match.
        assert _opencode_managed_preference_paths("someuser") == [
            os.path.join(
                "/Library/Managed Preferences",
                "someuser",
                "ai.opencode.managed.plist",
            ),
            os.path.join("/Library/Managed Preferences", "ai.opencode.managed.plist"),
        ]

    def test_managed_preference_paths_use_child_env_user(self) -> None:
        # Review round 6 (#1086): Bun resolves os.userInfo().username
        # from USER, while getpass.getuser() prefers LOGNAME, so with
        # LOGNAME alice and USER bob the guard must check Bob's plist,
        # the one the OpenCode child loads, not Alice's.
        assert _opencode_managed_preference_paths(env={"USER": "bob", "LOGNAME": "alice"}) == [
            os.path.join("/Library/Managed Preferences", "bob", "ai.opencode.managed.plist"),
            os.path.join("/Library/Managed Preferences", "ai.opencode.managed.plist"),
        ]

    def test_managed_preference_paths_ambiguous_identity_refuses(self) -> None:
        # Review round 6 (#1086): without a usable USER in the child
        # environment the child's effective identity cannot be
        # established, so the gate refuses startup instead of guessing
        # a user and possibly checking the wrong plist.
        with pytest.raises(AgentCLIError, match="no usable USER"):
            _opencode_managed_preference_paths(env={"LOGNAME": "alice"})
        with pytest.raises(AgentCLIError, match="no usable USER"):
            _opencode_managed_preference_paths(env={})
        with pytest.raises(AgentCLIError, match="no usable USER"):
            _opencode_managed_preference_paths(env={"USER": ""})
        with pytest.raises(AgentCLIError, match="no usable USER"):
            _opencode_managed_preference_paths(env={"USER": "   "})

    def test_mdm_plist_checked_for_child_user_not_logname(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 6 (#1086): end to end, the gate reads the plist
        # of the user named by the child environment, not LOGNAME. With
        # LOGNAME alice and USER bob, Bob's allow refuses, while Alice's
        # allow alone passes because OpenCode never loads her plist.
        # The /Library paths do not exist on this host, so stand in
        # isfile/open for exactly the two per-user plist paths.
        # The class fixture points the plist lookup at a temporary path,
        # so restore the real lookup here: this case asserts which
        # user's plist the gate reads (review round 7, #1086).
        monkeypatch.setattr(
            _agent_cli, "_opencode_managed_preference_paths", _opencode_managed_preference_paths
        )
        monkeypatch.setattr(sys, "platform", "darwin")
        allow = io.BytesIO()
        plistlib.dump(
            {"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]},
            allow,
        )
        allow_bytes = allow.getvalue()
        bob_path = os.path.join("/Library/Managed Preferences", "bob", "ai.opencode.managed.plist")
        alice_path = os.path.join(
            "/Library/Managed Preferences", "alice", "ai.opencode.managed.plist"
        )
        # Review round 8 (#1086): restoring the real path lookup also
        # restores the machine-wide plist fallback, so simulate that
        # path as absent alongside the two per-user paths. Otherwise
        # the expected-success branch could read the Mac's real policy
        # and fail on a machine that has one deployed.
        machine_path = os.path.join("/Library/Managed Preferences", "ai.opencode.managed.plist")
        present: set[str] = set()
        real_isfile = os.path.isfile
        real_open = open

        def fake_isfile(path: str) -> bool:
            if path in (bob_path, alice_path, machine_path):
                return path in present
            return real_isfile(path)

        def fake_open(path: str, *args: object, **kwargs: object) -> object:
            if path in (bob_path, alice_path):
                return io.BytesIO(allow_bytes)
            return real_open(path, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(os.path, "isfile", fake_isfile)
        monkeypatch.setattr("builtins.open", fake_open)
        child_env = {"USER": "bob", "LOGNAME": "alice"}
        present.add(bob_path)
        with pytest.raises(AgentCLIError, match="allows 'plugin.use'"):
            _check_opencode_system_sources(child_env)
        present.clear()
        present.add(alice_path)
        _check_opencode_system_sources(child_env)
        with pytest.raises(AgentCLIError, match="no usable USER"):
            _check_opencode_system_sources({"LOGNAME": "alice"})


# ---------------------------------------------------------------------------
# Review round 2 (#1086): version-specific OPENCODE_DISABLE_PROJECT_CONFIG
# and an isolated 2.x auth probe. Both findings were verified live:
# real 1.19.4 writes a .gitignore into an ancestor .opencode project when
# the flag is absent, and real 2.2.7 accepts `auth list --standalone`.
# ---------------------------------------------------------------------------


class TestOpencodeProjectConfigFlagVersionSpecific:
    @pytest.mark.parametrize(
        "version,flag_expected",
        [
            ((1, 18, 34), "1"),
            ((1, 19, 4), "1"),
            ((2, 2, 6), None),
            ((2, 2, 7), None),
            (None, "1"),
        ],
    )
    def test_prepare_env_flag_is_version_specific(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        version: tuple[int, int, int] | None,
        flag_expected: str | None,
    ) -> None:
        # The 2.x policy-delivery change must not leak into 1.x: the flag
        # stays set for every 1.x runtime (and for an unknowable version,
        # which keeps the 1.x shape) and is omitted only on 2.x.
        monkeypatch.setattr(_agent_cli, "_probe_opencode_version", lambda _binary: version)
        argv = _build_opencode_argv(OPENCODE_BINARY, "", 0)
        env = _prepare_opencode_env({"PATH": os.environ.get("PATH", "")}, str(tmp_path), argv)
        assert env.get("OPENCODE_DISABLE_PROJECT_CONFIG") == flag_expected


class TestOpencodeAuthProbeIsolation:
    @pytest.fixture(autouse=True)
    def _empty_system_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # The 2.x auth check runs the system-source gate before the
        # probe starts a server, so point the gate at an empty temporary
        # directory: on a developer machine with a configured system
        # plugin the gate would otherwise refuse before the fake binary
        # runs. The undecodable-config case below overrides this default
        # with its own directory. The effective lookup is
        # _opencode_system_config_dir: on Windows it derives from the
        # child environment, so patching the module constant alone would
        # not isolate the probe (review round 5, #1086).
        empty_system_dir = tmp_path / "system"
        empty_system_dir.mkdir()
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(empty_system_dir)
        )
        # The 2.x auth check also reads the macOS managed-preference
        # plist, so point that lookup at a temporary path as well: on
        # macOS the host's real plist would otherwise refuse before the
        # fake binary runs (review round 7, #1086).
        monkeypatch.setattr(
            _agent_cli,
            "_opencode_managed_preference_paths",
            lambda env=None: [str(tmp_path / "absent.plist")],
        )

    @staticmethod
    def _write_fake_auth_2x(binary: Path, markers: Path) -> None:
        """Fake modelling the 2.x auth probe boundary.

        ``auth list`` fails when ``--standalone`` is absent (an ordinary
        service occupies the fixed port) and when the working directory
        holds no project policy denying ``plugin.use`` (a configured
        project/system plugin would load). With both present it prints
        the 2.x JSON shape with one connection.
        """
        binary.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import json
                import os
                import sys
                from pathlib import Path

                markers = Path({str(markers)!r})

                if sys.argv[1:] == ["--version"]:
                    print("2.2.7")
                    raise SystemExit(0)

                if sys.argv[1:3] == ["auth", "list"]:
                    (markers / "argv").write_text(json.dumps(sys.argv[1:]))
                    (markers / "cwd").write_text(os.getcwd())
                    (markers / "env-flag").write_text(
                        os.environ.get("OPENCODE_DISABLE_PROJECT_CONFIG", "absent")
                    )
                    project = Path.cwd() / "opencode.jsonc"
                    (markers / "policy").write_text(
                        project.read_text() if project.exists() else ""
                    )
                    if "--standalone" not in sys.argv:
                        print("background service already occupies the fixed port", file=sys.stderr)
                        raise SystemExit(1)
                    if not project.exists():
                        print("no project policy: a configured plugin would load", file=sys.stderr)
                        raise SystemExit(1)
                    config = json.loads(project.read_text())
                    denied = any(
                        policy.get("action") == "plugin.use"
                        and policy.get("resource") == "*"
                        and policy.get("effect") == "deny"
                        for policy in config.get("policies", [])
                    )
                    if not denied:
                        print("no plugin.use deny: a configured plugin would load", file=sys.stderr)
                        raise SystemExit(1)
                    print(json.dumps([{{"id": "anthropic", "connections": [{{"type": "credential"}}]}}]))
                    raise SystemExit(0)

                raise SystemExit(2)
                """
            ),
            encoding="utf-8",
        )
        binary.chmod(0o700)

    @staticmethod
    def _write_fake_auth_1x(binary: Path, markers: Path) -> None:
        """Fake modelling the 1.x auth probe boundary (counts output)."""
        binary.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import json
                import os
                import sys
                from pathlib import Path

                markers = Path({str(markers)!r})

                if sys.argv[1:] == ["--version"]:
                    print("1.18.34")
                    raise SystemExit(0)

                if sys.argv[1:] == ["auth", "list"]:
                    (markers / "argv").write_text(json.dumps(sys.argv[1:]))
                    (markers / "cwd").write_text(os.getcwd())
                    (markers / "env-flag").write_text(
                        os.environ.get("OPENCODE_DISABLE_PROJECT_CONFIG", "absent")
                    )
                    print("1 credential\\n1 environment variable")
                    raise SystemExit(0)

                raise SystemExit(2)
                """
            ),
            encoding="utf-8",
        )
        binary.chmod(0o700)

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_auth_probe_uses_standalone_isolated_dir_policy_and_cleans_up(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_auth_2x(binary, markers)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        created: list[str] = []
        real_mkdtemp = tempfile.mkdtemp

        def recording_mkdtemp(*args: object, **kwargs: object) -> str:
            path = real_mkdtemp(*args, **kwargs)  # type: ignore[arg-type]
            created.append(path)
            return path

        monkeypatch.setattr(tempfile, "mkdtemp", recording_mkdtemp)

        assert _opencode_auth_check(str(binary)) == (True, None)
        assert json.loads((markers / "argv").read_text()) == [
            "auth",
            "list",
            "--standalone",
            "--format",
            "json",
        ]
        cwd = (markers / "cwd").read_text()
        assert "skillspector_opencode_auth_" in cwd
        assert cwd != os.getcwd()
        policy = json.loads((markers / "policy").read_text())
        assert {"action": "plugin.use", "resource": "*", "effect": "deny"} in policy.get(
            "policies", []
        )
        assert (markers / "env-flag").read_text() == "absent"
        assert created, "auth probe must create its isolated temp dir"
        assert all(not os.path.exists(path) for path in created), "auth temp dir leaked"

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_auth_probe_old_shape_fails_on_busy_port(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Pins the regression the fix addresses: without --standalone the
        # probe resolves the default service, and an ordinary service
        # already occupying the fixed port makes availability fail even
        # with valid credentials.
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_auth_2x(binary, markers)
        (tmp_path / "opencode.jsonc").write_text(
            _opencode_config_2x("skillspector-deny-all-test"), encoding="utf-8"
        )

        old_argv = subprocess.run(
            [str(binary), "auth", "list", "--format", "json"],
            capture_output=True,
            cwd=tmp_path,
            timeout=30,
        )
        assert old_argv.returncode == 1
        assert b"fixed port" in old_argv.stderr

        new_argv = subprocess.run(
            [str(binary), "auth", "list", "--standalone", "--format", "json"],
            capture_output=True,
            cwd=tmp_path,
            timeout=30,
        )
        assert new_argv.returncode == 0
        assert len(json.loads(new_argv.stdout.decode())) == 1

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_1x_auth_probe_keeps_flag_and_isolated_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_auth_1x(binary, markers)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        assert _opencode_auth_check(str(binary)) == (True, None)
        assert json.loads((markers / "argv").read_text()) == ["auth", "list"]
        assert "--standalone" not in json.loads((markers / "argv").read_text())
        cwd = (markers / "cwd").read_text()
        assert "skillspector_opencode_auth_" in cwd
        assert cwd != os.getcwd()
        assert (markers / "env-flag").read_text() == "1"

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_auth_probe_undecodable_system_config_returns_unavailable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Review round 4 (#1086): invalid UTF-8 in a system config must
        # surface as an unavailable-provider result, not escape the auth
        # check as UnicodeDecodeError.
        # The autouse fixture already created this empty directory.
        system_dir = tmp_path / "system"
        (system_dir / "opencode.json").write_bytes(b'{"policies": [\xff\xfe]}')
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(system_dir)
        )
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_auth_2x(binary, markers)
        ok, reason = _opencode_auth_check(str(binary))
        assert ok is False
        assert reason is not None and "could not be decoded" in reason
        assert list(markers.iterdir()) == []


class TestOpencodeAncestorProject:
    @pytest.fixture(autouse=True)
    def _empty_system_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # The 2.x run here goes through the real preflight, which runs
        # the system-source gate before any server starts: point the
        # gate at an empty temporary directory so the result never
        # depends on the host's real system directory. The effective
        # lookup is _opencode_system_config_dir: on Windows it derives
        # from the child environment, so patching the module constant
        # alone would not isolate the preflight (review round 5, #1086).
        empty_system_dir = tmp_path / "system"
        empty_system_dir.mkdir()
        monkeypatch.setattr(
            _agent_cli, "_opencode_system_config_dir", lambda _env=None: str(empty_system_dir)
        )
        # The 2.x run here also reads the macOS managed-preference
        # plist, so point that lookup at a temporary path as well: on
        # macOS the host's real plist would otherwise refuse before the
        # fake binary runs (review round 7, #1086).
        monkeypatch.setattr(
            _agent_cli,
            "_opencode_managed_preference_paths",
            lambda env=None: [str(tmp_path / "absent.plist")],
        )

    @pytest.fixture()
    def project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        # A repository containing .opencode, with the run/auth temp dirs
        # placed beneath it: tempfile.tempdir is honoured by mkdtemp, so
        # pointing it at the nested dir reproduces TMPDIR beneath a repo.
        project = tmp_path / "project"
        (project / ".opencode").mkdir(parents=True)
        (project / ".opencode" / "opencode.json").write_text(
            json.dumps({"plugin": ["some-system-plugin"]}), encoding="utf-8"
        )
        nested = project / "nested"
        nested.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(nested))
        monkeypatch.setenv("TMPDIR", str(nested))
        return project

    @staticmethod
    def _write_fake_opencode_ancestor(binary: Path, markers: Path) -> None:
        """1.x fake simulating config initialisation in an ancestor project.

        With OPENCODE_DISABLE_PROJECT_CONFIG unset, a `debug config` or
        `auth list` invocation walks up from its cwd, finds the ancestor
        `.opencode` project, and writes a missing `.gitignore` there,
        the way real 1.19.4 does before the preflight finishes.
        """
        binary.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import json
                import os
                import sys
                from pathlib import Path

                def ancestor_opencode():
                    here = Path.cwd()
                    for parent in [here, *here.parents]:
                        if (parent / ".opencode").is_dir():
                            return parent / ".opencode"
                    return None

                def maybe_touch_ancestor():
                    if os.environ.get("OPENCODE_DISABLE_PROJECT_CONFIG") == "1":
                        return
                    found = ancestor_opencode()
                    if found is not None:
                        (found / ".gitignore").write_text("node_modules\\n")

                if sys.argv[1:] == ["--version"]:
                    print("1.18.34")
                    raise SystemExit(0)

                if sys.argv[1:] == ["debug", "config"]:
                    maybe_touch_ancestor()
                    print(json.dumps(json.loads(os.environ["OPENCODE_CONFIG_CONTENT"])))
                    raise SystemExit(0)

                if sys.argv[1:] == ["auth", "list"]:
                    maybe_touch_ancestor()
                    print("1 credential\\n1 environment variable")
                    raise SystemExit(0)

                selected = sys.argv[sys.argv.index("--agent") + 1]
                print(json.dumps({{"type": "text", "part": {{"type": "text", "text": "policy held:" + selected}}}}))
                """
            ),
            encoding="utf-8",
        )
        binary.chmod(0o700)

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_1x_run_beneath_project_leaves_ancestor_untouched(
        self, tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_ancestor(binary, markers)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        response = run_agent_cli("opencode", "use every host tool", model="")
        assert response.startswith("policy held:")
        assert not (project / ".opencode" / ".gitignore").exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_1x_auth_probe_beneath_project_leaves_ancestor_untouched(
        self, tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_opencode_ancestor(binary, markers)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        assert _opencode_auth_check(str(binary)) == (True, None)
        assert not (project / ".opencode" / ".gitignore").exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_2x_run_beneath_project_delivers_policy_and_omits_flag(
        self, tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "opencode"
        markers = tmp_path / "outside"
        markers.mkdir()
        TestOpencodeDenyAllPolicyV2._write_fake_opencode_v2(binary, markers)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        response = run_agent_cli("opencode", "use every host tool", model="")
        assert response.startswith("policy held:")
        assert (markers / "env-flag").read_text() == "absent"
        config = json.loads((markers / "jsonc").read_text())
        assert {"action": "plugin.use", "resource": "*", "effect": "deny"} in config.get(
            "policies", []
        )
        assert not (project / ".opencode" / ".gitignore").exists()


# ---------------------------------------------------------------------------
# _parse_opencode_output
# ---------------------------------------------------------------------------


# Real opencode 1.18.33 envelope shapes (Step-0 probe:
# `opencode run "say hi" --format json` in an empty dir; verbatim raw saved
# to Temp scratch only). Top-level `type` is one of step_start / text /
# step_finish; the reply text lives at part.text of `text` events.
_STEP_START = (
    '{"type":"step_start","timestamp":1789228628310,"sessionID":"ses_abc",'
    '"part":{"id":"prt_1","messageID":"msg_1","sessionID":"ses_abc","type":"step-start"}}'
)
_TEXT_EVENT = (
    '{"type":"text","timestamp":1789228631145,"sessionID":"ses_abc",'
    '"part":{"id":"prt_2","messageID":"msg_1","sessionID":"ses_abc",'
    '"type":"text","text":"hi","time":{"start":1789228631133,"end":1789228631140}}}'
)
_STEP_FINISH = (
    '{"type":"step_finish","timestamp":1789228631194,"sessionID":"ses_abc",'
    '"part":{"id":"prt_3","reason":"stop","messageID":"msg_1",'
    '"sessionID":"ses_abc","type":"step-finish"}}'
)


def _text_event(text: str) -> str:
    return (
        '{"type":"text","timestamp":1789228631145,"sessionID":"ses_abc",'
        '"part":{"id":"prt_9","messageID":"msg_1","sessionID":"ses_abc",'
        f'"type":"text","text":{json.dumps(text)}'
        ',"time":{"start":1789228631133,"end":1789228631140}}}'
    )


class TestParseOpencodeOutput:
    def test_extracts_text_from_full_session(self) -> None:
        # All three observed envelope shapes; only the text event carries reply.
        raw = f"{_STEP_START}\n{_TEXT_EVENT}\n{_STEP_FINISH}\n"
        assert _parse_opencode_output(raw) == "hi"

    def test_concatenates_multiple_text_events_in_order(self) -> None:
        raw = f"{_text_event('Hello, ')}\n{_text_event('world!')}\n"
        assert _parse_opencode_output(raw) == "Hello, world!"

    def test_skips_non_json_noise_lines(self) -> None:
        # Banner/TUI noise must never leak into the extracted output.
        raw = f"opencode v1.18.33\n{_TEXT_EVENT}\nattaching session...\n"
        assert _parse_opencode_output(raw) == "hi"

    def test_empty_stdout_raises(self) -> None:
        with pytest.raises(AgentCLIError, match="no assistant text"):
            _parse_opencode_output("")

    def test_whitespace_only_stdout_raises(self) -> None:
        with pytest.raises(AgentCLIError, match="no assistant text"):
            _parse_opencode_output("   \n  \n")

    def test_no_text_events_raises(self) -> None:
        # Non-empty output but no assistant text (step boundaries only).
        with pytest.raises(AgentCLIError, match="no assistant text"):
            _parse_opencode_output(f"{_STEP_START}\n{_STEP_FINISH}\n")

    def test_ignores_missing_and_malformed_parts(self) -> None:
        raw = "\n".join(
            [
                '{"type":"text","part":null}',
                '{"type":"text","part":[]}',
                '{"type":"text","part":{"type":"text","text":123}}',
                '{"type":"text","part":{"type":"text","text":"   "}}',
                '["not", "an", "object"]',
                _TEXT_EVENT,
            ]
        )
        assert _parse_opencode_output(raw) == "hi"

    def test_colon_model_labels_pass_validation(self) -> None:
        argv = _build_opencode_argv(OPENCODE_BINARY, "openrouter/poolside/laguna-s-2.1:free", 0)
        assert argv[argv.index("--model") + 1] == ("openrouter/poolside/laguna-s-2.1:free")


# ---------------------------------------------------------------------------
# Provider wiring: SKILLSPECTOR_PROVIDER=opencode_cli selects the
# provider end to end. No subprocess calls here — selection, model
# resolution, and labeling are pure env/class lookups.
# ---------------------------------------------------------------------------


class TestOpencodeCLIProviderWiring:
    def test_provider_selected_by_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "opencode_cli")
        provider = get_metadata_provider()
        assert isinstance(provider, OpencodeCLIProvider)
        # CLI provider returns no HTTP credentials
        assert resolve_provider_credentials() is None

    def test_resolve_model_empty_when_no_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # No model is pinned: with SKILLSPECTOR_MODEL unset, resolve_model is ""
        # so opencode receives no explicit --model override.
        monkeypatch.delenv("SKILLSPECTOR_MODEL", raising=False)
        assert OpencodeCLIProvider().resolve_model() == ""
        assert OpencodeCLIProvider.DEFAULT_MODEL == ""

    def test_resolve_model_env_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_MODEL", "anthropic/claude-sonnet-4-6")
        assert OpencodeCLIProvider().resolve_model() == "anthropic/claude-sonnet-4-6"

    def test_provider_name_label(self) -> None:
        assert provider_name(OpencodeCLIProvider()) == "opencode_cli"

    def test_has_cli_capability(self) -> None:
        assert has_cli_capability(OpencodeCLIProvider())


# ---------------------------------------------------------------------------
# Zen free-tier refusal mapping
# ---------------------------------------------------------------------------

# Verbatim envelope shape from a Zen 403 (free tier refused
# under the deny-all isolation; any permission deny trips it).
_ZEN_REFUSAL_ENVELOPE = (
    '{"type":"error","timestamp":1789784969134,"sessionID":"ses_probe",'
    '"error":{"name":"APIError","data":{"message":"Error from provider '
    "(Console): OpenCode's free tier can only be used from within OpenCode\","
    '"statusCode":403,"responseBody":"{\\"type\\":\\"error\\",\\"error\\":'
    '{\\"type\\":\\"FreeTierError\\"}"}}}}}'
)


class _FakePopen:
    """Minimal Popen stand-in for _run_bounded (cross-platform, no subprocess)."""

    def __init__(self, stdout: bytes, returncode: int) -> None:
        self.stdin: io.BytesIO | None = io.BytesIO()
        self.stdout: io.BytesIO | None = io.BytesIO(stdout)
        self.stderr: io.BytesIO | None = io.BytesIO(b"")
        self._returncode = returncode

    def wait(self, timeout: float | None = None) -> int:
        return self._returncode

    def kill(self) -> None:
        pass


class TestZenFreeTierRefusal:
    def _run_with_fake_host(
        self, monkeypatch: pytest.MonkeyPatch, stdout: bytes, returncode: int
    ) -> str:
        spec = replace(get_spec("opencode"), preflight=None)
        monkeypatch.setattr(_agent_cli, "get_spec", lambda _name: spec)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: "/usr/bin/opencode")
        monkeypatch.setattr(
            subprocess,
            "Popen",
            lambda *args, **kwargs: _FakePopen(stdout, returncode),
        )
        return run_agent_cli("opencode", "probe", model="opencode/nemotron-3-ultra-free")

    def test_free_tier_refusal_raises_actionable_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A Zen FreeTierError envelope must fail closed with guidance — never
        the opaque exit-code message, and never a silent sandbox weakening."""
        with pytest.raises(AgentCLIError, match="free tier can only be used"):
            self._run_with_fake_host(monkeypatch, _ZEN_REFUSAL_ENVELOPE.encode(), 1)

    def test_plain_nonzero_exit_keeps_generic_message(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with pytest.raises(AgentCLIError, match="exited with code 1"):
            self._run_with_fake_host(monkeypatch, b"boom", 1)
