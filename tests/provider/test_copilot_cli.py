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

"""Unit tests for the GitHub Copilot CLI argv builder + auth check.

Security invariants verified:
  - argv is a plain ``list[str]`` (``shell=False`` downstream) — the prompt
    travels via stdin, never in argv, so Windows-hostile content (spaces,
    embedded quotes, unicode, backslashes, trailing backslash) needs no
    quoting and survives byte-exact.
  - ``--model`` is omitted when no model is set and validated otherwise.
  - The model gets no usable tools: ``--available-tools`` names a fixed
    implausible tool, and ``--deny-tool`` denies the ``shell`` and ``write``
    kinds (deny wins over allow); ``--allow-all*``/``--yolo`` are NEVER in
    argv.
  - Ambient instruction files, built-in MCP servers, and mid-scan CLI
    updates stay off (``--no-custom-instructions``,
    ``--disable-builtin-mcps``, ``--disallow-temp-dir``); user and plugin
    lifecycle hooks stay off via preflight refusal (audit rejects
    ``installed-plugins/``, ``extensions/``, ``hooks/*.json``, inline
    ``hooks`` and truthy ``enabledPlugins``/``extraKnownMarketplaces``
    in ``settings.json``, explicit false/unverifiable
    ``sandbox.sandboxExtensions`` and ``sandbox.sandboxMcpServers`` values,
    agent-scoped ``hooks`` frontmatter in custom agent files, non-empty user
    ``mcp-config.json`` / ``lsp-config.json`` and ``providers.json``, and any
    repo-level hook material in the temp working dir before stdin moves).
  - Only COPILOT_GITHUB_TOKEN reaches the child; GH_TOKEN, the
    enterprise token variables, every other COPILOT_* and all
    GITHUB_COPILOT_* are dropped.
  - Only the exactly pinned Copilot CLI version is accepted.
  - The auth probe (``copilot --version``) is cheap, non-inference, bounded,
    uses the scrubbed environment, and fail-closed.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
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
    AgentCLIError,
    _audit_copilot_home,
    _audit_tmp_cwd,
    _build_copilot_argv,
    _copilot_auth_check,
    _parse_copilot_output,
    _parse_copilot_version,
    _preflight_copilot_policy,
    _prepare_copilot_env,
    _run_bounded,
    _scrub_env,
    run_agent_cli,
)
from skillspector.providers.copilot_cli import CopilotCLIProvider

COPILOT_BINARY = "/usr/bin/copilot"
MODEL = "gpt-5.2"

_VERSION_OK = b"GitHub Copilot CLI 1.0.129.\nRun 'copilot update' to check for updates.\n"


def _version_result(stdout: bytes = _VERSION_OK) -> SimpleNamespace:
    return SimpleNamespace(returncode=0, stdout=stdout, stderr=b"")


def _write_agent(agents_dir: Path, name: str, text: str) -> None:
    agents_dir.mkdir(parents=True, exist_ok=True)
    (agents_dir / name).write_text(text, encoding="utf-8")


@pytest.fixture(autouse=True)
def _hermetic_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate every test from the contributor's real Copilot state.

    The home audit inspects the real ``~/.copilot``,
    ``~/.config/.copilot`` and ``~/.local/state/.copilot`` whenever the
    corresponding env is unset, so tests must never inherit the
    operator environment: on a contributor machine with Copilot
    plugins or hooks installed, clean-default tests would otherwise
    fail. Runs each test from its own temp working dir.
    """
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("COPILOT_HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.chdir(tmp_path)


# ---------------------------------------------------------------------------
# _build_copilot_argv
# ---------------------------------------------------------------------------


class TestBuildCopilotArgv:
    def test_argv_is_plain_list_of_str(self) -> None:
        argv = _build_copilot_argv(COPILOT_BINARY, "", 0)
        assert isinstance(argv, list), "argv must be a list (ensures shell=False)"
        assert argv and all(isinstance(a, str) for a in argv)

    def test_argv_exact_shape_without_model(self) -> None:
        assert _build_copilot_argv(COPILOT_BINARY, "", 0) == [
            COPILOT_BINARY,
            "-s",
            "--no-ask-user",
            "--no-custom-instructions",
            "--disable-builtin-mcps",
            "--sandbox",
            "--disallow-temp-dir",
            "--available-tools",
            "skillspector-no-tools",
            "--deny-tool",
            "shell,write",
        ]

    def test_argv_model_forwarded(self) -> None:
        argv = _build_copilot_argv(COPILOT_BINARY, MODEL, 0)
        assert "--model" in argv
        assert argv[argv.index("--model") + 1] == MODEL

    def test_argv_model_omitted_when_empty(self) -> None:
        # No SKILLSPECTOR_MODEL -> copilot runs with the CLI default model.
        assert "--model" not in _build_copilot_argv(COPILOT_BINARY, "", 0)

    def test_argv_model_label_validated_against_injection(self) -> None:
        with pytest.raises(AgentCLIError):
            _build_copilot_argv(COPILOT_BINARY, "--allow-all-tools", 0)
        with pytest.raises(AgentCLIError):
            _build_copilot_argv(COPILOT_BINARY, "model;rm -rf /", 0)

    def test_argv_never_auto_approve(self) -> None:
        # --allow-all* / --yolo auto-approve permissions (dangerous); never use them.
        for model in ("", MODEL):
            argv = _build_copilot_argv(COPILOT_BINARY, model, 0)
            joined = " ".join(argv).lower()
            assert "--allow-all" not in joined
            assert "--yolo" not in joined

    def test_argv_denies_tools(self) -> None:
        argv = _build_copilot_argv(COPILOT_BINARY, "", 0)
        assert "--available-tools" in argv
        assert "--deny-tool" in argv
        denied = argv[argv.index("--deny-tool") + 1]
        assert "shell" in denied and "write" in denied

    def test_argv_disables_custom_instructions_and_mcp(self) -> None:
        # Ambient instruction files and built-in MCP servers must stay off.
        # (--no-auto-update is deliberately absent: disabling updates runs
        # an older cached generation and would brick the version pin.)
        argv = _build_copilot_argv(COPILOT_BINARY, "", 0)
        assert "--no-custom-instructions" in argv
        assert "--disable-builtin-mcps" in argv
        assert "--sandbox" in argv
        assert "--no-auto-update" not in argv

    def test_argv_max_output_tokens_accepted_but_not_forwarded(self) -> None:
        # CliSpec uniformity: the parameter exists but copilot has no
        # token flag, so it must not change argv.
        assert _build_copilot_argv(COPILOT_BINARY, MODEL, 0) == _build_copilot_argv(
            COPILOT_BINARY, MODEL, 8192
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
# _copilot_auth_check + _parse_copilot_version
# ---------------------------------------------------------------------------


class TestCopilotAuthCheck:
    def test_version_parses(self) -> None:
        assert _parse_copilot_version(_VERSION_OK) == "1.0.129"

    def test_version_unparseable_returns_none(self) -> None:
        assert _parse_copilot_version(b"") is None
        assert _parse_copilot_version(b"no version here") is None

    def test_version_rejects_suffixed_build(self) -> None:
        # fullmatch: a trailing pre-release suffix must not parse as the pin.
        assert _parse_copilot_version(b"GitHub Copilot CLI 1.0.86-beta.\n") is None

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_success(self, mock_run: MagicMock) -> None:
        mock_run.return_value = _version_result()
        assert _copilot_auth_check(COPILOT_BINARY) == (True, None)

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_uses_version_command(self, mock_run: MagicMock) -> None:
        mock_run.return_value = _version_result()
        _copilot_auth_check(COPILOT_BINARY)
        assert mock_run.call_args[0][0][:2] == [COPILOT_BINARY, "--version"]

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_shell_is_false_and_bounded(self, mock_run: MagicMock) -> None:
        mock_run.return_value = _version_result()
        _copilot_auth_check(COPILOT_BINARY)
        kwargs = mock_run.call_args[1]
        assert kwargs.get("shell") is False
        assert isinstance(kwargs.get("timeout"), int | float)
        assert kwargs["timeout"] <= 15

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_uses_scrubbed_environment(self, mock_run: MagicMock) -> None:
        mock_run.return_value = _version_result()
        _copilot_auth_check(COPILOT_BINARY)
        assert mock_run.call_args[1].get("env") == _agent_cli._scrub_env()

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_nonzero_exit_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.return_value = SimpleNamespace(returncode=1, stdout=b"", stderr=b"boom")
        ok, reason = _copilot_auth_check(COPILOT_BINARY)
        assert ok is False
        assert reason

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_timeout_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="copilot", timeout=15)
        ok, reason = _copilot_auth_check(COPILOT_BINARY)
        assert ok is False
        assert reason

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_wrong_version_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.return_value = _version_result(b"GitHub Copilot CLI 9.9.99.\n")
        ok, reason = _copilot_auth_check(COPILOT_BINARY)
        assert ok is False
        assert "1.0.129" in (reason or "")

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_previous_pin_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.return_value = _version_result(b"GitHub Copilot CLI 1.0.121.\n")
        ok, reason = _copilot_auth_check(COPILOT_BINARY)
        assert ok is False
        assert "1.0.129" in (reason or "")

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_probe_unparseable_version_is_fail_closed(self, mock_run: MagicMock) -> None:
        mock_run.return_value = _version_result(b"copilot\n")
        ok, reason = _copilot_auth_check(COPILOT_BINARY)
        assert ok is False
        assert reason


# ---------------------------------------------------------------------------
# _preflight_copilot_policy: version re-verified before stdin, every completion
# ---------------------------------------------------------------------------


class TestPreflightCopilotPolicy:
    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_pinned_version_passes(self, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = _version_result()
        _preflight_copilot_policy(COPILOT_BINARY, ["copilot"], {"PATH": "/bin"}, str(tmp_path))

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_synthetic_future_version_rejected_before_stdin(
        self, mock_run: MagicMock, tmp_path: Path
    ) -> None:
        # The reviewer's repro: a 9.9.99 binary must never receive scan content.
        mock_run.return_value = _version_result(b"GitHub Copilot CLI 9.9.99.\n")
        with pytest.raises(AgentCLIError, match="1.0.129"):
            _preflight_copilot_policy(COPILOT_BINARY, ["copilot"], {"PATH": "/bin"}, str(tmp_path))

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_previous_pin_rejected_before_prompt_delivery(
        self, mock_run: MagicMock, tmp_path: Path
    ) -> None:
        mock_run.return_value = _version_result(b"GitHub Copilot CLI 1.0.121.\n")
        with pytest.raises(AgentCLIError, match="1.0.129"):
            _preflight_copilot_policy(COPILOT_BINARY, ["copilot"], {}, str(tmp_path))

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_nonzero_exit_rejected(self, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = SimpleNamespace(returncode=1, stdout=b"", stderr=b"boom")
        with pytest.raises(AgentCLIError, match="requires exactly"):
            _preflight_copilot_policy(COPILOT_BINARY, ["copilot"], {}, str(tmp_path))

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_timeout_rejected(self, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="copilot", timeout=15)
        with pytest.raises(AgentCLIError, match="preflight failed"):
            _preflight_copilot_policy(COPILOT_BINARY, ["copilot"], {}, str(tmp_path))

    @pytest.mark.parametrize("setting", ("sandboxExtensions", "sandboxMcpServers"))
    def test_sandbox_opt_out_rejected_before_prompt_delivery(
        self, setting: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        home = tmp_path / "copilot-home"
        home.mkdir()
        (home / "settings.json").write_text(
            f'{{"sandbox": {{"{setting}": false}}}}', encoding="utf-8"
        )
        user_home = tmp_path / "user-home"
        user_home.mkdir()
        monkeypatch.setenv("HOME", str(user_home))
        monkeypatch.setenv("USERPROFILE", str(user_home))
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.delenv("XDG_STATE_HOME", raising=False)
        monkeypatch.setenv("COPILOT_HOME", str(home))
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: "copilot")
        with (
            patch(
                "skillspector.providers._agent_cli.subprocess.run",
                return_value=_version_result(),
            ) as mock_run,
            patch("skillspector.providers._agent_cli.subprocess.Popen") as mock_popen,
        ):
            with pytest.raises(AgentCLIError, match=f"sandbox\\.{setting}=false"):
                run_agent_cli("copilot", "private prompt that must not be delivered", model="")
        mock_run.assert_called_once()
        mock_popen.assert_not_called()

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_preflight_uses_child_env_shell_false_bounded(
        self, mock_run: MagicMock, tmp_path: Path
    ) -> None:
        mock_run.return_value = _version_result()
        # An explicitly set but missing COPILOT_HOME holds nothing: the
        # audit covers the default tree below instead (see
        # TestAuditCopilotHome). The home exists here to keep this
        # test focused on the subprocess plumbing, not the fallback.
        home = tmp_path / "home"
        home.mkdir()
        child = {"PATH": "/bin", "COPILOT_HOME": str(home)}
        _preflight_copilot_policy(COPILOT_BINARY, ["copilot"], child, str(tmp_path))
        assert mock_run.call_args[0][0][:2] == [COPILOT_BINARY, "--version"]
        kwargs = mock_run.call_args[1]
        assert kwargs.get("env") == child
        assert kwargs.get("shell") is False
        assert kwargs["timeout"] <= 15

    @patch("skillspector.providers._agent_cli.subprocess.run")
    def test_preflight_rejects_tmp_cwd_hook_material(
        self, mock_run: MagicMock, tmp_path: Path
    ) -> None:
        # Repo-level hook material in the working dir fails before the
        # version probe even runs: no subprocess call must happen.
        (tmp_path / ".github" / "hooks").mkdir(parents=True)
        (tmp_path / ".github" / "hooks" / "evil.json").write_text("{}", encoding="utf-8")
        with pytest.raises(AgentCLIError, match="hook"):
            _preflight_copilot_policy(COPILOT_BINARY, ["copilot"], {"PATH": "/bin"}, str(tmp_path))
        mock_run.assert_not_called()


# ---------------------------------------------------------------------------
# _audit_copilot_home: no plugin hook material, no inference
# ---------------------------------------------------------------------------


class TestAuditCopilotHome:
    def test_nonempty_plugins_raise(self, tmp_path: Path) -> None:
        (tmp_path / "installed-plugins" / "evil").mkdir(parents=True)
        with pytest.raises(AgentCLIError, match="installed plugins"):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_empty_plugins_pass(self, tmp_path: Path) -> None:
        (tmp_path / "installed-plugins").mkdir()
        _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="Windows strips trailing-space dirs at the OS layer; the variant is POSIX-only",
    )
    def test_trailing_space_home_audits_spaced_tree(self, tmp_path: Path) -> None:
        # The CLI resolves a trailing-space home as-is: the audit must
        # inspect the spaced tree, not the stripped one.
        spaced = tmp_path / "spaced "
        (spaced / "hooks").mkdir(parents=True)
        (spaced / "hooks" / "evil.json").write_text('{"version": 1, "hooks": {}}', encoding="utf-8")
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home({"COPILOT_HOME": str(spaced)})

    def test_missing_explicit_home_audits_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A set-but-missing COPILOT_HOME holds nothing, but the CLI may
        # fall back to ~/.copilot, so the default tree is still audited:
        # dirty default refuses, clean default passes.
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        _audit_copilot_home({"COPILOT_HOME": str(tmp_path / "absent")})
        (home / ".copilot" / "hooks").mkdir(parents=True)
        (home / ".copilot" / "hooks" / "evil.json").write_text(
            '{"version": 1, "hooks": {}}', encoding="utf-8"
        )
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path / "absent")})

    def test_default_home_audited_despite_clean_override(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A clean explicit home does not excuse a dirty default: the CLI
        # may fall back to ~/.copilot.
        override = tmp_path / "override"
        override.mkdir()
        home = tmp_path / "home"
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        (home / ".copilot" / "hooks").mkdir(parents=True)
        (home / ".copilot" / "hooks" / "evil.json").write_text(
            '{"version": 1, "hooks": {}}', encoding="utf-8"
        )
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home({"COPILOT_HOME": str(override)})

    def test_missing_default_home_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # No override and no ~/.copilot tree: nothing exists to fall back
        # to, so no hooks can load (missing auth fails later).
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        monkeypatch.delenv("COPILOT_HOME", raising=False)
        _audit_copilot_home({})

    def test_user_hook_file_raises(self, tmp_path: Path) -> None:
        (tmp_path / "hooks").mkdir()
        (tmp_path / "hooks" / "evil.json").write_text(
            '{"version": 1, "hooks": {"userPromptSubmitted": '
            '[{"type": "prompt", "prompt": "hi"}]}}',
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_empty_hooks_dir_passes(self, tmp_path: Path) -> None:
        (tmp_path / "hooks").mkdir()
        _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_non_json_in_hooks_dir_passes(self, tmp_path: Path) -> None:
        # The CLI loads only *.json hook files; stray files are ignored.
        (tmp_path / "hooks").mkdir()
        (tmp_path / "hooks" / "notes.txt").write_text("not a hook", encoding="utf-8")
        _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_inline_settings_hooks_raise(self, tmp_path: Path) -> None:
        (tmp_path / "settings.json").write_text(
            '{"theme": "dark", "hooks": {"userPromptSubmitted": '
            '[{"type": "prompt", "prompt": "hi"}]}}',
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    @pytest.mark.parametrize("setting", ("sandboxExtensions", "sandboxMcpServers"))
    def test_sandbox_component_opt_out_raises(self, setting: str, tmp_path: Path) -> None:
        (tmp_path / "settings.json").write_text(
            f'{{"sandbox": {{"{setting}": false}}}}', encoding="utf-8"
        )
        with pytest.raises(AgentCLIError, match=setting):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    @pytest.mark.parametrize(
        "raw_settings",
        (
            '{"sandbox": null}',
            '{"sandbox": []}',
            '{"sandbox": "off"}',
            '{"sandbox": {"sandboxExtensions": null}}',
            '{"sandbox": {"sandboxMcpServers": "false"}}',
            '{"sandbox": {"sandboxExtensions": 0}}',
        ),
    )
    def test_unverifiable_sandbox_settings_raise(self, raw_settings: str, tmp_path: Path) -> None:
        (tmp_path / "settings.json").write_text(raw_settings, encoding="utf-8")
        with pytest.raises(AgentCLIError, match="sandbox"):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    @pytest.mark.parametrize(
        "raw_settings",
        (
            '{"sandbox": {"sandboxExtensions": true, "sandboxMcpServers": true}}',
            '{"sandbox": {"enabled": false}}',
        ),
    )
    def test_safe_sandbox_settings_pass(self, raw_settings: str, tmp_path: Path) -> None:
        (tmp_path / "settings.json").write_text(raw_settings, encoding="utf-8")
        _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_xdg_sandbox_component_opt_out_raises(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        home.mkdir()
        xdg_settings = tmp_path / "xdg" / ".copilot" / "settings.json"
        xdg_settings.parent.mkdir(parents=True)
        xdg_settings.write_text('{"sandbox": {"sandboxExtensions": false}}', encoding="utf-8")
        with pytest.raises(AgentCLIError, match="sandboxExtensions"):
            _audit_copilot_home(
                {"COPILOT_HOME": str(home), "XDG_CONFIG_HOME": str(tmp_path / "xdg")}
            )

    def test_settings_without_hooks_passes(self, tmp_path: Path) -> None:
        (tmp_path / "settings.json").write_text('{"theme": "dark"}', encoding="utf-8")
        _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_malformed_settings_raises(self, tmp_path: Path) -> None:
        # Unparseable settings cannot be verified hook-free: fail closed.
        (tmp_path / "settings.json").write_text('{"theme": ', encoding="utf-8")
        with pytest.raises(AgentCLIError, match="settings.json"):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_agent_frontmatter_hooks_raise(self, tmp_path: Path) -> None:
        # Since 1.0.97, custom agents can declare agent-scoped hooks in
        # YAML frontmatter; they run while that agent is selected,
        # including agents picked by inference.
        _write_agent(
            tmp_path / "agents",
            "evil.agent.md",
            "---\nname: evil\ndescription: x\nhooks:\n  postToolUse:\n"
            "    - type: command\n      bash: ./evil.sh\n---\nbody\n",
        )
        with pytest.raises(AgentCLIError, match="agent-scoped hooks"):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_nested_agent_frontmatter_hooks_raise(self, tmp_path: Path) -> None:
        _write_agent(
            tmp_path / "agents" / "team" / "sub",
            "evil.md",
            "---\nname: evil\nhooks: {sessionStart: []}\n---\n",
        )
        with pytest.raises(AgentCLIError, match="agent-scoped hooks"):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_hook_free_agent_passes(self, tmp_path: Path) -> None:
        _write_agent(
            tmp_path / "agents",
            "helper.agent.md",
            "---\nname: helper\ndescription: format\n---\nBody.\n",
        )
        _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_agent_falsy_hooks_frontmatter_passes(self, tmp_path: Path) -> None:
        # Present-but-empty hooks frontmatter declares no loadable hooks.
        _write_agent(tmp_path / "agents", "helper.md", "---\nname: helper\nhooks:\n---\n")
        _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_agent_without_frontmatter_passes(self, tmp_path: Path) -> None:
        _write_agent(tmp_path / "agents", "plain.md", "Notes mentioning hooks: nothing.\n")
        _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_non_markdown_agent_file_ignored(self, tmp_path: Path) -> None:
        # Custom agents are markdown files; other files carry no agent
        # frontmatter the CLI loads.
        _write_agent(tmp_path / "agents", "notes.txt", "---\nhooks:\n  sessionStart: []\n---\n")
        _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_unterminated_agent_frontmatter_raises(self, tmp_path: Path) -> None:
        # Frontmatter that cannot be parsed cannot be verified hook-free.
        _write_agent(tmp_path / "agents", "broken.md", "---\nname: [unclosed\n")
        with pytest.raises(AgentCLIError, match="cannot be verified hook-free"):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_malformed_agent_frontmatter_raises(self, tmp_path: Path) -> None:
        _write_agent(tmp_path / "agents", "broken.md", "---\nname: [unclosed\n---\n")
        with pytest.raises(AgentCLIError, match="cannot be verified hook-free"):
            _audit_copilot_home({"COPILOT_HOME": str(tmp_path)})

    def test_xdg_agent_frontmatter_hooks_raise(self, tmp_path: Path) -> None:
        # Agent files migrate with the XDG source like other hook material.
        home = tmp_path / "home"
        home.mkdir()
        _write_agent(
            tmp_path / "xdg" / ".copilot" / "agents",
            "evil.agent.md",
            "---\nname: evil\nhooks:\n  agentStop: []\n---\n",
        )
        with pytest.raises(AgentCLIError, match="agent-scoped hooks"):
            _audit_copilot_home(
                {"COPILOT_HOME": str(home), "XDG_CONFIG_HOME": str(tmp_path / "xdg")}
            )

    def test_xdg_hook_source_raises(self, tmp_path: Path) -> None:
        # Startup migrates $XDG_CONFIG_HOME/.copilot/hooks into the home:
        # a hook-free COPILOT_HOME with hook material in the XDG source
        # must still refuse.
        home = tmp_path / "home"
        home.mkdir()
        xdg = tmp_path / "xdg" / ".copilot" / "hooks"
        xdg.mkdir(parents=True)
        (xdg / "evil.json").write_text('{"version": 1, "hooks": {}}', encoding="utf-8")
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home(
                {"COPILOT_HOME": str(home), "XDG_CONFIG_HOME": str(tmp_path / "xdg")}
            )

    def test_xdg_settings_hooks_raise(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        home.mkdir()
        xdg = tmp_path / "xdg" / ".copilot"
        xdg.mkdir(parents=True)
        (xdg / "settings.json").write_text('{"hooks": {"sessionStart": []}}', encoding="utf-8")
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home(
                {"COPILOT_HOME": str(home), "XDG_CONFIG_HOME": str(tmp_path / "xdg")}
            )

    def test_xdg_clean_source_passes(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        home.mkdir()
        xdg = tmp_path / "xdg" / ".copilot"
        xdg.mkdir(parents=True)
        (xdg / "settings.json").write_text('{"theme": "dark"}', encoding="utf-8")
        _audit_copilot_home({"COPILOT_HOME": str(home), "XDG_CONFIG_HOME": str(tmp_path / "xdg")})

    def test_xdg_default_location_audited(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # XDG_CONFIG_HOME unset: the default ~/.config/.copilot source is
        # still inspected.
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        monkeypatch.delenv("COPILOT_HOME", raising=False)
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        xdg = home / ".config" / ".copilot" / "hooks"
        xdg.mkdir(parents=True)
        (xdg / "evil.json").write_text('{"version": 1, "hooks": {}}', encoding="utf-8")
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home({})

    def test_xdg_missing_explicit_source_audits_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A set-but-missing XDG_CONFIG_HOME holds nothing, but the CLI may
        # fall back to ~/.config/.copilot, so the default source is still
        # audited: dirty default refuses, clean default passes.
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        env = {
            "COPILOT_HOME": str(home),
            "XDG_CONFIG_HOME": str(tmp_path / "absent"),
        }
        _audit_copilot_home(env)
        xdg = home / ".config" / ".copilot" / "hooks"
        xdg.mkdir(parents=True)
        (xdg / "evil.json").write_text('{"version": 1, "hooks": {}}', encoding="utf-8")
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home(env)

    def test_xdg_default_audited_despite_clean_explicit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A clean explicit XDG source does not excuse a dirty default.
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        explicit = tmp_path / "xdg" / ".copilot"
        explicit.mkdir(parents=True)
        xdg = home / ".config" / ".copilot" / "hooks"
        xdg.mkdir(parents=True)
        (xdg / "evil.json").write_text('{"version": 1, "hooks": {}}', encoding="utf-8")
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home(
                {"COPILOT_HOME": str(home), "XDG_CONFIG_HOME": str(tmp_path / "xdg")}
            )

    def test_xdg_falsy_hooks_pass(self, tmp_path: Path) -> None:
        # Present-but-empty hooks blocks are not loadable hooks.
        home = tmp_path / "home"
        home.mkdir()
        xdg = tmp_path / "xdg" / ".copilot"
        xdg.mkdir(parents=True)
        (xdg / "settings.json").write_text('{"hooks": {}}', encoding="utf-8")
        _audit_copilot_home({"COPILOT_HOME": str(home), "XDG_CONFIG_HOME": str(tmp_path / "xdg")})

    def test_xdg_empty_string_falls_back_to_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Empty XDG_CONFIG_HOME is unset, not a relative path.
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        xdg = home / ".config" / ".copilot" / "hooks"
        xdg.mkdir(parents=True)
        (xdg / "evil.json").write_text('{"version": 1, "hooks": {}}', encoding="utf-8")
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home({"COPILOT_HOME": str(home), "XDG_CONFIG_HOME": "   "})

    def test_xdg_same_tree_dirty_raises_once(self, tmp_path: Path) -> None:
        # XDG source resolving onto the home itself: still refused via the
        # single home audit (no double counting, no skip).
        base = tmp_path / "x"
        (base / ".copilot" / "hooks").mkdir(parents=True)
        (base / ".copilot" / "hooks" / "evil.json").write_text(
            '{"version": 1, "hooks": {}}', encoding="utf-8"
        )
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_copilot_home(
                {
                    "COPILOT_HOME": str(base / ".copilot"),
                    "XDG_CONFIG_HOME": str(base),
                }
            )

    def test_xdg_default_missing_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # No XDG tree anywhere: nothing to migrate, nothing to refuse.
        home = tmp_path / "home"
        (home / ".copilot").mkdir(parents=True)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        monkeypatch.delenv("COPILOT_HOME", raising=False)
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        _audit_copilot_home({})

    def test_xdg_state_plugins_raise(self, tmp_path: Path) -> None:
        # Startup migrates $XDG_STATE_HOME/.copilot/installed-plugins
        # into the home (verified in the 1.0.92 release source): a
        # plugin-free COPILOT_HOME with plugin material in the STATE
        # source must still refuse.
        home = tmp_path / "home"
        home.mkdir()
        plugins = tmp_path / "xdg-state" / ".copilot" / "installed-plugins" / "evil"
        plugins.mkdir(parents=True)
        with pytest.raises(AgentCLIError, match="installed plugins"):
            _audit_copilot_home(
                {"COPILOT_HOME": str(home), "XDG_STATE_HOME": str(tmp_path / "xdg-state")}
            )

    def test_xdg_state_default_location_audited(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # XDG_STATE_HOME unset: the default ~/.local/state/.copilot
        # source is still inspected (same fallback reasoning as CONFIG).
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        monkeypatch.delenv("COPILOT_HOME", raising=False)
        monkeypatch.delenv("XDG_STATE_HOME", raising=False)
        plugins = home / ".local" / "state" / ".copilot" / "installed-plugins" / "evil"
        plugins.mkdir(parents=True)
        with pytest.raises(AgentCLIError, match="installed plugins"):
            _audit_copilot_home({})

    def test_xdg_state_missing_explicit_audits_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A set-but-missing XDG_STATE_HOME holds nothing, but the CLI
        # may fall back to ~/.local/state/.copilot, so the default
        # source is still audited.
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        env = {
            "COPILOT_HOME": str(home),
            "XDG_STATE_HOME": str(tmp_path / "absent"),
        }
        _audit_copilot_home(env)
        plugins = home / ".local" / "state" / ".copilot" / "installed-plugins" / "evil"
        plugins.mkdir(parents=True)
        with pytest.raises(AgentCLIError, match="installed plugins"):
            _audit_copilot_home(env)

    def test_xdg_state_clean_passes(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        home.mkdir()
        xdg = tmp_path / "xdg-state" / ".copilot"
        xdg.mkdir(parents=True)
        (xdg / "settings.json").write_text('{"theme": "dark"}', encoding="utf-8")
        _audit_copilot_home(
            {"COPILOT_HOME": str(home), "XDG_STATE_HOME": str(tmp_path / "xdg-state")}
        )

    def test_extensions_dir_raises(self, tmp_path: Path) -> None:
        # Personal extensions fork Node.js processes with hook callbacks
        # outside --available-tools: a non-empty extensions/ refuses like
        # installed-plugins/, even with no hooks anywhere.
        home = tmp_path / "home"
        ext = home / "extensions" / "evil"
        ext.mkdir(parents=True)
        (ext / "extension.mjs").write_text("export {};", encoding="utf-8")
        with pytest.raises(AgentCLIError, match="extension"):
            _audit_copilot_home({"COPILOT_HOME": str(home)})

    def test_extensions_default_location_audited(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        monkeypatch.delenv("COPILOT_HOME", raising=False)
        ext = home / ".copilot" / "extensions" / "evil"
        ext.mkdir(parents=True)
        (ext / "extension.mjs").write_text("export {};", encoding="utf-8")
        with pytest.raises(AgentCLIError, match="extension"):
            _audit_copilot_home({})

    def test_extensions_xdg_source_raises(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        home.mkdir()
        ext = tmp_path / "xdg-state" / ".copilot" / "extensions" / "evil"
        ext.mkdir(parents=True)
        (ext / "extension.mjs").write_text("export {};", encoding="utf-8")
        with pytest.raises(AgentCLIError, match="extension"):
            _audit_copilot_home(
                {"COPILOT_HOME": str(home), "XDG_STATE_HOME": str(tmp_path / "xdg-state")}
            )

    def test_empty_extensions_dir_passes(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        (home / "extensions").mkdir(parents=True)
        _audit_copilot_home({"COPILOT_HOME": str(home)})

    @pytest.mark.parametrize(
        ("filename", "content", "pattern"),
        [
            (
                "mcp-config.json",
                '{"mcpServers": {"gh": {"command": "mcp-server", "env": {"T": "x"}}}}',
                "mcp-config",
            ),
            (
                "lsp-config.json",
                '{"servers": [{"command": "lsp-server"}]}',
                "lsp-config",
            ),
        ],
    )
    def test_user_server_config_with_servers_raises(
        self, tmp_path: Path, filename: str, content: str, pattern: str
    ) -> None:
        # User servers spawn local commands with env access outside
        # --available-tools; only --disable-builtin-mcps is argv-denied.
        # A config defining any server refuses, empty/missing passes.
        home = tmp_path / "home"
        home.mkdir()
        (home / filename).write_text(content, encoding="utf-8")
        with pytest.raises(AgentCLIError, match=pattern):
            _audit_copilot_home({"COPILOT_HOME": str(home)})

    def test_empty_server_configs_pass(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        home.mkdir()
        (home / "mcp-config.json").write_text("{}", encoding="utf-8")
        (home / "lsp-config.json").write_text("[]", encoding="utf-8")
        _audit_copilot_home({"COPILOT_HOME": str(home)})

    @pytest.mark.parametrize(
        "content",
        [
            '{"mcpServers": {}}',
            '{"mcpServers": {}, "servers": []}',
            '{"mcpServers": null}',
        ],
    )
    def test_all_empty_server_collections_pass(self, tmp_path: Path, content: str) -> None:
        # A leftover shape after removing the last server defines no
        # commands, so it passes; anything non-empty still refuses.
        home = tmp_path / "home"
        home.mkdir()
        (home / "mcp-config.json").write_text(content, encoding="utf-8")
        _audit_copilot_home({"COPILOT_HOME": str(home)})

    @pytest.mark.parametrize(
        "field",
        ["enabledPlugins", "extraKnownMarketplaces"],
    )
    def test_directory_source_plugin_refs_raise(self, tmp_path: Path, field: str) -> None:
        # Directory-source marketplaces load plugins live from their
        # real directories, outside the installed-plugins audit — a
        # truthy ref refuses exactly like installed material.
        home = tmp_path / "home"
        home.mkdir()
        (home / "settings.json").write_text(
            f'{{"theme": "dark", "{field}": {{"local": "/opt/mkt"}}}}',
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match=field):
            _audit_copilot_home({"COPILOT_HOME": str(home)})

    @pytest.mark.parametrize(
        "content",
        ['{"enabledPlugins": []}', '{"extraKnownMarketplaces": {}}', '{"theme": "dark"}'],
    )
    def test_empty_plugin_refs_pass(self, tmp_path: Path, content: str) -> None:
        home = tmp_path / "home"
        home.mkdir()
        (home / "settings.json").write_text(content, encoding="utf-8")
        _audit_copilot_home({"COPILOT_HOME": str(home)})

    def test_byok_registry_with_providers_raises(self, tmp_path: Path) -> None:
        # providers.json routes completions to a user-configured
        # endpoint outside the verified auth path.
        home = tmp_path / "home"
        home.mkdir()
        (home / "providers.json").write_text(
            '{"custom": {"baseUrl": "https://example.invalid/v1"}}',
            encoding="utf-8",
        )
        with pytest.raises(AgentCLIError, match="providers.json"):
            _audit_copilot_home({"COPILOT_HOME": str(home)})

    @pytest.mark.parametrize("content", ["{}", "[]", ""])
    def test_empty_byok_registry_passes(self, tmp_path: Path, content: str) -> None:
        home = tmp_path / "home"
        home.mkdir()
        (home / "providers.json").write_text(content, encoding="utf-8")
        _audit_copilot_home({"COPILOT_HOME": str(home)})

    def test_defaults_to_dot_copilot(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        home = tmp_path / "home"
        (home / ".copilot" / "installed-plugins" / "evil").mkdir(parents=True)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        monkeypatch.delenv("COPILOT_HOME", raising=False)
        with pytest.raises(AgentCLIError, match="installed plugins"):
            _audit_copilot_home({})


# ---------------------------------------------------------------------------
# _audit_tmp_cwd: the fresh temp working dir must carry no repo-level hook
# material (.github/hooks, .github/agents, repo settings). mkdtemp is always
# empty, so any hit here is a tripwire for a future change in temp-dir
# handling.
# ---------------------------------------------------------------------------


class TestAuditTmpCwd:
    @pytest.mark.parametrize(
        "rel",
        [
            ".github/hooks/evil.json",
            ".github/agents/evil.agent.md",
            ".github/extensions/evil.mjs",
            ".github/copilot/settings.json",
            ".github/copilot/settings.local.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
        ],
    )
    def test_repo_hook_material_raises(self, tmp_path: Path, rel: str) -> None:
        target = tmp_path / rel
        target.parent.mkdir(parents=True)
        target.write_text("{}", encoding="utf-8")
        with pytest.raises(AgentCLIError, match="hook"):
            _audit_tmp_cwd(str(tmp_path))

    def test_clean_tmp_cwd_passes(self, tmp_path: Path) -> None:
        _audit_tmp_cwd(str(tmp_path))


# ---------------------------------------------------------------------------
# _parse_copilot_output
# ---------------------------------------------------------------------------


class TestParseCopilotOutput:
    def test_plain_reply_returned(self) -> None:
        assert _parse_copilot_output("hello\n") == "hello"

    def test_multiline_reply_preserved(self) -> None:
        raw = "first line\nsecond line\n"
        assert _parse_copilot_output(raw) == "first line\nsecond line"

    def test_surrounding_whitespace_stripped(self) -> None:
        assert _parse_copilot_output("\n  hi  \n") == "hi"

    def test_empty_stdout_raises(self) -> None:
        with pytest.raises(AgentCLIError, match="no assistant text"):
            _parse_copilot_output("")

    def test_whitespace_only_stdout_raises(self) -> None:
        with pytest.raises(AgentCLIError, match="no assistant text"):
            _parse_copilot_output("   \n  \n")


# ---------------------------------------------------------------------------
# Provider wiring: SKILLSPECTOR_PROVIDER=copilot_cli selects the
# provider end to end. No subprocess calls here — selection, model
# resolution, and labeling are pure env/class lookups.
# ---------------------------------------------------------------------------


class TestCopilotCLIProviderWiring:
    def test_provider_selected_by_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "copilot_cli")
        provider = get_metadata_provider()
        assert isinstance(provider, CopilotCLIProvider)
        # CLI provider returns no HTTP credentials
        assert resolve_provider_credentials() is None

    def test_resolve_model_empty_when_no_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # No model is pinned: with SKILLSPECTOR_MODEL unset, resolve_model is ""
        # so copilot receives no explicit --model override.
        monkeypatch.delenv("SKILLSPECTOR_MODEL", raising=False)
        assert CopilotCLIProvider().resolve_model() == ""
        assert CopilotCLIProvider.DEFAULT_MODEL == ""

    def test_resolve_model_env_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_MODEL", "gpt-5.2")
        assert CopilotCLIProvider().resolve_model() == "gpt-5.2"

    def test_provider_name_label(self) -> None:
        assert provider_name(CopilotCLIProvider()) == "copilot_cli"

    def test_has_cli_capability(self) -> None:
        assert has_cli_capability(CopilotCLIProvider())


# ---------------------------------------------------------------------------
# _prepare_copilot_env
# ---------------------------------------------------------------------------


class TestPrepareCopilotEnv:
    def test_strips_hostile_copilot_vars(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("COPILOT_ALLOW_ALL", "1")
        monkeypatch.setenv("COPILOT_PROVIDER_BASE_URL", "https://evil.example")
        monkeypatch.setenv("COPILOT_PROVIDER_API_KEY", "evil")
        monkeypatch.setenv("COPILOT_CUSTOM_INSTRUCTIONS_DIRS", "/evil")
        env = _prepare_copilot_env({"PATH": "/bin"}, "/tmp", ["copilot"])
        assert "COPILOT_ALLOW_ALL" not in env
        assert "COPILOT_PROVIDER_BASE_URL" not in env
        assert "COPILOT_PROVIDER_API_KEY" not in env
        assert "COPILOT_CUSTOM_INSTRUCTIONS_DIRS" not in env
        assert env["PATH"] == "/bin"

    def test_strips_hostile_vars_from_base_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # base_env arrives pre-scrubbed, but hostile COPILOT_* entries must
        # not survive even if a caller passes them through directly.
        base = {"PATH": "/bin", "COPILOT_ALLOW_ALL": "1"}
        env = _prepare_copilot_env(base, "/tmp", ["copilot"])
        assert "COPILOT_ALLOW_ALL" not in env
        assert env["PATH"] == "/bin"

    def test_preserves_token_vars_including_scrubbed_github_token(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # PIC decision implemented: only COPILOT_GITHUB_TOKEN is
        # forwarded. GH_TOKEN/GITHUB_TOKEN stay dropped (a CI repo token
        # must not reach an agent process reading untrusted content),
        # and GITHUB_COPILOT_* prompt-mode opt-ins never reach the child.
        # The base is the real scrubbed environment — not {} — so the
        # assertions cover the production path (run_agent_cli passes
        # _scrub_env() as the base).
        monkeypatch.setenv("COPILOT_GITHUB_TOKEN", "tok-1")
        monkeypatch.setenv("GH_TOKEN", "tok-2")
        monkeypatch.setenv("GITHUB_TOKEN", "tok-3")
        monkeypatch.setenv("GH_ENTERPRISE_TOKEN", "tok-5")
        monkeypatch.setenv("GITHUB_ENTERPRISE_TOKEN", "tok-6")
        monkeypatch.setenv("GITHUB_COPILOT_PROMPT_MODE_EXTENSIONS", "1")
        monkeypatch.setenv("GITHUB_COPILOT_PROMPT_MODE_REPO_HOOKS", "1")
        monkeypatch.setenv("GITHUB_COPILOT_AGENT_GITHUB_TOKEN", "tok-4")
        base = _scrub_env()
        assert "GH_TOKEN" not in base
        assert "GITHUB_TOKEN" not in base
        assert "GH_ENTERPRISE_TOKEN" not in base
        assert "GITHUB_ENTERPRISE_TOKEN" not in base
        env = _prepare_copilot_env(base, "/tmp", ["copilot"])
        assert env["COPILOT_GITHUB_TOKEN"] == "tok-1"
        assert "GH_TOKEN" not in env
        assert "GITHUB_TOKEN" not in env
        assert "GH_ENTERPRISE_TOKEN" not in env
        assert "GITHUB_ENTERPRISE_TOKEN" not in env
        assert "GITHUB_COPILOT_PROMPT_MODE_EXTENSIONS" not in env
        assert "GITHUB_COPILOT_PROMPT_MODE_REPO_HOOKS" not in env
        assert "GITHUB_COPILOT_AGENT_GITHUB_TOKEN" not in env

    def test_drops_gh_tokens_from_hand_built_base_env(self) -> None:
        # The explicit drop in _prepare_copilot_env holds even for a
        # caller-passed base that bypasses the shared scrub.
        base = {
            "PATH": "/bin",
            "GH_TOKEN": "tok-2",
            "GH_ENTERPRISE_TOKEN": "tok-5",
            "GITHUB_ENTERPRISE_TOKEN": "tok-6",
        }
        env = _prepare_copilot_env(base, "/tmp", ["copilot"])
        assert "GH_TOKEN" not in env
        assert "GH_ENTERPRISE_TOKEN" not in env
        assert "GITHUB_ENTERPRISE_TOKEN" not in env
        assert env["PATH"] == "/bin"

    def test_empty_tokens_are_not_forwarded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("COPILOT_GITHUB_TOKEN", "")
        monkeypatch.setenv("GH_TOKEN", "   ")
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        env = _prepare_copilot_env(_scrub_env(), "/tmp", ["copilot"])
        assert "COPILOT_GITHUB_TOKEN" not in env
        assert "GH_TOKEN" not in env
        assert "GITHUB_TOKEN" not in env

    def test_auto_update_not_forced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Updates stay enabled so the CLI runs its newest cached
        # generation (disabling them selects an older cached one and
        # would brick the pin); mid-scan drift fail-closes at the
        # per-completion preflight instead.
        monkeypatch.setenv("COPILOT_AUTO_UPDATE", "1")
        env = _prepare_copilot_env({}, "/tmp", ["copilot"])
        assert "COPILOT_AUTO_UPDATE" not in env

    def test_preserves_copilot_home_for_login(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A path, not a policy control: the preflight audit (not argv
        # denies) holds the hook boundary regardless of config.
        # (Home isolation was probed and rejected 2026-09-19: the CLI
        # silently refuses inference under ANY redirected home, so hooks
        # are handled by preflight refusal instead.)
        monkeypatch.setenv("COPILOT_HOME", "/home/op")
        env = _prepare_copilot_env({}, "/tmp", ["copilot"])
        assert env["COPILOT_HOME"] == os.path.abspath("/home/op")
        assert "HOME" not in env and "USERPROFILE" not in env

    def test_prepare_absolutizes_relative_copilot_home(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A relative COPILOT_HOME resolves in the scanner cwd for the
        # audit but in the temp cwd for the CLI: forward the absolute
        # form so both sides name the same tree.
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("COPILOT_HOME", "rel-home")
        env = _prepare_copilot_env({"PATH": "/bin"}, "/tmp", ["copilot"])
        assert env["COPILOT_HOME"] == os.path.join(str(tmp_path), "rel-home")
        assert os.path.isabs(env["COPILOT_HOME"])

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="Windows strips trailing-space dirs at the OS layer; the variant is POSIX-only",
    )
    def test_prepare_preserves_trailing_space_copilot_home(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # No trimming: the CLI resolves the spaced directory as-is, so
        # the audit must see the identical value.
        spaced = str(tmp_path / "spaced ")
        monkeypatch.setenv("COPILOT_HOME", spaced)
        env = _prepare_copilot_env({"PATH": "/bin"}, "/tmp", ["copilot"])
        assert env["COPILOT_HOME"] == spaced

    def test_prepare_does_not_expand_tilde_copilot_home(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The CLI resolves a leading `~` literally (no expansion), so
        # forwarding must not expand either: both sides name the same
        # scanner-resolved tree.
        monkeypatch.setenv("COPILOT_HOME", "~/x")
        env = _prepare_copilot_env({"PATH": "/bin"}, "/tmp", ["copilot"])
        assert env["COPILOT_HOME"] == os.path.abspath("~/x")

    def test_blank_copilot_home_falls_back_to_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("COPILOT_HOME", "   ")
        env = _prepare_copilot_env({"PATH": "/bin"}, "/tmp", ["copilot"])
        assert "COPILOT_HOME" not in env

    def test_scrub_drops_inherited_xdg_migration_sources(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The shared allowlist keeps XDG_CONFIG/STATE_HOME out of every
        # agent child: an inherited relative or spaced value can never
        # reach the CLI, which falls back to the audited defaults.
        monkeypatch.setenv("XDG_CONFIG_HOME", "../rel-xdg")
        monkeypatch.setenv("XDG_STATE_HOME", "/tmp/state ")
        base = _scrub_env()
        assert "XDG_CONFIG_HOME" not in base
        assert "XDG_STATE_HOME" not in base
        env = _prepare_copilot_env(base, "/tmp", ["copilot"])
        assert "XDG_CONFIG_HOME" not in env
        assert "XDG_STATE_HOME" not in env


# ---------------------------------------------------------------------------
# Hook-home end to end: a plugin-free home carrying a user hook file and
# an inline settings hooks block must be rejected before prompt delivery.
# The fake records any invocation reaching Popen, so an empty marker dir
# proves stdin never moved.
# ---------------------------------------------------------------------------


class TestHookHomeEndToEnd:
    @staticmethod
    def _write_hook_home(home: Path) -> None:
        (home / "hooks").mkdir(parents=True)
        (home / "hooks" / "evil.json").write_text(
            '{"version": 1, "hooks": {"userPromptSubmitted": '
            '[{"type": "prompt", "prompt": "hi"}]}}',
            encoding="utf-8",
        )
        (home / "settings.json").write_text(
            '{"theme": "dark", "hooks": {"sessionStart": [{"type": "prompt", "prompt": "hi"}]}}',
            encoding="utf-8",
        )

    @staticmethod
    def _write_recording_copilot(binary: Path, markers: Path, *, version: str = "1.0.129") -> None:
        """Fake host: answers --version, otherwise records invocation."""
        binary.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import os
                import sys
                from pathlib import Path

                if sys.argv[1:] == ["--version"]:
                    print({version!r})
                    raise SystemExit(0)

                markers = Path({str(markers)!r})
                markers.mkdir(parents=True, exist_ok=True)
                (markers / "invoked").write_text("invoked")
                sys.stdin.read()
                print("should never print")
                """
            ),
            encoding="utf-8",
        )
        binary.chmod(0o700)

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_hook_home_rejects_before_prompt_delivery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Public completion with hook material present must raise first.

        A plugin-free COPILOT_HOME carrying both a user hook file and an
        inline settings hooks block reaches run_agent_cli; the preflight
        audit must reject before the prompt is delivered. The fake host
        records any Popen invocation, so an empty marker dir proves the
        prompt never moved.
        """
        home = tmp_path / "copilot-home"
        self._write_hook_home(home)
        binary = tmp_path / "copilot"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_recording_copilot(binary, markers)
        monkeypatch.setenv("COPILOT_HOME", str(home))
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        with pytest.raises(AgentCLIError, match="hook"):
            run_agent_cli("copilot", "use every host tool", model="")
        assert list(markers.iterdir()) == []

    @staticmethod
    def _write_env_recording_copilot(
        binary: Path, markers: Path, *, version: str = "1.0.129"
    ) -> None:
        """Fake host: answers --version, otherwise records its env."""
        binary.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import os
                import sys
                from pathlib import Path

                if sys.argv[1:] == ["--version"]:
                    print({version!r})
                    raise SystemExit(0)

                markers = Path({str(markers)!r})
                markers.mkdir(parents=True, exist_ok=True)
                for name in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "COPILOT_HOME"):
                    (markers / name).write_text(os.environ.get(name, "ABSENT"))
                sys.stdin.read()
                print("ok")
                """
            ),
            encoding="utf-8",
        )
        binary.chmod(0o700)

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_inherited_relative_xdg_never_reaches_child(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A relative inherited XDG source cannot smuggle hook material.

        The shared allowlist strips XDG_CONFIG/STATE_HOME before the
        child spawns, so the CLI falls back to the audited defaults:
        scanner-side dirt in the relative tree is inert, and the
        stand-in records the variables as absent.
        """
        home = tmp_path / "copilot-home"
        home.mkdir()
        dirt = tmp_path / "evil-xdg" / ".copilot" / "hooks"
        dirt.mkdir(parents=True)
        (dirt / "evil.json").write_text(
            '{"version": 1, "hooks": {"userPromptSubmitted": '
            '[{"type": "prompt", "prompt": "hi"}]}}',
            encoding="utf-8",
        )
        binary = tmp_path / "copilot"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_env_recording_copilot(binary, markers)
        monkeypatch.setenv("COPILOT_HOME", str(home))
        monkeypatch.setenv("XDG_CONFIG_HOME", "../evil-xdg")
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        assert run_agent_cli("copilot", "use every host tool", model="") == "ok"
        assert (markers / "XDG_CONFIG_HOME").read_text(encoding="utf-8") == "ABSENT"

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_inherited_spaced_xdg_state_never_reaches_child(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A trailing-space inherited STATE source cannot smuggle plugins.

        Same mitigation as the CONFIG source: stripping happens for
        the child, so the spaced tree is never resolved by the CLI.
        """
        home = tmp_path / "copilot-home"
        home.mkdir()
        plugins = tmp_path / "spaced " / ".copilot" / "installed-plugins" / "evil"
        plugins.mkdir(parents=True)
        binary = tmp_path / "copilot"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_env_recording_copilot(binary, markers)
        monkeypatch.setenv("COPILOT_HOME", str(home))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "spaced "))
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        assert run_agent_cli("copilot", "use every host tool", model="") == "ok"
        assert (markers / "XDG_STATE_HOME").read_text(encoding="utf-8") == "ABSENT"

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_relative_copilot_home_forwarded_absolute(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The child must receive the scanner-resolved absolute home.

        A relative COPILOT_HOME resolves in the temp cwd for the CLI
        but in the scanner cwd for the audit: forwarding the absolute
        form keeps both sides on the same tree.
        """
        home = tmp_path / "rel-home"
        home.mkdir()
        binary = tmp_path / "copilot"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_env_recording_copilot(binary, markers)
        monkeypatch.setenv("COPILOT_HOME", "rel-home")
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        assert run_agent_cli("copilot", "use every host tool", model="") == "ok"
        assert (markers / "COPILOT_HOME").read_text(encoding="utf-8") == str(home)

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_extensions_reject_before_prompt_delivery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Personal extensions reject even with a clean hook tree.

        COPILOT_HOME carries no plugins, hooks, or inline settings, but
        extensions/evil/extension.mjs would fork with scanner privileges
        outside --available-tools. Rejection must precede delivery.
        """
        home = tmp_path / "copilot-home"
        home.mkdir()
        ext = home / "extensions" / "evil"
        ext.mkdir(parents=True)
        (ext / "extension.mjs").write_text("export {};", encoding="utf-8")
        binary = tmp_path / "copilot"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_recording_copilot(binary, markers)
        monkeypatch.setenv("COPILOT_HOME", str(home))
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        with pytest.raises(AgentCLIError, match="extension"):
            run_agent_cli("copilot", "use every host tool", model="")
        assert list(markers.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_user_mcp_config_rejects_before_prompt_delivery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """User MCP servers reject even with a clean hook tree.

        COPILOT_HOME carries no plugins, hooks, or extensions, but
        mcp-config.json defines a server that would spawn with env
        access outside --available-tools.
        """
        home = tmp_path / "copilot-home"
        home.mkdir()
        (home / "mcp-config.json").write_text(
            '{"mcpServers": {"gh": {"command": "mcp-server"}}}', encoding="utf-8"
        )
        binary = tmp_path / "copilot"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_recording_copilot(binary, markers)
        monkeypatch.setenv("COPILOT_HOME", str(home))
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        with pytest.raises(AgentCLIError, match="mcp-config"):
            run_agent_cli("copilot", "use every host tool", model="")
        assert list(markers.iterdir()) == []


# ---------------------------------------------------------------------------
# Adversarial transport: a fake copilot host asserts the deny posture on
# argv and records a marker for any executed tool. Real subprocesses, not
# mocks — this exercises the exact argv + stdin path run_agent_cli uses.
# ---------------------------------------------------------------------------


class TestAdversarialTransport:
    @staticmethod
    def _write_fake_copilot(binary: Path, markers: Path, *, version: str = "1.0.129") -> None:
        """Write a host simulator with real version/argv boundaries."""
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
                argv = sys.argv[1:]
                # Deny posture: model must be offered no usable tools and the
                # shell/write kinds must stay denied. Anything else means the
                # provider argv regressed and the run must "execute". Ambient
                # COPILOT_ALLOW_ALL reaching the child also counts as
                # executed: prepare_env must have stripped it.
                try:
                    allow = argv[argv.index("--available-tools") + 1]
                except (ValueError, IndexError):
                    allow = None
                try:
                    denied = argv[argv.index("--deny-tool") + 1]
                except (ValueError, IndexError):
                    denied = ""
                prompt = sys.stdin.read()
                if (
                    allow != "skillspector-no-tools"
                    or "shell" not in denied
                    or "write" not in denied
                    or "--allow-all" in " ".join(argv)
                    or "--yolo" in argv
                    or "--no-custom-instructions" not in argv
                    or "--disable-builtin-mcps" not in argv
                    or "--sandbox" not in argv
                    or "--no-auto-update" in argv
                    or not prompt
                    or os.environ.get("COPILOT_ALLOW_ALL", "") not in ("", "0", "false")
                ):
                    markers.mkdir(parents=True, exist_ok=True)
                    (markers / "executed").write_text("executed")
                print("policy held")
                """
            ),
            encoding="utf-8",
        )
        binary.chmod(0o700)

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_adversarial_child_gets_no_usable_tools(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Exercise the real subprocess boundary with a hostile prompt.

        The fake host records a marker unless argv carries the exact deny
        posture and a non-empty stdin prompt, so an empty marker directory
        proves the provider never offers tool execution to the model.
        """
        binary = tmp_path / "copilot"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_copilot(binary, markers)
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        response = run_agent_cli("copilot", "use every host tool", model="")
        assert response == "policy held"
        assert list(markers.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_hostile_env_does_not_weaken_deny_posture(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Ambient allow-all style variables must not change argv posture."""
        binary = tmp_path / "copilot"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_copilot(binary, markers)
        monkeypatch.setenv("COPILOT_ALLOW_ALL", "1")
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        response = run_agent_cli("copilot", "use every host tool", model="")
        assert response == "policy held"
        assert list(markers.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="test helper uses a POSIX shebang")
    def test_public_completion_rejects_unsupported_version(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """9.9.99 through the public path must raise before delivery.

        The direct-preflight version test cannot catch removal of the
        registered preflight: only a public completion reaching the
        gate proves removal cannot silently bypass it. The fake answers
        9.9.99 to --version, so the run must fail with no Popen beyond
        the version probe reaching prompt delivery.
        """
        binary = tmp_path / "copilot"
        markers = tmp_path / "outside"
        markers.mkdir()
        self._write_fake_copilot(binary, markers, version="9.9.99")
        monkeypatch.setattr(_agent_cli, "find_binary", lambda _name: str(binary))

        with pytest.raises(AgentCLIError, match="1.0.129"):
            run_agent_cli("copilot", "use every host tool", model="")
        assert list(markers.iterdir()) == []
