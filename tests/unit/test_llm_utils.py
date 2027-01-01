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

"""Tests for the LLM credential resolution in llm_utils.

Order: active SkillSpector provider -> OPENAI_API_KEY / OPENAI_BASE_URL.
Provider-specific behavior (which env var resolves to which client) lives
in the active provider — see ``tests/unit/test_providers.py``.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import get_type_hints
from unittest.mock import MagicMock, patch

import pytest
from langchain_anthropic import ChatAnthropic
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, LLMResult
from pydantic import BaseModel

from skillspector import llm_utils
from skillspector.constants import build_model_config
from skillspector.inference_usage import InferenceUsageCollector, sanitize_inference_usage
from skillspector.llm_utils import (
    AgentCLIChatModel,
    StructuredOutputParseError,
    _ainvoke_with_usage,
    _extract_json_object,
    _invoke_with_usage,
    _resolve_llm_credentials,
    bind_structured_output,
    chat_completion,
    chat_model_provider_name,
    fetch_model_token_limits,
    get_chat_model,
    is_llm_available,
    new_inference_usage_collector,
    run_async,
    structured_output_kwargs,
)
from skillspector.providers import (
    NO_LLM_API_KEY_MESSAGE,
    reset_provider,
    resolve_chat_model_credentials,
    resolve_provider_credentials,
    use_provider,
)
from skillspector.providers.nv_build import NvBuildProvider
from skillspector.structured_response import (
    MAX_RESPONSE_CHARS,
    MAX_RESPONSE_DEPTH,
    ResponseIssue,
    completed_response_text,
)

_LLM_ENV_VARS = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "NVIDIA_INFERENCE_KEY",
    "SKILLSPECTOR_REASONING_EFFORT",
    "SKILLSPECTOR_MODEL",
    "SKILLSPECTOR_PROVIDER",
)


@pytest.fixture(autouse=True)
def _clean_llm_env(monkeypatch: pytest.MonkeyPatch):
    """Clear all LLM-related env vars for test isolation."""
    for var in _LLM_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    yield


@pytest.mark.parametrize("kind", ["provider", "controls"])
def test_model_metadata_cleanup_can_reenter_registration(kind: str) -> None:
    """Collect an older model during registration without stranding pytest."""
    script = textwrap.dedent(
        """
        import gc
        import sys
        import weakref

        sys.path.insert(0, sys.argv[2])
        from skillspector import inference_usage, llm_utils

        gc.disable()

        class Model:
            pass

        class CollectingRegistry(dict):
            armed = False

            def __setitem__(self, key, value):
                if self.armed:
                    self.armed = False
                    gc.collect()
                super().__setitem__(key, value)

        registry = CollectingRegistry()
        if sys.argv[1] == "provider":
            llm_utils._CHAT_MODEL_PROVIDERS = registry

            def register(model):
                llm_utils.register_chat_model_provider(model, "test-provider")
        else:
            inference_usage._CHAT_MODEL_CONTROLS = registry

            def register(model):
                inference_usage.register_chat_model_controls(
                    model, {"temperature": 0.25},
                    requested_controls={"temperature": 0.5},
                )

        old = Model()
        old.cycle = old
        old_id, old_ref = id(old), weakref.ref(old)
        register(old)
        del old
        registry.armed = True
        current = Model()
        register(current)
        assert old_ref() is None
        assert old_id not in registry
        if sys.argv[1] == "provider":
            assert llm_utils.chat_model_provider_name(current) == "test-provider"
        else:
            assert inference_usage.chat_model_controls(current) == {"temperature": 0.25}
            assert inference_usage.chat_model_requested_controls(current) == {"temperature": 0.5}
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script, kind, str(Path(llm_utils.__file__).resolve().parents[1])],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr


class TestCredentialResolution:
    """Order: active provider first, then OPENAI_API_KEY / OPENAI_BASE_URL."""

    def test_provider_wins_when_configured(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "nvidia-key")
        monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
        provider_creds = resolve_provider_credentials()
        assert provider_creds is not None  # active provider must answer
        key, base = _resolve_llm_credentials()
        assert key == "nvidia-key"
        assert base == provider_creds[1]

    def test_openai_used_when_provider_unset(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
        key, base = _resolve_llm_credentials()
        assert key == "openai-key"
        assert base is None

    def test_openai_base_url_used_when_set(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
        monkeypatch.setenv("OPENAI_BASE_URL", "http://openai.example/v1")
        _, base = _resolve_llm_credentials()
        assert base == "http://openai.example/v1"

    def test_provider_base_url_not_overridden_by_openai_base_url(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """OPENAI_BASE_URL is the OpenAI tier; it does not affect the provider tier."""
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "nvidia-key")
        monkeypatch.setenv("OPENAI_BASE_URL", "http://openai.example/v1")
        provider_creds = resolve_provider_credentials()
        assert provider_creds is not None
        _, base = _resolve_llm_credentials()
        assert base == provider_creds[1]

    def test_anthropic_provider_wins_with_native_credentials(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "anthropic")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
        key, base = _resolve_llm_credentials()
        assert key == "sk-ant-x"
        assert base is None

    def test_no_credentials_raises_with_helpful_message(self) -> None:
        with pytest.raises(ValueError) as exc_info:
            _resolve_llm_credentials()
        assert str(exc_info.value) == NO_LLM_API_KEY_MESSAGE

    def test_get_chat_model_returns_native_anthropic_client(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "anthropic")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        llm = get_chat_model(model="claude-opus-4-6")
        assert isinstance(llm, ChatAnthropic)
        assert llm.model == "claude-opus-4-6"

    def test_injected_provider_without_credentials_builds_native_chat_model(self) -> None:
        chat_model = object()

        class _InjectedProvider:
            DEFAULT_MODEL = "injected-default"
            SLOT_DEFAULTS = {"meta_analyzer": "injected-default"}

            def get_context_length(self, model: str) -> int | None:
                return 4096 if model == "injected-default" else None

            def get_max_output_tokens(self, model: str) -> int | None:
                return 128 if model == "injected-default" else None

            def resolve_model(self, slot: str = "default") -> str:
                return "injected-default"

            def resolve_credentials(self) -> tuple[str, str | None] | None:
                return None

            def create_chat_model(
                self,
                model: str,
                *,
                max_tokens: int,
                timeout: float | None = 120,
            ) -> object:
                assert model == "injected-default"
                assert max_tokens == 128
                assert timeout == 120
                return chat_model

        token = use_provider(_InjectedProvider())
        try:
            assert is_llm_available() == (True, None)
            assert get_chat_model() is chat_model
        finally:
            reset_provider(token)

    def test_injected_provider_without_native_model_does_not_fall_back_to_openai(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-fallback")

        class _InjectedProvider:
            DEFAULT_MODEL = "injected-default"
            SLOT_DEFAULTS = {}

            def get_context_length(self, model: str) -> int | None:
                return 4096

            def get_max_output_tokens(self, model: str) -> int | None:
                return 128

            def resolve_model(self, slot: str = "default") -> str:
                return "injected-default"

            def resolve_credentials(self) -> tuple[str, str | None] | None:
                return None

            def create_chat_model(
                self,
                model: str,
                *,
                max_tokens: int,
                timeout: float | None = 120,
            ) -> object | None:
                return None

        token = use_provider(_InjectedProvider())
        try:
            assert resolve_chat_model_credentials() is None
            assert is_llm_available() == (False, NO_LLM_API_KEY_MESSAGE)
            with pytest.raises(ValueError) as exc_info:
                get_chat_model()
            assert str(exc_info.value) == NO_LLM_API_KEY_MESSAGE
        finally:
            reset_provider(token)


class TestFetchModelTokenLimits:
    def test_returns_input_and_output_token_pair(self) -> None:
        max_input, max_output = fetch_model_token_limits("claude-opus-4-6")
        assert isinstance(max_input, int)
        assert isinstance(max_output, int)
        assert max_input > 0
        assert max_output > 0


class TestChatCompletion:
    """``chat_completion`` invokes the active chat model and normalizes content."""

    def test_returns_string_content_directly(self, monkeypatch: pytest.MonkeyPatch) -> None:
        class _FakeLLM:
            def invoke(self, prompt: str) -> AIMessage:
                assert prompt == "ping"
                return AIMessage(content="hello world")

        monkeypatch.setattr(
            llm_utils, "get_chat_model", lambda model=None, timeout=None: _FakeLLM()
        )
        assert chat_completion("ping") == "hello world"

    def test_returns_text_from_langchain_content_blocks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _FakeLLM:
            def invoke(self, prompt: str) -> AIMessage:
                return AIMessage(content=[{"type": "text", "text": "chunk"}])

        captured: dict[str, str | None] = {}

        def _fake_get_chat_model(
            model: str | None = None, timeout: float | None = None
        ) -> _FakeLLM:
            captured["model"] = model
            return _FakeLLM()

        monkeypatch.setattr(llm_utils, "get_chat_model", _fake_get_chat_model)
        result = chat_completion("prompt", model="some-model")
        assert result == "chunk"
        assert captured["model"] == "some-model"

    def test_returns_empty_text(self, monkeypatch: pytest.MonkeyPatch) -> None:
        class _FakeLLM:
            def invoke(self, prompt: str) -> AIMessage:
                return AIMessage(content="")

        monkeypatch.setattr(
            llm_utils, "get_chat_model", lambda model=None, timeout=None: _FakeLLM()
        )
        assert chat_completion("prompt") == ""


class TestIsLlmAvailable:
    def test_unbound_gemini_uses_bounded_resolution(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "gemini")
        resolve = MagicMock(return_value=("token", "https://example.invalid"))
        monkeypatch.setattr(
            "skillspector.providers.gemini.provider.GeminiProvider.resolve_credentials", resolve
        )

        assert is_llm_available(timeout=7) == (True, None)
        resolve.assert_called_once_with(timeout=7)

    def test_returns_true_when_credentials_present(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "k")
        ok, msg = is_llm_available()
        assert ok is True
        assert msg is None

    def test_returns_true_via_provider(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "k")
        ok, msg = is_llm_available()
        assert ok is True
        assert msg is None

    def test_returns_false_with_message_when_no_credentials(self) -> None:
        ok, msg = is_llm_available()
        assert ok is False
        assert msg == NO_LLM_API_KEY_MESSAGE

    def test_cli_provider_delegates_is_available(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """When SKILLSPECTOR_PROVIDER=claude_cli, is_llm_available asks the provider."""
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "claude_cli")
        # Mock the provider's is_available directly to simulate binary absence.
        with patch(
            "skillspector.providers.claude_cli.provider.ClaudeCLIProvider.is_available",
            return_value=(False, "binary not found on PATH"),
        ):
            ok, err = is_llm_available()
        assert ok is False
        assert "not found" in (err or "").lower()

    def test_bound_cli_provider_uses_cli_availability(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Bound CLI providers should use is_available, not the HTTP probe path."""

        class _InjectedCLIProvider:
            DEFAULT_MODEL = "cli-default"
            SLOT_DEFAULTS = {"meta_analyzer": "cli-default"}

            def get_context_length(self, model: str) -> int | None:
                return 4096

            def get_max_output_tokens(self, model: str) -> int | None:
                return 128

            def resolve_model(self, slot: str = "default") -> str:
                return "cli-default"

            def resolve_credentials(self) -> tuple[str, str | None] | None:
                return None

            def complete(
                self,
                prompt: str,
                *,
                model: str,
                max_output_tokens: int,
            ) -> str:
                return "ok"

        provider = _InjectedCLIProvider()
        provider.is_available = MagicMock(return_value=(False, "binary not found on PATH"))
        token = use_provider(provider)
        try:
            with patch("skillspector.llm_utils.create_chat_model") as mock_create_chat_model:
                ok, err = is_llm_available()
        finally:
            reset_provider(token)

        assert ok is False
        assert err == "binary not found on PATH"
        provider.is_available.assert_called_once_with()
        mock_create_chat_model.assert_not_called()


class TestChatCompletionCLIDispatch:
    """chat_completion dispatches to provider.complete() for CLI providers."""

    def test_dispatches_to_cli_provider_complete(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "claude_cli")

        fake_complete = MagicMock(return_value="mocked CLI response")
        with patch(
            "skillspector.providers.claude_cli.provider.ClaudeCLIProvider.complete",
            fake_complete,
        ):
            result = chat_completion("test prompt", model="claude-haiku-3-5")

        assert result == "mocked CLI response"
        fake_complete.assert_called_once()
        call_kwargs = fake_complete.call_args[1]
        assert call_kwargs["model"] == "claude-haiku-3-5"

    def test_dispatches_timeout_to_cli_provider_complete(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "claude_cli")

        fake_complete = MagicMock(return_value="mocked CLI response")
        with patch(
            "skillspector.providers.claude_cli.provider.ClaudeCLIProvider.complete",
            fake_complete,
        ):
            result = chat_completion("test prompt", model="claude-haiku-3-5", timeout=17.5)

        assert result == "mocked CLI response"
        assert fake_complete.call_args[1]["timeout"] == 17.5

    def test_does_not_call_complete_for_http_provider(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """For HTTP providers, the native provider chat-model path is used."""
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "anthropic")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")

        fake_instance = MagicMock()
        fake_instance.invoke.return_value = MagicMock(content="http response", text="http response")

        with patch("skillspector.llm_utils.get_chat_model", return_value=fake_instance):
            result = chat_completion("test prompt")

        assert result == "http response"
        # The CLI .complete() should never have been called
        fake_instance.complete.assert_not_called()


class TestGetChatModelCLIAdapter:
    """get_chat_model returns a CLI adapter for CLI providers; the adapter
    mimics the slice of the ChatOpenAI interface the analyzers use."""

    def test_returns_adapter_for_cli_provider(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "claude_cli")
        model = get_chat_model(model="claude-sonnet-4-6")
        assert isinstance(model, AgentCLIChatModel)

    def test_returns_chatopenai_for_http_provider(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "anthropic")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        model = get_chat_model(model="claude-opus-4-6")
        assert not isinstance(model, AgentCLIChatModel)

    def test_adapter_invoke_returns_content(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "claude_cli")
        with patch(
            "skillspector.providers.claude_cli.provider.ClaudeCLIProvider.complete",
            MagicMock(return_value="hello"),
        ) as fake_complete:
            msg = get_chat_model(model="claude-sonnet-4-6").invoke("hi")
        assert msg.content == "hello"
        assert completed_response_text(msg) == "hello"
        assert msg.response_metadata["completion_source"] == "cli_process"
        assert "timeout" not in fake_complete.call_args[1]

    async def test_async_plain_cli_reply_retains_completion(self) -> None:
        provider = MagicMock()
        provider.complete.return_value = "Severity: HIGH"
        adapter = AgentCLIChatModel(provider, "any-model", 1024)

        message = await adapter.ainvoke("requested field")

        assert completed_response_text(message) == "Severity: HIGH"
        assert provider.complete.call_count == 1

    @pytest.mark.parametrize(
        "failure", [RuntimeError("CLI exited nonzero"), TimeoutError("deadline")]
    )
    async def test_failed_cli_invocation_never_creates_a_completed_message(self, failure) -> None:
        provider = MagicMock()
        provider.complete.side_effect = failure
        adapter = AgentCLIChatModel(provider, "any-model", 1024)

        with patch("skillspector.llm_utils._AgentCLIMessage") as message_type:
            with pytest.raises(type(failure)):
                adapter.invoke("requested field")
            with pytest.raises(type(failure)):
                await adapter.ainvoke("requested field")
        message_type.assert_not_called()

    def test_adapter_preserves_the_legacy_cli_provider_signature(self) -> None:
        class _Schema(BaseModel):
            verdict: str

        class _LegacyCLIProvider:
            DEFAULT_MODEL = "legacy-model"
            SLOT_DEFAULTS: dict[str, str] = {}

            def __init__(self) -> None:
                self.responses = iter(["hello", '{"verdict": "safe"}'])
                self.calls: list[tuple[str, str, int]] = []

            def get_context_length(self, model: str) -> int | None:
                return 4096

            def get_max_output_tokens(self, model: str) -> int | None:
                return 1024

            def resolve_model(self, slot: str = "default") -> str:
                return "legacy-model"

            def resolve_credentials(self) -> tuple[str, str | None] | None:
                return None

            def is_available(self) -> tuple[bool, str | None]:
                return True, None

            def complete(
                self,
                prompt: str,
                *,
                model: str,
                max_output_tokens: int,
            ) -> str:
                self.calls.append((prompt, model, max_output_tokens))
                return next(self.responses)

        provider = _LegacyCLIProvider()
        token = use_provider(provider)
        try:
            model = get_chat_model()
            assert isinstance(model, AgentCLIChatModel)
            assert model.invoke("plain").content == "hello"
            structured = model.with_structured_output(_Schema).invoke("structured")
        finally:
            reset_provider(token)

        assert structured == _Schema(verdict="safe")
        assert [call[1:] for call in provider.calls] == [
            ("legacy-model", 1024),
            ("legacy-model", 1024),
        ]

    def test_explicit_timeout_requires_cli_provider_timeout_support(self) -> None:
        class _LegacyCLIProvider:
            def complete(
                self,
                prompt: str,
                *,
                model: str,
                max_output_tokens: int,
            ) -> str:
                return "unreachable"

        model = AgentCLIChatModel(_LegacyCLIProvider(), "legacy-model", 1024, timeout=1.0)

        with pytest.raises(TypeError, match="timeout"):
            model.invoke("bounded")

    def test_structured_output_parses_and_validates(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "claude_cli")

        class _Schema(BaseModel):
            verdict: str
            score: int

        raw = '```json\n{"verdict": "unsafe", "score": 7}\n```'
        with patch(
            "skillspector.providers.claude_cli.provider.ClaudeCLIProvider.complete",
            MagicMock(return_value=raw),
        ) as fake_complete:
            out = (
                get_chat_model(model="claude-sonnet-4-6", timeout=12.0)
                .with_structured_output(_Schema)
                .invoke("x")
            )
        assert isinstance(out, _Schema)
        assert out.verdict == "unsafe"
        assert out.score == 7
        assert fake_complete.call_args[1]["timeout"] == 12.0

    def test_structured_output_fail_closed_on_garbage(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "claude_cli")

        class _Schema(BaseModel):
            verdict: str

        with patch(
            "skillspector.providers.claude_cli.provider.ClaudeCLIProvider.complete",
            MagicMock(return_value="no json here at all"),
        ):
            with pytest.raises(ValueError, match="JSON"):
                get_chat_model(model="claude-sonnet-4-6").with_structured_output(_Schema).invoke(
                    "x"
                )

    @pytest.mark.parametrize("method", [None, "json_schema", "function_calling"])
    @pytest.mark.parametrize(
        "raw",
        [
            "No security issues found.",
            '{"score": 1}',
            '{"verdict": 1}',
            "",
            '{"verdict": ',
            '{"verdict": "safe", "verdict": "unsafe"}',
            '{"verdict": "safe"} {"verdict": "unsafe"}',
            '{"verdict": NaN}',
        ],
    )
    async def test_cli_plaintext_recovery_is_shared_by_sync_async_and_output_methods(
        self, method, raw
    ):
        class _Schema(BaseModel):
            verdict: str

        provider = MagicMock()
        provider.complete.return_value = raw
        adapter = AgentCLIChatModel(provider, "any-model", 1024)
        runnable = adapter.with_structured_output(_Schema, method=method)

        with pytest.raises(StructuredOutputParseError) as sync_error:
            runnable.invoke("assessment")
        with pytest.raises(StructuredOutputParseError) as async_error:
            await runnable.ainvoke("assessment")

        assert sync_error.value.recovery_text == raw.strip()
        assert async_error.value.recovery_text == raw.strip()
        assert provider.complete.call_count == 2

    @pytest.mark.parametrize(
        "raw",
        [
            "x" * (MAX_RESPONSE_CHARS + 1),
            '{"verdict": ' + "[" * MAX_RESPONSE_DEPTH,
        ],
    )
    def test_cli_recovery_keeps_resource_limits_ineligible(self, raw):
        class _Schema(BaseModel):
            verdict: str

        provider = MagicMock()
        provider.complete.return_value = raw
        runnable = AgentCLIChatModel(provider, "any-model", 1024).with_structured_output(_Schema)

        with pytest.raises(StructuredOutputParseError) as error:
            runnable.invoke("assessment")

        assert error.value.recovery_text is None
        assert error.value.issue == ResponseIssue.LIMIT

    @pytest.mark.parametrize("method", [None, "json_schema", "function_calling"])
    def test_set_timeout_reaches_structured_wrapper(self, method: str | None) -> None:
        """A retargeted deadline applies to structured wrappers made earlier."""

        class _Schema(BaseModel):
            verdict: str

        provider = MagicMock()
        provider.complete.return_value = '{"verdict": "ok"}'
        model = AgentCLIChatModel(provider, "claude-sonnet-4-6", 1024, timeout=30.0)
        runnable = model.with_structured_output(_Schema, method=method)

        model.set_timeout(4.5)
        runnable.invoke("prompt")

        assert provider.complete.call_args.kwargs["timeout"] == 4.5

    def test_structured_usage_marks_response_before_sync_parse_failure(self) -> None:
        class _Schema(BaseModel):
            verdict: str

        provider = MagicMock()
        provider.complete.return_value = "not structured JSON"
        runnable = AgentCLIChatModel(provider, "claude-sonnet-4-6", 1024).with_structured_output(
            _Schema
        )
        collector = InferenceUsageCollector(
            node="semantic_quality_policy",
            request_kind="structured_output",
            provider="claude_cli",
            requested_model="claude-sonnet-4-6",
        )

        with pytest.raises(StructuredOutputParseError, match="JSON") as error:
            _invoke_with_usage(runnable, "prompt", collector)

        assert error.value.recovery_text == provider.complete.return_value
        assert provider.complete.call_count == 1
        assert collector.response_received is True
        assert collector.snapshot()[0]["provider"] == "claude_cli"
        assert sanitize_inference_usage(collector.snapshot()) == []

    async def test_concurrent_structured_usage_marks_each_async_response(self) -> None:
        class _Schema(BaseModel):
            verdict: str

        provider = MagicMock()
        provider.complete.return_value = "not structured JSON"
        runnable = AgentCLIChatModel(provider, "claude-sonnet-4-6", 1024).with_structured_output(
            _Schema
        )
        collectors = [
            InferenceUsageCollector(
                node=f"semantic_quality_policy_{index}",
                request_kind="structured_output",
                provider="claude_cli",
                requested_model="claude-sonnet-4-6",
            )
            for index in range(2)
        ]

        results = await asyncio.gather(
            *(
                _ainvoke_with_usage(runnable, f"prompt-{index}", collector)
                for index, collector in enumerate(collectors)
            ),
            return_exceptions=True,
        )

        assert all(isinstance(result, ValueError) for result in results)
        assert all(result.recovery_text == provider.complete.return_value for result in results)
        assert provider.complete.call_count == 2
        assert all(collector.response_received for collector in collectors)
        assert all(collector.snapshot()[0]["provider"] == "claude_cli" for collector in collectors)
        assert all(sanitize_inference_usage(collector.snapshot()) == [] for collector in collectors)

    def test_structured_usage_does_not_mark_pre_response_transport_failure(self) -> None:
        class _Schema(BaseModel):
            verdict: str

        provider = MagicMock()
        provider.complete.side_effect = RuntimeError("CLI process failed")
        runnable = AgentCLIChatModel(provider, "claude-sonnet-4-6", 1024).with_structured_output(
            _Schema
        )
        collector = InferenceUsageCollector(
            node="semantic_quality_policy",
            request_kind="structured_output",
            provider="claude_cli",
            requested_model="claude-sonnet-4-6",
        )

        with pytest.raises(RuntimeError, match="CLI process failed"):
            _invoke_with_usage(runnable, "prompt", collector)

        assert collector.response_received is False


class TestExtractJsonObject:
    def test_plain_json(self) -> None:
        assert _extract_json_object('{"a": 1}') == {"a": 1}

    def test_fenced_json(self) -> None:
        assert _extract_json_object('```json\n{"a": 1}\n```') == {"a": 1}

    def test_prose_wrapped_json(self) -> None:
        assert _extract_json_object('Here you go:\n{"a": 1}\nDone.') == {"a": 1}

    def test_garbage_raises_structured_output_parse_error(self) -> None:
        with pytest.raises(StructuredOutputParseError):
            _extract_json_object("not json")


class TestGetChatModel:
    def test_return_annotation_resolves_at_runtime(self) -> None:
        from langchain_core.language_models.chat_models import BaseChatModel

        assert get_type_hints(get_chat_model)["return"] == BaseChatModel | AgentCLIChatModel

    def test_bedrock_dispatch_remains_telemetry_provider_with_openai_key(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "bedrock")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai")
        fake_model = MagicMock()

        with patch(
            "skillspector.providers.bedrock.provider.BedrockProvider.create_chat_model",
            return_value=fake_model,
        ):
            chat_model = get_chat_model(model="us.anthropic.claude-sonnet-4-6-20250915-v1:0")

        assert chat_model_provider_name(chat_model) == "bedrock"
        collector = new_inference_usage_collector(
            node="meta_analyzer",
            request_kind="structured_output",
            model="us.anthropic.claude-sonnet-4-6-20250915-v1:0",
            chat_model=chat_model,
        )
        message = AIMessage(
            content="ok",
            usage_metadata={"input_tokens": 4, "output_tokens": 1, "total_tokens": 5},
        )
        collector.on_llm_end(
            LLMResult(generations=[[ChatGeneration(message=message)]], llm_output={})
        )

        assert collector.snapshot()[0]["provider"] == "bedrock"

    def test_openai_fallback_uses_openai_default_model(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai-only")

        llm = get_chat_model()

        assert _chat_model_name(llm) == "gpt-6.1-sol"

    def test_graph_model_config_matches_openai_fallback_client(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai-only")

        model = build_model_config()["default"]
        llm = get_chat_model(model=model)

        assert model == "gpt-6.1-sol"
        assert _chat_model_name(llm) == "gpt-6.1-sol"

    def test_explicit_model_still_overrides_openai_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai-only")

        llm = get_chat_model(model="custom/model")

        assert _chat_model_name(llm) == "custom/model"

    def test_provider_credentials_use_provider_default_model(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "nv_build")
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "nvapi-test")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai")

        llm = get_chat_model()

        assert _chat_model_name(llm) == NvBuildProvider.DEFAULT_MODEL


def _chat_model_name(llm: object) -> str:
    return str(getattr(llm, "model_name", None) or getattr(llm, "model", None))


class TestRunAsync:
    """Tests for run_async helper function that handles nested event loops."""

    async def _test_async_function(self, value: int, delay: float = 0) -> int:
        """Simple async function for testing."""
        if delay > 0:
            await asyncio.sleep(delay)
        return value * 2

    async def _test_async_function_raises(self) -> None:
        """Async function that raises an exception for testing."""
        raise ValueError("Test exception")

    def test_run_async_without_running_loop(self) -> None:
        """Test run_async works correctly when there is no running event loop."""
        result = run_async(self._test_async_function(42))
        assert result == 84

    def test_run_async_with_running_loop(self) -> None:
        """Test run_async works correctly even when there is already a running event loop.

        This regression test covers the scenario where SkillSpector is invoked from
        environments like Jupyter Notebooks, FastAPI, or LangGraph Studio that already
        have an active event loop.
        """

        async def _test_in_running_loop() -> int:
            # Call run_async from within an already running event loop
            return run_async(self._test_async_function(100))

        # Use asyncio.run to create a running loop context
        result = asyncio.run(_test_in_running_loop())
        assert result == 200

    def test_run_async_propagates_exceptions(self) -> None:
        """Test exceptions from async functions are properly propagated."""
        with pytest.raises(ValueError, match="Test exception"):
            run_async(self._test_async_function_raises())

    def test_run_async_with_delay(self) -> None:
        """Test run_async correctly handles async functions with await calls."""
        result = run_async(self._test_async_function(5, delay=0.01))
        assert result == 10


class _HintingProvider:
    def structured_output_method(self, model: str) -> str | None:
        return "json_schema" if model.startswith("needs-json-") else None


class _PlainProvider:
    pass


class Verdict(BaseModel):
    summary: str


def _stub_chat_openai(
    monkeypatch: pytest.MonkeyPatch, answers: list[AIMessage]
) -> tuple[object, list[tuple[str, dict]]]:
    """A ``ChatOpenAI`` with ``tool_choice`` disabled whose transport returns *answers* in order."""
    from langchain_core.outputs import ChatResult
    from langchain_openai import ChatOpenAI

    requests: list[tuple[str, dict]] = []

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        requests.append((messages[-1].content, kwargs))
        return ChatResult(generations=[ChatGeneration(message=answers.pop(0))])

    monkeypatch.setattr(ChatOpenAI, "_generate", _generate)
    llm = ChatOpenAI(
        model="spark-x2.5",
        api_key="sk-test",
        base_url="https://maas-token-api.cn-huabei-1.xf-yun.com/v2",
        disabled_params={"tool_choice": None},
    )
    return llm, requests


class _RecordingLLM:
    def __init__(self) -> None:
        self.calls: list[tuple[type, dict]] = []

    def with_structured_output(self, schema: type, **kwargs):
        self.calls.append((schema, kwargs))
        return self


class TestStructuredOutputMethod:
    """``with_structured_output`` binding follows env > provider hint > LangChain default."""

    def test_default_when_provider_has_no_hint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", raising=False)
        assert structured_output_kwargs("any-model", provider=_PlainProvider()) == {}

    def test_provider_hint_selects_json_schema(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", raising=False)
        assert structured_output_kwargs("needs-json-1", provider=_HintingProvider()) == {
            "method": "json_schema"
        }
        assert structured_output_kwargs("other", provider=_HintingProvider()) == {}

    def test_analyzer_preference_applies_only_without_explicit_configuration(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", raising=False)
        assert structured_output_kwargs(
            "other", provider=_PlainProvider(), preferred_method="function_calling"
        ) == {"method": "function_calling"}
        assert structured_output_kwargs(
            "needs-json-1", provider=_HintingProvider(), preferred_method="function_calling"
        ) == {"method": "json_schema"}
        monkeypatch.setenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", "json_schema")
        assert structured_output_kwargs(
            "other", provider=_PlainProvider(), preferred_method="function_calling"
        ) == {"method": "json_schema"}

    @pytest.mark.parametrize("override", [None, "json_schema", "function_calling"])
    @pytest.mark.parametrize("provider", [_PlainProvider(), _HintingProvider()])
    def test_unknown_analyzer_preference_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch, override, provider
    ) -> None:
        monkeypatch.delenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", raising=False)
        if override is not None:
            monkeypatch.setenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", override)
        with pytest.raises(ValueError, match="preferred structured output method"):
            structured_output_kwargs("needs-json-1", provider=provider, preferred_method="xml")

    def test_selected_function_calling_rejects_none_without_changing_prompt(self, monkeypatch):
        from langchain_core.runnables import RunnableLambda

        monkeypatch.setenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", "function_calling")
        prompts = []

        class Model:
            def with_structured_output(self, schema, **kwargs):
                assert kwargs == {"method": "function_calling"}

                def answer(prompt):
                    prompts.append(prompt)
                    return None

                return RunnableLambda(answer)

        chain = bind_structured_output(Model(), dict, "m", provider=_PlainProvider())
        with pytest.raises(StructuredOutputParseError):
            chain.invoke("unchanged prompt")
        assert prompts == ["unchanged prompt"]

    def test_function_calling_preserves_cli_adapter_usage_hooks(self, monkeypatch):
        monkeypatch.setenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", "function_calling")

        class Schema(BaseModel):
            verdict: str

        provider = MagicMock()
        provider.complete.return_value = '{"verdict": "safe"}'
        adapter = AgentCLIChatModel(provider, "m", 1024)
        structured = bind_structured_output(adapter, Schema, "m", provider=_PlainProvider())
        collector = InferenceUsageCollector(
            node="test",
            request_kind="structured_output",
            provider="claude_cli",
            requested_model="m",
        )
        result = structured.invoke_with_usage("test", collector)
        assert result == Schema(verdict="safe")
        assert collector.response_received

    def test_env_override_wins_over_the_hint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", "function_calling")
        assert structured_output_kwargs("needs-json-1", provider=_HintingProvider()) == {
            "method": "function_calling"
        }
        monkeypatch.setenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", " JSON_SCHEMA ")
        assert structured_output_kwargs("other", provider=_PlainProvider()) == {
            "method": "json_schema"
        }

    def test_unknown_env_value_is_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", "xml")
        with pytest.raises(ValueError, match="SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD"):
            structured_output_kwargs("any", provider=_PlainProvider())

    def test_bind_passes_the_method_through(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", raising=False)
        llm = _RecordingLLM()
        bind_structured_output(llm, dict, "needs-json-1", provider=_HintingProvider())
        bind_structured_output(llm, dict, "plain", provider=_HintingProvider())
        assert llm.calls == [(dict, {"method": "json_schema"}), (dict, {})]

    def test_auto_only_tool_choice_asks_for_the_call_and_rejects_prose(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from langchain_core.runnables import RunnableLambda

        from skillspector.llm_utils import StructuredOutputParseError

        monkeypatch.delenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", raising=False)
        seen: list[str] = []
        answers: list[object] = [None, {"summary": "ok"}]

        class Verdict:
            pass

        class _AutoOnlyLLM:
            supports_tool_choice_values = ("auto",)

            def with_structured_output(self, schema: type, **kwargs: object) -> RunnableLambda:
                assert kwargs == {}

                def _model(prompt: str) -> object:
                    seen.append(prompt)
                    return answers.pop(0)

                return RunnableLambda(_model)

        chain = bind_structured_output(_AutoOnlyLLM(), Verdict, "m", provider=_PlainProvider())
        with pytest.raises(StructuredOutputParseError, match="Verdict"):
            chain.invoke("analyse this")  # type: ignore[attr-defined]
        assert chain.invoke("analyse this") == {"summary": "ok"}  # type: ignore[attr-defined]
        assert seen[0].startswith("analyse this\n\n") and "calling the Verdict tool" in seen[0]

    def test_forced_tool_choice_models_are_bound_untouched(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", raising=False)
        llm = _RecordingLLM()
        llm.supports_tool_choice_values = ("auto", "any", "tool")  # type: ignore[attr-defined]
        assert bind_structured_output(llm, dict, "m", provider=_PlainProvider()) is llm

    @pytest.mark.parametrize(
        ("method", "wrapped"),
        [("function_calling", True), ("json_schema", False)],
    )
    def test_auto_only_tool_choice_with_an_explicit_method(
        self, monkeypatch: pytest.MonkeyPatch, method: str, wrapped: bool
    ) -> None:
        """An explicit ``function_calling`` still asks for the call; ``json_schema`` does not bind a tool."""
        from langchain_core.runnables import RunnableLambda

        monkeypatch.setenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", method)
        structured = RunnableLambda(lambda prompt: {"summary": "ok"})

        class _AutoOnlyLLM(_RecordingLLM):
            supports_tool_choice_values = ("auto",)

            def with_structured_output(self, schema: type, **kwargs: object) -> RunnableLambda:
                super().with_structured_output(schema, **kwargs)
                return structured

        llm = _AutoOnlyLLM()
        bound = bind_structured_output(llm, dict, "m", provider=_PlainProvider())
        assert llm.calls == [(dict, {"method": method})]
        assert (bound is not structured) is wrapped

    def test_chat_openai_with_tool_choice_disabled_asks_for_the_call(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from skillspector.providers.openai_compatible import OpenAICompatibleProvider

        monkeypatch.delenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", raising=False)
        monkeypatch.delenv("SKILLSPECTOR_MODEL_REGISTRY", raising=False)
        llm, requests = _stub_chat_openai(
            monkeypatch,
            [
                AIMessage(content="Verdict: looks fine."),
                AIMessage(
                    content="",
                    tool_calls=[{"name": "Verdict", "args": {"summary": "ok"}, "id": "call_1"}],
                ),
            ],
        )
        chain = bind_structured_output(
            llm, Verdict, "spark-x2.5", provider=OpenAICompatibleProvider()
        )
        with pytest.raises(StructuredOutputParseError, match="Verdict"):
            chain.invoke("analyse this")  # type: ignore[attr-defined]
        assert chain.invoke("analyse this") == Verdict(summary="ok")  # type: ignore[attr-defined]
        prompt, request = requests[0]
        assert prompt.startswith("analyse this\n\n") and "calling the Verdict tool" in prompt
        assert "tool_choice" not in request
        assert request["tools"][0]["function"]["name"] == "Verdict"

    @pytest.mark.parametrize("method", [None, "json_schema"])
    def test_chat_openai_with_tool_choice_disabled_keeps_a_non_tool_method(
        self, monkeypatch: pytest.MonkeyPatch, method: str | None
    ) -> None:
        """Without an explicit ``function_calling`` the binder sends ``response_format`` unwrapped."""
        if method:
            monkeypatch.setenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", method)
        else:
            monkeypatch.delenv("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", raising=False)
        llm, requests = _stub_chat_openai(
            monkeypatch,
            [
                AIMessage(
                    content='{"summary": "ok"}',
                    additional_kwargs={"parsed": Verdict(summary="ok")},
                )
            ],
        )
        chain = bind_structured_output(llm, Verdict, "spark-x2.5", provider=_PlainProvider())
        assert chain.invoke("analyse this") == Verdict(summary="ok")  # type: ignore[attr-defined]
        prompt, request = requests[0]
        assert prompt == "analyse this"
        assert request["response_format"]["type"] == "json_schema"
        assert request["response_format"]["json_schema"]["strict"] is True
        assert "tools" not in request

    def test_cli_adapter_accepts_the_method_keyword(self) -> None:
        from skillspector.llm_utils import AgentCLIChatModel

        adapter = AgentCLIChatModel.__new__(AgentCLIChatModel)
        adapter._provider = object()
        adapter._model = "m"
        adapter._max_output_tokens = 10
        adapter._timeout = None
        assert adapter.with_structured_output(dict, method="json_schema") is not None
