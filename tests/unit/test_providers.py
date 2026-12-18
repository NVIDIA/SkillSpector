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

"""Tests for the NVIDIA provider chain (credentials + bundled YAML metadata).

Catalog-side metadata behavior (``NvInferenceProvider`` against the
NVIDIA catalog API) is covered by the layered tests in
``test_model_info.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml
from langchain_anthropic import ChatAnthropic
from langchain_openai import ChatOpenAI
from pydantic import SecretStr

import skillspector.providers as providers_module
import skillspector.providers._agent_cli as agent_cli_module
import skillspector.providers._agent_cli_base as agent_cli_base_module
import skillspector.providers.anthropic.provider as anthropic_provider_module
from skillspector.inference_usage import chat_model_controls, chat_model_requested_controls
from skillspector.llm_utils import get_chat_model
from skillspector.providers import (
    NO_LLM_API_KEY_MESSAGE,
    chat_models,
    create_chat_model,
    get_active_provider,
    get_metadata_provider,
    has_cli_capability,
    has_provider_binding,
    registry,
    reset_provider,
    resolve_chat_model_credentials,
    resolve_provider_credentials,
    use_provider,
)
from skillspector.providers.anthropic import ANTHROPIC_BASE_URL, AnthropicProvider
from skillspector.providers.antigravity_cli import AntigravityCLIProvider
from skillspector.providers.chat_models import create_openai_compatible_chat_model
from skillspector.providers.claude_cli import ClaudeCLIProvider
from skillspector.providers.codex_cli import CodexCLIProvider
from skillspector.providers.gemini_cli import GeminiCLIProvider
from skillspector.providers.nv_build import BUILD_BASE_URL, NvBuildProvider
from skillspector.providers.openai import OpenAIProvider

try:
    from skillspector.providers.nv_inference import (
        INFERENCE_BASE_URL,
        NvInferenceProvider,
    )

    _NV_INFERENCE_AVAILABLE = True
except ImportError:
    _NV_INFERENCE_AVAILABLE = False

nv_inference_required = pytest.mark.skipif(
    not _NV_INFERENCE_AVAILABLE,
    reason="optional NVIDIA Inference Hub provider not present (public-OSS build)",
)


class FakeProvider:
    DEFAULT_MODEL = "fake-default"
    SLOT_DEFAULTS = {"meta_analyzer": "fake-meta"}

    def __init__(
        self,
        name: str,
        *,
        credentials: tuple[str, str | None] | None = None,
        chat_model: object | None = None,
    ) -> None:
        self.name = name
        self._credentials = credentials
        self.chat_model = chat_model if chat_model is not None else object()

    def get_context_length(self, model: str) -> int | None:
        return 111 if model == self.name else None

    def get_max_output_tokens(self, model: str) -> int | None:
        return 222 if model == self.name else None

    def resolve_model(self, slot: str = "default") -> str:
        return f"{self.name}:{slot}"

    def resolve_credentials(self) -> tuple[str, str | None] | None:
        return self._credentials

    def create_chat_model(
        self,
        model: str,
        *,
        max_tokens: int,
        timeout: float | None = 120,
    ) -> object:
        self.last_chat_model_request = (model, max_tokens, timeout)
        return self.chat_model


@pytest.mark.parametrize(
    ("name", "credentials"),
    [
        ("openai", {"OPENAI_API_KEY": "test"}),
        ("nv_build", {"NVIDIA_INFERENCE_KEY": "test"}),
        ("ollama", {}),
        (
            "openai_compatible",
            {
                "SKILLSPECTOR_COMPAT_API_KEY": "test",
                "SKILLSPECTOR_COMPAT_BASE_URL": "https://example.invalid/v1",
            },
        ),
        (
            "azure_openai",
            {"AZURE_OPENAI_API_KEY": "test", "AZURE_OPENAI_ENDPOINT": "https://example.invalid"},
        ),
    ],
)
def test_prepare_transport_imports_without_creating_a_client(
    monkeypatch: pytest.MonkeyPatch, name: str, credentials: dict[str, str]
) -> None:
    monkeypatch.setenv("SKILLSPECTOR_PROVIDER", name)
    for key, value in credentials.items():
        monkeypatch.setenv(key, value)
    imports: list[str] = []
    monkeypatch.setattr(chat_models, "import_module", imports.append)

    def unexpected_client(*args, **kwargs):
        pytest.fail("Import preparation must not construct an unused client")

    monkeypatch.setattr(chat_models, "ChatOpenAI", unexpected_client)
    monkeypatch.setattr(chat_models, "AzureChatOpenAI", unexpected_client)
    providers_module.prepare_chat_model_imports()

    assert imports == ["httpcore", "openai.resources.chat.completions.completions"]


@pytest.mark.parametrize("name", ["openai", "nv_build", "openai_compatible", "azure_openai"])
def test_prepare_transport_imports_skips_unconfigured_bound_provider(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv("SKILLSPECTOR_PROVIDER", name)
    for key in (
        "SKILLSPECTOR_COMPAT_API_KEY",
        "SKILLSPECTOR_COMPAT_BASE_URL",
        "AZURE_OPENAI_API_KEY",
        "AZURE_OPENAI_ENDPOINT",
    ):
        monkeypatch.delenv(key, raising=False)
    imports: list[str] = []
    monkeypatch.setattr(chat_models, "import_module", imports.append)

    token = use_provider(get_active_provider())
    try:
        providers_module.prepare_chat_model_imports()
    finally:
        reset_provider(token)

    assert imports == []


def test_prepare_transport_imports_uses_actual_unbound_openai_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = NvBuildProvider()
    monkeypatch.setattr(providers_module, "_select_active_provider", lambda: provider)
    monkeypatch.setenv("OPENAI_API_KEY", "test-fallback")
    imports: list[str] = []
    monkeypatch.setattr(chat_models, "import_module", imports.append)
    monkeypatch.setattr(
        provider, "prepare_chat_model_imports", lambda: pytest.fail("Wrong transport")
    )

    providers_module.prepare_chat_model_imports()

    assert imports == ["httpcore", "openai.resources.chat.completions.completions"]


def test_prepare_transport_imports_does_not_fall_back_for_explicit_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-fallback")
    imports: list[str] = []
    monkeypatch.setattr(chat_models, "import_module", imports.append)

    token = use_provider(NvBuildProvider())
    try:
        providers_module.prepare_chat_model_imports()
    finally:
        reset_provider(token)

    assert imports == []


@pytest.mark.parametrize("name", ["claude_cli", "bedrock", "gemini", "anthropic_proxy", "custom"])
def test_prepare_transport_imports_does_not_probe_providers_without_the_hook(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv("SKILLSPECTOR_PROVIDER", name)
    provider = get_active_provider() if name != "custom" else FakeProvider(name)
    token = use_provider(provider)
    try:
        monkeypatch.setattr(
            provider, "resolve_credentials", lambda: pytest.fail("Unexpected credential probe")
        )
        if has_cli_capability(provider):
            monkeypatch.setattr(
                provider, "is_available", lambda: pytest.fail("Unexpected CLI probe")
            )
        providers_module.prepare_chat_model_imports()
    finally:
        reset_provider(token)


def test_prepare_transport_import_failure_does_not_construct_a_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "test")

    def failed_import(name: str):
        raise ImportError(name)

    monkeypatch.setattr(chat_models, "import_module", failed_import)
    with pytest.raises(ImportError, match="httpcore"):
        providers_module.prepare_chat_model_imports()


@pytest.fixture(autouse=True)
def _clean_provider_env(monkeypatch: pytest.MonkeyPatch):
    """Isolate provider-related env vars and the YAML cache for each test."""
    monkeypatch.delenv("NVIDIA_INFERENCE_KEY", raising=False)
    monkeypatch.delenv("NVIDIA_INFERENCE_METADATA_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_PROJECT_ID", raising=False)
    monkeypatch.delenv("SKILLSPECTOR_REASONING_EFFORT", raising=False)
    monkeypatch.delenv("SKILLSPECTOR_TEMPERATURE", raising=False)
    monkeypatch.delenv("SKILLSPECTOR_SEED", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_SCHEME", raising=False)
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    monkeypatch.delenv("SKILLSPECTOR_MODEL", raising=False)
    monkeypatch.delenv("SKILLSPECTOR_MODEL_REGISTRY", raising=False)
    monkeypatch.delenv("SKILLSPECTOR_PROVIDER", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_LOCATION", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    providers_module._INJECTED_PROVIDER.set(None)
    registry._load.cache_clear()
    yield
    providers_module._INJECTED_PROVIDER.set(None)
    registry._load.cache_clear()


class TestNvBuildProvider:
    """build.nvidia.com provider — credentials + bundled YAML metadata."""

    @pytest.mark.parametrize(
        ("model", "context_length"),
        [
            ("z-ai/glm-5.3-flash", 128_000),
            ("z-ai/glm-5.2", 202_749),
            ("moonshotai/kimi-k2.6", 256_000),
        ],
    )
    def test_nv_build_reported_model_metadata(self, model: str, context_length: int) -> None:
        provider = NvBuildProvider()
        assert provider.get_context_length(model) == context_length

    def test_glm_declares_both_limits(self) -> None:
        """max_output_tokens is optional, and its absence is not neutral.

        Without it the output budget is derived as a percentage of the context
        window, which is what produced a 250_000-token request against an
        endpoint accepting 202_749 combined.
        """
        provider = NvBuildProvider()
        assert provider.get_context_length("z-ai/glm-5.2") == 202_749
        assert provider.get_max_output_tokens("z-ai/glm-5.2") == 32_768

    def test_default_model_keeps_conservative_token_budgets(self) -> None:
        provider = NvBuildProvider()
        assert provider.DEFAULT_MODEL == "z-ai/glm-5.3-flash"
        assert provider.get_context_length(provider.DEFAULT_MODEL) == 128_000
        assert provider.get_max_output_tokens(provider.DEFAULT_MODEL) == 32_000

    @pytest.mark.parametrize(
        ("model", "configured_effort", "expected_effort"),
        [
            ("z-ai/glm-5.3-flash", None, "high"),
            ("z-ai/glm-5.3-flash", "   ", "high"),
            ("z-ai/glm-5.3-flash", " low ", "low"),
            ("z-ai/glm-5.3-flash", "high", "high"),
            ("z-ai/glm-5.3-flash", "max", "max"),
            ("z-ai/glm-5.2", None, None),
            ("z-ai/glm-5.3", None, None),
            ("another/model", None, None),
        ],
    )
    def test_reasoning_default_is_model_specific_and_preserves_user_override(
        self,
        monkeypatch: pytest.MonkeyPatch,
        model: str,
        configured_effort: str | None,
        expected_effort: str | None,
    ) -> None:
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "nvapi-test")
        if configured_effort is not None:
            monkeypatch.setenv("SKILLSPECTOR_REASONING_EFFORT", configured_effort)
        llm = NvBuildProvider().create_chat_model(model, max_tokens=123)
        assert isinstance(llm, ChatOpenAI)
        assert llm._get_request_payload("hello").get("reasoning_effort") == expected_effort
        assert chat_model_controls(llm)["reasoning_effort"] == expected_effort
        assert chat_model_requested_controls(llm)["reasoning_effort"] == (
            configured_effort.strip() or None if configured_effort else None
        )

    def test_glm_reasoning_default_does_not_apply_to_other_providers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
        llm = OpenAIProvider().create_chat_model("z-ai/glm-5.3-flash", max_tokens=123)
        assert isinstance(llm, ChatOpenAI)
        assert "reasoning_effort" not in llm._get_request_payload("hello")

    @pytest.mark.parametrize("model", ["glm-5.2", "z-ai/glm-5.2 "])
    def test_nv_build_model_near_match_stays_unresolved(self, model: str) -> None:
        provider = NvBuildProvider()
        assert provider.get_context_length(model) is None
        assert provider.get_max_output_tokens(model) is None

    def test_returns_none_without_env_var(self) -> None:
        assert NvBuildProvider().resolve_credentials() is None

    def test_resolves_to_build_endpoint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "nvapi-x")
        creds = NvBuildProvider().resolve_credentials()
        assert creds == ("nvapi-x", BUILD_BASE_URL)

    def test_creates_openai_compatible_chat_model(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "nvapi-x")
        llm = NvBuildProvider().create_chat_model(
            "deepseek-ai/deepseek-v4-flash",
            max_tokens=123,
        )
        assert isinstance(llm, ChatOpenAI)
        assert llm.model_name == "deepseek-ai/deepseek-v4-flash"
        assert llm.max_tokens == 123
        assert str(llm.openai_api_base).rstrip("/") == BUILD_BASE_URL.rstrip("/")

    def test_metadata_drops_end_of_life_model(self) -> None:
        """deepseek-v4-flash reached end of life and returns 410 Gone.

        Keeping it is worse than omitting it: an entry with a 1_000_000 window
        makes model_info budget 250_000 output tokens, rejected on every call.
        Absent, the conservative default applies instead.
        """
        provider = NvBuildProvider()
        assert provider.get_context_length("deepseek-ai/deepseek-v4-flash") is None

    def test_default_model_is_in_the_bundled_registry(self) -> None:
        """The invariant test_constants asserts, checked at the source too."""
        provider = NvBuildProvider()
        assert provider.get_context_length(NvBuildProvider.DEFAULT_MODEL) is not None

    def test_metadata_unknown_model_returns_none(self) -> None:
        provider = NvBuildProvider()
        assert provider.get_context_length("unknown/model-xyz") is None
        assert provider.get_max_output_tokens("unknown/model-xyz") is None

    def test_resolve_model_default_when_no_env(self) -> None:
        assert NvBuildProvider().resolve_model() == NvBuildProvider.DEFAULT_MODEL

    def test_resolve_model_env_overrides_default(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_MODEL", "user/override")
        assert NvBuildProvider().resolve_model() == "user/override"
        # Env override applies to every slot.
        assert NvBuildProvider().resolve_model("meta_analyzer") == "user/override"

    def test_resolve_model_meta_analyzer_falls_back_to_default(self) -> None:
        # The former override named deepseek-v4-pro, absent from the catalogue.
        assert NvBuildProvider().resolve_model("meta_analyzer") == NvBuildProvider.DEFAULT_MODEL

    def test_resolve_model_unknown_slot_falls_to_default(self) -> None:
        # Slots without an explicit override inherit DEFAULT_MODEL.
        assert (
            NvBuildProvider().resolve_model("mcp_least_privilege") == NvBuildProvider.DEFAULT_MODEL
        )


@nv_inference_required
class TestNvInferenceProvider:
    """Internal Inference Hub provider — credentials + bundled YAML metadata."""

    def test_returns_none_without_env_var(self) -> None:
        provider = NvInferenceProvider()
        assert provider.resolve_credentials() is None

    def test_resolves_to_inference_endpoint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "internal-key")
        creds = NvInferenceProvider().resolve_credentials()
        assert creds == ("internal-key", INFERENCE_BASE_URL)

    def test_creates_openai_compatible_chat_model(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "internal-key")
        llm = NvInferenceProvider().create_chat_model(
            "azure/anthropic/claude-sonnet-4-6",
            max_tokens=123,
        )
        assert isinstance(llm, ChatOpenAI)
        assert llm.model_name == "azure/anthropic/claude-sonnet-4-6"
        assert llm.max_tokens == 123
        assert str(llm.openai_api_base).rstrip("/") == INFERENCE_BASE_URL.rstrip("/")

    def test_metadata_key_not_required_for_credentials(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The metadata env var is independent of the credentials env var."""
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "internal-key")
        creds = NvInferenceProvider().resolve_credentials()
        assert creds is not None

    def test_yaml_fallback_when_catalog_not_configured(self) -> None:
        """With NVIDIA_INFERENCE_METADATA_KEY unset, we fall back to bundled YAML."""
        provider = NvInferenceProvider()
        assert provider.get_context_length("azure/anthropic/claude-sonnet-4-6") == 1_000_000
        assert provider.get_max_output_tokens("azure/anthropic/claude-sonnet-4-6") == 128_000

    def test_metadata_unknown_model_returns_none(self) -> None:
        provider = NvInferenceProvider()
        assert provider.get_context_length("unknown/model-xyz") is None
        assert provider.get_max_output_tokens("unknown/model-xyz") is None

    def test_resolve_model_default(self) -> None:
        assert NvInferenceProvider().resolve_model() == NvInferenceProvider.DEFAULT_MODEL

    def test_resolve_model_meta_analyzer_uses_slot_override(self) -> None:
        # meta_analyzer is the only configured downgrade slot.
        assert (
            NvInferenceProvider().resolve_model("meta_analyzer")
            == NvInferenceProvider.SLOT_DEFAULTS["meta_analyzer"]
        )

    def test_resolve_model_env_overrides_slot_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_MODEL", "user/override")
        # Env wins over the meta_analyzer slot default.
        assert NvInferenceProvider().resolve_model("meta_analyzer") == "user/override"


class TestOpenAIProvider:
    """Stock OpenAI provider — credentials + bundled YAML metadata."""

    def test_returns_none_without_env_var(self) -> None:
        assert OpenAIProvider().resolve_credentials() is None

    def test_resolves_to_openai_with_default_base_url(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        creds = OpenAIProvider().resolve_credentials()
        assert creds == ("sk-x", None)  # None → ChatOpenAI uses api.openai.com

    def test_honors_openai_base_url_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        monkeypatch.setenv("OPENAI_BASE_URL", "http://localhost:11434/v1")
        creds = OpenAIProvider().resolve_credentials()
        assert creds == ("sk-x", "http://localhost:11434/v1")

    def test_creates_chat_openai(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        llm = OpenAIProvider().create_chat_model("gpt-5.4", max_tokens=123)
        assert isinstance(llm, ChatOpenAI)
        assert llm.model_name == "gpt-5.4"
        assert llm.max_tokens == 123

    def test_openai_project_id_sets_default_header(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        monkeypatch.setenv("OPENAI_PROJECT_ID", "proj_123")
        llm = OpenAIProvider().create_chat_model("gpt-5.4", max_tokens=123)
        assert isinstance(llm, ChatOpenAI)
        assert llm.default_headers == {"OpenAI-Project": "proj_123"}

    def test_default_model(self) -> None:
        provider = OpenAIProvider()
        assert provider.resolve_model() == "gpt-6.1-sol"
        assert provider.resolve_model("meta_analyzer") == "gpt-6.1-sol"
        assert provider.get_context_length(provider.DEFAULT_MODEL) == 1_050_000
        assert provider.get_max_output_tokens(provider.DEFAULT_MODEL) == 128_000

    def test_metadata_known_model(self) -> None:
        provider = OpenAIProvider()
        assert provider.get_context_length("gpt-5.4") == 1_050_000
        assert provider.get_max_output_tokens("gpt-5.4") == 128_000
        assert provider.get_context_length("gemini-3.5-flash") == 1_048_576
        assert provider.get_max_output_tokens("gemini-3.5-flash") == 65_536

    def test_metadata_gpt5_generation(self) -> None:
        provider = OpenAIProvider()
        for model in (
            "gpt-5",
            "gpt-5-mini",
            "gpt-5-nano",
            "gpt-5.1",
            "gpt-5.1-codex",
            "gpt-5.1-codex-max",
            "gpt-5.2",
        ):
            assert provider.get_context_length(model) == 400_000
            assert provider.get_max_output_tokens(model) == 128_000

    def test_metadata_flagship_generation(self) -> None:
        provider = OpenAIProvider()
        for model in (
            "gpt-5.5",
            "gpt-5.6-luna",
            "gpt-5.6-terra",
            "gpt-5.6-sol",
            "gpt-5.6",
            "gpt-6-astra",
            "gpt-6-sol",
            "gpt-6-luna",
            "gpt-6.1-sol",
        ):
            assert provider.get_context_length(model) == 1_050_000
            assert provider.get_max_output_tokens(model) == 128_000

    def test_each_model_is_mapped_once(self) -> None:
        """Every bundled registry maps each model ID exactly once.

        ``yaml.safe_load`` collapses a repeated key to its last mapping,
        so value-only lookup assertions stay green while the resolved
        budget becomes loader-dependent. Reading keys via ``yaml.compose``
        catches the duplication that lookup loops cannot.
        """
        root = Path(__file__).resolve().parents[2]
        registries = [
            root / "model_registry.yaml",
            *root.glob("src/skillspector/providers/*/model_registry.yaml"),
        ]
        assert registries, "expected at least one bundled model registry"
        for registry_path in registries:
            doc = yaml.compose(registry_path.read_text(encoding="utf-8"))
            models = next(v for k, v in doc.value if k.value == "models")
            keys = [k.value for k, v in models.value]
            assert len(keys) == len(set(keys)), (
                f"{registry_path.name} maps {[k for k in keys if keys.count(k) > 1]} twice"
            )


REPO_ROOT = Path(__file__).resolve().parents[2]
ROOT_MODEL_REGISTRY = REPO_ROOT / "model_registry.yaml"
MODEL_REGISTRIES = sorted(
    [ROOT_MODEL_REGISTRY]
    + list((REPO_ROOT / "src" / "skillspector" / "providers").glob("*/model_registry.yaml"))
)


def _model_keys_as_written(registry_path: Path) -> list[str]:
    """Return the ``models`` keys in document order, duplicates included.

    ``yaml.safe_load`` keeps only the last of a repeated key, so asserting on
    resolved budgets cannot see a model that was mapped twice. Composing the
    node tree preserves every key exactly as the file spells it.
    """
    document = yaml.compose(registry_path.read_text(encoding="utf-8"))
    for key_node, value_node in document.value:
        if key_node.value == "models":
            return [key.value for key, _ in value_node.value]
    raise AssertionError(f"{registry_path} has no top-level 'models' mapping")


class TestModelRegistryFiles:
    """Integrity of the shipped YAML registries themselves."""

    def test_registries_are_discovered(self) -> None:
        # Guards the glob: an empty list would make the checks below vacuous.
        assert ROOT_MODEL_REGISTRY in MODEL_REGISTRIES
        assert len(MODEL_REGISTRIES) > 1

    @pytest.mark.parametrize(
        "registry_path",
        MODEL_REGISTRIES,
        ids=lambda path: path.relative_to(REPO_ROOT).as_posix(),
    )
    def test_each_model_is_mapped_once(self, registry_path: Path) -> None:
        # Loaders disagree on duplicate keys — most keep the last mapping,
        # strict ones reject the document — so mapping one model twice makes
        # the resolved budget loader-dependent and lets the copies drift apart
        # while value-only assertions stay green.
        keys = _model_keys_as_written(registry_path)
        duplicates = sorted({key for key in keys if keys.count(key) > 1})
        assert not duplicates, f"{registry_path} maps these models more than once: {duplicates}"

    def test_root_registry_replaces_bundled_yaml(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The repo-root file is the documented SKILLSPECTOR_MODEL_REGISTRY sample."""
        monkeypatch.setenv("SKILLSPECTOR_MODEL_REGISTRY", str(ROOT_MODEL_REGISTRY))
        provider = OpenAIProvider()

        # Gateway-prefixed ids that only the root registry carries.
        assert provider.get_context_length("openai/openai/gpt-5.3-chat") == 128_000
        assert provider.get_max_output_tokens("openai/openai/gpt-5.3-chat") == 16_384
        assert provider.get_context_length("azure/anthropic/claude-sonnet-4-6") == 1_000_000

        # Budgets the root registry must keep in step with the bundled YAML,
        # since an override replaces that file instead of merging with it.
        assert provider.get_context_length("gpt-5.6-sol") == 1_050_000
        assert provider.get_max_output_tokens("gpt-5.6-sol") == 128_000

        # Same replacement rule from the other side: a bundled-only model has
        # no budget at all while the override is in force.
        assert provider.get_context_length("gpt-6-astra") is None


class TestAnthropicProvider:
    """Anthropic provider — Claude credentials + bundled YAML metadata."""

    @pytest.mark.parametrize(
        "model", ["claude-opus-5-5", "claude-sonnet-5-5", "claude-fable-5-1", "claude-mythos-5-1"]
    )
    def test_structured_output_method_is_json_schema_for_registry_models(self, model: str) -> None:
        assert AnthropicProvider().structured_output_method(model) == "json_schema"

    @pytest.mark.parametrize("model", ["claude-fable-5-1-20260901", "claude-mythos-5-1-preview"])
    def test_structured_output_method_accepts_a_version_suffix(self, model: str) -> None:
        assert AnthropicProvider().structured_output_method(model) == "json_schema"

    @pytest.mark.parametrize(
        "model",
        [
            "claude-opus-4-6",
            "claude-sonnet-4-6",
            "claude-opus-5",
            "claude-fable-5",
            "claude-fable-6",
            "claude-mythos-5",
            "gpt-5.4",
        ],
    )
    def test_structured_output_method_is_default_elsewhere(self, model: str) -> None:
        assert AnthropicProvider().structured_output_method(model) is None

    @pytest.mark.parametrize(
        "model",
        [
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "claude-opus-5",
            "claude-sonnet-5",
            "claude-fable-5-1",
            "claude-opus-4-8",
        ],
    )
    def test_current_generation_models_carry_token_limits(self, model: str) -> None:
        provider = AnthropicProvider()
        assert provider.get_context_length(model) == 1_000_000
        assert provider.get_max_output_tokens(model) == 128_000

    def test_returns_none_without_env_var(self) -> None:
        assert AnthropicProvider().resolve_credentials() is None

    def test_resolves_anthropic_api_key_without_openai_endpoint(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        creds = AnthropicProvider().resolve_credentials()
        assert creds == ("sk-ant-x", None)  # None → ChatAnthropic uses api.anthropic.com

    def test_honors_anthropic_base_url_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://localhost:8787")
        creds = AnthropicProvider().resolve_credentials()
        assert creds == ("sk-ant-x", "http://localhost:8787")

    def test_creates_native_chat_anthropic(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        llm = AnthropicProvider().create_chat_model("claude-opus-4-6", max_tokens=123)
        assert isinstance(llm, ChatAnthropic)
        assert llm.model == "claude-opus-4-6"
        assert llm.max_tokens == 123
        # No override → ChatAnthropic points at the default Anthropic endpoint.
        assert str(llm.anthropic_api_url).rstrip("/") == ANTHROPIC_BASE_URL.rstrip("/")

    def test_create_chat_model_honors_base_url_override(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://localhost:8787")
        llm = AnthropicProvider().create_chat_model("claude-opus-4-6", max_tokens=123)
        assert isinstance(llm, ChatAnthropic)
        assert str(llm.anthropic_api_url).rstrip("/") == "http://localhost:8787"

    def test_bearer_auth_scheme_sends_authorization_header(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ANTHROPIC_API_KEY", "gateway-token")
        monkeypatch.setenv("ANTHROPIC_AUTH_SCHEME", "bearer")
        llm = AnthropicProvider().create_chat_model("claude-opus-4-6", max_tokens=123)
        assert isinstance(llm, ChatAnthropic)
        for client in (llm._client, llm._async_client):
            assert client.default_headers["Authorization"] == "Bearer gateway-token"
            assert "X-Api-Key" not in client.default_headers

    @pytest.mark.parametrize("effort", ["provider-specific-value"])
    def test_reasoning_effort_passthrough(
        self, monkeypatch: pytest.MonkeyPatch, effort: str
    ) -> None:
        captured: dict[str, object] = {}

        def fake_chat_anthropic(**kwargs: object) -> dict[str, object]:
            captured.update(kwargs)
            return kwargs

        monkeypatch.setattr(anthropic_provider_module, "ChatAnthropic", fake_chat_anthropic)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        monkeypatch.setenv("SKILLSPECTOR_REASONING_EFFORT", f"  {effort}  ")

        AnthropicProvider().create_chat_model("claude-opus-4-6", max_tokens=123)

        assert captured["effort"] == effort

    @pytest.mark.parametrize("value", [None, "   ", "\t\n"])
    def test_reasoning_effort_blank_or_unset_omits_effort(
        self, monkeypatch: pytest.MonkeyPatch, value: str | None
    ) -> None:
        captured: dict[str, object] = {}

        def fake_chat_anthropic(**kwargs: object) -> dict[str, object]:
            captured.update(kwargs)
            return kwargs

        monkeypatch.setattr(anthropic_provider_module, "ChatAnthropic", fake_chat_anthropic)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        if value is None:
            monkeypatch.delenv("SKILLSPECTOR_REASONING_EFFORT", raising=False)
        else:
            monkeypatch.setenv("SKILLSPECTOR_REASONING_EFFORT", value)

        AnthropicProvider().create_chat_model("claude-opus-4-6", max_tokens=123)

        assert "effort" not in captured

    def test_temperature_is_forwarded_without_openai_seed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: dict[str, object] = {}

        def fake_chat_anthropic(**kwargs: object) -> dict[str, object]:
            captured.update(kwargs)
            return kwargs

        monkeypatch.setattr(anthropic_provider_module, "ChatAnthropic", fake_chat_anthropic)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        monkeypatch.setenv("SKILLSPECTOR_TEMPERATURE", "0")
        monkeypatch.setenv("SKILLSPECTOR_SEED", "42")

        AnthropicProvider().create_chat_model("claude-opus-4-6", max_tokens=123)

        assert captured["temperature"] == 0.0
        assert "seed" not in captured

    def test_create_chat_model_returns_none_without_key(self) -> None:
        # No ANTHROPIC_API_KEY → no client, signalling the caller to fall back.
        assert AnthropicProvider().create_chat_model("claude-opus-4-6", max_tokens=123) is None

    def test_default_model_and_meta_downgrade(self) -> None:
        assert AnthropicProvider().resolve_model() == "claude-opus-5-5"
        assert AnthropicProvider().resolve_model("meta_analyzer") == "claude-sonnet-5-5"

    def test_metadata_known_models(self) -> None:
        provider = AnthropicProvider()
        assert provider.get_context_length("claude-opus-4-6") == 1_000_000
        assert provider.get_max_output_tokens("claude-opus-4-6") == 128_000
        assert provider.get_context_length("claude-sonnet-4-6") == 1_000_000


class TestOpenAICompatibleConstructor:
    """The shared OpenAI-compatible chat-model constructor."""

    def test_returns_none_when_credentials_missing(self) -> None:
        assert (
            create_openai_compatible_chat_model(
                model="gpt-5.4",
                credentials=None,
                max_tokens=123,
            )
            is None
        )

    def test_builds_chat_openai_from_credentials(self) -> None:
        llm = create_openai_compatible_chat_model(
            model="gpt-5.4",
            credentials=("sk-x", "http://localhost:1234/v1"),
            max_tokens=123,
        )
        assert isinstance(llm, ChatOpenAI)
        assert llm.model_name == "gpt-5.4"
        assert llm.max_tokens == 123
        assert str(llm.openai_api_base).rstrip("/") == "http://localhost:1234/v1"

    def test_reasoning_effort_configured(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}

        def fake_chat_openai(**kwargs: object) -> dict[str, object]:
            captured.update(kwargs)
            return kwargs

        monkeypatch.setattr(chat_models, "ChatOpenAI", fake_chat_openai)
        monkeypatch.setenv("SKILLSPECTOR_REASONING_EFFORT", "  high  ")

        create_openai_compatible_chat_model(
            model="gpt-5.4",
            credentials=("sk-x", "http://localhost:1234/v1"),
            max_tokens=123,
        )

        assert captured["reasoning_effort"] == "high"

    def test_reasoning_effort_unset(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}

        def fake_chat_openai(**kwargs: object) -> dict[str, object]:
            captured.update(kwargs)
            return kwargs

        monkeypatch.setattr(chat_models, "ChatOpenAI", fake_chat_openai)

        create_openai_compatible_chat_model(
            model="gpt-5.4",
            credentials=("sk-x", "http://localhost:1234/v1"),
            max_tokens=123,
        )

        assert "reasoning_effort" not in captured
        assert captured["max_completion_tokens"] == 123

    @pytest.mark.parametrize("blank_value", ["   ", "\t\n"])
    def test_reasoning_effort_blank(
        self, monkeypatch: pytest.MonkeyPatch, blank_value: str
    ) -> None:
        captured: dict[str, object] = {}

        def fake_chat_openai(**kwargs: object) -> dict[str, object]:
            captured.update(kwargs)
            return kwargs

        monkeypatch.setattr(chat_models, "ChatOpenAI", fake_chat_openai)
        monkeypatch.setenv("SKILLSPECTOR_REASONING_EFFORT", blank_value)

        create_openai_compatible_chat_model(
            model="gpt-5.4",
            credentials=("sk-x", "http://localhost:1234/v1"),
            max_tokens=123,
        )

        assert "reasoning_effort" not in captured
        assert captured["max_completion_tokens"] == 123

    def test_reasoning_effort_provider_matrix(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}

        def fake_chat_openai(**kwargs: object) -> dict[str, object]:
            captured.clear()
            captured.update(kwargs)
            return kwargs

        monkeypatch.setattr(chat_models, "ChatOpenAI", fake_chat_openai)
        cases = (
            (OpenAIProvider(), "OPENAI_API_KEY", "sk-x", "http://localhost:1234/v1"),
            (NvBuildProvider(), "NVIDIA_INFERENCE_KEY", "nvapi-x", BUILD_BASE_URL),
        )
        for provider, key, value, endpoint in cases:
            monkeypatch.setenv(key, value)
            if isinstance(provider, OpenAIProvider):
                monkeypatch.setenv("OPENAI_BASE_URL", endpoint)
                monkeypatch.setenv("OPENAI_PROJECT_ID", "proj_123")
            for effort in (None, "   ", " high "):
                if effort is None:
                    monkeypatch.delenv("SKILLSPECTOR_REASONING_EFFORT", raising=False)
                else:
                    monkeypatch.setenv("SKILLSPECTOR_REASONING_EFFORT", effort)
                provider.create_chat_model("model-x", max_tokens=123)
                assert captured["base_url"] == endpoint
                assert captured["max_completion_tokens"] == 123
                assert isinstance(captured["api_key"], SecretStr)
                assert captured["api_key"].get_secret_value() == value
                if isinstance(provider, OpenAIProvider):
                    assert captured["default_headers"] == {"OpenAI-Project": "proj_123"}
                if effort is None or not effort.strip():
                    assert "reasoning_effort" not in captured
                else:
                    assert captured["reasoning_effort"] == "high"

    def test_reasoning_effort_passthrough(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}

        def fake_chat_openai(**kwargs: object) -> dict[str, object]:
            captured.update(kwargs)
            return kwargs

        monkeypatch.setattr(chat_models, "ChatOpenAI", fake_chat_openai)
        monkeypatch.setenv("SKILLSPECTOR_REASONING_EFFORT", "provider-specific-value")

        create_openai_compatible_chat_model(
            model="gpt-5.4",
            credentials=("sk-x", "http://localhost:1234/v1"),
            max_tokens=123,
        )

        assert captured["reasoning_effort"] == "provider-specific-value"

    def test_sampling_controls_are_forwarded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}

        def fake_chat_openai(**kwargs: object) -> dict[str, object]:
            captured.update(kwargs)
            return kwargs

        monkeypatch.setattr(chat_models, "ChatOpenAI", fake_chat_openai)
        monkeypatch.setenv("SKILLSPECTOR_TEMPERATURE", " 0.25 ")
        monkeypatch.setenv("SKILLSPECTOR_SEED", "42")

        create_openai_compatible_chat_model(
            model="gpt-5.4",
            credentials=("sk-x", "http://localhost:1234/v1"),
            max_tokens=123,
        )

        assert captured["temperature"] == 0.25
        assert captured["seed"] == 42

    @pytest.mark.parametrize("seed", [-(1 << 63), (1 << 63) - 1])
    def test_signed_64_bit_seed_boundaries_are_forwarded(
        self,
        monkeypatch: pytest.MonkeyPatch,
        seed: int,
    ) -> None:
        captured: dict[str, object] = {}

        def fake_chat_openai(**kwargs: object) -> dict[str, object]:
            captured.update(kwargs)
            return kwargs

        monkeypatch.setattr(chat_models, "ChatOpenAI", fake_chat_openai)
        monkeypatch.setenv("SKILLSPECTOR_SEED", str(seed))

        create_openai_compatible_chat_model(
            model="gpt-5.4",
            credentials=("sk-x", "http://localhost:1234/v1"),
            max_tokens=123,
        )

        assert captured["seed"] == seed

    @pytest.mark.parametrize(
        ("name", "value", "message"),
        [
            ("SKILLSPECTOR_TEMPERATURE", "warm", "must be a number"),
            ("SKILLSPECTOR_TEMPERATURE", "1.1", "must be between 0 and 1"),
            ("SKILLSPECTOR_SEED", "4.2", "must be an integer"),
            ("SKILLSPECTOR_SEED", str(1 << 63), "must be a signed 64-bit integer"),
            ("SKILLSPECTOR_SEED", str(-(1 << 63) - 1), "must be a signed 64-bit integer"),
        ],
    )
    def test_invalid_sampling_control_fails_before_model_construction(
        self,
        monkeypatch: pytest.MonkeyPatch,
        name: str,
        value: str,
        message: str,
    ) -> None:
        monkeypatch.setenv(name, value)
        with pytest.raises(ValueError, match=message):
            create_openai_compatible_chat_model(
                model="gpt-5.4",
                credentials=("sk-x", "http://localhost:1234/v1"),
                max_tokens=123,
            )


class TestProviderSelection:
    """SKILLSPECTOR_PROVIDER selects which provider answers credentials."""

    def test_no_env_defaults_to_nvidia_path(self) -> None:
        # Without credentials, the default-path provider returns None.
        assert resolve_provider_credentials() is None

    def test_active_nvidia_provider_returns_credentials(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "active-key")
        creds = resolve_provider_credentials()
        assert creds is not None
        api_key, base_url = creds
        assert api_key == "active-key"
        expected_url = INFERENCE_BASE_URL if _NV_INFERENCE_AVAILABLE else BUILD_BASE_URL
        assert base_url == expected_url

    def test_select_openai(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "openai")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        # NVIDIA env set but ignored when SKILLSPECTOR_PROVIDER=openai.
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "should-be-ignored")
        creds = resolve_provider_credentials()
        assert creds == ("sk-x", None)
        assert isinstance(get_metadata_provider(), OpenAIProvider)

    def test_select_anthropic(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "anthropic")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        creds = resolve_provider_credentials()
        assert creds == ("sk-ant-x", None)
        assert isinstance(get_metadata_provider(), AnthropicProvider)

    def test_create_chat_model_uses_native_anthropic_when_configured(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "anthropic")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        monkeypatch.setenv("OPENAI_API_KEY", "openai-should-not-win")
        llm = create_chat_model("claude-opus-4-6", max_tokens=123)
        assert isinstance(llm, ChatAnthropic)
        assert llm.model == "claude-opus-4-6"

    def test_chat_model_credentials_fall_back_to_openai(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        creds = resolve_chat_model_credentials()
        assert creds == ("sk-x", None)

    def test_select_nv_build(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "nv_build")
        monkeypatch.setenv("NVIDIA_INFERENCE_KEY", "nvapi-x")
        creds = resolve_provider_credentials()
        assert creds == ("nvapi-x", BUILD_BASE_URL)
        assert isinstance(get_metadata_provider(), NvBuildProvider)

    def test_unknown_provider_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "vertex")
        with pytest.raises(ValueError, match="Unknown SKILLSPECTOR_PROVIDER"):
            get_metadata_provider()

    def test_falls_back_to_nv_build_when_nv_inference_unimportable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """When the optional nv_inference subpackage can't be imported,
        the default/``nv_inference`` selection degrades to ``NvBuildProvider``."""
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "nv_inference")
        # Setting the module entry to None forces ``import`` to raise ImportError.
        monkeypatch.setitem(sys.modules, "skillspector.providers.nv_inference", None)
        assert isinstance(get_metadata_provider(), NvBuildProvider)

    def test_create_chat_model_falls_back_to_openai_when_provider_unconfigured(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Active provider is anthropic but ANTHROPIC_API_KEY is unset, so it
        # yields no client; OPENAI_API_KEY then satisfies the fallback.
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "anthropic")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        llm = create_chat_model("gpt-5.4", max_tokens=123)
        assert isinstance(llm, ChatOpenAI)
        assert llm.model_name == "gpt-5.4"

    def test_create_chat_model_raises_when_no_credentials_anywhere(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Anthropic active, but neither ANTHROPIC_API_KEY nor OPENAI_API_KEY set.
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "anthropic")
        with pytest.raises(ValueError) as exc_info:
            create_chat_model("claude-opus-4-6", max_tokens=123)
        assert str(exc_info.value) == NO_LLM_API_KEY_MESSAGE

    def test_create_chat_model_raises_for_openai_provider_without_key(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # When the active provider is already OpenAI, there is no second
        # fallback attempt — it raises directly.
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "openai")
        with pytest.raises(ValueError) as exc_info:
            create_chat_model("gpt-5.4", max_tokens=123)
        assert str(exc_info.value) == NO_LLM_API_KEY_MESSAGE

    def test_select_claude_cli(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "claude_cli")
        provider = get_metadata_provider()
        assert isinstance(provider, ClaudeCLIProvider)
        # CLI provider returns no HTTP credentials
        assert resolve_provider_credentials() is None

    def test_select_codex_cli(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "codex_cli")
        provider = get_metadata_provider()
        assert isinstance(provider, CodexCLIProvider)
        assert resolve_provider_credentials() is None

    def test_select_gemini_cli(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "gemini_cli")
        provider = get_metadata_provider()
        assert isinstance(provider, GeminiCLIProvider)
        assert resolve_provider_credentials() is None

    def test_select_antigravity_cli(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "antigravity_cli")
        provider = get_metadata_provider()
        assert isinstance(provider, AntigravityCLIProvider)
        assert resolve_provider_credentials() is None

    def test_injected_provider_routes_metadata_and_active_helpers(self) -> None:
        provider = FakeProvider("injected")
        token = use_provider(provider)
        try:
            assert has_provider_binding() is True
            assert get_metadata_provider() is provider
            assert get_active_provider() is provider
        finally:
            reset_provider(token)
        assert has_provider_binding() is False

    def test_injected_provider_routes_credentials_and_chat_model(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "openai")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        chat_model = object()
        provider = FakeProvider(
            "injected",
            credentials=("injected-key", "injected-base-url"),
            chat_model=chat_model,
        )
        token = use_provider(provider)
        try:
            assert resolve_provider_credentials() == ("injected-key", "injected-base-url")
            assert create_chat_model("model-x", max_tokens=42) is chat_model
        finally:
            reset_provider(token)

    def test_provider_token_reset_restores_env_dispatch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "openai")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        provider = FakeProvider("injected", credentials=("injected-key", None))
        token = use_provider(provider)
        reset_provider(token)
        assert isinstance(get_metadata_provider(), OpenAIProvider)
        assert resolve_provider_credentials() == ("sk-x", None)

    def test_provider_token_nested_restores_previous_binding(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SKILLSPECTOR_PROVIDER", "openai")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        outer_provider = FakeProvider(
            "outer",
            credentials=("outer-key", "outer-base-url"),
        )
        inner_provider = FakeProvider(
            "inner",
            credentials=("inner-key", "inner-base-url"),
        )
        outer_token = use_provider(outer_provider)
        try:
            inner_token = use_provider(inner_provider)
            try:
                assert get_metadata_provider() is inner_provider
                assert resolve_provider_credentials() == ("inner-key", "inner-base-url")
            finally:
                reset_provider(inner_token)
            assert get_metadata_provider() is outer_provider
            assert resolve_provider_credentials() == ("outer-key", "outer-base-url")
        finally:
            reset_provider(outer_token)
        assert isinstance(get_metadata_provider(), OpenAIProvider)
        assert resolve_provider_credentials() == ("sk-x", None)


class TestAntigravityCLIProvider:
    """Antigravity CLI provider — registered but disabled; must fail closed."""

    def test_resolve_credentials_returns_none(self) -> None:
        assert AntigravityCLIProvider().resolve_credentials() is None

    def test_has_cli_capability(self) -> None:
        assert has_cli_capability(AntigravityCLIProvider())

    def test_is_available_reports_not_ready(self) -> None:
        # agy is TTY-only (uncapturable), so the provider must NOT advertise
        # itself as ready. (Reason is "binary not found" or "disabled" depending
        # on whether `agy` happens to be on PATH; either way: not ready.)
        available, reason = AntigravityCLIProvider().is_available()
        assert available is False
        assert reason


class TestAgentCLISessionCostWarning:
    """A usable CLI provider warns once that every LLM call is a full session."""

    @pytest.fixture(autouse=True)
    def _reset_warned(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(agent_cli_base_module, "_cost_warned", set())

    def test_warns_once_when_available(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        monkeypatch.setattr(agent_cli_module, "is_available", lambda name: (True, None))
        provider = ClaudeCLIProvider()
        with caplog.at_level("WARNING", logger=agent_cli_base_module.logger.name):
            assert provider.is_available() == (True, None)
            assert provider.is_available() == (True, None)
        warnings = [r for r in caplog.records if "separate claude session" in r.getMessage()]
        assert len(warnings) == 1
        assert "--no-llm" in warnings[0].getMessage()

    def test_silent_when_unavailable(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        monkeypatch.setattr(agent_cli_module, "is_available", lambda name: (False, "not logged in"))
        with caplog.at_level("WARNING", logger=agent_cli_base_module.logger.name):
            assert ClaudeCLIProvider().is_available() == (False, "not logged in")
        assert not [r for r in caplog.records if "separate claude session" in r.getMessage()]

    def test_warns_before_first_cli_call_without_availability_probe(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        # `skillspector scan` builds its chat model before any CLI call and only
        # probes is_available() from the report node, after the calls have run.
        def _no_probe(name: str) -> tuple[bool, str | None]:
            raise AssertionError("the scan path must warn without probing availability")

        warned_before_call: list[bool] = []

        def _run_agent_cli(binary: str, prompt: str, **kwargs: object) -> str:
            warned_before_call.append(
                any("separate claude session" in r.getMessage() for r in caplog.records)
            )
            return "pong"

        monkeypatch.setattr(agent_cli_module, "is_available", _no_probe)
        monkeypatch.setattr(agent_cli_module, "run_agent_cli", _run_agent_cli)
        token = use_provider(ClaudeCLIProvider())
        try:
            with caplog.at_level("WARNING", logger=agent_cli_base_module.logger.name):
                assert get_chat_model().invoke("ping").content == "pong"
                assert get_chat_model().invoke("ping").content == "pong"
        finally:
            reset_provider(token)
        assert warned_before_call == [True, True]
        warnings = [r for r in caplog.records if "separate claude session" in r.getMessage()]
        assert len(warnings) == 1


class TestDisabledAgentCLIProviderWarning:
    """A disabled CLI provider says why, instead of warning about session cost."""

    @pytest.mark.parametrize(
        ("provider_type", "marker"),
        [
            (CodexCLIProvider, "codex_cli is disabled"),
            (GeminiCLIProvider, "gemini_cli is disabled"),
            (AntigravityCLIProvider, "antigravity_cli (agy) is registered but disabled"),
        ],
    )
    def test_logs_disabled_reason_once_and_no_cost_warning(
        self,
        provider_type: type[CodexCLIProvider | GeminiCLIProvider | AntigravityCLIProvider],
        marker: str,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        monkeypatch.setattr(agent_cli_base_module, "_cost_warned", set())
        monkeypatch.setattr(agent_cli_base_module, "_disabled_warned", set())
        provider = provider_type()
        with caplog.at_level("WARNING", logger=agent_cli_base_module.logger.name):
            provider.warn_session_cost()
            provider.warn_session_cost()
            available, reason = provider.is_available()
        assert available is False
        assert marker in (reason or "")
        messages = [r.getMessage() for r in caplog.records]
        assert len([m for m in messages if marker in m]) == 1
        assert not [m for m in messages if "separate" in m and "session" in m]


class TestCustomAgentCLIProviderWarning:
    """A provider subclass with its own binary name still gets the cost warning."""

    def test_unregistered_binary_name_does_not_raise(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        class CustomCLIProvider(agent_cli_base_module.AgentCLIProviderBase):
            BINARY_NAME = "custom-agent"

        monkeypatch.setattr(agent_cli_base_module, "_cost_warned", set())
        monkeypatch.setattr(agent_cli_base_module, "_disabled_warned", set())
        with caplog.at_level("WARNING", logger=agent_cli_base_module.logger.name):
            CustomCLIProvider().warn_session_cost()
        messages = [r.getMessage() for r in caplog.records]
        assert len([m for m in messages if "separate custom-agent session" in m]) == 1


class TestAgentCLIProviderMetadata:
    """Shared model-registry behavior for supported agent CLI providers."""

    @pytest.mark.parametrize(
        "provider_type", [ClaudeCLIProvider, CodexCLIProvider, GeminiCLIProvider]
    )
    @pytest.mark.parametrize(
        "contents",
        [
            "models: [test-model]\n",
            "models:\n  test-model: 42\n",
            "models:\n  test-model:\n    context_length: lots\n    max_output_tokens: lots\n",
            "models:\n  test-model:\n    context_length: -1\n    max_output_tokens: -1\n",
            "models:\n  test-model:\n    context_length: 0\n    max_output_tokens: 0\n",
            "models:\n  test-model:\n    context_length: .inf\n    max_output_tokens: .inf\n",
        ],
        ids=["models-list", "scalar-entry", "bad-string", "negative", "zero", "infinite"],
    )
    def test_malformed_registry_returns_none(
        self,
        provider_type: type[ClaudeCLIProvider | CodexCLIProvider | GeminiCLIProvider],
        contents: str,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        registry_path = tmp_path / "model_registry.yaml"
        registry_path.write_text(contents, encoding="utf-8")
        monkeypatch.setenv("SKILLSPECTOR_MODEL_REGISTRY", str(registry_path))

        provider = provider_type()
        assert provider.get_context_length("test-model") is None
        assert provider.get_max_output_tokens("test-model") is None

    @pytest.mark.parametrize("invalid_field", ["context_length", "max_output_tokens"])
    def test_invalid_budget_preserves_other_field(
        self, invalid_field: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        valid_field = "max_output_tokens" if invalid_field == "context_length" else "context_length"
        registry_path = tmp_path / "model_registry.yaml"
        registry_path.write_text(
            f'models:\n  test-model:\n    {invalid_field}: lots\n    {valid_field}: "32000"\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("SKILLSPECTOR_MODEL_REGISTRY", str(registry_path))

        provider = ClaudeCLIProvider()
        assert getattr(provider, f"get_{invalid_field}")("test-model") is None
        assert getattr(provider, f"get_{valid_field}")("test-model") == 32_000

    @pytest.mark.parametrize(
        "provider_type",
        [ClaudeCLIProvider, CodexCLIProvider, GeminiCLIProvider],
    )
    def test_honors_model_registry_override(
        self,
        provider_type: type[ClaudeCLIProvider | CodexCLIProvider | GeminiCLIProvider],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        registry_path = tmp_path / "model_registry.yaml"
        registry_path.write_text(
            "models:\n  test-model:\n    context_length: 200000\n    max_output_tokens: 32000\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("SKILLSPECTOR_MODEL_REGISTRY", str(registry_path))

        provider = provider_type()
        assert provider.get_context_length("test-model") == 200_000
        assert provider.get_max_output_tokens("test-model") == 32_000

    @pytest.mark.parametrize("registry_value", [None, "   "])
    def test_returns_none_without_registry(
        self,
        registry_value: str | None,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        if registry_value is None:
            monkeypatch.delenv("SKILLSPECTOR_MODEL_REGISTRY", raising=False)
        else:
            monkeypatch.setenv("SKILLSPECTOR_MODEL_REGISTRY", registry_value)

        provider = ClaudeCLIProvider()
        assert provider.get_context_length("test-model") is None
        assert provider.get_max_output_tokens("test-model") is None

    def test_unknown_model_returns_none(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        registry_path = tmp_path / "model_registry.yaml"
        registry_path.write_text(
            "models:\n  known-model:\n    context_length: 200000\n    max_output_tokens: 32000\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("SKILLSPECTOR_MODEL_REGISTRY", str(registry_path))

        provider = ClaudeCLIProvider()
        assert provider.get_context_length("unknown-model") is None
        assert provider.get_max_output_tokens("unknown-model") is None


class TestClaudeCLIProvider:
    """Claude CLI provider — metadata, availability, and capability detection."""

    def test_resolve_model_empty_when_no_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # No model is pinned: with SKILLSPECTOR_MODEL unset, resolve_model is ""
        # so the Claude CLI receives no explicit --model override.
        monkeypatch.delenv("SKILLSPECTOR_MODEL", raising=False)
        assert ClaudeCLIProvider().resolve_model() == ""
        assert ClaudeCLIProvider.DEFAULT_MODEL == ""

    def test_resolve_model_env_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_MODEL", "claude-opus-4-6")
        assert ClaudeCLIProvider().resolve_model() == "claude-opus-4-6"

    def test_resolve_model_no_slot_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # CLI providers pin nothing per-slot either — every slot resolves to "".
        monkeypatch.delenv("SKILLSPECTOR_MODEL", raising=False)
        assert ClaudeCLIProvider().resolve_model("meta_analyzer") == ""

    def test_metadata_returns_none_without_registry(self) -> None:
        # No bundled model_registry.yaml -> package-wide default budgets are used.
        provider = ClaudeCLIProvider()
        assert provider.get_context_length("claude-sonnet-4-6") is None
        assert provider.get_max_output_tokens("claude-sonnet-4-6") is None

    def test_has_cli_capability(self) -> None:
        assert has_cli_capability(ClaudeCLIProvider())

    def test_resolve_credentials_returns_none(self) -> None:
        assert ClaudeCLIProvider().resolve_credentials() is None


class TestCodexCLIProvider:
    """Codex CLI provider — metadata, availability, and capability detection."""

    def test_resolve_model_empty_when_no_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("SKILLSPECTOR_MODEL", raising=False)
        assert CodexCLIProvider().resolve_model() == ""
        assert CodexCLIProvider.DEFAULT_MODEL == ""

    def test_resolve_model_env_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SKILLSPECTOR_MODEL", "o3")
        assert CodexCLIProvider().resolve_model() == "o3"

    def test_metadata_returns_none_without_registry(self) -> None:
        provider = CodexCLIProvider()
        assert provider.get_context_length("o4-mini") is None
        assert provider.get_max_output_tokens("o4-mini") is None

    def test_has_cli_capability(self) -> None:
        assert has_cli_capability(CodexCLIProvider())

    def test_resolve_credentials_returns_none(self) -> None:
        assert CodexCLIProvider().resolve_credentials() is None


class TestHasCliCapability:
    """has_cli_capability duck-typing helper."""

    def test_true_for_claude_cli(self) -> None:
        assert has_cli_capability(ClaudeCLIProvider())

    def test_true_for_codex_cli(self) -> None:
        assert has_cli_capability(CodexCLIProvider())

    def test_false_for_http_providers(self) -> None:
        assert not has_cli_capability(AnthropicProvider())
        assert not has_cli_capability(OpenAIProvider())
        assert not has_cli_capability(NvBuildProvider())

    def test_false_for_plain_object(self) -> None:
        assert not has_cli_capability(object())
