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

"""Anthropic provider — Claude models via api.anthropic.com.

Reads ``ANTHROPIC_API_KEY`` for credentials and honors ``ANTHROPIC_BASE_URL``
as an explicit endpoint override (e.g. a local proxy); when unset, requests
go to api.anthropic.com. Constructs ``langchain_anthropic.ChatAnthropic``
directly. It defaults to Opus 5.5 for analyzers and Sonnet 5.5 for
``meta_analyzer`` (cheaper for the high-volume filter pass).

Set ``ANTHROPIC_AUTH_SCHEME=bearer`` when the endpoint expects
``Authorization: Bearer`` (common on corporate LLM gateways) instead of
Anthropic's default ``x-api-key`` header. The token is read from
``ANTHROPIC_API_KEY``; request bodies and URLs stay on the standard Messages
API (unlike ``anthropic_proxy``, which targets Vertex raw-predict).
"""

from __future__ import annotations

import os
from functools import cache, cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from pydantic import SecretStr

from skillspector.inference_usage import (
    register_chat_model_controls,
    retained_chat_model_controls,
)
from skillspector.providers import registry
from skillspector.providers.structured_output import rejects_forced_tool_call

if TYPE_CHECKING:
    from langchain_core.language_models.chat_models import BaseChatModel

# Default endpoint; overridden by ``ANTHROPIC_BASE_URL`` when set.
ANTHROPIC_BASE_URL = "https://api.anthropic.com"

REGISTRY_PATH = str(Path(__file__).with_name("model_registry.yaml"))


def _use_bearer_auth() -> bool:
    return os.environ.get("ANTHROPIC_AUTH_SCHEME", "").strip().lower() == "bearer"


def _load_chat_anthropic() -> Any:
    from langchain_anthropic import ChatAnthropic

    return ChatAnthropic


@cache
def _chat_anthropic_bearer_cls() -> type[Any]:
    from langchain_anthropic import ChatAnthropic

    class _ChatAnthropicBearer(ChatAnthropic):
        """Sends the credential as ``Authorization: Bearer`` instead of ``x-api-key``."""

        @cached_property
        def _client_params(self) -> dict[str, Any]:
            params = super()._client_params
            params["auth_token"] = params.pop("api_key")
            return params

    return _ChatAnthropicBearer


def __getattr__(name: str) -> Any:
    if name == "ChatAnthropic":
        return _load_chat_anthropic()
    if name == "_ChatAnthropicBearer":
        return _chat_anthropic_bearer_cls()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class AnthropicProvider:
    """Anthropic credentials + bundled-YAML metadata provider."""

    DEFAULT_MODEL = "claude-opus-5-5"
    SLOT_DEFAULTS: dict[str, str] = {
        "meta_analyzer": "claude-sonnet-5-5",
    }

    def resolve_credentials(self) -> tuple[str, str | None] | None:
        """Return ``(api_key, base_url)`` from ``ANTHROPIC_API_KEY`` / ``ANTHROPIC_BASE_URL``."""
        api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        if not api_key:
            return None
        base_url = os.environ.get("ANTHROPIC_BASE_URL", "").strip() or None
        return api_key, base_url

    def create_chat_model(
        self,
        model: str,
        *,
        max_tokens: int,
        timeout: float | None = 120,
    ) -> BaseChatModel | None:
        """Create ``ChatAnthropic`` using native Anthropic credentials."""
        creds = self.resolve_credentials()
        if creds is None:
            return None

        api_key, base_url = creds
        endpoint = base_url or ANTHROPIC_BASE_URL
        kwargs = {
            "model_name": model,
            "api_key": SecretStr(api_key),
            "base_url": endpoint,
            "max_tokens_to_sample": max_tokens,
            "timeout": timeout,
            "stop": None,
        }
        from skillspector.providers.chat_models import (
            resolve_reasoning_effort,
            resolve_sampling_parameters,
        )

        effort = resolve_reasoning_effort()
        if effort is not None:
            kwargs["effort"] = effort
        # The native Messages API accepts 1.0 for backwards compatibility;
        # endpoint overrides may have different sampling rules.
        sampling_parameters = resolve_sampling_parameters(
            model, native_anthropic=endpoint.rstrip("/") == ANTHROPIC_BASE_URL
        )
        kwargs.update(sampling_parameters)
        if _use_bearer_auth():
            chat_model_cls = globals().get("_ChatAnthropicBearer") or _chat_anthropic_bearer_cls()
        else:
            chat_model_cls = globals().get("ChatAnthropic") or _load_chat_anthropic()
        chat_model = cast("BaseChatModel", chat_model_cls(**kwargs))
        register_chat_model_controls(
            chat_model,
            retained_chat_model_controls(
                chat_model,
                ("temperature", "reasoning_effort"),
            ),
            requested_controls={
                "temperature": sampling_parameters.get("temperature"),
                "reasoning_effort": effort,
            },
        )
        return chat_model

    def get_context_length(self, model: str) -> int | None:
        return registry.lookup_context_length(REGISTRY_PATH, model)

    def get_max_output_tokens(self, model: str) -> int | None:
        return registry.lookup_max_output_tokens(REGISTRY_PATH, model)

    def resolve_model(self, slot: str = "default") -> str:
        """Resolve model: ``SKILLSPECTOR_MODEL`` env > slot default > ``DEFAULT_MODEL``."""
        user_input = os.environ.get("SKILLSPECTOR_MODEL", "").strip()
        return user_input or self.SLOT_DEFAULTS.get(slot, "") or self.DEFAULT_MODEL

    def structured_output_method(self, model: str) -> str | None:
        """``with_structured_output`` method for *model*: registry entry, then Claude name, else ``None``."""
        declared = registry.lookup_structured_output_method(REGISTRY_PATH, model)
        if declared:
            return declared
        return "json_schema" if rejects_forced_tool_call(model) else None
