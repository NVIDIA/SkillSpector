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

"""Azure OpenAI provider — enterprise Azure-hosted OpenAI deployments.

Uses ``AzureChatOpenAI`` from ``langchain_openai`` which handles Azure's
deployment-based routing and ``api-version`` query parameter natively.

Required env vars:
    AZURE_OPENAI_ENDPOINT    — Azure resource endpoint
    AZURE_OPENAI_API_KEY     — Azure API key

Optional env vars:
    AZURE_OPENAI_DEPLOYMENT  — deployment name (defaults to model label)
    AZURE_OPENAI_API_VERSION — API version (defaults to ``2024-06-01``)
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from pydantic import SecretStr

from skillspector.inference_usage import (
    register_chat_model_controls,
    retained_chat_model_controls,
)
from skillspector.providers import registry

if TYPE_CHECKING:
    from langchain_core.language_models.chat_models import BaseChatModel

REGISTRY_PATH = str(Path(__file__).with_name("model_registry.yaml"))


def _load_azure_chat_openai() -> Any:
    from skillspector.providers.chat_models import AzureChatOpenAI

    return AzureChatOpenAI


def __getattr__(name: str) -> Any:
    if name == "AzureChatOpenAI":
        return _load_azure_chat_openai()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class AzureOpenAIProvider:
    """Azure OpenAI credentials + bundled-YAML metadata provider."""

    DEFAULT_MODEL = "gpt-4o"
    SLOT_DEFAULTS: dict[str, str] = {}

    def prepare_chat_model_imports(self) -> None:
        """Prepare the OpenAI transport without resolving or creating a client."""
        from skillspector.providers.chat_models import prepare_openai_chat_model_imports

        prepare_openai_chat_model_imports()

    def resolve_credentials(self) -> tuple[str, str | None] | None:
        """Return ``(api_key, endpoint)`` from Azure OpenAI env vars."""
        api_key = os.environ.get("AZURE_OPENAI_API_KEY", "").strip()
        endpoint = os.environ.get("AZURE_OPENAI_ENDPOINT", "").strip()
        if not api_key or not endpoint:
            return None
        return api_key, endpoint

    def create_chat_model(
        self,
        model: str,
        *,
        max_tokens: int,
        timeout: float | None = 120,
    ) -> BaseChatModel | None:
        """Create ``AzureChatOpenAI`` using Azure-specific credentials."""
        creds = self.resolve_credentials()
        if creds is None:
            return None

        api_key, endpoint = creds
        deployment = os.environ.get("AZURE_OPENAI_DEPLOYMENT", "").strip() or model
        api_version = os.environ.get("AZURE_OPENAI_API_VERSION", "").strip() or "2024-06-01"

        kwargs = {
            "azure_endpoint": endpoint,
            "azure_deployment": deployment,
            "api_key": SecretStr(api_key),
            "api_version": api_version,
            "max_tokens": max_tokens,
            "timeout": timeout,
        }
        from skillspector.providers.chat_models import resolve_sampling_parameters

        sampling_parameters = resolve_sampling_parameters(model, include_seed=True)
        kwargs.update(sampling_parameters)
        azure_chat_cls = globals().get("AzureChatOpenAI") or _load_azure_chat_openai()
        chat_model = cast("BaseChatModel", azure_chat_cls(**kwargs))
        register_chat_model_controls(
            chat_model,
            retained_chat_model_controls(chat_model, ("temperature", "seed")),
            requested_controls={
                "temperature": sampling_parameters.get("temperature"),
                "seed": sampling_parameters.get("seed"),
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
