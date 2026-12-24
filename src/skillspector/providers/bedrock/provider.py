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

"""AWS Bedrock provider — Claude models via the Bedrock Runtime.

Bedrock authenticates with AWS SigV4, not API keys.  ``resolve_credentials``
returns ``None`` because the ``(api_key, base_url)`` shape doesn't fit;
``create_chat_model`` instead probes the boto3 credential chain and
constructs ``ChatBedrockConverse`` directly when AWS credentials resolve.

Environment variables:
    ``AWS_PROFILE``   — when set, used as the boto3 named profile.
                        When unset, the standard boto3 credential chain
                        (env vars, instance metadata, SSO, etc.) resolves.
    ``AWS_REGION``    — defaults to ``us-west-2``.
    ``SKILLSPECTOR_MODEL`` — overrides the default model (a Bedrock
    model ID, a cross-region inference-profile ID, or your own
    application-inference-profile ARN).

Claude models that reject a forced ``toolChoice`` (HTTP 400) get a client
restricted to ``toolChoice`` ``auto``; Bedrock has no JSON-schema output for
them either.  See ``forced_tool_choice_supported``.  A registry entry with
``sampling: rejected`` makes ``SKILLSPECTOR_TEMPERATURE`` fail before any
request for an application-inference-profile ARN that serves Claude 5.5.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from skillspector.inference_usage import (
    register_chat_model_controls,
    retained_chat_model_controls,
)
from skillspector.providers import registry
from skillspector.providers.structured_output import forced_tool_choice_supported

if TYPE_CHECKING:
    from langchain_core.language_models.chat_models import BaseChatModel


def _load_boto3() -> Any:
    import boto3  # type: ignore[import-untyped]

    return boto3


def _load_botocore_config() -> Any:
    from botocore.config import Config as BotocoreConfig  # type: ignore[import-untyped]

    return BotocoreConfig


def _load_chat_bedrock_converse() -> Any:
    from langchain_aws import ChatBedrockConverse

    return ChatBedrockConverse


def __getattr__(name: str) -> Any:
    if name == "boto3":
        return _load_boto3()
    if name == "BotocoreConfig":
        return _load_botocore_config()
    if name == "ChatBedrockConverse":
        return _load_chat_bedrock_converse()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


BEDROCK_DEFAULT_REGION = "us-west-2"
# Cross-region inference profile ID for Claude Sonnet 4.6. Public,
# available to any account with Anthropic-on-Bedrock model access.
# Users can override with SKILLSPECTOR_MODEL to point at a different
# model or their own application-inference-profile ARN.
BEDROCK_DEFAULT_MODEL = "us.anthropic.claude-sonnet-4-6"
# Connect timeout for the Bedrock Runtime client. The per-call
# ``timeout`` from ``create_chat_model`` is applied as the read timeout.
_BEDROCK_CONNECT_TIMEOUT = 10
BEDROCK_SDK_TOTAL_MAX_ATTEMPTS = 1

REGISTRY_PATH = str(Path(__file__).with_name("model_registry.yaml"))


class BedrockProvider:
    """AWS Bedrock provider — SigV4 auth via boto3, bundled-YAML metadata."""

    DEFAULT_MODEL = BEDROCK_DEFAULT_MODEL
    SLOT_DEFAULTS: dict[str, str] = {}

    def resolve_credentials(self) -> tuple[str, str | None] | None:
        """Bedrock uses SigV4, not ``(api_key, base_url)`` — always returns ``None``.

        ``providers.resolve_chat_model_credentials`` treats ``None`` as "this
        provider doesn't supply OpenAI-style credentials" and falls through
        to its OpenAI fallback (which is irrelevant for Bedrock — the
        chat-model construction path in ``create_chat_model`` is what
        matters).
        """
        return None

    def create_chat_model(
        self,
        model: str,
        *,
        max_tokens: int,
        timeout: float | None = 120,
    ) -> BaseChatModel | None:
        """Construct a ``ChatBedrockConverse`` bound to a Bedrock client.

        Returns ``None`` if no AWS credentials resolve in the boto3
        credential chain, so the orchestrator can fall through to its
        OpenAI fallback.  Otherwise returns a configured client.

        ``AWS_PROFILE`` selects a named profile when set; otherwise the
        standard boto3 credential chain (env vars, instance metadata,
        SSO, etc.) resolves.  ``AWS_REGION`` defaults to ``us-west-2``.

        ``timeout`` is applied as the boto3 client's read timeout via a
        ``botocore.config.Config`` so long Bedrock calls actually time
        out instead of hanging.

        ``ChatBedrockConverse`` requires an explicit ``provider``
        argument when the model is supplied as an ARN (inference
        profiles); we pin it to ``anthropic`` since this provider is
        Claude-only.  When a plain Bedrock model ID is supplied,
        ``provider`` is inferred from the prefix and we omit it.
        """
        from skillspector.providers.chat_models import resolve_sampling_parameters

        boto3_mod = globals().get("boto3") or _load_boto3()
        botocore_config_cls = globals().get("BotocoreConfig") or _load_botocore_config()
        chat_bedrock_cls = globals().get("ChatBedrockConverse") or _load_chat_bedrock_converse()

        profile = os.environ.get("AWS_PROFILE", "").strip() or None
        region = os.environ.get("AWS_REGION", "").strip() or BEDROCK_DEFAULT_REGION

        session_kwargs: dict[str, object] = {"region_name": region}
        if profile:
            session_kwargs["profile_name"] = profile
        session = boto3_mod.Session(**session_kwargs)

        # If nothing in the boto3 credential chain resolves, return None so
        # the orchestrator can fall through.
        if session.get_credentials() is None:
            return None

        client = session.client(
            "bedrock-runtime",
            region_name=region,
            config=botocore_config_cls(
                read_timeout=timeout,
                connect_timeout=_BEDROCK_CONNECT_TIMEOUT,
                retries={
                    "mode": "standard",
                    # The analyzer coordinator owns the shared retry budget so
                    # it can honor Retry-After and the workflow deadline.
                    "total_max_attempts": BEDROCK_SDK_TOTAL_MAX_ATTEMPTS,
                },
            ),
        )

        kwargs: dict[str, object] = {
            "model": model,
            "client": client,
            "region_name": region,
            "max_tokens": max_tokens,
        }
        if model.startswith("arn:"):
            kwargs["provider"] = "anthropic"
        if not self.forced_tool_choice_supported(model):
            # Forced toolChoice is a 400 on these models and Bedrock rejects the
            # JSON-schema outputConfig for them too; bind tools with toolChoice auto
            # and let bind_structured_output ask for the call in the prompt.
            kwargs["supports_tool_choice_values"] = ("auto",)
        sampling_parameters = resolve_sampling_parameters(model, registry_path=REGISTRY_PATH)
        kwargs.update(sampling_parameters)

        chat_model = cast("BaseChatModel", chat_bedrock_cls(**kwargs))
        register_chat_model_controls(
            chat_model,
            retained_chat_model_controls(chat_model, ("temperature",)),
            requested_controls={"temperature": sampling_parameters.get("temperature")},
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

    def forced_tool_choice_supported(self, model: str) -> bool:
        """``False`` when *model* answers a forced ``toolChoice`` with HTTP 400.

        A registry entry (``tool_choice: auto``) wins; otherwise the Claude
        model name is read from the model ID, a geo/global inference-profile
        ID, or a foundation-model / inference-profile ARN.  An
        application-inference-profile ARN carries no model name, so declare
        it in the registry.
        """
        return forced_tool_choice_supported(model, REGISTRY_PATH)
