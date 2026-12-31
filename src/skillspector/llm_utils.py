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

"""Shared LLM utilities (OpenAI-compatible chat models + agent CLI transports).

Credentials are resolved in this order:
    1. The active provider (see :mod:`skillspector.providers`):
       - CLI providers (``claude_cli``, ``codex_cli``, ``gemini_cli``,
         ``opencode_cli``): use ``is_available()`` and ``complete()`` — no
         API key needed.
       - HTTP providers (``anthropic``, ``openai``, ``nv_build``): read their
         respective credential env vars and supply a base URL.
    2. ``OPENAI_API_KEY`` / ``OPENAI_BASE_URL`` (the langchain-openai
       defaults) — only consulted for HTTP providers when the provider's
       own credential env var is unset.

There is no SkillSpector-specific credential env var: setting
``NVIDIA_INFERENCE_KEY`` configures whichever NVIDIA endpoint the
deployment ships with, Anthropic reads ``ANTHROPIC_API_KEY``, and any
other OpenAI-compatible endpoint is configured via the standard
``OPENAI_*`` envs.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
import threading
import weakref
from collections.abc import Coroutine, Mapping, Sequence
from typing import Any, NoReturn

from google.auth.exceptions import RefreshError
from langchain_core.exceptions import OutputParserException
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import BaseMessage, HumanMessage
from langchain_core.runnables import Runnable, RunnableConfig, RunnableLambda
from langchain_core.utils.function_calling import convert_to_openai_tool
from pydantic import BaseModel

from skillspector.constants import build_model_config
from skillspector.inference_usage import (
    InferenceUsageCollector,
    chat_model_controls,
    chat_model_requested_controls,
    provider_name,
)
from skillspector.llm_provenance import LLM_ANALYZER_SLOTS
from skillspector.model_info import get_max_input_tokens, get_max_output_tokens
from skillspector.providers import (
    UnknownProviderError,
    create_chat_model,
    create_chat_model_with_provider,
    get_active_provider,
    get_metadata_provider,
    has_cli_capability,
    has_provider_binding,
    raise_no_llm_api_key_configured,
    resolve_chat_model_credentials,
    resolve_provider_credentials,
)
from skillspector.providers._controls import resolve_reasoning_effort
from skillspector.structured_response import (
    MAX_RESPONSE_CHARS,
    ResponseIssue,
    parse_response_object,
    validate_message,
    validate_payload,
    validate_response_text,
)
from skillspector.structured_response import (
    StructuredOutputParseError as StructuredOutputParseError,
)

_CHAT_MODEL_PROVIDERS: dict[int, tuple[weakref.ReferenceType[object], str]] = {}
# Cyclic GC may synchronously reenter this registry through weakref cleanup.
_CHAT_MODEL_PROVIDERS_LOCK = threading.RLock()


def register_chat_model_provider(chat_model: object, provider: object) -> None:
    """Associate a constructed chat model with its effective provider."""
    model_id = id(chat_model)
    label = provider if isinstance(provider, str) else provider_name(provider)

    def _discard(model_ref: weakref.ReferenceType[object]) -> None:
        with _CHAT_MODEL_PROVIDERS_LOCK:
            current = _CHAT_MODEL_PROVIDERS.get(model_id)
            if current is not None and current[0] is model_ref:
                _CHAT_MODEL_PROVIDERS.pop(model_id, None)

    try:
        model_ref = weakref.ref(chat_model, _discard)
    except TypeError:
        return
    with _CHAT_MODEL_PROVIDERS_LOCK:
        _CHAT_MODEL_PROVIDERS[model_id] = (model_ref, str(label))


def chat_model_provider_name(chat_model: object) -> str | None:
    """Return the provider recorded by the model-construction dispatch."""
    with _CHAT_MODEL_PROVIDERS_LOCK:
        current = _CHAT_MODEL_PROVIDERS.get(id(chat_model))
        if current is None or current[0]() is not chat_model:
            return None
        return current[1]


def _resolve_llm_credentials() -> tuple[str, str | None]:
    """Return ``(api_key, base_url)`` resolved from the environment.

    Tries the active SkillSpector provider first; falls back to
    ``OPENAI_API_KEY`` / ``OPENAI_BASE_URL`` when the provider is not
    configured.

    Raises:
        ValueError: when no API key can be resolved from any source.
    """
    creds = resolve_chat_model_credentials()
    if creds is None:
        raise_no_llm_api_key_configured()
    return creds


def _resolve_default_chat_model() -> str:
    """Return the default chat model for the endpoint that will be used."""
    from skillspector.providers.openai import OpenAIProvider

    if has_provider_binding():
        return get_metadata_provider().resolve_model()

    if resolve_provider_credentials() is not None:
        return get_metadata_provider().resolve_model()

    openai_provider = OpenAIProvider()
    if openai_provider.resolve_credentials() is not None:
        return openai_provider.resolve_model()

    raise_no_llm_api_key_configured()


def is_llm_available(timeout: float | None = 120) -> tuple[bool, str | None]:
    """Return ``(available, error_message)`` describing LLM availability.

    CLI providers (``claude_cli``, ``codex_cli``, ``gemini_cli``,
    ``opencode_cli``) are checked through their ``is_available()`` method
    first. Other providers probe the same native chat-model path used by
    :func:`get_chat_model`; unbound HTTP providers keep the
    credential-resolution and OpenAI fallback path.  A configured model that
    rejects a requested control makes the LLM unavailable, with the reason
    from :func:`unsupported_control_error`.
    """
    from skillspector.providers.gemini import GeminiProvider

    try:
        provider = get_active_provider()
    except UnknownProviderError as exc:
        return False, str(exc)
    if has_cli_capability(provider):
        return provider.is_available()  # type: ignore[attr-defined]

    try:
        if has_provider_binding():
            model = next(iter(_llm_slot_models()))
            create_chat_model(
                model=model,
                max_tokens=get_max_output_tokens(model),
                timeout=timeout,
            )
        elif isinstance(provider, GeminiProvider):
            provider.resolve_credentials(timeout=timeout)
        else:
            _resolve_llm_credentials()
    except (ValueError, RefreshError, TimeoutError) as exc:
        return False, str(exc)
    control_error = unsupported_control_error(timeout)
    return control_error is None, control_error


def _llm_slot_models() -> dict[str, None]:
    """Return distinct models for slots whose analyzers can make LLM calls."""
    model_config = build_model_config()
    return dict.fromkeys(model_config[slot] for slot in LLM_ANALYZER_SLOTS)


def unsupported_control_error(timeout: float | None = 120) -> str | None:
    """Return why a configured slot model rejects a requested control, else ``None``.

    Only ``SKILLSPECTOR_TEMPERATURE`` and ``SKILLSPECTOR_REASONING_EFFORT`` can
    be rejected, so nothing runs when both are unset.  Otherwise each distinct
    LLM slot model is built the way the analyzers build it, so the provider's own
    guard (model name or registry entry) reports an
    :class:`~skillspector.providers.chat_models.UnsupportedControlError`
    before any analysis.  Other failures, such as missing credentials, are
    left to the regular availability path.
    """
    from skillspector.providers.chat_models import UnsupportedControlError

    if not any(
        os.environ.get(name, "").strip()
        for name in ("SKILLSPECTOR_TEMPERATURE", "SKILLSPECTOR_REASONING_EFFORT")
    ):
        return None
    try:
        if has_cli_capability(get_active_provider()):
            return None
        models = _llm_slot_models()
        for model in models:
            get_chat_model(model, timeout=timeout)
    except UnsupportedControlError as exc:
        return str(exc)
    except Exception:
        # Not a control rejection; availability checks report it.
        return None
    return None


def fetch_model_token_limits(model_label: str) -> tuple[int, int]:
    """Return ``(max_input_tokens, max_output_tokens)`` for *model_label*."""
    return get_max_input_tokens(model_label), get_max_output_tokens(model_label)


# ---------------------------------------------------------------------------
# Agent CLI chat-model adapter
# ---------------------------------------------------------------------------
#
# The LLM analyzers (meta_analyzer, semantic_*) obtain a model from
# ``get_chat_model()`` and call ``.invoke()`` / ``.with_structured_output(
# schema).invoke()`` on it (see ``llm_analyzer_base``) — they never go through
# ``chat_completion``. To support CLI providers there, ``get_chat_model``
# returns this minimal adapter, which mimics the slice of the ``ChatOpenAI``
# interface the analyzers rely on, backed by the provider's ``complete()``
# subprocess transport.


class _AgentCLIMessage:
    """A response returned after the CLI provider's completion call succeeds."""

    def __init__(self, content: str) -> None:
        self.content = content
        # CLI text transports expose process completion, not a model stop reason.
        self.response_metadata = {"status": "completed", "completion_source": "cli_process"}


def _extract_json_object(raw: str) -> dict:
    """Extract a single JSON object from a CLI model's text response.

    Tolerates markdown code fences and surrounding prose. Raises ``ValueError``
    (fail-closed) when no JSON object can be parsed.
    """
    if len(raw) > MAX_RESPONSE_CHARS:
        raise StructuredOutputParseError("response exceeds size limit", issue=ResponseIssue.LIMIT)
    text = raw.strip()
    if text.startswith("```"):
        # Drop the opening fence line (``` or ```json) and any closing fence.
        text = text.split("\n", 1)[1] if "\n" in text else ""
        fence = text.rfind("```")
        if fence != -1:
            text = text[:fence]
        text = text.strip()
    try:
        return parse_response_object(text)
    except StructuredOutputParseError as exc:
        if exc.issue != ResponseIssue.INVALID_JSON:
            raise
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        try:
            return parse_response_object(text[start : end + 1])
        except StructuredOutputParseError as exc:
            if exc.issue != ResponseIssue.INVALID_JSON:
                raise
    raise StructuredOutputParseError("could not extract a JSON object from CLI response")


def _complete_agent_cli(
    provider: object,
    prompt: str,
    *,
    model: str,
    max_output_tokens: int,
    timeout: float | None,
) -> str:
    """Call a CLI provider without breaking the original extension protocol.

    ``AgentCLICapable`` originally exposed no ``timeout`` keyword. Preserve
    that call shape for ordinary scans, while forwarding an explicit deadline
    to providers used by bounded scan paths. Legacy providers therefore keep
    working for existing flows and fail closed if selected for a new flow that
    requires deadline support.
    """
    if timeout is None:
        return provider.complete(  # type: ignore[attr-defined,no-any-return]
            prompt,
            model=model,
            max_output_tokens=max_output_tokens,
        )
    return provider.complete(  # type: ignore[attr-defined,no-any-return]
        prompt,
        model=model,
        max_output_tokens=max_output_tokens,
        timeout=timeout,
    )


def structured_output_instructions(schema: type) -> str:
    """Text a CLI provider's structured call appends after the analyzer prompt.

    Exposed so prompt budgeting can measure the exact bytes the transport adds.
    """
    schema_json = json.dumps(schema.model_json_schema(), indent=2)
    return (
        "\n\n"
        "Respond with ONLY a single JSON object conforming to the JSON Schema "
        "below. Do not wrap it in markdown code fences and do not add any prose "
        f"before or after the JSON.\n\nJSON Schema:\n{schema_json}"
    )


# Analyzers send structured messages so trusted instructions and untrusted
# skill content keep separate roles on chat-completions providers. Plain
# strings remain accepted for callers that have no role split to express.
PromptInput = str | Sequence[BaseMessage]


def flatten_prompt_input(prompt: PromptInput) -> str:
    """Flatten structured messages for transports that take one string.

    CLI providers run a single agent session with no message roles, so the
    system text is placed first under an explicit heading and the remaining
    messages follow in order. Nothing is dropped or reordered.
    """
    if isinstance(prompt, str):
        return prompt
    parts: list[str] = []
    for message in prompt:
        content = message.content if isinstance(message.content, str) else str(message.text)
        if message.type == "system":
            parts.append(f"## System instructions\n\n{content}")
        else:
            parts.append(content)
    return "\n\n".join(parts)


def append_prompt_instruction(prompt: PromptInput, instruction: str) -> PromptInput:
    """Append a trusted instruction without flattening message roles.

    The instruction joins the last human message, so it stays below the
    system message and never merges untrusted content into it.
    """
    if isinstance(prompt, str):
        return f"{prompt}\n\n{instruction}"
    messages = list(prompt)
    for index in range(len(messages) - 1, -1, -1):
        message = messages[index]
        if isinstance(message, HumanMessage) and isinstance(message.content, str):
            messages[index] = HumanMessage(content=f"{message.content}\n\n{instruction}")
            return messages
    messages.append(HumanMessage(content=instruction))
    return messages


class _StructuredAgentCLIModel:
    """Mimics ``ChatOpenAI.with_structured_output(schema)`` for a CLI provider.

    ``invoke`` augments the prompt with the schema, calls the provider's
    ``complete()``, then parses and validates the response into *schema*.
    """

    def __init__(self, owner: AgentCLIChatModel, schema: type[BaseModel]) -> None:
        # Read transport settings through the owner so a structured wrapper does not pin the
        # deadline it happened to be created with.
        self._owner = owner
        self._schema = schema

    def _augment(self, prompt: PromptInput) -> str:
        return f"{flatten_prompt_input(prompt)}{structured_output_instructions(self._schema)}"

    def _complete(self, prompt: PromptInput) -> str:
        """Return provider output before structured parsing begins."""
        return _complete_agent_cli(
            self._owner._provider,
            self._augment(prompt),
            model=self._owner._model,
            max_output_tokens=self._owner._max_output_tokens,
            timeout=self._owner._timeout,
        )

    def invoke(self, prompt: PromptInput) -> object:
        raw = self._complete(prompt)
        return self._parse(raw)

    def _parse(self, raw: str) -> object:
        try:
            payload = _extract_json_object(raw)
        except StructuredOutputParseError as exc:
            if exc.issue in {
                ResponseIssue.INVALID_JSON,
                ResponseIssue.INVALID_SCHEMA,
                ResponseIssue.EMPTY,
            }:
                try:
                    validate_response_text(raw, self._schema, completed=True)
                except StructuredOutputParseError as parse_error:
                    if parse_error.issue == ResponseIssue.LIMIT:
                        raise
                    exc.recovery_text = parse_error.recovery_text
            raise
        try:
            return validate_payload(payload, self._schema)
        except StructuredOutputParseError as exc:
            exc.recovery_text = raw.strip()
            raise

    async def ainvoke(self, prompt: PromptInput) -> object:
        return await asyncio.to_thread(self.invoke, prompt)

    def invoke_with_usage(
        self,
        prompt: PromptInput,
        collector: InferenceUsageCollector,
    ) -> object:
        """Mark this invocation after transport success and before parsing."""
        raw = self._complete(prompt)
        collector.mark_response_received()
        return self._parse(raw)

    async def ainvoke_with_usage(
        self,
        prompt: PromptInput,
        collector: InferenceUsageCollector,
    ) -> object:
        """Async counterpart to :meth:`invoke_with_usage`."""
        return await asyncio.to_thread(self.invoke_with_usage, prompt, collector)


class AgentCLIChatModel:
    """Minimal ``ChatOpenAI``-compatible adapter backed by a CLI provider.

    Implements only the surface the analyzers use: ``invoke`` (returns an
    object with ``.content``), ``ainvoke``, and ``with_structured_output``.
    The rest of the ``BaseChatModel`` surface (``batch``, ``stream``,
    callbacks) is intentionally unsupported; the stubs below make that boundary
    explicit so a future analyzer reaching for it fails loudly with a clear
    message rather than a confusing ``AttributeError``.
    """

    def __init__(
        self, provider: object, model: str, max_output_tokens: int, timeout: float | None = None
    ) -> None:
        self._provider = provider
        self._model = model
        self._max_output_tokens = max_output_tokens
        self._timeout = timeout

    def batch(self, *args: object, **kwargs: object) -> NoReturn:
        raise NotImplementedError(
            "AgentCLIChatModel supports only invoke/ainvoke/with_structured_output; "
            "batch() is not available for CLI providers."
        )

    def stream(self, *args: object, **kwargs: object) -> NoReturn:
        raise NotImplementedError(
            "AgentCLIChatModel supports only invoke/ainvoke/with_structured_output; "
            "stream() is not available for CLI providers."
        )

    def invoke(self, prompt: PromptInput) -> _AgentCLIMessage:
        text = _complete_agent_cli(
            self._provider,
            flatten_prompt_input(prompt),
            model=self._model,
            max_output_tokens=self._max_output_tokens,
            timeout=self._timeout,
        )
        return _AgentCLIMessage(text)

    async def ainvoke(self, prompt: PromptInput) -> _AgentCLIMessage:
        return await asyncio.to_thread(self.invoke, prompt)

    def with_structured_output(
        self, schema: type, method: str | None = None
    ) -> _StructuredAgentCLIModel:
        del method  # parity with LangChain chat models; the CLI transport always asks for JSON
        return _StructuredAgentCLIModel(self, schema)

    def set_timeout(self, timeout: float | None) -> None:
        """Retarget this adapter, and its structured wrappers, at a new deadline."""
        self._timeout = timeout


STRUCTURED_OUTPUT_METHODS = ("function_calling", "json_schema")


def _exception_chain(
    exc: BaseException, stop_before: BaseException | None = None
) -> list[BaseException]:
    """Return *exc* followed by its causes, without looping on cycles.

    *stop_before* ends the walk before that exception, so a retried
    request is judged on its own failure rather than on the failure it
    was recovering from.
    """
    chain: list[BaseException] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if current is stop_before:
            break
        seen.add(id(current))
        chain.append(current)
        current = current.__cause__ or current.__context__
    return chain


def is_structured_output_rejection(
    exc: BaseException, *, stop_before: BaseException | None = None
) -> bool:
    """Return whether *exc* is a provider 400 rejecting the structured-output mechanism.

    Gateways without JSON-schema structured output (DeepSeek and similar
    OpenAI-compatible endpoints) answer the ``json_schema`` response format
    with HTTP 400 naming ``response_format``; langchain-openai surfaces that
    as ``OpenAIInvalidRequestError`` (a ``BadRequestError``). A gateway that
    rejects a forced ``tool_choice`` the same way is the same failure class:
    the structured-output mechanism, not the model or the prompt, was
    refused. Only that shape qualifies: other 400s (unknown model, bad key,
    context overflow) must not trigger a tool-calling retry.

    *stop_before* ends the chain walk before that exception. A fallback
    retry runs inside the handler for the initial rejection, so Python
    links that rejection as the retry error's implicit context; callers
    pass the initial rejection here so only the retried request's own
    failure can classify it as a structured-output rejection.
    """
    for item in _exception_chain(exc, stop_before):
        status = getattr(item, "status_code", None)
        if status is None:
            status = getattr(item, "status", None)
        if status != 400:
            continue
        message = str(getattr(item, "message", "") or "")
        body = getattr(item, "body", None)
        if isinstance(body, Mapping):
            error = body.get("error")
            if isinstance(error, Mapping) and isinstance(error.get("message"), str):
                message = f"{message} {error['message']}"
        text = f"{message} {item}".lower()
        if "response_format" in text or "tool_choice" in text:
            return True
    return False


def _gateway_output_preference(llm: object, model: str) -> str | None:
    """Use the verified gateway method without overriding reasoning or explicit choices.

    These OpenAI-compatible routes can wrap JSON-schema results in an extra
    object. Request one named tool call so the arguments match the schema
    directly. Aliases and other providers retain their own method choices.
    """
    from langchain_openai.chat_models.base import BaseChatOpenAI

    if not (
        isinstance(llm, BaseChatOpenAI)
        and chat_model_provider_name(llm) == "openai"
        and model in {"azure/anthropic/claude-opus-5", "aws/anthropic/bedrock-claude-sonnet-5"}
    ):
        return None
    if resolve_reasoning_effort() is not None:
        return None
    if chat_model_controls(llm).get("reasoning_effort") is not None:
        return None
    if any(getattr(llm, name, None) is not None for name in ("reasoning_effort", "reasoning")):
        return None
    for controls in (llm.model_kwargs, llm.extra_body):
        if isinstance(controls, Mapping) and any(
            controls.get(name) is not None for name in ("reasoning_effort", "reasoning", "thinking")
        ):
            return None
    return "function_calling"


def structured_output_kwargs(
    model: str,
    provider: object | None = None,
    *,
    preferred_method: str | None = None,
) -> dict[str, str]:
    """Keyword arguments for ``with_structured_output`` when binding a schema for *model*.

    ``SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD`` wins, then the active provider's
    ``structured_output_method(model)`` hint, then an analyzer preference, else
    LangChain's default (no kwargs).

    Raises:
        ValueError: when the environment override or preference is not a known method.
    """
    if preferred_method is not None and preferred_method not in STRUCTURED_OUTPUT_METHODS:
        raise ValueError(
            "preferred structured output method must be one of "
            f"{', '.join(STRUCTURED_OUTPUT_METHODS)}; got {preferred_method!r}"
        )
    override = os.environ.get("SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD", "").strip().lower()
    if override:
        if override not in STRUCTURED_OUTPUT_METHODS:
            raise ValueError(
                "SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD must be one of "
                f"{', '.join(STRUCTURED_OUTPUT_METHODS)}; got {override!r}"
            )
        return {"method": override}
    if provider is None:
        provider = get_active_provider()
    hint = getattr(provider, "structured_output_method", None)
    method = hint(model) if callable(hint) else None
    if method:
        return {"method": method}
    method = preferred_method
    return {"method": method} if method else {}


def bind_structured_output(
    llm: object,
    schema: type,
    model: str,
    provider: object | None = None,
    *,
    preferred_method: str | None = None,
    preserve_text: str | None = None,
    force_method: str | None = None,
) -> object:
    """``llm.with_structured_output(schema)`` with the method *model* needs.

    A chat model restricted to ``toolChoice`` ``auto`` (Bedrock models that
    reject a forced tool call, or a ``ChatOpenAI`` with ``tool_choice``
    disabled) and bound with a tool method gets the tool call asked for in
    the prompt, and a prose answer raises :class:`StructuredOutputParseError`,
    which the analyzers retry like any other malformed structured response.

    ``force_method`` binds that method past the environment override and the
    provider hint. It exists only for the structured-output rejection
    fallback (:func:`bind_structured_output_fallback`): a gateway that
    rejects ``response_format`` has already shown the configured method does
    not work, so recovery must not re-read it.
    """
    from langchain_openai.chat_models.base import BaseChatOpenAI
    from openai import (
        ContentFilterFinishReasonError,
        LengthFinishReasonError,
        pydantic_function_tool,
    )

    if force_method is not None:
        if force_method not in STRUCTURED_OUTPUT_METHODS:
            raise ValueError(
                "forced structured output method must be one of "
                f"{', '.join(STRUCTURED_OUTPUT_METHODS)}; got {force_method!r}"
            )
        kwargs = {"method": force_method}
    else:
        if preferred_method is None:
            preferred_method = _gateway_output_preference(llm, model)
        kwargs = structured_output_kwargs(model, provider, preferred_method=preferred_method)
    if preserve_text is not None and not isinstance(llm, BaseChatModel):
        raise StructuredOutputParseError(
            "provider cannot verify lossless formatting", issue=ResponseIssue.FORMAT_CHANGED
        )
    unforced = _binds_unforced_tool_call(llm, kwargs.get("method"))
    include_raw = isinstance(llm, BaseChatModel)
    binding_kwargs: dict[str, Any] = dict(kwargs)
    if include_raw:
        # Preserve completion evidence before a parser discards it or fills defaults.
        binding_kwargs["include_raw"] = True
    wire_schema: type | dict[str, Any] = schema
    if isinstance(llm, BaseChatOpenAI) and kwargs.get("method") in (None, "json_schema"):
        # A Pydantic response format makes the SDK parse before we can inspect stop/refusal
        # evidence. The equivalent strict JSON schema leaves parsing at our shared boundary.
        assert issubclass(schema, BaseModel)
        wire_schema = {
            "name": schema.__name__,
            "strict": True,
            "parameters": pydantic_function_tool(schema)["function"]["parameters"],
        }
        binding_kwargs["strict"] = True
    structured = llm.with_structured_output(wire_schema, **binding_kwargs)  # type: ignore[attr-defined]
    if include_raw:
        tool = convert_to_openai_tool(schema)["function"]["name"]
        allow_wrapper = (
            chat_model_provider_name(llm) == "openai" and model == "azure/anthropic/claude-opus-5"
        )

        def check(result: object) -> object:
            if not isinstance(result, dict) or result.get("raw") is None:
                raise StructuredOutputParseError(
                    "model returned no response", issue=ResponseIssue.EMPTY
                )
            return validate_message(
                result["raw"],
                schema,
                tool=tool,
                require_tool=unforced or kwargs.get("method") == "function_calling",
                allow_json_wrapper=allow_wrapper,
                preserve_text=preserve_text,
            )

        def invoke(prompt: Any, config: RunnableConfig) -> object:
            try:
                return check(structured.invoke(prompt, config=config))
            except LengthFinishReasonError as exc:
                raise StructuredOutputParseError(
                    "model answer was cut short", issue=ResponseIssue.TRUNCATED
                ) from exc
            except ContentFilterFinishReasonError as exc:
                raise StructuredOutputParseError(
                    "model declined the assessment", issue=ResponseIssue.REFUSED
                ) from exc

        async def ainvoke(prompt: Any, config: RunnableConfig) -> object:
            try:
                return check(await structured.ainvoke(prompt, config=config))
            except LengthFinishReasonError as exc:
                raise StructuredOutputParseError(
                    "model answer was cut short", issue=ResponseIssue.TRUNCATED
                ) from exc
            except ContentFilterFinishReasonError as exc:
                raise StructuredOutputParseError(
                    "model declined the assessment", issue=ResponseIssue.REFUSED
                ) from exc

        checked = RunnableLambda(invoke, ainvoke)
        if unforced:
            return (
                RunnableLambda(
                    lambda prompt: append_prompt_instruction(
                        prompt, _TOOL_CALL_INSTRUCTION.format(tool=tool)
                    )
                )
                | checked
            )
        return checked
    if unforced:
        return _require_tool_call(structured, schema, include_raw=include_raw)
    if kwargs.get("method") == "function_calling" and not isinstance(
        structured, _StructuredAgentCLIModel
    ):
        return _validate_tool_call_result(structured, schema, include_raw=include_raw)
    return structured


def bind_structured_output_fallback(
    llm: object,
    schema: type,
    model: str,
    provider: object | None = None,
    *,
    preserve_text: str | None = None,
) -> object | None:
    """Rebind *schema* as an unforced tool call for gateways that reject ``json_schema``.

    Returns ``None`` when *llm* is not an OpenAI-compatible chat model: only
    those send ``response_format`` on the wire, so only they can hit this
    rejection.

    The copy disables ``tool_choice`` on the model, so LangChain binds the
    schema as a tool without forcing a specific call (``tool_choice`` stays
    ``auto`` on the wire) and :func:`bind_structured_output` asks for the
    call in the prompt. That is the shape DeepSeek accepts: plain
    ``method="function_calling"`` still forces one named tool call, which
    DeepSeek rejects the same way, so a method-only retry cannot recover.
    """
    from langchain_openai.chat_models.base import BaseChatOpenAI

    if not isinstance(llm, BaseChatOpenAI):
        return None
    disabled = getattr(llm, "disabled_params", None)
    merged = {**(disabled if isinstance(disabled, dict) else {}), "tool_choice": None}
    try:
        unforced_llm = llm.model_copy(update={"disabled_params": merged})
    except Exception:
        return None
    return bind_structured_output(
        unforced_llm,
        schema,
        model,
        provider,
        force_method="function_calling",
        preserve_text=preserve_text,
    )


def _binds_unforced_tool_call(llm: object, method: str | None) -> bool:
    """``True`` when *method* binds the schema as a tool *llm* is not forced to call.

    ``ChatBedrockConverse`` binds a tool by default; ``ChatOpenAI`` defaults to
    ``json_schema``, so its ``tool_choice``-disabled form needs an explicit
    ``function_calling``.
    """
    if getattr(llm, "supports_tool_choice_values", None) == ("auto",):
        return method in (None, "function_calling")
    disabled = getattr(llm, "disabled_params", None)
    return (
        method == "function_calling"
        and isinstance(disabled, dict)
        and "tool_choice" in disabled
        and disabled["tool_choice"] is None
    )


_TOOL_CALL_INSTRUCTION = (
    "Report your result by calling the {tool} tool exactly once. Do not answer in prose."
)


def _require_tool_call(
    structured: Runnable, schema: type, *, include_raw: bool = False
) -> Runnable:
    """Ask for the tool call in the prompt and fail closed when it does not happen."""
    tool = (
        convert_to_openai_tool(schema)["function"]["name"]
        if include_raw
        else schema.__name__
        if isinstance(schema, type)
        else "response"
    )

    def _ask(prompt: PromptInput) -> PromptInput:
        return append_prompt_instruction(prompt, _TOOL_CALL_INSTRUCTION.format(tool=tool))

    return RunnableLambda(_ask) | _validate_tool_call_result(
        structured, schema, include_raw=include_raw
    )


def _validate_tool_call_result(
    structured: Runnable, schema: type, *, include_raw: bool = False
) -> Runnable:
    """Validate forced/auto tool results without changing the bound model prompt."""
    tool = (
        convert_to_openai_tool(schema)["function"]["name"]
        if include_raw
        else schema.__name__
        if isinstance(schema, type)
        else "response"
    )

    def _check(result: object) -> object:
        if include_raw:
            if not isinstance(result, dict):
                raise StructuredOutputParseError(f"model returned invalid {tool} tool output")
            raw = result.get("raw")
            calls = getattr(raw, "tool_calls", None)
            if (
                not isinstance(calls, list)
                or len(calls) != 1
                or calls[0].get("name") != tool
                or getattr(raw, "invalid_tool_calls", None)
            ):
                raise StructuredOutputParseError(
                    f"model must return exactly one valid {tool} tool call"
                )
            error = result.get("parsing_error")
            if error is not None:
                raise StructuredOutputParseError(
                    f"model returned invalid {tool} tool arguments"
                ) from error
            result = result.get("parsed")
        if result is None:
            raise StructuredOutputParseError(
                f"model answered in prose instead of calling the {tool} tool"
            )
        return result

    def _invoke(prompt: Any, config: RunnableConfig) -> object:
        try:
            return _check(structured.invoke(prompt, config=config))
        except OutputParserException as exc:
            raise StructuredOutputParseError(
                f"model returned invalid {tool} tool arguments"
            ) from exc

    async def _ainvoke(prompt: Any, config: RunnableConfig) -> object:
        try:
            return _check(await structured.ainvoke(prompt, config=config))
        except OutputParserException as exc:
            raise StructuredOutputParseError(
                f"model returned invalid {tool} tool arguments"
            ) from exc

    return RunnableLambda(_invoke, _ainvoke)


def get_chat_model(
    model: str | None = None, *, timeout: float | None = None
) -> BaseChatModel | AgentCLIChatModel:
    """Return a chat model for the active provider.

    For CLI providers (``claude_cli``, ``codex_cli``, ``gemini_cli``,
    ``opencode_cli``) this returns an :class:`AgentCLIChatModel` adapter
    backed by the provider's ``complete()`` subprocess transport — so the
    LLM analyzers (which use ``.invoke()`` and ``.with_structured_output()``)
    work with no API key.

    For HTTP providers it delegates to
    :func:`skillspector.providers.create_chat_model`, which uses the
    provider's own native client (e.g. ``ChatAnthropic`` for Anthropic) with
    an ``OPENAI_API_KEY`` / ``ChatOpenAI`` fallback.

    Raises:
        ValueError: when an HTTP provider has no API key configured.
    """
    provider = get_active_provider()
    if has_cli_capability(provider):
        # Every CLI call is a full agent session on the user's plan. Warn here,
        # before the analyzers fan out; the scan path only probes availability
        # from the report node, after the calls have run.
        warn_session_cost = getattr(provider, "warn_session_cost", None)
        if callable(warn_session_cost):
            warn_session_cost()
        resolved_model = model or provider.resolve_model()
        chat_model = AgentCLIChatModel(
            provider,
            resolved_model,
            get_max_output_tokens(resolved_model),
            timeout,
        )
        register_chat_model_provider(chat_model, provider)
        return chat_model

    model = model or _resolve_default_chat_model()
    chat_model, effective_provider = create_chat_model_with_provider(
        model=model,
        max_tokens=get_max_output_tokens(model),
        timeout=timeout if timeout is not None else 120,
    )
    register_chat_model_provider(chat_model, effective_provider)
    return chat_model


def _invoke_with_usage(
    runnable: object, prompt: PromptInput, collector: InferenceUsageCollector
) -> object:
    """Invoke a LangChain runnable with telemetry without changing CLI adapters."""
    if isinstance(runnable, Runnable):
        return runnable.invoke(prompt, config={"callbacks": [collector]})
    if isinstance(runnable, _StructuredAgentCLIModel):
        return runnable.invoke_with_usage(prompt, collector)
    invoke_with_usage = getattr(type(runnable), "invoke_with_usage", None)
    if callable(invoke_with_usage):
        return invoke_with_usage(runnable, prompt, collector)
    if isinstance(runnable, AgentCLIChatModel):
        response = runnable.invoke(prompt)
        collector.mark_response_received()
        return response
    return runnable.invoke(prompt)  # type: ignore[attr-defined]


async def _ainvoke_with_usage(
    runnable: object, prompt: PromptInput, collector: InferenceUsageCollector
) -> object:
    """Async counterpart to :func:`_invoke_with_usage`."""
    if isinstance(runnable, Runnable):
        return await runnable.ainvoke(prompt, config={"callbacks": [collector]})
    if isinstance(runnable, _StructuredAgentCLIModel):
        return await runnable.ainvoke_with_usage(prompt, collector)
    ainvoke_with_usage = getattr(type(runnable), "ainvoke_with_usage", None)
    if callable(ainvoke_with_usage):
        return await ainvoke_with_usage(runnable, prompt, collector)
    if isinstance(runnable, AgentCLIChatModel):
        response = await runnable.ainvoke(prompt)
        collector.mark_response_received()
        return response
    return await runnable.ainvoke(prompt)  # type: ignore[attr-defined]


def new_inference_usage_collector(
    *, node: str, request_kind: str, model: str, chat_model: object | None = None
) -> InferenceUsageCollector:
    """Build a collector labeled with the provider that will handle the call."""
    effective_provider = (
        chat_model_provider_name(chat_model) if chat_model is not None else None
    ) or provider_name(get_active_provider())
    return InferenceUsageCollector(
        node=node,
        request_kind=request_kind,
        provider=effective_provider,
        requested_model=model,
        requested_controls=chat_model_requested_controls(chat_model),
        forwarded_controls=chat_model_controls(chat_model),
    )


def chat_completion(
    prompt: str,
    *,
    model: str | None = None,
    usage_collector: InferenceUsageCollector | None = None,
    node: str = "chat_completion",
    request_kind: str = "chat_completion",
    timeout: float | None = None,
) -> str:
    """Request a single chat completion and return the assistant content.

    Routes through :func:`get_chat_model`, which dispatches to the CLI adapter
    for CLI providers and to the provider's native chat model for HTTP providers.

    Uses ``.text`` when available (real LangChain ``BaseMessage`` objects,
    which normalise content blocks to a single string) and falls back to
    ``.content`` for the CLI adapter's ``_AgentCLIMessage``.
    """
    chat_model = get_chat_model(model=model, timeout=timeout)
    active_provider = get_active_provider()
    resolved_model = str(
        model
        or getattr(chat_model, "model_name", None)
        or getattr(chat_model, "model", None)
        or active_provider.resolve_model()
    )
    collector = usage_collector or new_inference_usage_collector(
        node=node,
        request_kind=request_kind,
        model=resolved_model,
        chat_model=chat_model,
    )
    effective_provider = chat_model_provider_name(chat_model)
    if usage_collector is not None:
        if effective_provider is not None:
            collector.set_provider(effective_provider)
        collector.set_controls(
            chat_model_requested_controls(chat_model),
            chat_model_controls(chat_model),
        )
    response = _invoke_with_usage(chat_model, prompt, collector)
    if hasattr(response, "text"):
        return response.text  # type: ignore[union-attr]
    return response.content or ""  # type: ignore[union-attr]


def run_async(coroutine: Coroutine) -> Any:
    """
    Run an async coroutine in a synchronous context, even if there's already a running event loop.

    This function safely handles nested event loop scenarios (e.g. Jupyter Notebooks, FastAPI,
    LangGraph Studio) by offloading the coroutine execution to a separate thread with its own
    event loop when a running loop is detected.

    Args:
        coroutine: The async coroutine to run

    Returns:
        The result of the coroutine execution

    Raises:
        Any exception raised by the coroutine is re-raised as-is
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coroutine)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        return executor.submit(asyncio.run, coroutine).result()
