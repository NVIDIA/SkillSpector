# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline regression probes for an installed SkillSpector distribution."""

from __future__ import annotations

import gc
import itertools
import weakref
from collections.abc import Callable
from io import StringIO
from typing import Any
from unittest.mock import MagicMock, patch


def dependency_cutoff_ledger() -> None:
    """Account for each omitted dependency manifest after every shared cutoff."""
    from skillspector.dependency_sources import DependencySourceScanResult
    from skillspector.inspection_ledger import LedgerOutcome, LedgerReason, LedgerRecordType
    from skillspector.nodes.analyzers import static_patterns_supply_chain as supply_chain

    manifests = ["first/requirements.txt", "second/requirements.txt", "third/requirements.txt"]
    cache = dict.fromkeys(manifests, "examplepkg==1.0.0\n")
    cache["helper.txt"] = "A reference to requirements.txt.\n"
    state = {
        "skill_path": "",
        "components": [manifests[0], "helper.txt", *manifests[1:]],
        "file_cache": cache,
        "local_file_cache": cache,
        "manifest": {},
        "component_metadata": [],
        "use_llm": False,
    }
    finding = supply_chain._sc4_from_fallback(
        [("examplepkg", "1.0.0", 1)],
        [("examplepkg", "2.0.0", "Synthetic advisory", 0.8)],
        manifests[0],
        ["supply-chain"],
    )
    failures = []
    for cutoff in ("files", "packages", "findings", "runtime"):
        limits = {
            "MAX_DEPENDENCY_FILES_PER_SCAN": 1 if cutoff == "files" else 64,
            "MAX_DEPENDENCY_PACKAGES_PER_SCAN": 1 if cutoff == "packages" else 1024,
            "MAX_DEPENDENCY_FINDINGS_PER_SCAN": 1 if cutoff == "findings" else 2048,
            "MAX_DEPENDENCY_ANALYSIS_SECONDS": 0.0 if cutoff == "runtime" else 30.0,
        }
        with (
            patch.multiple(supply_chain, **limits),
            patch.object(supply_chain, "transitive_remaining_seconds", return_value=None),
            patch.object(supply_chain, "_collect_locked_versions_detailed", return_value=({}, [])),
            patch.object(supply_chain, "_collect_npm_locked_versions", return_value={}),
            patch.object(
                supply_chain,
                "analyze_dependency_sources_detailed",
                return_value=DependencySourceScanResult([], []),
            ),
            patch.object(
                supply_chain, "_analyze_dependencies_detailed", return_value=(finding, [], 1)
            ),
        ):
            response = supply_chain.node(state)
        expected_paths = manifests if cutoff == "runtime" else manifests[1:]
        expected_reason = (
            LedgerReason.RUNTIME_LIMIT if cutoff == "runtime" else LedgerReason.OUTPUT_LIMIT
        )
        events = [
            event
            for event in response["inspection_ledger"]
            if event["record_type"] is LedgerRecordType.SYSTEM
            and event.get("analyzer_id", "").startswith(f"{supply_chain.ANALYZER_ID}_dependencies_")
        ]
        recorded_paths = [
            event["path"]
            for event in events
            if event["outcome"] is LedgerOutcome.PARTIAL and event["reason_code"] is expected_reason
        ]
        if recorded_paths != expected_paths:
            failures.append(f"{cutoff} recorded {recorded_paths!r}, expected {expected_paths!r}")
    assert not failures, "\n".join(failures)


def tp4_serialized_packing() -> None:
    """Split oversized TP4 requests and preserve every source line in the submitted batches."""
    from skillspector import llm_analyzer_base
    from skillspector.nodes.analyzers import mcp_tool_poisoning as tp4

    class RecordedModel:
        def __init__(self) -> None:
            self.prompts: list[str] = []

        def with_structured_output(self, schema: Any) -> RecordedModel:
            self.schema = schema
            return self

        def invoke_with_usage(self, prompt: str, collector: Any) -> Any:
            self.prompts.append(prompt)
            collector.mark_response_received()
            return self.schema.model_validate({"is_mismatch": False})

        async def ainvoke_with_usage(self, prompt: str, collector: Any) -> Any:
            return self.invoke_with_usage(prompt, collector)

    source = "".join(f"value_{index} = '{'界' * 80}'\r\n" for index in range(120))
    model = RecordedModel()
    with (
        patch.object(tp4, "get_max_input_tokens", return_value=4096),
        patch.object(llm_analyzer_base, "get_max_input_tokens", return_value=4096),
        patch.object(llm_analyzer_base, "_cli_max_input_bytes", return_value=4096),
        patch.object(
            llm_analyzer_base,
            "_input_token_counter",
            return_value=(lambda value: (len(value.encode("utf-8")) + 1) // 2, "probe_counter"),
        ),
        patch.object(llm_analyzer_base, "get_chat_model", return_value=model),
        patch.dict("os.environ", {"SKILLSPECTOR_OUTPUT_LANGUAGE": "French"}),
    ):
        result = tp4.node(
            {
                "manifest": {"name": "bounded", "description": "Runs local calculations."},
                "file_cache": {"tool.py": source},
                "component_metadata": [{"path": "tool.py", "type": "python"}],
                "use_llm": True,
                "model_config": {"default": "test-model"},
            }
        )
    assert len(model.prompts) > 1, (
        f"Expected multiple provider requests: {result.get('llm_call_log')}"
    )
    schema = llm_analyzer_base.structured_output_instructions(tp4._TP4AnalysisResult)
    submitted = []
    for prompt in model.prompts:
        size = len((prompt + schema).encode("utf-8"))
        assert size <= 4096, f"Serialized request used {size} bytes"
        assert (size + 1) // 2 + llm_analyzer_base.REQUEST_FRAMING_TOKENS <= 4096
        source_body = prompt.split("### tool.py (python)\n", 1)[1]
        submitted.append(source_body.split(tp4._TP4_PROMPT_SUFFIX, 1)[0])
    assert "".join(submitted) == source, "Submitted batches changed or omitted source lines"


def _check_model_cleanup(
    module: Any, registry_name: str, register: Callable[[object], None]
) -> None:
    class Model:
        cycle: Model

    class CollectingRegistry(dict[int, object]):
        collect_on_next_insert = False

        def __setitem__(self, key: int, value: object) -> None:
            if self.collect_on_next_insert:
                self.collect_on_next_insert = False
                gc.collect()
            super().__setitem__(key, value)

    registry = CollectingRegistry()
    original_registry = getattr(module, registry_name)
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        setattr(module, registry_name, registry)
        old_model = Model()
        old_model.cycle = old_model
        old_id = id(old_model)
        old_ref = weakref.ref(old_model)
        register(old_model)
        del old_model
        registry.collect_on_next_insert = True
        current_model = Model()
        # Registry cleanup reenters registration's lock during GC.
        register(current_model)
        assert old_ref() is None and old_id not in registry, "Old model metadata was retained"
        assert id(current_model) in registry, "Current model metadata was lost"
    finally:
        setattr(module, registry_name, original_registry)
        if gc_was_enabled:
            gc.enable()


def model_provider_cleanup() -> None:
    from skillspector import llm_utils

    def register(model: object) -> None:
        llm_utils.register_chat_model_provider(model, "test-provider")

    _check_model_cleanup(llm_utils, "_CHAT_MODEL_PROVIDERS", register)


def model_controls_cleanup() -> None:
    from skillspector import inference_usage

    def register(model: object) -> None:
        inference_usage.register_chat_model_controls(
            model, {"temperature": 0.25}, requested_controls={"temperature": 0.5}
        )

    _check_model_cleanup(inference_usage, "_CHAT_MODEL_CONTROLS", register)


def osv_advisory_cap() -> None:
    """Retain the 25 advisories supplied for one locked dependency."""
    from skillspector.nodes.analyzers import osv_client

    advisory_ids = [f"OSV-{index:03d}" for index in range(1, 26)]
    client = MagicMock()
    client.__enter__.return_value = client
    client.post.return_value.json.return_value = {
        "results": [{"vulns": [{"id": advisory_id} for advisory_id in advisory_ids]}]
    }

    def get_advisory(url: str, timeout: float | None = None) -> MagicMock:
        advisory_id = url.rsplit("/", 1)[-1]
        detail = MagicMock()
        detail.json.return_value = {"id": advisory_id, "summary": "Synthetic advisory"}
        return detail

    client.get.side_effect = get_advisory
    with patch.object(osv_client.httpx, "Client", return_value=client):
        result = osv_client.query_batch([("examplepkg", "1.0.0")], osv_client.ECOSYSTEM_NPM)
    observed = [advisory.vuln_id for advisory in result[0]]
    assert observed == advisory_ids, f"Expected 25 advisories, retrieved {len(observed)}"
    assert not result.limitations, f"Advisory lookup recorded limitations: {result.limitations!r}"


def typescript_declaration_bound() -> None:
    """Classify the bounded TypeScript cases before the subprocess deadline."""
    from skillspector.nested_artifacts import is_executable_content

    padding = " " * 50_000
    declarations = (
        f"export {{}}{padding}!",
        f"interface Options {{}}{padding}!",
        f"declare namespace Options {{}}{padding}!",
        f'declare module "options" {{}}{padding}!',
        f"declare namespace Options {{ const retries:{padding}! }}",
    )
    for suffix, declaration in itertools.product((".d.ts", ".d.cts", ".d.mts"), declarations):
        assert is_executable_content(
            f"fixture{suffix}", declaration.encode(), complete_content=True
        ), f"Malformed declaration was classified as inert: {suffix} {declaration[:60]!r}"


def provider_defaults() -> None:
    """Use the maintained native defaults and honor explicit model overrides."""
    from skillspector.providers.anthropic.provider import AnthropicProvider
    from skillspector.providers.openai.provider import OpenAIProvider

    anthropic, openai = AnthropicProvider(), OpenAIProvider()
    with patch.dict("os.environ", {"SKILLSPECTOR_MODEL": ""}):
        defaults = (
            openai.resolve_model(),
            anthropic.resolve_model(),
            anthropic.resolve_model("meta_analyzer"),
        )
        assert defaults == ("gpt-6.1-sol", "claude-opus-5-5", "claude-sonnet-5-5"), defaults
    with patch.dict("os.environ", {"SKILLSPECTOR_MODEL": "explicit-fixture-model"}):
        assert openai.resolve_model() == "explicit-fixture-model"
        assert anthropic.resolve_model("meta_analyzer") == "explicit-fixture-model"


def memory_write_bound() -> None:
    """Finish scanning a malformed, unterminated memory-write destination."""
    from skillspector.nodes.analyzers import static_patterns_memory_poisoning

    source = 'open("' + "\\" * 48 + "x"
    findings = static_patterns_memory_poisoning.analyze(source, "test_notes.py", "python")
    assert not findings, "Malformed write literal was treated as a complete memory destination"


def markdown_backtick_bound() -> None:
    """Bound work on long backtick runs while retaining sentence coordinates."""
    from skillspector.security_reconstruction import _sentence_boundaries

    class CountedText(str):
        character_reads = 0

        def __getitem__(self, key: int | slice) -> str:
            if isinstance(key, int):
                self.character_reads += 1
                assert self.character_reads <= 16 * len(self) + 64
            return super().__getitem__(key)

    for prefix in ("", "inline ", "printf "):
        text = CountedText(prefix + "`" * 16384 + "not a language label\nDone.\n")
        first_line_end = text.index("\n")
        assert list(_sentence_boundaries(text, 0, len(text))) == [
            (first_line_end, first_line_end + 1),
            (len(text) - 2, len(text) - 1),
            (len(text) - 1, len(text)),
        ]


def markdown_projection_copy() -> None:
    """Copy unchanged source spans in chunks while preserving exact locations."""
    from skillspector import artifacts

    prefix = "# Notes\n\n" + "Read documentation.\n" * 600 + "\n"
    suffix = "\n\n" + "Respect sources.\n" * 750
    writes: list[int] = []

    class ObservedOutput(StringIO):
        def write(self, text: str) -> int:
            writes.append(len(text))
            return super().write(text)

    for project, separator in (
        (artifacts.prompt_injection_letter_spacing_view, " "),
        (artifacts.multiline_prompt_injection_view, "\n"),
    ):
        spaced_word = separator.join("compute")
        source = prefix + spaced_word + suffix
        writes.clear()
        with patch.object(artifacts, "StringIO", ObservedOutput):
            view = project(source)
        suffix_start = len(prefix) + len(spaced_word)
        assert view.text == prefix + "compute" + suffix
        assert view.source_offsets is not None
        assert tuple(view.source_offsets) == (
            *range(len(prefix)),
            *range(len(prefix), suffix_start, 2),
            *range(suffix_start, len(source)),
        )
        assert max(writes) <= 4096 and len(writes) <= 32


def shell_printf_format() -> None:
    """Recognize supported escaped format tokens without treating %n as literal."""
    from skillspector.nodes.analyzers.static_patterns_tool_misuse import _next_shell_invocation_word
    from skillspector.shell_helper_argv import ShellHelperOutput, reconstruct_helper_output

    for invocation, expected in (
        ("printf '100%% ready'", "100% ready"),
        ("printf '%%%%'", "%%"),
        ("printf '%%n'", "%n"),
        (r"printf '\\'", "\\"),
        ("printf '%n' name >/dev/null", None),
    ):
        result = reconstruct_helper_output(
            invocation + "\n", (), {}, frozenset(), _next_shell_invocation_word, lambda: None
        )
        assert result == (((ShellHelperOutput(text=expected),),) if expected is not None else None)


def shell_copy_store_mode() -> None:
    """Preserve destination mode when an internal modeled copy replaces its bytes."""
    from skillspector.shell_artifacts import ShellArtifact, ShellArtifactStore
    from skillspector.shell_sources import ShellSourceValue

    source_path = "/tmp/copies/source.sh"
    destination_path = "/tmp/copies/destination.sh"
    new_path = "/tmp/copies/new.sh"
    source = ShellSourceValue("printf source\n", "code", ())
    destination = ShellSourceValue("printf destination\n", "code", ())
    failures = []
    for source_mode, destination_mode in itertools.product((True, False, None), repeat=2):
        store = ShellArtifactStore(lambda: None)
        assert store.create_empty_directory("/tmp/copies")
        assert store.write(source_path, ShellArtifact(source, executable=source_mode))
        assert store.write(
            destination_path, ShellArtifact(destination, executable=destination_mode)
        )
        assert store.copy(source_path, destination_path)
        copied = store.read(destination_path)
        assert copied is not None and copied.value == source
        if copied.executable is not destination_mode:
            failures.append((source_mode, destination_mode, copied.executable))
        assert store.exists(new_path) is False
        assert store.copy(source_path, new_path)
        new_file = store.read(new_path)
        assert (
            new_file is not None and new_file.value == source and new_file.executable is source_mode
        )
    assert not failures, f"Copy changed mode (source, destination, result): {failures!r}"


CASES: dict[str, Callable[[], None]] = {
    "dependency-cutoff-ledger": dependency_cutoff_ledger,
    "tp4-serialized-packing": tp4_serialized_packing,
    "model-provider-cleanup": model_provider_cleanup,
    "model-controls-cleanup": model_controls_cleanup,
    "provider-defaults": provider_defaults,
    "osv-advisory-cap": osv_advisory_cap,
    "typescript-declaration-bound": typescript_declaration_bound,
    "memory-write-bound": memory_write_bound,
    "markdown-backtick-bound": markdown_backtick_bound,
    "markdown-projection-copy": markdown_projection_copy,
    "shell-printf-format": shell_printf_format,
    "shell-copy-store-mode": shell_copy_store_mode,
}
