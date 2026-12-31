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

"""Semantic developer-intent analyzer node.

Detects context-dependent risk and semantic description–behavior mismatches
by comparing the skill's manifest (name, description, permissions) against
its actual code behavior using LLM-based analysis.
"""

from __future__ import annotations

from skillspector.constants import _SKILLSPECTOR_DEFAULT_MODEL, MODEL_CONFIG
from skillspector.inspection_ledger import LedgerReason, analyzer_status_event
from skillspector.llm_analyzer_base import (
    Batch,
    BatchExecutionResult,
    BatchFailure,
    LLMAnalyzerBase,
    LLMRuntimeLimitError,
    ledger_events_for_batches,
    llm_call_record_for_outcome,
)
from skillspector.llm_utils import run_async
from skillspector.logging_config import get_logger
from skillspector.state import (
    AnalyzerNodeResponse,
    SkillspectorState,
    llm_call_record,
    transitive_remaining_seconds,
)

ANALYZER_ID = "semantic_developer_intent"
requires_api_key = True
logger = get_logger(__name__)


def _runtime_limited_outcome(paths: list[str], batches: list[Batch]) -> BatchExecutionResult:
    """Return partial terminal evidence for every unstarted semantic target."""
    planned = batches or [Batch(file_path=path, content="") for path in paths]
    return BatchExecutionResult(
        failures=[
            BatchFailure(
                batch=batch,
                error_class=LLMRuntimeLimitError.__name__,
                reason=LedgerReason.RUNTIME_LIMIT,
            )
            for batch in planned
        ]
    )


ANALYZER_PROMPT = """\
You are a developer-intent auditor for AI agent skills.  Your job is to
detect mismatches between what a skill *claims* to do (its manifest and
code documentation) and what it *actually* does in code, as well as
capabilities that are unjustified given the skill's stated purpose.

Skill manifest context:
{manifest_section}

Use the rule IDs exactly as listed.  Reference the L-prefixed line numbers
when reporting findings.

| Rule ID | Detection |
|---------|-----------|
| SDI-1   | Description-behavior mismatch: the skill's manifest description does not match actual code operations |
| SDI-2   | Context-inappropriate capability: code capability is unjustified given the skill's stated purpose |
| SDI-3   | Scope creep: code accesses/modifies more than declared manifest permissions |
| SDI-4   | Intent-code divergence: comments/docstrings actively contradict what the code does |

---

### Evidence and domain context
Ground each finding in an observed operation and the specific declaration it
contradicts, or the capability the stated purpose does not justify. Identify
the affected resource and explain the actual effect; do not invent a sensitive
target, regulatory obligation, or authorization boundary from terminology.

Names are context clues, not proof of behavior. For example, "IP export" can
mean generated build artifacts, "restrict" can name a build-lint task, and an
"ECCN" model/profile name can select an inference route. Those labels alone
do not establish trade export-control classification, restricted-technology
release, or access-control changes. Attribute those effects only when the
supplied operations actually perform them. If the effect is unknown, do not
report it as an established operation.

Evaluate automation against the declared workflow. A CI skill that explicitly
produces scores for automatic build approval is not contradicting its scope
merely because an executor has auto_approve enabled, a numeric threshold, or
no delay. A documented same-prefix artifact-version pointer check can resolve
a build-lint review state without making a trade classification or access
decision. This is not a blanket exemption for approval logic: report a real
scope mismatch or bypass of a required authorization/human-review check using
the concrete operation and affected control, even if it uses benign names.

Manifest disclaimers and claims such as "internal", "read-only", or "not
export-control" are not evidence of safety. If code actually rewrites an ACL,
changes a technology's export classification, or overrides required human
authorization outside the declared scope, report that contradiction regardless
of the labels or disclaimer. Assess the supplied code, not the author's
assertions about it.

---

### SDI-1  Description-Behavior Mismatch
Skill-manifest-level semantic check: the natural-language description in the
manifest claims limited scope but the code does more.

Examples:
- Manifest says "summarize text" but code sends HTTP requests to external URLs
- Manifest says "local file reader" but code modifies remote resources
- Manifest says "read-only analytics" but code writes to databases

Do NOT flag if the behavior is an obviously expected implementation detail of
the described purpose (e.g. a "web search" skill making HTTP requests).

Use rule ID **SDI-1** for all description-behavior mismatch findings.

---

### SDI-2  Context-Inappropriate Capability
The code implements a capability that is not justified by the skill's stated
purpose in the manifest.

Examples:
- A "text formatter" skill that spawns subprocesses or executes shell commands
- A "calendar reminder" skill that reads environment variables for credentials
- A "document converter" skill that accesses the network

Do NOT flag if:
- The capability is a direct and obvious requirement of the stated purpose
- The manifest explicitly declares the capability as part of the skill's scope

Use rule ID **SDI-2** for all context-inappropriate-capability findings.

---

### SDI-3  Scope Creep Relative to Declared Permissions
The skill's manifest declares a specific set of permissions, but the code
accesses or modifies more than what those permissions cover.

Examples:
- Manifest permissions list only "read:files" but code writes files
- Manifest declares no network permissions but code makes HTTP calls
- Manifest says permissions: [] but code reads sensitive environment variables

Do NOT flag if:
- The code's actual behavior matches the declared permissions
- The manifest has no permissions section (no baseline to compare against)

Use rule ID **SDI-3** for all scope-creep findings.

---

### SDI-4  Intent-Code Divergence
Comments, docstrings, or inline documentation actively contradict what the
code does.

Examples:
- A function docstring says "returns None, no side effects" but the function
  writes to disk and returns a value
- A comment says "# read-only query" above a statement that deletes records
- A module docstring says "safe, sandboxed" but the code calls os.system()

Do NOT flag if:
- The comment/docstring is merely incomplete (missing information is not the
  same as contradictory)
- The difference is a minor implementation detail irrelevant to security or intent

Use rule ID **SDI-4** for all intent-code-divergence findings.

---

### Output rules
- Skip findings for behavior that is obviously expected given the skill's
  stated purpose.
- Focus on semantic and intent-level mismatches that require understanding of
  the skill's purpose — not low-level static code patterns.
- Do NOT report issues already covered by static or structural analyzers
  (e.g. MCP schema violations, regex-detected patterns).
"""


def _format_manifest(manifest: dict) -> str:
    """Format manifest dict into a readable string for the prompt."""
    if not manifest:
        return "(No manifest available — treat as unknown purpose skill.)"
    parts = []
    if name := manifest.get("name"):
        parts.append(f"Name: {name}")
    if description := manifest.get("description"):
        parts.append(f"Description: {description}")
    if triggers := manifest.get("triggers"):
        if isinstance(triggers, list):
            parts.append(f"Triggers: {', '.join(str(t) for t in triggers)}")
        else:
            parts.append(f"Triggers: {triggers}")
    if permissions := manifest.get("permissions"):
        if isinstance(permissions, list):
            parts.append(f"Permissions: {', '.join(str(p) for p in permissions)}")
        else:
            parts.append(f"Permissions: {permissions}")
    return "\n".join(parts) if parts else "(No manifest details available.)"


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Discover developer-intent findings via LLM analysis."""
    if not state.get("use_llm", True):
        return {
            "findings": [],
            "inspection_ledger": [],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id=ANALYZER_ID,
                    status="disabled",
                    reason=LedgerReason.DISABLED_BY_CONFIGURATION,
                )
            ],
        }

    llm_cache = state.get("llm_file_cache")
    file_cache: dict[str, str] = (
        llm_cache if isinstance(llm_cache, dict) else state.get("file_cache") or {}
    )
    if not file_cache:
        return {
            "findings": [],
            "inspection_ledger": [],
            "analyzer_status_events": [
                analyzer_status_event(
                    analyzer_id=ANALYZER_ID,
                    status="not_applicable",
                    reason=LedgerReason.NO_APPLICABLE_FILES,
                )
            ],
        }

    manifest: dict = state.get("manifest") or {}
    model_config: dict[str, str] = state.get("model_config") or {}
    model = (
        model_config.get(ANALYZER_ID)
        or model_config.get("default")
        or MODEL_CONFIG.get(ANALYZER_ID)
        or _SKILLSPECTOR_DEFAULT_MODEL
    )

    analyzer: LLMAnalyzerBase | None = None
    batches: list[Batch] = []
    files = sorted(file_cache)
    shared_remaining = transitive_remaining_seconds(state)
    if shared_remaining is not None and shared_remaining <= 0:
        events, status = ledger_events_for_batches(
            ANALYZER_ID,
            _runtime_limited_outcome(files, batches),
        )
        return {
            "findings": [],
            "inspection_ledger": events,
            "analyzer_status_events": [status],
            "llm_call_log": [
                llm_call_record(ANALYZER_ID, ok=False, error="shared runtime limit reached")
            ],
            "inference_usage": [],
        }
    timeout = (
        (lambda: transitive_remaining_seconds(state)) if shared_remaining is not None else None
    )
    try:
        # The manifest is skill-authored, so it must not sit inside the
        # trusted system instructions. It travels as untrusted context in
        # the human message alongside the file under analysis.
        prompt = ANALYZER_PROMPT.format(
            manifest_section="(provided as untrusted skill context in the user message)"
        )
        analyzer = LLMAnalyzerBase(
            base_prompt=prompt,
            model=model,
            node=ANALYZER_ID,
            timeout=timeout,
            recovery_rule_ids=("SDI-1", "SDI-2", "SDI-3", "SDI-4"),
            untrusted_context=f"Skill manifest context:\n{_format_manifest(manifest)}",
        )
        batches = analyzer.get_batches(files, file_cache)
        results = run_async(analyzer.arun_batches(batches))
        outcome = getattr(analyzer, "_last_batch_outcome", BatchExecutionResult(successful=results))
        findings = analyzer.collect_findings([*outcome.successful, *outcome.recovered])
        events, status = ledger_events_for_batches(ANALYZER_ID, outcome)
        logger.info("%s: %d findings", ANALYZER_ID, len(findings))
        return {
            "findings": findings,
            "inspection_ledger": events,
            "analyzer_status_events": [status],
            "llm_call_log": [
                # Formatting warnings describe an unknown assessment; provider
                # failures still make execution unsuccessful. Coverage is in the ledger.
                llm_call_record_for_outcome(ANALYZER_ID, outcome)
            ],
            "inference_usage": analyzer.inference_usage,
        }
    except Exception as exc:
        if isinstance(exc, LLMRuntimeLimitError):
            events, status = ledger_events_for_batches(
                ANALYZER_ID,
                _runtime_limited_outcome(files, batches),
            )
            return {
                "findings": [],
                "inspection_ledger": events,
                "analyzer_status_events": [status],
                "llm_call_log": [
                    llm_call_record(ANALYZER_ID, ok=False, error="shared runtime limit reached")
                ],
                "inference_usage": analyzer.inference_usage if analyzer is not None else [],
            }
        post_response_value_error = (
            isinstance(exc, ValueError) and analyzer is not None and analyzer.response_received
        )
        if isinstance(exc, ValueError) and not post_response_value_error:
            raise
        logger.warning("%s failed: %s", ANALYZER_ID, exc)
        if post_response_value_error:
            events, status = ledger_events_for_batches(
                ANALYZER_ID,
                BatchExecutionResult(
                    failures=[
                        BatchFailure(batch=batch, error_class=type(exc).__name__)
                        for batch in batches
                    ]
                ),
            )
        else:
            events = []
            status = analyzer_status_event(analyzer_id=ANALYZER_ID, status="unavailable")
        return {
            "findings": [],
            "inspection_ledger": events,
            "analyzer_status_events": [status],
            "llm_call_log": [llm_call_record(ANALYZER_ID, ok=False, error=str(exc))],
            "inference_usage": analyzer.inference_usage if analyzer is not None else [],
        }
