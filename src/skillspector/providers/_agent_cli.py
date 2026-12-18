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

"""Hardened subprocess helper for agent CLI providers (claude, codex, gemini).

This is the single security chokepoint for all agent-CLI calls. Per-CLI
knowledge (argv, output parsing, auth check) lives in a small ``CliSpec``
registry (see ``_REGISTRY`` / "HOW TO ADD A NEW AGENT CLI" below); the
security core is CLI-agnostic. Every call goes through :func:`run_agent_cli`
which enforces:

- **No shell**: ``shell=False`` with an explicit argv list.
- **Untrusted content via stdin only**: the prompt (which may contain
  adversarial skill content) is written to the process stdin, never
  injected into argv.
- **Capability stripping** (per-binary): tools disabled, MCP disabled,
  no extra directories, deny permission mode (claude). Codex is disabled
  until a complete no-tools policy is verified.  ``--dangerously-skip-permissions`` is NEVER used.
- **Environment scrubbing**: API keys, SSH keys, cloud credentials, and
  other secrets are stripped from the child environment.
- **Timeout enforcement**: the call raises ``TimeoutError`` rather than
  hanging indefinitely.
- **Input / output caps**: prompt exceeding ``MAX_INPUT_BYTES`` is
  rejected; stdout is capped at ``MAX_OUTPUT_BYTES``.
- **Fail-closed**: non-zero exit, timeout, missing binary, or bad
  output all raise ``AgentCLIError``.
- **Prompt-layer hardening**: the caller wraps untrusted content in
  clear DATA delimiters before passing it here (defense-in-depth on top
  of capability removal).

The JSON output envelope (``claude -p --output-format json``) is parsed
and the assistant text is returned. The Codex JSONL parser is retained for
compatibility, but Codex inference is disabled before a subprocess is started.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from xml.parsers.expat import ExpatError

from skillspector.logging_config import get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Static analyzers stop at a one-million-character decoded text limit.
# The CLI prompt path separately caps encoded UTF-8 bytes.
MAX_INPUT_BYTES = 1_000_000  # 1 MB encoded prompt cap
MAX_OUTPUT_BYTES = 10_000_000  # 10 MB safety cap on stdout
MAX_STDERR_BYTES = 64_000  # stderr is only used for error snippets
CLI_TIMEOUT_SECONDS = 300  # 5-minute per-call hard limit

# Only runtime, network transport, and local-login discovery variables cross into agent processes.
# Do not inherit provider keys, arbitrary application variables, loader hooks,
# or CLI configuration overrides from the operator's environment.
_RUNTIME_ENV_NAMES = frozenset(
    {
        "PATH",
        "PATHEXT",
        "HOME",
        "USER",
        "LOGNAME",
        "USERNAME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "XDG_DATA_HOME",
        "CLAUDE_CONFIG_DIR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "LANG",
        "LANGUAGE",
        "LC_ALL",
        "LC_CTYPE",
        "LC_COLLATE",
        "LC_MESSAGES",
        "LC_MONETARY",
        "LC_NUMERIC",
        "LC_TIME",
        "TERM",
        "NO_COLOR",
    }
)


class AgentCLIError(RuntimeError):
    """Raised when an agent CLI call fails for any reason (fail-closed)."""


# ---------------------------------------------------------------------------
# Environment scrubbing
# ---------------------------------------------------------------------------


def _scrub_env() -> dict[str, str]:
    """Keep only runtime variables needed by the CLIs and their local logins.

    Exact names (case-insensitive for Windows) fail closed for new secret names
    and configuration overrides. Provider API keys are deliberately excluded:
    agent CLI providers authenticate through the user's existing local login.
    """
    return {key: val for key, val in os.environ.items() if key.upper() in _RUNTIME_ENV_NAMES}


# ---------------------------------------------------------------------------
# Binary lookup
# ---------------------------------------------------------------------------


def find_binary(name: str) -> str | None:
    """Return the absolute path of *name* on PATH, or ``None`` if absent."""
    return shutil.which(name)


# ---------------------------------------------------------------------------
# Argument validation
# ---------------------------------------------------------------------------


def _validate_model_label(model: str) -> str:
    """Ensure *model* cannot be used as an argument injection vector.

    Model labels come from ``SKILLSPECTOR_MODEL`` (user-controlled) or the
    provider's defaults.  We verify the label does not start with ``-``
    (which would look like a flag to the CLI) and contains only safe
    characters.

    Raises:
        AgentCLIError: when the label fails validation.
    """
    if not model:
        raise AgentCLIError("model label must be a non-empty string")
    if model.startswith("-"):
        raise AgentCLIError(
            f"model label {model!r} starts with '-'; this looks like an argument injection attempt"
        )
    # Allow alphanumeric, dash, dot, slash, colon, underscore (covers all
    # known claude/codex model identifiers).
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-./: _")
    bad = [c for c in model if c not in allowed]
    if bad:
        raise AgentCLIError(f"model label {model!r} contains disallowed characters: {bad!r}")
    return model


# ---------------------------------------------------------------------------
# Claude CLI invocation
# ---------------------------------------------------------------------------


# Fixed text, never derived from untrusted input. Short on purpose: it replaces
# Claude Code's default agent prompt, which is sent again on every call.
_CLAUDE_SYSTEM_PROMPT = (
    "You are a non-interactive text analysis component. You have no tools. "
    "Follow the instructions in the user message and reply only with the "
    "requested output."
)


def _build_claude_argv(binary: str, model: str, max_output_tokens: int) -> list[str]:
    """Build the argv list for a capability-stripped ``claude -p`` call.

    ``-p`` / ``--print``
        Non-interactive single-shot mode. The prompt is read from stdin;
        the response is written to stdout and the process exits.

    ``--output-format text``
        Emit the assistant's response as plain text — nothing else.  This is
        the most stable format the claude CLI offers: it has been the canonical
        headless contract since ``-p`` was introduced, predates the JSON
        envelope formats, and is unaffected by changes to the event-stream
        schema.  The envelope formats (``json`` / ``stream-json``) have changed
        shape across builds (single dict → JSON array → JSONL); ``text`` never
        has.  Because we need only the response text and not the metadata
        (session ID, stop reason, etc.) that the envelope carries, ``text`` is
        the right choice here: the format we request defines exactly what we
        parse, with no version detection and no fallbacks.

    ``--model <label>``
        Use the requested model. ``--model`` is a known flag, so the label
        cannot be placed after ``--``; we validate it instead.

    ``--allowed-tools ""``
        Allow-list with NO entries = deny by default. This is the primary
        capability removal. An allow-list (not a deny-list) is used on
        purpose: any tool not explicitly allowed — including tools added in
        future Claude versions — is blocked. The value is our own fixed
        string; untrusted content never reaches argv.

    ``--permission-mode dontAsk``
        Backstop: any action the model attempts anyway is denied without
        prompting (a prompt would hang in non-interactive mode). ``dontAsk``
        is a valid mode (``claude`` rejects unknown modes).

    ``--strict-mcp-config``
        Use only MCP servers from ``--mcp-config`` — which we never pass — so
        zero MCP servers load. (Note: ``--no-mcp-config`` is NOT a real flag.)

    ``--setting-sources=``
        Load no user, project, or local settings, preventing their hooks from
        running in the spawned Claude CLI process. This also means filesystem
        model settings do not flow into the child unless SkillSpector pins a
        model explicitly.

    ``--disable-slash-commands``
        Prevents skill/plugin invocations from within the sandboxed call.

    ``--tools ""``
        Removes every built-in tool definition from the model's context.
        ``--allowed-tools ""`` only denies tool *use*; without ``--tools ""``
        each call still carries the full tool schemas, which a scan pays for
        once per LLM call.

    ``--system-prompt <_CLAUDE_SYSTEM_PROMPT>``
        Replaces Claude Code's default agent system prompt, which describes
        tools and coding workflows this call cannot use. The analyzer's own
        instructions still arrive on stdin. Together with ``--tools ""`` this
        is most of the fixed per-call startup cost.

    ``--no-session-persistence``
        Do not write a session transcript. Each call runs in a fresh temporary
        cwd, so without this every call leaves a new project folder under
        ``~/.claude/projects``.

    Deliberately NOT included:
    - ``--dangerously-skip-permissions`` / ``--allow-dangerously-skip-permissions``
      — explicitly forbidden.
    - ``--bare`` — it skips keychain reads, which breaks authentication
      ("Not logged in"); security comes from the allow-list + permission mode,
      not from ``--bare``.
    - ``--add-dir`` — no extra directory access needed.
    """
    # Forward --model ONLY when SKILLSPECTOR_MODEL is explicitly set; otherwise
    # omit it and let Claude fall back without loading user/project/local
    # settings from disk.
    model_arg = ["--model", _validate_model_label(model)] if model else []
    return [
        binary,
        "-p",
        "--output-format",
        "text",
        *model_arg,
        "--allowed-tools",
        "",
        "--permission-mode",
        "dontAsk",
        "--strict-mcp-config",
        "--setting-sources=",
        "--disable-slash-commands",
        "--tools",
        "",
        "--system-prompt",
        _CLAUDE_SYSTEM_PROMPT,
        "--no-session-persistence",
    ]


def _parse_claude_output(raw: str) -> str:
    """Return the assistant text from ``claude -p --output-format text`` stdout.

    With ``--output-format text`` the claude CLI writes only the response to
    stdout and nothing else, so no parsing is required: the contract is the
    format flag itself.  The only failure case is an empty response (which
    indicates an auth failure, rate-limit, or other non-zero-exit scenario
    that the caller's fail-closed checks should have already caught).

    Raises:
        AgentCLIError: when stdout is empty.
    """
    text = raw.strip()
    if not text:
        raise AgentCLIError("claude returned empty stdout; cannot extract assistant response")
    return text


# ---------------------------------------------------------------------------
# Codex CLI invocation
# ---------------------------------------------------------------------------


# Registered but disabled. Re-enabling requires a pinned CLI version and a
# verified policy preflight that denies every model-driven tool and host-file read.
_CODEX_DISABLED_REASON = (
    "codex_cli is disabled: its read-only sandbox still permits commands to read "
    "host files, and SkillSpector has no verified deny-all-tools policy for Codex. "
    "Use an HTTP API provider or another supported CLI provider instead."
)


def _build_codex_argv(binary: str, model: str, max_output_tokens: int = 0) -> list[str]:
    """Refuse inference until all model tool execution can be disabled.

    Read-only access is insufficient for untrusted prompts: host file contents
    can leave through the model response. Disabling one shell feature does not
    establish a deny-all policy for other or future tools.
    """
    raise AgentCLIError(_CODEX_DISABLED_REASON)


def _parse_codex_output(raw: str) -> str:
    """Extract assistant text from ``codex exec --json`` JSONL output.

    Verified against codex 0.139.0, whose final message arrives nested::

        {"type": "item.completed", "item": {"type": "agent_message", "text": "..."}}

    The older flat ``{"type": "agent_message", ...}`` shape is also accepted for
    resilience across versions. Non-JSON lines (e.g. "Reading prompt from
    stdin...") are skipped.

    Raises:
        AgentCLIError: when no assistant message is found.
    """
    last_text: str | None = None
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj: Any = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        event_type = str(obj.get("type", "")).lower()
        # Current shape: the assistant message is nested under "item".
        if event_type in ("item.completed", "item.updated"):
            item = obj.get("item")
            if isinstance(item, dict) and str(item.get("type", "")).lower() in (
                "agent_message",
                "assistant",
                "message",
            ):
                text = item.get("text") or item.get("content") or item.get("message")
                if isinstance(text, str) and text.strip():
                    last_text = text.strip()
            continue
        # Older/flat shapes (defensive).
        if event_type in ("message", "agent_message", "assistant", "output"):
            content = obj.get("content") or obj.get("text") or obj.get("message")
            if isinstance(content, str) and content.strip():
                last_text = content.strip()

    if last_text is None:
        raise AgentCLIError(
            f"codex returned no assistant message in JSONL output; raw={raw[:400]!r}"
        )
    return last_text


# ---------------------------------------------------------------------------
# Gemini CLI invocation  (verified against gemini 0.46.0)
# ---------------------------------------------------------------------------


def _build_gemini_argv(binary: str, model: str, max_output_tokens: int = 0) -> list[str]:
    """Build a capability-stripped, non-interactive Gemini CLI argv.

    Flags chosen (verified end-to-end against ``gemini`` 0.46.0):

    ``-p ""``
        Headless (non-interactive) mode. The ``-p`` value is appended to stdin
        input, so with an empty value the effective prompt is exactly what the
        runner pipes to stdin — untrusted content never reaches argv.

    ``-m <label>`` / ``-o json``
        Model (validated) and structured JSON output we can parse.

    ``--approval-mode plan``
        Read-only mode: the model cannot execute tools — the primary capability
        removal. ``-y`` / ``--yolo`` (auto-approve) and ``--raw-output`` (which
        disables output sanitisation) are deliberately NEVER used.
    """
    # -m omitted by default -> gemini uses the user's own configured model
    # (forwarded only when SKILLSPECTOR_MODEL is set).
    model_arg = ["-m", _validate_model_label(model)] if model else []
    return [
        binary,
        "-p",
        "",  # headless; the real prompt is piped to stdin by run_agent_cli
        *model_arg,
        "-o",
        "json",
        "--approval-mode",
        "plan",  # read-only: no tool execution
        # We run in an isolated empty temp dir; without trust gemini silently
        # downgrades --approval-mode to "default". Safe: the temp dir is empty,
        # and "plan" keeps the session read-only (no tool execution).
        "--skip-trust",
    ]


def _parse_gemini_output(raw: str) -> str:
    """Extract assistant text from ``gemini -o json`` output.

    ``gemini -o json`` returns a JSON object with a ``response`` key
    (alongside ``session_id`` / ``stats``).  Other common keys are accepted
    for resilience across minor gemini CLI versions.  When JSON parsing fails
    entirely, the raw stdout is returned as-is (gemini may fall back to plain
    text in some error states, and returning it is better than raising and
    dropping the whole analysis).

    Raises:
        AgentCLIError: on empty stdout only.
    """
    text = raw.strip()
    if not text:
        raise AgentCLIError("gemini returned empty stdout")
    try:
        obj: Any = json.loads(text)
    except json.JSONDecodeError:
        return text  # plain-text fallback (non-JSON gemini output)
    if isinstance(obj, dict):
        for key in ("response", "text", "content", "result", "output"):
            value = obj.get(key)
            if isinstance(value, str) and value.strip():
                return value
    return text


# ---------------------------------------------------------------------------
# OpenCode CLI invocation (verified against opencode 1.18.31-1.18.35 and 1.19.0-1.19.4;
# per-version evidence beside _OPENCODE_SUPPORTED_VERSIONS; 2.x takes the
# separate path beside _OPENCODE_SUPPORTED_VERSIONS_V2, #1084)
# ---------------------------------------------------------------------------


_OPENCODE_AGENT_PREFIX = "skillspector-deny-all"
_OPENCODE_DENY_ALL = json.dumps({"*": "deny"}, separators=(",", ":"))
# Explicit set of individually verified CLI versions (exact triples,
# never a range): raising a MAX would silently admit an unverified
# patch, so each widening adds one triple with its own evidence.
# Evidence per member: 1.18.31 (#575), 1.18.32 (#613), 1.18.33 (#665),
# 1.18.34 (PR #713: live matrix auth + preflight + isolated run +
# --help diff, all green), 1.18.35 + 1.19.0 (same matrix; run --help
# byte-identical across .34/.35/1.19.0), 1.19.1-1.19.3 (same live
# matrix with exact nonce replies; auth-list shape identical; run
# --help byte-identical across the three, its only delta vs 1.19.0
# being the hidden --share flag; plugin packages unchanged across
# 1.19.0-1.19.3 in bun.lock (opencode-gitlab-auth 2.1.0,
# opencode-poe-auth 0.0.1, @gitlab/opencode-gitlab-auth 1.3.3, same
# integrity hashes) and no in-tree plugin source changed), 1.19.4
# (same live matrix with exact nonce replies; auth-list, both --help
# surfaces, plugin packages, and in-tree plugin source all unchanged
# from 1.19.3). The gate stays
# load-bearing, not belt-and-suspenders: the debug-config check cannot
# tell whether the TEST_HOME / TEST_MANAGED_CONFIG_DIR hooks below
# still apply, so each widening needs the same per-version review.
_OPENCODE_SUPPORTED_VERSIONS = frozenset(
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
# OpenCode 2.x is a separate verified set, never merged into the 1.x set:
# its policy delivery and preflight differ completely (see
# _opencode_config_2x and _parse_opencode_debug_agents). On 2.x,
# OPENCODE_CONFIG_CONTENT is honoured (a content-defined agent resolves
# with its permissions, verified live on real 2.2.7) and the project
# opencode.jsonc is the policy file the preflight verifies through
# `debug agents`; OPENCODE_DISABLE_PROJECT_CONFIG=1 disables that project
# file entirely, so the child environment must not set it (verified live:
# with the flag set, a /etc/opencode/plugins marker plugin loads despite
# the project policy denying it). Widening the 1.x set would admit a
# runtime whose deny-all policy cannot be verified that way.
# Evidence per member (live matrix on 2.2.6 and 2.2.7, #1084): a project
# opencode.jsonc in the working directory is honoured and the probe agent
# resolves to the deny-ending permission list recorded in the issue;
# OPENCODE_PERMISSION does not change resolved agent permissions;
# `run --pure` is an unknown flag (help text, exit 1) so the 2.x argv omits
# it; `run --format json` keeps the 1.x event envelope;
# `auth list --format json` prints [] when unauthenticated. Plugin
# isolation (finding 1, live on real 2.2.7 with a marker plugin in
# /etc/opencode/plugins): the system plugin loads without any project control
# (its code runs in the server); `policies` denying `plugin.use` for `*` stops
# the load entirely (no import, no activation), but only when the project file
# is actually read and no higher layer allows it: a system-level `plugin.use`
# allow outranks the project deny, so before any 2.x server starts the
# preflight and the auth probe inspect the platform system directory and
# refuse when it configures plugins or allows `plugin.use` (see
# _check_opencode_system_sources). A `plugins: ["-*"]` remove op was tried
# and rejected: it only stops activation (the module is still imported
# first) and it empties `debug agents`, which would fail the preflight
# closed and make 2.x unadmittable. Each widening
# adds one triple with its own evidence, as for 1.x.
_OPENCODE_SUPPORTED_VERSIONS_V2 = frozenset(
    {
        (2, 2, 6),
        (2, 2, 7),
    }
)
# Platform system configuration directory OpenCode 2.x discovers at startup
# (per-platform values from the pinned opencode discovery.ts: /etc/opencode
# on Linux, /Library/Application Support/opencode on macOS,
# %ProgramData%\opencode on Windows). A system-level ``plugin.use`` allow
# outranks the project deny, and a plugin listed or installed here loads
# into the server before the project policy is read, so the 2.x preflight
# and auth probe refuse to start when this directory configures plugins
# (see _check_opencode_system_sources). The same gate also inspects the
# macOS MDM managed-preference plist, the other managed source in the
# pinned discovery.ts, because its policies outrank the project deny too.
# Tests monkeypatch this constant to a temporary directory for the direct
# gate tests; tests that drive the preflight or auth probe patch
# _opencode_system_config_dir instead, because on Windows that helper
# derives the directory from the child environment and the constant
# alone does not isolate it. Production code reads the module global at
# call time and must never capture it at import. On Windows the gate
# derives the directory from the child environment passed to OpenCode
# (see _opencode_system_config_dir), so the inspected path is the path
# the child actually resolves.
if sys.platform == "win32":
    _OPENCODE_SYSTEM_CONFIG_DIR = os.path.join(
        os.environ.get("ProgramData", r"C:\ProgramData"), "opencode"
    )
elif sys.platform == "darwin":
    _OPENCODE_SYSTEM_CONFIG_DIR = "/Library/Application Support/opencode"
else:
    _OPENCODE_SYSTEM_CONFIG_DIR = "/etc/opencode"
# Markers of a Zen free-tier refusal. Zen answers 403 to
# any call carrying the deny-all isolation (OPENCODE_CONFIG_CONTENT or
# OPENCODE_PERMISSION alone suffices; verified by env bisect), so free-tier
# models and this sandbox are mutually exclusive until Zen's policy changes.
_ZEN_FREE_TIER_MARKERS = ("FreeTierError", "can only be used from within OpenCode")


def _opencode_agent_name(argv: list[str]) -> str:
    """Return the unpredictable agent selected by an OpenCode argv."""
    try:
        name = argv[argv.index("--agent") + 1]
    except (ValueError, IndexError) as exc:
        raise AgentCLIError("OpenCode invocation is missing its fixed deny-all agent") from exc
    if not name.startswith(f"{_OPENCODE_AGENT_PREFIX}-"):
        raise AgentCLIError("OpenCode invocation selected an unexpected agent")
    return name


def _opencode_config(agent_name: str) -> str:
    """Build the inline policy for one unguessable OpenCode agent identity."""
    deny_all = {"*": "deny"}
    return json.dumps(
        {
            "$schema": "https://opencode.ai/config.json",
            "agent": {
                agent_name: {
                    "description": "SkillSpector text-only semantic analysis",
                    "mode": "primary",
                    "permission": deny_all,
                }
            },
            "autoshare": False,
            "autoupdate": False,
            "default_agent": agent_name,
            "instructions": [],
            "mcp": {},
            "permission": deny_all,
            "plugin": [],
            "share": "disabled",
            "skills": {"paths": [], "urls": []},
            "snapshot": False,
        },
        separators=(",", ":"),
    )


def _opencode_config_2x(agent_name: str) -> str:
    """Build the 2.x project policy (``opencode.jsonc``) for one agent identity.

    OpenCode 2.x honours ``OPENCODE_CONFIG_CONTENT`` (verified live on real
    2.2.7: a content-defined agent resolves), but the deny-all policy is
    delivered as a project ``opencode.jsonc`` in the per-run temporary
    directory instead, because that is the file the preflight verifies
    through ``debug agents``. Both the agent-local ``permissions`` list and
    the top-level ``permissions`` list deny every action; the preflight
    verifies the resolved list through ``debug agents``. The shape is the
    one measured live on 2.2.6/2.2.7: a user-level config can append rules
    after the project file, so the file alone proves nothing and the
    preflight check on the resolved list stays load-bearing.

    External plugins (``#1084``, finding 1): 2.x drops the 1.x isolation
    hooks (``OPENCODE_PURE``, ``OPENCODE_TEST_MANAGED_CONFIG_DIR``), and the
    system directory (``/etc/opencode`` on Linux) is still discovered, so a
    machine-wide ``/etc/opencode/plugins`` plugin stays eligible to load
    even with an empty inline ``plugin`` list. The control is a ``policies``
    deny on ``plugin.use`` for every target: the deny is checked in the
    plugin loader before the module is imported, so a denied plugin's code
    never runs, however it was configured. Verified live on real 2.2.7 with
    a marker plugin in ``/etc/opencode/plugins`` (top-level code writes a
    marker on import, ``setup`` writes a second marker on activation):
    with this policy neither marker appears, and the probe agent still
    resolves. A ``plugins: ["-*"]`` remove op was tried and rejected: it
    only stops activation (the module is still imported first, so on its
    own it does not close the boundary), and it empties ``debug agents``
    entirely, which would fail the preflight closed and make 2.x
    unadmittable. A system-level policy allow outranks this project deny
    by design, so the deny alone does not close the boundary either: the
    2.x preflight and auth probe run :func:`_check_opencode_system_sources`
    before any server starts and refuse when the platform system directory
    configures plugins or allows ``plugin.use``.
    """
    deny_all = [{"action": "*", "resource": "*", "effect": "deny"}]
    return json.dumps(
        {
            "$schema": "https://opencode.ai/config.json",
            "agents": {
                agent_name: {
                    "description": "SkillSpector text-only semantic analysis",
                    "mode": "primary",
                    "permissions": deny_all,
                }
            },
            "permissions": deny_all,
            "policies": [
                {"action": "plugin.use", "resource": "*", "effect": "deny"},
            ],
        },
        separators=(",", ":"),
    )


def _parse_opencode_version(raw: bytes) -> tuple[int, int, int] | None:
    """Parse a stable semantic version triple from ``opencode --version``.

    Prereleases and unparsable output return ``None`` (fail closed).
    """
    text = raw.decode("utf-8", errors="replace").strip()
    match = re.fullmatch(
        r"(?:opencode(?:\s+version)?\s+)?v?(\d+)\.(\d+)\.(\d+)",
        text,
        flags=re.IGNORECASE,
    )
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _format_opencode_version(version: tuple[int, int, int]) -> str:
    """Render a version triple for fail-closed error messages."""
    return f"{version[0]}.{version[1]}.{version[2]}"


_OPENCODE_SUPPORTED_VERSIONS_TEXT = ", ".join(
    _format_opencode_version(version) for version in sorted(_OPENCODE_SUPPORTED_VERSIONS)
)

_OPENCODE_SUPPORTED_VERSIONS_V2_TEXT = ", ".join(
    _format_opencode_version(version) for version in sorted(_OPENCODE_SUPPORTED_VERSIONS_V2)
)


def _is_supported_opencode_version(version: tuple[int, int, int] | None) -> bool:
    """Return whether a parsed version is a verified member of the set."""
    return version is not None and version in _OPENCODE_SUPPORTED_VERSIONS


def _is_supported_opencode_version_v2(version: tuple[int, int, int] | None) -> bool:
    """Return whether a parsed version is a verified member of the 2.x set."""
    return version is not None and version in _OPENCODE_SUPPORTED_VERSIONS_V2


def _probe_opencode_version(binary: str) -> tuple[int, int, int] | None:
    """Return the installed OpenCode version triple, or ``None`` if unknowable.

    Runs ``[binary, --version]`` once through the module's bounded driver
    (the same path the preflight uses, so Popen stand-ins in tests keep
    working). Any failure (missing binary, timeout, non-zero exit,
    unparsable output, output over the cap) returns ``None`` so callers
    keep the 1.x shape and the preflight fails closed on version. The
    probe takes the scrubbed environment and passes no prompt or secret,
    so it is safe to run before isolation is established.
    """
    try:
        proc = subprocess.Popen(
            [binary, "--version"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=_scrub_env(),
        )
    except (FileNotFoundError, OSError):
        return None
    returncode, stdout_raw, _stderr_raw, overflow = _run_bounded(proc, b"", 15)
    if overflow or returncode != 0:
        return None
    return _parse_opencode_version(stdout_raw)


def _prepare_opencode_env(
    base_env: dict[str, str], temp_root: str, argv: list[str]
) -> dict[str, str]:
    """Return an isolated, non-overridable deny-all OpenCode environment.

    OpenCode merges several ambient configuration layers and lets agent-local
    permissions override top-level permissions. The inline config therefore
    defines an unpredictable per-invocation agent selected in argv *and* denies
    that agent every current or future tool. A later managed config therefore
    cannot name the agent in advance and append a more-specific allow rule.
    ``OPENCODE_PERMISSION`` repeats the wildcard at OpenCode's final top-level
    permission-merge stage. Project/global extension loading, auto-sharing,
    updates, external skills, and optional tool surfaces are disabled
    independently as defense in depth.

    The real OpenCode authentication store remains available so this CLI
    provider can use the user's existing login. OpenCode's internal plugins stay
    enabled for the same reason: they implement the OAuth logins (ChatGPT,
    Copilot, GitLab, ...) and register no tools. External plugins stay off
    through ``--pure`` / ``OPENCODE_PURE`` on 1.x; on 2.x those hooks are
    gone, so the project policy denies ``plugin.use`` for every target
    (see ``_opencode_config_2x``) and the preflight and auth probe refuse
    to start when the platform system directory configures plugins or
    allows ``plugin.use`` (see ``_check_opencode_system_sources``).
    All mutable config, cache, state, database, and temporary paths are
    redirected below the invocation's already-isolated temporary root.

    ``OPENCODE_DISABLE_PROJECT_CONFIG`` is version-specific: it stays
    set on 1.x and is omitted only on 2.x. On 1.x the deny-all policy
    travels in ``OPENCODE_CONFIG_CONTENT`` and the flag is the only
    thing stopping the ancestor configuration walk: a fresh temporary
    directory can still sit beneath a repository containing
    ``.opencode``, and without the flag 1.x walks up, finds that
    project, and runs configuration initialisation there (verified live
    on real 1.19.4: it writes a missing ``.gitignore`` into the
    ancestor ``.opencode`` directory before the preflight finishes).
    On 2.x the deny-all policy is delivered as a project
    ``opencode.jsonc`` in the run's temporary directory, and the flag
    disables that file entirely, so it must be omitted there (verified
    live on real 2.2.7, #1084). An unknowable version keeps the 1.x
    shape; the preflight fails closed on version before any inference.
    """
    env = {key: value for key, value in base_env.items() if not key.upper().startswith("OPENCODE_")}
    agent_name = _opencode_agent_name(argv)
    # The flag decision needs the runtime version, which only the binary
    # knows: probe it here the same way _build_opencode_argv does. A
    # probe that cannot tell the version keeps the 1.x shape.
    version = _probe_opencode_version(argv[0])
    is_v2 = version is not None and version[0] == 2
    config_home = os.path.join(temp_root, "xdg-config")
    config_dir = os.path.join(config_home, "opencode")
    cache_home = os.path.join(temp_root, "xdg-cache")
    state_home = os.path.join(temp_root, "xdg-state")
    isolated_home = os.path.join(temp_root, "home")
    managed_config = os.path.join(temp_root, "managed-config")
    child_tmp = os.path.join(temp_root, "tmp")
    for directory in (
        config_dir,
        cache_home,
        state_home,
        isolated_home,
        managed_config,
        child_tmp,
    ):
        os.makedirs(directory, mode=0o700, exist_ok=True)

    env.update(
        {
            "OPENCODE_AUTO_SHARE": "0",
            "OPENCODE_CLIENT": "skillspector",
            "OPENCODE_CONFIG_CONTENT": _opencode_config(agent_name),
            "OPENCODE_CONFIG_DIR": config_dir,
            "OPENCODE_DB": os.path.join(temp_root, "opencode.db"),
            "OPENCODE_DISABLE_AUTOCOMPACT": "1",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OPENCODE_DISABLE_CLAUDE_CODE": "1",
            "OPENCODE_DISABLE_EXTERNAL_SKILLS": "1",
            "OPENCODE_DISABLE_LSP_DOWNLOAD": "1",
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_DISABLE_PRUNE": "1",
            "OPENCODE_DISABLE_TERMINAL_TITLE": "1",
            "OPENCODE_ENABLE_EXA": "0",
            "OPENCODE_ENABLE_PARALLEL": "0",
            "OPENCODE_ENABLE_QUESTION_TOOL": "0",
            "OPENCODE_EXPERIMENTAL": "0",
            "OPENCODE_EXPERIMENTAL_CODE_MODE": "0",
            "OPENCODE_EXPERIMENTAL_LSP_TOOL": "0",
            "OPENCODE_EXPERIMENTAL_PLAN_MODE": "0",
            "OPENCODE_PERMISSION": _OPENCODE_DENY_ALL,
            "OPENCODE_PURE": "1",
            # Internal override for the home paths searched for
            # AGENTS.md, .opencode, .claude, and .agents content,
            # confirmed for every version in the window.
            "OPENCODE_TEST_HOME": isolated_home,
            # Same override family for the platform managed-config path
            # (/etc, ProgramData, /Library), confirmed likewise.
            "OPENCODE_TEST_MANAGED_CONFIG_DIR": managed_config,
            "TEMP": child_tmp,
            "TMP": child_tmp,
            "TMPDIR": child_tmp,
            "XDG_CACHE_HOME": cache_home,
            "XDG_CONFIG_HOME": config_home,
            "XDG_STATE_HOME": state_home,
        }
    )
    if not is_v2:
        # 1.x only: keep OPENCODE_DISABLE_PROJECT_CONFIG=1. On 1.x the
        # policy travels in OPENCODE_CONFIG_CONTENT, and without this
        # flag the runtime walks up from the run directory and runs
        # configuration initialisation in any ancestor .opencode
        # project (verified live on real 1.19.4: it writes a missing
        # .gitignore into the ancestor directory before the preflight
        # finishes). On 2.x the flag must stay unset: the deny-all
        # policy is a project opencode.jsonc in the run directory, and
        # the flag disables that file entirely (verified live on real
        # 2.2.7, #1084: with the flag set, a /etc/opencode/plugins
        # marker plugin loads and activates despite the project policy
        # denying it).
        env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "1"
    return env


def _parse_opencode_debug_agents(stdout_raw: bytes, agent_name: str) -> None:
    """Fail closed unless the 2.x resolved permissions end in a deny-all.

    Parses ``opencode debug agents`` JSON: a list of agent objects, each
    with an ``id`` and a ``permissions`` list of ``{action, resource,
    effect}`` rules (verified on 2.2.6/2.2.7, #1084). OpenCode applies the
    last matching rule, so the selected agent is safe only when its last
    wildcard (``*``, ``*``) rule denies and no later rule grants or prompts
    for anything: every rule after that final wildcard deny must itself
    deny. A missing agent, a missing or malformed permission list, no
    wildcard rule at all, a trailing wildcard allow, or any later allow or
    ask all fail closed. User-level and organisation configs can append
    rules after the project file, so this check reads the fully resolved
    list rather than trusting the file that was written.
    """
    try:
        agents = json.loads(stdout_raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AgentCLIError("OpenCode policy preflight returned malformed JSON") from exc
    if not isinstance(agents, list):
        raise AgentCLIError("OpenCode policy preflight returned a non-list agent set")
    selected = None
    for agent in agents:
        if isinstance(agent, dict) and agent.get("id") == agent_name:
            selected = agent
            break
    if selected is None:
        raise AgentCLIError(
            "OpenCode policy preflight could not find the selected agent "
            f"{agent_name!r} in `debug agents` output"
        )
    permissions = selected.get("permissions")
    if not isinstance(permissions, list) or not permissions:
        raise AgentCLIError(
            "OpenCode policy preflight found no resolved permissions for the selected agent"
        )
    rules: list[tuple[str, str, str]] = []
    for rule in permissions:
        if not isinstance(rule, dict):
            raise AgentCLIError("OpenCode policy preflight found a malformed permission rule")
        action = rule.get("action")
        resource = rule.get("resource")
        effect = rule.get("effect")
        if (
            not isinstance(action, str)
            or not isinstance(resource, str)
            or not isinstance(effect, str)
        ):
            raise AgentCLIError("OpenCode policy preflight found a malformed permission rule")
        rules.append((action, resource, effect))
    wildcard_indexes = [
        index
        for index, (action, resource, _effect) in enumerate(rules)
        if action == "*" and resource == "*"
    ]
    if not wildcard_indexes:
        raise AgentCLIError(
            "OpenCode policy preflight found no wildcard rule for the selected agent"
        )
    last_wildcard = wildcard_indexes[-1]
    if rules[last_wildcard][2] != "deny":
        raise AgentCLIError(
            "OpenCode policy preflight found the selected agent's last wildcard rule is not a deny"
        )
    for _action, _resource, effect in rules[last_wildcard + 1 :]:
        if effect != "deny":
            raise AgentCLIError(
                "OpenCode policy preflight found a non-deny rule after the final wildcard deny"
            )


def _write_opencode_project_config(temp_root: str, agent_name: str) -> None:
    """Write the 2.x project policy (``opencode.jsonc``) into ``temp_root``.

    Called by the 2.x preflight, which already knows the version, so no
    extra version probe is needed here. ``temp_root`` is also the run's
    working directory, so OpenCode 2.x loads this file as the project
    config for the inference call that follows. Any OSError propagates to
    the caller, which fails closed before inference.
    """
    project_config = os.path.join(temp_root, "opencode.jsonc")
    with open(project_config, "w", encoding="utf-8") as handle:
        handle.write(_opencode_config_2x(agent_name))


def _skip_jsonc_trivia(text: str, index: int) -> int:
    """Return the index of the next non-trivia character at or after *index*.

    Trivia is whitespace plus ``//`` line comments and ``/* ... */``
    block comments. A ``//`` comment ends at a line feed or a lone
    carriage return, so a CR-only file still ends the comment at the
    next configuration line instead of discarding it. An unterminated
    block comment consumes the rest of the text, so a comma before it
    is never treated as trailing.
    """
    length = len(text)
    while index < length:
        char = text[index]
        if char in " \t\r\n":
            index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "/":
            while index < length and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            end = text.find("*/", index + 2)
            if end == -1:
                return length
            index = end + 2
            continue
        return index
    return index


def _strip_opencode_jsonc_comments(text: str) -> str:
    """Strip JSONC comments and trailing commas, leaving strings intact.

    A regex would corrupt string values containing ``//`` or a trailing
    ``,}`` (a URL, for example), so this walks the text once tracking
    string and escape state instead. ``//`` runs to end of line, ending
    at a line feed or a lone carriage return, and ``/* ... */`` runs to
    its close; a comma whose next non-whitespace, non-comment character
    is ``}`` or ``]`` is dropped. An unterminated block comment or
    string is left for ``json.loads`` to reject.
    """
    out: list[str] = []
    index = 0
    length = len(text)
    in_string = False
    escaped = False
    while index < length:
        char = text[index]
        if in_string:
            out.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "/":
            # A CR-only line ends the comment too: stopping only at a
            # line feed would discard the next configuration line, or
            # reject a valid CR-only JSONC file outright.
            while index < length and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            end = text.find("*/", index + 2)
            if end == -1:
                break
            index = end + 2
            continue
        if char == ",":
            # A comma is trailing when the next significant character
            # closes the object or array. Comments are trivia here: in
            # `{"policies": [], /* note */}` the next non-whitespace
            # character is `/`, but the comment is stripped later, so
            # skipping only whitespace would leave `{"policies": [], }`
            # for json.loads to reject.
            lookahead = _skip_jsonc_trivia(text, index + 1)
            if lookahead < length and text[lookahead] in "}]":
                index += 1
                continue
            out.append(char)
            index += 1
            continue
        out.append(char)
        index += 1
    return "".join(out)


# Bounds for the managed-config gate (review round 7, #1086). The gate
# runs before any subprocess timeout starts, so its own work must be
# bounded: a system config larger than this cannot be a real managed
# policy, and a parsed document nested deeper than this, or holding
# more nodes than this, can only come from a hostile or corrupt
# document. Oversize input refuses instead of stalling availability.
_OPENCODE_MAX_MANAGED_CONFIG_BYTES = 1_048_576
_OPENCODE_MAX_MANAGED_CONFIG_DEPTH = 64
_OPENCODE_MAX_MANAGED_CONFIG_NODES = 10_000
# Cap on the serialized form of a parsed managed document (review
# round 8, #1086): the substitution check runs over the serialized
# text, and a parsed document comes from a file already capped at
# _OPENCODE_MAX_MANAGED_CONFIG_BYTES, so its serialized form stays
# within a few multiples of it. The cap keeps a hand-built document
# with huge string scalars from making serialization itself unbounded.
_OPENCODE_MAX_MANAGED_CONFIG_SERIALIZED_BYTES = 4 * _OPENCODE_MAX_MANAGED_CONFIG_BYTES
# Profile metadata macOS and MDM profiles inject into a managed
# preferences plist that is not OpenCode config (pinned
# ``discovery.ts`` ``preferenceMetadata``). ``loadPreferences``
# strips these top-level keys from the ``plutil -convert json``
# output before substituting, so a reference in one of them alone
# never expands and must not make the provider unavailable. Only
# top-level keys are stripped: the same key nested inside a config
# value stays in the substituted text.
_OPENCODE_PLIST_PROFILE_METADATA_KEYS = frozenset(
    {
        "PayloadDisplayName",
        "PayloadIdentifier",
        "PayloadType",
        "PayloadUUID",
        "PayloadVersion",
        "_manualProfile",
    }
)


def _load_opencode_system_config(path: str) -> dict[str, Any]:
    """Parse a system ``opencode.json``/``opencode.jsonc`` file, or fail closed.

    JSONC comments and trailing commas are tolerated; anything else
    unparsable raises :class:`AgentCLIError` so an unreadable system
    policy can never be treated as an empty one. The read is capped at
    :data:`_OPENCODE_MAX_MANAGED_CONFIG_BYTES` in bytes, enforced on
    the raw bytes before decoding: a text-mode read counts characters,
    so a multibyte UTF-8 file could exceed the advertised 1 MiB and
    still pass the check. The gate runs before any
    subprocess timeout starts, so an unbounded read and scan of a
    hostile file would stall availability itself, and no real managed
    policy is anywhere near that size.
    """
    try:
        with open(path, "rb") as handle:
            data = handle.read(_OPENCODE_MAX_MANAGED_CONFIG_BYTES + 1)
    except OSError as exc:
        raise AgentCLIError(
            f"OpenCode system configuration {path!r} could not be read: {exc}"
        ) from exc
    if len(data) > _OPENCODE_MAX_MANAGED_CONFIG_BYTES:
        raise AgentCLIError(
            f"OpenCode system configuration {path!r} exceeds the "
            f"{_OPENCODE_MAX_MANAGED_CONFIG_BYTES} byte managed-config "
            "limit; refusing to start a 2.x server"
        )
    try:
        # OpenCode 2.2.6/2.2.7 consume a leading UTF-8 byte-order mark
        # when reading system config, so decode with utf-8-sig: exactly
        # one leading BOM is consumed and malformed UTF-8 still raises.
        raw = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        # A decode failure is not an OSError, so without this it would
        # escape the auth check and is_llm_available instead of
        # returning the normal unavailable-provider result.
        raise AgentCLIError(
            f"OpenCode system configuration {path!r} could not be decoded as UTF-8: {exc}"
        ) from exc
    # Substitution runs over the raw text before JSONC parsing (pinned
    # config/variable.ts), comments included, and an unescaped env
    # expansion is kept whenever the result still parses. A token
    # anywhere in the raw document, in a value this gate never inspects
    # or inside a comment the parser would discard, can therefore
    # reshape the document the server acts on and change the effective
    # plugin policy despite a literal deny. The parsed document cannot
    # establish that policy, so any token in the raw text refuses here,
    # before comment stripping can hide it. One exception, pinned
    # 2.2.6/2.2.7: a file reference is left literal when the trimmed
    # text since the last line feed starts with `//`, so it never
    # expands and does not refuse; an env reference on such a line,
    # and any reference in a trailing comment, a string, or a block
    # comment, still refuses, since the env pass has no exemption and
    # the trimmed prefix on those lines does not start with `//`.
    found = _opencode_first_raw_substitution_token(raw)
    if found is not None:
        kind, offset = found
        raise AgentCLIError(
            f"OpenCode system configuration {path!r} uses an {kind} "
            f"substitution reference at offset {offset} in the raw "
            "document: OpenCode expands file and environment references "
            "in the full text before parsing, so the effective managed "
            "policy cannot be established from the literal document; "
            "refusing to start a 2.x server"
        )
    try:
        config = json.loads(_strip_opencode_jsonc_comments(raw))
    except json.JSONDecodeError as exc:
        raise AgentCLIError(
            f"OpenCode system configuration {path!r} could not be parsed: {exc}"
        ) from exc
    except ValueError as exc:
        # A decimal integer above Python's int conversion limit raises
        # plain ValueError, not JSONDecodeError, during json.loads; it
        # is a malformed managed policy, not an empty one.
        raise AgentCLIError(
            f"OpenCode system configuration {path!r} could not be parsed: {exc}"
        ) from exc
    except RecursionError as exc:
        # A hostile nesting depth blows the JSON parser's stack; that is
        # a malformed managed policy, not an empty one.
        raise AgentCLIError(
            f"OpenCode system configuration {path!r} is nested too deeply to parse"
        ) from exc
    if not isinstance(config, dict):
        raise AgentCLIError(f"OpenCode system configuration {path!r} is not a JSON object")
    return config


def _opencode_system_config_dir(env: dict[str, str] | None = None) -> str:
    """Return the platform system directory OpenCode 2.x discovers.

    This is the single effective lookup for the system-source gate: the
    gate never reads ``_OPENCODE_SYSTEM_CONFIG_DIR`` directly. On
    Windows the directory is ``<ProgramData>\\opencode`` where
    ProgramData comes from *env*, the environment passed to the OpenCode
    child, when given. The gate must inspect the same directory the
    child resolves: deriving it from the parent environment while the
    scrubbed child env dropped PROGRAMDATA let the child fall back to
    ``C:\\ProgramData`` while the gate inspected another drive. The
    lookup is case-insensitive because the scrubbed child env is a
    plain dict while Python exposes the variable as ``PROGRAMDATA``,
    and an empty value falls back to ``C:\\ProgramData``, matching
    OpenCode's ``env.ProgramData || "C:\\\\ProgramData"`` (pinned
    discovery.ts). On other platforms the directory is fixed, so the
    module constant is used (tests monkeypatch it); without *env* the
    constant is used on every platform.
    """
    if env is not None and sys.platform == "win32":
        program_data = None
        for key, value in env.items():
            if key.upper() == "PROGRAMDATA":
                program_data = value
                break
        if not program_data:
            program_data = r"C:\ProgramData"
        return os.path.join(program_data, "opencode")
    return _OPENCODE_SYSTEM_CONFIG_DIR


# Legacy policy actions (pinned OpenCode 2.2.6/2.2.7
# packages/schema/src/config/policy.ts): before `mcp.use`, `skill.use`,
# and `plugin.use` existed, `integration.use` covered them with a
# resource prefix, and every policy source decodes through that schema.
# Only prefixed resources convert; a bare `integration.use` `*` keeps
# its action and covers providers and accounts.
_OPENCODE_LEGACY_POLICY_ACTIONS = {
    "mcp": "mcp.use",
    "skill": "skill.use",
    "plugin": "plugin.use",
}


def _opencode_effective_policy_action(action: str, resource: object) -> str:
    """Decode a policy action the way pinned OpenCode 2.2.6/2.2.7 does.

    The pinned decoder (``ConfigPolicy.Info``) leaves every action alone
    except ``integration.use`` with a prefixed resource: the prefix
    before the first ``:`` maps through the legacy table above and the
    resource becomes the remainder after it. A bare resource with no
    separator, or a prefix outside the table, keeps ``integration.use``.
    The effect is preserved by the decoder, so only the action needs
    decoding here; a non-string resource cannot be decoded and is left
    to the caller to refuse as ambiguous.
    """
    if action != "integration.use" or not isinstance(resource, str):
        return action
    separator = resource.find(":")
    if separator == -1:
        return action
    return _OPENCODE_LEGACY_POLICY_ACTIONS.get(resource[:separator], action)


# The token shapes pinned OpenCode 2.2.6/2.2.7 actually substitutes
# (config/variable.ts): `\{env:([^}]+)\}` over the raw text and
# `\{file:[^}]+\}` likewise. An unterminated reference never expands,
# and neither does one with an empty argument, so only a complete
# token with a nonempty argument can change the effective document.


# ECMAScript ``trimStart`` trims WhiteSpace plus LineTerminator
# (ECMA-262): tab, vertical tab, form feed, space, no-break space,
# zero-width no-break space, the Unicode space separators, line feed,
# carriage return, line separator, and paragraph separator. Python
# ``str.lstrip()`` trims a different set: it also trims U+001C-U+001F
# and U+0085, which ECMAScript keeps, and it does not trim U+FEFF,
# which ECMAScript does. The two can therefore disagree about whether
# a file reference sits on a comment line, so the prefix rule below
# uses this set, never ``lstrip()``.
_ECMASCRIPT_TRIM_START = frozenset(
    "\t\v\f \u00a0\ufeff\u1680\u2000\u2001\u2002\u2003\u2004\u2005"
    "\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000\n\r\u2028\u2029"
)


def _ecmascript_trimmed_prefix_is_comment(text: str, line_start: int, end: int) -> bool:
    """Whether the ECMAScript-trimmed prefix ``text[line_start:end]`` starts with ``//``.

    The scan stops at the first character ``trimStart`` would keep,
    so it never copies the prefix: on a long line full of skipped
    file references the prefix would otherwise be sliced and
    re-scanned from every reference, which is quadratic.
    """
    pos = line_start
    while pos < end and text[pos] in _ECMASCRIPT_TRIM_START:
        pos += 1
    return text[pos : pos + 2] == "//"


def _opencode_first_raw_substitution_token(text: str) -> tuple[str, int] | None:
    """Return the kind and offset of the first active token in raw config text.

    Pinned OpenCode 2.2.6/2.2.7 substitutes in two passes
    (``ConfigVariable.substitute`` in ``config/variable.ts``), and this
    guard follows the same order so it inspects the configuration the
    child will. First the environment pass: ``{env:...}`` is replaced
    over the whole original source, with no exemption, so an env
    reference expands wherever it sits, inside a comment, inside a
    string, or nested in a ``{file:}`` argument. Only then the file
    pass: a ``{file:...}`` reference is left literal when the text
    since the last line feed, trimmed with ECMAScript ``trimStart``
    rules, starts with ``//``, and expanded otherwise. That is the
    whole upstream rule: no JSONC state is consulted, a lone carriage
    return does not start a new line, and the closing brace may sit
    on a later line, since the upstream ``[^}]+`` match spans lines. A ``{file:}`` on a line that only
    holds a ``//`` comment is therefore skipped, while a trailing
    comment after configuration, a ``//`` inside a string value, and
    a file reference inside a block comment still refuse, because the
    trimmed prefix on those lines does not start with ``//``.

    Both passes are linear: each reference start is visited once, and
    the closing ``}`` is sought once per reference start. When no
    closing brace follows a reference, no later reference can close
    either, so the scan stops instead of re-scanning the same suffix:
    the regex ``[^}]+`` search rescanned it from every ``{``, which is
    quadratic on malformed config, and this scan runs before the
    subprocess timeout starts. The file pass carries the start of the
    current line with it instead of searching back for every token,
    and classifies the line prefix once per line, so a long line full
    of file references stays linear too. The matched text itself is
    never returned: it can span several fields, so reporting it would
    leak unrelated configuration values into the error.
    """
    # Pass 1: environment references over the whole original source.
    # No exemption applies, and this pass completes before any file
    # exemption below is considered: an env reference nested in a
    # skipped file reference still expands upstream.
    env_found: tuple[str, int] | None = None
    index = 0
    while True:
        start = text.find("{env:", index)
        if start == -1:
            break
        arg_start = start + len("{env:")
        end = text.find("}", arg_start)
        if end == -1:
            break
        if end == arg_start:
            index = end + 1
            continue
        env_found = ("env", start)
        break

    # Pass 2: file references under the upstream prefix rule.
    file_found: tuple[str, int] | None = None
    index = 0
    line_start = 0
    # Whether the current line's prefix, trimmed with ECMAScript
    # trimStart rules, starts with `//`. Classified once per line:
    # the first non-whitespace character of a line cannot change as
    # later references on the same line extend the prefix, so the
    # cached verdict stays valid for every reference on the line.
    line_prefix_comment: bool | None = None
    while True:
        start = text.find("{", index)
        if start == -1:
            break
        newline = text.rfind("\n", index, start)
        if newline != -1:
            line_start = newline + 1
            line_prefix_comment = None
        if not text.startswith("{file:", start):
            index = start + 1
            continue
        arg_start = start + len("{file:")
        end = text.find("}", arg_start)
        if end == -1:
            break
        if end == arg_start:
            index = end + 1
            continue
        if line_prefix_comment is None:
            line_prefix_comment = _ecmascript_trimmed_prefix_is_comment(text, line_start, start)
        if line_prefix_comment:
            # The skipped span may hold the line feed the next
            # token's prefix is measured from; gaps and spans are
            # disjoint, so tracking it here keeps the pass linear.
            # It is applied only after the prefix check above: a
            # line feed inside this token's own argument must not
            # move the start of the line the token sits on.
            newline = text.rfind("\n", start, end)
            if newline != -1:
                line_start = newline + 1
                line_prefix_comment = None
            index = end + 1
            continue
        file_found = ("file", start)
        break

    if env_found is None:
        return file_found
    if file_found is None:
        return env_found
    return env_found if env_found[1] <= file_found[1] else file_found


class _OpencodeSubstitutionScanner:
    """Single-pass scanner for substitution tokens across serialized chunks.

    The serialized document is scanned as it streams out of the JSON
    encoder, one chunk at a time, without ever joining it: only the
    token state (a ``{env:``/``{file:`` prefix in progress, which kind
    it is, and whether its argument has started) and the starting
    offset of the in-progress token are carried between chunks. A
    chunk boundary can fall anywhere, inside the prefix, inside the
    argument, or just before the closing brace, and the token is
    still found with its offset in the full serialized document. An
    unterminated reference at the end of the document is not a token,
    matching the complete-token rule. A chunk is never rescanned and
    no suffix of the document is ever copied or retained.
    """

    def __init__(self) -> None:
        self._offset = 0
        self._prefix = ""
        self._token_start = 0
        self._token_kind: str | None = None
        self._arg_started = False

    def feed(self, chunk: str) -> tuple[str, int] | None:
        """Scan *chunk*, returning the first complete token found, if any."""
        for char in chunk:
            found = self._consume(char)
            self._offset += 1
            if found is not None:
                return found
        return None

    def _consume(self, char: str) -> tuple[str, int] | None:
        if self._token_kind is not None:
            if char == "}":
                kind = self._token_kind
                start = self._token_start
                self._token_kind = None
                self._prefix = ""
                if self._arg_started:
                    return kind, start
                # An empty argument never expands, so the token is
                # skipped and scanning continues past it.
                return None
            self._arg_started = True
            return None
        if self._prefix:
            candidate = self._prefix + char
            if "{env:".startswith(candidate) or "{file:".startswith(candidate):
                self._prefix = candidate
                if candidate == "{env:":
                    self._token_kind = "env"
                    self._arg_started = False
                elif candidate == "{file:":
                    self._token_kind = "file"
                    self._arg_started = False
                return None
            # The prefix broke: the character itself may open a new
            # token (``{{env:x}``), so it is reprocessed from idle.
            self._prefix = ""
            return self._consume(char)
        if char == "{":
            self._prefix = "{"
            self._token_start = self._offset
        return None


def _opencode_check_managed_structure(value: object, source_path: str, description: str) -> None:
    """Enforce the node and depth bounds on a parsed managed document.

    Two walks, both fail-closed with :class:`AgentCLIError`. The first
    counts each distinct container once: binary plists can share a
    container between several parents or refer back to an earlier
    container, so a subtree already checked is skipped by identity
    (re-checking it could only repeat the same verdict), while a
    container that refers back to one of its own ancestors is a cycle
    and refuses, since the pinned runtime serializes the plist to JSON
    text, which cannot represent a cycle. Identity and depth are
    checked before any child is visited, and children are iterated
    lazily, so a shared container is never copied again on revisit and
    a wide container never allocates its whole child list before the
    node limit can stop it.

    The second walk bounds the expanded document: serialization
    expands every occurrence of a shared container again, so a shared
    subtree can pass the first walk and still exceed the node and
    depth budgets while being serialized. The expanded size of each
    distinct container is memoized by identity, so this costs one
    visit per distinct container plus one lookup per occurrence,
    never a re-walk. Nesting is capped at
    :data:`_OPENCODE_MAX_MANAGED_CONFIG_DEPTH`, and the node count at
    :data:`_OPENCODE_MAX_MANAGED_CONFIG_NODES`. A cycle, excessive
    depth, or excessive size raises :class:`AgentCLIError` instead of
    revisiting a subtree many times or raising an uncaught
    ``RecursionError`` during the availability check. In both walks a
    list element counts once: the array index is not a value of its
    own, while dictionary keys and values both count.
    """
    seen: set[int] = set()
    active: set[int] = set()
    count = [0]

    def walk(node: object, depth: int) -> None:
        count[0] += 1
        if count[0] > _OPENCODE_MAX_MANAGED_CONFIG_NODES:
            raise AgentCLIError(
                f"OpenCode {description} {source_path!r} has too many values to "
                "check; refusing to start a 2.x server"
            )
        if not isinstance(node, (dict, list, tuple)):
            return
        # Identity and depth are checked before any child is visited, so
        # an already-seen container is never touched again and a wide
        # container never yields its children before the node limit.
        if depth > _OPENCODE_MAX_MANAGED_CONFIG_DEPTH:
            raise AgentCLIError(
                f"OpenCode {description} {source_path!r} is nested too deeply; "
                "refusing to start a 2.x server"
            )
        ident = id(node)
        if ident in active:
            raise AgentCLIError(
                f"OpenCode {description} {source_path!r} contains a circular "
                "reference; refusing to start a 2.x server"
            )
        if ident in seen:
            return
        seen.add(ident)
        active.add(ident)
        try:
            if isinstance(node, dict):
                for key, item in node.items():
                    walk(key, depth + 1)
                    walk(item, depth + 1)
            else:
                # A list element is one value: the array index is not
                # a value of its own, so counting it as well as the
                # element rejects a managed configuration below the
                # node limit.
                for item in node:
                    walk(item, depth + 1)
        finally:
            active.discard(ident)

    walk(value, 0)

    # Expanded bounds (review round 9, #1086): the walk above checks
    # the depth of every container occurrence, but a shared subtree
    # revisited deep inside the document is skipped without checking
    # its children at that depth, while serialization expands them
    # there. A shared chain first seen near the top and reused near
    # the depth limit can therefore serialize past the limit. The
    # expanded count and container height of each distinct container
    # are memoized by identity: the count adds up once per occurrence,
    # and the height is the deepest container below the node itself
    # (0 for a container holding only scalars, -1 for a scalar), so
    # each occurrence is checked as occurrence depth plus height.
    expanded_memo: dict[int, tuple[int, int]] = {}

    def expanded(node: object, depth: int) -> tuple[int, int]:
        """Return (expanded node count, container height) for *node*."""
        if not isinstance(node, (dict, list, tuple)):
            return (1, -1)
        if depth > _OPENCODE_MAX_MANAGED_CONFIG_DEPTH:
            raise AgentCLIError(
                f"OpenCode {description} {source_path!r} is nested too deeply; "
                "refusing to start a 2.x server"
            )
        ident = id(node)
        if ident in expanded_memo:
            return expanded_memo[ident]
        total = 1
        height = 0
        if isinstance(node, dict):
            child_nodes: Iterable[object] = (
                child for key, item in node.items() for child in (key, item)
            )
        else:
            # A list element is one value: the array index is not a
            # value of its own, so counting it as well as the element
            # rejects a managed configuration below the node limit.
            child_nodes = node
        for child in child_nodes:
            child_total, child_height = expanded(child, depth + 1)
            total += child_total
            if total > _OPENCODE_MAX_MANAGED_CONFIG_NODES:
                raise AgentCLIError(
                    f"OpenCode {description} {source_path!r} has too many values to "
                    "check; refusing to start a 2.x server"
                )
            if child_height >= 0 and depth + 1 + child_height > _OPENCODE_MAX_MANAGED_CONFIG_DEPTH:
                raise AgentCLIError(
                    f"OpenCode {description} {source_path!r} is nested too deeply; "
                    "refusing to start a 2.x server"
                )
            height = max(height, child_height + 1)
        result = (total, height)
        expanded_memo[ident] = result
        return result

    expanded(value, 0)


def _opencode_managed_substitution(
    value: object, source_path: str, description: str
) -> tuple[str, int] | None:
    """Return the kind and serialized offset of the first token in *value*, if any.

    This is the MDM plist path. Pinned OpenCode 2.2.6/2.2.7
    ``loadPreferences`` converts the plist to JSON text, strips the
    profile metadata keys (``discovery.ts`` ``stripPreferenceMetadata``),
    and then expands file and environment references over that text
    (``ConfigVariable.substitute`` in ``config/variable.ts``), so the
    parsed document this gate inspects is not the document the server
    acts on: a literal action of ``{file:action.txt}`` becomes whatever
    that file contains, including ``plugin.use``. The gate cannot
    evaluate those references the way the child would (different
    environment, different working directory, files that may change
    between check and start), so any token that can reach plugin
    policy is refused instead. System config files are not checked
    here: pinned ``loadFile`` substitutes over the raw file text,
    which is scanned on load, and rescanning the parsed document
    would flag an escaped literal (``\\u007b``) that OpenCode never
    expands.

    The check runs over the bounded serialized document, the same text
    the pinned runtime substitutes over, not over each string in
    isolation: a reference that starts in one field can close in a
    later one, so per-string checks accept configuration OpenCode
    rewrites. Keys are covered too, because substitution is textual and
    runs before parsing: a token inside a key can reshape the structure
    the decoder sees. Only the reference kind and its offset in the
    serialized document are reported, never the matched text (which can
    span fields) and never a document path (which would repeat the
    original dictionary keys). A token counts only under the same
    complete-token rule the pinned releases use: ``{env:}`` and an
    unterminated ``{env:foo`` never expand, so neither refuses here.

    The node and depth bounds run first, in
    :func:`_opencode_check_managed_structure`: the distinct walk and
    the expanded walk both cap nesting at
    :data:`_OPENCODE_MAX_MANAGED_CONFIG_DEPTH` and the node count at
    :data:`_OPENCODE_MAX_MANAGED_CONFIG_NODES`. A cycle, excessive
    depth, or excessive size raises :class:`AgentCLIError` instead of
    revisiting a subtree many times or raising an uncaught
    ``RecursionError`` during the availability check. A list element
    counts once in both walks: the array index is not a value of its
    own, while dictionary keys and values both count.
    """
    _opencode_check_managed_structure(value, source_path, description)
    # Strip the profile metadata before serializing, matching pinned
    # ``loadPreferences``: a reference in ``PayloadDisplayName`` or
    # another metadata key alone never reaches substitution. The copy
    # is shallow and top-level only, exactly like the pinned strip;
    # the bounds above still ran on the full document.
    if isinstance(value, dict):
        document: object = {
            key: item
            for key, item in value.items()
            if key not in _OPENCODE_PLIST_PROFILE_METADATA_KEYS
        }
    else:
        document = value
    try:
        # The serialized form is scanned as it streams out, chunk by
        # chunk, in a single pass: the scanner carries only its token
        # state and the starting offset of an in-progress token between
        # chunks, so a token split across chunk boundaries is still
        # found at its offset in the full serialized document, and no
        # chunk is ever rescanned or retained.
        size = 0
        scanner = _OpencodeSubstitutionScanner()
        for chunk in json.JSONEncoder().iterencode(document):
            size += len(chunk)
            if size > _OPENCODE_MAX_MANAGED_CONFIG_SERIALIZED_BYTES:
                raise AgentCLIError(
                    f"OpenCode {description} {source_path!r} serializes to more than "
                    f"{_OPENCODE_MAX_MANAGED_CONFIG_SERIALIZED_BYTES} characters; "
                    "refusing to start a 2.x server"
                )
            found = scanner.feed(chunk)
            if found is not None:
                kind, offset = found
                return kind, offset
    except (TypeError, ValueError, RecursionError) as exc:
        raise AgentCLIError(
            f"OpenCode {description} {source_path!r} could not be serialized "
            f"to check for substitutions: {exc}"
        ) from exc
    return None


def _refuse_opencode_policy_rules(rules: object, path: str, description: str, section: str) -> None:
    """Raise AgentCLIError when one policy list allows ``plugin.use``.

    Shared by ``policies`` and ``experimental.policies``: pinned
    OpenCode 2.2.6/2.2.7 merges both lists into the effective policy
    (``normalize.ts`` ``normalizePolicies``), decoding each through the
    same ``ConfigPolicy.Info``, so a managed allow in either list
    outranks the project deny the same way. A ``plugin.use`` allow is
    checked on the decoded action, so a legacy ``integration.use`` rule
    with a ``plugin:`` resource refuses exactly like a direct
    ``plugin.use`` rule (pinned policy.ts); a rule whose action is not
    a string, or an ``integration.use`` rule whose resource is not a
    string, is ambiguous managed policy and refuses too. The guard
    refuses any ``plugin.use`` allow it encounters, even when another
    managed rule would deny it: pinned OpenCode evaluates the native
    list last, so an experimental allow followed by a native deny-all
    denies every plugin, but the guard still refuses, and the error
    says so, so an operator can tell this blanket restriction apart
    from an effective plugin allow.
    """
    if not isinstance(rules, list):
        raise AgentCLIError(f"OpenCode {description} {path!r} has a non-list {section!r} value")
    for rule in rules:
        if not isinstance(rule, dict):
            raise AgentCLIError(
                f"OpenCode {description} {path!r} has a malformed policy rule in {section!r}"
            )
        action = rule.get("action")
        resource = rule.get("resource")
        if not isinstance(action, str):
            raise AgentCLIError(
                f"OpenCode {description} {path!r} has a malformed policy rule in {section!r}"
            )
        if action == "integration.use" and not isinstance(resource, str):
            raise AgentCLIError(
                f"OpenCode {description} {path!r} has a malformed policy rule in {section!r}"
            )
        if _opencode_effective_policy_action(action, resource) == "plugin.use":
            effect = rule.get("effect")
            if effect not in ("allow", "deny"):
                # Pinned 2.2.6/2.2.7 defines the effect as ``allow``
                # or ``deny`` (``schema/config/policy.ts`` ``Effect``),
                # so anything else is malformed managed policy. The
                # value itself is never formatted into the error: it
                # can be an arbitrary object, including credentials.
                raise AgentCLIError(
                    f"OpenCode {description} {path!r} has a malformed policy rule "
                    f"in {section!r}: the 'effect' value is not 'allow' or 'deny'"
                )
            if effect == "allow":
                raise AgentCLIError(
                    f"OpenCode {description} "
                    f"{path!r} allows 'plugin.use' in {section!r}: the guard refuses any "
                    "managed 'plugin.use' allow, even when another managed "
                    "rule would deny it, so refusing to start a 2.x server"
                )


def _refuse_opencode_managed_config(
    config: dict[str, Any],
    path: str,
    description: str,
    *,
    raw_substitution_checked: bool = False,
) -> None:
    """Raise AgentCLIError when a managed config document configures plugins.

    *config* is the parsed document, *path* its source file (used in the
    error message), *description* the source kind (``"system
    configuration"`` for a system-directory file, ``"managed
    preferences"`` for the macOS MDM plist). Shared by both managed
    sources because both outrank the project deny the same way: a
    ``plugin.use`` allow, or any listed plugin, must refuse the start.
    Both ``policies`` and ``experimental.policies`` are validated the
    same way: pinned OpenCode 2.2.6/2.2.7 merges the experimental list
    into the effective policy (``normalize.ts``
    ``normalizePolicies``), so a managed allow there outranks the
    project deny exactly like one in ``policies``. A non-record
    ``experimental`` value is ignored, matching the pinned
    ``isRecord`` guard.
    A ``{env:...}`` or ``{file:...}`` substitution anywhere in the
    document refuses as well: both pinned releases expand those
    references before recognizing the action (pinned
    ``config/variable.ts``), so a derived action can resolve to a
    managed ``plugin.use`` allow after this guard passes on the
    literal text, and an unescaped env expansion in a value outside
    the policy sections can reshape the whole document when the result
    still parses. The effective policy cannot be established from the
    literal document, so the start is refused rather than guessed at.
    Each source is scanned over the exact text OpenCode substitutes
    over. A file source is scanned as raw text in
    :func:`_load_opencode_system_config`, which also sees tokens inside
    JSONC comments that parsing would discard; pass
    *raw_substitution_checked* for it, so the parsed document is not
    rescanned here (a parsed rescan would flag an escaped literal
    such as ``\\u007b`` that OpenCode never expands). The plist source
    has no raw text: it is serialized, stripped of profile metadata,
    and scanned in :func:`_opencode_managed_substitution`, matching
    pinned ``loadPreferences``. The node and depth bounds run on both
    paths either way.
    """
    if raw_substitution_checked:
        _opencode_check_managed_structure(config, path, description)
        found = None
    else:
        found = _opencode_managed_substitution(config, path, description)
    if found is not None:
        kind, offset = found
        raise AgentCLIError(
            f"OpenCode {description} {path!r} uses an {kind} substitution "
            f"reference at offset {offset} in the serialized document: "
            "OpenCode expands file and environment references before "
            "parsing, so the effective managed policy cannot be "
            "established from the literal document; refusing to start "
            "a 2.x server"
        )
    _refuse_opencode_policy_rules(config.get("policies", []), path, description, "policies")
    experimental = config.get("experimental")
    if isinstance(experimental, dict) and "policies" in experimental:
        _refuse_opencode_policy_rules(
            experimental["policies"], path, description, "experimental.policies"
        )
    for key in ("plugin", "plugins"):
        if key not in config:
            continue
        listed = config[key]
        if isinstance(listed, str):
            listed = [listed]
        elif isinstance(listed, dict):
            listed = list(listed)
        elif not isinstance(listed, list):
            raise AgentCLIError(f"OpenCode {description} {path!r} has a malformed {key!r} value")
        for position, entry in enumerate(listed):
            if isinstance(entry, str) and (not entry or entry.startswith("-")):
                continue
            # A managed plugin entry can be a bare string holding a
            # package URL, so formatting it would put credentials or
            # a signed query into the error, and an entry object can
            # carry option values the same way. Report only the
            # source and the entry position either way.
            detail = f"plugin entry at position {position}"
            raise AgentCLIError(
                f"OpenCode {description} "
                f"{path!r} lists {detail} in {key!r}: refusing to start "
                "a 2.x server with a configured managed plugin"
            )


def _opencode_managed_preference_paths(
    username: str | None = None, env: dict[str, str] | None = None
) -> list[str]:
    """macOS MDM managed-preference plists, most specific first.

    Pinned OpenCode 2.2.6/2.2.7 ``discovery.ts`` ``preferencePaths``: the
    per-user plist wins over the machine-wide one, and only the first
    plist present loads. The username is the one the OpenCode child
    itself resolves: pinned ``discovery.ts`` reads
    ``os.userInfo().username``, and the bundled Bun 1.4.4 runtime
    resolves that from the ``USER`` variable of the child environment
    (``node_os.rs`` ``user_info``), never ``LOGNAME``. Python
    ``getpass.getuser()`` prefers ``LOGNAME``, so with ``LOGNAME=alice``
    and ``USER=bob`` it checked Alice's plist while OpenCode loaded
    Bob's. *username*, when given, is used verbatim (explicit override,
    used by tests). Otherwise the username comes from *env*, the
    environment passed to the child (``os.environ`` when *env* is None,
    matching what the scrubbed child environment carries), and a
    missing or blank ``USER`` refuses startup: without it the child's
    effective identity cannot be established, and guessing would risk
    checking the wrong user's plist.
    """
    if username is None:
        source = env if env is not None else os.environ
        username = source.get("USER")
        if not username or not username.strip():
            raise AgentCLIError(
                "OpenCode managed preferences cannot be checked: the child "
                "environment has no usable USER value, so the username the "
                "OpenCode child would resolve cannot be established; "
                "refusing to start a 2.x server"
            )
    base = "/Library/Managed Preferences"
    return [
        os.path.join(base, username, "ai.opencode.managed.plist"),
        os.path.join(base, "ai.opencode.managed.plist"),
    ]


def _opencode_plist_parse_location(exc: BaseException) -> str | None:
    """Return a safe parse location (``"line N"``) for a plist failure, if one is known.

    plistlib reports failures with a line number but also copies the
    offending property name into some messages (``"missing value for
    key 'x' at line 1"``), so the message itself is never reported.
    Only the line number is extracted: from ``ExpatError`` directly,
    or from the trailing ``"at line N"`` plistlib appends to its
    ``ValueError`` messages. Failures with no location
    (``AttributeError``, ``IndexError``) report none.
    """
    lineno = getattr(exc, "lineno", None)
    if isinstance(lineno, int) and lineno > 0:
        return f"line {lineno}"
    match = re.search(r"at line (\d+)\s*$", str(exc))
    if match is not None:
        return f"line {match.group(1)}"
    return None


def _check_opencode_managed_preferences(env: dict[str, str] | None = None) -> None:
    """Fail closed when a macOS MDM managed-preference plist configures plugins.

    2.x only, darwin only. Managed policies load first and evaluate
    first (pinned ``config.ts``), so an MDM ``plugin.use`` allow or a
    plugin listed in the plist outranks the project deny exactly like a
    system-directory allow does. OpenCode 2.2.6/2.2.7 offers no flag or
    environment variable to suppress managed sources: the server
    bootstrap never passes ``options.system``, so there is no supported
    way to turn them off before startup. The boundary is therefore
    enforced by refusal: when the plist configures a plugin source, the
    2.x server is not started. A missing plist passes; a present plist
    that cannot be read or parsed fails closed. The plist checked is
    the one for the username the child resolves (``USER`` from *env*,
    the environment passed to the child; see
    :func:`_opencode_managed_preference_paths`), never the parent's
    ``LOGNAME`` user.
    """
    if sys.platform != "darwin":
        return
    for path in _opencode_managed_preference_paths(env=env):
        if not os.path.isfile(path):
            continue
        # Only the first plist present loads, matching discovery.ts.
        # The byte limit is enforced on the raw bytes before parsing:
        # handing the full stream to the parser first would let an
        # unbounded plist stall availability before any size check ran.
        try:
            with open(path, "rb") as handle:
                data = handle.read(_OPENCODE_MAX_MANAGED_CONFIG_BYTES + 1)
        except OSError as exc:
            raise AgentCLIError(
                f"OpenCode managed preferences {path!r} could not be read: {exc}"
            ) from exc
        if len(data) > _OPENCODE_MAX_MANAGED_CONFIG_BYTES:
            raise AgentCLIError(
                f"OpenCode managed preferences {path!r} exceeds the "
                f"{_OPENCODE_MAX_MANAGED_CONFIG_BYTES} byte managed-config "
                "limit; refusing to start a 2.x server"
            )
        try:
            config = plistlib.loads(data)
        except (ValueError, ExpatError, AttributeError, IndexError, TypeError) as exc:
            # A malformed XML plist can fail inside the parser with
            # AttributeError (a bad <date> value) or IndexError (a
            # <key> outside any dict), and an incomplete plist date can
            # also raise TypeError; all three are data-dependent
            # failures, so they translate to AgentCLIError like any
            # other parse failure instead of escaping the availability
            # check. The parser message is never copied: it can name
            # the offending property. Only the file and a safe
            # location (the line number, when the parser reports one)
            # are reported.
            location = _opencode_plist_parse_location(exc)
            detail = f" at {location}" if location is not None else ""
            raise AgentCLIError(
                f"OpenCode managed preferences {path!r} could not be parsed: "
                f"malformed property list{detail}"
            ) from exc
        except RecursionError as exc:
            # A hostile nesting depth blows the plist parser's stack; a
            # plist that cannot be parsed is a malformed managed policy,
            # not an empty one.
            raise AgentCLIError(
                f"OpenCode managed preferences {path!r} could not be parsed: nested too deeply"
            ) from exc
        if not isinstance(config, dict):
            raise AgentCLIError(f"OpenCode managed preferences {path!r} is not a dictionary")
        _refuse_opencode_managed_config(config, path, "managed preferences")
        return


def _check_opencode_system_directory(system_dir: str) -> None:
    """Fail closed when the platform system directory configures plugins.

    Split out of :func:`_check_opencode_system_sources` so a missing
    system directory does not skip the MDM preference check. A missing
    directory means no machine-wide source exists and this part passes.
    A directory that cannot be listed, or a system config file that
    cannot be read or parsed, fails closed.

    The config filenames and plugin directory names are probed as
    canonical pathnames, never matched against the directory listing:
    ``os.listdir`` returns on-disk casing, so ``"opencode.json" in
    entries`` is a case-sensitive string comparison, while OpenCode
    opens the fixed pathname ``path.join(directory, name)`` through
    the filesystem (pinned ``config.ts`` ``loadDirectory`` over
    ``discovery.ts`` ``names``). On Windows and case-insensitive macOS
    volumes that resolves a differently cased on-disk file, so the
    listing check skipped a config OpenCode would load. Probing the
    canonical pathname with :func:`os.stat` defers to the filesystem's
    own case semantics, so the gate sees exactly the file the child
    would open; a stat failure other than "not present" fails closed.
    The listing itself is still read once as the access probe: a
    directory that cannot be listed fails closed.
    """
    try:
        os.listdir(system_dir)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise AgentCLIError(
            f"OpenCode system configuration directory {system_dir!r} could not be listed: {exc}"
        ) from exc
    for filename in ("opencode.json", "opencode.jsonc"):
        path = os.path.join(system_dir, filename)
        try:
            mode = os.stat(path).st_mode
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise AgentCLIError(
                f"OpenCode system configuration {path!r} could not be checked: {exc}"
            ) from exc
        if not stat.S_ISREG(mode):
            continue
        config = _load_opencode_system_config(path)
        # The raw file text was already scanned for substitutions on
        # load, so the parsed document is not rescanned here.
        _refuse_opencode_managed_config(
            config, path, "system configuration", raw_substitution_checked=True
        )
    for subdir in ("plugin", "plugins"):
        plugin_dir = os.path.join(system_dir, subdir)
        try:
            mode = os.stat(plugin_dir).st_mode
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise AgentCLIError(
                f"OpenCode system plugin directory {plugin_dir!r} could not be checked: {exc}"
            ) from exc
        if not stat.S_ISDIR(mode):
            continue
        try:
            installed = os.listdir(plugin_dir)
        except OSError as exc:
            raise AgentCLIError(
                f"OpenCode system plugin directory {plugin_dir!r} could not be listed: {exc}"
            ) from exc
        if installed:
            raise AgentCLIError(
                "OpenCode system plugin directory "
                f"{plugin_dir!r} is not empty: refusing to start a 2.x "
                "server with a configured system plugin"
            )


def _check_opencode_system_sources(env: dict[str, str] | None = None) -> None:
    """Fail closed when a managed OpenCode source configures plugins.

    2.x only. A managed ``plugin.use`` allow outranks the project deny
    (verified live on real 2.2.7: a configured system plugin runs during
    startup while the agent permission check passes), so the project
    policy alone cannot close the boundary. Before any 2.x server starts
    (the preflight ``debug agents --standalone`` and the ``auth list
    --standalone`` probe), inspect both managed sources and refuse when
    either configures any plugin source:

    - the platform system directory (see
      :func:`_opencode_system_config_dir`; callers pass the child
      environment so the inspected path is the child's effective path);
    - on macOS, the MDM managed-preference plist (see
      :func:`_check_opencode_managed_preferences`), resolved for the
      username the child environment names via ``USER``.

    Each source refuses on:

    - a ``policies`` rule whose decoded action is ``plugin.use`` and an
      effect of ``allow``, which outranks the project deny, or any
      other effect value, which is malformed (pinned 2.2.6/2.2.7
      defines the effect as ``allow`` or ``deny``): a direct
      ``plugin.use`` rule, or a legacy ``integration.use`` rule with a
      ``plugin:`` resource, which the pinned policy decoder converts
      to ``plugin.use``; the same validation applies to
      ``experimental.policies``, which pinned OpenCode 2.2.6/2.2.7
      merges into the effective policy;
    - any plugin listed in ``plugin`` or ``plugins`` (add operations
      only: a ``-name`` removal entry configures no plugin);
    - any entry under ``<system dir>/plugin`` or ``<system dir>/plugins``;
    - any ``{env:...}``/``{file:...}`` substitution in the ``policies``
      rules or ``plugin``/``plugins`` values: both pinned releases
      expand those references before recognizing the action (pinned
      ``config/variable.ts``), so a file-derived action can resolve to
      a managed ``plugin.use`` allow after a literal check passes.

    A missing source means no machine-wide plugin exists there and that
    part passes. A source that cannot be listed, read, or parsed fails
    closed: an unreadable managed policy must never be treated as an
    empty one.
    """
    _check_opencode_system_directory(_opencode_system_config_dir(env))
    _check_opencode_managed_preferences(env)


def _preflight_opencode_policy(
    binary: str, argv: list[str], child_env: dict[str, str], temp_root: str
) -> None:
    """Fail closed unless OpenCode's fully resolved policy is exact.

    1.x: ``debug config`` prints the resolved config, and macOS MDM
    preferences are loaded after ``OPENCODE_CONFIG_CONTENT`` with no
    supported disable flag in any window version. Querying the final
    config with the exact environment and directory prevents a managed
    ``share: auto`` (or another late source) from silently reopening ambient
    capabilities before the inference process is allowed to start.
    2.x: ``debug config`` no longer prints resolved config, so the policy is
    delivered as a project ``opencode.jsonc`` and verified through
    ``debug agents``, which prints the resolved per-agent permission list
    (#1084). ``OPENCODE_CONFIG_CONTENT`` is honoured on 2.x too (verified
    live on real 2.2.7), so the preflight checks the resolved list the
    server actually computes, not one file's text. Before that probe
    starts a server, the preflight also runs the system-source gate
    (:func:`_check_opencode_system_sources`): a system-level
    ``plugin.use`` allow outranks the project deny, so a configured
    system plugin would run during startup while the agent permission
    check passes.
    """

    def run_probe(command: list[str], label: str) -> bytes:
        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                cwd=temp_root,
                env=child_env,
            )
        except (FileNotFoundError, OSError) as exc:
            raise AgentCLIError(f"OpenCode {label} preflight could not start: {exc}") from exc

        returncode, stdout_raw, _stderr_raw, overflow = _run_bounded(proc, b"", 15)
        if overflow:
            raise AgentCLIError(f"OpenCode {label} preflight exceeded its output limit")
        if returncode is None:
            raise AgentCLIError(f"OpenCode {label} preflight timed out")
        if returncode != 0:
            raise AgentCLIError(f"OpenCode {label} preflight exited with code {returncode}")
        return stdout_raw

    version_raw = run_probe([binary, "--version"], "version")
    version = _parse_opencode_version(version_raw)
    if _is_supported_opencode_version(version):
        agent_name = _opencode_agent_name(argv)
        stdout_raw = run_probe([binary, "debug", "config"], "policy")
        return _preflight_opencode_policy_v1(agent_name, stdout_raw)
    if _is_supported_opencode_version_v2(version):
        agent_name = _opencode_agent_name(argv)
        # A system-level plugin.use allow outranks the project deny and a
        # configured system plugin loads into the server before the project
        # policy is read (verified live on real 2.2.7, #1086), so the gate
        # runs before any 2.x server starts, including this preflight.
        # The child environment is passed so the gate inspects the
        # directory the child resolves, not the parent's.
        _check_opencode_system_sources(child_env)
        try:
            _write_opencode_project_config(temp_root, agent_name)
        except OSError as exc:
            raise AgentCLIError(
                f"OpenCode policy preflight could not write the project policy: {exc}"
            ) from exc
        # --standalone runs a private server on an OS-assigned port for this
        # command alone (verified on 2.2.6/2.2.7, #1084): the default service
        # resolver would start a background service on the fixed channel
        # port, so an ordinary service already using that port, or two
        # overlapping scans, makes the isolated service fail to bind and
        # the preflight fail. The standalone server dies with this command
        # (its stdin lease closes), so no service is left behind.
        stdout_raw = run_probe([binary, "debug", "agents", "--standalone"], "agents")
        _parse_opencode_debug_agents(stdout_raw, agent_name)
        return
    version_text = version_raw.decode("utf-8", errors="replace").strip()
    raise AgentCLIError(
        "OpenCode security policy is verified only for versions "
        f"{_OPENCODE_SUPPORTED_VERSIONS_TEXT} and "
        f"{_OPENCODE_SUPPORTED_VERSIONS_V2_TEXT}; found "
        f"{version_text[:80]!r}"
    )


def _preflight_opencode_policy_v1(agent_name: str, stdout_raw: bytes) -> None:
    """Verify the 1.x resolved config from ``debug config`` output.

    Split out of :func:`_preflight_opencode_policy` so the 1.x subset check
    stays untouched by the 2.x ``debug agents`` path.
    """
    try:
        config = json.loads(stdout_raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AgentCLIError("OpenCode policy preflight returned malformed JSON") from exc
    if not isinstance(config, dict):
        raise AgentCLIError("OpenCode policy preflight returned a non-object config")

    expected_sensitive = {
        "autoshare": False,
        "autoupdate": False,
        "default_agent": agent_name,
        "instructions": [],
        "mcp": {},
        "permission": {"*": "deny"},
        "plugin": [],
        "share": "disabled",
        "skills": {"paths": [], "urls": []},
        "snapshot": False,
        "tools": None,
    }
    for key, expected in expected_sensitive.items():
        if config.get(key) != expected:
            raise AgentCLIError(f"OpenCode policy preflight found unsafe resolved setting {key!r}")

    agents = config.get("agent")
    selected = agents.get(agent_name) if isinstance(agents, dict) else None
    if not isinstance(selected, dict) or selected.get("permission") != {"*": "deny"}:
        raise AgentCLIError("OpenCode policy preflight found an overridable agent permission")


def _build_opencode_argv(binary: str, model: str, max_output_tokens: int = 0) -> list[str]:
    """Build argv for a text-only, deny-all ``opencode run`` call.

    Flags chosen (verified against ``opencode`` 1.18.31-1.19.4 ``run --help``,
    byte-identical across .34/.35/1.19.0 and across 1.19.1-1.19.4, whose
    only change is the hidden ``--share`` flag; on 2.2.6/2.2.7 ``run --help``
    still offers ``--agent``/``--format json``/``--model`` but not ``--pure``,
    #1084):

    ``run``
        Non-interactive single-shot mode. With no positional message, the
        prompt is piped to stdin by run_agent_cli — untrusted content never
        reaches argv.

    ``--pure``
        Run without external plugins. 1.x only: ``--pure`` is an unknown
        flag on 2.x (verified on 2.2.6/2.2.7, #1084: it prints the ``run``
        help text and exits 1), so the 2.x argv omits it; plugin isolation
        on 2.x comes from the project policy instead (``plugin.use`` deny
        for every target, see ``_opencode_config_2x``). The version is
        probed here so the flag decision is made before the preflight
        runs; an unknowable version keeps the 1.x shape and the preflight
        fails closed on version.

    ``--standalone`` (2.x only)
        Run with a private server instead of the background service. The
        2.x ``run`` otherwise connects to an already-running service when
        one exists, or starts one on the fixed channel port; either breaks
        isolation (an ambient service, or a bind collision with one) and
        leaves a daemon behind. The standalone server listens on an
        OS-assigned port and dies with this command, so overlapping scans
        cannot collide and no service is left behind (verified live on
        2.2.7, #1084: a service already on the default port fails the
        managed path, two concurrent standalone calls succeed).

    ``--agent skillspector-deny-all-<nonce>``
        Select the unguessable per-invocation agent installed through
        ``OPENCODE_CONFIG_CONTENT``. Its agent-local permission is a wildcard
        deny; the child environment also supplies final-merge
        ``OPENCODE_PERMISSION={"*":"deny"}`` so built-in, custom, MCP, and
        future tool names all remain unavailable.

    ``--format json``
        Emit raw JSON events to stdout for structured parsing.

    ``--model <label>``
        Model in ``provider/model`` form (validated). Omitted by default so
        opencode uses the CLI default model (forwarded only when
        SKILLSPECTOR_MODEL is set).

    The shared runner also isolates every OpenCode config/state path, disables
    ambient instructions, skills, external plugins (the internal OAuth/provider
    plugins stay enabled, see ``_prepare_opencode_env``), auto-sharing,
    snapshots and updates,
    scrubs secret-bearing environment variables, delivers untrusted content
    via stdin only, and never passes ``--auto``.

    Deliberately NOT included:
    - ``--auto`` — auto-approves permissions (dangerous); never use it.
    - ``max_output_tokens`` — ``run`` has no token flag (accepted for
      CliSpec uniformity and ignored, like codex/gemini).
    """
    # --model omitted by default -> opencode uses the CLI default model
    # (forwarded only when SKILLSPECTOR_MODEL is set).
    model_arg = ["--model", _validate_model_label(model)] if model else []
    agent_name = f"{_OPENCODE_AGENT_PREFIX}-{secrets.token_hex(16)}"
    version = _probe_opencode_version(binary)
    pure_arg = [] if version is not None and version[0] == 2 else ["--pure"]
    standalone_arg = ["--standalone"] if version is not None and version[0] == 2 else []
    return [
        binary,
        "run",
        *pure_arg,
        *standalone_arg,
        "--agent",
        agent_name,
        "--format",
        "json",
        *model_arg,
    ]


def _parse_opencode_output(raw: str) -> str:
    """Extract assistant text from ``opencode run --format json`` JSONL events.

    Recorded against opencode 1.18.33 (``run --help`` is byte-identical
    across 1.18.31-1.18.35/1.19.0 and across 1.19.1-1.19.4, and every member
    carries the live nonce run recorded above), whose events look like:

        {"type": "step_start", ..., "part": {"type": "step-start", ...}}
        {"type": "text", ..., "part": {"type": "text", "text": "hi", ...}}
        {"type": "step_finish", ..., "part": {"type": "step-finish", ...}}

    The assistant text arrives in ``part.text`` of ``text`` events; every
    other event (step boundaries and the like) carries no reply text and is
    skipped. Non-JSON lines (banner/TUI noise) are skipped, mirroring the
    codex parser's tolerance. Multiple ``text`` events are concatenated in
    order (streamed chunks).

    Raises:
        AgentCLIError: when stdout is empty or holds no ``text`` event.
    """
    chunks: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj: Any = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        part = obj.get("part")
        if not isinstance(part, dict):
            continue
        if str(part.get("type", "")).lower() != "text":
            continue
        text = part.get("text")
        if isinstance(text, str) and text:
            chunks.append(text)
    reply = "".join(chunks).strip()
    if not reply:
        raise AgentCLIError(
            f"opencode returned no assistant text in JSON output; raw={raw[:400]!r}"
        )
    return reply


# ---------------------------------------------------------------------------
# Per-CLI authentication probes (cheap, local — run once per scan)
# ---------------------------------------------------------------------------


def _claude_auth_check(binary: str) -> tuple[bool, str | None]:
    """Check claude is authenticated via ``claude auth status`` (no inference)."""
    try:
        with tempfile.TemporaryDirectory(
            prefix="skillspector_claude_auth_", ignore_cleanup_errors=True
        ) as cwd:
            result = subprocess.run(
                [binary, "--setting-sources=", "auth", "status"],
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                shell=False,
                timeout=15,
                env=_scrub_env(),
            )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        return False, f"claude auth status check failed: {exc}"
    out = (result.stdout or b"").decode("utf-8", errors="replace").strip()
    try:
        logged_in = bool(json.loads(out).get("loggedIn"))
    except (json.JSONDecodeError, AttributeError):
        logged_in = result.returncode == 0 and "not logged in" not in out.lower()
    if result.returncode != 0 or not logged_in:
        return False, "claude is not authenticated (run `claude auth login`)"
    return True, None


def _codex_auth_check(binary: str) -> tuple[bool, str | None]:
    """Report Codex unavailable without starting a process (fail closed)."""
    return False, _CODEX_DISABLED_REASON


def _gemini_auth_check(binary: str) -> tuple[bool, str | None]:
    """Gemini availability probe.

    The Gemini CLI (0.46.0) has no cheap non-interactive auth-status command, so
    we treat binary-on-PATH as available and let the first real call fail closed
    if auth is missing.
    """
    return True, None


def _opencode_auth_check(binary: str) -> tuple[bool, str | None]:
    """Check opencode is authenticated via ``opencode auth list`` (no inference).

    The caller must already have resolved ``binary``. The probe uses the same
    scrubbed environment as inference, runs inside the same kind of
    isolated temporary directory (``cwd=tmp_root``), performs no
    inference, and completes well under 15s. On 2.x it first runs the
    system-source gate (:func:`_check_opencode_system_sources`), then
    writes the project policy into that directory and runs ``auth list
    --standalone --format json``, so the probe uses a private server
    instead of the background service on the fixed port and a
    configured project plugin cannot load; a configured system plugin
    is refused by the gate before the probe starts (verified live on
    real 2.2.7: ``auth list --standalone --format json`` prints ``[]``
    when unauthenticated). On 1.x the child environment keeps
    ``OPENCODE_DISABLE_PROJECT_CONFIG=1`` (see
    ``_prepare_opencode_env``), so the probe cannot walk up to an
    ancestor project. Fail-closed: probe error/timeout, non-zero exit,
    zero parsed credentials everywhere, or unparseable output all return
    ``(False, reason)``. 1.x returns ``True`` only when at least one parsed
    credential/environment-key count is positive. 2.x prints no counts, so
    it runs ``auth list --standalone --format json`` and returns ``True``
    only when the parsed array of integrations with connections is
    non-empty (verified on 2.2.6/2.2.7: ``[]`` when unauthenticated, #1084).
    """
    tmp_root = tempfile.mkdtemp(prefix="skillspector_opencode_auth_")
    try:
        try:
            policy_argv = _build_opencode_argv(binary, "", 0)
            child_env = _prepare_opencode_env(_scrub_env(), tmp_root, policy_argv)
            version_result = subprocess.run(
                [binary, "--version"],
                capture_output=True,
                shell=False,
                timeout=15,
                cwd=tmp_root,
                env=child_env,
            )
            version = _parse_opencode_version(version_result.stdout or b"")
            if version_result.returncode != 0 or (
                not _is_supported_opencode_version(version)
                and not _is_supported_opencode_version_v2(version)
            ):
                return (
                    False,
                    "opencode_cli requires OpenCode "
                    f"{_OPENCODE_SUPPORTED_VERSIONS_TEXT} or "
                    f"{_OPENCODE_SUPPORTED_VERSIONS_V2_TEXT} "
                    "for its verified deny-all policy",
                )
            if _is_supported_opencode_version_v2(version):
                # 2.x only: refuse a configured system plugin before the
                # probe starts a server, exactly as the preflight does
                # for inference (see _check_opencode_system_sources).
                # The gate raises AgentCLIError; the auth check reports
                # availability as a (False, reason) tuple, so convert it
                # here instead of letting it escape to is_available.
                # The child environment is passed so the gate inspects
                # the directory the child resolves, not the parent's.
                try:
                    _check_opencode_system_sources(child_env)
                except AgentCLIError as exc:
                    return False, str(exc)
                # Then deliver the project policy into the isolated
                # directory before the probe, exactly as the preflight
                # does for inference, so a configured project plugin
                # cannot load during availability. Any write failure is
                # caught below and fails closed.
                _write_opencode_project_config(tmp_root, _opencode_agent_name(policy_argv))
            auth_argv = (
                [binary, "auth", "list", "--standalone", "--format", "json"]
                if _is_supported_opencode_version_v2(version)
                else [binary, "auth", "list"]
            )
            result = subprocess.run(
                auth_argv,
                capture_output=True,
                shell=False,
                timeout=15,
                cwd=tmp_root,
                env=child_env,
            )
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
            return False, f"opencode auth list check failed: {exc}"
    finally:
        _cleanup_temp_dir(tmp_root)
    if result.returncode != 0:
        return False, "opencode is not authenticated (run `opencode auth login`)"
    if _is_supported_opencode_version_v2(version):
        try:
            entries = json.loads((result.stdout or b"").decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, "opencode is not authenticated (run `opencode auth login`)"
        if isinstance(entries, list) and entries:
            return True, None
        return False, "opencode is not authenticated (run `opencode auth login`)"
    out = re.compile(r"\x1b\[[0-9;]*m").sub(
        "", (result.stdout or b"").decode("utf-8", errors="replace")
    )
    creds_match = re.compile(r"(\d+)\s+credentials?").search(out)
    env_match = re.compile(r"(\d+)\s+environment variables?").search(out)
    num_creds = int(creds_match.group(1)) if creds_match else 0
    num_env_keys = int(env_match.group(1)) if env_match else 0
    if num_creds <= 0 and num_env_keys <= 0:
        return False, "opencode is not authenticated (run `opencode auth login`)"
    return True, None


# ---------------------------------------------------------------------------
# Antigravity CLI  (registered but DISABLED — verified incompatible)
#
# The Antigravity CLI (binary: ``agy``) was tested end-to-end against the real
# binary (agy 0.x and re-verified on agy 1.0.10, logged in). It CANNOT be driven
# programmatically and so is kept fail-closed:
#   * Its ``--print`` / ``--prompt`` mode renders the response to the TTY only.
#     With stdout captured via a pipe (exactly how run_agent_cli must invoke it),
#     it HANGS and returns EMPTY stdout (and empty stderr) — the response never
#     reaches us. (On 1.0.10, `agy --print` produced 0 bytes of stdout and did
#     not honour even `--print-timeout 30s`, requiring an external kill; its
#     `--help` still exposes only TTY-oriented --print/--prompt with no headless
#     JSON-stdout mode. agy remains a TTY/language-server app, not a
#     stdin->stdout filter like claude/codex/gemini ``-p``.)
#   * It also takes the prompt as an argv VALUE, not stdin — at odds with our
#     "untrusted content via stdin, never argv" rule and bounded by OS argv size.
#   * Its backend is Gemini (Google Cloud Code Assist), so it adds no capability
#     over the working ``gemini_cli`` provider, which returns JSON over stdin.
# It stays in the registry (and fails closed) so the limitation is documented in
# one place. To enable later: if agy gains a headless/structured stdout mode
# (e.g. ``--output-format json`` written to a pipe), wire _build_agy_argv to it
# and replace _agy_auth_check with a real probe — exactly as was done for gemini.
# ---------------------------------------------------------------------------


def _build_agy_argv(binary: str, model: str, max_output_tokens: int = 0) -> list[str]:
    """Antigravity CLI argv — disabled: agy can't be captured from a pipe.

    Fails closed: raising here guarantees ``agy`` is never invoked, since its
    print mode emits to a TTY only and would silently return nothing (an empty
    response must never be mistaken for a clean analysis). See the note above.
    """
    raise AgentCLIError(
        "antigravity_cli (agy) cannot be driven programmatically: its print mode "
        "renders to a TTY and returns empty stdout on a pipe; refusing to run. "
        "Its backend is Gemini — use SKILLSPECTOR_PROVIDER=gemini_cli instead."
    )


def _agy_auth_check(binary: str) -> tuple[bool, str | None]:
    """Report antigravity as unavailable: verified incompatible (fail-closed)."""
    return (
        False,
        "antigravity_cli (agy) is registered but disabled: its print mode renders "
        "to a TTY and emits nothing on a pipe, so it cannot be captured "
        "programmatically. Its backend is Gemini — use gemini_cli instead.",
    )


# ---------------------------------------------------------------------------
# CLI registry
#
# HOW TO ADD A NEW AGENT CLI (no changes to run_agent_cli or the security core):
#   1. Write three small functions above:
#        _build_<name>_argv(binary, model, max_output_tokens) -> argv
#        _parse_<name>_output(raw) -> str
#        _<name>_auth_check(binary) -> (available, reason)
#      If the CLI needs extra process isolation, also provide a fixed
#      ``prepare_env(clean_env, temp_root, argv)`` callback and optional
#      ``preflight(binary, argv, child_env, temp_root)`` in its ``CliSpec``.
#      Keep the security posture: no shell, NO tool execution, NO auto-approve,
#      prompt via stdin (run_agent_cli handles stdin), fail-closed on any error.
#   2. Add a CliSpec entry to _REGISTRY below.
#   3. Add a ~5-line provider subclass of AgentCLIProviderBase under
#      providers/<name>_cli/ (just BINARY_NAME — no model_registry.yaml; CLI
#      providers pin no model and use package-wide default token budgets).
#   4. Register it in providers/__init__.py:_select_active_provider.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CliSpec:
    """Everything provider-specific about one agent CLI, behind one lookup."""

    binary: str
    build_argv: Callable[[str, str, int], list[str]]
    parse_output: Callable[[str], str]
    auth_check: Callable[[str], tuple[bool, str | None]]
    prepare_env: Callable[[dict[str, str], str, list[str]], dict[str, str]] | None = None
    preflight: Callable[[str, list[str], dict[str, str], str], None] | None = None


_REGISTRY: dict[str, CliSpec] = {
    "claude": CliSpec("claude", _build_claude_argv, _parse_claude_output, _claude_auth_check),
    "codex": CliSpec("codex", _build_codex_argv, _parse_codex_output, _codex_auth_check),
    "gemini": CliSpec("gemini", _build_gemini_argv, _parse_gemini_output, _gemini_auth_check),
    "opencode": CliSpec(
        "opencode",
        _build_opencode_argv,
        _parse_opencode_output,
        _opencode_auth_check,
        _prepare_opencode_env,
        _preflight_opencode_policy,
    ),
    # Disabled (fails closed via _build_agy_argv). agy's backend is Gemini, so it
    # reuses _parse_gemini_output rather than duplicating it — though parse is
    # never reached while _build_agy_argv raises. See the antigravity note above.
    "agy": CliSpec("agy", _build_agy_argv, _parse_gemini_output, _agy_auth_check),
}


def get_spec(name: str) -> CliSpec:
    """Return the :class:`CliSpec` for *name*, or raise for an unknown CLI."""
    spec = _REGISTRY.get(name)
    if spec is None:
        raise AgentCLIError(
            f"unsupported agent CLI {name!r}; known: {', '.join(sorted(_REGISTRY))}"
        )
    return spec


def is_available(binary_name: str) -> tuple[bool, str | None]:
    """Return ``(available, reason)``: the binary is on PATH AND authenticated."""
    spec = get_spec(binary_name)
    binary = find_binary(spec.binary)
    if binary is None:
        return False, f"{spec.binary!r} binary not found on PATH"
    return spec.auth_check(binary)


# ---------------------------------------------------------------------------
# Bounded process execution
# ---------------------------------------------------------------------------


def _drain_stream(stream: Any, buf: bytearray, cap: int, on_overflow: Any) -> None:
    """Read *stream* into *buf* up to *cap* bytes, then stop reading.

    Calls *on_overflow* once if the cap is reached so the caller can react
    (e.g. kill a runaway process). Never raises.
    """
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            remaining = cap - len(buf)
            if remaining > 0:
                buf.extend(chunk[:remaining])
            if len(buf) >= cap:
                on_overflow()
                break
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


_CLEANUP_RETRIES = 10
_CLEANUP_RETRY_DELAY_S = 0.2


def _cleanup_temp_dir(path: str) -> None:
    """Best-effort removal of the per-invocation temp cwd.

    On Windows a directory cannot be deleted while any process has it as its
    working directory or holds a handle inside it. The agent CLI's process
    tree can outlive the direct child by a beat (a ``.cmd`` shim's node child,
    or a killed-but-not-reaped child on the timeout path), so the first
    attempts may fail transiently with ``WinError 32``. Retry briefly, then
    leak the directory with a warning rather than raise: by the time cleanup
    runs the model's response is already in hand, and a temp-dir leak must
    never fail the batch (#315).
    """
    for _ in range(_CLEANUP_RETRIES):
        try:
            shutil.rmtree(path)
            return
        except OSError:
            time.sleep(_CLEANUP_RETRY_DELAY_S)
    shutil.rmtree(path, ignore_errors=True)
    if os.path.isdir(path):
        logger.warning(
            "Could not remove temp dir %s (handle still held by the CLI "
            "process tree?); leaking it rather than failing the batch",
            path,
        )


def _run_bounded(
    proc: subprocess.Popen, prompt_bytes: bytes, timeout: float
) -> tuple[int | None, bytes, bytes, bool]:
    """Drive *proc* to completion with memory and time bounds.

    Feeds *prompt_bytes* to stdin and drains stdout/stderr concurrently (so a
    large prompt cannot deadlock against a chatty child). stdout is capped at
    ``MAX_OUTPUT_BYTES`` and stderr at ``MAX_STDERR_BYTES``; if stdout exceeds
    its cap the process is killed immediately rather than buffered to memory.

    Returns ``(returncode, stdout, stderr, overflow)``. ``returncode`` is
    ``None`` when the call timed out; ``overflow`` is True when stdout hit the
    cap (the process was then killed).
    """
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    overflow = threading.Event()

    def _kill_on_overflow() -> None:
        overflow.set()
        proc.kill()

    def _feed_stdin() -> None:
        try:
            if proc.stdin is not None:
                proc.stdin.write(prompt_bytes)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except OSError:
                pass

    threads = [
        threading.Thread(target=_feed_stdin, daemon=True),
        threading.Thread(
            target=_drain_stream,
            args=(proc.stdout, stdout_buf, MAX_OUTPUT_BYTES, _kill_on_overflow),
            daemon=True,
        ),
        threading.Thread(
            target=_drain_stream,
            args=(proc.stderr, stderr_buf, MAX_STDERR_BYTES, lambda: None),
            daemon=True,
        ),
    ]
    for t in threads:
        t.start()

    try:
        returncode: int | None = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        returncode = None

    for t in threads:
        t.join(timeout=5)

    return returncode, bytes(stdout_buf), bytes(stderr_buf), overflow.is_set()


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def run_agent_cli(
    binary_name: str,
    prompt: str,
    *,
    model: str,
    max_output_tokens: int = 8192,
    timeout: float = CLI_TIMEOUT_SECONDS,
) -> str:
    """Run an agent CLI and return the assistant response text.

    This is the single security-hardened entry point.  All security
    invariants are enforced here:

    - Binary is located via ``shutil.which``; missing binary raises.
    - Untrusted ``prompt`` is delivered via stdin, **never** in argv.
    - ``shell=False`` throughout — no shell interpolation.
    - Environment is scrubbed of secrets before the child is spawned.
    - Process runs in a fresh temporary directory with no access to the
      caller's CWD.
    - Hard timeout; ``subprocess.TimeoutExpired`` is re-raised as
      :class:`AgentCLIError`.
    - Non-zero exit code raises :class:`AgentCLIError` (fail-closed).
    - stdout is streamed with a hard ``MAX_OUTPUT_BYTES`` cap; the process is
      killed if it exceeds the cap (no unbounded buffering).

    Args:
        binary_name: A registered agent CLI name (see ``_REGISTRY``), e.g.
                     ``"claude"``, ``"codex"``, or ``"gemini"``.
        prompt:       The complete prompt string. Delivered to the CLI via
                      stdin only — never placed in argv.
        model:        Model label (e.g. ``"claude-sonnet-4-6"``).
        max_output_tokens: Hint for claude; not forwarded for codex.
        timeout:      Seconds before the subprocess is killed.

    Returns:
        The assistant's text response as a plain string.

    Raises:
        AgentCLIError: on any failure (missing binary, non-zero exit,
            timeout, empty / malformed output).
    """
    spec = get_spec(binary_name)
    binary = find_binary(spec.binary)
    if binary is None:
        raise AgentCLIError(
            f"{spec.binary!r} binary not found on PATH; "
            "install it or use a different SKILLSPECTOR_PROVIDER"
        )

    # -- Input size guard -----------------------------------------------------
    prompt_bytes = prompt.encode("utf-8", errors="replace")
    if len(prompt_bytes) > MAX_INPUT_BYTES:
        raise AgentCLIError(
            f"prompt exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES}); got {len(prompt_bytes)} bytes"
        )

    # -- Build argv via the registry (no untrusted content here) ---------------
    argv = spec.build_argv(binary, model, max_output_tokens)

    # -- Run in a temporary directory (no CWD access) -------------------------
    # mkdtemp + explicit best-effort cleanup instead of TemporaryDirectory:
    # the context manager's rmtree-at-__exit__ raises on Windows while the
    # CLI's process tree still holds the directory as its cwd, turning an
    # already-successful call into a batch failure (#315).
    tmp_cwd = tempfile.mkdtemp(prefix="skillspector_cli_")
    try:
        # -- Scrub and apply any CLI-specific isolation policy ----------------
        child_env = _scrub_env()
        if spec.prepare_env is not None:
            try:
                child_env = spec.prepare_env(child_env, tmp_cwd, argv)
            except OSError as exc:
                raise AgentCLIError(
                    f"{binary_name} environment isolation could not be established: {exc}"
                ) from exc

        # A CLI whose security depends on resolved runtime configuration must
        # prove that configuration safe before receiving untrusted input.
        if spec.preflight is not None:
            spec.preflight(binary, argv, child_env, tmp_cwd)

        logger.debug(
            "Running %s argv=%r cwd=%s timeout=%ss",
            binary_name,
            argv,
            tmp_cwd,
            timeout,
        )
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                cwd=tmp_cwd,
                env=child_env,
            )
        except FileNotFoundError as exc:
            raise AgentCLIError(f"{binary_name} binary disappeared after lookup: {exc}") from exc

        # Stream stdout/stderr with hard memory caps so a runaway or compromised
        # CLI cannot exhaust memory before the cap is enforced (a chatty child
        # could otherwise buffer unbounded output until the timeout).
        returncode, stdout_raw, stderr_raw, overflow = _run_bounded(proc, prompt_bytes, timeout)
    finally:
        _cleanup_temp_dir(tmp_cwd)

    # -- Fail-closed checks ---------------------------------------------------
    if overflow:
        raise AgentCLIError(
            f"{binary_name} produced more than MAX_OUTPUT_BYTES ({MAX_OUTPUT_BYTES}); killed"
        )
    if returncode is None:
        raise AgentCLIError(f"{binary_name} timed out after {timeout}s")
    if returncode != 0:
        stderr_snippet = stderr_raw[:500].decode("utf-8", errors="replace")
        stdout_snippet = stdout_raw[:2000].decode("utf-8", errors="replace")
        if binary_name == "opencode" and any(
            marker in stdout_snippet for marker in _ZEN_FREE_TIER_MARKERS
        ):
            raise AgentCLIError(
                "opencode Zen refused the call: its free tier can only be used "
                "from within OpenCode, and it rejects the deny-all sandbox "
                "isolation this provider requires. Use a key-backed model "
                "instead, or retry if Zen's policy changes. Refusing to "
                "weaken the sandbox: no fallback without isolation."
            )
        raise AgentCLIError(
            f"{binary_name} exited with code {returncode}; stderr={stderr_snippet!r}"
        )

    raw_text = stdout_raw.decode("utf-8", errors="replace")

    # -- Parse envelope via the registry --------------------------------------
    return spec.parse_output(raw_text)
