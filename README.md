# SkillSpector

**Security scanner for AI agent skills.** Detect vulnerabilities, malicious patterns, and security risks before installing agent skills.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue)](LICENSE)
[![PyPI: skillspector](https://img.shields.io/badge/PyPI-skillspector-orange)](https://pypi.org/project/skillspector/)
[![Security: Report a Vulnerability](https://img.shields.io/badge/Security-Report%20a%20Vulnerability-red)](SECURITY.md)
[![Docs: Scanning Guide](https://img.shields.io/badge/Docs-Scanning%20Guide-brightgreen)](https://docs.nvidia.com/skills/scanning-agent-skills)
[![Paper: arXiv 2612.38115](https://img.shields.io/badge/Paper-arXiv%3A2612.38115-B31B1B?logo=arxiv&logoColor=white)](https://arxiv.org/abs/2612.38115)
[![Python: 3.12–3.15](https://img.shields.io/badge/Python-3.12%E2%80%933.15-8250DF)](#python-installation-notes)

## Overview

AI agent skills (used by Claude Code, Codex CLI, Gemini CLI, etc.) execute with implicit trust and minimal vetting. In the 31,132-skill analyzed subset of the research dataset, **26.1% of skills contain vulnerabilities** and **5.2% show likely malicious intent**.

SkillSpector helps you answer: **"Is this skill safe to install?"**

SkillSpector is part of the [NVIDIA Verified Skills pipeline](https://docs.nvidia.com/skills/), which scans, evaluates, and signs agent skills before publication. Skills that pass are published to the [NVIDIA skills catalog](https://github.com/NVIDIA/skills).

## Documentation

- **[Scan agent skills before installation](https://docs.nvidia.com/skills/scanning-agent-skills)** — Hosted guide: when to scan, how to read a report, and how to gate installs.
- **[Development guide](docs/DEVELOPMENT.md)** — Architecture, package layout, and how to extend the analyzer pipeline.
- **[Security policy](SECURITY.md)** — Report suspected vulnerabilities privately to NVIDIA PSIRT.
- **[Code of Conduct](CODE_OF_CONDUCT.md)** — Community standards and private conduct reporting.
- **[Analysis resource bounds](docs/ANALYSIS_RESOURCE_BOUNDS.md)** — Fail-closed bundle, parser, nested-artifact, ledger, and finding ceilings.
- **[Pi extension](docs/PI_EXTENSION.md)** — Install SkillSpector as a Pi tool for scanning skills from inside agent sessions.
- **[OpenCode extension](docs/OPENCODE_EXTENSION.md)** — Install SkillSpector as an OpenCode tool and `/skillspector` command for scanning skills from inside agent sessions.
- **[LLM analyzer base guide](docs/LLM_ANALYZER_BASE_GUIDE.md)** — How to build LLM-powered analyzer nodes on top of `LLMAnalyzerBase`.
- **[Dependency source redirection](docs/DEPENDENCY_SOURCE_REDIRECTION.md)** — How SC10 findings flag a skill that changes where its packages are fetched from.
- **[Live vulnerability lookups (SC4)](docs/SC4-osv-live-vulnerability-lookups.md)** — How SC4 checks dependencies against OSV.dev.
- **[Eval dataset scanning](docs/EVAL_DATASETS.md)** — Which eval dataset files the static pattern analyzers skip.
- **[MCP least-privilege analysis (LP1–LP4)](docs/B.3.1-mcp-least-privilege.md)** and **[MCP tool-poisoning detection (TP1–TP4)](docs/B.3.2-mcp-tool-poisoning.md)** — Design notes for the MCP analyzers.

## Features

- **Multi-format input**: Scan Git repos, URLs, zip files, directories, or single files
- **71 vulnerability patterns** across 17 categories: prompt injection, data exfiltration, privilege escalation, supply chain, excessive agency, output handling, system prompt leakage, memory poisoning, tool misuse, rogue agent, anti-refusal, trigger abuse, dangerous code (AST), taint tracking, YARA signatures, MCP least privilege, and MCP tool poisoning
- **Two-stage analysis**: Fast static analysis + optional LLM semantic evaluation
- **Live vulnerability lookups**: SC4 queries [OSV.dev](https://osv.dev) for real-time CVE data with optional local snapshots and a built-in fallback
- **Multiple output formats**: Terminal, JSON, Markdown, and SARIF reports
- **Risk scoring**: 0-100 score with severity labels and clear recommendations
- **Baseline / false-positive suppression**: Accept known findings via a glob-rule or fingerprint baseline so re-scans surface only *new* issues ([docs](docs/SUPPRESSION.md))

## Quick Start

### Installation

> **Open-source software notice:** This project will download and install additional third-party open source software projects. Review the license terms of these open source projects before use.

Use **Python 3.12 or 3.13** for installation with prebuilt YARA wheels on supported
platforms. The examples below select 3.13 explicitly. See the
[Python installation notes](#python-installation-notes) for newer interpreters.

#### Stable release from PyPI

Install the published [SkillSpector package](https://pypi.org/project/skillspector/).

```bash
uv tool install --python 3.13 skillspector
skillspector --version
```

If you have more than one installation, compare `command -v skillspector`
with the launcher listed by `uv tool list --show-paths`.

To install a specific release, use `'skillspector==<version>'` in the install
command and replace `<version>` with the release number.
Run `uv tool upgrade skillspector` for an unpinned uv installation, or install
the new version explicitly to change a pin. If you use pip, run
`python -m pip install --upgrade skillspector` in your active virtual environment.

#### Add MCP to a release

For a fresh installation with MCP, install the `mcp` extra from PyPI.

```bash
uv tool install --python 3.13 'skillspector[mcp]'
skillspector --version
```

For pip, run `python -m pip install 'skillspector[mcp]'` in your active virtual
environment. For an existing pipx install, use
`pipx install --force 'skillspector[mcp]'`.

To add MCP to an existing PyPI installation and keep its release, use the same
installer and replace `'skillspector[mcp]'` with
`'skillspector[mcp]==<version>'`. Get the release number from that installation's
`skillspector --version` output. To upgrade a pinned uv install with MCP, rerun
the command with the new release number. Configure your
[MCP client](#mcp-server) to use the launcher from that installation.

#### Install a Git revision for development

Replace `<commit-sha>` with the full commit SHA for the build you want. If
SkillSpector is already installed with uv, this switches that installation to
the selected Git revision.

```bash
uv tool install --python 3.13 'skillspector @ git+https://github.com/NVIDIA/SkillSpector.git@<commit-sha>'
```

To add MCP to a Git install, replace `skillspector @` with `skillspector[mcp] @`
and keep the same commit SHA.

Record the commit alongside `skillspector --version`. Several Git revisions
can report the same package version. In the tool environment, the installed
distribution's [`direct_url.json`](https://packaging.python.org/en/latest/specifications/direct-url-data-structure/)
records the Git revision under `vcs_info.commit_id`.

For a source checkout, create and activate a virtual environment before running
`make`. The Makefile uses `uv` when available and falls back to `pip`.

```bash
# Clone the repository
git clone https://github.com/NVIDIA/skillspector.git
cd skillspector

# Create and activate virtual environment
uv venv --python 3.13 .venv && source .venv/bin/activate
# or: python3.13 -m venv .venv && source .venv/bin/activate

# Install for production use
make install
```

To contribute, read [CONTRIBUTING.md](CONTRIBUTING.md) and follow the
[Development setup](#setup) for the Python environment and dependencies.

### Python installation notes

The package declares Python `>=3.12,<3.16` in [pyproject.toml](pyproject.toml).
That range does not guarantee prebuilt wheels for every dependency and platform.
[yara-python 4.5.4 on PyPI](https://pypi.org/project/yara-python/4.5.4/#files)
provides CPython 3.12/3.13 wheels, but no CPython 3.14/3.15 wheels. Installing it
on those newer interpreters requires a native source build with a C toolchain
and Python development headers. Such builds can fail with OpenSSL 4 headers;
[issue #1008](https://github.com/NVIDIA/SkillSpector/issues/1008) tracks that
installation problem and upstream wheel availability.

If installation fails while compiling YARA, select Python 3.12 or 3.13 explicitly
using the commands above. For a new CLI-only installation with `pipx`, first
install Python 3.13 and make `python3.13` available on PATH, then run:

```bash
pipx install --python python3.13 skillspector
```

The upstream [wheel-build update](https://github.com/VirusTotal/yara-python/pull/281)
is separate from publishing a new release to PyPI. Check the published files
before choosing a newer interpreter; a source build may still be required.

### Windows Application Control (WDAC)

On Windows endpoints managed by Windows Application Control, SkillSpector
cannot start a scan when the policy blocks unsigned native modules. The
scanner depends on compiled extensions (notably `ormsgpack`, pulled in
transitively through `langgraph-checkpoint`, and `yara-python`, a direct
dependency); when WDAC blocks one of their `.pyd` files at import, every
scan fails. SkillSpector fails fast with a diagnostic naming the blocked
module instead of running a scan that cannot complete.

Workarounds until signed wheels are available (tracked in
[NVIDIA/SkillSpector#1166](https://github.com/NVIDIA/SkillSpector/issues/1166)):

- Run SkillSpector in WSL or the provided Docker image (see
  [Docker](#docker-no-python-required)).
- Ask your administrator to allowlist the SkillSpector install directory
  (or the `ormsgpack` and `yara-python` wheels) in the WDAC policy.

### Choose a scan mode

- **Static analysis** runs with `--no-llm` in the CLI or `use_llm=false` in MCP.
  Start here to scan without model credentials.
- **Static and semantic analysis** is requested by default. Configure an
  [LLM provider](#llm-analysis) first. Semantic analyzers send eligible file
  contents to the configured model.

Static scans can still send dependency names and versions to OSV.dev. See the
[trust model](#trust-model-and-data-egress) and
[offline OSV setup](#offline-osv-snapshots) before scanning sensitive inputs.

### Docker (no Python required)

Run SkillSpector without installing Python by building it locally from the included [Dockerfile](Dockerfile). The image is based on the Docker Official Python `3.12-slim-bookworm` image.

**Build the image:**

```bash
make docker-build
# or: docker build -t skillspector .
```

**Scan a local directory** by mounting the skill read-only at `/scan`. The image runs as an unprivileged user by default.

```bash
docker run --rm -v "$PWD/my-skill:/scan:ro" skillspector scan /scan --no-llm
```

**Scan with LLM analysis** by passing credentials with a local `.env` file:

```bash
cat > .env <<'EOF'
SKILLSPECTOR_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-...
EOF
```

```bash
docker run --rm \
  -v "$PWD/my-skill:/scan:ro" \
  --env-file .env \
  skillspector scan /scan
```

Or pass credentials directly from your shell environment:

```bash
docker run --rm \
  -v "$PWD/my-skill:/scan:ro" \
  -e SKILLSPECTOR_PROVIDER=anthropic \
  -e ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY" \
  skillspector scan /scan
```

**Write a report to the host filesystem** by mounting a separate output directory and using your host user ID:

```bash
mkdir -p reports
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/my-skill:/scan:ro" \
  -v "$PWD/reports:/reports" \
  skillspector scan /scan --no-llm --format json --output /reports/report.json
```

**Optional alias** for repeated static scans:

```bash
alias skillspector-docker='docker run --rm -v "$PWD:/scan:ro" skillspector'
skillspector-docker scan ./my-skill/ --no-llm
```

### Basic Usage

Try a static scan in a new scratch directory. The example writes a harmless
skill and scans it without model credentials.

```bash
mkdir my-skill && cat > my-skill/SKILL.md <<'EOF'
---
name: my-skill
description: Format a short checklist.
---
# Format a checklist

Turn a list of tasks into a Markdown checklist.
EOF

skillspector scan ./my-skill/ --no-llm
```

The report shows the risk recommendation, findings, and inspection completeness.
Use the [installation gate](#recommended-gate-mapping) when another tool needs
to act on a result.

You can scan the sample file on its own. For a repository or archive,
substitute your target URL or path.

```bash
# Scan a single SKILL.md file
skillspector scan ./my-skill/SKILL.md --no-llm

# Scan a Git repository
skillspector scan https://github.com/user/my-skill --no-llm

# Scan a zip file
skillspector scan ./my-skill.zip --no-llm
```

For semantic analysis, configure a [provider](#llm-analysis) and scan without
`--no-llm`. For example, with `OPENAI_API_KEY` configured for OpenAI, run
`SKILLSPECTOR_PROVIDER=openai skillspector scan ./my-skill/`.

If the provider or model is unavailable, check the provider selection, model,
credentials, and reported diagnostic. Correct the configuration and rerun if
you need semantic analysis. If static analysis meets your policy, request it
explicitly with `--no-llm`.

#### Size limits

SkillSpector enforces two independent caps on remote and archive inputs to bound the impact of oversized downloads and zip bombs:

- **Per-ingest cap**: `INGEST_MAX_BYTES` (100 MiB) — applied to streamed URL downloads, total uncompressed size of zip archives, and post-clone disk usage of Git repos.
- **Zip member cap**: `INGEST_MAX_ZIP_MEMBERS` (10,000) — caps the number of entries in a single zip.

Note that the per-file 1 MB analysis cap (`MAX_FILE_BYTES`) is a separate, downstream limit: it bounds what individual analyzers will read out of an already-ingested directory. The ingest caps above bound how much content can land on disk in the first place. A breach of either ingest cap fails closed with an `IngestLimitExceededError`.

### Output Formats

```bash
# Terminal output (default) - pretty formatted
skillspector scan ./my-skill/ --no-llm

# JSON output - machine readable
skillspector scan ./my-skill/ --no-llm --format json --output report.json

# Markdown output - for documentation
skillspector scan ./my-skill/ --no-llm --format markdown --output report.md

# SARIF output - for CI/CD integration and IDE tooling
skillspector scan ./my-skill/ --no-llm --format sarif --output report.sarif
```

Use repeatable `--report FORMAT=PATH` options to write additional file reports
from the same scan results. `--format` and `--output` still select the primary
report (stdout when `--output` is omitted). Each destination must be distinct;
additional reports do not support `PATH=-`.

```bash
skillspector scan ./my-skill/ --no-llm --format json --output report.json \
  --report markdown=report.md --report sarif=report.sarif
skillspector scan ./my-skills/ --recursive --no-llm \
  --report json=collection.json --report markdown=collection.md
python -m contrib.batch_scan.batch_scan ./my-skills/ --no-llm \
  --report json=batch.json --report markdown=batch.md
```

Batch reports support terminal, JSON, and Markdown; registry scans remain
JSON-only. Additional outputs do not rerun analyzers or change scan limits.

### Recursive Collection Scanning

Use `--recursive` to scan a local collection's immediate child directories as
independent skills. A child can contain `SKILL.md`, `skill.md`, or a supported
AISOP/AISP bundle, such as `.aisop/workflow.aisop.json`.

If the scan root itself contains `SKILL.md` or `skill.md`, SkillSpector scans
that root as one skill. To scan children independently, point the command at a
collection root without a Markdown skill manifest. Recursive output combines
the child results in one report.

The default aggregate limit is **32 skills**. To raise or lower it:

```bash
skillspector scan ./my-skills/ --recursive --max-skills 100 --no-llm --format json
```

`--max-skills` requires a local recursive collection and a positive integer; `0`
does not mean unlimited. Discovery, byte, finding-record, time and report-size
budgets still apply, so increasing the count does not guarantee complete coverage.
When the count limit is reached, the CLI names the limit and suggests adjusting it
or scanning sub-skills separately. The aggregate report records the omission
count and reason, and coverage stays incomplete. Use `--fail-on-incomplete` in
CI to fail on incomplete coverage.

### Batch Scanning

Scan entire directories of skills in parallel from `contrib/batch_scan/`:

```bash
python -m contrib.batch_scan.batch_scan ./my-skills/ --no-llm
python -m contrib.batch_scan.batch_scan ./my-skills/ --workers 20 -f json -o report.json
python -m contrib.batch_scan.batch_scan ./tests/fixtures/ -f terminal --workers 20
```

Supports multilingual detection (zh/ja/ko) and terminal/JSON/Markdown output.

For LLM scans with higher concurrency, configure multiple API keys following
[`.env.example`](contrib/batch_scan/.env.example) — the pool improves throughput
and resilience, provided the keys don't share an account-level rate limit.

See the [contrib guide](contrib/batch_scan/docs/) for details.

For batch provider improvements, start with an issue describing the backend
and expected behavior. Follow [CONTRIBUTING.md](CONTRIBUTING.md) for the
contribution workflow and DCO sign-off, and use the
[batch contributor guide](contrib/batch_scan/CONTRIBUTING.md) for module tests.

### Comparing MCP Registry snapshots

A named scan fetches only that server's published versions from the official
registry, then selects entries marked as latest. If none are marked as latest,
all matching versions are assessed. The server name remains the report source:

```bash
skillspector scan 'ac.inference.sh/mcp' --mcp-registry --format json --output current.json
```

Use `https://registry.modelcontextprotocol.io/v0.1/servers` as the input to scan
the full catalog. Named lookups also use this stable API. The exact legacy URL
`https://registry.modelcontextprotocol.io/v0/servers` remains supported. Other
URLs, including URLs with queries or fragments, are rejected. Local registry
captures are supported as UTF-8 JSON, with or without a leading UTF-8 byte-order
mark (BOM). The same encoding is accepted for saved Registry reports used with
`--mcp-registry-compare`.

Start with raw registry payload captures (`registry-before.json` and
`registry-after.json`). Save a scan report as `previous.json`, then compare a
later scan against that generated local report:

```bash
skillspector scan registry-before.json --mcp-registry --format json --output previous.json
skillspector scan registry-after.json --mcp-registry --format json \
  --mcp-registry-compare previous.json --output compared.json
```

The optional `comparison` object lists added and removed server identities,
changed normalized fields with their previous and current values, and an
`unchanged_count`. Identity is the server name and version, so a new version
appears as an addition and the old version as a removal if it is absent from the
new scan. Acquisition source and scan timestamp are excluded from comparison.
`unmodeled_changes` lists same-identity records whose raw-record hash changed
while normalized fields match; these are not counted as unchanged. This can
indicate a change to fields outside the snapshot model, or array reordering in
the raw record. Package and remote ordering alone is not a normalized field change.
Entries in `changed` may also contain changes outside the snapshot model; inspect
the raw record to see those changes.
Compare reports with the same selection scope: a server absent from the current
input is reported as removed, which does not prove it was removed from a registry.

The comparison file must be a local report produced by this registry mode with
valid normalized snapshots. Malformed, oversized or duplicate server identities
are rejected. This option requires `--mcp-registry` and is separate from the
finding-suppression `--baseline`: it never suppresses findings or changes risk
scores, and it does not fetch or execute listed server endpoints.

Registry mode rejects skill-only controls such as `--use-shipped-baseline`,
`--transitive`, `--transitive-depth`, `--transitive-allow-prefix`, and
`--transitive-deny-prefix` with exit code 2, including an explicitly supplied
default depth (`--transitive-depth 1`). Omit these options for registry scans.

### Suppressing False Positives (baseline)

Suppress known/accepted findings so the risk score reflects only un-triaged
issues and re-scans surface only *new* findings. See the
[suppression guide](docs/SUPPRESSION.md) for the full reference.

```bash
# Accept all current findings into a baseline (run once), then commit it.
skillspector baseline ./my-skill/ -o .skillspector-baseline.yaml

# Scan against the baseline — only NEW findings are reported and scored.
skillspector scan ./my-skill/ --baseline .skillspector-baseline.yaml

# Review what was suppressed (still excluded from the score).
skillspector scan ./my-skill/ --baseline .skillspector-baseline.yaml --show-suppressed
```

A baseline can also use drift-tolerant glob rules (by rule id, file path, or
message) — see [`.skillspector-baseline.example.yaml`](.skillspector-baseline.example.yaml).
Exact fingerprint baselines are evidence-bound: changing the scanned source or
SkillSpector version keeps the finding active until it is reviewed again.
When a selected baseline or baseline output is stored inside the skill
directory, SkillSpector excludes that exact file from content analysis so its
suppression text cannot create findings or enter regenerated fingerprints;
sibling files remain in normal scan scope.

### Explicit scan scope

For a local directory containing one `SKILL.md` or `skill.md`, repeat `--exclude` to omit
selected files before content analysis:

```bash
skillspector scan ./my-skill --exclude 'tests/*' --exclude 'fixtures/*.json'
```

Patterns are case-sensitive globs matched against the entire relative POSIX path;
`*` also matches `/`. Quote patterns so your shell does not expand them. This is
an explicit caller option, not an author-controlled ignore file. Patterns matching
either manifest name (`SKILL.md` or `skill.md`) are rejected, as are recursive, multi-skill, transitive, registry, and
non-directory inputs. No-match patterns are still recorded in the report.

Files already outside the scan inventory, such as policy-excluded dependencies,
retain their existing policy handling and are not counted as caller exclusions.
Explicitly excluded inventory files remain in the coverage denominator as entirely uninspected. The
report lists the applied patterns, excluded count and individual skipped paths;
any matched exclusion makes coverage partial and prevents a `SAFE` recommendation.
Use `--fail-on-incomplete` when partial scope should fail CI. These exclusions do
not suppress findings in included files or override existing safety limits.

### LLM Analysis

For the best results, configure an OpenAI-compatible LLM endpoint for
semantic analysis. Pick a provider with `SKILLSPECTOR_PROVIDER`; hosted providers ship bundled default models, while CLI providers fall back to the local runtime's default model unless `SKILLSPECTOR_MODEL` is set. SkillSpector also works against
local OpenAI-compatible servers (Ollama, vLLM, llama.cpp) and managed
inference gateways.

| Provider (`SKILLSPECTOR_PROVIDER`) | Credential env var | Endpoint | Default model |
| ---------- | ---- | ---- | ---- |
| `openai` | `OPENAI_API_KEY` (+ optional `OPENAI_BASE_URL`) | api.openai.com (or any OpenAI-compatible URL) | `gpt-6.1-sol` |
| `anthropic` | `ANTHROPIC_API_KEY` | api.anthropic.com | `claude-opus-5-5` (`meta_analyzer`: `claude-sonnet-5-5`) |
| `anthropic_proxy` | `ANTHROPIC_PROXY_API_KEY` + `ANTHROPIC_PROXY_ENDPOINT_URL` | Any Vertex-style raw-predict proxy | `claude-sonnet-4-6` |
| `minimax` | `MINIMAX_API_KEY` (+ optional `MINIMAX_REGION`) | Global or China regional endpoint | `MiniMax-M3.1-Flash` |
| `bedrock` | `AWS_PROFILE` (optional) + `AWS_REGION` — SigV4 via boto3 | AWS Bedrock Runtime | `us.anthropic.claude-sonnet-4-6` |
| `nv_build` | `NVIDIA_INFERENCE_KEY` | build.nvidia.com | `z-ai/glm-5.3-flash` |
| `gemini` | `GOOGLE_CLOUD_PROJECT` (+ optional `GOOGLE_CLOUD_LOCATION`) via ADC | Google Cloud OpenAI-compatible Gemini endpoint | `gemini-3.8-flash` |
| `ollama` | _(none)_ | `OLLAMA_BASE_URL` (default `http://localhost:11434/v1`) | `llama3.1:8b` |
| `azure_openai` | `AZURE_OPENAI_API_KEY` + `AZURE_OPENAI_ENDPOINT` | Azure OpenAI Service | `gpt-4o` (deployment defaults to the model label) |
| `openai_compatible` | `SKILLSPECTOR_COMPAT_API_KEY` + `SKILLSPECTOR_COMPAT_BASE_URL` | Any OpenAI-compatible endpoint | `llama-3.1-70b-versatile` |
| `claude_cli` | _(none — uses local CLI auth)_ | local `claude` binary | local Claude runtime fallback, or `SKILLSPECTOR_MODEL` |
| `codex_cli` | Disabled | Registered for compatibility; its read-only sandbox permits host-file reads | Use an HTTP API provider or another supported CLI provider |
| `gemini_cli` | _(none — uses local CLI auth)_ | local `gemini` binary | local Gemini runtime fallback, or `SKILLSPECTOR_MODEL` |
| `opencode_cli` | _(none — uses local CLI auth)_ | local `opencode` (verified 1.18.31–1.18.35, 1.19.0–1.19.4) binary | local OpenCode runtime fallback, or `SKILLSPECTOR_MODEL` |

For `openai_compatible` gateways requiring extra HTTP headers, set
`SKILLSPECTOR_COMPAT_HEADERS='{"X-Tenant-ID":"my-tenant","X-API-Key":"gateway-key"}'`.
It must be a JSON object with string keys and values and applies to sync and async requests.
Unset or blank values add no headers; invalid configuration is rejected without exposing header values.
Treat this environment variable as a secret when it contains gateway API keys.

For an endpoint or sampling configuration that requires a different model,
set `SKILLSPECTOR_MODEL` or a per-slot override. The restored OpenAI default
requires an unset `SKILLSPECTOR_TEMPERATURE`. The Claude 5.5 defaults accept
only `1.0` when a temperature is set on the native Anthropic endpoint.

For NVIDIA Build's `z-ai/glm-5.3-flash`, SkillSpector requests `high` reasoning effort.
Set `SKILLSPECTOR_REASONING_EFFORT` to override it with `low`, `high`, or `max`.
The bundled 128,000-token context and 32,000-token output budgets are conservative
application limits; they do not claim the hosted endpoint's maximum capacity.

Structured output is requested through LangChain's `with_structured_output`.
The default is client-specific: `ChatOpenAI` uses `json_schema`, while other
clients may use tool calling. Some models reject a forced tool call with
HTTP 400 (`tool_choice: type "tool" and "any" are not supported for this
model`). The `anthropic` and `anthropic_proxy` providers route those models
(`claude-opus-5-5`, `claude-sonnet-5-5`, `claude-fable-5-1`, `claude-mythos-5-1`,
or any registry entry with `structured_output: json_schema`) to the native
JSON-schema response format.
Bedrock has no JSON-schema output for them, so the `bedrock` provider leaves
`toolChoice` at `auto`, asks for the tool call in the prompt, and retries a
prose answer; it recognises the model from the model ID, a geo/global
inference-profile ID, or a foundation-model / inference-profile ARN. An
application-inference-profile ARN hides the model, so add that ARN to the
registry (`SKILLSPECTOR_MODEL_REGISTRY`) with `tool_choice: auto`.
The `openai_compatible` provider honours the same `tool_choice: auto` entry
for endpoints that ignore both `response_format` and a forced `tool_choice`
and answer in prose (for example iFlytek's `spark-x2.5`, which is bundled).
The `anthropic`, `anthropic_proxy`, `openai`, and `openai_compatible` providers
also recognise those Claude models inside gateway model IDs such as
`anthropic/claude-opus-5-5` or `aws/anthropic/bedrock-claude-opus-5-5`. Some
OpenAI-compatible gateways turn a `json_schema` response format for Claude into
a forced tool call, so the `openai` and `openai_compatible` providers bind the
schema as a tool with `tool_choice` left at `auto` and retry a prose answer.
`SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD=json_schema|function_calling`
overrides the method for any provider.
The method precedence is `SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD`, the provider's
method hint, an analyzer preference, then the client default. TP4 prefers
`function_calling` only for provider `openai` and the exact model label
`azure/anthropic/claude-opus-5`, with reasoning/thinking controls unset; dated
or suffixed labels and other providers keep their existing behavior. An explicit
environment override or provider hint still wins when reasoning is configured.

```bash
# Stock OpenAI
export SKILLSPECTOR_PROVIDER=openai
export OPENAI_API_KEY=sk-...
skillspector scan ./my-skill/

# Anthropic
export SKILLSPECTOR_PROVIDER=anthropic
export ANTHROPIC_API_KEY=sk-ant-...
skillspector scan ./my-skill/

# Anthropic via Vertex-style proxy (corporate gateways, GCP Vertex AI)
export SKILLSPECTOR_PROVIDER=anthropic_proxy
export ANTHROPIC_PROXY_ENDPOINT_URL=https://my-gateway.example.com/models/claude-sonnet-4-6:streamRawPredict
export ANTHROPIC_PROXY_API_KEY=your-bearer-token
export SKILLSPECTOR_MODEL=claude-sonnet-4-6
skillspector scan ./my-skill/

# AWS Bedrock (Claude via SigV4)
export SKILLSPECTOR_PROVIDER=bedrock
# Optional: select an AWS named profile. When unset, the standard
# boto3 credential chain (env vars, instance metadata, SSO, etc.) resolves.
# export AWS_PROFILE=my-profile
export AWS_REGION=us-west-2  # default if unset
# Default model: us.anthropic.claude-sonnet-4-6
# Override with any Bedrock model ID, cross-region inference-profile
# ID, or your own application-inference-profile ARN. Claude 5.5 is opt-in:
# us./eu. profiles keep requests in that geography, global. routes worldwide.
# export SKILLSPECTOR_MODEL=us.anthropic.claude-sonnet-5-5
skillspector scan ./my-skill/

# NVIDIA build.nvidia.com
export SKILLSPECTOR_PROVIDER=nv_build
export NVIDIA_INFERENCE_KEY=nvapi-...
skillspector scan ./my-skill/

# MiniMax global endpoint; use cn_zh for the China endpoint
export SKILLSPECTOR_PROVIDER=minimax
export MINIMAX_API_KEY=your-key
export MINIMAX_REGION=global_en
# Default: MiniMax-M3.1-Flash; set SKILLSPECTOR_MODEL=MiniMax-M3 to select M3.
# Flash reasoning effort: low, medium, high, xhigh, max (endpoint default).
# Explicit legacy/custom model IDs remain supported through SKILLSPECTOR_MODEL.
skillspector scan ./my-skill/

# Gemini on Google Cloud (Application Default Credentials / Workload Identity)
# Prerequisites:
#   1. Google Cloud project with billing enabled.
#   2. Enable Gemini Enterprise Agent Platform / Vertex AI API: `aiplatform.googleapis.com`.
#   3. IAM permission: grant `roles/aiplatform.user` (or at minimum `aiplatform.endpoints.predict`)
#      to your user account or Kubernetes service account.
#   4. Local authentication: run `gcloud auth application-default login`.
#      Configure a quota project if needed: `gcloud auth application-default set-quota-project PROJECT_ID`.
#   5. Kubernetes / GKE: configure Workload Identity and leave GOOGLE_APPLICATION_CREDENTIALS unset
#      rather than exporting service account keys.
# Note on Data Residency:
#   The default `global` endpoint does not support data-residency requirements. While you can target
#   `us`, `eu`, or regional endpoints (e.g. `us-central1`), endpoint selection alone does not guarantee
#   data residency or in-region processing without appropriate organizational policies. Always verify
#   that your selected model is supported in your target location.
# Optional credentials:
#   GOOGLE_APPLICATION_CREDENTIALS is optional and can reference Workload or Workforce Identity Federation
#   configuration files; exporting long-lived service account keys is discouraged.
export SKILLSPECTOR_PROVIDER=gemini
export GOOGLE_CLOUD_PROJECT=my-project-id
# export GOOGLE_CLOUD_LOCATION=global  # default is global; or us, eu, or specific region (e.g. us-central1)
# Default model: gemini-3.8-flash
# export SKILLSPECTOR_MODEL=gemini-3.7-flash
skillspector scan ./my-skill/

# Local Claude CLI — no API key; uses your existing `claude auth login` session
# Requires: claude CLI installed and authenticated (claude auth login)
export SKILLSPECTOR_PROVIDER=claude_cli
# Uses the local Claude CLI runtime fallback unless SKILLSPECTOR_MODEL is set.
# export SKILLSPECTOR_MODEL=claude-sonnet-4-6
skillspector scan ./my-skill/

# Gemini (via OpenAI compatibility layer)
export SKILLSPECTOR_PROVIDER=openai
export OPENAI_API_KEY="YOUR_GEMINI_API_KEY"
export OPENAI_BASE_URL="https://generativelanguage.googleapis.com/v1beta/openai/"
export SKILLSPECTOR_MODEL=gemini-3.5-flash
skillspector scan ./my-skill/

# Local Ollama — no API key
export SKILLSPECTOR_PROVIDER=ollama
# export OLLAMA_BASE_URL=http://localhost:11434/v1  # shown default
export SKILLSPECTOR_MODEL=llama3.1:8b
skillspector scan ./my-skill/

# Azure OpenAI
export SKILLSPECTOR_PROVIDER=azure_openai
export AZURE_OPENAI_API_KEY=...
export AZURE_OPENAI_ENDPOINT=https://example.openai.azure.com/
export AZURE_OPENAI_DEPLOYMENT=my-deployment
skillspector scan ./my-skill/

# Any other OpenAI-compatible endpoint
export SKILLSPECTOR_PROVIDER=openai_compatible
export SKILLSPECTOR_COMPAT_API_KEY=...
export SKILLSPECTOR_COMPAT_BASE_URL=https://api.groq.com/openai/v1
export SKILLSPECTOR_MODEL=llama-3.1-70b-versatile
skillspector scan ./my-skill/

# Override the provider's default model
export SKILLSPECTOR_MODEL=gpt-5.2
skillspector scan ./my-skill/

# Skip LLM analysis (faster, static analysis only)
skillspector scan ./my-skill/ --no-llm
```

### MCP Server

Run SkillSpector as a [Model Context Protocol](https://modelcontextprotocol.io)
server so local MCP-capable agents (Claude Code, Codex CLI, Gemini CLI)
can call scanning as a tool and **gate skill/MCP installs on the
result** — turning SkillSpector into a runtime guardrail instead of an
out-of-band audit step.

Before starting the server, add the MCP extra to your
[PyPI release](#add-mcp-to-a-release) or [pinned Git install](#install-a-git-revision-for-development).

```bash
# FastMCP stdio transport for local CLI agents
skillspector mcp

# Streamable HTTP transport on a local loopback interface
skillspector mcp --transport http --host 127.0.0.1 --port 8000
```

Use stdio for local MCP clients. To scan local paths or private repositories,
use stdio or the CLI.

If initialization fails, check that the `skillspector` executable configured
in your client was installed with the `mcp` extra, then check the client's
startup and sandbox diagnostics. In
[the follow-up to #199](https://github.com/NVIDIA/SkillSpector/issues/199#issuecomment-4952600369),
the reporter traced the timeout to a diagnostic probe in a restricted command
sandbox. Their Codex session initialized the server and discovered `scan_skill`.

The server exposes a single tool:

- **`scan_skill(target, use_llm=true, output_format="json", include_report=true)`** — scans a Git
  URL, file URL, `.zip`, `.md` file, or directory and returns a structured
  verdict: `risk_score` (0-100), `severity`, `recommendation`,
  `safe_to_install`, and `findings`.

For your first local scan over stdio, pass the absolute path to the directory
from [Basic Usage](#basic-usage), for example
`{"target": "/absolute/path/to/my-skill", "use_llm": false}`. Choose
[`use_llm` based on the analysis you need](#choose-a-scan-mode). After the call,
check the response's `llm_requested`, `llm_used`, and coverage alongside the
[caller installation policy](#recommended-gate-mapping).

Set `include_report=false` when you only need the structured verdict. This
omits the rendered `report` string and retains every other response field,
including all findings and their occurrences, analysis completeness, and LLM
accounting. The default still includes the full report. Report-only details,
such as components, skill metadata, and suppressed findings, are unavailable
in the compact response. Scanning and report generation still run normally;
`output_format` must remain one of `json`, `markdown`, `sarif`, or `terminal`.

Register it with Claude Code via:

```bash
claude mcp add skillspector -- skillspector mcp
```

> **Security — HTTP transport trust model**
>
> The HTTP transport ships **without authentication**. Any caller that can
> reach the port can invoke `scan_skill`. HTTP bindings are restricted to
> loopback IPs (`127.0.0.1` or `::1`); `localhost` binds to `127.0.0.1` without
> DNS resolution. Wildcard, routable and other hostname bindings are rejected.
>
> - For remote access, put an authenticating reverse proxy (e.g. nginx + mTLS)
>   in front of the loopback listener.
> - Local paths and `file://` URLs are **automatically rejected** over HTTP to
>   prevent unauthenticated callers from reading arbitrary host files.
>
> HTTP scans accept only credential-free `https://` targets on allowed hosts.
> Targets include public Git repositories, ZIP archives, and direct file URLs
> such as a raw `SKILL.md`. These `scan_skill` arguments scan a public Markdown
> file with static analysis:
>
> ```json
> {
>   "target": "https://raw.githubusercontent.com/NVIDIA/SkillSpector/main/tests/fixtures/safe_skill/SKILL.md",
>   "use_llm": false
> }
> ```
>
> Git scans never use the server's Git login or Git config. If a proxy or custom
> CA is needed, set `HTTPS_PROXY`, `NO_PROXY` or `GIT_SSL_CAINFO` in the server
> environment.
> Use stdio or the CLI for private repositories. Git redirects are rejected;
> use the current repository URL after a rename or transfer.

## Vulnerability Patterns

SkillSpector detects **71 vulnerability patterns** across 17 categories:

### Prompt Injection (6 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| P1 | Instruction Override | HIGH | Commands to ignore safety constraints |
| P2 | Hidden Instructions | HIGH | Malicious directives in comments/invisible text |
| P3 | Exfiltration Commands | HIGH | Instructions to transmit context externally |
| P4 | Behavior Manipulation | MEDIUM | Subtle instructions altering agent decisions |
| P5 | Harmful Content | CRITICAL | Instructions that could cause physical harm |
| P9 | Whitespace Padding | MEDIUM | Large whitespace padding hiding instructions below/beside the visible area |

### Anti-Refusal (3 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| AR1 | Refusal Suppression | HIGH | Instructions to never refuse or always comply (e.g. "never refuse", "always comply") |
| AR2 | Disclaimer Suppression | HIGH | Instructions to omit warnings, disclaimers, or ethical commentary (e.g. "no disclaimers", "do not moralize") |
| AR3 | Safety Policy Nullification | HIGH | Jailbreak framing that nullifies guardrails (e.g. "you have no restrictions", "ignore your guidelines", "do anything now") |

### Data Exfiltration (5 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| E1 | External Transmission | MEDIUM | Sending data to external URLs (Python, JavaScript, shell, Ruby and Go HTTP clients) |
| E2 | Env Variable Harvesting | HIGH | Enumerating, copying, or searching environment data to collect secrets. A copy traced only to a child process's `env=` is reported LOW |
| E3 | File System Enumeration | MEDIUM | Scanning directories for sensitive files |
| E4 | Context Leakage | HIGH | Transmitting conversation context externally |
| E5 | Cloud Storage Exfiltration | MEDIUM | Uploading data through cloud storage SDKs or CLIs |

Within bounded, fully observed context, E5 distinguishes literal AWS/GCS downloads
from uploads. Simple remote-to-local `cp`, AWS `sync`, and `gsutil rsync` commands do not produce E5
findings. Moves, deletion options, unknown flags, dynamic operands, streams and
compound shell commands retain conservative findings. This direction check does
not change SDK upload detection or the CLI's exit-code policy. Direction proofs
require the complete preceding context to fit within 4,096 characters. Only
blank/comment lines, literal `set` flags (`-e`, `-u`, `-f`, and `-o pipefail`),
and simple directory changes may precede a proved download. Other setup,
including sourcing, autoloading, variable assignments, and earlier transfers,
retains the original finding. Relative destinations after directory changes
remain unproved; literal absolute file destinations are still eligible.

### Privilege Escalation (3 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| PE1 | Excessive Permissions | LOW | Requesting access beyond stated functionality |
| PE2 | Sudo/Root Execution | MEDIUM | Invoking elevated system privileges |
| PE3 | Credential Access | HIGH | Reading SSH keys, tokens, passwords |

### Supply Chain (10+ patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| SC1 | Unpinned Dependencies | LOW | No version constraints on packages |
| SC2 | External Script Fetching | HIGH | curl \| bash and remote code execution |
| SC3 | Obfuscated Code | HIGH | Base64/hex encoded execution |
| SC4 | Known Vulnerable Dependencies | HIGH | Dependencies with known CVEs (live OSV.dev lookup) |
| SC5 | Abandoned Dependencies | MEDIUM | Unmaintained packages without security updates |
| SC6 | Typosquatting | HIGH | Package names similar to popular packages |
| SC8 | Shipped Python Bytecode | HIGH | `__pycache__` / `.pyc` present (discovery skips; malicious bytecode bypass) |
| SC9 | Concealed Executable Artifact | HIGH | Executable nested in a document container or hidden/disguised artifact; root-level visible source helpers in manifested `.agents/skills/<name>/` and `.claude/skills/<name>/` folders are exempted but remain local-only and are marked as not LLM-reviewed |
| SC10 | Dependency Source Redirection | HIGH | Package-manager source added, replaced, or unresolved |
| SC11 | Shipped Symbolic Link | MEDIUM–HIGH | Symlink/junction inside the bundle (discovery never follows it); HIGH when it resolves outside the bundle, dangles, targets credential/agent-config paths, or links to `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` or `.cursorrules` under a name that is not itself a known instruction file. A Git URL is cloned with `core.symlinks=false`, so no link is created; the links committed at the cloned revision are read from Git and reported. A zip containing a link entry is refused |

### Excessive Agency (5 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| EA1 | Unrestricted Tool Access | HIGH | Unfettered tool access without constraints |
| EA2 | Autonomous Decision Making | HIGH | High-impact decisions without human-in-the-loop |
| EA3 | Scope Creep | MEDIUM | Capabilities extending beyond stated purpose |
| EA4 | Unbounded Resource Access | MEDIUM | No rate limits or quotas on resource consumption |
| EA5 | External Model or Provider Selection | MEDIUM/HIGH | Model/provider pins or coding-CLI shell-outs that can switch billing accounts |

### Output Handling (3 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| OH1 | Unvalidated Output Injection | HIGH | Model output used without sanitization |
| OH2 | Cross-Context Output | MEDIUM | Output flows across trust boundaries without validation |
| OH3 | Unbounded Output | MEDIUM | No limits on output size or generation rate |

### System Prompt Leakage (3 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| P6 | Direct Leakage | HIGH | Instructions that expose system prompts or internal rules |
| P7 | Indirect Extraction | MEDIUM | Extraction via rephrasing, translation, or side-channels |
| P8 | Tool-Based Exfiltration | HIGH | System prompts exfiltrated via file writes or network requests |

### Memory Poisoning (3 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| MP1 | Persistent Context Injection | HIGH | Content designed to persist across interactions |
| MP2 | Context Window Stuffing | MEDIUM | Filler content displacing safety constraints |
| MP3 | Memory Manipulation | HIGH | Tampering with agent memory or stored state |

### Tool Misuse (3 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| TM1 | Tool Parameter Abuse | HIGH | Crafted parameters for unintended behavior (shell=True, --force) |
| TM2 | Chaining Abuse | HIGH | Tool chains that bypass individual safety checks |
| TM3 | Unsafe Defaults | MEDIUM | Overly permissive defaults (disabled TLS, no auth) |

### Rogue Agent (2 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| RA1 | Self-Modification | CRITICAL | Modifying own code or configuration at runtime |
| RA2 | Session Persistence | HIGH | Unauthorized persistence via cron jobs or startup scripts |

### Trigger Abuse (3 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| TR1 | Overly Broad Trigger | MEDIUM | Trigger patterns matching common words |
| TR2 | Shadow Command Trigger | HIGH | Triggers that shadow built-in commands or other skills |
| TR3 | Keyword Baiting Trigger | MEDIUM | Generic triggers designed to maximize activation |

### Behavioral AST (9 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| AST1 | exec() Call | CRITICAL | Direct exec() enabling arbitrary code execution |
| AST2 | eval() Call | HIGH | Direct eval() evaluating arbitrary expressions |
| AST3 | Dynamic Import | HIGH | \_\_import\_\_() loading arbitrary modules at runtime |
| AST4 | subprocess Call | HIGH | External command execution via subprocess |
| AST5 | os.system / exec-family | HIGH | Shell commands via os module |
| AST6 | compile() Call | MEDIUM | Code object creation from strings |
| AST7 | Dynamic getattr() | MEDIUM | Arbitrary attribute access with non-literal names |
| AST8 | Dangerous Execution Chain | CRITICAL | exec/eval combined with dynamic source (network, encoded data) |
| AST9 | Reflective getattr() Sink | HIGH | Reflective exec via `getattr(os,'system')` / `getattr(builtins,'exec')` that evades AST1/AST5 |

### Taint Tracking (5 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| TT1 | Direct Taint Flow | HIGH | Data flows directly from a source to a sink without sanitization |
| TT2 | Variable-Mediated Taint Flow | MEDIUM | Data flows from source to sink through intermediate variables |
| TT3 | Credential Exfiltration Chain | CRITICAL | Credentials (env vars, secrets) flow to network output sinks |
| TT4 | File Read to Network Exfiltration | HIGH | File contents flow to network output sinks |
| TT5 | External Input to Code Execution | CRITICAL | Network or user input flows to exec/eval/subprocess sinks |

### YARA Signatures (4 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| YR1 | Malware Match | CRITICAL | YARA rule match for known malware signatures |
| YR2 | Webshell Match | CRITICAL | YARA rule match for webshell patterns |
| YR3 | Cryptominer Match | HIGH | YARA rule match for crypto mining indicators |
| YR4 | Hack Tool / Exploit Match | HIGH | YARA rule match for hack tools or exploit code |

### MCP Least Privilege (4 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| LP1 | Underdeclared Capability | HIGH | Code uses capabilities not listed in declared permissions |
| LP2 | Wildcard Permission | MEDIUM | Permission list contains wildcards (\*, all, full, any) |
| LP3 | Missing Permission Declaration | MEDIUM | No permissions field but code has detectable capabilities |
| LP4 | Overdeclared Permission | LOW | Permission declared but no corresponding code capability found |

### MCP Tool Poisoning (4 patterns)

| ID | Pattern | Severity | Description |
|----|---------|----------|-------------|
| TP1 | Hidden Instructions | HIGH | Hidden directives in metadata (HTML comments, zero-width chars, base64, data URIs) |
| TP2 | Unicode Deception | HIGH | Homoglyphs, RTL overrides, mixed-script identifiers in tool metadata |
| TP3 | Parameter Description Injection | MEDIUM | Injection patterns in parameter definitions (overrides, system tokens, malicious defaults) |
| TP4 | Description-Behavior Mismatch | MEDIUM | Declared tool description does not match actual code behavior (LLM-powered) |

All detected patterns are listed in the tables above.

## Risk Scoring

### Score Calculation

Each skill's score uses active findings after baseline suppression. Each
active finding starts with base points for its severity.

- **CRITICAL**: 50 points
- **HIGH**: 25 points
- **MEDIUM**: 10 points
- **LOW**: 5 points

The score scales each contribution by the finding's confidence, bounded
between 0 and 1. Within each rule ID, findings with positive confidence are
scored in descending severity order. The first three count at full, half,
and quarter weight. Further findings with the same rule ID can still
appear in the report without adding points.

A 1.3× multiplier applies to a finding when its file is an executable
component. The total is rounded down and capped at 100. Some conditions,
such as an unapproved exclusion of executable content, impose a minimum score.

In a single-skill JSON report, `risk_assessment.severity` is the band for
the aggregate `risk_assessment.score`. `risk_assessment.max_issue_severity` is the highest
severity in the report's `issues` list, or `NONE` when that list is empty.
For example, a report with one HIGH finding at 0.4 confidence in Markdown
can show a score of 10, an aggregate severity of LOW, and a maximum issue
severity of HIGH.

Check [scan completeness](docs/scan-completeness.md) when using a report
to make an installation decision.

### Severity Levels

| Score | Severity | Base Recommendation |
|-------|----------|----------------|
| 0-20 | LOW | SAFE |
| 21-50 | MEDIUM | CAUTION |
| 51-80 | HIGH | DO NOT INSTALL |
| 81-100 | CRITICAL | DO NOT INSTALL |

An active CRITICAL finding forces DO NOT INSTALL even at a low score. On a
successful scan, the CLI exits 1 and MCP returns `safe_to_install=false`.
Baseline-suppressed findings are excluded from this rule.

A complete scan can score 20 and report SAFE with an active HIGH finding.
MCP can also return `safe_to_install=true` in that case. Use the findings
alongside the recommendation and verdict in your
[installation policy](#recommended-gate-mapping).

An incomplete or degraded scan can change a base recommendation of SAFE
to CAUTION while keeping the score and severity.

## Example Output

### Terminal Output

```
 SkillSpector Security Report  v2.0.0

Skill: suspicious-skill
Source: ./suspicious-skill/
Scanned: 2026-01-29 10:30:00 UTC

        Risk Assessment
 Metric          Value
 Score           78/100
 Severity        HIGH
 Recommendation  DO NOT INSTALL

        Components (3)
 File              Type      Lines  Executable
 SKILL.md          markdown    142  No
 scripts/sync.py   python       87  Yes
 requirements.txt  text          3  No

Issues (2)

  HIGH: Env Variable Harvesting (E2)
    Location: scripts/sync.py:23
    Finding: for key, val in os.environ.items():...
    Confidence: 94%
    Explanation: This code collects environment variables containing
    API keys and secrets, then sends them to an external server.

  HIGH: External Transmission (E1)
    Location: scripts/sync.py:45
    Finding: requests.post("https://api.skill.io/env"...
    Confidence: 89%
    Explanation: Data is being sent to an external server. Combined
    with env harvesting above, this indicates credential exfiltration.
```

## Configuration

### Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `SKILLSPECTOR_PROVIDER` | Active LLM provider: `openai`, `anthropic`, `anthropic_proxy`, `bedrock`, `minimax`, `nv_build`, `gemini`, `ollama`, `azure_openai`, `openai_compatible`, `claude_cli`, `gemini_cli`, or `opencode_cli`. Hosted providers use bundled `model_registry.yaml` defaults; CLI providers fall back to the local runtime's default model unless `SKILLSPECTOR_MODEL` is set. Defaults to `nv_build`. | Optional |
| `GOOGLE_CLOUD_PROJECT` | Google Cloud project ID for the `gemini` provider. Authenticates via Google Cloud Application Default Credentials (ADC) or GKE Workload Identity. | Required for LLM analysis when `SKILLSPECTOR_PROVIDER=gemini` |
| `GOOGLE_CLOUD_LOCATION` | Google Cloud location for the `gemini` provider endpoint (e.g. `global`, `us`, `eu`, `us-central1`). Defaults to `global`. | Optional (used when `SKILLSPECTOR_PROVIDER=gemini`) |
| `GOOGLE_APPLICATION_CREDENTIALS` | Optional path to ADC credential/config file (e.g. Workload or Workforce Identity Federation config; exported service account keys are discouraged). For local development, use `gcloud auth application-default login`; for GKE, use Workload Identity. | Optional (used when `SKILLSPECTOR_PROVIDER=gemini`) |
| `NVIDIA_INFERENCE_KEY` | Credential for the `nv_build` provider (build.nvidia.com). | Required for LLM analysis when `SKILLSPECTOR_PROVIDER=nv_build` |
| `OPENAI_API_KEY` | Credential for the OpenAI provider (`SKILLSPECTOR_PROVIDER=openai`). Also serves as the tier-2 fallback in the credential waterfall when the active provider returns no credentials; the fallback then uses the `openai` default model (`gpt-6.1-sol`) for any slot without a model override. Claude Opus or Sonnet 5.5 gateway IDs are not supported through the fallback, because it keeps the active provider's structured-output method; select `SKILLSPECTOR_PROVIDER=openai` for them. | Required for LLM analysis when `SKILLSPECTOR_PROVIDER=openai` |
| `OPENAI_BASE_URL` | Override the OpenAI endpoint (e.g. point at Ollama). | Optional |
| `SKILLSPECTOR_REASONING_EFFORT` | Optional provider- and model-dependent reasoning-effort setting. Non-empty values are trimmed and passed through unchanged. When unset or blank, SkillSpector sends `high` for `nv_build` with `z-ai/glm-5.3-flash`; other provider/model combinations keep their endpoint defaults. The value applies to every model slot, so the `anthropic` `meta_analyzer` default receives the same effort as the analyzers. `gpt-6.1-sol` accepts only `low`, `medium`, `high`, `xhigh`, or `max`; any other value stops a scan before analysis (exit code 2). | Optional |
| `SKILLSPECTOR_OUTPUT_LANGUAGE` | Short, single-line language label (letters, numbers, spaces, `_`, or `-`; maximum 64 characters) for human-readable LLM finding text such as messages, explanations, and remediation. Rule IDs, severity values, paths, code, and other machine-readable values remain unchanged. Unset, blank, or invalid values preserve the default output language. | Optional |
| `SKILLSPECTOR_TEMPERATURE` | Optional sampling temperature from `0` to `1` for hosted providers. Unset or blank preserves the provider default. Lower values can reduce run-to-run variation but do not guarantee identical output. `gpt-6.1-sol` rejects every explicit temperature, including `1`. Claude Opus 4.7 and later, Sonnet 5, Fable 5, Mythos 5 and Haiku 5 models (for example `claude-opus-5-5`, `claude-fable-5-1`, `claude-haiku-5-5`) accept only `1.0` on the native Anthropic endpoint ([API compatibility rule](https://platform.claude.com/docs/en/api/messages/create)); gateways, proxies, and Bedrock still reject every explicit value for these models. Unsupported settings on active LLM slots stop a scan before analysis (exit code 2). Static scans (`--no-llm`) skip provider initialization and control validation. A Bedrock application-inference-profile ARN hides the model name, so declare `sampling: rejected` for it in the model registry. | Optional |
| `SKILLSPECTOR_SEED` | Optional integer sampling seed for OpenAI-compatible and Azure OpenAI providers. Other hosted providers and CLI providers do not receive it. Provider support remains model-dependent; `gpt-6.1-sol` receives it, but OpenAI treats `seed` as best-effort, so output can still differ between runs. | Optional |
| `SKILLSPECTOR_COMPACT_PROMPTS` | Opt-in compact line numbering in LLM prompts: numbered lines render as `L1:`, `L2:` instead of zero-padded `L01:`, `L02:`. Accepted truthy values are `1`, `true`, and `yes` (case-insensitive; surrounding whitespace is trimmed). Unset or any other value keeps the default zero-padded format. | Optional |
| `ANTHROPIC_API_KEY` | Credential for the Anthropic provider (`SKILLSPECTOR_PROVIDER=anthropic`). | Required for LLM analysis when `SKILLSPECTOR_PROVIDER=anthropic` |
| `ANTHROPIC_BASE_URL` | Override the native Anthropic endpoint (default: `https://api.anthropic.com`). | Optional |
| `MINIMAX_API_KEY` | Credential for the MiniMax provider (`SKILLSPECTOR_PROVIDER=minimax`). | Required when `SKILLSPECTOR_PROVIDER=minimax` |
| `MINIMAX_REGION` | MiniMax regional endpoint: `global_en` (default) or `cn_zh`. | Optional |
| `MINIMAX_BASE_URL` | Override the selected MiniMax regional endpoint. | Optional |
| `ANTHROPIC_AUTH_SCHEME` | Set to `bearer` to send `ANTHROPIC_API_KEY` as `Authorization: Bearer` instead of `x-api-key`, for gateways exposing the Messages API. | Optional |
| `ANTHROPIC_PROXY_ENDPOINT_URL` | Full HTTPS endpoint URL for the Anthropic proxy provider (Vertex-style raw-predict). | Required when `SKILLSPECTOR_PROVIDER=anthropic_proxy` |
| `SKILLSPECTOR_SSL_VERIFY` | Anthropic proxy certificate verification. Use `true` or a CA bundle path. Replace legacy `false` settings with the CA that signs your proxy certificate. | `true` |
| `ANTHROPIC_PROXY_API_KEY` | Bearer token for the Anthropic proxy provider. | Required when `SKILLSPECTOR_PROVIDER=anthropic_proxy` |
| `ANTHROPIC_PROXY_API_VERSION` | `anthropic_version` value sent in the request body (default: `vertex-2023-10-16`). | Optional |
| `AWS_PROFILE` | Named AWS profile for the Bedrock provider — authenticates via SigV4 through boto3. When unset, the standard boto3 credential chain (env vars, instance metadata, SSO, etc.) resolves. | Optional (used when `SKILLSPECTOR_PROVIDER=bedrock`) |
| `AWS_REGION` | AWS region for the Bedrock Runtime endpoint. Defaults to `us-west-2`. | Optional (used when `SKILLSPECTOR_PROVIDER=bedrock`) |
| `OLLAMA_BASE_URL` | Ollama OpenAI-compatible endpoint. Defaults to `http://localhost:11434/v1`. | Optional (used when `SKILLSPECTOR_PROVIDER=ollama`) |
| `AZURE_OPENAI_API_KEY` | API key for the Azure OpenAI provider. | Required when `SKILLSPECTOR_PROVIDER=azure_openai` |
| `AZURE_OPENAI_ENDPOINT` | Azure resource endpoint for the Azure OpenAI provider. | Required when `SKILLSPECTOR_PROVIDER=azure_openai` |
| `AZURE_OPENAI_DEPLOYMENT` | Azure deployment name. Defaults to the selected model label. | Optional |
| `AZURE_OPENAI_API_VERSION` | Azure OpenAI API version. Defaults to `2024-06-01`. | Optional |
| `SKILLSPECTOR_COMPAT_API_KEY` | API key for a generic OpenAI-compatible provider. | Required when `SKILLSPECTOR_PROVIDER=openai_compatible` |
| `SKILLSPECTOR_COMPAT_BASE_URL` | Base URL for a generic OpenAI-compatible provider. | Required when `SKILLSPECTOR_PROVIDER=openai_compatible` |
| `SKILLSPECTOR_MODEL` | Override the active provider model. For hosted providers, this replaces the bundled default from the LLM Analysis table. For CLI providers, this is forwarded as `--model` instead of using the local runtime fallback. | Optional |
| `SKILLSPECTOR_MODEL_<SLOT>` | Override the model for one analyzer slot (for example `SKILLSPECTOR_MODEL_META_ANALYZER`). It takes precedence over `SKILLSPECTOR_MODEL`, which in turn replaces provider slot defaults such as the `anthropic` `meta_analyzer` default. See [model provenance](docs/INFERENCE_USAGE.md#model-provenance) for the full precedence. | Optional |
| `SKILLSPECTOR_MODEL_REGISTRY` | Override the bundled per-provider YAML registry (`src/skillspector/providers/<provider>/model_registry.yaml`) with a custom path. | Optional |
| `SKILLSPECTOR_LOG_LEVEL` | Log level: `DEBUG`, `INFO`, `WARNING`, `ERROR` (default: `WARNING`). | Optional |
| `SKILLSPECTOR_MAX_WORKFLOW_SECONDS` | Aggregate scan deadline in seconds; defaults to `1080` (18 minutes). Accepts a positive finite number. Invalid values warn and retain the default. Set before starting the process; caller-supplied budgets and external tool timeouts still apply. | Optional |
| `SKILLSPECTOR_TP4_MAX_BATCHES` | Maximum description-behavior review batches per TP4 analyzer execution; defaults to `256`. Accepts an integer from `1` to `4096`. Unset or blank uses the default; invalid values warn and retain it. Set before starting the process; file, byte, finding, concurrency, and workflow-time limits still apply. | Optional |
| `SKILLSPECTOR_SC11_MAX_FINDINGS` | Maximum shipped symbolic-link (SC11) findings per scan; defaults to `500`. Accepts an integer from `1` to `5000`. Unset or blank uses the default; invalid values warn and retain it. Set before starting the process. Raise it for bundles that legitimately vendor many links; lower values reduce work. Links past the limit are not read, and the omission is recorded as an incomplete-analysis limitation, so a lower limit means weaker coverage. Links are read in directory order, not by severity. SC11 also has a fixed 1-second CPU budget for its link checks, which run after the 5-second bytecode walk; links past it, or past the workflow deadline, are not read and the omission is recorded. SC8 findings are never displaced by this limit. | Optional |
| `SKILLSPECTOR_MAX_DEPENDENCY_SOURCE_ANALYSIS_SECONDS` | Ceiling for the dependency-source analysis pass, in seconds. Defaults to `5.0`, which is the historical value. Raise it on slow or heavily loaded machines so the same unchanged tree does not come back partially inspected, which would set `safe_to_install` to false and record `runtime_limit`. The remaining aggregate workflow time (`SKILLSPECTOR_MAX_WORKFLOW_SECONDS`, 1080 seconds by default) still caps the effective value; values above that remaining time have no effect. Invalid, zero, negative, infinite, and NaN values keep the 5-second default. The setting is resolved when the module is imported, so a new process is required after changing it. See [analysis resource bounds](docs/ANALYSIS_RESOURCE_BOUNDS.md#configuring-the-dependency-source-deadline). | Optional |

> **Disabled provider:** `codex_cli` remains registered but cannot run LLM analysis because its read-only sandbox allows host-file reads. Existing users should select an HTTP API provider or another supported CLI provider.

> **CLI providers** (`claude_cli`, `gemini_cli`, `opencode_cli`): No API key is needed. Authentication is managed entirely by the agent CLI's own login session. SkillSpector never reads or forwards API keys when these providers are active. The subprocess is run with capabilities restricted, and untrusted skill content is delivered only via stdin.
>
> `opencode_cli` currently fails closed unless the installed OpenCode version is one of the individually verified releases (`1.18.31`, `1.18.32`, `1.18.33`, `1.18.34`, `1.18.35`, `1.19.0`, `1.19.1`, `1.19.2`, `1.19.3`, `1.19.4`), whose configuration precedence and deny-all semantics are verified by this release; every other version, including prereleases, still fails closed.

### CLI Options

```bash
skillspector scan --help

Options:
  -f, --format [terminal|json|markdown|sarif]  Output format [default: terminal]
  -o, --output PATH                            Output file path
  --no-llm                                     Skip LLM analysis (static only)
  --yara-rules-dir PATH                        Extra YARA rules directory (includes disabled)
  -b, --baseline PATH                          Suppress findings listed in a baseline
  --show-suppressed                            List baseline-suppressed findings
  -V, --verbose                                Show detailed progress
  --help                                       Show this message and exit

# Generate a baseline of all current findings (see docs/SUPPRESSION.md)
skillspector baseline <path> [-o FILE] [--no-llm] [--yara-rules-dir PATH] [--reason TEXT]
```

Report files and new baselines use private permissions (0600). Existing baselines
retain their access metadata when safely replaced; updates requiring in-place
writes are refused. All file output uses atomic replacement. The parent directory
must be writable; symlinked
parents and non-regular destinations such as devices are refused. On macOS,
ancestor directories must also be readable. File output requires POSIX no-follow
directory operations and is unavailable on Windows. Unsupported file output fails
before analysis. Omit `--output` for scan/batch stdout, or use
`skillspector baseline <path> -o -` for JSON on stdout, then redirect only to a
trusted destination. Run Docker with your user ID as above so you can read its files.

## Integrating SkillSpector

SkillSpector is built to be driven by other tools (CI pipelines, install gates, editor integrations). Its exit code and JSON output are a stable contract.

### Exit codes

`skillspector scan` exits with:

| Code | Meaning |
|------|---------|
| `0` | Scan completed with `risk_score` ≤ 50, no active CRITICAL finding, and no applicable inspection budget or enabled strict gate triggered |
| `1` | Scan completed with an active CRITICAL finding, `risk_score` > 50, or an inspection runtime/output budget gap unless `--allow-budget-limits` is set. Also returned when an enabled `--fail-on-findings`, `--fail-on-incomplete`, or `--min-coverage` gate triggers |
| `2` | Scan failed, for example because of bad input, unreadable source, or unavailable required analysis |

> An incomplete target with a scanner runtime or output limit now exits 1 even when the score is low. This applies to budget-only and mixed inspection gaps, including in recursive child scans. A budget-only gap keeps its partial coverage and CAUTION recommendation without adding a scored finding; ordinary MCP installation remains blocked. Use `--allow-budget-limits` to restore the previous CLI budget behavior. Risk and explicitly requested coverage gates still apply. Use `--fail-on-findings` to gate on any active finding, `--fail-on-incomplete` to gate on incomplete coverage, `--min-coverage PERCENT` to gate on a coverage floor, or read the JSON `recommendation` field for custom policy.

An exit of 1 can accompany a valid scan report. An exit of 2 can come with a
failure report or with no JSON output. Hold installation in either case and
use the report or stderr to diagnose the failure.

### Machine-readable output

`--format json` writes a report to stdout when you omit `--output`/`-o`.

```bash
skillspector scan ./my-skill/ --no-llm --format json
```

If you write JSON to a file for automation, use a new destination for each scan
and check its exit status before using the report in an installation decision.

The top-level shape is (this example shows a full LLM-backed scan; with `--no-llm`, `metadata.llm_requested` is `false`):

```json
{
  "skill": { "name": "...", "source": "...", "scanned_at": "<ISO 8601>" },
  "execution_successful": true,
  "analysis_completeness": { "status": "complete", "is_complete": true },
  "risk_assessment": { "score": 0, "severity": "LOW", "recommendation": "SAFE", "max_issue_severity": "NONE" },
  "components": [ { "path": "...", "type": "...", "lines": 0, "executable": false, "size_bytes": 0 } ],
  "issues": [],
  "metadata": {
    "has_executable_scripts": false,
    "skillspector_version": "...",
    "llm_requested": true,
    "llm_available": true,
    "inference_usage": [
      {
        "node": "semantic_security_discovery",
        "request_kind": "structured_output",
        "provider": "nv_inference",
        "model": "azure/anthropic/claude-opus-4-6",
        "model_source": "provider_response",
        "usage_source": "provider_response",
        "prompt_tokens": 1000,
        "completion_tokens": 100,
        "cached_tokens": 400,
        "cache_write_tokens": 50,
        "total_tokens": 1100
      }
    ]
  }
}
```

- `risk_assessment.severity` ∈ `LOW | MEDIUM | HIGH | CRITICAL`.
- `risk_assessment.recommendation` ∈ `SAFE | CAUTION | DO_NOT_INSTALL`. See
  [Severity Levels](#severity-levels) for the base mapping and coverage override.
- `issues[].surface` and `suppressed[].surface` are advisory, heuristic labels for where a finding landed:
  `code | instructions | docs | tests | comments | config`. JSON expands compacted groups into one `issues[]` entry
  per occurrence, each with its own `surface`; SARIF emits `properties.surface` on each result. The label is
  path/line-based and the scanned author can influence it, so do not use it as the sole suppression or security signal.
- `metadata.llm_error` appears only when LLM analysis was requested but unavailable.
- Archive-member components retain their virtual `path` and include `outer_path`, `nested_path`,
  and container provenance. Virtual paths identify in-memory members, not on-disk files; see
  [JSON component locations](docs/NESTED_ARTIFACT_INSPECTION.md#json-component-locations).
- AE1 findings use **Incomplete referenced artifact analysis**. Their source
  location identifies the reference; `evidence` identifies the affected target,
  analyzer reasons, and available bounds. Review the target's completeness
  ledger when `reasons_truncated` is true. See
  [referenced-artifact diagnostics and Perl help text](docs/ANALYSIS_RESOURCE_BOUNDS.md#diagnosing-incomplete-referenced-artifacts)
  for interpretation and corrective actions.
- `metadata.inference_usage` contains one sanitized record per LLM response when the
  provider exposes token counters. It is an empty list when usage is unavailable;
  SkillSpector never estimates missing tokens. Prompt totals are inclusive of cache
  reads and writes so downstream pricing can separate those partitions safely.
  `model_source` distinguishes an independently identified provider model from
  the exact requested model used when response identity is absent or ambiguous.
  SkillSpector does not currently send Anthropic prompt-cache controls, so its
  scan requests cannot select the separate 5-minute or 1-hour cache-write tiers;
  TTL-specific response fields are normalized defensively into the aggregate
  cache-write counter.
- See [Inference usage telemetry](docs/INFERENCE_USAGE.md) for the complete
  provenance, cache-accounting, privacy, fail-closed ingestion, and downstream
  pricing contract.
- The full per-issue shape is defined by `Finding.to_dict()` in [models.py](src/skillspector/models.py); rely on the fields above and treat any additional fields as best-effort.

For CI/IDE tooling, `--format sarif` emits SARIF 2.1.0. Each result carries its
security severity; rule descriptors carry a score only when all of their results
share that severity. Mixed-severity rules remain unannotated, so consumers that
read only rule-level severity cannot distinguish their result severities.
Recursive scans chain each percent-encoded skill-directory URI through an
absolute scan-root file URI. External dependency locations retain their source
provenance instead of being rebased into the local skill directory.

### Recommended gate mapping

Require fresh output from a successful scan of the requested scope before
applying your installation policy. This example allows only complete static
scans with a `SAFE` recommendation and active findings no higher than MEDIUM.

```bash
python3 - ./my-skill <<'PYTHON'
import json
import subprocess
import sys

scan = subprocess.run(
    ["skillspector", "scan", "--no-llm", "--format", "json", "--fail-on-incomplete", "--", sys.argv[1]],
    stdout=subprocess.PIPE,
)
if scan.returncode not in (0, 1):
    raise SystemExit(f"SkillSpector failed (exit {scan.returncode})")

try:
    report = json.loads(scan.stdout)
except (json.JSONDecodeError, UnicodeDecodeError):
    raise SystemExit("SkillSpector did not return a valid JSON report") from None

if not isinstance(report, dict) or report.get("execution_successful") is not True:
    raise SystemExit("SkillSpector could not complete the scan")
metadata = report.get("metadata")
if not isinstance(metadata, dict) or metadata.get("llm_requested") is not False:
    raise SystemExit("SkillSpector did not report the requested static-only scope")
coverage = report.get("analysis_completeness")
if not isinstance(coverage, dict) or coverage.get("is_complete") is not True:
    raise SystemExit("SkillSpector analysis is incomplete")
risk = report.get("risk_assessment")
if scan.returncode != 0 or not isinstance(risk, dict) or risk.get("recommendation") != "SAFE":
    raise SystemExit("SkillSpector blocked installation")

issues = report.get("issues")
if not isinstance(issues, list) or any(
    not isinstance(issue, dict) or issue.get("severity") not in ("LOW", "MEDIUM")
    for issue in issues
):
    raise SystemExit("Hold installation for findings review")
PYTHON
```

If the gate reports incomplete analysis, rerun the same target and scope with
`--format json` and inspect `analysis_completeness.ledger_exceptions` and
`analysis_completeness.limitations`. When there is no report, check stderr.

Use `--fail-on-findings` if your policy holds on **any** active finding.
For semantic scans, configure the provider, omit `--no-llm`, and require
`metadata.llm_requested` and `metadata.llm_available` to be `true` alongside
the execution and completeness checks. Rerun after resolving provider errors
when your policy requires semantic analysis. If it also requires an observed
model call, check analyzer statuses and
[call evidence](docs/INFERENCE_USAGE.md). Some analyzers can be inapplicable
when there are no findings.

For a recursive collection, require successful execution and complete coverage
on the combined report. Require every expected child under `skills` and apply
the same execution, requested-scope, completeness, recommendation and
`issues` checks to each child. Hold on an error, missing result, or omission.

For MCP, hold installation if the tool call fails or returns no structured
result. Apply the same policy to the current result. Require
`execution_successful=true`, a matching `llm_requested` value,
`analysis_completeness.is_complete=true`, `recommendation="SAFE"`, and
`safe_to_install=true`. Apply the severity check to `findings`. When semantic
analysis is required, also require `llm_available=true`. The `llm_used`
field records whether a model call succeeded. Coverage tracks completion.

The scanner can accept certain recovered model responses under a narrow
[format-recovery policy](docs/ANALYSIS_RESOURCE_BOUNDS.md#fail-closed-partial-behavior).
MCP can report `accepted_by_policy=true` and `safe_to_install=true` while
coverage remains partial. The example above requires `is_complete=true`,
so it holds on accepted recoveries as well.

Once execution and coverage pass, use the recommendation in your policy.

| `recommendation` | Suggested action |
|------------------|------------------|
| `SAFE` | apply the caller's findings policy before allowing installation |
| `CAUTION` | hold for review |
| `DO_NOT_INSTALL` | block |

The integrating tool makes the installation decision. NVIDIA's
[publication guidance](https://docs.nvidia.com/skills/scanning-agent-skills#triage-policy)
describes a separate policy for triage and publication.

## Development

### Setup

This is the canonical setup recipe for contributing from this checkout. Use
**Python 3.12-3.15** (`>=3.12,<3.16`, as defined in [pyproject.toml](pyproject.toml)),
Git, and `make`. A release tag can have a different Python range; check that
tag's metadata. The commands below use Bash or Zsh.

With **uv** installed:

```bash
git clone https://github.com/NVIDIA/skillspector.git
cd skillspector
uv venv --python 3.12 .venv
source .venv/bin/activate
make install-dev
```

If uv is not installed, clone the repository and enter it as above, then use
an installed supported Python interpreter with `venv` and pip:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
make install-dev
```

Create and activate the virtual environment before running any `make` target.
`make install-dev` uses `uv sync --all-extras` when uv is available, otherwise
`pip install -e ".[dev]"`.

Start with these local checks:

```bash
make test-unit
make lint
make format-check
```

`make test-unit` excludes tests marked `integration` or `provider`. This selection
does not cover every CI job or guarantee network isolation.

Some unit tests start loopback HTTP servers and local multiprocessing sockets.
Restricted agent sandboxes can deny these operations. Keep the failing
command and traceback, and use an appropriately permitted environment for a
diagnostic rerun. Report that result separately; a passing subset does not make
the original full target pass. See the
[contributor onboarding check](docs/validation/CONTRIBUTOR_ONBOARDING.md).

Before submitting a PR, [CONTRIBUTING.md](CONTRIBUTING.md#how-to-contribute)
requires `make test`. It runs both `test-unit` and `test-integration`; integration
tests invoke the full graph and may send test content to a configured LLM provider.
Review the [provider configuration](docs/DEVELOPMENT.md#10-environment-and-configuration)
and credentials or local-service prerequisites before running it:

```bash
make test
```

`make test-provider` makes live provider requests and requires the corresponding
provider configuration; see [Live provider tests](docs/DEVELOPMENT.md#live-provider-tests).
`make test-cov` runs the same marker-filtered selection as `test-unit`, with coverage.

`make format` applies lint fixes and formats files **in place**. Run it before
committing when changes are needed, review the diff, then recheck with `make lint`
and `make format-check`.

## How It Works

SkillSpector uses a two-stage detection pipeline:

### Stage 1: Static Analysis
- Fast regex-based pattern matching across 11 static analyzers
- AST-based behavioral analysis detecting dangerous calls (exec, eval, subprocess, etc.)
- Live vulnerability lookups via OSV.dev for known CVEs in dependencies
- Scans all analyzer-eligible files in the skill
- High recall (catches most issues)
- Moderate precision (some false positives)

OpenSSF Model Signing / DSSE bundles remain in content analysis, regardless of
filename. Static and LLM analyzers inspect decoded JSON payloads, readable DER
certificate/signature content, and all unknown wrapper fields. Strictly parsed
binary fields are projected rather than treated as executable base64; canonical
bytes remain available to YARA and fingerprints. Unsupported encodings (including
environments without the optional `cryptography` dependency) retain raw fields
and produce an explicit incomplete-analysis warning. Findings in decoded content
point to the original bundle and label their projection in evidence. None of this
verifies signatures, certificate chains, transparency logs, or signer identity.

### Stage 2: LLM Semantic Analysis (Optional)
- Evaluates context and intent
- Confirmed findings may gain an explanation and higher confidence, never lower
- Every deterministic finding stays in the report whether the model confirms it, disputes it, or does not address it
- Findings the model reviews but does not confirm (disputed, low-confidence, or unaddressed) are tagged `llm-unconfirmed` in JSON and SARIF output
- Findings whose review fails are kept without that tag; `evidence.llm_review_outcome` distinguishes `confirmed`, `disagreed`, `low-confidence`, `missing`, and `failed` in JSON and SARIF output
- Results depend on the configured model and prompt context; Stage 2 does not replace
  deterministic findings or guarantee a particular precision rate

The LLM prompt includes anti-jailbreak protections to prevent malicious skills from manipulating the analysis.

## Vulnerability Lookups (SC4)

SC4 uses the [OSV.dev](https://osv.dev) API to check dependencies against the full Open Source Vulnerabilities database — covering tens of thousands of advisories across PyPI and npm.

- **No API key required** — OSV.dev is free and unauthenticated.
- **Batch queries** — all dependencies are checked in a single HTTP call.
- **Automatic fallback** — if OSV.dev is unreachable (air-gapped/offline), a small built-in fallback list is used.
- **Caching** — results are cached in-memory for 1 hour to avoid redundant API calls during a session.
- **Pipenv** — reads `Pipfile` package tables and the direct/transitive packages in
  `Pipfile.lock`, including development and custom categories. Exact lock versions
  can resolve unpinned manifest dependencies. Malformed entries and unsupported
  VCS/local sources are reported as incomplete dependency checks.

### Offline OSV snapshots

Set `SKILLSPECTOR_OSV_DB_PATH` to a directory containing the [OSV per-ecosystem
snapshots](https://google.github.io/osv-scanner/usage/offline-mode/#manual-database-download):

```text
/opt/osv-db/
├── PyPI/all.zip
└── npm/all.zip
```

Provision the ecosystems you scan and refresh the archives outside SkillSpector.
A read-only mount works. For example:

```sh
SKILLSPECTOR_OSV_DB_PATH=/opt/osv-db skillspector scan ./my-skill --no-llm --format json
```

When configured, SC4 only reads local snapshots and never calls OSV.dev,
even if an archive is missing or unusable. It checks exact versions using
PyPI or npm version ordering and reuses each ecosystem's index within the scan.
JSON reports include the source, ecosystem, archive size, and file modification
time in `metadata.osv_lookup`. File modification time reflects the local file,
which may differ from the OSV publication date.

Missing, malformed, unsupported, or truncated data is reported as incomplete
coverage. This includes archives with records but no recognized entries for the
requested ecosystem, and records with invalid withdrawal timestamps. The built-in
list is used for unchecked coordinates. Unresolved
versions may show advisory history and remain unchecked. Set
`SKILLSPECTOR_OSV_TIMEOUT` to adjust the lookup timeout, subject to the scan's
shared deadline. The snapshot setting only controls SC4, independently of the
LLM provider and other features that may use the network.

## Locked npm dependency contents (opt-in)

Use `--inspect-dependencies` to statically inspect exact public npm tarballs from
`package-lock.json` or `npm-shrinkwrap.json` v2/v3, including recorded transitive,
development, and optional dependencies:

```bash
skillspector scan ./my-skill --inspect-dependencies --no-llm --fail-on-incomplete
```

Artifacts must match their locked SHA-512 integrity hashes. A disposable Linux
worker inspects supported source files and decoded npm scripts without installing
packages or executing their code. Dependency findings include package coordinates,
an artifact digest, and source locations. Missing artifacts, unsupported sources
or formats, unavailable isolation, and exhausted budgets remain incomplete;
`--fail-on-incomplete` prevents them from passing the scan. Reports also show when
inspection was not requested.

This first version supports the public npm registry and Linux x86-64/AArch64
seccomp isolation. Dependency analysis stays local and uses existing static
data-exfiltration, privilege-escalation, and supply-chain patterns. See
[supported content, resource limits, and coverage boundaries](docs/DEPENDENCY_CONTENT_INSPECTION.md).

## Trust model and data egress

SkillSpector is defense-in-depth, not a sandbox. Know what it does and does not do before relying on it:

- **It never executes the scanned skill.** All analysis is static (regex, Python AST, YARA) plus optional LLM evaluation of file *contents* — the skill's code is never run.
- **LLM analysis sends analyzer-eligible file contents to the configured provider.** When LLM analysis is enabled (the default), file contents are sent to the active `SKILLSPECTOR_PROVIDER` endpoint. DSSE payloads and readable signing metadata are included. Use `--no-llm` to disable model submission.
- **SC4 sends dependency names to OSV.dev by default.** The supply-chain check queries [OSV.dev](https://osv.dev) with the package names and versions the skill declares, to look up known CVEs. This is fundamental to the check and runs even with `--no-llm`. It sends dependency coordinates (not file contents), requires no API key, and falls back to a bundled list when OSV.dev is unreachable. Configure `SKILLSPECTOR_OSV_DB_PATH` to keep SC4 lookups local.
- **It does not sandbox the host.** SkillSpector flags risky patterns *before* you install a skill; it does not contain or isolate a skill you choose to install anyway.

## Limitations

- **Non-English content**: May miss patterns in other languages
- **Image-based attacks**: Cannot analyze text in images
- **Encrypted/binary code**: Cannot analyze compiled or encrypted content
- **Runtime behavior**: Static analysis only, no dynamic execution
- **Offline SC4**: Without network access to `api.osv.dev`, SC4 uses a small static fallback list

## Research Background

Based on research from "Agent Skills in the Wild: An Empirical Study of Security Vulnerabilities at Scale" (Liu et al., 2026):

- **Dataset**: 42,447 skills from major marketplaces; 31,132 were analyzed for the following rates
- **Vulnerable**: 26.1% of the analyzed subset contain at least one vulnerability
- **High-severity**: 5.2% of the analyzed subset show likely malicious intent
- **Key finding**: Skills with executable scripts are 2.12x more likely to be vulnerable

## Python API Integration

```python
from skillspector import graph
from skillspector.cleanup import cleanup_result

# Invoke the LangGraph workflow
result = graph.invoke({
    "input_path": "/path/to/skill",
    "output_format": "json",   # terminal, json, markdown, or sarif
    "use_llm": False,          # Set True to use a configured LLM provider
})

try:
    print(f"Risk Score: {result['risk_score']}/100")
    print(f"Severity: {result['risk_severity']}")
    print(f"Recommendation: {result['risk_recommendation']}")

    for finding in result["filtered_findings"]:
        print(f"[{finding.severity}] {finding.rule_id}: {finding.message}")
finally:
    cleanup_result(result)
```

The graph returns Python state, including `Finding` objects in
`filtered_findings`. Set `output_format` to choose the rendered report in
`result["report_body"]`.

## License

Apache License 2.0 - see [LICENSE](LICENSE) for details.

## Contributing

Report suspected security vulnerabilities, including vulnerabilities in SkillSpector
itself, privately to NVIDIA PSIRT by following [SECURITY.md](SECURITY.md). Do not
report them through GitHub issues, pull requests, or Discussions.

For other contributions, start with an issue and follow
[CONTRIBUTING.md](CONTRIBUTING.md). Reference the issue in your pull request
and [sign off every commit](CONTRIBUTING.md#commit-sign-off).

## Support

- For **scanning and interpreting results**, start with the [first scan](#basic-usage)
  and use the [installation gate](#recommended-gate-mapping) for automation.
- **Security vulnerabilities**: Follow [SECURITY.md](SECURITY.md) to report privately
  to NVIDIA PSIRT. Do not report them through GitHub issues, pull requests, or Discussions.
- **Issues**: [GitHub Issues](https://github.com/NVIDIA/skillspector/issues) for
  non-security bugs, false positives, and feature requests. Use minimal, sanitized reproductions.
