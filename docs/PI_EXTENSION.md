# SkillSpector Pi Extension

SkillSpector can be installed into Pi as a local package. The extension registers a `skillspector_scan` tool that runs the existing SkillSpector CLI.

## Requirements

- Pi installed.
- Python in the [package's supported range](../pyproject.toml); Python 3.12 or 3.13
  is recommended for prebuilt YARA wheels. See the
  [installation notes](../README.md#python-installation-notes).
- `uv` recommended.
- This repo checked out locally.

## Install

```bash
cd /path/to/SkillSpector
uv sync --python 3.13
pi install /path/to/SkillSpector
```

On Windows, local headless scans use the extension's virtual environment or a matching SkillSpector CLI installed at the absolute path in `SKILLSPECTOR_BIN`. Update an older standalone CLI to enable local path verification.

Then reload Pi:

```text
/reload
```

## Basic scan

Ask Pi:

```text
Use skillspector_scan on tests/fixtures/safe_skill/SKILL.md with noLlm=true.
```

Equivalent CLI:

```bash
.venv/bin/skillspector scan tests/fixtures/safe_skill/SKILL.md --no-llm
```

## Tool parameters

- `target`: path, URL, zip, Git repo, or `SKILL.md` to scan.
- `format`: `terminal`, `json`, `markdown`, or `sarif`. Default: `terminal`.
- `output`: optional report path within the session workspace. Run `uv sync`
  in the extension checkout after updating it so the bundled CLI can publish
  reports securely. If you set `SKILLSPECTOR_BIN`, update that CLI alongside
  the extension. On platforms without secure file output, omit this parameter.
- `noLlm`: default `true`.
- `provider`: optional `openai`, `anthropic`, `anthropic_proxy`, `nv_build`, `nv_inference`, or `gemini`.
- `model`: optional model override.
- `yaraRulesDir`: optional directory of extra YARA rules.
- `verbose`: optional detailed progress.

Inputs inside the session's working directory run without a prompt. Remote targets
and external paths require confirmation; redirected aliases show their resolved
destination too. Print and JSON sessions reject these requests because they cannot
show a dialog. Use TUI or RPC mode, move the skill into the working directory, or
run the CLI directly. Local targets retain the CLI's refusal of symlinked paths.
Missing rule directories fail before scanning, and YARA `include` directives are
disabled: put self-contained rule files in the selected directory.

## LLM-backed analysis

Static scan is default. To use semantic LLM analysis, configure provider credentials in your shell before launching Pi, then call the tool with `noLlm=false` and a provider.

Static scans have a 120-second process limit. Explicit LLM scans have a
630-second limit, independent of the CLI's default 1080-second workflow budget.
This tool can therefore stop a scan before its workflow deadline. Changing
`SKILLSPECTOR_MAX_WORKFLOW_SECONDS` does not extend this tool limit; use the CLI
directly for longer scans.

Example:

```text
Use skillspector_scan on ./my-skill with noLlm=false and provider=anthropic.
```

Pi masks configured provider credentials (including MiniMax), AWS and LangChain credential values, token-shaped strings and labelled key or token assignments in scanner stdout, stderr and subprocess errors before truncation. Report files written through `output` contain the original CLI report.

## Remove

```bash
pi remove /path/to/SkillSpector
```
