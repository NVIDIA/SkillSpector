### 2.12.0 (Unreleased)
### Features/Bug Fixes
* fix(tp4): report a behavior mismatch at the scanned file and line range. Older reports pointed to `SKILL.md` line 1 for every mismatch. Review path-based suppression rules and regenerate affected exact baselines against the scanned files. Findings in executable scripts now receive the existing executable-file risk multiplier.
* fix(bh1): read bundled hooks and settings files whose path differs from the standard one only in letter case or Unicode normalization (`Hooks/hooks.json`, `.Claude/settings.json`, `.Claude-Plugin/plugin.json`, a hooks path named in a plugin manifest), which a case-insensitive file system opens as the standard file, and read the hooks of a plugin below the bundle root. A directory with its own `.claude-plugin/plugin.json` is a plugin root: its `hooks/hooks.json` and the hooks paths in its manifest are inventoried against that root. A case variant is reported on its own, in addition to the file at the standard path: it cannot disable hooks, it is not deduplicated against the standard settings files, and a manifest hooks path with no file of that exact name is still recorded as uninspected. A plugin manifest that another manifest names as a hooks file keeps its own hooks and is marked partial. Project settings are still read from the bundle root only, and a nested `hooks/hooks.json` in a directory without a plugin manifest is still not read
* fix(bh1): read the `hooks/hooks.json` of a plugin that a marketplace names, also when the plugin has no `.claude-plugin/plugin.json`, which Claude Code treats as optional (#1461). Each local `source` in a `.claude-plugin/marketplace.json` at any depth and in any letter case (`"."`, a `./` path, or a bare name under `metadata.pluginRoot`) is a plugin root. A source that leaves the marketplace or cannot be resolved, an entry without a source, and a malformed, oversized or undecodable marketplace keep the marketplace partial instead of reporting complete coverage. Remote sources are outside the bundle and add no row
* fix(opencode): do not save "always" approvals for report paths, scan targets, binary paths or remote URLs that contain a literal `*` or `?` (or, outside Windows, `\`), so the approval covers only the requested operation instead of a wildcard rule
* feat(sc11): report symbolic links and junctions shipped inside a skill bundle. HIGH when the link leaves the bundle, dangles, targets credential or agent-configuration paths, or links to `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` or `.cursorrules` under a name that is not itself a known instruction file; MEDIUM for other internal links, whose content is still unscanned. A Git URL is still cloned with `core.symlinks=false`, and the links committed at the cloned revision are read from Git; when committed names collide, every committed link is reported unverified. A link path or target that is not valid UTF-8 is escaped in the report. SC11 has its own output limit, so links cannot suppress SC8 findings; set `SKILLSPECTOR_SC11_MAX_FINDINGS` (default 500, maximum 5,000) to change it. On Windows, links are read and resolved through NT directory handles that never follow a link, so classification matches POSIX with Windows' own rules (`..` collapses lexically, names are case-insensitive, 8.3 short names are expanded, stream syntax is refused); if the handle calls cannot be loaded, every link fails closed as HIGH.
* fix(pi): publish `output` reports through the CLI's descriptor-relative writer, bound to the output directory validated before the scan, so a concurrent parent-directory swap cannot redirect the report outside the workspace
* fix(coverage): report an unreferenced GIF- or PDF-prefixed file or Office printer-settings part whose readable text exceeds the 32,768-character inspection projection as partially inspected (`binary_text_projection_limit`), so a `SAFE` verdict becomes `CAUTION`. Large genuine images and PDFs are included: valid container framing does not cover readable text appended to or embedded in the file
* fix(archives): inspect Python zipapps with or without a Python shebang and keep concealment findings for mislabeled ZIPs
* fix(static): match the P2 hidden-comment, P5 recipe and TM1 SQL-construction rules in linear time, so a few kilobytes of repeated heads and anchors no longer exhaust their matching limit and drop later findings behind partial coverage
* fix(static): check letter-spaced P3/P4 phrases, the PE3 OAuth result suffix and SC2 trusted hosts in linear time, so a crafted letter-spaced phrase, long trailing whitespace or a long dotted run can no longer stall a scan in these untimed checks
* fix(static): recognize literal Markdown fence examples without hiding unresolved commands in neighboring code spans
* fix(bh3): report a bundled settings `sandbox` block that turns the sandbox off, turns off filesystem isolation or names commands to run outside it (#1203)
* fix(e1): report outbound uploads made with Ruby (`Net::HTTP.post`, `Net::HTTP::Post.new`, HTTParty/RestClient/Faraday `post`/`put`) and Go (`http.Post`, `http.PostForm`, `client.Post("https://...")`, `http.NewRequest` with POST/PUT/PATCH) HTTP clients as External Transmission; read-only `get` requests are not reported
* fix(sc1): stop reporting the requirement ranges recorded inside `package-lock.json` and `npm-shrinkwrap.json` as unpinned dependencies; the lockfile pins every install, and `package.json` ranges are still reported (#1104)
* fix(supply-chain): read JSON and TOML dependency manifests (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `Pipfile`, `Pipfile.lock`, `pyproject.toml`, `uv.lock`, `poetry.lock`) that start with a UTF-8 byte-order mark instead of reporting a dependency parse error for them
* fix(deps): bump the locked `pyasn1` from 0.6.4 to 0.6.5 (CVE-2026-119194, CVE-2026-119195, CVE-2026-119196, CVE-2026-119197), `cryptography` from 49.0.0 to 50.0.2 (CVE-2026-69247) and the `[mcp]` extra's `pyjwt` from 2.13.0 to 2.15.1 (CVE-2026-102268 and related advisories) (#1146)
* fix(deps): bump the locked `langgraph` from 1.2.6 to 1.2.20 (and `langgraph-checkpoint` 4.1.1 to 4.3.1, which it requires) past GHSA-3fx2-cqw9-xr3c; the locked `langgraph-sdk` 0.4.10 was already patched (#1078)
* fix(pi): accept scans from symlinked workspace roots while preserving the CLI's checks on symlinks below the workspace. Custom YARA rules loaded with `--yara-rules-dir` cannot use `include`; place each rule directly in the selected directory.
* fix(tp): tag TP1-TP4 findings with MITRE ATLAS AML.T0110 (AI Agent Tool Poisoning) instead of AML.T0080 (AI Agent Context Poisoning)
* fix(coverage): account for successfully inspected linked ZIP containers while retaining member failures and archive limits
* fix(sc9): treat `.whl` as the expected suffix of a ZIP container, so a visible Python wheel no longer turns each of its executable members into a concealed-executable HIGH; wheel members are still inspected, and a dot-prefixed wheel or a non-ZIP file named `.whl` still raises SC9 (#1139)
* fix(supply-chain): resolve npm manifest dependencies within their owning lockfile and workspace installation paths
* fix(supply-chain): stop npm workspace `link: true` and versionless lockfile slots from borrowing an ancestor install's pinned version
* fix(static): stop Markdown code fence lines from reading as an open quote that merges consecutive shell lines into one marker directive (#868)
* fix(ra1): treat a prohibition on recommending a self-update ("Do not recommend self-update") as the prohibition it is, not as an RA1 self-modification instruction (#928)
* fix(analyzer): stop PowerShell comments, `<# #>` blocks, backtick line continuations and display-only `Write-Host`/`Write-Verbose`-style messages from reporting a false `static_parse_limit`; payloads for `bash -c`, `Invoke-Expression`, script blocks and call operators, subexpressions inside messages, and any source whose token ownership cannot be proven keep their existing bounded checks and partial status (#711)
* fix(sc8): count only the bytecode walk's own CPU time against its 5 s budget, so time spent waiting behind concurrent analyzers no longer reports a static `runtime_limit` for skills that ship no bytecode (#828)
* fix(providers): cut per-call cost of CLI-provider scans and default their LLM fan-out to 2 (#808)
* fix(taint): key TT1-TT6 taint by lexical scope and follow direct calls to functions and methods defined in the same file, so a tainted variable no longer taints same-named variables in other functions (#799). Message-glob baseline rules keep matching TT findings whose rule and message are unchanged; exact baseline fingerprints are bound to the scanner version and suppress nothing after an upgrade (see docs/SUPPRESSION.md), so they must be regenerated in any case. A TT message changes where the earlier message came from a same-named variable in another scope (it now names the variable, source and line that reach the sink); where a more severe source raises the rule (TT2 to TT3 or TT4, TT4 to TT3, TT2 to TT5 or TT6), and at such a sink, where a weaker finding is subsumed or now cites another variable; and where an identifier longer than 120 characters is now shortened. Re-accept those findings or regenerate the baseline. `match_fingerprint` changes only when the rule does.
* fix(static): stop code comparisons after removal verbs from reading as unterminated tag-marker directives (#777)
* fix(baseline): fingerprint every occurrence of a deduplicated finding so the next scan suppresses all of them (#633)
* fix(baseline): reject a baseline rule whose `id`, `rule_id`, `path`, `file` or `message` is set to a non-null value that is not a string when the baseline is loaded, instead of failing later with an `AttributeError` during matching (or accepting it when the scan has no findings)
* fix(security): retain incomplete coverage for runtime-selected commands and remeasure active Git clones strictly (#514)
* fix(scan): preserve required-input failures and multiline prompt uncertainty (#563)
* fix(analyzer): preserve Perl print literal ownership and explain referenced-artifact limitations (#615)
* fix(references): preserve complete bounded Markdown destinations and URI semantics (#553)
* fix(analyzer): distinguish narrowly verified passive PNG references from active opaque targets in AE1 (#597)
* fix(yara): require a word boundary for ROP exploit-framework matches (#607)
* fix(analyzers): report registry load failures as incomplete coverage (#591)
* fix(supply-chain): normalize GHSA MODERATE severity to MEDIUM (#588)
* feat(providers): expand OpenAI and Azure model budget metadata (#539)
* fix(ast): detect bounded joined reflective execution names (#544)
* fix(static): analyze activation intent in descriptions when legacy triggers are absent (#541)
* fix(patterns): detect bounded literal XOR-decoded script-fetch commands (#546)
* feat(llm): add opt-in compact prompt line numbering (#542)
* feat(input): support GitHub tree subdirectories and slash-containing refs (#561)
* fix(static): detect literal shell flags with scope and reassignment checks (#560)
* test: make the Basic-auth fixture explicitly synthetic (#600)
* fix(report): preserve occurrence columns in JSON and SARIF (#584)
* feat(supply-chain): detect dependency source redirection with SC10 (#383)
* fix(as3): preserve trusted selected-source identity across input materialization (#580)
* test(references): cover missing, ambiguous, existing, and self-reference acceptance cases (#551)
* feat(report): add sanitized LLM analysis provenance (#556)
* fix(cli): preserve recursive failures and completeness under reporting limits (#576)
* fix(llm): retry transient provider failures within the workflow deadline (#555)
* feat(providers): verify OpenCode 1.18.31 for the deny-all policy (#575)
* fix(sc8): detect shipped bytecode in Python virtual environments (#571)
* fix(ast): detect reflective module namespace lookups (#517)
* fix(static): keep prose pattern matches within paragraph boundaries (#491)
* feat(tp4): analyze executable Markdown fences as skill implementation (#421)
* fix(mcp): distinguish missing references from ambiguous installation blockers (#526)
* docs(readme): remove third-party status badges (#582)
* fix(security): bound local inputs and isolate Pi extension report writes (#562)
* fix(hooks): fail closed on unmodeled payload analysis (#573)
* perf(security): cache pure security-view predicates (#570)
* perf(security): accelerate token-gap classification with ASCII fast paths (#569)
* fix(input): download raw content for GitHub and GitLab blob URLs (#566)
* fix(cli): emit recursive SARIF reports to stdout (#565)
* fix(security): keep line breaks out of letter-spacing runs (#564)
* feat(cli): add streamed progress, file discovery, and Gemini 3.5 Flash metadata (#7)
* fix(providers): honor model registry overrides for CLI providers (#463)
* test(input): inject secure-open failures on the primitive the platform uses (#503)
* feat(analyzer): add OpenCode-native SkillSpector invocation skill and tool (#537)
* fix(input): expand 8.3 short DOS names before the opened-handle check (#484)
* test(build-context): write fixture content with the newlines the assertions pin (#505)
* test(build-context): guard the second FIFO case on mkfifo availability (#502)
* test(build-context): read the nested OMS fixture without newline translation (#518)
* test(yara): write the non-ASCII malformed-rule fixture as UTF-8 (#504)
* fix(security): account for excluded executables (#548)
* feat(providers): add opencode_cli semantic-scan provider (#536)
* fix(llm): retarget the deadline on the existing client instead of rebuilding it (#520)
* fix: preserve Markdown context during JSON command recovery (#559)
* fix(batch-scan): reuse validated cache for multilingual analysis (#558)
* fix(as3): ignore current-skill self references (#506)
* fix: classify companion CLI documentation by context (#547)
* fix(security): enforce discovery and requested analysis completeness (#410)
* fix(security): add bounded reconstruction for letter-spaced P3/P4 instructions with an AE6 fallback for some ambiguous reconstructions (#470)
* feat(cli): add opt-in --fail-on-findings across single-skill, recursive, and MCP registry scans (#469)
* fix(security): preserve exact finding identity, evidence, and occurrence locations (#409)
* fix: report oversized-file coverage gaps as AE7 and bound their LLM input (#509)
* fix: avoid false analysis limits in documentation (#516)
* fix: scan JSON quote candidates in linear time (#521)
* feat: configure the static analysis time allowance (#522)
* fix(cli): emit recursive JSON reports to stdout (#467)
* fix(analyzer): project manifest version for RP3 (#474)
* fix(supply-chain): prefer exact known-package matches in SC6 (#530)
* Fix false local references from slash-separated prose (#451)
* test(build-context): skip symlink cases where the platform refuses symlinks (#501)
* docs(providers): align setup guidance (#434)
* docs(readme): add HVTrust badge (#428)
* docs(readme): clarify research background counts (#543)
---
### 2.11.2 (Thursday, September 10, 2026)
### Features/Bug Fixes
* fix: prevent duplicate reference coverage from causing fatal scan-accounting errors (#507)
* fix: avoid false shell-parser limits on ordinary documentation (#507)
* fix: preserve partial coverage for runtime-selected printf and wrapper paths (#508)
---
### 2.11.1 (Monday, September 07, 2026)
### Features/Bug Fixes
* fix: parse space-separated allowed-tools strings (fixes #327) (#330)
* fix(security): normalize concealed instruction text (#408)
* fix(llm): bound total in-flight LLM requests, not one analyzer's fan-out (#401)
* fix: preserve finding classification during deduplication (#462)
* feat: make workflow deadline configurable (#468)
---
### 2.11.0 (Friday, August 28, 2026)
### Features/Bug Fixes
* feat: analyze bundled permission grants (#429)
* feat(supply-chain): resolve npm dependencies through the lockfile (#344)
* feat(providers): add LLM sampling controls (#427)
* fix(provider): align OpenAI fallback model config (#325)
* fix(input-handler): traverse ancestors with O_PATH where available (#443)
* fix(analyzers): avoid nominal MP3 and P6 matches (#453)
* docs(cli): list all supported LLM providers (#432)
---
### 2.10.0 (Wednesday, August 26, 2026)
### Features/Bug Fixes
* Inspect hidden and nested ZIP-compatible artifacts under cumulative safety bounds.
* Report HIGH SC9 findings for executables concealed in documents or hidden/disguised artifacts.
* feat(scan): add opt-in transitive reference scanning (#225)
* feat(analyzer): add phase-1 structured skill summaries (#211)
* feat(analyzer): detect external model and provider selection as EA5 (#426)
* feat(llm): support configurable human-readable output language (#425)
* feat(report): expose the highest reported issue severity (#398)
* feat: dynamically discover analyzers and validate risk-score inputs (#74)
* fix(security): strengthen bounded inspection and fail-closed completeness handling (#393)
* fix(report): mark partial or unavailable requested LLM analysis as degraded (#291) (#362)
* fix(cli): report only the findings that drove the risk score (#375)
* fix(cli): normalize multi-skill risk scores before aggregate exit-code checks (#368)
* fix(scanner): preserve eligible findings from SKILL.md files (#381)
* fix(cli,supply-chain): parse package.json as JSON and send fatal errors to stderr (#323)
* fix(analyzer): detect whitespace variants and all os.environ read forms for E2 (1d379dc)
* fix(analyzers): reduce false positives across AE3, AE4, EA1, EA3, E5, PE3, and TM4 (#237) (#328) (#415) (#417) (#422)
* fix(pe3): require credential-store operations instead of flagging bare keyring or keychain nouns (#424)
* fix(scan): exclude inactive Git hook samples from executable analysis (#412)
* fix(nv_build): update the default served model and its token limits (#390) (#391)
* fix(lp1): tailor least-privilege remediation to the manifest type (#402)
* fix(provider): preserve the original custom CLI-provider call contract for ordinary scans
* build: move LangGraph Studio tooling to the langgraph-dev optional extra (550b9f0)
* ci: keep eligible pull-request branches current after main changes (#376)
* Report HIGH SC10 findings when package-manager configuration changes a dependency source trust boundary.
---
### 2.9.6 (Tuesday, August 18, 2026)
### Features/Bug Fixes
* fix(pe3): distinguish OAuth token nouns from access actions (#392)
---
### 2.9.5 (Friday, August 14, 2026)
### Features/Bug Fixes
* Scope the locality guard to the namespace (#365)
* Use byte offsets for YARA line lookup (#364)
* feat(cli): opt-in discovery of an author-shipped baseline (#278) (#286)
* feat: add Ollama, Azure OpenAI, and generic OpenAI-compatible providers (#179)
* fix: bound MCP extra to supported major version (#339)
* fix(analyzers): reduce false positives for negated safety constraints (#254)
* feat(analyzer): detect insecure deserialization (AST10, TT6, DS1–DS4) (#246)
---
### 2.9.4 (Wednesday, August 12, 2026)
### Features/Bug Fixes
* fix(mcp): reject local targets over HTTP transport (#196)
* Add Skill Inspector companion skill (#253)
* fix(lp3): remediation and docs name allowed-tools for SKILL.md (#316)
* chore(openssf-scorecard): Add badge (#351)
* Detect whitespace padding used to hide prompt-injection instructions (P9) (#24)
* fix(analyzers): HIGH SC8 when skill ships __pycache__ or .pyc (#357)
* Revert "Scope the locality guard to the namespace"
* Scope the locality guard to the namespace
* fix(security): reject symlinks in skill walk + disable git symlinks on clone
---
### 2.9.3 (Tuesday, August 11, 2026)
### Features/Bug Fixes
* fix(llm): surface invalid responses as degraded (skipped, non-fatal, incomplete)
---
### 2.9.2 (Monday, August 10, 2026)
### Features/Bug Fixes
* fix(llm): retry malformed structured responses
---
### 2.9.1 (Monday, August 10, 2026)
### Features/Bug Fixes
* fix(llm): add bounded connection retries
---
### 2.9.0 (Monday, August 10, 2026)
### Features/Bug Fixes
* fix(e2): allow targeted environment credential reads
* fix: remediate nSpect High vulnerabilities
* fix(yara): require local destructive autonomy evidence
---
### 2.8.2 (Friday, August 07, 2026)
### Features/Bug Fixes
* fix(mcp): retry malformed TP4 responses
---
### 2.8.1 (Thursday, August 06, 2026)
### Features/Bug Fixes
* fix(llm): isolate malformed structured responses per batch
---
### 2.8.0 (Thursday, August 06, 2026)
### Features/Bug Fixes
* fix(baseline): exclude selected baseline from scans
---
### 2.7.2 (Thursday, August 06, 2026)
### Features/Bug Fixes
* fix(pe3): distinguish OAuth access-token nouns from credential access
---
### 2.7.0 (Thursday, August 06, 2026)
### Features/Bug Fixes
* fix(telemetry): harden inference usage normalization
---
### 2.6.0 (Wednesday, August 05, 2026)
### Features/Bug Fixes
* feat(release): auto-generate versioned release notes like CHANGELOG
* feat(telemetry): export provider inference usage
---
### 2.5.3 (Tuesday, August 04, 2026)
### Features/Bug Fixes
* fix(analyzers): share Python AST parsing for environment-read detection (#332)
* fix(output-handling): avoid RegExp.exec false positives (#341)
* docs(skill): allow delegated import MR preparation
* docs(lifecycle): optimize OSS import queue and cutoff
---
### 2.5.2 (Tuesday, August 04, 2026)
### Features/Bug Fixes
* test(mp2): lock the layout-span guard against regressions (#342)
* fix(nv_build): cover reported model metadata (#279)
* (chore) pin dependencies for workflows and Docker base images (#238)
* fix(analyzer): reduce instructional-prose false positives in static scans (#103) (#232)
* fix(input-handler): bound URL, zip, and git ingest paths (#164)
* fix: read exact versions from Python lockfiles for OSV (#263)
* feat(mcp): add registry posture scanning (#280)
* fix: exclude valid OMS signatures from content analysis (#261)
* fix(static): markdown table and quote syntax is not an execution signal (#321)
* fix(agent-cli): Windows temp-cwd cleanup must not fail a successful batch (#317)
* fix(supply-chain): SC4 must not claim a vulnerability it did not verify (#319)
* docs: link to the Verified Skills pipeline and hosted docs (#347)
* test(release): make changelog assertions version-aware
* fix(release): harden patch publishing and changelog baseline
---
### 2.5.1 (Thursday, July 30, 2026)
### Features/Bug Fixes
* feat(llm): configurable analyzer fan-out concurrency via SKILLSPECTOR_MAX_LLM_CONCURRENCY (part of #303) (#305)
* release: prepare package and skill lifecycle
* fix(analyzer): avoid OH1 false positives for subprocess --output and capture_output
* docs: clarify 2.5.0 execution accounting
---
### 2.5.0 (Friday, July 24, 2026)
### Features/Bug Fixes
* feat: Implement canonical inspection ledger reporting
* fix(security): harden P6, PE3, and baseline fingerprints
* fix(release): preserve GitHub PR titles in changelog
* feat: publish GitHub releases from labeled PRs
* docs: add skill-driven GitHub lifecycle
---
### 2.4.4 (Thursday, July 23, 2026)
### Features/Bug Fixes
* fix(anthropic): re-apply ANTHROPIC_BASE_URL override reverted by 2.4.3 snapshot (#301)
---
### 2.4.3 (Wednesday, July 22, 2026)
### Features/Bug Fixes
* Clarify CLI runtime model fallback in provider docs
* fix(provider): align Claude fallback contract with settings isolation (#295)
* fix(provider): isolate Claude settings hooks in spawned CLI (#295)
* fix(suppression): match reported finding text
* ci: disable optional provider test
* feat: publish a public-safe changelog
---
### 2.4.2 (Tuesday, July 21, 2026)
### Features/Bug Fixes
* fix(oss): keep internal provider references private
---
### 2.4.1 (Monday, July 20, 2026)
### Features/Bug Fixes
* fix(provider): keep reasoning effort pass-through consistent (#283)
* feat(provider): keep reasoning effort consistent across Anthropic paths (#283)
* feat(provider): forward reasoning effort to OpenAI-compatible models (#283)
* fix(analyzer): align file-size guard with character semantics (#284)
---
### 2.4.0 (Monday, July 20, 2026)
### Features/Bug Fixes
* fix(analyzer): reduce cupynumeric false positives
* fix(analyzer): reduce security-pattern false positives
* fix(analyzer): scope passwd mount and rm detection
---
### 2.3.13 (Tuesday, July 14, 2026)
### Features/Bug Fixes
* fix: mask release command failures
* ci: validate default branch pushes
* Fix Sonar finding in YARA rule materialization
* feat(provider): allow scoped LLM provider injection (#243)
* fix emoji zwj prompt injection false positive
* fix(analyzer): keep executable doc calls outside suppression (#251)
* fix(analyzer): keep inline block comments out of doc gating (#251)
* fix(analyzer): classify docs from the finding line (#251)
* fix(analyzer): keep config-file findings outside doc gating (#251)
* fix(analyzer): gate documentation false positives for PE3/RA1/TM1/AR2 (#251)
* fix(cli): preserve full per-skill JSON payload in recursive scans (#228)
* fix(yara): skip malformed unicode encoded rules (#236)
* fix(yara): reduce packaged malware-signature false positives (#236)
* fix(sc7): exclude --disable-content-trust=false to keep content-trust-enabled pulls clean
* fix(analyzer): rely on runner for SC7 example filtering to close executable bypass
* feat(analyzer): detect untrusted container image pull as SC7
* fix(report): preserve exact SARIF severity metadata (#229)
* fix(report): preserve remaining SARIF finding fields (#229)
* fix(report): preserve full finding metadata in SARIF output (#229)
* Format: ruff lint and format fixes
* Add unit tests for run_async utility function
* Fix: remove unused asyncio import from meta_analyzer.py
* Fix: Allow running in environments with existing event loop
---
### 2.3.12 (Monday, July 13, 2026)
### Features/Bug Fixes
* fix: mask release command secrets
* docs: correct MCP fixture expectations
* fix(mcp): prove stdio initialize compatibility (#199)
* fix: trim batch scan README command whitespace
* rename contrib/multilingual to contrib/batch_scan and update README usage
* ci: align GitHub CI with deterministic checks
---
### 2.3.11 (Monday, July 06, 2026)
### Features/Bug Fixes
---
### 2.3.10 (Monday, July 06, 2026)
### Features/Bug Fixes
* refactor: centralize cleanup and risk threshold
* docs: finalize PR #100 review — docs, tests, world-class polish
* fix: wire ApiKeyPool into llm_analyzer_base graph path
* fix: add SPDX headers, from __future__ annotations, conftest.py to all test files - Add SPDX license header to 8 test files - Add from __future__ import annotations to 8 test files - Fix Unicode stdout crash in test_pool_wiring.py on Windows - Add conftest.py with pytest markers registration - 120 tests passing Co-Authored-By: Claude <noreply@anthropic.com>
* docs: reorganize into core guides and process archive
* docs: add CONTRIBUTING guide, rejected alternatives, gap-fill selection criteria
* fix: add Windows Unicode stdout support for CJK output
* fix: add SPDX headers, cross-platform cleanup, and comprehensive documentation
* docs: organize documentation, translate to English, add NVIDIA convention audit
* fix: suppress asyncio noise, sanitize meta-analyzer output quirks
* fix: resolve LLM race condition, JSON parsing, and connection timeout
* add contrib multilingual batch scanner
---
### 2.3.9 (Tuesday, June 30, 2026)
### Features/Bug Fixes
* test: restore LLM-backed graph integration coverage
* test: keep graph integration scans offline
* style: format MCP least-privilege analyzer
* docs: correct stale analyzer status and dangling references
* feat(providers): local agent-CLI providers (claude/codex/gemini), no API key
* feat(ossf-scorecard): add ossf-scorecard github action integration
* fix(mcp): feed allowed-tools into LP1 under-declaration check
* fix(mcp): treat allowed-tools as a permission declaration for LP3
* test(input): add SSRF gate coverage for scp-extracted hosts
* fix(cli): preserve empty string from _result_body when sarif_report absent
* Support Python 3.14
* feat(analyzer): detect privileged Kubernetes workload deployment as TM4
* test(input): clarify scp_private_ip test covers allowlist gate
* fix(cli): write concatenated multi-skill report to --output for non-JSON formats
* fix(input): support scp-style SSH Git URLs in host validation
---
### 2.3.8 (Monday, June 29, 2026)
### Features/Bug Fixes
* style: fix merge-ref lint failures
* style: format chat model provider warning
* fix: address non-blocking reviewer nits from #178 and #179
* revert: restore provider CI failure policy
* ci: make live provider validation non-blocking
* style: complete GitHub PR 194 formatting for PR 125
* style: complete GitHub PR 194 formatting for PR 122
* style: apply GitHub PR 194 lint fix to PR 178 import
* style: apply GitHub PR 194 lint fix to PR 172 import
* style: apply GitHub PR 194 lint fix to PR 125 import
* style: apply GitHub PR 194 lint fix to PR 122 import
* feat: add AWS Bedrock provider for Claude via SigV4
* fix: address non-blocking reviewer nits from #140, #141, #143
* feat(analyzer): detect cloud-storage exfiltration as E5
* docs(mcp): clarify setup before users choose stdio
* feat(analyzer): detect privileged container execution and escape primitives as PE5
* docs(mcp): document HTTP transport trust model
* fix(report): strip ANSI/control bytes from report output
* fix(behavioral): detect builtins.* and importlib.import_module sink evasions
* feat: per-slot model env overrides and model validation
* fix(P2): narrow emoji tag carve-out to ISO-3166-2 codes (close smuggling bypass)
* fix(P2): detect Unicode Tag-block "ASCII smuggling" hidden instructions
* feat(analyzer): implement MCP rug-pull detection (RP1-RP3)
* fix(scoring): apply 1.3x multiplier only to findings from executable files
* feat(scripts): add PR review agent automation tooling
---
### 2.3.7 (Wednesday, June 24, 2026)
### Features/Bug Fixes
---
### 2.3.6 (Wednesday, June 24, 2026)
### Features/Bug Fixes
* feat(analyzer): detect SSRF (cloud metadata, internal-network, dynamic-host requests)
* feat(analyzer): add anti-refusal statement detection (AR1-AR3)
* address review feedback on #106
* feat(report): add baseline / false-positive suppression
* style: format meta analyzer regression test
* test: align meta analyzer drop cases with severity floor
* style: format static runner filtering changes
* style: format MP2 regex backtracking test
* Fix Windows path separators and console encoding
* fix(llm): isolate batch failures in Stage 2 and keep unanalysed findings
* test(scoring): add regression test for input-order-dependent severity sort
* fix(scoring): document confidence scaling, sort by severity within rule bucket
* fix(patterns): fix lint and whitespace-bearing stuffing false negative
* fix(patterns): skip single-char repetitions in MP2 to avoid separator false positives
* fix(patterns): anchor MP2 regex to prevent catastrophic backtracking
* ci: fix DCO check bypass and harden the CI workflow
* ci: add GitHub Actions CI/CD workflow
* fix(static-runner): remove .svg from binary extensions
* fix(static-runner): exempt SKILL.md from PE3 .env doc filter
* fix(static-runner): skip binary/PDF files and filter PE3 .env doc references
* fix(security)(skillspector): unsafe deserialization via yaml load
* fix(security)(skillspector): potential information disclosure via error message
* fix(analyzer): deduplicate PE4 findings per line to avoid double-reporting
* feat(analyzer): detect Docker socket access as PE4 privilege escalation
* feat(mcp): expose SkillSpector as an MCP server with scan_skill tool
* test(meta_analyzer): add regression tests for static findings with end_line=None
* fix(supply_chain): scan [build-system].requires in pyproject.toml
* security(meta_analyzer): add severity-gated floor to apply_filter
* chore(oss): exclude changelog from public snapshots
---
### 2.3.5 (Tuesday, June 23, 2026)
### Features/Bug Fixes
* test: align agent snooping same-line expectation
* test: pin nv_build provider default expectation
* style: format behavioral AST getattr detection
* style: format input handler SSRF changes
* test: remove unused sarif pytest import
* style: format meta analyzer fallback tests
* test: avoid duplicate agent snooping test class name
* feat(report): add analysis_completeness field to JSON output
* fix(schemas): normalize confidence from 0-100 scale before Pydantic validation
* chore: add perseus-ctx and mimir-mcp to popular PyPI packages
* feat(pi): add SkillSpector scan tool
* fix(static-patterns): restrict code-example hard-drop to non-executable files
* fix(multi-skill): address review nits - typing, dead code, help text, findings source
* fix(dedup): apply deduplication to score computation only, preserve all findings in report
* feat: support uv tool install and document in README
* fix(behavioral-ast): detect reflective exec via getattr() literal (AST9)
* fix(input-handler): disable HTTP redirect following to close SSRF bypass
* fix(report): filter empty LLM findings and add SARIF rules[] array
* fix(meta-analyzer): add severity floor, downweight instead of drop, fail-closed on LLM error
* fix(static-patterns): filter false positives from documentation and code examples
* feat(cli): add --recursive flag for multi-skill directory scanning
* fix(findings): deduplicate cross-analyzer findings before scoring
* fix(input-handler): validate git/download URLs against SSRF and add zip-slip protection
* fix(meta-analyzer): add heuristic fallback filter for --no-llm mode
* docs: document the integration contract and trust model
* fix(supply-chain): exclude pyproject metadata keys from dependency extraction
* feat: implement MCP rug pull analyzer and unit tests
* fix(sc4): pass version to OSV for all requirement operators, not just == and <=
* fix: use OpenAI default model for OpenAI fallback
* feat(analyzer): detect skills snooping on the agent ecosystem
* docs: correct stale analyzer status and dangling references
---
### 2.3.4 (Tuesday, June 23, 2026)
### Features/Bug Fixes
* Revert "Merge branch 'keshavp/codex/revert-mr-43' into 'main'"
---
### 2.3.3 (Tuesday, June 23, 2026)
### Features/Bug Fixes
* Revert "Merge branch 'github/pr-119' into 'main'"
---
### 2.3.2 (Monday, June 22, 2026)
### Features/Bug Fixes
* feat(release): auto-generate CHANGELOG.md on each release
* style: format lint fixes for PR 156
* fix(yara): use content hash for rule cache invalidation
---
### 2.3.1 (Monday, June 22, 2026)
### Features/Bug Fixes
* fix(scoring): prevent risk score saturation via per-rule diminishing returns
* fix(meta-analyzer): keep LLM-confirmed findings when model returns end_line
* add openai project header
* fix(yara): reduce remote bootstrap false positives
* feat(yara): add agent skill abuse signatures
---
### 2.3.0 (Monday, June 22, 2026)
### Features/Bug Fixes
* style: format OSV fallback changes
* style: format agent snooping analyzer
* style: format taint tracking tests
* style: format supply chain analyzer
* fix: avoid literal bidi controls in tests
* style: format anthropic proxy provider
* fix: reduce anthropic proxy sonar duplication
* feat: drop ge/le schema bounds on LLM finding confidence and start_line
* fix(build_context): use forward-slash component paths (cross-platform)
* fix(sc4): add global _last_query_ok declaration, validate env var, derive fallback count
* fix(sc4): surface OSV.dev fallback warnings and add configurable timeout
* fix(supply-chain): require relative edit distance for SC6 typosquat detection
* feat(analyzer): add agent snooping detector (AS1/AS2/AS3)
* fix(P2): add bidi control character detection (CVE-2021-42574 / Trojan Source)
* fix(meta_analyzer): parse stringified findings array from LLM
* fix(mcp): anchor TP3 loopback URL exemption to a host boundary
* fix(analyzers): resolve import aliases in AST and taint analyzers
* fix: validate trusted source hosts for SC2
* fix: restrict Python version to <3.14 due to jsonschema-rs/PyO3 incompatibility
* feat(provider): add anthropic_proxy provider for Vertex-style raw-predict endpoints
---
### 2.2.3 (Tuesday, June 16, 2026)
### Features/Bug Fixes
* chore: refresh uv lock for python 3.14
---
### 2.2.2 (Tuesday, June 16, 2026)
### Features/Bug Fixes
* chore: widen python range to <3.15 and bump version to 2.2.1
---
### 2.2.0 (Tuesday, June 16, 2026)
### Features/Bug Fixes
* Fixing â Release failed: uv.lock exists, but  is not installed or is not on PATH
* Create native LangChain chat models per provider
---
### 2.1.5 (Monday, June 15, 2026)
### Features/Bug Fixes
* Revert "test: preserve default graph invocation in PR 45 import"
* test: preserve default graph invocation in PR 45 import
* Reject invalid skill paths
* fix: add explicit returns in docker smoke test functions
* docs: fix model registry path
* ci: extract Docker smoke suite
* ci: add Docker GitHub URL smoke test
* fix(docker): install git for repository scans
---
### 2.1.4 (Saturday, June 13, 2026)
### Features/Bug Fixes
* ci: add Docker smoke test
* chore: add Docker build ignore file
* docs: simplify Docker usage examples
* fix: use official Python Docker base
* feat: adds dockerfile to run it without installing python
---
### 2.1.3 (Wednesday, June 10, 2026)
### Features/Bug Fixes
* Revert "chore: bump version to 2.1.3"
* Constrain supported Python versions
* Fix uv venv py-version
* fix: refresh uv lock during release
* Add contribution flow diagrams
* Make contribution sync flows explicit
* Remove copy-pr-bot references
* Clarify external PR import docs
* Reorganize GitHub release docs
* Add GitHub PR import skill
---
### 2.1.2 (Tuesday, June 09, 2026)
### Features/Bug Fixes
* Revert "chore: bump version to 2.1.2"
* fix(mcp): make TP3 (and parameter-scoped TP1/TP2) reachable on real scans
* Add SkillSpector GitHub release skill
---
### 2.1.1 (Thursday, June 04, 2026)
### Features/Bug Fixes
* Revert "chore: bump version to 2.1.1"
* Enforce non-mutating lint checks in CI
---
### 2.1.0 (Thursday, June 04, 2026)
### Features/Bug Fixes
* Skip eval dataset prose in static scans
* chore: add security policy
* chore: drop guardrail integration files
* chore(oss): strip OSS_RELEASE.md and the release script from snapshots
* chore(oss): switch release script to orphan branch
* Revert "docs(cli): drop nv_inference from scan --help"
* docs(cli): drop nv_inference from scan --help
* docs(oss): sanitize internal references from user-facing files
* chore(oss): drop broken make typecheck target
---
### 2.0.0 (Thursday, May 07, 2026)
### Features/Bug Fixes
* test(oss): mark SDI fixture tests as integration; fix nv_inference detection
* docs(oss): trim OSS_RELEASE.md to the how-to section only
* chore(oss): rename make-public.sh to create-oss-release.sh, auto-name + pull main
* chore(oss): split Makefile + consolidate internal-only files
* feat(providers): selectable provider + per-provider model defaults
* refactor(providers): per-package layout with bundled YAML registries
* chore: remove agent metadata from OSS config
* refactor(providers): isolate NVIDIA-specific code behind a single registration
* chore(oss): prepare branch for public OSS release
* feat(llm): generalize credential resolution for OSS-default endpoints
* refactor(metadata): introduce ModelMetadataProvider abstraction
* feat(tracing): support LANGCHAIN_TAGS_EXTRA env var for LangSmith tags
---
### 1.5.0 (Friday, May 01, 2026)
### Features/Bug Fixes
* feat(tracing): support LANGCHAIN_TAGS_EXTRA env var for LangSmith tags
---
### 1.4.0 (Tuesday, April 28, 2026)
### Features/Bug Fixes
* feat(mcp): MCP analyzers, Apache 2.0 license migration, and OSS compliance
---
### 1.3.0 (Friday, April 24, 2026)
### Features/Bug Fixes
* LangSmith Tracing + Integration Test Fixes
---
### 1.2.0 (Monday, April 06, 2026)
### Features/Bug Fixes
* docs(mcp): address review nitpicks on B.3.1 and B.3.2 docs
* docs(mcp): add detailed documentation for B.3.1 and B.3.2 analyzers
* fix(mcp): move noqa directive to correct line for ruff S603 suppression
* fix(mcp): address CodeRabbit review feedback
* test(mcp): add full-pipeline integration tests for SARIF and end-to-end
* feat(mcp): implement B.3.2 TP4 LLM description-behavior mismatch
* feat(mcp): implement B.3.2 TP1-TP3 static metadata poisoning detection
* feat(mcp): implement B.3.1 mcp_least_privilege (LP1-LP4)
* feat(mcp): add MCP pattern categories, LP/TP rule registry entries, and test fixtures
---
### 1.1.4 (Wednesday, March 25, 2026)
### Features/Bug Fixes
* Detects markdown code blocks (```), code-comment indicators (// â, // â, // GOOD:, // BAD:), and documentation keywords
---
### 1.1.3 (Tuesday, March 24, 2026)
### Features/Bug Fixes
* Reduce false positives for Dockerfile idioms and CI/CD docs
---
### 1.1.2 (Tuesday, March 24, 2026)
### Features/Bug Fixes
* Removed duplicate tests
---
### 1.1.1 (Tuesday, March 24, 2026)
### Features/Bug Fixes
* TM1 (Tool Parameter Abuse) - 19 false positives fixed:
---
### 1.1.0 (Tuesday, March 24, 2026)
### Features/Bug Fixes
* Move skillspector-specific safe patterns and LLM key checks from nv-base into skillspector
---
### 1.0.0 (Thursday, March 19, 2026)
### Features/Bug Fixes
* feat: added yara based analyzer
* feat: implement data-flow analyzer: sources -> sinks
* Implement `semantic_developer_intent` analyzer (SADD B.4.2)
* Replace hardcoded CVE lists with live OSV.dev vulnerability lookups (SC4)
* Implement semantic_security_discovery analyzer (SADD B.4.1)
* Implement `semantic_quality_policy` analyzer (SADD B.4.3) and fix meta_analyzer finding duplication bug
* Implement static analyzers (EA, OH, P6-P8, MP, TM, RA) and extend supply chain (SC4-SC6, TR1-TR3)
---
### 0.3.1 (Friday, March 13, 2026)
### Features/Bug Fixes
* Ignore .claude/
* Revert "chore: bump version to 0.3.1"
* Revert "chore: bump version to 0.3.2"
* feat: LLMAnalyzerBase — reusable base class for LLM-powered analyzer nodes
* feat: implemented analyzer for dangerous execution chains
* Restore dev changes: guardrails, typer compatibility, docs, and finding output shape
* Revert to state at d74cbf9: undo merge keshavp/dev, guardrail update, typer downgrade, docs, finding output
* Update guardrail version
* downgrade typer version for compatibility with nv-base
* docs: clarify venv setup and uv/pip fallback in Makefile and docs
* feat: full finding output shape and Finding model cleanup
* Revert "chore: bump version to 0.4.0"
* add Skillspector v2 LangGraph workflow scaffold
---
### 0.3.0 (Monday, February 09, 2026)
### Features/Bug Fixes
* Replace generic LLM unavailable message with pattern-specific explanations
---
### 0.2.0 (Friday, February 06, 2026)
### Features/Bug Fixes
* Unify LLM access via NVIDIA Inference Hub
* docs: condense RELEASE.md for clarity
* Integration with NV-BASE
---
### 0.1.3 (Friday, January 30, 2026)
### Features/Bug Fixes
* docs: update installation and release management instructions
* chore: add Makefile with development and build targets
* feat: add Poetry auth.toml credential support to release script
* feat: add release script for nv-shared-pypi publishing
* Update GitLab Issues link to new demos space
* Initial commit
* Add all 15 vulnerability patterns and author info
* Initial commit: SkillSpector security scanner for AI agent skills
* Initial commit
