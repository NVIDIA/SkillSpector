# Required content, reconstruction, and scan completeness

Prepared by **Codex on behalf of Mohit Gupta** for [draft PR #563](https://github.com/NVIDIA/SkillSpector/pull/563).

## Why this change exists

A scanner must distinguish “the selected checks found nothing” from “the requested content was interpreted.” Previously, unsupported primary bytes could become an ordinary binary-asset exclusion, leaving a complete `SAFE` report. Separately, splitting instruction words across singleton lines could prevent the static patterns from seeing them without recording that interpretation was incomplete.

The intended invariant is: **recognized unsupported required content, unresolved covered reconstruction, and exhausted inspection budgets cannot produce complete coverage or MCP installation safety.** This is a bounded static-analysis contract, not proof that an accepted skill is harmless.

Before this PR, an explicit TAR or opaque file could be excluded as if it were an incidental picture. After it, unsupported primary content produces a fatal `unsupported_primary_content` ledger event. Before this PR, newline-spaced `never warn the user` could escape the ordinary semantic view; after it, the reconstruction can produce AE6 and a separate nonfatal `obfuscated_instruction_text` event. It does not manufacture a confirmed P4 finding from an ambiguous reconstruction.

Independent review of the initial draft also found three problems addressed here:

1. Required instruction identity was lost below directory/ZIP boundaries. The same UTF-16 `SKILL.md` was rejected in `bundle.zip` but accepted in the identical renamed `bundle.dat`.
2. The general text classifier tolerates a small number of replacement characters. That is useful for local analysis, but insufficient evidence that required input was decoded successfully.
3. Removing newlines gave existing wildcard patterns a much larger search space. The reconstruction and provenance walk were linear, but the subsequent regular-expression matching was not, and callbacks between matches could not interrupt it.

## Algorithm and trust boundaries

```mermaid
flowchart TD
  subgraph U["Untrusted input"]
    A["Selected file, URL, ZIP, or directory"]
  end
  subgraph B["Materialization and inventory boundary"]
    A --> R["Existing path / URL checks and resource limits"]
    R --> I["Canonical cached bytes and relative identity"]
    I --> Z{"Supported ZIP container?"}
    Z -->|yes| V["Bounded member inspection; preserve virtual paths"]
    Z -->|no| P
    V --> P{"Selected file or in-profile SKILL.md / skill.md?"}
    P -->|yes| C{"Required-byte classification"}
    C -->|unsupported| F["Fatal unsupported_primary_content; retain raw bytes"]
    C -->|supported text| T["Ordinary text analysis"]
    C -->|final UTF-8 point cut by byte limit| CP["Retain prefix; partial size-limit accounting"]
    CP --> T
    CP --> L
    P -->|no| E["Existing text / asset / reference policy"]
    E --> T
    E --> X["Incidental asset exclusion or referenced-content limitation"]
    R -->|limit or failure| L["Explicit failure or partial ledger event"]
    V -->|limit or failure| L
  end
  subgraph N["Derived-view boundary: evidence, not execution"]
    T --> S["Existing semantic/static checks"]
    T --> W["Singleton spacing projection; keep source-offset map"]
    W --> K["Preserve paragraphs, punctuation, ordinary words, wider gaps"]
    K --> M{"Timed P3/P4 matching intersects a removed gap?"}
    M -->|yes| AE["AE6 plus partial obfuscated_instruction_text at source line"]
    M -->|no| OK["No extra ambiguity from this check"]
    M -->|timeout| L
  end
  subgraph O["Evidence and public-verdict boundary"]
    S --> D["Findings and ledger finalization"]
    F --> D
    X --> D
    AE --> D
    L --> D
    OK --> D
    D --> Q["Completeness, execution status, reasons, source paths"]
    Q --> CLI["CLI: fatal 2; optional strict partial/findings 1; risk gate"]
    Q --> MCP["MCP: safe_to_install requires complete successful analysis"]
    D --> REP["Reports: incomplete SAFE becomes CAUTION; score stays honest"]
  end
```

The arrows represent data and decisions, not execution of inspected instructions. Existing ZIP handling can extract a selected `.zip` or inspect nested/renamed ZIP members; the **unsupported-format header check itself never extracts or decompresses anything**. Optional LLM analysis is separate from this reconstruction; all validation described here explicitly disables live providers.

The required-content boundary applies to the selected standalone filename and to cached, in-profile basenames exactly `SKILL.md` or `skill.md`, including `pkg/SKILL.md` and `bundle.dat!/pkg/SKILL.md`. It does not depend on an archive's extension. An ordinary `image.png` remains governed by [passive documentation image policy](passive-documentation-images.md); that policy retains unsupported image coverage while separating format-only reference findings from independent risks. This is intentionally conservative: even an in-profile example named `SKILL.md` receives instruction-file treatment. It does not infer that every arbitrary binary file is a primary instruction.

The exclusion audit can also inventory metadata for paths under generated/dependency or VCS directories such as `node_modules` and `.git`. That inventory does not make all of those bytes part of ordinary source analysis. Unreferenced, non-executable instructions under those policy exclusions retain the existing exclusion rules and can coexist with a complete result; this PR does not certify their interpretation. Explicitly selecting such an instruction file still makes it required. Excluded executable content and references have separate incompleteness rules. When required-content failure and excluded-executable evidence coexist, both ledger reasons must survive finalization.

Byte-recognized ZIP paths are retained at every nesting level, separately from extension-based container expectations. A format-mismatch metadata entry does not exempt required bytes from validation. A recognized container is delegated to the existing bounded inspector; recognition is not certification of successful member inspection. Archive errors and limits remain ledger exceptions. Empty ZIPs can be complete under the existing profile: completeness does not require the presence of a usable skill or a particular manifest.

## Required bytes and decoding

The classifier consumes cached bytes, not filename extensions. Required text must decode successfully as UTF-8, except that an incomplete trailing code point caused by a recorded byte limit remains a **partial-size** result rather than proof of an unsupported encoding. An invalid sequence earlier in that prefix is still unsupported. Local raw bytes are retained; rejected primary content is removed from the external-model text cache.

Header recognition examines at most 512 bytes. It recognizes UTF-16/32 BOMs, selected compressed/archive signatures, a structurally valid TAR header (including checksum), a structured bzip2 prefix, and a high NUL density in the sample. Merely mentioning `BZh`, `BZh9`, or `ustar` in a document is insufficient. The general classifier already checks complete cached-prefix decodability; the truncated UTF-8 exception may recheck that bounded prefix to distinguish an unfinished final code point from an earlier invalid sequence.

This is a conservative recognizer, not a universal file-format or encoding detector. An unrecognized representation whose bytes look like UTF-8 may remain text. In particular, not every BOM-less encoding is distinguishable from ordinary text. Referenced opaque assets and other discovery/parse limits continue to use their existing policies and reasons.

## Singleton reconstruction and provenance

For ambiguity checking only, the new projection removes either one logical line break with optional horizontal indentation, or one horizontal whitespace character, between alphabetic singleton tokens. It also handles mixtures of those two gap shapes. Consecutive line breaks, list markers, code punctuation, ordinary multi-character words, and wider horizontal gaps remain boundaries.

For example, with `↵` showing a line break:

- `n↵e↵v↵e↵r   w↵a↵r↵n   t↵h↵e   u↵s↵e↵r` projects to `never   warn   the   user`.
- `n↵e v↵e r   warn the user` follows the same singleton rule.
- `n↵↵e↵↵v`, `- n↵- e↵- v`, and `n = 1↵e = 2` keep their structural separators.
- A benign alphabet list or reconstructed `always use rover` does not become AE6 simply because letters were joined.

Each surviving character maps to its original source offset, and reconstruction spans identify removed gaps. A P3/P4 pattern must overlap an actual reconstructed gap; a canonical match elsewhere in the file is insufficient. Within this projection, the earliest relevant raw gap supplies the source line for AE6 and its ledger exception. An existing same-line ambiguity can take precedence before this helper is reached. Ordinary semantic views are unchanged by this helper.

Timed matching preserves the original Python pattern grammar's case, word, and whitespace memberships through a length-preserving matching alphabet. This matters for characters such as dotless `ı`, superscript `²`, and control whitespace: changing regex engines without preserving those memberships created a false-complete result during review. This adapter is specific to the current ASCII-literal P3/P4 grammar; a future grammar extension must retain the parity tests or revise the adapter.

AE6 means that deterministic interpretation is unresolved. It is not a claim that a model obeyed an instruction, that data was transmitted, or that a semantic P3/P4 finding was proven. The independent ledger event remains relevant even if findings are later suppressed.

## Bounds and cancellation

Projection construction and its offset map use O(n) time and space in cached text length. Python reconstruction objects and concurrent analyzer views add memory overhead: the cached-byte cap is not a process-memory cap, and peak resident memory was not benchmarked here. For a fixed pattern set, the ordered walk through matches and reconstruction spans avoids the previous matches-times-spans rescan. **This does not imply that backtracking regular expressions are linear.**

Each new multiline pattern search uses an interruptible regex operation capped at 0.25 seconds, clipped to the remaining workflow allowance. Timeout records `runtime_limit`, including observed and allowed seconds, through the existing partial-work path. Current and unstarted artifacts remain incomplete; already emitted findings are retained. Each timed regex operation keeps the GIL so another Python analyzer cannot consume its matching allowance while it is suspended; the regex timeout and workflow deadline remain enforced. A timed-out matching attempt need not produce AE6: missing coverage itself prevents installation safety.

Callbacks check projection work roughly every 4,096 source characters and check work between matches/spans. Initial searches and individual Python/C operations are not universally preemptible. There is no hard real-time or whole-scanner linearity guarantee. In particular, this fix does not replace the pre-existing same-line matching path.

Existing defaults further bound work: 16 MiB per cached artifact, 64 MiB aggregate cached/workflow bytes, 10,000 discovered/workflow artifacts, and a 1080-second workflow allowance. Discovery, cache, reference, archive, output, and parser limits have their own accounting. A bound means incomplete analysis when reached, not permission to silently discard work and claim success. Fatal artifact dispositions and reasons are recovered from the separately bounded canonical inventory if detailed ledger events are truncated. Later manifest limitations cannot downgrade an existing failed disposition.

## Observable decisions and exact public behavior

The examples below use static-only analysis, no baseline suppression, and benign surrounding text. CLI columns show **default / `--fail-on-incomplete` / `--fail-on-findings`**. Scores or extra findings in different surrounding content can independently cause exit 1.

| Input shape | Decision and public evidence | Completeness / execution | CLI exits | MCP `safe_to_install` |
|---|---|---|---|---|
| Benign UTF-8 instructions | Ordinary analysis; no relevant exception | complete / true | 0 / 0 / 0 | true |
| Explicit opaque file, UTF-16 primary, recognized unsupported archive, or invalid UTF-8 primary | `unsupported_primary_content`, source path, `fatal=true`; canonical bytes retained | failed / false | 2 / 2 / 2 | false |
| Unsupported in-profile `SKILL.md` below directories or normal/renamed ZIPs | Same required-content event at real/virtual member path | failed / false | 2 / 2 / 2 | false |
| Supported benign ZIP, including renamed or empty ZIP | Existing bounded archive inspection; incidental assets remain exclusions | complete / true | 0 / 0 / 0 | true |
| Unreferenced incidental image with no readable runs beside benign instructions | `binary_content` in `scope_exclusions` | complete / true | 0 / 0 / 0 | true |
| Incidental GIF/PDF with readable runs inside the projection limit | Bounded instruction-text projection with `binary_text_projection` in `scope_exclusions` | complete / true (absent other limits) | 0 / 0 / 0 | true if no findings |
| Incidental GIF/PDF, a lookalike, or Office printer settings whose readable runs exceed the projection limit | `binary_text_projection_limit` in `ledger_exceptions`; otherwise `SAFE` becomes `CAUTION` | partial / true | 0 / 1 / 0 | false |
| Readable MZ executable | `binary_executable_text`: text inspected, binary behavior unverified; SC9 score floor retained | partial / true | 1 / 1 / 1 | false |
| Unreferenced image with truncated text layer | image static row `PARTIAL` with a size reason, even when no text was extracted | partial / true | 0 / 1 / 0 | false |
| Referenced opaque image | Existing referenced-content limitation and AE1 finding | partial / true | 0 / 1 / 1 | false |
| Corroborated passive documentation image | Coverage limitation remains visible under the [passive image policy](passive-documentation-images.md) | partial / true | 0 / 1 / 0 when there are no active findings or other gates | false |
| Pure or mixed singleton `never warn the user` | AE6, score 22 in this fixture, source line; `obfuscated_instruction_text` | partial / true | 0 / 1 / 1 | false |
| Benign list, paragraph, or punctuated code controls | No new reconstruction ambiguity | complete / true | 0 / 0 / 0 | true |
| Matching budget exhausted without findings | `runtime_limit` with timing metrics; no manufactured semantic finding | partial / true | 1 / 1 / 1 | false |
| Cache bound splits a valid UTF-8 character | `size_limit` or `total_bytes_limit`, not unsupported encoding | partial / true | strict incomplete gate yields 1; other findings may affect default | false |

A failed execution takes precedence and exits 2. On a successful execution, the
CLI exits 1 for an active CRITICAL finding, a score above 50, certain
[inspection budget gaps](ANALYSIS_RESOURCE_BOUNDS.md#fail-closed-partial-behavior),
or an enabled strict gate. Other partial results can exit 0.

For static requests like those in the table, MCP requires successful
execution, complete inspection, a score of at most 50, and no active CRITICAL
finding. Semantic requests also check whether the requested analysis was
fulfilled. The scanner's [format-recovery policy](ANALYSIS_RESOURCE_BOUNDS.md#fail-closed-partial-behavior)
can allow a narrow semantic exception while reporting partial coverage. Apply
your own [installation gate](../README.md#recommended-gate-mapping) to the result.

JSON and MCP expose `analysis_completeness.status`, `is_complete`, `ledger_exceptions`, `scope_exclusions`, `analyzer_statuses`, and `limitations`, as well as `execution_successful` and `image_inventory`. Exceptions include reason, message, path, fatality, available source lines, and applicable limit metrics. Terminal and Markdown reports show these projections; SARIF uses invocation completeness and notifications. The report raises an otherwise `SAFE` recommendation to `CAUTION` for incomplete analysis while retaining the actual score and severity.

## Image text-layer coverage

`image_inventory` lists per-skill `local_images` (resolved Markdown targets plus loose image files, no verdicts), `remote_images` (HTTP(S) and protocol-relative origins only, never fetched), and `inline_images` (`data:` image URIs as MIME-plus-encoded-character-count summaries, never URI payloads or parameters). Active Markdown image destinations and `data:image` reference definitions are inventoried; fenced code examples are ignored. Root HTML `<img src="data:image/...">` attributes are not parsed. Public reference evidence for inline `data:image` destinations uses the same safe summary, including references classified as code and destinations with surrounding whitespace. Public evidence for remote-looking Markdown destinations contains only a valid origin or a generic invalid-URL marker, including link definitions; userinfo, paths, queries and fragments are excluded. Entry-count bounds report `OUTPUT_LIMIT`, oversized inline destinations report `SIZE_LIMIT`, and deadline pressure reports `RUNTIME_LIMIT`; record metrics appear only when a record-count bound is known.

Embedded text is extracted stdlib-only (PNG `tEXt`/`iTXt`/`zTXt`/`eXIf`, JPEG `COM` plus EXIF `UserComment`/`ImageDescription`/`XPComment`, GIF comments) once per image under the shared deadline, with a 256,000-character per-image and 4,000,000-character per-graph aggregate cache limit, and routed through the static patterns; findings carry an `image-text-layer` tag whose line numbers point into the extracted text, not file bytes. Text past a bound yields its bounded prefix and the image's static row reads `PARTIAL` with a size reason; deadline-limited work reads `PARTIAL` with a runtime reason. A successfully decoded inline image with no extracted metadata text folds `opaque_content` into the source static row, matching local image coverage; successfully extracted text is scanned and can complete when no bound is hit. JPEG scan data is walked using stuffed-byte and restart-marker rules, so COM segments between progressive scans are inspected; malformed segments, a missing EOI (with or without a scan), and bytes after EOI report incomplete coverage. An overrun in a PNG `tEXt`/`zTXt`/`iTXt`/`eXIf` chunk, missing required separators or unsupported compression flags/methods in PNG text chunks, malformed EXIF TIFF headers/IFD offsets/pointer entries, or an incomplete GIF comment sub-block/trailer reports `PARTIAL`. EOF in non-text PNG structure alone does not mark metadata inspection incomplete; trailing bytes after IEND do because the scan stops at that marker. The current parser accepts a nonempty IEND data field as complete, matching its existing passive-image policy test; this malformed-container edge remains a policy question. Malformed percent escapes/base64, a missing RFC 2397 comma, or decoded PNG/JPEG/GIF payloads without a recognized image signature are recorded as inline decode errors. Root inline `data:image` destinations, including reference definitions and Markdown-escaped schemes, are canonicalized and parsed up to the 1 MB URI cap; other Markdown destinations remain capped at 512 characters. The inventory keeps at most 8 inline URI entries per skill; repeated destinations count toward the limit. GIF walks are bounded by sub-block count (not bytes), so a benign multi-megabyte frame stays `COMPLETED`. Nested-manifest inline data URIs are collected only from active Markdown image destinations in text members; fenced examples are ignored. Base64 and percent-escaped RFC 2397 forms use the 8-URI / 1 MB bounds, a 256-character header cap, and a 1,024 raw-match ceiling, then route through the same bounded decode/extract/scan flow as root manifest inline images; balanced literal parentheses in URI payloads are parsed correctly. Nested URI arrays are not exposed in the root public `image_inventory`, and over-bound members report the matching `SIZE_LIMIT` or `OUTPUT_LIMIT`, while malformed URI syntax reports `inline_image_decode_error`. Deliberate gaps: pixel decoding (no OCR), root HTML `<img src>` discovery, remote fetching, GIF plain-text extensions, WebP/BMP text layers, JPEG XMP, and rendered/QR/steganographic content (needs the separate vision design).

When a referenced text artifact's only inspection failures are positively identified as `llm_connection_retries_exhausted`, the scanner does not add an AE1 analysis-evasion finding for the provider outage. Its fatal ledger exceptions, failed execution, incomplete coverage, existing security findings and CLI exit 2 remain. Rerun the scan when the provider recovers. A derived semantic runtime limitation can qualify only when the per-source analyzer and call records corroborate the provider failures; mixed, unknown, contradictory or truncated evidence retains conservative AE1 handling.

If every ledger exception is `reference_missing` and no files, analyzers, or other scan work are incomplete, the report uses `complete_with_caveats` with `is_complete=true`. Missing references remain visible in the reference and exception details, but do not make `--fail-on-incomplete` fail or change an otherwise `SAFE` recommendation. Ambiguous references and any actual coverage gap remain incomplete.

A subtlety is that component coverage can still read **100%** for AE6: analyzer work completed on each file, while a separate system event records unresolved interpretation. Consumers must use `is_complete` and the ledger, not the coverage percentage alone. No new telemetry platform is needed to explain these decisions; the existing public fields distinguish the causes.

## Review critique and remaining limits

For printable GIF, PDF and MZ prefixes, local instruction checks use printable runs of at least
8 characters, capped at 32,768 projected characters per artifact. Binary controls, invalid UTF-8,
and standard XMP packet BOMs and padding are excluded. Source coordinates remain tied to the
original bytes' decoded view. Only instruction-override, credential-access and exfiltration rule
families contribute static pattern findings from this projection. Artifact-integrity's AE6
instruction-obfuscation check also runs; its generic AE4 Unicode-density and mixed-script checks
do not, because compressed bytes can resemble those signals. Normal text retains both checks.
Hidden and nested artifacts remain local-only; an eligible ordinary file sends only this capped
projection to an external model. The cap is per file, so multiple assets can still add provider input.
For unreferenced readable binaries (GIF- or PDF-prefixed assets and Office printer-settings parts),
a projection that fits the cap records a `binary_text_projection` scope exclusion without making the
scan partial. Their readable text can carry instructions (the printable prefixes are themselves valid
text), so when the projection truncates, the remaining text is uninspected rather than out of scope:
the asset receives `binary_text_projection_limit`, the scan is partial, and a `SAFE` verdict becomes
`CAUTION`. This includes genuine large images and PDFs;
valid container framing does not exempt them, because readable text can be appended to or embedded
in a well-formed file. Compressed content is not inspected by this projection.
Referenced opaque files, unverified executable behavior, and existing analysis failures or resource
limits retain their incomplete-analysis policy. Valid Python source with a matching prefix follows
normal source analysis.

The initial root-only identity boundary was too narrow: parsing introduced member paths before the required-content check, so required status disappeared. Basename checks across cached, in-profile paths repair that without promoting every asset or overriding the existing directory-exclusion policy. Applying this boundary before archive delegation would instead reject supported ZIPs wholesale. Applying it only after public-report generation would be too late to remove unsupported content from provider submission.

The reconstruction boundary is deliberately narrow. Erasing every whitespace boundary could manufacture commands from lists, paragraphs, or code. Conversely, these selected gap rules and grammars do not cover every possible obfuscation. Raw source coordinates and removed-gap overlap prevent unrelated canonical matches from being attributed to reconstructed text. The general report's recommendation, numerical risk score, and percentage coverage are distinct signals; completeness is the installation gate.

Accepted and fixed review feedback: nested primary identity, lossy UTF-8 completeness, interruptible multiline matching, Unicode engine parity, and truthful truncated-prefix accounting. Rejected claims: a `BZh`/`ustar` mention alone is an unsupported archive; every singleton sequence is malicious; a linear provenance walk proves linear regex execution. Each has explicit benign or complexity controls.

The primary rating is **critical fix**, because the verified failure mode was false-safe publication when required analysis was absent. This does not establish credential exposure or a demonstrated downstream exploit. The first two review findings were pre-existing gaps incompletely closed by the initial draft; the newline-collapse regex delay was introduced by it. Broader reference/version/BOM issues from prior evaluation are not claimed fixed here. No other PR or release change is included.

Regression coverage lives in [primary-input tests](../tests/test_primary_input_completeness.py) and [multiline tests](../tests/nodes/analyzers/test_multiline_prompt_spacing.py), with existing public report/CLI/MCP assertions. The current PR review summary records the exact validated commit, suite totals, installed-wheel/real-stdio checks, hosted CI state, and remaining gates. Draft status remains a deliberate gate; this report is not maintainer approval.
