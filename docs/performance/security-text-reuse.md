# Scan-scoped security text reuse: local prototype measurements

Benchmark date: 2026-11-18. Base: NVIDIA/SkillSpector main `a09091e0ebf6c96ff327457529d7b0d372125884`. Both arms use the same prototype source; the off arm disables its scan-cache graph wrapper. The projection builder body is unchanged. These are exploratory measurements on one workstation, not an end-to-end LLM or hosted-service performance claim.

The prototype reuses completed `security_text_views()` tuples within one graph execution. Exact input strings are keys, including any caller-provided context prefix. File/window rebasing and JSON source mapping remain with callers. Stored offset buffers are private; consumers receive independent arrays. Deadline-aware calls check their own callback on hits and while waiting. Incomplete or interrupted builds are not retained.

Each scan owns a cache shared by its workers. The default accounting ceiling is 64 MiB and 1,024 entries. Accounting charges input keys, view data, both offset buffers and conservative entry overhead; it excludes temporary builder/caller working memory and is not an RSS cap. Completion, failure, cancellation and explicit stream closure release this cache without clearing another scan. This does not change the lifetime of pre-existing predicate or AST caches.

Local execution environment:

| Item | Value |
|---|---|
| CPU | Intel Core Ultra 7 155H; 16 physical cores, 22 logical processors |
| RAM | 32 GiB installed; 31.5 GiB reported by the OS |
| OS | Windows 11 Enterprise, 64-bit, version 10.0.26200 / build 26200 |
| Python | CPython 3.12.13, AMD64 |
| Dependencies | uv.lock; LangGraph 1.2.20, langchain-core 1.4.8, regex 2026.5.9 |
| Package metadata | Main retains version 2.12.0; the commit above identifies the measured source |
| Scheduling | Default affinity on a normal workstation; no dedicated-host or thermal isolation |

Elapsed time is measured around graph invocation after imports, in a fresh process for every arm. Each dataset has three paired repetitions; order is off/on, on/off, off/on. `PYTHONHASHSEED=0`, LLM analysis is disabled, and input resolution is local-only. HTTPX uses a failing `MockTransport` with environment/proxy discovery disabled, avoiding both external requests and TLS/proxy initialization in both arms. Existing scanner/resource limits are unchanged. This models CPU-oriented static work with OSV unavailable, not live vulnerability-service performance. Counter and per-builder thread-CPU instrumentation is enabled equally in both arms.

Median static graph wall time; bracketed values are the full three-run range:

| Dataset | Files / bytes | Cache off, s | Cache on, s | Median reduction | Reports |
|---|---:|---:|---:|---:|---|
| Original 45-file bundle | 45 / 1,089,277 | 138.052 [130.627, 149.706] | 67.305 [65.017, 101.869] | 51.2% | 6/6 equal; 65 findings |
| Short ASCII control | 11 / 17,232 | 2.164 [1.923, 2.454] | 1.801 [1.750, 2.050] | 16.8% | 6/6 equal; 0 findings |
| Unicode/JSON control | 5 / 59,272 | 22.050 [21.323, 22.698] | 13.273 [12.435, 13.342] | 39.8% | 6/6 equal; 12 findings |

Parent peak RSS is the maximum across the three runs and excludes child processes. Accounted cache retention is shown separately:

| Dataset | Off peak RSS, MiB | On peak RSS, MiB | Peak accounted cache, MiB | Actual view builds, off ? on |
|---|---:|---:|---:|---:|
| Original 45-file bundle | 255.09 | 253.94 | 17.47 | 1698 ? 466 |
| Short ASCII control | 155.13 | 154.84 | 0.12 | 298 ? 23 |
| Unicode/JSON control | 225.97 | 225.38 | 2.35 | 140 ? 15 |

The original bundle avoided 1,232 completed-view builds per scan. Median cumulative builder thread CPU fell from 45.313 s to 2.469 s. This CPU sum is distinct from graph wall time; cumulative per-builder wall time can overlap across workers and is not a critical-path measurement. Every observed cache reported zero retained bytes after close. The short ASCII control is only about two seconds long, so its small absolute difference and n=3 should not be generalized.

A subsequent functional smoke run of the public harness reversed the short-ASCII direction: 1.170 s off versus 1.499 s on, with matching reports. It was not part of the planned matrix and is not mixed into its medians. Together these observations leave small-input overhead and scheduling variance unresolved; they do not establish a reliable small-input improvement or regression.

All 18 full JSON reports were compared. Normalization replaces only the scan timestamp and generated finding identities (with stable semantic record digests), and sorts explicitly unordered report row collections. Evidence, source positions, scores, severity, coverage, limitations and execution status remain part of the comparison. The original bundle remains partial in both arms: 41 fully inspected files, three partial and one uninspected, 91.1% coverage. The known parser/reference/image limits and deliberately unavailable OSV lookup are preserved. Faster execution does not establish that this bundle is safe.

Earlier exploratory trials blocked `Client.send` only, leaving normal TLS/proxy construction in place. Their first pair was 86.485 s off versus 93.147 s on. Other off trials hit the OSV 30-second budget and changed a limitation/finding; they are not mixed into the controlled table or presented as matched-output speedups. The old downstream 42?44% measurement and #907 helper microbenchmarks are separate evidence, not current-main results.

The original bundle is private and is not included. Its dataset digest (sorted relative paths, NUL separators, then file bytes) is `944c913a041bd823abb7b0b80927680bfd7ec77ff14a4b1ad0ff84eb8cf0a1a2`. The public control generator produces UTF-8/CRLF inputs matching the measured control datasets.

Reproduce the public controls from an installed development checkout, using a fresh output directory:

```bash
uv sync --frozen --extra dev --python 3.12
uv run python scripts/benchmark_security_text_reuse.py --generate-fixtures /tmp/security-reuse-fixtures
PYTHONHASHSEED=0 uv run python scripts/benchmark_security_text_reuse.py --skill /tmp/security-reuse-fixtures/unicode-json --cache off --output /tmp/reuse-off.json
PYTHONHASHSEED=0 uv run python scripts/benchmark_security_text_reuse.py --skill /tmp/security-reuse-fixtures/unicode-json --cache on --output /tmp/reuse-on.json
uv run python scripts/compare_security_text_reuse_reports.py /tmp/reuse-off.report.json /tmp/reuse-on.report.json
```

Repeat in alternating order three times for each control and report all observations. On PowerShell, set `$env:PYTHONHASHSEED = "0"` before the commands. Output files must be outside the measured input directory.

Local validation: 187 targeted unit/integration tests passed and one was skipped, including parallel workers, separate stream lifetimes, async step timeout, cancellation, abandoned builders, caller deadlines, offset-buffer mutation and entry/byte bounds. Ruff lint/format and type checking of the two new runtime modules pass. Full `make test` and Linux CI are not established by this local run: the existing CLI static-credential file-output test fails unchanged on a clean main checkout on Windows because safe file output is unsupported there. Its assertion and the output protections have not been weakened.

This is a prototype for coordination with #583, which proposes retention at the normalized-view layer. An owner should agree on a single retention boundary before combining the two approaches. No change to analyzer rules, source scope or model configuration is proposed here.
