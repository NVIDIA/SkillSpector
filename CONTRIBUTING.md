# Contributing to SkillSpector

We welcome contributions to SkillSpector! By contributing, you agree to abide
by the [Developer Certificate of Origin](#developer-certificate-of-origin).

Follow the [Code of Conduct](CODE_OF_CONDUCT.md) when participating in the
SkillSpector community. Its [reporting instructions](CODE_OF_CONDUCT.md#reporting-an-issue)
explain how to share a conduct concern privately.

> **Security vulnerabilities:** Report suspected vulnerabilities, including in
> SkillSpector itself, privately to NVIDIA PSIRT by following [SECURITY.md](SECURITY.md).
> Do not report them through GitHub issues, pull requests, or Discussions.

## Ways to contribute

Each of these examples starts with the [issue-first workflow](#how-to-contribute).

- **Documentation.** Point to the page and the task a reader is trying to
  complete. Verify the revised steps and links.
- **Non-security false positives.** Share a minimal, sanitized example with
  the SkillSpector version, rule ID, and expected and actual results.
- **Regression fixtures.** Pair a small synthetic input with a focused test.
  See the [testing guide](docs/DEVELOPMENT.md#7-testing) and the
  [benign skill fixture](tests/fixtures/safe_skill/SKILL.md).
- **Analyzer or pattern changes.** Follow the
  [analyzer guide](docs/DEVELOPMENT.md#9-adding-or-modifying-analyzer-nodes).
  Include a focused test that exercises the intended behavior.
- **Batch or provider changes.** Describe the affected workflow and expected
  behavior. For batch scanning, start with the
  [batch contributor guide](contrib/batch_scan/CONTRIBUTING.md). For a supported
  provider, find its [adapter](src/skillspector/providers/) and follow the
  [provider unit tests](tests/unit/test_providers.py) for a focused check.

## How to Contribute

1. **Start with a [GitHub issue](https://github.com/NVIDIA/SkillSpector/issues)**
   describing the non-security problem or proposed change.
2. **Fork** the repository and create a branch for your change.
3. **Make your changes** and ensure `make test` passes before opening a ready-for-review PR.
   If you cannot run the integration tests, follow the
   [draft PR path](#when-you-cannot-run-integration-tests).
4. **Sign off** every commit (see below).
5. **Open a pull request** referencing the issue.

## Development Setup

Follow the [README development setup](README.md#setup) for supported Python
versions, cloning, virtual environment activation, and dependency installation.
The [Development guide](docs/DEVELOPMENT.md) covers architecture and extending
the analyzers.

Initial local checks:

```bash
make test-unit
make lint
make format-check
```

If you can only run the initial checks, follow the draft PR path below.
For full validation, `make test` runs the unit and integration suites. Check for
skipped required tests even when the command exits successfully.
`make test-integration` may call a configured LLM provider and send test content to it. Review the
[testing guide](docs/DEVELOPMENT.md#7-testing) and provider prerequisites before
running the full target. The unit-test marker selection does not cover every CI
job or guarantee network isolation.

### When you cannot run integration tests

You can open a **draft pull request** to start review once the initial local checks above pass.
Reference the issue and sign off every commit. In the PR description, record the
tested commit SHA, the checks that passed, and each integration check you
could not run with the reason. Refresh the note after you push changes,
using the SHA and outcomes of the checks you actually ran.

```text
Tested commit: <commit SHA>
Passed: make test-unit, make lint, make format-check
Not run: make test-integration (no LLM provider configured)
```

The maintainer responsible for merging records in the draft PR which integration
checks are required, who will obtain the results, and the tested commit for each
result. The maintainer arranges an approved test environment for provider-backed
checks and summarizes failures or blockers in the PR. Share results without
credentials or private test data.

Public unit CI does not cover the integration suite. Failed, skipped, or
unavailable required checks stay outstanding. After a new push, the maintainer
records which checks were rerun and why any earlier result still applies. Keep
the PR in draft until the maintainer verifies that passing evidence for every
required check applies to the revision being merged.

### Antivirus alerts on test fixtures

The test corpus deliberately includes malicious-looking samples. In
[#1088](https://github.com/NVIDIA/SkillSpector/issues/1088), Norton 360 on macOS
was reported to quarantine `tests/unit/test_patterns.py` during a Git checkout,
with the detection `Python:Stealer-IG [Pws]`. The pattern tests pass these samples
to static analyzers as text; they do not execute them. Keeping samples in `.txt`
fixtures makes their role explicit, but does not guarantee that antivirus
software will stop flagging them.

The installed CLI wheel does not include the test corpus. However, a Git-based
installation still checks out the source before building, so it can trigger an
alert even when the installed CLI runs normally.

Check the specific alert, file path, and revision against the expected upstream
source before treating a detection as a false positive. Keep antivirus
protection enabled and submit the suspected false positive to the antivirus
vendor for review, including the detection name, file path, revision, and file
hash. An alert on another file or revision needs its own investigation.

## Publishing releases

Merge fixes and enhancements into `main` through their own pull requests.
Cut the release branch from the latest `main` and open the release PR against
`main`. Keep the release PR current with `main`. Update the version in
`pyproject.toml` and `uv.lock`, add notes under `docs/release/`, and apply the
`release:publish` label while the PR is open.

Review the `release-evidence-*` artifact linked from the PR check.
It records the published control, candidate wheel, and candidate installation
built from the sdist for each case. It includes package checksums, per-case
logs, dependency versions, and any open reporter fixtures. A repository peer
other than the PR author must approve the current head. Update the PR and
get a fresh approval if its contents change.

After merge, the [release workflow](.github/workflows/release.yml) checks that
the merged and approved source trees match. It builds both distributions,
verifies their metadata and bundled assets, and repeats the installed-package
gate. It creates the `vX.Y.Z` tag at the release PR's exact merge commit on
`main`. GitHub and the package index receive the same validated files.
Protect stable release tags with a repository tag ruleset that restricts
updates and deletions. Run the gate locally on Linux or macOS with Python
3.12, uv, and already built distributions.

```bash
uv export --locked --no-default-groups --no-emit-project --no-hashes > runtime-constraints.txt
python scripts/release/public/check_release_regressions.py \
  --wheel dist/*.whl --sdist dist/*.tar.gz \
  --constraints runtime-constraints.txt --output release-evidence
```

The output directory must be new. Each required case must pass on its
checksum-pinned published control and both candidate formats. The workflow
uses the same locked dependency constraints for those installations. The report
labels the historical internal copy-store check as diagnostic. The JSON
evidence and process logs remain available when a case fails or times out.
When a reporter supplies an open fixture, add a minimal offline case with a
published control that demonstrates the expected behavior.

Before enabling uploads, configure these GitHub Actions environments with
`main` as the deployment branch and release maintainers as required reviewers.

| Index | GitHub environment | Repository variable `SKILLSPECTOR_PUBLISH_INDEX` |
| --- | --- | --- |
| TestPyPI | `pypi-test` | `testpypi` |
| PyPI | `pypi-production` | `pypi` |

Register a GitHub Trusted Publisher for the `skillspector` project in the
chosen index. In each publisher registration use owner `NVIDIA`, repository
`SkillSpector`, workflow filename `release.yml`, and the corresponding
environment. Use the existing project on PyPI and a
[pending publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)
on TestPyPI if it has no project yet. Package uploads remain disabled while
the repository variable is unset. Use TestPyPI to verify the OIDC flow and
package installation before selecting production.

If an upload is interrupted, rerun the failed index job while the build
artifact is available. The job uses the index recorded by the build and
requires that index to match the repository variable. It skips files
already present with identical bytes and uploads any missing files. A
published filename with different bytes fails the upload. Ship a new
version if the distributions need correction.

To upload an existing GitHub release, set the variable to the intended index
and run **Publish GitHub Release** manually from `main`. Supply the published
release tag, the index, and the SHA-256 values of the approved wheel and source
distribution. The workflow verifies the original release PR approval and
merge on `main`, validates the download against the published checksums, and
runs the installed-package gate before uploading the existing files.

## Coding Standards

- Use `make format` to apply lint fixes and formatting in place before committing.
  Verify with `make lint` and `make format-check` before submitting.
- All new source files must include the SPDX license header (see any existing
  `.py` file for the template).
- New analyzers should include corresponding unit tests and, where applicable,
  test fixtures.

## Provider CLI Validation Expectations

A new or re-verified agent-CLI provider scans untrusted skills, so its
safety boundary must be enforcement, not documentation. Proposals that
only describe a gap without closing it will be sent back. Concretely:

- **Exact-version preflight before stdin, on every completion path.**
  Pin the verified CLI release and re-check it immediately before each
  inference call — not just in the availability probe, which direct
  `complete()` calls never touch. A synthetic future-version binary must
  be rejected before any prompt bytes move (test this).
- **No hook material, no hooks.** User/plugin lifecycle hooks usually
  have no argv off-switch. Where home isolation is usable, redirect the
  CLI's config, plugin, and hook directories to per-invocation temp
  dirs; where the CLI refuses to run isolated (probed and documented),
  refuse inference when hook-capable material such as a non-empty
  `installed-plugins/` tree is present instead. Either way, carry over
  the minimum auth material and never a whole home directory.
- **Adversarial fake-host tests proving zero side effects.** A fake
  binary asserting the exact argv posture plus a marker for any executed
  tool, hook, or weakened env var; empty marker directory or the test
  fails.
- **Synthetic-version gate tests.** A fake binary reporting an
  unverified version must fail closed, including stdin-never-delivered
  where the transport allows asserting it.
- **No silent fallbacks.** Unknown agents, unparseable versions, missing
  auth, and empty output all raise — never degrade to a weaker policy.

## Commit Sign-Off

All contributions must include a `Signed-off-by` line in the commit message,
certifying that you have the right to submit the work under the project's
open-source license. Use `git commit -s` to add this automatically:

```
feat(analyzer): add new detection rule for X

Signed-off-by: Your Name <your.email@example.com>
```

Sign off your own merge commits with `git merge --signoff`. The DCO check accepts
an automated update of a repository branch when GitHub verifies its signature
and Git reproduces the same tree by merging the protected base into that branch.
Each contributing commit still needs its own sign-off.

This sign-off certifies that you agree to the Developer Certificate of Origin
(DCO) below.

## Developer Certificate of Origin

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```
