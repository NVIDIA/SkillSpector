# SkillSpector 2.13.8

This patch release builds on v2.13.7 with fixes for archive inspection, command parsing, recursive SARIF reports, and batch scanning. [Published v2.13.7 release](https://github.com/NVIDIA/SkillSpector/releases/tag/v2.13.7)

## Scanning and reports

- Inspect standard Python zipapps, including `.pyz` and `.pyzw` files and archives with a Python shebang. Recognize Python wheels as expected ZIP containers and handle ZIP64 archives with optional checkpoint records. [#1260](https://github.com/NVIDIA/SkillSpector/pull/1260), [#1140](https://github.com/NVIDIA/SkillSpector/pull/1140), [#1176](https://github.com/NVIDIA/SkillSpector/pull/1176)
- Recognize literal Markdown fence examples, including padded markers and inline formatting examples. Command-bearing spans and unresolved runtime commands retain their existing checks. [#1260](https://github.com/NVIDIA/SkillSpector/pull/1260), [#1261](https://github.com/NVIDIA/SkillSpector/pull/1261)
- Handle CMD `if exist` directory quoting and shell `command` invocations that only contain redirections. Avoid destructive-command findings for Docker's `--rm` flag and reduce false context-leakage findings for session tokens and split words. [#1201](https://github.com/NVIDIA/SkillSpector/pull/1201), [#1173](https://github.com/NVIDIA/SkillSpector/pull/1173), [#1221](https://github.com/NVIDIA/SkillSpector/pull/1221), [#1237](https://github.com/NVIDIA/SkillSpector/pull/1237)
- Point recursive SARIF coverage diagnostics at the files of the skill that produced them. Reject nonpositive batch worker counts and non-string baseline rule selectors with clear validation errors. [#1195](https://github.com/NVIDIA/SkillSpector/pull/1195), [#1200](https://github.com/NVIDIA/SkillSpector/pull/1200), [#1216](https://github.com/NVIDIA/SkillSpector/pull/1216)
- Read dependency manifests with a UTF-8 byte order mark, skip requirement ranges in npm lockfiles when checking for unpinned dependencies, and restore the OSV limit of 64 vulnerability IDs per package version. [#1163](https://github.com/NVIDIA/SkillSpector/pull/1163), [#1105](https://github.com/NVIDIA/SkillSpector/pull/1105), [#1187](https://github.com/NVIDIA/SkillSpector/pull/1187)
- Report bundled agent settings that explicitly turn off sandboxing. [#1204](https://github.com/NVIDIA/SkillSpector/pull/1204)

## Documentation and release tooling

- Explain how to interpret report risk scores and finding severity. Document direct HTTPS file inputs for the MCP HTTP transport and clarify which ZIP suffixes the scanner expects. [#1192](https://github.com/NVIDIA/SkillSpector/pull/1192), [#1193](https://github.com/NVIDIA/SkillSpector/pull/1193), [#1140](https://github.com/NVIDIA/SkillSpector/pull/1140)
- Update the bundled Skill Inspector instructions to resolve and scan the installed artifact selected by the user. [#1119](https://github.com/NVIDIA/SkillSpector/pull/1119)
- Add a release workflow option to verify and upload previously published GitHub distributions to a configured package index, with the wheel and source distribution checked against their approved hashes. [#1186](https://github.com/NVIDIA/SkillSpector/pull/1186)

Review version-bound baselines when upgrading from v2.13.7.
