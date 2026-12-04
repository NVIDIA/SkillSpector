# SkillSpector 2.13.9

This patch release restores scanner behavior that shipped on the 2.13 maintenance line.
[Published 2.13.8 release](https://github.com/NVIDIA/SkillSpector/releases/tag/v2.13.8)

## Scanner and report fixes

- Protect AISOP input files from scan and baseline output paths that alias them.
- Continue scanning after malformed links, distinguish documented configuration fields
  from file references, and report MCP findings at the effective JSON location.
- Mark inspection partial when a transformed Python command remains unresolved.
- Admit supported large Excel worksheets for inspection and classify validated printer
  settings correctly while retaining instruction checks for their private data.
- Restore bounded processing for Markdown fence markers, long text projections,
  TypeScript declaration matching, and malformed agent-memory destinations.
  Preserve destination modes in modeled shell copies and recognize supported
  escaped `printf` format tokens.

## Dependencies and providers

- Record each skipped dependency manifest when a scan limit is reached. Keep the
  restored limit of 64 advisories per package version. This release also includes
  support for scanning with a local OSV snapshot. [#1187](https://github.com/NVIDIA/SkillSpector/pull/1187) · [#1111](https://github.com/NVIDIA/SkillSpector/pull/1111)
- Fit tool-poisoning requests to the model's input budget and prevent a deadlock
  during model metadata cleanup.
- Restore the native OpenAI and Anthropic defaults shipped in 2.13.6. Users can
  select a different model with `SKILLSPECTOR_MODEL`. GPT-6.1 Sol requires the
  temperature setting to be unset. Native Claude 5.5 requires an explicit
  temperature to be `1.0`.

## Release verification

- Run retained regressions on clean installations of the candidate wheel and source
  distribution. Compare each result with a checksum-verified published release that
  passed the same check.
- Require peer approval on the final release PR targeting `main`. Create the release
  tag at the approved merge commit and publish the exact distributions that passed.
