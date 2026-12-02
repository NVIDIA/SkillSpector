# SkillSpector 2.13.9

This patch release restores scanner behavior that shipped on the 2.13 maintenance line.
[Published 2.13.8 release](https://github.com/NVIDIA/SkillSpector/releases/tag/v2.13.8)

## Release verification

- Run retained regressions on clean installations of the candidate wheel and source
  distribution. Compare each result with a checksum-verified published release that
  passed the same check.
- Require peer approval on the final release PR targeting `main`. Create the release
  tag at the approved merge commit and publish the exact distributions that passed.
