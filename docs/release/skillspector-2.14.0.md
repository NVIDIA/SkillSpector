# SkillSpector 2.14.0

This release brings the 2.13 maintenance fixes onto the same release line as the current scanner. Earlier release notes are available alongside the [2.13.9 release notes](skillspector-2.13.9.md).

## Scanning skills

- Detect commands in closed Markdown examples and nested lists while treating table header labels as documentation. Preserve the location of a security finding when a quoted command follows an opening brace.
- Follow literal command names and arguments passed through shell wrappers. The scan reports incomplete inspection when the command depends on caller input or shell state.
- Inspect extensionless Python scripts and distinguish literal Markdown examples from commands. The scanner also handles long quoted fences, shell output, and PowerShell expressions with bounded processing.
- Report when content inside an archive could not be inspected. CLI gates that require complete inspection account for limits reached during the scan.
- Installation checks consider active critical findings. Dependency analysis distinguishes pinned packages and container images and prioritizes findings from transitive dependencies.

## Running the scanner

- The scanner container runs as an unprivileged user. Git access during transitive dependency inspection is isolated, and proxy connections require TLS verification.
- Windows path resolution applies the scan's authorization checks. The Pi integration redacts sensitive output and checks the selected report directory when publishing a report.
