# Strict offline scans of local bundles

A scan can run offline and still leave files uninspected. For a large local
directory, check the cache limits first. For a model containing scripts, also
check whether SkillSpector can extract those scripts.

## Run a local scan

Install SkillSpector and prepare [local OSV snapshots](../README.md#offline-osv-snapshots)
before going offline. Set the snapshot directory in the shell you use for scans.

**PowerShell**

```powershell
$env:SKILLSPECTOR_OSV_DB_PATH = 'C:\data\osv-db'
```

**POSIX shell**

```sh
export SKILLSPECTOR_OSV_DB_PATH=/path/to/osv-db
```

Write the report outside the input directory so the next scan won't include it.

```sh
skillspector scan ./local-skill --no-llm --fail-on-incomplete --format json --output ./local-skill-report.json
```

`--no-llm` disables model calls. The snapshot setting prevents SC4 from calling
OSV.dev even if a required archive is missing, in which case the dependency
check remains incomplete. Leave `--transitive` and `--inspect-dependencies` off.
For enforced offline execution, block network access in the host or container.

Keep the exit code with the JSON report. `--fail-on-incomplete` makes incomplete
coverage fail the command. Findings and execution errors can also cause a
nonzero exit.

## Can I scan a single 1 GiB directory in full?

There is no streaming or resume mode that preserves all cross-file references
across a bundle this large. The [cache limits](ANALYSIS_RESOURCE_BOUNDS.md#bundle-discovery-and-materialization)
apply even to files already on disk. SkillSpector can cache up to 16 MiB per
filesystem artifact and 64 MiB in total across ordinary files and expanded
members. Binary assets count toward that total. Process memory can exceed it.

When the report lists `total_bytes_limit`, keep the incomplete result and use
the paths in `analysis_completeness.ledger_exceptions` to identify content for
separate review. A longer timeout won't make the remaining bytes available.
For a collection of independent skills, `--recursive` scans discovered skills
individually. They still share a workflow byte budget. Splitting one skill
into smaller scans loses cross-file context, so those reports cannot establish
complete coverage of the original bundle.

## Can I verify embedded Roblox scripts?

SkillSpector has no Roblox model decoder or report field that confirms script
extraction from either format.

| Input | What the scanner can see | What remains unverified |
|---|---|---|
| Binary `.rbxm` | Generic checks on the retained bytes. The file may be opaque or trigger AE3 for embedded NUL bytes in apparent text. | Roblox chunks, compressed data and embedded scripts. |
| UTF-8 XML `.rbxmx` | Generic text checks can match readable source in the XML. | Roblox object properties and individual Lua or Luau scripts inside `Source`. |

Even a `complete` result covers only the implemented checks. If the review
requires every script, obtain a trusted, non-executing source export, keep the
mapping to model and object paths, and check the exported scripts with
language-aware tools. Record any gaps in the export alongside the original scan.

## Reproduce the coverage boundaries

Save this as `make_offline_examples.py` and run `python make_offline_examples.py`
in a fresh directory. The largest bundle contains five 13 MiB assets. Each fits
under the per-file limit, but together they exceed 64 MiB. The binary files are
opaque placeholders. These samples require no packages and do not test the OSV
snapshot or a real Roblox model.

```python
from pathlib import Path

root = Path("offline-examples")
root.mkdir(exist_ok=False)
xml = '''<roblox version="4">
  <Item class="Script" referent="RBX0"><Properties>
    <ProtectedString name="Source"><![CDATA[print("coverage marker")]]></ProtectedString>
  </Properties></Item>
</roblox>
'''
for name in ("text", "opaque", "budget"):
    bundle = root / name
    (bundle / "scripts").mkdir(parents=True)
    (bundle / "assets").mkdir()
    (bundle / "scripts" / "helper.py").write_text(
        'print("coverage marker")\n', encoding="utf-8"
    )
    (bundle / "assets" / "model.rbxmx").write_text(xml, encoding="utf-8")
    links = ["[helper](scripts/helper.py)", "[XML model](assets/model.rbxmx)"]
    if name == "opaque":
        (bundle / "assets" / "model.rbxm").write_bytes(b"\x00\xff" * 64)
        links.append("[binary model placeholder](assets/model.rbxm)")
    if name == "budget":
        block = b"\x00\xff" * (32 * 1024)
        for index in range(5):
            asset = f"asset-{index}.bin"
            with (bundle / "assets" / asset).open("wb") as stream:
                for _ in range(208):  # 13 MiB per asset, below the 16 MiB file cap
                    stream.write(block)
            links.append(f"[asset {index}](assets/{asset})")
    (bundle / "SKILL.md").write_text(
        "---\nname: offline-coverage-example\ndescription: Demonstrate scan coverage.\n"
        "---\n# Coverage example\n\nInspect the bundled files:\n\n"
        + "\n".join(links) + "\n",
        encoding="utf-8",
    )
```

With the offline settings above, run each command separately and record its exit
code (`$LASTEXITCODE` in PowerShell or `$?` in a POSIX shell).

```sh
skillspector scan ./offline-examples/text --no-llm --fail-on-incomplete --format json --output ./text-report.json
skillspector scan ./offline-examples/opaque --no-llm --fail-on-incomplete --format json --output ./opaque-report.json
skillspector scan ./offline-examples/budget --no-llm --fail-on-incomplete --format json --output ./budget-report.json
```

All three commands can report `execution_successful: true`. Compare the
`analysis_completeness.status` and `is_complete` values in each report.

| Bundle | Exit code | Coverage | Evidence in the report |
|---|---|---|---|
| `text` | 0 | `complete`, `true` | `components` lists `assets/model.rbxmx` once with type `other`. There is no separate component for the script. |
| `opaque` | 1 | `partial`, `false` | `ledger_exceptions` lists `opaque_content` for `assets/model.rbxm`. |
| `budget` | 1 | `partial`, `false` | Look for `reason_code: total_bytes_limit` with `phase: cache` and `limit_bytes: 67108864`. Other reasons can appear too. |

Under `analysis_completeness`, compare `fully_inspected_files`,
`partially_inspected_files` and `entirely_uninspected_files` with your inventory.
Read both `status` and `disposition` in `references`. In the budget example a
link to `scripts/helper.py` can be `resolved` while its inspection is `partial`.
Check `scope_exclusions`, `analyzer_statuses` and `limitations` for other gaps.

For [supported archives](NESTED_ARTIFACT_INSPECTION.md#json-component-locations),
look for the virtual paths and container details of extracted members. If you
expect embedded content and only see the outer file, verify format support
before drawing conclusions from an empty `issues` list.
