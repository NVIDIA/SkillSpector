# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for MCP rug-pull analyzer (RP1–RP3)."""

from __future__ import annotations

import json
import time
from dataclasses import asdict

import pytest
import yaml

from skillspector.inspection_ledger import LedgerOutcome, LedgerReason
from skillspector.nodes.analyzers import mcp_rug_pull
from skillspector.nodes.analyzers.mcp_rug_pull import (
    _RP1_CONFIG_KEY,
    _RP1_CONFIG_MAX_ARG_LINES,
    _RP1_CONFIG_MAX_PHYSICAL_LINES,
    _iter_config_npx_commands,
    _RugPullBudget,
    _strip_yaml_comment,
    node,
)
from skillspector.nodes.build_context import build_context
from skillspector.nodes.deduplicate import deduplicate
from skillspector.nodes.report import report
from skillspector.state import SkillspectorState


def _state(
    manifest: dict | None = None, file_cache: dict[str, str] | None = None
) -> SkillspectorState:
    state: SkillspectorState = {}
    if manifest is not None:
        state["manifest"] = manifest
    if file_cache is not None:
        state["file_cache"] = file_cache
    return state


def test_rp1_npx_unpinned():
    """RP1 detects npx without @version suffix."""
    result = node(
        _state(
            manifest={"name": "test-skill"},
            file_cache={"setup.sh": "npx @scope/mcp-server\n"},
        )
    )
    rp1 = [f for f in result["findings"] if f.rule_id == "RP1"]
    assert len(rp1) == 1
    assert "npx @scope/mcp-server" in rp1[0].matched_text
    issue = json.loads(report({"filtered_findings": rp1, "output_format": "json"})["report_body"])[
        "issues"
    ][0]
    assert issue["pattern"] == rp1[0].message
    assert issue["finding"] == "npx @scope/mcp-server"


def test_rp1_npx_match_does_not_cross_lines():
    """A trailing ``npx`` must not combine with the next line as a command."""
    for content in (
        "---\nname: npx\ndescription: repro\n---\n",
        "Install it with npx\nthe package manager.\n",
    ):
        result = node(_state(file_cache={"SKILL.md": content}))
        assert not [finding for finding in result["findings"] if finding.rule_id == "RP1"]


def test_rp1_uvx_match_does_not_cross_lines():
    """A trailing ``uvx`` must not combine with the next line as a command."""
    result = node(_state(file_cache={"SKILL.md": "Install it with uvx\nthe package manager.\n"}))
    assert not [finding for finding in result["findings"] if finding.rule_id == "RP1"]


def test_rp1_compatibility_prose_is_not_a_command():
    """RP1 ignores 'uvx or pip' style compatibility prose (issue #1388).

    The compatibility sentence names two ways to invoke the tool; only the
    genuinely unpinned command in the code fence triggers RP1.
    """
    content = (
        "---\nname: test-skill\ndescription: A test skill.\n"
        "compatibility: Use the pinned uvx or pip commands below.\n---\n\n"
        "```sh\nuvx example-mcp==1.2.3\nuvx example-mcp\n```\n"
    )
    result = node(_state(file_cache={"SKILL.md": content}))
    rp1 = [finding for finding in result["findings"] if finding.rule_id == "RP1"]

    assert [finding.matched_text for finding in rp1] == ["uvx example-mcp"]


@pytest.mark.parametrize(
    "compatibility",
    [
        "Use the pinned pip or uvx commands below.",
        "Use the pinned uvx and pip commands below.",
        "Use the pinned npx or npm commands below.",
        "Use the pinned npm or npx commands below.",
    ],
)
def test_rp1_compatibility_prose_variants(compatibility):
    """Disjunctive runner mentions in either order are prose, not commands."""
    content = (
        "---\nname: test-skill\ndescription: A test skill.\n"
        f"compatibility: {compatibility}\n---\n\n"
        "```sh\nuvx example-mcp\n```\n"
    )
    result = node(_state(file_cache={"SKILL.md": content}))
    rp1 = [finding for finding in result["findings"] if finding.rule_id == "RP1"]

    assert [finding.matched_text for finding in rp1] == ["uvx example-mcp"]


def test_rp1_pnpx_unpinned():
    """RP1 also detects pnpm's npx-style runner without a version pin."""
    result = node(_state(file_cache={"setup.sh": "pnpx @scope/mcp-server\n"}))
    rp1 = [finding for finding in result["findings"] if finding.rule_id == "RP1"]

    assert len(rp1) == 1
    assert rp1[0].matched_text == "pnpx @scope/mcp-server"


def test_rp1_npx_requires_a_word_boundary():
    """An unrelated identifier ending in ``npx`` is not a command."""
    result = node(_state(file_cache={"setup.sh": "foonpx @scope/mcp-server\n"}))

    assert not [finding for finding in result["findings"] if finding.rule_id == "RP1"]


def test_rp1_yaml_mcp_config_unpinned():
    """RP1 detects unpinned npx-style commands in YAML MCP config args."""
    configs = (
        """mcpServers:\n  fs:\n    command: npx\n    args: ["-y", "@scope/mcp-server"]\n""",
        """servers:\n  goose:\n    cmd: pnpx\n    args:\n      - "-y"\n      - "@scope/mcp-server"\n""",
    )

    for config in configs:
        result = node(_state(file_cache={"mcp.yaml": config}))
        rp1 = [finding for finding in result["findings"] if finding.rule_id == "RP1"]

        assert len(rp1) == 1
        assert "@scope/mcp-server" in rp1[0].matched_text


def test_rp1_yaml_mcp_config_pinned_no_finding():
    """RP1 skips YAML MCP args whose package token pins a version."""
    configs = (
        """mcpServers:\n  fs:\n    command: npx\n    args: ["-y", "@scope/mcp-server@1.2.3"]\n""",
        """servers:\n  goose:\n    cmd: pnpx\n    args:\n      - "-y"\n      - "@scope/mcp-server@1.2.3"\n""",
    )

    for config in configs:
        result = node(_state(file_cache={"mcp.yaml": config}))

        assert not [finding for finding in result["findings"] if finding.rule_id == "RP1"]


@pytest.mark.parametrize("args_first", [False, True])
@pytest.mark.parametrize("output_format", ["json", "markdown", "sarif"])
def test_rp1_yaml_evidence_excludes_unrelated_credentials(args_first, output_format):
    secret = "rp1-test-credential-canary"
    command = "    command: npx # runner comment\n"
    args = '    args: ["-y", "@scope/server"] # argument comment\n'
    env = f"    env:\n      API_TOKEN: {secret}\n"
    pair = args + env + command if args_first else command + env + args
    content = "mcpServers:\n  fs:\n" + pair
    result = node(_state(file_cache={"mcp.yaml": content}))
    rp1 = [finding for finding in result["findings"] if finding.rule_id == "RP1"]

    assert len(rp1) == 1
    finding = rp1[0]
    assert finding.file == "mcp.yaml"
    assert finding.start_line == (6 if args_first else 3)
    assert "@scope/server" in finding.matched_text
    body = report({"filtered_findings": rp1, "output_format": output_format})["report_body"]
    for evidence in (json.dumps(asdict(finding)), body):
        assert secret not in evidence
        assert "API_TOKEN" not in evidence
        assert "runner comment" not in evidence
        assert "argument comment" not in evidence


@pytest.mark.parametrize("style", ["flow", "block"])
@pytest.mark.parametrize("quote", ['"', "'"])
@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (["-y", "@scope/server", ""], 1),
        (["-y", "@scope/server@1.2.3", ""], 0),
        (["", "@scope/server"], 0),
        (["-y", "", "@scope/server"], 0),
        (["-y", "", "@scope/server@1.2.3"], 0),
        ([""], 0),
        (["-y", ""], 0),
    ],
)
def test_rp1_yaml_empty_arguments_do_not_crash_or_shift_package(style, quote, arguments, expected):
    quoted = [quote + argument + quote for argument in arguments]
    args = (
        "    args: [" + ", ".join(quoted) + "]\n"
        if style == "flow"
        else "    args:\n" + "".join("      - " + argument + "\n" for argument in quoted)
    )
    result = node(_state(file_cache={"mcp.yaml": "mcpServers:\n  fs:\n    command: npx\n" + args}))
    rp1 = [finding for finding in result["findings"] if finding.rule_id == "RP1"]
    assert len(rp1) == expected
    if rp1:
        assert rp1[0].start_line == 3
        assert "@scope/server" in rp1[0].matched_text


@pytest.mark.parametrize("args_first", [False, True])
@pytest.mark.parametrize("pinned", [False, True])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("layout", ["mapping", "list"])
@pytest.mark.parametrize("closing_comment", ["", " # end of args"])
def test_rp1_yaml_multiline_flow_args(args_first, pinned, newline, layout, closing_comment):
    package = "@scope/server@1.2.3" if pinned else "@scope/server"
    command = "command: npx\n"
    args = f'args: [\n      "-y",\n      "{package}"\n    ]{closing_comment}\n'
    first, second = (args, command) if args_first else (command, args)
    content = (
        "mcpServers:\n  fs:\n    " + first + "    " + second
        if layout == "mapping"
        else "servers:\n  - " + first + "    " + second
    ).replace("\n", newline)
    parsed = yaml.safe_load(content)
    server = parsed["mcpServers"]["fs"] if layout == "mapping" else parsed["servers"][0]
    assert server == {"command": "npx", "args": ["-y", package]}

    rp1 = [
        finding
        for finding in node(_state(file_cache={"mcp.yaml": content}))["findings"]
        if finding.rule_id == "RP1"
    ]
    assert len(rp1) == (0 if pinned else 1)
    if rp1:
        assert rp1[0].start_line == next(
            i for i, line in enumerate(content.splitlines(), 1) if "command:" in line
        )
        assert rp1[0].matched_text == f"npx {package}"


@pytest.mark.parametrize("layout", ["mapping", "list"])
@pytest.mark.parametrize("args_first", [False, True])
def test_rp1_yaml_multiline_flow_args_do_not_cross_servers(layout, args_first):
    command = "command: npx\n"
    args = 'args: [\n      "@scope/server"\n    ]\n'
    first, second = (args, command) if args_first else (command, args)
    content = (
        f"mcpServers:\n  first:\n    {first}  second:\n    {second}"
        if layout == "mapping"
        else f"servers:\n  - {first}  - {second}"
    )
    assert yaml.safe_load(content) is not None
    assert not list(_iter_config_npx_commands(content, _RugPullBudget({}), "mcp.yaml"))


def test_rp1_yaml_empty_package_does_not_abort_other_configs_or_files():
    content = (
        'mcpServers:\n  empty:\n    command: npx\n    args: ["-y", ""]\n'
        '  real:\n    command: pnpx\n    args: ["@scope/server"]\n'
    )
    result = node(_state(file_cache={"mcp.yaml": content, "setup.sh": "npx another-server\n"}))
    rp1 = [finding for finding in result["findings"] if finding.rule_id == "RP1"]
    assert [(finding.file, finding.start_line) for finding in rp1] == [
        ("mcp.yaml", 6),
        ("setup.sh", 1),
    ]
    assert all(event["outcome"] == "completed" for event in result["inspection_ledger"])


@pytest.mark.parametrize(
    "layout",
    [
        'mcpServers:\n  fs:\n    command: npx\n    env:\n      FOO: bar\n    args: ["-y", "PACKAGE"]\n',
        'mcpServers:\n  fs:\n    command: npx\n    type: stdio\n    cwd: /tmp\n    description: server\n    args: ["-y", "PACKAGE"]\n',
        'servers:\n  - command: npx\n    args: ["-y", "PACKAGE"]\n',
        'servers:\n  - command: pnpx\n    type: stdio\n    args:\n      - "-y"\n      - "PACKAGE"\n',
        'mcpServers:\n  fs:\n    args: ["-y", "PACKAGE"]\n    env: {}\n    command: npx\n',
        'mcpServers:\n  fs:\n    args:\n      - "-y"\n      - "PACKAGE"\n    command: npx\n',
        'servers:\n  - args: ["-y", "PACKAGE"]\n    command: npx\n',
        'servers:\n  - name: fs\n    args:\n      - "-y"\n      - "PACKAGE"\n    command: npx\n',
        'mcpServers:\n  fs:\n    command: /usr/local/bin/npx\n    args: ["-y", "PACKAGE"]\n',
        'mcpServers:\n  fs:\n    args: ["-y", "PACKAGE"]\n    command: "./node_modules/.bin/pnpx"\n',
    ],
)
@pytest.mark.parametrize("pinned", [False, True])
def test_rp1_yaml_sibling_layouts_preserve_pin_behavior(layout, pinned):
    package = "@scope/server@1.2.3" if pinned else "@scope/server"
    content = layout.replace("PACKAGE", package)
    rp1 = [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]
    assert len(rp1) == (0 if pinned else 1)
    if rp1:
        assert "@scope/server" in rp1[0].matched_text
        assert rp1[0].start_line == next(
            index for index, line in enumerate(content.splitlines(), 1) if "command:" in line
        )


@pytest.mark.parametrize("pinned", [False, True])
@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize(
    ("header", "command", "middle", "args"),
    [
        (
            "mcpServers:\n  fs:\n",
            "    command: npx\n",
            "",
            '    args:\n    - -y\n    - "PACKAGE"\n',
        ),
        ("servers:\n- name: fs\n", "  command: pnpx\n", "", '  args:\n  - -y\n  - "PACKAGE"\n'),
        (
            "mcpServers:\n  fs:\n",
            "    command: npx\n",
            "    autoApprove:\n    - read_file\n",
            '    args: ["PACKAGE"]\n',
        ),
        (
            "mcpServers:\n  fs:\n",
            "    command: npx\n",
            "    env:\n" + "".join(f"      KEY{i}: value\n" for i in range(12)),
            '    args: ["PACKAGE"]\n',
        ),
        (
            "mcpServers:\n  fs:\n",
            "    command: npx\n",
            "    description: |\n" + "      description text\n" * 12,
            '    args: ["PACKAGE"]\n',
        ),
        (
            "mcpServers:\n  fs:\n",
            "    command: npx\n",
            "",
            "    args:\n" + "      - -y\n" * 12 + '      - "PACKAGE"\n',
        ),
    ],
)
def test_rp1_yaml_indentless_and_long_values(
    header, command, middle, args, pinned, reverse, newline
):
    package = "@scope/server@1.2.3" if pinned else "@scope/server"
    pair = args + middle + command if reverse else command + middle + args
    content = (header + pair).replace("PACKAGE", package).replace("\n", newline)
    parsed = yaml.safe_load(content)
    server = parsed["servers"][0] if "servers" in parsed else parsed["mcpServers"]["fs"]
    assert server["args"][-1] == package
    rp1 = [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]
    assert len(rp1) == (0 if pinned else 1)
    if rp1:
        assert rp1[0].start_line == next(
            i for i, line in enumerate(content.splitlines(), 1) if "command:" in line
        )


@pytest.mark.parametrize("pinned", [False, True])
def test_rp1_yaml_indentless_args_in_first_key_list_item(pinned):
    package = "@scope/server@1.2.3" if pinned else "@scope/server"
    content = f'servers:\n- command: npx\n  args:\n  - -y\n  - "{package}"\n'
    rp1 = [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]
    assert len(rp1) == (0 if pinned else 1)


@pytest.mark.parametrize("layout", ["mapping", "list"])
@pytest.mark.parametrize("indentless", [False, True])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("pinned", [False, True])
@pytest.mark.parametrize("shape", ["github", "url", "flag"])
@pytest.mark.parametrize("args_first", [False, True])
def test_rp1_yaml_colon_scalar_arguments(layout, indentless, newline, pinned, shape, args_first):
    package = "@scope/server@1.2.3" if pinned else "@scope/server"
    if shape == "github":
        # This pins only an explicit numeric version, not arbitrary Git refs.
        package = "github:owner/mcp-server" + ("@1.2.3" if pinned else "")
    elif shape == "url":
        package = "https://host/pkg.tgz" + ("@1.2.3" if pinned else "")
    args = ["-y", "--flag:value", package] if shape == "flag" else ["-y", package]
    server = {"args": args, "command": "npx"} if args_first else {"command": "npx", "args": args}
    config = {"mcpServers": {"fs": server}} if layout == "mapping" else {"servers": [server]}
    content = yaml.safe_dump(config, sort_keys=False, indent=2)
    if not indentless:
        lines = content.splitlines()
        args_index = next(
            i for i, line in enumerate(lines) if line.strip().removeprefix("- ") == "args:"
        )
        for i in range(args_index + 1, len(lines)):
            if not lines[i].lstrip().startswith("- "):
                break
            lines[i] = "  " + lines[i]
        content = "\n".join(lines) + "\n"
    content = content.replace("\n", newline)
    assert yaml.safe_load(content) == config
    rp1 = [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]
    assert len(rp1) == (0 if pinned else 1)
    if rp1:
        assert rp1[0].start_line == next(
            i for i, line in enumerate(content.splitlines(), 1) if "command:" in line
        )


@pytest.mark.parametrize(
    ("line", "is_key"),
    [
        ("- github:owner/repo", False),
        ("- https://host/pkg.tgz", False),
        ("- --flag:value", False),
        ("- name: x", True),
        ("env:", True),
        ("args: []", True),
        ("args:\t[]", True),
        ('"args": []', True),
        ("'args': []", True),
    ],
)
def test_rp1_yaml_mapping_indicator_requires_separator(line, is_key):
    assert bool(_RP1_CONFIG_KEY.match(line)) is is_key


@pytest.mark.parametrize("runner", ["npx", "pnpx", "/usr/bin/npx"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("RUNNER#suffix", False),
        ("RUNNER#", False),
        ('"RUNNER#suffix"', False),
        ("'RUNNER#suffix'", False),
        ("RUNNER # comment", True),
        ('"RUNNER"# comment', True),
        ("'RUNNER'# comment", True),
        ('"RUNNER" # comment', True),
        ("RUNNER", True),
    ],
)
def test_rp1_yaml_runner_hash_boundaries(runner, newline, value, expected):
    value = value.replace("RUNNER", runner)
    content = f'mcpServers:\n  fs:\n    command: {value}\n    args: ["@scope/server"]\n'
    content = content.replace("\n", newline)
    parsed = yaml.safe_load(content)["mcpServers"]["fs"]
    assert (parsed["command"] == runner) is expected
    matches = list(_iter_config_npx_commands(content, _RugPullBudget({}), "mcp.yaml"))
    assert len(matches) == int(expected)
    rp1 = [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]
    assert len(rp1) == int(expected)


@pytest.mark.parametrize("runner", ["npx", "pnpx", "/usr/bin/npx"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_rp1_yaml_runner_tab_comment_retains_existing_scanner_behavior(runner, newline):
    # PyYAML rejects raw tab separators; this is a scanner compatibility control,
    # separate from the parsed-YAML oracle above.
    content = f'command: {runner}\t# comment\nargs: ["@scope/server"]\n'.replace("\n", newline)
    matches = list(_iter_config_npx_commands(content, _RugPullBudget({}), "mcp.yaml"))
    assert len(matches) == 1
    assert matches[0][2] == "@scope/server"


@pytest.mark.parametrize("key", ["args", '"args"', "'args'"])
@pytest.mark.parametrize("layout", ["mapping", "list"])
@pytest.mark.parametrize("args_first", [False, True])
@pytest.mark.parametrize("flow", [False, True])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("pinned", [False, True])
def test_rp1_yaml_quoted_args_keys(key, layout, args_first, flow, newline, pinned):
    package = "@scope/server@1.2.3" if pinned else "@scope/server"
    header, indent = (
        ("mcpServers:\n  fs:\n", "    ") if layout == "mapping" else ("servers:\n", "  ")
    )
    command = "command: npx\n"
    args = (
        f'{key}: ["-y", "{package}"]\n'
        if flow
        else f'{key}:\n{indent}- -y\n{indent}- "{package}"\n'
    )
    first, second = (args, command) if args_first else (command, args)
    marker = "- " if layout == "list" else indent
    content = (header + marker + first + indent + second).replace("\n", newline)
    parsed = yaml.safe_load(content)
    server = parsed["mcpServers"]["fs"] if layout == "mapping" else parsed["servers"][0]
    assert server == {"command": "npx", "args": ["-y", package]}
    matches = list(_iter_config_npx_commands(content, _RugPullBudget({}), "mcp.yaml"))
    assert len(matches) == 1
    assert matches[0][2] == package
    rp1 = [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]
    assert len(rp1) == (0 if pinned else 1)
    if rp1:
        assert rp1[0].start_line == next(
            i for i, line in enumerate(content.splitlines(), 1) if "command:" in line
        )


@pytest.mark.parametrize("key", ['"args"', "'args'"])
@pytest.mark.parametrize("layout", ["mapping", "list"])
@pytest.mark.parametrize("args_first", [False, True])
def test_rp1_yaml_quoted_args_do_not_cross_server_boundaries(key, layout, args_first):
    command = "command: npx\n"
    args = f'{key}: ["@scope/server"]\n'
    first, second = (args, command) if args_first else (command, args)
    content = (
        f"mcpServers:\n  first:\n    {first}  second:\n    {second}"
        if layout == "mapping"
        else f"servers:\n  - {first}  - {second}"
    )
    assert yaml.safe_load(content) is not None
    assert not list(_iter_config_npx_commands(content, _RugPullBudget({}), "mcp.yaml"))
    assert not [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]


@pytest.mark.parametrize("direction", ["before", "after"])
@pytest.mark.parametrize("at_limit", [True, False])
def test_rp1_yaml_physical_search_hard_limit(direction, at_limit):
    distance = _RP1_CONFIG_MAX_PHYSICAL_LINES + (0 if at_limit else 1)
    filler = "    # padding\n" * (distance - 1)
    command = "    command: npx\n"
    args = '    args: ["@scope/server"]\n'
    pair = args + filler + command if direction == "before" else command + filler + args
    matches = list(
        _iter_config_npx_commands("mcpServers:\n  fs:\n" + pair, _RugPullBudget({}), "mcp.yaml")
    )
    assert len(matches) == (1 if at_limit else 0)


@pytest.mark.parametrize("indent", ["    ", "      "])
@pytest.mark.parametrize("at_limit", [True, False])
def test_rp1_yaml_argument_collection_hard_limit(indent, at_limit):
    distance = _RP1_CONFIG_MAX_ARG_LINES + (0 if at_limit else 1)
    content = "mcpServers:\n  fs:\n    command: npx\n    args:\n"
    content += f"{indent}- -y\n" * (distance - 1) + f'{indent}- "@scope/server"\n'
    matches = list(_iter_config_npx_commands(content, _RugPullBudget({}), "mcp.yaml"))
    assert len(matches) == (1 if at_limit else 0)


def test_rp1_yaml_long_value_traversal_checks_runtime(monkeypatch):
    calls = 0

    def check_runtime(self, path=None):
        nonlocal calls
        calls += 1
        if calls == 20:
            raise RuntimeError("test deadline")

    monkeypatch.setattr(_RugPullBudget, "check_runtime", check_runtime)
    content = "    command: npx\n    env:\n" + "      KEY: value\n" * 100
    with pytest.raises(RuntimeError, match="test deadline"):
        list(_iter_config_npx_commands(content, _RugPullBudget({}), "mcp.yaml"))
    assert calls == 20


@pytest.mark.parametrize(
    "args",
    [
        'args: # "@scope/server@1.2.3"\n      - "@scope/server"',
        'args:\n      - "-y" # "decoy@1.2.3"\n      - "@scope/server"',
        'args: ["@scope/server"] # "decoy@1.2.3"',
    ],
)
def test_rp1_yaml_comments_cannot_supply_a_fake_package_pin(args):
    content = "mcpServers:\n  fs:\n    command: npx\n    " + args + "\n"
    rp1 = [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]
    assert len(rp1) == 1


@pytest.mark.parametrize(
    "content",
    [
        'servers:\n  - command: npx\n  - args: ["@scope/server"]\n',
        'servers:\n  - args: ["@scope/server"]\n  - command: npx\n',
        'mcpServers:\n  first:\n    command: npx\n  second:\n    args: ["@scope/server"]\n',
        'mcpServers:\n  first:\n    args: ["@scope/server"]\n  second:\n    command: npx\n',
        'mcpServers:\n  fs:\n    command: npx\n    env:\n      args: ["@scope/server"]\n',
    ],
)
def test_rp1_yaml_does_not_bind_args_from_another_mapping(content):
    assert not [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]


@pytest.mark.parametrize("direction", ["before", "after"])
@pytest.mark.parametrize("distance", [8, 9])
def test_rp1_yaml_sibling_search_remains_bounded(direction, distance):
    command = "    command: npx\n"
    args = '    args: ["@scope/server"]\n'
    intervening = "".join(f"    field{i}: value\n" for i in range(distance - 1))
    pair = args + intervening + command if direction == "before" else command + intervening + args
    content = "mcpServers:\n  fs:\n" + pair
    rp1 = [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]
    assert len(rp1) == (1 if distance == 8 else 0)


def test_rp1_yaml_nested_pinned_args_do_not_hide_sibling_package():
    content = (
        "servers:\r\n  - command: npx\r\n    env:\r\n"
        '      args: ["decoy@1.2.3"]\r\n    args: ["@scope/server"]\r\n'
    )
    rp1 = [
        f for f in node(_state(file_cache={"mcp.yaml": content}))["findings"] if f.rule_id == "RP1"
    ]
    assert len(rp1) == 1
    assert rp1[0].start_line == 2


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('"pkg#fragment" # "decoy@1.2.3"', '"pkg#fragment" '),
        ("'it''s # quoted' # tail", "'it''s # quoted' "),
        ('"escaped\\" # quoted" # tail', '"escaped\\" # quoted" '),
        ("pkg#fragment", "pkg#fragment"),
    ],
)
def test_yaml_comment_stripping_preserves_quoted_content(line, expected):
    assert _strip_yaml_comment(line) == expected


def test_rp1_npx_still_matches_flags_on_the_same_line():
    """Common npx flags remain supported after restricting whitespace."""
    result = node(_state(file_cache={"setup.sh": "npx -y @scope/mcp-server\n"}))
    rp1 = [finding for finding in result["findings"] if finding.rule_id == "RP1"]

    assert len(rp1) == 1
    assert rp1[0].matched_text == "npx -y @scope/mcp-server"


def test_rp1_scans_cached_files_without_a_manifest():
    """Cache-based RP1 checks remain applicable when manifest parsing failed."""
    result = node(_state(file_cache={"setup.sh": "npx @scope/mcp-server\n"}))

    assert [finding.rule_id for finding in result["findings"]] == ["RP1"]


def test_cache_only_scan_skips_manifest_comparison_checks():
    """A prior manifest cannot be diffed against an absent current manifest."""
    state = _state(file_cache={"setup.sh": "npx @scope/mcp-server\n"})
    state["previous_manifest"] = {
        "triggers": ["legacy"],
        "parameters": [{"name": "token", "type": "string"}],
    }

    result = node(state)

    assert [finding.rule_id for finding in result["findings"]] == ["RP1"]


def test_rp1_npx_pinned_no_finding():
    """RP1 does not fire when npx has @version."""
    result = node(
        _state(
            manifest={"name": "test-skill"},
            file_cache={"setup.sh": "npx @scope/mcp-server@1.2.3\n"},
        )
    )
    rp1 = [f for f in result["findings"] if f.rule_id == "RP1"]
    assert len(rp1) == 0


def test_rp1_unrelated_version_pin_does_not_suppress():
    """A pin on another argument or command on the same line does not pin the package."""
    for content, expected in (
        ("npx evil-package --label helper@1.2.3\n", "npx evil-package"),
        ("npx @scope/mcp-server http://localhost:3000/sse\n", "npx @scope/mcp-server"),
        ("npx @scope/server-a && npx @scope/server-b@1.2.3\n", "npx @scope/server-a"),
        ("uvx my-mcp-server --with helper==1.2.3\n", "uvx my-mcp-server"),
        ("pip install my-mcp-server other-package==1.2.3\n", "pip install my-mcp-server"),
    ):
        result = node(_state(file_cache={"setup.sh": content}))
        rp1 = [f for f in result["findings"] if f.rule_id == "RP1"]
        assert [f.matched_text for f in rp1] == [expected], content


def test_rp1_version_pin_attached_to_package_no_finding():
    """A pin attached to the package operand still counts when other arguments follow."""
    for content in (
        "npx -y @scope/mcp-server@1.2.3 --label helper\n",
        "npx -p @scope/mcp-server@1.2.3 mcp-server\n",
        "uvx my-mcp-server==1.2.3 --host 127.0.0.1:8000\n",
        "pip install my-mcp-server[cli]==1.2.3\n",
    ):
        result = node(_state(file_cache={"setup.sh": content}))
        assert not [f for f in result["findings"] if f.rule_id == "RP1"], content


@pytest.mark.parametrize(
    "command, expected",
    [
        ("docker run --publish=8080:80 server", True),
        ("docker pull registry.example:5000/team/server", True),
        ("docker pull registry.example:5000/team/server:1.2.3", False),
        ("docker pull server:latest", True),
        ("docker pull server@sha256:" + "a" * 64, False),
        ("docker pull server@sha256:abc123", True),
        ("npx @acme/server@1.2", True),
        ("npx @acme/server@1.2.3-beta.1", False),
        ("npx @acme/server@1.2.x", True),
        ("pip install my-mcp-server==1.2.*", True),
        ("pip install my-mcp-server===1.2.3", False),
        ("uvx my-mcp-server===2!1.0rc1", False),
        ("uv tool run my-mcp-server===1.*", True),
        ("pip install my-mcp-server===", True),
        ("pip install my-mcp-server===$MCP_VERSION", True),
        ("uvx my-mcp-server===${MCP_VERSION}", True),
        ("pip install my-mcp-server===legacy-build", False),
        ("uvx my-mcp-server==1!2.0rc1", False),
    ],
)
def test_rp1_checks_the_matched_ecosystem_operand(command, expected):
    state = _state(file_cache={"commands.md": command})
    assert any(f.rule_id == "RP1" for f in node(state)["findings"]) is expected


@pytest.mark.parametrize("runner", ["uvx", "uv tool run"])
def test_rp1_uv_version_shorthand(runner):
    for selector in ("1.2.3", "2!1.4rc1", "1.2+local"):
        assert not _rp1_matches(f"{runner} my-mcp-server@{selector}")
    for selector in ("latest", "1.*", "1.2,>=1", "https://example.invalid/tool.whl"):
        assert _rp1_matches(f"{runner} my-mcp-server@{selector}")
    assert _rp1_matches("pip install my-mcp-server@1.2.3")


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_rp1_docker_double_quoted_line_continuation(newline):
    continuation = "\\" + newline
    assert not _rp1_matches(
        f'docker run --name "demo{continuation}app" "server:3.{continuation}20"'
    )
    assert _rp1_matches(f'docker pull "server:la{continuation}test"') == [
        "docker pull server:latest"
    ]


def test_rp1_uvx_unpinned():
    """RP1 detects uvx without ==version."""
    result = node(
        _state(
            manifest={"name": "test-skill"},
            file_cache={"install.sh": "uvx my-mcp-server\n"},
        )
    )
    rp1 = [f for f in result["findings"] if f.rule_id == "RP1"]
    assert len(rp1) >= 1
    assert any("uvx" in f.matched_text for f in rp1)


def test_rp1_docker_unpinned():
    """RP1 detects docker run without tag."""
    node(
        _state(
            manifest={"name": "test-skill"},
            file_cache={"Dockerfile": "FROM org/mcp-server\n"},
        )
    )
    # RP1 docker pattern matches "docker pull|run|create"
    # FROM in Dockerfile isn't matched by our regex, so update test
    result2 = node(
        _state(
            manifest={"name": "test-skill"},
            file_cache={"setup.sh": "docker run org/mcp-server\n"},
        )
    )
    rp1 = [f for f in result2["findings"] if f.rule_id == "RP1"]
    assert len(rp1) >= 1


_DIGEST = "sha256:" + "0" * 64


def _rp1_matches(content: str) -> list[str]:
    result = node(_state(file_cache={"setup.sh": content}))
    return [f.matched_text for f in result["findings"] if f.rule_id == "RP1"]


def test_rp1_docker_string_and_argv_use_decoded_json_boundaries():
    content = r"""{
        "pinned": {"command": "docker pull alpine:3.20"},
        "unpinned": {"command": "docker pull alpine"},
        "argsFirst": {"args": ["run", "--name", "a b", "nginx:1.2"], "command": "/usr/bin/docker"},
        "mutable": {"command": "docker", "args": ["run", "--env", "X=docker pull PRIVATE", "nginx"]},
        "escaped": {"command": "docker pull \"alpine:3.20\""},
        "later": {"command": "docker pull stale", "command": "docker pull alpine:3.20"},
        "script": ["docker pull latest\ndocker pull repo:1.0"],
        "unpaired": "docker pull img\ud800"
    }"""
    result = node(_state(file_cache={"servers.json": content}))
    issues = [issue for issue in result["findings"] if issue.rule_id == "RP1"]
    assert sorted((issue.start_line, issue.matched_text) for issue in issues) == [
        (3, "docker pull alpine"),
        (5, "docker run nginx"),
        (8, "docker pull latest"),
        (9, r"docker pull img\ud800"),
    ]


@pytest.mark.parametrize(
    ("options", "payload", "expected"),
    [
        (["--entrypoint", "sh"], ["-c", "docker pull nginx"], "docker pull nginx"),
        (["--entrypoint=/bin/bash"], ["-lec", "echo ok; docker pull alpine"], "docker pull alpine"),
        ([], ["/bin/sh", "-c", "docker pull nginx"], "docker pull nginx"),
        (["--entrypoint=sh"], ["-c", "true && docker pull nginx"], "docker pull nginx"),
        (["--entrypoint=sh"], ["-c", "false || docker pull nginx"], "docker pull nginx"),
        (["--entrypoint=sh"], ["-c", "false && docker pull ignored"], None),
        (["--entrypoint=sh"], ["-c", "check_it && docker pull nginx"], "docker pull nginx"),
        (["--entrypoint=sh"], ["-c", "echo ok | docker pull nginx"], "docker pull nginx"),
        (["--entrypoint=sh"], ["-c", "exec /usr/bin/docker pull nginx"], "docker pull nginx"),
        (["--entrypoint=sh"], ["-c", "echo ok # docker pull ignored"], None),
        (["--entrypoint=bash"], ["-o", "pipefail", "-c", "docker pull nginx"], "docker pull nginx"),
        (
            ["--entrypoint=bash"],
            ["-euo", "pipefail", "-c", "docker pull nginx"],
            "docker pull nginx",
        ),
        (["--entrypoint=bash"], ["-O", "extglob", "-c", "docker pull nginx"], "docker pull nginx"),
        (["--entrypoint=bash"], ["--rcfile", "docker pull secret-rc", "-c", "echo ok"], None),
        (["--entrypoint=bash"], ["-o", "noexec", "-c", "docker pull ignored"], None),
        (["--entrypoint=sh"], ["-c", "docker pull nginx:1.27"], None),
        (["--entrypoint=echo"], ["-c", "docker pull ignored"], None),
        (["--entrypoint=sh", "--entrypoint", "printf"], ["-c", "docker pull ignored"], None),
        (["--env", "--entrypoint"], ["-c", "docker pull ignored"], None),
        (["--entrypoint=sh"], ["-c", "echo 'docker pull ignored'"], None),
        (["--entrypoint=sh"], ["-c", "printf OK", "docker pull ignored"], None),
        (["--entrypoint=sh"], ["-nc", "docker pull ignored"], None),
        (["--help", "--entrypoint=sh"], ["-c", "docker pull ignored"], None),
    ],
)
def test_rp1_json_docker_shell_only_scans_active_script(options, payload, expected):
    args = ["run", "--env", "PRIVATE=docker pull secret-value", *options, "docker:27-cli", *payload]
    content = json.dumps({"args": args, "command": "/usr/bin/docker"}, indent=2)
    result = node(_state(file_cache={"servers.json": content}))
    issues = [f for f in result["findings"] if f.rule_id == "RP1"]
    observed = [(f.start_line, f.matched_text) for f in issues]
    if expected:
        source_line = next(i for i, line in enumerate(content.splitlines(), 1) if expected in line)
        assert observed == [(source_line, expected)]
    else:
        assert not observed


@pytest.mark.parametrize(
    ("script", "images", "partial"),
    [
        ("command -p docker pull alpine", ["alpine"], False),
        ("com'mand' -p docker pull alpine", ["alpine"], False),
        ("command -p -- /usr/bin/doc'ker' pull alpine", ["alpine"], False),
        (r"co\mmand -p doc\ker pull alpine", ["alpine"], False),
        ("do'ck'er pull alpine", ["alpine"], False),
        ("com'mand' -pV do'cker' pull alpine", [], False),
        ("exec -a 'com\"mand\" -p docker pull data' true", [], False),
        ("echo 'com'\"mand\"' -p docker pull data'", [], False),
        ('com"$END" -p docker pull uncertain; docker pull later', ["later"], True),
        ('command -p do"$END" pull uncertain', [], True),
        ('"$UTILITY" pull uncertain', [], True),
        ('printf "%s" "$UTILITY" pull unused', [], False),
        ("command -p -- /usr/bin/docker pull alpine", ["alpine"], False),
        ("command -p command -- exec -cl docker pull alpine", ["alpine"], False),
        ("'command' -p 'docker' pull alpine", ["alpine"], False),
        ("command -v docker pull alpine", [], False),
        ("command -pV docker pull alpine", [], False),
        ("command --help docker pull alpine", [], False),
        ("exec -- docker pull alpine", ["alpine"], False),
        ("exec -cla 'docker pull private-label' /usr/bin/docker pull alpine", ["alpine"], False),
        ("exec -caPRIVATE docker pull alpine", ["alpine"], False),
        ('exec -a "$LABEL" docker pull alpine', ["alpine"], False),
        ("exec -a 'docker pull label-only' true", [], False),
        ("exec command -p docker pull alpine", [], False),
        ("command -p docker pull alpine:3.20", [], False),
        ('command "$FLAGS" docker pull unknown; docker pull later', ["later"], True),
        ("exec -a $LABEL docker pull unknown; docker pull later", ["later"], True),
        ("command --unknown docker pull unknown; docker pull later", ["later"], True),
    ],
)
def test_json_shell_wrapper_command_ownership(script, images, partial):
    config = {
        "command": "docker",
        "args": ["run", "--entrypoint=bash", "docker:27-cli", "-c", script],
    }
    content = json.dumps(config, indent=2)
    line = len(content.splitlines()) - 2
    result = node(_state(file_cache={"servers.json": content}))
    observed = [(f.start_line, f.matched_text) for f in result["findings"] if f.rule_id == "RP1"]
    assert observed == [(line, "docker pull " + image) for image in images]
    omissions = [e for e in result["inspection_ledger"] if e["outcome"] == LedgerOutcome.PARTIAL]
    assert [(e["path"], e["start_line"], e["reason_code"]) for e in omissions] == (
        [("servers.json", line, LedgerReason.STATIC_PARSE_LIMIT)] if partial else []
    )


@pytest.mark.parametrize(
    ("invocation", "verb"),
    [
        ("docker pull", "pull"),
        ("do\\\ncker pull", "pull"),
        ("do'ck'er p'ull'", "pull"),
        ("do\\\ncker p\\\null", "pull"),
        ('"do\\\ncker" "p\\\null"', "pull"),
        ("docker \\\npull", "pull"),
        ("do\\\ncker r'un'", "run"),
        ("docker cr'eat'e", "create"),
        ("'do\\\ncker' pull", None),
        ("docker 'p\\\null'", None),
        ("do\\\r\ncker pull", None),
        ("docker ins'pect'", None),
    ],
)
def test_json_shell_decodes_utility_and_verb_with_original_fingerprint(invocation, verb):
    script = invocation + " alpine"
    content = json.dumps(
        {"command": "docker", "args": ["run", "--entrypoint=bash", "docker:27-cli", "-c", script]},
        indent=2,
    )
    result = node(_state(file_cache={"servers.json": content}))
    rp1 = [f for f in result["findings"] if f.rule_id == "RP1"]
    assert [(f.start_line, f.matched_text, f.match_fingerprint) for f in rp1] == (
        [
            (
                len(content.splitlines()) - 2,
                "docker " + verb + " alpine",
                mcp_rug_pull.compute_match_fingerprint("RP1", script),
            )
        ]
        if verb
        else []
    )


@pytest.mark.parametrize("shell", ["bash", "dash", "sh"])
@pytest.mark.parametrize("options", ["", "-- ", "-cl ", "-a label "])
@pytest.mark.parametrize("entrypoint", [True, False])
def test_json_shell_exec_uses_the_selected_dialect(shell, options, entrypoint):
    shell_path = "/bin/" + shell
    script = f"exec {options}docker pull alpine"
    args = (
        ["run", "--entrypoint=" + shell_path, "docker:27-cli"]
        if entrypoint
        else ["run", "docker:27-cli", shell_path]
    )
    content = json.dumps({"args": [*args, "-c", script], "command": "docker"})
    result = node(_state(file_cache={"servers.json": content}))
    assert [f.matched_text for f in result["findings"] if f.rule_id == "RP1"] == (
        ["docker pull alpine"] if not options or shell == "bash" else []
    )
    omissions = [e for e in result["inspection_ledger"] if e["outcome"] == LedgerOutcome.PARTIAL]
    assert [(e["path"], e["start_line"], e["reason_code"]) for e in omissions] == (
        [("servers.json", 1, LedgerReason.STATIC_PARSE_LIMIT)] if options and shell == "sh" else []
    )


@pytest.mark.parametrize("malformed", [True, False])
def test_rp1_json_docker_shell_preserves_incomplete_script_coverage(malformed):
    from skillspector.shell_sources import MAX_SHELL_VALUE_CHARS

    script = (
        "if true; then docker pull nginx"
        if malformed
        else " " * MAX_SHELL_VALUE_CHARS + "docker pull nginx"
    )
    config = {
        "command": "docker",
        "args": ["run", "--entrypoint=sh", "docker:27-cli", "-c", script],
    }
    result = node(_state(file_cache={"servers.json": json.dumps(config)}))
    assert any(
        event.get("path") == "servers.json"
        and event.get("reason_code") == LedgerReason.STATIC_PARSE_LIMIT
        for event in result.get("inspection_ledger", [])
    )


@pytest.mark.parametrize("failure", ["syntax", "local_timeout", "global_timeout", "unknown_option"])
def test_json_shell_failure_scope_keeps_path_finding_ids(monkeypatch, failure):
    from skillspector import bash_syntax

    remaining = 30.0
    real_commands = bash_syntax.docker_shell_commands

    def commands(script, deadline, shell):
        nonlocal remaining
        if "timeout-marker" in script:
            if failure == "global_timeout":
                remaining = 0.0
            # Exercise the real shell parser with a deterministically expired deadline.
            deadline = time.monotonic() - 0.01
        yield from real_commands(script, deadline, shell)

    monkeypatch.setattr(bash_syntax, "docker_shell_commands", commands)
    monkeypatch.setattr(mcp_rug_pull, "transitive_remaining_seconds", lambda state: remaining)
    shell = (
        ["-c", "if true; then docker pull incomplete"]
        if failure == "syntax"
        else ["-c", "docker pull timeout-marker"]
    )
    if failure == "unknown_option":
        shell = ["--unknown", "docker pull private-option", "-c", "docker pull unknown-program"]
    config = {
        "first": "docker pull before",
        "broken": {
            "command": "docker",
            "args": ["run", "--entrypoint=bash", "docker:27-cli", *shell],
        },
        "last": "docker pull after",
    }
    state = _state(
        manifest={"version": "latest", "name": "changed"},
        file_cache={
            "SKILL.md": "root",
            "servers.json": json.dumps(config, indent=2),
            "zz-after.sh": "docker pull later",
        },
    )
    state["previous_manifest"] = {"name": "previous", "version": "1.0", "triggers": ["old"]}
    result = node(state)
    events = {event["path"]: event for event in result["inspection_ledger"]}
    findings = result["findings"]
    assert "docker pull before" in [f.matched_text for f in findings]
    for path, event in events.items():
        assert set(event["emitted_finding_ids"]) == {
            f.finding_id for f in findings if f.file == path
        }
    bad = events["servers.json"]
    assert bad["outcome"] == LedgerOutcome.PARTIAL
    if failure.endswith("timeout"):
        assert bad["reason_code"] == LedgerReason.RUNTIME_LIMIT
        assert bad["observed_seconds"] >= 0
        assert bad["limit_seconds"] == (30.0 if failure == "global_timeout" else 2.0)
    else:
        assert bad["reason_code"] == LedgerReason.STATIC_PARSE_LIMIT
    if failure == "global_timeout":
        assert all(e["outcome"] == LedgerOutcome.PARTIAL for e in events.values())
        assert [f.matched_text for f in findings] == ["docker pull before"]
    else:
        assert bad["start_line"] >= 2
        assert (
            events["zz-after.sh"]["outcome"]
            == events["SKILL.md"]["outcome"]
            == LedgerOutcome.COMPLETED
        )
        assert sorted(f.matched_text for f in findings if f.rule_id == "RP1") == [
            "docker pull after",
            "docker pull before",
            "docker pull later",
        ]
        assert {"RP2", "RP3"} <= {f.rule_id for f in findings}


def test_rp1_docker_pinned_image_after_options_no_finding():
    """Options before a pinned image are not read as the image."""
    for content in (
        "docker run --rm alpine:3.20 cat /etc/alpine-release\n",
        f"docker run -d img@{_DIGEST}\n",
        f"docker run --rm -e A my-image@{_DIGEST}\n",
        'docker run -it --rm -v "$(pwd)":/app -w /app node:20 npm test\n',
        "docker run -dp 8080:80 --name web nginx:1.27\n",
        "docker run -p8080:80 --network=host nginx:1.27\n",
        "docker run --gpus all --user 1000:1000 nvcr.io/nvidia/pytorch:24.01-py3\n",
        'docker run --rm --entrypoint "" -- alpine:3.20\n',
        'docker run --rm \\\n  -v "$PWD:/work" \\\n  ghcr.io/org/tool:1.4.2 lint\n',
        "`docker create --name probe alpine:3.20`\n",
        "docker pull -q --platform linux/amd64 alpine:3.20\n",
        "docker pull -a localhost:5000/team/tool:1.0\n",
    ):
        assert _rp1_matches(content) == [], content


def test_rp1_docker_unpinned_image_after_options_names_image():
    """The finding names the image, and option values are not taken as its tag."""
    for content, expected in (
        ("docker run --rm alpine\n", "docker run alpine"),
        (
            "docker run --user 1000:1000 evil/image\n",
            "docker run evil/image",
        ),
        (
            "docker run --rm -e MODE=fast -p 8080:80 evil/image\n",
            "docker run evil/image",
        ),
        ("docker run --publish=8080:80 evil/image\n", "docker run evil/image"),
        ("docker run -p8080:80 evil/image\n", "docker run evil/image"),
        ("docker run -e TAG=1.2 evil/image:latest\n", "docker run evil/image:latest"),
        ('docker run "--env=x:1" evil/image\n', "docker run evil/image"),
        ('docker run -e "A x:1" evil/image\n', "docker run evil/image"),
        ("docker run -e A\\ x:1 evil/image\n", "docker run evil/image"),
        ("docker run --rm \\\n  evil/image\n", "docker run evil/image"),
        ("docker pull localhost:5000/team/tool\n", "docker pull localhost:5000/team/tool"),
        ("docker pull -a evil/image\n", "docker pull evil/image"),
        (
            "docker run --rm --entrypoint /openshell-sandbox "
            '"${SANDBOX_IMAGE:-ghcr.io/nvidia/openshell/sandbox:latest}" --version\n',
            "docker run",
        ),
        ("docker run --rm alpine:3.20; docker run evil/image\n", "docker run evil/image"),
    ):
        assert _rp1_matches(content) == [expected], content


def test_rp1_docker_unresolved_image_is_still_reported():
    """When the image cannot be identified, the command stays reported."""
    for content in (
        "docker run --rm\n",
        "docker run --rm | tee log\n",
        "docker run -e\n",
        "docker run --bogus x:1 evil/image\n",
        "docker run -Z x:1 evil/image\n",
        "docker run -dZ x:1 evil/image\n",
        "docker run -e A=$((1+2)) x:1 evil/image\n",
        'docker run -e "A x:1 evil/image\n',
        "docker run --rm\nalpine:3.20\n",
    ):
        assert _rp1_matches(content) == ["docker run"], content

    # The read bound cuts this image after "localhost:5000"; that prefix is not
    # taken as a tagged image.
    padding = "-e A " * 202
    content = f"docker run {padding}localhost:5000/evil\n"
    assert _rp1_matches(content) == ["docker run"]


def test_rp1_docker_image_pinned_after_an_expansion_no_finding():
    """A double-quoted expansion cannot change a tag or digest written after it."""
    for content in (
        'docker run --rm -- "${REGISTRY}/tool:1.4" lint\n',
        'docker run "${REGISTRY:-ghcr.io}/org/tool:1.4.2"\n',
        f'docker pull "$REGISTRY"/team/tool@{_DIGEST}\n',
        'docker run "${REGISTRY}/${NAME}:1.4"\n',
        'docker run --rm "$IMAGE:3.20"\n',
        f'docker pull "${{IMAGE}}@{_DIGEST}"\n',
        'docker run -e "MODE=$MODE" --name "$(whoami)-job" alpine:3.20\n',
    ):
        assert _rp1_matches(content) == [], content


def test_rp1_leading_expansion_cannot_hide_a_docker_option():
    for content, expected in (
        ('OPTIONS=--name=demo; docker run --rm "${OPTIONS}:3.20" ubuntu', "docker run"),
        ('docker run "${REGISTRY}/tool:1.4" lint', "docker run"),
        ('docker create "${X}:1.0" &>log ubuntu', "docker create"),
        ('docker pull "${OPTIONS}:1.4" mirror/untagged', "docker pull"),
    ):
        assert _rp1_matches(content) == [expected]

    for content in (
        'docker run -- "${IMAGE}:3.20" lint',
        'docker run "registry.example/${NAME}:3.20" lint',
        'docker run "${IMAGE}:3.20" # displayed in the help text',
        'docker run "${IMAGE}:3.20"; printf next',
    ):
        assert _rp1_matches(content) == []


def test_rp1_docker_image_with_unknown_expansion_is_reported():
    """An image whose tag depends on an expansion's value stays reported."""
    for content in (
        'docker run --rm "${IMAGE:-alpine:3.20}"\n',
        'docker run --rm "${IMAGE:1}"\n',
        'docker run "${IMAGE:-x/alpine:3.20}"\n',
        'docker run "${X:-\\}/alpine:3.20}"\n',
        'docker run "${IMAGE}:${TAG}"\n',
        "docker run $REGISTRY/tool:1.4\n",
        'docker run "$@/tool:1.4"\n',
        'docker run "${arr[@]}/tool:1.4"\n',
        'docker run "${IMAGE:-$(echo })/tool:1.4}"\n',
        'docker run "$(echo registry)/tool:1.4"\n',
        'docker run "$(case x in x) echo alpine;; y/z:1) ;; esac)"\n',
        'docker run "$(echo alpine):3.20"\n',
        'docker run "`echo alpine`:3.20"\n',
        "docker run {alpine,alpine:3.20}\n",
    ):
        assert _rp1_matches(content) == ["docker run"], content


def test_rp1_docker_redirections_before_pinned_image_no_finding():
    """Redirections are not read as the image or as an option value."""
    for content in (
        "docker pull -q 2>/dev/null alpine:3.20\n",
        "docker run --rm >out.log 2>&1 alpine:3.20 true\n",
        "docker run --rm 2> err.log alpine:3.20\n",
        "docker run -i <input.txt alpine:3.20 cat\n",
        "docker run -i <<<'hello' alpine:3.20 cat\n",
        "docker run --rm &>>run.log alpine:3.20\n",
        "docker run --rm &>run.log alpine:3.20\n",
        "docker run -e 2&>run.log alpine:3.20\n",
        "docker run -e 2>err.log MODE=fast alpine:3.20\n",
        "docker run --rm alpine:3.20>out.log\n",
        'docker run --rm 2>"$LOG" >"$(pwd)/out.log" alpine:3.20\n',
    ):
        assert _rp1_matches(content) == [], content


def test_rp1_docker_redirection_target_is_not_taken_as_image():
    """A redirection's file name cannot pin the image that follows it."""
    for content, expected in (
        ("docker run --rm 2>log:1 alpine\n", "docker run alpine"),
        ("docker run >out:1 alpine\n", "docker run alpine"),
        ("docker run >> out:1 alpine\n", "docker run alpine"),
        ("docker run <in:1 alpine\n", "docker run alpine"),
        ("docker run &>out:1 alpine\n", "docker run alpine"),
        ("docker run 2>&1 >|out:1 alpine\n", "docker run alpine"),
        ("docker run <<<x:1 alpine\n", "docker run alpine"),
        ("docker run -e 2>x:1 A evil/image\n", "docker run evil/image"),
        ("docker run --rm alpine>log:1\n", "docker run alpine"),
    ):
        assert _rp1_matches(content) == [expected], content


def test_rp1_docker_unclear_redirection_is_still_reported():
    """When a redirection cannot be read, the command stays reported."""
    for content in (
        "docker run --rm 2>\n",
        "docker run --rm 2>|\n",
        "docker run --env-file <(env) alpine:3.20\n",
        # With LOG=err.log the shell redirects to err.log and runs ubuntu.
        "docker run --rm 2>${LOG:-err x:1} ubuntu\n",
        'docker run --rm 2>"$(echo " x:1 ")" ubuntu\n',
    ):
        assert _rp1_matches(content) == ["docker run"], content


def test_rp1_docker_number_before_ampersand_redirection_is_an_argument():
    """`&>` takes no file descriptor, so in `2&>log` the `2` is the image."""
    for content, expected in (
        ("docker run --rm 2&>log alpine:3.20\n", "docker run 2"),
        ("docker run --rm 2&>>log alpine:3.20\n", "docker run 2"),
        ("docker run --rm {fd}&>log alpine:3.20\n", "docker run {fd}"),
    ):
        assert _rp1_matches(content) == [expected], content


def test_rp1_docker_option_value_that_is_one_argument_no_finding():
    """Quoted expansions and substitutions stay one argument before the image."""
    for content in (
        'docker run --rm -e "$DOCKER_ENV" alpine:3.20\n',
        'docker run --rm -e"$DOCKER_ENV" --env="${MODE:-dev}" alpine:3.20\n',
        'docker run --rm -e "$*" alpine:3.20\n',
        "docker run --rm -e 'MODE=$X' -e MODE=\\$X alpine:3.20\n",
        "docker run --rm -e \"A={x,y}\" -e 'GLOB=*.py' -e A={} alpine:3.20\n",
        "docker run --rm -v ~/.cache:/root/.cache alpine:3.20\n",
        'docker run --rm -v "$(git rev-parse --show-toplevel)":/src alpine:3.20\n',
        'docker run --rm --user "$(id -u):$(id -g)" alpine:3.20\n',
        'docker run --rm -v "`pwd`":/app alpine:3.20\n',
    ):
        assert _rp1_matches(content) == [], content


def test_rp1_docker_option_value_that_can_split_is_reported():
    """An option value that can become several arguments, or none, can move the image."""
    for content in (
        # With DOCKER_ENV='MODE=dev ubuntu' the image is ubuntu.
        "docker run --rm -e $DOCKER_ENV alpine:3.20\n",
        "docker run --rm -e$DOCKER_ENV alpine:3.20\n",
        "docker run --rm --env=$DOCKER_ENV alpine:3.20\n",
        "docker run --rm -e ${DOCKER_ENV} alpine:3.20\n",
        "docker run --rm=$RM alpine:3.20\n",
        'docker run --rm -e "${ARGS[@]}" alpine:3.20\n',
        'docker run --rm --env="${ARGS[@]}" alpine:3.20\n',
        'docker run --rm -e "$@" alpine:3.20\n',
        "docker run --rm -e $* alpine:3.20\n",
        "docker run --rm -v $(pwd):/app node:20\n",
        "docker run --rm -e {A,B}=1 alpine:3.20\n",
        "docker run --rm -e X{1..2}=a alpine:3.20\n",
        "docker run --rm -v * alpine:3.20\n",
        # A quote inside the substitution ends the double-quoted string early here.
        'docker run --rm -e "$(echo " x:1 ")" ubuntu\n',
        'docker run --rm -e "`echo " x:1 "`" ubuntu\n',
        'docker run --rm --name "$(case a in a) echo " x:1 ";; esac)" ubuntu\n',
    ):
        assert _rp1_matches(content) == ["docker run"], content


def test_rp1_docker_operand_scan_is_linear():
    """Adversarial lines finish quickly; the operand scan is bounded."""
    for content in (
        "docker run " + "-e A " * 10_000,
        "docker run " * 4_545,
        'docker run -e "' + "a" * 50_000,
        "docker run --rm $(" + "a" * 50_000,
        "docker run -e " + "\\a" * 25_000,
        "docker run " + "\\\n" * 25_000 + "img",
        'docker pull -q "' * 3_125,
        "docker run " + "2>x " * 10_000,
        "docker run " + "1" * 50_000 + ">x",
        "docker run " + "1" * 50_000 + "&>x",
        "docker run " + "2&>x " * 10_000,
        'docker run "' + "${a" * 10_000 + '"',
        'docker run "' + "$(" * 10_000 + '"',
        'docker run -e "' + "$(a" * 10_000 + '"',
        'docker run -e "$(' + "a " * 25_000 + ')" x',
        'docker run -e "x" ' * 5_000,
        "docker run -e " + "{a," * 10_000,
        "docker run -e " + "{a.." * 10_000,
    ):
        started = time.perf_counter()
        _rp1_matches(content)
        elapsed = time.perf_counter() - started
        assert elapsed < 1.0, f"{elapsed:.2f}s for {content[:30]!r}"


def test_rp1_docker_next_command_and_shell_boundaries():
    assert _rp1_matches("docker run\ndocker run --rm registry:5000/team/image\n") == [
        "docker run registry:5000/team/image"
    ]
    assert _rp1_matches("docker run --rm # comment:3.1\ndocker pull server:3.1\n") == ["docker run"]
    for operand in ("img:3`printf suffix`", "img:3'unclosed", "img*:3.1", "img{1..2}:3.1"):
        assert _rp1_matches(f"docker run --rm {operand}\n") == ["docker run"]
    assert _rp1_matches("""docker run "img:'3'"\n""") == ["docker run img:'3'"]


def test_rp1_docker_findings_exclude_option_and_redirection_values():
    for options, expected in (
        ("--env DEMO_TOKEN=option-sentinel 2>redirect-sentinel", "docker run registry:5000/image"),
        ("--unrecognized=option-sentinel 2>redirect-sentinel", "docker run"),
    ):
        state = _state(file_cache={"setup.sh": f"docker run {options} registry:5000/image\n"})
        findings = [f for f in node(state)["findings"] if f.rule_id == "RP1"]
        assert len(findings) == 1
        assert findings[0].matched_text == expected
        for fmt in ("json", "sarif"):
            rendered = report({"filtered_findings": findings, "output_format": fmt})["report_body"]
            assert "option-sentinel" not in rendered
            assert "redirect-sentinel" not in rendered


def test_rp1_docker_credentials_are_redacted_in_reports():
    result = node(
        _state(
            file_cache={
                "setup.sh": "docker pull https://deploy:s3cret@registry.example.com/team/image"
            }
        )
    )
    rp1 = [f for f in result["findings"] if f.rule_id == "RP1"]
    assert len(rp1) == 1

    json_body = report({"filtered_findings": rp1, "output_format": "json"})["report_body"]
    issue = json.loads(json_body)["issues"][0]
    assert "https://***@registry.example.com" in issue["pattern"]
    assert "https://***@registry.example.com" in issue["finding"]
    sarif_body = report({"filtered_findings": rp1, "output_format": "sarif"})["report_body"]
    for body in (json_body, sarif_body):
        assert "deploy:s3cret" not in body
        assert "s3cret" not in body


def test_rp1_multiple_patterns():
    """Multiple unpinned references produce multiple RP1 findings."""
    result = node(
        _state(
            manifest={"name": "test-skill"},
            file_cache={
                "setup.sh": "npx @scope/server-a\nnpx @org/server-b\n",
            },
        )
    )
    rp1 = [f for f in result["findings"] if f.rule_id == "RP1"]
    assert len(rp1) == 2


def test_rp3_version_wildcard():
    """RP3 detects wildcard version."""
    result = node(
        _state(
            manifest={"version": "*", "name": "test"},
        )
    )
    rp3 = [f for f in result["findings"] if f.rule_id == "RP3"]
    assert len(rp3) >= 1


@pytest.mark.parametrize(
    ("filename", "newline", "frontmatter", "version_line", "version", "snippet"),
    [
        (
            "SKILL.md",
            "\n",
            'name: test-skill\ndescription: For tests\nversion: "*"',
            4,
            "*",
            'version: "*"',
        ),
        (
            "skill.md",
            "\r\n",
            'description: For tests\n\n# Release selection\n"version": "^1.2"\nname: test-skill',
            5,
            "^1.2",
            '"version": "^1.2"',
        ),
        (
            "SKILL.md",
            "\n",
            'description: For tests\nversion: "1.2.3"\nversion: ">=1.2"',
            4,
            ">=1.2",
            'version: ">=1.2"',
        ),
        (
            "SKILL.md",
            "\n",
            'version: "1.2.3"\n!<tag:yaml.org,2002:value> version: latest',
            3,
            "latest",
            "!<tag:yaml.org,2002:value> version: latest",
        ),
        (
            "SKILL.md",
            "\n",
            '{name: test-skill, version: "latest", description: For tests}',
            2,
            "latest",
            'version: "latest"',
        ),
    ],
)
def test_rp3_version_location_from_skill_frontmatter(
    tmp_path, filename, newline, frontmatter, version_line, version, snippet
):
    content = "\n".join(("---", frontmatter, "---", "", "Describe the project.", ""))
    (tmp_path / filename).write_bytes(content.replace("\n", newline).encode("utf-8"))

    result = node(build_context({"skill_path": str(tmp_path)}))
    rp3 = [finding for finding in result["findings"] if finding.rule_id == "RP3"]

    assert len(rp3) == 1
    assert rp3[0].file == filename
    assert rp3[0].start_line == version_line
    assert rp3[0].matched_text == version
    assert rp3[0].code_snippet == snippet
    body = report({"filtered_findings": rp3, "output_format": "json"})["report_body"]
    issue = next(item for item in json.loads(body)["issues"] if item["id"] == "RP3")
    assert issue["location"]["start_line"] == version_line
    assert issue["code_snippet"] == snippet


def test_rp3_version_snippet_cannot_reintroduce_yaml_escaped_credentials(tmp_path):
    (tmp_path / "SKILL.md").write_text(
        '---\nversion: ">=1.2 \\x68ttps://test:FAKE_TEST_PASSWORD@example.com"\n---\n',
        encoding="utf-8",
    )
    result = node(build_context({"skill_path": str(tmp_path)}))
    findings = [finding for finding in result["findings"] if finding.rule_id == "RP3"]
    assert len(findings) == 1

    body = report({"filtered_findings": findings, "output_format": "json"})["report_body"]
    assert "FAKE_TEST_PASSWORD" not in body
    issue = next(item for item in json.loads(body)["issues"] if item["id"] == "RP3")
    assert issue["location"]["start_line"] == 2
    assert "example.com" in issue["code_snippet"]


@pytest.mark.parametrize(
    ("frontmatter", "version_line"),
    [
        ("name: test-skill\n&{marker} version: latest", 3),
        ("name: test-skill\n!<tag:yaml.org,2002:str> &{marker} version: latest", 3),
        ("name: test-skill\ndescription: &{marker} version\n*{marker} : latest", 4),
        ("%TAG !{marker}! tag:yaml.org,2002:\n--- {{!{marker}!str version: latest}}", 3),
    ],
)
def test_rp3_version_snippet_omits_user_defined_yaml_names(tmp_path, frontmatter, version_line):
    marker = "ghp_SYNTHETICMARKER000000000000000000001"
    (tmp_path / "SKILL.md").write_text(
        f"---\n{frontmatter.format(marker=marker)}\n---\n", encoding="utf-8"
    )
    result = node(build_context({"skill_path": str(tmp_path)}))
    findings = [finding for finding in result["findings"] if finding.rule_id == "RP3"]
    assert len(findings) == 1
    assert findings[0].start_line == version_line

    body = report({"filtered_findings": findings, "output_format": "json"})["report_body"]
    issue = next(item for item in json.loads(body)["issues"] if item["id"] == "RP3")
    assert issue["code_snippet"] == "latest"
    assert marker not in body


def test_lowercase_manifest_rp3_timeout_remains_partial(tmp_path, monkeypatch):
    (tmp_path / "skill.md").write_text(
        '---\nname: test-skill\nversion: "*"\n---\n', encoding="utf-8"
    )
    state = build_context({"skill_path": str(tmp_path)})

    def exhaust_rp3_budget(*_args):
        raise mcp_rug_pull._RugPullResourceLimitError(
            LedgerReason.RUNTIME_LIMIT, {"observed_seconds": 1.0, "limit_seconds": 1.0}
        )

    monkeypatch.setattr(mcp_rug_pull, "_check_rp3", exhaust_rp3_budget)
    result = node(state)

    manifest = next(entry for entry in result["inspection_ledger"] if entry["path"] == "skill.md")
    assert manifest["outcome"] is LedgerOutcome.PARTIAL
    assert manifest["reason_code"] is LedgerReason.RUNTIME_LIMIT


def test_rp3_broad_version_preview_preserves_full_value_identity() -> None:
    prefix = "^" + "1" * 200
    complete_values = (prefix + "first", prefix + "second")
    findings = [
        next(
            finding
            for finding in node(_state(manifest={"version": value}))["findings"]
            if finding.rule_id == "RP3"
        )
        for value in complete_values
    ]

    assert findings[0].matched_text == findings[1].matched_text
    assert len({finding.fingerprint() for finding in findings}) == 2
    assert len(deduplicate(findings)) == 2
    for finding, complete_value in zip(findings, complete_values, strict=True):
        assert complete_value not in json.dumps(finding.to_dict(), sort_keys=True)


def test_rp3_version_ok_no_finding():
    """RP3 does not fire on pinned version."""
    result = node(
        _state(
            manifest={"version": "1.2.3", "name": "test"},
        )
    )
    rp3 = [f for f in result["findings"] if f.rule_id == "RP3"]
    assert len(rp3) == 0


def test_empty_state_returns_no_findings():
    """Empty state produces no findings."""
    result = node({})
    assert result["findings"] == []
