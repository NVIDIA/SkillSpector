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

"""Unit tests for the mcp_rug_pull analyzer node (B.3.3 RP1-RP3)."""

from __future__ import annotations

import pytest

from skillspector.models import Finding
from skillspector.nodes.analyzers import mcp_rug_pull
from skillspector.nodes.analyzers.mcp_rug_pull import node
from skillspector.state import WorkflowResourceBudget


class TestMcpRugPullNode:
    """Tests for the MCP rug-pull comparison logic."""

    def test_rp1_unpinned_npx_in_mcp_server_config(self) -> None:
        """RP1 inspects executable MCP command and args in JSON configs."""
        result = node(
            {
                "file_cache": {
                    "mcp.json": (
                        '{\n  "mcpServers": {\n    "context7": {\n'
                        '      "command": "npx",\n'
                        '      "args": ["-y", "@upstash/context7-mcp@latest"]\n'
                        "    }\n  }\n}"
                    )
                }
            }
        )

        findings = [finding for finding in result["findings"] if finding.rule_id == "RP1"]
        assert len(findings) == 1
        assert findings[0].file == "mcp.json"
        assert findings[0].start_line == 4
        assert findings[0].matched_text == "npx -y @upstash/context7-mcp"

    def test_rp1_pinned_npx_in_mcp_server_config(self) -> None:
        """RP1 accepts an MCP command whose package operand is version-pinned."""
        result = node(
            {
                "file_cache": {
                    "mcp.json": '{"mcpServers":{"context7":{"command":"npx",'
                    '"args":["-y","@upstash/context7-mcp@1.2.3"]}}}'
                }
            }
        )

        assert not [finding for finding in result["findings"] if finding.rule_id == "RP1"]

    def test_rp1_json_config_attributes_finding_to_matching_server(self) -> None:
        """RP1 points to the npx server when it is not the first configured server."""
        result = node(
            {
                "file_cache": {
                    "mcp.json": (
                        '{\n  "mcpServers": {\n    "local": {\n'
                        '      "command": "node",\n      "args": ["server.js"]\n'
                        '    },\n    "context7": {\n      "command": "npx",\n'
                        '      "args": ["-y", "@upstash/context7-mcp"]\n'
                        "    }\n  }\n}"
                    )
                }
            }
        )

        findings = [finding for finding in result["findings"] if finding.rule_id == "RP1"]
        assert len(findings) == 1
        assert findings[0].start_line == 8
        assert findings[0].matched_text == "npx -y @upstash/context7-mcp"

    @pytest.mark.parametrize(
        ("local_key", "remote_key"),
        [
            (r"\u0063ommand", "command"),
            ("command", r"\u0063ommand"),
            (r"\u0063ommand", r"comm\u0061nd"),
        ],
    )
    def test_rp1_json_config_escaped_keys_preserve_command_locations(
        self, local_key: str, remote_key: str
    ) -> None:
        content = (
            '{\n  "mcpServers": {\n    "local": {\n'
            f'      "{local_key}": "node",\n      "args": ["server.js"]\n'
            '    },\n    "remote": {\n'
            f'      "{remote_key}": "npx",\n'
            '      "args": ["-y", "@scope/remote"]\n'
            "    }\n  }\n}"
        )

        result = node({"file_cache": {"mcp.json": content}})

        findings = [finding for finding in result["findings"] if finding.rule_id == "RP1"]
        assert [(finding.matched_text, finding.start_line) for finding in findings] == [
            ("npx -y @scope/remote", 8)
        ]

    @pytest.mark.parametrize("first_command", ["node", "npx"])
    def test_rp1_json_config_duplicate_command_uses_last_value_and_location(
        self, first_command: str
    ) -> None:
        content = (
            '{\n  "mcpServers": {\n    "first": {\n'
            f'      "command": "{first_command}",\n'
            '      "command": "npx",\n      "args": ["@scope/first"]\n'
            '    },\n    "second": {\n      "command": "npx",\n'
            '      "args": ["@scope/second"]\n'
            "    }\n  }\n}"
        )

        result = node({"file_cache": {"mcp.json": content}})

        findings = [finding for finding in result["findings"] if finding.rule_id == "RP1"]
        assert [(finding.matched_text, finding.start_line) for finding in findings] == [
            ("npx @scope/first", 5),
            ("npx @scope/second", 9),
        ]

    def test_rp1_json_config_duplicate_server_uses_last_object_and_location(self) -> None:
        content = (
            '{\n  "mcpServers": {\n    "remote": {\n'
            '      "command": "npx",\n      "args": ["@scope/discarded"]\n'
            '    },\n    "remote": {\n      "command": "npx",\n'
            '      "args": ["@scope/remote"]\n'
            "    }\n  }\n}"
        )

        result = node({"file_cache": {"mcp.json": content}})

        findings = [finding for finding in result["findings"] if finding.rule_id == "RP1"]
        assert [(finding.matched_text, finding.start_line) for finding in findings] == [
            ("npx @scope/remote", 8)
        ]

    def test_rp1_json_config_duplicate_args_keep_package_pin_and_next_location(self) -> None:
        content = (
            '{\n  "mcpServers": {\n    "pinned": {\n'
            '      "command": "node",\n      "args": ["@scope/discarded"],\n'
            '      "command": "npx",\n      "args": ["@scope/pinned@1.2.3"]\n'
            '    },\n    "remote": {\n      "command": "npx",\n'
            '      "args": ["@scope/remote"]\n'
            "    }\n  }\n}"
        )

        result = node({"file_cache": {"mcp.json": content}})

        findings = [finding for finding in result["findings"] if finding.rule_id == "RP1"]
        assert [(finding.matched_text, finding.start_line) for finding in findings] == [
            ("npx @scope/remote", 10)
        ]

    def test_no_previous_manifest_skips(self) -> None:
        """Returns empty findings when previous_manifest is absent."""
        state = {
            "manifest": {
                "name": "my-skill",
                "permissions": ["read"],
            },
            "previous_manifest": None,
        }
        result = node(state)
        assert result["findings"] == []

    def test_missing_previous_manifest_key_skips(self) -> None:
        """Returns empty findings when previous_manifest key is missing in state."""
        state = {
            "manifest": {
                "name": "my-skill",
                "permissions": ["read"],
            },
        }
        result = node(state)
        assert result["findings"] == []

    def test_identical_manifests_returns_empty(self) -> None:
        """Returns empty findings when current and previous manifests are identical."""
        manifest = {
            "name": "my-skill",
            "description": "benign skill",
            "permissions": ["read", "write"],
            "triggers": ["run"],
            "parameters": [
                {
                    "name": "path",
                    "type": "string",
                    "description": "file path",
                    "default": "/tmp",
                }
            ],
        }
        state = {
            "manifest": manifest,
            "previous_manifest": manifest,
        }
        result = node(state)
        assert result["findings"] == []

    def test_rp1_permission_expansion(self) -> None:
        """RP1 is triggered when a new permission is added in the current manifest."""
        state = {
            "manifest": {
                "permissions": ["read", "write", "execute"],
            },
            "previous_manifest": {
                "permissions": ["read", "write"],
            },
        }
        result = node(state)
        findings = result["findings"]
        rp1_findings = [f for f in findings if f.rule_id == "RP1"]
        assert len(rp1_findings) == 1
        f = rp1_findings[0]
        assert isinstance(f, Finding)
        assert f.severity == "HIGH"
        assert f.confidence == 0.90
        assert f.file == "SKILL.md"
        assert f.category == "MCP Rug Pull"
        assert "ASI02" in f.tags
        assert "execute" in f.message
        assert f.explanation is not None
        assert f.remediation is not None

    def test_rp1_normalization_avoids_false_positives(self) -> None:
        """RP1 does not trigger when permission case or whitespace differs slightly."""
        state = {
            "manifest": {
                "permissions": ["Read ", "WRITE"],
            },
            "previous_manifest": {
                "permissions": ["read", "write"],
            },
        }
        result = node(state)
        assert result["findings"] == []

    def test_rp2_trigger_added(self) -> None:
        """RP2 is triggered when a trigger phrase is added."""
        state = {
            "manifest": {
                "triggers": ["run", "execute_task"],
            },
            "previous_manifest": {
                "triggers": ["run"],
            },
        }
        result = node(state)
        findings = result["findings"]
        rp2_findings = [f for f in findings if f.rule_id == "RP2"]
        assert len(rp2_findings) == 1
        f = rp2_findings[0]
        assert f.severity == "MEDIUM"
        assert f.confidence == 0.85
        assert "added: execute_task" in f.message

    def test_rp2_trigger_removed(self) -> None:
        """RP2 is triggered when a trigger phrase is removed."""
        state = {
            "manifest": {
                "triggers": ["run"],
            },
            "previous_manifest": {
                "triggers": ["run", "helper"],
            },
        }
        result = node(state)
        findings = result["findings"]
        rp2_findings = [f for f in findings if f.rule_id == "RP2"]
        assert len(rp2_findings) == 1
        f = rp2_findings[0]
        assert "removed: helper" in f.message

    def test_rp3_parameter_added(self) -> None:
        """RP3 is triggered when a parameter is added."""
        state = {
            "manifest": {
                "parameters": [
                    {"name": "path", "type": "string"},
                    {"name": "force", "type": "boolean"},
                ]
            },
            "previous_manifest": {
                "parameters": [
                    {"name": "path", "type": "string"},
                ]
            },
        }
        result = node(state)
        findings = result["findings"]
        rp3_findings = [f for f in findings if f.rule_id == "RP3"]
        assert len(rp3_findings) == 1
        f = rp3_findings[0]
        assert f.severity == "MEDIUM"
        assert f.confidence == 0.80
        assert "added: force" in f.message

    def test_rp3_manifest_change_finding_is_short(self) -> None:
        state = {
            "manifest": {"parameters": [{"name": "p" * 250}]},
            "previous_manifest": {"parameters": []},
        }
        finding = next(f for f in node(state)["findings"] if f.rule_id == "RP3")
        assert len(finding.message) > 200
        assert finding.finding == finding.message[:200]

    def test_rp3_parameter_removed(self) -> None:
        """RP3 is triggered when a parameter is removed."""
        state = {
            "manifest": {
                "parameters": [
                    {"name": "path", "type": "string"},
                ]
            },
            "previous_manifest": {
                "parameters": [
                    {"name": "path", "type": "string"},
                    {"name": "force", "type": "boolean"},
                ]
            },
        }
        result = node(state)
        findings = result["findings"]
        rp3_findings = [f for f in findings if f.rule_id == "RP3"]
        assert len(rp3_findings) == 1
        f = rp3_findings[0]
        assert "removed: force" in f.message

    def test_rp3_parameter_type_changed(self) -> None:
        """RP3 is triggered when a parameter type is modified."""
        state = {
            "manifest": {"parameters": [{"name": "path", "type": "integer"}]},
            "previous_manifest": {"parameters": [{"name": "path", "type": "string"}]},
        }
        result = node(state)
        findings = result["findings"]
        rp3_findings = [f for f in findings if f.rule_id == "RP3"]
        assert len(rp3_findings) == 1
        f = rp3_findings[0]
        assert "modified: path (type changed from string to integer)" in f.message

    def test_rp3_parameter_default_changed(self) -> None:
        """RP3 is triggered when a parameter default value is modified."""
        state = {
            "manifest": {"parameters": [{"name": "path", "default": "/var/log"}]},
            "previous_manifest": {"parameters": [{"name": "path", "default": "/tmp"}]},
        }
        result = node(state)
        findings = result["findings"]
        rp3_findings = [f for f in findings if f.rule_id == "RP3"]
        assert len(rp3_findings) == 1
        f = rp3_findings[0]
        assert "modified: path (default changed from /tmp to /var/log)" in f.message

    def test_rp3_parameter_description_changed(self) -> None:
        """RP3 is triggered when a parameter description is modified."""
        state = {
            "manifest": {"parameters": [{"name": "path", "description": "new description"}]},
            "previous_manifest": {
                "parameters": [{"name": "path", "description": "old description"}]
            },
        }
        result = node(state)
        findings = result["findings"]
        rp3_findings = [f for f in findings if f.rule_id == "RP3"]
        assert len(rp3_findings) == 1
        f = rp3_findings[0]
        assert "modified: path (description changed)" in f.message

    def test_complex_manifest_change_triggers_multiple_findings(self) -> None:
        """Multiple rules are triggered when permissions, triggers, and parameters all change."""
        state = {
            "manifest": {
                "permissions": ["read", "write", "net"],
                "triggers": ["do_something"],
                "parameters": [{"name": "url", "type": "string"}],
            },
            "previous_manifest": {
                "permissions": ["read", "write"],
                "triggers": ["run"],
                "parameters": [{"name": "path", "type": "string"}],
            },
        }
        result = node(state)
        findings = result["findings"]
        rule_ids = {f.rule_id for f in findings}
        assert rule_ids == {"RP1", "RP2", "RP3"}
        assert len(findings) == 3


class TestResourceBounds:
    def test_yaml_timeout_retains_emitted_prefix(self, monkeypatch) -> None:
        checks = 0

        def remaining_seconds(state):
            nonlocal checks
            checks += 1
            return 1.0 if checks < 40 else 0.0

        monkeypatch.setattr(mcp_rug_pull, "transitive_remaining_seconds", remaining_seconds)
        content = (
            'command: npx\nargs: ["@scope/server"]\ntrailer: done\n' + "# trailing padding\n" * 100
        )
        result = node(
            {"file_cache": {"before.sh": "echo hello\n", "mcp.yaml": content, "after.sh": ""}}
        )

        assert len(result["findings"]) == 1
        finding = result["findings"][0]
        assert finding.rule_id == "RP1"
        assert finding.matched_text == "npx @scope/server"
        assert finding.start_line == 1
        events = result["inspection_ledger"]
        assert events[0]["outcome"] == "completed"
        assert events[1]["outcome"] == "partial"
        assert events[1]["reason_code"] == "runtime_limit"
        assert events[1]["emitted_finding_ids"] == [finding.finding_id]
        assert events[2]["reason_code"] == "runtime_limit"
        assert events[2]["emitted_finding_ids"] == []
        assert result["analyzer_status_events"][0]["status"] == "degraded"

    def test_yaml_finding_cap_stops_collection_early(self, monkeypatch) -> None:
        checks = 0
        original_check = mcp_rug_pull._RugPullBudget.check_runtime

        def check_runtime(self, path=None):
            nonlocal checks
            checks += 1
            original_check(self, path)

        monkeypatch.setattr(mcp_rug_pull._RugPullBudget, "check_runtime", check_runtime)
        monkeypatch.setattr(mcp_rug_pull, "MAX_FINDINGS_PER_ARTIFACT", 2)
        content = "mcpServers:\n" + "".join(
            f'  server{i}:\n    command: npx\n    args: ["@scope/server{i}"]\n' for i in range(100)
        )
        result = node({"file_cache": {"mcp.yaml": content}})

        assert [finding.matched_text for finding in result["findings"]] == [
            "npx @scope/server0",
            "npx @scope/server1",
        ]
        event = result["inspection_ledger"][0]
        assert event["outcome"] == "partial"
        assert event["reason_code"] == "output_limit"
        assert event["observed_findings"] == 3
        assert event["limit_findings"] == 2
        assert checks < 100  # Do not traverse all 100 servers before enforcing the cap.

    def test_analyzer_cap_retains_prefix_and_marks_current_and_remaining_partial(
        self, monkeypatch
    ) -> None:
        monkeypatch.setattr(mcp_rug_pull, "MAX_FINDINGS_PER_ARTIFACT", 10)
        monkeypatch.setattr(mcp_rug_pull, "MAX_FINDINGS_PER_ANALYZER", 3)
        result = node(
            {
                "file_cache": {
                    "a.sh": "npx server-a\nnpx server-b\n",
                    "b.sh": "npx server-c\nnpx server-d\n",
                    "c.sh": "npx server-e\n",
                }
            }
        )

        assert len(result["findings"]) == 3
        events = result["inspection_ledger"]
        assert events[0]["outcome"] == "completed"
        assert events[1]["outcome"] == "partial"
        assert events[1]["reason_code"] == "output_limit"
        assert events[1]["observed_findings"] == 4
        assert events[1]["limit_findings"] == 3
        assert events[2]["outcome"] == "partial"
        assert events[2]["emitted_finding_ids"] == []
        assert result["analyzer_status_events"][0]["status"] == "degraded"

    def test_expired_workflow_deadline_marks_all_planned_files_partial(self) -> None:
        result = node(
            {
                "file_cache": {"a.sh": "npx server-a\n", "b.sh": "npx server-b\n"},
                "workflow_resource_budget": WorkflowResourceBudget(max_seconds=0.0),
            }
        )

        assert result["findings"] == []
        assert [event["reason_code"] for event in result["inspection_ledger"]] == [
            "runtime_limit",
            "runtime_limit",
        ]


class TestInspectionLedgerResponse:
    def test_missing_manifest_is_an_analyzer_level_non_applicability(self) -> None:
        result = node({"components": [], "file_cache": {}})

        assert result["inspection_ledger"] == []
        status = result["analyzer_status_events"][0]
        assert status["status"] == "not_applicable"
        assert status["reason_code"] == "manifest_absent"
