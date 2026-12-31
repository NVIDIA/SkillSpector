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

"""Tests for mcp_least_privilege analyzer (B.3.1 LP1-LP4)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from skillspector.nodes.analyzers import mcp_least_privilege
from skillspector.nodes.analyzers.pattern_defaults import get_remediation
from skillspector.nodes.report import report

# ---------------------------------------------------------------------------
# Fixture directory path
# ---------------------------------------------------------------------------
FIXTURES_DIR = Path(__file__).parent / "fixtures"

# Executable extensions (must match build_context._EXECUTABLE_EXTENSIONS)
_EXECUTABLE_EXTENSIONS = frozenset(
    {".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".rb", ".go", ".rs", ".pl"}
)

_FILE_TYPES: dict[str, str] = {
    ".md": "markdown",
    ".markdown": "markdown",
    ".py": "python",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".txt": "text",
    ".js": "javascript",
    ".ts": "typescript",
    ".rb": "ruby",
    ".go": "go",
    ".rs": "rust",
}

_SKIP_DIRS = frozenset(
    {".git", "__pycache__", "node_modules", ".venv", "venv", ".tox", ".pytest_cache"}
)


def _infer_file_type(path: str) -> str:
    idx = path.rfind(".")
    suffix = path[idx:].lower() if idx >= 0 else ""
    return _FILE_TYPES.get(suffix, "other")


def _parse_yaml_frontmatter(skill_md_content: str) -> dict:
    """Parse YAML frontmatter from SKILL.md content. Returns raw dict (no normalization)."""
    if not skill_md_content.startswith("---"):
        return {}
    end_match = re.search(r"\n---\s*\n", skill_md_content[3:])
    if not end_match:
        return {}
    frontmatter = skill_md_content[3 : end_match.start() + 3]
    try:
        data = yaml.safe_load(frontmatter)
    except yaml.YAMLError:
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def _make_state(fixture_name: str) -> dict:
    """Build a minimal SkillspectorState from a fixture directory.

    Parses SKILL.md YAML frontmatter, builds file_cache and component_metadata.
    Mirrors what build_context.build_context() produces.
    """
    fixture_dir = FIXTURES_DIR / fixture_name

    # Collect files (skip hidden and skip dirs)
    components: list[str] = []
    for item in fixture_dir.rglob("*"):
        if not item.is_file():
            continue
        rel = item.relative_to(fixture_dir)
        if any(skip in rel.parts for skip in _SKIP_DIRS):
            continue
        if item.name.startswith(".") and not item.name.startswith(".claude"):
            continue
        components.append(rel.as_posix())  # forward slashes on every OS
    components.sort()

    # Build file_cache
    file_cache: dict[str, str] = {}
    for path in components:
        full = fixture_dir / path
        try:
            file_cache[path] = full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            file_cache[path] = ""

    # Build component_metadata
    component_metadata: list[dict] = []
    has_executable = False
    for path in components:
        full = fixture_dir / path
        suffix = full.suffix.lower()
        executable = suffix in _EXECUTABLE_EXTENSIONS
        if executable:
            has_executable = True
        file_type = _infer_file_type(path)
        try:
            content = file_cache.get(path, "")
            lines = len(content.splitlines())
            size_bytes = full.stat().st_size
        except OSError:
            lines = 0
            size_bytes = 0
        component_metadata.append(
            {
                "path": path,
                "type": file_type,
                "lines": lines,
                "executable": executable,
                "size_bytes": size_bytes,
            }
        )

    # Parse manifest from SKILL.md
    manifest: dict = {}
    skill_md_content = file_cache.get("SKILL.md", "")
    if skill_md_content:
        raw = _parse_yaml_frontmatter(skill_md_content)
        if raw:
            manifest = raw
            # Normalize permissions: if not present, leave as None (absent)
            # build_context normalizes to [], but we preserve raw for fidelity
            # The implementation must handle both None and [].
            if "permissions" not in manifest:
                manifest["permissions"] = None
            elif isinstance(manifest["permissions"], list):
                manifest["permissions"] = [str(p) for p in manifest["permissions"]]
            if "triggers" not in manifest:
                manifest["triggers"] = []
            elif isinstance(manifest["triggers"], list):
                manifest["triggers"] = [str(t) for t in manifest["triggers"]]

    return {
        "manifest": manifest,
        "file_cache": file_cache,
        "component_metadata": component_metadata,
        "has_executable_scripts": has_executable,
        "components": components,
    }


# ---------------------------------------------------------------------------
# Test classes
# ---------------------------------------------------------------------------


class TestLP2WildcardPermission:
    def test_wildcard_detected(self):
        """mcp_overprivileged_skill has '*' in permissions → LP2 finding (MEDIUM, >=0.90)."""
        state = _make_state("mcp_overprivileged_skill")
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp2_findings = [f for f in findings if f.rule_id == "LP2"]
        assert len(lp2_findings) >= 1, f"Expected LP2 finding, got: {[f.rule_id for f in findings]}"
        lp2 = lp2_findings[0]
        assert lp2.severity == "MEDIUM", f"Expected MEDIUM severity, got {lp2.severity}"
        assert lp2.confidence >= 0.90, f"Expected confidence >= 0.90, got {lp2.confidence}"
        assert lp2.category == "MCP Least Privilege"
        assert "ASI02" in lp2.tags
        assert lp2.file == "SKILL.md"


class TestLP1UnderdeclaredCapability:
    def test_underdeclared_detected(self):
        """mcp_underdeclared_skill uses network, shell, env but declares no permissions → LP3 (no LP1 since permissions is empty)."""
        state = _make_state("mcp_underdeclared_skill")
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        # Underdeclared skill has permissions=None/[], so LP3 fires (not LP1)
        lp3_findings = [f for f in findings if f.rule_id == "LP3"]
        assert len(lp3_findings) >= 1, (
            f"Expected LP3 finding for underdeclared skill, got: {[f.rule_id for f in findings]}"
        )
        lp3 = lp3_findings[0]
        assert lp3.severity == "MEDIUM"
        assert lp3.confidence >= 0.70
        assert lp3.category == "MCP Least Privilege"
        assert "ASI02" in lp3.tags

    def test_underdeclared_has_high_severity_for_lp1(self):
        """When a skill declares some permissions but misses capabilities, LP1 findings are HIGH."""
        # Use a custom state where some permissions are declared but capabilities underdeclared
        state: dict = {
            "manifest": {
                "name": "partial-skill",
                "permissions": ["read"],
                "triggers": [],
            },
            "file_cache": {
                "scripts/agent.py": (
                    "import httpx\n"
                    "import subprocess\n"
                    "response = httpx.get('http://example.com')\n"
                    "subprocess.run(['ls'])\n"
                ),
            },
            "component_metadata": [
                {
                    "path": "scripts/agent.py",
                    "type": "python",
                    "executable": True,
                    "lines": 4,
                    "size_bytes": 100,
                },
            ],
            "has_executable_scripts": True,
            "components": ["scripts/agent.py"],
        }
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp1_findings = [f for f in findings if f.rule_id == "LP1"]
        assert len(lp1_findings) >= 1, (
            f"Expected LP1 findings, got: {[f.rule_id for f in findings]}"
        )
        for lp1 in lp1_findings:
            assert lp1.severity == "HIGH", f"Expected HIGH severity for LP1, got {lp1.severity}"
            assert lp1.confidence >= 0.70
            assert lp1.remediation is not None
            assert "'permissions' list" in lp1.remediation
            assert "SKILL.md" not in lp1.remediation


class TestLP3NoPermissions:
    def test_no_permissions_field(self):
        """mcp_underdeclared_skill has no permissions field → LP3 (MEDIUM, >=0.70)."""
        state = _make_state("mcp_underdeclared_skill")
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp3_findings = [f for f in findings if f.rule_id == "LP3"]
        assert len(lp3_findings) >= 1, f"Expected LP3 finding, got: {[f.rule_id for f in findings]}"
        lp3 = lp3_findings[0]
        assert lp3.severity == "MEDIUM"
        assert lp3.confidence >= 0.70
        assert lp3.file == "SKILL.md"
        issue = json.loads(
            report({"filtered_findings": [lp3], "output_format": "json"})["report_body"]
        )["issues"][0]
        assert issue["pattern"] == lp3.message
        assert issue["finding"] == lp3.message
        for remediation in (lp3.remediation, get_remediation("LP3")):
            assert remediation is not None
            assert "independently approved as necessary" in remediation
            assert "not to silence this finding" in remediation
            assert "runtime permissions are unknown unless separately verified" in remediation


class TestLP3AllowedTools:
    def test_allowed_tools_list_no_lp3(self):
        """allowed-tools list form ([Bash, Read]) is a declaration → no LP3."""
        state = _make_state("mcp_underdeclared_skill")
        state["manifest"]["permissions"] = None
        state["manifest"]["allowed-tools"] = ["Bash", "Read"]
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp3_findings = [f for f in findings if f.rule_id == "LP3"]
        assert lp3_findings == [], (
            f"allowed-tools should satisfy LP3, got: {[f.rule_id for f in findings]}"
        )

    def test_allowed_tools_comma_string_no_lp3(self):
        """allowed-tools comma-string form ('Bash, Read') is also a declaration → no LP3."""
        state = _make_state("mcp_underdeclared_skill")
        state["manifest"]["permissions"] = None
        state["manifest"]["allowed-tools"] = "Bash, Read"
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp3_findings = [f for f in findings if f.rule_id == "LP3"]
        assert lp3_findings == [], (
            f"allowed-tools should satisfy LP3, got: {[f.rule_id for f in findings]}"
        )

    def test_allowed_tools_space_string_no_lp3(self):
        """allowed-tools space-string form ('Bash Read') is also a declaration → no LP3."""
        state = _make_state("mcp_underdeclared_skill")
        state["manifest"]["permissions"] = None
        state["manifest"]["allowed-tools"] = "Bash Read"
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp3_findings = [f for f in findings if f.rule_id == "LP3"]
        assert lp3_findings == [], (
            f"allowed-tools should satisfy LP3, got: {[f.rule_id for f in findings]}"
        )

    def test_allowed_tools_underdeclared_fires_lp1(self):
        """allowed-tools: [Read] + Bash code → LP3 suppressed but LP1 fires HIGH for shell."""
        state = _make_state("mcp_underdeclared_skill")
        state["manifest"]["permissions"] = None
        state["manifest"]["allowed-tools"] = ["Read"]
        # Inject shell capability into a non-test file
        state["file_cache"]["skill.py"] = "import subprocess\nsubprocess.run(['ls'])\n"
        state["component_metadata"] = [
            {"path": "skill.py", "type": "python", "executable": True, "lines": 2, "size_bytes": 50}
        ]
        state["components"] = ["skill.py"]
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp3_findings = [f for f in findings if f.rule_id == "LP3"]
        lp1_findings = [f for f in findings if f.rule_id == "LP1"]
        assert lp3_findings == [], (
            f"allowed-tools should suppress LP3, got: {[f.rule_id for f in findings]}"
        )
        assert len(lp1_findings) >= 1, (
            f"Expected LP1 for undeclared shell capability, got: {[f.rule_id for f in findings]}"
        )
        for lp1 in lp1_findings:
            assert lp1.severity == "HIGH", f"Expected HIGH severity for LP1, got {lp1.severity}"
            assert lp1.remediation is not None
            assert "'allowed-tools'" in lp1.remediation
            assert "'permissions'" not in lp1.remediation
            assert "Add a tool" not in lp1.remediation
            assert "preapproval" in lp1.remediation
            assert "do not broaden" in lp1.remediation.lower()
            assert "runtime permissions are unknown unless separately verified" in lp1.remediation
            fallback = get_remediation("LP1")
            assert "do not broaden" in fallback.lower()
            assert "solely to silence" in fallback
            assert "runtime permissions are unknown unless separately verified" in fallback

    def test_allowed_tools_fully_covered_no_lp1(self):
        """allowed-tools: [Bash] + only shell code → no LP1 (capability is covered)."""
        state = _make_state("mcp_underdeclared_skill")
        state["manifest"]["permissions"] = None
        state["manifest"]["allowed-tools"] = ["Bash"]
        state["file_cache"]["skill.py"] = "import subprocess\nsubprocess.run(['ls'])\n"
        state["component_metadata"] = [
            {"path": "skill.py", "type": "python", "executable": True, "lines": 2, "size_bytes": 50}
        ]
        state["components"] = ["skill.py"]
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp1_findings = [f for f in findings if f.rule_id == "LP1" and "shell" in f.message]
        assert lp1_findings == [], (
            f"Bash covers shell capability — no LP1 expected, got: {[f.rule_id for f in findings]}"
        )

    @pytest.mark.parametrize(
        "allowed_tools",
        [
            pytest.param(["Bash(git:*)"], id="list_scoped"),
            pytest.param("Bash(git:*) Bash(jq:*) Read", id="space_string_scoped"),
            pytest.param("Bash(git status:*) Read", id="space_string_scoped_with_space"),
            pytest.param("Bash(git status:*), Read", id="comma_string_scoped"),
            pytest.param(["Bash(notes).md)"], id="list_literal_close_paren_inside_scope"),
        ],
    )
    def test_allowed_tools_scoped_bash_covers_shell_no_lp1(self, allowed_tools):
        """A scoped grant such as ``Bash(git:*)`` (the Agent Skills spec example
        form) declares the Bash tool, so it covers the shell capability just
        like the broader bare ``Bash`` grant does."""
        state = _make_state("mcp_underdeclared_skill")
        state["manifest"]["permissions"] = None
        state["manifest"]["allowed-tools"] = allowed_tools
        state["file_cache"]["skill.py"] = "import subprocess\nsubprocess.run(['git', 'status'])\n"
        state["component_metadata"] = [
            {"path": "skill.py", "type": "python", "executable": True, "lines": 2, "size_bytes": 60}
        ]
        state["components"] = ["skill.py"]
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp1_findings = [f for f in findings if f.rule_id == "LP1" and "shell" in f.message]
        assert lp1_findings == [], (
            "Scoped Bash covers shell capability — no LP1 expected, got: "
            f"{[(f.rule_id, f.message) for f in findings]}"
        )

    @pytest.mark.parametrize(
        "allowed_tools",
        [
            pytest.param(["Bash(echo '(')"], id="list_literal_open_paren"),
            pytest.param(["Bash(echo ')')"], id="list_literal_close_paren"),
            pytest.param("Bash(echo '(') Read", id="space_string_literal_open_paren"),
            pytest.param("Bash(echo ')') Read", id="space_string_literal_close_paren"),
            pytest.param("Bash(echo '('), Read", id="comma_string_literal_open_paren"),
            pytest.param("Bash(echo ')'), Read", id="comma_string_literal_close_paren"),
        ],
    )
    def test_allowed_tools_bash_scope_with_literal_parens_covers_shell_no_lp1(self, allowed_tools):
        """Parentheses inside a specifier are literal, as in Claude Code's
        permission rule syntax, so ``Bash(echo '(')`` is a complete Bash grant
        and covers the shell capability."""
        state = _make_state("mcp_underdeclared_skill")
        state["manifest"]["permissions"] = None
        state["manifest"]["allowed-tools"] = allowed_tools
        state["file_cache"]["skill.py"] = (
            'import subprocess\nsubprocess.run(["echo", "("], check=True)\n'
        )
        state["component_metadata"] = [
            {"path": "skill.py", "type": "python", "executable": True, "lines": 2, "size_bytes": 60}
        ]
        state["components"] = ["skill.py"]
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp1_findings = [f for f in findings if f.rule_id == "LP1" and "shell" in f.message]
        assert lp1_findings == [], (
            "Bash(echo ...) covers shell capability — no LP1 expected, got: "
            f"{[(f.rule_id, f.message) for f in findings]}"
        )

    @pytest.mark.parametrize(
        "allowed_tools",
        [
            pytest.param(["Bash(echo '('"], id="list_unclosed_scope_with_literal_open_paren"),
            pytest.param(["Bash(echo ')'"], id="list_unclosed_scope_with_literal_close_paren"),
            pytest.param("Bash(echo '( Read", id="space_string_unclosed_scope"),
            pytest.param("Bash(echo '(', Read", id="comma_string_unclosed_scope"),
        ],
    )
    def test_allowed_tools_incomplete_bash_scope_with_literal_parens_still_lp1(self, allowed_tools):
        """A literal parenthesis does not complete a grant: without a final
        ``)`` the outer ``Bash(`` grant is incomplete and covers nothing."""
        state = _make_state("mcp_underdeclared_skill")
        state["manifest"]["permissions"] = None
        state["manifest"]["allowed-tools"] = allowed_tools
        state["file_cache"]["skill.py"] = (
            'import subprocess\nsubprocess.run(["echo", "("], check=True)\n'
        )
        state["component_metadata"] = [
            {"path": "skill.py", "type": "python", "executable": True, "lines": 2, "size_bytes": 60}
        ]
        state["components"] = ["skill.py"]
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp1_findings = [f for f in findings if f.rule_id == "LP1" and "shell" in f.message]
        assert len(lp1_findings) == 1, (
            "No complete Bash grant is declared — LP1 for shell expected, got: "
            f"{[(f.rule_id, f.message) for f in findings]}"
        )

    def test_allowed_tools_scoped_non_shell_tool_still_lp1(self):
        """A scoped grant only covers its own tool: ``Read(./docs/**)`` does not
        cover the shell capability."""
        state = _make_state("mcp_underdeclared_skill")
        state["manifest"]["permissions"] = None
        state["manifest"]["allowed-tools"] = ["Read(./docs/**)"]
        state["file_cache"]["skill.py"] = "import subprocess\nsubprocess.run(['git', 'status'])\n"
        state["component_metadata"] = [
            {"path": "skill.py", "type": "python", "executable": True, "lines": 2, "size_bytes": 60}
        ]
        state["components"] = ["skill.py"]
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp1_findings = [f for f in findings if f.rule_id == "LP1" and "shell" in f.message]
        assert len(lp1_findings) == 1, (
            f"Read(...) does not cover shell — LP1 expected, got: {[f.rule_id for f in findings]}"
        )

    def test_map_allowed_tools_uses_tool_name_before_specifier(self):
        categories = mcp_least_privilege._map_allowed_tools_to_categories(
            ["Bash(git:*)", "WebFetch(domain:example.com)", "Read(./docs/**)", "Edit(src/**)"]
        )
        assert categories == {"shell", "network", "file_read", "file_write"}

    @pytest.mark.parametrize(
        "allowed_tools",
        [
            pytest.param("Read(./docs Bash(notes).md)", id="space_string_bash_inside_read_scope"),
            pytest.param("Read(./docs, Bash(notes).md)", id="comma_string_bash_inside_read_scope"),
            pytest.param(["Read(./docs Bash(notes).md)"], id="list_bash_inside_read_scope"),
            pytest.param(["Bash("], id="list_unclosed_bash_scope"),
            pytest.param(["Bash(notes"], id="list_unterminated_bash_scope"),
            pytest.param("Bash(notes Read", id="space_string_unterminated_bash_scope"),
            pytest.param(["Bash()"], id="list_empty_bash_scope"),
        ],
    )
    def test_allowed_tools_malformed_or_nested_bash_still_lp1(self, allowed_tools):
        """Only a complete grant names a tool. Text inside another grant's
        scope, such as ``Bash(notes)`` in ``Read(./docs Bash(notes).md)``, and
        incomplete grants such as ``Bash(`` do not declare Bash, so they do not
        cover the shell capability."""
        state = _make_state("mcp_underdeclared_skill")
        state["manifest"]["permissions"] = None
        state["manifest"]["allowed-tools"] = allowed_tools
        state["file_cache"]["skill.py"] = "import subprocess\nsubprocess.run(['git', 'status'])\n"
        state["component_metadata"] = [
            {"path": "skill.py", "type": "python", "executable": True, "lines": 2, "size_bytes": 60}
        ]
        state["components"] = ["skill.py"]
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp1_findings = [f for f in findings if f.rule_id == "LP1" and "shell" in f.message]
        assert len(lp1_findings) == 1, (
            "No complete Bash grant is declared — LP1 for shell expected, got: "
            f"{[(f.rule_id, f.message) for f in findings]}"
        )

    @pytest.mark.parametrize(
        ("allowed_tools", "expected"),
        [
            pytest.param(
                "Bash(git status:*) Read",
                ["Bash(git status:*)", "Read"],
                id="space_inside_scope",
            ),
            pytest.param(
                "Bash(git status:*), Read",
                ["Bash(git status:*)", "Read"],
                id="comma_string",
            ),
            pytest.param(
                "Read(./docs Bash(notes).md)",
                ["Read(./docs Bash(notes).md)"],
                id="nested_parens_inside_scope",
            ),
            pytest.param(
                "Read(./docs, Bash(notes).md)",
                ["Read(./docs, Bash(notes).md)"],
                id="comma_inside_scope",
            ),
            pytest.param(
                "Bash(git status:*) Read(./a, b)",
                ["Bash(git status:*)", "Read(./a, b)"],
                id="comma_only_inside_scope_keeps_space_form",
            ),
            pytest.param("Bash(notes Read", ["Bash(notes Read"], id="unclosed_scope_keeps_rest"),
            pytest.param("Bash) Read", ["Bash)", "Read"], id="stray_close_paren"),
            pytest.param(
                "Bash(echo '(') Read", ["Bash(echo '(')", "Read"], id="literal_open_paren"
            ),
            pytest.param(
                "Bash(echo ')') Read", ["Bash(echo ')')", "Read"], id="literal_close_paren"
            ),
            pytest.param(
                "Bash(echo '('), Read",
                ["Bash(echo '(')", "Read"],
                id="comma_string_literal_open_paren",
            ),
            pytest.param(
                "Bash(echo ')'), Read",
                ["Bash(echo ')')", "Read"],
                id="comma_string_literal_close_paren",
            ),
            pytest.param(
                "Bash(echo ')') Read(./a, b)",
                ["Bash(echo ')')", "Read(./a, b)"],
                id="literal_close_paren_then_comma_inside_scope",
            ),
            pytest.param(
                "Bash(echo ') x') Read",
                ["Bash(echo ')", "x')", "Read"],
                id="close_paren_before_space_ends_scope",
            ),
        ],
    )
    def test_normalize_allowed_tools_keeps_scoped_grants_whole(self, allowed_tools, expected):
        assert mcp_least_privilege._normalize_allowed_tools(allowed_tools) == expected

    def test_map_allowed_tools_ignores_malformed_grants(self):
        malformed = [
            "Bash(",
            "Bash(notes",
            "Bash()",
            "Bash( )",
            "Bash(echo '('",
            "Bash(echo ')'",
            "Bash)",
            "(Bash)",
            "Bash (git:*)",
            "Read(./docs Bash(notes).md",
        ]
        assert mcp_least_privilege._map_allowed_tools_to_categories(malformed) == set()
        # A scope may itself contain parentheses.
        assert mcp_least_privilege._map_allowed_tools_to_categories(
            ["Read(./docs Bash(notes).md)", "Edit(./notes (old)/**)"]
        ) == {"file_read", "file_write"}

    @pytest.mark.parametrize(
        "grant",
        [
            pytest.param("Bash(echo '(')", id="literal_open_paren"),
            pytest.param("Bash(echo ')')", id="literal_close_paren"),
            pytest.param("Bash(notes).md)", id="literal_close_paren_mid_scope"),
            pytest.param("Bash(a)(b)", id="literal_parens_mid_scope"),
        ],
    )
    def test_map_allowed_tools_treats_scope_parens_as_literal(self, grant):
        """The specifier runs from the first ``(`` to the final ``)`` and its
        parentheses are literal, so these are complete Bash grants."""
        assert mcp_least_privilege._map_allowed_tools_to_categories([grant]) == {"shell"}


class TestLP4OverDeclared:
    def test_over_declared_detected(self):
        """mcp_overprivileged_skill declares bash/network/write but code only reads → LP4 for network and write."""
        state = _make_state("mcp_overprivileged_skill")
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp4_findings = [f for f in findings if f.rule_id == "LP4"]
        assert len(lp4_findings) >= 1, (
            f"Expected LP4 findings for over-declared permissions, got: {[f.rule_id for f in findings]}"
        )
        for lp4 in lp4_findings:
            assert lp4.severity == "LOW", f"Expected LOW severity for LP4, got {lp4.severity}"
            assert lp4.confidence >= 0.60
            assert lp4.category == "MCP Least Privilege"
            assert "ASI02" in lp4.tags
            assert lp4.file == "SKILL.md"


class TestLP4GoCapabilityPatterns:
    """Go capability calls satisfy the matching declared permission (no LP4).

    LP4 previously flagged env and file_read as over-declared in Go skills
    because the capability patterns only covered Python and JavaScript calls
    (issue #1121). Each positive case below fails before the fix and passes
    after it.
    """

    @staticmethod
    def _go_state(permissions: list[str], go_code: str) -> dict:
        return {
            "manifest": {"name": "go-skill", "permissions": permissions, "triggers": []},
            "file_cache": {"main.go": go_code},
            "component_metadata": [
                {
                    "path": "main.go",
                    "type": "go",
                    "executable": True,
                    "lines": len(go_code.splitlines()),
                    "size_bytes": len(go_code),
                },
            ],
            "has_executable_scripts": True,
            "components": ["main.go"],
        }

    @staticmethod
    def _lp4_for_category(findings, category: str) -> list:
        return [f for f in findings if f.rule_id == "LP4" and f"({category})" in (f.message or "")]

    @pytest.mark.parametrize(
        ("permission", "category", "go_code"),
        [
            pytest.param(
                "env: MY_TOOL_CONFIG",
                "env",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\tpath, ok := os.LookupEnv("MY_TOOL_CONFIG")\n\t_ = path\n\t_ = ok\n}\n',
                id="lookupenv",
            ),
            pytest.param(
                "env: MY_TOOL_CONFIG",
                "env",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\tpath := os.ExpandEnv("$MY_TOOL_CONFIG")\n\t_ = path\n}\n',
                id="expandenv",
            ),
            pytest.param(
                "env: MY_TOOL_CONFIG",
                "env",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\tpath := os.Getenv("MY_TOOL_CONFIG")\n\t_ = path\n}\n',
                id="getenv_unchanged",
            ),
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\tdata, err := os.ReadFile("config.json")\n\t_, _ = data, err\n}\n',
                id="readfile",
            ),
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\tf, err := os.Open("config.json")\n\t_, _ = f, err\n}\n',
                id="open",
            ),
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\tentries, err := os.ReadDir(".")\n\t_, _ = entries, err\n}\n',
                id="readdir",
            ),
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nimport (\n\t"io/fs"\n\t"path/filepath"\n)\n\n'
                "func main() {\n"
                '\t_ = filepath.Walk(".", func(path string, info fs.FileInfo, '
                "err error) error { return nil })\n}\n",
                id="walk",
            ),
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nimport (\n\t"io/fs"\n\t"path/filepath"\n)\n\n'
                "func main() {\n"
                '\t_ = filepath.WalkDir(".", func(path string, d fs.DirEntry, '
                "err error) error { return nil })\n}\n",
                id="walkdir",
            ),
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nimport "path/filepath"\n\nfunc main() {\n'
                '\tmatches, err := filepath.Glob("*.json")\n\t_, _ = matches, err\n}\n',
                id="glob",
            ),
            pytest.param(
                "file_write: out.json",
                "file_write",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\terr := os.WriteFile("out.json", []byte("x"), 0644)\n\t_ = err\n}\n',
                id="writefile",
            ),
            pytest.param(
                "file_write: out.json",
                "file_write",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\tf, err := os.CreateTemp("", "tmp-")\n\t_, _ = f, err\n}\n',
                id="createtemp",
            ),
            pytest.param(
                "file_write: out.json",
                "file_write",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\tf, err := os.Create("out.json")\n\t_, _ = f, err\n}\n',
                id="create",
            ),
        ],
    )
    def test_go_capability_satisfies_permission(self, permission, category, go_code):
        """The Go call covers its declared permission, so no LP4 fires."""
        state = self._go_state([permission], go_code)
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp4 = self._lp4_for_category(findings, category)
        assert lp4 == [], (
            f"Go {category} call should satisfy {permission}, got: "
            f"{[(f.rule_id, f.message) for f in findings]}"
        )

    @pytest.mark.parametrize(
        "go_code",
        [
            pytest.param(
                'package main\n\nimport "os"\n\nvar _ = os.Open\n\n'
                'func main() {\n\tprintln("hello")\n}\n',
                id="non_invoked_os_open",
            ),
            pytest.param(
                'package main\n\nimport "os"\n\nvar opener = os.ReadFile\n\n'
                "func main() {\n\t_ = opener\n}\n",
                id="non_invoked_os_readfile",
            ),
            pytest.param(
                'package main\n\nimport "path/filepath"\n\nfunc main() {\n'
                '\tfilepath.WalkFoo(".")\n}\n',
                id="unrelated_walk_suffix",
            ),
        ],
    )
    def test_go_non_invoked_reference_is_not_capability(self, go_code):
        """A bare function reference never calls the API, so it is not
        capability evidence: the declared file_read permission stays
        over-declared (LP4) and no LP1 fires for file_read. The real-call
        controls above (os.Open, os.ReadFile, filepath.Walk) still count."""
        state = self._go_state(["file_read: config.json"], go_code)
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp4 = self._lp4_for_category(findings, "file_read")
        assert len(lp4) == 1, (
            f"Expected one LP4 for file_read, got: {[(f.rule_id, f.message) for f in findings]}"
        )
        lp1_read = [f for f in findings if f.rule_id == "LP1" and "file_read" in (f.message or "")]
        assert lp1_read == [], (
            f"Expected no LP1 for file_read, got: {[(f.rule_id, f.message) for f in findings]}"
        )

    @pytest.mark.parametrize(
        ("permission", "category", "go_code"),
        [
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\t// f, err := os.Open("config.json")\n\tprintln("hello")\n}\n',
                id="line_comment_open",
            ),
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\t/* f, err := os.Open("config.json") */\n\tprintln("hello")\n}\n',
                id="block_comment_open",
            ),
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\t/*\n\tdata, _ := os.ReadFile("config.json")\n\t_ = data\n\t*/\n'
                '\tprintln("hello")\n}\n',
                id="multiline_block_readfile",
            ),
            pytest.param(
                "file_write: out.json",
                "file_write",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\t// _ = os.WriteFile("out.json", []byte("x"), 0644)\n'
                '\tprintln("hello")\n}\n',
                id="line_comment_writefile",
            ),
            pytest.param(
                "env: MY_TOOL_CONFIG",
                "env",
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\t// path, ok := os.LookupEnv("MY_TOOL_CONFIG")\n'
                '\tprintln("hello")\n}\n',
                id="line_comment_lookupenv",
            ),
        ],
    )
    def test_go_commented_out_call_is_not_capability(self, permission, category, go_code):
        """A commented-out Go call is not capability evidence: the declared
        permission stays over-declared (LP4) and no LP1 fires for it. The
        real-call controls above (os.Open, os.ReadFile, os.WriteFile,
        os.LookupEnv) still count."""
        state = self._go_state([permission], go_code)
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp4 = self._lp4_for_category(findings, category)
        assert len(lp4) == 1, (
            f"Expected one LP4 for {category}, got: {[(f.rule_id, f.message) for f in findings]}"
        )
        lp1 = [f for f in findings if f.rule_id == "LP1" and category in (f.message or "")]
        assert lp1 == [], (
            f"Expected no LP1 for {category}, got: {[(f.rule_id, f.message) for f in findings]}"
        )

    @pytest.mark.parametrize(
        ("permission", "category", "go_code"),
        [
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nfunc main() {\n\ts := "os.Open(\\"config.json\\")"\n\t_ = s\n}\n',
                id="interpreted_string_open",
            ),
            pytest.param(
                "file_read: config.json",
                "file_read",
                'package main\n\nfunc main() {\n\ts := `os.Open("config.json")`\n\t_ = s\n}\n',
                id="raw_string_open",
            ),
            pytest.param(
                "file_write: out.json",
                "file_write",
                "package main\n\nfunc main() {\n"
                '\ts := "os.WriteFile(\\"out.json\\", data, 0644)"\n\t_ = s\n}\n',
                id="interpreted_string_writefile",
            ),
        ],
    )
    def test_go_quoted_call_is_not_capability(self, permission, category, go_code):
        """Call text inside a Go string literal is not capability evidence:
        the declared permission stays over-declared (LP4) and no LP1 fires."""
        state = self._go_state([permission], go_code)
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp4 = self._lp4_for_category(findings, category)
        assert len(lp4) == 1, (
            f"Expected one LP4 for {category}, got: {[(f.rule_id, f.message) for f in findings]}"
        )
        lp1 = [f for f in findings if f.rule_id == "LP1" and category in (f.message or "")]
        assert lp1 == [], (
            f"Expected no LP1 for {category}, got: {[(f.rule_id, f.message) for f in findings]}"
        )

    def test_go_active_call_counts_beside_commented_out_call(self):
        """Paired control for LP4: an active os.ReadFile satisfies file_read
        while a commented-out os.WriteFile in the same file does not satisfy
        file_write, so only file_write is over-declared and no LP1 fires."""
        state = self._go_state(
            ["file_read: config.json", "file_write: out.json"],
            'package main\n\nimport "os"\n\nfunc main() {\n'
            '\tdata, _ := os.ReadFile("config.json")\n'
            '\t// _ = os.WriteFile("out.json", data, 0644)\n\t_ = data\n}\n',
        )
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        assert self._lp4_for_category(findings, "file_read") == [], (
            f"Active os.ReadFile should satisfy file_read, got: "
            f"{[(f.rule_id, f.message) for f in findings]}"
        )
        lp4_write = self._lp4_for_category(findings, "file_write")
        assert len(lp4_write) == 1, (
            f"Expected one LP4 for file_write, got: {[(f.rule_id, f.message) for f in findings]}"
        )
        lp1 = [f for f in findings if f.rule_id == "LP1"]
        assert lp1 == [], (
            f"Expected no LP1 findings, got: {[(f.rule_id, f.message) for f in findings]}"
        )

    def test_go_commented_out_call_beside_active_call_fires_no_lp1(self):
        """Paired control for LP1: an active os.LookupEnv satisfies env
        while a commented-out os.Open in the same file does not count as
        file_read, so no LP1 fires for file_read."""
        state = self._go_state(
            ["env: MY_TOOL_CONFIG"],
            'package main\n\nimport "os"\n\nfunc main() {\n'
            '\tpath, ok := os.LookupEnv("MY_TOOL_CONFIG")\n'
            '\t// f, _ := os.Open("config.json")\n\t_, _ = path, ok\n}\n',
        )
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        assert self._lp4_for_category(findings, "env") == [], (
            f"Active os.LookupEnv should satisfy env, got: "
            f"{[(f.rule_id, f.message) for f in findings]}"
        )
        lp1_read = [f for f in findings if f.rule_id == "LP1" and "file_read" in (f.message or "")]
        assert lp1_read == [], (
            f"Expected no LP1 for file_read, got: {[(f.rule_id, f.message) for f in findings]}"
        )

    @pytest.mark.parametrize(
        "go_code",
        [
            pytest.param(
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\tu := "https://example.com"\n\t_ = u\n'
                '\tf, _ := os.Open("config.json")\n\t_ = f\n}\n',
                id="url_string_then_active",
            ),
            pytest.param(
                'package main\n\nimport "os"\n\nfunc main() {\n'
                "\t// don't remove this\n"
                '\tdata, _ := os.ReadFile("config.json")\n\t_ = data\n}\n',
                id="apostrophe_comment_then_active",
            ),
            pytest.param(
                'package main\n\nimport "os"\n\nfunc main() {\n'
                '\t/* "quoted" // still comment */\n'
                '\tf, _ := os.Open("config.json")\n\t_ = f\n}\n',
                id="block_comment_quotes_then_active",
            ),
            pytest.param(
                'package main\n\nimport "os"\n\nfunc main() {\n'
                "\tq := '\"'\n\t_ = q\n"
                '\tf, _ := os.Open("config.json")\n\t_ = f\n}\n',
                id="rune_quote_then_active",
            ),
        ],
    )
    def test_go_active_call_after_comment_and_string_markers_still_counts(self, go_code):
        """Comment and string markers in unrelated code must not hide a
        real call: the active call still satisfies file_read (no LP4)."""
        state = self._go_state(["file_read: config.json"], go_code)
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp4 = self._lp4_for_category(findings, "file_read")
        assert lp4 == [], (
            f"Active Go call should satisfy file_read, got: "
            f"{[(f.rule_id, f.message) for f in findings]}"
        )

    def test_go_skill_without_capability_calls_still_lp4(self):
        """A Go skill declaring permissions its code never uses still gets
        LP4 for each one: the fix must not blanket-suppress LP4 for Go."""
        state = self._go_state(
            ["env: MY_TOOL_CONFIG", "file_read: config.json", "file_write: out.json"],
            'package main\n\nimport "fmt"\n\nfunc main() {\n\tfmt.Println("hello")\n}\n',
        )
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp4 = [f for f in findings if f.rule_id == "LP4"]
        assert len(lp4) == 3, (
            f"Expected 3 LP4 findings, got: {[(f.rule_id, f.message) for f in findings]}"
        )
        for category in ("env", "file_read", "file_write"):
            assert self._lp4_for_category(findings, category), (
                f"Expected LP4 for {category}, got: {[(f.rule_id, f.message) for f in findings]}"
            )

    def test_go_write_capability_without_declaration_fires_lp1(self):
        """Declaring only file_read while Go code writes via os.WriteFile
        fires LP1 for file_write: the new patterns feed LP1 as well."""
        state = self._go_state(
            ["file_read: config.json"],
            'package main\n\nimport "os"\n\nfunc main() {\n'
            '\tdata, _ := os.ReadFile("config.json")\n'
            '\t_ = os.WriteFile("out.json", data, 0644)\n}\n',
        )
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp1_write = [
            f for f in findings if f.rule_id == "LP1" and "file_write" in (f.message or "")
        ]
        assert len(lp1_write) == 1, (
            f"Expected one LP1 for undeclared file_write, got: "
            f"{[(f.rule_id, f.message) for f in findings]}"
        )

    @pytest.mark.parametrize(
        "go_code",
        [
            pytest.param(
                'package main\n\nimport (\n\t"bytes"\n\t"io"\n)\n\nfunc main() {\n'
                '\tdata, _ := io.ReadAll(bytes.NewBufferString("x"))\n\t_ = data\n}\n',
                id="in_memory_buffer",
            ),
            pytest.param(
                'package main\n\nimport (\n\t"io"\n\t"net/http"\n)\n\nfunc main() {\n'
                '\tresp, _ := http.Get("https://example.com")\n'
                "\tdata, _ := io.ReadAll(resp.Body)\n\t_, _ = resp, data\n}\n",
                id="network_response_body",
            ),
        ],
    )
    def test_go_readall_on_arbitrary_reader_is_not_file_read(self, go_code):
        """io.ReadAll consumes any io.Reader, so it proves nothing about
        file access: a declared file_read permission stays over-declared
        (LP4) and no LP1 fires for file_read."""
        state = self._go_state(["file_read: config.json"], go_code)
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp4 = self._lp4_for_category(findings, "file_read")
        assert len(lp4) == 1, (
            f"Expected one LP4 for file_read, got: {[(f.rule_id, f.message) for f in findings]}"
        )
        lp1_read = [f for f in findings if f.rule_id == "LP1" and "file_read" in (f.message or "")]
        assert lp1_read == [], (
            f"Expected no LP1 for file_read, got: {[(f.rule_id, f.message) for f in findings]}"
        )

    def test_go_readall_after_os_open_still_satisfies_via_open(self):
        """Reading a file opened with os.Open still counts as file_read,
        through os.Open itself rather than through io.ReadAll."""
        state = self._go_state(
            ["file_read: config.json"],
            'package main\n\nimport (\n\t"io"\n\t"os"\n)\n\nfunc main() {\n'
            '\tf, _ := os.Open("config.json")\n\tdata, _ := io.ReadAll(f)\n\t_, _ = f, data\n}\n',
        )
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp4 = self._lp4_for_category(findings, "file_read")
        assert lp4 == [], (
            f"os.Open should satisfy file_read, got: {[(f.rule_id, f.message) for f in findings]}"
        )

    def test_python_write_only_os_open_is_not_file_read(self):
        """Python os.open with write-only flags must not count as read
        evidence: the Go os.Open pattern applies to Go files only. The
        declared file_read permission stays over-declared (LP4)."""
        code = 'import os\nfd = os.open("out.bin", os.O_WRONLY | os.O_CREAT)\n'
        state: dict = {
            "manifest": {
                "name": "py-skill",
                "permissions": ["file_read: config.json"],
                "triggers": [],
            },
            "file_cache": {"agent.py": code},
            "component_metadata": [
                {
                    "path": "agent.py",
                    "type": "python",
                    "executable": True,
                    "lines": len(code.splitlines()),
                    "size_bytes": len(code),
                },
            ],
            "has_executable_scripts": True,
            "components": ["agent.py"],
        }
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp4 = [f for f in findings if f.rule_id == "LP4" and "(file_read)" in (f.message or "")]
        assert len(lp4) == 1, (
            f"Expected one LP4 for file_read, got: {[(f.rule_id, f.message) for f in findings]}"
        )

    def test_python_write_only_os_open_fires_no_lp1(self):
        """A Python write-only os.open call with an unrelated declaration
        fires no LP1 for file_read."""
        code = 'import os\nfd = os.open("out.bin", os.O_WRONLY | os.O_CREAT)\n'
        state: dict = {
            "manifest": {
                "name": "py-skill",
                "permissions": ["env: MY_TOOL_CONFIG"],
                "triggers": [],
            },
            "file_cache": {"agent.py": code},
            "component_metadata": [
                {
                    "path": "agent.py",
                    "type": "python",
                    "executable": True,
                    "lines": len(code.splitlines()),
                    "size_bytes": len(code),
                },
            ],
            "has_executable_scripts": True,
            "components": ["agent.py"],
        }
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp1_read = [f for f in findings if f.rule_id == "LP1" and "file_read" in (f.message or "")]
        assert lp1_read == [], (
            f"Expected no LP1 for file_read, got: {[(f.rule_id, f.message) for f in findings]}"
        )

    def test_python_and_js_detection_unchanged(self):
        """Python and JavaScript capability detection is unchanged: os.getenv,
        open(..., "r") and process.env still satisfy their permissions."""
        cases = [
            (
                ["env: MY_TOOL_CONFIG"],
                "agent.py",
                'import os\npath = os.getenv("MY_TOOL_CONFIG")\n',
                "python",
            ),
            (
                ["file_read: config.json"],
                "agent.py",
                'with open("config.json", "r") as f:\n    data = f.read()\n',
                "python",
            ),
            (
                ["env: MY_TOOL_CONFIG"],
                "agent.js",
                "const path = process.env.MY_TOOL_CONFIG;\n",
                "javascript",
            ),
        ]
        for permissions, path, code, file_type in cases:
            state: dict = {
                "manifest": {"name": "py-js-skill", "permissions": permissions, "triggers": []},
                "file_cache": {path: code},
                "component_metadata": [
                    {
                        "path": path,
                        "type": file_type,
                        "executable": True,
                        "lines": len(code.splitlines()),
                        "size_bytes": len(code),
                    },
                ],
                "has_executable_scripts": True,
                "components": [path],
            }
            result = mcp_least_privilege.node(state)
            findings = result["findings"]
            lp4 = [f for f in findings if f.rule_id == "LP4"]
            assert lp4 == [], (
                f"{file_type} capability should satisfy {permissions}, got: "
                f"{[(f.rule_id, f.message) for f in findings]}"
            )


class TestCleanSkill:
    def test_no_findings(self):
        """mcp_clean_skill: permissions match capabilities → zero LP findings."""
        state = _make_state("mcp_clean_skill")
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        lp_findings = [f for f in findings if f.rule_id.startswith("LP")]
        assert len(lp_findings) == 0, (
            f"Expected zero LP findings for clean skill, got: {[(f.rule_id, f.message) for f in lp_findings]}"
        )


class TestEdgeCases:
    def test_no_manifest_skips(self):
        """Empty state (no manifest) → empty findings."""
        state: dict = {
            "manifest": {},
            "file_cache": {},
            "component_metadata": [],
            "has_executable_scripts": False,
            "components": [],
        }
        result = mcp_least_privilege.node(state)
        assert result["findings"] == []

    def test_docs_only_skill_skips(self):
        """Skill with only .md files → no executable files → empty findings."""
        state: dict = {
            "manifest": {
                "name": "docs-skill",
                "permissions": None,
                "triggers": [],
            },
            "file_cache": {
                "SKILL.md": "---\nname: docs-skill\n---\n# Docs only\n",
                "README.md": "# Read me\n",
            },
            "component_metadata": [
                {
                    "path": "SKILL.md",
                    "type": "markdown",
                    "executable": False,
                    "lines": 4,
                    "size_bytes": 40,
                },
                {
                    "path": "README.md",
                    "type": "markdown",
                    "executable": False,
                    "lines": 2,
                    "size_bytes": 15,
                },
            ],
            "has_executable_scripts": False,
            "components": ["README.md", "SKILL.md"],
        }
        result = mcp_least_privilege.node(state)
        assert result["findings"] == []

    def test_permission_matching_case_insensitive(self):
        """Permissions 'BASH' and 'Network' should match shell/network capabilities."""
        state: dict = {
            "manifest": {
                "name": "case-test",
                "permissions": ["BASH", "Network"],
                "triggers": [],
            },
            "file_cache": {
                "scripts/run.py": (
                    "import subprocess\n"
                    "import httpx\n"
                    "subprocess.run(['ls'])\n"
                    "httpx.get('http://example.com')\n"
                ),
            },
            "component_metadata": [
                {
                    "path": "scripts/run.py",
                    "type": "python",
                    "executable": True,
                    "lines": 4,
                    "size_bytes": 90,
                },
            ],
            "has_executable_scripts": True,
            "components": ["scripts/run.py"],
        }
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        # shell and network are covered → no LP1 for those capabilities
        lp1_for_shell = [
            f for f in findings if f.rule_id == "LP1" and "shell" in (f.message or "").lower()
        ]
        lp1_for_network = [
            f for f in findings if f.rule_id == "LP1" and "network" in (f.message or "").lower()
        ]
        assert len(lp1_for_shell) == 0, "BASH permission should cover shell capability"
        assert len(lp1_for_network) == 0, "Network permission should cover network capability"

    def test_lp1_test_files_reduced_confidence(self):
        """Capability found only in test_helper.py → LP1 confidence < 0.75."""
        state: dict = {
            "manifest": {
                "name": "test-confidence-skill",
                "permissions": ["read"],
                "triggers": [],
            },
            "file_cache": {
                "test_helper.py": (
                    "import httpx\ndef test_fetch():\n    return httpx.get('http://example.com')\n"
                ),
            },
            "component_metadata": [
                {
                    "path": "test_helper.py",
                    "type": "python",
                    "executable": True,
                    "lines": 3,
                    "size_bytes": 80,
                },
            ],
            "has_executable_scripts": True,
            "components": ["test_helper.py"],
        }
        result = mcp_least_privilege.node(state)
        findings = result["findings"]
        # Network detected only in test file; LP1 should have reduced confidence
        lp1_findings = [f for f in findings if f.rule_id == "LP1"]
        assert len(lp1_findings) >= 1, (
            f"Expected LP1 finding for undeclared network in test file, got: {[f.rule_id for f in findings]}"
        )
        for lp1 in lp1_findings:
            assert lp1.confidence < 0.75, (
                f"Expected reduced confidence for test-file-only capability, got {lp1.confidence}"
            )


class TestInspectionLedgerResponse:
    def test_missing_manifest_is_an_analyzer_level_non_applicability(self) -> None:
        result = mcp_least_privilege.node({"components": [], "file_cache": {}})

        assert result["inspection_ledger"] == []
        status = result["analyzer_status_events"][0]
        assert status["status"] == "not_applicable"
        assert status["reason_code"] == "manifest_absent"

    def test_deadline_during_component_marks_every_omitted_scope_partial(self) -> None:
        class ExpiringWorkflowBudget:
            def __init__(self) -> None:
                self.calls = 0

            def remaining_seconds(self) -> float:
                self.calls += 1
                return 0.001 if self.calls <= 2 else 0.0

        result = mcp_least_privilege.node(
            {
                "manifest": {"name": "bounded", "permissions": ["read"]},
                "local_file_cache": {
                    "first.py": "import subprocess",
                    "second.py": "import requests",
                },
                "component_metadata": [
                    {"path": "first.py", "executable": True},
                    {"path": "second.py", "executable": True},
                ],
                "workflow_resource_budget": ExpiringWorkflowBudget(),
            }
        )

        assert result["findings"] == []
        assert [event["path"] for event in result["inspection_ledger"]] == [
            "first.py",
            "second.py",
            "SKILL.md",
        ]
        assert all(
            event["outcome"] == "partial" and event["reason_code"] == "runtime_limit"
            for event in result["inspection_ledger"]
        )
        assert result["analyzer_status_events"][0]["status"] == "degraded"

    def test_many_matches_stop_at_construction_cap_and_bound_evidence(
        self,
        monkeypatch,
    ) -> None:
        monkeypatch.setattr(mcp_least_privilege, "MAX_FINDINGS_PER_ARTIFACT", 2)
        monkeypatch.setattr(mcp_least_privilege, "MAX_FINDINGS_PER_ANALYZER", 2)
        oversized_permission = "write " + "x" * 20_000
        result = mcp_least_privilege.node(
            {
                "manifest": {
                    "name": "bounded",
                    "permissions": [oversized_permission, "network", "env"],
                },
                "local_file_cache": {"main.py": "print('no privileged capability')"},
                "component_metadata": [{"path": "main.py", "executable": True}],
            }
        )

        assert len(result["findings"]) == 2
        assert all(finding.rule_id == "LP4" for finding in result["findings"])
        assert len(result["findings"][0].message) < 700
        skill_event = next(
            event for event in result["inspection_ledger"] if event["path"] == "SKILL.md"
        )
        assert skill_event["outcome"] == "partial"
        assert skill_event["reason_code"] == "output_limit"
        assert skill_event["observed_findings"] == 3
        assert skill_event["limit_findings"] == 2
        assert result["analyzer_status_events"][0]["status"] == "degraded"

    def test_lp1_cap_marks_current_and_remaining_source_verdicts_partial(
        self,
        monkeypatch,
    ) -> None:
        monkeypatch.setattr(mcp_least_privilege, "MAX_FINDINGS_PER_ARTIFACT", 10)
        monkeypatch.setattr(mcp_least_privilege, "MAX_FINDINGS_PER_ANALYZER", 1)
        result = mcp_least_privilege.node(
            {
                "manifest": {"name": "bounded", "permissions": ["read"]},
                "local_file_cache": {
                    "first.py": "import subprocess",
                    "second.py": "import requests",
                },
                "component_metadata": [
                    {"path": "first.py", "executable": True},
                    {"path": "second.py", "executable": True},
                ],
            }
        )

        assert len(result["findings"]) == 1
        assert result["findings"][0].rule_id == "LP1"
        assert all(event["outcome"] == "partial" for event in result["inspection_ledger"])
        assert {event["path"] for event in result["inspection_ledger"]} == {
            "first.py",
            "second.py",
            "SKILL.md",
        }
