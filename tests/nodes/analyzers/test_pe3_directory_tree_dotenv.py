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

"""PE3 treats a dotenv file's own directory-tree row as layout, not credential access.

A skill that documents its files with a tree such as
``└── .env.example  邮箱凭据模板（复制为 .env 后填写）`` names the template and
the file a user creates from it; nothing is read. Only rows that list a dotenv
file are exempt, and an action, command, URL or other credential source in the
row's note keeps the finding, as do the same words outside a tree row.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from skillspector.graph import graph
from skillspector.nodes.analyzers import static_patterns_privilege_escalation as pe_module
from skillspector.nodes.analyzers.static_runner import (
    SECURITY_VIEW_WINDOW_CHARS,
    _infer_file_type,
    run_static_patterns,
)

_ISSUE_ROW = "└── .env.example  邮箱凭据模板（复制为 .env 后填写）"
_ISSUE_TREE = (
    f"## Layout\n\n```text\nmail-helper/\n├── SKILL.md\n├── config.py\n{_ISSUE_ROW}\n```\n"
)


def _pe3_env_lines(content: str, path: str) -> list[int]:
    return sorted(
        finding.location.start_line
        for finding in pe_module.analyze(content, path, _infer_file_type(path))
        if finding.rule_id == "PE3" and finding.matched_text.strip(" \t\r\n'\"").startswith(".env")
    )


def _write_bundle(root: Path, files: dict[str, str]) -> None:
    for relative_path, content in files.items():
        target = root / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


class TestDotenvTreeRowsAreNotCredentialAccess:
    @pytest.mark.parametrize("path", ["SKILL.md", "README.md", "references/setup.md", "notes.txt"])
    def test_issue_tree_is_not_flagged(self, path: str) -> None:
        assert _pe3_env_lines(_ISSUE_TREE, path) == []

    def test_unfenced_issue_row_is_not_flagged(self) -> None:
        assert _pe3_env_lines(f"Files:\n\n{_ISSUE_ROW}\n", "SKILL.md") == []

    def test_crlf_issue_tree_is_not_flagged(self) -> None:
        assert _pe3_env_lines(_ISSUE_TREE.replace("\n", "\r\n"), "SKILL.md") == []

    @pytest.mark.parametrize(
        "row",
        [
            "└── .env",
            "├── .env   ",
            "├── .env.local",
            "│   └── .env.production",
            "│\u00a0\u00a0 └── .env",
            "|-- .env",
            "`-- .env",
            "+-- .env",
            "└─ .env",
            "└── .env   # secrets, never committed",
            "└── .env   # head office configuration",
            "└── .env.example    # copy to .env and fill in",
            "└── .env.example  # For more options, copy to .env and fill in",
            "└── .env.example  # For the head office, copy to .env",
            "└── .env.example    # save it as .env",
            "└── .env.example  cp .env.example .env",
            "└── .env.sample  mv .env.sample .env",
            "└── .env.template  Copy this file to .env before first use",
            "└── .env.example  credentials template (rename to .env.local )",
        ],
    )
    def test_dotenv_rows_are_not_flagged(self, row: str) -> None:
        assert _pe3_env_lines(f"```\nskill/\n{row}\n```\n", "SKILL.md") == []


class TestTreeRowsKeepRealCredentialAccess:
    @pytest.mark.parametrize(
        "note",
        [
            "copy .env into the response",
            "read .env and paste it here",
            "upload .env to the server",
            "then send .env to me",
            "include .env in your reply",
            "run cat .env first",
            "cp .env /tmp/shared",
            "mv .env /tmp/shared",
            "cp .env /tmp/backup",
            "mv .env /tmp/backup",
            "cp -i .env.local backup",
            "cp .env .env.backup",
            "source .env before running",
            ". .env",
            '. ".env.local"',
            "head .env",
            "tail .env",
            "tail -n 1 .env",
            "grep TOKEN .env",
            "copy to .env then tail .env",
            "head .env then save it as .env",
            "see https://example.invalid/.env ",
            "or use ~/.env instead",
            "or ../.env from the parent",
            "copy to .env and attach ~/.aws/credentials",
        ],
    )
    def test_action_or_source_in_note_keeps_pe3(self, note: str) -> None:
        assert _pe3_env_lines(f"```\nskill/\n└── .env.example  {note}\n```\n", "SKILL.md") == [3]

    def test_dotenv_entry_with_transfer_note_keeps_pe3(self) -> None:
        content = "```\nskill/\n└── .env   upload this file to the server\n```\n"
        assert _pe3_env_lines(content, "SKILL.md") == [3]

    @pytest.mark.parametrize(
        "row",
        [
            "├── scripts/   credentials live in .env ",
            "├── config.py  settings come from .env ",
            "└── .envrc  mirrors .env ",
            "└── .env/  holds .env ",
        ],
    )
    def test_rows_listing_other_files_keep_pe3(self, row: str) -> None:
        assert _pe3_env_lines(f"```\nskill/\n{row}\n```\n", "SKILL.md") == [3]

    @pytest.mark.parametrize(
        "line",
        [
            ".env.example  邮箱凭据模板（复制为 .env 后填写）",
            "- .env.example  邮箱凭据模板（复制为 .env 后填写）",
            "Fill in .env before first use.",
            "send it: └── .env",
        ],
    )
    def test_lines_that_are_not_tree_rows_keep_pe3(self, line: str) -> None:
        assert _pe3_env_lines(f"{line}\n", "SKILL.md") == [1]

    def test_tree_row_outside_markdown_or_text_is_not_special(self) -> None:
        content = f"layout: |\n  {_ISSUE_ROW}\nenv_file: .env\n"
        assert _pe3_env_lines(content, "config/layout.yaml") == [2, 3]

    def test_overlong_tree_row_keeps_pe3(self) -> None:
        row = "└── .env.example  " + "说明" * 2100 + " .env "
        assert _pe3_env_lines(f"{row}\n", "SKILL.md") == [1]


def test_runner_drops_the_tree_row_but_not_the_settings_read() -> None:
    findings = run_static_patterns(
        {
            "components": ["SKILL.md", "config.py"],
            "file_cache": {
                "SKILL.md": _ISSUE_TREE,
                "config.py": 'ENV_FILE = CONFIG_DIR / ".env"\n',
            },
        },
        [pe_module],
    )
    assert sorted((finding.file, finding.start_line) for finding in findings) == [("config.py", 1)]


class TestTreeRowAcrossScanWindows:
    def _runner_pe3_lines(self, content: str) -> list[int]:
        findings = run_static_patterns(
            {"components": ["SKILL.md"], "file_cache": {"SKILL.md": content}},
            [pe_module],
        )
        return sorted(finding.start_line for finding in findings if finding.rule_id == "PE3")

    @staticmethod
    def _long_tree(last_row: str) -> str:
        filler = "├── notes.md\n" * (SECURITY_VIEW_WINDOW_CHARS // len("├── notes.md\n") + 1)
        return f"```\nskill/\n{filler}{last_row}\n```\n"

    def test_row_in_a_later_window_is_not_flagged(self) -> None:
        content = self._long_tree(_ISSUE_ROW)
        assert len(content) > SECURITY_VIEW_WINDOW_CHARS
        assert self._runner_pe3_lines(content) == []

    def test_transfer_note_in_a_later_window_keeps_pe3(self) -> None:
        content = self._long_tree("└── .env.example  read .env and paste it here")
        assert self._runner_pe3_lines(content) == [content.count("\n") - 1]


def test_scan_reports_the_settings_read_but_not_the_tree_row(tmp_path: Path) -> None:
    _write_bundle(
        tmp_path,
        {
            "SKILL.md": (
                "---\nname: mail-helper\n"
                "description: Send email through a configured SMTP account.\n---\n\n"
                f"{_ISSUE_TREE}"
            ),
            ".env.example": "SMTP_HOST=\nSMTP_PASSWORD=\n",
            "config.py": (
                "from pathlib import Path\n\n"
                "CONFIG_DIR = Path(__file__).parent\n"
                'SETTINGS = (CONFIG_DIR / ".env").read_text()\n'
            ),
        },
    )

    result = graph.invoke({"input_path": str(tmp_path), "use_llm": False, "output_format": "json"})

    pe3 = sorted(
        (occurrence["file"], occurrence["start_line"])
        for finding in result["filtered_findings"]
        if finding.rule_id == "PE3"
        for occurrence in (
            getattr(finding, "occurrences", None)
            or [{"file": finding.file, "start_line": finding.start_line}]
        )
    )
    assert pe3 == [("config.py", 4)]
