# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Keep CLI examples local to isolated documentation and argparse help."""

import pytest

from skillspector.inspection_ledger import LedgerOutcome
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.analyzers import static_runner

_DOC = '''"""Use `--entry` to select the archive's metadata.
Run: /opt/bin/tool --project library --verify file.json
"""
'''

_HELP = """import argparse
import re
LABEL = re.compile("item")

def main(argv):
    parser = argparse.ArgumentParser(description="Check a folder")
    parser.add_argument("--name",type=str,help=(
        "Choose `name` from the folder's entries. "
        "Use the first match."))
    parser.add_argument("--verify", action="store_true", help="Check /opt/files/manifest")
    parser.add_argument("--project", default="demo")
    args = parser.parse_args(argv)
    return args.name
"""


def _outcome(source, extra=None):
    files = {"reader.py": source, **(extra or {})}
    result = static_runner.run_static_patterns_with_ledger(
        {"components": list(files), "file_cache": files}, [tm]
    )
    return result["inspection_ledger"][0]["outcome"]


@pytest.mark.parametrize("source", [_DOC, _HELP])
def test_help_does_not_supply_shell_options(source):
    assert _outcome(source) is LedgerOutcome.COMPLETED


@pytest.mark.parametrize("replacement", ["-rf", "--force --recursive", "--for --rec"])
def test_possible_destructive_options_remain_partial(replacement):
    assert _outcome(_DOC.replace("--project", replacement)) is LedgerOutcome.PARTIAL


@pytest.mark.parametrize(
    "change",
    [
        "    return parser.description",
        "    return parser",
        "    parser = other",
        "    return parser.format_help()",
        "    export(parser)",
        "    alias = parser.add_argument",
        "    argparse.ArgumentParser = other",
        "    return globals()",
    ],
)
def test_unknown_or_escaping_parser_stays_partial(change):
    assert _outcome(_HELP.replace("    return args.name", change)) is LedgerOutcome.PARTIAL


@pytest.mark.parametrize(
    "before,after",
    [
        ("import argparse", "import custom as argparse"),
        ("import argparse", "import argparse\nimport other as argparse"),
        ("def main(argv):", "def main(argv, argparse):"),
        ("parser.add_argument", "a = parser.add_argument"),
        ('action="store_true"', "action=custom"),
        ("type=str", "type=custom"),
        ("description=", "formatter_class=custom, description="),
    ],
)
def test_custom_actions_and_bindings_stay_partial(before, after):
    assert _outcome(_HELP.replace(before, after)) is LedgerOutcome.PARTIAL


def test_sibling_shadow_and_readback_stay_partial():
    assert _outcome(_HELP, {"argparse.py": "pass\n"}) is LedgerOutcome.PARTIAL
    assert _outcome(_DOC + "import os\nos.system(__doc__)\n") is LedgerOutcome.PARTIAL
    assert (
        _outcome(_DOC, {"other.py": "import reader\nprint(reader.__doc__)\n"})
        is LedgerOutcome.PARTIAL
    )


def test_other_findings_are_retained():
    source = _HELP + '\nimport os\nos.system("rm -rf /")\n'
    assert any(f.rule_id == "TM1" for f in tm.analyze(source, "reader.py", "python"))
