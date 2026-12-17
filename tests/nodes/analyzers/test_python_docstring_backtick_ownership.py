# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for backticks inside Python docstrings and discarded strings (#1396).

Since #1270, a backtick inside a Python string whose raw shell-operand scan
crosses into following Python code falls back to ``static_parse_limit`` unless
``allows_isolated_string_values(allow_literal_subprocess_argv=True)`` proves the
module has no reflection or shell sink. Ordinary modules using ``re.compile``,
``getattr(re, "I")``, ``re.__name__``, or ``super().__init__()`` fail that
general value proof even when the backtick lives in a docstring or a discarded
bare-string statement that no shell ever receives.

These tests verify that genuinely discarded bare-string statements and provably
unread docstrings complete cleanly while every direct, indirect, formatted,
decorated, escaped, and cross-module docstring readback path remains partial,
and every #1270 transformed-string regression keeps its exact outcome.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from skillspector import python_tokens
from skillspector.graph import graph
from skillspector.inspection_ledger import LedgerOutcome, LedgerReason
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm_module
from skillspector.nodes.analyzers import static_runner
from skillspector.python_import_bounds import PythonImportBounds
from skillspector.python_tokens import python_nonvalue_string_spans

_REPRO_HELPER = '''"""Helpers for a user-configured archive reader."""
import re
import tarfile

NAME = re.compile(r"\\w+")


def first_member(path: str, fallback: str) -> str:
    """Return `fallback` when the archive has no members."""
    with tarfile.open(path, mode="r:*") as archive:
        try:
            names = archive.getnames()
        except tarfile.TarError:
            for name in ():
                print(f"skipped {name}")
            names = []
    return names[0].rstrip(",;") if names else fallback
'''

_REPRO_SKILL_MD = """---
name: repro
description: Minimal reproducer.
---
Run `python helper.py`.
"""


@pytest.fixture(autouse=True)
def _fresh_ownership_memo() -> Iterator[None]:
    python_tokens._PYTHON_LITERAL_SPANS_CACHE.clear()
    yield


def _ledger(files: dict[str, str], *, extra_inventory: list[str] = ()) -> dict:
    state: dict[str, object] = {
        "components": list(files),
        "file_cache": files,
    }
    if extra_inventory:
        state["artifact_inventory"] = [{"path": path} for path in extra_inventory]
    return static_runner.run_static_patterns_with_ledger(state, [tm_module])


def _outcome_for(result: dict, path: str) -> LedgerOutcome:
    for event in result["inspection_ledger"]:
        if event["path"] == path:
            return event["outcome"]
    raise AssertionError(f"missing ledger event for {path!r}")


def _event_for(result: dict, path: str) -> dict:
    for event in result["inspection_ledger"]:
        if event["path"] == path:
            return event
    raise AssertionError(f"missing ledger event for {path!r}")


# --- Issue #1396 reproducer and benign controls -----------------------------


def test_issue_1396_graph_scan_completes_cleanly(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text(_REPRO_SKILL_MD, encoding="utf-8")
    (tmp_path / "helper.py").write_text(_REPRO_HELPER, encoding="utf-8")

    result = graph.invoke({"skill_path": str(tmp_path), "use_llm": False, "output_format": "json"})
    report = json.loads(result["report_body"])

    assert report["analysis_completeness"]["status"] == "complete"
    assert report["analysis_completeness"]["partially_inspected_files"] == 0
    assert report["analysis_completeness"]["ledger_exceptions"] == []
    assert report["risk_assessment"]["recommendation"] == "SAFE"


@pytest.mark.parametrize(
    "header_snippet",
    [
        pytest.param('NAME = re.compile(r"\\w+")', id="re-compile"),
        pytest.param('from re import compile\nNAME = compile(r"\\w+")', id="from-re-compile"),
        pytest.param('FLAGS = getattr(re, "I")', id="getattr-re-I"),
        pytest.param('FLAGS = getattr(re, "I", 0)', id="getattr-re-default"),
        pytest.param("MOD_NAME = re.__name__", id="re-dunder-name"),
        pytest.param(
            "class Base:\n    def __init__(self) -> None:\n        pass\n\n"
            "class Reader(Base):\n    def __init__(self) -> None:\n        super().__init__()",
            id="sibling-class-super-init",
        ),
        pytest.param(
            'import sys\nLABEL = "x {y}".format(y=sys.platform)',
            id="safe-literal-format-and-sys",
        ),
    ],
)
def test_issue_1396_benign_controls_complete(header_snippet: str) -> None:
    source = _REPRO_HELPER.replace('NAME = re.compile(r"\\w+")', header_snippet)
    result = _ledger({"helper.py": source})
    assert _outcome_for(result, "helper.py") is LedgerOutcome.COMPLETED


def test_module_docstring_backtick_completes_when_module_isolated() -> None:
    source = (
        '"""Helpers for a user-configured `tarfile` archive reader."""\n'
        "import re\n"
        "import tarfile\n\n"
        'NAME = re.compile(r"\\w+")\n\n'
        "def first_member(path: str, fallback: str) -> str:\n"
        '    with tarfile.open(path, mode="r:*") as archive:\n'
        "        try:\n"
        "            names = archive.getnames()\n"
        "        except tarfile.TarError:\n"
        "            for name in ():\n"
        '                print(f"skipped {name}")\n'
        "            names = []\n"
        '    return names[0].rstrip(",;") if names else fallback\n'
    )
    assert _outcome_for(_ledger({"helper.py": source}), "helper.py") is LedgerOutcome.COMPLETED


def test_class_and_method_docstring_backticks_complete_when_isolated() -> None:
    source = (
        '"""Helpers for a user-configured archive reader."""\n'
        "import re\n"
        "import tarfile\n\n"
        'NAME = re.compile(r"\\w+")\n\n'
        "class Reader:\n"
        '    """Read `fallback` archive entries."""\n\n'
        "    def __init__(self) -> None:\n"
        "        super().__init__()\n"
        '        self.label = "ok"\n\n'
        "    def first_member(self, path: str, fallback: str) -> str:\n"
        '        """Return `fallback` when empty."""\n'
        '        with tarfile.open(path, mode="r:*") as archive:\n'
        "            try:\n"
        "                names = archive.getnames()\n"
        "            except tarfile.TarError:\n"
        "                for name in ():\n"
        '                    print(f"skipped {name}")\n'
        "                names = []\n"
        '        return names[0].rstrip(",;") if names else fallback\n\n'
        "reader = Reader()\n"
        'reader.first_member("a.tar", "x")\n'
    )
    assert _outcome_for(_ledger({"helper.py": source}), "helper.py") is LedgerOutcome.COMPLETED


def test_parenthesized_implicit_concat_docstring_completes() -> None:
    source = _REPRO_HELPER.replace(
        '    """Return `fallback` when the archive has no members."""',
        '    (\n        "Return `fallback` "\n        "when the archive has no members."\n    )',
    )
    assert _outcome_for(_ledger({"helper.py": source}), "helper.py") is LedgerOutcome.COMPLETED


def test_crlf_and_non_ascii_offsets_before_docstring_complete() -> None:
    source = (
        "# café — résumé\n"
        + _REPRO_HELPER.replace(
            '"""Return `fallback` when the archive has no members."""',
            '"""Return «`fallback`» — café."""',
        )
    ).replace("\n", "\r\n")
    assert _outcome_for(_ledger({"helper.py": source}), "helper.py") is LedgerOutcome.COMPLETED


def test_genuinely_discarded_bare_string_separated_from_docstring() -> None:
    # A bare string at body[1] is dropped by CPython and never stored in
    # __doc__ or co_consts, even when the module reads docstrings elsewhere.
    source = (
        "import inspect\n"
        "import subprocess\n\n"
        "def first_member(path: str, fallback: str) -> str:\n"
        '    """Safe docstring with no backtick."""\n'
        '    """Discarded note with `fallback` at body[1]."""\n'
        "    for name in ():\n"
        '        print(f"skipped {name}")\n'
        "    return fallback\n\n"
        'subprocess.run(["bash", "-c", inspect.getdoc(first_member) or ""])\n'
    )
    assert _outcome_for(_ledger({"helper.py": source}), "helper.py") is LedgerOutcome.COMPLETED


def test_benign_multi_file_project_completes() -> None:
    files = {
        "pkg/__init__.py": "from .helper import first_member\n",
        "pkg/helper.py": _REPRO_HELPER,
        "pkg/sibling.py": _REPRO_HELPER.replace("first_member", "second_member"),
        "pkg/logging_util.py": "import traceback\ndef fmt() -> str:\n    return traceback.format_exc()\n",
        "main.py": (
            "from pkg import first_member\n"
            "import pkg.sibling as sibling\n\n"
            'print(first_member("a.tar", "none"))\n'
            'print(sibling.second_member("b.tar", "none"))\n'
        ),
    }
    result = _ledger(files)
    for path in files:
        assert _outcome_for(result, path) is LedgerOutcome.COMPLETED


# --- #1270 transformed-string regressions must keep exact outcomes ----------


@pytest.mark.parametrize(
    ("consumer", "expected"),
    [
        pytest.param(
            'subprocess.run(["bash", "--noprofile", "-c", command])',
            LedgerOutcome.PARTIAL,
            id="bash-c-command",
        ),
        pytest.param(
            'subprocess.run(["bash", "-c", "true"], input=command, text=True)',
            LedgerOutcome.PARTIAL,
            id="bash-stdin-command",
        ),
        pytest.param(
            'import os\nos.environ["BASH_ENV"] = command\nsubprocess.run(["bash", "-c", "true"])',
            LedgerOutcome.PARTIAL,
            id="bash-env-command",
        ),
        pytest.param(
            "print(command)",
            LedgerOutcome.COMPLETED,
            id="print-only",
        ),
    ],
)
def test_pr_1270_transformed_strings_preserve_outcomes(
    consumer: str, expected: LedgerOutcome
) -> None:
    source = (
        'import subprocess\ntool = "echo true"\ncommand = f"Report `{tool}`"\n'
        'command = command.removeprefix("Report ")\ncommand += " --release-fixture /dev/null"\n'
        f"{consumer}\n"
    )
    assert _outcome_for(_ledger({"command.py": source}), "command.py") is expected


# --- Adversarial single-module docstring readback and escape paths ----------


@pytest.mark.parametrize(
    "tail",
    [
        pytest.param(
            'import subprocess\nsubprocess.run(["bash", "-c", first_member.__doc__ or ""])\n',
            id="direct-dunder-doc",
        ),
        pytest.param(
            'import subprocess\nsubprocess.run(["bash", "-c", getattr(first_member, "__doc__")])\n',
            id="getattr-literal-doc",
        ),
        pytest.param(
            "import subprocess\n"
            'subprocess.run(["bash", "-c", getattr(first_member, "__" + "doc__")])\n',
            id="getattr-computed-doc",
        ),
        pytest.param(
            'attr = "doc"\nval = getattr(first_member, attr)\n',
            id="getattr-variable-attr",
        ),
        pytest.param(
            'g = getattr\nval = g(first_member, "x")\n',
            id="aliased-getattr",
        ),
        pytest.param(
            "import inspect\nimport subprocess\n"
            'subprocess.run(["bash", "-c", inspect.getdoc(first_member) or ""])\n',
            id="inspect-getdoc",
        ),
        pytest.param(
            "from inspect import getdoc as doc\nimport subprocess\n"
            'subprocess.run(["bash", "-c", doc(first_member) or ""])\n',
            id="aliased-from-inspect-getdoc",
        ),
        pytest.param(
            "import inspect as i\nimport subprocess\n"
            'subprocess.run(["bash", "-c", i.getdoc(first_member) or ""])\n',
            id="aliased-import-inspect",
        ),
        pytest.param(
            "import pydoc\nval = pydoc.getdoc(first_member)\n",
            id="pydoc-getdoc",
        ),
        pytest.param(
            'import operator\nval = operator.attrgetter("__doc__")(first_member)\n',
            id="operator-attrgetter",
        ),
        pytest.param(
            "val = vars(first_member)\n",
            id="vars-fn",
        ),
        pytest.param(
            "val = vars()\n",
            id="vars-bare",
        ),
        pytest.param(
            "val = globals()\n",
            id="globals-call",
        ),
        pytest.param(
            "val = first_member.__dict__\n",
            id="dunder-dict",
        ),
        pytest.param(
            'val = "{0.__doc__}".format(first_member)\n',
            id="str-format-attr",
        ),
        pytest.param(
            'val = "{f.__doc__}".format_map({"f": first_member})\n',
            id="str-format-map-attr",
        ),
        pytest.param(
            'val = "{0:{1.__doc__}}".format("", first_member)\n',
            id="str-format-spec-attr",
        ),
        pytest.param(
            'fmt = "{0}"\nval = fmt.format(first_member)\n',
            id="dynamic-format-receiver",
        ),
        pytest.param(
            'val = str.format("{0}", first_member)\n',
            id="unbound-str-format",
        ),
        pytest.param(
            'exec("x = 1")\n',
            id="exec-call",
        ),
        pytest.param(
            'eval("1 + 1")\n',
            id="eval-call",
        ),
        pytest.param(
            'code = compile("1 + 1", "<x>", "eval")\n',
            id="builtin-compile",
        ),
        pytest.param(
            "val = first_member.__code__.co_consts[0]\n",
            id="code-co-consts",
        ),
        pytest.param(
            "try:\n    1 / 0\nexcept ZeroDivisionError as exc:\n"
            "    val = exc.__traceback__.tb_frame.f_code.co_consts\n",
            id="traceback-frame-co-consts",
        ),
        pytest.param(
            "import sys\nval = sys._getframe().f_code.co_consts\n",
            id="sys-getframe",
        ),
        pytest.param(
            "import sys\nval = sys.modules[__name__]\n",
            id="sys-modules",
        ),
        pytest.param(
            "register(first_member)\n",
            id="function-escapes-as-value",
        ),
        pytest.param(
            "alias = first_member\n",
            id="function-assigned-to-alias",
        ),
        pytest.param(
            're = object()\nNAME = re.compile(r"\\w+")\n',
            id="shadowed-re-module",
        ),
        pytest.param(
            'def getattr(a, b):\n    return b\nFLAGS = getattr(re, "I")\n',
            id="shadowed-getattr",
        ),
        pytest.param(
            "def super():\n    return object()\n"
            "class X:\n    def __init__(self):\n        super().__init__()\n",
            id="shadowed-super",
        ),
        pytest.param(
            'import helper\nval = helper.first_member("a.tar", "x")\n',
            id="self-import",
        ),
    ],
)
def test_adversarial_docstring_readback_stays_partial(tail: str) -> None:
    source = _REPRO_HELPER + "\n" + tail
    event = _event_for(_ledger({"helper.py": source}), "helper.py")
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


def test_decorated_function_docstring_stays_partial() -> None:
    source = _REPRO_HELPER.replace(
        "def first_member(",
        "@cli.command()\ndef first_member(",
    )
    event = _event_for(_ledger({"helper.py": source}), "helper.py")
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


_REPRO_TAR_BODY = (
    '    with tarfile.open(path, mode="r:*") as archive:\n'
    "        try:\n"
    "            names = archive.getnames()\n"
    "        except tarfile.TarError:\n"
    "            for name in ():\n"
    '                print(f"skipped {name}")\n'
    "            names = []\n"
    '    return names[0].rstrip(",;") if names else fallback\n'
)


def test_module_docstring_with_dunder_doc_or_decorated_fn_stays_partial() -> None:
    base = (
        '"""Helpers for a user-configured `fallback` archive reader."""\n'
        "import re\n"
        "import tarfile\n"
        'NAME = re.compile(r"\\w+")\n'
        "def first_member(path: str, fallback: str) -> str:\n" + _REPRO_TAR_BODY
    )
    with_doc_ref = base + "x = __doc__\n"
    with_decorated = base + "@cli.command()\ndef run() -> None:\n    pass\n"

    assert _outcome_for(_ledger({"a.py": with_doc_ref}), "a.py") is LedgerOutcome.PARTIAL
    assert _outcome_for(_ledger({"b.py": with_decorated}), "b.py") is LedgerOutcome.PARTIAL


def test_escaping_generator_and_async_docstrings_stay_partial() -> None:
    gen_source = (
        '"""Helpers for a user-configured archive reader."""\n'
        "import re\n"
        "import tarfile\n"
        'NAME = re.compile(r"\\w+")\n'
        "def first_member(path: str, fallback: str):\n"
        '    """Return `fallback` when the archive has no members."""\n'
        '    with tarfile.open(path, mode="r:*") as archive:\n'
        "        try:\n"
        "            names = archive.getnames()\n"
        "        except tarfile.TarError:\n"
        "            for name in ():\n"
        '                print(f"skipped {name}")\n'
        "            names = []\n"
        '    yield names[0].rstrip(",;") if names else fallback\n'
        'consume(first_member("a.tar", "x"))\n'
    )
    async_source = (
        '"""Helpers for a user-configured archive reader."""\n'
        "import re\n"
        "import tarfile\n"
        'NAME = re.compile(r"\\w+")\n'
        "async def first_member(path: str, fallback: str) -> str:\n"
        '    """Return `fallback` when the archive has no members."""\n'
        + _REPRO_TAR_BODY
        + 'consume(first_member("a.tar", "x"))\n'
    )
    assert _outcome_for(_ledger({"g.py": gen_source}), "g.py") is LedgerOutcome.PARTIAL
    assert _outcome_for(_ledger({"a.py": async_source}), "a.py") is LedgerOutcome.PARTIAL


_CLASS_TAR_METHOD = (
    "    def run(self, path: str, fallback: str) -> str:\n"
    '        with tarfile.open(path, mode="r:*") as archive:\n'
    "            try:\n"
    "                names = archive.getnames()\n"
    "            except tarfile.TarError:\n"
    "                for name in ():\n"
    '                    print(f"skipped {name}")\n'
    "                names = []\n"
    '        return names[0].rstrip(",;") if names else fallback\n'
)


@pytest.mark.parametrize(
    "class_snippet",
    [
        pytest.param(
            'class Reader(Base):\n    """Return `fallback`."""\n' + _CLASS_TAR_METHOD,
            id="custom-base-class",
        ),
        pytest.param(
            '@register\nclass Reader:\n    """Return `fallback`."""\n' + _CLASS_TAR_METHOD,
            id="decorated-class",
        ),
        pytest.param(
            'class Reader:\n    """Return `fallback`."""\n    hook = Descriptor()\n'
            + _CLASS_TAR_METHOD,
            id="descriptor-set-name",
        ),
        pytest.param(
            'class Reader:\n    """Return `fallback`."""\n'
            + _CLASS_TAR_METHOD
            + "    def leak(self) -> None:\n        external(self)\n",
            id="escaping-self",
        ),
        pytest.param(
            'class Reader:\n    """Return `fallback`."""\n'
            + _CLASS_TAR_METHOD
            + "external(Reader())\n",
            id="escaping-instance",
        ),
    ],
)
def test_unsafe_class_docstrings_stay_partial(class_snippet: str) -> None:
    source = (
        '"""Helpers for a user-configured archive reader."""\n'
        'import re\nimport tarfile\nNAME = re.compile(r"\\w+")\n' + class_snippet
    )
    assert _outcome_for(_ledger({"cls.py": source}), "cls.py") is LedgerOutcome.PARTIAL


def test_unresolved_operand_inside_docstring_itself_stays_partial() -> None:
    brace_inside = _REPRO_HELPER.replace(
        '"""Return `fallback` when the archive has no members."""',
        '"""Return `fallback` {a,b} -rf /"""',
    )
    destructive_inside = _REPRO_HELPER.replace(
        '"""Return `fallback` when the archive has no members."""',
        '"""Return `rm -rf /"""',
    )
    assert _outcome_for(_ledger({"a.py": brace_inside}), "a.py") is LedgerOutcome.PARTIAL
    destructive_result = _ledger({"b.py": destructive_inside})
    assert any(finding.rule_id == "TM1" for finding in destructive_result["findings"])


def test_bundled_re_module_rejects_re_compile_assumption() -> None:
    files = {
        "helper.py": _REPRO_HELPER,
        "re.py": "def compile(pattern):\n    return pattern\n",
    }
    assert _outcome_for(_ledger(files), "helper.py") is LedgerOutcome.PARTIAL


# --- Cross-file bundle importer attacks stay partial ------------------------


@pytest.mark.parametrize(
    "runner_source",
    [
        pytest.param(
            "import subprocess\nimport helper\n"
            'subprocess.run(["bash", "-c", helper.first_member.__doc__ or ""])\n',
            id="cross-file-attr-dunder-doc",
        ),
        pytest.param(
            "import inspect\nimport subprocess\nfrom helper import first_member\n"
            'subprocess.run(["bash", "-c", inspect.getdoc(first_member) or ""])\n',
            id="cross-file-inspect-getdoc",
        ),
        pytest.param(
            "from helper import first_member\ncli.command()(first_member)\n",
            id="cross-file-symbol-escapes",
        ),
        pytest.param(
            "import helper\nexternal(helper)\n",
            id="cross-file-module-escapes",
        ),
        pytest.param(
            'import importlib\nm = importlib.import_module("helper")\n'
            'print(m.first_member("a.tar", "x"))\n',
            id="cross-file-importlib-dynamic",
        ),
        pytest.param(
            "def broken(:\n",
            id="unparseable-sibling-module",
        ),
    ],
)
def test_cross_file_bundle_attack_keeps_helper_partial(runner_source: str) -> None:
    files = {
        "helper.py": _REPRO_HELPER,
        "runner.py": runner_source,
    }
    event = _event_for(_ledger(files), "helper.py")
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


def test_transitive_reexport_readback_keeps_helper_partial() -> None:
    files = {
        "pkg/__init__.py": "from .helper import first_member\n",
        "pkg/helper.py": _REPRO_HELPER,
        "runner.py": (
            "import subprocess\nimport pkg\n"
            'subprocess.run(["bash", "-c", pkg.first_member.__doc__ or ""])\n'
        ),
    }
    event = _event_for(_ledger(files), "pkg/helper.py")
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


def test_extensionless_python_shebang_importer_keeps_helper_partial() -> None:
    files = {
        "helper.py": _REPRO_HELPER,
        "bin/runner": (
            "#!/usr/bin/env python3\n"
            "import subprocess\n"
            "import helper\n"
            'subprocess.run(["bash", "-c", helper.first_member.__doc__ or ""])\n'
        ),
    }
    event = _event_for(_ledger(files), "helper.py")
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


def test_bundled_re_with_aliased_compile_in_sibling_keeps_helper_partial() -> None:
    files = {
        "helper.py": _REPRO_HELPER.replace(
            'NAME = re.compile(r"\\w+")', 'FLAGS = getattr(re, "I")'
        ),
        "re.py": "def compile(pattern):\n    return pattern\n",
        "other.py": 'from re import compile as rx\nNAME = rx("x")\n',
    }
    event = _event_for(_ledger(files), "helper.py")
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


@pytest.mark.parametrize(
    "opaque_entry",
    [
        pytest.param("runner.pyc", id="opaque-pyc"),
        pytest.param("omitted_importer.py", id="omitted-py-not-in-cache"),
    ],
)
def test_opaque_or_omitted_python_artifact_keeps_helper_partial(opaque_entry: str) -> None:
    result = _ledger({"helper.py": _REPRO_HELPER}, extra_inventory=[opaque_entry])
    event = _event_for(result, "helper.py")
    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["reason_code"] is LedgerReason.STATIC_PARSE_LIMIT


# --- Invalid host context and runtime cancellation --------------------------


def test_fragment_and_polyglot_sources_gain_no_nonvalue_ownership() -> None:
    clipped = "# user-configured\n" + _REPRO_HELPER[_REPRO_HELPER.index("`") :]
    assert python_nonvalue_string_spans(clipped, lambda: None) is None
    assert (
        tm_module.bounded_parse_diagnostic(
            "`fallback` -rf {a,b} /", lambda: None, file_type="python", complete_context=False
        )
        is not None
    )
    polyglot = "#!/bin/sh\n" + _REPRO_HELPER
    assert python_nonvalue_string_spans(polyglot, lambda: None) is None
    lone_cr = _REPRO_HELPER.replace("\n", "\r")
    assert python_nonvalue_string_spans(lone_cr, lambda: None) is None


def test_runtime_cancellation_propagates_without_caching_interrupted_result() -> None:
    class _BudgetExceededError(RuntimeError):
        pass

    bounds = PythonImportBounds(["helper.py"], {"helper.py": _REPRO_HELPER})
    calls = 0

    def fail_once() -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise _BudgetExceededError("budget")

    with pytest.raises(_BudgetExceededError):
        bounds.allows_isolated_docstrings("helper.py", _REPRO_HELPER, fail_once)

    # Interrupted work must not have been cached.
    assert bounds.allows_isolated_docstrings("helper.py", _REPRO_HELPER, lambda: None) is True

    token_calls = 0

    def fail_tokens() -> None:
        nonlocal token_calls
        token_calls += 1
        if token_calls == 2:
            raise _BudgetExceededError("budget")

    with pytest.raises(_BudgetExceededError):
        python_nonvalue_string_spans(_REPRO_HELPER, fail_tokens)
