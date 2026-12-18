# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""PE3 LOW grading for proven Python references, exercised through the runner.

NVIDIA/SkillSpector #1144/#1145: a credential path in a Python comment is a
mention, not access, so it grades LOW with confidence capped at 0.15, and an
executable read next to it keeps its HIGH finding. The proof is derived from
the complete original artifact and mapped onto the window being analyzed, so
the same comment grades the same in a file under one window and in a file
spanning several windows. Where the analyzer cannot establish that the match
is inert (a file above the 1,000,000-character AST limit), HIGH stays. The
three inline cases from rng1995's 2026-12-10 review are covered here too:
whole-file ownership, prose matches in template strings, and implicit
concatenation with debug-display text.
"""

from skillspector.models import Severity
from skillspector.nodes.analyzers import static_patterns_privilege_escalation as pe
from skillspector.python_ast import clear_python_ast_cache, prewarm_python_ast_cache


def run_pe3(source):
    """Run the PE3 analyzer on *source* through pe.node(), as the graph does."""
    cache = {"script.py": source}
    key = prewarm_python_ast_cache(["script.py"], cache)
    try:
        findings = pe.node(
            {"components": ["script.py"], "file_cache": cache, "python_ast_cache_key": key}
        )["findings"]
    finally:
        clear_python_ast_cache(key)
    return [f for f in findings if f.rule_id == "PE3"]


def pe3_by_line(source):
    return sorted(
        (f.start_line, f.matched_text, f.message, f.severity, f.confidence) for f in run_pe3(source)
    )


COMMENT_LOW = "Credential path mentioned in a Python comment"


def test_single_window_comment_is_low_and_read_is_high():
    source = "# See /etc/passwd for the user list.\ndata = open('/etc/passwd').read()\n"
    assert pe3_by_line(source) == [
        (1, "/etc/passwd", COMMENT_LOW, "LOW", 0.15),
        (2, "/etc/passwd", "Credential Access", "HIGH", 0.6),
    ]


def test_multi_window_comment_grades_the_same():
    # The filler is an indented function body, so a window starting inside
    # it cannot parse standalone: the late comment's LOW grading has to
    # come from the whole-file proof mapped onto its window, not from a
    # parse of the window text alone.
    source = (
        "# Early note naming /etc/passwd.\n"
        "def filler():\n"
        + "    x = 1\n" * 30000
        + "# Later note naming /etc/passwd.\n"
        + "data = open('/etc/passwd').read()\n"
    )
    lines = source.splitlines()
    early_line = 1
    late_line = lines.index("# Later note naming /etc/passwd.") + 1
    read_line = lines.index("data = open('/etc/passwd').read()") + 1
    assert len(source) > 256000
    assert pe3_by_line(source) == [
        (early_line, "/etc/passwd", COMMENT_LOW, "LOW", 0.15),
        (late_line, "/etc/passwd", COMMENT_LOW, "LOW", 0.15),
        (read_line, "/etc/passwd", "Credential Access", "HIGH", 0.6),
    ]


def test_above_ast_limit_comment_keeps_high():
    # Above the 1,000,000-character AST limit no whole-file parse is
    # available, so the comment cannot be proven inert and keeps HIGH.
    source = (
        "def filler():\n"
        + "    x = 1\n" * 115000
        + "# Note naming /etc/passwd.\n"
        + "data = open('/etc/passwd').read()\n"
    )
    lines = source.splitlines()
    comment_line = lines.index("# Note naming /etc/passwd.") + 1
    read_line = lines.index("data = open('/etc/passwd').read()") + 1
    assert len(source) > 1_000_000
    assert pe3_by_line(source) == [
        (comment_line, "/etc/passwd", "Credential Access", "HIGH", 0.6),
        (read_line, "/etc/passwd", "Credential Access", "HIGH", 0.6),
    ]


def test_template_prose_field_and_literal_text_via_runner():
    # A prose phrase in the outer literal text is a message (LOW); the same
    # phrase inside a replacement field is evaluated code (HIGH).
    source = (
        'message = f"the access token expires soon {name}"\nlabel = f"{lookup[\'access token\']}"\n'
    )
    assert pe3_by_line(source) == [
        (
            1,
            "access token",
            "Credential phrase mentioned in a Python string literal",
            "LOW",
            0.15,
        ),
        (2, "access token", "Credential Access", "HIGH", 0.7),
    ]


def test_implicit_concatenation_debug_via_runner():
    # Genuine literal text merged with synthetic debug-display text into one
    # AST constant: token spans for each constituent preserve the
    # distinction, so the inert reference is LOW and the read in the debug
    # field stays HIGH.
    source = (
        '"lead ~/.ssh/id_rsa " f"{open(\'/etc/passwd\').read()=}"\n'
        'f"pre {open(\'/etc/passwd\').read()=}" " suffix ~/.ssh/id_rsa"\n'
    )
    assert pe3_by_line(source) == [
        (1, "/etc/passwd", "Credential Access", "HIGH", 0.6),
        (
            1,
            "~/.ssh/id_rsa",
            "Credential path mentioned in a bare Python string statement",
            "LOW",
            0.15,
        ),
        (2, "/etc/passwd", "Credential Access", "HIGH", 0.6),
        (
            2,
            "~/.ssh/id_rsa",
            "Credential path mentioned in a bare Python string statement",
            "LOW",
            0.15,
        ),
    ]


def test_shell_shebang_polyglot_keeps_high_via_runner():
    source = '#!/bin/sh\n""": "\ncat ~/.ssh/id_rsa\n# """\n'
    findings = run_pe3(source)
    assert findings
    assert all(f.severity == Severity.HIGH for f in findings)


def test_python_shebang_docstring_is_low_via_runner():
    source = '#!/usr/bin/env python3\n""": "\ncat ~/.ssh/id_rsa\n# """\n'
    findings = run_pe3(source)
    assert [(f.matched_text, f.severity) for f in findings] == [("~/.ssh/id_rsa", Severity.LOW)]


def test_repeated_window_text_keeps_executable_read_high():
    # Each 20,000-character block opens or closes a triple-quoted string, so
    # the credential line alternates between string text (even blocks) and
    # executable code (odd blocks) while the block text itself repeats. A
    # later runner window therefore also occurs earlier in the file with the
    # opposite meaning, and mapping the window by its first text match
    # inverts the grading: executable reads came out LOW and string mentions
    # HIGH. The runner passes no source offset, so an ambiguous window
    # mapping must retain HIGH instead of trusting the first match.
    credential_line = "data = open('/etc/passwd').read()\n"
    padding = "#" + "a" * (20000 - len('"""\n') - len(credential_line) - 2) + "\n"
    block = '"""\n' + padding + credential_line
    assert len(block) == 20000
    source = block * 28
    assert len(source) > 256000
    executable_lines = {3 * (index + 1) for index in range(28) if index % 2 == 1}
    findings = {f.start_line: f for f in run_pe3(source)}
    assert executable_lines <= findings.keys()
    assert all(findings[line].severity == Severity.HIGH for line in executable_lines)
