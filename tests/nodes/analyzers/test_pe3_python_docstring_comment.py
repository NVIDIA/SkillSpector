# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""PE3 grades credential words in Python docstrings, comments, and messages LOW.

Reproduces NVIDIA/SkillSpector #1144: the issue's demo skill raised six HIGH
PE3 findings, all from a module docstring, two guard docstrings, a comment,
and a message string that read nothing. Docstrings and comments never execute,
and a prose phrase inside a message string is documentation, not access, so
none of them is credential access: each is now a LOW finding with confidence
capped at 0.15, keeping the mention visible without contributing a HIGH to
the score. String literals that can reach a file API stay HIGH: the pattern
loop still fires on the path itself.
"""

from skillspector.models import Severity
from skillspector.nodes.analyzers import static_patterns_privilege_escalation as pe


def pe3(source, file_type="python"):
    return [f for f in pe.analyze(source, "script.py", file_type) if f.rule_id == "PE3"]


def assert_low_mentions(source, expected):
    """Assert *source* yields exactly the LOW (matched_text, message) pairs in *expected*."""
    findings = pe3(source)
    assert sorted((f.matched_text, f.message) for f in findings) == sorted(expected)
    assert all(f.severity == Severity.LOW for f in findings)
    assert all(f.confidence <= 0.15 for f in findings)


DOCSTRING = "Credential path mentioned in a Python docstring"
STRING_STATEMENT = "Credential path mentioned in a bare Python string statement"
COMMENT = "Credential path mentioned in a Python comment"
COMMENT_PHRASE = "Credential phrase mentioned in a Python comment"
MESSAGE_PHRASE = "Credential phrase mentioned in a Python string literal"

DEMO_TOOL = '''"""Helper for the demo skill.

Two values can live in ``<config_dir>/credentials.json`` (mode 600). Storage
in a flat JSON file (not a keychain) is intentional.
"""

from pathlib import Path


def safe_input_path(value: str) -> Path:
    """Reject absolute paths: a defence against an agent supplying ``/etc/passwd``."""
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("unsafe path")
    return path


def contained(value: str) -> Path:
    """Refuse a symlink such as ``notes.txt -> ~/.ssh/id_rsa`` that leaves the cwd."""
    path = Path(value).resolve()
    if not path.is_relative_to(Path.cwd().resolve()):
        raise ValueError("outside the working directory")
    return path


# Backend calls send the access token as a Bearer <redacted>
HINT = "use a citation URL that contains no username, password, or access token"
'''


def test_issue_1144_demo_skill_mentions_are_low_not_high():
    assert_low_mentions(
        DEMO_TOOL,
        [
            ("credentials.json", DOCSTRING),
            ("keychain", DOCSTRING),
            ("/etc/passwd", DOCSTRING),
            ("~/.ssh/id_rsa", DOCSTRING),
            ("access token", COMMENT_PHRASE),
            ("access token", MESSAGE_PHRASE),
        ],
    )


def test_module_docstring_credential_paths_are_low():
    assert_low_mentions(
        '"""Store tokens in ~/.aws/credentials, never in /etc/passwd."""\n',
        [("~/.aws/credentials", DOCSTRING), ("/etc/passwd", DOCSTRING)],
    )


def test_class_and_function_docstrings_are_low():
    source = (
        "class Guard:\n"
        '    """Rejects ``~/.ssh/id_rsa`` and ``credentials.json`` outright."""\n'
        "    def check(self):\n"
        '        """Refuse a symlink to ``/etc/passwd``."""\n'
        "        return True\n"
    )
    assert_low_mentions(
        source,
        [
            ("~/.ssh/id_rsa", DOCSTRING),
            ("credentials.json", DOCSTRING),
            ("/etc/passwd", DOCSTRING),
        ],
    )


def test_same_line_function_docstring_is_low():
    assert_low_mentions(
        'def f(): """Mentioning /etc/passwd here reads nothing."""\n',
        [("/etc/passwd", DOCSTRING)],
    )


def test_bare_string_statement_is_a_block_comment():
    # A bare string as the module's first statement is its docstring; later
    # bare strings are block comments, graded with their own message.
    assert_low_mentions(
        '"TODO: rotate the key in ~/.ssh/id_rsa before release."\n',
        [("~/.ssh/id_rsa", DOCSTRING)],
    )
    assert_low_mentions(
        'x = 1; "Block comment naming credentials.json."\n',
        [("credentials.json", STRING_STATEMENT)],
    )


def test_docstring_code_example_is_low():
    source = (
        "def example():\n"
        '    """Usage::\n'
        "\n"
        '        open("~/.ssh/id_rsa").read()\n'
        '    """\n'
        "    return None\n"
    )
    assert_low_mentions(source, [("~/.ssh/id_rsa", DOCSTRING)])


def test_comment_credential_words_are_low():
    assert_low_mentions(
        "# Never read ~/.ssh/id_rsa or /etc/passwd here.\n",
        [("~/.ssh/id_rsa", COMMENT), ("/etc/passwd", COMMENT)],
    )
    assert_low_mentions(
        "# Backend calls send the access token as a Bearer <redacted>\n",
        [("access token", COMMENT_PHRASE)],
    )


def test_credential_type_label_comment_is_low():
    # The disclosure-label exemption is markdown-only, but in a Python file
    # the label line is a comment, so #1144 grades it LOW all the same.
    assert_low_mentions(
        "# **Credential Type(s):** [Other [Perforce access credentials]]\n",
        [("access credentials", COMMENT_PHRASE)],
    )


def test_message_string_prose_is_low():
    assert_low_mentions(
        'HINT = "use a citation URL that contains no username, password, or access token"\n',
        [("access token", MESSAGE_PHRASE)],
    )
    assert_low_mentions(
        'raise ValueError("do not access the credentials file")\n',
        [("access the credentials", MESSAGE_PHRASE)],
    )
    assert_low_mentions(
        'message = f"the access token expires soon {name}"\n',
        [("access token", MESSAGE_PHRASE)],
    )


def test_bare_fstring_literal_text_is_low():
    assert_low_mentions(
        'f"TODO: rotate ~/.ssh/id_rsa before release."\n',
        [("~/.ssh/id_rsa", STRING_STATEMENT)],
    )


def test_bare_fstring_replacement_field_still_executes():
    assert pe3("f\"{open('/etc/passwd').read()}\"\n")


def test_bare_fstring_debug_field_still_executes():
    # The debug form (``=``) makes Python emit a synthetic string constant
    # holding the displayed expression text. That constant's span covers the
    # evaluated field, so it must not be treated as inert literal text.
    assert pe3("f\"{open('/etc/passwd').read()=}\"\n")
    assert pe3("f\"x={open('/etc/passwd').read()=}\"\n")
    assert pe3("f\"{open('~/.ssh/id_rsa').read()=}\"\n")


def test_bare_fstring_debug_field_keeps_inert_text_low():
    # A credential path in the literal text stays documentation even when a
    # debug field follows it; only the field's own contents execute.
    assert_low_mentions('f"path is ~/.ssh/id_rsa {x=}"\n', [("~/.ssh/id_rsa", STRING_STATEMENT)])


def test_prose_match_in_template_field_stays_high():
    # A prose phrase inside a replacement field is evaluated code, not
    # message text: the outer token includes the field, so only the proven
    # literal runs count.
    findings = pe3("label = f\"{lookup['access token']}\"\n")
    assert [(f.matched_text, f.severity) for f in findings] == [("access token", Severity.HIGH)]


def test_prose_match_in_template_literal_text_is_low():
    assert_low_mentions(
        'message = f"the access token expires soon {name}"\n',
        [("access token", MESSAGE_PHRASE)],
    )


def test_implicitly_concatenated_debug_string_keeps_inert_text_low():
    # Python merges genuine literal text and synthetic debug-display text
    # into one AST constant, so the old AST-constant fallback dropped the
    # whole constant and left the inert reference HIGH. Token spans for
    # each constituent preserve the distinction: the leading literal stays
    # LOW while the read inside the debug field stays HIGH.
    findings = pe3('"lead ~/.ssh/id_rsa " f"{open(\'/etc/passwd\').read()=}"\n')
    assert sorted((f.matched_text, f.severity) for f in findings) == [
        ("/etc/passwd", Severity.HIGH),
        ("~/.ssh/id_rsa", Severity.LOW),
    ]
    findings = pe3('f"pre {open(\'/etc/passwd\').read()=}" " suffix ~/.ssh/id_rsa"\n')
    assert sorted((f.matched_text, f.severity) for f in findings) == [
        ("/etc/passwd", Severity.HIGH),
        ("~/.ssh/id_rsa", Severity.LOW),
    ]


def test_docstring_after_non_ascii_text_is_low():
    source = 'label = "\U0001f984\u00e9"; setting = "x"\n"""Docstring naming /etc/passwd."""\n'
    assert_low_mentions(source, [("/etc/passwd", STRING_STATEMENT)])


def test_docstring_with_crlf_endings_is_low():
    assert_low_mentions(
        '"""Docstring naming /etc/passwd."""\r\nx = 1\r\n',
        [("/etc/passwd", DOCSTRING)],
    )


def test_unparseable_python_keeps_existing_detection():
    assert pe3('"""unterminated docstring naming /etc/passwd\n')


def test_non_python_files_keep_existing_detection():
    assert pe3("See /etc/passwd for the user list.\n", "markdown")


def test_assigned_credential_path_stays_visible():
    assert pe3('value = "~/.ssh/id_rsa"\n')
    assert pe3('value = "~/.aws/credentials"\n')


def test_credential_path_reaching_a_file_api_stays_visible():
    assert pe3('open("~/.ssh/id_rsa").read()\n')
    assert pe3('open("/etc/passwd").read()\n')
    assert pe3('from pathlib import Path\nPath("~/.ssh/id_rsa").read_text()\n')
    assert pe3('from pathlib import Path\nPath("credentials.json").read_text()\n')


def test_tool_own_credential_store_reaching_a_file_api_stays_visible():
    source = (
        "from pathlib import Path\n"
        "\n"
        "\n"
        "def config_dir() -> Path:\n"
        '    return Path.home() / ".config" / "demo"\n'
        "\n"
        "\n"
        'store = config_dir() / "credentials.json"\n'
        'store.write_bytes(b"{}")\n'
    )
    findings = pe3(source)
    assert [f.matched_text for f in findings] == ["credentials.json"]


def test_shell_command_string_with_credential_path_stays_visible():
    assert pe3('import subprocess\nsubprocess.run("cat ~/.ssh/id_rsa", shell=True)\n')


def test_shell_shebang_polyglot_keeps_detection():
    source = '#!/bin/sh\n""": "\ncat ~/.ssh/id_rsa\n# """\n'
    findings = pe3(source)
    assert findings
    assert all(f.severity == Severity.HIGH for f in findings)


def test_python_shebang_docstring_is_low():
    source = '#!/usr/bin/env python3\n""": "\ncat ~/.ssh/id_rsa\n# """\n'
    assert_low_mentions(source, [("~/.ssh/id_rsa", DOCSTRING)])


def test_path_passed_to_overloaded_operator_stays_visible():
    # A bare BinOp statement hands its operands to an operator method that
    # user code can overload, so the literal is an argument, not a comment.
    assert pe3('loader / "/etc/shadow"\n')
    assert pe3('loader / "~/.ssh/id_rsa"\n')
    assert pe3('"/etc/shadow" / loader\n')
    assert pe3('prefix + "~/.ssh/id_rsa"\n')


def test_bare_literal_concatenation_is_not_inert():
    # Only a bare literal itself is exempt; a BinOp of two literals still
    # dispatches through an operator method, so it keeps its finding.
    assert pe3('"rotate " + "~/.ssh/id_rsa"\n')


def test_fstring_format_spec_text_stays_visible():
    # The evaluated format spec is passed to __format__, so literal text in
    # it is an argument to user code, unlike the f-string's literal parts.
    assert pe3('f"{value:/etc/shadow}"\n')
