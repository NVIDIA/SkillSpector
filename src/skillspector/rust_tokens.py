# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Source ownership for possessives after inline identifiers in Rust comments."""

import re
from collections.abc import Callable

import tree_sitter_rust
from tree_sitter import Language, Parser

_RUST = Language(tree_sitter_rust.language())
_MAX_SOURCE_BYTES = 64 * 1024
_IDENTIFIER = r"`[A-Za-z_][A-Za-z_0-9]*`"
_PROSE_COMMENT = re.compile(r"//[ \t](?:[A-Za-z0-9_.,: \t]|" + _IDENTIFIER + r"(?:'s\b)?)+")
_POSSESSIVE = re.compile(_IDENTIFIER + r"(')s[ \t]+[A-Za-z]")


def project_rust_comment_possessive(
    content: str, start: int, check_runtime: Callable[[], None]
) -> str | None:
    """Project one possessive in the diagnostic's grammar-owned line comment."""
    if len(content) > _MAX_SOURCE_BYTES or "\0" in content or re.search(r"#!(?!\[)", content):
        return None
    line_start = content.rfind("\n", 0, start) + 1
    line_end = content.find("\n", start)
    line = content[line_start : len(content) if line_end == -1 else line_end]
    if len(line) > 4096 or "`'s" not in line:
        return None
    comment = line.lstrip(" \t")
    comment_start = line_start + len(line) - len(comment)
    if start < comment_start or not _PROSE_COMMENT.fullmatch(comment.removesuffix("\r")):
        return None
    possessive = _POSSESSIVE.search(comment, start - comment_start)
    if possessive is None:
        return None
    check_runtime()
    try:
        raw = content.encode("utf-8")
        if len(raw) > _MAX_SOURCE_BYTES:
            return None
        begin = len(content[:comment_start].encode("utf-8"))
        end = begin + len(comment)
        tree = Parser(_RUST, timeout_micros=100_000).parse(raw)
    except (UnicodeError, ValueError, OverflowError):
        return None
    check_runtime()
    if tree is None or tree.root_node.has_error or tree.root_node.end_byte != len(raw):
        return None
    node = tree.root_node.named_descendant_for_byte_range(begin, end)
    if node.type != "line_comment" or (node.start_byte, node.end_byte) != (begin, end):
        return None
    apostrophe = comment_start + possessive.start(1)
    return content[:apostrophe] + " " + content[apostrophe + 1 :]
