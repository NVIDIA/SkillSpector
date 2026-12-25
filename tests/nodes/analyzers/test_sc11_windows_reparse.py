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

"""SC11 on Windows: reading reparse points without following them.

These tests build reparse buffers by hand, so they run on every platform and CI can
exercise the parser even though it has no Windows runner.
"""

from __future__ import annotations

import struct

import pytest

from skillspector.nodes.analyzers import sc11_windows
from skillspector.nodes.analyzers import static_patterns_supply_chain as supply_chain

SYMLINK = 0xA000000C
MOUNT_POINT = 0xA0000003


def _buffer(
    tag: int,
    substitute: str,
    print_name: str = "",
    flags: int | None = None,
    *,
    sub_offset: int | None = None,
    data_length: int | None = None,
) -> bytes:
    sub = substitute.encode("utf-16-le", "surrogatepass")
    printed = print_name.encode("utf-16-le", "surrogatepass")
    path = sub + printed
    names = struct.pack(
        "<HHHH",
        0 if sub_offset is None else sub_offset,
        len(sub),
        len(sub),
        len(printed),
    )
    body = names + (struct.pack("<I", flags) if tag == SYMLINK else b"") + path
    length = len(body) if data_length is None else data_length
    return struct.pack("<IHH", tag, length, 0) + body


def test_relative_symlink_is_read_with_its_relative_flag() -> None:
    target = sc11_windows.parse_reparse_buffer(
        _buffer(SYMLINK, "..\\docs\\readme.txt", "..\\docs\\readme.txt", flags=1)
    )
    assert target == sc11_windows.ReparseTarget(
        kind="symlink",
        substitute="..\\docs\\readme.txt",
        print_name="..\\docs\\readme.txt",
        relative=True,
    )


def test_absolute_symlink_keeps_the_nt_prefix() -> None:
    target = sc11_windows.parse_reparse_buffer(
        _buffer(SYMLINK, "\\??\\C:\\Windows\\win.ini", "C:\\Windows\\win.ini", flags=0)
    )
    assert target is not None
    assert (target.kind, target.relative) == ("symlink", False)
    assert target.substitute == "\\??\\C:\\Windows\\win.ini"
    assert target.print_name == "C:\\Windows\\win.ini"


def test_junction_is_always_absolute() -> None:
    target = sc11_windows.parse_reparse_buffer(
        _buffer(MOUNT_POINT, "\\??\\C:\\Users\\bened\\secret", "C:\\Users\\bened\\secret")
    )
    assert target is not None
    assert (target.kind, target.relative) == ("junction", False)
    assert target.substitute == "\\??\\C:\\Users\\bened\\secret"


def test_names_may_be_unicode_and_lone_surrogates_survive() -> None:
    target = sc11_windows.parse_reparse_buffer(
        _buffer(SYMLINK, "dir\\\u6587\u4ef6\ud800", "", flags=1)
    )
    assert target is not None
    assert target.substitute == "dir\\\u6587\u4ef6\ud800"


def test_other_reparse_tags_are_not_links() -> None:
    # OneDrive placeholders, deduplicated files and the like are not links to follow.
    assert sc11_windows.parse_reparse_buffer(_buffer(0x9000001A, "x", flags=0)) is None


@pytest.mark.parametrize(
    "buffer",
    [
        b"",
        b"\x0c\x00\x00",
        _buffer(SYMLINK, "a", flags=1)[:-2],
        _buffer(SYMLINK, "a", flags=1, data_length=2000),
        _buffer(SYMLINK, "a", flags=1, sub_offset=4000),
        _buffer(SYMLINK, "a", flags=1, sub_offset=1),
        _buffer(MOUNT_POINT, "\\??\\C:\\a\x00b"),
        _buffer(SYMLINK, "", "", flags=1)[:10],
    ],
)
def test_malformed_buffers_are_rejected(buffer: bytes) -> None:
    with pytest.raises(ValueError):
        sc11_windows.parse_reparse_buffer(buffer)


@pytest.mark.parametrize(
    "target",
    [
        "\\??\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\payload",
        "\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\payload",
        "\\??\\GLOBALROOT\\Device\\HarddiskVolume3\\secret",
        "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume3\\secret",
    ],
)
def test_nt_namespace_targets_never_look_like_relative_paths(target: str) -> None:
    # Stripping the prefix used to leave "Volume{...}/payload", a plain relative path.
    assert supply_chain._sc11_normalize_target(target).startswith("//")


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("\\??\\C:\\Windows\\win.ini", "C:/Windows/win.ini"),
        ("\\\\?\\C:\\Windows", "C:/Windows"),
        ("\\??\\UNC\\host\\share\\x", "//host/share/x"),
        ("..\\docs\\a", "../docs/a"),
    ],
)
def test_ordinary_targets_are_still_normalized(target: str, expected: str) -> None:
    assert supply_chain._sc11_normalize_target(target) == expected


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        "a:b",
        "a::$DATA",
        "a::$INDEX_ALLOCATION",
        "a*",
        "a?",
        'a"',
        "a<",
        "a>",
        "a|",
        "a\x00",
        "a\n",
    ],
)
def test_names_that_nt_would_parse_are_never_opened(name: str) -> None:
    with pytest.raises(OSError):
        sc11_windows.check_component(name)


@pytest.mark.parametrize("name", ["a", ".ssh", "SKILL.md", "a b", "\u6587\u4ef6", "a.b", "SSH~1"])
def test_ordinary_names_are_accepted(name: str) -> None:
    assert sc11_windows.check_component(name) == name


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("C:\\skill", "\\??\\C:\\skill"),
        ("C:\\a\\..\\b", "\\??\\C:\\b"),
        ("\\\\?\\C:\\skill", "\\??\\C:\\skill"),
        ("\\\\host\\share\\skill", "\\??\\UNC\\host\\share\\skill"),
        ("\\\\?\\UNC\\host\\share\\skill", "\\??\\UNC\\host\\share\\skill"),
    ],
)
def test_root_paths_are_spelled_for_the_nt_object_manager(path: str, expected: str) -> None:
    assert sc11_windows.nt_path(path) == expected


@pytest.mark.parametrize(
    ("name", "units"),
    [
        ("a", 1),
        ("\u6587\u4ef6", 2),
        ("t\U0001f600", 3),
        ("\U0001f600\U0001f600", 4),
        ("a\ud83d", 2),
    ],
)
def test_names_are_measured_in_utf16_bytes_not_characters(name: str, units: int) -> None:
    encoded = sc11_windows.encode_name(name)

    assert len(encoded) == units * 2
    assert encoded.decode("utf-16-le", "surrogatepass") == name


def _fake_windows(monkeypatch, behaviour):
    """Make the name lookups run on any host against stand-ins for the kernel32 functions."""
    import ctypes

    calls: list[str] = []

    class _Function:
        def __call__(self, path, *arguments):
            calls.append(path)
            return behaviour(path, *arguments)

    class _Dll:
        def __init__(self, name):
            self.GetLongPathNameW = _Function()
            self.GetShortPathNameW = _Function()
            self.CompareStringOrdinal = _Function()

    monkeypatch.setattr(ctypes, "WinDLL", _Dll, raising=False)
    monkeypatch.setattr(sc11_windows.os, "name", "nt")
    return calls


def test_expand_short_names_spells_out_a_short_name(monkeypatch) -> None:
    def expand(path, buffer, size):
        buffer.value = "C:\\Users\\runneradmin\\skill"
        return len(buffer.value)

    with monkeypatch.context() as patched:
        calls = _fake_windows(patched, expand)
        result = sc11_windows.expand_short_names("C:\\Users\\RUNNER~1\\skill")

    assert result == "C:\\Users\\runneradmin\\skill"
    assert calls == ["C:\\Users\\RUNNER~1\\skill"]


@pytest.mark.parametrize("path", ["C:\\Users\\runneradmin\\skill", "C:\\a~1\\x\0y"])
def test_expand_short_names_does_not_ask_windows_without_a_short_name(monkeypatch, path) -> None:
    with monkeypatch.context() as patched:
        calls = _fake_windows(patched, lambda *_: 0)
        result = sc11_windows.expand_short_names(path)

    assert result == path
    assert calls == []


def _raises(error):
    def behaviour(*_):
        raise error

    return behaviour


@pytest.mark.parametrize(
    "behaviour",
    [
        lambda *_: 0,
        lambda path, buffer, size: size,
        _raises(OSError("lookup failed")),
        _raises(ValueError("embedded null character")),
        _raises(AttributeError("no GetLongPathNameW")),
    ],
    ids=["api-failure", "buffer-too-small", "oserror", "valueerror", "attributeerror"],
)
def test_expand_short_names_never_raises_and_keeps_the_path(monkeypatch, behaviour) -> None:
    path = "C:\\Users\\RUNNER~1\\skill"
    with monkeypatch.context() as patched:
        _fake_windows(patched, behaviour)
        assert sc11_windows.expand_short_names(path) == path


@pytest.mark.skipif(__import__("os").name != "nt", reason="calls the real Windows API")
@pytest.mark.parametrize(
    "name",
    ["no_such~1", "d\U0001f600~1", "lone\ud800~1", "ascii~1\u00e9"],
    ids=["missing", "non-bmp", "lone-surrogate", "accented"],
)
def test_expand_short_names_real_api_keeps_a_root_it_cannot_expand(tmp_path, name) -> None:
    path = str(tmp_path / name / "skill")

    assert sc11_windows.expand_short_names(path) == path


@pytest.mark.skipif(__import__("os").name != "nt", reason="calls the real Windows API")
def test_expand_short_names_real_api_spells_out_a_short_name(tmp_path) -> None:
    import ctypes

    long_dir = tmp_path / "a_long_directory_name_for_8dot3"
    long_dir.mkdir()
    buffer = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(str(long_dir), buffer, 1024)  # type: ignore[attr-defined]
    short = buffer.value
    if "~" not in short:
        pytest.skip("8.3 short names are disabled on this volume")

    assert sc11_windows.expand_short_names(short).casefold() == str(long_dir).casefold()


def test_short_names_asks_windows_for_the_short_form(monkeypatch) -> None:
    def shorten(path, buffer, size):
        buffer.value = "C:\\Users\\RUNNER~1\\skill"
        return len(buffer.value)

    with monkeypatch.context() as patched:
        calls = _fake_windows(patched, shorten)
        result = sc11_windows.short_names("C:\\Users\\runneradmin\\skill")

    assert result == "C:\\Users\\RUNNER~1\\skill"
    assert calls == ["C:\\Users\\runneradmin\\skill"]


def test_short_names_does_not_ask_windows_about_a_path_with_a_nul(monkeypatch) -> None:
    with monkeypatch.context() as patched:
        calls = _fake_windows(patched, lambda *_: 0)
        assert sc11_windows.short_names("C:\\a\0b") == "C:\\a\0b"

    assert calls == []


@pytest.mark.parametrize(
    "behaviour",
    [
        lambda *_: 0,
        lambda path, buffer, size: size,
        _raises(OSError("lookup failed")),
        _raises(ValueError("embedded null character")),
        _raises(AttributeError("no GetShortPathNameW")),
    ],
    ids=["api-failure", "buffer-too-small", "oserror", "valueerror", "attributeerror"],
)
def test_short_names_never_raises_and_keeps_the_path(monkeypatch, behaviour) -> None:
    path = "C:\\Users\\runneradmin\\skill"
    with monkeypatch.context() as patched:
        _fake_windows(patched, behaviour)
        assert sc11_windows.short_names(path) == path


def test_short_names_is_a_no_op_off_windows() -> None:
    if __import__("os").name == "nt":
        pytest.skip("runs on other hosts only")

    assert sc11_windows.short_names("/a/b") == "/a/b"


def test_names_equal_does_not_ask_windows_about_identical_names(monkeypatch) -> None:
    with monkeypatch.context() as patched:
        calls = _fake_windows(patched, lambda *_: 0)
        assert sc11_windows.names_equal("Skill", "Skill") is True

    assert calls == []


@pytest.mark.parametrize(("answer", "expected"), [(2, True), (1, False), (3, False), (0, False)])
def test_names_equal_follows_windows_answer(monkeypatch, answer, expected) -> None:
    sc11_windows._COMPARE_STRING_ORDINAL = None
    try:
        with monkeypatch.context() as patched:
            _fake_windows(patched, lambda *_: answer)
            assert sc11_windows.names_equal("Skill", "SKILL") is expected
    finally:
        sc11_windows._COMPARE_STRING_ORDINAL = None


@pytest.mark.parametrize(
    "behaviour",
    [
        _raises(OSError("failed")),
        _raises(ValueError("embedded null")),
        _raises(AttributeError("x")),
    ],
    ids=["oserror", "valueerror", "attributeerror"],
)
def test_names_equal_never_raises_and_says_different(monkeypatch, behaviour) -> None:
    sc11_windows._COMPARE_STRING_ORDINAL = None
    try:
        with monkeypatch.context() as patched:
            _fake_windows(patched, behaviour)
            assert sc11_windows.names_equal("Skill", "SKILL") is False
    finally:
        sc11_windows._COMPARE_STRING_ORDINAL = None


def test_names_equal_counts_utf16_code_units_not_characters(monkeypatch) -> None:
    seen: list[tuple[int, int]] = []

    def answer(first, count_first, second, count_second, ignore_case):
        seen.append((count_first, count_second))
        return 2

    class _Function:
        def __call__(self, *arguments):
            return answer(*arguments)

    class _Dll:
        def __init__(self, name):
            self.CompareStringOrdinal = _Function()

    import ctypes

    sc11_windows._COMPARE_STRING_ORDINAL = None
    try:
        with monkeypatch.context() as patched:
            patched.setattr(ctypes, "WinDLL", _Dll, raising=False)
            patched.setattr(sc11_windows.os, "name", "nt")
            sc11_windows.names_equal("a\U0001f642", "a\U0001f641")
            sc11_windows.names_equal("a", "A")
    finally:
        sc11_windows._COMPARE_STRING_ORDINAL = None

    # One astral letter is two units; a plain letter is one.
    assert seen == [(3, 3), (1, 1)]


def test_names_equal_gives_up_once_when_the_api_cannot_be_loaded(monkeypatch) -> None:
    import ctypes

    loads: list[str] = []

    def failing_dll(name):
        loads.append(name)
        raise OSError("no kernel32")

    sc11_windows._COMPARE_STRING_ORDINAL = None
    sc11_windows._COMPARE_UNAVAILABLE = False
    try:
        with monkeypatch.context() as patched:
            patched.setattr(ctypes, "WinDLL", failing_dll, raising=False)
            patched.setattr(sc11_windows.os, "name", "nt")
            assert sc11_windows.names_equal("a", "A") is False
            assert sc11_windows.names_equal("b", "B") is False
    finally:
        sc11_windows._COMPARE_STRING_ORDINAL = None
        sc11_windows._COMPARE_UNAVAILABLE = False

    assert loads == ["kernel32"]


def test_names_equal_off_windows_is_exact() -> None:
    if __import__("os").name == "nt":
        pytest.skip("runs on other hosts only")

    assert sc11_windows.names_equal("a", "a") is True
    assert sc11_windows.names_equal("a", "A") is False


@pytest.mark.skipif(__import__("os").name != "nt", reason="asks the real filesystem")
@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("skill", "SKILL"),
        ("\u00e9", "\u00c9"),
        ("\u00df", "ss"),
        ("\u00b5", "\u03bc"),
        ("\u017f", "s"),
        ("\U00010400", "\U00010428"),
        ("\u01c5", "\u01c6"),
        ("\U0001f642", "\U0001f641"),
        ("\U00010400", "\U00010401"),
        ("\U00010400x", "\U00010428y"),
        ("x\ud800", "x\ud801"),
        ("a\x00b", "a\x00c"),
    ],
    ids=[
        "ascii",
        "accented",
        "sharp-s",
        "micro",
        "long-s",
        "astral",
        "digraph",
        "emoji-differing-in-low-surrogate",
        "astral-letters-sharing-a-high-surrogate",
        "astral-case-pair-then-different-tail",
        "lone-surrogates",
        "embedded-nul",
    ],
)
def test_names_equal_agrees_with_the_filesystem(tmp_path, first, second) -> None:
    try:
        (tmp_path / ("t_" + first)).write_text("x")
        same_on_disk = (tmp_path / ("t_" + second)).exists()
    except (OSError, ValueError, UnicodeEncodeError):
        # Names Windows cannot create at all (a NUL, a lone surrogate): the name is never
        # equal to another one, so a match would be wrong.
        same_on_disk = False

    assert sc11_windows.names_equal("t_" + first, "t_" + second) is same_on_disk


class _FakeHandles(sc11_windows.WindowsHandles):
    """Directory handles that only record what the ancestor walk asks of them."""

    def __init__(
        self,
        flags,
        *,
        remote=False,
        refuse=(),
        fail_root=False,
        fail_close=False,
        same=True,
    ):
        self.flags = flags
        self.remote = remote
        self.refuse = set(refuse)
        self.fail_root = fail_root
        self.fail_close = fail_close
        self.same = same
        self.opened: list[tuple] = []
        self.closed: list[int] = []
        self.compared: list[tuple[int, int]] = []
        self._next = 100

    def drive_is_remote(self, drive):
        return self.remote

    def open_drive_root(self, drive):
        if self.fail_root:
            raise OSError("no root")
        self.opened.append(("root", drive))
        return self._take()

    def _take(self):
        handle = self._next
        self._next += 1
        return handle

    def open_child(self, parent, name, *, access=None, any_reparse=False):
        if name in self.refuse:
            raise OSError(40, "directory is a link", name)
        self.opened.append((name, parent, access, any_reparse))
        return self._take()

    def case_flag(self, handle):
        answer = self.flags[handle]
        if isinstance(answer, Exception):
            raise answer
        return answer

    def same_directory(self, first, second):
        self.compared.append((first, second))
        return self.same

    def close(self, handle):
        self.closed.append(handle)
        if self.fail_close:
            raise OSError("close failed")


PARTS = ["C:", "Users", "Alexander", "skill"]
TRAVERSE = sc11_windows._FILE_TRAVERSE


def test_ancestors_are_read_through_the_handle_of_the_directory_above() -> None:
    handles = _FakeHandles({100: False, 101: True, 102: False})

    assert handles.case_sensitive_ancestors(PARTS) == [False, True, False]
    # The drive root is opened once and every directory below it relative to the one
    # above, with the least access that lets it be passed and refusing any reparse point.
    assert handles.opened == [
        ("root", "C:"),
        ("Users", 100, TRAVERSE, True),
        ("Alexander", 101, TRAVERSE, True),
        ("skill", 102, TRAVERSE, True),
    ]
    assert sorted(handles.closed) == [100, 101, 102, 103]


def test_the_walk_must_end_at_the_pinned_root() -> None:
    handles = _FakeHandles({100: False, 101: True, 102: False})

    assert handles.case_sensitive_ancestors(PARTS, 7) == [False, True, False]
    # The directory the walk ended in (the last one opened) against the pinned root.
    assert handles.compared == [(103, 7)]


def test_a_walk_that_ends_somewhere_else_counts_for_nothing() -> None:
    handles = _FakeHandles({100: False, 101: False, 102: False}, same=False)

    # Every answer is "exact": these directories are not the root's ancestors.
    assert handles.case_sensitive_ancestors(PARTS, 7) == [True, True, True]
    assert sorted(handles.closed) == [100, 101, 102, 103]


def test_without_a_pinned_root_nothing_is_compared() -> None:
    handles = _FakeHandles({100: False, 101: False, 102: False}, same=False)

    assert handles.case_sensitive_ancestors(PARTS) == [False, False, False]
    assert handles.compared == []


@pytest.mark.parametrize("pinned", [None, 7], ids=["unpinned", "pinned"])
def test_ancestors_below_a_reparse_point_are_case_sensitive(pinned) -> None:
    handles = _FakeHandles({100: False, 101: False}, refuse={"Alexander"})

    # ``Alexander`` is refused: what it points at is not read, and the answers from it
    # down are "exact". With a pinned root the chain was never proven, so all are.
    expected = [True, True, True] if pinned else [False, False, True]
    assert handles.case_sensitive_ancestors(PARTS, pinned) == expected
    assert sorted(handles.closed) == [100, 101]


@pytest.mark.parametrize(
    "build",
    [
        lambda: _FakeHandles({}, remote=True),
        lambda: _FakeHandles({}, fail_root=True),
        lambda: _FakeHandles({100: OSError("denied")}),
        lambda: _FakeHandles({100: ValueError("odd")}),
    ],
    ids=["network-drive", "root-will-not-open", "query-fails", "query-raises-other"],
)
def test_ancestors_are_case_sensitive_when_nothing_can_be_learned(build) -> None:
    handles = build()

    assert handles.case_sensitive_ancestors(PARTS) == [True, True, True]
    if handles.remote:
        assert handles.opened == []


def test_ancestors_never_raise_and_still_close_what_they_opened() -> None:
    handles = _FakeHandles({100: False, 101: False, 102: False}, fail_close=True)

    assert handles.case_sensitive_ancestors(PARTS) == [False, False, False]
    assert sorted(handles.closed) == [100, 101, 102, 103]


def test_ancestors_of_a_path_without_directories_above_it_are_empty() -> None:
    assert _FakeHandles({}).case_sensitive_ancestors(["C:"]) == []
    assert _FakeHandles({}).case_sensitive_ancestors([]) == []


def test_case_sensitive_ancestors_are_not_marked_off_windows() -> None:
    if __import__("os").name == "nt":
        pytest.skip("runs on other hosts only")

    assert sc11_windows.case_sensitive_ancestors(PARTS) == [False, False, False]


def test_case_sensitive_ancestors_are_exact_where_the_handle_backend_is_missing(
    monkeypatch,
) -> None:
    with monkeypatch.context() as patched:
        patched.setattr(sc11_windows.os, "name", "nt")
        patched.setattr(sc11_windows, "load", lambda: None)
        assert sc11_windows.case_sensitive_ancestors(PARTS) == [True, True, True]


def test_case_sensitive_ancestors_use_the_handle_backend(monkeypatch) -> None:
    handles = _FakeHandles({100: False, 101: True, 102: False})
    with monkeypatch.context() as patched:
        patched.setattr(sc11_windows.os, "name", "nt")
        patched.setattr(sc11_windows, "load", lambda: handles)
        assert sc11_windows.case_sensitive_ancestors(PARTS, 9) == [False, True, False]

    assert handles.compared == [(103, 9)]


def _bindings_answering(status, flag_bytes):
    """Just enough of the NT bindings for ``case_flag``: the call fills a 4 byte buffer."""
    import ctypes
    from types import SimpleNamespace

    calls: list[tuple] = []

    class _Block(ctypes.Structure):
        _fields_ = (("Status", ctypes.c_void_p), ("Information", ctypes.c_void_p))

    class _Ntdll:
        @staticmethod
        def NtQueryInformationFile(  # noqa: N802
            handle, block, buffer, size, information_class
        ):
            calls.append((handle, size, information_class))
            for index, value in enumerate(flag_bytes):
                buffer[index] = value
            return status

    handles = sc11_windows.WindowsHandles.__new__(sc11_windows.WindowsHandles)
    handles._b = SimpleNamespace(ctypes=ctypes, IoStatusBlock=_Block, ntdll=_Ntdll)
    return handles, calls


@pytest.mark.parametrize(
    ("status", "flag_bytes", "expected"),
    [
        (0, (1, 0, 0, 0), True),
        (0, (0, 0, 0, 0), False),
        (0, (2, 0, 0, 0), True),
        (0, (3, 0, 0, 0), True),
        # A call that reports success but writes nothing leaves the buffer as it was.
        (0, (), True),
        # No plain answer: a failure, a warning, or the same failure as a signed int.
        (0xC0000022, (0, 0, 0, 0), True),
        (-1073741790, (0, 0, 0, 0), True),
        (0xC0000003, (0, 0, 0, 0), True),
        (0x80000005, (0, 0, 0, 0), True),
    ],
)
def test_case_flag_reads_the_flag_and_treats_every_other_status_as_exact(
    status, flag_bytes, expected
) -> None:
    handles, calls = _bindings_answering(status, flag_bytes)

    assert handles.case_flag(77) is expected
    # FileCaseSensitiveInformation is information class 71 and four bytes long.
    assert calls == [(77, 4, 71)]


@pytest.mark.parametrize(
    ("status", "first", "second", "expected"),
    [
        (0, b"\x01" * 24, b"\x01" * 24, True),
        (0, b"\x00" * 24, b"\x00" * 24, False),
        (0, b"\x01" * 8 + b"\x00" * 16, b"\x01" * 8 + b"\x00" * 16, False),
        (0, b"\x00" * 8 + b"\x01" * 16, b"\x00" * 8 + b"\x01" * 16, False),
        (0, b"\xff" * 24, b"\xff" * 24, False),
        (0, b"\x01" * 24, b"\x02" * 24, False),
        (0xC0000003, b"\x01" * 24, b"\x01" * 24, False),
        (-1073741821, b"\x01" * 24, b"\x01" * 24, False),
    ],
)
def test_same_directory_compares_volume_and_file_id(status, first, second, expected) -> None:
    import ctypes
    from types import SimpleNamespace

    answers = {1: first, 2: second}
    calls: list[tuple] = []

    class _Block(ctypes.Structure):
        _fields_ = (("Status", ctypes.c_void_p), ("Information", ctypes.c_void_p))

    class _Ntdll:
        @staticmethod
        def NtQueryInformationFile(  # noqa: N802
            handle, block, buffer, size, information_class
        ):
            calls.append((handle, size, information_class))
            for index, value in enumerate(answers[handle]):
                buffer[index] = value
            return status

    handles = sc11_windows.WindowsHandles.__new__(sc11_windows.WindowsHandles)
    handles._b = SimpleNamespace(ctypes=ctypes, IoStatusBlock=_Block, ntdll=_Ntdll)

    assert handles.same_directory(1, 2) is expected
    # FileIdInformation is information class 59 and 24 bytes: volume serial plus a 128 bit id.
    assert calls[0] == (1, 24, 59)


@pytest.mark.parametrize(
    ("tag", "any_reparse", "refused"),
    [
        (sc11_windows.IO_REPARSE_TAG_SYMLINK, False, True),
        (sc11_windows.IO_REPARSE_TAG_MOUNT_POINT, False, True),
        (0x9000001A, False, False),
        (0x9000001A, True, True),
    ],
    ids=["symlink", "junction", "other-kind-allowed", "other-kind-refused"],
)
def test_open_child_refuses_other_reparse_points_only_when_asked(tag, any_reparse, refused) -> None:
    handles = sc11_windows.WindowsHandles.__new__(sc11_windows.WindowsHandles)
    closed: list[int] = []
    handles._open = lambda *_args, **_kwargs: 5  # type: ignore[method-assign]
    handles._attribute_tag = lambda _h: (sc11_windows.ATTR_REPARSE_POINT, tag)  # type: ignore[method-assign]
    handles.close = closed.append  # type: ignore[method-assign]

    if refused:
        with pytest.raises(OSError):
            handles.open_child(1, "Users", any_reparse=any_reparse)
        assert closed == [5]
    else:
        assert handles.open_child(1, "Users", any_reparse=any_reparse) == 5
        assert closed == []


@pytest.mark.parametrize("drive", ["", "skill", "/", "1:", "CC:"])
def test_ancestors_of_a_path_not_starting_at_a_drive_letter_are_exact(drive) -> None:
    handles = _FakeHandles({})

    assert handles.case_sensitive_ancestors([drive, "Users", "skill"]) == [True, True]
    assert handles.opened == []


# --- the directory buffer decoder, driven by crafted NtQueryDirectoryFile answers ---------

_DIRECTORY = sc11_windows.ATTR_DIRECTORY
_REPARSE = sc11_windows.ATTR_REPARSE_POINT
_NO_MORE_FILES = 0x80000006
_NO_SUCH_FILE = 0xC000000F
_ACCESS_DENIED = 0xC0000022


def _signed(status: int) -> int:
    """NTSTATUS comes back from ctypes as a signed 32 bit integer."""
    return status - (1 << 32) if status & 0x80000000 else status


def _record(name: str, attributes: int = 0, tag: int = 0, *, last: bool = True) -> bytes:
    """One FILE_FULL_DIR_INFORMATION record: attributes at 56, name length at 60, the reparse
    tag in the EaSize field at 64 and the UTF-16 name at 68. Records are 8 byte aligned."""
    encoded = name.encode("utf-16-le", "surrogatepass")
    body = bytearray(68 + len(encoded))
    struct.pack_into("<III", body, 56, attributes, len(encoded), tag)
    body[68:] = encoded
    padded = bytes(body) + b"\0" * (-len(body) % 8)
    following = 0 if last else len(padded)
    return struct.pack("<I", following) + padded[4:]


def _batch(*records: tuple) -> bytes:
    """Chain records the way Windows does: each one says how far the next one is."""
    return b"".join(
        _record(*record[:3], last=index == len(records) - 1) for index, record in enumerate(records)
    )


def _handles_listing(answers):
    """Backend whose directory query returns *answers*, one (status, buffer bytes) per call."""
    import ctypes
    from types import SimpleNamespace

    calls: list[dict] = []

    class _Block(ctypes.Structure):
        _fields_ = (("Status", ctypes.c_void_p), ("Information", ctypes.c_void_p))

    class _Text(ctypes.Structure):
        _fields_ = (
            ("Length", ctypes.c_ushort),
            ("MaximumLength", ctypes.c_ushort),
            ("Buffer", ctypes.c_void_p),
        )

    class _Ntdll:
        @staticmethod
        def NtQueryDirectoryFile(  # noqa: N802
            directory,
            event,
            routine,
            context,
            block,
            buffer,
            length,
            information_class,
            single,
            pattern,
            restart,
        ):
            calls.append(
                {
                    "directory": directory,
                    "length": length,
                    "class": information_class,
                    "single": single,
                    "restart": restart,
                    "pattern": pattern is not None,
                }
            )
            status, content = answers[len(calls) - 1]
            ctypes.memset(buffer, 0, length)
            ctypes.memmove(buffer, content, len(content))
            return _signed(status)

    handles = sc11_windows.WindowsHandles.__new__(sc11_windows.WindowsHandles)
    handles._b = SimpleNamespace(
        ctypes=ctypes, IoStatusBlock=_Block, UnicodeString=_Text, ntdll=_Ntdll
    )
    return handles, calls


def _listing(handles, **kwargs):
    return [(e.name, e.attributes, e.tag) for e in handles._query(7, **kwargs)]


def test_directory_buffer_chained_records_are_all_decoded() -> None:
    link = sc11_windows.IO_REPARSE_TAG_SYMLINK
    handles, calls = _handles_listing(
        [
            (0, _batch((".", _DIRECTORY), ("..", _DIRECTORY), ("a", 0), ("b.txt", 0, 0))),
            (0, _batch(("link", _REPARSE, link))),
            (_NO_MORE_FILES, b""),
        ]
    )

    assert _listing(handles) == [("a", 0, 0), ("b.txt", 0, 0), ("link", _REPARSE, link)]
    # The first call restarts the scan and later ones continue it, in the full directory
    # information class, with the 64 KiB buffer, until Windows says there is nothing more.
    assert [call["restart"] for call in calls] == [1, 0, 0]
    assert {call["class"] for call in calls} == {2}
    assert {call["length"] for call in calls} == {64 * 1024}
    assert {call["pattern"] for call in calls} == {False}


def test_directory_buffer_reparse_tags_tell_links_from_other_entries() -> None:
    symlink = sc11_windows.IO_REPARSE_TAG_SYMLINK
    junction = sc11_windows.IO_REPARSE_TAG_MOUNT_POINT
    handles, _calls = _handles_listing(
        [
            (
                0,
                _batch(
                    ("sym", _REPARSE | _DIRECTORY, symlink),
                    ("junc", _REPARSE | _DIRECTORY, junction),
                    ("cloud", _REPARSE | _DIRECTORY, 0x9000001A),
                    ("tag-without-flag", _DIRECTORY, symlink),
                    ("plain", _DIRECTORY, 0),
                ),
            ),
            (_NO_MORE_FILES, b""),
        ]
    )

    verdicts = {
        name: sc11_windows._Entry(name, attributes, tag).is_symlink()
        for name, attributes, tag in _listing(handles)
    }
    assert verdicts == {
        "sym": True,
        "junc": True,
        "cloud": False,
        "tag-without-flag": False,
        "plain": False,
    }


def test_directory_buffer_names_are_read_by_length_not_by_terminator() -> None:
    names = ["Δ", "😀.txt", "a b", "\ud800", "x" * 300]
    handles, _calls = _handles_listing(
        [(0, _batch(*[(name, 0, 0) for name in names])), (_NO_MORE_FILES, b"")]
    )

    # Non-BMP names are surrogate pairs, an unpaired surrogate survives (Windows allows
    # it), and a record is cut by its own length, not by the end of the buffer.
    assert [name for name, _a, _t in _listing(handles)] == names


@pytest.mark.parametrize("status", [_NO_MORE_FILES, _NO_SUCH_FILE], ids=["no-more", "no-such"])
def test_directory_buffer_end_statuses_end_the_listing(status) -> None:
    handles, calls = _handles_listing([(status, b"")])

    assert _listing(handles) == []
    assert len(calls) == 1


def test_directory_buffer_other_failures_raise() -> None:
    handles, _calls = _handles_listing([(0, _batch(("a", 0, 0))), (_ACCESS_DENIED, b"")])
    entries = handles._query(7)

    assert next(entries).name == "a"
    with pytest.raises(OSError) as raised:
        next(entries)
    assert raised.value.errno == sc11_windows._STATUS_ERRNO[_ACCESS_DENIED]


def test_directory_buffer_a_name_lookup_asks_once_with_its_pattern() -> None:
    handles, calls = _handles_listing([(0, _batch(("Alpha.txt", 0, 0)))])

    assert _listing(handles, pattern="ALPHA.TXT") == [("Alpha.txt", 0, 0)]
    # One answer is enough for a single name: no second call, and the pattern is passed.
    assert len(calls) == 1
    assert calls[0]["pattern"] is True
    assert calls[0]["restart"] == 1
