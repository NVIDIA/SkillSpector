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


def _fake_case_api(monkeypatch, *, handle=1, status=0, flags=1, query_raises=None, drive=3):
    """Stand-ins for CreateFileW, NtQueryInformationFile and CloseHandle."""
    import ctypes

    log: dict = {"closed": [], "opened": [], "queries": [], "drives": []}

    class _Create:
        def __call__(self, path, *arguments):
            log["opened"].append((path, arguments))
            return handle

    class _Query:
        def __call__(self, opened, block, buffer, size, information_class):
            log["queries"].append((opened, size, information_class))
            if query_raises is not None:
                raise query_raises
            buffer._obj.value = flags
            return status

    class _Close:
        def __call__(self, opened):
            log["closed"].append(opened)
            return 1

    class _DriveType:
        def __call__(self, root):
            log["drives"].append(root)
            return drive

    class _Dll:
        def __init__(self, name):
            self.CreateFileW = _Create()
            self.CloseHandle = _Close()
            self.NtQueryInformationFile = _Query()
            self.GetDriveTypeW = _DriveType()

    monkeypatch.setattr(ctypes, "WinDLL", _Dll, raising=False)
    monkeypatch.setattr(sc11_windows.os, "name", "nt")
    return log


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"status": 0, "flags": 1}, True),
        ({"status": 0, "flags": 0}, False),
        ({"status": 0, "flags": 0x2}, False),
        # Anything but a plain answer is treated as case sensitive: exact comparison.
        ({"status": 0xC0000003}, True),
        ({"status": -1073741821}, True),  # the same status as a signed int
        ({"status": 0xC00000BB}, True),
        ({"status": 0xC0000022}, True),
        ({"handle": None}, True),
        ({"handle": 0xFFFFFFFFFFFFFFFF}, True),
        ({"query_raises": OSError("boom")}, True),
        ({"query_raises": AttributeError("no such function")}, True),
        # A network drive: the server may follow other rules, so nothing is asked of it.
        ({"drive": 4, "status": 0, "flags": 0}, True),
        ({"drive": 3, "status": 0, "flags": 0}, False),
        ({"drive": 2, "status": 0, "flags": 0}, False),
    ],
)
def test_case_sensitive_directory_follows_the_flag_and_fails_closed(
    monkeypatch, kwargs, expected
) -> None:
    with monkeypatch.context() as patched:
        log = _fake_case_api(patched, **kwargs)
        assert sc11_windows.case_sensitive_directory("C:\\Users\\skill") is expected

    # A handle that was opened is closed exactly once, whatever the answer.
    opened = kwargs.get("handle", 1)
    asked = kwargs.get("drive", 3) != 4 and opened not in (None, 0xFFFFFFFFFFFFFFFF)
    assert log["closed"] == ([opened] if asked else [])
    assert log["drives"] == ["C:\\"]
    if asked:
        # Information class 71, four bytes.
        assert log["queries"][0][1:] == (4, 71)


def test_case_sensitive_directory_opens_a_directory_for_attributes_only(monkeypatch) -> None:
    with monkeypatch.context() as patched:
        log = _fake_case_api(patched)
        sc11_windows.case_sensitive_directory("C:\\Users\\skill")

    path, arguments = log["opened"][0]
    access, share, _security, disposition, flags, _template = arguments
    # The extended-length form: no 260 character limit, and the path is read as written.
    assert path == "\\\\?\\C:\\Users\\skill"
    assert access == 0x80  # FILE_READ_ATTRIBUTES: nothing is read or written
    assert share == 0x7
    assert disposition == 3  # OPEN_EXISTING
    assert flags == 0x02000000  # BACKUP_SEMANTICS, so a directory opens; links are followed


def test_case_sensitive_directory_is_false_off_windows_and_for_a_nul(monkeypatch) -> None:
    if __import__("os").name != "nt":
        assert sc11_windows.case_sensitive_directory("/a/b") is False
    with monkeypatch.context() as patched:
        log = _fake_case_api(patched)
        assert sc11_windows.case_sensitive_directory("C:\\a\0b") is False

    assert log["opened"] == []


def test_case_sensitive_directory_opens_a_deep_path_without_the_260_limit(monkeypatch) -> None:
    deep = "C:\\" + "\\".join(["d" * 40] * 8)
    with monkeypatch.context() as patched:
        log = _fake_case_api(patched)
        sc11_windows.case_sensitive_directory(deep)

    assert len(deep) > 260
    assert log["opened"][0][0] == "\\\\?\\" + deep
