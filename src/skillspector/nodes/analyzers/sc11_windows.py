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

"""Windows support for SC11: read links through directory handles, never by path.

POSIX resolves a shipped link with ``dir_fd`` relative calls. Windows has no
``dir_fd``, so this module speaks to the NT layer directly: every component is opened
relative to the handle of its parent with ``FILE_OPEN_REPARSE_POINT``, which returns a
link itself instead of following it. Everything that parses bytes is a pure function so
it can be tested on any platform; the handle operations load ``ctypes`` bindings only
on Windows.
"""

from __future__ import annotations

import errno
import logging
import ntpath
import os
import stat
import struct
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

_LOG = logging.getLogger(__name__)

IO_REPARSE_TAG_SYMLINK = 0xA000000C
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
SYMLINK_FLAG_RELATIVE = 0x00000001
LINK_TAGS = (IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT)

_HEADER = struct.Struct("<IHH")  # reparse tag, data length, reserved
_NAME_FIELDS = struct.Struct("<HHHH")  # substitute offset/length, print offset/length
_FLAGS = struct.Struct("<I")


@dataclass(frozen=True)
class StatResult:
    """The part of ``os.stat_result`` that link resolution reads."""

    st_mode: int


@dataclass(frozen=True)
class ReparseTarget:
    """A symbolic link or junction target exactly as stored in the reparse point."""

    kind: str  # "symlink" or "junction"
    substitute: str
    print_name: str
    relative: bool


def parse_reparse_buffer(buffer: bytes) -> ReparseTarget | None:
    """Parse a ``REPARSE_DATA_BUFFER`` returned by ``FSCTL_GET_REPARSE_POINT``.

    Returns ``None`` for reparse points that are not symbolic links or junctions
    (cloud placeholders, deduplicated files, ...). Raises ``ValueError`` when the
    buffer is truncated or its offsets point outside it, so a hostile or damaged
    link is reported as unverified instead of being half-read.
    """
    if len(buffer) < _HEADER.size:
        raise ValueError("truncated reparse buffer")
    tag, data_length, _reserved = _HEADER.unpack_from(buffer, 0)
    if tag not in LINK_TAGS:
        return None
    end = _HEADER.size + data_length
    if end > len(buffer):
        raise ValueError("reparse data length exceeds the buffer")
    cursor = _HEADER.size
    if cursor + _NAME_FIELDS.size > end:
        raise ValueError("truncated reparse name fields")
    sub_offset, sub_length, print_offset, print_length = _NAME_FIELDS.unpack_from(buffer, cursor)
    cursor += _NAME_FIELDS.size
    relative = False
    if tag == IO_REPARSE_TAG_SYMLINK:
        if cursor + _FLAGS.size > end:
            raise ValueError("truncated symbolic link flags")
        (flags,) = _FLAGS.unpack_from(buffer, cursor)
        relative = bool(flags & SYMLINK_FLAG_RELATIVE)
        cursor += _FLAGS.size

    def read(offset: int, length: int) -> str:
        if offset % 2 or length % 2:
            raise ValueError("reparse name is not UTF-16 aligned")
        start = cursor + offset
        stop = start + length
        if stop > end:
            raise ValueError("reparse name leaves the buffer")
        text = buffer[start:stop].decode("utf-16-le", "surrogatepass")
        if "\x00" in text:
            raise ValueError("reparse name contains NUL")
        return text

    return ReparseTarget(
        kind="symlink" if tag == IO_REPARSE_TAG_SYMLINK else "junction",
        substitute=read(sub_offset, sub_length),
        print_name=read(print_offset, print_length),
        relative=relative,
    )


# Characters that change how NT parses a single relative name: ``\`` and ``/`` split it
# into components, ``:`` selects an alternate data stream (``a::$DATA`` opens ``a``), and
# the rest are wildcards or reserved. A component holding one is never opened.
_FORBIDDEN_COMPONENT = frozenset('\\/:*?"<>|')


def check_component(name: str) -> str:
    """Return *name* if it is one plain path component, else raise ``OSError``.

    A name NT would parse (a separator, a wildcard, a stream) cannot be the name of an
    entry, so the error is "no such entry" and a link to it is dangling.
    """
    if (
        not name
        or name in (".", "..")
        or any(char in _FORBIDDEN_COMPONENT or ord(char) < 32 for char in name)
    ):
        raise OSError(errno.ENOENT, "not a plain path component", name)
    return name


def encode_name(name: str) -> bytes:
    """*name* as NT counts it: UTF-16 code units, two bytes each.

    A character outside the basic plane is two units, so ``len(name) * 2`` would cut
    the name short. A lone surrogate is a valid NTFS name and is kept as it is.
    """
    return name.encode("utf-16-le", "surrogatepass")


def nt_path(path: str | os.PathLike[str]) -> str:
    """The NT object-manager spelling of an absolute Windows path."""
    text = ntpath.abspath(os.fspath(path))
    if text.startswith("\\\\?\\UNC\\"):
        return "\\??\\UNC\\" + text[8:]
    if text.startswith("\\\\?\\"):
        return "\\??\\" + text[4:]
    if text.startswith("\\\\"):
        return "\\??\\UNC\\" + text[2:]
    return "\\??\\" + text


def _path_name_call(function: str, path: str) -> str:
    """Run a kernel32 path-name function on *path*; *path* itself if that is not possible."""
    try:
        import ctypes
        from ctypes import wintypes

        call = getattr(ctypes.WinDLL("kernel32"), function)  # type: ignore[attr-defined]
        call.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
        call.restype = wintypes.DWORD
        size = 32768
        buffer = ctypes.create_unicode_buffer(size)
        written = call(path, buffer, size)
        return buffer.value if 0 < written < size else path
    except Exception:  # noqa: BLE001 - a name lookup must never abort a scan
        _LOG.debug("%s failed for the scan root", function, exc_info=True)
        return path


def expand_short_names(path: str) -> str:
    """*path* with any 8.3 short names spelled out, or *path* itself if that is not possible.

    Windows keeps a link target as its creator wrote it, so a scan root handed in as
    ``C:\\Users\\RUNNER~1\\...`` never matches a target written in the long form.
    Windows reads the names along the path to do this. It takes the path by name, so
    a link among the root's own ancestors is traversed, as for any path. Only names are
    used, but a swapped ancestor can add a spelling taken from another directory or hide
    one. This is a known limit; the lookup that decides how names are folded does not
    work this way (see ``case_sensitive_ancestors``).
    A path without ``~`` is returned as it is, without asking Windows, and nothing
    here may raise: a failed lookup leaves the root as it was, which only costs a
    false "outside" report.
    """
    if os.name != "nt" or "~" not in path or "\0" in path:
        return path
    return _path_name_call("GetLongPathNameW", path)


_COMPARE_STRING_ORDINAL: object = None
_COMPARE_UNAVAILABLE = False


def _utf16_units(text: str) -> int:
    """The length of *text* in UTF-16 code units, which is what the Windows API counts."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def _compare_string_ordinal() -> object:
    """kernel32's ``CompareStringOrdinal``, loaded once. May raise off Windows."""
    global _COMPARE_STRING_ORDINAL
    if _COMPARE_STRING_ORDINAL is None:
        import ctypes
        from ctypes import wintypes

        function = ctypes.WinDLL("kernel32").CompareStringOrdinal  # type: ignore[attr-defined]
        function.argtypes = (
            wintypes.LPCWSTR,
            ctypes.c_int,
            wintypes.LPCWSTR,
            ctypes.c_int,
            wintypes.BOOL,
        )
        function.restype = ctypes.c_int
        _COMPARE_STRING_ORDINAL = function
    return _COMPARE_STRING_ORDINAL


def names_equal(first: str, second: str) -> bool:
    """Whether Windows treats two file names as the same name.

    NTFS folds case with its own upcase table, which is neither ``str.casefold`` nor
    ``str.upper``. Measured: ``\u00df`` and ``ss``, ``\u00b5`` and ``\u03bc``, ``\u017f`` and ``s``, and
    letters outside the basic plane are different names on NTFS but equal under
    ``casefold``, and a match on that basis would take another directory for the root.
    Windows is asked instead; off Windows, or if the call fails, only identical names are
    equal, which can only cost a false "outside".

    This table is right only where names are case insensitive; callers ask
    ``case_sensitive_ancestors`` for the directories that are not. Not detected: the
    rules of a non-Windows file server, which the local table does not describe.
    """
    if first == second:
        return True
    global _COMPARE_UNAVAILABLE
    if os.name != "nt" or _COMPARE_UNAVAILABLE:
        return False
    try:
        function = _compare_string_ordinal()
    except Exception:  # noqa: BLE001 - a name comparison must never abort a scan
        _LOG.debug("CompareStringOrdinal is not available", exc_info=True)
        _COMPARE_UNAVAILABLE = True
        return False
    try:
        # The counts are UTF-16 code units, not characters: a letter outside the basic
        # plane is two units, and counting characters would drop the end of the name.
        return bool(
            function(first, _utf16_units(first), second, _utf16_units(second), True) == 2  # type: ignore[operator]
        )
    except Exception:  # noqa: BLE001 - a name comparison must never abort a scan
        _LOG.debug("name comparison failed", exc_info=True)
        return False


def short_names(path: str) -> str:
    """*path* with every component in its 8.3 short form, or *path* itself if not possible.

    Used only on the scan root, to learn the short spelling of each of its own
    components so that a link target written with short names still matches the root.
    Like ``expand_short_names`` it takes the path by name, so it has the same limit.
    Nothing here may raise.
    """
    if os.name != "nt" or "\0" in path:
        return path
    return _path_name_call("GetShortPathNameW", path)


_FILE_CASE_SENSITIVE_INFORMATION = 71
_FILE_CS_FLAG_CASE_SENSITIVE_DIR = 0x1
_DRIVE_REMOTE = 4


def case_sensitive_ancestors(parts: Sequence[str], pinned_root: int | None = None) -> list[bool]:
    """Whether each ancestor directory of a path is case sensitive, read through handles.

    *parts* are the components of an absolute path, drive first (``["C:", "Users",
    "skill"]``). The result has one entry per directory above the last component, in
    order: ``["C:\\", "C:\\Users"]`` here. Entry ``i`` says how names inside
    ``parts[: i + 1]`` are compared, so it decides how component ``i + 1`` is matched.

    NTFS can mark a single directory case sensitive (``fsutil file
    setCaseSensitiveInfo``), and there ``skill`` and ``SKILL`` are two directories.

    With *pinned_root*, the handle of the scan root, the walk must end at that very
    directory (same volume and file id); otherwise it read some other directory that the
    names happen to lead to, and nothing it learned counts.

    ``False`` means Windows answered that the directory is not marked. ``True`` is every
    other outcome: the answer says it is marked, or it could not be learned (a directory
    that cannot be opened, an API that does not load, another status such as FAT or an
    old build, a network drive whose server may follow other rules, a reparse point in
    the way, a walk that does not end at the pinned root). Names are then compared
    exactly, which can only cost a false "outside".
    Off Windows nothing is marked, because POSIX matching is exact already. Never raises.
    """
    count = max(0, len(parts) - 1)
    if os.name != "nt":
        return [False] * count
    handles = load()
    if handles is None:
        return [True] * count
    return handles.case_sensitive_ancestors(parts, pinned_root)


_STATUS_ERRNO = {
    0xC0000034: errno.ENOENT,  # object name not found
    0xC000003A: errno.ENOENT,  # object path not found
    0xC0000033: errno.ENOENT,  # object name invalid
    0xC0000103: errno.ENOTDIR,  # not a directory
    0xC00000BA: errno.EISDIR,  # is a directory
    0xC0000022: errno.EACCES,  # access denied
    0xC0000043: errno.EBUSY,  # sharing violation
    0xC0000056: errno.ENOENT,  # delete pending
}


def _oserror(status: int, name: str = "") -> OSError:
    code = status & 0xFFFFFFFF
    return OSError(_STATUS_ERRNO.get(code, errno.EIO), f"NTSTATUS 0x{code:08X}", name)


ATTR_DIRECTORY = 0x10
ATTR_REPARSE_POINT = 0x400

_FILE_LIST_DIRECTORY = 0x1
_FILE_READ_ATTRIBUTES = 0x80
_FILE_TRAVERSE = 0x20
_SYNCHRONIZE = 0x100000
_FILE_OPEN = 1
_FILE_DIRECTORY_FILE = 0x1
_FILE_SYNCHRONOUS_IO_NONALERT = 0x20
_FILE_OPEN_REPARSE_POINT = 0x200000
_OBJ_CASE_INSENSITIVE = 0x40
_FSCTL_GET_REPARSE_POINT = 0x900A8
_FILE_ATTRIBUTE_TAG_INFORMATION = 35
_FILE_ID_INFORMATION = 59
_FILE_FULL_DIRECTORY_INFORMATION = 2
_STATUS_NO_MORE_FILES = 0x80000006
_STATUS_NO_SUCH_FILE = 0xC000000F
_REPARSE_BUFFER_SIZE = 16 * 1024


class _Bindings:
    """ctypes declarations for the handful of NT calls used here (Windows only)."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self.ctypes = ctypes
        self.wintypes = wintypes
        ntdll = ctypes.WinDLL("ntdll")  # type: ignore[attr-defined]
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]

        class UnicodeString(ctypes.Structure):
            _fields_ = (
                ("Length", ctypes.c_ushort),
                ("MaximumLength", ctypes.c_ushort),
                ("Buffer", ctypes.c_void_p),
            )

        class ObjectAttributes(ctypes.Structure):
            _fields_ = (
                ("Length", ctypes.c_ulong),
                ("RootDirectory", ctypes.c_void_p),
                ("ObjectName", ctypes.POINTER(UnicodeString)),
                ("Attributes", ctypes.c_ulong),
                ("SecurityDescriptor", ctypes.c_void_p),
                ("SecurityQualityOfService", ctypes.c_void_p),
            )

        class IoStatusBlock(ctypes.Structure):
            _fields_ = (("Status", ctypes.c_void_p), ("Information", ctypes.c_void_p))

        self.UnicodeString = UnicodeString
        self.ObjectAttributes = ObjectAttributes
        self.IoStatusBlock = IoStatusBlock
        void_p = ctypes.c_void_p
        ntdll.NtCreateFile.argtypes = (
            ctypes.POINTER(void_p),
            ctypes.c_ulong,
            ctypes.POINTER(ObjectAttributes),
            ctypes.POINTER(IoStatusBlock),
            void_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            void_p,
            ctypes.c_ulong,
        )
        ntdll.NtCreateFile.restype = ctypes.c_long
        ntdll.NtQueryInformationFile.argtypes = (
            void_p,
            ctypes.POINTER(IoStatusBlock),
            void_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
        )
        ntdll.NtQueryInformationFile.restype = ctypes.c_long
        ntdll.NtQueryDirectoryFile.argtypes = (
            void_p,
            void_p,
            void_p,
            void_p,
            ctypes.POINTER(IoStatusBlock),
            void_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ubyte,
            void_p,
            ctypes.c_ubyte,
        )
        ntdll.NtQueryDirectoryFile.restype = ctypes.c_long
        kernel32.DeviceIoControl.argtypes = (
            void_p,
            wintypes.DWORD,
            void_p,
            wintypes.DWORD,
            void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            void_p,
        )
        kernel32.DeviceIoControl.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = (void_p,)
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.GetCurrentProcess.restype = void_p
        kernel32.GetDriveTypeW.argtypes = (wintypes.LPCWSTR,)
        kernel32.GetDriveTypeW.restype = wintypes.UINT
        kernel32.DuplicateHandle.argtypes = (
            void_p,
            void_p,
            void_p,
            ctypes.POINTER(void_p),
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        )
        kernel32.DuplicateHandle.restype = wintypes.BOOL
        self.ntdll = ntdll
        self.kernel32 = kernel32


class _Entry:
    """A directory entry as the walker reads it, taken from the pinned directory."""

    __slots__ = ("attributes", "name", "tag")

    def __init__(self, name: str, attributes: int, tag: int) -> None:
        self.name = name
        self.attributes = attributes
        self.tag = tag

    def is_symlink(self) -> bool:
        # Symbolic links and junctions both count: the walker never enters either.
        return bool(self.attributes & ATTR_REPARSE_POINT) and self.tag in LINK_TAGS

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        return bool(self.attributes & ATTR_DIRECTORY) and not self.is_symlink()

    def is_file(self, *, follow_symlinks: bool = True) -> bool:
        return not (self.attributes & ATTR_DIRECTORY) and not self.is_symlink()


class _Scanner:
    def __init__(self, entries: Iterator[_Entry]) -> None:
        self._entries = entries

    def __enter__(self) -> _Scanner:
        return self

    def __exit__(self, *exc_info: object) -> None:
        close = getattr(self._entries, "close", None)
        if close is not None:
            close()

    def __iter__(self) -> Iterator[_Entry]:
        return self._entries


class WindowsHandles:
    """Directory handles for SC11 on Windows; mirrors the POSIX calls it replaces.

    Handles are plain integers so the scanner can carry them like file descriptors.
    """

    def __init__(self) -> None:
        self._b = _Bindings()

    # -- opening ---------------------------------------------------------------------
    def _open(
        self,
        name: str,
        parent: int | None,
        *,
        access: int,
        options: int,
        follow: bool = False,
    ) -> int:
        b = self._b
        ctypes = b.ctypes
        encoded = encode_name(name)
        buffer = ctypes.create_string_buffer(encoded + b"\0\0")
        size = len(encoded)
        text = b.UnicodeString(size, size + 2, ctypes.cast(buffer, ctypes.c_void_p))
        attributes = b.ObjectAttributes(
            ctypes.sizeof(b.ObjectAttributes),
            parent,
            ctypes.pointer(text),
            _OBJ_CASE_INSENSITIVE,
            None,
            None,
        )
        handle = ctypes.c_void_p()
        status_block = b.IoStatusBlock()
        flags = options | _FILE_SYNCHRONOUS_IO_NONALERT
        if not follow:
            flags |= _FILE_OPEN_REPARSE_POINT
        status = b.ntdll.NtCreateFile(
            ctypes.byref(handle),
            access | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE,
            ctypes.byref(attributes),
            ctypes.byref(status_block),
            None,
            0,
            7,
            _FILE_OPEN,
            flags,
            None,
            0,
        )
        if status < 0:
            raise _oserror(status, name)
        return int(handle.value or 0)

    def open_root(self, path: str | os.PathLike[str]) -> int:
        """Open the skill root by name, once. A root that is itself a link is followed."""
        return self._open(
            nt_path(path),
            None,
            access=_FILE_LIST_DIRECTORY | _FILE_TRAVERSE,
            options=_FILE_DIRECTORY_FILE,
            follow=True,
        )

    def open_child(
        self,
        parent: int,
        name: str,
        *,
        access: int = _FILE_LIST_DIRECTORY | _FILE_TRAVERSE,
        any_reparse: bool = False,
    ) -> int:
        """Open directory *name* below *parent*; a link or non-directory is refused.

        With *any_reparse* every reparse point is refused, not only symbolic links and
        junctions: another kind (a name surrogate from a filter driver) can also send a
        path somewhere else.
        """
        handle = self._open(
            check_component(name),
            parent,
            access=access,
            options=_FILE_DIRECTORY_FILE,
        )
        try:
            attributes, tag = self._attribute_tag(handle)
            if attributes & ATTR_REPARSE_POINT and (any_reparse or tag in LINK_TAGS):
                raise OSError(errno.ELOOP, "directory is a link", name)
        except BaseException:
            self.close(handle)
            raise
        return handle

    def open_drive_root(self, drive: str) -> int:
        """Open the root directory of a drive such as ``C:``."""
        return self._open(
            nt_path(drive + "\\"),
            None,
            access=_FILE_TRAVERSE,
            options=_FILE_DIRECTORY_FILE,
            follow=True,
        )

    def drive_is_remote(self, drive: str) -> bool:
        """Whether the drive is a network drive."""
        function = self._b.kernel32.GetDriveTypeW
        return bool(function(drive + "\\") == _DRIVE_REMOTE)

    def case_flag(self, handle: int) -> bool:
        """Whether names inside the open directory are compared case sensitively.

        The buffer starts as all ones, so a call that reports success without filling it
        reads as "case sensitive". Only an answer of exactly zero means "not marked".
        ``True`` also when Windows gives no plain answer, so that unknown means exact.
        """
        b = self._b
        ctypes = b.ctypes
        buffer = (ctypes.c_ubyte * 4)(0xFF, 0xFF, 0xFF, 0xFF)
        status_block = b.IoStatusBlock()
        status = b.ntdll.NtQueryInformationFile(
            handle,
            ctypes.byref(status_block),
            buffer,
            4,
            _FILE_CASE_SENSITIVE_INFORMATION,
        )
        if status != 0:
            return True
        (flags,) = struct.unpack("<I", bytes(buffer))
        return bool(flags != 0)

    def file_id(self, handle: int) -> bytes | None:
        """Volume serial number and 128 bit file id of an open file; ``None`` if unknown."""
        b = self._b
        ctypes = b.ctypes
        buffer = (ctypes.c_ubyte * 24)()
        status_block = b.IoStatusBlock()
        status = b.ntdll.NtQueryInformationFile(
            handle, ctypes.byref(status_block), buffer, 24, _FILE_ID_INFORMATION
        )
        identity = bytes(buffer)
        # A success that wrote nothing leaves zeros, and two such answers would compare
        # equal; a volume serial or file id of all zeros or all ones is not an identity.
        if status != 0 or not any(identity[:8]) or not any(identity[8:]):
            return None
        if identity[:8] == b"\xff" * 8 or identity[8:] == b"\xff" * 16:
            return None
        return identity

    def same_directory(self, first: int, second: int) -> bool:
        """Whether two open handles are the same file on the same volume."""
        identity = self.file_id(first)
        return bool(identity is not None and identity == self.file_id(second))

    def case_sensitive_ancestors(
        self, parts: Sequence[str], pinned_root: int | None = None
    ) -> list[bool]:
        """See the module function. Every directory is opened relative to the one above.

        Nothing is reopened by pathname, and any reparse point on the way is refused
        instead of followed, so a directory swapped for a link cannot send the lookup
        to another place. The walk ends by opening the scan root itself the same way
        and, when *pinned_root* is given, comparing it with that handle: a directory
        swapped for a plain directory is not the root's ancestor either.
        """
        count = max(0, len(parts) - 1)
        unknown = [True] * count
        if count == 0:
            return unknown
        if not (len(parts[0]) == 2 and parts[0][0].isalpha() and parts[0][1] == ":"):
            return unknown  # not a drive letter: the walk would start from the wrong place
        flags = list(unknown)
        handle: int | None = None
        verified = pinned_root is None
        try:
            if self.drive_is_remote(parts[0]):
                return unknown
            handle = self.open_drive_root(parts[0])
            for index in range(count):
                flags[index] = self.case_flag(handle)
                child = self.open_child(
                    handle, parts[index + 1], access=_FILE_TRAVERSE, any_reparse=True
                )
                previous, handle = handle, child
                try:
                    self.close(previous)
                except Exception:  # noqa: BLE001
                    _LOG.debug("closing a directory handle failed", exc_info=True)
            # ``handle`` is now the scan root itself, opened through its ancestors.
            if pinned_root is not None:
                verified = self.same_directory(handle, pinned_root)
        except Exception:  # noqa: BLE001 - a lookup must never abort a scan
            _LOG.debug("case sensitivity lookup stopped at an ancestor", exc_info=True)
            verified = pinned_root is None
        finally:
            if handle is not None:
                try:
                    self.close(handle)
                except Exception:  # noqa: BLE001
                    _LOG.debug("closing a directory handle failed", exc_info=True)
        return flags if verified else unknown

    def dup(self, handle: int) -> int:
        b = self._b
        ctypes = b.ctypes
        process = b.kernel32.GetCurrentProcess()
        copy = ctypes.c_void_p()
        if not b.kernel32.DuplicateHandle(
            process, handle, process, ctypes.byref(copy), 0, False, 2
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        return int(copy.value or 0)

    def close(self, handle: int) -> None:
        self._b.kernel32.CloseHandle(handle)

    # -- reading ---------------------------------------------------------------------
    def _attribute_tag(self, handle: int) -> tuple[int, int]:
        b = self._b
        ctypes = b.ctypes
        buffer = (ctypes.c_ubyte * 8)()
        status_block = b.IoStatusBlock()
        status = b.ntdll.NtQueryInformationFile(
            handle,
            ctypes.byref(status_block),
            buffer,
            8,
            _FILE_ATTRIBUTE_TAG_INFORMATION,
        )
        if status < 0:
            raise _oserror(status)
        attributes, tag = struct.unpack("<II", bytes(buffer))
        return attributes, tag

    def lstat(self, parent: int, name: str) -> StatResult:
        """Classify *name* below *parent* without following it (``st_mode`` only)."""
        handle = self._open(check_component(name), parent, access=0, options=0)
        try:
            attributes, tag = self._attribute_tag(handle)
        finally:
            self.close(handle)
        if attributes & ATTR_REPARSE_POINT and tag in LINK_TAGS:
            return StatResult(stat.S_IFLNK | 0o777)
        if attributes & ATTR_DIRECTORY:
            return StatResult(stat.S_IFDIR | 0o777)
        return StatResult(stat.S_IFREG | 0o666)

    def readlink(self, parent: int, name: str) -> str:
        """The stored target of the link *name*, exactly as written in the reparse point."""
        b = self._b
        ctypes = b.ctypes
        handle = self._open(check_component(name), parent, access=0, options=0)
        try:
            buffer = ctypes.create_string_buffer(_REPARSE_BUFFER_SIZE)
            returned = b.wintypes.DWORD()
            if not b.kernel32.DeviceIoControl(
                handle,
                _FSCTL_GET_REPARSE_POINT,
                None,
                0,
                buffer,
                _REPARSE_BUFFER_SIZE,
                ctypes.byref(returned),
                None,
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            target = parse_reparse_buffer(buffer.raw[: returned.value])
        except ValueError as exc:
            raise OSError(errno.EINVAL, str(exc), name) from exc
        finally:
            self.close(handle)
        if target is None:
            raise OSError(errno.EINVAL, "not a link", name)
        return target.substitute

    def real_name(self, parent: int, name: str) -> str:
        """The name *name* has on disk, so a short (8.3) or differently cased spelling
        cannot hide a sensitive path from the lexical checks."""
        check_component(name)
        # A directory query keeps its search pattern on the file object, and a duplicated
        # handle shares that object. The query therefore runs on a directory object of
        # its own, reopened relative to the pinned parent (an empty name is the parent
        # itself, so no name is resolved again), and leaves the parent's listing alone.
        fresh = self._open("", parent, access=_FILE_LIST_DIRECTORY, options=_FILE_DIRECTORY_FILE)
        try:
            for entry in self._query(fresh, pattern=name):
                return entry.name
        finally:
            self.close(fresh)
        raise OSError(errno.ENOENT, "no such entry", name)

    def scandir(self, directory: int) -> _Scanner:
        return _Scanner(self._query(directory))

    def _query(self, directory: int, *, pattern: str | None = None) -> Iterator[_Entry]:
        b = self._b
        ctypes = b.ctypes
        buffer = ctypes.create_string_buffer(64 * 1024)
        name_buffer = None
        name_text = None
        if pattern is not None:
            encoded = encode_name(pattern)
            name_buffer = ctypes.create_string_buffer(encoded + b"\0\0")
            size = len(encoded)
            name_text = b.UnicodeString(size, size + 2, ctypes.cast(name_buffer, ctypes.c_void_p))
        restart = 1
        while True:
            status_block = b.IoStatusBlock()
            status = b.ntdll.NtQueryDirectoryFile(
                directory,
                None,
                None,
                None,
                ctypes.byref(status_block),
                buffer,
                len(buffer),
                _FILE_FULL_DIRECTORY_INFORMATION,
                0,
                ctypes.byref(name_text) if name_text is not None else None,
                restart,
            )
            restart = 0
            if (status & 0xFFFFFFFF) in (_STATUS_NO_MORE_FILES, _STATUS_NO_SUCH_FILE):
                return
            if status < 0:
                raise _oserror(status)
            raw = buffer.raw
            offset = 0
            while True:
                (following,) = struct.unpack_from("<I", raw, offset)
                attributes, name_length, tag = struct.unpack_from("<III", raw, offset + 56)
                name = raw[offset + 68 : offset + 68 + name_length].decode(
                    "utf-16-le", "surrogatepass"
                )
                if name not in (".", ".."):
                    yield _Entry(name, attributes, tag)
                if not following:
                    break
                offset += following
            if pattern is not None:
                return


def load() -> WindowsHandles | None:
    """The Windows handle backend, or ``None`` where it cannot be used."""
    if os.name != "nt":
        return None
    try:
        return WindowsHandles()
    except (AttributeError, OSError, ImportError):
        return None
