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

"""Write reports without following attacker-replaced paths."""

from __future__ import annotations

import errno
import os
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from secrets import token_hex
from shutil import copyfileobj
from stat import S_ISREG, filemode
from typing import BinaryIO

from skillspector.input_handler import (
    _normalize_root_owned_alias,
    _open_regular_file_no_follow,
    _windows_normalized_path,
)

_POSIX_SECURE_OUTPUT_SUPPORTED = (
    hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
    and {os.open, os.stat, os.rename, os.unlink} <= os.supports_dir_fd
    and os.stat in os.supports_follow_symlinks
)
_WINDOWS_REPORT_OUTPUT_SUPPORTED = os.name == "nt"
_SECURE_OUTPUT_SUPPORTED = _POSIX_SECURE_OUTPUT_SUPPORTED or _WINDOWS_REPORT_OUTPUT_SUPPORTED


def require_secure_file_output() -> None:
    """Reject unsupported file writes before starting potentially costly scans."""
    if not _SECURE_OUTPUT_SUPPORTED:
        raise ValueError(
            "Safe file output is unsupported on this platform. "
            "For scan or batch reports, omit --output; for baselines, use --output -. "
            "Redirect stdout to a new file outside the scan target, and replace "
            "an existing report only after the command succeeds."
        )


def require_secure_baseline_output() -> None:
    """Reject baseline writes that need descriptor-relative POSIX operations."""
    if os.name != "posix" or not _SECURE_OUTPUT_SUPPORTED:
        raise ValueError(
            "Safe baseline output is unsupported on this platform. "
            "Use --output - and redirect stdout to a new file outside the scan target, "
            "then replace the baseline only after the command succeeds."
        )


def restrict_temporary_access(descriptor: int, *, output_kind: str) -> None:
    """Remove inherited access before a temporary file receives output data."""
    if os.name == "posix":
        # Also masks named-user/group ACL grants on POSIX ACL implementations.
        os.fchmod(descriptor, 0o600)
    if sys.platform != "darwin":
        return

    # macOS extended ACL grants are independent of permission bits. Use the
    # already-open descriptor so clearing them cannot follow a swapped path.
    import ctypes

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        init_acl = libc.acl_init
        set_acl = libc.acl_set_fd_np
        free_acl = libc.acl_free
    except AttributeError:
        # Filesystems/platforms without extended ACL support need only mode bits.
        return
    init_acl.argtypes = [ctypes.c_int]
    init_acl.restype = ctypes.c_void_p
    set_acl.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    set_acl.restype = ctypes.c_int
    free_acl.argtypes = [ctypes.c_void_p]
    free_acl.restype = ctypes.c_int
    empty_acl = init_acl(0)
    if not empty_acl:
        raise OSError(ctypes.get_errno(), f"Could not initialize {output_kind} ACL")
    try:
        if set_acl(descriptor, empty_acl, 0x100) != 0:  # ACL_TYPE_EXTENDED
            error = ctypes.get_errno()
            if error not in {errno.ENOTSUP, errno.EOPNOTSUPP}:
                raise OSError(error, f"Could not clear inherited {output_kind} ACLs")
    finally:
        free_acl(empty_acl)


@contextmanager
def open_output_parent(path: str | Path) -> Iterator[tuple[Path, int]]:
    """Keep a no-follow parent descriptor open for all operations on an output."""
    require_secure_baseline_output()
    absolute = _normalize_root_owned_alias(Path(path))
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_PATH", os.O_RDONLY)
    directory_fd = None
    try:
        try:
            directory_fd = os.open(absolute.anchor, flags)
            for part in absolute.parts[1:-1]:
                next_fd = os.open(part, flags, dir_fd=directory_fd)
                os.close(directory_fd)
                directory_fd = next_fd
        except OSError as exc:
            if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                detail = "an output directory is a symlink or is not a directory"
            elif isinstance(exc, FileNotFoundError):
                detail = "the output directory does not exist"
            else:
                detail = exc.strerror or str(exc)
            raise ValueError(
                f"Could not open output directory for {str(path)!r}: {detail}."
            ) from exc
        yield absolute, directory_fd
    finally:
        if directory_fd is not None:
            os.close(directory_fd)


def write_text_no_follow(path: str | Path, text: str) -> None:
    """Atomically replace a regular output through an anchored parent descriptor.

    Files are created privately, including replacements. A final-component swap
    cannot redirect the write; a parent swap cannot change the opened directory.
    Platforms without these guarantees must use explicitly managed stdout.
    """
    _write_output_no_follow(path, lambda stream: stream.write(text.encode("utf-8")))


def copy_report_no_follow(
    source: Path, destination: Path, parent_identity: tuple[int, int]
) -> None:
    """Publish an extension's staged report in the previously validated directory."""
    with _open_regular_file_no_follow(source) as report:
        _write_output_no_follow(
            destination, lambda stream: copyfileobj(report, stream), parent_identity=parent_identity
        )


def _write_output_no_follow(
    path: str | Path,
    write: Callable[[BinaryIO], object],
    *,
    parent_identity: tuple[int, int] | None = None,
) -> None:
    if not _SECURE_OUTPUT_SUPPORTED:
        require_secure_file_output()
    if _WINDOWS_REPORT_OUTPUT_SUPPORTED:
        _write_output_no_follow_windows(path, write, parent_identity=parent_identity)
        return
    temporary_name = None
    try:
        with open_output_parent(path) as (absolute, directory_fd):
            if parent_identity is not None:
                parent = os.fstat(directory_fd)
                if (parent.st_dev, parent.st_ino) != parent_identity:
                    raise ValueError("Report output directory changed during the scan.")
            try:
                try:
                    existing = os.stat(absolute.name, dir_fd=directory_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    if not S_ISREG(existing.st_mode):
                        raise ValueError(
                            f"Refusing to overwrite non-regular output {str(path)!r} "
                            f"(type {filemode(existing.st_mode)[0]!r})."
                        )
                    descriptor = os.open(
                        absolute.name,
                        os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                        dir_fd=directory_fd,
                    )
                    try:
                        if not S_ISREG(os.fstat(descriptor).st_mode):
                            raise ValueError(
                                f"Refusing to overwrite non-regular output {str(path)!r}."
                            )
                    finally:
                        os.close(descriptor)
                candidate = f".skillspector-output-{token_hex(16)}"
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=directory_fd,
                )
                temporary_name = candidate
                with os.fdopen(fd, "wb") as stream:
                    restrict_temporary_access(stream.fileno(), output_kind="report")
                    write(stream)
                os.replace(
                    temporary_name,
                    absolute.name,
                    src_dir_fd=directory_fd,
                    dst_dir_fd=directory_fd,
                )
                temporary_name = None
            finally:
                if temporary_name is not None:
                    try:
                        os.unlink(temporary_name, dir_fd=directory_fd)
                    except FileNotFoundError:
                        pass
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            detail = "an output directory is a symlink or is not a directory"
        elif isinstance(exc, FileNotFoundError):
            detail = "the output directory does not exist"
        else:
            detail = exc.strerror or str(exc)
        raise ValueError(f"Could not write output {str(path)!r}: {detail}.") from exc


def _write_output_no_follow_windows(
    path: str | Path,
    write: Callable[[BinaryIO], object],
    *,
    parent_identity: tuple[int, int] | None = None,
) -> None:
    """Atomically replace a report through an anchored Windows directory handle.

    The parent directory is opened once with ``FILE_FLAG_OPEN_REPARSE_POINT`` and
    its canonical path is compared with the requested one. The temporary report
    is created relative to that same directory handle with ``NtCreateFile`` and
    exclusively shared, filled by ``write``, and the rename pins the opened
    parent as ``RootDirectory``, so a path swap cannot redirect the write.
    When ``parent_identity`` is given, the opened directory's volume serial
    number and file index must still match it.

    ``SetFileInformationByHandle(FileRenameInfo)`` rejects a non-NULL
    ``RootDirectory`` with ``ERROR_INVALID_PARAMETER``; ``NtSetInformationFile``
    accepts it and is the only public rename path that keeps the parent handle
    authoritative. A failed rename marks the temporary file delete-on-close.
    """
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    class _FileRenameInformation(ctypes.Structure):
        _fields_ = [
            ("ReplaceIfExists", wintypes.BOOLEAN),
            ("RootDirectory", wintypes.HANDLE),
            ("FileNameLength", wintypes.ULONG),
            ("FileName", wintypes.WCHAR * 1),
        ]

    class _FileIdInfo(ctypes.Structure):
        _fields_ = [
            ("VolumeSerialNumber", ctypes.c_ulonglong),
            ("FileId", ctypes.c_ubyte * 16),
        ]

    class _UnicodeString(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_ushort),
            ("MaximumLength", ctypes.c_ushort),
            ("Buffer", wintypes.LPWSTR),
        ]

    class _ObjectAttributes(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.ULONG),
            ("RootDirectory", wintypes.HANDLE),
            ("ObjectName", ctypes.POINTER(_UnicodeString)),
            ("Attributes", wintypes.ULONG),
            ("SecurityDescriptor", ctypes.c_void_p),
            ("SecurityQualityOfService", ctypes.c_void_p),
        ]

    class _IoStatusBlock(ctypes.Structure):
        _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]

    class _FileDispositionInformation(ctypes.Structure):
        _fields_ = [("DeleteFile", wintypes.BOOLEAN)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    ntdll = ctypes.WinDLL("ntdll")  # type: ignore[attr-defined]

    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    get_file_information = kernel32.GetFileInformationByHandle
    get_file_information.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ByHandleFileInformation)]
    get_file_information.restype = wintypes.BOOL
    get_file_id_information = kernel32.GetFileInformationByHandleEx
    get_file_id_information.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    get_file_id_information.restype = wintypes.BOOL
    get_final_path_name = kernel32.GetFinalPathNameByHandleW
    get_final_path_name.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    get_final_path_name.restype = wintypes.DWORD
    set_file_information = kernel32.SetFileInformationByHandle
    set_file_information.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    set_file_information.restype = wintypes.BOOL
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL
    nt_set_information = ntdll.NtSetInformationFile
    nt_set_information.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_IoStatusBlock),
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.c_int,
    ]
    nt_set_information.restype = ctypes.c_long
    nt_create_file = ntdll.NtCreateFile
    nt_create_file.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        wintypes.ULONG,
        ctypes.POINTER(_ObjectAttributes),
        ctypes.POINTER(_IoStatusBlock),
        ctypes.c_void_p,
        wintypes.ULONG,
        wintypes.ULONG,
        wintypes.ULONG,
        wintypes.ULONG,
        ctypes.c_void_p,
        wintypes.ULONG,
    ]
    nt_create_file.restype = ctypes.c_long
    nt_status_to_error = ntdll.RtlNtStatusToDosError
    nt_status_to_error.argtypes = [ctypes.c_long]
    nt_status_to_error.restype = wintypes.ULONG

    error_file_not_found = 2
    error_path_not_found = 3
    generic_write = 0x40000000
    delete_access = 0x00010000
    synchronize_access = 0x00100000
    file_read_attributes = 0x80
    file_share_all = 0x00000001 | 0x00000002 | 0x00000004
    open_existing = 3
    file_attribute_normal = 0x80
    file_attribute_directory = 0x10
    file_attribute_device = 0x40
    file_attribute_reparse_point = 0x400
    file_flag_backup_semantics = 0x02000000
    file_flag_open_reparse_point = 0x00200000
    invalid_handle_value = ctypes.c_void_p(-1).value
    file_rename_information = 10
    file_disposition_info = 4
    file_id_info = 18
    obj_case_insensitive = 0x40
    file_create = 2
    file_non_directory_file = 0x40
    file_synchronous_io_nonalert = 0x20

    def _last_error() -> OSError:
        return ctypes.WinError(ctypes.get_last_error())

    def _final_path(handle: int) -> str:
        buffer = ctypes.create_unicode_buffer(32768)
        length = get_final_path_name(handle, buffer, len(buffer), 0)
        if length == 0:
            raise _last_error()
        if length >= len(buffer):
            raise OSError("Final path name exceeds the maximum Windows path length")
        return buffer.value

    def _dispose(handle: int) -> None:
        disposition = _FileDispositionInformation(True)
        if not set_file_information(
            handle,
            file_disposition_info,
            ctypes.byref(disposition),
            ctypes.sizeof(disposition),
        ):
            raise _last_error()

    def _create_temporary_file(directory: int, name: str) -> int:
        name_buffer = ctypes.create_unicode_buffer(name)
        encoded_name = name.encode("utf-16-le")
        object_name = _UnicodeString(
            Length=len(encoded_name),
            MaximumLength=len(encoded_name),
            Buffer=ctypes.cast(name_buffer, wintypes.LPWSTR),
        )
        attributes = _ObjectAttributes(
            Length=ctypes.sizeof(_ObjectAttributes),
            RootDirectory=directory,
            ObjectName=ctypes.pointer(object_name),
            Attributes=obj_case_insensitive,
            SecurityDescriptor=None,
            SecurityQualityOfService=None,
        )
        handle = wintypes.HANDLE()
        io_status = _IoStatusBlock()
        # FILE_SYNCHRONOUS_IO_NONALERT requires SYNCHRONIZE; CreateFileW adds it implicitly.
        status = nt_create_file(
            ctypes.byref(handle),
            generic_write | delete_access | synchronize_access,
            ctypes.byref(attributes),
            ctypes.byref(io_status),
            None,
            file_attribute_normal,
            0,
            file_create,
            file_non_directory_file | file_synchronous_io_nonalert,
            None,
            0,
        )
        if status < 0:
            raise ctypes.WinError(nt_status_to_error(status))
        return handle.value

    def _rename(stream: object) -> None:
        file_handle = msvcrt.get_osfhandle(stream.fileno())  # type: ignore[attr-defined]
        encoded_name = absolute.name.encode("utf-16-le")
        size = _FileRenameInformation.FileName.offset + len(encoded_name)
        buffer = ctypes.create_string_buffer(size)
        information = ctypes.cast(buffer, ctypes.POINTER(_FileRenameInformation)).contents
        information.ReplaceIfExists = True
        information.RootDirectory = directory_handle
        information.FileNameLength = len(encoded_name)
        ctypes.memmove(
            ctypes.addressof(buffer) + _FileRenameInformation.FileName.offset,
            encoded_name,
            len(encoded_name),
        )
        io_status = _IoStatusBlock()
        status = nt_set_information(
            file_handle,
            ctypes.byref(io_status),
            buffer,
            size,
            file_rename_information,
        )
        if status < 0:
            raise ctypes.WinError(nt_status_to_error(status))

    absolute = _normalize_root_owned_alias(Path(path))
    parent = absolute.parent
    directory_handle = invalid_handle_value
    try:
        directory_handle = create_file(
            os.fspath(parent),
            file_read_attributes,
            file_share_all,
            None,
            open_existing,
            file_flag_backup_semantics | file_flag_open_reparse_point,
            None,
        )
        if directory_handle == invalid_handle_value:
            raise _last_error()
        directory_information = _ByHandleFileInformation()
        if not get_file_information(directory_handle, ctypes.byref(directory_information)):
            raise _last_error()
        if directory_information.dwFileAttributes & file_attribute_reparse_point:
            raise ValueError(
                f"Could not open output directory for {str(path)!r}: "
                "an output directory is a symlink or is not a directory."
            )
        if parent_identity is not None:
            file_id = _FileIdInfo()
            if not get_file_id_information(
                directory_handle,
                file_id_info,
                ctypes.byref(file_id),
                ctypes.sizeof(file_id),
            ):
                raise _last_error()
            opened_identity = (
                int(file_id.VolumeSerialNumber),
                int.from_bytes(bytes(file_id.FileId), "little"),
            )
            if opened_identity != parent_identity:
                raise ValueError("Report output directory changed during the scan.")
        final_parent = _final_path(directory_handle)
        if _windows_normalized_path(final_parent) != _windows_normalized_path(os.fspath(parent)):
            raise ValueError(
                f"Could not open output directory for {str(path)!r}: "
                "an output directory is a symlink or is not a directory."
            )

        target_handle = create_file(
            os.fspath(absolute),
            file_read_attributes,
            file_share_all,
            None,
            open_existing,
            file_flag_backup_semantics | file_flag_open_reparse_point,
            None,
        )
        if target_handle == invalid_handle_value:
            error = ctypes.get_last_error()
            if error not in {error_file_not_found, error_path_not_found}:
                raise ctypes.WinError(error)
        else:
            try:
                target_information = _ByHandleFileInformation()
                if not get_file_information(target_handle, ctypes.byref(target_information)):
                    raise _last_error()
                if target_information.dwFileAttributes & (
                    file_attribute_directory | file_attribute_device | file_attribute_reparse_point
                ):
                    raise ValueError(f"Refusing to overwrite non-regular output {str(path)!r}.")
            finally:
                close_handle(target_handle)

        candidate = f".skillspector-output-{token_hex(16)}"
        temporary_handle = _create_temporary_file(directory_handle, candidate)
        try:
            descriptor = msvcrt.open_osfhandle(temporary_handle, os.O_WRONLY | os.O_BINARY)
        except OSError:
            close_handle(temporary_handle)
            raise
        renamed = False
        stream = None
        try:
            stream = os.fdopen(descriptor, "wb")
            write(stream)
            stream.flush()
            _rename(stream)
            renamed = True
        finally:
            if stream is not None:
                if not renamed:
                    try:
                        _dispose(msvcrt.get_osfhandle(stream.fileno()))
                    except OSError:
                        pass
                stream.close()
            else:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
    except OSError as exc:
        if exc.winerror in {error_file_not_found, error_path_not_found}:
            detail = "the output directory does not exist"
        else:
            detail = exc.strerror or str(exc)
        raise ValueError(f"Could not write output {str(path)!r}: {detail}.") from exc
    finally:
        if directory_handle != invalid_handle_value:
            close_handle(directory_handle)
