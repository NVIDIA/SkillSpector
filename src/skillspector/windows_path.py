# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Inspect a local Windows path without processing reparse points in any component."""

import ctypes
import ntpath
import re
import sys
from ctypes import wintypes


def _directory_result(kernel, handle, identity: bool) -> str:
    if not identity:
        return "directory"

    # FileIdInfo queries the already-open directory, without resolving its path again.
    class FileIdInfo(ctypes.Structure):
        _fields_ = [("volume_serial", ctypes.c_uint64), ("file_id", ctypes.c_ubyte * 16)]

    info = FileIdInfo()
    if not kernel.GetFileInformationByHandleEx(handle, 18, ctypes.byref(info), ctypes.sizeof(info)):
        return "unknown"
    return f"directory:{info.volume_serial}:{int.from_bytes(info.file_id, 'little')}"


def classify(path: str, *, directory_identity: bool = False) -> str:
    drive, tail = ntpath.splitdrive(path)
    if not re.fullmatch(r"[A-Za-z]:", drive) or not tail.startswith("\\"):
        return "unknown"
    if any(
        re.search(r'[<>:"|?*\x00-\x1f]', part)
        or part.rstrip(" .") != part
        or re.fullmatch(
            r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])(?:[. ].*)?", part, re.I
        )
        for part in tail.split("\\")
        if part
    ):
        return "unknown"

    class UnicodeString(ctypes.Structure):
        _fields_ = [
            ("length", wintypes.USHORT),
            ("maximum_length", wintypes.USHORT),
            ("buffer", wintypes.LPWSTR),
        ]

    class ObjectAttributes(ctypes.Structure):
        _fields_ = [
            ("length", wintypes.ULONG),
            ("root", wintypes.HANDLE),
            ("name", ctypes.POINTER(UnicodeString)),
            ("attributes", wintypes.ULONG),
            ("security", wintypes.LPVOID),
            ("qos", wintypes.LPVOID),
        ]

    class IoStatus(ctypes.Structure):
        _fields_ = [("status", wintypes.LPVOID), ("information", ctypes.c_size_t)]

    class AttributeTag(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    # QueryDosDevice reads the local device namespace. Pin the returned local
    # volume name so a drive mapping cannot redirect the subsequent open.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    device = ctypes.create_unicode_buffer(32768)
    if not kernel.QueryDosDeviceW(ctypes.c_wchar_p(drive), device, len(device)):
        return "unknown"
    if not re.fullmatch(r"\\Device\\(?:HarddiskVolume|CdRom|Floppy)[0-9]+", device.value, re.I):
        return "unknown"
    kernel.CreateFileW.restype = wintypes.HANDLE
    volume = "\\\\?\\GLOBALROOT" + device.value + "\\"
    root = kernel.CreateFileW(ctypes.c_wchar_p(volume), 0x80, 7, None, 3, 0x02000000, None)
    if root in (None, ctypes.c_void_p(-1).value):
        return "unknown"
    try:
        relative = tail.lstrip("\\")
        if not relative:
            return _directory_result(kernel, wintypes.HANDLE(root), directory_identity)
        length = len(relative.encode("utf-16-le", errors="surrogatepass"))
        if length > 65532:
            return "unknown"
        buffer = ctypes.create_unicode_buffer(relative)
        name = UnicodeString(length, length + 2, ctypes.cast(buffer, wintypes.LPWSTR))
        # OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE. The kernel rejects a reparse
        # encountered anywhere in this single lookup, even under concurrent renames.
        attrs = ObjectAttributes(
            ctypes.sizeof(ObjectAttributes), root, ctypes.pointer(name), 0x1040
        )
        handle, io = wintypes.HANDLE(), IoStatus()
        nt_open = ctypes.WinDLL("ntdll").NtOpenFile
        status = nt_open(ctypes.byref(handle), 0x80, ctypes.byref(attrs), ctypes.byref(io), 7, 0)
        if status & 0xFFFFFFFF == 0xC0000034:  # STATUS_OBJECT_NAME_NOT_FOUND
            return "missing"
        if status != 0:
            return "unknown"
        try:
            info = AttributeTag()
            if not kernel.GetFileInformationByHandleEx(
                handle, 9, ctypes.byref(info), ctypes.sizeof(info)
            ):
                return "unknown"
            if info.attributes & (0x400 | 0x40):  # REPARSE_POINT or DEVICE
                return "unknown"
            if info.attributes & 0x10:
                return _directory_result(kernel, handle, directory_identity)
            return "file"
        finally:
            kernel.CloseHandle(handle)
    finally:
        kernel.CloseHandle(wintypes.HANDLE(root))


if __name__ == "__main__":
    print(classify(sys.argv[1], directory_identity=sys.argv[2:] == ["--directory-id"]))
