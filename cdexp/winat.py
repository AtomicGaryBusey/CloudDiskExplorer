"""Folders and files opened by handle on Windows, relative to a folder held open (outdir.py's Windows half).

Python has no dir_fd on Windows and cannot open a folder. This does what outdir's POSIX half does with the native API:
a folder is opened as itself (FILE_FLAG_OPEN_REPARSE_POINT: a junction or symbolic link is opened, never followed, and
then refused), held without FILE_SHARE_DELETE, and each child is made or opened by NtCreateFile relative to its
parent's handle, by its one name. Nothing here opens a child by a path.

The part between the two marked lines is taken from the MCP server's code with three changes, each marked where it
is made: one function's name, the removal of a function that opens by path, and a name's length counted in UTF-16
code units (a fix). It is the cdexp MCP server's `winfs.py` (CloudDiskExplorer-MCP, commit b93e377a74b4a5ddfcf6e693a6c7a65d4216e4b7),
which the security review's Codex reviewers have read, and whose tests run on both Windows machines:

    MIT License. Copyright (c) 2026 Alex Harmon.
    Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
    documentation files (the "Software"), to deal in the Software without restriction, including without limitation
    the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and
    to permit persons to whom the Software is furnished to do so, subject to the following conditions: The above
    copyright notice and this permission notice shall be included in all copies or substantial portions of the
    Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
    LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
    SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
    OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
    DEALINGS IN THE SOFTWARE.

It imports on any platform (so the package's checks can read it); every function needs Windows. Its tests run on the
Windows machines (tests/test_winat.py).
"""

from __future__ import annotations

# ---- from the MCP server's winfs.py: begin ----
import ctypes
import errno
import os
from ctypes import wintypes
from typing import Any

WINDOWS = os.name == "nt"
if WINDOWS:
    import msvcrt  # Windows only

# Access rights and flags (winnt.h, winbase.h, ntifs.h)
GENERIC_READ, GENERIC_WRITE = 0x80000000, 0x40000000
SYNCHRONIZE, DELETE = 0x00100000, 0x00010000
FILE_READ_ATTRIBUTES, FILE_LIST_DIRECTORY, FILE_TRAVERSE = 0x0080, 0x0001, 0x0020
FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA = 0x0002, 0x0004, 0x0004
FILE_SHARE_READ, FILE_SHARE_WRITE = 0x1, 0x2
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT = 0x02000000, 0x00200000
FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_NORMAL = 0x10, 0x400, 0x80
# NtCreateFile dispositions and options
FILE_OPEN, FILE_CREATE, FILE_OPEN_IF = 1, 2, 3
FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE = 0x00000001, 0x00000040
FILE_SYNCHRONOUS_IO_NONALERT, FILE_OPEN_REPARSE_POINT = 0x00000020, 0x00200000
OBJ_CASE_INSENSITIVE = 0x40
FILE_ATTRIBUTE_TAG_INFO = 9  # FILE_INFO_BY_HANDLE_CLASS FileAttributeTagInfo
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

# A folder that is only read from: no right to add to it is asked for, as an export made read-only gives none. Listing or
# traversing must be asked for: Windows keeps a held folder from being renamed for either, and not without both (RTX's run).
DIR_READ = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
DIR_ACCESS = DIR_READ | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY
SHARE = FILE_SHARE_READ | FILE_SHARE_WRITE  # never FILE_SHARE_DELETE: a held folder or file is not renamed or deleted
OPTIONS = FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT

STATUS_OBJECT_NAME_COLLISION = 0xC0000035
STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
STATUS_OBJECT_PATH_NOT_FOUND = 0xC000003A
STATUS_NOT_A_DIRECTORY = 0xC0000103
STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", wintypes.LPWSTR)]


class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Length", wintypes.ULONG), ("RootDirectory", wintypes.HANDLE),
                ("ObjectName", ctypes.POINTER(UNICODE_STRING)), ("Attributes", wintypes.ULONG),
                ("SecurityDescriptor", ctypes.c_void_p), ("SecurityQualityOfService", ctypes.c_void_p)]


class IO_STATUS_BLOCK(ctypes.Structure):
    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]


class FILE_ATTRIBUTE_TAG_INFO_T(ctypes.Structure):
    _fields_ = [("FileAttributes", wintypes.DWORD), ("ReparseTag", wintypes.DWORD)]


# Every function declares argtypes and restype: a handle left to ctypes' default int conversion overflows on 64-bit
# Windows (Cloud Disk Explorer (RTX)'s note, 2026-12-02).
def _declare() -> tuple[ctypes.WinDLL, ctypes.WinDLL, ctypes.WinDLL]:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    k32.GetCurrentProcess.argtypes = []
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                             ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                 wintypes.DWORD, wintypes.HANDLE]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.GetFileInformationByHandleEx.restype = wintypes.BOOL
    k32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    k32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    k32.GetDiskFreeSpaceExW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_ulonglong),
                                         ctypes.POINTER(ctypes.c_ulonglong), ctypes.POINTER(ctypes.c_ulonglong)]
    k32.GetDiskFreeSpaceExW.restype = wintypes.BOOL
    ntdll.NtCreateFile.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, ctypes.POINTER(OBJECT_ATTRIBUTES),
                                    ctypes.POINTER(IO_STATUS_BLOCK), ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
                                    wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG]
    ntdll.NtCreateFile.restype = wintypes.LONG
    ntdll.RtlNtStatusToDosError.argtypes = [wintypes.LONG]
    ntdll.RtlNtStatusToDosError.restype = wintypes.ULONG
    return k32, ntdll, advapi32


if WINDOWS:
    _k32, _ntdll, _advapi32 = _declare()


_SID: list[str] = []


def user_sid() -> str:
    """This process's user, as a SID string (S-1-5-21-...): TOKEN_USER of the process's token."""
    if _SID:
        return _SID[0]
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(_k32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD()
        _advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))  # TokenUser: its size first
        buffer = ctypes.create_string_buffer(size.value)
        if not _advapi32.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]  # TOKEN_USER.User.Sid
        text = wintypes.LPWSTR()
        if not _advapi32.ConvertSidToStringSidW(ctypes.c_void_p(sid), ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            _SID.append(text.value)
        finally:
            _k32.LocalFree(text)
    finally:
        _k32.CloseHandle(token)
    return _SID[0]


def private_sddl(folder: bool) -> str:
    """cdexp's private access list (cdexp/private.py's _sddl): D:P, protected from inheritance; full access (FA) for
    this user, SYSTEM (SY) and Administrators (BA); a folder's entries inherited by files (OI) and folders (CI)."""
    inherit = "OICI" if folder else ""
    return f"D:P(A;{inherit};FA;;;{user_sid()})(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)"


_DESCRIPTORS: dict[bool, ctypes.c_void_p] = {}


def _descriptor(folder: bool) -> ctypes.c_void_p:
    """The private security descriptor (self-relative), made once per kind and kept for the process's life."""
    if folder not in _DESCRIPTORS:
        pointer = ctypes.c_void_p()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(private_sddl(folder), 1,  # SDDL_REVISION_1
                                                                               ctypes.byref(pointer), None):
            raise ctypes.WinError(ctypes.get_last_error())
        _DESCRIPTORS[folder] = pointer
    return _DESCRIPTORS[folder]


class Dir:
    """An open folder's handle. Not a descriptor: close it with close_dir."""
    __slots__ = ("handle",)

    def __init__(self, handle: int):
        self.handle = handle

    def __repr__(self) -> str:
        return "Dir(closed)" if self.handle is None else f"Dir({self.handle:#x})"


def _status_error(status: int, name: str) -> OSError:
    status &= 0xFFFFFFFF
    if status == STATUS_OBJECT_NAME_COLLISION:
        return FileExistsError(errno.EEXIST, "it exists", name)
    if status in (STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND):
        return FileNotFoundError(errno.ENOENT, "not found", name)
    if status == STATUS_NOT_A_DIRECTORY:
        return NotADirectoryError(errno.ENOTDIR, "not a folder", name)
    if status == STATUS_FILE_IS_A_DIRECTORY:
        return IsADirectoryError(errno.EISDIR, "a folder", name)
    code = _ntdll.RtlNtStatusToDosError(ctypes.c_long(status).value)
    return ctypes.WinError(code)


def _attributes(handle: int) -> int:
    info = FILE_ATTRIBUTE_TAG_INFO_T()
    if not _k32.GetFileInformationByHandleEx(handle, FILE_ATTRIBUTE_TAG_INFO, ctypes.byref(info), ctypes.sizeof(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    return info.FileAttributes


def _no_link(handle: int, name: str, folder: bool) -> None:
    """Close and refuse a handle that is a reparse point (a junction, a symbolic link) or of the wrong kind."""
    try:
        attrs = _attributes(handle)
    except OSError:
        _k32.CloseHandle(handle)
        raise
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        _k32.CloseHandle(handle)
        raise OSError(errno.ELOOP, "a junction or symbolic link: not followed", name)
    if folder != bool(attrs & FILE_ATTRIBUTE_DIRECTORY):
        _k32.CloseHandle(handle)
        raise (NotADirectoryError(errno.ENOTDIR, "not a folder", name) if folder
               else IsADirectoryError(errno.EISDIR, "a folder", name))


def _single(name: str) -> str:
    if not name or name in (".", "..") or any(c in name for c in '\\/:\0'):
        raise OSError(errno.EINVAL, "one name, never a path", name)
    return name


def _nt_create(parent: Dir, name: str, access: int, disposition: int, options: int,
               descriptor: ctypes.c_void_p | None = None) -> int:
    """NtCreateFile of `name` relative to the folder `parent`: a handle, or an OSError. `descriptor`, when given, is
    the security a new file or folder is created with (an existing one keeps its own)."""
    name = _single(name)
    buffer = ctypes.create_unicode_buffer(name)
    # Changed from the MCP server's code (the commit security review): the length is in UTF-16 code units, not
    # Python characters. A character outside the Basic Multilingual Plane (an emoji in an evidence file's name) is
    # two units, and counted as one the name was cut short: another name than the one asked for. And a name too
    # long for the 16-bit length is refused, not wrapped.
    units = len(name.encode("utf-16-le", "surrogatepass")) // 2
    if units > 255:
        raise OSError(errno.ENAMETOOLONG, "a name of more than 255 UTF-16 code units", name[:64])
    text = UNICODE_STRING(units * 2, (units + 1) * 2, ctypes.cast(buffer, wintypes.LPWSTR))
    attributes = OBJECT_ATTRIBUTES(ctypes.sizeof(OBJECT_ATTRIBUTES), parent.handle, ctypes.pointer(text),
                                   OBJ_CASE_INSENSITIVE, descriptor, None)
    handle = wintypes.HANDLE()
    status_block = IO_STATUS_BLOCK()
    status = _ntdll.NtCreateFile(ctypes.byref(handle), access, ctypes.byref(attributes), ctypes.byref(status_block),
                                 None, FILE_ATTRIBUTE_NORMAL, SHARE, disposition, options, None, 0)
    if status < 0:
        raise _status_error(status, name)
    return handle.value


def open_root(path: str | os.PathLike[str], write: bool = True) -> Dir:
    """The export root (a folder a person configured), opened by its path, never through a link at its last part. A
    long path in its extended form, as every other open (the engineering review's D-311: past MAX_PATH it failed)."""
    from .winpath import io_path

    handle = _k32.CreateFileW(os.fspath(io_path(path)), DIR_ACCESS if write else DIR_READ, SHARE, None, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, None)
    if handle in (None, INVALID_HANDLE_VALUE):
        raise ctypes.WinError(ctypes.get_last_error())
    _no_link(handle, os.fspath(path), folder=True)
    return Dir(handle)


def make_dir_at(parent: Dir, name: str) -> None:
    """A new folder `name` in `parent`: FileExistsError if anything of that name (in any case) is there."""
    handle = _nt_create(parent, name, FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_CREATE,
                        FILE_DIRECTORY_FILE | OPTIONS, _descriptor(folder=True))
    _k32.CloseHandle(handle)


def open_dir_at(parent: Dir, name: str, write: bool = True) -> Dir:
    """The folder `name` in `parent`, held; a junction, a link or a file there is refused."""
    handle = _nt_create(parent, name, DIR_ACCESS if write else DIR_READ, FILE_OPEN, FILE_DIRECTORY_FILE | OPTIONS)
    _no_link(handle, name, folder=True)
    return Dir(handle)


def exists_at(parent: Dir, name: str) -> bool:
    """Whether anything named `name` is in `parent` (a link counts, never followed)."""
    try:
        handle = _nt_create(parent, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN, OPTIONS)
    except FileNotFoundError:
        return False
    _k32.CloseHandle(handle)
    return True


def _fd(handle: int, flags: int) -> int:
    try:
        return msvcrt.open_osfhandle(handle, flags | os.O_BINARY)
    except OSError:
        _k32.CloseHandle(handle)
        raise


def create_file_at(parent: Dir, name: str) -> int:
    """A new file `name` in `parent`, open for writing, as a descriptor; never an existing file or a link."""
    handle = _nt_create(parent, name, GENERIC_WRITE | SYNCHRONIZE, FILE_CREATE, FILE_NON_DIRECTORY_FILE | OPTIONS,
                        _descriptor(folder=False))
    return _fd(handle, os.O_WRONLY)


def open_read_at(parent: Dir, name: str) -> int:
    """The file `name` in `parent`, open for reading, as a descriptor; a link there is refused."""
    handle = _nt_create(parent, name, GENERIC_READ | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE | OPTIONS)
    _no_link(handle, name, folder=False)
    return _fd(handle, os.O_RDONLY)


def open_append_at(parent: Dir, name: str) -> int:
    """The file `name` in `parent` (made if missing), open for appending only: with FILE_APPEND_DATA alone, every
    write lands at the end, as O_APPEND's do; a link there is refused."""
    handle = _nt_create(parent, name, FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN_IF,
                        FILE_NON_DIRECTORY_FILE | OPTIONS)
    _no_link(handle, name, folder=False)
    return _fd(handle, os.O_WRONLY | os.O_APPEND)


def close_dir(folder: Dir) -> None:
    """Close a folder's handle once: a second close is an error, never a CloseHandle of a number Windows may have
    given to something else since (RTX's run of 6e39d83)."""
    if folder.handle is None:
        raise OSError(errno.EBADF, "this folder's handle is already closed")
    handle, folder.handle = folder.handle, None
    _k32.CloseHandle(handle)

# ---- from the MCP server's winfs.py: end ----


# What outdir.OutputDir asks of a platform, in its own terms.

FILE_STANDARD_INFO, FILE_DISPOSITION_INFO, FILE_ID_INFO = 1, 4, 18      # FILE_INFO_BY_HANDLE_CLASS


class _Standard(ctypes.Structure):
    _fields_ = [("AllocationSize", ctypes.c_longlong), ("EndOfFile", ctypes.c_longlong),
                ("NumberOfLinks", wintypes.DWORD), ("DeletePending", wintypes.BOOLEAN),
                ("Directory", wintypes.BOOLEAN)]


class _FileId(ctypes.Structure):
    _fields_ = [("VolumeSerialNumber", ctypes.c_ulonglong), ("FileId", ctypes.c_ubyte * 16)]


def _info(handle: int, kind: int, into) -> None:
    if not _k32.GetFileInformationByHandleEx(handle, kind, ctypes.byref(into), ctypes.sizeof(into)):
        raise ctypes.WinError(ctypes.get_last_error())


def identity(folder: Dir) -> tuple[int, int]:
    """The held folder's volume serial number and 128-bit file ID, read from the handle: the two numbers Python's
    os.lstat gives as st_dev and st_ino (CPython 3.12 and later fill them from this same FILE_ID_INFO, the ID's 16
    bytes read as one little-endian number). A file system that gives no such ID raises: the caller fails closed."""
    found = _FileId()
    _info(folder.handle, FILE_ID_INFO, found)
    return found.VolumeSerialNumber, int.from_bytes(bytes(found.FileId), "little")


def mkdir_at(parent: Dir, name: str) -> bool:
    """Make the folder `name` in `parent`, private; False when something of that name is there already."""
    try:
        make_dir_at(parent, name)
        return True
    except FileExistsError:
        return False


def _one_name(fd: int, name: str) -> int:
    """Refuse a file that has more than one name (a hard link is another file's bytes); returns the descriptor."""
    found = _Standard()
    try:
        _info(msvcrt.get_osfhandle(fd), FILE_STANDARD_INFO, found)
    except OSError:
        os.close(fd)
        raise
    if found.NumberOfLinks != 1:
        os.close(fd)
        raise OSError(errno.ELOOP, "a file of more than one name (a hard link): refused", name)
    return fd


def open_append_at(parent: Dir, name: str) -> int:  # noqa: F811 (in place of the ported one)
    """As the ported open_append_at, with two things more. A file it has to make is made with the private access
    list, as create_file_at's is: the ported one leaves a new file to inherit its folder's list, which is private in
    the MCP server's own root but need not be in a folder a caller names (the commit security review). And a file of
    more than one name is refused."""
    handle = _nt_create(parent, name, FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN_IF,
                        FILE_NON_DIRECTORY_FILE | OPTIONS, _descriptor(folder=False))
    _no_link(handle, name, folder=False)
    return _one_name(_fd(handle, os.O_WRONLY | os.O_APPEND), name)


def size_at(parent: Dir, name: str) -> int | None:
    """The size of the file `name` in `parent`; None when nothing of that name is there; a link or a folder is an
    OSError."""
    try:
        handle = _nt_create(parent, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN,
                            FILE_NON_DIRECTORY_FILE | OPTIONS)
    except FileNotFoundError:
        return None
    _no_link(handle, name, folder=False)
    try:
        found = _Standard()
        _info(handle, FILE_STANDARD_INFO, found)
        return found.EndOfFile
    finally:
        _k32.CloseHandle(handle)


def kind_at(parent: Dir, name: str) -> str | None:
    """What `name` is in `parent`: "dir", "file", "link" (a reparse point, never followed) or None."""
    try:
        handle = _nt_create(parent, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN, OPTIONS)
    except FileNotFoundError:
        return None
    try:
        attrs = _attributes(handle)
    finally:
        _k32.CloseHandle(handle)
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        return "link"
    return "dir" if attrs & FILE_ATTRIBUTE_DIRECTORY else "file"


def unlink_at(parent: Dir, name: str) -> None:
    """Remove `name` from `parent`: the thing of that name itself (a link is removed, never followed)."""
    handle = _nt_create(parent, name, DELETE | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE | OPTIONS)
    try:
        flag = wintypes.BOOLEAN(True)
        _k32.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        _k32.SetFileInformationByHandle.restype = wintypes.BOOL
        if not _k32.SetFileInformationByHandle(handle, FILE_DISPOSITION_INFO, ctypes.byref(flag), ctypes.sizeof(flag)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        _k32.CloseHandle(handle)
