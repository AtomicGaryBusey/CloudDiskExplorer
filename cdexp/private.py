"""Files and folders only their user can read: saved disk sources and keys, the GUI's launch page and results,
chain-of-custody records, tokens. On macOS and Linux that is the mode they are created with (0600, 0700). On Windows
the mode means nothing, and a new file takes its folder's access list: private under %USERPROFILE%, but not where
CDEXP_CONFIG or a custody folder points elsewhere. There each one gets an access list of its own, protected from
inheritance: full control for its owner, SYSTEM and the Administrators group, and nobody else."""

from __future__ import annotations

import os
import sys
from pathlib import Path

# D: the DACL; P: protected (nothing inherited from the folder above); each ACE full access (FA), inherited by files
# (OI) and folders (CI) created inside: OW the owner, SY SYSTEM, BA the Administrators group
SDDL = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"


def restrict(path) -> bool:
    """Give `path` (a file or folder) the owner-only access list on Windows. True if it has it now (always outside
    Windows, where the mode cdexp creates with does this); False where Windows refused (a volume without access
    lists: FAT, exFAT, some network shares)."""
    if sys.platform != "win32":
        return True
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    descriptor = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            ctypes.c_wchar_p(SDDL), 1, ctypes.byref(descriptor), None):
        return False
    try:
        present, defaulted, dacl = wintypes.BOOL(), wintypes.BOOL(), ctypes.c_void_p()
        if not advapi32.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present), ctypes.byref(dacl),
                                                  ctypes.byref(defaulted)):
            return False
        set_info = advapi32.SetNamedSecurityInfoW
        set_info.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_void_p]
        set_info.restype = wintypes.DWORD
        # SE_FILE_OBJECT 1; DACL_SECURITY_INFORMATION 4 | PROTECTED_DACL_SECURITY_INFORMATION 0x80000000
        return set_info(str(path), 1, 0x80000004, None, None, dacl, None) == 0
    finally:
        kernel32.LocalFree(descriptor)


def access_list(path) -> str | None:
    """The access list of `path` as SDDL (Windows); None elsewhere or where it cannot be read. For tests and checks."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_info = advapi32.GetNamedSecurityInfoW
    get_info.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    get_info.restype = wintypes.DWORD
    descriptor, text = ctypes.c_void_p(), wintypes.LPWSTR()
    if get_info(str(path), 1, 4, None, None, None, None, ctypes.byref(descriptor)) != 0:
        return None
    try:
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, 4, ctypes.byref(text),
                                                                             None):
            return None
        try:
            return text.value
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.LocalFree(descriptor)


def keep_private(folder: Path) -> None:
    """The Windows counterpart of the umask cdexp runs with: `folder` (the cache or the configuration) made and given
    the owner-only access list, which what is created in it inherits. Only when it does not have it already: setting
    a folder's access list walks everything in it, and a cache can hold many files."""
    if sys.platform != "win32":
        return
    folder.mkdir(parents=True, exist_ok=True)
    if not (access_list(folder) or "").startswith("D:P"):
        restrict(folder)


def mkdir(path: Path) -> Path:
    """Make the folder (and its parents) private: mode 0700 where it is made, and on Windows the owner-only access
    list, set again on one that was already there."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    restrict(path)
    return path


def open_new(path, flags: int) -> int:
    """os.open(path, flags | O_CREAT, 0o600) for a private file, given its owner-only access list on Windows before
    anything is written to it."""
    fd = os.open(path, flags | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    restrict(path)
    return fd
