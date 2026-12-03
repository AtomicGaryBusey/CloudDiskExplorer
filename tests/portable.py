"""What the tests need to run the same checks on macOS, Linux and Windows."""

import os
import sys

import pytest


def symlink(link, target, directory: bool = False) -> None:
    """os.symlink(target, link). Where Windows refuses to make one (WinError 1314: symbolic links need Developer
    Mode or an administrator there), a link to a folder is made as a junction, which needs no privilege and is
    followed the same way, so the guards against a linked folder run on every Windows machine (they had never run
    on Windows before 2026-12-03); a link to a file skips the test. A machine that allows symbolic links makes
    those."""
    try:
        os.symlink(target, link, target_is_directory=directory)
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1314:
            raise
        if not directory:
            pytest.skip("symbolic links to files need Developer Mode or an administrator on Windows")
        import _winapi

        _winapi.CreateJunction(str(target), str(link))


def allocated(path) -> int:
    """Bytes the file system allocated to `path`: st_blocks where there is one, GetCompressedFileSizeW on Windows
    (which counts a sparse file's holes out)."""
    if sys.platform != "win32":
        return os.stat(path).st_blocks * 512
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    size = kernel32.GetCompressedFileSizeW
    size.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    size.restype = wintypes.DWORD
    high = wintypes.DWORD()
    low = size(str(path), ctypes.byref(high))
    if low == 0xFFFFFFFF and ctypes.get_last_error():
        raise ctypes.WinError(ctypes.get_last_error())
    return (high.value << 32) | low


def assert_private(path, mode: int = 0o600) -> None:
    """`path` is its user's alone: the mode on macOS and Linux; on Windows (where the mode is 0o666 whatever the
    access list says) a protected access list granting only its owner, SYSTEM and Administrators (cdexp.private)."""
    import stat

    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(path).st_mode) == mode, oct(stat.S_IMODE(os.stat(path).st_mode))
        return
    from cdexp import private

    sddl = private.access_list(path)
    assert private.is_private(sddl, private.user_sid()), sddl     # protected; this user, SYSTEM, Administrators
