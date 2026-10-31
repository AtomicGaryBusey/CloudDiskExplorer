"""What the tests need to run the same checks on macOS, Linux and Windows."""

import os
import sys

import pytest


def symlink(link, target, directory: bool = False) -> None:
    """os.symlink(target, link), skipping the test where Windows refuses to make one (WinError 1314: symbolic links
    need Developer Mode or an administrator there). A Windows machine that allows them still runs the check."""
    try:
        os.symlink(target, link, target_is_directory=directory)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("symbolic links need Developer Mode or an administrator on Windows")
        raise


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
