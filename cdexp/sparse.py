"""Holes in the files Cloud Disk Explorer writes (the page cache of a remote disk, exported files). A seek past the
end leaves a hole on APFS, ext4 and XFS, but NTFS allocates and zero-fills the gap unless the file was marked sparse
first, and FAT and exFAT have no holes at all."""

from __future__ import annotations

import sys


def mark_sparse(f) -> bool:
    """Let seek-past-the-end gaps in `f` become holes where the volume can hold them. True if they will be holes
    (always outside Windows, where cdexp does not mark files), False if they would be written out as allocated zeros
    (Windows, and the volume refused FSCTL_SET_SPARSE: FAT, exFAT, some network shares)."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        control = kernel32.DeviceIoControl
        control.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.LPVOID,
                            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        control.restype = wintypes.BOOL
        returned = wintypes.DWORD()
        return bool(control(msvcrt.get_osfhandle(f.fileno()), 0x000900C4,      # FSCTL_SET_SPARSE
                            None, 0, None, 0, ctypes.byref(returned), None))
    except (OSError, AttributeError, ValueError):
        return False
