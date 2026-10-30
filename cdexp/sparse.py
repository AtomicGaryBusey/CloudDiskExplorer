"""Holes in the files Cloud Disk Explorer writes (the page cache of a remote disk, exported files). A seek past the
end leaves a hole on ext4 and XFS. NTFS allocates and zero-fills the gap unless the file was marked sparse first, and
APFS allocates it too (gaps of 4 KiB to 4 MiB were allocated whole on macOS 27) until it is punched out afterwards
(punch_hole). FAT and exFAT have no holes at all."""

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


F_PUNCHHOLE = 99        # macOS <sys/fcntl.h>: struct fpunchhole {u32 flags, reserved; off_t offset, length}


def punch_hole(f, offset: int, length: int) -> bool:
    """Deallocate `length` bytes of `f` from `offset`, which then read as zeros, where the platform does so on
    request: macOS (F_PUNCHHOLE), whose APFS allocates the gaps a seek leaves. Offsets and lengths in whole 4 KiB
    blocks. False where nothing was freed (other platforms, or the volume refused)."""
    if sys.platform != "darwin" or length <= 0:
        return False
    import fcntl
    import struct

    try:
        f.flush()
        fcntl.fcntl(f.fileno(), F_PUNCHHOLE, struct.pack("<IIqq", 0, 0, offset, length))
        return True
    except OSError:
        return False
