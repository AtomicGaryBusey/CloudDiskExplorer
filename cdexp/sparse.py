"""Holes in the files Cloud Disk Explorer writes (the page cache of a remote disk, exported files). A seek past the
end leaves a hole on ext4 and XFS. NTFS allocates and zero-fills the gap unless the file was marked sparse first, and
APFS allocates it too: a write fills the unwritten bytes behind it, back to the data before it, when that is up to
about 16 MiB back (macOS 27; a gap made by truncate is filled the same way). Such a gap is punched out after the write
(punch_hole), and a later write does not fill it again. FAT and exFAT have no holes at all."""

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
PUNCHES = sys.platform == "darwin"      # whether punch_hole can free anything here


def punch_hole(f, offset: int, length: int) -> bool:
    """Deallocate the whole 4 KiB blocks of `f` inside `length` bytes from `offset`, which then read as zeros, where the
    platform does so on request: macOS (F_PUNCHHOLE), whose APFS allocates the gaps a seek leaves. False where nothing
    was freed (other platforms, no whole block, or the volume refused)."""
    start, end = -(-offset // 4096) * 4096, (offset + length) // 4096 * 4096
    if not PUNCHES or end <= start:
        return False
    import fcntl
    import struct

    try:
        f.flush()
        fcntl.fcntl(f.fileno(), F_PUNCHHOLE, struct.pack("<IIqq", 0, 0, start, end - start))
        return True
    except OSError:
        return False
