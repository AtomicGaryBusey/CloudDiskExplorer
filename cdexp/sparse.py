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


# -- what a disk stored: the rest reads as zeros -------------------------------------------------------------------

def data_ranges(fh, offset: int, length: int) -> list[tuple[int, int]]:
    """The (offset, length) ranges of `fh` within [offset, offset + length) that may hold data, in order: outside
    them the bytes read as zeros because no layer stored them (a VHD or VHDX block never written, a hole of a local
    sparse file). Each layer that knows says so (its `data_ranges`); one that does not gives the whole range, so a
    range is never left out that could hold a byte other than zero. Ask it a piece at a time (a scan's read): the
    answer for a whole volume can be long where an image's metadata makes it so (one run per sector)."""
    if length <= 0:
        return []
    answer = getattr(fh, "data_ranges", None)
    if answer is None:
        return [(offset, length)]
    return merged(answer(offset, length))


def joined(out: list[tuple[int, int]], start: int, length: int) -> None:
    """Add a range to `out` (ranges in order, as a layer gives them), joined onto the last one when they touch."""
    if length <= 0:
        return
    if out and out[-1][0] + out[-1][1] >= start:
        last = out[-1]
        out[-1] = (last[0], max(last[0] + last[1], start + length) - last[0])
    else:
        out.append((start, length))


def merged(ranges) -> list[tuple[int, int]]:
    """Ranges sorted, with those that touch or overlap joined."""
    out: list[list[int]] = []
    for start, length in sorted(ranges):
        if length <= 0:
            continue
        if out and start <= out[-1][1]:
            out[-1][1] = max(out[-1][1], start + length)
        else:
            out.append([start, start + length])
    return [(start, end - start) for start, end in out]


def holds_data(ranges: list[tuple[int, int]], start: int, end: int) -> bool:
    """Whether any of `ranges` (merged, in order) overlaps [start, end)."""
    import bisect

    i = bisect.bisect_right(ranges, (start, float("inf"))) - 1
    if i >= 0 and ranges[i][0] + ranges[i][1] > start:
        return True
    return i + 1 < len(ranges) and ranges[i + 1][0] < end


def file_data_ranges(path, offset: int, length: int) -> list[tuple[int, int]]:
    """A local file's data and its holes, by SEEK_DATA and SEEK_HOLE on a descriptor of its own (the file's own
    position is not moved, which another thread may be reading at). The whole range where the platform has no
    SEEK_DATA (Windows) or the volume refuses it."""
    import errno
    import os

    if not hasattr(os, "SEEK_DATA"):
        return [(offset, length)]
    end = offset + length
    out = []
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return [(offset, length)]
    try:
        pos = offset
        while pos < end:
            try:
                data = os.lseek(fd, pos, os.SEEK_DATA)
            except OSError as exc:
                if exc.errno == errno.ENXIO:        # no data after pos: the rest is a hole (or past the end)
                    break
                return [(offset, length)]
            if data >= end:
                break
            hole = os.lseek(fd, data, os.SEEK_HOLE)
            out.append((data, min(hole, end) - data))
            pos = hole
    finally:
        os.close(fd)
    return out
