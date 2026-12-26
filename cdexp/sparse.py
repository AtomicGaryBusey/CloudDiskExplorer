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


# Python's truncate lengthens a file there with the C runtime's _chsize_s, which writes the zeros out, also in a file marked
# sparse: one page of zeros kept 2 GiB into a remote disk took 2 GiB (found by the Windows ARM64 engineer, 2026-12-25)
WRITES_ZEROS = sys.platform == "win32"


def set_size(f, size: int) -> None:
    """Make `f` `size` bytes long, its position left where it was. What it grows by is a hole, in a file that can have one."""
    at = f.tell()
    if WRITES_ZEROS and f.seek(0, 2) < size:
        f.seek(size - 1)
        f.write(b"\0")
    else:
        f.truncate(size)
    f.seek(at)


# Windows opened the page cache's file as text until 2026-12-22, and so took a last byte of 0x1A (Ctrl-Z) off it at
# each open: a page written after it left zeros there (found by the Windows x64 engineer). blob.PageStore reads such
# pages of an older cache again.
ENDS_CUT = sys.platform == "win32"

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


def in_file(out: list[tuple[int, int]], fh, virtual: int, length: int, at: int) -> None:
    """Add to `out` what of an image's stored run may hold data: `length` bytes at virtual offset `virtual`, kept
    at byte `at` of the image's own file `fh`. The file is asked in turn (data_ranges), so where an image file is
    itself sparse (a fixed or preallocated image written with holes), a block the image's map calls stored but the
    file never wrote is left out too. A file that cannot say gives the whole run, as before."""
    for start, n in data_ranges(fh, at, length):
        joined(out, start - at + virtual, n)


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
    """Whether any of `ranges` (merged, in order) overlaps [start, end). An empty [start, end) holds nothing, even
    where a range covers start (the engineering review's D-526)."""
    import bisect

    if end <= start:
        return False
    i = bisect.bisect_right(ranges, (start, float("inf"))) - 1
    if i >= 0 and ranges[i][0] + ranges[i][1] > start:
        return True
    return i + 1 < len(ranges) and ranges[i + 1][0] < end


FSCTL_QUERY_ALLOCATED_RANGES = 0x000940CF
ERROR_MORE_DATA = 234
QUERY_RANGES = 512          # FILE_ALLOCATED_RANGE_BUFFERs asked for at a time


def allocated_ranges(query, offset: int, length: int) -> list[tuple[int, int]] | None:
    """The allocated ranges of [offset, offset + length), asked of `query(start, length)` -> (ranges, more) a page at
    a time, as FSCTL_QUERY_ALLOCATED_RANGES answers (`more`: ERROR_MORE_DATA, the output buffer was full). Each next
    page is asked from the end of the last range given. None when a page answers nothing new (no progress)."""
    end = offset + length
    out: list[tuple[int, int]] = []
    pos = offset
    while pos < end:
        found, more = query(pos, end - pos)
        for start, n in found:
            start, stop = max(start, pos), min(start + n, end)
            if stop > start:
                joined(out, start, stop - start)
        if not more:
            break
        last = found[-1][0] + found[-1][1] if found else pos
        if last <= pos:
            return None
        pos = last
    return out


def _windows_allocated(path, offset: int, length: int) -> list[tuple[int, int]] | None:
    """FSCTL_QUERY_ALLOCATED_RANGES on a handle of its own. A file not marked sparse is answered as allocated
    throughout, which is right: its zeros are stored. None when the call fails (a volume or share that does not
    answer it)."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class RANGE(ctypes.Structure):
        _fields_ = [("offset", ctypes.c_longlong), ("length", ctypes.c_longlong)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    control = kernel32.DeviceIoControl
    control.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.LPVOID,
                        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    control.restype = wintypes.BOOL
    with open(path, "rb") as f:
        handle = msvcrt.get_osfhandle(f.fileno())

        def query(start, n):
            asked = RANGE(start, n)
            pages = (RANGE * QUERY_RANGES)()
            returned = wintypes.DWORD()
            ok = control(handle, FSCTL_QUERY_ALLOCATED_RANGES, ctypes.byref(asked), ctypes.sizeof(asked), pages,
                         ctypes.sizeof(pages), ctypes.byref(returned), None)
            more = not ok and ctypes.get_last_error() == ERROR_MORE_DATA
            if not ok and not more:
                raise OSError(ctypes.get_last_error(), "FSCTL_QUERY_ALLOCATED_RANGES failed")
            count = returned.value // ctypes.sizeof(RANGE)
            return [(pages[i].offset, pages[i].length) for i in range(count)], more

        return allocated_ranges(query, offset, length)


def file_data_ranges(path, offset: int, length: int) -> list[tuple[int, int]]:
    """A local file's data and its holes, by SEEK_DATA and SEEK_HOLE on a descriptor of its own (the file's own
    position is not moved, which another thread may be reading at); on Windows by FSCTL_QUERY_ALLOCATED_RANGES. The
    whole range where the platform has neither or the volume refuses it."""
    import errno
    import os

    if sys.platform == "win32":
        try:
            found = _windows_allocated(path, offset, length)
        except (OSError, AttributeError, ValueError):
            found = None
        return [(offset, length)] if found is None else found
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
