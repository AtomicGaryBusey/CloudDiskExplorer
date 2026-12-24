"""Read errors on Windows: the Windows error behind a failed read of a local image (blob.LocalDisk), which the C runtime
maps to an errno and does not keep, so a damaged sector (ERROR_CRC, 23) read as access denied (EACCES)."""
import errno
import os

import pytest

from cdexp import blob


def test_an_error_with_no_windows_number_is_left_as_it_was():
    exc = OSError(errno.EIO, "I/O error")
    assert blob._with_windows_error(exc, 0) is exc


@pytest.mark.skipif(os.name != "nt", reason="the C runtime's Windows error is Windows'")
def test_a_failed_read_keeps_its_windows_number(tmp_path):
    """A range locked by another handle fails to read with ERROR_LOCK_VIOLATION (33), which the C runtime maps to
    EACCES, as it maps 19-36, ERROR_CRC (23) and ERROR_SECTOR_NOT_FOUND (27) among them: LocalDisk's error has 33 as
    winerror, and the C runtime's own error is not chained to it."""
    import ctypes
    import ctypes.wintypes as wintypes
    import msvcrt

    path = tmp_path / "locked.bin"
    path.write_bytes(b"x" * 8192)
    with open(path, "rb") as holder:
        overlapped = (ctypes.c_byte * 32)()
        assert ctypes.WinDLL("kernel32").LockFileEx(wintypes.HANDLE(msvcrt.get_osfhandle(holder.fileno())), 3, 0,
                                                      4096, 0, ctypes.byref(overlapped))
        disk = blob.LocalDisk(str(path))
        try:
            for read in (lambda: disk.read(512), lambda: disk.readinto(bytearray(512)), disk.readall):
                disk.seek(0)
                with pytest.raises(PermissionError) as raised:
                    read()
                assert raised.value.winerror == 33 and raised.value.__context__ is None
        finally:
            disk.close()
