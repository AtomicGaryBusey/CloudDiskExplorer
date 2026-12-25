"""Read errors on Windows: the Windows error behind a failed read of a local image (blob.LocalDisk), which the C runtime
maps to an errno and does not keep, so a damaged sector (ERROR_CRC, 23) read as access denied (EACCES)."""
import errno
import os

import pytest

from cdexp import blob, crterror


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


@pytest.mark.parametrize("sets, wanted", [(None, 0), (23, 23)])
def test_a_number_left_by_an_earlier_call_is_not_this_errors(monkeypatch, sets, wanted):
    """An absent file opened earlier left 2 in the C runtime; the read fails with an error that did not come through it,
    or through it, with its own number."""
    kept, given = [2], []
    monkeypatch.setattr(crterror, "_doserrno", lambda: lambda: kept)
    monkeypatch.setattr(blob, "_with_windows_error", lambda exc, code: given.append(code) or exc)

    def read(size):
        if sets:
            kept[0] = sets
        raise OSError(errno.ESTALE, "Stale file handle")
    with pytest.raises(OSError, match="Stale file handle"):
        blob._numbered(read, 512)
    assert given == [wanted]


@pytest.mark.skipif(os.name != "nt", reason="the C runtime's Windows error is Windows'")
def test_a_file_not_found_earlier_does_not_name_a_later_error(tmp_path):
    from cdexp import unread

    with pytest.raises(FileNotFoundError):
        os.open(tmp_path / "absent", os.O_RDONLY)

    def read():
        raise OSError(errno.ESTALE, "Stale file handle")
    with pytest.raises(OSError, match="Stale file handle") as raised:
        blob._numbered(read)
    assert not raised.value.winerror and unread.unanswered(raised.value) is raised.value


class _Windows(OSError):
    """An OSError with a Windows number, on any system (OSError takes winerror only on Windows)."""

    def __init__(self, winerror, number):
        super().__init__(number, os.strerror(number) if number else "error")
        self._winerror = winerror

    @property
    def winerror(self):
        return self._winerror


@pytest.mark.parametrize("winerror, number", [(23, errno.EACCES), (27, errno.EACCES), (483, errno.EINVAL),
                                              (1117, errno.EINVAL)])
def test_a_damaged_sector_is_damage_whatever_its_errno(winerror, number):
    """ERROR_CRC, ERROR_SECTOR_NOT_FOUND, ERROR_DEVICE_HARDWARE_ERROR, ERROR_IO_DEVICE: damage, though Windows maps the
    first two to EACCES, which alone means a source gone (a share's access lost)."""
    from cdexp import unread

    exc = _Windows(winerror, number)
    assert unread.damage(exc) is exc and unread.unanswered(exc) is None
    try:
        raise ValueError("a parser's error") from exc
    except ValueError as parsed:
        assert unread.damage(parsed) is exc


@pytest.mark.parametrize("winerror", [21, 55, 59, 64, 1167])
def test_a_device_or_share_gone_is_a_source_gone(winerror):
    from cdexp import unread

    exc = _Windows(winerror, errno.EINVAL)
    assert unread.unanswered(exc) is exc and unread.damage(exc) is None


@pytest.mark.parametrize("winerror", [5, 33])
def test_a_refused_read_is_no_answer_and_no_damage(winerror):
    """Access denied, or a range locked by another process, says nothing of what the disk holds: a parser that makes
    "none here" of it does not have the last word (unread.answered raises it), and it is not a damaged place."""
    from cdexp import unread

    exc = _Windows(winerror, errno.EACCES)
    assert unread.damage(exc) is None and unread.unanswered(exc) is exc
    with pytest.raises(_Windows), unread.answered():
        unread.met(exc)                 # as disk.py does for a failed read; the parser then swallows it


def test_eacces_with_no_windows_number_is_a_source_gone_as_before():
    from cdexp import unread

    exc = OSError(errno.EACCES, "Permission denied")
    assert unread.unanswered(exc) is exc and unread.damage(exc) is None
