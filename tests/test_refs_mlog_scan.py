"""mlog._records' scan of the volume for MLog pages: read in large pieces, the same pages found as one read per page."""

import struct
from types import SimpleNamespace

from cdexp.refs import mlog


def _page(lsn: int, version: int = 2) -> bytes:
    page = bytearray(mlog.PAGE)
    page[:4] = b"MLog"
    struct.pack_into("<Q", page, 0x28, lsn)
    struct.pack_into("<I", page, 0xA8, version)
    return bytes(page)


class _Store:
    """A volume whose reads fail where they touch the page at byte `bad` (a block the image cannot give)."""

    def __init__(self, data: bytes, bad: int | None = None):
        self.data, self.bad = data, bad
        self.cluster = 4096
        self.boot = SimpleNamespace(clusters=len(data) // 4096)
        self.reads = 0

    def read(self, offset, length):
        self.reads += 1
        if self.bad is not None and offset < self.bad + mlog.PAGE and offset + length > self.bad:
            raise OSError("unreadable")
        return self.data[offset:offset + length]


def _volume(pages: int, placed: dict) -> bytes:
    data = bytearray(pages * mlog.PAGE)
    for index, page in placed.items():
        data[index * mlog.PAGE:(index + 1) * mlog.PAGE] = page
    return bytes(data)


def test_pages_are_found_in_lsn_order_with_few_reads():
    unaligned = bytearray(mlog.PAGE)
    unaligned[100:100 + mlog.PAGE - 100] = _page(99)[:mlog.PAGE - 100]   # a whole record but not at a page's start
    data = _volume(3000, {5: _page(9), 1500: _page(3), 2999: _page(7), 10: _page(4, version=1), 20: bytes(unaligned)})
    store = _Store(data)
    found = mlog._records(store)
    assert [lsn for lsn, _ in found] == [3, 7, 9]
    assert all(len(page) == mlog.PAGE and page[:4] == b"MLog" for _, page in found)
    assert store.reads <= 3                                   # 12 MiB in 4 MiB pieces, not 3000 reads


def test_the_scan_stops_at_the_first_unreadable_page():
    data = _volume(3000, {5: _page(1), 1200: _page(2), 2500: _page(3)})
    found = mlog._records(_Store(data, bad=1250 * mlog.PAGE))
    assert [lsn for lsn, _ in found] == [1, 2]                # not page 2500, after it: as one read per page gave


# The last 0x04 redo entry (a file's own table given a new root) for /after/reuse01.bin, a 30,000-byte file created
# after the checkpoint on a Windows 11 Dev Drive (ReFS 3.14) made by Format-Volume -DevDrive, 2026-12-23. Its data is
# not in its record, so no 40-byte 0x03 row logs its size: only this entry's 124-byte record does, at +0x30.
DEVDRIVE_ROOT_UPDATE = bytes.fromhex(
    "2001000004000000020000003800000001000000480000000e000000000000000b000000000000000000000007200000000000000000"
    "0000500000001c0000007000000026000000980000007c00000030e000003001000000000000000000000000000037070000000000"
    "000200000030010000e0010000000000003000010072006500750073006500300031002e00620069006e006200dc98b19f2093dd01dc"
    "98b19f2093dd01dc98b19f2093dd01dc98b19f2093dd0120000000000000001b2c581c010000003075000000000000008000000000"
    "0000000000000000000000000000000000000000000000000000000300000000000000000000000000000000000000000000000100"
    "00000000000000000000380000000e00000000000000")


def test_a_file_whose_data_is_not_in_its_record_has_its_logged_size(monkeypatch):
    """A log-only file's size comes from its table's new root too (opcode 0x04), not only from a 40-byte 0x03 row:
    /$LogOnly showed 0 bytes for 11 of the 14 files Windows had written after the checkpoint, all but the three
    600-byte ones."""
    created = mlog.Event(lsn=7, action="create", path="/after/reuse01.bin", old_path=None, file_id=None,
                         is_dir=False, times=None)
    monkeypatch.setattr(mlog, "_records", lambda store: [(7, b"")])
    monkeypatch.setattr(mlog, "_entries", lambda rec: [DEVDRIVE_ROOT_UPDATE])
    monkeypatch.setattr(mlog, "_classify", lambda fs, lsn, ops, paths, known: [created])
    fs = SimpleNamespace(store=SimpleNamespace(boot=SimpleNamespace(major=3, minor=14),
                                               checkpoint=SimpleNamespace(log_lsn=5)))
    [event] = mlog.timeline(fs, {0x737: "/after"})
    assert (event.path, event.size, event.in_checkpoint) == ("/after/reuse01.bin", 30000, False)
