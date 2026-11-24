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
