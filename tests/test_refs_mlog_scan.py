"""mlog._records' scan of the volume for MLog pages: read in large pieces, the same pages found as one read per page."""

import struct
import types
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


def test_a_log_only_file_has_the_times_it_was_last_logged_with(monkeypatch):
    """A file written after it was created has newer times in its table's later root (0x04: created, modified,
    changed, accessed at +0x00), and /$LogOnly shows those, as Windows does, not the ones of the insert that named
    it: on the Dev Drive, 7 of the 14 log-only files had a modified time up to 18 ms older than Windows'."""
    from cdexp import index as index_mod

    written = 0x01DD93209FB198DC                                 # the four times in DEVDRIVE_ROOT_UPDATE
    created = mlog.Event(lsn=7, action="create", path="/after/reuse01.bin", old_path=None, file_id=None,
                         is_dir=False, times=(written - 5000,) * 4)
    monkeypatch.setattr(mlog, "_records", lambda store: [(7, b"")])
    monkeypatch.setattr(mlog, "_entries", lambda rec: [DEVDRIVE_ROOT_UPDATE])
    monkeypatch.setattr(mlog, "_classify", lambda fs, lsn, ops, paths, known: [created])
    fs = SimpleNamespace(store=SimpleNamespace(boot=SimpleNamespace(major=3, minor=14),
                                               checkpoint=SimpleNamespace(log_lsn=5)))
    [event] = mlog.timeline(fs, {0x737: "/after"})
    assert event.latest_times == (written,) * 4 and event.times == (written - 5000,) * 4
    monkeypatch.setattr(mlog, "timeline", lambda fs, paths: [event])
    rows = [("/", None, "", "dir")]
    ns = lambda ft: (ft - 116444736000000000) * 100 if ft else None   # noqa: E731
    assert index_mod._refs_log_only(object(), {}, rows, ns, lambda m: None) == 1
    row = next(r for r in rows if r[0] == "/$LogOnly/after/reuse01.bin")
    assert (row[4], row[7:11]) == (30000, (ns(written),) * 4)


def test_a_delete_that_waits_and_a_link_removed_are_told_apart(monkeypatch):
    """A file whose delete must wait (a handle still open) has its own table re-keyed out of the folder's names and
    its name row rewritten in one transaction (Windows 11 Dev Drive, 2026-12-23); the name's removal after it is the
    delete. That rewrite was read as a second create, and the removal as a name removed: 2 of the 50 deleted files.
    A second link re-keys the table too: with the file's other name still there, removing one is a name removed."""
    from cdexp.refs import mlog

    def name(text):
        return struct.pack("<HH", 0x30, 0) + text.encode("utf-16-le")

    files = {"g.bin": (0x800, 1), "h.bin": (0x801, 1), "h2.bin": (0x801, 1)}
    ops = {}

    def op(n, opcode, **kw):
        ops[n] = mlog.Op(opcode, directory=0x700, **kw)
        return n

    def insert(n, text):
        return op(n, 0x01, key=name(text), value=text.encode())

    transactions = [
        [insert(1, "g.bin")],                                                          # create
        [op(2, 0x05, nested="g.bin"), insert(3, "g.bin")],                             # its delete waits
        [op(4, 0x02, key=name("g.bin"))],                                              # the delete
        [insert(5, "h.bin")],
        [op(6, 0x05, nested="h.bin"), insert(7, "h.bin"), insert(8, "h2.bin")],        # a second link
        [op(9, 0x02, key=name("h.bin"))],                                              # one name removed
    ]
    records = [(lsn, transaction) for lsn, transaction in enumerate(transactions, 1)]
    monkeypatch.setattr(mlog, "_records", lambda store: records)
    monkeypatch.setattr(mlog, "_entries", lambda rec: [struct.pack("<I", n) + bytes(0x2C - 4) +
                                                       struct.pack("<I", int(i == 0)) for i, n in enumerate(rec)])
    monkeypatch.setattr(mlog, "_decode", lambda raw: ops[struct.unpack_from("<I", raw)[0]])
    entry = lambda directory, key, value, deleted: types.SimpleNamespace(   # noqa: E731
        file_id=files[value.decode()], is_dir=False, created=1, modified=1, changed=1, accessed=1)
    fs = types.SimpleNamespace(_entry=entry, store=types.SimpleNamespace(
        boot=types.SimpleNamespace(major=3, minor=14), checkpoint=types.SimpleNamespace(log_lsn=0)))
    events = [(e.lsn, e.action, e.path) for e in mlog.timeline(fs, {0x700: "/d"})]
    assert events == [(1, "create", "/d/g.bin"), (3, "delete", "/d/g.bin"), (4, "create", "/d/h.bin"),
                      (5, "hard link", "/d/h2.bin"), (6, "name removed", "/d/h.bin")]


def test_each_file_has_the_size_logged_in_its_own_life(monkeypatch):
    """Sizes were looked up by path: a name deleted and created again gave the first file the later one's size
    (on the Dev Drive, 9,000 bytes shown as 4,000), and a hard link or a moved file, whose data is logged under its
    table's own name, had none. Each event now has what is logged for its name from it up to the next file given
    that name, and a link or a move the size logged under the name it came from."""
    def name(text):
        return struct.pack("<HH", 0x30, 0) + text.encode("utf-16-le")

    def root(size):
        record = bytearray(124)
        struct.pack_into("<Q", record, 0x30, size)
        return bytes(record)

    files = {"r.bin": [(0x800, 1), (0x801, 1)], "link.bin": [(0x802, 1)], "keep.bin": [(0x802, 1)]}
    ops = {}

    def op(n, opcode, **kw):
        ops[n] = mlog.Op(opcode, directory=0x700, **kw)
        return n

    def insert(n, text):
        return op(n, 0x01, key=name(text), value=text.encode())

    transactions = [
        [insert(1, "r.bin"), op(2, 0x04, nested="r.bin", key=root(9000))],          # the first r.bin
        [op(3, 0x0F, nested="r.bin"), op(4, 0x02, key=name("r.bin"))],               # deleted
        [insert(5, "r.bin"), op(6, 0x04, nested="r.bin", key=root(4000))],          # another file, the same name
        [insert(7, "keep.bin"), op(8, 0x04, nested="keep.bin", key=root(77))],
        [insert(9, "link.bin")],                                                     # a second name for keep.bin
    ]
    records = list(enumerate(transactions, 1))
    monkeypatch.setattr(mlog, "_records", lambda store: records)
    monkeypatch.setattr(mlog, "_entries", lambda rec: [struct.pack("<I", n) + bytes(0x2C - 4) +
                                                       struct.pack("<I", int(i == 0)) for i, n in enumerate(rec)])
    monkeypatch.setattr(mlog, "_decode", lambda raw: ops[struct.unpack_from("<I", raw)[0]])
    seen: dict = {}

    def entry(directory, key, value, deleted):
        text = value.decode()
        fid = files[text][min(seen.get(text, 0), len(files[text]) - 1)]
        seen[text] = seen.get(text, 0) + 1
        return types.SimpleNamespace(file_id=fid, is_dir=False, created=1, modified=1, changed=1, accessed=1)

    fs = types.SimpleNamespace(_entry=entry, store=types.SimpleNamespace(
        boot=types.SimpleNamespace(major=3, minor=14), checkpoint=types.SimpleNamespace(log_lsn=0)))
    events = [(e.action, e.path, e.size) for e in mlog.timeline(fs, {0x700: "/d"})]
    assert events == [("create", "/d/r.bin", 9000), ("delete", "/d/r.bin", None), ("create", "/d/r.bin", 4000),
                      ("create", "/d/keep.bin", 77), ("hard link", "/d/link.bin", 77)]
