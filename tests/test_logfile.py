"""The NTFS $LogFile reader and decoder (cdexp/logfile.py), against volumes made by Windows.

tests/fixtures/ntfs-logfile.vhd.xz: a 128 MiB NTFS volume (label LOGTEST) with eleven file operations on /log,
1.5 s apart, made by tests/azure/make-ntfs-logfile.ps1; tests/fixtures/ntfs-logfile.json holds the UTC time
printed after each step. The log holds every step, including the three after a checkpoint near its end, and
the times the logged bytes write fall between the step before and the step itself.
"""

import csv
import io
import json
import random

import pytest

from cdexp import cli, logfile
from cdexp.disk import volumes

from test_floppy import FIXTURES
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
from test_vhdx import windows  # noqa: F401 (fixture)
import fixturecopy

STEPS = json.loads((FIXTURES / "ntfs-logfile.json").read_text(encoding="utf-8"))["steps"]
ROOT = 5


def _ns(text: str) -> int:
    seconds, fraction = text.rstrip("Z").split(".")
    return cli._when(seconds + "Z") + int(fraction.ljust(9, "0")[:9])


TIMES = [_ns(step["time"]) for step in STEPS]


def window(step: int) -> tuple[int, int]:
    """(after, until) for step 1-11: the time printed after the step before, and after this one."""
    return (TIMES[step - 2] if step > 1 else 0), TIMES[step - 1]


@pytest.fixture(scope="module")
def decoded(tmp_path_factory):
    path = tmp_path_factory.mktemp("logfile") / "ntfs-logfile.vhd"
    fixturecopy.unpack(FIXTURES / "ntfs-logfile.vhd.xz", path)
    disk = cli.open_any(str(path))
    try:
        fs = next(v for v in volumes(disk) if v.fs_type == "ntfs").fs
        log = logfile.read(fs.mft.get("$LogFile").open().read())
        return log, logfile.operations(log, fs.cluster_size, fs._record_size)
    finally:
        disk.close()


class Cursor:
    """Walks the operations in LSN order: each step's operations come after the step before's."""

    def __init__(self, ops):
        self.ops, self.at = ops, 0

    def next(self, **want) -> logfile.Operation:
        for i in range(self.at, len(self.ops)):
            op = self.ops[i]
            if all(getattr(op, key) == value for key, value in want.items()):
                self.at = i + 1
                return op
        raise AssertionError(f"no operation {want} after LSN {self.ops[self.at - 1].lsn if self.at else 0}")


def in_window(t: int | None, step: int) -> bool:
    after, until = window(step)
    return t is not None and after < t <= until


def test_restart_area_and_records(decoded):
    log, ops = decoded
    assert log.version == (1, 1) and log.log_page == 4096
    assert log.records[-1].lsn == log.current_lsn
    assert log.unjoined == []
    # 537 client records: a page that begins with the end of the record before it is read too (an earlier
    # reader stopped at such a page and found 185), and one record is only in a fast page left from while the
    # volume was mounted (LFS 2.0): its place in the circular area holds a later pass's records now.
    assert sum(r.kind == logfile.CLIENT_RECORD for r in log.records) == 537
    assert [r.lsn for r in log.records if r.in_copy] == [1066012]
    assert [r.lsn for r in log.records] == sorted(r.lsn for r in log.records)
    assert len(ops) == len(log.records)


def test_the_eleven_steps(decoded):
    _, ops = decoded
    walk = Cursor(ops)

    # 1. mkdir /log
    add = walk.next(redo="AddIndexEntryAllocation", parent=ROOT, name="log")
    directory = add.record
    assert in_window(add.times["created"], 1)
    init = walk.next(redo="InitializeFileRecordSegment", record=directory)
    assert init.name == "log" and "directory" in init.details[0]

    # 2. create /log/alpha.txt
    add = walk.next(redo="AddIndexEntryRoot", parent=directory, name="alpha.txt")
    alpha = add.record
    assert in_window(add.times["created"], 2)
    walk.next(redo="InitializeFileRecordSegment", record=alpha, name="alpha.txt")

    # 3. append to /log/alpha.txt: the resident $DATA grows, then $SI's modified time
    walk.next(redo="UpdateResidentValue", record=alpha, attribute="$DATA")
    si = walk.next(redo="UpdateResidentValue", record=alpha, attribute="$STANDARD_INFORMATION")
    assert in_window(si.times["modified"], 3)

    # 4. rename /log/alpha.txt -> /log/beta.txt
    walk.next(redo="DeleteIndexEntryRoot", parent=directory, name="alpha.txt", record=alpha)
    walk.next(redo="CreateAttribute", record=alpha, attribute="$FILE_NAME", name="beta.txt", parent=directory)
    walk.next(redo="AddIndexEntryRoot", parent=directory, name="beta.txt", record=alpha)
    si = walk.next(redo="UpdateResidentValue", record=alpha, attribute="$STANDARD_INFORMATION")
    assert in_window(si.times["changed"], 4)

    # 5. mkdir /log/sub
    add = walk.next(redo="AddIndexEntryRoot", parent=directory, name="sub")
    sub = add.record
    assert in_window(add.times["created"], 5)
    walk.next(redo="InitializeFileRecordSegment", record=sub, name="sub")

    # 6. move /log/beta.txt -> /log/sub/beta.txt
    walk.next(redo="DeleteIndexEntryRoot", parent=directory, name="beta.txt", record=alpha)
    walk.next(redo="AddIndexEntryRoot", parent=sub, name="beta.txt", record=alpha)
    si = walk.next(redo="UpdateResidentValue", record=alpha, attribute="$STANDARD_INFORMATION")
    assert in_window(si.times["changed"], 6)

    # 7. create /log/gamma.txt
    add = walk.next(redo="AddIndexEntryRoot", parent=directory, name="gamma.txt")
    gamma = add.record
    assert in_window(add.times["created"], 7)
    walk.next(redo="InitializeFileRecordSegment", record=gamma, name="gamma.txt")

    # 8. delete /log/gamma.txt (no time is logged for it: only its place between steps 7 and 9)
    walk.next(redo="DeleteIndexEntryRoot", parent=directory, name="gamma.txt", record=gamma)
    walk.next(redo="DeallocateFileRecordSegment", record=gamma)

    # 9. create /log/delta.bin (64 KiB, non-resident): it reuses gamma.txt's record, with the next sequence
    add = walk.next(redo="AddIndexEntryRoot", parent=directory, name="delta.bin")
    delta = add.record
    assert delta == gamma and in_window(add.times["created"], 9)
    init = walk.next(redo="InitializeFileRecordSegment", record=delta, name="delta.bin")
    assert init.details[0].startswith("sequence 2,")
    walk.next(redo="UpdateMappingPairs", record=delta, attribute="$DATA")

    # 10. set hidden on /log/sub/beta.txt
    si = walk.next(redo="UpdateResidentValue", record=alpha, attribute="$STANDARD_INFORMATION")
    assert si.file_attributes == 0x2 and si.details == ["attributes ARCHIVE -> HIDDEN"]
    assert in_window(si.times["changed"], 10)

    # 11. delete /log/delta.bin, after a checkpoint
    walk.next(redo="Checkpoint")
    walk.next(redo="DeleteIndexEntryRoot", parent=directory, name="delta.bin", record=delta)
    walk.next(redo="DeallocateFileRecordSegment", record=delta)
    si = walk.next(redo="UpdateResidentValue", record=directory, attribute="$STANDARD_INFORMATION")
    assert in_window(si.times["modified"], 11)


def test_decoder_survives_garbage():
    rng = random.Random(11)
    records = []
    for lsn in range(1, 2000):
        body = bytearray(rng.randrange(256) for _ in range(rng.randrange(0, 200)))
        if len(body) >= 0x20 and rng.random() < 0.5:
            body[0:2] = rng.choice((2, 5, 6, 7, 9, 12, 13)).to_bytes(2, "little")
            body[0x16] = rng.choice((0, 2, 8))
        if len(body) >= 0x40 and rng.random() < 0.3:
            body[0x20:0x24] = b"FILE"
        records.append(logfile.LogRecord(lsn, 0, 0, rng.choice((1, 2)), 0, 0, bytes(body)))
    logfile.operations(logfile.Log((1, 1), 0, 4096, records), 4096, 1024)


def test_cli_lists_one_record(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = tmp_path / "ntfs-logfile.vhd"
    fixturecopy.unpack(FIXTURES / "ntfs-logfile.vhd.xz", path)
    cli.main(["logfile", "--record", "41", str(path)])
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert rows and {r["record"] for r in rows} == {"41"}
    # The path follows the file through its rename and move; `now` is where it is today.
    paths = [r["path"] for r in rows if r["path"]]
    assert paths[0] == "/log/alpha.txt" and paths[-1] == "/log/sub/beta.txt" and "/log/beta.txt" in paths
    assert {r["now"] for r in rows} == {"/log/sub/beta.txt"}
    hidden = [r for r in rows if r["details"] == "attributes ARCHIVE -> HIDDEN"]
    assert len(hidden) == 1 and hidden[0]["file_attributes"] == "HIDDEN"
    assert hidden[0]["changed"] == "2026-10-17T03:53:13.6222790Z"


def test_pages_continue_one_record_only():
    """A crafted log where every page starts a record spanning the eight pages after it: each page is joined to
    one record at most, so the bodies cannot add up to more than the log (without that, all 64 records join)."""
    import struct

    page_size, pages, length = 4096, 64, 8 * 4096
    data = bytearray(4 * page_size + pages * page_size)
    data[:4] = b"RSTR"
    struct.pack_into("<HH", data, 4, 0x28, 1)  # an update sequence array with no sectors to fix
    struct.pack_into("<IIHhh", data, 0x10, page_size, page_size, 0x30, 1, 1)
    struct.pack_into("<I", data, 0x30 + 0x10, 64 - 19)
    struct.pack_into("<H", data, 0x30 + 0x26, 0x40)
    for i in range(pages):
        off = 4 * page_size + i * page_size
        data[off : off + 4] = b"RCRD"
        struct.pack_into("<HH", data, off + 4, 0x28, 1)
        struct.pack_into("<QQQIHHIIH", data, off + 0x40, (off + 0x40) >> 3, 0, 0, length, 0, 0, 1, 0, 0)
    log = logfile.read(bytes(data))
    assert log.records and sum(len(r.body) for r in log.records) <= len(data)
    # The newest record that can be joined has its pages: page 55's (a record on the last eight pages would
    # wrap onto pages whose records are older, which a real record never does). Each record that lost a page to
    # a newer one is reported, not dropped silently.
    assert log.records[-1].lsn == (4 * page_size + 55 * page_size + 0x40) >> 3
    assert len(log.records) + len(log.unjoined) == pages


def test_lfs_2_0_newest_records_are_in_the_fast_pages(windows):
    """LFS 2.0: tests/fixtures/vhdx-windows.tar.xz's live.vhdx, a copy of a VHDX taken while Windows had it
    attached (tests/azure/seed-vhdx.ps1). Its log is 2.0, and the last thing written before the copy (grand.txt,
    the append to base.txt, live.txt) is only in the 32 fast pages: the circular area still has older versions
    of those pages."""
    d, _ = windows
    volume = next(v for v in volumes(cli.open_any(str(d / "live.vhdx"))) if v.fs_type == "ntfs")
    fs = volume.fs
    log = logfile.read(fs.mft.get("$LogFile").open().read())
    assert log.version == (2, 0) and log.unjoined == []
    copies = [r for r in log.records if r.in_copy]
    assert len(copies) == 58 and log.records[-1].in_copy and log.records[-1].lsn == 6310078
    # The newest pass, from the checkpoint the restart area names, is one unbroken chain of previous LSNs.
    lsns = {r.lsn for r in log.records}
    newest = [r for r in log.records if r.lsn >= log.current_lsn]
    assert all(r.previous == 0 or r.previous in lsns for r in newest)
    ops = logfile.operations(log, fs.cluster_size, fs._record_size)
    in_copy = {r.lsn for r in copies}
    created = {op.name: op for op in ops if op.redo == "AddIndexEntryAllocation" and op.parent == ROOT}
    assert {"grand.txt", "live.txt"} <= set(created)
    assert all(created[name].lsn in in_copy for name in ("grand.txt", "live.txt"))
    walk = Cursor(ops)
    walk.at = next(i for i, op in enumerate(ops) if op.lsn == created["live.txt"].lsn)
    walk.next(redo="InitializeFileRecordSegment", record=created["live.txt"].record, name="live.txt")
    walk.next(redo="UpdateMappingPairs", record=created["live.txt"].record, attribute="$DATA")


@pytest.fixture(scope="module")
def raw_log(tmp_path_factory):
    path = tmp_path_factory.mktemp("logfile-raw") / "ntfs-logfile.vhd"
    fixturecopy.unpack(FIXTURES / "ntfs-logfile.vhd.xz", path)
    disk = cli.open_any(str(path))
    try:
        return next(v for v in volumes(disk) if v.fs_type == "ntfs").fs.mft.get("$LogFile").open().read()
    finally:
        disk.close()


def test_the_second_restart_page_stands_in_for_the_first(raw_log):
    """NTFS keeps two restart pages; with the first gone the log is read from the second, record for record."""
    whole = logfile.read(raw_log)
    damaged = bytes(4096) + raw_log[4096:]
    again = logfile.read(damaged)
    assert [r.lsn for r in again.records] == [r.lsn for r in whole.records] and again.records


def test_a_missing_restart_page_is_named_in_plain_words(raw_log):
    """The cdexp MCP server's 2026-10-21 list: "no LFS restart page" did not say wiped, never written or damaged."""
    size = len(raw_log)
    cases = {bytes(size): "all zeros", b"\xff" * size: "all 0xFF",
             b"BAAD" + bytes(8188) + raw_log[8192:]: "marked BAAD",
             bytes(8192) + raw_log[8192:]: "damaged; log record pages (RCRD) are there",
             b"MZ\x90\0" + bytes(size - 4): "not a $LogFile's contents", b"": "empty"}
    for data, words in cases.items():
        with pytest.raises(ValueError, match="no LFS restart page") as raised:
            logfile.read(data)
        assert words in str(raised.value), words


def test_a_folder_keeps_its_long_name_after_its_8dot3_entry(tmp_path, monkeypatch, capsys):
    """Windows logs a file's 8.3 index entry (DOS namespace) after its long one. The long name stays the folder's in
    the paths of the files below it, and the 8.3 entry's own row still shows the 8.3 name: on a Windows 11 volume
    with 8.3 names on, 423 of the 5,366 rows with a path named a folder above by its 8.3 name (/COMPRE~1/...)."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = tmp_path / "ntfs-logfile.vhd"
    fixturecopy.unpack(FIXTURES / "ntfs-logfile.vhd.xz", path)
    add = dict(redo="AddIndexEntryRoot", undo="DeleteIndexEntryRoot")
    ops = [logfile.Operation(1, 1, record=900, parent=ROOT, name="compressed", namespace=1, **add),
           logfile.Operation(2, 1, record=900, parent=ROOT, name="COMPRE~1", namespace=2, **add),
           logfile.Operation(3, 2, record=901, parent=900, name="text.txt", namespace=3, **add)]
    monkeypatch.setattr(logfile, "operations", lambda log, cluster_size, record_size: ops)
    cli.main(["logfile", str(path)])
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert [r["path"] for r in rows] == ["/compressed", "/COMPRE~1", "/compressed/text.txt"]


def test_a_record_used_again_is_not_given_its_present_folder_before_that(tmp_path, monkeypatch, capsys):
    """Where the log has not named a folder's record, a row's path took the folder that has the record now. A
    record freed and used again in the log held another folder before that, so rows before its last initialization
    (from the start of that transaction: a new entry is logged just before its record's initialization) or, where
    that is no longer in the log, its last deallocation begin with @record."""
    import argparse

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = tmp_path / "ntfs-logfile.vhd"
    fixturecopy.unpack(FIXTURES / "ntfs-logfile.vhd.xz", path)
    session = cli.Session(argparse.Namespace(disk=str(path), volume="auto"))
    session.index._insert([("/newdir", "/", "newdir", "dir", 0, 900, 0), ("/other", "/", "other", "dir", 0, 910, 0)])
    session.index.db.commit()
    session.close()
    capsys.readouterr()

    def add(lsn, transaction, record, parent, name):
        return logfile.Operation(lsn, transaction, "AddIndexEntryRoot", "DeleteIndexEntryRoot", record=record,
                                 parent=parent, name=name, namespace=3)

    ops = [add(1, 1, 901, 900, "old.txt"),                                         # record 900 held another folder
           logfile.Operation(2, 2, "DeallocateFileRecordSegment", "Noop", record=900),
           add(3, 3, 903, 900, "early.txt"),                                       # the same transaction as ...
           logfile.Operation(4, 3, "InitializeFileRecordSegment", "Noop", record=900),   # ... 900's initialization
           add(5, 4, 902, 900, "new.txt"),
           add(6, 5, 911, 910, "a.txt"),                                           # 910: its initialization is gone,
           logfile.Operation(7, 6, "DeallocateFileRecordSegment", "Noop", record=910),   # its deallocation is not
           add(8, 7, 912, 910, "b.txt")]
    monkeypatch.setattr(logfile, "operations", lambda log, cluster_size, record_size: ops)
    cli.main(["logfile", "--format", "json", str(path)])
    paths = {r["lsn"]: r["path"] for r in map(json.loads, capsys.readouterr().out.splitlines())}
    assert paths == {1: "@900/old.txt", 2: "", 3: "/newdir/early.txt", 4: "", 5: "/newdir/new.txt",
                     6: "@910/a.txt", 7: "", 8: "/other/b.txt"}


PAGE = 4096
AREA = 34 * PAGE                    # where the circular area starts, after two restart pages and 32 fast pages


class Sparse(io.RawIOBase):
    """A log of `size` bytes that holds `pages` {offset: bytes} and, as Windows fills a new log, 0xFF; `read_bytes` counts what was asked for."""

    def __init__(self, pages, size):
        self.pages, self.size, self.at, self.read_bytes, self.largest = pages, size, 0, 0, 0

    def seek(self, offset, whence=0):
        self.at = offset if whence == 0 else self.size + offset
        return self.at

    def read(self, n=-1):
        n = max(0, min(n if n >= 0 else self.size, self.size - self.at))
        self.read_bytes += n
        self.largest = max(self.largest, n)
        out = bytearray(b"\xff") * n
        for off, data in self.pages.items():
            if self.at <= off < self.at + n:
                out[off - self.at:off - self.at + len(data)] = data[:n - (off - self.at)]
        self.at += n
        return bytes(out)


SEQUENCE = 64 - 40                  # the sequence number's bits: offsets up to 2^43


def _lsn(off, pass_):
    return pass_ << 40 | off >> 3


def _large(newest, places, size=1 << 40):
    """A log of `size` bytes: one record in the page at each of `places` {page offset: pass}; the restart page names `newest`'s."""
    import struct

    restart = bytearray(PAGE)
    restart[:4] = b"RSTR"
    struct.pack_into("<HH", restart, 4, 0x28, 1)
    struct.pack_into("<IIHhh", restart, 0x10, PAGE, PAGE, 0x30, 1, 1)
    struct.pack_into("<Q", restart, 0x30, _lsn(newest + 0x40, places[newest]))
    struct.pack_into("<I", restart, 0x30 + 0x10, SEQUENCE)
    struct.pack_into("<H", restart, 0x30 + 0x26, 0x40)
    pages = {0: bytes(restart)}
    for off, pass_ in places.items():
        page = bytearray(PAGE)
        page[:4] = b"RCRD"
        struct.pack_into("<HH", page, 4, 0x28, 1)
        struct.pack_into("<QQQIHHIIH", page, 0x40, _lsn(off + 0x40, pass_), 0, 0, 64, 0, 0, 1, 0, 0)
        pages[off] = bytes(page)
    return Sparse(pages, size)


def test_a_log_of_an_absurd_size_is_read_around_its_newest_records():
    """It was read whole into memory, whatever size the volume stated."""
    gib = 1 << 30
    now = AREA + 100 * gib
    places = {AREA: 9, now - gib: 9, now - (100 << 20): 9, now: 9, now + (1 << 20): 9, now + (2 << 20): 8}
    fh = _large(now, places)
    log = logfile.read(fh)
    assert [r.lsn for r in log.records] == [_lsn(off + 0x40, 9) for off in (now - (100 << 20), now, now + (1 << 20))]
    assert fh.read_bytes < logfile.MAX_LOG + (4 << 20) and fh.largest <= logfile.PIECE
    assert log.skipped == (1 << 40) - AREA - logfile.MAX_LOG and "256 MiB" in log.partly()


def test_a_large_log_whose_newest_records_are_past_its_start_is_read_across_its_end():
    size = AREA + (1 << 30)
    now, before = AREA + (1 << 20), size - (8 << 20)
    log = logfile.read(_large(now, {now: 9, before: 8, now + (4 << 20): 8}, size))
    assert [r.lsn for r in log.records] == [_lsn(before + 0x40, 8), _lsn(now + 0x40, 9)]    # not the oldest, after a gap


def test_a_log_of_the_most_that_is_read_is_read_whole(monkeypatch, raw_log):
    whole = logfile.read(raw_log)
    monkeypatch.setattr(logfile, "PIECE", 1 << 16)
    monkeypatch.setattr(logfile, "MAX_LOG", len(raw_log) - 2 * PAGE)
    again = logfile.read(io.BytesIO(raw_log))
    assert again == whole and not again.skipped and not again.partly()
    monkeypatch.setattr(logfile, "MAX_LOG", 1 << 20)
    part = logfile.read(raw_log)
    lsns = [r.lsn for r in whole.records]
    assert part.skipped and part.records[-1].lsn == lsns[-1] and {r.lsn for r in part.records} <= set(lsns)


def test_a_log_read_in_part_is_said_by_both_commands(tmp_path, monkeypatch, capsys):
    path = tmp_path / "ntfs-logfile.vhd"
    fixturecopy.unpack(FIXTURES / "ntfs-logfile.vhd.xz", path)
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(logfile, "MAX_LOG", 1 << 20)
    cli.main(["index", str(path)])
    capsys.readouterr()
    cli.main(["logfile", str(path)])
    assert "older ones were not" in capsys.readouterr().err
    cli.main(["check-times", str(path), "--only", "logfile"])
    out = capsys.readouterr()
    assert "older ones were not" in out.out + out.err


def test_a_log_of_an_absurd_size_is_not_fetched_ahead():
    from types import SimpleNamespace

    asked = []
    disk = SimpleNamespace(prefetch_ranges=asked.append)
    volume = SimpleNamespace(is_contiguous=True, offset=1 << 20, fs=SimpleNamespace(cluster_size=4096))
    for clusters in (100, (logfile.MAX_LOG >> 12) + 1):
        logfile.prefetch(volume, disk, SimpleNamespace(dataruns=lambda n=clusters: [(5, n), (None, 7)]))
    assert asked == [[((1 << 20) + 5 * 4096, 100 * 4096)]]


def _pages_of(raw) -> list[int]:
    return [at for at in range(AREA, len(raw), PAGE) if raw[at:at + 4] == b"RCRD"]


@pytest.mark.parametrize("within", [0, 1536])
def test_a_bad_sector_costs_the_records_of_its_page(raw_log, within):
    """It cost the whole log: 546 records of this one."""
    from test_ntfs_damage import BadDisk

    whole = {r.lsn for r in logfile.read(raw_log).records}
    at = _pages_of(raw_log)[20] + within
    log = logfile.read(BadDisk(raw_log, range(at, at + 512)))
    left = {r.lsn for r in log.records}
    assert left < whole and len(left) > 0.9 * len(whole)
    assert (log.unread, log.broken, log.skipped) == (512, 0, 0)
    assert all(any(first <= lsn < end for first, end in log.missing) for lsn in whole - left)
    assert log.partly().startswith("512 bytes of the $LogFile cannot be read")


def test_a_page_written_in_part_is_said_and_costs_its_own_records(raw_log):
    data = bytearray(raw_log)
    at = _pages_of(raw_log)[20]
    data[at + 1024 - 2] ^= 1                                # the second sector's check value
    log = logfile.read(bytes(data))
    assert (log.unread, log.broken) == (0, 1) and "1 log page(s)" in log.partly()
    whole = logfile.read(raw_log)
    assert len(log.records) < len(whole.records) and not whole.missing and not whole.partly()


def test_restart_pages_that_cannot_be_read(raw_log):
    from cdexp.blob import RemoteError
    from test_ntfs_damage import BadDisk

    whole = [r.lsn for r in logfile.read(raw_log).records]
    log = logfile.read(BadDisk(raw_log, range(0, 512)))     # the second one stands in
    assert [r.lsn for r in log.records] == whole and log.unread == 512
    with pytest.raises(ValueError, match="1024 bytes where one can be cannot be read"):
        logfile.read(BadDisk(raw_log[:PAGE] + bytes(PAGE) + raw_log[2 * PAGE:], range(0, 1024)))
    with pytest.raises(RemoteError):                        # no damage: the source did not answer
        logfile.read(BadDisk(raw_log, range(AREA, AREA + 512), lambda at: RemoteError("no answer")))


def test_both_commands_say_that_a_log_is_damaged(tmp_path, monkeypatch, capsys, raw_log):
    path = tmp_path / "ntfs-logfile.vhd"
    fixturecopy.unpack(FIXTURES / "ntfs-logfile.vhd.xz", path)
    at = _pages_of(raw_log)[20]
    data = path.read_bytes()
    assert data.count(raw_log[at:at + PAGE]) == 1
    place = data.index(raw_log[at:at + PAGE]) + 1024 - 2
    with open(path, "r+b") as f:
        f.seek(place)
        f.write(bytes([data[place] ^ 1]))
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    cli.main(["index", str(path)])
    capsys.readouterr()
    cli.main(["logfile", str(path)])
    assert "1 log page(s) of the $LogFile are damaged" in capsys.readouterr().err
    cli.main(["check-times", str(path), "--only", "logfile", "--json"])
    out = capsys.readouterr()
    assert "1 log page(s)" in json.loads(out.out)["coverage"]["logfile"]["log"]
    assert "the $LogFile was not read whole, so a changed creation time can be missing here: 1 log page(s)" in out.err
    disk = cli.open_any(str(path))
    try:
        fs = next(v for v in volumes(disk) if v.fs_type == "ntfs").fs
        assert logfile.read_logfile(fs.mft.get("$LogFile").open()).missing
    finally:
        disk.close()


def test_what_is_missing_is_placed_by_the_page_it_was_in(raw_log):
    """Each log page broken in turn: the LSNs it held are named as missing, and few others."""
    whole = logfile.read(raw_log)
    held = {r.lsn for r in whole.records}
    area = [at for at in range(2 * PAGE, len(raw_log), PAGE) if raw_log[at:at + 4] == b"RCRD"]
    for at in area:
        data = bytearray(raw_log)
        data[at + 510] ^= 1
        log = logfile.read(bytes(data))
        # 1066012: left of an earlier pass, in a copy only; its place in the area was written over long since
        lost = held - {r.lsn for r in log.records} - {1066012}
        assert all(any(first <= lsn < end for first, end in log.missing) for lsn in lost), at
        if at >= AREA:
            assert sum(end - first for first, end in log.missing) <= 2 * PAGE // 8 + 2, at
            if at <= (whole.current_lsn << 3) % (1 << 21):  # written in this pass: what was there before is gone anyway
                assert all(first > whole.current_lsn - PAGE // 8 for first, _ in log.missing), at
        else:                                               # a copy: nothing older than the last checkpoint is in doubt
            assert not lost and all(first >= log.current_lsn for first, _ in log.missing), at
    assert len(area) == 47


def test_a_broken_page_that_a_copy_replaces_is_not_missing(windows):
    d, _ = windows
    disk = cli.open_any(str(d / "live.vhdx"))
    try:
        fs = next(v for v in volumes(disk) if v.fs_type == "ntfs").fs
        raw = fs.mft.get("$LogFile").open().read()
    finally:
        disk.close()
    whole = logfile.read(raw)
    copied = next(r for r in whole.records if r.in_copy and r.lsn > whole.current_lsn)
    for at in range(AREA, len(raw), PAGE):                  # the older version of that copy's page, in the circular area
        page = logfile.fixup(raw[at:at + PAGE]) if raw[at:at + 4] == b"RCRD" else None
        if page and at <= (copied.lsn << 3) % (1 << 22) < at + PAGE:
            data = bytearray(raw)
            data[at + 510] ^= 1
            log = logfile.read(bytes(data))
            assert log.broken == 1 and copied.lsn in {r.lsn for r in log.records}
            assert not any(first <= copied.lsn < end for first, end in log.missing)
            return
    pytest.skip("that page has no older version in this log")


def test_parts_without_others_are_what_a_list_of_numbers_gives():
    from cdexp.damaged import Gaps

    rng = random.Random(3)

    def some():
        return Gaps([(a, a + rng.randrange(1, 9)) for a in rng.sample(range(60), rng.randrange(0, 8))])

    def numbers(gaps):
        return {n for start, end in gaps.parts for n in range(start, end)}
    for _ in range(2000):
        one, other = some(), some()
        assert numbers(one.without(other)) == numbers(one) - numbers(other)


def test_many_missing_parts_of_several_logs_are_joined_quickly(monkeypatch):
    """The commit security review of 49e410fd: every range was compared with every one of every other copy."""
    import time
    from types import SimpleNamespace

    from cdexp import history

    def log(shift):
        records = logfile.Records({0: b"", 1 << 20: b""})
        records.missing = logfile.Gaps([(n + shift, n + shift + 1) for n in range(1, 1 << 20, 8)])
        return records
    logs = [log(0), log(0), log(3)]
    monkeypatch.setattr(history.timecheck, "read_logfile", lambda source: source)
    copies = [history.Copy(str(n), SimpleNamespace(is_contiguous=False, fs=SimpleNamespace(mft=SimpleNamespace(
        get=lambda _, one=one: SimpleNamespace(open=lambda: one)))), None, None, 1, live=n == 0) for n, one in enumerate(logs)]
    began = time.monotonic()
    assert not history.stitch_logs(copies, lambda text: None)[0].missing         # each has what another lacks
    assert time.monotonic() - began < 20


@pytest.mark.parametrize("forged", ["old", "far too high"])
def test_the_restart_pages_lsn_widens_nothing(raw_log, forged):
    """It is one anyone can write: set to an old record's, a broken copy page put all later records in doubt."""
    import struct

    whole = logfile.read(raw_log)
    named = whole.records[1].lsn if forged == "old" else 1 << 50
    data = bytearray(raw_log)
    copy = next(at for at in range(2 * PAGE, AREA, PAGE) if raw_log[at:at + 4] == b"RCRD")
    data[copy + 510] ^= 1
    for page in (0, PAGE):
        assert data[page:page + 4] == b"RSTR"
        area = page + struct.unpack_from("<H", data, page + 0x18)[0]
        struct.pack_into("<Q", data, area, named)
    log = logfile.read(bytes(data))
    newest = whole.records[-1].lsn
    assert log.current_lsn == named and log.broken == 1
    span = 32 * PAGE // 8                                   # the 32 newest pages: the log has just begun again at its start
    turn = 1 << 19                                          # LSNs in one: more than the file has places for
    (first, middle), = [log.missing[0]]
    assert newest % turn < AREA // 8 + PAGE // 8 and first // turn == newest // turn - 1 and first % turn >= len(raw_log) // 8 - span
    assert middle > newest and log.missing[-1][1] == newest + 1 + span


def test_what_a_large_log_skipped_can_have_held_later_records(monkeypatch):
    monkeypatch.setattr(logfile, "MAX_LOG", 1 << 20)
    now = AREA + (100 << 30)
    log = logfile.read(_large(now, {now - n * PAGE: 9 for n in range(257)}))
    assert log.skipped and log.missing == []                # the page after the newest one was never written
    pages = {now + n * PAGE: 9 for n in range(-256, 33)}          # all that is read after it is of this turn, up to what is not
    log = logfile.read(_large(now, pages))
    last = max(off for off in pages if _lsn(off + 0x40, 9) == log.records[-1].lsn)
    assert log.missing[0][0] == _lsn(last + PAGE, 9)
    assert log.missing[-1] == (_lsn(AREA, 10), log.missing[-1][1])      # and round to the start, in the next turn


def _turned(raw_log, *gone):
    data = bytearray(raw_log)
    for at in gone:
        data[at + 6], data[at + 0x28] = 9, 1                # check values for eight sectors, which none of them has
    return logfile.read(bytes(data))


def test_the_newest_pages_lost_just_after_the_log_began_again_at_its_start():
    """The commit security review of ecfc319c: only the turn of the newest record that is left was looked at."""
    size = AREA + 16 * PAGE
    pages = {AREA + n * PAGE: 8 for n in range(16)} | {AREA + n * PAGE: 9 for n in range(3)}
    held = {off: _lsn(off + 0x40, turn) for off, turn in pages.items()}
    fh = _large(AREA, pages, size)
    raw = fh.read()
    assert logfile.read(raw).records[-1].lsn == held[AREA + 2 * PAGE]

    def lost(*numbers):
        log = _turned(raw, *(AREA + n * PAGE for n in numbers))
        return log, [n for n in range(-1, 8) if any(a <= _lsn(AREA + n * PAGE + 0x40, 9) < b for a, b in log.missing)]
    log, turn = lost(0, 1, 2)                               # all that was written after the log began again
    assert log.records[-1].lsn == held[AREA + 15 * PAGE] and turn == [0, 1, 2]
    assert lost(0, 1)[1] == [0, 1] and lost(2)[1] == [2]    # the newest of all, and older ones of its turn
    log, turn = lost(5)                                     # one of the turn before: nothing of this one can be there
    assert turn == [] and any(a <= held[AREA + 5 * PAGE] < b for a, b in log.missing)
    log, turn = lost(0, 1, 2, 15)                           # with the last page of the turn before
    assert turn == [0, 1, 2] and any(a <= held[AREA + 15 * PAGE] < b for a, b in log.missing)


def test_a_newest_record_that_runs_on_over_more_pages():
    import struct

    pages = {AREA + n * PAGE: 8 for n in range(16)} | {AREA + n * PAGE: 9 for n in range(3)}
    raw = bytearray(_large(AREA, pages, AREA + 16 * PAGE).read())
    struct.pack_into("<I", raw, AREA + 2 * PAGE + 0x40 + 24, 6000)      # page 2's goes on over page 3, which has none of its own
    raw[AREA + 3 * PAGE + 0x40:AREA + 4 * PAGE] = bytes(range(1, 65)) * 63

    def turn(*gone):
        log = _turned(raw, *(AREA + n * PAGE for n in gone))
        return log, [n for n in range(8) if any(a <= _lsn(AREA + n * PAGE + 0x40, 9) < b for a, b in log.missing)]
    log, numbers = turn(4)
    assert len(log.records[-1].body) == 6000 and numbers == [4]         # the next one can have been there
    log, numbers = turn(3)                                              # what it goes on over is lost: it is the newest still
    assert log.unjoined[-1] == _lsn(AREA + 2 * PAGE + 0x40, 9) and numbers == [2, 3]


def test_a_page_of_zeros_is_damage_and_not_the_end_of_the_log(raw_log):
    """The commit security review of 04608635: a page wiped with zeros was taken for one that was never written, so what
    lay after it was thought not to be missing. Windows fills a new log with 0xFF, and only that shows a page unused."""
    whole = logfile.read(raw_log)
    assert (whole.broken, whole.missing, whole.partly()) == (0, [], "")     # most of its pages were never written
    pages = {AREA + n * PAGE: 9 for n in range(6)}
    raw = bytearray(_large(AREA + 5 * PAGE, pages, AREA + 16 * PAGE).read())
    clean = logfile.read(bytes(raw))
    assert clean.records[-1].lsn == _lsn(AREA + 5 * PAGE + 0x40, 9) and clean.missing == [] and not clean.partly()

    def later(*zeros, end=AREA + 5 * PAGE):
        data = bytearray(raw)
        for n in zeros:
            data[AREA + n * PAGE:AREA + (n + 1) * PAGE] = bytes(PAGE)
        log = logfile.read(bytes(data))
        assert log.broken == len(zeros) and f"{len(zeros)} log page(s)" in log.partly()
        return [n for n in range(16) if any(a <= _lsn(AREA + n * PAGE + 0x40, 9) < b for a, b in log.missing)]
    assert later(4, 5) == [4, 5]                            # the newest records, wiped
    assert later(6, 7) == [6, 7]                            # and what can have come after them
    assert later(8) == []                                   # after a page that was never written there is nothing
    assert later(15) == []                                  # nor at the end of the log


def test_a_large_logs_skipped_part_is_followed_past_a_page_of_zeros(monkeypatch):
    monkeypatch.setattr(logfile, "MAX_LOG", 1 << 20)
    now = AREA + (100 << 30)
    fh = _large(now, {now: 9, now - PAGE: 9})
    end = logfile._places(AREA, AREA + ((1 << 40) - AREA) // PAGE * PAGE, now + PAGE)[1][-1][1]
    fh.pages |= {off: bytes(PAGE) for off in range(now + PAGE, end, PAGE)}  # wiped, to the end of what is read
    log = logfile.read(fh)
    assert log.records[-1].lsn == _lsn(now + 0x40, 9)
    for at in (now + PAGE, end - PAGE, end, end + (1 << 30)):               # the last two in what was not read
        assert any(a <= _lsn(at + 0x40, 9) < b for a, b in log.missing)


@pytest.mark.parametrize("damage", ["cannot be read", "zeros"])
def test_pages_that_do_not_begin_at_a_multiple_of_their_size(damage):
    """Of 16 KiB after two system pages of 4 KiB: what is damaged was placed in the wrong page, and the last one ended it all."""
    import struct

    from test_ntfs_damage import BadDisk

    page, area = 4 * PAGE, 2 * PAGE + 32 * 4 * PAGE
    size = area + 8 * page
    raw = bytearray(b"\xff" * size)
    raw[:PAGE] = _large(area, {area: 9}, area + page).read()[:PAGE]
    struct.pack_into("<I", raw, 0x14, page)
    for n in range(8):
        at = area + n * page
        raw[at:at + page] = bytes(page)
        raw[at:at + 4] = b"RCRD"
        struct.pack_into("<HH", raw, at + 4, 0x28, 1)
        struct.pack_into("<QQQIHHIIH", raw, at + 0x40, _lsn(at + 0x40, 9), 0, 0, 64, 0, 0, 1, 0, 0)
    assert len(logfile.read(bytes(raw)).records) == 8
    for n in (7, 3, 0):
        at = area + n * page
        if damage == "zeros":
            data = bytearray(raw)
            data[at:at + page] = bytes(page)
            log = logfile.read(bytes(data))
        else:
            log = logfile.read(BadDisk(bytes(raw), range(at, at + 512)))
        assert len(log.records) == 7 and any(a <= _lsn(at + 0x40, 9) < b for a, b in log.missing)
        assert not any(a <= record.lsn < b for a, b in log.missing for record in log.records)


def test_what_lies_after_the_last_whole_page_is_no_part_of_the_log():
    from test_ntfs_damage import BadDisk

    size = AREA + 16 * PAGE
    raw = _large(AREA + PAGE, {AREA: 9, AREA + PAGE: 9}, size).read() + b"\xff" * 512
    log = logfile.read(BadDisk(raw, range(size, size + 512)))
    assert len(log.records) == 2 and log.unread == 512 and log.missing == []


def _log_of(turns, newest, changes=()):
    """A log of 16 pages, each with one record, of the turn that `turns` {page: turn} gives; `changes` {page: bytes or None (0xFF)}."""
    raw = bytearray(_large(AREA + newest * PAGE, {AREA + n * PAGE: turn for n, turn in turns.items()}, AREA + 16 * PAGE).read())
    for n, new in dict(changes).items():
        new = b"\xff" * PAGE if new is None else new
        raw[AREA + (n + 1) * PAGE - len(new):AREA + (n + 1) * PAGE] = new
    return logfile.read(bytes(raw))


def _doubted(log, turn):
    return [n for n in range(16) if any(a <= _lsn(AREA + n * PAGE + 0x40, turn) < b for a, b in log.missing)]


def test_a_page_wiped_with_the_fill_of_a_new_log_is_damage_where_a_later_page_was_written():
    """Two commit security reviews of 3e19abaa: 0xFF was taken for a page never written, wherever it lay."""
    first = {n: 9 for n in range(6)}
    log = _log_of(first, 5, {2: None})
    assert log.broken == 1 and _doubted(log, 9) == [2]
    round_ = {n: 8 for n in range(16)} | {0: 9, 1: 9, 2: 9}
    log = _log_of(round_, 2, {0: None, 1: None, 2: None})
    assert log.broken == 3 and _doubted(log, 9) == [0, 1, 2]            # the newest: older ones lie after them
    # Records of two turns and pages that were never written: Windows leaves such logs, and nothing is said of them
    log = _log_of({0: 9, 1: 9, 2: 8, 3: 8}, 1)
    assert (log.broken, log.missing, log.partly()) == (0, [], "")


def test_newest_pages_wiped_at_the_end_of_what_was_written_are_said_by_the_restart_page():
    first = {n: 9 for n in range(6)}
    log = _log_of(first, 5, {4: None, 5: None})
    newest = _lsn(AREA + 3 * PAGE + 0x40, 9)
    assert log.beyond == newest and f"later than any found ({newest})" in log.partly()
    assert log.missing == []                                            # the restart page is one anyone can write
    log = _log_of(first, 5, {4: bytes(PAGE), 5: bytes(PAGE)})           # where damage shows it, it is said once
    assert log.beyond is None and log.broken == 2 and _doubted(log, 9) == [4, 5]


@pytest.mark.parametrize("fill", [0, 0xFF, 0x41])
def test_a_page_with_its_header_and_no_contents_is_damage(fill):
    first = {n: 9 for n in range(6)}
    emptied = bytes([fill]) * (PAGE - 0x40)
    log = _log_of(first, 5, {2: emptied})
    assert log.broken == 1 and _doubted(log, 9) == [2]
    log = _log_of(first, 4, {5: emptied})                               # right after the newest record that is left
    assert log.broken == 1 and _doubted(log, 9) == [5]


def test_a_page_with_no_record_is_the_rest_of_one_that_began_before_it():
    first, rest = {n: 9 for n in range(8)}, bytes(range(1, 65)) * 63
    log = _log_of(first, 7, {3: rest})                                  # nothing is known to go on there
    assert log.broken == 1 and _doubted(log, 9) == [3]
    log = _log_of({n: 8 for n in range(16)} | {0: 9, 1: 9}, 1, {2: rest, 3: rest})
    # its beginning can have been written over by the newest ones, and so can records have been wiped: that is said
    assert (log.broken, log.loose) == (0, 2) and "2 log page(s) of the $LogFile hold no record" in log.partly()
    assert _doubted(log, 9) == [2, 3]
    log = _log_of(first, 7, {2: bytes(PAGE), 3: rest})                  # its beginning is damaged
    assert (log.broken, log.loose) == (1, 1) and _doubted(log, 9) == [2, 3]
    log = _log_of(first, 7, {2: bytes(PAGE - 0x40), 3: rest})           # or emptied
    assert (log.broken, log.loose) == (1, 1) and _doubted(log, 9) == [2, 3]
    # after the newest page, which is near the end of the log: they go on at its start
    log = _log_of({n: 8 for n in range(16)} | {14: 9}, 14, {15: rest, 0: rest})
    assert (log.broken, log.loose) == (0, 2)
    # over the end of the log: page 0 is the rest of what began on the last page, which is damaged
    log = _log_of({n: 8 for n in range(4, 16)} | {n: 9 for n in range(4)}, 3, {15: bytes(PAGE), 0: rest})
    assert (log.broken, log.loose) == (1, 1)
    log = _log_of({n: 8 for n in range(4, 16)} | {n: 9 for n in range(4)}, 3, {0: rest})
    assert log.broken == 1 and _doubted(log, 9) == [0]


def test_pages_that_go_on_from_what_is_not_there_are_not_called_damaged():
    import struct

    from test_ntfs_damage import BadDisk

    rest = bytes(range(1, 65)) * 63
    raw = bytearray(_large(AREA + 7 * PAGE, {AREA + n * PAGE: 9 for n in range(8)}, AREA + 16 * PAGE).read())
    raw[AREA + 3 * PAGE + 0x40:AREA + 4 * PAGE] = rest
    at = AREA + 2 * PAGE
    log = logfile.read(BadDisk(bytes(raw), range(at, at + 512)))
    assert (log.unread, log.broken, log.loose) == (512, 0, 1)
    struct.pack_into("<I", raw, at + 0x40 + 24, 6000)               # page 2's record goes on over 3, and is whole
    assert logfile.read(bytes(raw)).partly() == ""
    struct.pack_into("<I", raw, at + 0x40 + 24, 14000)              # over 3, 4 (nothing there but its rest) and 5, which was wiped
    raw[AREA + 4 * PAGE + 0x40:AREA + 5 * PAGE] = rest
    raw[AREA + 5 * PAGE:AREA + 6 * PAGE] = bytes(PAGE)
    log = logfile.read(bytes(raw))
    assert log.unjoined == [_lsn(at + 0x40, 9)] and (log.broken, log.loose) == (1, 0)


def test_what_is_read_of_a_large_log_can_begin_in_the_middle_of_a_record(monkeypatch):
    monkeypatch.setattr(logfile, "MAX_LOG", 1 << 20)
    now = AREA + (100 << 30)
    fh = _large(now, {now - n * PAGE: 9 for n in range(224)})
    first = logfile._places(AREA, 1 << 40, now + PAGE)[0][0][0]
    fh.pages[first] = fh.pages[first][:0x40] + bytes(range(1, 65)) * 63
    log = logfile.read(fh)
    assert first in range(now - 223 * PAGE, now, PAGE) and (log.broken, log.loose) == (0, 1)


def test_a_run_of_pages_with_no_record_is_no_longer_than_a_record_can_be():
    rest = bytes(range(1, 65)) * 63
    size = AREA + 600 * PAGE
    raw = bytearray(_large(AREA, {AREA + n * PAGE: 8 if n else 9 for n in range(600)}, size).read())
    for n in range(1, 400):
        raw[AREA + n * PAGE + 0x40:AREA + (n + 1) * PAGE] = rest
    log = logfile.read(bytes(raw))
    assert log.loose == (1 << 20) // (PAGE - 0x40) + 1 and log.loose + log.broken == 399


def test_unused_pages_before_one_with_no_record_are_in_doubt():
    """Those were wiped, or that one was put there: the log is not as it was written, and it is said."""
    junk = bytearray(_large(AREA, {AREA: 9}, AREA + PAGE).read()[AREA:])
    junk[0x40:] = bytes(range(1, 65)) * 63
    log = _log_of({n: 9 for n in range(6)}, 5, {12: bytes(junk)})
    assert (log.broken, log.loose) == (6, 1) and _doubted(log, 9) == list(range(6, 13))


def test_a_copy_page_with_no_contents_is_damage_and_an_unused_one_is_not(raw_log):
    whole, data = logfile.read(raw_log), bytearray(raw_log)
    copies = [at for at in range(2 * PAGE, AREA, PAGE) if raw_log[at:at + 4] == b"RCRD"]
    assert whole.broken == 0 and len(copies) < 32                       # some of them were never written
    page = _large(AREA, {AREA: 9}, AREA + PAGE).read()[AREA:]
    data[copies[3]:copies[3] + PAGE] = page[:0x40] + bytes(PAGE - 0x40)
    assert logfile.read(bytes(data)).broken == 1


def test_a_log_whose_every_record_was_wiped_is_said_to_be():
    log = _log_of({n: 9 for n in range(6)}, 5, dict.fromkeys(range(6)))
    assert log.records == [] and log.beyond == 0 and "and none is found" in log.partly()


def test_a_record_that_is_not_whole_explains_the_pages_it_needs_and_no_more():
    import struct

    raw = bytearray(_large(AREA + 15 * PAGE, {AREA + n * PAGE: 9 if n == 15 else 8 for n in range(16)}, AREA + 16 * PAGE).read())
    room = PAGE - 0x40
    struct.pack_into("<I", raw, AREA + 15 * PAGE + 0x40 + 24, room - 0x30 + 2 * room)       # over pages 0 and 1, to their end
    for n in (0, 2):
        raw[AREA + n * PAGE + 0x40:AREA + (n + 1) * PAGE] = bytes(range(1, 65)) * 63
    raw[AREA + PAGE:AREA + 2 * PAGE] = bytes(PAGE)
    log = logfile.read(bytes(raw))
    assert log.unjoined == [_lsn(AREA + 15 * PAGE + 0x40, 9)]
    assert (log.broken, log.loose) == (1, 1) and _doubted(log, 10) == [1, 2]                # page 0 is known to be its
    struct.pack_into("<I", raw, AREA + 15 * PAGE + 0x40 + 24, room - 0x30 + 2 * room + 100)     # and into page 2
    log = logfile.read(bytes(raw))
    assert (log.broken, log.loose) == (1, 0) and _doubted(log, 10) == [1]


def test_a_record_that_is_not_whole_does_not_explain_a_page_with_nothing_in_it():
    import struct

    raw = bytearray(_large(AREA + 5 * PAGE, {AREA + n * PAGE: 9 for n in range(6)}, AREA + 16 * PAGE).read())
    struct.pack_into("<I", raw, AREA + 2 * PAGE + 0x40 + 24, 20000)         # a length that takes in all that follows
    for n in (3, 4):
        raw[AREA + n * PAGE + 0x40:AREA + (n + 1) * PAGE] = bytes(PAGE - 0x40)
    log = logfile.read(bytes(raw))
    assert log.unjoined == [_lsn(AREA + 2 * PAGE + 0x40, 9)] and log.broken == 2 and _doubted(log, 9) == [2, 3, 4]


def test_a_whole_record_does_not_explain_a_page_with_nothing_in_it_either():
    import struct

    raw = bytearray(_large(AREA + 5 * PAGE, {AREA + n * PAGE: 9 for n in range(6)}, AREA + 16 * PAGE).read())
    struct.pack_into("<I", raw, AREA + 2 * PAGE + 0x40 + 24, 10000)         # it ends in page 4
    raw[AREA + 3 * PAGE + 0x40:AREA + 4 * PAGE] = bytes(PAGE - 0x40)
    raw[AREA + 4 * PAGE + 0x40:AREA + 5 * PAGE] = bytes(range(1, 65)) * 63
    log = logfile.read(bytes(raw))
    assert not log.unjoined and 10000 in [len(record.body) for record in log.records]       # it is kept
    assert (log.broken, log.loose) == (1, 0) and _doubted(log, 9) == [3]


def test_many_records_that_are_not_whole_are_followed_quickly():
    """The commit security review of b4e3c375: each looked again at every byte of the pages it states it goes on over."""
    import struct
    import time

    pages = 3000
    raw = bytearray(_large(AREA, {AREA + n * PAGE: 9 for n in range(pages)}, AREA + pages * PAGE).read())
    for n in range(pages):
        struct.pack_into("<I", raw, AREA + n * PAGE + 0x40 + 24, 1 << 20)
    began = time.monotonic()
    log = logfile.read(bytes(raw))
    assert len(log.unjoined) > pages - 100 and time.monotonic() - began < 5


def test_what_a_log_lacks_as_numbers(raw_log):
    """The cdexp MCP server's ask of 2026-12-28: it had only the words to go by."""
    whole = logfile.read(raw_log)
    assert whole.damage() is None and whole.partly() == ""
    pages = _pages_of(raw_log)
    old = bytearray(raw_log)
    old[pages[20] + 1022] ^= 1
    assert logfile.read(bytes(old)).damage() == {"unread_bytes": 0, "broken_pages": 1, "loose_pages": 0, "skipped_bytes": 0,
                                                 "newest_missing": False, "not_read": False}
    later = []                                                  # each page in turn: whether later records than any found can be missing
    for at in pages:
        cut = bytearray(raw_log)
        cut[at + 1022] ^= 1
        log = logfile.read(bytes(cut))
        if (log.damage() or {}).get("newest_missing"):
            assert log.missing[-1][1] > log.records[-1].lsn + 1
            later.append(at)
    assert 0 < len(later) < 4 < len(pages)
    log = logfile.read(raw_log)
    last = max([*(r.lsn for r in log.records), *log.unjoined])
    log.broken, log.missing = 1, [(1, last + 1)]                # up to and with the newest one found: none after it
    assert log.damage()["newest_missing"] is False
    log.missing = [(1, last + 2)]
    assert log.damage()["newest_missing"] is True
    log = logfile.read(raw_log)
    log.beyond = 5                                              # the restart page names a later one than any found
    assert log.damage()["newest_missing"]


def _analysis(server, disk, label, kind, body):
    job = server.json("POST", vol_url(disk, label, f"analysis/{kind}"), body, expect=202)["job"]
    return server.wait_job(job["id"], timeout=120), server.json("GET", f"/api/jobs/{job['id']}/result")["summary"]


def _damaged(tmp_path, raw_log, *pages):
    """The fixture's volume with a byte changed in the log's pages of these numbers."""
    path = tmp_path / "ntfs-logfile.vhd"
    fixturecopy.unpack(FIXTURES / "ntfs-logfile.vhd.xz", path)
    data = path.read_bytes()
    with open(path, "r+b") as f:
        for n in pages:
            at = _pages_of(raw_log)[n]
            f.seek(data.index(raw_log[at:at + PAGE]) + 1022)
            f.write(bytes([raw_log[at + 1022] ^ 1]))
    return path


def test_an_analysis_gives_the_logs_damage_in_its_summary_and_message(env, raw_log, server):  # noqa: F811
    for name, pages in (("whole", ()), ("cut", (20, 21))):
        path = _damaged(env, raw_log, *pages)
        path = path.rename(env / f"{name}.vhd")
        server.json("POST", "/api/disks", {"name": name, "url": str(path)}, expect=201)
        label = next(v["label"] for v in server.json("GET", f"/api/disks/{name}")["volumes"] if v["fs_type"] == "ntfs")
        cli.main(["index", name, "-v", label])
        for kind, body in (("logfile", {}), ("logfile", {"record": 77777}), ("check-times", {"only": ["logfile"]})):
            job, summary = _analysis(server, name, label, kind, body)
            if not pages:
                assert summary["log_damage"] is None and "$LogFile are damaged" not in json.dumps(job), kind
                continue
            assert summary["log_damage"]["broken_pages"] == 2 and not summary["log_damage"]["not_read"]
            assert any("2 log page(s) of the $LogFile are damaged" in note for note in summary["notes"]), kind
            assert "2 log page(s) of the $LogFile are damaged" in job["message"], (kind, job)
        assert "log_damage" not in _analysis(server, name, label, "check-times", {"only": ["records"]})[1]


def test_a_log_that_is_not_read_at_all_is_said_to_be_so(env, monkeypatch, raw_log, capsys):
    from cdexp import timecheck

    path = _damaged(env, raw_log)

    def fails(source):
        raise ValueError("no LFS restart page: damaged")
    monkeypatch.setattr(timecheck, "read_logfile", fails)
    cli.main(["index", str(path)])
    capsys.readouterr()
    cli.main(["check-times", str(path), "--only", "logfile"])
    assert "the $LogFile was not read, so no creation time was compared with it: no LFS restart page: damaged" in capsys.readouterr().err
    volume = next(v for v in volumes(cli.open_any(str(path))) if v.fs_type == "ntfs")
    report = timecheck.check_logfile(volume, volume.fh.parent, None, {}, lambda message: None)
    assert report.log_damage == logfile.NOT_READ and report.log_damage["not_read"]

    def fails_too(*args, **kwargs):
        raise ValueError("a record of it is damaged")
    monkeypatch.setattr(timecheck, "read_usn", fails_too)
    cli.main(["check-times", str(path), "--only", "logfile"])                # the journal is read for that check too
    assert "the change journal was not read, so nothing was compared with it: a record of it is damaged" in capsys.readouterr().err

    def absent(*args, **kwargs):
        raise FileNotFoundError("File not found: $UsnJrnl")
    monkeypatch.setattr(timecheck, "read_usn", absent)
    cli.main(["check-times", str(path), "--only", "usn"])
    assert "no change journal was found, so nothing was compared with one" in capsys.readouterr().err


def test_the_damage_of_the_logs_of_several_copies(monkeypatch):
    from types import SimpleNamespace as Made

    from cdexp import history

    def lost(broken, newest):
        return {"unread_bytes": 0, "broken_pages": broken, "loose_pages": 0, "skipped_bytes": 0, "newest_missing": newest, "not_read": False}
    given = {"now": lost(1, False), "before": lost(2, True), "whole": None, "bad": ValueError("damaged")}

    def read_logfile(label):
        if isinstance(given[label], Exception):
            raise given[label]
        out = logfile.Records({5: b""})
        out.damage, out.partly = given[label], "words" if given[label] else ""
        return out
    monkeypatch.setattr(history.timecheck, "read_logfile", read_logfile)
    monkeypatch.setattr(history.timecheck, "prefetch", lambda *args: None)

    def copy(label, live):
        mft = Made(get=lambda name: Made(open=lambda: label))
        return history.Copy(**{**dict.fromkeys(history.Copy.__dataclass_fields__), "label": label, "live": live,
                               "volume": Made(fs=Made(mft=mft))})

    def damage(live, *others):
        return history.stitch_logs([copy(live, True), *(copy(o, False) for o in others)], lambda message: None)[0]
    assert damage("whole", "whole").damage is None
    assert damage("now", "before").damage == lost(3, False)                 # the newest records: of the volume as it is now
    assert damage("whole", "before", "bad").damage == lost(2, False)
    merged = damage("bad", "now")
    assert merged.damage == {**lost(1, True), "not_read": True} and merged.partly == "bad: not read (damaged); now: words"
