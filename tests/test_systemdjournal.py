"""systemd's journal files (cdexp/systemdjournal.py; `cdexp systemd-journal`). The files are synthetic: journalmaker.py
makes them from the documented format with invented messages. Where journalctl is installed, systemd's own reader
verifies them and lists the same entries and fields as cdexp."""

import io
import json
import random
import shutil
import struct
import subprocess

import pytest

import journalmaker
from cdexp import systemdjournal
from cdexp.systemdjournal import JournalError, JournalFile

T0 = 1_700_000_000_000_000          # 2023-11-14T22:13:20Z, in microseconds
OTHER_BOOT = b"\x55" * 16
JOURNALCTL = shutil.which("journalctl")
LAYOUTS = [(compact, keyed, how) for compact in (False, True) for keyed in (False, True)
           for how in (None, "xz", "lz4", "zstd")]
IDS = ["-".join(("compact" if c else "regular", "keyed" if k else "jenkins", h or "plain")) for c, k, h in LAYOUTS]


def _fields(n):
    return [("MESSAGE", f"invented message {n} " + "and again " * (n % 4 * 10)), ("_HOSTNAME", "alpha"),
            ("_SYSTEMD_UNIT", ("web.service", "db.service")[n % 2]), ("SYSLOG_IDENTIFIER", "demo"), ("_PID", str(100 + n)),
            ("_UID", "33"), ("PRIORITY", str(n % 8)), ("_BOOT_ID", (OTHER_BOOT if n >= 20 else journalmaker.BOOT).hex())]


def _made(count=40, **options):
    maker = journalmaker.Maker(**options)
    for n in range(count):
        maker.add(_fields(n), T0 + n * 1000, 5_000_000 + n, OTHER_BOOT if n >= 20 else journalmaker.BOOT)
    return maker


def _open(data):
    return JournalFile(io.BytesIO(data), len(data))


def _read(data):
    journal = _open(data)
    return journal, [(e, dict(journal.fields(e))) for e in journal.entries()]


def _journalctl(path, *args):
    return subprocess.run([JOURNALCTL, "--no-pager", "--file", str(path), *args], capture_output=True)


@pytest.mark.parametrize("compact, keyed, how", LAYOUTS, ids=IDS)
def test_every_layout_hash_and_compression(compact, keyed, how):
    data = _made(compact=compact, keyed=keyed, compress=how).bytes()
    journal, got = _read(data)
    assert [f for _, f in got] == [{k: v.encode() for k, v in _fields(n)} for n in range(40)]
    assert [(e.sequence, e.realtime, e.monotonic, e.boot_id, e.listed) for e, _ in got] == [
        (n + 1, T0 + n * 1000, 5_000_000 + n, ("55" if n >= 20 else "33") * 16, True) for n in range(40)]
    assert journal.notes == [] and not any(e.problems for e, _ in got) and journal.state == "offline"
    assert journal.flags == [f for f, on in (("xz", how == "xz"), ("lz4", how == "lz4"), ("keyed-hash", keyed),
                                             ("zstd", how == "zstd"), ("compact", compact)) if on]


@pytest.mark.skipif(JOURNALCTL is None, reason="journalctl is not installed")
@pytest.mark.parametrize("compact, keyed, how", LAYOUTS, ids=IDS)
def test_journalctl_verifies_and_lists_the_same(tmp_path, compact, keyed, how):
    path = tmp_path / "made.journal"
    path.write_bytes(_made(compact=compact, keyed=keyed, compress=how).bytes())
    asked = _journalctl(path, "-n", "1")
    if b"not supported" in asked.stderr or b"unsupported" in asked.stderr:
        pytest.skip("this journalctl is built without, or is older than, this layout")
    checked = _journalctl(path, "--verify")
    assert checked.returncode == 0, checked.stderr + checked.stdout
    theirs = []
    for line in _journalctl(path, "-o", "json", "--all").stdout.splitlines():
        row = json.loads(line)
        meta = int(row["__SEQNUM"]) if "__SEQNUM" in row else None
        theirs.append((int(row["__REALTIME_TIMESTAMP"]), int(row["__MONOTONIC_TIMESTAMP"]), row["_BOOT_ID"], meta,
                       {k: v for k, v in row.items() if not k.startswith("__")}))
    _, got = _read(path.read_bytes())
    assert len(got) == 40 and theirs == [
        (e.realtime, e.monotonic, e.boot_id, e.sequence if t[3] is not None else None,
         {k: v.decode() for k, v in f.items()}) for (e, f), t in zip(got, theirs)]


def test_two_entries_of_one_time_are_both_given():
    maker = journalmaker.Maker()
    for text in ("first", "second", "second"):          # the last two alike in everything but the sequence number
        maker.add([("MESSAGE", text)], T0, 7)
    _, got = _read(maker.bytes())
    assert [(e.sequence, e.realtime, f["MESSAGE"]) for e, f in got] == [(1, T0, b"first"), (2, T0, b"second"),
                                                                      (3, T0, b"second")]


@pytest.mark.parametrize("compact", [False, True])
def test_an_entry_no_list_leads_to_is_found_and_marked(compact):
    maker = _made(5, compact=compact)
    maker.add([("MESSAGE", "never linked")], T0 + 9000, link=False)
    maker.add([("MESSAGE", "linked after it")], T0 + 9500)
    maker.add([("MESSAGE", "the last, never linked")], T0 + 9900, link=False)
    journal, got = _read(maker.bytes(state=1))
    assert [(f["MESSAGE"], e.listed) for e, f in got][5:] == [
        (b"linked after it", True), (b"never linked", False), (b"the last, never linked", False)]
    assert len(got) == 8 and journal.state == "online"
    assert journal.notes == ["2 entr(ies) that no list leads to, found by walking its objects"]


def test_a_damaged_list_leaves_its_entries_to_the_walk():
    maker = _made(30)
    data = bytearray(maker.bytes())
    data[maker.arrays[1]] = 9                           # the second array's type: no array any more
    journal, got = _read(bytes(data))
    assert [e.listed for e, _ in got] == [True] * 4 + [False] * 26
    assert sorted(e.sequence for e, _ in got) == list(range(1, 31))
    assert any("the list of entries stops at" in n and "type 9" in n for n in journal.notes)
    assert any("header counts 30 entries, its list leads to 4" in n for n in journal.notes)


@pytest.mark.parametrize("compact", [False, True])
def test_a_file_cut_short_reads_as_far_as_it_goes(compact):
    maker = _made(40, compact=compact)
    whole = maker.bytes()
    for cut in (maker.where[25] + 20, maker.where[25], maker.where[39] + 64, 5000):
        journal, got = _read(whole[:cut])
        there = [n + 1 for n, at in enumerate(maker.where)
                 if at + struct.unpack_from("<Q", whole, at + 8)[0] <= cut]
        assert sorted(e.sequence for e, _ in got) == there and there
        assert all(f == {k: v.encode() for k, v in _fields(e.sequence - 1)} for e, f in got)
        assert journal.notes[0] == f"cut short: its header gives {len(whole)} bytes and the file has {cut}"


def test_room_set_aside_is_not_damage():
    """journald makes a file larger than its objects: zeros after the last one, counted in the header's size."""
    data = bytearray(_made(3).bytes(state=1)) + bytes(8192)
    struct.pack_into("<Q", data, 96, len(data) - 272)
    journal, got = _read(bytes(data))
    assert len(got) == 3 and journal.notes == []


def test_loops_and_repeats_in_the_lists_end():
    maker = _made(12)
    data = bytearray(maker.bytes())
    first, second = maker.arrays[:2]
    struct.pack_into("<Q", data, second + 16, first)            # the second array leads back to the first
    journal, got = _read(bytes(data))
    assert sorted(e.sequence for e, _ in got) == list(range(1, 13))
    assert any("is not further on" in n for n in journal.notes)
    data = bytearray(maker.bytes())
    struct.pack_into("<Q", data, second + 24, maker.where[0])   # an entry listed a second time
    journal, got = _read(bytes(data))
    assert sorted(e.sequence for e, _ in got) == list(range(1, 13))
    assert any("1 place(s) in the list of entries lead to no entry" in n for n in journal.notes)
    data = bytearray(maker.bytes())
    struct.pack_into("<Q", data, maker.where[0] + 8, 0)         # an object of no size: the walk cannot stand still
    journal, got = _read(bytes(data))
    assert [e.sequence for e, _ in got] == list(range(2, 13))
    assert any("the walk over its objects stops at" in n for n in journal.notes)


@pytest.mark.parametrize("how", [None, "xz", "lz4", "zstd"])
def test_a_long_value_is_cut_and_said(how):
    maker = journalmaker.Maker(compress=how)
    maker.add([("MESSAGE", "x" * (5 << 20)), ("_PID", "9")], T0)
    data = maker.bytes()
    journal, got = _read(data)
    (entry, fields), = got
    assert fields["MESSAGE"] == b"x" * systemdjournal.MAX_VALUE and fields["_PID"] == b"9"
    said, = entry.problems
    assert said.startswith("MESSAGE: only the first 1048576 bytes read")
    spent = _open(data).budget - journal.budget
    assert systemdjournal.MAX_VALUE < spent < systemdjournal.MAX_VALUE + (1 << 17)      # of the 5 MiB it would make


@pytest.mark.parametrize("how", ["xz", "lz4", "zstd"])
def test_a_value_that_does_not_decompress_is_said_and_the_rest_read(how):
    maker = journalmaker.Maker(compress=how)
    maker.add([("MESSAGE", "invented " * 40), ("_PID", "9")], T0)
    at = maker.data[b"MESSAGE=" + b"invented " * 40]
    data = bytearray(maker.bytes())
    size, = struct.unpack_from("<Q", data, at + 8)
    data[at + 72:at + size] = b"\xf7" * (size - 72)
    (entry, fields), = _read(bytes(data))[1]
    assert fields == {"_PID": b"9"}
    assert len(entry.problems) == 1 and "a field not read (at 0x" in entry.problems[0]
    assert {"xz": "xz", "lz4": "LZ4", "zstd": "zstd"}[how] in entry.problems[0]


def test_a_value_other_than_the_entrys_is_not_given():
    """An entry names each value by place and hash: another value's object at that place is not this entry's."""
    maker = _made(2)
    data = bytearray(maker.bytes())
    data[maker.data[b"_PID=100"] + 16] ^= 1
    entry, fields = _read(bytes(data))[1][0]
    assert "_PID" not in fields and len(fields) == 7
    assert "another value's hash than the entry's" in entry.problems[0]


def test_work_is_bounded_by_bytes(monkeypatch):
    journal = _open(_made(3).bytes())
    journal.budget = 0
    entry = next(journal.entries())
    assert journal.fields(entry) == [] and len(entry.problems) == systemdjournal.MAX_ENTRY_PROBLEMS + 1
    assert "reached this reader's bound" in entry.problems[0] and entry.problems[-1] == "and 3 more"
    monkeypatch.setattr(systemdjournal, "MAX_FIELDS", 2)
    journal = _open(_made(1).bytes())
    entry = next(journal.entries())
    assert len(journal.fields(entry)) == 2 and entry.problems == ["8 fields: the first 2 read"]
    monkeypatch.undo()
    monkeypatch.setattr(systemdjournal, "MAX_ENTRY", 10)
    journal = _open(_made(1).bytes())
    entry = next(journal.entries())
    assert len(journal.fields(entry)) == 1 and "the rest of its fields are not read" in entry.problems[0]
    monkeypatch.undo()
    monkeypatch.setattr(systemdjournal, "BLOCK", 4096)          # blocks and values kept are bounded, not the file
    monkeypatch.setattr(systemdjournal, "BLOCKS", 4)
    monkeypatch.setattr(systemdjournal, "CACHE_VALUES", 1000)
    journal, got = _read(_made(400).bytes())
    assert len(got) == 400 and not any(e.problems for e, _ in got)
    assert len(journal._blocks) <= 4 and len(journal._values) < 20


def test_what_is_no_journal_is_refused():
    good = _made(1).bytes()
    for data, why in ((b"", "no LPKSHHRH"), (b"text\n" * 100, "no LPKSHHRH"), (good[:150], "cut short in its header"),
                      (good[:12] + struct.pack("<I", 0x44) + good[16:], "flag.s. 0x40"),
                      (good[:88] + struct.pack("<Q", 1 << 60) + good[96:], "a header of")):
        with pytest.raises(JournalError, match=why):
            _open(data)


def test_damaged_files_never_raise_or_give_an_entry_twice():
    rng = random.Random(20261223)
    for layout in ({"compact": True, "compress": "zstd"}, {"keyed": False, "compress": "xz"}, {"compress": "lz4"}):
        maker = _made(25, **layout)
        good = maker.bytes()
        for _ in range(150):
            data = bytearray(good)
            for _ in range(rng.randrange(1, 12)):
                at = rng.randrange(16, len(data))
                if rng.random() < 0.5:          # an offset or size, more often than a byte of a message
                    struct.pack_into("<Q", data, min(at & ~7, len(data) - 8),
                                     rng.choice((0, 1, 16, 1 << 40, (1 << 64) - 8, rng.randrange(len(data)) & ~7)))
                else:
                    data[at] = rng.randrange(256)
            if rng.random() < 0.3:
                del data[rng.randrange(len(data)):]
            try:
                _, got = _read(bytes(data))
            except JournalError:
                continue
            places = [e.offset for e, _ in got]
            assert len(set(places)) == len(places) <= len(data) // 64

