"""Windows NT to XP's .evt event logs (evt.py), read through `cdexp evtx`.

The Hacking Case's (CFReDS) three XP logs read the same as dissect.eventlog's EVT reader, record for record (41 and
141; research log 80). These files are built here: they wrap round the end of the buffer, are marked dirty, and keep
a record outside the live range, which the real ones do not. (dissect.eventlog 3.x's reader does not return from the
wrapped one, with a record split at the buffer's end, so it is not compared there.)
"""

import datetime
import struct

from cdexp import evt

SID = bytes([1, 5, 0, 0, 0, 0, 0, 5]) + struct.pack("<5I", 21, 1, 2, 3, 1003)   # S-1-5-21-1-2-3-1003


def record(number: int, when: int, event_id: int, source: str, strings: list[str], data: bytes = b"",
           sid: bytes = b"", kind: int = 4) -> bytes:
    names = (source + "\0").encode("utf-16-le") + "PC\0".encode("utf-16-le")
    names += b"\0" * (-(56 + len(names)) % 4)
    sid_at = 56 + len(names)
    text = b"".join((s + "\0").encode("utf-16-le") for s in strings)
    string_at = sid_at + len(sid)
    data_at = string_at + len(text)
    body = names + sid + text + data
    body += b"\0" * (-(56 + len(body)) % 4)
    length = 56 + len(body) + 4
    head = struct.pack("<II IIIIHHHHIIIIII", length, 0x654C664C, number, when, when + 1, event_id, kind,
                       len(strings), 3, 0, 0, string_at, len(sid), sid_at if sid else 0, len(data), data_at)
    return head + body + struct.pack("<I", length)


def eof(begin: int, end: int, current: int, oldest: int) -> bytes:
    return evt.EOF_MARK + struct.pack("<IIIII", begin, end, current, oldest, 0x28)


def header(start: int, end: int, current: int, oldest: int, size: int, flags: int = 0) -> bytes:
    return struct.pack("<I4sIIIIIIIIII", 0x30, b"LfLe", 1, 1, start, end, current, oldest, size, flags, 0, 0x30)


T = 1_093_000_000           # August 2004


def test_a_log_that_wraps_round_the_buffer():
    """Records 2-4 live: record 3 runs off the end of the file and goes on after the header. Record 1, written over in
    part by record 4, is not recovered; a whole old record left beyond the live ones is."""
    r2, r3, r4 = (record(n, T + n, 7036, "Service Control Manager", [f"service {n}", "running"]) for n in (2, 3, 4))
    old = record(1, T, 6005, "EventLog", [], sid=SID, data=b"\x01\x02")
    size = 1024
    split = 40                                      # record 3's first 40 bytes at the end of the file
    start = size - split - len(r2)
    buf = bytearray(size)
    buf[start:start + len(r2)] = r2
    buf[size - split:] = r3[:split]
    after = 0x30 + len(r3) - split
    buf[0x30:after] = r3[split:]
    buf[after:after + len(r4)] = r4
    end = after + len(r4)
    buf[end:end + 0x28] = eof(start, end, 5, 2)
    buf[end + 0x28 + 8:end + 0x28 + 8 + len(old)] = old            # an old whole record past the end marker
    buf[:0x30] = header(start, end, 5, 2, size, evt.WRAPPED)
    problems = []
    got = list(evt.read(bytes(buf), problems, evt.channel_of("/WINDOWS/system32/config/SysEvent.Evt")))
    assert [(r.record, r.recovered is None) for r in got] == [(2, True), (3, True), (4, True), (1, False)]
    assert [r.data["Data"] for r in got[:3]] == [[f"service {n}", "running"] for n in (2, 3, 4)]
    assert got[0].channel == "System" and got[0].computer == "PC" and got[0].level == 4
    assert got[1].time_created == datetime.datetime.fromtimestamp(T + 3, datetime.timezone.utc)
    assert (got[3].user_sid, got[3].data["Binary"], got[3].event_id) == ("S-1-5-21-1-2-3-1003", "0102", 6005)
    assert problems == []


def test_a_dirty_header_is_bounded_by_its_end_record():
    """Not closed cleanly: the header still says one record; the end-of-file record says two."""
    r1, r2 = record(1, T, 4, "Svc", ["a"]), record(2, T + 1, 0xC0000005, "Svc", ["b"], kind=1)
    size = 0x30 + len(r1) + len(r2) + 0x28 + 64
    buf = bytearray(size)
    buf[0x30:0x30 + len(r1)] = r1
    buf[0x30 + len(r1):0x30 + len(r1) + len(r2)] = r2
    end = 0x30 + len(r1) + len(r2)
    buf[end:end + 0x28] = eof(0x30, end, 3, 1)
    buf[:0x30] = header(0x30, 0x30 + len(r1), 2, 1, size, evt.DIRTY)
    problems = []
    got = list(evt.read(bytes(buf), problems, evt.channel_of("AppEvent.Evt")))
    assert [(r.record, r.recovered) for r in got] == [(1, None), (2, None)]
    assert (got[1].event_id, got[1].level, got[1].data["EventIdentifier"], got[1].data["EventType"]) == (
        5, 2, "0xc0000005", "Error")
    assert "marked dirty" in problems[0] and got[0].channel == "Application"


def test_garbage_is_survived():
    import random

    rng = random.Random(3)
    base = header(0x30, 0x30, 1, 0, 4096) + bytes(4096 - 0x30)
    for _ in range(300):
        data = bytearray(base)
        for _ in range(rng.randrange(1, 40)):
            at = rng.randrange(len(data))
            data[at:at + 8] = rng.choice([b"LfLe", struct.pack("<I", rng.randrange(1 << 32)), bytes(8)]) * 2
        problems = []
        list(evt.read(bytes(data), problems))
    assert list(evt.read(b"", [])) == [] and list(evt.read(b"MZ" * 40, [])) == []


def test_overlapping_candidates_are_not_decoded_over_and_over(monkeypatch):
    """The commit security review (2026-10-23): a copy of one record every 8 bytes, each a whole record by its two
    lengths, made the recovery scan decode (and copy) every one: work far past the file's size. Now a candidate inside
    a record already taken is skipped, and the bytes decoded are capped."""
    one = record(9, T, 1, "Svc", ["x" * 200])
    size = 0x30 + 64 * 1024
    buf = bytearray(header(0x30, 0x30, 1, 0, size) + bytes(size - 0x30))
    for at in range(0x30, size - len(one), 8):
        buf[at:at + len(one)] = one
    calls = []
    real = evt.decode

    def counting(raw, *args, **kwargs):
        calls.append(len(raw))
        return real(raw, *args, **kwargs)
    monkeypatch.setattr(evt, "decode", counting)
    problems = []
    list(evt.read(bytes(buf), problems))
    assert sum(calls) <= 2 * size + evt.MAX_RECORD
    assert len(calls) <= size // len(one) + 1
