"""Windows event logs (cdexp/evtx.py; cdexp evtx and the evtx analysis).

tests/fixtures/evtx-dissect-testlogx.evtx is TestLogX.evtx from dissect.eventlog's own tests (Fox-IT, AGPL-3.0): five
events Windows wrote with Write-EventLog to a log of their own (source TestAppX), as its test file records.
tests/fixtures/evtx-windows.evtx, when present, is the log make-evtx-windows.ps1 makes in a Windows 11 VM: 20 known
events in a log of their own, exported with wevtutil; evtx-windows.json is the script's own account of when it wrote
each. The VM was renamed CDEXP-TEST for it, so the computer each event names is a neutral one."""

import datetime
import io
import json
import struct
import subprocess
import sys
import time
import types
import zlib
from pathlib import Path

import pytest

import evtxwriter as made
from cdexp import account, ansi, binxml, cli, evtx, files, ops
from cdexp.index import Index

FIXTURES = Path(__file__).parent / "fixtures"
DISSECT_LOG = FIXTURES / "evtx-dissect-testlogx.evtx"
WINDOWS_LOG = FIXTURES / "evtx-windows.evtx"
LOGS = "/Windows/System32/winevt/Logs"


def _read(data):
    problems = []
    return list(evtx.read(data, problems)), problems


@pytest.mark.parametrize("log", [DISSECT_LOG, WINDOWS_LOG], ids=["dissect", "windows"])
def test_an_event_time_is_its_filetime_to_the_100_ns(log):
    """TimeCreated is the FILETIME in the record's own header for these logs, which cdexp reads without dissect.
    dissect.util's wintimestamp went through a float: 2 of the 5 and 8 of the 20 came out a microsecond early, and
    the 100 ns digit was lost (found in the audit after black-box finding 1)."""
    if not log.exists():
        pytest.skip(f"{log.name} is not here (kept out of the repository)")
    data = log.read_bytes()
    written, at = {}, data.find(b"\x2a\x2a\x00\x00")
    while at != -1:
        size, number, filetime = struct.unpack_from("<IQQ", data, at + 4)
        if 24 < size < 0x10000:
            written[number] = (filetime - evtx.FILETIME_EPOCH) * 100
        at = data.find(b"\x2a\x2a\x00\x00", at + 4)
    records, problems = _read(data)
    assert records and not evtx.read_in_part(problems)
    for r in records:
        assert r.time_created.ns == written[r.number], r.number        # by the record header's own number
        assert r.time_created.microsecond == r.time_created.ns // 1000 % 1_000_000, r.number
    assert evtx._value(records[0].time_created).endswith(f"{records[0].time_created.ns // 100 % 10_000_000:07d}Z")


def _with_header(data, chunks=None, flags=None):
    """The log with its file header changed (and its checksum made good again)."""
    out = bytearray(data)
    if chunks is not None:
        struct.pack_into("<H", out, 42, chunks)
    if flags is not None:
        struct.pack_into("<I", out, 120, flags)
    struct.pack_into("<I", out, 124, zlib.crc32(out[:120]))
    return bytes(out)


def test_every_record_of_a_windows_log():
    records, problems = _read(DISSECT_LOG.read_bytes())
    # another log's records of up to nine days before, in what Windows did not clear: said, and not called this log's newest although
    # their numbers are higher
    assert len(problems) == 1 and problems[0].startswith(f"52 {evtx.LEFT_NOTE}: 0 are copies") and "52 could not be decoded" in problems[0]
    assert "; those were written 2021-07-13 08:53:06 to 2021-07-22 15:49:22 UTC by their headers" in problems[0] and not evtx.read_in_part(problems)
    # Write-EventLog's entry types as levels: Information 4, Error 2, Warning 3, both audits 0
    assert [(r.record, r.event_id, r.level) for r in records] == [(1, 1, 4), (2, 2, 2), (3, 3, 3), (4, 65534, 0),
                                                                  (5, 5, 0)]
    assert {(r.provider, r.channel, r.computer, r.chunk, r.recovered) for r in records} == {
        ("TestAppX", "TestLogX", "DESKTOP-PJOQLJS", 0, None)}
    times = [r.time_created for r in records]
    assert times == sorted(times) and times[0].isoformat() == "2021-07-22T15:44:21.416718+00:00"
    assert records[0].data == {"Data": ["Test log message, information"]}
    assert bytes.fromhex(records[3].data["Binary"]).decode("utf-16-le") == "Test Binary Data"


def _session(tmp_path, monkeypatch, contents):
    rows = [("/", None, "", "dir", 0, 5, 0)]
    dirs = set()
    for path in contents:
        parts = path.strip("/").split("/")
        for n in range(1, len(parts)):
            d = "/" + "/".join(parts[:n])
            if d not in dirs:
                dirs.add(d)
                rows.append((d, d.rsplit("/", 1)[0] or "/", parts[n - 1], "dir", 0, 10 + len(rows), 0))
    for path, data in contents.items():
        parent, name = path.rsplit("/", 1)
        rows.append((path, parent or "/", name, "file", len(data), 10 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    return types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                 volume=types.SimpleNamespace(fs_type="ntfs", label="0"))


def _opts(path=None, ids=None, providers=None, after=None, before=None, events=None):
    return types.SimpleNamespace(path=path, ids=ids, providers=providers, after=after, before=before, events=events)


def test_the_command_reads_the_logs_folder_and_filters(tmp_path, monkeypatch):
    data = DISSECT_LOG.read_bytes()
    session = _session(tmp_path, monkeypatch, {f"{LOGS}/TestLogX.evtx": data, f"{LOGS}/notes.txt": b"x",
                                               f"{LOGS}/Sub/Other.EVTX": data})

    def run(**kw):
        result = ops.run_evtx(session, _opts(**kw), lambda m: None)
        return list(result.rows), result

    rows, result = run()     # the default folder: every .evtx under it, any case, nothing else
    assert len(rows) == 10 and {r["file"] for r in rows} == {f"{LOGS}/TestLogX.evtx", f"{LOGS}/Sub/Other.EVTX"}
    assert {k: v for k, v in result.summary.items() if k not in ("events", "clearings_checked", "per_file")} == {
        "files": 2, "records": 10, "shown": 10, "recovered": 0, "linked_logons": 0, "linked_logons_unmatched": 0, "problems": 2, "dirty": 0,
        "audit_policy": []}
    # each file's own count (the MCP server's round r1224): which log held how many
    assert sorted((f["file"], f["records"], f["shown"]) for f in result.summary["per_file"]) == [
        (f"{LOGS}/Sub/Other.EVTX", 5, 5), (f"{LOGS}/TestLogX.evtx", 5, 5)]
    assert result.summary["events"][0]["provider"] == "TestAppX" and sum(
        e["records"] for e in result.summary["events"]) == 10
    assert any("times are UTC, to the 100 ns an .evtx holds" in n for n in result.notes)     # as the next line shows
    first = rows[0]
    assert first["time_created"] == "2021-07-22T15:44:21.4167183Z" and first["provider"] == "TestAppX"
    assert first["data"] == '{"Data":["Test log message, information"]}'      # compact JSON
    assert json.loads(next(iter(result.renderers["json"]([first], {}))))["event_id"] == 1

    rows, result = run(path=[f"{LOGS}/testlogx.evtx"], ids=[2, 65534])
    assert [r["event_id"] for r in rows] == [2, 65534] and result.summary["records"] == 5
    assert result.summary["per_file"] == [{"file": f"{LOGS}/TestLogX.evtx", "records": 5, "shown": 2}]   # filtered
    assert run(path=[f"{LOGS}/TestLogX.evtx"], providers=["testappx"])[1].summary["shown"] == 5
    assert run(path=[f"{LOGS}/TestLogX.evtx"], providers=["Other"])[0] == []
    # The MCP server's round r1203: a provider and an ID matched as a pair, any case; a pair of another provider's
    # name matches nothing; a malformed one is refused
    rows, _ = run(path=[f"{LOGS}/TestLogX.evtx"], events=["testappx:2", "TestAppX:65534"])
    assert [r["event_id"] for r in rows] == [2, 65534]
    assert run(path=[f"{LOGS}/TestLogX.evtx"], events=["Other:2"])[0] == []
    assert run(path=[f"{LOGS}/TestLogX.evtx"], events=["TestAppX:2"], ids=[65534])[0] == []     # all must hold
    with pytest.raises(ValueError, match="is not PROVIDER:ID"):
        run(path=[f"{LOGS}/TestLogX.evtx"], events=["TestAppX"])
    # --after is inclusive, --before is not (records 4 and 5 share a time)
    rows, _ = run(path=[f"{LOGS}/TestLogX.evtx"], after="2021-07-22T15:45:44.663879Z",
                  before="2021-07-22T15:50:23.212521Z")
    assert [r["record"] for r in rows] == [2, 3]
    rows, _ = run(path=[f"{LOGS}/TestLogX.evtx"], after="2021-07-22T17:50:23.212521+02:00")
    assert [r["record"] for r in rows] == [4, 5]
    rows, result = run(path=["/nowhere.evtx"])
    assert rows == [] and "not found: /nowhere.evtx" in result.notes
    csv = "".join(result.renderers["csv"](run(path=[f"{LOGS}/TestLogX.evtx"], ids=[1])[0], {}))
    assert csv.splitlines()[0] == ",".join(ops.EVTX_COLUMNS) and "TestAppX" in csv


def test_a_damaged_chunk_is_reported_not_raised(tmp_path, monkeypatch):
    data = bytearray(DISSECT_LOG.read_bytes())
    for i in range(4096 + 3000, 4096 + 3100):      # inside the records: their checksum fails, and a record is lost
        data[i] ^= 0xFF
    records, problems = _read(bytes(data))
    assert 0 < len(records) < 5
    assert any("records fail their checksum" in p for p in problems)
    assert any("5 record header(s), " in p for p in problems) or any("could not be decoded" in p for p in problems)
    header = bytearray(DISSECT_LOG.read_bytes())
    header[4096 + 20] ^= 0xFF                      # the chunk header's own checksum
    assert any("its header fails its checksum" in p for p in _read(bytes(header))[1])

    session = _session(tmp_path, monkeypatch, {"/bad.evtx": bytes(data), "/junk.evtx": b"\x1b[31m not a log"})
    result = ops.run_evtx(session, _opts(path=["/"]), lambda m: None)
    assert len(list(result.rows)) == len(records) and result.summary["problems"] >= 2
    assert any(n.startswith("/bad.evtx: chunk 0 (offset 4096)") for n in result.notes)
    assert "/junk.evtx: no EVTX file header (ElfFile) at the start" in result.notes


@pytest.mark.parametrize("size", [0, 50, 128, 4096, 4096 + 600, 4096 + 2000, 69632 - 1])
def test_a_truncated_log_does_not_raise(size):
    data = DISSECT_LOG.read_bytes()[:size]
    records, problems = _read(data)
    assert len(records) <= 5 and problems           # always says what it could not read
    if size > 4096:
        assert any("the file is cut short" in p for p in problems)
    if size == 69632 - 1:                            # a cut-off chunk is read as far as its records go
        assert len(records) == 5


def test_records_the_file_header_does_not_account_for():
    data = DISSECT_LOG.read_bytes()
    # a chunk past the header's last one (a log whose header was not flushed): its records are recovered and marked
    longer = data + data[4096:4096 + evtx.CHUNK_SIZE]
    records, problems = _read(longer)
    assert len(records) == 10 and [r.chunk for r in records[5:]] == [1] * 5
    assert all(r.recovered is None for r in records[:5])
    assert all(r.recovered.startswith("chunk 1: past the 1 chunk(s)") for r in records[5:])
    assert any("5 record(s) the file header does not account for" in p for p in problems)
    # a dirty header that counts no chunk at all
    records, problems = _read(_with_header(data, chunks=0, flags=evtx.DIRTY))
    assert len(records) == 5 and all(r.recovered for r in records)
    assert any("marked dirty" in p for p in problems)
    # a damaged file header is reported, and the chunks are read all the same
    bad = bytearray(data)
    bad[16] ^= 1
    records, problems = _read(bytes(bad))
    assert len(records) == 5 and "the file header fails its checksum" in problems


def test_gui_kind_and_feature():
    from cdexp.gui import analysis
    from cdexp.gui import server as gui_server
    from cdexp.gui.state import ApiError

    assert "evtx" in gui_server.FEATURES and analysis.KINDS["evtx"][0] is None
    opts = analysis.Analyses._options("evtx", {"path": "/Logs/System.evtx", "ids": [4624, 4625],
                                               "providers": ["Microsoft-Windows-Security-Auditing"],
                                               "after": "2024-01-01T00:00:00Z"})
    assert (opts.path, opts.ids, opts.providers, opts.after, opts.before) == (
        ["/Logs/System.evtx"], [4624, 4625], ["Microsoft-Windows-Security-Auditing"], "2024-01-01T00:00:00Z", None)
    assert analysis.Analyses._options("evtx", {}).path is None
    for bad in ({"ids": ["4624"]}, {"ids": [70000]}, {"after": "yesterday"}, {"providers": "x"}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("evtx", bad)


def test_records_without_a_time_that_a_filter_leaves_out_are_counted(tmp_path, monkeypatch):
    """A time past the year 9999, which an intruder can write, took a record out of --after and --before with no word."""
    log = f"{LOGS}/TestLogX.evtx"
    session = _session(tmp_path, monkeypatch, {log: DISSECT_LOG.read_bytes()})
    read = evtx.read

    def some_untimed(data, told):
        for rec in read(data, told):
            if rec.event_id in (2, 65534):
                rec.time_created = None
            yield rec

    monkeypatch.setattr(evtx, "read", some_untimed)

    def run(**kw):
        result = ops.run_evtx(session, _opts(path=[log], **kw), lambda m: None)
        return [r["event_id"] for r in result.rows], result.summary.get("left_out_no_time"), sum(
            "have no time known in UTC: --after and --before leave them out" in n for n in result.notes)

    everything = run()
    assert len(everything[0]) == 5 and everything[1:] == (None, 0)
    for window in ({"after": "2000-01-01T00:00:00Z"}, {"before": "2030-01-01T00:00:00Z"}):
        ids, left, notes = run(**window)
        assert (len(ids), left, notes) == (3, 2, 1) and not {2, 65534} & set(ids)
        assert run(ids=[2], **window) == ([], 1, 1)                 # only those asked for otherwise
        assert run(ids=[1], **window)[1:] == (None, 0)


def test_the_cli_parses_the_command():
    args = cli.build_parser().parse_args(["evtx", "disk", "--id", "4624", "--id", "1102", "--provider", "EventLog",
                                          "--after", "2024-01-01", "/Windows/System32/winevt/Logs/Security.evtx"])
    assert (args.func, args.ids, args.providers, args.path) == (cli.cmd_evtx, [4624, 1102], ["EventLog"],
                                                                ["/Windows/System32/winevt/Logs/Security.evtx"])


# What make-evtx-windows.ps1 writes: event 1000+n from cdexp-other when n is a multiple of 4, else cdexp-test, its
# entry type cycling Information, Warning, Error, SuccessAudit, FailureAudit (levels 4, 3, 2, 0, 0)
@pytest.mark.skipif(not WINDOWS_LOG.exists(), reason="make it with tests/fixtures/make-evtx-windows.ps1")
def test_the_log_windows_11_wrote():
    records, problems = _read(WINDOWS_LOG.read_bytes())
    assert problems == []
    assert [r.event_id for r in records] == list(range(1001, 1021))
    # wevtutil epl numbered the headers from 1 and kept the live log's EventRecordID (it had counted 20 before, in
    # an earlier run): the file header counts the headers, so none of these is "not accounted for"
    assert [r.number for r in records] == list(range(1, 21))
    assert [r.record for r in records] == list(range(21, 41))
    assert not any(r.recovered for r in records)
    assert [r.provider for r in records] == ["cdexp-other" if n % 4 == 0 else "cdexp-test" for n in range(1, 21)]
    assert [r.level for r in records] == [(4, 3, 2, 0, 0)[(n - 1) % 5] for n in range(1, 21)]
    assert {r.channel for r in records} == {"CdexpTest"}
    assert {r.computer for r in records} == {"CDEXP-TEST"}      # never the owner's own machine name
    times = [r.time_created for r in records]
    assert times == sorted(times) and len(set(times)) == 20
    assert records[6].data["Data"] == ["cdexp test event 7: Données privées, esc \x1b[31m red"]
    assert cli._printable(records[6].data["Data"][0]).endswith("esc \\x1b[31m red")
    assert bytes.fromhex(records[10].data["Binary"]).decode("utf-16-le") == "cdexp raw data"
    # Each event's time lies between the clock the script read just before writing it and the one it read before
    # the next (evtx-windows.json, from the script's own output)
    import datetime

    told = json.loads((FIXTURES / "evtx-windows.json").read_text(encoding="utf-8"))["events"]
    before = [datetime.datetime.fromisoformat(e["written_after"].replace("Z", "+00:00")[:26] + "+00:00")
              for e in told]
    assert [e["event_id"] for e in told] == [r.event_id for r in records]
    for i, record in enumerate(records):
        assert before[i] - datetime.timedelta(milliseconds=1) <= record.time_created, i
        if i + 1 < len(before):
            assert record.time_created <= before[i + 1], i


def test_sort_by_time_merges_the_files(tmp_path, monkeypatch):
    """The MCP server's round 15: rows come file by file in record order, so 03-25 came before 03-22 in a System
    log; --sort time gives every row by time_created."""
    data = DISSECT_LOG.read_bytes()
    session = _session(tmp_path, monkeypatch, {f"{LOGS}/A.evtx": data, f"{LOGS}/B.evtx": data})
    plain = list(ops.run_evtx(session, _opts(), lambda m: None).rows)
    opts = _opts()
    opts.sort = "time"
    result = ops.run_evtx(session, opts, lambda m: None)
    rows = list(result.rows)
    assert sorted(r["time_created"] for r in plain) == [r["time_created"] for r in rows]
    assert [r["file"] for r in rows[:2]] == [f"{LOGS}/A.evtx", f"{LOGS}/B.evtx"]     # the two files interleaved
    assert result.summary["shown"] == 10
    monkeypatch.setattr(ops, "MAX_SORTED_EVENTS", 3)
    rows = list((result := ops.run_evtx(session, opts, lambda m: None)).rows)
    assert [r["record"] for r in rows] == [r["record"] for r in plain] and any("record order" in n for n in result.notes)
    monkeypatch.setattr(ops, "MAX_SORTED_EVENTS", 1000)
    monkeypatch.setattr(ops, "MAX_SORTED_BYTES", 1000)        # (security review: rows' bytes are bounded too)
    rows = list((result := ops.run_evtx(session, opts, lambda m: None)).rows)
    assert [r["record"] for r in rows] == [r["record"] for r in plain] and any("MiB" in n for n in result.notes)


def test_dirty_headers_are_one_note_not_one_per_file(tmp_path, monkeypatch):
    """A running system's logs are all open, so every header is dirty (141 files on one Windows 10 image): one note
    counts them, the cdexp MCP server's round 21 asked."""
    data = _with_header(DISSECT_LOG.read_bytes(), flags=evtx.DIRTY)
    session = _session(tmp_path, monkeypatch, {f"/Logs/log{i}.evtx": data for i in range(7)})
    result = ops.run_evtx(session, _opts(path=["/Logs"]), lambda m: None)
    list(result.rows)
    dirty = [n for n in result.notes if "marked dirty" in n]
    assert len(dirty) == 1 and dirty[0].startswith("7 file header(s) marked dirty") and dirty[0].endswith("and 2 more")
    assert result.summary["dirty"] == 7 and result.summary["problems"] == 7       # what an earlier use left in each


def test_a_drivers_packet_is_decoded():
    """The cdexp MCP server's round 27, item 5: CD-ROM event 133's binary data, as the Data Leakage PC logged it on
    2015-03-24 at 19:47: an IO_ERROR_LOG_PACKET (error code 0x40040085, 133) for IOCTL_CDROM_EXCLUSIVE_ACCESS, with the
    caller's name, "Windows", as its dump data."""
    binary = ("0e0040000100000000000000850004400100000000000000000000005cc00200000000000000000057696e646f7773"
              + "00" * 57)

    def record(event_id, data):
        return evtx.Record(record=1412, time_created=None, event_id=event_id, level=4, provider="cdrom",
                           channel="System", computer=None, user_sid=None, data=data, chunk=0)
    said = evtx.io_packet(record(133, {"Data": ["\\\\Device\\\\CdRom0"], "Binary": binary}))
    assert said.startswith("exclusive access to the drive asked for by the caller named 'Windows'")
    # Round 28: what the name may mean, said as an inference (the documentation names no Explorer caller)
    assert "as Windows' own disc burning through IMAPI2 would: an inference" in said
    assert "IRP_MJ_DEVICE_CONTROL, IOCTL_CDROM_EXCLUSIVE_ACCESS (0x2c05c), final status 0x0" in said
    assert evtx.io_packet(record(134, {"Binary": binary})) is None              # the error code is another event's
    assert evtx.io_packet(record(133, {"Binary": binary[:40]})) is None         # too short for a packet
    assert evtx.io_packet(record(133, {"Binary": "zz"})) is None and evtx.io_packet(record(133, {})) is None


def test_chunks_are_carved_from_free_space(tmp_path, monkeypatch, capsys):
    """evtx --free: TestLogX's chunk written into free clusters of an NTFS volume (as a deleted log's would be), with a
    signature whose header is broken and one off a 4 KiB boundary beside it. Only the whole chunk's five records come
    back, each saying where it was carved from."""
    import gzip

    from dissect.ntfs import NTFS

    import fixturecopy

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    image = tmp_path / "ntfs.img"
    with gzip.open(FIXTURES / "ntfs-meta.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    chunk = DISSECT_LOG.read_bytes()[4096:4096 + evtx.CHUNK_SIZE]
    with open(image, "r+b") as fh:
        fs = NTFS(fh)
        bitmap, cluster = fs.mft.get("$Bitmap").open().read(), fs.cluster_size
        need = -(-evtx.CHUNK_SIZE // cluster) + 2
        free = [c for c in range(len(bitmap) * 8 - need) if all(not bitmap[(c + i) >> 3] >> ((c + i) & 7) & 1
                                                                 for i in range(need))]
        start = free[len(free) // 2] * cluster
        fh.seek(start)
        fh.write(chunk)
        fh.seek(start + evtx.CHUNK_SIZE)
        fh.write(chunk[:200] + b"\xff" * 100)              # a chunk's start whose header fails its checksum
        fh.seek(start + evtx.CHUNK_SIZE + 1000)
        fh.write(chunk[:128])                              # a signature off a 4 KiB boundary: not a chunk's start
    cli.main(["evtx", str(image), "--free", "--format", "json"])
    captured = capsys.readouterr()
    rows = [json.loads(line) for line in captured.out.splitlines()]
    assert len(rows) == 5 and {r["file"] for r in rows} == {"(free space)"}
    assert {r["recovered"] for r in rows} == {f"carved from free space: a chunk at volume byte {start}"}
    assert {r["chunk"] for r in rows} == {start} and {r["provider"] for r in rows} == {"TestAppX"}
    assert "1 chunk signature(s) in free space whose header fails its checksum" in captured.err
    cli.main(["evtx", str(image), "--format", "json"])
    assert capsys.readouterr().out == ""                    # without --free, free space is not read


def test_free_runs_read_only_the_bitmap_the_volume_needs():
    """The commit security review (2026-10-23): $Bitmap was read whole, whatever size the image gives it. Now only the
    bytes the volume's clusters need are asked for."""
    from cdexp import freesearch

    asked = []

    class Stream:
        def read(self, n=-1):
            asked.append(n)
            return bytes(n if n >= 0 else 1 << 20)

    volume = types.SimpleNamespace(size=64 << 20, fs=types.SimpleNamespace(
        cluster_size=4096, mft=types.SimpleNamespace(get=lambda name: types.SimpleNamespace(open=lambda: Stream()))))
    runs, unit = freesearch.ntfs_free_runs(volume, [])
    assert asked == [(64 << 20) // 4096 // 8] and runs == [(0, (64 << 20) // 4096)] and unit == 4096



def test_a_log_clearing_is_told_by_its_provider(tmp_path, monkeypatch):
    """The cdexp MCP server's round 30: a Diagnosis-Scripted 104 (on the Data Leakage PC) was read as a log cleared,
    which 104 is only from the Eventlog provider. The summary pairs IDs with providers; a note counts real clearings
    and names the look-alikes."""
    import datetime

    def record(provider, event_id, n):
        return evtx.Record(record=n, time_created=datetime.datetime(2015, 3, 24, 15, n, tzinfo=datetime.timezone.utc),
                           event_id=event_id, level=4, provider=provider, channel="System", computer=None,
                           user_sid=None, data={}, chunk=0)
    records = [record("Microsoft-Windows-Eventlog", 104, 1), record("Microsoft-Windows-Diagnosis-Scripted", 104, 2),
               record("Microsoft-Windows-Eventlog", 1102, 3), record("Service Control Manager", 7036, 4)]
    monkeypatch.setattr(evtx, "read", lambda data, told: iter(records))
    session = _session(tmp_path, monkeypatch, {f"{LOGS}/System.evtx": b"ElfFile\0"})
    result = ops.run_evtx(session, _opts(), lambda m: None)
    list(result.rows)
    assert {(e["provider"], e["event_id"]) for e in result.summary["events"]} == {
        ("Microsoft-Windows-Eventlog", 104), ("Microsoft-Windows-Diagnosis-Scripted", 104),
        ("Microsoft-Windows-Eventlog", 1102), ("Service Control Manager", 7036)}
    assert "2 log clearing(s) recorded" in " ".join(result.notes)
    assert "which is not a log clearing" in " ".join(result.notes) and \
        "Microsoft-Windows-Diagnosis-Scripted 104 x1" in " ".join(result.notes)


def test_a_flood_of_providers_does_not_hide_a_clearing(tmp_path, monkeypatch):
    """The commit security review (2026-10-24): with the (provider, event ID) pairs capped, a log flooded with other
    providers first could keep a later clearing out of the count; and providers were kept whole. Clearings are counted
    apart, providers cut to 256 characters, and the cap said."""
    import datetime

    from cdexp import ops as _ops

    monkeypatch.setattr(_ops, "MAX_EVENT_PAIRS", 3)

    def record(provider, event_id, n):
        return evtx.Record(record=n, time_created=datetime.datetime(2015, 3, 24, tzinfo=datetime.timezone.utc),
                           event_id=event_id, level=4, provider=provider, channel="System", computer=None,
                           user_sid=None, data={}, chunk=0)
    records = [record(str(n) + "P" * 5000, 1, n) for n in range(10)] + [record("Microsoft-Windows-Eventlog", 104, 11)]
    monkeypatch.setattr(evtx, "read", lambda data, told: iter(records))
    session = _session(tmp_path, monkeypatch, {f"{LOGS}/System.evtx": b"ElfFile\\0"})
    result = _ops.run_evtx(session, _opts(), lambda m: None)
    list(result.rows)
    notes = " ".join(result.notes)
    assert "1 log clearing(s) recorded" in notes and "more than 3 (provider, event ID) pairs" in notes
    assert all(len(e["provider"]) <= 256 for e in result.summary["events"])


def test_the_clearing_check_says_it_saw_every_record_under_a_filter(tmp_path, monkeypatch):
    """The cdexp MCP server's round 31: with a provider filter, did the log-clearing check see only the records shown?
    It sees every record read, before the filters, and now says so."""
    import datetime

    def record(provider, event_id, n):
        return evtx.Record(record=n, time_created=datetime.datetime(2015, 3, 24, tzinfo=datetime.timezone.utc),
                           event_id=event_id, level=4, provider=provider, channel="System", computer=None,
                           user_sid=None, data={}, chunk=0)
    records = [record("Service Control Manager", 7036, 1), record("Microsoft-Windows-Eventlog", 104, 2)]
    monkeypatch.setattr(evtx, "read", lambda data, told: iter(records))
    session = _session(tmp_path, monkeypatch, {f"{LOGS}/System.evtx": b"ElfFile\0"})
    result = ops.run_evtx(session, _opts(providers=["service control manager"]), lambda m: None)
    assert [r["provider"] for r in result.rows] == ["Service Control Manager"]       # the clearing is not shown
    notes = " ".join(result.notes)
    assert "1 log clearing(s) recorded" in notes and "among all 2 record(s) read, not only those shown" in notes
    assert result.summary["clearings_checked"] == 2
    records[1] = record("Service Control Manager", 7040, 2)
    result = ops.run_evtx(session, _opts(providers=["service control manager"]), lambda m: None)
    list(result.rows)
    assert "no log clearing (event 104 or 1102 from the Eventlog provider) among all 2 record(s)" in " ".join(
        result.notes)


def test_dhcp_1007_names_the_cards_mac_and_its_own_address(monkeypatch, tmp_path):
    """The cdexp MCP server's round 37: Windows XP's Dhcp 1007 (the CFReDS Hacking Case's SysEvent.Evt): the card's
    MAC and the address it gave itself are the event's strings; its binary data is a zero status, not the MAC. With
    its vendor from an OUI list, as a BSSID's, or why none (the MCP server's round r1218)."""
    from cdexp import evtx, macaddr

    missing = tmp_path / "no-such-list"            # the platform's own path: Windows writes it with backslashes (RTX)
    monkeypatch.setenv("CDEXP_OUI", str(missing))

    def record(strings, provider="Dhcp", event_id=1007):
        return evtx.Record(record=6, time_created=None, event_id=event_id, level=3, provider=provider,
                           channel="System", computer=None, user_sid=None,
                           data={"Data": strings, "Binary": "00000000"}, chunk=0)
    assert evtx.decode(record(["0010A4933E09", "169.254.242.213"])) == (
        f"the network card with MAC address 00:10:A4:93:3E:09 (no vendor named: the OUI list {missing} could not "
        f"be read (No such file or directory)) configured its IP address itself: 169.254.242.213 "
        "(169.254.0.0/16: an address the card gave itself, as Windows does when no DHCP server answers; APIPA). "
        "The event names no adapter, only that MAC address")
    assert "itself: 10.0.0.5. The event names no adapter" in evtx.decode(record(["0010A4933E09", "10.0.0.5"]))
    assert evtx.decode(record(["not a mac", "169.254.1.1"])) is None
    assert evtx.decode(record(["0010A4933E09"])) is None                           # a string missing
    assert evtx.decode(record(["0010A4933E09", "169.254.1.1"], event_id=1006)) is None
    oui = tmp_path / "oui.txt"
    oui.write_text("00-10-A4   (hex)\t\tXircom\n0010A4     (base 16)\t\tXircom\n", encoding="utf-8")
    monkeypatch.setenv("CDEXP_OUI", str(oui))
    macaddr._load.cache_clear()
    assert "MAC address 00:10:A4:93:3E:09 (vendor Xircom, by oui.txt (prefix /24)) configured" in \
        evtx.decode(record(["0010A4933E09", "10.0.0.5"]))
    assert "(no vendor named: locally administered" in evtx.decode(record(["0210A4933E09", "10.0.0.5"]))


def _rec(provider, event_id, data):
    from cdexp import evtx

    return evtx.Record(record=1, time_created=None, event_id=event_id, level=4, provider=provider, channel="System",
                       computer=None, user_sid=None, data=data, chunk=0)


def test_xp_time_source_join_and_rename_are_decoded():
    """The cdexp MCP server's eval runs of 2026-11-04: the CFReDS Hacking Case's SysEvent.Evt, its rows as cdexp gave
    them (decoded was null): W32Time 35 (record 71), Workstation 3260 (record 7), EventLog 6011 (record 5)."""
    from cdexp import evtx

    w32 = _rec("W32Time", 35, {"Data": ["time.windows.com (ntp.m|0x1|192.168.1.111:123->207.46.130.100:123)"],
                                "EventType": "Information", "Category": 0, "EventIdentifier": "0x425a0023"})
    assert evtx.decode(w32) == ("the time service began setting the clock from the time source time.windows.com "
                                "(this machine 192.168.1.111:123, the server 207.46.130.100:123; W32Time's peer mode "
                                "and flags: ntp.m, 0x1)")
    assert evtx.decode(_rec("W32Time", 35, {"Data": ["ntp.example"]})).endswith("time source ntp.example")
    joined = _rec("Workstation", 3260, {"Data": ["workgroup", "EVIL"], "EventType": "Information", "Category": 0})
    assert evtx.decode(joined) == "this computer joined the workgroup EVIL"
    assert evtx.decode(_rec("Workstation", 3260, {"Data": ["somewhere", "EVIL"]})) is None   # not the known form
    renamed = _rec("EventLog", 6011, {"Data": ["MACHINENAME", "N-1A9ODN6ZXK4LQ"], "EventIdentifier": "0xc000177b"})
    assert evtx.decode(renamed) == "the computer's name was changed from MACHINENAME to N-1A9ODN6ZXK4LQ"
    assert evtx.decode(_rec("EventLog", 6011, {"Data": ["MACHINENAME"]})) is None          # a string missing


def test_defender_detections_are_decoded_from_their_fields():
    """The MCP server's round r1203, ask 11: Defender's detections in words. The fields as the Africa DFIR CTF 2021
    Windows 10 image's Defender/Operational log holds them (records 49 and 50: Trojan:JS/CoinHive.A in bettercap's
    crypto-miner caplet, detected and quarantined by Real-Time Protection); a success's error is not one."""
    from cdexp import evtx

    defender = "Microsoft-Windows-Windows Defender"
    found = {"Product Name": "Microsoft Defender Antivirus", "Threat Name": "Trojan:JS/CoinHive.A",
             "Severity Name": "Severe", "Category Name": "Trojan", "Source Name": "Real-Time Protection",
             "Path": r"file:_C:\ProgramData\bettercap\caplets-master\crypto-miner\crypto-miner.js",
             "Detection User": r"DESKTOP-0J3S8C2\John Doe", "Process Name": r"C:\Windows\System32\bettercap.exe",
             "Action Name": "Not Applicable", "Error Code": "0x00000000",
             "Error Description": "The operation completed successfully. "}
    assert evtx.decode(_rec(defender, 1116, found)) == (
        r"detected Trojan:JS/CoinHive.A (Severe, Trojan); by Real-Time Protection; path "
        r"file:_C:\ProgramData\bettercap\caplets-master\crypto-miner\crypto-miner.js; user DESKTOP-0J3S8C2\John Doe; "
        r"process C:\Windows\System32\bettercap.exe")
    acted = dict(found, **{"Action Name": "Quarantine", "Process Name": "Unknown"})
    assert evtx.decode(_rec(defender, 1117, acted)).endswith(r"user DESKTOP-0J3S8C2\John Doe; action Quarantine")
    failed = dict(acted, **{"Error Code": "0x80070005", "Error Description": "Access is denied."})
    assert evtx.decode(_rec(defender, 1119, failed)).startswith("action failed (critical) on Trojan:JS/CoinHive.A")
    assert evtx.decode(_rec(defender, 1118, failed)).endswith("error Access is denied. (0x80070005)")
    assert evtx.decode(_rec(defender, 1116, {"Path": "x"})) is None              # no threat named: not decoded
    assert evtx.decode(_rec(defender, 5007, {"Old Value": "", "New Value": r"HKLM\SOFTWARE\Microsoft\Windows "
                                             r"Defender\Exclusions\Paths\C:\Temp = 0x0"})) == (
        r"Defender's configuration changed: (none) -> HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:"
        r"\Temp = 0x0")
    assert evtx.decode(_rec("Other", 1116, found)) is None                       # another provider's 1116


def test_security_logons_are_decoded_from_their_fields():
    """The MCP server's ask for the DL PC's Security.evtx: who, the logon type and where from, in decoded. Built on
    Microsoft's documented fields (not yet checked against a real Security.evtx here)."""
    from cdexp import evtx

    sec = "Microsoft-Windows-Security-Auditing"
    logon = {"SubjectUserName": "PC$", "TargetUserName": "informant", "TargetDomainName": "INFORMANT-PC",
             "TargetLogonId": "0x1d2c3", "LogonType": "2", "LogonProcessName": "User32 ",
             "AuthenticationPackageName": "Negotiate", "WorkstationName": "INFORMANT-PC", "IpAddress": "127.0.0.1",
             "IpPort": "0", "ProcessName": "C:\\Windows\\System32\\winlogon.exe"}
    assert evtx.decode(_rec(sec, 4624, logon)) == (
        "INFORMANT-PC\\informant logged on; logon type 2, interactive (at the keyboard); from 127.0.0.1, workstation "
        "INFORMANT-PC; by C:\\Windows\\System32\\winlogon.exe; logon ID 0x1d2c3")
    # and as columns of their own (the MCP server's round r1219: a filter on decoded's text took every 4624 out, as each
    # names SYSTEM somewhere): the account, the type and the address; empty for any other event
    assert evtx.logon_fields(_rec(sec, 4624, logon)) == {
        "account": "INFORMANT-PC\\informant", "logon_type": "logon type 2, interactive (at the keyboard)",
        "logon_address": "127.0.0.1"}
    assert evtx.logon_fields(_rec(sec, 4624, dict(logon, IpAddress="-")))["logon_address"] is None
    assert evtx.logon_fields(_rec(sec, 1102, logon)) == {"account": None, "logon_type": None, "logon_address": None}
    assert evtx.logon_fields(_rec("EventLog", 4624, logon))["account"] is None       # the provider decides
    assert evtx.logon_fields(_rec(sec, 4624, dict(logon, LogonType="x")))["logon_type"] is None    # never raises
    remote = dict(logon, LogonType=10, IpAddress="10.1.2.3", IpPort="51000", WorkstationName="-", ProcessName="-")
    assert evtx.decode(_rec(sec, 4624, remote)) == (
        "INFORMANT-PC\\informant logged on; logon type 10, remote interactive (Remote Desktop); from 10.1.2.3 port "
        "51000; logon ID 0x1d2c3")
    failed = {"TargetUserName": "admin", "TargetDomainName": "-", "Status": "0xc000006d", "SubStatus": "0xc000006a",
              "LogonType": "3", "IpAddress": "10.1.2.3", "IpPort": "0", "WorkstationName": "KALI"}
    assert evtx.decode(_rec(sec, 4625, failed)) == (
        "admin failed to log on; wrong password (0xc000006a); logon type 3, network (a share, or another network "
        "service); from 10.1.2.3, workstation KALI")
    assert "the account is locked out (0xc0000234)" in evtx.decode(
        _rec(sec, 4625, dict(failed, Status="0xc0000234", SubStatus="0x0")))
    assert evtx.decode(_rec(sec, 4634, {"TargetUserName": "informant", "TargetDomainName": "INFORMANT-PC",
                                        "TargetLogonId": "0x1d2c3", "LogonType": "2"})) == (
        "INFORMANT-PC\\informant logged off; logon type 2, interactive (at the keyboard); logon ID 0x1d2c3")
    assert evtx.decode(_rec(sec, 4647, {"TargetUserName": "informant", "TargetDomainName": "INFORMANT-PC",
                                        "TargetLogonId": "0x1d2c3"})) == (
        "INFORMANT-PC\\informant logged off (asked to); logon ID 0x1d2c3")
    explicit = {"SubjectUserName": "informant", "SubjectDomainName": "INFORMANT-PC", "TargetUserName": "admin",
                "TargetDomainName": "CORP", "TargetServerName": "fileserver", "IpAddress": "-", "IpPort": "-",
                "ProcessName": "C:\\Windows\\System32\\runas.exe"}
    assert evtx.decode(_rec(sec, 4648, explicit)) == (
        "INFORMANT-PC\\informant used the credentials of CORP\\admin; for fileserver; by "
        "C:\\Windows\\System32\\runas.exe")
    assert evtx.decode(_rec(sec, 4624, {"LogonType": "2"})) is None                 # no account: not said
    assert evtx.decode(_rec(sec, 4624, dict(logon, LogonType="x"))) is None         # a field not as documented
    assert evtx.decode(_rec(sec, 4624, dict(logon, LogonType=99))).startswith(
        "INFORMANT-PC\\informant logged on; logon type 99;")


def test_a_drivers_empty_packet_is_not_read_as_an_io_error():
    """The cdexp MCP server's eval round r1104: the Hacking Case's SysEvent.Evt (read from NIST on 2026-11-04) gave
    Tcpip 4201, Win32k 240 and NetBT 4311 the decoded text "I/O error log packet: IRP_MJ_CREATE, final status 0x0".
    Their packets are real (the code at 0x0C is each event's), but empty past it: IRP_MJ_CREATE and status 0 are
    zeros. Such a packet says nothing; Tcpip 4201 is read from its strings; NetBT 4311's failure status is named."""
    from cdexp import evtx

    tcpip = _rec("Tcpip", 4201, {"Data": ["", "\\DEVICE\\TCPIP_{6E4090C2-FAEF-489A-8575-505D21FC1049}"],
                                  "Binary": "00000000020050000000000069100040020000000000000000000000000000000000000000000000",
                                  "EventType": "Information", "EventIdentifier": "0x40001069"})
    assert evtx.io_packet(tcpip) is None
    assert evtx.decode(tcpip) == ("network adapter {6E4090C2-FAEF-489A-8575-505D21FC1049} connected to the network "
                                  "(\\DEVICE\\TCPIP_{6E4090C2-FAEF-489A-8575-505D21FC1049})")
    win32k = _rec("Win32k", 240, {"Data": ["", "winlogon.exe"], "EventType": "Warning",
                                  "Binary": "0000000002004e0000000000f0000080000000000000000000000000000000000000000000000000"})
    assert evtx.decode(win32k) is None                    # its message is not known here: nothing made up
    netbt = _rec("NetBT", 4311, {"Data": [""], "EventType": "Error",
                                 "Binary": "000000000100580000000000d71000c011010000010000c000000000000000000000000000000000"})
    assert evtx.decode(netbt) == ("the driver's event packet (IO_ERROR_LOG_PACKET, error): final status 0xc0000001 "
                                  "(STATUS_UNSUCCESSFUL)")


def test_a_binary_dump_is_shown_as_hex_not_as_text():
    """The Hacking Case's Serial 2 (\\Device\\Serial1): its dump data 78 fe 00 00 ... read as text gave 'x\ufffd'."""
    from cdexp import evtx

    serial = _rec("Serial", 2, {"Data": ["\\Device\\Serial1", "\\Device\\Serial1"], "EventType": "Information",
                                "Binary": "000008000200560000000000020006400f000000000000000000000000000000000000000000000078fe000000000000"})
    assert evtx.decode(serial) == ("the driver's event packet (IO_ERROR_LOG_PACKET, informational): final status 0x0; "
                                   "dump data (binary) 78fe000000000000")


def _renumbered(chunk: bytes, first: int, last: int) -> bytes:
    """A chunk whose headers name records `first` to `last` (the first and last record headers and the chunk
    header, its checksum made good again). The records' own checksum is left: headers alone are read."""
    out = bytearray(chunk)
    last_at = struct.unpack_from("<I", out, 44)[0]
    struct.pack_into("<QQQQ", out, 8, first, last, first, last)
    struct.pack_into("<Q", out, 512 + 8, first)
    struct.pack_into("<Q", out, last_at + 8, last)
    struct.pack_into("<I", out, 124, zlib.crc32(bytes(out[:120]) + bytes(out[128:512])))
    return bytes(out)


def test_a_logs_oldest_and_newest_record_from_its_headers(tmp_path, monkeypatch):
    """The MCP server, 2026-11-12: whether a live log still holds a shadow copy's oldest record could not be told
    without reading both logs whole. `evtx --ranges` gives each log's oldest and newest record number and written
    time from the file and chunk headers and two record headers: the same as a full read gives."""
    import io

    from cdexp import evt
    from test_evt import T, eof, header, record

    data = DISSECT_LOG.read_bytes()
    records, _ = _read(data)
    reads = []

    def read_at(offset, length, source=data):
        reads.append(length)
        return source[offset:offset + length]

    told = []
    got = evtx.record_range(read_at, len(data), told)
    ns = lambda rec: int(rec.time_created.timestamp() * 1_000_000) * 1000      # noqa: E731
    assert (got["oldest_record"], got["newest_record"], got["next_record"], got["dirty"]) == (1, 5, 6, False)
    assert abs(got["oldest_written"] - ns(records[0])) < 1000 and abs(got["newest_written"] - ns(records[-1])) < 1000
    assert told == [] and sum(reads) == 128 + 536 + 24           # headers only: 688 bytes of a 69,632-byte log
    assert got["doubt"] is None                                  # nothing in doubt: no name (the MCP server's list)
    # a log that wrapped: the chunks in any order, an unused one between, and one whose header fails its checksum
    chunk = data[4096:4096 + 0x10000]
    bad = bytearray(_renumbered(chunk, 900, 999))
    bad[60] ^= 1
    wrapped = data[:4096] + _renumbered(chunk, 101, 105) + bytes(0x10000) + chunk + bytes(bad)
    told = []
    got = evtx.record_range(lambda o, n: wrapped[o:o + n], len(wrapped), told)
    assert (got["oldest_record"], got["newest_record"], got["chunks"], got["chunks_with_records"]) == (1, 105, 4, 2)
    assert told[0] == "1 chunk(s) whose header fails its checksum: not counted" and len(told) == 2
    assert got["doubt"] == "chunk_checksum_failed"              # the stale next_record is no doubt of the numbers
    assert told[1].startswith("next_record (6) is the file header's and is stale: the log holds records up to 105")
    # a chunk header that names other numbers than its records' own headers: the records' are given, and it is said
    lying = bytearray(chunk)
    struct.pack_into("<Q", lying, 24, 7)
    struct.pack_into("<I", lying, 124, zlib.crc32(bytes(lying[:120]) + bytes(lying[128:512])))
    told = []
    got = evtx.record_range(lambda o, n: (data[:4096] + bytes(lying))[o:o + n], len(data), told)
    assert got["oldest_record"] == 1 and "1 chunk header(s) name a first or last record number other" in told[0]
    # what the MCP server's check on the Data Leakage PC found could mislead: a stale header's next_record, and a
    # log whose oldest record by number was written after its newest (the clock set back)
    stale = bytearray(data)
    struct.pack_into("<Q", stale, 24, 3)
    struct.pack_into("<I", stale, 124, zlib.crc32(bytes(stale[:120])))
    struct.pack_into("<Q", stale, 4096 + 512 + 16, struct.unpack_from("<Q", stale, 4096 + 512 + 16)[0] + 10 ** 12)
    told = []
    got = evtx.record_range(lambda o, n: bytes(stale)[o:o + n], len(stale), told)
    assert got["next_record"] == 3 and got["newest_record"] == 5 and got["header_chunks"] == 1 and got["chunks"] == 1
    assert told[0].startswith("next_record (3) is the file header's and is stale: the log holds records up to 5, which")
    assert told[1].startswith("the oldest record by number was written after the newest") and len(told) == 2
    # nothing readable: no numbers, said, never raised
    for junk in (b"", b"ElfFile\0" + bytes(200), data[:4096], data[:4500], bytes(70000)):
        got = evtx.record_range(lambda o, n: junk[o:o + n], len(junk), [])
        assert got["oldest_record"] is None and got["newest_record"] is None
    assert evtx.record_range(lambda o, n: data[:4500][o:o + n], 4500, [])["doubt"] == "cut_short"
    assert evtx.record_range(lambda o, n: bytes(70000)[o:o + n], 70000, [])["doubt"] == \
        "no_file_header cut_short"                                 # 70,000 bytes: no header, and a chunk cut short
    # the command: one row per log, an .evt read whole (its live records only)
    first = record(7, T, 1, "A", ["one"])
    second = record(8, T + 60, 2, "B", ["two"])
    body = first + second
    old = evt.HEADER + len(body)
    evt_log = header(evt.HEADER, old, 9, 7, old + 0x28) + body + eof(evt.HEADER, old, 9, 7)
    contents = {"/Logs/App.evtx": data, "/Logs/Sys.evt": evt_log, "/Logs/Junk.evtx": b"not a log" * 100}
    session = _session(tmp_path, monkeypatch, contents)
    monkeypatch.setattr(files, "open_entry", lambda volume, row: (io.BytesIO(contents[row["path"]]), [], 1))
    opts = _opts(path=["/Logs"])
    opts.ranges = True
    result = ops.run_evtx(session, opts, lambda m: None)
    rows = {r["file"]: r for r in result.rows}
    app, sys_, junk = rows["/Logs/App.evtx"], rows["/Logs/Sys.evt"], rows["/Logs/Junk.evtx"]
    assert (app["format"], app["read"], app["oldest_record"], app["newest_record"]) == ("evtx", "headers", 1, 5)
    assert app["oldest_written"].startswith("2021-07-22T15:44:21.4167") and app["note"] is None
    assert (sys_["format"], sys_["read"], sys_["oldest_record"], sys_["newest_record"], sys_["next_record"]) == \
        ("evt", "whole file", 7, 8, 9)
    assert sys_["oldest_written"] == "2004-08-20T11:06:41.0000000Z" and sys_["newest_written"].startswith("2004-08-20T11:07:41")
    assert junk["oldest_record"] is None and "no EVTX file header" in junk["note"]
    assert "no_file_header" in junk["doubt"] and app["doubt"] is None
    assert result.summary["files"] == 3 and result.summary["with_records"] == 2 and result.summary["ranges"] is True
    assert "".join(result.render("csv")).splitlines()[0].startswith("file,format,oldest_record,oldest_written")


def test_ranges_takes_no_filters():
    from cdexp.gui import analysis
    from cdexp.gui import server as gui_server
    from cdexp.gui.state import ApiError

    assert "evtx-ranges" in gui_server.FEATURES
    assert analysis.Analyses._options("evtx", {"ranges": True, "path": "/Logs"}).ranges is True
    assert analysis.Analyses._options("evtx", {}).ranges is False
    for bad in ({"ids": [1]}, {"providers": ["x"]}, {"after": "2024-01-01"}, {"sort": "time"}, {"free": True}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("evtx", {"ranges": True, **bad})
    args = cli.build_parser().parse_args(["evtx", "disk", "--ranges", "--id", "5"])
    with pytest.raises(SystemExit, match="--ranges gives one row per log"):
        cli.cmd_evtx(args)


def test_ranges_against_a_cut_or_forged_log():
    """The adversarial review of 2026-11-12: a log cut inside its last chunk read as empty with no note; the newest
    record was chosen by the chunk headers' numbers, so one forged header hid every later record, and a forged
    number with no record behind it was given as fact."""
    data = DISSECT_LOG.read_bytes()
    chunk = data[4096:4096 + 0x10000]

    def ranges(log):
        told = []
        return evtx.record_range(lambda offset, length: log[offset:offset + length], len(log), told), told

    def forged(last_id, last_at=None):
        out = bytearray(chunk)
        struct.pack_into("<Q", out, 32, last_id)
        if last_at is not None:
            struct.pack_into("<I", out, 44, last_at)
        struct.pack_into("<I", out, 124, zlib.crc32(bytes(out[:120]) + bytes(out[128:512])))
        return bytes(out)

    got, told = ranges(data[:-1])                               # a byte short: its one chunk is still looked at
    assert (got["oldest_record"], got["newest_record"], got["chunks"]) == (1, 5, 1)
    assert "cut short: its last chunk has only 65535 of 65536 bytes" in told[0]
    got, told = ranges(data[:4096] + chunk + _renumbered(chunk, 6, 10)[:-4096])
    assert (got["newest_record"], got["chunks"], got["chunks_with_records"]) == (10, 2, 2) and "cut short" in told[0]
    got, told = ranges(data[:4096 + 300])                       # too little of a chunk for its header
    assert got["chunks"] == 0 and got["oldest_record"] is None and "too few for its header" in told[0]
    got, told = ranges(_with_header(data, chunks=3))            # the header counts chunks the file does not hold
    assert any("counts 3 chunk(s) and the file's size holds 1" in t for t in told)
    # a chunk header that names a far later last record: the record headers decide
    got, told = ranges(data[:4096] + forged(1_000_000) + _renumbered(chunk, 6, 10) + _renumbered(chunk, 11, 15))
    assert (got["oldest_record"], got["newest_record"]) == (1, 15)
    assert any("1 chunk header(s) name a first or last record number other" in t for t in told)
    # and one whose last record is nowhere: its number is said to be unconfirmed, never given as the newest
    got, told = ranges(data[:4096] + forged(2**64 - 1, 0xFF00) + _renumbered(chunk, 6, 10))
    assert got["newest_record"] == 10
    assert any("the highest number such a header names is 18446744073709551615, not confirmed" in t for t in told)
    assert not any("up to 18446744073709551615" in t for t in told)
    got, told = ranges(data[:4096] + forged(2**64 - 1, 0xFF00))     # alone: its first record, at the least
    assert (got["oldest_record"], got["newest_record"]) == (1, 1) and got["newest_written"] == got["oldest_written"]


def test_ranges_and_offsets_refuse_what_they_would_misread():
    from cdexp.gui import analysis
    from cdexp.gui import server as gui_server
    from cdexp.gui.state import ApiError

    for bad in ("true", 1, None):
        with pytest.raises(ApiError, match="ranges must be true or false"):
            analysis.Analyses._options("evtx", {"ranges": bad})
    with pytest.raises(ApiError, match="offset must be from 0 up"):      # was a 500 (OverflowError in SQLite)
        gui_server._count({"offset": str(10**30)}, "offset", 0, 0, None)
    assert gui_server._count({"offset": "7"}, "offset", 0, 0, None) == 7


def test_clock_corrected_marks_the_records_written_on_a_wrong_clock(tmp_path, monkeypatch):
    """The MCP server's round r1215: evtx had no --clock-corrected. Through run_evtx itself: the columns gain
    time_corrected and clock_note, a record inside the wrong clock's stretch is corrected beside its recorded time,
    and without the option the rows are as before."""
    data = WINDOWS_LOG.read_bytes()
    session = _session(tmp_path, monkeypatch, {f"{LOGS}/Application.evtx": data})
    first = next(iter(ops.run_evtx(session, _opts(), lambda m: None).rows))
    assert "time_corrected" not in first
    at = ops.cli._when(first["time_created"])
    change = {"large": True, "wrong_since": ops._ns_text(at - 60_000_000_000), "old_time": ops._ns_text(at + 60_000_000_000),
              "jump_seconds": -3600.0, "logged_again": 0, "record": 9, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[change]))
    opts = _opts()
    opts.clock_corrected = True
    result = ops.run_evtx(session, opts, lambda m: None)
    marked = next(iter(result.rows))
    assert marked["time_created"] == first["time_created"]
    assert ops.cli._when(marked["time_corrected"]) == at - 3_600_000_000_000
    assert marked["clock_note"].startswith("time_created -3600 s (clock change, record 9)")
    assert "time_corrected,clock_note" in next(iter(result.renderers["csv"](iter(()), {})))


def test_a_dhcp_1007_is_offered_the_adapter_that_connected_just_before():
    """The MCP server's round r1219: Dhcp 1007 names its card by MAC address only. The Tcpip 4201 connection in the
    same log within five minutes before it is offered as its adapter, an inference by time (on the Hacking Case each
    1007 came 1 to 3 minutes after a 4201 of the one adapter); two adapters in that time: neither chosen."""
    from cdexp import evtx, ops

    one = "\\DEVICE\\TCPIP_{6E4090C2-FAEF-489A-8575-505D21FC1049}"
    two = "\\DEVICE\\TCPIP_{11111111-2222-3333-4444-555555555555}"
    sec = 1_000_000_000
    said = ops._dhcp_adapter([(100 * sec, one)], 247 * sec)
    assert said == (f". Likely adapter {one}: it connected (Tcpip 4201) 147 s before, in this log; an inference by "
                    f"time, as the event names no adapter")
    assert ops._dhcp_adapter([(100 * sec, one)], 500 * sec) == ""                 # more than five minutes before
    assert ops._dhcp_adapter([(300 * sec, one)], 200 * sec) == ""                 # after it: not its adapter
    both = ops._dhcp_adapter([(100 * sec, one), (150 * sec, two)], 200 * sec)
    assert "which was this card is not known" in both and one in both and two in both
    # the device read from a 4201's strings, and nothing from any other shape
    rec = evtx.Record(record=1, time_created=None, event_id=4201, level=4, provider="Tcpip", channel="System",
                      computer=None, user_sid=None, data={"Data": ["", one]}, chunk=0)
    assert evtx.tcpip_device(rec) == one
    assert evtx.tcpip_device(evtx.Record(**{**rec.__dict__, "data": {"Data": ["", "\\DEVICE\\OTHER"]}})) is None
    assert evtx.tcpip_device(evtx.Record(**{**rec.__dict__, "data": {"Data": [one]}})) is None


def test_the_two_records_of_one_logon_name_each_other():
    """The MCP server's round r1224: an administrator's every logon was there twice, and nothing said why. The Windows 7
    fields are the Data Leakage PC's records 123 and 124, the Windows 10 ones the Africa DFIR CTF 2021 PC's 473 and 474."""
    import dataclasses
    from cdexp import evtx

    when = datetime.datetime(2015, 3, 22, 14, 34, 28, tzinfo=datetime.timezone.utc)

    def rec(number, logon_id, at=when, event_id=4624, **more):
        data = {"TargetUserName": "informant", "TargetDomainName": "PC", "LogonType": 2, "ProcessId": "0x194",
                "TargetLogonId": logon_id, **more}
        return dataclasses.replace(_rec("Microsoft-Windows-Security-Auditing", event_id, data), record=number,
                                   time_created=at)

    def linked(*records):
        return [text for _, text, _ in evtx.with_linked_logon(iter(records))]

    seven = linked(rec(122, "0x3e7", event_id=4648), rec(123, "0x3be29"), rec(124, "0x3db0a"), rec(125, "0x3be29",
                                                                                                event_id=4672))
    why = "(likely: the next record, with the same time, account, type and process)"
    assert seven == [None, f"logon ID 0x3db0a, record 124 {why}", f"logon ID 0x3be29, record 123 {why}", None]
    first = rec(123, "0x3be29")
    for other in (rec(125, "0x3db0a"), rec(124, "0x3be29"), rec(124, "0x3db0a", ProcessId="0x200"),
                  rec(124, "0x3db0a", TargetUserName="temporary"), rec(124, "0x3db0a", LogonType=7),
                  rec(124, "0x3db0a", at=when + datetime.timedelta(microseconds=1)),
                  rec(124, "0x3db0a", TargetLinkedLogonId="0x0")):
        assert linked(first, other) == [None, None], other                          # two logons, not one
    later = when + datetime.timedelta(microseconds=20)
    ten = (rec(473, "0x159bc3", TargetLinkedLogonId="0x159be1", ElevatedToken="%%1842"),
           rec(474, "0x159be1", at=later, TargetLinkedLogonId="0x159bc3", ElevatedToken="%%1843"))
    assert linked(*ten) == [
        "logon ID 0x159be1, record 474 (named by this record's TargetLinkedLogonId; this one is elevated)",
        "logon ID 0x159bc3, record 473 (named by this record's TargetLinkedLogonId; this one is not elevated)"]
    assert linked(ten[0]) == ["logon ID 0x159be1 (named by this record's TargetLinkedLogonId; this one is elevated)"]
    # the pair is strict and one to one (the commit security review): a log can be edited
    alike = [rec(n, hex(n)) for n in range(1, 5)]
    assert [s for *_, s in evtx.with_linked_logon(iter(alike[:3]))] == ["first", "second", None]
    assert [s for *_, s in evtx.with_linked_logon(iter(alike))] == ["first", "second"] * 2
    assert linked(*alike[:3])[2] is None
    for wrong in ({"TargetLinkedLogonId": "0x7"}, {"ProcessId": "0x1"}, {"TargetUserName": "x"}, {"at": when +
                  datetime.timedelta(seconds=3)}, {"TargetLogonId": "0x159bc3"}):
        other = rec(474, "0x159be1", **{"TargetLinkedLogonId": "0x159bc3", **wrong})
        assert not any(s for *_, s in evtx.with_linked_logon(iter((ten[0], other)))), wrong
    assert not evtx.second_of_logon(rec(3, "0xb", TargetLinkedLogonId="0xa"), rec(2, "0xa"))      # named one way only
    # Windows 10's own word that a logon has no other session stands, whatever is beside it
    assert linked(rec(1, "0x1", TargetLinkedLogonId="0x0"), rec(2, "0x2", TargetLinkedLogonId="0x0")) == [None, None]
    assert linked(rec(1, "0x1", TargetLinkedLogonId="x")) == [None] and linked() == []


def test_evtx_rows_say_the_linked_logon_whatever_the_filter(tmp_path, monkeypatch):
    """The other record is seen though --before leaves it out, and the note counts the rows shown."""
    import dataclasses
    from cdexp import evtx, ops

    base = datetime.datetime(2021, 4, 25, 17, 57, 17, tzinfo=datetime.timezone.utc)
    pair = [dataclasses.replace(_rec("Microsoft-Windows-Security-Auditing", 4624, {
        "TargetUserName": "John", "TargetDomainName": "PC", "LogonType": 2, "ProcessId": "0x15f0", "TargetLogonId": own, "TargetLinkedLogonId": other}), record=n, time_created=at)
        for n, own, other, at in ((473, "0xa", "0xb", base), (474, "0xb", "0xa", base + datetime.timedelta(seconds=2)))]
    monkeypatch.setattr(evtx, "read", lambda data, told: iter(pair))
    session = _session(tmp_path, monkeypatch, {"/Logs/Security.evtx": b"x"})
    result = ops.run_evtx(session, _opts(path=["/Logs"], before="2021-04-25T17:57:18Z"), lambda m: None)
    rows = list(result.rows)
    assert [(r["record"], r["linked_logon"]) for r in rows] == [
        (473, "logon ID 0xb, record 474 (named by this record's TargetLinkedLogonId)")]
    assert result.summary["linked_logons"] == 1 and any("count such a pair as one logon" in n for n in result.notes)
    assert result.summary["linked_logons_unmatched"] == 0 and not any("no record beside" in n for n in result.notes)
    # one that names a session nothing beside it matches is not called one of a pair (the MCP server, 2026-12-22)
    monkeypatch.setattr(evtx, "read", lambda data, told: iter(pair[:1]))
    result = ops.run_evtx(session, _opts(path=["/Logs"]), lambda m: None)
    assert [r["linked_logon"] for r in result.rows] == ["logon ID 0xb (named by this record's TargetLinkedLogonId)"]
    assert (result.summary["linked_logons"], result.summary["linked_logons_unmatched"]) == (0, 1)
    assert not any("count such a pair" in n for n in result.notes) and any("no record beside" in n for n in result.notes)


def _record_places(data, base=4096):
    """(offset, size) of the first chunk's records."""
    at, out = base + 512, []
    while data[at:at + 4] == b"\x2a\x2a\0\0":
        out.append((at, struct.unpack_from("<I", data, at + 4)[0]))
        at += out[-1][1]
    return out


def test_a_record_that_cannot_be_decoded_does_not_take_the_ones_after_it():
    """dissect.eventlog stops a chunk at the first record it cannot decode, so one bad byte lost up to 64 KiB of
    records. The ones after it are read, but none that needs what the bad one holds (its template, a name), as that may
    be the damaged part."""
    good = WINDOWS_LOG.read_bytes()
    truth, _ = _read(good)
    places = _record_places(good)
    assert len(truth) == len(places) == 20
    given = []
    for at, _size in places:
        data = bytearray(good)
        data[at + 24] = 0xEE                                             # no such binary XML token
        records, problems = _read(bytes(data))
        assert all(r in [t.data for t in truth] for r in (x.data for x in records))
        assert {(r.record, repr(r.data)) for r in records} <= {(t.record, repr(t.data)) for t in truth}
        assert any(evtx.UNDECODED_MARK in p and f"{20 - len(records)} not decoded" in p for p in problems)
        given.append(len(records))
    # the first record holds the template all use, and the fourth one that four others use as well
    assert given == [0, 19, 19, 15] + [19] * 16


def test_a_name_in_an_undecodable_record_is_not_read_from_it():
    """A later template can name a string an earlier record holds: with that record damaged, the name may be wrong."""
    good = WINDOWS_LOG.read_bytes()
    chunk = good[4096:4096 + 65536]
    at, size = (_record_places(good)[1][0] - 4096, _record_places(good)[1][1])
    reader = types.SimpleNamespace(data_offset=at + 24, templates={at + 40: None, 600: types.SimpleNamespace(subs={})},
                                   stream=io.BytesIO(chunk))
    assert evtx._after_failed(reader, chunk, 0) and list(reader.templates) == [600]
    assert reader.stream.tell() == at + size and reader.stream.getvalue()[at:at + size] == b"\xff" * size
    # where the chunk passes its checksum the record is as Windows wrote it, and what it holds stands
    reader.templates, reader.stream = {at + 40: types.SimpleNamespace(subs={})}, io.BytesIO(chunk)
    assert evtx._after_failed(reader, chunk, at + size) and list(reader.templates) == [at + 40]
    assert reader.stream.getvalue() == chunk


@pytest.mark.parametrize("seed", range(4))
def test_random_damage_gives_only_records_of_the_log_and_ends(seed):
    import random

    rnd, good = random.Random(seed), WINDOWS_LOG.read_bytes()
    places = _record_places(good)
    for _ in range(12):
        data = bytearray(good)
        for at, size in rnd.sample(places[1:], 3):
            data[at + rnd.randrange(4, 24)] = rnd.randrange(256)           # a record's header: size, number, time
            data[at + 24] = rnd.choice((0xEE, data[at + 24]))
        records, _ = _read(bytes(data))
        assert len(records) <= 20 and {repr(r.data) for r in records} <= {repr(t.data) for t in _read(good)[0]}


def _event_data(*values, log=None):
    """A log (or one more record of `log`) whose EventData holds `values`, (name, type, bytes) each."""
    log = log or made.Log()
    log.add([("EventData", [], [made.data(name, made.sub(made.FIRST + n, kind)) for n, (name, kind, _) in
                                enumerate(values)])], [(kind, raw) for _, kind, raw in values])
    return log


def _windows_events(tmp_path, log: bytes) -> list[str]:
    """Each event of a log as Windows itself reads it, as XML."""
    path = tmp_path / "made.evtx"
    path.write_bytes(log)
    out = subprocess.run(["wevtutil", "qe", str(path), "/lf:true", "/f:xml", "/uni:true"], capture_output=True,
                         check=True).stdout.decode("utf-16-le")
    return [part + "</Event>" for part in out.split("</Event>")[:-1]]


GUIDS = (("Id", made.GUID, bytes(range(16))),
         ("Ids", made.ARRAY | made.GUID, bytes(range(16)) + bytes(range(16, 32))))


def test_a_guid_is_read_in_its_own_byte_order():
    """A GUID's first three parts are little-endian: dissect.eventlog read its 16 bytes in order, so every GUID of an
    event's data (5,322 values in 100 logs of a Windows 11 machine) was another GUID than the one Windows shows."""
    records, problems = _read(_event_data(*GUIDS).bytes())
    assert problems == [] and records[0].data == {
        "Id": "{03020100-0504-0706-0809-0A0B0C0D0E0F}",
        "Ids": ["{03020100-0504-0706-0809-0A0B0C0D0E0F}", "{13121110-1514-1716-1819-1A1B1C1D1E1F}"]}


@pytest.mark.skipif(sys.platform != "win32", reason="wevtutil is Windows' own reader")
def test_windows_reads_the_same_guids(tmp_path):
    log = _event_data(*GUIDS).bytes()
    shown = _windows_events(tmp_path, log)[0].upper()
    data = _read(log)[0][0].data
    assert all(f">{guid}<" in shown for guid in [data["Id"], *data["Ids"]])


def test_an_ansi_string_is_text_and_binary_data_is_hex():
    """dissect.eventlog gives an ANSI string and binary data both as bytes, and cdexp showed both as hex, except a
    string that looked like hex: a program's name in an event was a row of digits."""
    records, problems = _read(_event_data(
        ("Text", made.ANSI, b"services.exe\0"), ("Hex", made.ANSI, b"cafe"), ("Empty", made.ANSI, b""),
        ("Utf8", made.ANSI, "caf\u00e9".encode()), ("Cp1252", made.ANSI, b"caf\xe9 \x80 \x81"),
        ("Several", made.ARRAY | made.ANSI, b"a\0bc\0"),
        ("Raw", made.BINARY, b"cafe"), ("None", made.BINARY, b""), ("Bytes", made.BINARY, b"\x00\xAB")).bytes())
    assert len(problems) == 1 and problems[0].startswith(f"1 {evtx.CODE_PAGE_NOTE}")
    assert not evtx.read_in_part(problems)              # nothing is missing
    assert records[0].data == {
        "Text": "services.exe", "Hex": "cafe", "Empty": "", "Utf8": "caf\u00e9", "Cp1252": "caf\u00e9 \u20ac \x81",
        "Several": ["a", "bc"], "Raw": "63616665", "None": "", "Bytes": "00ab"}


def test_an_ansi_string_is_in_the_code_page_of_the_disks_windows():
    run = account.Account(stops=True)
    run.page = ansi.Page([types.SimpleNamespace(code_pages=lambda: {"ansi": 1251, "source": "/SYSTEM", "basis": "system"})])
    with account.use(run):
        records, problems = _read(_event_data(("Name", made.ANSI, "Счёт".encode("cp1251")), ("Utf8", made.ANSI, "Счёт".encode())).bytes())
    assert records[0].data == {"Name": "Счёт", "Utf8": "Счёт"} and run.page.texts == 0            # counted for the log, not twice
    assert run.page.marked({"data": records[0].data})["text_encoding"] == "cp1251"
    assert len(problems) == 1 and f"1 {evtx.CODE_PAGE_NOTE} cp1251, the ANSI code page of the Windows of /SYSTEM" in problems[0]
    assert not evtx.read_in_part(problems)


@pytest.mark.skipif(not hasattr(time, "tzset"), reason="the process's time zone cannot be set on Windows")
def test_a_systemtime_does_not_depend_on_the_examiners_time_zone(monkeypatch):
    log = _event_data(("At", made.SYSTEMTIME, struct.pack("<8H", 2024, 7, 1, 1, 13, 14, 15, 16))).bytes()
    for zone in ("UTC0", "PST8PDT", "IST-5:30"):
        monkeypatch.setenv("TZ", zone)
        time.tzset()
        try:
            assert _read(log)[0][0].data == {"At": "2024-07-01T13:14:15.0160000Z"}
        finally:
            monkeypatch.undo()
            time.tzset()


def test_a_systemtime_is_its_own_fields():
    """It was taken for the examiner's local time and moved to UTC: 8 hours late on a machine in Pacific time (44 of
    44 in one log). A date that is none lost the chunk's later records."""
    def st(*fields):
        return struct.pack("<8H", *fields)

    log = _event_data(("At", made.SYSTEMTIME, st(2024, 7, 1, 1, 13, 14, 15, 16)),
                      ("Two", made.ARRAY | made.SYSTEMTIME, st(1999, 12, 5, 31, 23, 59, 59, 999) + st(*[1] * 8)),
                      ("Zero", made.SYSTEMTIME, bytes(16)), ("Month13", made.SYSTEMTIME, st(2023, 13, 0, 30, 25, 61, 61, 1000)))
    records, problems = _read(_event_data(("After", *made.u32(5)), log=log).bytes())
    assert problems == [] and [r.data for r in records] == [
        {"At": "2024-07-01T13:14:15.0160000Z",
         "Two": ["1999-12-31T23:59:59.9990000Z", "0001-01-01T01:01:01.0010000Z"],
         "Zero": "0000-00-00T00:00:00.0000000Z", "Month13": "2023-13-30T25:61:61.10000000Z"}, {"After": 5}]


def test_sids_booleans_and_floats_as_windows_reads_them():
    """A SID's authority was its last byte alone, an array of BOOLs had four values for each, and a float that is no
    number made `data` no JSON."""
    def sid(authority, *parts):
        return bytes([1, len(parts)]) + authority.to_bytes(6, "big") + struct.pack(f"<{len(parts)}I", *parts)

    record = _read(_event_data(
        ("Sid", made.SID, sid(5, 21, 1, 2, 3, 500)), ("Authority", made.SID, sid(300, 7)),
        ("Large", made.SID, sid(0x010203040506, 1)),
        ("Sids", made.ARRAY | made.SID, sid(5, 18) + sid(300, 1, 2)),
        ("Yes", made.BOOL, struct.pack("<I", 1)), ("High", made.BOOL, struct.pack("<I", 256)),
        ("Bools", made.ARRAY | made.BOOL, struct.pack("<3I", 1, 0, 1)),
        ("Nan", made.DOUBLE, struct.pack("<d", float("nan"))), ("Inf", made.FLOAT, struct.pack("<f", float("-inf"))),
        ("Half", made.FLOAT, struct.pack("<f", 0.5))).bytes())[0][0]
    assert record.data == {
        "Sid": "S-1-5-21-1-2-3-500", "Authority": "S-1-300-7", "Large": "S-1-0x10203040506-1",
        "Sids": ["S-1-5-18", "S-1-300-1-2"], "Yes": 1, "High": 256, "Bools": [1, 0, 1], "Nan": "nan", "Inf": "-inf",
        "Half": 0.5}
    json.dumps(record.data, allow_nan=False)


def _numbered(count, log=None):
    """A log (or `count` more records in `log`) of records that each hold their own number, and where each starts."""
    log, starts = log or made.Log(), []
    for _ in range(count):
        if not log.chunks:
            log.new_chunk()
        starts.append(len(log.chunks[-1]))
        _event_data(("N", *made.u32(log.next)), log=log)
    return log, starts


def test_a_record_that_cannot_be_decoded_loses_no_other():
    """dissect.eventlog stops a chunk at the first record it cannot decode: the later ones were lost, and the note
    did not say how many."""
    log, starts = _numbered(9)
    for n in (3, 5):
        log.chunks[0][starts[n - 1] + 24 + 4] = 0x1F          # no such token, where the template's would be
    records, problems = _read(log.bytes())
    assert [(r.record, r.number, r.data) for r in records] == [(n, n, {"N": n}) for n in (1, 2, 4, 6, 7, 8, 9)]
    assert len(problems) == 1 and evtx.UNDECODED_MARK in problems[0] and \
        "2 not decoded in this one 64 KiB chunk (record header number 3, 5)" in problems[0]


@pytest.mark.parametrize("field", [0, 4, -4], ids=["signature", "size", "closing size"])
def test_a_damaged_record_header_loses_no_other(field):
    log, starts = _numbered(9)
    at = starts[4] if field >= 0 else starts[5]
    log.chunks[0][at + field] ^= 0xFF
    records, problems = _read(log.bytes())
    assert [r.record for r in records] == [1, 2, 3, 4, 6, 7, 8, 9]
    assert problems == [f"chunk 0 (offset 4096): no whole record in bytes {starts[4]} to {starts[5]} of it, inside its "
                        f"records: what was there is lost",
                        "chunk 0 (offset 4096): its header counts records 1 to 9, and 1 of them are not read: 5"]


def test_a_record_whose_header_is_damaged_does_not_take_the_ones_after_it():
    """Nor are those read that use its template or names, as with a record that cannot be decoded."""
    good = WINDOWS_LOG.read_bytes()
    truth, _ = _read(good)
    given = []
    for n, (at, _size) in enumerate(_record_places(good), 1):
        data = bytearray(good)
        data[at + 5] ^= 0xFF                # its size
        records, problems = _read(bytes(data))
        assert {(r.record, repr(r.data)) for r in records} <= {(t.record, repr(t.data)) for t in truth}
        assert any(f"{20 - len(records)} of them are not read: " in p for p in problems)
        given.append(len(records))
    assert given == [0, 19, 19, 15] + [19] * 16


@pytest.mark.parametrize("lost", [8, 512], ids=["signature", "header"])
def test_a_chunk_that_lost_its_header_keeps_its_records(lost):
    """One bad sector at a chunk's start lost its some hundred records, each whole with a header of its own."""
    log, _ = _numbered(9)
    log.new_chunk()
    _numbered(4, log)
    whole = bytearray(log.bytes())
    truth, none = _read(bytes(whole))
    assert none == [] and len(truth) == 13
    whole[4096:4096 + lost] = b"\xAA" * lost
    records, problems = _read(bytes(whole))
    assert [(r.record, r.number, r.data, r.recovered) for r in records] == [
        (r.record, r.number, r.data, r.recovered) for r in truth]
    said = "chunk 0 (offset 4096): " + (
        "its header has lost its signature (ElfChnk) and is sound otherwise; its records are read" if lost == 8 else
        "no chunk header (ElfChnk): 9 whole record(s) found in it by their own headers")
    assert problems[0].startswith(said) and evtx.read_in_part(problems)
    if lost == 8:
        assert len(problems) == 1


def test_a_log_windows_wrote_is_read_without_its_chunks_header():
    """And where the damage takes the first records too, those left are read if they need nothing the lost ones held."""
    good = WINDOWS_LOG.read_bytes()
    truth = [(r.record, r.number, r.time_created, repr(r.data)) for r in _read(good)[0]]
    given = []
    for lost in (8, 512, 4096):
        records, problems = _read(good[:4096] + b"\xAA" * lost + good[4096 + lost:])
        read = [(r.record, r.number, r.time_created, repr(r.data)) for r in records]
        assert set(read) <= set(truth) and problems
        given.append(len(read))
    assert len(truth) == 20 and given[:2] == [20, 20]
    assert given[2] < 20 and any(evtx.UNDECODED_MARK in p for p in problems)      # and those not read are said


def test_a_chunk_that_lost_its_header_gives_what_an_earlier_use_left_as_that():
    """Without the header, where the chunk's records end is told by their numbers: what follows was left there before."""
    log, starts = _numbered(9)
    log.new_chunk()
    later = _numbered(4, log)[1]
    end = len(log.chunks[1])
    whole = bytearray(log.bytes())
    at = 4096 + evtx.CHUNK_SIZE
    # the first chunk's bytes from where the second's records end, as Windows leaves them: records 5 to 9 again
    assert end in starts and later[0] == starts[0]
    whole[at + end:at + evtx.CHUNK_SIZE] = whole[4096 + end:4096 + evtx.CHUNK_SIZE]
    truth, said = _read(bytes(whole))
    assert len(truth) == 13 and "5 are copies of records the log has" in said[0]
    for damaged in (at, 4096):              # the chunk with the copies, then the one they are copies of
        bad = bytearray(whole)
        bad[damaged:damaged + 512] = bytes(512)
        records, problems = _read(bytes(bad))
        assert [(r.record, r.data) for r in records] == [(r.record, r.data) for r in truth]
        assert any("5 are copies of records the log has" in p for p in problems)


def test_what_a_cut_or_overwritten_chunk_lost_is_counted():
    log, starts = _numbered(9)
    whole = log.bytes()
    records, problems = _read(whole[:4096 + starts[6] + 50])
    assert [r.record for r in records] == [1, 2, 3, 4, 5, 6]
    assert "its header counts records 1 to 9, and 3 of them are not read: 7, 8, 9" in problems[-1]
    log.chunks[0][starts[2]:starts[7]] = bytes(starts[7] - starts[2])
    records, problems = _read(log.bytes())
    assert [r.record for r in records] == [1, 2, 8, 9]
    assert "and 5 of them are not read: 3, 4, 5, 6, 7" in problems[-1]


def test_a_chunk_of_any_bytes_does_not_raise():
    import random

    rng = random.Random(1223)
    whole = _numbered(12, _event_data(*GUIDS, ("S", made.ARRAY | made.ANSI, b"a\0b\0")))[0].bytes()
    used = 4096 + 512 + sum(len(c) - 512 for c in _numbered(12)[0].chunks)
    for _ in range(300):
        bad = bytearray(whole)
        for _ in range(rng.choice((1, 3, 40))):
            bad[rng.randrange(4096 + 512, used)] = rng.randrange(256)
        records, problems = _read(bytes(bad))
        assert len(records) == 13 or problems
        json.dumps([r.data for r in records])


def test_an_events_own_value_named_as_a_system_field_is_kept():
    """An event's own Version, Task, EventID or Level was renamed Version_1 and so on, and one whose name began with
    Security_, Provider_, Execution_, Correlation_ or TimeCreated_ was left out of `data`, with no note."""
    names = ["Version", "Task", "EventID", "Level", "Computer", "Security_ID", "Provider_Name", "Execution_Time",
             "Correlation_Id", "TimeCreated_SystemTime"]
    records, problems = _read(_event_data(*((name, *made.u32(100 + n)) for n, name in enumerate(names))).bytes())
    assert problems == [] and records[0].data == {name: 100 + n for n, name in enumerate(names)}
    assert (records[0].event_id, records[0].level, records[0].provider, records[0].computer, records[0].record) == (
        7, 4, "cdexp-made", "MADE-PC", 1)


def test_values_of_one_name_are_all_kept():
    records, problems = _read(_event_data(
        *((name, *made.u32(n)) for n, name in enumerate(["a", "a_1", "a", "a_1", "a"]))).bytes())
    assert problems == [] and records[0].data == {"a": 0, "a_1": 1, "a_2": 2, "a_1_1": 3, "a_3": 4}


def test_names_in_user_data_are_paths():
    log = made.Log()
    value = [made.sub(made.FIRST + n, made.UINT32) for n in range(4)]
    log.add([("UserData", [], [("Ev", [("kind", value[0])], [
        ("P", [], [value[1]]), ("P", [], [value[2]]), ("Q", [("n", "1")], [("R", [], [value[3]])]), ("Lit", [], ["x"])])]),
             ("System", [], [("Level", [], ["2"])])], [made.u32(n) for n in range(4)])
    records, problems = _read(log.bytes())
    assert problems == [] and records[0].level == 4 and records[0].data == {
        "Ev_P": 1, "Ev_P_1": 2, "Ev_Q_R": 3, "Q_n": "1", "Ev_Lit": "x", "Ev_kind": 0, "Level": "2"}


def _shared(*given):
    """Records of one template, whose EventData is <Data Name="a">value 4</Data><Data Name="b">value 5</Data>."""
    log = made.Log()
    for values in given:
        log.add([("EventData", [], [made.data("a", made.sub(4, made.UINT32)), made.data("b", made.sub(5, made.UINT32))])],
                values, template="t")
    return log


def test_each_record_of_a_template_has_its_own_values():
    """dissect.eventlog keeps one place for a template's values, whichever record they are of: a value a record does
    not have was the one of the record before it."""
    null = (made.UINT32, None)
    records, problems = _read(_shared([made.u32(1), made.u32(2)], [null, made.u32(4)], [made.u32(5)]).bytes())
    assert [r.data for r in records] == [{"a": 1, "b": 2}, {"b": 4}]     # Windows, too, does not give the third
    assert len(problems) == 1 and "(record header number 3)" in problems[0]


def test_a_value_a_template_uses_twice_is_given_twice():
    log = made.Log()
    log.add([("EventData", [], [made.data(name, made.sub(4, made.UINT32)) for name in "ab"])], [made.u32(9)])
    assert _read(log.bytes())[0][0].data == {"a": 9, "b": 9}


def test_a_template_is_read_where_the_record_says():
    """The record a template was first written in may be one that cannot be read: where the chunk passes its checksum,
    so that it is as it was written, the later ones that use the template are read all the same."""
    log = _shared(*[[made.u32(n), made.u32(n)] for n in (1, 2, 3)])
    log.chunks[0][512 + 4] ^= 0xFF                      # the first record's size
    records, problems = _read(log.bytes())
    assert [r.data for r in records] == [{"a": 2, "b": 2}, {"a": 3, "b": 3}] and "are not read: 1" in problems[-1]
    log = _shared(*[[made.u32(n), made.u32(n)] for n in (1, 2)])
    log.chunks[0][512 + 24 + 14 + 4] ^= 0xFF           # the template's GUID: it is not the one the records name
    records, problems = _read(log.bytes())
    assert records == [] and "2 not decoded" in problems[0]


def test_every_element_of_a_value_that_is_xml_is_read():
    """An event's second part, RenderingInfo (its message as text), was left out."""
    log = made.Log()
    log.add([made.sub(4, made.BINXML)], [(made.BINXML, [
        ("EventData", [], [made.data("a", "x")]),
        ("RenderingInfo", [("Culture", "en-US")], [("Message", [], ["It began"]), ("Level", [], ["Info"])])])])
    records, problems = _read(log.bytes())
    assert problems == [] and records[0].level == 4 and records[0].data == {
        "a": "x", "RenderingInfo_Message": "It began", "RenderingInfo_Level": "Info", "RenderingInfo_Culture": "en-US"}


def test_a_value_that_cannot_be_read_moves_no_other():
    """A value of a type dissect.eventlog does not know was not passed over, so each value after it was read from the
    wrong place; an array of nulls never ended; half a surrogate pair, too few bytes, or a time past the year 9999
    ("never" is often written as the largest) lost the chunk's later records."""
    log = _event_data(("Handle", 0x20, bytes(8)), ("Nulls", made.ARRAY, b"\1\2"), ("Short", made.UINT32, b"\1\2"),
                      ("Odd", made.STRING, b"a\0b"), ("Xml", made.EVTXML, "<x/>".encode("utf-16-le")),
                      ("Half", *made.text("x\ud800y")), ("Never", made.FILETIME, struct.pack("<Q", 2 ** 63 - 1)),
                      ("NoNumber", made.UINT32, b""), ("After", *made.u32(5)))
    records, problems = _read(_numbered(1, log)[0].bytes())
    assert records[0].data == {
        "Handle": "<not read: type 0x20, bytes 0000000000000000>", "Nulls": "<not read: type 0x80, bytes 0102>",
        "Short": "<not read: type 0x08, bytes 0102>", "Odd": "<not read: type 0x01, bytes 610062>", "Xml": "<x/>",
        "Half": "x\\uD800y", "Never": f"past the year 9999: FILETIME {2 ** 63 - 1}", "After": 5}
    assert records[1].data == {"N": 2}
    assert len(problems) == 1 and "4 value(s) could not be read as their type" in problems[0]
    json.dumps(records[0].data, ensure_ascii=False).encode()


def test_templates_in_templates_do_not_multiply_without_end():
    """Each level uses the one below twice: 60 levels in one record of a few KiB would be 2^60 values."""
    value = made.u32(1)
    for level in range(60):
        use = made.sub(0, value[0])
        value = made.BINXML, (("Data", [("Name", "a")], [("X", [], [use]), ("Y", [], [use])]), [value], f"level{level}")
    log = made.Log()
    log.add([("EventData", [], [made.sub(4, made.BINXML)])], [value])
    records, problems = _read(_numbered(2, log)[0].bytes())
    assert [r.data for r in records] == [{"N": 2}, {"N": 3}] and "1 not decoded in this one 64 KiB chunk (record header number 1)" in problems[0]


@pytest.mark.parametrize("kind, raw, given", [
    (made.STRING, "2024-01-02".encode("utf-16-le"), "2024-01-02"), (made.UINT64, struct.pack("<Q", 5), 5),
    (made.FILETIME, struct.pack("<Q", 2 ** 63 - 1), f"past the year 9999: FILETIME {2 ** 63 - 1}")])
def test_a_record_whose_time_is_no_filetime_is_given_with_it(monkeypatch, kind, raw, given):
    """One with another type of time was not listed, and one past the year 9999 had no time and no word of why."""
    system = made._system()
    system[2][7] = ("TimeCreated", [("SystemTime", made.sub(4, kind))], [])
    log = made.Log()
    with monkeypatch.context() as patched:
        patched.setattr(made, "_system", lambda: system)
        log.add([("EventData", [], [made.data("a", "x")])], [(kind, raw)])
    records, problems = _read(log.bytes())
    assert problems == [] and records[0].time_created is None and records[0].record == 1
    assert records[0].data == {"a": "x", "TimeCreated_SystemTime": given}


@pytest.mark.parametrize("text, ns", [
    ("2019-11-08T23:20:54.670500400Z", 1573255254670500400), ("2019-11-08T23:20:54Z", 1573255254 * 10**9), ("2019-11-08T23:20:54+00:00", 1573255254 * 10**9), ("2019-11-08T23:20:54.5Z", 15732552545 * 10**8),
    ("2019-13-08T23:20:54Z", None), ("2019-11-08T23:20:54", None), ("2019-11-08T23:20:54.1234567890Z", None)])
def test_the_time_of_a_forwarded_event_is_text(monkeypatch, text, ns):
    """A collector keeps an event as it was sent, its time as text: none had a time, and --after and a sort missed each."""
    system = made._system()
    system[2][7] = ("TimeCreated", [("SystemTime", made.sub(4, made.STRING))], [])
    log = made.Log()
    with monkeypatch.context() as patched:
        patched.setattr(made, "_system", lambda: system)
        log.add([("EventData", [], [made.data("a", "x")])], [(made.STRING, text.encode("utf-16-le"))])
    (record,), problems = _read(log.bytes())
    assert problems == []
    if ns is None:
        assert record.time_created is None and record.data == {"a": "x", "TimeCreated_SystemTime": text}
    else:
        assert record.time_created.ns == ns and record.data == {"a": "x"}
        assert record.time_created.microsecond == ns // 1000 % 10**6 and record.time_created.utcoffset().total_seconds() == 0


def test_complex_data_is_given_by_its_own_name():
    """As in Kernel-Processor-Power 26: two values named IdleState and PerfState were ComplexData and ComplexData_1, their names apart."""
    def group(name, *content):
        return ("ComplexData", [("Name", name)] if name else [], list(content))

    log = made.Log()
    log.add([("EventData", [], [
        made.data("Number", "0"), group("IdleState", "01"), group("PerfState", "02"),
        group("Disk", made.data("Size", "5"), ("Data", [], ["6"]), ("Part", [], [made.data("Size", "7")]), group("Inner", "8", made.data("Size", "9"))),
        group(None, "10"), made.data("Size", "11")])], [])
    (record,), problems = _read(log.bytes())
    assert problems == []
    assert record.data == {"Number": "0", "IdleState": "01", "PerfState": "02", "Disk_Size": "5", "Disk_Data": "6", "Disk_Size_1": "7",
                           "Disk_Inner": "8", "Disk_Inner_Size": "9", "ComplexData": "10", "Size": "11"}


def test_names_in_names_are_counted_before_they_are_put_together():
    """The commit security review of 09d54204: one long name given to ComplexData in ComplexData makes each longer than the last."""
    from cdexp import binxml

    log = made.Log()
    inner = made.data("x", "1")
    for _ in range(40):
        inner = ("ComplexData", [("Name", made.sub(4, made.STRING))], [inner])
    log.add([("EventData", [], [inner])], [made.text("n" * 1000)])
    spent = []

    class Counted(binxml.Reader):
        def spend(self, nodes, text):
            spent.append(text)
            super().spend(nodes, text)

    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(binxml, "Reader", Counted)
        patched.setattr(binxml, "MAX_TEXT", 100_000)
        records, problems = _read(log.bytes())
    assert records == [] and any("could not be decoded" in p or "not decoded" in p for p in problems)
    assert 100_000 < sum(spent) < 130_000 and max(spent) < 26_000       # stopped at once, not at the end


@pytest.mark.parametrize("element", ["Data", "ComplexData"])
@pytest.mark.parametrize("kind, value", [(made.STRING, "n" * 2000), (0x80 | made.UINT32, bytes(4 * 2000))])
def test_a_name_of_many_values_is_counted_part_by_part(element, kind, value):
    """The commit security review of 258dd2a3: a Name of thousands of uses of one long value was put together, and then counted."""
    log, made_of = made.Log(), []
    log.add([("EventData", [], [(element, [("Name", [made.sub(4, kind)] * 1000)], ["1"])])],
            [(kind, value.encode("utf-16-le") if isinstance(value, str) else value)])
    given = evtx._value
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(evtx, "_value", lambda v: (made_of.append(v) if isinstance(v, (str, list)) else None) or given(v))
        patched.setattr(binxml, "MAX_TEXT", 200_000)
        records, problems = _read(log.bytes())
    assert records == [] and evtx.UNDECODED_MARK in problems[0] and "ValueError" in problems[0]
    assert 1 < len(made_of) < (120 if isinstance(value, str) else 10)       # of 1,000: a number's text is counted as up to 32 characters


def test_the_parts_of_a_name_that_are_null_are_counted(monkeypatch):
    """The commit security review of 2e3a2186: nulls in a name cost nothing, and work all the same."""
    log = made.Log()
    log.add([("EventData", [], [("Data", [("Name", [made.sub(4, made.STRING)] * 1000)], ["1"]) for _ in range(12)])], [(made.STRING, None)])
    whole, problems = _read(log.bytes())
    assert len(whole) == 1 and problems == []
    names = _calls(monkeypatch, evtx, "_own_name")
    monkeypatch.setattr(binxml, "MAX_NODES", 5000)
    records, problems = _read(log.bytes())
    assert records == [] and evtx.UNDECODED_MARK in problems[0] and names[0] <= 6


@pytest.mark.parametrize("kind, value", [(made.UINT64, b"\xff" * 8), (made.FILETIME, struct.pack("<Q", made.WRITTEN))])
def test_a_number_or_time_in_a_name_is_counted_by_its_text(monkeypatch, kind, value):
    """The same review: each counted as one character, whatever its text."""
    log = made.Log()
    log.add([("EventData", [], [("Data", [("Name", [made.sub(4, kind)] * 1000)], ["1"])])], [(kind, value)])
    values = _calls(monkeypatch, evtx, "_value")
    monkeypatch.setattr(binxml, "MAX_TEXT", 9_000)         # (looked at after every 10,000)
    records, problems = _read(log.bytes())
    assert records == [] and evtx.UNDECODED_MARK in problems[0] and 500 < values[0] < 1000     # two for each part


@pytest.mark.parametrize("code, said", [
    ("0xc000005e", "no logon server could be reached"), ("0xc0000133", "the clock here and the domain controller's are too far apart"),
    ("0xc000018a", "the computer has no trust secret for the domain"), ("0xc000018c", "the trust between the domains failed"),
    ("0xc000018d", "the trust between the computer and its domain failed"), ("0xc0000192", "the Netlogon service was not started"),
    ("0xc0000413", "an authentication firewall does not let the account sign in to this computer"), ("0xc0001234", "status")])
def test_why_a_logon_failed_in_words(code, said):
    record = _rec("Microsoft-Windows-Security-Auditing", 4625, {"TargetUserName": "ann", "Status": code, "SubStatus": "0x0", "LogonType": 0})
    assert evtx.decode(record) == (f"ann failed to log on; {said} ({code}); logon type 0, system (the System account alone, as when Windows starts)")


def test_a_record_whose_header_has_another_time_says_so(tmp_path, monkeypatch):
    """Windows writes one time in both: one changed alone, as by a tool that rewrites an event, was given with no word."""
    log, starts = _numbered(9)
    path, data = "/Logs/a.evtx", bytearray(log.bytes())

    def run(data, **kw):
        result = ops.run_evtx(_session(tmp_path, monkeypatch, {path: bytes(data)}), _opts(path=[path], **kw), lambda m: None)
        rows = list(result.rows)
        return [(r["record"], r["header_time"]) for r in rows if r["header_time"]], result.summary.get("header_times_other"), [
            n.split(": ", 2)[2] for n in result.notes if "have another time in their header than in the event" in n]

    assert run(data) == ([], None, [])
    for n in (2, 3, 4, 5, 6, 7):
        place = 4096 + starts[n - 1] + 16
        struct.pack_into("<Q", data, place, struct.unpack_from("<Q", data, place)[0] + (10_000_000 if n > 2 else 1))
    rows, count, notes = run(data)
    assert [n for n, _ in rows] == [2, 3, 4, 5, 6, 7] and count == 6
    assert notes == [f"{path}: 2; {path}: 3; {path}: 4; {path}: 5; {path}: 6; and 1 more"]
    first = ops.run_evtx(_session(tmp_path, monkeypatch, {path: bytes(data)}), _opts(path=[path]), lambda m: None)
    second = list(first.rows)[1]
    assert second["header_time"][:-2] == second["time_created"][:-2] and second["header_time"] != second["time_created"]   # 100 ns
    assert run(data, before="1700-01-01T00:00:00Z")[:2] == ([], 6)          # told of all that were read


def test_older_records_are_found_where_none_begins_at_the_free_space():
    """The newest record seldom ends where an older one begins: then none of a chunk's older ones was given or counted."""
    old = bytes(_numbered(9)[0].chunks[0])
    whole = bytearray(_numbered(1)[0].bytes(under={0: old}))
    chunk = memoryview(whole)[4096:4096 + evtx.CHUNK_SIZE]
    end = evtx._end(bytes(chunk))
    places = [at for at, _, _ in evtx._records(bytes(chunk), end, []) if at >= end]
    assert places                                       # older ones are there
    chunk[end:end + 4] = b"\x01\x02\x03\x04"             # and now none begins where the free space does
    gaps: list = []
    after = [at for at, _, _ in evtx._records(bytes(chunk), end, gaps) if at >= end]
    assert after == [at for at in places if at > end] and after and gaps == []


def _calls(monkeypatch, owner, name):
    """How often `name` is called, as a list of one number."""
    count, real = [0], getattr(owner, name)

    def counted(*args, **kwargs):
        count[0] += 1
        return real(*args, **kwargs)
    monkeypatch.setattr(owner, name, counted)
    return count


def test_records_that_are_each_too_much_do_not_add_up(monkeypatch):
    """A record that failed for its size was not counted against its chunk: each of a chunk's hundreds of records
    could go through 50,000 values first."""
    value = made.u32(1)
    for level in range(20):
        use = made.sub(0, value[0])
        value = made.BINXML, (("Data", [("Name", "a")], [("X", [], [use]), ("Y", [], [use])]), [value], f"level{level}")
    log = made.Log()
    while not log.chunks or len(log.chunks[0]) < 62_000:
        log.add([("EventData", [], [made.sub(4, made.BINXML)])], [value], template="t")
    visited = _calls(monkeypatch, evtx, "_collect")
    records, problems = _read(log.bytes())
    assert records == [] and f"{log.next - 1} not decoded" in problems[0] and log.next > 60
    assert visited[0] < binxml.MAX_CHUNK_NODES + 100 * log.next


def test_a_long_name_used_over_and_over_has_a_limit():
    """An element's name goes in the name of each value below it: 60 KB of names within names came to 120 MB."""
    long = "N" * 20_000
    element = (long, [], [(long, [], ["v"]) for _ in range(300)])
    for _ in range(20):
        element = (long, [], [element])
    log = made.Log()
    log.add([("EventData", [], [element])], [])
    records, problems = _read(_numbered(1, log)[0].bytes())
    assert [r.data for r in records] == [{"N": 2}] and "1 not decoded in this one 64 KiB chunk (record header number 1)" in problems[0]


@pytest.mark.parametrize("kind, raw", [(made.STRING, b"a\0" * 20_000), (made.ARRAY | made.INT8, b"a" * 40_000)],
                         ids=["text", "array"])
def test_a_long_value_used_over_and_over_has_a_limit(kind, raw):
    log = made.Log()
    log.add([("EventData", [], [made.data("a", made.sub(4, kind)) for _ in range(300)])], [(kind, raw)])
    records, problems = _read(_numbered(1, log)[0].bytes())
    assert [r.data for r in records] == [{"N": 2}] and "1 not decoded in this one 64 KiB chunk (record header number 1)" in problems[0]


def test_a_template_that_cannot_be_read_is_tried_once(monkeypatch):
    """Each record that used it read it again up to its fault: a minute and more for one 64 KiB chunk."""
    log = made.Log()
    while not log.chunks or len(log.chunks[0]) < 60_000:
        log.add([("EventData", [], [("b", [], ["c"]) for _ in range(1000)])], [], template="t")
    log.chunks[0][log.chunks[0].rindex(b"\x05\x01\x01\x00c\0")] = 0x1F
    read = _calls(monkeypatch, binxml.Reader, "read_token")
    records, problems = _read(log.bytes())
    assert records == [] and f"{log.next - 1} not decoded" in problems[0] and log.next > 100
    assert read[0] < 5000


def test_overlapping_names_and_tokens_have_a_limit(monkeypatch):
    log = made.Log()
    log.add([("EventData", [], [made.data("a", "x")])], [])
    log = _numbered(3, log)[0].bytes()
    assert len(_read(log)[0]) == 4
    for limit, value in (("MAX_NAMES", 150), ("MAX_TOKENS", 150), ("MAX_NODES", 20), ("MAX_CHUNK_NODES", 60),
                         ("MAX_TEXT", 100), ("MAX_CHUNK_TEXT", 600)):
        with monkeypatch.context() as patched:
            patched.setattr(binxml, limit, value)
            records, problems = _read(log)
            assert len(records) < 4 and evtx.UNDECODED_MARK in problems[0]


def test_a_text_with_an_entity_in_it_is_one_value():
    log = made.Log()
    log.add([("EventData", [], [made.data("a", "x ", ("entity", "amp"), " y", ("char", 0x263A))])], [])
    records, problems = _read(log.bytes())
    assert problems == [] and records[0].data == {"a": "x & y\u263a"}


def _content(*content, attribute=None):
    """The data of an event with <X k=attribute><Data Name="a">content</Data><After>1</After></X>, and the notes."""
    log = made.Log()
    log.add([("UserData", [], [("X", [("k", attribute)] if attribute is not None else [],
                                [made.data("a", *content), ("After", [], ["1"])])])], [made.u32(5)])
    records, problems = _read(log.bytes())
    return [r.data for r in records], problems


def test_text_with_values_cdata_and_instructions_in_it_is_read():
    """Windows reads each of these; a text that a value follows, CDATA, a processing instruction or an attribute of
    more than one part lost the record."""
    five = made.sub(4, made.UINT32)
    for content, given in (([("more", "x "), five, " y"], {"a": "x ", "a_1": 5, "a_2": " y"}),
                           (["p", ("cdata", "<x>&"), "q"], {"a": "p<x>&q"}),
                           ([("pi", "tgt", "body"), "2"], {"X_Data_?tgt": "body", "a": "2"})):
        assert _content(*content) == ([{**given, "X_After": "1"}], [])
    for attribute, given in ((["x ", ("entity", "amp"), "y"], {"X_k": "x &y"}), ([], {"X_k": ""}),
                             ([("more", "x "), five], {"X_k": "x ", "X_k_1": 5})):
        assert _content("2", attribute=attribute) == ([{"a": "2", "X_After": "1", **given}], [])


@pytest.mark.parametrize("token", [0, 2, 3, 15], ids=["end", "close", "close empty", "fragment"])
def test_a_token_out_of_its_place_is_not_a_value(token):
    """The number of a closing token inside an element was given as one of the event's values ("a": 2)."""
    log = made.Log()
    log.add([("EventData", [], [made.data("a", "\u0101")])], [])
    at = log.chunks[0].index(b"\x05\x01\x01\x00\x01\x01\x04")
    log.chunks[0][at:at + 6] = bytes([token]) * 6
    records, problems = _read(log.bytes())
    assert records == [] and evtx.UNDECODED_MARK in problems[0]


def test_xml_in_an_attribute_is_not_a_value():
    """It was written as Python shows it, for some with an address in memory, which differs from run to run."""
    log = made.Log()
    log.add([("EventData", [("k", made.sub(4, made.BINXML))], [])], [(made.BINXML, [("X", [], ["q"])])])
    records, problems = _read(log.bytes())
    assert records == [] and evtx.UNDECODED_MARK in problems[0]
    records, problems = _content("2", attribute=[("X", [], ["q"])])         # an element written there itself
    assert records == [] and evtx.UNDECODED_MARK in problems[0]


@pytest.mark.skipif(sys.platform != "win32", reason="wevtutil is Windows' own reader")
def test_windows_reads_the_same_values(tmp_path):
    """One record for each kind of value, as text the way Windows writes it."""
    import re

    log = made.Log()
    for kind, raw in ((made.INT8, b"\xff"), (made.UINT8, b"\xff"), (made.INT16, b"\xfb\xff"), (made.INT64, b"\xff" * 8),
                      (made.UINT64, b"\xff" * 8), (made.SIZET, bytes(range(8))), (made.HEX32, bytes(range(4))),
                      (made.HEX64, bytes(8)), (made.FILETIME, struct.pack("<Q", made.WRITTEN + 1)), (made.DOUBLE, struct.pack("<d", 0.1)),
                      (made.SYSTEMTIME, struct.pack("<8H", 2024, 2, 4, 29, 13, 14, 15, 16)), made.text("  a b "),
                      (made.ANSI, b"ansi"), (made.SID, b"\1\1\0\0\0\0\1\x2c\7\0\0\0"),
                      (made.ARRAY | made.STRING, "a\0\0b\0".encode("utf-16-le"))):
        _event_data(("V", kind, raw), ("W", kind, raw), log=log)
    shown = [re.findall("<Data Name='[VW]'>([^<]*)</Data>", event) for event in _windows_events(tmp_path, log.bytes())]
    ours = [[str(v) for name in "VW" for v in (r.data[name] if isinstance(r.data[name], list) else [r.data[name]])]
            for r in _read(log.bytes())[0]]
    assert ours == shown and len(ours) == 15


def test_what_an_earlier_use_of_a_chunk_left_is_not_the_logs_own():
    """Windows writes a chunk over the one before it, and an exported log had that one's last records after its own:
    they were given a second time, as live records (332 in 8 of 141 logs)."""
    log, _ = _numbered(9)
    log.new_chunk()
    _numbered(3, log)
    whole = log.bytes(under={1: bytes(log.chunks[0])})
    records, problems = _read(whole)
    assert [r.record for r in records] == list(range(1, 13)) and not any(r.recovered for r in records)
    assert len(problems) == 1 and problems[0].startswith(f"6 {evtx.LEFT_NOTE}: 6 are copies of records")
    assert not evtx.read_in_part(problems)              # nothing of the log itself is missing
    # The same left in a log that does not have them (it wrapped, say): given, and marked. Their names and templates
    # are in what was written over only where they say so
    log.chunks[0][:] = log.chunks[0][:512]
    records, problems = _read(log.bytes(under={1: bytes(_numbered(9)[0].chunks[0])}))
    left = [r for r in records if r.left]
    assert [r.record for r in records if not r.left] == [10, 11, 12]
    assert left and all(r.data == {"N": r.record} and "left from an earlier use of the chunk" in r.recovered for r in left)
    assert any(f"{len(left)} are given" in p and f"{6 - len(left)} could not" in p for p in problems)


def test_a_name_written_over_in_what_an_earlier_use_left_is_not_given():
    """A name has its own hash beside it: one that no longer fits is not the one the event had."""
    old, starts = made.Log(), []
    old.next = 50
    for n in range(4):
        starts.append(len(old.chunks[0]) if old.chunks else 512)
        old.add([("EventData", [], [(f"Only{n}", [], ["v"])])], [], template="t%d" % n)
    log = made.Log()
    log.next = 60
    log.add([("EventData", [], [("Only0", [], ["v"])])], [], template="t0")
    assert len(log.bytes()) and len(log.chunks[0]) == starts[1]         # so what is left starts where its record ends
    under = bytearray(old.chunks[0])
    records, _ = _read(log.bytes(under={0: bytes(under)}))
    assert [r.data for r in records] == [{"Only0": "v"}, {"Only1": "v"}, {"Only2": "v"}, {"Only3": "v"}]
    at = under.index("Only2".encode("utf-16-le"))
    under[at] ^= 1
    records, problems = _read(log.bytes(under={0: bytes(under)}))
    assert [r.data for r in records] == [{"Only0": "v"}, {"Only1": "v"}, {"Only3": "v"}]
    assert any("1 could not be decoded (what they need was written over)" in p for p in problems)


def test_a_record_the_chunk_header_does_not_count_yet_is_marked():
    log, starts = _numbered(9)
    late = bytes(log.chunks[0])
    del log.chunks[0][starts[7]:]
    log.next = 8
    records, _ = _read(log.bytes(under={0: late}))
    assert [r.record for r in records] == list(range(1, 10)) and [bool(r.recovered) for r in records] == [False] * 7 + [True] * 2
    assert all("the chunk's header may be behind" in r.recovered for r in records[7:])


def test_a_record_with_the_next_number_further_on_is_an_earlier_uses():
    """The engineering review of 2027-01-01: the number alone made an earlier use's record the log's own, also with what is left
    of another between them, and one that could not be decoded a loss of the log's."""
    def long(log, number):
        return log.add([("EventData", [], [("Data", [("Name", "N")], ["v" * 200])])], [], template=f"t{number}")

    log, _ = _numbered(1)
    end, old = len(log.chunks[0]), made.Log()
    long(old, 1)
    second = len(old.chunks[0])
    long(old, 2)
    assert second > end and old.next == 3
    under = bytearray(old.chunks[0])
    struct.pack_into("<Q", under, second + 16, made.WRITTEN - 864_000_000_000)          # a day before the log's own
    records, problems = _read(log.bytes(under={0: bytes(under)}))
    assert [(r.record, r.left) for r in records] == [(1, False), (2, True)]
    assert evtx.EARLIER_USE in records[1].recovered and "follows on" not in records[1].recovered
    under[second + 24 + 4] = 0x1F                       # and where it cannot be decoded, no record of the log is lost
    records, problems = _read(log.bytes(under={0: bytes(under)}))
    assert [r.record for r in records] == [1] and not evtx.read_in_part(problems)
    assert any("1 could not be decoded (what they need was written over)" in p for p in problems)


def test_a_record_goes_on_from_one_that_the_chunks_header_cuts_short():
    """A damaged header can say that the records end inside one: the next begins where that one ends, not where the header says."""
    log, starts = _numbered(9)
    data = bytearray(log.bytes())
    struct.pack_into("<I", data, 4096 + 48, starts[6] + 8)
    records, _ = _read(bytes(data))
    assert [r.record for r in records] == list(range(1, 10)) and not any(r.left for r in records)
    assert all("the chunk's header may be behind" in r.recovered for r in records[7:])


def test_a_live_record_the_chunk_header_does_not_count_is_lost_with_a_word():
    """One that could not be decoded was counted with what an earlier use left, "written over", as no loss."""
    log, starts = _numbered(9)
    log.chunks[0][starts[7] + 24 + 4] = 0x1F
    late = bytes(log.chunks[0])
    del log.chunks[0][starts[6]:]
    log.next = 7
    records, problems = _read(log.bytes(under={0: late}))
    assert [r.record for r in records] == [1, 2, 3, 4, 5, 6, 7, 9]
    assert evtx.read_in_part(problems) and "1 not decoded in this one 64 KiB chunk (record header number 8)" in problems[0]
    assert all("the chunk's header may be behind" in r.recovered for r in records[6:])
    # and it does not stand for one that the header counts
    log.chunks[0][starts[2]:starts[3]] = bytes(starts[3] - starts[2])
    records, problems = _read(log.bytes(under={0: late[:starts[2]] + bytes(starts[3] - starts[2]) + late[starts[3]:]}))
    assert [r.record for r in records] == [1, 2, 4, 5, 6, 7, 9]
    assert any("counts records 1 to 6, and 1 of them are not read: 3" in p for p in problems)


def test_a_chunk_whose_header_counts_no_record_yet():
    """Its records are the log's newest, not "left from an earlier use"."""
    log, _ = _numbered(4)
    log.new_chunk()
    log, starts = _numbered(3, log)
    late = bytearray(log.chunks[1])
    del log.chunks[1][512:]
    log.next = 5
    records, problems = _read(log.bytes(under={1: bytes(late)}))
    assert [r.record for r in records] == [1, 2, 3, 4, 5, 6, 7]
    assert all(evtx.NEWER in r.recovered and evtx.EARLIER_USE not in r.recovered for r in records[4:])
    late[starts[1] + 24 + 4] = 0x1F
    records, problems = _read(log.bytes(under={1: bytes(late)}))
    assert [r.record for r in records] == [1, 2, 3, 4, 5, 7]
    assert evtx.read_in_part(problems) and any("could not be decoded: record header number 6" in p for p in problems)


def test_a_record_begun_after_a_chunks_last_that_went_to_the_next_one_is_not_given():
    """As the next one, with its record header's number written too: it is the next chunk's first, not one more."""
    log, starts = _numbered(4)
    late = bytes(log.chunks[0])
    del log.chunks[0][starts[3]:]
    log.next = 4
    log.new_chunk()
    _event_data(("Other", *made.u32(7)), log=log)
    records, problems = _read(log.bytes(under={0: late}))
    assert [r.record for r in records] == [1, 2, 3, 4] and records[3].data == {"Other": 7}
    assert any("1 have the time and number of a record the log has" in p for p in problems)


def test_a_record_begun_over_an_old_ones_bytes_is_not_given():
    """A record that did not fit in its chunk had its time and number written over an old record's there before it
    went to the next chunk: cdexp gave the old one's message with the new one's time."""
    old = made.Log()
    old.next = 50
    _, starts = _numbered(9, old)
    log, _ = _numbered(3)
    log.new_chunk()
    _numbered(2, log)
    under = bytearray(old.chunks[0])
    records, _ = _read(log.bytes(under={0: bytes(under)}))
    given = [r.record for r in records if r.left]
    assert [r.record for r in records] == [1, 2, 3, 4, 5, *given] and given == list(range(59 - len(given), 59)) and given
    fourth = next(r for r in records if r.record == 4)
    at = under.index(struct.pack("<Q", given[0]), starts[given[0] - 50] + 24)       # its data: the time, the number
    struct.pack_into("<QQ", under, at - 8, fourth.time_created.ns // 100 + evtx.FILETIME_EPOCH, 4)
    records, problems = _read(log.bytes(under={0: bytes(under)}))
    assert [r.record for r in records] == [1, 2, 3, 4, 5, *given[1:]]
    assert any("1 have the time and number of a record the log has" in p for p in problems)


@pytest.mark.skipif(sys.platform != "win32", reason="wevtutil is Windows' own reader")
def test_windows_does_not_give_what_an_earlier_use_left(tmp_path):
    log, _ = _numbered(9)
    log.new_chunk()
    _numbered(3, log)
    assert len(_windows_events(tmp_path, log.bytes(under={1: bytes(log.chunks[0])}))) == 12


@pytest.mark.parametrize("over", [bytes(evtx.CHUNK_SIZE), b"garbage!" * (evtx.CHUNK_SIZE // 8)], ids=["zeroed", "garbage"])
def test_a_chunk_the_file_header_counts_and_is_not_there_is_said(over):
    """A chunk of zeros was passed over in silence, as one never used is; --ranges was silent for any lost chunk."""
    log, _ = _numbered(4)
    for _ in range(2):
        log.new_chunk()
        _numbered(4, log)
    data = bytearray(log.bytes())
    at = 4096 + 2 * evtx.CHUNK_SIZE
    data[at:at + len(over)] = over
    records, problems = _read(bytes(data))
    assert [r.record for r in records] == list(range(1, 9)) and evtx.read_in_part(problems)
    assert len(problems) == 1 and problems[0].startswith(f"chunk 2 (offset {at}): ")
    told = []
    row = evtx.record_range(lambda offset, length: bytes(data[offset:offset + length]), len(data), told)
    assert row["newest_record"] == 8 and row["doubt"] == "chunk_header_missing"
    assert len(told) == 1 and told[0].startswith("1 of the 3 chunk(s) the file header counts have no chunk header")
    # chunks the header does not count and never used (a log's file is made larger than it needs) are no loss
    assert _read(log.bytes() + bytes(evtx.CHUNK_SIZE))[1] == []


def _with_places(log, less: int, chunk: int = 0) -> bytes:
    """A log whose chunk header counts the records' places in the file from `less` lower than their EventRecordIDs, as in a log
    that was cleared after `less` records; its checksum is made good again."""
    data = bytearray(log.bytes())
    at = 4096 + chunk * evtx.CHUNK_SIZE
    first, last = struct.unpack_from("<QQ", data, at + 24)
    struct.pack_into("<QQ", data, at + 8, first - less, last - less)
    struct.pack_into("<I", data, at + 124, zlib.crc32(data[at:at + 120] + data[at + 128:at + 512]))
    assert evtx.header_sound(bytes(data[at:at + evtx.CHUNK_SIZE]))
    return bytes(data)


@pytest.mark.parametrize("cleared,count", [(25, 7), (3, 9), (363, 40)], ids=["apart", "overlapping", "far apart"])
def test_a_log_that_was_cleared_lost_no_record(cleared, count):
    """Its records' EventRecordIDs go on from before the clear, and their places in the file start at 1. All of them were said to
    be lost, though each was read (found on a Windows 11 log of 25 events, cleared, and 7 more)."""
    log = made.Log()
    log.next = cleared + 1
    log, starts = _numbered(count, log)
    records, problems = _read(_with_places(log, cleared))
    assert [r.record for r in records] == list(range(cleared + 1, cleared + count + 1)) and problems == []

    log.chunks[0][starts[2]] ^= 0xFF                 # and one that is truly lost is said, by its own number
    records, problems = _read(_with_places(log, cleared))
    assert len(records) == count - 1
    assert problems[-1].endswith(f"its header counts records {cleared + 1} to {cleared + count}, and 1 of them are not read: {cleared + 3}")


def test_the_records_of_an_exported_log_are_counted_by_their_places():
    """wevtutil epl numbers the records' headers from 1, and the chunk's header keeps the EventRecordIDs beside those."""
    log, starts = _numbered(9)
    log.chunks[0][starts[4]] ^= 0xFF
    data = bytearray(log.bytes())
    struct.pack_into("<QQ", data, 4096 + 24, 501, 509)
    struct.pack_into("<I", data, 4096 + 124, zlib.crc32(data[4096:4096 + 120] + data[4096 + 128:4096 + 512]))
    records, problems = _read(bytes(data))
    assert len(records) == 8 and problems[-1].endswith("its header counts records 1 to 9, and 1 of them are not read: 5")


def test_a_record_of_the_same_moment_as_the_last_counted_one_is_newer():
    left = evtx.Left()
    left.own(7, 1000)
    assert left.newer(8, 1000) and left.newer(8, 1001)
    assert not left.newer(8, 999) and not left.newer(7, 1001)
