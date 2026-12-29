"""`cdexp check-times`: timestamps cross-checked against $I30, $UsnJrnl and $LogFile.

tests/fixtures/timecheck.vhd.gz is a small NTFS volume that Windows Server 2022 made itself
(tests/azure/seed-timecheck.ps1, free clusters zeroed with tests/fixtures/zero-free-clusters.py), so its
$I30 indexes, change journal and transaction log are real. timecheck.json holds the times Windows
reported. The tests then do what SetMace does: write new $SI and $FILE_NAME times straight into MFT
records, bypassing NTFS, and check that the three cross-checks see it.
"""

import gzip
import json
import random
import struct
from pathlib import Path

import pytest

from cdexp import cli, logfile, timecheck
from cdexp.disk import volumes
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
WINDOWS = json.loads((FIX / "timecheck.json").read_text(encoding="utf-8"))
PARTITION = 65536
FORGED = 129_490_000_000_000_000  # in May 2011, as a FILETIME (100 ns since 1601)


@pytest.fixture(scope="module")
def clean(tmp_path_factory):
    path = tmp_path_factory.mktemp("timecheck") / "timecheck.vhd"
    with gzip.open(FIX / "timecheck.vhd.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


class _Window:
    def __init__(self, fh, base):
        self.fh, self.base, self.pos = fh, base, 0

    def seek(self, offset, whence=0):
        self.pos = offset if whence == 0 else self.pos + offset
        return self.pos

    def tell(self):
        return self.pos

    def read(self, n=-1):
        self.fh.seek(self.base + self.pos)
        data = self.fh.read(n)
        self.pos += len(data)
        return data


def setmace(image: Path, names: list[str], filetime: int) -> dict[str, int]:
    """Write `filetime` into all $SI and $FILE_NAME times of the named root files, directly in the MFT.

    Like SetMace: the record bytes change (with a valid update sequence array) and nothing else does,
    not the record's LSN, the $I30 index entry, the change journal or the transaction log.
    """
    from dissect.ntfs import NTFS

    segments = {}
    with open(image, "r+b") as fh:
        fs = NTFS(_Window(fh, PARTITION))
        runs = fs.mft.get(0).dataruns()
        size = fs._record_size
        for name in names:
            record = fs.mft.get(f"/{name}")
            segment = record.segment
            segments[name] = segment
            # Where the record is on disk: walk the $MFT's runs.
            position, start = segment * size, None
            for lcn, count in runs:
                length = count * fs.cluster_size
                if position < length:
                    start = PARTITION + lcn * fs.cluster_size + position
                    break
                position -= length
            fh.seek(start)
            raw = bytearray(fh.read(size))
            usa_offset, usa_count = struct.unpack_from("<HH", raw, 4)
            usn = bytes(raw[usa_offset : usa_offset + 2])
            for i in range(1, usa_count):  # undo the fixups
                raw[i * 512 - 2 : i * 512] = raw[usa_offset + 2 * i : usa_offset + 2 * i + 2]
            offset = struct.unpack_from("<H", raw, 0x14)[0]
            while True:
                attr_type, length = struct.unpack_from("<II", raw, offset)
                if attr_type == 0xFFFFFFFF:
                    break
                value = offset + struct.unpack_from("<H", raw, offset + 20)[0]
                if attr_type == 0x10:
                    struct.pack_into("<4Q", raw, value, *(filetime,) * 4)
                elif attr_type == 0x30:
                    struct.pack_into("<4Q", raw, value + 8, *(filetime,) * 4)
                offset += length
            for i in range(1, usa_count):  # redo them
                raw[usa_offset + 2 * i : usa_offset + 2 * i + 2] = raw[i * 512 - 2 : i * 512]
                raw[i * 512 - 2 : i * 512] = usn
            fh.seek(start)
            fh.write(raw)
    return segments


def run(image, capsys, *extra) -> dict:
    cli.main(["check-times", str(image), "--json", *extra])
    return json.loads(capsys.readouterr().out)


def test_windows_made_volume_is_consistent(env, clean, capsys):
    report = run(clean, capsys)
    assert report["findings"] == []
    assert report["coverage"]["i30"]["entries checked"] > 300  # the root and /many have index buffers
    assert report["coverage"]["usn"]["files created in the journal window"] > 300
    assert report["coverage"]["logfile"]["files whose creation the log still holds"] > 100


def test_api_timestomping_is_not_flagged(env, clean, capsys):
    """Times set through SetFileTime are mirrored into $I30 and recorded by the journal: not an anomaly."""
    assert WINDOWS["api-stomped.txt"]["created"].startswith("2015-06-01")
    assert run(clean, capsys)["findings"] == []
    cli.main(["stat", str(clean), "/api-stomped.txt"])
    assert "2015-06-01T10:00:00.0000000Z" in capsys.readouterr().out


def test_direct_mft_write_is_caught(env, clean, tmp_path, capsys):
    forged = tmp_path / "forged.vhd"
    fixturecopy.copy(clean, forged)
    segments = setmace(forged, ["target.txt", "target2.txt", "normal.txt"], FORGED)
    cli.main(["stat", str(forged), "/target2.txt"])
    assert "created              2011-05-" in capsys.readouterr().out  # the forgery took: readers now see 2011
    findings = run(forged, capsys)["findings"]
    by_file: dict[str, set] = {}
    for finding in findings:
        by_file.setdefault(finding["path"], set()).add(finding["check"])
    # normal.txt was created recently enough that the circular $LogFile still holds its creation:
    # all three records contradict the MFT.
    # And SetMace's whole-second times in all eight $SI and $FILE_NAME times: the records check, with no log.
    assert by_file["/normal.txt"] == {"i30", "records", "usn", "logfile"}
    # target2.txt was created first, and its creation is still in the log too: in a page that begins with the
    # end of the record before it (an earlier reader skipped such pages).
    assert by_file["/target2.txt"] == {"i30", "records", "usn", "logfile"}
    # target.txt had a real API time change, which explains a journal/log difference; $I30 still catches it.
    assert {"i30", "records"} <= by_file["/target.txt"]
    assert set(by_file) == {"/target.txt", "/target2.txt", "/normal.txt"}
    assert {f["ref"] for f in findings} == set(segments.values())
    assert all(f["severity"] == ("note" if f["check"] == "records" else "inconsistent") for f in findings)


def test_scoped_and_single_checks(env, clean, tmp_path, capsys):
    forged = tmp_path / "forged.vhd"
    fixturecopy.copy(clean, forged)
    setmace(forged, ["normal.txt"], FORGED)
    only_i30 = run(forged, capsys, "--only", "i30")
    assert set(only_i30["coverage"]) == {"i30"} and [f["check"] for f in only_i30["findings"]] == ["i30"]
    scoped = run(forged, capsys, "/many")
    assert scoped["findings"] == [] and scoped["path"] == "/many"
    cli.main(["check-times", str(forged)])
    text = capsys.readouterr().out
    assert "[logfile] inconsistent: /normal.txt" in text and "written outside NTFS" in text


def test_parsers_survive_garbage():
    rng = random.Random(7)
    for _ in range(300):
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 4096)))
        list(timecheck._usn_records(blob))
        page = b"RCRD" + blob[4:]
        try:
            timecheck.read_logfile(b"RSTR" + blob[4:] + page * 3)
        except (ValueError, struct.error):
            pass
    with pytest.raises(ValueError):
        timecheck.read_logfile(b"\0" * 8192)



def test_with_no_log_left_the_records_still_speak(env, clean, tmp_path, monkeypatch, capsys):
    """The cdexp MCP server's 2026-10-21 list: a record-only timestomp on a volume with no change journal and no
    $LogFile gave 0 findings, and only the coverage lines said why. Now the result says there was nothing
    independent to compare with and points at truncated-times, and the records check, which needs no log, still
    sees SetMace's whole-second times."""
    forged = tmp_path / "forged.vhd"
    fixturecopy.copy(clean, forged)
    setmace(forged, ["normal.txt"], FORGED)

    def unreadable(*_args, **_kwargs):
        raise ValueError("no LFS restart page")
    monkeypatch.setattr(timecheck, "read_usn", unreadable)
    monkeypatch.setattr(timecheck, "read_logfile", unreadable)
    report = run(forged, capsys)
    assert {(f["path"], f["check"]) for f in report["findings"]} == {("/normal.txt", "i30"), ("/normal.txt", "records")}
    cli.main(["check-times", str(forged), "--only", "records", "--only", "usn"])
    captured = capsys.readouterr()
    assert "nothing independent to compare the times with" in captured.err + captured.out
    assert "find --with truncated-times" in captured.err + captured.out
    monkeypatch.undo()
    cli.main(["check-times", str(clean)])
    captured = capsys.readouterr()
    assert "nothing independent" not in captured.err + captured.out          # the logs were there to compare with


def test_times_past_64_bits_are_compared_as_recorded(tmp_path):
    """A time past 2262 is kept rounded in its column and exactly in `exact`; the checks read it rounded, so
    9999-12-31T23:59:59, at a whole second, read as 23:59:58.999986176. On a Windows 11 volume whose dates were set
    by SetFileTime, the $I30 check called three such files' $SI changed outside NTFS (NTFS had written both); here,
    eight whole-second times must be seen as whole seconds."""
    from cdexp.index import Index

    index = Index(tmp_path / "i.sqlite")
    y9999 = 253_402_300_799_000_000_000
    index._insert([("/", None, "", "dir", 0, 5, 0, *([None] * 7)),
                   ("/f.txt", "/", "f.txt", "file", 1, 64, 0, y9999, y9999, y9999, y9999, y9999, y9999, None, None,
                    None, None, None, y9999, y9999)])
    index._finish({"fs_type": "ntfs"})
    report = timecheck.check_records(index.db, None, {})
    assert report.coverage == {"files checked": 1, "all eight times at whole seconds": 1}
    assert "9999-12-31T23:59:59" in report.findings[0].detail
    index.db.close()


def test_a_record_changed_after_what_was_read_of_the_log_is_a_note(env, clean, tmp_path, monkeypatch, capsys):
    """"NTFS logged no later change to it" is not known where the log was read in part and the record's own LSN is later."""
    forged = tmp_path / "forged.vhd"
    fixturecopy.copy(clean, forged)
    segment = setmace(forged, ["normal.txt"], FORGED)["normal.txt"]
    disk = cli.open_any(str(forged))
    try:
        raw = bytes(next(v for v in volumes(disk) if v.fs_type == "ntfs").fs.mft.get(segment).data)
    finally:
        disk.close()
    changed, real = struct.unpack_from("<Q", raw, 8)[0], timecheck.read_logfile
    # what is missing counts only between the logged creation and the record's own last change
    for partly, missing, last, severity in (
            ("", (), changed - 1, "inconsistent"), ("in part", [(changed, changed + 99)], changed - 1, "note"),
            ("in part", (), changed, "inconsistent"),
            # the record's own LSN is later than any that was read, and nothing missing can have held it: no excuse
            ("damaged", [(changed - 9, changed)], changed - 1, "inconsistent"), ("in part", (), changed - 1, "inconsistent"),
            ("damaged", [(changed, changed + 9)], changed, "note"), ("damaged", [(changed - 9, changed)], changed, "note"),
            ("damaged", [(changed + 1, changed + 99)], changed, "inconsistent"), ("damaged", [(0, 9)], changed, "inconsistent")):
        def read(source, partly=partly, missing=missing, last=last):
            records = real(source)
            for lsn in [lsn for lsn in records if lsn > last]:
                del records[lsn]
            records.partly, records.missing = partly, logfile.Gaps(missing)
            return records
        monkeypatch.setattr(timecheck, "read_logfile", read)
        report = run(forged, capsys, "--only", "logfile")
        (finding,) = report["findings"]
        assert finding["path"] == "/normal.txt" and finding["severity"] == severity
        assert ("one can be in the rest" in finding["detail"]) == (severity == "note")
        assert (f"names LSN {changed}" in finding["detail"]) == (last < changed)
        assert report["coverage"]["logfile"].get("log", "") == partly


def test_one_changed_bit_in_another_log_page_does_not_excuse_a_forged_time(env, clean, tmp_path, capsys):
    """The commit security review of 991cd989: it made a note of every finding by the log."""
    forged = tmp_path / "forged.vhd"
    fixturecopy.copy(clean, forged)
    setmace(forged, ["normal.txt"], FORGED)
    disk = cli.open_any(str(forged))
    try:
        raw = next(v for v in volumes(disk) if v.fs_type == "ntfs").fs.mft.get("$LogFile").open().read()
    finally:
        disk.close()
    # the page with the oldest record: older than any file still there
    oldest = logfile.read(raw).records[0].lsn
    at = next(at for at in range(4 * 4096, len(raw), 4096) if raw[at:at + 4] == b"RCRD"
              and struct.pack("<Q", oldest) in raw[at:at + 4096])
    data = forged.read_bytes()
    assert data.count(raw[at:at + 4096]) == 1
    place = data.index(raw[at:at + 4096]) + 510
    with open(forged, "r+b") as f:
        f.seek(place)
        f.write(bytes([data[place] ^ 1]))
    report = run(forged, capsys, "--only", "logfile")
    assert "are damaged" in report["coverage"]["logfile"]["log"]
    assert [(f["path"], f["severity"]) for f in report["findings"]] == [("/normal.txt", "inconsistent")]


def test_the_log_alone_does_not_say_that_a_time_was_changed_outside_ntfs(env, clean, tmp_path, monkeypatch, capsys):
    """NTFS does not log every change of a time through Windows' API, and the change journal shows them: without a journal
    that reaches back to the file's creation, such a change was "written outside NTFS" (2026-12-28)."""

    forged = tmp_path / "forged.vhd"
    fixturecopy.copy(clean, forged)
    segments = setmace(forged, ["normal.txt"], FORGED)
    real = timecheck.read_usn

    def found():
        (finding,) = [f for f in run(forged, capsys, "--only", "logfile")["findings"] if f["path"] == "/normal.txt"]
        return finding["severity"], finding["detail"]
    severity, detail = found()
    assert severity == "inconsistent" and "logged no later change to it: the MFT record was written outside NTFS" in detail
    every = list(real(*_opened(forged), lambda _: None))
    created = min(ts for ref, _, ts, reason, *_ in every if ref & (1 << 48) - 1 == segments["normal.txt"] and reason & 0x100)

    def absent(*_args, **_options):
        raise FileNotFoundError("File not found: $UsnJrnl")
    for read, why in ((absent, "no record of it was read"), (lambda *_: [], "no record of it was read"),
                      (lambda *_: [r for r in every if r[2] > created + 10**7], timecheck.NOT_SO_FAR)):
        monkeypatch.setattr(timecheck, "read_usn", read)
        severity, detail = found()
        assert severity == "note" and f"The change journal has, but {why}: it was such a change, or" in detail
    monkeypatch.setattr(timecheck, "read_usn", lambda *_: [r for r in every if r[2] >= created - 10**7])     # and where it does
    assert found()[0] == "inconsistent"


def _opened(path):
    volume = next(v for v in volumes(cli.open_any(str(path))) if v.fs_type == "ntfs")
    return volume, volume.fh.parent


def test_an_image_from_across_a_gap_of_the_log_counts_only_where_the_journal_reaches(clean, tmp_path):
    forged = tmp_path / "forged.vhd"
    fixturecopy.copy(clean, forged)
    segment = setmace(forged, ["normal.txt"], FORGED)["normal.txt"]

    def found(**options):
        report = timecheck.check_logfile(*_opened(forged), {segment}, {}, lambda _: None, **options)
        return [f.severity for f in report.findings], report.coverage["files whose creation the log still holds"]
    assert found(journal_from=1) == found(journal_from=1, continuous_from=1 << 62) == (["inconsistent"], 1)
    assert found() == found(continuous_from=1) == (["note"], 1)
    assert found(continuous_from=1 << 62) == ([], 0)
