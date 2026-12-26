"""EnCase (EWF-E01) images: cdexp/ewf.py, `info`, `check-image`, and the GUI's evidence facts and Check image.

tests/fixtures/ewf/ holds images ewfacquire (libewf 20140817) made of tests/fixtures/floppy-1440.img, with the
fictional case details below (tests/fixtures/ewf/README.md has the commands): EnCase 6 with best compression,
FTK and EnCase 6 uncompressed and split into two segment files, and linen 6 with 4 KiB sectors (6 chunks of 256 KiB). Damaged
and hostile variants are made here by changing copies of them.
"""

import gzip
import hashlib
import io
import json
import shutil
import struct
import types
import zipfile
import zlib
from pathlib import Path
from urllib.parse import quote

import pytest

from cdexp import cli, ewf
from cdexp.blob import LocalDisk

from test_gui import env, server  # noqa: F401 (fixtures)

FIX = Path(__file__).parent / "fixtures"
EWF = FIX / "ewf"
FLOPPY = gzip.decompress((FIX / "floppy-1440.img.gz").read_bytes())
MD5 = "2977cd96072cf82fe994b925482c9bac"
SHA1 = "38113675d5e34de71ab260834409bd7d8deba018"
ALL = {"encase6-best": ["encase6-best.E01"], "ftk-split": ["ftk-split.E01", "ftk-split.E02"],
       "encase6-split": ["encase6-split.E01", "encase6-split.E02"], "linen6-4k": ["linen6-4k.E01"]}


def _open(names, folder=EWF):
    paths = [str(folder / n) for n in names]
    return ewf.EwfDisk([LocalDisk(p) for p in paths], paths)


def _sections(path):
    """(kind, descriptor offset, size) of every section of a segment file."""
    out, at = [], 13
    with open(path, "rb") as f:
        while True:
            f.seek(at)
            d = f.read(76)
            kind = d[:16].split(b"\0")[0].decode()
            nxt, size = struct.unpack_from("<QQ", d, 16)
            out.append((kind, at, size))
            if kind in ("done", "next"):
                return out
            at = nxt


def _copy(tmp_path, names):
    for n in names:
        shutil.copy(EWF / n, tmp_path / n)
    return tmp_path


def _patch(path, offset, data):
    with open(path, "r+b") as f:
        f.seek(offset)
        f.write(data)


@pytest.mark.parametrize("name", list(ALL))
def test_every_fixture_reads_the_floppy_exactly(name):
    disk = _open(ALL[name])
    disk.seek(0)
    assert disk.read() == FLOPPY
    e = disk.evidence
    assert e.segments == len(ALL[name]) and e.md5 == MD5
    assert e.sha1 == (None if name == "ftk-split" else SHA1)   # FTK's format has no digest section
    assert e.details["case number"] == "case42" and e.details["examiner"] == "Contoso IR"
    assert e.details["evidence number"] == "7" and e.media.sector_count * e.media.bytes_per_sector == len(FLOPPY)
    assert "EWF-E01" in disk.describe() and "'case42'" in disk.describe()


def test_reads_at_any_offset_and_size():
    disk = _open(ALL["linen6-4k"])      # 256 KiB chunks: reads that cross chunk boundaries
    for offset, n in ((0, 1), (262143, 2), (262144 * 5 + 10, 10 ** 6), (len(FLOPPY) - 3, 100)):
        disk.seek(offset)
        assert disk.read(n) == FLOPPY[offset:offset + n]
    with pytest.raises(OSError):
        disk.seek(-1)


def test_cli_finds_the_other_segments_and_shows_the_case(env, capsys):
    cli.main(["info", str(EWF / "ftk-split.E01")])
    out = capsys.readouterr().out
    assert "2 segment files" in out and "case number:      case42" in out and f"stored MD5:       {MD5}" in out
    cli.main(["ls", str(EWF / "ftk-split.E01"), "/"])
    assert "README.TXT" in capsys.readouterr().out


def test_check_image_verifies_and_reports(env, capsys):
    cli.main(["check-image", str(EWF / "encase6-best.E01")])
    out = capsys.readouterr().out
    assert "md5 check: matches" in out and "sha1 check: matches" in out and "verified: True" in out


def test_a_missing_or_foreign_segment_is_refused(env, tmp_path):
    only_first = _copy(tmp_path / "a", ["ftk-split.E01"]) if (tmp_path / "a").mkdir() is None else None
    with pytest.raises(SystemExit, match="segment 2 is missing"):
        cli.main(["info", str(only_first / "ftk-split.E01")])
    (tmp_path / "b").mkdir()
    shutil.copy(EWF / "ftk-split.E01", tmp_path / "b" / "ftk-split.E01")
    shutil.copy(EWF / "ftk-split.E01", tmp_path / "b" / "ftk-split.E02")      # the first segment again
    with pytest.raises(SystemExit, match="is segment 1 of its set, not 2"):
        cli.main(["info", str(tmp_path / "b" / "ftk-split.E01")])


def test_a_segment_of_another_image_is_refused(tmp_path):
    folder = _copy(tmp_path, ALL["encase6-split"])       # EnCase sets carry a GUID in every segment (FTK's do not)
    second = folder / "encase6-split.E02"
    _, at, _ = next(s for s in _sections(second) if s[0] == "data")
    raw = bytearray(second.read_bytes()[at + 76:at + 76 + 1052])
    assert any(raw[64:80])
    raw[64:80] = bytes(range(1, 17))                     # another set's GUID, checksum made valid again
    struct.pack_into("<I", raw, 1048, zlib.adler32(bytes(raw[:1048])))
    _patch(second, at + 76, bytes(raw))
    with pytest.raises(ewf.EwfError, match="belongs to another image"):
        _open(ALL["encase6-split"], folder)


def test_a_damaged_chunk_is_an_error_and_check_image_fails(env, tmp_path, capsys):
    folder = _copy(tmp_path, ALL["ftk-split"])           # stored chunks: each ends with an Adler-32
    disk = _open(ALL["ftk-split"], folder)
    chunk = disk.chunks[3]
    disk.close()
    _patch(folder / "ftk-split.E01", chunk.offset + 100, b"\xff\xfe")
    disk = _open(ALL["ftk-split"], folder)
    disk.seek(3 * disk.chunk_size)
    with pytest.raises(OSError, match="fails its Adler-32"):
        disk.read(10)
    disk.seek(0)
    assert disk.read(1000) == FLOPPY[:1000]             # other chunks still read
    with pytest.raises(SystemExit, match="did not verify"):
        cli.main(["check-image", str(folder / "ftk-split.E01")])
    out = capsys.readouterr().out
    assert "damaged chunks: 1" in out and "md5 check: DIFFERS" in out


def test_a_damaged_compressed_chunk_is_an_error(tmp_path):
    folder = _copy(tmp_path, ALL["encase6-best"])
    disk = _open(ALL["encase6-best"], folder)
    chunk = next(c for c in disk.chunks if c.compressed and c.end - c.offset > 40)
    index = disk.chunks.index(chunk)
    disk.close()
    _patch(folder / "encase6-best.E01", chunk.offset + 20, b"\x00\x00\x00\x00")
    disk = _open(ALL["encase6-best"], folder)
    disk.seek(index * disk.chunk_size)
    with pytest.raises(OSError):
        disk.read(10)


def test_a_damaged_table_is_read_from_its_table2_copy(tmp_path):
    folder = _copy(tmp_path, ALL["encase6-best"])
    path = folder / "encase6-best.E01"
    _, at, _ = next(s for s in _sections(path) if s[0] == "table")
    _patch(path, at + 76 + 24, b"\x13\x37\x13\x37")      # the first entry: the entries' checksum now fails
    disk = _open(ALL["encase6-best"], folder)
    assert disk.evidence.table_repairs == 1
    disk.seek(0)
    assert disk.read() == FLOPPY


def test_hostile_structures_end_in_errors(tmp_path):
    folder = _copy(tmp_path, ALL["encase6-best"])
    path = folder / "encase6-best.E01"
    original = path.read_bytes()
    sections = _sections(path)

    _patch(path, 13 + 40, bytes([original[13 + 40] ^ 0xFF]))   # a descriptor whose checksum fails
    with pytest.raises(ewf.EwfError, match="fails its checksum"):
        _open(ALL["encase6-best"], folder)

    path.write_bytes(original)                           # a section that points back at itself
    kind, at, _ = sections[1]
    raw = bytearray(original[at:at + 76])
    struct.pack_into("<Q", raw, 16, at)
    struct.pack_into("<I", raw, 72, zlib.adler32(bytes(raw[:72])))
    _patch(path, at, bytes(raw))
    with pytest.raises(ewf.EwfError, match="points outside the file"):
        _open(ALL["encase6-best"], folder)

    path.write_bytes(original)                           # a volume that claims far more sectors than the tables
    _, at, _ = next(s for s in sections if s[0] == "volume")
    raw = bytearray(original[at + 76:at + 76 + 1052])
    struct.pack_into("<Q", raw, 16, 1 << 40)
    struct.pack_into("<I", raw, 1048, zlib.adler32(bytes(raw[:1048])))
    _patch(path, at + 76, bytes(raw))
    with pytest.raises(ewf.EwfError, match="the media needs"):
        _open(ALL["encase6-best"], folder)

    path.write_bytes(original)                           # tables that claim more entries than they hold
    first_table = sections.index(next(s for s in sections if s[0] == "table"))
    for kind, at, _ in sections[first_table:first_table + 2]:
        head = bytearray(original[at + 76:at + 76 + 24])
        struct.pack_into("<I", head, 0, 0xFFFFFF)
        struct.pack_into("<I", head, 20, zlib.adler32(bytes(head[:20])))
        _patch(path, at + 76, bytes(head))
        if kind == "table":                              # the table2 copy still serves
            disk = _open(ALL["encase6-best"], folder)
            assert disk.evidence.table_repairs == 1 and disk.read() == FLOPPY
            disk.close()
    with pytest.raises(ewf.EwfError, match="and so does its table2 copy"):
        _open(ALL["encase6-best"], folder)


@pytest.mark.parametrize("magic, words", [(ewf.LOGICAL, "segment 0 of its set"), (ewf.EWF2[0], "EWF2")])
def test_a_damaged_l01_and_an_ex01_header_alone_are_refused(env, tmp_path, magic, words):
    """An L01 is read (tests/test_l01.py), so a bare header fails as a damaged segment, not by its name."""
    path = tmp_path / "x.E01"
    path.write_bytes(magic + bytes(4096))
    with pytest.raises(SystemExit, match=words):
        cli.main(["info", str(path)])


def test_segment_names():
    assert [ewf.segment_extension(n) for n in (1, 99, 100, 125, 126, 775, 776)] == \
        ["E01", "E99", "EAA", "EAZ", "EBA", "EZZ", "FAA"]
    assert ewf.segment_names("/x/case.e01")[:2] == ["case.e02", "case.e03"]
    assert ewf.segment_names("/x/case.E02") is None


def test_an_e01_inside_a_zip_reads_through_inner(env, tmp_path, capsys):
    archive = tmp_path / "evidence.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as z:
        z.write(EWF / "encase6-best.E01", "encase6-best.E01")
    cli.main(["ls", f"inner:{archive}#/encase6-best.E01", "/"])
    assert "README.TXT" in capsys.readouterr().out


def test_gui_shows_the_evidence_and_checks_the_image(server):
    server.json("POST", "/api/disks", {"name": "ev", "url": str(EWF / "ftk-split.E01")}, expect=201)
    info = server.json("GET", "/api/disks/ev")
    facts = {e["key"]: e["value"] for e in info["evidence"]}
    assert facts["case number"] == "case42" and facts["stored MD5"] == MD5 and facts["segment files"] == "2"
    assert "EWF-E01" in info["image"]
    job = server.json("POST", "/api/disks/ev/analysis/check-image", {}, expect=202)["job"]
    job = server.wait_job(job["id"], timeout=60)
    assert job["status"] == "done", job["message"]
    page = server.json("GET", f"/api/jobs/{job['id']}/result?offset=0&limit=10")
    assert page["summary"]["md5 check"] == "matches" and page["summary"]["verified"] is True
    response, _ = server.request("POST", f"/api/disks/ev/volumes/{quote('0', safe='')}/analysis/check-image", {})
    assert response.status == 404                        # disk-level only, like check-disk


def test_a_split_set_at_a_url_is_found_and_read(env, tmp_path, capsys):
    """Segments beside the first at the same URL (and query, as for a SAS): found, audited, read by range."""
    import http.server
    import re
    import threading
    from urllib.parse import urlsplit

    folder = _copy(tmp_path, ALL["encase6-split"])

    class Folder(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _file(self):
            path = folder / Path(urlsplit(self.path).path).name
            return path if path.is_file() else None

        def do_HEAD(self):
            path = self._file()
            self.send_response(200 if path else 404)
            if path:
                self.send_header("Content-Length", str(path.stat().st_size))
                self.send_header("ETag", f'"{path.name}"')
            self.end_headers()

        def do_GET(self):
            path = self._file()
            match = re.match(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
            if not path or not match:
                self.send_response(404)
                self.end_headers()
                return
            start, end = int(match[1]), int(match[2])
            with open(path, "rb") as f:
                f.seek(start)
                data = f.read(end - start + 1)
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/*")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("ETag", f'"{path.name}"')
            self.end_headers()
            self.wfile.write(data)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Folder)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{httpd.server_port}/case42/encase6-split.E01?sv=test&sig=SECRET"
        cli.main(["info", url])
        captured = capsys.readouterr()
        assert "segment files:    2" in captured.out and "SECRET" not in captured.out + captured.err
        cli.main(["check-image", url])
        assert "verified: True" in capsys.readouterr().out
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_check_image_names_the_files_in_a_damaged_range(env, tmp_path, capsys):
    """Each damaged range names the files whose data is there, per indexed volume (ops.place_findings, owner.py)."""
    floppy = FLOPPY                                                    # the image's media, byte for byte
    folder = _copy(tmp_path, ALL["ftk-split"])
    disk = _open(ALL["ftk-split"], folder)
    chunk, size = disk.chunks[3], disk.chunk_size
    disk.close()
    _patch(folder / "ftk-split.E01", chunk.offset + 100, b"\xff\xfe")
    image = str(folder / "ftk-split.E01")
    with pytest.raises(SystemExit):
        cli.main(["check-image", image])
    assert "files: volume 0: not indexed" in capsys.readouterr().out
    cli.main(["cat", str(EWF / "ftk-split.E01"), "/DOCS/NOTES.TXT"])   # from the undamaged image
    notes = capsys.readouterr().out.encode()
    cli.main(["ls", image, "/"])                                       # indexes the damaged one (no directory there)
    capsys.readouterr()
    start = floppy.index(notes)                                        # where its data is, from the raw bytes
    assert start < 4 * size and start + len(notes) > 3 * size          # through the damaged chunk
    with pytest.raises(SystemExit):
        cli.main(["check-image", "--json", image])
    report = json.loads(capsys.readouterr().out)
    damaged = next(f for f in report["findings"] if f["what"].startswith("damaged chunk"))
    assert damaged["offset"] == 3 * size and damaged["files"] == "volume 0: /DOCS/NOTES.TXT"


def test_info_lists_the_ranges_the_acquisition_could_not_read():
    """info gives where each unread range is, capped (MCP round 5: rm#3's 16 sectors were placed by hand)."""
    from types import SimpleNamespace

    media = SimpleNamespace(media_type=1, sector_count=60000, bytes_per_sector=2048, guid=None)
    errors = [(321, 1), (51213, 3)] + [(52000 + 10 * i, 1) for i in range(30)]
    disk = SimpleNamespace(evidence=SimpleNamespace(details={}, media=media, segments=1, md5=None, sha1=None,
                                                    errors=errors, table_repairs=0))
    at = [value for key, value in cli.evidence_lines(disk) if key == "not read at"]
    assert at[:2] == ["sector 321 (disk bytes 657408+2048)", "sectors 51213-51215 (disk bytes 104884224+6144)"]
    assert len(at) == cli.MAX_ERROR_RANGES + 1 and at[-1].startswith(f"... {len(errors) - cli.MAX_ERROR_RANGES} more")


def test_check_image_progress_says_how_long_is_left():
    from cdexp import ops

    assert [ops._duration(s) for s in (0.2, 40, 89, 720, 5399, 9000)] == ["1 s", "40 s", "89 s", "12 min", "90 min",
                                                                         "2.5 h"]


def test_an_optical_discs_drive_fields_name_the_drive_that_read_it():
    """The cdexp MCP server's round 19 read the Data Leakage case's RM#3 (a CD-R) as having model "DVD+-RW GT80N":
    for an optical disc, md, sn and l are the drive it was read in."""
    text = ("1\nmain\na\tc\tmd\tsn\tl\tav\n"
            "cfreds_2015_data_leakage_rm#3\t0x11\tDVD+-RW GT80N\t12/06/27 7U01\tHL-DT-ST\t7.09\n\n")
    details = ewf.parse_header(text)
    disc = ewf.for_media(details, 0x03)
    assert disc["reading drive's model"] == "DVD+-RW GT80N" and disc["reading drive's label"] == "HL-DT-ST"
    assert disc["reading drive's serial number"] == "12/06/27 7U01" and "model" not in disc
    assert list(disc)[:2] == ["description", "case number"]               # the order kept
    assert ewf.for_media(details, 0x01) == details                        # a fixed disk's are its own


def test_a_set_of_segments_inside_an_archive(env, tmp_path):
    """inner:ARCHIVE#/folder/X.E01: the other segments are the files X.E02, ... in the same folder of the archive
    (only a one-segment set could be read inside another source before)."""
    import hashlib
    import zipfile

    archive = tmp_path / "evidence.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as z:
        for name in ALL["encase6-split"]:
            z.write(EWF / name, f"case/{name}")
    disk = cli.open_any(f"inner:{archive}#/case/encase6-split.E01")
    assert disk.evidence.segments == 2
    h = hashlib.md5()
    disk.seek(0)
    while chunk := disk.read(1 << 20):
        h.update(chunk)
    assert h.hexdigest() == MD5
    disk.close()
    alone = tmp_path / "alone.zip"
    with zipfile.ZipFile(alone, "w", zipfile.ZIP_STORED) as z:
        z.write(EWF / "encase6-split.E01", "case/encase6-split.E01")
    with pytest.raises(SystemExit, match="segment 2 is missing"):                 # refused, never half a disk
        cli.open_any(f"inner:{alone}#/case/encase6-split.E01")


def test_segment_names_from_a_signed_url_lose_their_query():
    assert cli.scrub("inner:https://h.example/c/e.zip?sv=1&sig=SECRET#/x.E02") .count("SECRET") == 0


def test_check_image_says_where_it_is_and_stops_on_cancel(env, monkeypatch):
    """The cdexp MCP server's round 30: on a remote E01, check-image said "chunk 0 of 1,638,400" for 9.6 minutes, as it
    spoke only every 5%, and a cancel (which takes effect where a job logs) waited as long. It now speaks at least
    every 5 s, fetches the chunks ahead in batches, and stops within a chunk of a cancel."""
    import time as _time

    from cdexp import ops

    image = cli.open_any(str(EWF / "encase6-best.E01"))
    try:
        clock = [0.0]

        def monotonic():
            clock[0] += 6.0                    # every reading 6 s later: progress due at every chunk
            return clock[0]
        monkeypatch.setattr(_time, "monotonic", monotonic)
        fetched = []
        monkeypatch.setattr(image, "prefetch_ranges", lambda ranges, progress=None: fetched.append(ranges) or 0,
                            raising=False)
        said = []

        class Cancelled(BaseException):
            pass

        def log(message):
            said.append(message)
            if len(said) == 4:
                raise Cancelled()
        with pytest.raises(Cancelled):
            ops.run_check_image(image, types.SimpleNamespace(), log)
        assert len(said) == 4 and all(m.startswith(f"checking chunk {i} of") for i, m in enumerate(said))
        assert len(fetched) == 1 and fetched[0][0][0] == 0           # the first batch, fetched ahead
    finally:
        image.close()


def test_a_header_section_cut_short_is_refused():
    """The zlib truncation audit (2026-10-24): a header section whose stream was cut short (or lost its Adler-32) gave
    the case details from part of the text, with no error."""
    text = "1\nmain\nc\tn\ta\ne\tt\nCASE-1\t1\tEXAMINER\tnotes\t\n\n".encode()
    assert ewf._inflate(zlib.compress(text), 1 << 20, "header section") == text
    for cut in (4, len(zlib.compress(text)) // 2):
        with pytest.raises(ewf.EwfError, match="header section is cut short"):
            ewf._inflate(zlib.compress(text)[:-cut], 1 << 20, "header section")


def test_check_image_s_cancel_takes_effect_while_a_batch_is_fetched(monkeypatch):
    """The cdexp MCP server's round r1109: a cancel at 1% had no effect, as check-image only spoke between chunks and a
    remote batch of 1,024 chunks can take minutes. The batch's progress now gives it a place to stop."""
    import time as _time

    from cdexp import ops

    image = cli.open_any(str(EWF / "encase6-best.E01"))
    try:
        clock = [0.0]

        def monotonic():
            clock[0] += 6.0
            return clock[0]
        monkeypatch.setattr(_time, "monotonic", monotonic)
        monkeypatch.setattr(image, "prefetch_ranges", lambda ranges, progress=None: progress(1, 8) or 0,
                            raising=False)

        class Cancelled(BaseException):
            pass

        said = []

        def log(message):
            said.append(message)
            if "fetching" in message:
                raise Cancelled()
        with pytest.raises(Cancelled):
            ops.run_check_image(image, types.SimpleNamespace(), log)
        assert said[-1].startswith("checking chunk 0 of") and said[-1].endswith("fetching the next 1024 chunks")
    finally:
        image.close()


def test_reads_of_a_remote_e01_do_not_wait_on_each_other():
    """The cdexp MCP server's round r1109: hive reads sent together on a remote E01 all hit 600 s behind one slow
    request, as one lock was held across every segment file's read. A segment that reads at an offset (a remote
    one) is now read without it, and the GUI's view reads the image by offset."""
    import threading

    paths = [str(EWF / n) for n in ALL["ftk-split"]]
    go, held = threading.Event(), threading.Event()

    class Slow(LocalDisk):
        def pread(self, n, offset):
            if self.hold and offset == self.hold:
                held.set()
                assert go.wait(10)
            with open(self.name, "rb") as f:          # by offset, with no shared position (Windows has no pread)
                f.seek(offset)
                return f.read(n)

    segments = [Slow(p) for p in paths]
    image = ewf.EwfDisk(segments, paths)
    for s in segments:
        s.hold = None
    first, last = image.chunks[0], image.chunks[-1]
    assert first.segment != last.segment or len(image.chunks) > 1
    segments[first.segment].hold = first.offset
    slow = threading.Thread(target=image.chunk_data, args=(0,))
    slow.start()
    try:
        assert held.wait(10)
        done = []
        other = threading.Thread(target=lambda: done.append(image.pread(512, (len(image.chunks) - 1)
                                                                        * image.chunk_size)))
        other.start()
        other.join(5)
        assert done and len(done[0]) == 512 and not go.is_set()     # read while chunk 0's is still held
    finally:
        go.set()
        slow.join(10)
    assert image.pread(len(FLOPPY), 0) == FLOPPY


@pytest.mark.parametrize("answer", [503, 404])
def test_a_remote_segment_s_probe_that_gets_no_answer_is_not_a_missing_segment(answer, monkeypatch):
    """The cdexp MCP server's round r1109: a timeout on segment 2 read "segment 2 is missing", which says the image is
    broken. A probe the server answers with an error each time (or no answer) now says it could not be checked, and the
    GUI's code for it is source_unreachable, with retry; a 404 is still a segment that is not there."""
    import http.server
    import threading

    from cdexp import blob
    from cdexp.gui.state import unreachable

    monkeypatch.setattr(blob, "STATUS_WAITS", (0, 0, 0, 0))
    monkeypatch.setattr(blob.time, "sleep", lambda s: None)
    first = EWF / "ftk-split.E01"

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _refused(self):
            if self.path.split("?")[0].endswith(".E01"):
                return False
            self.send_response(answer)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return True

        def do_HEAD(self):
            if not self._refused():
                self.send_response(200)
                self.send_header("Content-Length", str(first.stat().st_size))
                self.end_headers()

        def do_GET(self):
            if self._refused():
                return
            start, end = map(int, self.headers["Range"].split("=")[1].split("-"))
            data = first.read_bytes()[start:end + 1]
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/*")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(SystemExit) as caught:
            cli.open_any(f"http://127.0.0.1:{server.server_port}/ftk-split.E01?sig=SECRET")
        message = str(caught.value)
        if answer == 404:
            assert "segment 2 is missing" in message and not unreachable(caught.value)
        else:
            assert "whether ftk-split.E02 exists could not be checked" in message and "try again" in message
            assert "SECRET" not in message and unreachable(caught.value)
    finally:
        server.shutdown()
        server.server_close()


def test_a_segment_with_no_guid_is_not_taken_into_a_set_that_records_one(tmp_path):
    """Black-box finding 4 (tests/blackbox): FTK's E02, which carries no set GUID, was taken as segment 2 of an
    EnCase set whose segments all carry one, and check-image said the mixed set verified."""
    shutil.copy(EWF / "encase6-split.E01", tmp_path / "case.E01")
    shutil.copy(EWF / "ftk-split.E02", tmp_path / "case.E02")
    with pytest.raises(ewf.EwfError, match="carries no set GUID, where the set's first segment records"):
        _open(["case.E01", "case.E02"], tmp_path)


def test_dissects_read_size_is_pinned_whatever_pythons_buffer_size():
    """Python 3.14 raised io.DEFAULT_BUFFER_SIZE to 128 KiB, and dissect.util reads in blocks of it: one damaged EWF
    chunk then hid every file in its 128 KiB window (the Linux ARM64 session, 2026-12-03). cdexp pins 8 KiB before
    dissect is imported; shown in a fresh process with Python's size raised as 3.14 raises it."""
    import subprocess
    import sys

    code = ("import io, os; io.DEFAULT_BUFFER_SIZE = 131072; os.environ.pop('DISSECT_STREAM_BUFFER_SIZE', None)\n"
            "import cdexp, dissect.util.stream as s; print(s.STREAM_BUFFER_SIZE)")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, encoding="utf-8", check=True)
    assert done.stdout.strip() == "8192"


def test_a_media_type_the_format_does_not_name_is_said_to_be_one():
    """The MCP server's round r1204: the Data Leakage case's rm#2 showed a bare "0x11" as its media type."""
    from cdexp import ewf

    assert ewf.media_name(0x01) == "fixed disk" and ewf.media_name(0x03) == "optical disc"
    assert ewf.media_name(0x11).startswith("media type 0x11 (a value the EWF format's documentation does not name: "
                                           "written so by the acquiring tool; whether the device was removable or "
                                           "fixed is not recorded here")
    # r1205: the media flags beside it, as recorded (libewf's EWF format documentation)
    assert ewf.media_flags(0x03) == "a physical device; no write blocker recorded"
    assert ewf.media_flags(0x01) == "a logical one (not a physical device); no write blocker recorded"
    assert ewf.media_flags(0x0B) == "a physical device; Tableau write blocker used"
    assert ewf.media_flags(0x07) == "a physical device; FastBloc write blocker used"
    assert ewf.media_flags(0x23).endswith("flags 0x20 not named by the format's documentation")


def test_check_image_gives_the_medias_sha256_and_sha384():
    """The post-quantum evidence review (2026-12-11): E01 stores only MD5 and SHA-1. check-image computes the media's
    SHA-256 and SHA-384 in the same read, so a legacy image gains modern hashes when first checked."""
    from cdexp import ops

    disk = _open(["encase6-best.E01"])
    media = b"".join(disk.chunk_data(i) for i in range(len(disk.chunks)))[:disk.size]
    summary = ops.run_check_image(disk, None, lambda m: None).summary
    assert summary["sha256"] == hashlib.sha256(media).hexdigest()
    assert summary["sha384"] == hashlib.sha384(media).hexdigest()
    assert summary["md5"] == hashlib.md5(media).hexdigest() and summary["verified"] is True


def test_the_engineering_reviews_d526_cases(monkeypatch):
    """The engineering review's D-526 (2026-12-15), three parts:
    - a SMART set's later segments (X.s02, ...) were never found: segment_names knew E01, L01 and Ex01 only;
    - the HFS+ prefetch fetched every extent the volume header names (32-bit block counts times the block size), so a
      crafted header could make a cloud disk fetch terabytes; it stops at 256 MiB, as the APFS and UFS ones do;
    - an APFS snapshot (@snapN) opened with the volume's saved "password" only, so a volume unlocked by one of several
      passwords tried ("passwords") opened, and its snapshots did not."""
    import io
    import struct
    from types import SimpleNamespace

    from cdexp import disk as disk_module, planners

    assert ewf.segment_names("/x/case.s01")[:2] == ["case.s02", "case.s03"]

    header = bytearray(1536)
    header[1024:1026] = b"H+"
    struct.pack_into(">I", header, 1024 + 0x28, 4096)
    for fork in (0xC0, 0x110, 0x160):
        for n in range(8):
            struct.pack_into(">II", header, 1024 + fork + 16 + 8 * n, 1000 * (n + 1), 0xFFFFFFFF)
    fetched = []
    monkeypatch.setattr(planners, "_fetch", lambda fh, ranges: fetched.extend(ranges))
    total = planners.hfs_metadata(io.BytesIO(bytes(header)))
    assert total <= planners._HFS_MAX_BYTES and sum(n for _, n in fetched) <= planners._HFS_MAX_BYTES and fetched

    given = {}

    class FakeApfs:
        def __init__(self, fh, tree, password=None, snapshot=None):
            given["password"] = password

        def describe(self):
            return "APFS"

    base = SimpleNamespace(label="1:apfs0", tree="apfs:0", fh=None, offset=0, size=1)
    monkeypatch.setattr(disk_module, "volumes", lambda d, detect=False: [base])
    monkeypatch.setattr("cdexp.apple.ApfsFS", FakeApfs)
    disk_module.get_volume(object(), "1:apfs0@snap1", {"1:apfs0": {"passwords": ["first", "second"]}})
    assert given["password"] == ["first", "second"]
