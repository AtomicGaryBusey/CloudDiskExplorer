"""AFF4 logical images (AFF4-L; cdexp/aff4.py's Aff4LogicalImage, archive/aff4l.py) on the containers pyaff4 0.34
wrote (tests/fixtures/make-aff4-logical.py): one storing each file as a zip member or an ImageStream, one hash-based
(each file a Map over blocks named by their SHA-512), every file against what pyaff4 reads back."""

import gc
import hashlib
import io
import json
import re
import tarfile
import zipfile
from pathlib import Path

import pytest

from cdexp import aff4, cli
from cdexp.archive import ArchiveError, open_archive, recognize
from cdexp.archive.aff4l import xsd_time

FIXTURES = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIXTURES / "aff4-logical.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    folder = tmp_path_factory.mktemp("aff4l")
    with tarfile.open(FIXTURES / "aff4-logical.tar.gz") as tar:
        tar.extractall(folder, filter="data")
    return folder


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.mark.parametrize("name", ["plain.aff4", "hashed.aff4"])
def test_every_file_reads_as_pyaff4_reads_it(made, name):
    with open(made / name, "rb") as fh:
        assert recognize(fh) == "aff4l"
        fs = open_archive(fh)
        by_name = {m.stored: m for m in fs.members()}
        assert set(by_name) == set(EXPECTED[name]) | {"/docs/empty folder"}
        for original, want in EXPECTED[name].items():
            member = by_name[original]
            data = fs.open(member).read()
            assert (len(data), hashlib.sha256(data).hexdigest()) == (want["size"], want["sha256"]), original
            assert member.mtime == xsd_time(want["lastWritten"])[0] and member.btime == xsd_time(want["birthTime"])[0]
            assert (member.ctime is None) == ("recordChanged" not in want)
        paths = {m.path: m for m in fs.entries()}
        assert paths["/docs/empty folder"].kind == "dir"
        assert paths["/Users/alice/Desktop/plan.docx"].info["note"] == "stored with drive C:"   # a Windows path
        assert paths["/fileserver/share/list.csv"].info["note"] == "a UNC path (\\\\server\\share)"
        assert paths["/information.turtle"].stored == "information.turtle"   # pyaff4 names it by a random URN
        expected_kind = "zip segment" if name == "plain.aff4" else "Map"
        assert paths["/docs/report.txt"].info["method"] == expected_kind
        if name == "plain.aff4":
            assert paths["/big/log.txt"].info["method"] == "ImageStream"          # more than 1 MiB
        member = paths["/big/log.txt"]
        stream = fs.open(member)
        stream.seek(1_000_003)
        assert stream.read(30) == fs.open(member).read()[1_000_003:1_000_033]   # a read across blocks
        assert "AFF4 logical image (AFF4-L, version 1.1, by pyaff4; 9 file(s))" in fs.describe()


def test_a_logical_container_opens_as_a_volume_not_a_disk(env, made, capsys):
    """Its files are not a disk: Aff4Disk refuses it by name (the hash-based kind's files are aff4:Image and
    aff4:Map too, and were taken for one), and the open leaves the caller's file open for the volume's listing."""
    for name in ("plain.aff4", "hashed.aff4"):
        with open(made / name, "rb") as fh:
            with pytest.raises(aff4.Aff4Logical):
                aff4.Aff4Disk(fh, name)
            gc.collect()                    # the half-made disk's finalizer must not close fh
            assert not fh.closed
        cli.main(["cat", str(made / name), "/docs/notes über 日本.txt"])
        assert capsys.readouterr().out == "notes, für später\n" * 3
    cli.main(["info", str(made / "hashed.aff4")])
    assert "AFF4 logical image (AFF4-L)" in capsys.readouterr().out


def test_check_archive_checks_recorded_hashes_and_hash_named_blocks(env, made, capsys):
    """plain.aff4 records hashes for three files (one wrong on purpose); hashed.aff4 names every block by its
    SHA-512, so all its files are checked."""
    for name, summary in (("plain.aff4", "9 checked: 3 ok, 1 bad, 0 warning, 5 unchecked"),
                          ("hashed.aff4", "9 checked: 8 ok, 1 bad, 0 warning, 0 unchecked")):
        with pytest.raises(SystemExit, match="1 member"):
            cli.main(["check-archive", str(made / name)])
        out = capsys.readouterr()
        text = out.out + out.err
        assert summary in text and "[bad] /information.turtle: its recorded md5 does not match" in text


def test_a_block_that_is_not_what_its_hash_names_is_bad(env, made, tmp_path, capsys):
    """Point one block's aff4:dataStream at another block's bytes: its file fails the check."""
    src = zipfile.ZipFile(made / "hashed.aff4")
    turtle = src.read("information.turtle").decode()
    lines = turtle.splitlines()
    blocks = [n for n, line in enumerate(lines) if line.startswith("<aff4:sha512:") and "aff4:dataStream" in line]
    first, second = lines[blocks[0]], lines[blocks[1]]
    lines[blocks[0]] = first.split(" aff4:dataStream ")[0] + " aff4:dataStream " + second.split(" aff4:dataStream ")[1]
    bad = tmp_path / "tampered.aff4"
    with zipfile.ZipFile(bad, "w") as out:
        for info in src.infolist():
            data = "\n".join(lines).encode() if info.filename == "information.turtle" else src.read(info)
            out.writestr(info, data)
        out.comment = src.comment
    with pytest.raises(SystemExit):
        cli.main(["check-archive", str(bad)])
    out = capsys.readouterr()
    assert "block(s) do not match the SHA-512 they are named by" in out.out + out.err


def test_xsd_times():
    assert xsd_time("2021-03-14T09:28:53+10:00") == (1615678133 * 10 ** 9, "+10:00")
    assert xsd_time("2021-03-13T23:28:53Z") == (1615678133 * 10 ** 9, "Z")
    assert xsd_time("2021-03-13T23:28:53.123456789-00:30")[0] == (1615678133 + 1800) * 10 ** 9 + 123456789
    assert xsd_time("2021-03-13T23:28:53") == (1615678133 * 10 ** 9, None)
    assert xsd_time("yesterday") == (None, None) and xsd_time("2021-02-30T00:00:00Z") == (None, None)


def test_zip_segments_stored_or_deflated_and_an_empty_map(made, tmp_path):
    """A zip segment stored (read in place) reads as one deflated does; a size the turtle gives that its member
    does not hold is a caution, not a silent cut."""
    src = zipfile.ZipFile(made / "plain.aff4")
    stored = tmp_path / "stored.aff4"
    with zipfile.ZipFile(stored, "w") as out:
        for info in src.infolist():
            data = src.read(info)
            if info.filename == "/docs/report.txt":
                info.compress_type = zipfile.ZIP_STORED
            if info.filename == "information.turtle":
                data = data.replace(b'aff4:originalFileName "/copies/one.bin"^^xsd:string ;\n    aff4:recordChanged '
                                    b'"2021-03-14T09:32:53+10:00"^^xsd:dateTime ;\n    aff4:size 70000',
                                    b'aff4:originalFileName "/copies/one.bin"^^xsd:string ;\n    aff4:recordChanged '
                                    b'"2021-03-14T09:32:53+10:00"^^xsd:dateTime ;\n    aff4:size 70001')
                assert b"aff4:size 70001" in data
            out.writestr(info, data)
        out.comment = src.comment
    with open(stored, "rb") as fh:
        fs = open_archive(fh)
        paths = {m.path: m for m in fs.entries()}
        assert fs.open(paths["/docs/report.txt"]).read() == b"the quarterly report\n" * 40
        member = paths["/copies/one.bin"]
        assert len(fs.open(member).read()) == 70000
        assert member.info["caution"] == "aff4:size says 70001 bytes, its zip member holds 70000"


def test_not_logical():
    plain = io.BytesIO()
    with zipfile.ZipFile(plain, "w") as z:
        z.writestr("readme.txt", "hi")
    assert recognize(plain) == "zip" and not aff4.is_logical(plain)


def _rewritten(made, tmp_path, name, change, member_flags=None):
    """A copy of a fixture with its turtle changed by `change`, and members' flag bits set by member_flags."""
    src = zipfile.ZipFile(made / name)
    out_path = tmp_path / ("changed-" + name)
    with zipfile.ZipFile(out_path, "w") as out:
        for info in src.infolist():
            data = src.read(info)
            if info.filename == "information.turtle":
                data = change(data.decode()).encode()
            out.writestr(info, data)
        out.comment = src.comment
    if member_flags:
        raw = bytearray(out_path.read_bytes())
        for info in zipfile.ZipFile(out_path).infolist():
            if info.filename in member_flags:
                raw[info.header_offset + 6] |= member_flags[info.filename]          # the local header's flags
                at = raw.find(b"PK\x01\x02")
                while at >= 0:                                                     # and the central directory's
                    if raw[at + 46:at + 46 + len(info.filename.encode())] == info.filename.encode():
                        raw[at + 8] |= member_flags[info.filename]
                        break
                    at = raw.find(b"PK\x01\x02", at + 4)
        out_path.write_bytes(bytes(raw))
    return out_path


def test_hash_nodes_name_only_slices_so_they_cannot_chain(made, tmp_path):
    """The commit security review: a block's aff4:dataStream naming another hash node was followed, so a chain of
    them thousands long passed Python's recursion limit. Only a slice of an ImageStream is taken."""
    def chain(turtle):
        lines = turtle.splitlines()
        k = next(n for n, line in enumerate(lines) if line.startswith("<aff4:sha512:") and "aff4:dataStream" in line)
        head, _, rest = lines[k].partition(" aff4:dataStream ")
        extra = [f"<aff4:sha512:link{n}> aff4:dataStream <aff4:sha512:link{n + 1}> ." for n in range(5000)]
        extra.append(f"<aff4:sha512:link5000> aff4:dataStream {rest}")
        lines[k] = head + " aff4:dataStream <aff4:sha512:link0> ."
        return "\n".join(lines + extra) + "\n"
    with open(_rewritten(made, tmp_path, "hashed.aff4", chain), "rb") as fh:
        image = aff4.Aff4LogicalImage(fh, "chain")
        failures = []
        for item in image.items:
            try:
                image.open(item["urn"])
            except aff4.Aff4Error as exc:
                failures.append(str(exc))
        assert any("is not a slice of a stream" in f for f in failures)


def test_a_block_longer_than_a_chunk_is_refused(made, tmp_path):
    """The commit security review: a slice of any length was taken, and check-archive read each whole into memory;
    a block is at most a chunk (MAX_CHUNK)."""
    def huge(turtle):
        turtle = turtle.replace("aff4:size 1507328 .", "aff4:size 9000000000 .")       # the block store
        return re.sub(r"\[0x0:0x8000\]", "[0x0:0x40000000]", turtle, count=1)
    with open(_rewritten(made, tmp_path, "hashed.aff4", huge), "rb") as fh:
        image = aff4.Aff4LogicalImage(fh, "huge")
        failures = []
        for item in image.items:
            try:
                image.open(item["urn"])
            except aff4.Aff4Error as exc:
                failures.append(str(exc))
        assert any("longer than a block this reads" in f for f in failures)


def test_a_large_deflated_segment_is_read_forward_not_reopened(made, monkeypatch):
    """The commit security review: past MAX_SEGMENT_HELD a deflated member was reopened and decompressed from its
    start for every read, quadratic over the file; it is kept open and read forward."""
    monkeypatch.setattr(aff4, "MAX_SEGMENT_HELD", 0)
    opened = []
    real_open = zipfile.ZipFile.open

    def counting(self, *args, **kwargs):
        opened.append(args[0])
        return real_open(self, *args, **kwargs)
    monkeypatch.setattr(zipfile.ZipFile, "open", counting)
    with open(made / "plain.aff4", "rb") as fh:
        fs = open_archive(fh)
        member = next(m for m in fs.entries() if m.path == "/copies/one.bin")
        stream = fs.open(member)
        data = b"".join(iter(lambda: stream.read(1000), b""))
    assert len(data) == 70000
    assert sum(1 for o in opened if getattr(o, "filename", o) == "/copies/one.bin") == 1


def test_an_encrypted_member_is_an_error_not_a_crash(made, tmp_path):
    """The commit security review: zipfile raises RuntimeError for an encrypted member, which went uncaught."""
    path = _rewritten(made, tmp_path, "plain.aff4", lambda t: t, member_flags={"/docs/report.txt": 1})
    with open(path, "rb") as fh:
        fs = open_archive(fh)
        member = next(m for m in fs.entries() if m.path == "/docs/report.txt")
        with pytest.raises(ArchiveError, match="not read"):
            fs.open(member).read()


def test_a_slice_of_a_slice_is_refused_without_recursing(made):
    """The commit security review (second): the greedy base of <stream[0x..:0x..]> was a slice itself and was opened
    to see, recursing once per suffix; a base holds no brackets and must be typed aff4:ImageStream first."""
    with open(made / "hashed.aff4", "rb") as fh:
        image = aff4.Aff4LogicalImage(fh, "nested")
        with pytest.raises(aff4.Aff4Error):
            image._stream("aff4://x" + "[0x0:0x1]" * 5000)
        stream = next(u for u, n in image.graph.items() if aff4.AFF4 + "ImageStream" in aff4._types(n))
        with pytest.raises(aff4.Aff4Error, match="other than an ImageStream"):
            image._stream("aff4://nothing-typed[0x0:0x1]")
        assert image._stream(stream + "[0x0:0x10]").size == 0x10


def test_only_slices_are_checked_as_hash_named_blocks(made):
    """The commit security review (second): a map target named like a block (aff4:sha512:...) but a whole stream
    was read into memory by check-archive; only a slice (at most a chunk) is checked."""
    with open(made / "hashed.aff4", "rb") as fh:
        image = aff4.Aff4LogicalImage(fh, "store")
        item = next(i for i in image.items if i["name"] == "/copies/one.bin")     # no hashes recorded
        found = image.open(item["urn"])
        store = found.targets[0].base                       # the shared block store: an ImageStream
        reads = []
        real = store.read
        store.read = lambda offset, length: reads.append(length) or real(offset, length)
        found.targets[0] = store                            # a "block" that is the whole store
        assert image.verify(item["urn"], item) == (True, "2 block(s) match the SHA-512 they are named by")  # of 3
        assert not reads or max(reads) <= aff4.MAX_CHUNK
