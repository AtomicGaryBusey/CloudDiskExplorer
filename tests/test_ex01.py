"""EWF2 (Ex01) images: cdexp/ewf2.py, on sets libewf 20260924's ewfacquire wrote (tests/fixtures/make-ex01.sh): one
compressed in two segment files with MD5 and SHA-1, one stored, one of 4096-byte sectors; between them every chunk
kind (compressed, stored with an Adler-32, pattern fill). Each disk against its SHA-256 as made."""

import hashlib
import io
import shutil
import struct
import tarfile
import zlib
from pathlib import Path

import pytest

from cdexp import cli, ewf, ewf2
from test_gui import env, server  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
SETS = {line.split()[2]: (line.split()[0], int(line.split()[1]), int(line.split()[3]))
        for line in (FIXTURES / "ex01-sets.txt").read_text(encoding="utf-8").splitlines()}


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    folder = tmp_path_factory.mktemp("ex01")
    with tarfile.open(FIXTURES / "ex01-sets.tar.gz") as tar:
        tar.extractall(folder, filter="data")
    return folder


@pytest.mark.parametrize("name", sorted(SETS))
def test_each_set_reads_as_it_was_made(made, name):
    disk = cli.open_any(str(made / f"{name}.Ex01"))              # the later segments found beside the first
    assert isinstance(disk, ewf2.Ewf2Disk)
    data = disk.read()
    sha256, size, segments = SETS[name]
    assert (hashlib.sha256(data).hexdigest(), len(data)) == (sha256, size)
    e = disk.evidence
    assert e.segments == segments and e.md5 == hashlib.md5(data).hexdigest()
    assert e.details["case number"] == "CASE-7" and e.details["evidence number"] == f"EV-{name}"
    assert e.details["description"] == "an Ex01 test disk" and e.details["acquired"].endswith(" UTC")
    assert disk.describe().startswith(f"EnCase image (EWF2 Ex01, {segments} segment file")
    if name == "deflate":
        assert e.sha1 == hashlib.sha1(data).hexdigest()
    if name == "sector4k":
        assert e.media.bytes_per_sector == 4096 and disk.chunk_size == 128 << 10
    disk.seek(size - 30)                                          # across the short last chunk to the end
    assert disk.read(100) == data[-30:]
    disk.close()


def test_check_image_and_info(env, made, capsys):  # noqa: F811
    cli.main(["check-image", str(made / "deflate.Ex01")])
    out = capsys.readouterr().out
    assert "md5 check: matches" in out and "sha1 check: matches" in out and "verified: True" in out
    cli.main(["info", str(made / "deflate.Ex01")])
    assert "EWF2 Ex01, 2 segment files" in capsys.readouterr().out


def _copy(made, tmp_path, names):
    for n in names:
        shutil.copy(made / n, tmp_path / n)
    return tmp_path


def test_a_missing_segment_or_a_segment_of_another_set_is_refused(env, made, tmp_path):  # noqa: F811
    one = tmp_path / "one"
    one.mkdir()
    _copy(made, one, ["deflate.Ex01"])
    with pytest.raises(SystemExit, match="segment 2 is missing"):
        cli.main(["info", str(one / "deflate.Ex01")])
    two = tmp_path / "two"
    two.mkdir()
    _copy(made, two, ["deflate.Ex01"])
    shutil.copy(made / "stored.Ex01", two / "deflate.Ex02")       # another set's first segment in its place
    with pytest.raises(SystemExit, match="is segment 1 of its set, not 2"):
        cli.main(["info", str(two / "deflate.Ex01")])
    shutil.copy(made / "deflate.Ex02", two / "deflate.Ex02")
    _patch(two / "deflate.Ex02", 16, bytes(range(1, 17)))       # another set's GUID (libewf writes zeros)
    with pytest.raises(SystemExit, match="belongs to another image"):
        cli.main(["info", str(two / "deflate.Ex01")])


def _descriptors(path):
    """(offset, type, flags, previous, data size) of each section descriptor, last first."""
    data = path.read_bytes()
    out, at = [], len(data) - 64
    while True:
        kind, flags, previous, size = struct.unpack_from("<IIQQ", data, at)
        out.append((at, kind, flags, previous, size))
        if not previous:
            return out
        at = previous


def _patch(path, offset, raw):
    with open(path, "r+b") as fh:
        fh.seek(offset)
        fh.write(raw)


def test_damage_is_an_error_never_other_bytes(made, tmp_path):
    """A stored chunk that fails its Adler-32 and a compressed one that does not inflate are read errors; a section
    descriptor that fails its checksum stops the open."""
    path = _copy(made, tmp_path, ["stored.Ex01"]) / "stored.Ex01"
    disk = ewf2.Ewf2Disk([open(path, "rb")], [str(path)])
    stored = next(i for i, c in enumerate(disk.chunks) if c.checksummed)
    at = disk.chunks[stored].offset + 100
    disk.close()
    raw = path.read_bytes()
    _patch(path, at, bytes([raw[at] ^ 0xFF]))
    disk = ewf2.Ewf2Disk([open(path, "rb")], [str(path)])
    with pytest.raises(ewf.EwfReadError, match="fails its Adler-32"):
        disk.chunk_data(stored)
    disk.close()
    first = _copy(made, tmp_path, ["deflate.Ex01"]) / "deflate.Ex01"
    disk = ewf2.Ewf2Disk([open(first, "rb"), open(made / "deflate.Ex02", "rb")], [str(first), "deflate.Ex02"])
    packed = next(i for i, c in enumerate(disk.chunks) if c.compressed and c.pattern is None and c.segment == 0)
    at = disk.chunks[packed].offset + 10
    disk.close()
    raw = first.read_bytes()
    _patch(first, at, bytes([raw[at] ^ 0xFF]))
    disk = ewf2.Ewf2Disk([open(first, "rb"), open(made / "deflate.Ex02", "rb")], [str(first), "deflate.Ex02"])
    with pytest.raises(ewf.EwfReadError):
        disk.chunk_data(packed)
    disk.close()
    _patch(first, _descriptors(first)[1][0] + 20, b"\xff")       # the hash section's descriptor
    with pytest.raises(ewf.EwfError, match="fails its checksum"):
        ewf2.Ewf2Disk([open(first, "rb"), open(made / "deflate.Ex02", "rb")], [str(first), "deflate.Ex02"])


def test_encrypted_and_logical_are_refused_by_name(made, tmp_path):
    path = _copy(made, tmp_path, ["stored.Ex01"]) / "stored.Ex01"
    at, kind, flags, _, _ = next(d for d in _descriptors(path) if d[1] == 4)      # a sector table
    raw = bytearray(path.read_bytes()[at:at + 64])
    struct.pack_into("<I", raw, 4, flags | 2)                                      # ENCRYPTED
    struct.pack_into("<I", raw, 60, zlib.adler32(bytes(raw[:60])))
    _patch(path, at, bytes(raw))
    with pytest.raises(ewf.EwfError, match="an encrypted EWF2 image"):
        ewf2.Ewf2Disk([open(path, "rb")], [str(path)])
    logical = tmp_path / "files.Lx01"
    logical.write_bytes(b"LEF2\r\n\x81\x00" + (made / "stored.Ex01").read_bytes()[8:])
    with open(logical, "rb") as fh:
        assert "logical evidence file (Lx01)" in ewf.refusal(fh)


def test_segment_names():
    assert [ewf2.segment_extension(n) for n in (2, 99, 100, 101, 775, 776, 2127)] == \
        ["Ex02", "Ex99", "ExAA", "ExAB", "ExZZ", "EyAA", "EzZZ"]
    assert ewf2.segment_extension(100, "ex") == "exaa"
    with pytest.raises(ewf.EwfError):
        ewf2.segment_extension(2128)
    assert ewf.segment_names("/x/disk.Ex01")[:2] == ["disk.Ex02", "disk.Ex03"]
    assert ewf.segment_names("/x/disk.E01")[:1] == ["disk.E02"]


def test_gui_opens_an_ex01(made, env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "gui-ex01", "url": str(made / "deflate.Ex01")}, expect=201)
    body = server.json("GET", "/api/disks/gui-ex01")
    assert body["size"] == SETS["deflate"][1]


def test_a_device_information_section_cut_short_is_refused():
    """The zlib truncation audit (2026-10-24): an EWF2 device information section (the image's geometry) whose stream
    was cut short gave the values from part of the object, with no error."""
    text = "1\nmain\nsn\tts\tbp\nSERIAL\t2880\t512\n\n".encode("utf-16-le")
    for stream, ok in ((zlib.compress(text), True), (zlib.compress(text)[:-4], False)):
        section = ewf2.Section(kind=1, flags=0, descriptor=0, data=0, size=len(stream), padding=0)
        if ok:
            assert ewf2._object(io.BytesIO(stream), section, 1)["ts"] == "2880"
        else:
            with pytest.raises(ewf.EwfError, match="device information is cut short"):
                ewf2._object(io.BytesIO(stream), section, 1)


def test_a_forged_acquisition_time_does_not_keep_the_image_from_opening(env, made, monkeypatch, capsys):  # noqa: F811
    """A number no clock holds (the time was made a date with no guard, and the whole image was refused)."""
    real = ewf2._object
    monkeypatch.setattr(ewf2, "_object", lambda *a: {**real(*a), "tt": "9" * 20, "at": "\u00b2"})
    cli.main(["info", str(made / "deflate.Ex01")])
    assert "9" * 20 + " s since 1970 (out of range)" in capsys.readouterr().out
