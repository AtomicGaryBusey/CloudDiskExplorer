"""AFF4 (cdexp/aff4.py) on containers pyaff4 0.34 wrote (tests/fixtures/make-aff4.py: snappy, zlib and stored, with a
map laying the stream out of order among symbolic streams and a gap), every byte against the plan they were made
from, which pyaff4 reads back range by range the same. The AFF4 Canonical Reference Images (Evimetry) carry no licence,
so they are not here: with CDEXP_AFF4_REFERENCE naming a folder holding them (AFF4Std's files, Striped/ and Errata/),
they are checked too, against pyaff4's reading of them and the hashes they store."""

import hashlib
import io
import json
import os
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest

from cdexp import aff4, cli, ops

FIXTURES = Path(__file__).parent / "fixtures"
SETS = {line.split()[2]: (line.split()[0], int(line.split()[1]))
        for line in (FIXTURES / "aff4-sets.txt").read_text().splitlines()}


@pytest.fixture(scope="module")
def sets(tmp_path_factory):
    folder = tmp_path_factory.mktemp("aff4")
    with tarfile.open(FIXTURES / "aff4-sets.tar.gz") as tar:
        tar.extractall(folder, filter="data")
    return folder


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.mark.parametrize("name", ["snappy.aff4", "zlib.aff4", "stored.aff4"])
def test_containers_pyaff4_wrote(sets, name):
    disk = cli.open_any(str(sets / name))
    assert isinstance(disk, aff4.Aff4Disk)
    data = disk.read()
    assert (hashlib.sha256(data).hexdigest(), len(data)) == SETS[name]
    assert data[600000:600008] == b"a" * 8                               # aff4:SymbolicStream61
    assert data[700000:700007] == b"OWNUNKN"                             # UnknownData from target offset 123
    assert data[800000:800014] == b"UNREADABLEDATA"
    assert data[900000:1044480] == bytes(144480)                         # the gap: aff4:Zero
    disk.seek(1044480 - 3)                                               # a read across the gap's end
    assert disk.read(10) == bytes(3) + data[1044480:1044487]
    assert "by pyaff4 0.34" in disk.describe() and f"serial '{name[:-5].upper()}'" in disk.describe()
    disk.close()


def test_check_image_and_info(env, sets, capsys):
    with pytest.raises(SystemExit, match="did not verify"):          # nothing stored to verify against
        cli.main(["check-image", str(sets / "zlib.aff4"), "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["chunks checked"] == 32 and report["damaged chunks"] == 0
    assert report["stored hashes"].startswith("none") and report["verified"] is False   # pyaff4 stores none
    assert [(f["offset"], f["length"]) for f in report["findings"]] == [(800000, 3000)]
    cli.main(["info", str(sets / "zlib.aff4")])
    out = capsys.readouterr().out
    assert "serial number:    ZLIB" in out and "4096-byte chunks, zlib; no hash stored" in out


def _rewritten(path: Path, member: str, change) -> io.BytesIO:
    """A copy of a container with one stored member's bytes changed in place."""
    data = bytearray(path.read_bytes())
    with zipfile.ZipFile(path) as z:
        info = next(i for i in z.infolist() if aff4.unquote(i.filename) == member)
    name_len, extra_len = struct.unpack_from("<HH", data, info.header_offset + 26)
    at = info.header_offset + 30 + name_len + extra_len
    data[at:at + info.file_size] = change(bytes(data[at:at + info.file_size]))
    return io.BytesIO(bytes(data))


STREAM = "aff4://50000000-0000-4000-8000-000000000000"       # snappy.aff4's image stream


def test_a_damaged_chunk_is_an_error_and_a_check_image_finding(sets):
    fh = _rewritten(sets / "snappy.aff4", STREAM + "/00000000", lambda b: b"\xff" * 64 + b[64:])
    disk = aff4.Aff4Disk(fh, "damaged")
    with pytest.raises(aff4.Aff4ReadError, match="chunk 0 does not decompress"):
        disk.read()
    result = ops.run_check_image(disk, None, lambda m: None)
    assert result.summary["damaged chunks"] == 1 and result.summary["verified"] is False


def test_a_snappy_chunk_that_says_more_than_a_chunk_is_refused(sets):
    def bomb(b):                                           # the first chunk's length varint: 1 GiB
        return b"\x80\x80\x80\x80\x04" + b[5:]
    disk = aff4.Aff4Disk(_rewritten(sets / "snappy.aff4", STREAM + "/00000000", bomb), "bomb")
    disk.seek(200000)                                      # the map's range that starts at the stream's start
    with pytest.raises(aff4.Aff4ReadError, match="says 1073741824 bytes"):
        disk.read(4096)


def test_a_stream_no_container_holds_is_an_error_not_zeros(sets):
    data = bytearray((sets / "stored.aff4").read_bytes())
    with zipfile.ZipFile(io.BytesIO(bytes(data))) as z:
        turtle = z.read("information.turtle")
    gone = turtle.replace(b"52000000-0000-4000-8000-000000000000", b"5f000000-0000-4000-8000-000000000000")
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(bytes(data))) as z, zipfile.ZipFile(out, "w") as w:
        w.comment = z.comment
        for info in z.infolist():
            w.writestr(info, gone if info.filename == "information.turtle" else z.read(info))
    with pytest.raises(aff4.Aff4Error, match="not in any container of the set"):   # refused when opened
        aff4.Aff4Disk(io.BytesIO(out.getvalue()), "missing")


def test_a_map_that_names_itself_is_refused():
    graph = {"aff4://m": {aff4.RDF_TYPE: [aff4.AFF4 + "Map"]}}
    disk = aff4.Aff4Disk.__new__(aff4.Aff4Disk)
    disk.graph, disk._streams, disk.where = graph, {"aff4://m": None}, {}
    with pytest.raises(aff4.Aff4Error, match="names itself"):
        disk._stream("aff4://m")


def test_turtle():
    graph = aff4.parse_turtle('''@prefix : <aff4://vol> .
@prefix aff4: <http://aff4.org/Schema#> .
PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>
# a comment
<aff4://x> a aff4:ImageStream , aff4:Thing ;
    aff4:size "42"^^xsd:long ;
    aff4:chunkSize 4096 ;
    aff4:note "a \\"quoted\\" word\\n"@en ;
    aff4:long """two
lines""" ;
    aff4:stored : ;
    .
:  aff4:contains <aff4://x> .''')
    x = graph["aff4://x"]
    assert x[aff4.RDF_TYPE] == [aff4.AFF4 + "ImageStream", aff4.AFF4 + "Thing"]
    assert x[aff4.AFF4 + "size"] == ["42"] and x[aff4.AFF4 + "size"][0].datatype.endswith("#long")
    assert x[aff4.AFF4 + "chunkSize"][0].datatype.endswith("#integer")
    assert x[aff4.AFF4 + "note"] == ['a "quoted" word\n'] and x[aff4.AFF4 + "long"] == ["two\nlines"]
    assert x[aff4.AFF4 + "stored"] == ["aff4://vol"] and graph["aff4://vol"][aff4.AFF4 + "contains"] == ["aff4://x"]
    with pytest.raises(aff4.Aff4Error, match="blank nodes"):
        aff4.parse_turtle("<aff4://x> <http://p> [ <http://q> 1 ] .")
    with pytest.raises(aff4.Aff4Error, match="not declared"):
        aff4.parse_turtle("<aff4://x> nope:p 1 .")


def test_not_aff4():
    assert not aff4.is_aff4(io.BytesIO(b"PK\x03\x04" + bytes(26) + b"other"))
    plain = io.BytesIO()
    with zipfile.ZipFile(plain, "w") as z:
        z.writestr("readme.txt", "hi")
    assert not aff4.is_aff4(plain)
    assert aff4.sibling_names("Base-Linear_2.aff4")[:2] == ["Base-Linear_1.aff4", "Base-Linear_3.aff4"]
    assert aff4.sibling_names("plain.aff4") == []


# The canonical reference images, where they are here: each disk's SHA-256 as pyaff4 0.34 reads it
REFERENCE = os.environ.get("CDEXP_AFF4_REFERENCE")
PYAFF4 = {"Base-Linear.aff4": "d7d6df4534f06568eb90a06e252592c9b79378b95bb9a7e01db3a388feda6c13",
          "Base-Linear-AllHashes.aff4": "d7d6df4534f06568eb90a06e252592c9b79378b95bb9a7e01db3a388feda6c13",
          "Base-Allocated.aff4": "c1c99315c2ff74e3f37247639e4f8bb2fb7c49ad09f9d6965ac567ce5e6e3c75",
          "Base-Linear-ReadError.aff4": "648d87d2e045334e750bda297f9c9a5f122b1c07ac673c16dcec46f5f18cd555",
          "Striped/Base-Linear_2.aff4": "d7d6df4534f06568eb90a06e252592c9b79378b95bb9a7e01db3a388feda6c13",
          # Evimetry 2.x, before the standard (pyaff4's legacy reading; it does not read the read-error one)
          "PreStd/Base-Linear.af4": "11cbe8247a032af9884a319c9eece74b8b2b7f5b468c7b1fb553d060cc7eafd9",
          "PreStd/Base-Allocated.af4": "c1adb3dd01eb0bb5932e0ba9f9f11f60c679e5503e830fe414294c7689e1c448"}


@pytest.mark.skipif(not REFERENCE, reason="CDEXP_AFF4_REFERENCE: the AFF4 reference images' folder")
@pytest.mark.parametrize("name", sorted(PYAFF4))
def test_reference_images(env, name):
    disk = cli.open_any(str(Path(REFERENCE) / name))
    h = hashlib.sha256()
    while block := disk.read(1 << 20):
        h.update(block)
    assert h.hexdigest() == PYAFF4[name] and disk.size == 268435456
    result = ops.run_check_image(disk, None, lambda m: None)
    assert result.summary["verified"] is True                       # every stream's stored hashes
    disk.close()


def test_prefetch_names_the_stored_chunks_a_range_needs(sets):
    """A remote container's fetches are batched: the chunks behind a disk range, as (file offset, length) spans."""
    class Remote(io.BytesIO):
        asked: list = []

        def prefetch_ranges(self, spans, progress=None):
            self.asked.extend(spans)
            return len(spans)

    disk = aff4.Aff4Disk(Remote((sets / "snappy.aff4").read_bytes()), "remote")
    stream = disk.data.targets[0]
    assert disk.prefetch_ranges([(200000, 3 * 4096)]) == 3                # stream bytes 0 to 12 KiB: chunks 0-2
    assert Remote.asked == [stream.stored(0), stream.stored(1), stream.stored(2)]
    Remote.asked.clear()
    assert disk.prefetch_ranges([(600000, 5000), (900000, 1000)]) == 0   # symbolic and the gap: nothing stored


# The commit security review (2026-10-24), each with a test that fails on the code before it

def test_a_snappy_length_longer_than_five_bytes_is_read_whole(sets):
    """The cap read at most 5 bytes of the length dissect decodes up to: a 6-byte one passed it."""
    def long(b):
        return b"\x80\x80\x80\x80\x80\x01" + b[6:]       # 2**35, in 6 bytes
    disk = aff4.Aff4Disk(_rewritten(sets / "snappy.aff4", STREAM + "/00000000", long), "long")
    disk.seek(200000)
    with pytest.raises(aff4.Aff4ReadError, match="says 34359738368 bytes"):
        disk.read(4096)


def test_map_and_index_members_are_sized_before_they_are_read(sets, monkeypatch):
    monkeypatch.setattr(aff4, "MAX_MAP_ENTRIES", 2)
    with pytest.raises(aff4.Aff4Error, match="its map is 196 bytes, more than this reads"):
        aff4.Aff4Disk(io.BytesIO((sets / "snappy.aff4").read_bytes()), "big map")
    monkeypatch.undo()
    disk = aff4.Aff4Disk(io.BytesIO((sets / "snappy.aff4").read_bytes()), "big index")
    stream = disk.data.targets[0]
    stream.per_bevy = 1                                   # the index holds 8 entries: more than one chunk needs
    with pytest.raises(aff4.Aff4ReadError, match="index is 96 bytes, more than 1 chunks need"):
        stream.stored(0)


def test_bevy_indexes_are_kept_within_a_byte_budget(sets, monkeypatch):
    monkeypatch.setattr(aff4, "INDEX_CACHE", 100)          # less than two of the fixture's 96-byte indexes
    disk = aff4.Aff4Disk(io.BytesIO((sets / "snappy.aff4").read_bytes()), "budget")
    disk.read()
    assert len(disk._indexes) == 1 and disk._indexed == 96


def test_a_member_read_is_bounded_by_its_limit_itself(sets):
    """The commit security review (2): the read itself is held to the member's limit, not only the declared size
    checked before it. (zipfile also stops at the declared size, then fails the CRC: measured, so the declared-size
    check already held; this bound does not lean on that.)"""
    container = aff4._Container(io.BytesIO((sets / "snappy.aff4").read_bytes()), "bounded")
    whole = container.read("information.turtle")
    assert container.read("information.turtle", len(whole)) == whole
    with pytest.raises(aff4.Aff4ReadError, match=f"is more than {len(whole) - 1} bytes"):
        container.read("information.turtle", len(whole) - 1)



@pytest.mark.skipif(not REFERENCE, reason="CDEXP_AFF4_REFERENCE: the AFF4 reference images' folder")
def test_the_pre_standard_read_error_image_is_the_linear_one_but_where_it_was_unreadable():
    """pyaff4 does not read Evimetry 2.x's UnreadableData: the read-error image is checked against the linear one
    of the same device instead, identical outside its 2 MiB the map marks unreadable, and its stream's stored hashes."""
    linear = aff4.Aff4Disk(open(Path(REFERENCE) / "PreStd/Base-Linear.af4", "rb"), "linear").read()
    disk = aff4.Aff4Disk(open(Path(REFERENCE) / "PreStd/Base-Linear-ReadError.af4", "rb"), "error")
    data = disk.read()
    gaps = [(e[0], e[1]) for e in disk.data.entries if disk.data.targets[e[3]].urn.endswith("UnreadableData")]
    assert sum(n for _, n in gaps) == 2 << 20
    kept = bytearray(data)
    for at, n in gaps:
        assert data[at:at + 14] == b"UNREADABLEDATA"
        kept[at:at + n] = linear[at:at + n]
    assert bytes(kept) == linear
    assert ops.run_check_image(disk, None, lambda m: None).summary["verified"] is True


def test_pre_standard_names_index_and_symbolic_streams():
    """Evimetry 2.x (the afflib.org/2009 namespace): its names read as the standard's, its bevy index of 32-bit
    offsets from the second chunk on, and its symbolic streams' two spellings."""
    pre = aff4.PRESTD
    graph = aff4._from_prestd({"aff4://m": {aff4.RDF_TYPE: [pre + "map", pre + "Image"], pre + "size": ["9"]},
                               "aff4://s": {aff4.RDF_TYPE: [pre + "stream"], pre + "chunk_size": ["32768"],
                                            pre + "CompressionMethod": ["http://code.google.com/p/snappy/"]}})
    assert graph["aff4://m"][aff4.RDF_TYPE] == [aff4.AFF4 + "Map", aff4.AFF4 + "Image"]
    assert graph["aff4://s"][aff4.AFF4 + "chunkSize"] == ["32768"] and aff4.AFF4 + "compressionMethod" in \
        graph["aff4://s"]
    index = aff4._prestd_index(struct.pack("<2I", 100, 250), 400)
    assert [aff4.INDEX_ENTRY.unpack_from(index, i * 12) for i in range(3)] == [(0, 100), (100, 150), (250, 150)]
    assert aff4._Symbolic(pre + "FF").read(0, 3) == b"\xff" * 3
    assert aff4._Symbolic("http://afflib.org/2012/SymbolicStream#61").read(0, 2) == b"aa"
    assert aff4._Symbolic(pre + "UnreadableData").read(0, 14) == b"UNREADABLEDATA"
