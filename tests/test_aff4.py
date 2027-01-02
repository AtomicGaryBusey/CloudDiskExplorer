"""AFF4 (cdexp/aff4.py) on containers pyaff4 0.34 wrote (tests/fixtures/make-aff4.py: snappy, zlib and stored, with a
map laying the stream out of order among symbolic streams and a gap), every byte against the plan they were made
from, which pyaff4 reads back range by range the same. The AFF4 Canonical Reference Images (Evimetry) carry no licence,
so they are not here: with CDEXP_NETWORK_TESTS=1 they are fetched from their repository and checked by SHA-256
(tests/fixtures/aff4-reference.json), or CDEXP_AFF4_REFERENCE names a folder holding them (AFF4Std's files, Striped/
and PreStd/); then they are checked too, against pyaff4's reading of them and the hashes they store."""

import hashlib
import io
import json
import os
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest

from cdexp import aff4, cli, ops

FIXTURES = Path(__file__).parent / "fixtures"
SETS = {line.split()[2]: (line.split()[0], int(line.split()[1]))
        for line in (FIXTURES / "aff4-sets.txt").read_text(encoding="utf-8").splitlines()}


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


def test_a_zlib_chunk_whose_stream_does_not_end_is_refused(sets):
    """The zlib truncation audit (2026-10-24): a zlib chunk whose stream never ends (no final block, so no Adler-32)
    gave its 4,096 bytes as the chunk, with nothing checked. zlib.aff4's chunk 0 (255 bytes) is replaced by the same
    data sync-flushed, padded with empty stored blocks to the same length."""
    stream = "aff4://51000000-0000-4000-8000-000000000000"

    def unended(chunks: bytes) -> bytes:
        engine = zlib.compressobj()
        flushed = engine.compress(zlib.decompress(chunks[:255])) + engine.flush(zlib.Z_SYNC_FLUSH)
        flushed += b"\x00\x00\x00\xff\xff" * ((255 - len(flushed)) // 5)       # empty stored blocks: no output
        assert len(flushed) == 255
        return flushed + chunks[255:]

    disk = aff4.Aff4Disk(_rewritten(sets / "zlib.aff4", stream + "/00000000", unended), "unended")
    with pytest.raises(aff4.Aff4ReadError, match="chunk 0 does not decompress \\(zlib\\): cut short"):
        disk.read()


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


# The canonical reference images: each disk's SHA-256 as pyaff4 0.34 reads it
REFERENCE = os.environ.get("CDEXP_AFF4_REFERENCE")
PUBLISHED = json.loads((Path(__file__).parent / "fixtures" / "aff4-reference.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def reference():
    """The reference images' folder: CDEXP_AFF4_REFERENCE when it names one; else, with CDEXP_NETWORK_TESTS=1, the
    nine files fetched from their GitHub repository once per machine (25 MB, kept in CDEXP_AFF4_CACHE or
    cdexp-aff4-reference in the temporary folder), each checked by its SHA-256 (tests/fixtures/aff4-reference.json).
    The owner's choice, 2026-12-03: these tests skipped wherever nobody had copied the images by hand."""
    if REFERENCE:
        return Path(REFERENCE)
    if os.environ.get("CDEXP_NETWORK_TESTS") != "1":
        pytest.skip("the AFF4 reference images: set CDEXP_NETWORK_TESTS=1 to fetch them (25 MB), or "
                    "CDEXP_AFF4_REFERENCE to a folder holding them")
    import tempfile
    import urllib.request

    folder = Path(os.environ.get("CDEXP_AFF4_CACHE") or Path(tempfile.gettempdir()) / "cdexp-aff4-reference")
    for name, published in PUBLISHED["files"].items():
        path = folder / name
        if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == published["sha256"]:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(published["url"], timeout=120) as response:
            data = response.read()
        assert hashlib.sha256(data).hexdigest() == published["sha256"], f"{name} is not the file published"
        path.write_bytes(data)
    return folder
PYAFF4 = {"Base-Linear.aff4": "d7d6df4534f06568eb90a06e252592c9b79378b95bb9a7e01db3a388feda6c13",
          "Base-Linear-AllHashes.aff4": "d7d6df4534f06568eb90a06e252592c9b79378b95bb9a7e01db3a388feda6c13",
          "Base-Allocated.aff4": "c1c99315c2ff74e3f37247639e4f8bb2fb7c49ad09f9d6965ac567ce5e6e3c75",
          "Base-Linear-ReadError.aff4": "648d87d2e045334e750bda297f9c9a5f122b1c07ac673c16dcec46f5f18cd555",
          "Striped/Base-Linear_2.aff4": "d7d6df4534f06568eb90a06e252592c9b79378b95bb9a7e01db3a388feda6c13",
          # Evimetry 2.x, before the standard (pyaff4's legacy reading; it does not read the read-error one)
          "PreStd/Base-Linear.af4": "11cbe8247a032af9884a319c9eece74b8b2b7f5b468c7b1fb553d060cc7eafd9",
          "PreStd/Base-Allocated.af4": "c1adb3dd01eb0bb5932e0ba9f9f11f60c679e5503e830fe414294c7689e1c448"}


@pytest.mark.parametrize("name", sorted(PYAFF4))
def test_reference_images(env, name, reference):
    disk = cli.open_any(str(reference / name))
    h = hashlib.sha256()
    while block := disk.read(1 << 20):
        h.update(block)
    assert h.hexdigest() == PYAFF4[name] and disk.size == 268435456
    result = ops.run_check_image(disk, None, lambda m: None)
    assert result.summary["verified"] is True                       # every stream's stored hashes
    # and the hash-based imaging every reference image carries: each chunk, each stream's block hashes hash, the
    # map's hashes and the block-map hash (and the image's, built from it), as pyaff4's validator builds them
    checks = {k: v for k, v in result.summary.items() if k.endswith(" check")}
    assert any(k.endswith("block-map hash check") for k in checks) and any("block hashes check" in k for k in checks)
    assert all(v.startswith("matches") for v in checks.values())
    if not name.startswith("PreStd"):
        assert checks["image hash (block-map) check"] == "matches"
    disk.close()


def test_a_changed_chunk_or_map_fails_the_block_hashes(env, tmp_path, reference):
    """Base-Linear-AllHashes with one stored chunk's byte changed: that chunk's block hashes and the stream's hashes
    differ; with the map's mapPath changed (a member the reading does not use): its mapPathHash and mapHash differ."""
    src = reference / "Base-Linear-AllHashes.aff4"
    container = zipfile.ZipFile(src)
    disk = aff4.Aff4Disk(open(src, "rb"), "ref")
    stream = next(s for s in disk._all_streams() if isinstance(s, aff4._ImageStream))
    chunk = next(n for n in range(200) if stream.stored(n)[1] == stream.chunk)    # a chunk stored as it is
    at, _ = stream.stored(chunk)
    disk.close()
    changed = tmp_path / "chunk.aff4"
    data = bytearray(src.read_bytes())
    data[at + 100] ^= 0xFF
    changed.write_bytes(bytes(data))
    summary = ops.run_check_image(cli.open_any(str(changed)), None, lambda m: None).summary
    assert summary["verified"] is False
    assert any(k.endswith("block hashes check") and v.startswith("1 of 121 chunk(s)") for k, v in summary.items())
    path = next(i for i in container.infolist() if i.filename.endswith("/mapPath"))
    other = tmp_path / "map.aff4"
    with zipfile.ZipFile(other, "w") as out:
        for info in container.infolist():
            raw = container.read(info)
            out.writestr(info, raw[:-1] + bytes([raw[-1] ^ 1]) if info is path else raw)
        out.comment = container.comment
    summary = ops.run_check_image(cli.open_any(str(other)), None, lambda m: None).summary
    differs = {k for k, v in summary.items() if k.endswith(" check") and v.startswith("DIFFERS")}
    assert any(k.endswith("mapPathHash check") for k in differs) and any(k.endswith("mapHash check") for k in differs)
    # the block-map hash is built from the map hashes as stored (pyaff4's validator does the same), so a changed map
    # member shows in its own hash, not there
    assert not any(k.endswith("block-map hash check") for k in differs)
    assert summary["verified"] is False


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



def test_the_pre_standard_read_error_image_is_the_linear_one_but_where_it_was_unreadable(reference):
    """pyaff4 does not read Evimetry 2.x's UnreadableData: the read-error image is checked against the linear one
    of the same device instead, identical outside its 2 MiB the map marks unreadable, and its stream's stored hashes."""
    with open(reference / "PreStd/Base-Linear.af4", "rb") as fh:
        linear = aff4.Aff4Disk(fh, "linear").read()
    with open(reference / "PreStd/Base-Linear-ReadError.af4", "rb") as fh:
        disk = aff4.Aff4Disk(fh, "error")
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


def _check_summary(path, label) -> dict:
    """check-image's summary of the container at `path`, the container closed again (each test here left two or
    three open to the garbage collector)."""
    disk = aff4.Aff4Disk(open(path, "rb"), label)
    try:
        return ops.run_check_image(disk, None, lambda m: None).summary
    finally:
        disk.close()


def test_block_hashes_on_a_committed_container(sets, tmp_path):
    """Without the reference images, hash-based imaging on zlib.aff4: MD5 block hashes added as the standard stores
    them (each bevy's `NNNNNNNN.blockHash.md5`, the stream's `blockhash.md5` with a SHA-512 over them, the map's
    point, idx and path hashes and its block-map hash), checked; then a stored block hash changed, found."""
    src = zipfile.ZipFile(sets / "zlib.aff4")
    disk = aff4.Aff4Disk(open(sets / "zlib.aff4", "rb"), "zlib")
    stream = next(s for s in disk._all_streams() if isinstance(s, aff4._ImageStream))
    map_urn = next(u for u, n in disk.graph.items() if aff4.AFF4 + "Map" in aff4._types(n))
    total = -(-stream.size // stream.chunk)
    digests = [hashlib.md5(stream.chunk_data(n)).digest() for n in range(total)]
    disk.close()
    quoted = lambda urn: urn.replace(":", "%3A").replace("/", "%2F")      # noqa: E731
    members = {}
    for bevy in range(-(-total // stream.per_bevy)):
        members[f"{quoted(stream.urn)}/{bevy:08d}.blockHash.md5"] = b"".join(
            digests[bevy * stream.per_bevy:(bevy + 1) * stream.per_bevy])
    point = hashlib.sha512(src.read(f"{quoted(map_urn)}/map")).hexdigest()
    idx = hashlib.sha512(src.read(f"{quoted(map_urn)}/idx")).hexdigest()
    outer = hashlib.sha512(b"".join(digests))
    block_map = hashlib.sha512(outer.digest() + bytes.fromhex(point) + bytes.fromhex(idx)).hexdigest()
    extra = (f"\n<{stream.urn}/blockhash.md5> a aff4:BlockHashes ;\n"
             f'    aff4:hash "{outer.hexdigest()}"^^aff4:SHA512 .\n'
             f"<{map_urn}> aff4:mapPointHash \"{point}\"^^aff4:SHA512 ;\n"
             f'    aff4:mapIdxHash "{idx}"^^aff4:SHA512 ;\n'
             f'    aff4:blockMapHash "{block_map}"^^aff4:SHA512 ;\n'
             f"    aff4:dependentStream <{stream.urn}> .\n")

    def write(path, change=None):
        with zipfile.ZipFile(path, "w") as out:
            for info in src.infolist():
                raw = src.read(info)
                if info.filename == "information.turtle":
                    raw += extra.encode()
                out.writestr(info.filename, raw, compress_type=info.compress_type)
            for name, raw in members.items():
                out.writestr(name, change(name, raw) if change else raw)
            out.comment = src.comment
        return path

    good = write(tmp_path / "hashed.aff4")
    summary = _check_summary(good, "hashed")
    assert summary[f"{stream.urn} block hashes check"] == f"matches ({total} chunk(s) x 1 algorithm(s))"
    assert summary[f"{stream.urn} md5 block hashes hash check"] == "matches"
    assert summary[f"{map_urn} block-map hash check"] == "matches"
    assert summary[f"{map_urn} mapPointHash check"] == summary[f"{map_urn} mapIdxHash check"] == "matches"
    bad = write(tmp_path / "bad.aff4", lambda name, raw: raw[:16 * 3] + bytes(16) + raw[16 * 4:]
                if name.endswith("00000000.blockHash.md5") else raw)
    summary = _check_summary(bad, "bad")
    assert summary[f"{stream.urn} block hashes check"].startswith(f"1 of {total} chunk(s) differ")
    assert summary[f"{map_urn} block-map hash check"] == "matches"        # built from the data's digests, not stored
    src.close()


def test_a_map_member_is_hashed_in_pieces_within_its_cap(sets, tmp_path, monkeypatch):
    """The commit security review: check-image read a map's map, idx and mapPath members whole, up to 1 GiB each.
    They are hashed in pieces now, within the reader's caps: a mapPath past its cap is not checked, said so."""
    src = zipfile.ZipFile(sets / "zlib.aff4")
    disk = aff4.Aff4Disk(open(sets / "zlib.aff4", "rb"), "zlib")
    map_urn = next(u for u, n in disk.graph.items() if aff4.AFF4 + "Map" in aff4._types(n))
    disk.close()
    quoted = map_urn.replace(":", "%3A").replace("/", "%2F")
    path_bytes = b"x" * 5000
    extra = f'\n<{map_urn}> aff4:mapPathHash "{hashlib.sha512(path_bytes).hexdigest()}"^^aff4:SHA512 .\n'
    out_path = tmp_path / "path.aff4"
    with zipfile.ZipFile(out_path, "w") as out:
        for info in src.infolist():
            raw = src.read(info)
            out.writestr(info.filename, raw + extra.encode() if info.filename == "information.turtle" else raw,
                         compress_type=info.compress_type)
        out.writestr(f"{quoted}/mapPath", path_bytes)
        out.comment = src.comment
    summary = _check_summary(out_path, "p")
    assert summary[f"{map_urn} mapPathHash check"] == "matches"
    monkeypatch.setattr(aff4, "MAX_MAP_PATH", 4096)
    summary = _check_summary(out_path, "p")
    assert summary[f"{map_urn} mapPathHash check"].startswith("not checked (") and "more than 4096" in \
        summary[f"{map_urn} mapPathHash check"]
    src.close()


def test_image_block_map_hashes_in_several_algorithms_each_their_own_verdict(sets, tmp_path):
    """The engineering review's D-721 (2026-12-15): the image-level block-map hashes were taken whatever their
    algorithm: an unknown one raised KeyError and ended the check, and a second value in another algorithm was
    compared with a hash made in the first's, a false DIFFERS. Each is now made in its own algorithm, with a verdict
    of its own; an unknown one is said not checked."""
    src = zipfile.ZipFile(sets / "zlib.aff4")
    disk = aff4.Aff4Disk(open(sets / "zlib.aff4", "rb"), "zlib")
    stream = next(s for s in disk._all_streams() if isinstance(s, aff4._ImageStream))
    map_urn = next(u for u, n in disk.graph.items() if aff4.AFF4 + "Map" in aff4._types(n))
    image_urn = next(u for u, n in disk.graph.items() if aff4.AFF4 + "Image" in aff4._types(n)
                     and aff4.AFF4 + "Map" not in aff4._types(n))
    total = -(-stream.size // stream.chunk)
    digests = [hashlib.md5(stream.chunk_data(n)).digest() for n in range(total)]
    disk.close()
    quoted = lambda urn: urn.replace(":", "%3A").replace("/", "%2F")      # noqa: E731
    members = {f"{quoted(stream.urn)}/{b:08d}.blockHash.md5":
               b"".join(digests[b * stream.per_bevy:(b + 1) * stream.per_bevy])
               for b in range(-(-total // stream.per_bevy))}
    point = hashlib.sha512(src.read(f"{quoted(map_urn)}/map")).hexdigest()
    idx = hashlib.sha512(src.read(f"{quoted(map_urn)}/idx")).hexdigest()
    outer = hashlib.sha512(b"".join(digests))
    parts = outer.digest() + bytes.fromhex(point) + bytes.fromhex(idx)
    block_map = hashlib.sha512(parts).hexdigest()
    extra = (f"\n<{stream.urn}/blockhash.md5> a aff4:BlockHashes ;\n"
             f'    aff4:hash "{outer.hexdigest()}"^^aff4:SHA512 .\n'
             f"<{map_urn}> aff4:mapPointHash \"{point}\"^^aff4:SHA512 ;\n"
             f'    aff4:mapIdxHash "{idx}"^^aff4:SHA512 ;\n'
             f'    aff4:blockMapHash "{block_map}"^^aff4:SHA512 ;\n'
             f"    aff4:dependentStream <{stream.urn}> .\n"
             f'<{image_urn}> aff4:hash "{block_map}"^^aff4:blockMapHashSHA512 ;\n'
             f'    aff4:hash "{hashlib.md5(parts).hexdigest()}"^^aff4:blockMapHashMD5 ;\n'
             f'    aff4:hash "{"0" * 64}"^^aff4:blockMapHashWHIRLPOOL ;\n'
             f'    aff4:hash "{"1" * 128}"^^aff4:blockMapHashSHA512 ;\n'      # a wrong one, then a right one again
             f'    aff4:hash "{block_map.upper()}"^^aff4:blockMapHashSHA512 .\n')
    path = tmp_path / "several.aff4"
    with zipfile.ZipFile(path, "w") as out:
        for info in src.infolist():
            raw = src.read(info) + (extra.encode() if info.filename == "information.turtle" else b"")
            out.writestr(info.filename, raw, compress_type=info.compress_type)
        for name, raw in members.items():
            out.writestr(name, raw)
        out.comment = src.comment
    src.close()
    summary = _check_summary(path, "several")
    found = {k: v for k, v in summary.items() if k.startswith("image hash (block-map")}
    assert sum(v == "matches" for v in found.values()) == 3, found                 # SHA-512 twice and MD5
    assert any(v.startswith("not checked") and "WHIRLPOOL" in v for v in found.values()), found
    # our commit security review of d355197b: each value its own verdict, so a later "matches" hides no DIFFERS
    assert sum(v.startswith("DIFFERS") for v in found.values()) == 1 and len(found) == 5, found
    assert summary["verified"] is False
