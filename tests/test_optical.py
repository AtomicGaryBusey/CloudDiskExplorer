"""Optical disc images: ISO 9660 with Joliet and Rock Ridge (pycdlib), and UDF (cdexp/udf.py).

Fixtures from tests/fixtures/make-optical.sh: a macOS hybrid (UDF + Joliet + ISO 9660, emoji as UTF-16
surrogate pairs), another without UDF (the Rock Ridge mark with no names), an xorriso image (Rock Ridge + Joliet + ISO 9660), a UDF-only image written by the Linux
driver (small files embedded in their file entries, a deleted file) and an empty DVD-R file system (a
virtual partition with a Virtual Allocation Table). Every tree is its own volume.
"""

import contextlib
import binascii
import gzip
import hashlib
import io
import json
import lzma
import random
import struct
import time
from pathlib import Path
from urllib.parse import quote

import pytest

from cdexp import cli, files, index
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume, volumes
from cdexp.optical import OpticalFS, RunStream
from cdexp.udf import UdfError, UdfFS

from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
random.seed(11)
RANDOM = random.randbytes(200 * 1024 + 3)
CONTENT = {"/hello.txt": b"hello optical\n", "/random.bin": RANDOM, "/sub/nested.txt": b"nested\n",
           "/sub/rocket \U0001F680.txt": b"emoji\n"}


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    work = tmp_path_factory.mktemp("optical")
    out = {}
    for name in ("optical-mac.iso", "optical-xorriso.iso", "optical-udf.img", "optical-vat.img",
                 "optical-sparable.img", "optical-macfork.iso", "optical-macjoliet.iso"):
        with gzip.open(FIXTURES / f"{name}.gz") as src, open(work / name, "wb") as dst:
            fixturecopy.copyfileobj(src, dst)
        out[name.split("-")[1].split(".")[0]] = work / name
    return out


def _read(volume, disk, idx, path) -> bytes:
    entry = idx.lookup(path)
    assert entry is not None, f"{volume.label}: {path!r} missing"
    out = io.BytesIO()
    files.extract(volume, disk, entry, out)
    return out.getvalue()


def _open(image, label, tmp_path):
    disk = LocalDisk(str(image))
    volume = get_volume(disk, label)
    db = tmp_path / f"{label.replace(':', '_')}.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    return disk, volume, index.open_index(db)


def test_each_tree_is_a_volume(images):
    labels = {name: [(v.label, v.fs_type) for v in volumes(LocalDisk(str(path)))] for name, path in images.items()}
    assert labels["mac"] == [("0", "udf"), ("0:joliet", "iso9660"), ("0:rockridge", "iso9660"),
                             ("0:iso9660", "iso9660")]
    assert labels["xorriso"] == [("0", "iso9660"), ("0:joliet", "iso9660"), ("0:iso9660", "iso9660")]
    assert labels["udf"] == labels["vat"] == labels["sparable"] == [("0", "udf")]


@pytest.mark.parametrize("image,label", [("mac", "0"), ("mac", "0:joliet"), ("xorriso", "0"), ("udf", "0"),
                                         ("sparable", "0")])
def test_every_file_reads_back(images, image, label, tmp_path):
    disk, volume, idx = _open(images[image], label, tmp_path)
    for path, content in CONTENT.items():
        assert _read(volume, disk, idx, path) == content, f"{image} {label}: {path!r}"


def test_iso9660_names_and_what_each_tree_calls_the_emoji_file(images, tmp_path):
    disk, volume, idx = _open(images["mac"], "0:iso9660", tmp_path)
    assert _read(volume, disk, idx, "/HELLO.TXT") == CONTENT["/hello.txt"]
    assert _read(volume, disk, idx, "/RANDOM.BIN") == RANDOM
    # The trees can name one file differently: xorriso writes "_" for the emoji in Joliet (UCS-2).
    disk, volume, idx = _open(images["xorriso"], "0:joliet", tmp_path)
    assert _read(volume, disk, idx, "/sub/rocket _.txt") == b"emoji\n"


def test_joliet_comes_first_where_the_rock_ridge_tree_has_no_names(images, tmp_path):
    """macOS's `hdiutil makehybrid -iso -joliet` writes the Rock Ridge mark and no names: volume 0 gave "RSUM FINAL.DOCX" for
    "résumé final.docx", which the disc's Joliet tree has, and a search by name missed it."""
    from cdexp import optical

    disk, volume, idx = _open(images["macjoliet"], "0", tmp_path)
    assert [v.label for v in volumes(disk)] == ["0", "0:rockridge", "0:iso9660"] and "Joliet" in volume.description
    assert _read(volume, disk, idx, "/résumé final.docx") == b"two\n"
    assert _read(volume, disk, idx, "/A folder with a long name/a long file name, 1.txt") == b"one\n"
    # xorriso writes the names: without any in the root folder Joliet is first, with one of them it is not
    whole = bytearray(images["xorriso"].read_bytes())
    vd = 16 * 2048
    at, size = (int.from_bytes(whole[vd + 156 + n:vd + 160 + n], "little") for n in (2, 10))
    at *= 2048
    names = [m.start() for m in optical.re.finditer(rb"NM.\x01", bytes(whole[at:at + size]))]
    given = ["rockridge", "joliet", "iso9660"]
    assert len(names) == 3 and optical.trees(io.BytesIO(whole)) == given
    for n, place in enumerate(names, 1):
        whole[at + place:at + place + 2] = b"XX"
        assert optical.trees(io.BytesIO(whole)) == (given if n < 3 else ["joliet", "rockridge", "iso9660"])
    # a name can lie elsewhere (CE); and where the folder cannot be looked through, the order stays
    for change in ({at + names[0]: b"CE"}, {vd + 156 + 10: (optical.MAX_ROOT_LOOKED + 1).to_bytes(4, "little")},
                   {vd + 156 + 10: bytes(4)}, {vd + 156 + 10: (68).to_bytes(4, "little")}):
        other = bytearray(whole)
        for place, value in change.items():
            other[place:place + len(value)] = value
        # (long enough to hold all of the folder too large to look through; its records are followed by zeros)
        other[at + size:] = bytes(optical.MAX_ROOT_LOOKED + 2048)
        assert optical.trees(io.BytesIO(other)) == given, change


def test_a_damaged_record_of_the_root_folder_hides_no_tree(images, tmp_path):
    """The commit security review of 61b74157: a record whose length goes on past the folder's end ended the look for names
    with an IndexError, which disk.py takes for a disc without trees: nothing of it was listed."""
    whole = bytearray(images["macjoliet"].read_bytes())
    vd = 16 * 2048
    at, size = (int.from_bytes(whole[vd + 156 + n:vd + 160 + n], "little") for n in (2, 10))
    at, used = at * 2048, 0
    while whole[at + used]:
        used += whole[at + used]
    assert used < size
    # a name longer than its record says that the folder is damaged: the order stays as it is without the look
    from cdexp import optical

    other = bytearray(whole)
    other[at + whole[at] + whole[at + whole[at]] + 32] = 255        # the first after "." and ".."
    assert optical.trees(io.BytesIO(whole))[0] == "joliet"
    assert optical.trees(io.BytesIO(other))[0] == "rockridge"
    made = tmp_path / "made.iso"
    for end in range(used + 1, used + 40):          # the folder ends 1 to 39 bytes into its last record
        for length in (1, 33, 34, 255):
            other = bytearray(whole)
            other[at + used] = length
            other[vd + 156 + 10:vd + 156 + 14] = end.to_bytes(4, "little")
            made.write_bytes(other)
            assert sorted(v.tree for v in volumes(LocalDisk(str(made)), detect=False)) == ["iso9660", "joliet", "rockridge"], (end, length)


def test_udf_embedded_and_deleted(images, tmp_path):
    disk, volume, idx = _open(images["udf"], "0", tmp_path)
    entries = {e.path: e for e in volume.fs.entries()}
    assert entries["/hello.txt"].embedded is not None and not entries["/hello.txt"].runs
    assert entries["/random.bin"].embedded is None and entries["/random.bin"].runs
    deleted = idx.lookup("/deleted.txt")
    assert deleted is not None and deleted["deleted"] == 1  # its identifier is marked deleted (0x04)
    assert deleted["attributes"] & 0x04
    assert volume.fs.label == "KUDF"


def test_udf_virtual_partition(images):
    volume = volumes(LocalDisk(str(images["vat"])))[0]
    fs = volume.fs
    assert ("virtual", 0) in fs.maps and fs.label == "VATDVDR"
    assert fs.entries() == []  # an empty file system, its root found through the VAT


# optical-sparable.img (make-optical.sh sparable): a CD-RW file system the Linux driver wrote, then packets 0 (the
# file set descriptor and root directory) and 128 (random.bin's 100 KiB mark) moved to the spare area at sectors 288
# and 320, their old blocks overwritten with 0xEE; the kernel read every file the same through the sparing table.
SPARABLE_START = 1312   # the partition's first sector
SPARING_TABLES = (160, 8160)


def test_udf_sparable_partition(images, tmp_path):
    fs = volumes(LocalDisk(str(images["sparable"])))[0].fs
    assert fs.label == "SPARCDRW" and fs.maps == [("type1", 0)]
    packet, moved, _ = fs._sparing[0]
    assert packet == 32 and moved == {0: 288, 128: 320}
    # The kernel wrote random.bin as blocks 102-127 and 129-203 (128 held something else); the second extent
    # becomes two runs: the rest of packet 128 in the spare area (from sector 320 + 1), then in place from block 160.
    runs = {e.path: e for e in fs.entries()}["/random.bin"].runs
    assert [offset // 2048 for offset, _ in runs] == [SPARABLE_START + 102, 321, SPARABLE_START + 160]
    assert sum(length for _, length in runs) == len(RANDOM)
    with open(images["sparable"], "rb") as f:   # the packet's old place holds 0xEE: only the table gives the data
        f.seek((SPARABLE_START + 128) * 2048)
        assert f.read(2048) == b"\xEE" * 2048


def _sparable_copy(images, tmp_path, change):
    image = tmp_path / "sparable.img"
    data = bytearray(images["sparable"].read_bytes())
    change(data)
    image.write_bytes(data)
    return image


def test_udf_sparable_uses_a_valid_copy_of_the_sparing_table(images, tmp_path):
    def damage_first(data):
        data[SPARING_TABLES[0] * 2048 + 60] ^= 1   # an entry: the CRC no longer holds

    fs = volumes(LocalDisk(str(_sparable_copy(images, tmp_path, damage_first))))[0].fs
    assert fs._sparing[0][1] == {0: 288, 128: 320}
    assert {e.path for e in fs.entries()} >= set(CONTENT)

    def damage_both(data):
        for table in SPARING_TABLES:
            data[table * 2048 + 60] ^= 1

    with open(_sparable_copy(images, tmp_path, damage_both), "rb") as f:
        with pytest.raises(UdfError, match="no valid sparing table"):
            UdfFS(f)


def test_udf_sparable_refuses_an_entry_that_is_not_a_packet(images, tmp_path):
    def unaligned(data):
        for table in SPARING_TABLES:
            at = table * 2048
            struct.pack_into("<I", data, at + 56, 5)   # the first entry: block 5, inside packet 0
            length, = struct.unpack_from("<H", data, at + 10)
            struct.pack_into("<H", data, at + 8, binascii.crc_hqx(bytes(data[at + 16:at + 16 + length]), 0))
            data[at + 4] = sum(data[at + i] for i in range(16) if i != 4) & 0xFF

    with open(_sparable_copy(images, tmp_path, unaligned), "rb") as f:
        with pytest.raises(UdfError, match="not one packet of 32 blocks"):
            UdfFS(f)


# udf-streams-win11-{201,250}.vhd.xz (tests/azure/seed-udf-streams.ps1 on Windows 11 under Parallels): 64 MiB MBR disks
# whose partition Windows formatted as UDF 2.01 and 2.50 (512-byte blocks; 2.50 with a metadata partition), with
# alternate data streams on files, a directory and the root, which Windows keeps as UDF named streams, and one
# removed again.
UDF_STREAMS = json.loads((FIXTURES / "udf-streams-win11.json").read_text(encoding="utf-8-sig"))


@pytest.fixture(scope="module")
def windows_udf(tmp_path_factory):
    work = tmp_path_factory.mktemp("udf-streams")
    out = {}
    for revision in ("201", "250"):
        with lzma.open(FIXTURES / f"udf-streams-win11-{revision}.vhd.xz") as src, \
                open(work / f"udf-{revision}.vhd", "wb") as dst:
            fixturecopy.copyfileobj(src, dst)
        out[revision] = work / f"udf-{revision}.vhd"
    return out


@pytest.mark.parametrize("revision", ["201", "250"])
def test_udf_named_streams_match_windows(windows_udf, revision, tmp_path):
    """Every stream of every file and directory, read through the index as `cat PATH:STREAM` reads it, against
    Windows' SHA-256; the volume is found inside an MBR partition (UDF on a hard disk)."""
    disk = LocalDisk(str(windows_udf[revision]))
    [volume] = [v for v in volumes(disk) if v.fs_type == "udf"]
    assert volume.offset == 65536 and volume.fs.block == 512
    assert [m[0] for m in volume.fs.maps] == (["type1"] if revision == "201" else ["type1", "metadata"])
    db = tmp_path / "udf.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    checked = 0
    for f in UDF_STREAMS["volumes"][revision]["files"]:
        row = idx.lookup(f["path"])
        assert json.loads(row["streams"] or "{}") == {s["name"]: s["length"] for s in f["streams"] if s["name"]}
        for s in f["streams"]:
            fh, _, _ = files.open_entry(volume, row, stream=s["name"])
            assert hashlib.sha256(fh.read()).hexdigest() == s["sha256"], (f["path"], s["name"])
            checked += 1
    assert checked == 11   # six files' data, five named streams (one empty), the directory's stream
    # The root directory's own stream, which `cat /:rootnote` reads.
    want = UDF_STREAMS["volumes"][revision]["root_streams"]
    root = idx.lookup("/")
    assert json.loads(root["streams"]) == {s["name"]: s["length"] for s in want}
    fh, _, _ = files.open_entry(volume, root, stream="rootnote")
    assert hashlib.sha256(fh.read()).hexdigest() == want[0]["sha256"]
    # A stream removed with Remove-Item -Stream leaves its identifier, marked deleted, with no file entry: listed
    # by the reader as deleted, never in the index's readable streams.
    gone = next(e for e in volume.fs.entries() if e.path == "/gone.txt")
    assert [(s.name, s.deleted) for s in gone.streams] == [("removed", True)]
    assert idx.lookup("/gone.txt")["streams"] is None


def test_udf_named_streams_in_the_cli(windows_udf, env, tmp_path, capfdbinary):  # noqa: F811
    image = str(windows_udf["250"])
    cli.main(["cat", image, "/sub:dirnote"])
    assert capfdbinary.readouterr().out == b"a stream on a directory\r\n"
    cli.main(["cat", image, "/sub/nested.txt:Zone.Identifier"])
    assert capfdbinary.readouterr().out == b"[ZoneTransfer]\r\nZoneId=3\r\n"
    cli.main(["find", image, "*"])
    out = capfdbinary.readouterr().out.decode()
    assert "/sub/nested.txt:ström 🚀" in out and "/random.bin:empty" in out and ":removed" not in out
    with pytest.raises(SystemExit, match="has no stream 'nope'; streams: note"):
        cli.main(["cat", image, "/hello.txt:nope"])
    # cp -r exports every stream as NAME[STREAM], the root's and those of entries numbered below 24 included (that
    # rule skips NTFS system files' streams; it once skipped these too).
    out = tmp_path / "out"
    cli.main(["cp", image, "/", "-r", "-o", str(out)])
    exported = sorted(p.relative_to(out).as_posix() for p in out.rglob("*[[]*]"))    # "\\" sorts after "["
    assert exported == ["[rootnote]", "hello.txt[note]", "random.bin[big]", "random.bin[empty]",
                        "sub/nested.txt[Zone.Identifier]", "sub/nested.txt[ström 🚀]", "sub[dirnote]"]


def _efe_of_size(data, size: int) -> int:
    """The byte offset of the Extended File Entry (tag 266) of `size` bytes that names a stream directory."""
    for at in range(65536, len(data) - 512, 512):
        if data[at:at + 2] == b"\x0a\x01" and struct.unpack_from("<Q", data, at + 56)[0] == size \
                and struct.unpack_from("<I", data, at + 152)[0]:
            return at
    raise AssertionError(f"no file entry of {size} bytes with streams")


def _retag(data, at: int) -> None:
    length, = struct.unpack_from("<H", data, at + 10)
    struct.pack_into("<H", data, at + 8, binascii.crc_hqx(bytes(data[at + 16:at + 16 + length]), 0))
    data[at + 4] = sum(data[at + i] for i in range(16) if i != 4) & 0xFF


def _udf_of(data, path):
    path.write_bytes(data)
    return [v for v in volumes(LocalDisk(str(path))) if v.fs_type == "udf"][0].fs


def test_udf_stream_directory_must_be_one(windows_udf, tmp_path):
    """A file entry naming, as its stream directory, an entry that is not one (file type 13) is refused, which costs
    that file its streams and nothing else its place in the listing."""
    data = bytearray(windows_udf["201"].read_bytes())
    root = _udf_of(data, tmp_path / "ok.vhd").root
    sound = {e.path: [s.name for s in e.streams] for e in _udf_of(data, tmp_path / "ok.vhd").entries()}
    assert sound["/hello.txt"]
    at = _efe_of_size(data, 11)   # hello.txt
    struct.pack_into("<I", data, at + 156, root[1])   # its stream directory: the root directory's entry
    _retag(data, at)
    fs = _udf_of(data, tmp_path / "bad.vhd")
    assert {e.path: [s.name for s in e.streams] for e in fs.entries()} == {**sound, "/hello.txt": []}
    assert [p for p in fs.problems if "has file type 4, not 13" in p] == fs.problems != []


def test_udf_stream_directory_named_by_two_files(windows_udf, tmp_path, monkeypatch):
    """random.bin made to name hello.txt's stream directory: both list its streams (neither hides the other's, a
    deleted file's included), from one list parsed once, and the sharing is reported. Listing is capped over the
    volume, so files sharing one large directory cannot multiply it into the index."""
    from cdexp import udf

    data = bytearray(windows_udf["201"].read_bytes())
    hello, random_bin = _efe_of_size(data, 11), _efe_of_size(data, len(RANDOM))
    data[random_bin + 152:random_bin + 168] = data[hello + 152:hello + 168]
    _retag(data, random_bin)
    fs = _udf_of(data, tmp_path / "shared.vhd")
    entries = {e.path: e for e in fs.entries()}
    assert entries["/hello.txt"].streams is entries["/random.bin"].streams
    assert [s.name for s in entries["/random.bin"].streams] == ["note"]
    assert fs.problems == ["/random.bin names the stream directory of /hello.txt; both list its streams"]
    # Its place goes to the first entry only, and owner's table holds the shared stream once
    assert [w for w, _, _ in entries["/hello.txt"].structures] == ["(stream directory)"]
    assert entries["/random.bin"].structures == []
    import argparse
    import sqlite3

    from cdexp import owner

    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    session = cli.Session(argparse.Namespace(disk=str(tmp_path / "shared.vhd"), volume="auto"))
    try:
        # closing: sqlite's own `with` commits and leaves the connection open
        with contextlib.closing(sqlite3.connect(owner.build(session.volume, session.index))) as db:
            shared = entries["/hello.txt"].structures[0][1]
            assert db.execute("SELECT count(*) FROM extents WHERE stream = 'note (file entry)'").fetchone()[0] == 1
            assert db.execute("SELECT count(*) FROM extents WHERE start = ?", (shared,)).fetchone()[0] == 1
    finally:
        session.close()

    monkeypatch.setattr(udf, "MAX_VOLUME_STREAMS", 2)   # the root directory's stream and hello.txt's
    fs = _udf_of(data, tmp_path / "capped.vhd")
    entries = {e.path: e for e in fs.entries()}
    assert entries["/hello.txt"].streams and entries["/random.bin"].streams == []
    assert "/random.bin: its named streams are not listed (over 2 on the volume)" in fs.problems


def test_udf_stream_directory_that_fails_is_read_once(windows_udf, tmp_path):
    """Two files naming one stream directory that cannot be read (here the root directory's entry, type 4): it is
    read once, and both get the same error, so many deleted files naming a large broken one cost one read."""
    data = bytearray(windows_udf["201"].read_bytes())
    root = _udf_of(data, tmp_path / "ok.vhd").root
    for size in (11, len(RANDOM)):
        at = _efe_of_size(data, size)
        struct.pack_into("<I", data, at + 156, root[1])
        _retag(data, at)
    fs = _udf_of(data, tmp_path / "bad.vhd")
    read = []
    original = fs._file_entry
    fs._file_entry = lambda icb: read.append(icb[1]) or original(icb)
    hello = bytes(data[_efe_of_size(data, 11):][:512])
    with pytest.raises(UdfError, match="has file type 4, not 13"):
        fs._streams(hello, "/hello.txt", False)
    assert fs._streams(bytes(data[_efe_of_size(data, len(RANDOM)):][:512]), "/random.bin", True) == []
    with pytest.raises(UdfError, match="has file type 4, not 13"):
        fs._streams(hello, "/again.txt", False)
    assert read.count(root[1]) == 1


def test_udf_macintosh_resource_forks(images, env, tmp_path, capfdbinary):  # noqa: F811
    """optical-macfork.iso (make-optical.sh macfork, hdiutil): resource forks kept as "*UDF Mac ResourceFork"
    extended attributes, listed as a stream "rsrc" and read in place, a 300 KiB one included; a file with Finder
    information and no fork has none."""
    random.seed(5)
    big = random.randbytes(300 * 1024 + 7)
    disk, volume, idx = _open(images["macfork"], "0", tmp_path)
    assert json.loads(idx.lookup("/small.txt")["streams"]) == {"rsrc": 11}
    assert json.loads(idx.lookup("/big.txt")["streams"]) == {"rsrc": len(big)}
    assert idx.lookup("/finder.txt")["streams"] is None
    fh, runs, _ = files.open_entry(volume, idx.lookup("/big.txt"), stream="rsrc")
    assert fh.read() == big   # (runs: prefetch hints, only whole sectors; the fork starts mid-sector)
    cli.main(["cat", str(images["macfork"]), "/small.txt:rsrc"])
    assert capfdbinary.readouterr().out == b"small fork\n"
    out = tmp_path / "out"
    cli.main(["cp", str(images["macfork"]), "/big.txt", "-o", str(out)])
    assert (out / "big.txt[rsrc]").read_bytes() == big and (out / "big.txt").read_bytes() == b"big\n"


def test_udf_resource_fork_attribute_must_fit(images, tmp_path):
    """A resource fork attribute whose length says more than the attribute holds is refused, not read past."""
    data = bytearray(images["macfork"].read_bytes())
    at = data.find(b"*UDF Mac ResourceFork", data.find(b"*UDF Mac ResourceFork") + 1)   # small.txt's (the second)
    attribute = at - 17
    struct.pack_into("<I", data, attribute + 12, 4096)   # its implementation use length
    image = tmp_path / "bad.iso"
    image.write_bytes(data)
    fs = volumes(LocalDisk(str(image)))[0].fs
    streams = {e.path: [s.name for s in e.streams] for e in fs.entries()}
    assert streams["/small.txt"] == [] and streams["/big.txt"] == ["rsrc"]      # it costs that file its fork alone
    [said] = fs.problems
    assert said.startswith("/small.txt: ") and "resource fork of 4096 bytes in an attribute of 64" in said


def test_udf_problems_are_capped():
    from cdexp import udf

    problems = []
    for i in range(udf.MAX_PROBLEMS + 10):
        udf._note(problems, f"problem {i}")
    assert len(problems) == udf.MAX_PROBLEMS + 1 and problems[-1] == "more problems not listed"


def test_udf_named_streams_are_capped_per_directory(windows_udf, tmp_path, monkeypatch):
    from cdexp import udf

    monkeypatch.setattr(udf, "MAX_STREAMS", 1)
    fs = [v for v in volumes(LocalDisk(str(windows_udf["201"]))) if v.fs_type == "udf"][0].fs
    entries = {e.path: e for e in fs.entries()}
    assert [s.name for s in entries["/random.bin"].streams] == ["big"]
    assert "/random.bin: more than 1 named streams; the rest are not listed" in fs.problems


def test_run_stream_with_unrecorded_extents():
    data = bytes(range(256)) * 64
    stream = RunStream(io.BytesIO(data), [(100, 50), (None, 30), (1000, 20)], 100)
    assert stream.read() == data[100:150] + bytes(30) + data[1000:1020]
    stream.seek(45)
    assert stream.read(10) == data[145:150] + bytes(5)


def test_cli_and_gui(env, images, server, capfdbinary):  # noqa: F811
    cli.main(["add", "disc", str(images["mac"])])
    capfdbinary.readouterr()
    cli.main(["info", "disc"])
    shown = capfdbinary.readouterr().out.decode("utf-8")
    assert "UDF tree" in shown and "Joliet tree" in shown
    cli.main(["cat", "disc", "-v", "0", "/sub/rocket \U0001F680.txt"])
    assert capfdbinary.readouterr().out == b"emoji\n"
    for label in ("0", "0:joliet"):
        server.json("POST", f"/api/disks/disc/volumes/{quote(label, safe='')}/index", {}, expect=202)
    import time
    for label in ("0", "0:joliet"):
        for _ in range(100):
            rows = server.request("GET", vol_url("disc", label, "ls", path="/sub"))
            if rows[0].status == 200:
                break
            time.sleep(0.05)
        names = {row["name"] for row in server.json("GET", vol_url("disc", label, "ls", path="/sub"))}
        assert "rocket \U0001F680.txt" in names
        response, raw = server.request("GET", vol_url("disc", label, "download", path="/random.bin"))
        assert response.status == 200 and hashlib.sha256(raw).digest() == hashlib.sha256(RANDOM).digest()


def test_iso_planner_finds_every_directory(images):
    """The path tables list every directory: the planner's count is the number of directories in the tree (the
    root included) for each of the primary and Joliet descriptors, which keep separate copies of every directory."""
    from cdexp.planners import iso_directories

    with open(images["xorriso"], "rb") as fh:
        found = iso_directories(fh)
    disk = LocalDisk(str(images["xorriso"]))
    tree = [e for e in get_volume(disk, "0").fs.entries() if e.kind == "dir"]
    assert found == 2 * (len(tree) + 1)


def test_iso_planner_batches_remote_reads(images, range_server, tmp_path):
    """Over HTTP, opening the image costs a few requests whatever the number of directories."""
    from cdexp.blob import RemoteDisk

    url = range_server(images["xorriso"])
    disk = RemoteDisk(url, cache_dir=tmp_path / "cache")
    get_volume(disk, "0").fs.entries()
    assert len(range_server.handler.requests_seen) <= 8


def test_rock_ridge_relocated_deep_directories(tmp_path):
    """tests/fixtures/make-iso-deep.sh: genisoimage moves directories past ISO 9660's eight levels into /rr_moved and
    links them back with Rock Ridge (CL where they belong, RE on the moved one). The tree is listed as xorriso reads it:
    the deep directories at their real place, not as empty files there and again under /rr_moved."""
    path = tmp_path / "deep.iso"
    fixturecopy.unpack(FIXTURES / "iso-deep-relocated.iso.gz", path)
    vol = volumes(LocalDisk(str(path)))[0]                                # the Rock Ridge tree
    entries = {e.path: e for e in vol.fs.entries()}
    want = set((FIXTURES / "iso-deep-relocated-files.txt").read_text(encoding="utf-8").split("\n")) - {"", "/"}
    assert set(entries) == want
    assert entries["/a/b/c/d/e/f/g/h"].kind == "dir"
    deep = entries["/a/b/c/d/e/f/g/h/i/j/k/deep.txt"]
    assert vol.fs.open(deep).read() == b"deep\n"


def _deep_image(tmp_path, monkeypatch, method: str):
    """The relocation fixture read with one Rock Ridge entry kind made absent (pycdlib refuses an image whose entries
    it does not know, so the crafted case is made in pycdlib's view of the image instead)."""
    from pycdlib.rockridge import RockRidge

    monkeypatch.setattr(RockRidge, method, lambda self: False)
    # (isowalk.py reads the disc itself, which is sound: its own cases are in test_isowalk.py)
    monkeypatch.setattr(OpticalFS, "_looked_again", lambda self, out: out)
    path = tmp_path / "deep.iso"
    fixturecopy.unpack(FIXTURES / "iso-deep-relocated.iso.gz", path)
    fs = volumes(LocalDisk(str(path)))[0].fs
    return {e.path: e for e in fs.entries()}, fs.problems


def test_a_relocated_directory_no_cl_leads_to_is_not_hidden(tmp_path, monkeypatch):
    """The commit security review: a directory marked RE was always left out, so a crafted image could hide one by
    marking it so. One no CL entry leads to is listed where it is, with a problem said."""
    entries, problems = _deep_image(tmp_path, monkeypatch, "child_link_record_exists")
    assert "/rr_moved/h/i/j/k/deep.txt" in entries
    assert any("no CL entry leads to" in p for p in problems)


def test_a_cl_entry_is_followed_only_to_a_relocated_directory(tmp_path, monkeypatch):
    """The commit security review: a CL entry was followed wherever it pointed. Its target must be a directory marked
    relocated (RE); otherwise the entry is listed as it is and the directory where it is."""
    entries, problems = _deep_image(tmp_path, monkeypatch, "relocated_record")
    assert entries["/a/b/c/d/e/f/g/h"].kind == "file" and "/rr_moved/h/i/j/k/deep.txt" in entries
    assert any("CL entry whose target is not a relocated directory" in p for p in problems)


def test_a_stream_stays_beside_its_renamed_file(windows_udf, env, tmp_path, capfdbinary):  # noqa: F811
    # the Windows session at 9f5b12d: with hello.txt already in the output folder the file became "hello (ref N).txt"
    # but its stream "hello.txt[note]", pairing it with the unrelated file there
    import csv

    image = str(windows_udf["250"])
    out = tmp_path / "out"
    out.mkdir()
    (out / "hello.txt").write_text("someone else's", encoding="utf-8")
    cli.main(["cp", image, "/hello.txt", "-o", str(out)])
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        rows = {r["path"]: r for r in csv.DictReader(f)}
    main, stream = Path(rows["/hello.txt"]["output"]), Path(rows["/hello.txt:note"]["output"])
    assert main.name.startswith("hello (ref ") and stream.name == main.name + "[note]"
    assert not (out / "hello.txt[note]").exists() and (out / "hello.txt").read_text(encoding="utf-8") == "someone else's"
    assert rows["/hello.txt:note"]["notes"].startswith(f"renamed: written beside its file's output name, {main.name}")


@pytest.mark.parametrize("revision", ["201", "250"])
def test_udf_on_a_hard_disk_gives_runs_in_its_own_512_byte_blocks(windows_udf, revision, tmp_path):
    """allocated was null for every file of these images (TODO, 2026-11-12): their runs were kept in 2 KiB units and
    left out unless on a 2 KiB boundary, and Windows formats UDF on a hard disk with 512-byte blocks. Now in the
    volume's own blocks; the runs, read from the volume, are the data exactly. A file kept in its own entry has none."""
    disk = LocalDisk(str(windows_udf[revision]))
    [volume] = [v for v in volumes(disk) if v.fs_type == "udf"]
    db = tmp_path / "udf.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    row = idx.lookup("/random.bin")
    for stream in ("", "big"):
        fh, runs, unit = files.open_entry(volume, row, stream=stream)
        data = fh.read()
        assert unit == 512 and runs and data
        whole = b""
        for start, count in runs:
            volume.fh.seek(start * unit)
            whole += volume.fh.read(count * unit)
        assert whole[:len(data)] == data and len(whole) - len(data) < unit
    assert files.allocated_bytes(volume, row) == -(-row["size"] // 512) * 512
    assert files.allocated_bytes(volume, idx.lookup("/hello.txt")) is None     # in its own entry


def test_a_udf_time_is_exact_to_its_microsecond():
    """A UDF timestamp's centiseconds, hundreds of microseconds and microseconds, as ns without a float:
    dt.timestamp() * 1e9 gave 44,747 of 100,000 such times a microsecond early, 06:47:17.596853 as .596852992 (the
    timestamp audit after black-box finding 1)."""
    import types

    from cdexp import optical

    ts = types.SimpleNamespace(year=1988, month=4, day=15, hour=6, minute=47, second=17, centiseconds=59,
                               hundreds_microseconds=68, microseconds=53, tz=0)
    assert optical._udf_time(ts) == 577_090_037_596_853_000
    ts.tz = 60                                                    # +01:00: the same instant written an hour later
    ts.hour = 7
    assert optical._udf_time(ts) == 577_090_037_596_853_000


def _hashed(path, tmp_path, label="0"):
    """({path: (size, contents or the error)}, the reader's problems) of an image's tree."""
    disk, volume, idx = _open(path, label, tmp_path)
    found = {}
    for row in idx.db.execute("SELECT * FROM entries WHERE kind = 'file'"):
        try:
            found[row["path"]] = row["size"], b"".join(files.stream(volume, disk, row))
        except Exception as exc:
            found[row["path"]] = row["size"], str(exc)
    problems = list(volume.fs.problems)
    idx.db.close()
    disk.close()
    return found, problems


@pytest.mark.parametrize("label", ["0", "0:joliet", "0:iso9660"])
def test_a_file_past_the_end_of_a_cut_image_keeps_its_size_and_is_not_read_short(images, label, tmp_path):
    (tmp_path / "a").mkdir()
    whole, none = _hashed(images["xorriso"], tmp_path / "a", label)
    big = next(p for p in whole if p.lower() == "/random.bin")
    data = images["xorriso"].read_bytes()
    at = data.index(whole[big][1])
    cut = tmp_path / "cut.iso"
    cut.write_bytes(data[:at + 100_000])
    (tmp_path / "b").mkdir()
    found, problems = _hashed(cut, tmp_path / "b", label)
    assert none == [] and {p: n for p, (n, _) in found.items()} == {p: n for p, (n, _) in whole.items()}
    past = {p for p, (n, _) in whole.items() if p == big or "nested" in p.lower() or "rocket" in p.lower()}
    assert len(past) == 3 and all(isinstance(found[p][1], str) and "image ends" in found[p][1] for p in past), found
    assert all(found[p] == whole[p] for p in set(whole) - past)
    assert any(p.startswith("3 file(s) run past the end of the image") for p in problems)
    built = index.open_index(tmp_path / "b" / f"{label.replace(':', '_')}.db")
    assert built.complete
    built.db.execute("DELETE FROM meta WHERE key = 'optical_reader'")       # an earlier version's index
    assert not built.complete
    built.db.close()


def test_a_name_with_a_version_that_is_no_number_does_not_close_the_disc(images, tmp_path):
    """macOS's hdiutil makehybrid writes a file named "7;e.gz" with a ";" of its own: "invalid literal for int()", and
    no tree of the disc could be read."""
    data = images["xorriso"].read_bytes()
    assert b"RANDOM.BIN;1" in data
    odd = tmp_path / "odd.iso"
    odd.write_bytes(data.replace(b"RANDOM.BIN;1", b"RANDOM.BIN;X"))
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir()
    names, _ = _hashed(odd, tmp_path / "a", "0:iso9660")
    assert "/RANDOM.BIN;X" in names and names["/RANDOM.BIN;X"][0] == 204803
    assert _hashed(odd, tmp_path / "b")[0]["/random.bin"][1] == names["/RANDOM.BIN;X"][1]


# -- Rock Ridge's own times (RRIP 4.1.6) ---------------------------------------------------------------------------

def test_the_times_of_a_rock_ridge_entry(images, tmp_path):
    """The access and change times that an image records were not given. pycdlib takes the bits for access and
    modification for each other: found by comparing with what Linux lists (tests/linuxvm/windowsfs.py)."""
    whole = bytearray(images["xorriso"].read_bytes())
    at = found = 0
    while (at := whole.find(b"TF\x1a\x01\x0e", at)) >= 0:     # short dates: modification, access, attribute change
        for n, year in enumerate((101, 102, 103)):
            whole[at + 5 + 7 * n:at + 12 + 7 * n] = bytes([year, 2, 3, 4, 5, 6, 0])
        at, found = at + 1, found + 1
    assert found > 3
    image = tmp_path / "times.iso"
    image.write_bytes(whole)
    disk, volume, idx = _open(image, "0", tmp_path)
    try:
        rows = [r for r in idx.db.execute("SELECT * FROM entries WHERE path != '/'")]
        assert len(rows) > 3 and {r["kind"] for r in rows} >= {"file", "dir"}
        for r in rows:
            assert [r[n] // 1_000_000_000 for n in ("mtime", "atime", "ctime")] == [981173106, 1012709106, 1044245106], r["path"]
    finally:
        idx.db.close()
        disk.close()


def test_a_mode_of_more_than_16_bits_stops_neither_the_list_nor_stat(images, env, server, tmp_path, capsys):  # noqa: F811
    """One such entry, and the GUI's API did not list its folder, the sound files beside it with it."""
    whole, at = bytearray(images["xorriso"].read_bytes()), 0
    at = whole.find(b"PX\x24\x01" + struct.pack("<I", 0o100644))
    at = at if at >= 0 else whole.find(b"PX\x2c\x01" + struct.pack("<I", 0o100644))
    assert at > 0
    struct.pack_into("<I", whole, at + 4, 0xABCD0000 | 0o100644)
    struct.pack_into(">I", whole, at + 8, 0xABCD0000 | 0o100644)
    image = tmp_path / "wide.iso"
    image.write_bytes(whole)
    cli.main(["add", "wide", str(image)])
    job = server.json("POST", vol_url("wide", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    folders, rows = ["/"], []
    while folders:
        here = server.json("GET", vol_url("wide", "0", "ls", path=folders.pop()))
        rows += here
        folders += [r["path"] for r in here if r["kind"] == "dir"]
    said = {r["path"]: r["attributes"][-1] for r in rows}
    odd = [path for path, text in said.items() if "0xabcd81a4 as stored" in text]
    assert len(odd) == 1 and len(said) > 3 and all(text.startswith("mode ") for text in said.values())
    capsys.readouterr()
    cli.main(["stat", "wide", odd[0]])
    assert "-rw-r--r-- (0644; 0xabcd81a4 as stored" in capsys.readouterr().out


def test_the_mode_and_owner_of_a_rock_ridge_entry(images, env, server, tmp_path, capsys):  # noqa: F811
    whole, at, found = bytearray(images["xorriso"].read_bytes()), 0, 0
    while (at := whole.find(b"PX", at)) >= 0:
        if whole[at + 3] == 1 and whole[at + 2] in (36, 44):
            mode, = struct.unpack_from("<I", whole, at + 4)
            if mode & 0o170000 == 0o100000:
                for place, value in ((4, 0o104755), (20, 501), (28, 20)):
                    struct.pack_into("<I", whole, at + place, value)
                    struct.pack_into(">I", whole, at + place + 4, value)
                found += 1
        at += 1
    assert found
    image = tmp_path / "owner.iso"
    image.write_bytes(whole)
    disk, volume, idx = _open(image, "0", tmp_path)
    files = [r["path"] for r in idx.db.execute("SELECT * FROM entries WHERE kind = 'file' ORDER BY path")]
    idx.db.close()
    disk.close()
    capsys.readouterr()
    cli.main(["stat", str(image), files[0]])
    said = capsys.readouterr().out
    assert "-rwsr-xr-x (4755)" in said and "uid 501, gid 20" in said
    cli.main(["find", str(image), "*", "--mode", "setuid"])
    shown = capsys.readouterr().out
    assert len(shown.splitlines()) == len(files) and all(path in shown for path in files)
    cli.main(["add", "owned", str(image)])
    server.json("POST", vol_url("owned", "0", "index"), {}, expect=202)
    for _ in range(100):
        answer, raw = server.request("GET", vol_url("owned", "0", "find", mode="setuid"))
        if answer.status == 200:
            break
        time.sleep(0.05)
    rows = json.loads(raw)
    rows = rows if isinstance(rows, list) else rows["entries"]
    assert sorted(r["path"] for r in rows) == files
    assert all(r["unix_owner"] == {"uid": 501, "gid": 20} and r["attributes"][-1] == "mode -rwsr-xr-x (4755)" for r in rows)
    with pytest.raises(SystemExit, match="keep no POSIX mode"):         # refused, not empty: this tree has none
        cli.main(["find", str(image), "*", "--mode", "setuid", "-v", "0:joliet"])
