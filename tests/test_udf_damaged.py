"""A UDF volume with one thing damaged in it: the damage costs only itself, and what it cost is said. The image is
optical-udf.img (make-optical.sh): /sub, /sub/nested.txt, "/sub/rocket ...", /hello.txt, /random.bin and the deleted
/deleted.txt."""
import binascii
import gzip
import io
import lzma
import struct
from pathlib import Path

import pytest

from cdexp import cli, index, udf
from cdexp.udf import UdfError, UdfFS, _tag

FIXTURES = Path(__file__).parent / "fixtures"
B = 2048


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    return tmp_path


def _image() -> bytearray:
    with gzip.open(FIXTURES / "optical-udf.img.gz") as src:
        data = bytearray(src.read())
    return data + bytes(-len(data) % B)


def _read(data) -> tuple[dict, UdfFS]:
    fs = UdfFS(io.BytesIO(bytes(data)))
    return {e.path: e for e in fs.entries()}, fs


def _seal(data: bytearray, at: int) -> None:
    """The descriptor at `at` with its CRC and tag checksum made right again."""
    length, = struct.unpack_from("<H", data, at + 10)
    struct.pack_into("<H", data, at + 8, binascii.crc_hqx(bytes(data[at + 16:at + 16 + length]), 0))
    data[at + 4] = (sum(data[at:at + 4]) + sum(data[at + 5:at + 16])) & 0xFF


def _fid_of(data: bytes, name: bytes) -> int:
    """Where the identifier of the entry `name` starts."""
    at = data.find(b"\x08" + name)
    while at >= 0:
        if _tag(bytes(data[at - 38:at - 22])) == 257 and data[at - 19] == len(name) + 1:
            return at - 38
        at = data.find(b"\x08" + name, at + 1)
    raise AssertionError(name)


def _fid(name: bytes, block: int, characteristics: int = 2) -> bytes:
    out = bytearray(38) + (b"\x08" + name if name else b"")
    out[18], out[19] = characteristics, len(name) + 1 if name else 0
    out += bytes(-len(out) % 4)
    struct.pack_into("<HH", out, 0, 257, 2)
    struct.pack_into("<H", out, 10, len(out) - 16)
    struct.pack_into("<II", out, 20, B, block)
    _seal(out, 0)
    return bytes(out)


def _folder(like: bytes, data: bytes) -> bytes:
    """A folder's file entry that holds its identifiers itself."""
    fe = bytearray(like)
    at = 208 if _tag(like) == 266 else 168
    struct.pack_into("<H", fe, 34, struct.unpack_from("<H", fe, 34)[0] & ~7 | 3)
    struct.pack_into("<Q", fe, 56, len(data))
    struct.pack_into("<II", fe, at, 0, len(data))
    fe[at + 8:] = bytes(B - at - 8)
    fe[at + 8:at + 8 + len(data)] = data
    struct.pack_into("<H", fe, 10, 0)            # no CRC
    _seal(fe, 0)
    return bytes(fe)


NAMES = {"/sub", "/sub/nested.txt", "/sub/rocket \U0001f680.txt", "/hello.txt", "/random.bin", "/deleted.txt"}


@pytest.mark.parametrize("byte", [0, 4, 9, 19, 24, 36, 37, 39])
def test_a_changed_byte_of_one_identifier_hides_no_other_name(byte):
    """The tag's identifier, checksum and CRC, the name's length, the entry's block, the implementation use's length
    (which steps over the names after it) and the name itself."""
    data = _image()
    sound, fs = _read(data)
    assert set(sound) == NAMES and fs.problems == []
    at = _fid_of(data, b"hello.txt")
    data[at + byte] ^= 0x41
    found, fs = _read(data)
    assert set(found) >= NAMES - {"/hello.txt"} and len(found) == len(NAMES)
    assert fs.problems
    for path in NAMES - {"/hello.txt"}:
        assert fs.open(found[path]).read() == fs.open(sound[path]).read()
    if byte != 39 and byte != 19:
        assert found["/hello.txt"].note                      # listed by its own name, and flagged


def test_an_identifier_past_reading_is_said_and_the_next_are_listed():
    data = _image()
    at = _fid_of(data, b"hello.txt")
    data[at:at + 40] = bytes(40)
    found, fs = _read(data)
    assert set(found) == NAMES - {"/hello.txt"}
    [said] = fs.problems
    assert "of directory / hold no identifier that can be read" in said and said == fs.unreadable["/"]


def test_the_search_for_the_next_identifier_is_bounded_and_says_so(monkeypatch):
    data = _image()
    at = _fid_of(data, b"hello.txt")
    data[at:at + 40] = b"\x01" * 40
    monkeypatch.setattr(udf, "MAX_SEARCH", 32)
    found, fs = _read(data)
    assert "/random.bin" not in found and "/sub" in found
    assert any("hold no identifier" in p for p in fs.problems) and "over 32 bytes searched" in fs.problems[-1]


def test_a_live_file_whose_file_entry_is_damaged_is_listed_by_name(env, capsysbinary):
    data = _image()
    sound, _ = _read(data)
    data[sound["/random.bin"].fe_offset] ^= 1
    found, fs = _read(data)
    assert set(found) == NAMES and not found["/random.bin"].deleted and found["/random.bin"].fe_offset is None
    assert [p for p in fs.problems if p.startswith("/random.bin: its file entry is not readable")] == fs.problems != []
    with pytest.raises(UdfError, match="not readable"):
        fs.open(found["/random.bin"])                        # never as an empty file
    image = env / "bad.img"
    image.write_bytes(data)
    cli.main(["ls", str(image), "/"])
    assert b"random.bin" in capsysbinary.readouterr().out
    cli.main(["stat", str(image), "/random.bin"])
    assert b"listed by name alone" in capsysbinary.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["cat", str(image), "/random.bin"])
    said = capsysbinary.readouterr()
    assert said.out == b"" and b"not readable" in said.err
    try:
        cli.main(["check-volume", str(image)])
    except SystemExit:
        pass
    assert b"/random.bin: its file entry is not readable" in capsysbinary.readouterr().out


def test_a_folder_that_cannot_be_read_costs_only_its_own_names(monkeypatch):
    data = _image()
    sound, _ = _read(data)
    data[sound["/sub"].fe_offset] ^= 1
    found, fs = _read(data)
    assert set(found) == {p for p in NAMES if not p.startswith("/sub/")} and found["/sub"].kind == "dir"
    assert "/sub" in fs.unreadable
    data[sound["/sub"].fe_offset] ^= 1
    struct.pack_into("<H", data, sound["/sub"].fe_offset + 34, 7)              # an allocation type there is not
    found, fs = _read(data)
    assert set(found) == {p for p in NAMES if not p.startswith("/sub/")} and "/sub" in fs.unreadable


def test_an_identifier_marked_as_the_parent_is_listed_when_it_has_a_name():
    data = _image()
    at = _fid_of(data, b"hello.txt")
    data[at + 18] |= 8
    _seal(data, at)
    found, fs = _read(data)
    assert set(found) == NAMES and "marked as the folder's parent" in found["/hello.txt"].note
    assert len(fs.problems) == 1


def _with_root(names: list[tuple[bytes, int, int]], more: list[bytes] = ()) -> bytearray:
    """The image with its /sub made a folder of `names` ((name, block, characteristics)), and `more` blocks at the end
    of the partition's part of the image, the first of them block _with_root.base."""
    data = _image()
    sound, fs = _read(data)
    fe = sound["/sub"].fe_offset
    listing = _fid(b"", 0, 10) + b"".join(_fid(*n) for n in names)
    data[fe:fe + B] = _folder(data[fe:fe + B], listing)
    return data + b"".join(more)


def _block_of(entry) -> int:
    data = _image()
    return entry.fe_offset // B - UdfFS(io.BytesIO(bytes(data))).partition_starts[0]


def test_dots_empty_and_repeated_names_are_listed_and_cannot_leave_the_export(env, capsys):
    sound, _ = _read(_image())
    hello, random_bin = _block_of(sound["/hello.txt"]), _block_of(sound["/random.bin"])
    data = _with_root([(b"..", hello, 0), (b".", hello, 0), (b"", hello, 0), (b"twice", hello, 0),
                       (b"twice", random_bin, 0)])
    found, fs = _read(data)
    inside = [e for e in fs.entries() if e.path.startswith("/sub/")]
    assert [e.path for e in inside] == ["/sub/\\x2E\\x2E", "/sub/\\x2E", "/sub/\\(empty)", "/sub/twice", "/sub/twice"]
    assert [bool(e.note) for e in inside] == [True, True, True, False, True] and len(fs.problems) == 4
    image, out = env / "dots.img", env / "a" / "out"
    image.write_bytes(data)
    cli.main(["cat", str(image), "/sub/\\x2E\\x2E"])
    assert capsys.readouterr().out.encode() == fs.open(sound["/hello.txt"]).read()
    cli.main(["cp", "-r", str(image), "/sub", "-o", str(out)])
    written = [p for p in env.rglob("*") if p.is_file() and p.read_bytes() == fs.open(sound["/hello.txt"]).read()]
    assert len(written) == 4 and all(p.is_relative_to(out) for p in written)
    big = [p for p in out.rglob("*") if p.is_file() and p.stat().st_size == sound["/random.bin"].size]
    assert len(big) == 1                                        # both files of one name, each with its own contents


def test_a_folder_too_deep_is_said_and_still_listed_at_its_shallow_place():
    """/sub leads down a chain of 256 folders to a folder that /hello.txt's identifier names too."""
    data = _image()
    sound, fs = _read(data)
    fe, base = sound["/sub"].fe_offset, len(data) // B - fs.partition_starts[0]
    like, inner = bytes(data[fe:fe + B]), _block_of(sound["/sub"])
    chain = 256
    more = [_folder(like, _fid(b"", 0, 10) + (_fid(b"c", base + i + 1) if i + 1 < chain else _fid(b"s", inner)))
            for i in range(chain)]
    for name, block in ((b"sub", base), (b"hello.txt", inner)):
        at = _fid_of(data, name)
        struct.pack_into("<I", data, at + 24, block)
        data[at + 18] |= 2
        _seal(data, at)
    found, fs = _read(data + b"".join(more))
    assert "/hello.txt/nested.txt" in found
    assert len(fs.problems) == 1 and "nested deeper than 256" in fs.problems[0] and len(fs.unreadable) == 1


def test_folders_that_share_their_names_blocks_do_not_multiply_them(monkeypatch):
    """100 folders whose data is one list of the same 100: 100 x 100 entries for the 200 KB, and none counted."""
    data = _image()
    sound, fs = _read(data)
    fe, base, n = sound["/sub"].fe_offset, len(data) // B - fs.partition_starts[0], 100
    listing = b"".join(_fid(b"%05d" % i, base + i) for i in range(n))
    like = bytearray(data[fe:fe + B])
    struct.pack_into("<H", like, 34, struct.unpack_from("<H", like, 34)[0] & ~7)
    struct.pack_into("<Q", like, 56, len(listing))
    at = 208 if _tag(bytes(like)) == 266 else 168
    struct.pack_into("<II", like, at, 0, 8)
    struct.pack_into("<II", like, at + 8, len(listing), base + n)
    data[fe:fe + B] = like
    monkeypatch.setattr(udf.bounded.Blocks.__init__, "__defaults__", (9,))
    found, fs = _read(data + bytes(like) * n + listing)
    blocks = -(-len(listing) // B)
    assert blocks == 3 and len(found) < len(NAMES) + n * 5
    assert any("a folder names a block another folder has" in p and "Past the first 9" in p for p in fs.problems)
    assert {"/hello.txt", "/random.bin"} <= set(found)
    assert not any("hold no identifier" in p for p in fs.problems)         # they do: they were not read again
    assert any("not read again here" in why for why in fs.unreadable.values())


def test_the_entry_limit_is_said(monkeypatch):
    monkeypatch.setattr(udf, "MAX_ENTRIES", 4)
    found, fs = _read(_image())
    assert len(found) == 4 and fs.problems == ["more than 4 entries: at least 2 more are not listed"]


def test_a_live_entrys_note_and_the_unread_folder_are_in_the_index(tmp_path):
    from cdexp.blob import LocalDisk
    from cdexp.disk import get_volume

    data = _image()
    sound, _ = _read(data)
    data[sound["/sub"].fe_offset] ^= 1
    image = tmp_path / "bad.img"
    image.write_bytes(data)
    disk = LocalDisk(str(image))
    index.build_index(get_volume(disk, "0"), disk, tmp_path / "i.db", log=lambda *_: None)
    built = index.open_index(tmp_path / "i.db")
    assert "listed by name alone" in built.lookup("/sub")["ntfs"] and "/sub" in built.unreadable()


def test_a_folder_that_claims_blocks_past_the_image_is_gone_through_as_far_as_the_image(monkeypatch):
    data = _image()
    sound, fs = _read(data)
    fe = sound["/sub"].fe_offset
    listing, base = _fid(b"", 0, 10) + _fid(b"in", _block_of(sound["/hello.txt"]), 0), len(data) // B
    like = bytearray(data[fe:fe + B])
    at = 208 if _tag(bytes(like)) == 266 else 168
    struct.pack_into("<H", like, 34, struct.unpack_from("<H", like, 34)[0] & ~7)
    struct.pack_into("<Q", like, 56, 200 << 20)
    struct.pack_into("<II", like, at, 0, 8)
    struct.pack_into("<II", like, at + 8, 200 << 20, base - fs.partition_starts[0])
    struct.pack_into("<H", like, 10, 0)
    _seal(like, 0)
    data[fe:fe + B] = like
    taken, take = [], udf.bounded.Blocks.take
    monkeypatch.setattr(udf.bounded.Blocks, "take",
                        lambda self, block, folder: taken.append(block) or take(self, block, folder))
    found, fs = _read(data + listing.ljust(B, b"\0"))
    assert "/sub/in" in found and len(taken) < 10 and "/sub" in fs.unreadable


def _listed(data) -> list:
    return sorted((e.path, e.size, tuple(e.runs)) for e in UdfFS(io.BytesIO(bytes(data))).entries())


@pytest.mark.parametrize("sectors,said", [
    ([256], "read by its copy at sector 3839"),                     # the anchor, whose copies are at N-256 and N
    ([256, 3839], "read by its copy at sector 4095"),
    (range(96, 112), "read by the reserve sequence"),
    ([256, *range(96, 112)], "read by the reserve sequence"),
])
@pytest.mark.parametrize("damage", [bytes(B), b"\xff" * B])
def test_a_damaged_disc_is_read_by_the_second_copies_it_keeps(env, capsys, sectors, said, damage):
    """One damaged sector of these had cdexp refuse the whole disc."""
    sound = _image()
    data = bytearray(sound)
    for sector in sectors:
        data[sector * B:(sector + 1) * B] = damage
    fs = UdfFS(io.BytesIO(bytes(data)))
    assert _listed(data) == _listed(sound) and any(said in p for p in fs.problems)
    assert not UdfFS(io.BytesIO(bytes(sound))).problems
    path = env / "disc.iso"
    path.write_bytes(data)
    cli.main(["volinfo", str(path)])
    assert "domain" in capsys.readouterr().out


def test_copies_at_the_end_are_no_udf_volume_where_the_start_is_not_udfs():
    """An earlier use of a disk leaves them there: they say nothing of what the disk holds now."""
    data = _image()
    data[256 * B:257 * B] = bytes(B)
    UdfFS(io.BytesIO(bytes(data)))
    data[16 * B:32 * B] = bytes(16 * B)
    with pytest.raises(UdfError, match="no UDF anchor"):
        UdfFS(io.BytesIO(bytes(data)))


def test_a_metadata_file_is_read_by_its_mirrors_file_entry(tmp_path):
    from cdexp.blob import LocalDisk
    from cdexp.disk import volumes

    path = tmp_path / "win.vhd"
    path.write_bytes(lzma.decompress((FIXTURES / "udf-streams-win11-250.vhd.xz").read_bytes()))
    disk = LocalDisk(str(path))
    volume = next(v for v in volumes(disk) if v.fs_type == "udf")
    volume.fh.seek(0)
    data = bytearray(volume.fh.read(volume.size))
    disk.close()
    sound = UdfFS(io.BytesIO(bytes(data)))
    _, number, location, _ = next(m for m in sound.maps if m[0] == "metadata")
    at = sound._physical(number, location)
    data[at:at + sound.block] = bytes(sound.block)
    fs = UdfFS(io.BytesIO(bytes(data)))
    assert [e.path for e in fs.entries()] == [e.path for e in sound.entries()]
    assert any("read by its mirror's" in p for p in fs.problems)
