"""Btrfs tree blocks: each has a checksum, and mostly a second copy on the same device (the DUP profile). cdexp/btrfs.py
checks each and reads the other copy where the first is damaged, as Linux does; it listed a damaged one as it was."""

import base64
import errno
import io
import struct
import zlib

import pytest

from cdexp import btrfs, cli, files
from cdexp.btrfs import BtrfsError, BtrfsFS
from cdexp.disk import volumes
from test_btrfs import _image, _manifest, _node, _remote_error, env  # noqa: F401 (env is a fixture)

# superblocks mkfs.btrfs 6.6 made with --csum, zlib and base85
SUPERBLOCKS = {
    "xxhash": (
        'c-mW0|K~#E(JiJ7IDjA!C@DD`x449Y0RsagSey|mAMfN5lolNC%LdbM;1Wd2A%GEwksJ_tCNKrl2Ujcrl7nI(yAeqZ3@}4!M`k3w'
        'jOZ3HG_b-AgkikEODaZ2CDMD*>d+#&mXEhrV0wKNjA#H&Vow+tU}?JnOfsRVP(tA|f|DK-kVYg?h<@}0hmgO3Rh}LejDk@x3P!;w'
        '7zLvM6*NF<O;)s87Qw%W%6C9he*lf|fTkX;Y0OBjJE2W*c(WPW6lX)L{n>E2(*a#Sjoir)h|-*gHPPYxh5%H)1DbjVba_DrtUZAP'
        'j1;;P5<V<&dm!$F^BV$D`RMLs2tbpkl{-hlC?F9407BYN69'
    ),
    "sha256": (
        'c-l+lI%M?0JXG7`d6lzs{e+UFmH%}G`Ndt-n|{~q%yG{Y1Og=`XX6%^P%vO%U}OLR2+6<@@8l7b798)(2IVsxxCD`M2!JU;2OJQ2'
        'CNKrl2Ujcrl7nI(yAeqZ3@}4!M<{~{#Q>NE3=OPs17R31c-eeyMeawB)%yizufO>?!5!1<qhLe>XcBwEzyM3z4T$uIq(TXW&j?O>'
        'Oh6iuL?Qao6C6VR0#<o?STG7k!6+C7qhJ(_0#widsWn;AYFPyTA}ZejP5l8hz5|+iw5Bm5x$cBE!QstjXj7aGt@dZb<xU55{WNkX'
        'Lm*0X9@a#M^BV$C`3`969nj?k8L;*Q4lq*aPDuE$!0my!6V7i4MCGHqlOX_2o>uN01*3pO008FCW#R'
    ),
    "blake2": (
        'c-qVGTym`EwYB%8&FShqGIHFxx;2lJr?53!hv&#QpVeL}2n0$>&c-b+p<uwkz{mgs5R!o*-pL~<EjZqn4a#RYa0w#i5CBtx4mcq4'
        'OkfJ853X1MBnQPnb|aD+7+{9dj?74WMsy1p8d%{5!Z2R2f<v|Ad%s)ajtNU5tuLJ9!Swnl7|{Tl#GWuPz|wXDm}Ejzp@hO`1SdTv'
        'AdN_(5dG*04k3R5t2{j{7zLwX6pVsVFbYNiDrkVznyhHGEP{U#mG6M2{s0=^0Zlzx)0mN5cS4)s@Mbf#Db9vg`?KM4rvtiv8o84p'
        '5T!W}Yof#X4FRZp2Q>8#=<<RLSbG8o7%6loBz#!l_CVYT=QjkR^3mPN5P&96D|e29Q9vR902ba`N&'
    ),
}


@pytest.mark.parametrize("name, kind, length", [("xxhash", 1, 8), ("sha256", 2, 32), ("blake2", 3, 32)])
def test_checksums_as_btrfs_progs_writes_them(name, kind, length):
    raw = zlib.decompress(base64.b85decode(SUPERBLOCKS[name]))
    assert raw[0x40:0x48] == btrfs.MAGIC and struct.unpack_from("<H", raw, 0xC4)[0] == kind
    want = btrfs._checksum(kind, raw[32:])
    assert len(want) == length and raw[:32] == want.ljust(32, b"\0")
    assert btrfs._checksum(kind, raw[33:] + b"x") != want
    assert btrfs._checksum(9, raw[32:]) is None


def _sealed(block: bytes) -> bytes:
    return btrfs._checksum(0, block[32:]).ljust(32, b"\0") + block[32:]


def _blocks() -> dict[int, tuple[int, int]]:
    """{logical address: the places of its two copies} of each tree block a listing of the volume reads: the chunk
    tree's, the root tree's and the top level's."""
    from dissect.btrfs import btrfs as module

    met, real = set(), module.Btrfs._read_node
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module.Btrfs, "_read_node", lambda self, address: met.add(address) or real(self, address))
        fs = BtrfsFS(io.BytesIO(_image()))
        fs.entries()
    out = {}
    for address in met:
        chunk = next(c for c in fs.fs._logical_fh.chunks if c.offset <= address < c.offset + c.length)
        out[address] = tuple(s.offset + address - chunk.offset for s in chunk.stripes)
    assert len(out) == 3 and all(len(places) == 2 for places in out.values())
    return out


def _listing(fs):
    return [(e.path, e.kind, e.size, e.mtime, e.link, fs.open(e).read() if e.kind == "file" else None)
            for e in fs.entries()]


def _flip(block):
    return block[:200] + bytes([block[200] ^ 1]) + block[201:]


def _older(block):
    return _sealed(block[:80] + struct.pack("<Q", struct.unpack_from("<Q", block, 80)[0] - 1) + block[88:])


def _elsewhere(block):
    return _sealed(block[:48] + struct.pack("<Q", 0x5000) + block[56:])


def _others(block):
    return _sealed(block[:32] + bytes(16) + block[48:])


@pytest.mark.parametrize("harm, said", [
    (_flip, "its checksum is wrong"), (lambda b: bytes(len(b)), "only zeros"), (_older, "it is of generation "),
    (_elsewhere, "its header gives its address as 0x5000"), (_others, "its header has another file system's ID")])
def test_the_other_copy_is_read(harm, said):
    whole = BtrfsFS(io.BytesIO(_image()))
    want = _listing(whole)
    assert not whole.problems and not whole.tree_damage()
    blocks, data = _blocks(), bytearray(_image())
    for first, _ in blocks.values():
        data[first:first + 16384] = harm(bytes(data[first:first + 16384]))
    fs = BtrfsFS(io.BytesIO(bytes(data)))
    assert _listing(fs) == want and not fs.unreadable
    line, = fs.problems
    assert line.startswith(f"tree blocks damaged in the first copy and read from another, which is sound: 3 ")
    assert line.count(said) == 3
    assert not any(fs.damage_said(e.ref) for e in fs.entries())
    # and the second copy damaged alone is nothing to say: the first is sound
    data = bytearray(_image())
    for _, second in blocks.values():
        data[second:second + 16384] = bytes(16384)
    fs = BtrfsFS(io.BytesIO(bytes(data)))
    assert _listing(fs) == want and not fs.problems


class _BadSectors(io.BytesIO):
    bad: list = []

    def read(self, n=-1):
        at = self.tell()
        data = super().read(n)
        if any(at < start + 16384 and start < at + len(data) for start in self.bad):
            raise OSError(errno.EIO, "Input/output error")
        return data


def test_a_first_copy_that_cannot_be_read():
    want, blocks = _listing(BtrfsFS(io.BytesIO(_image()))), _blocks()
    disk = _BadSectors(_image())
    disk.bad = [first for first, _ in blocks.values()]
    fs = BtrfsFS(disk)
    assert _listing(fs) == want and "Input/output error" in fs.problems[0]
    disk = _BadSectors(_image())
    disk.bad = [place for places in blocks.values() for place in places]
    with pytest.raises(BtrfsError, match="Input/output error"):
        BtrfsFS(disk)


def _leaf_of(name: bytes, blocks, data) -> tuple[int, int]:
    return next(places for places in blocks.values() if name in data[places[0]:places[0] + 16384]
                and struct.unpack_from("<Q", data, places[0] + 88)[0] == 5)     # owner: the top level's tree


def test_a_block_with_no_sound_copy_is_said_where_it_counts(env, capsys):
    """It is listed still, as far as it goes, and the folders and files read through it say so."""
    data, blocks = bytearray(_image()), _blocks()
    places = _leaf_of(b"hello.txt", blocks, data)
    for place in places:                                            # a harmless byte: what is listed stays right
        at = data.index(b"hello.txt", place)
        data[at:at + 9] = b"jello.txt"
    path = env / "damaged.img"
    path.write_bytes(data)
    vol, = volumes(cli.open_any(str(path)))
    fs = vol.fs
    entries = {e.path: e for e in fs.entries()}
    assert any(line.startswith("tree blocks damaged in every copy there is: what was read through them can be wrong")
               for line in fs.problems)
    assert fs.unreadable["/"].startswith("in part: read through 1 tree block damaged in every copy (logical address 0x")
    row = {"kind": "file", "ref": next(e.ref for p, e in entries.items() if e.kind == "file")}
    said = files.damage_passed_said(vol, row)
    assert said.startswith("1 of the tree blocks that say what this file holds and where are damaged in every copy")
    assert files.damage_passed_said(vol, {"kind": "dir", "ref": 0}) == ""
    cli.main(["index", str(path)])
    assert "damaged in every copy" in capsys.readouterr().err
    cli.main(["cat", str(path), next(p for p, e in entries.items() if e.kind == "file" and e.size)])
    assert "damaged in every copy" in capsys.readouterr().err
    capsys.readouterr()
    cli.main(["volinfo", str(path), "-v", "0"])
    assert "damaged in every copy" in capsys.readouterr().out


def test_the_better_of_two_damaged_copies_is_read():
    data, blocks = bytearray(_image()), _blocks()
    first, second = _leaf_of(b"hello.txt", blocks, data)
    data[first:first + 16384] = bytes(16384)
    assert not any(data[second + 8000:second + 8064])
    data[second + 8000] = 1                                         # in its unused middle: its header and items stay
    fs = BtrfsFS(io.BytesIO(bytes(data)))
    assert {e.path for e in fs.entries() if e.kind == "file"} == {p for p, v in _manifest().items() if v[0] == "file"}
    assert "/" in fs.unreadable and "only zeros" in fs.problems[-1]


def test_a_superblock_changed_or_of_an_unknown_checksum():
    data = bytearray(_image())
    assert btrfs._checksum(0, bytes(data[0x10020:0x11000])) == data[0x10000:0x10004]
    data[0x10000 + 0x12B] ^= 1                                      # in the label
    assert BtrfsFS(io.BytesIO(bytes(data))).problems == [
        "the superblock's checksum is wrong: something in it was changed or is damaged"]
    data = bytearray(_image())
    data[0x100C4] = 9
    fs = BtrfsFS(io.BytesIO(bytes(data)))
    assert fs.problems == ["checksum type 9 is not known here: the volume's tree blocks and the "
                           "files' contents were not checked"]
    assert len(fs.entries()) == len(BtrfsFS(io.BytesIO(_image())).entries())


def test_many_damaged_blocks_are_counted_not_listed():
    blocks = btrfs._Blocks(BtrfsFS(io.BytesIO(_image())).fs.sb)
    for n in range(5):
        blocks.note(blocks.unsound, 0x1000 * n, "only zeros")
    line, = blocks.said()
    assert "missing: 5 (logical address 0x0: only zeros; 0x1000: only zeros; 0x2000: only zeros; and 2 more)" in line


def test_a_volume_given_another_id_is_sound():
    """btrfstune -m: the volume's ID is changed, and its blocks keep the one the superblock has as the metadata's."""
    data = bytearray(_image())
    sb = BtrfsFS(io.BytesIO(_image())).fs.sb
    old, flags = bytes(sb.fsid), sb.incompat_flags
    at = data.index(struct.pack("<Q", flags), 0x10080, 0x100D0)
    data[at:at + 8] = struct.pack("<Q", flags | btrfs.METADATA_UUID)
    data[0x10020:0x10030] = bytes(range(16))
    where = type(sb).fields["metadata_uuid"].offset
    data[0x10000 + where:0x10000 + where + 16] = old
    data[0x10000:0x10020] = _sealed(bytes(data[0x10000:0x11000]))[:32]
    fs = BtrfsFS(io.BytesIO(bytes(data)))
    assert fs.fs.sb.fsid != old and len(fs.entries()) > 3 and not fs.problems


def test_a_copy_older_than_the_block_above_says_is_not_the_one_it_leads_to():
    """A write that never reached the first copy: the block there is whole, with a sound checksum, and out of date."""
    from types import SimpleNamespace

    from dissect.btrfs import btrfs as module
    from dissect.btrfs.c_btrfs import BTRFS_BLOCK_GROUP

    disk = bytearray(0x20000)
    old = _node(0x2000, 0, [1, 2])
    for at, block in ((0x1000, _node(0x1000, 1, [(1, 0x2000)])), (0x2000, _older(old))):
        disk[at:at + 4096] = _sealed(block)
        disk[0x10000 + at:0x10000 + at + 4096] = _sealed(old if at == 0x2000 else block)
    fh = io.BytesIO(bytes(disk))
    chunk = SimpleNamespace(offset=0, length=0x10000, type=BTRFS_BLOCK_GROUP.DUP,
                            stripes=[SimpleNamespace(fh=fh, offset=at) for at in (0, 0x10000)])
    volume = SimpleNamespace(
        node_size=4096, _logical_fh=SimpleNamespace(_chunk_offsets=[0], chunks=[chunk]),
        _read_node=lambda address: bytes(disk[address:address + 4096]),
        sb=SimpleNamespace(csum_type=0, nodesize=4096, incompat_flags=0, fsid=bytes(16), chunk_root=0, generation=1))
    tree = module.BTree(volume, root_offset=0x1000)
    assert [item.key.objectid for item, _ in tree.cursor().walk()] == [1, 2]
    assert volume.cdexp_blocks.mended == {0x2000: "it is of generation 0, not 1"} and not volume.cdexp_blocks.unsound


def test_a_source_that_does_not_answer_for_the_second_copy_is_no_damage():
    from cdexp.unread import unanswered

    blocks = _blocks()
    data = bytearray(_image())
    for first, _ in blocks.values():
        data[first:first + 16384] = bytes(16384)

    class Gone(io.BytesIO):
        def read(self, n=-1):
            if self.tell() in {second for _, second in blocks.values()}:
                raise _remote_error()
            return super().read(n)

    with pytest.raises(Exception) as caught:
        BtrfsFS(Gone(bytes(data)))
    assert unanswered(caught.value) is not None and not isinstance(caught.value, BtrfsError)
