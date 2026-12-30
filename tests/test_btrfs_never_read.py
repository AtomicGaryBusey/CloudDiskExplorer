"""Sectors the acquisition could not read, on a Btrfs volume that has the same in a second copy (btrfs-two-copies, written by
Linux 6.8 with `-m dup -d dup`): what its checksums show to be right is the evidence's, whichever copy it came from."""

import argparse
import hashlib
import lzma
import re
from pathlib import Path

import pytest
from test_gui import env, server, vol_url  # noqa: F401  (fixtures)
from test_never_read import recorded  # noqa: F401

from cdexp import cli, files, neverread

FIXTURE = Path(__file__).parent / "fixtures" / "btrfs-two-copies.img.xz"
PLAIN, PACKED, UNSUMMED = "/plain.txt", "/packed/numbers.txt", "/unsummed/plain.txt"
TEXT = b"".join(b"%d\n" % n for n in range(1, 6001))
NUMBERS = b"".join(b"%d\n" % n for n in range(1, 40001))


@pytest.fixture
def lost(env, recorded):  # noqa: F811
    """lose(place, ...): zeros there, as an acquisition leaves, and in the record; then a session on the image."""
    data, opened = bytearray(lzma.decompress(FIXTURE.read_bytes())), []

    def lose(*places, record=True):
        for at in places:
            data[at:at + 512] = bytes(512)
        (env / "two.img").write_bytes(data)
        recorded.lost["two.img"] = [at // 512 for at in places] if record else []
        opened.append(cli.Session(argparse.Namespace(disk=str(env / "two.img"), volume="auto")))
        return opened[-1]
    yield lose
    for session in opened:
        session.close()


def _places(session, path) -> list[int]:
    """Where each copy of a file's first extent starts."""
    fs = session.volume.fs
    entry = session.index.lookup_all(path)[0]
    from cdexp.btrfs import _open_inode

    extent = next(e for e in _open_inode(fs.fs, fs._inodes[entry["ref"]]).extents if e.disk_offset)
    chunk = next(c for c in fs.fs._logical_fh.chunks if c.offset <= extent.disk_offset < c.offset + c.length)
    return [stripe.offset + extent.disk_offset - chunk.offset for stripe in chunk.stripes]


def _look(session, path, **how):
    entry = session.index.lookup_all(path)[0]
    look = neverread.Look(session.volume, session.disk, entry, **how)
    return look, b"".join(look.over(files.stream(session.volume, session.disk, entry, **how)))


def _hash(session, path):
    return neverread.hash_of(session.volume, session.disk, session.index.lookup_all(path)[0])


@pytest.fixture
def places(lost):
    session = lost()
    session.volume.fs.entries()
    return {path: _places(session, path) for path in (PLAIN, PACKED, UNSUMMED)}


@pytest.mark.parametrize("path,text", [(PLAIN, TEXT), (PACKED, NUMBERS)])
def test_a_sector_read_from_the_second_copy_is_the_evidences(path, text, places, lost):
    first, second = places[path]
    session = lost(first)
    look, data = _look(session, path)
    assert data == text and look.gap is None and not look.pending
    assert "was read from another, which is sound" in session.volume.fs.damage_said(session.index.lookup_all(path)[0]["ref"])
    assert _hash(session, path) == hashlib.sha256(text).hexdigest()


@pytest.mark.parametrize("path", [PLAIN, PACKED])
def test_a_sector_lost_in_both_copies_is_not(path, places, lost):
    session = lost(*places[path])
    entry = session.index.lookup_all(path)[0]
    look = neverread.Look(session.volume, session.disk, entry)
    try:
        look.during(lambda: b"".join(files.stream(session.volume, session.disk, entry)))
    except Exception:       # noqa: BLE001 - what is compressed does not decode
        assert path == PACKED
    assert look.gap.watched and look.gap.bytes >= 512 and places[path][0] in [at for _, at, _ in look.gap.spots]
    if path == PLAIN:
        with pytest.raises(files.NeverRead):
            _hash(session, path)


def test_stat_does_not_say_what_only_reading_tells(places, lost, capsys):
    session = lost(places[PLAIN][0])
    entry = session.index.lookup_all(PLAIN)[0]
    assert neverread.of_entry(session.volume, session.disk, entry) == [("", None)]
    other = lost(places[PLAIN][1])          # the first copy is whole, and the one that is read
    assert neverread.of_entry(other.volume, other.disk, entry) == []


def test_a_file_without_checksums_is_told_by_its_place(places, lost):
    """Which copy is right cannot be known: the first is read, and what is lost in it is lost."""
    look, data = _look(lost(places[UNSUMMED][0]), UNSUMMED)
    assert data[:512] == bytes(512) and look.gap.bytes == 512 and not look.gap.watched


def test_a_small_file_in_a_tree_block_read_from_its_second_copy_is_whole(env, recorded):  # noqa: F811
    """A small file lies in the tree itself: its place is not known, so what is read for it is watched. The same holds for
    every file of a volume that is put together from others (LVM, RAID)."""
    image, small = env / "small.img", "/etc/untouched.txt"
    data = bytearray(lzma.decompress((FIXTURE.parent / "btrfs-log.img.xz").read_bytes()))
    text = b"".join(b"%d\n" % n for n in range(1, 101))
    copies = [m.start() for m in re.finditer(re.escape(text), data)]
    assert len(copies) >= 2
    image.write_bytes(data)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs = session.volume.fs
    inode = fs._inodes[session.index.lookup_all(small)[0]["ref"]] if fs.entries() else None
    cursor = inode.subvolume.tree.cursor()
    assert cursor.search(inode.inum, 108, 0)
    chunk = next(c for c in fs.fs._logical_fh.chunks if c.offset <= cursor._address < c.offset + c.length)
    first, second = [stripe.offset + cursor._address - chunk.offset for stripe in chunk.stripes]
    session.close()
    for lost_at, whole in (((first,), True), ((first, second), False)):
        for at in lost_at:
            data[at + 512:at + 1024] = bytes(512)
        image.write_bytes(data)
        recorded.lost["small.img"] = [at // 512 + 1 for at in lost_at]
        session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
        try:
            entry = session.index.lookup_all(small)[0]
            look = neverread.Look(session.volume, session.disk, entry)
            assert look.pending
            if whole:
                assert look.during(lambda: b"".join(files.stream(session.volume, session.disk, entry))) == text
            else:                       # the item that holds its contents is lost with the sector: refused, where it gave zeros
                with pytest.raises(files.ContentsUnavailable, match="its attributes could not all be read"):
                    look.during(lambda: b"".join(files.stream(session.volume, session.disk, entry)))
            assert (look.gap is None) is whole
        finally:
            session.close()


def test_a_damaged_checksum_proves_nothing(places, lost, monkeypatch):
    """Where no checksum of a sector is known, its lost bytes stay lost."""
    from cdexp import btrfs

    session = lost(places[PACKED][0])
    monkeypatch.setattr(btrfs._CheckedData, "_wanted", lambda self, start, length: iter([(start, None)]))
    entry = session.index.lookup_all(PACKED)[0]
    look = neverread.Look(session.volume, session.disk, entry)
    with pytest.raises(Exception):      # noqa: B017 - the zeros do not decode
        look.during(lambda: b"".join(files.stream(session.volume, session.disk, entry)))
    assert look.gap


def test_reads_that_nobody_looks_at_are_not_kept():
    with neverread.proving() as proof:
        assert neverread._reading.get() is None
    assert proof.heard == []
