"""LABEL@replayed of a Btrfs volume (cdexp/btrfsreplay.py) against what Linux 6.8 lists after its own replay of the same volume.

The volumes btrfs-cut-N are of tests/linuxvm/btrfscuts.py: random work, some of it synced, and the disk copied while mounted. Of 200
such volumes compared on 2026-12-29, 195 were the same in every name, size, owner, mode, link count, attribute and byte (but
for the empty folder that a snapshot has in the place of a subvolume, of which cdexp gives the name alone), and the
other five Linux refused to mount, as cdexp makes no view of them. These six run every rule of the replay."""

import argparse
import hashlib
import json
import lzma
import stat
import struct
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import fixturecopy
from cdexp import btrfsreplay, cli, disk, files, index, notreplayed, replayed, volmeta
from cdexp.btrfslog import DIR_INDEX, DIR_LOG_INDEX, INODE_ITEM, INODE_REF
from cdexp.btrfsreplay import EXTENT_DATA, INODE_EXTREF, XATTR, Budget, Subvolume

FIXTURES = Path(__file__).parent / "fixtures"
CUTS = json.loads(lzma.decompress((FIXTURES / "btrfs-cuts.json.xz").read_bytes()))
STAMPED = ("mtime", "ctime")            # Linux gives what the replay changes the names of the time of the replay


@pytest.fixture
def opened(tmp_path):
    held = []

    def open_one(name, change=None):
        path = tmp_path / f"{name}.img"
        fixturecopy.unpack(FIXTURES / f"{name}.img.xz", path)
        if change:
            with open(path, "r+b") as fh:
                change(fh)
        held.append(cli.open_any(str(path)))
        return held[-1], disk.get_volume(held[-1], "0")
    yield open_one
    for one in held:
        one.close()


def _rows(fs) -> dict:
    out = {}
    for entry in fs.entries():
        node = fs._inodes[entry.ref]
        row = {"mode": entry.attributes, "size": node.size, "mtime": entry.mtime, "ctime": entry.ctime, "uid": entry.uid,
               "nlink": node.inode.nlink}
        if entry.kind == "symlink":
            row["link"] = entry.link
        elif entry.kind == "file":
            row["sha"] = hashlib.sha256(fs.open(entry).read()).hexdigest()
            assert not fs.damage_said(entry.ref)        # its sectors have the checksums that the log gives them
        row["xattr"] = {name.decode(): record[30 + len(name):].hex() for data in fs.attribute_items(entry.ref)
                        for name, record in btrfsreplay._attributes(bytes(data))}
        out[entry.path.lstrip("/")] = row
    return out


@pytest.mark.parametrize("number", [n for n in CUTS if CUTS[n]["after"]])
def test_the_view_is_what_linux_shows_after_its_replay(opened, number):
    linux = CUTS[number]["after"]
    _, base = opened(f"btrfs-cut-{number}")
    as_it_lies = set(_rows(base.fs))
    view = replayed.view_of(base)
    here = _rows(view.fs)
    assert set(here) == set(linux) and view.fs.problems == []
    newest = max(row[k] or 0 for row in here.values() for k in STAMPED)
    for path, row in linux.items():
        if here[path]["mode"] is None:              # the place of a subvolume within a snapshot, which holds nothing
            assert path.startswith("snap/")
            continue
        for what, value in row.items():
            if here[path][what] != value:
                assert what in STAMPED and value > newest, (path, what, value, here[path][what])
    assert set(_rows(base.fs)) == as_it_lies        # the volume itself reads as before


def test_there_is_no_view_where_linux_does_not_mount(opened):
    refused, = (n for n in CUTS if not CUTS[n]["after"])
    _, base = opened(f"btrfs-cut-{refused}")
    with pytest.raises(replayed.NoReplay, match="takes away the name of a subvolume") as why:
        replayed.view_of(base)
    assert not why.value.nothing
    assert "There is no 0@replayed view of it: " in notreplayed.for_index(base)[0]


def test_a_volume_with_no_log_has_no_view(opened):
    _, base = opened("btrfs-two-copies")
    with pytest.raises(replayed.NoReplay) as why:
        replayed.view_of(base)
    assert why.value.nothing and replayed.offered(base) == (None, None)


def test_the_view_through_the_commands(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = str(tmp_path / "v.img")
    fixturecopy.unpack(FIXTURES / "btrfs-log.img.xz", tmp_path / "v.img")
    cli.main(["info", path])
    said = capsys.readouterr().out
    assert "[0@replayed] volume 0, the volume as Linux would show it after its replay of the log tree" in said
    assert "6 inodes of 2 subvolumes read from the log, 6 of them different in place" in said
    cli.main(["cat", "-v", "0@replayed", path, "/home/letters/third.txt"])
    out = capsys.readouterr()
    assert out.out == "letter three\n" and "read with the log tree replayed in memory by cdexp" in out.err
    session = cli.Session(argparse.Namespace(disk=path, volume="0@replayed"))
    row, = session.index.lookup_all("/home/letters/new.txt")
    assert b"".join(files.stream(session.volume, session.disk, row)) == b"a new letter\n" * 1000
    assert replayed.rests_on(session.volume, row) == session.volume.replay.short
    fields = volmeta.read(session.volume)["fields"]
    assert (fields["logged_files_and_folders"], fields["logged_subvolumes"]) == (6, 2)
    assert fields["logged_files_and_folders_different_in_place"] == 6
    assert all(fields[f"journal_{what}"] is None for what in ("transactions_replayed", "blocks_read_from_it", "blocks_different_in_place"))
    session.close()


def test_the_index_of_the_view_says_what_it_is(opened, tmp_path):
    image, base = opened("btrfs-log")
    assert ". 0@replayed is the volume with its journal replayed in memory (-v 0@replayed)" in notreplayed.for_index(base)[0]
    built = index.build_index(replayed.view_of(base), image, tmp_path / "i.db", log=lambda *_: None)
    assert built.problems()[0].startswith("the volume as Linux would show it after its replay of the log tree")
    assert "here the times are those on the disk" in built.problems()[0]
    built.db.close()


def test_a_damaged_block_of_the_log_makes_no_view(opened):
    _, base = opened("btrfs-log")
    where = []
    for oid in (5, 256):
        for item, data in _log_roots(base):
            if item == oid:
                where.append(data)
    places = [stripe for address in where for stripe in _places(base.fs.fs, address)]

    def damage(fh):
        for at in places:
            fh.seek(at + 200)
            old = fh.read(1)
            fh.seek(at + 200)
            fh.write(bytes([old[0] ^ 1]))
    _, base = opened("btrfs-log", damage)
    with pytest.raises(replayed.NoReplay):
        replayed.view_of(base)


def _log_roots(volume):
    from cdexp.btrfslog import _Reader

    reader = _Reader(volume.fs)
    return [(key[2], struct.unpack_from("<Q", data, 176)[0]) for key, data
            in reader.items(reader.tree(volume.fs.fs.sb.log_root, volume.fs.fs.sb.generation + 1)) if key[1] == 132]


def _places(btrfs, address):
    for chunk in btrfs._logical_fh.chunks:
        if chunk.offset <= address < chunk.offset + chunk.length:
            return [stripe.offset + address - chunk.offset for stripe in chunk.stripes]
    raise AssertionError(address)


# -- one rule at a time, on trees made here ------------------------------------------------------------------------------

class Tree:
    """A subvolume's tree of these items: {(inode, type, offset): data}."""

    def __init__(self, items):
        self.groups: dict = {}
        for (inode, kind, offset), data in sorted(items.items()):
            self.groups.setdefault((inode, kind), {})[offset] = data

    def cursor(self):
        return self

    def iter(self, inode, kind, offset, ignore_offset):
        for at, data in self.groups.get((inode, kind), {}).items():
            if at >= offset:
                yield SimpleNamespace(key=SimpleNamespace(offset=at)), data


FILE, FOLDER = stat.S_IFREG | 0o644, stat.S_IFDIR | 0o755


def _inode(mode=FILE, size=0, links=1, generation=7, held=0) -> bytes:
    raw = bytearray(160)
    struct.pack_into("<QQQQ", raw, 0, generation, generation, size, held)
    struct.pack_into("<I", raw, 40, links)
    struct.pack_into("<I", raw, 52, mode)
    return bytes(raw)


def _entry(target, name, kind=INODE_ITEM, file_type=1) -> bytes:
    return struct.pack("<QBQQHHB", target, kind, 0, 7, 0, len(name), file_type) + name


def _ref(index, name) -> bytes:
    return struct.pack("<QH", index, len(name)) + name


def _extent(length, at=1 << 20, skipped=0, kind=1) -> bytes:
    return struct.pack("<QQBBHB", 7, length, 0, 0, 0, kind) + struct.pack("<QQQQ", at, length, skipped, length)


NEW = {(258, INODE_ITEM, 0): _inode()}
BASE = {(256, INODE_ITEM, 0): _inode(FOLDER, 6), (256, INODE_REF, 256): _ref(0, b".."),
        (256, DIR_INDEX, 2): _entry(257, b"one"), (257, INODE_ITEM, 0): _inode(size=8192, held=8192), (257, INODE_REF, 256): _ref(2, b"one"),
        (257, EXTENT_DATA, 0): _extent(8192)}


def _replayed(log, base=BASE, no_holes=True, left=10_000):
    by_group: dict = {}
    for (inode, kind, offset), data in log.items():
        by_group.setdefault((inode, kind), {})[offset] = data
    one = Subvolume(Tree(base), by_group, Budget(left), 4096, no_holes)
    one.replay()
    return one.at


def _size(raw):
    return struct.unpack_from("<Q", raw, 16)[0]


def test_an_inode_logged_only_as_being_there_gives_its_size_alone():
    at = _replayed({(257, INODE_ITEM, 0): _inode(stat.S_IFREG | 0o600, size=5000, generation=0)})
    assert _size(at.inode(257)) == 5000 and struct.unpack_from("<I", at.inode(257), 52)[0] == FILE
    at = _replayed({(257, INODE_ITEM, 0): _inode(size=0, generation=0)})
    assert _size(at.inode(257)) == 8192


def test_an_inode_logged_with_no_link_left_is_passed_over_with_all_it_has():
    at = _replayed({(257, INODE_ITEM, 0): _inode(size=1, links=0), (257, EXTENT_DATA, 0): _extent(4096, at=1 << 21),
                    (257, INODE_REF, 256): _ref(9, b"other")})
    assert at.group(257, INODE_ITEM)[0] == BASE[257, INODE_ITEM, 0] and at.group(257, EXTENT_DATA) == {0: _extent(8192)}
    assert set(at.by_name(256)) == {b"one"}


def test_an_extent_is_cut_on_both_sides_and_what_is_held_is_counted():
    log = {(257, INODE_ITEM, 0): _inode(size=16384), (257, EXTENT_DATA, 4096): _extent(4096, at=1 << 21)}
    base = {**BASE, (257, EXTENT_DATA, 0): _extent(16384), (257, INODE_ITEM, 0): _inode(size=16384)}
    at = _replayed(log, base)
    front, middle, end = (at.group(257, EXTENT_DATA)[n] for n in (0, 4096, 8192))
    assert struct.unpack_from("<QQQQ", front, 21) == (1 << 20, 16384, 0, 4096)
    assert middle == _extent(4096, at=1 << 21)
    assert struct.unpack_from("<QQQQ", end, 21) == (1 << 20, 16384, 8192, 8192)
    assert struct.unpack_from("<Q", at.inode(257), 24)[0] == 16384


@pytest.mark.parametrize("no_holes, kept", [(True, [0]), (False, [0, 4096])])
def test_a_logged_hole_takes_the_contents_away(no_holes, kept):
    at = _replayed({(257, INODE_ITEM, 0): _inode(size=8192), (257, EXTENT_DATA, 4096): _extent(4096, at=0)}, no_holes=no_holes)
    assert sorted(at.group(257, EXTENT_DATA)) == kept
    assert struct.unpack_from("<Q", at.inode(257), 24)[0] == 4096


def test_names_go_only_in_the_ranges_that_the_log_holds_whole():
    base = {**BASE, (256, INODE_ITEM, 0): _inode(FOLDER, 12), (256, DIR_INDEX, 5): _entry(258, b"two"),
            (258, INODE_ITEM, 0): _inode(), (258, INODE_REF, 256): _ref(5, b"two")}
    folder = {(256, INODE_ITEM, 0): _inode(FOLDER, 99)}
    at = _replayed({**folder, (256, DIR_LOG_INDEX, 3): struct.pack("<Q", 9)}, base)
    assert set(at.by_name(256)) == {b"one"} and _size(at.inode(256)) == 6
    assert struct.unpack_from("<I", at.inode(258), 40)[0] == 0
    at = _replayed({**folder, (256, DIR_LOG_INDEX, 6): struct.pack("<Q", 9)}, base)
    assert set(at.by_name(256)) == {b"one", b"two"}


def test_a_name_in_the_place_of_another_takes_it():
    at = _replayed({(256, INODE_ITEM, 0): _inode(FOLDER, 6), (256, DIR_LOG_INDEX, 2): struct.pack("<Q", 2),
                    (256, DIR_INDEX, 2): _entry(258, b"uno"), **NEW, (258, INODE_REF, 256): _ref(2, b"uno")})
    assert at.by_name(256) == {b"uno": 2} and not at.group(257, INODE_REF)


def test_a_name_that_the_log_does_not_give_an_inode_goes_from_its_other_item_too():
    old = struct.pack("<QQH", 256, 5, 3) + b"old"
    base = {**BASE, (256, DIR_INDEX, 5): _entry(257, b"old"), (257, INODE_EXTREF, 77): old, (257, INODE_ITEM, 0): _inode(size=8192, links=2)}
    at = _replayed({(257, INODE_ITEM, 0): _inode(size=8192), (257, INODE_REF, 256): _ref(9, b"new")}, base)
    assert at.by_name(256) == {b"new": 9} and not at.group(257, INODE_EXTREF)
    assert struct.unpack_from("<I", at.inode(257), 40)[0] == 1


def test_an_extent_that_ends_before_the_range_stays_and_the_next_one_goes():
    base = {**BASE, (257, EXTENT_DATA, 0): _extent(4096), (257, EXTENT_DATA, 8192): _extent(4096, at=1 << 22)}
    at = _replayed({(257, INODE_ITEM, 0): _inode(size=12288), (257, EXTENT_DATA, 4096): _extent(8192, at=1 << 21)}, base)
    assert at.group(257, EXTENT_DATA) == {0: _extent(4096), 4096: _extent(8192, at=1 << 21)}


def test_a_folder_with_no_name_left_loses_what_is_in_it():
    base = {**BASE, (256, DIR_INDEX, 3): _entry(260, b"dir", file_type=2), (260, INODE_ITEM, 0): _inode(FOLDER, 6),
            (260, INODE_REF, 256): _ref(3, b"dir"), (260, DIR_INDEX, 2): _entry(257, b"too"),
            (257, INODE_REF, 260): _ref(2, b"too"), (257, INODE_ITEM, 0): _inode(size=8192, links=2)}
    at = _replayed({(256, INODE_ITEM, 0): _inode(FOLDER, 12), (256, DIR_LOG_INDEX, 3): struct.pack("<Q", 3)}, base)
    assert not at.group(260, DIR_INDEX) and struct.unpack_from("<I", at.inode(257), 40)[0] == 1


def test_attributes_that_the_log_does_not_have_go():
    def one(name, value):
        return struct.pack("<QBQQHHB", 0, 0, 0, 7, len(value), len(name), 8) + name + value
    base = {**BASE, (257, XATTR, 1): one(b"user.a", b"1") + one(b"user.b", b"2"), (257, XATTR, 2): one(b"user.c", b"3")}
    at = _replayed({(257, INODE_ITEM, 0): _inode(size=8192), (257, XATTR, 1): one(b"user.b", b"new")}, base)
    assert at.group(257, XATTR) == {1: one(b"user.b", b"new")}


@pytest.mark.parametrize("log, why", [
    ({(256, INODE_ITEM, 0): _inode(FOLDER), (256, DIR_LOG_INDEX, 2): struct.pack("<Q", 2)}, "takes away the name of a subvolume"),
    ({(300, INODE_ITEM, 0): _inode(), **NEW, (258, EXTENT_DATA, 0): _extent(4096, kind=0)[:21]}, None),
    ({(257, INODE_ITEM, 0): _inode(size=8192), (257, EXTENT_DATA, 0): b"short"}, ValueError),
    ({(257, INODE_ITEM, 0): b"short"}, ValueError),
    ({(256, INODE_ITEM, 0): _inode(FOLDER), (256, DIR_INDEX, 9): b"short"}, ValueError)])
def test_what_linux_would_not_replay_is_refused(log, why):
    base = {**BASE, (256, DIR_INDEX, 2): _entry(400, b"one", kind=132)} if isinstance(why, str) else BASE
    if why is None:
        assert _replayed(log, base).inode(258)
        return
    with pytest.raises(why if why is ValueError else replayed.NoReplay, match=None if why is ValueError else why):
        _replayed(log, base)


def test_contents_kept_in_the_tree_are_not_cut():
    inline = struct.pack("<QQBBHB", 7, 9000, 0, 0, 0, 0) + b"x"
    with pytest.raises(replayed.NoReplay, match="which Linux does not do"):
        _replayed({(257, INODE_ITEM, 0): _inode(size=4096)}, {**BASE, (257, EXTENT_DATA, 0): inline})


def test_a_file_is_not_put_in_the_place_of_a_subvolume():
    base = {**BASE, (256, DIR_INDEX, 4): _entry(400, b"sub", kind=132)}
    with pytest.raises(replayed.NoReplay, match="in the place of a subvolume"):
        _replayed({**NEW, (258, INODE_REF, 256): _ref(8, b"sub")}, base)


def _seconds(log, base) -> float:
    began = time.process_time()
    _replayed(log, base, left=1 << 20)
    return time.process_time() - began


def test_a_crafted_log_takes_no_longer_than_its_size():
    # Each was a search of all of one table for each row of another: 20,000 by 20,000 rows took minutes.
    n = 20_000
    extents = {(257, EXTENT_DATA, i * 4096): _extent(4096) for i in range(n)}
    assert _seconds({(257, INODE_ITEM, 0): _inode(size=n * 4096), **{key: _extent(4096, at=1 << 21) for key in extents}},
                    {**BASE, **extents}) < 10
    names = {(256, DIR_INDEX, i + 10): _entry(1000 + i, b"%d" % i) for i in range(n)}
    inodes = {(1000 + i, INODE_ITEM, 0): _inode() for i in range(n)}
    refs = {(1000 + i, INODE_REF, 256): _ref(i + 10, b"%d" % i) for i in range(n)}
    ranges = {(256, DIR_LOG_INDEX, i + 10): struct.pack("<Q", n + 9) for i in range(n)}
    assert _seconds({(256, INODE_ITEM, 0): _inode(FOLDER), **ranges}, {**BASE, **names, **inodes, **refs}) < 10
    many = b"".join(_ref(i + 10, b"%d" % i) for i in range(n))
    assert _seconds({**NEW, (258, INODE_REF, 256): many}, BASE) < 10


def test_the_bytes_that_are_held_have_a_limit_too():
    budget = Budget(100, 1000)
    budget.spend(1, 1000)
    with pytest.raises(replayed.NoReplay, match="256 MiB"):
        budget.spend(1, 1)


def test_a_large_log_is_refused_with_no_table_without_end():
    with pytest.raises(replayed.NoReplay, match="more than the 1,048,576 items, or the 256 MiB"):
        _replayed({(257, INODE_ITEM, 0): _inode(size=8192)}, left=3)
