"""Block map updates that an XFS log had begun and not finished, done in LABEL@replayed as Linux does them after its replay
(cdexp/xfsreplay.py, _Map).

kernel-xfs-unfinished-maps is a volume that Linux 6.8 was cut off from while programs swapped the extents of files: its log
has seven such updates open, and its .json what Linux has of each file after its own replay."""

import hashlib
import io
import json
import random
import struct

from types import SimpleNamespace

import pytest

from cdexp import notreplayed, xfsreplay as X

from test_replayed import _raw, _seen, _view

BLOCK, INODE, INO, AT = 512, 512, 64, 64 * 512


def _runs(extents):
    """As FIEMAP's, with neighbours of one kind in one."""
    out = []
    for start, place, n, kind in extents:
        if out and out[-1][3] == kind and out[-1][0] + out[-1][2] == start and out[-1][1] + out[-1][2] == place:
            out[-1][2] += n
        else:
            out.append([start, place, n, kind])
    return out


def test_the_files_are_what_linux_has_after_it_finished_them():
    """Contents, extents and blocks of each file but the one that needs a new tree block, whose place only Linux chooses."""
    view = _view(_raw("xfs-unfinished-maps"))
    replay, seen = view.replay, _seen("xfs-unfinished-maps")
    assert (replay.finished, replay.finished_files, replay.left_out, replay.intents["block map updates"]) == (6, 5, 1, 1)
    sb = X._Volume(view.fh, laid_over=True)
    changes = SimpleNamespace(sb=sb, view=view.fh, extents_left=1 << 20, map_blocks_left=1 << 10)
    others = {}
    for name, (size, blocks, extents, digest) in seen.items():
        node = view.fs.get(f"/{name}")
        tree = X._Map(changes, node.inum)
        assert tree.sound and node.size == size
        mine = _runs((o * 8, sb.byte(f) // 512, n * 8, 0x800 * u) for o, f, n, u in tree.records)
        same = (hashlib.sha256(node.open().read()).hexdigest() == digest, mine == _runs(extents),
                struct.unpack_from(">Q", tree.raw, 64)[0] * 8 == blocks)
        if same != (True, True, True):
            others[node.inum] = same
    assert len(seen) == 8 and others == {replay.unfinished_inodes[0]: (False, False, False)} and len(replay.unfinished_inodes) == 1
    note = replay.note
    assert note.startswith("1 block map updates begun in the log and not finished there is left out, so this is not yet")
    assert "6 block map updates that the log had begun, of 5 files, are finished here, as Linux does" in note
    assert f"The block map updates left out are of file with inode {replay.unfinished_inodes[0]}" in note
    assert notreplayed.for_index(view)[1] is True and replay.unfinished["updates_finished"] == 6


# -- one file's list of extents, on a volume made here -------------------------------------------------------------------

def _record(offset, fsb, blocks, unwritten=0):
    return struct.pack(">QQ", unwritten << 63 | offset << 9 | fsb >> 43, (fsb & (1 << 43) - 1) << 21 | blocks)


def _node(level, records, v5, ino=INO):
    head = 72 if v5 else 24
    raw = bytearray(BLOCK)
    raw[:8] = (b"BMA3" if v5 else b"BMAP") + struct.pack(">HH", level, len(records))
    if v5:
        struct.pack_into(">Q", raw, 56, ino)
    if level:
        most = (BLOCK - head) // 16
        struct.pack_into(f">{len(records)}Q", raw, head, *(k for k, _ in records))
        struct.pack_into(f">{len(records)}Q", raw, head + 8 * most, *(p for _, p in records))
    else:
        raw[head:head + 16 * len(records)] = b"".join(_record(*r) for r in records)
    return raw


class Made:
    """A volume of 4096 blocks with one file, whose records lie in these leaves (None: in the inode)."""

    def __init__(self, records, per=None, v5=True, fork=0, mid=False, many=False):
        self.v5, self.start, self.data = v5, 176 if v5 else 100, bytearray(4096 * BLOCK)
        raw = bytearray(INODE)
        raw[:6] = b"IN" + struct.pack(">HBB", 0o100644, 3 if v5 else 2, 2 if per is None else 3)
        raw[82] = fork
        tree = 0
        if per is None:
            raw[self.start:self.start + 16 * len(records)] = b"".join(_record(*r) for r in records)
        else:
            pages = [records[i:i + per] for i in range(0, len(records), per)]
            level = [(page[0][0], 100 + i) for i, page in enumerate(pages)]
            for i, page in enumerate(pages):
                self.block(100 + i, _node(0, page, v5))
            tree, height = len(pages), 1
            if mid:
                halves = [h for h in (level[:len(level) // 2], level[len(level) // 2:]) if h]
                for i, half in enumerate(halves):
                    self.block(200 + i, _node(1, half, v5))
                level, height, tree = [(h[0][0], 200 + i) for i, h in enumerate(halves)], 2, tree + len(halves)
            room = (fork * 8 or INODE - self.start)
            most = (room - 4) // 16
            assert len(level) <= most
            struct.pack_into(">HH", raw, self.start, height, len(level))
            struct.pack_into(f">{len(level)}Q", raw, self.start + 4, *(k for k, _ in level))
            struct.pack_into(f">{len(level)}Q", raw, self.start + 4 + 8 * most, *(p for _, p in level))
        struct.pack_into(">Q", raw, 64, sum(r[2] for r in records) + tree)
        if many:
            raw[127] |= X.NREXT64
        struct.pack_into(*((">Q", raw, 24) if many else (">I", raw, 76)), len(records))
        if v5:
            struct.pack_into(">Q", raw, 152, INO)
        self.data[AT:AT + INODE] = raw

    def block(self, fsb, raw):
        self.data[fsb * BLOCK:(fsb + 1) * BLOCK] = raw

    def changes(self, **more):
        sb = SimpleNamespace(v5=self.v5, block=BLOCK, inode=INODE, inopblog=0, per=1, agblklog=12, agblocks=4096, agcount=1,
                             size=len(self.data), byte=lambda fsb: fsb * BLOCK, inode_byte=lambda ino: ino * INODE)
        view = X.Pieces(io.BytesIO(bytes(self.data)), len(self.data), BLOCK, 0, BLOCK)
        return SimpleNamespace(**{"sb": sb, "view": view, "extents_left": 1 << 20, "map_blocks_left": 1 << 10, **more})


def _blocks(records):
    out = {}
    for offset, fsb, n, unwritten in records:
        for i in range(n):
            assert offset + i not in out
            out[offset + i] = (fsb + i, unwritten)
    return out


def _first(view, fsb, head):
    """The offset that a tree block begins with, each key over it being the one that its own block begins with."""
    raw = view.at(fsb * BLOCK, BLOCK)
    level, count = struct.unpack_from(">HH", raw, 4)
    if not level:
        return struct.unpack_from(">Q", raw, head)[0] >> 9
    keys, below = (struct.unpack_from(f">{count}Q", raw, at) for at in (head, head + 8 * ((BLOCK - head) // 16)))
    assert list(keys) == [_first(view, child, head) for child in below]
    return keys[0]


def _keys_are_right(tree, view):
    count = struct.unpack_from(">H", tree.raw, tree.start + 2)[0]
    keys, below = (struct.unpack_from(f">{count}Q", tree.raw, tree.start + 4 + at) for at in (0, 8 * ((tree.room - 4) // 16)))
    return list(keys) == [_first(view, child, tree.head) for child in below]


def _pieces(n, step=4):
    """`n` extents of two blocks, none next to another."""
    return [(i * step, 1000 + i * 3, 2, 0) for i in range(n)]


@pytest.mark.parametrize("v5", [True, False])
@pytest.mark.parametrize("n, per, mid, many", [(6, None, False, False), (60, 20, False, False), (60, 6, True, False), (60, 20, False, True)])
def test_random_updates_give_the_blocks_that_a_plain_list_gives(n, per, mid, many, v5):
    many = many and v5                                                              # version 4 has no such counts
    rng = random.Random(n + v5)
    for _ in range(60):
        made = Made(_pieces(n), per, v5, mid=mid, many=many)
        changes = made.changes()
        tree = X._Map(changes, INO)
        assert tree.sound and tree.records == _pieces(n)
        wanted = _blocks(tree.records)
        for _ in range(rng.randrange(1, 9)):
            offset, blocks, unwritten = rng.randrange(n * 4 + 8), rng.randrange(1, 12), rng.randrange(2)
            if rng.random() < .5:
                assert tree.update(500, offset, blocks, X.UNMAPPED)
                wanted = {k: v for k, v in wanted.items() if not offset <= k < offset + blocks}
            else:
                fsb = wanted.get(offset - 1, (rng.randrange(1200, 3000), 0))[0] + 1
                free = not any(offset <= k < offset + blocks for k in wanted)
                assert tree.update(fsb, offset, blocks, X.MAPPED | X.UNWRITTEN * unwritten) is free
                if free:
                    wanted.update({offset + i: (fsb + i, unwritten) for i in range(blocks)})
        assert _blocks(tree.records) == wanted and tree.records == sorted(tree.records)
        assert all(not X._Map._joins(a, b) for a, b in zip(tree.records, tree.records[1:]))
        if not tree.write(0):
            assert per is None and len(tree.records) > tree.room // 16
            assert not changes.view.map                                             # and nothing was changed
            continue
        again = X._Map(made.changes(view=changes.view), INO)
        assert again.sound and again.records == tree.records
        assert again.form == 2 or _keys_are_right(again, changes.view)
        held = 0 if again.form == 2 else len(again.leaves) + len(again.nodes)
        assert struct.unpack_from(">Q", again.raw, 64)[0] == len(wanted) + held
        assert again.form == (2 if len(tree.records) <= tree.room // 16 else 3)


def test_full_and_empty_leaves_are_shared_out_and_no_new_one_is_made():
    full = (BLOCK - 72) // 16                                                       # 27 records
    made = Made(_pieces(full + 24), full)
    tree = X._Map(made.changes(), INO)
    assert [len(s) for s in tree._shares()] == [full, 24]
    assert tree.update(3000, 2, 1, X.MAPPED) and [len(s) for s in tree._shares()] == [26, 26]      # the first was full
    assert tree.write(0)
    assert tree.update(3100, 6, 1, X.MAPPED) and tree.update(3200, 10, 1, X.MAPPED) and tree._shares()
    assert tree.update(3300, 14, 1, X.MAPPED) and tree._shares() is None and not tree.write(0)      # both are
    tree = X._Map(Made(_pieces(full + 24), full).changes(), INO)
    assert tree.update(1, full * 4, 400, X.UNMAPPED) and [len(s) for s in tree._shares()] == [13, 14]


@pytest.mark.parametrize("mid, blocks", [(False, 3), (True, 12)])
def test_a_list_that_fits_in_the_inode_again_has_no_tree(mid, blocks):
    changes = Made(_pieces(60), 6 if mid else 20, mid=mid).changes()
    tree = X._Map(changes, INO)
    room = (INODE - 176) // 16
    assert struct.unpack_from(">Q", tree.raw, 64)[0] == 120 + blocks
    assert tree.update(1, 4 * (room + 1), 400, X.UNMAPPED) and tree.write(0)
    again = X._Map(Made([(0, 1, 1, 0)]).changes(view=changes.view), INO)
    assert (again.form, len(again.records), struct.unpack_from(">Q", again.raw, 64)[0]) == (3, room + 1, 2 * (room + 1) + blocks)
    assert again.update(1, 4 * room, 400, X.UNMAPPED) and again.write(0)
    last = X._Map(Made([(0, 1, 1, 0)]).changes(view=changes.view), INO)
    assert last.sound and (last.form, last.records) == (2, _pieces(room))
    assert struct.unpack_from(">Q", last.raw, 64)[0] == 2 * room


def test_a_file_that_is_not_sound_is_left_as_it_is():
    def sound(made, **more):
        return X._Map(made.changes(**more), INO).sound

    def with_inode(at, value, **kind):
        made = Made(_pieces(60), 20, **kind)
        made.data[AT + at:AT + at + len(value)] = value
        return sound(made)

    def with_leaf(at, value, v5=True):
        made = Made(_pieces(60), 20, v5=v5)
        made.data[101 * BLOCK + at:101 * BLOCK + at + len(value)] = value
        return sound(made)

    assert with_inode(0, b"IN") and with_leaf(0, b"BMA3") and sound(Made(_pieces(60), 20, v5=False))
    for at, value in ((0, b"XX"), (2, b"\x41"), (4, b"\2"), (5, b"\1"), (5, b"\4"), (91, b"\1"), (159, b"\7"), (79, b"\x3b"), (82, b"\xff"),
                      (176, b"\0\0"), (176, b"\0\2"), (176, b"\0\x0b"), (178, b"\0\0"), (178, b"\1\0"), (180 + 160, bytes(6) + b"\xff\xff")):
        assert not with_inode(at, value), (at, value)
    same = struct.pack(">Q", 100)
    assert not with_inode(180 + 8 * 20 + 8, same)                                    # one leaf twice
    for at, value in ((0, b"BMAP"), (4, b"\0\1"), (6, b"\0\0"), (6, b"\0\x1c"), (63, b"\7"), (72, _record(0, 1060, 2)),
                      (72, _record(80, 1060, 0)), (72, _record(80, 4095, 2)), (72, _record(80, 1 << 40, 2))):
        assert not with_leaf(at, value), (at, value)
    assert not with_leaf(0, b"BMA3", v5=False)
    made = Made(_pieces(60), 20)
    assert not sound(made, extents_left=59) and not sound(made, map_blocks_left=2) and sound(made, extents_left=60, map_blocks_left=3)
    struct.pack_into(">I", made.data, AT + 76, 19)                                  # more in the first leaf: no other is read
    changes = made.changes()
    assert not X._Map(changes, INO).sound and changes.map_blocks_left == (1 << 10) - 1
    assert not X._Map(made.changes(), 5000).sound                                    # an inode past the volume
    held = Made(_pieces(6))
    held.data[AT + 79] = 22                                                         # more than an inode has room for
    assert not sound(held)


def test_an_update_that_linux_would_not_do_is_refused():
    tree = X._Map(Made(_pieces(6)).changes(), INO)
    for given in ((3000, 100, 1, 0), (3000, 100, 1, 3), (3000, 100, 1, 1 | 1 << 31), (3000, 100, 1, 1 | 1 << 29), (3000, 100, 0, 1),
                  (3000, 100, 1 << 21, 1), (3000, 1 << 54, 1, 1), (4095, 100, 2, 1), (1 << 40, 100, 1, 1), (3000, 1, 1, 1), (3000, 3, 2, 1)):
        assert not tree.update(*given), given
    assert tree.records == _pieces(6) and tree.update(3000, 2, 2, X.MAPPED)


def test_neighbours_are_joined_as_far_as_an_extent_can_reach():
    tree = X._Map(Made([(0, 1000, 2, 0), (4, 1004, 2, 0), (10, 1010, 1, 1)]).changes(), INO)
    assert tree.update(1002, 2, 2, X.MAPPED) and tree.records == [(0, 1000, 6, 0), (10, 1010, 1, 1)]
    assert tree.update(1009, 9, 1, X.MAPPED) and tree.records[1:] == [(9, 1009, 1, 0), (10, 1010, 1, 1)]
    assert not X._Map._joins((0, 1, X.MAX_EXTENT, 0), (X.MAX_EXTENT, X.MAX_EXTENT + 1, 1, 0))


def test_nothing_is_changed_where_too_much_would_be_kept(monkeypatch):
    changes = Made(_pieces(60), 20).changes()
    tree = X._Map(changes, INO)
    assert tree.update(3000, 2, 1, X.MAPPED)
    monkeypatch.setattr(X, "MAX_HELD", 1023)
    assert not tree.write(0) and not changes.view.map and not changes.view.held
    monkeypatch.setattr(X, "MAX_HELD", 1 << 20)
    changes.view.map.limit = 1
    assert not tree.write(0) and not changes.view.map and not changes.view.held


@pytest.mark.parametrize("told, flags, right", [((1 << 64) - 1, X.MAPPED, False), ((1 << 63) - 1, X.MAPPED, False), (1, X.UNMAPPED, False),
                                                ((1 << 63) - 2, X.MAPPED, True), (2, X.UNMAPPED, True)])
def test_a_count_of_blocks_that_cannot_be_leaves_the_file_as_it_is(told, flags, right):
    made = Made(_pieces(6))
    struct.pack_into(">Q", made.data, AT + 64, told)
    changes = made.changes()
    tree = X._Map(changes, INO)
    assert tree.sound and tree.update(3000, 100 if flags == X.MAPPED else 0, 1 if flags == X.MAPPED else 2, flags)
    assert tree.write(0) is right and bool(changes.view.map) is right


def test_all_of_a_files_updates_are_done_or_none():
    """Of two files, one with an update that cannot be done: it keeps both of its own, and the other's is finished."""
    changes = X._Changes.__new__(X._Changes)
    made = Made(_pieces(6))
    base = made.changes()
    changes.sb, changes.view, changes.replay = base.sb, base.view, X.XfsReplay()
    changes.open = {kind: X.Table(10) for kind in X.INTENTS}
    table = changes.open[X.MAP_UPDATES]

    def intent(number, ino, fsb, offset, flags, size=48):
        data = struct.pack("<HHIQQQQII", X.MAP_UPDATES, 1, 1, number, ino, fsb, offset, 1, flags)
        changes.intent(X.MAP_UPDATES, data[:size] + bytes(max(0, size - 48)), 0)

    intent(1, INO, 3000, 100, X.MAPPED)
    intent(2, INO, 3000, 0, X.MAPPED)                                               # where blocks are already
    intent(3, 9, 3000, 0, X.MAPPED)                                                 # no inode there
    intent(4, INO, 3000, 0, X.MAPPED, 32)                                           # not whole, and one with two extents
    intent(5, INO, 3000, 0, X.MAPPED, 80)
    changes.finish_maps()
    assert sorted(table) == [1, 2, 3, 4, 5] and not changes.view.map and changes.replay.finished == 0
    assert changes.replay.unfinished_inodes == [9, INO]
    table.pop(2, None)
    changes.finish_maps()
    assert sorted(table) == [3, 4, 5] and changes.view.map and (changes.replay.finished, changes.replay.finished_files) == (1, 1)
    assert changes.replay.unfinished_inodes == [9]
