"""An XFS volume with its log replayed in memory, LABEL@replayed (cdexp/xfsreplay.py).

kernel-xfs-cut is a volume Linux 6.8 was cut off from while it was mounted, with what Linux lists before and after its
replay. Other logs are written over its own by tests/linuxvm/given.py (xfs_journal), which gave such volumes to that
kernel in a VM too: OUTCOMES is what it did with them."""

import csv
import hashlib
import io
import json
import random
import struct

import pytest

from cdexp import cli, disk, index, notreplayed, replayed as R, xfsreplay as X
from cdexp.blob import RemoteError

from test_gui import env, server  # noqa: F401 (fixtures)
from test_replayed import _names, _raw, _refused, _run, _seen, _view, _volume, tools  # noqa: F401

BB, FOLDER = 512, 5187
OLD, NEW = {"written.txt", "kept.txt", "made.txt", "new name.txt"}, {"WRITTEN.TXT", "KEPT.TXT", "MADE.TXT", "NEW NAME.TXT"}


@pytest.fixture
def cut(env, tmp_path):
    path = tmp_path / "cut.img"
    path.write_bytes(bytes(_raw("xfs-cut")))
    return path


class Log:
    """The image with these transactions as its log. `first` has other names in the folder than `second`, which logs that
    folder alone."""

    def __init__(self, given):
        self.given, self.data = given, _raw("xfs-cut")
        (self.first, self.second), self.log, self.at = given.xfs_states(self.data)
        self.folder = next(i for i in self.first if len(i) > 2 and i[0][4] & 2)

    def write(self, transactions=None, start=100, cycle=3, **more):
        ring = self.given.xfs_records([self.first, self.second] if transactions is None else transactions, self.log.uuid,
                                      self.log.ring.blocks, start, cycle, **more)
        data = bytearray(self.data)
        data[self.at:self.at + len(ring)] = ring
        return data

    def items(self, kind, items=None):
        return [i for i in (items or self.first) if i[0][:2] == struct.pack("<H", kind)]


@pytest.fixture
def log(tools):
    return Log(tools.given)


def _why(data):
    with pytest.raises(R.NoReplay) as found:
        _view(data)
    return str(found.value)


def _sealed(data, at, size, crc):
    """This block or inode with its checksum put right."""
    raw = data[at:at + crc] + bytes(4) + data[at + crc + 4:at + size]
    data[at + crc:at + crc + 4] = struct.pack("<I", R._crc32c(bytes(raw), 0xFFFFFFFF) ^ 0xFFFFFFFF)


# -- against Linux ---------------------------------------------------------------------------------------------------

def test_the_view_is_what_linux_shows_after_its_replay(tools, tmp_path, monkeypatch, env):
    monkeypatch.setattr(cli, "log", cli.log)
    image = tmp_path / "cut.img"
    image.write_bytes(bytes(_raw("xfs-cut")))
    seen = _seen("xfs-cut")
    for label, view in (("0", "view"), ("0@replayed", "replayed")):
        session, _ = tools.compare.open_session(image, label)
        report = tools.compare.Report()
        tools.compare.compare_live(session, report, seen[view])
        session.close()
        assert report.differences == [] and report.live["entries"] > 5
    assert hashlib.sha256(image.read_bytes()).hexdigest() == seen["sha256"]


CHECKSUM, TAIL, NOWHERE = "has a wrong checksum", "tail does not lie before its head", "no record where its newest should be"
OUTCOMES = {
    48: 2, 144: 7, 24: 12, 168: 40,                                                         # sound
    1: TAIL, 25: CHECKSUM, 169: CHECKSUM, 49: None, 50: 5, 26: CHECKSUM, 98: None,          # a record's data, its checksum
    27: "has no checksum", 52: 5, 76: 15, 100: "a length that cannot be", 4: TAIL, 220: None,
    53: 5, 77: 2, 5: "is not a record", 29: NOWHERE, 6: TAIL, 78: 37, 150: 6, 174: 2,       # its start, an older block in it
    55: 1, 199: 12, 223: 7, 8: "another file system's", 9: "a machine of another kind",
    10: 39, 58: 6, 178: 2, 34: None,                                                        # a transaction without its end
    35: 12, 107: 3, 59: "flags that cannot be", 108: 2, 36: "an operation of", 14: "a kind not known here",
    16: 12, 112: 2, 184: 3, 40: "inode 5187 is damaged", 136: "not on the volume", 63: "pointer that cannot be",
    41: 3, 113: 2, 209: 13, 90: 21, 42: CHECKSUM, 162: None,                                # buffers cancelled; at random
    68: 12, 140: 2, 45: 3, 117: 7, 22: "after the log's copy of it, and its checksum is wrong",     # newer in place
    23: None}


@pytest.mark.parametrize("seed", OUTCOMES)
def test_a_log_does_what_it_does_in_linux(tools, seed):
    """Linux mounted those with a number (the transactions cdexp replays: what the view lists is what Linux listed), or
    None where nothing was replayed; it refused the others."""
    data, outcome = tools.given.xfs_journal(seed), OUTCOMES[seed]
    if isinstance(outcome, int):
        assert _view(data).replay.transactions == outcome
        return
    with pytest.raises(R.NoReplay, match=outcome) as found:
        _view(data)
    assert found.value.nothing == (outcome is None)


def test_what_lies_in_place_is_kept_where_it_is_newer(log):
    """An inode with a later LSN than the log's copies, then one a little older."""
    data = log.write([log.first])
    for lsn, kept in ((3 << 32 | 100, True), (3 << 32 | 99, False)):        # a block needs a newer copy, an inode does not
        struct.pack_into(">Q", data, 1024 + 320, lsn)
        _sealed(data, 1024, BB, 312)
        assert (_view(data).fh.at(1024, BB) == data[1024:1024 + BB]) is kept
    for lsn, names in ((3 << 32 | 100, NEW), (3 << 32 | 99, NEW), (3 << 32 | 101, _names(_volume(log.data)))):
        data = log.write([log.first])
        struct.pack_into(">Q", data, FOLDER * BB + 112, lsn)
        _sealed(data, FOLDER * BB, BB, 100)
        assert _names(_view(data)) == names


def test_a_damaged_record_is_passed_by_only_where_the_head_can_have_overwritten_it(log):
    transactions = [log.first]
    while log.given.xfs_used(transactions, 1000, 32768) < log.log.ring.blocks - 100:
        transactions += [log.second, [log.folder]] * 20
    whole = _view(log.write(transactions, per=1000)).replay
    assert whole.transactions == len(transactions)
    near = _view(log.write(transactions, per=1000, damage="data", hit=0)).replay
    assert near.transactions == whole.transactions - 1 and near.last == whole.last
    assert CHECKSUM in _why(log.write(transactions[:-600], per=1000, damage="data", hit=0))


def test_a_torn_end_is_left_out(log):
    parts = [log.first] + [log.second, [log.folder]] * 40
    for back in range(1, 9):
        view = _view(log.write(parts, per=3000, damage="data", hit=-back))
        assert view.replay.transactions < len(parts)
    assert CHECKSUM in _why(log.write(parts, per=3000, damage="data", hit=-9))


# -- the layer --------------------------------------------------------------------------------------------------------

def test_reads_of_any_place_and_length_agree_with_a_replayed_copy(log):
    """In records so small that items lie over two, and round the log's end: pieces of the log and pieces in memory."""
    blocks = log.log.ring.blocks
    for start, per in ((100, 32256), (blocks - 6, 32256), (blocks - 3, 700), (7, 500)):
        view = _view(log.write([log.first, log.second], start=start, per=per))
        assert _names(view) == OLD
        fh = view.fh
        whole = bytearray(fh.base.getvalue())
        for block in fh.map:
            whole[block * 1024:(block + 1) * 1024] = fh.at(block * 1024, 1024)
        for regions in log.first:                                       # what was logged is what is read
            if regions[0][:2] == b"\x3c\x12":
                daddr, = struct.unpack_from("<q", regions[0], 8)
                assert whole[daddr * BB:daddr * BB + len(regions[1])] == regions[1]
        chance = random.Random(3)
        noise = chance.randbytes(4096)
        for name in (bytes(24), bytes(25)):                             # the second leaves what follows it off its 4 bytes
            item = [struct.pack("<HHHHqII", 0x123C, 2, 0, 8, 40000, 1, 0xFFFFFFFF) + name[24:], noise]
            assert _view(log.write([[item], log.second], start=start, per=per)).fh.at(40000 * BB, 4096) == noise
        for _ in range(3000):
            at = chance.choice([*fh.map]) * 1024 + chance.randrange(-1500, 1500)
            n = chance.choice([1, 4, 100, 128, 1000, 5000])
            fh.seek(max(0, at))
            assert fh.read(n) == whole[max(0, at):max(0, at) + n]
        fh.seek(-10, io.SEEK_END)
        assert len(fh.read()) == 10 and fh.read() == b""


def test_a_copy_no_longer_there_is_an_error_not_a_short_read(log):
    view = _view(log.write())
    at = next(b for b, words in view.fh.map.items() if any(w and not w & X.HELD for w in words)) * 1024
    view.fh.base = io.BytesIO(view.fh.base.getvalue()[:view.fh.log_at])
    with pytest.raises(OSError, match="is not there to read"):
        view.fh.at(at, 1024)


def test_the_map_and_what_is_held_are_refused_past_their_bounds_never_cut(log, monkeypatch):
    data = log.write()
    for name, value, why in (("MAX_BLOCKS", 9, "more than 9 blocks"), ("MAX_PIECES", 40, "more than 5 blocks"),
                             ("MAX_HELD", 1024, "kept in memory"), ("MAX_OPEN", 5000, "open at once")):
        with monkeypatch.context() as m:
            m.setattr(X, name, value)
            assert why in _why(data)
    assert len(_view(data).fh.map) == 10


def test_an_inode_logged_again_and_again_is_held_once(log):
    few, many = (_view(log.write([log.first] + [log.second] * n)) for n in (1, 90))
    assert len(few.fh.held) == len(many.fh.held) and many.replay.transactions == 91


def test_a_source_that_does_not_answer_is_an_error_not_no_view(log):
    class Gone(io.BytesIO):
        left = None

        def read(self, n=-1):
            if self.left is not None:
                self.left -= 1
                if self.left < 0:
                    raise RemoteError("no answer")
            return super().read(n)
    data, failed = bytes(log.write()), 0
    for reads in range(400):
        fh = Gone(data)
        volume = disk.Volume("0", 0, len(data), "", fh, *disk.detect_filesystem(fh))
        fh.left = reads
        try:
            R.view_of(volume)
        except RemoteError:
            failed += 1
        else:
            break
    assert failed == reads > 20


# -- checksums --------------------------------------------------------------------------------------------------------

def test_what_is_laid_over_is_not_called_damaged_and_a_newer_block_with_a_wrong_checksum_is(log, tmp_path, capsys, env):
    """The log's copies have the checksums of before: the superblock's too, which a view is opened by."""
    superblock = bytearray(log.data[:512])
    superblock[108:112] = b"over"                               # its label: a change the log has, its checksum has not
    kind = 18 << 11
    item = [struct.pack("<HHHHqII", 0x123C, 2, kind, 1, 0, 1, 1), bytes(superblock[:128])]
    data = log.write([[*log.first, item], log.second])
    path = tmp_path / "x.img"
    path.write_bytes(data)
    view = _view(data)
    assert not X._good(view.fh.at(0, 512), 224) and not X._good(view.fh.at(FOLDER * BB, BB), 100)
    for command in (["ls", path, "/d"], ["index", path], ["volinfo", path]):
        said = _run(capsys, *command, "-v", "0@replayed")
        assert not any(word in (said.out + said.err).lower() for word in ("checksum", "damaged", "crc"))
    assert "over" in said.out and _names(view) == OLD
    agi = 1024
    for wrong in (0, 1):
        struct.pack_into(">Q", data, agi + 320, 4 << 32)        # written in place later, though past the log's end
        _sealed(data, agi, BB, 312)
        data[agi + 312] ^= wrong
        if wrong:
            assert "volume byte 1024 was written after the log's copy of it, and its checksum is wrong" in _why(data)
        else:
            assert _view(data).fh.at(agi, BB) == data[agi:agi + BB]
    data = log.write([log.first])
    data[224] ^= 1
    assert "the superblock's checksum is wrong, so Linux would not mount" in _why(data)


def test_a_checksum_and_an_lsn_alone_are_no_difference(log):
    data = log.write([log.first])
    view = _view(data)
    for block in view.fh.map:
        data[block * 1024:(block + 1) * 1024] = view.fh.at(block * 1024, 1024)
    struct.pack_into(">Q", data, 2048 + 24, 3 << 32 | 99)           # a B+tree block of the free space
    _sealed(data, 2048, 1024, 52)
    with pytest.raises(R.NoReplay, match="is in place already") as found:
        _view(data)
    assert found.value.nothing


def test_an_inode_whose_number_of_extents_cannot_be_is_refused_as_linux_does(log):
    for at, value in ((24, 1), (76, 1), (120, 0x10)):
        folder = [bytearray(r) for r in log.folder]
        folder[1][at] |= value
        assert "a number of extents that cannot be" in _why(log.write([log.first, [folder]]))


# -- the items --------------------------------------------------------------------------------------------------------

def test_a_buffer_cancelled_later_is_not_replayed_nor_an_inode_in_it(log):
    agi = next(i for i in log.items(0x123C) if struct.unpack_from("<q", i[0], 8) == (2,))
    cluster = struct.pack("<HHHHqI", 0x123C, 1, 2, 32, 5184, 0)
    freed = struct.pack("<HHHHqI", 0x123C, 1, 2, 1, 2, 0)
    base = _volume(log.data)
    same = _view(log.write([log.first, [[freed]]])).fh
    assert same.at(1024, 512) == log.data[1024:1536] != _view(log.write([log.first])).fh.at(1024, 512)
    assert _view(log.write([log.first, [[freed]], [agi]])).fh.at(1024, 512) != log.data[1024:1536]     # used again since
    made = [struct.pack("<HH", 0x123F, 1) + struct.pack(">6I", 0, 2592, 64, 512, 32, 1)]
    assert _view(log.write([[made]])).fh.at(5200 * BB, BB) != log.data[5200 * BB:5201 * BB]
    assert _view(log.write([[made, agi], [[cluster]]])).fh.at(5200 * BB, BB) == log.data[5200 * BB:5201 * BB]
    data = log.write([log.first, [[cluster]]])
    assert _view(data).fh.at(FOLDER * BB, BB) == log.data[FOLDER * BB:(FOLDER + 1) * BB]
    assert _names(_view(log.write([log.first, [[cluster]]], damage="no commit"))) == NEW                # not freed after all
    assert _names(base) != NEW


def test_a_new_inode_chunk_is_made_and_filled(log):
    """Free inodes whatever lies there, as xfs_ialloc_inode_init makes them; the inodes logged after it are laid over it."""
    made = [struct.pack("<HH", 0x123F, 1) + struct.pack(">6I", 0, 2592, 64, 512, 32, 0xABCD1234)]
    data = log.write([[made, *log.first], log.second])
    data[FOLDER * BB + 112:FOLDER * BB + 120] = b"\x7f" * 8                # in place it bears a later LSN: it is made anew
    fh = _view(data).fh
    fresh = fh.at(5200 * BB, BB)
    assert fresh[:6] == b"IN\0\0\x03\0" and fresh[92:100] == bytes.fromhex("abcd1234ffffffff")
    assert struct.unpack_from(">Q", fresh, 152) == (5200,) and fresh[160:176] == log.log.uuid and not any(fresh[176:])
    logged = _view(log.write()).fh.at(FOLDER * BB, BB)
    assert fh.at(FOLDER * BB + 2, 90) == logged[2:92] and fh.at(FOLDER * BB + 176, 200) == logged[176:376]
    for n, bad in ((8, 0), (12, 63), (16, 256), (20, 4096)):
        item = bytearray(struct.pack(">HH6I", 0x3F12, 0x100, 0, 2592, 64, 512, 32, 1))
        struct.pack_into(">I", item, n, bad)
        assert "a damaged inode chunk item" in _why(log.write([[[bytes(item)]]]))


def test_the_unlinked_pointer_alone_is_taken_of_an_inode_cluster(log):
    pointers = bytearray(b"\xaa" * 128)
    pointers[96:100] = struct.pack(">I", 5190)
    item = [struct.pack("<HHHHqII", 0x123C, 2, 1 | 8 << 11, 32, 5184, 1, 1 << 12), bytes(pointers)]
    made = [struct.pack("<HH", 0x123F, 1) + struct.pack(">6I", 0, 2592, 64, 512, 32, 1)]
    fresh = _view(log.write([[item, made]])).fh.at(FOLDER * BB, BB)         # last of all, wherever the item stands
    assert fresh[96:100] == pointers[96:100]
    before, after = (_view(log.write([[*log.first, *more]])).fh.at(FOLDER * BB, BB) for more in ((), (item,)))
    assert after[96:100] == pointers[96:100] and before[:96] + before[100:] == after[:96] + after[100:]


def test_an_inode_is_converted_from_the_logs_form():
    """Each field of xfs_log_dinode, in both forms of a time and of the extents' counts, against one built from the disk's."""
    chance = random.Random(5)
    for flags2 in (0, 0x8, 0x10, 0x18):
        want = bytearray(chance.randbytes(512))
        want[:8] = b"IN" + struct.pack(">Hbb", 0o100644, 3, 2) + bytes(2)
        want[112:120], want[120:128], want[132:144] = bytes(8), struct.pack(">Q", flags2), bytes(12)
        sizes = [2, 2, 1, 1, 2, 4, 4, 4, 2, 2, 8, *([8] * 3 if flags2 & 8 else [4] * 6), 8, 8, 4, 4, 2, 1, 1, 4, 2, 2, 4, 4, 4,
                 8, 8, 8, 4, 12, *([8] if flags2 & 8 else [4, 4]), 8]
        if flags2 & 0x10:
            want[80:82] = bytes(2)
        else:
            want[24:32] = bytes(8)
        logged, at = bytearray(), 0
        for size in sizes:
            logged += want[at:at + size][::-1]
            at += size
        logged += want[160:176]
        if not flags2 & 0x10:
            logged[24:32] = b"\x66" * 8
        logged[6:8], logged[112:120] = b"\x55\x55", b"\x77" * 8          # not taken from the log
        old = bytearray(chance.randbytes(512))
        want[96:104], want[176:] = old[96:104], old[176:]                   # kept as they lie
        want[112:120] = struct.pack(">Q", 77)
        assert len(logged) == 176 and X.disk_inode(bytes(logged), bytes(old), 77) == want


def test_a_forks_tree_root_is_put_together_as_on_the_disk():
    keys, pointers = struct.pack(">3Q", 0, 50, 90), struct.pack(">3Q", 700, 800, 900)
    logged = b"BMA3" + struct.pack(">HH", 1, 3) + bytes(64) + keys + b"\x55" * 16 + pointers + b"\x55" * 16    # room for 5
    root = X._root(logged, 336)                                             # room for 20 of each
    assert root == struct.pack(">HH", 1, 3) + keys.ljust(160, b"\0") + pointers.ljust(160, b"\0")
    for bad, room in ((logged[:60], 336), (logged, 36), (logged[:72 + 47], 336), (logged[:4] + bytes(2) + logged[6:], 336)):
        with pytest.raises(R.NoReplay, match="damaged B.tree root"):
            X._root(bad, room)


# -- what Linux would do after it ---------------------------------------------------------------------------------------

def _intent(kind, number):
    return [struct.pack("<HHIQ", kind, 1, 1, number) + bytes(16)]


def test_what_was_begun_and_can_change_files_is_said_first(log, env, tmp_path, capsys):
    data = log.write([[*log.first, _intent(0x1244, 5), _intent(0x1244, 6), _intent(0x1236, 7)], [_intent(0x1245, 5)]])
    view = _view(data)
    assert view.replay.intents == {"extents to free": 1, "block map updates": 1} and view.replay.left_out == 1
    assert view.replay.note.startswith("1 block map updates begun in the log and not finished there is left out, so this is not")
    assert notreplayed.for_index(view) == (view.replay.note, True)
    path = tmp_path / "x.img"
    path.write_bytes(data)
    assert "without 1 of its updates" in _run(capsys, "ls", path, "-v", "0@replayed").err
    fields = json.loads(_run(capsys, "volinfo", "--json", path, "-v", "0@replayed").out)["fields"]
    assert (fields["updates_left_out"], fields["intents_not_finished"]) == (1, 1)


def test_what_changes_no_file_is_counted_beside(log):
    items = [_intent(kind, 9) for kind in (0x1236, 0x1240, 0x1242)]
    view = _view(log.write([[*log.first, *items]]))
    assert "which changes no file: 1 extents to free, 1 reverse map updates, 1 reference count updates, 1 unlinked inode" \
        in view.replay.note and view.replay.note.startswith("the volume as Linux would show it")
    assert notreplayed.for_index(view) == (view.replay.note, False)
    done = _view(log.write([[*log.first, *items], [_intent(kind + 1, 9) for kind in (0x1236, 0x1240, 0x1242)]]))
    assert done.replay.intents == {}


def test_the_unlinked_inodes_are_counted_as_the_replay_leaves_them(log, monkeypatch):
    replay = _view(log.write()).replay
    assert replay.orphans == [5188] and not replay.orphans_more
    monkeypatch.setattr(X, "MAX_ORPHANS", 0)
    replay = _view(log.write()).replay
    assert replay.orphans == [] and "is damaged: they are not counted" in replay.note


# -- no view -----------------------------------------------------------------------------------------------------------

def test_what_is_not_covered_is_no_view_with_the_reason(log):
    assert "this volume is version 4" in _why(_raw("xfs-cut-v4"))
    for at, value, why in ((216, 0x100, "features not known here"), (212, 0x100, "features not known here"),
                           (220, 0x2, "features not known here"), (216, 0x10, "marked as needing xfs_repair")):
        data = log.write()
        data[at + 2] |= value >> 8
        data[at + 3] |= value & 0xFF
        _sealed(data, 0, 512, 224)
        assert why in _why(data)
    data = log.write()
    data[48:56] = bytes(8)
    _sealed(data, 0, 512, 224)
    assert "the log is on another device" in _why(data)
    data = log.write()
    struct.pack_into(">Q", data, 240, 9 << 32)
    _sealed(data, 0, 512, 224)
    assert "the superblock was written after the log's end" in _why(data)
    assert "which is its own" in _why(log.write([[[struct.pack(
        "<HHHHqII", 0x123C, 2, 0, 8, log.at // BB + 8, 1, 1), bytes(128)]]]))


def test_damage_never_crashes_and_never_leaves_a_hole(tools):
    """Bytes of the items changed at random and the checksums put right; and any byte of the image but the names'."""
    log, chance, views = Log(tools.given), random.Random(12), 0

    def spoil(body):
        for _ in range(chance.choice([1, 2, 6])):
            body[chance.randrange(len(body))] = chance.choice([0, 1, 0x80, 0xFF, chance.randrange(256)])
    for n in range(400):
        data = log.write([log.first, log.second], start=chance.choice([100, log.log.ring.blocks - 4]),
                         per=chance.choice([700, 32256]), hit=chance.randrange(9), spoil=spoil if n % 4 else None)
        if not n % 4:
            for _ in range(4):
                data[chance.choice([chance.randrange(512), 1024 + chance.randrange(512), log.at + 100 * BB
                                    + chance.randrange(4096)])] ^= 1 << chance.randrange(8)
        volume = _raw_volume(data)
        if volume is None:
            continue
        try:
            view = R.view_of(volume)
        except R.NoReplay:
            continue
        views += 1
        for block in view.fh.map:
            assert len(view.fh.at(block * 1024, 1024)) == 1024
    assert views > 60


def _raw_volume(data):
    try:
        volume = _volume(data)
        volume.fs = disk.detect_filesystem(volume.fh)[1]
    except Exception:                       # the superblock itself does not read
        return None
    return volume if volume.fs_type == "xfs" else None


# -- everywhere a volume is named --------------------------------------------------------------------------------------

SAID = "read with the log replayed in memory by cdexp"


def test_each_command_says_what_it_reads(cut, tmp_path, capsys):
    before = cut.read_bytes()
    line, = [x for x in _run(capsys, "info", cut).out.splitlines() if "[0@replayed]" in x]
    assert "as Linux would show it after its replay of the log, computed by cdexp" in line and "10 blocks" in line
    said = _run(capsys, "ls", cut, "/d", "-v", "0@replayed")
    assert set(said.out.split("\n")) >= OLD and "deleted.txt" not in said.out
    assert f"volume 0@replayed is {SAID}: not as the bytes lie on the disk" in said.err
    out = tmp_path / "out"
    _run(capsys, "cp", "-r", cut, "/d", "-v", "0@replayed", "-o", out)
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        rows = {row["path"]: row for row in csv.DictReader(f)}
    assert len(rows) == 4 and all(SAID in row["notes"] for row in rows.values())
    note = rows["/d/made.txt"]["notes"]
    at = int(note.split("its inode from the journal's copy at volume byte ")[1].split(")")[0])
    assert before[at:at + 2] == b"NI"                               # in the log's byte order
    meta = json.loads(_run(capsys, "volinfo", "--json", cut, "-v", "0@replayed").out)["fields"]
    assert meta["journal_replayed_in_memory"] is True and meta["orphans_not_finished"] == 1
    assert meta["updates_left_out"] == meta["intents_not_finished"] == 0 and "fast_commits_left_out" not in meta
    assert "0@replayed is the volume with its journal replayed" in _run(capsys, "volinfo", cut).out
    assert cut.read_bytes() == before


def test_deleted_files_are_read_from_the_volume_as_it_lies(cut, capsys, monkeypatch):
    for command in ("xfs-deleted", "xfs-log"):
        assert "run it on volume 0, not on 0@replayed" in _refused(capsys, command, cut, "-v", "0@replayed")
    from cdexp import freesearch

    view = disk.get_volume(disk.open_source(str(cut)), "0@replayed")
    with pytest.raises(SystemExit, match="run it on volume 0"):
        freesearch.free_space(view, [])
    monkeypatch.setattr("cdexp.xfsdeleted.Geometry", lambda *_: 1 / 0)      # not looked at
    assert cli.slack_entries(view, {"kind": "dir", "ref": FOLDER, "deleted": 0, "path": "/d"}) == ([], None)


def test_xfs_log_says_what_is_replayed_and_where_to_see_it(log, env, tmp_path, capsys):
    """A transaction without its commit is in the active log too, and Linux does not replay it."""
    path = tmp_path / "x.img"
    path.write_bytes(log.write(damage="no commit", hit=1))
    said = _run(capsys, "xfs-log", path, "--format", "json")
    states = {json.loads(row)["state"] for row in said.out.splitlines()}
    assert states == {"committed; in the active log: replayed on the next mount",
                      "not committed; in the active log: not replayed, as its commit is not there"}
    assert "`-v 0@replayed`, where `info` lists it, is the volume with them" in said.err
    assert _names(_view(path.read_bytes())) == NEW


def test_its_index_has_a_version_of_its_own(cut, capsys):
    _run(capsys, "index", cut, "-v", "0@replayed")
    built = index.open_index(cli._index_path(str(cut), disk.open_source(str(cut)), "0@replayed"))
    assert built.complete
    built.db.execute("UPDATE meta SET value = 'x' WHERE key = 'replay_reader'")     # that of ext views
    assert built.complete
    built.db.execute("UPDATE meta SET value = 'x' WHERE key = 'xfs_replay_reader'")
    assert not built.complete
    built.db.close()


def test_the_gui_lists_it_and_says_why_there_is_none(cut, log, tmp_path, server):
    server.json("POST", "/api/disks", {"name": "x", "url": str(cut)}, expect=201)
    base, view = server.json("GET", "/api/disks/x")["volumes"]
    assert (view["label"], view["offset"], view["fs_type"]) == ("0@replayed", None, "xfs")
    assert {k: v for k, v in view["replayed"].items() if k != "note"} == {
        "of": "0", "transactions": 1, "blocks": 10, "different_in_place": 10, "updates_left_out": 0, "intents_not_finished": 0,
        "orphans_not_finished": 1}
    bad = tmp_path / "bad.img"
    bad.write_bytes(log.write(damage="no checksum"))
    server.json("POST", "/api/disks", {"name": "bad", "url": str(bad)}, expect=201)
    base, = server.json("GET", "/api/disks/bad")["volumes"]
    assert "has no checksum, so Linux would not mount" in base["not_replayed"]


def test_what_it_reads_is_fetched_together_and_is_kept_as_the_source_has_it(cut, tmp_path, range_server):
    from cdexp.blob import RemoteDisk

    remote = RemoteDisk(range_server(cut), cache_dir=tmp_path / "pages", page=4096, readahead=4096)
    batches = []
    fetch = remote.prefetch_ranges
    remote.prefetch_ranges = lambda ranges, *a, **k: (batches.append(list(ranges)), fetch(ranges, *a, **k))[1]
    view = disk.get_volume(remote, "0@replayed")
    assert [(512, 512), (1024, 512), (4 * 512, 1024), (6 * 512, 1024), (8 * 512, 1024), (10 * 512, 1024),
            (5184 * 512, 16384)] in batches
    batches.clear()
    built = index.build_index(view, remote, tmp_path / "view.db", log=lambda *_: None)
    built.db.close()
    assert [(0, 2048)] in batches and [(5184 * 512, 32768)] in batches      # the inodes, though the view is no range of it
    remote.seek(0)
    assert remote.read() == cut.read_bytes()
    remote.close()
