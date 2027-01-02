"""ReiserFS 3.6 (cdexp/reiserfs.py), on images tests/reiserfswriter.py writes: the tree as one leaf and as an
internal node over leaves, files in direct items, in indirect blocks with a hole and a direct tail, a symlink, a
subfolder, through the index and the commands. Images Linux made are the check of the format's reading."""

import gzip
import hashlib
import io
import random
import struct
from pathlib import Path

import pytest

import reiserfswriter as rw
from cdexp import cli, index as indexmod
from cdexp.disk import volumes
from cdexp.reiserfs import ReiserError, ReiserFS, superblock
from test_ntfs_damage import BadDisk

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.mark.parametrize("two_levels", [False, True])
def test_the_tree_its_folders_and_files(two_levels):
    data, facts = rw.sample(two_levels)
    fs = ReiserFS(io.BytesIO(data))
    assert fs.describe() == "ReiserFS 3.6, 4096-byte blocks, 512 blocks, label 'tests'"
    found = {e.path: e for e in fs.entries()}
    assert set(found) == {"/a.txt", "/docs", "/docs/big.bin", "/link"}
    assert (found["/docs"].kind, found["/a.txt"].size, found["/link"].link) == ("dir", len(rw.SMALL), "a.txt")
    assert found["/a.txt"].mtime == 1_600_000_200 * 10**9 and found["/a.txt"].attributes == 0o100644
    assert fs.open(found["/a.txt"]).read() == rw.SMALL
    big = fs.open(found["/docs/big.bin"])
    assert big.read() == facts["big"]
    big.seek(2 * rw.BS - 3)
    assert big.read(6) == b"\0\0\0CCC"                           # across the hole into the third block
    assert found["/docs/big.bin"].runs == [(200 * rw.BS, rw.BS), (202 * rw.BS, rw.BS)]
    assert fs.problems == []


def test_a_file_of_more_items_than_are_kept_says_so(monkeypatch):
    """big.bin has an indirect and a direct item. The second was left out and read as zeros, unsaid."""
    from cdexp import reiserfs

    monkeypatch.setattr(reiserfs, "MAX_FILE_RUNS", 1)
    fs = ReiserFS(io.BytesIO(rw.sample(True)[0]))
    fs.entries()
    assert [p.split(" has ")[1] for p in fs.problems if " has " in p] == [
        "more than 1 data items: 1 not used, so its contents there read as zeros"]
    assert "are given as zeros" in next(e for e in fs.entries() if e.name == "big.bin").note


def test_through_the_index_and_the_commands(env, tmp_path, capsys):
    data, facts = rw.sample(two_levels=True)
    path = tmp_path / "reiser.img"
    path.write_bytes(data)
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type == "reiserfs" and "ReiserFS 3.6" in vol.fs.describe()
    cli.main(["ls", str(path), "/docs"])
    assert capsys.readouterr().out.split() == ["big.bin"]
    cli.main(["cat", str(path), "/docs/big.bin"])
    assert capsys.readouterr().out.encode("latin-1", "replace")[-len(rw.TAIL):] == rw.TAIL


def test_a_bad_superblock_is_named_not_read(tmp_path):
    data = bytearray(rw.sample()[0])
    import struct

    struct.pack_into("<I", data, 16 * rw.BS + 8, 10**6)              # the root block outside the volume
    path = tmp_path / "bad.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type is None and "ReiserFS 3.6, recognised by its superblock but not read" in vol.description
    with pytest.raises(ReiserError):
        ReiserFS(io.BytesIO(bytes(data)))
    assert superblock(io.BytesIO(bytes(data)))["version"] == "3.6"


@pytest.mark.parametrize("seed", range(40))
def test_damaged_trees_do_not_raise(seed):
    rnd = random.Random(seed)
    data = bytearray(rw.sample(two_levels=bool(seed % 2))[0])
    for _ in range(rnd.randrange(1, 80)):
        at = rnd.choice([100, 101, 102]) * rw.BS + rnd.randrange(rw.BS)
        data[at] = rnd.randrange(256)
    fs = ReiserFS(io.BytesIO(bytes(data)))
    for entry in fs.entries():
        if entry.kind == "file":
            fs.open(entry).read(1 << 16)


def test_a_tree_that_loops_ends():
    nodes = {100: rw.internal(2, [rw.key(1, 2, 0, 0)], [100, 100])}           # its own child, twice
    fs = ReiserFS(io.BytesIO(rw.image(nodes, 100, 2)))
    assert fs.entries() == []


def test_an_image_linux_wrote():
    """tests/fixtures/reiserfs-3.6.img.gz: made by tests/fixtures/make-reiserfs.sh (mkreiserfs, then Linux 6.1's
    reiserfs module writing the files under QEMU); reiserfs-3.6-files.txt is what Linux read back: every file's
    SHA-256 and every link's target. All of them are read the same here."""
    import gzip
    import hashlib

    fixtures = Path(__file__).parent / "fixtures"
    fs = ReiserFS(io.BytesIO(gzip.open(fixtures / "reiserfs-3.6.img.gz").read()))
    got = {e.path: e for e in fs.entries()}
    want = {}
    for line in (fixtures / "reiserfs-3.6-files.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("link "):
            path, target = line[5:].split(" -> ")
            want[path[1:]] = ("symlink", target)
        else:
            digest, path = line.split(" ", 1)
            want[path[1:]] = ("file", digest)
    assert len(want) == 305 and not fs.problems
    for path, (kind, value) in want.items():
        entry = got[path]
        assert entry.kind == kind
        assert (entry.link if kind == "symlink" else hashlib.sha256(fs.open(entry).read()).hexdigest()) == value, path
    assert {p for p, e in got.items() if e.kind != "dir"} == set(want)          # gone.txt, deleted, is not listed
    assert got["/a.txt"].mtime == 1462383899 * 10**9                             # touch -d '2016-05-04 17:44:59'


def _linux_image() -> bytes:
    import gzip

    return gzip.open(Path(__file__).parent / "fixtures" / "reiserfs-3.6.img.gz").read()


def test_a_deleted_file_comes_back_from_the_journals_leaf_copies(env, tmp_path, capsys):
    """make-reiserfs.sh writes /gone.txt, syncs, and deletes it: the journal still holds a copy of the leaf with
    its stat data, its directory entry and its direct item."""
    import hashlib
    import json

    path = tmp_path / "r.img"
    path.write_bytes(_linux_image())
    cli.main(["reiserfs-deleted", str(path), "--format", "json"])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    gone, = rows
    assert gone["path"] == "/gone.txt" and gone["parent_object"] == "1/2" and gone["size"] == 21
    assert gone["sha256"] == hashlib.sha256(b"this file is deleted\n").hexdigest()
    assert gone["data"] == "21 of 21 bytes named by the logged items" and gone["transaction"] > 0
    assert gone["data_map"] is None and gone["runs_complete"] is True       # all of it in a direct item


def test_reiserfs_deleted_only_on_reiserfs(env, tmp_path):
    path = tmp_path / "zero.img"
    path.write_bytes(bytes(1 << 20))
    with pytest.raises(SystemExit):
        cli.main(["reiserfs-deleted", str(path)])


@pytest.mark.parametrize("seed", range(16))
def test_a_damaged_journal_does_not_stop_the_scan(seed):
    rnd = random.Random(seed)
    data = bytearray(_linux_image())
    fs = ReiserFS(io.BytesIO(bytes(data)))
    start, size, bs = fs.sb["journal_block"], fs.sb["journal_size"], fs.block_size
    for _ in range(rnd.randrange(50, 2000)):
        data[(start + rnd.randrange(64)) * bs + rnd.randrange(bs)] = rnd.randrange(256)   # its first transactions
    fs = ReiserFS(io.BytesIO(bytes(data)))
    for found in fs.history():
        size = found["stat"].get("size", 0)
        if size < 1 << 24:
            fs._pieces(found["object"], size, found["items"])


def test_journal_blocks_claimed_by_many_transactions_are_read_once():
    """The commit security review: a journal whose every block is both a descriptor and a matching commit, each
    claiming 2036 blocks, was 8193 x 2036 block reads; each journal block is read once now."""
    import struct

    data = bytearray(_linux_image())
    fs = ReiserFS(io.BytesIO(bytes(data)))
    start, size, bs = fs.sb["journal_block"], fs.sb["journal_size"], fs.block_size
    block = bytearray(bs)
    struct.pack_into("<II", block, 0, 2, 2 * ((bs - 24) // 4))     # level 2: not a leaf; length 2036
    block[bs - 12:bs - 4] = b"ReIsErLB"
    for n in range(size):
        data[(start + n) * bs:(start + n + 1) * bs] = block
    fs = ReiserFS(io.BytesIO(bytes(data)))
    assert sum(1 for _ in fs.journal_copies()) <= size            # not 8193 x 2036 (16.7 million) reads
    assert fs.history() == []                   # no clock: the count of the copies above is what holds the bound


def test_a_hole_is_read_in_chunks():
    """The commit security review: a gap before a piece was one bytes() of its whole length."""
    from cdexp import ops

    pieces = [(1 << 30, 10, None, b"x" * 10)]
    sizes = [len(c) for c in ops._read_pieces(io.BytesIO(), pieces, (1 << 30) + 10)]
    assert max(sizes) <= 1 << 20 and sum(sizes) == (1 << 30) + 10


# tests/fixtures/make-reiserfs-busy.sh: 1,200 small files Linux 6.1 wrote in /drop, then the folder deleted, so the
# tree shrank and let go of the leaves that held them.
def _busy():
    data = gzip.decompress((FIXTURES / "reiserfs-busy.img.gz").read_bytes())
    dropped = {line.split()[1].rsplit("/", 1)[1]: line.split()[0]
               for line in (FIXTURES / "reiserfs-busy-dropped.txt").read_text(encoding="utf-8").splitlines()}
    return ReiserFS(io.BytesIO(data)), dropped


def _content(fs, found) -> bytes:
    size = found["stat"].get("size", 0)
    pieces = fs._pieces(found["object"], size, found["items"]) if size else []
    out = b""
    for _start, length, at, inline in pieces:
        if inline is not None:
            out += inline[:length]
        else:
            fs.fh.seek(at)
            out += fs.fh.read(length)
    return out


def test_deleted_files_come_back_from_leaves_left_in_free_space():
    """With the journal's copies set aside, the leaves the tree let go of (in blocks the bitmap marks free) still give
    back every deleted file's stat data, and the names and contents of those whose directory leaves survive: 1,127 of
    1,200, every one identical to what Linux wrote."""
    fs, dropped = _busy()
    fs.journal_copies = lambda: iter(())
    found = fs.history()
    assert len(found) == 1200 and {f["found_in"] for f in found} == {"free space"}
    assert all(f["transaction"] is None and f["journal_block"] is None for f in found)
    named = {f["name"]: f for f in found if f["name"]}
    assert len(named) == 1127 and set(named) <= set(dropped)
    assert all(hashlib.sha256(_content(fs, f)).hexdigest() == dropped[n] for n, f in named.items())


def test_the_journals_copy_wins_where_both_hold_one():
    fs, dropped = _busy()
    found = fs.history()
    assert {f["name"] for f in found} >= set(dropped) and {f["found_in"] for f in found} == {"journal"}


def test_the_free_space_scan_is_bounded(monkeypatch):
    from cdexp import reiserfs

    monkeypatch.setattr(reiserfs, "MAX_FREE_SCAN", 100)
    fs, _ = _busy()
    fs.journal_copies = lambda: iter(())
    fs.history()
    assert any("more than 100 free blocks" in p for p in fs.problems)


def test_two_alike_direct_items_keep_their_own_places():
    """The engineering review's D-516 (2026-12-15): a deleted file's direct item was placed at raw.index(body), the
    first bytes in its leaf like it: two items holding the same bytes got the same place, one of them another's.
    Each keeps the place its leaf gives it."""
    import struct
    import types

    from cdexp import reiserfs

    fs = reiserfs.ReiserFS.__new__(reiserfs.ReiserFS)
    fs.block_size, fs.problems, fs.pending, fs.tree_nodes = 4096, [], {}, set()
    fs.entries, fs.root_entry = (lambda: []), types.SimpleNamespace(ref=0)
    fs._gather = lambda: ({}, None, None)
    fs._stat = lambda v2, body: {}
    raw = struct.pack("<2H", 1, 3) + b"same" * 2
    fs.journal_copies = lambda: iter([(5, 100, 100, raw)])
    fs.free_leaves = lambda log: iter([])
    fs._leaf_items = lambda node, number, problems: iter([
        ((1, 9, 0, reiserfs.TYPE_STAT), True, 0, b"stat", 409_600 + 20),
        ((1, 9, 1, reiserfs.TYPE_DIRECT), True, 0, b"same", 409_600 + 2000),
        ((1, 9, 5, reiserfs.TYPE_DIRECT), True, 0, b"same", 409_600 + 3000)])
    found, = fs.history()
    assert sorted(w for _, _, _, w in found["items"]) == [409_600 + 2000, 409_600 + 3000], found["items"]


NAMES = [(b".", 1, 2), (b"..", 0, 1), (b"a.txt", 2, 4), (b"docs", 2, 3), (b"link", 2, 6)]


def _root(change, names=NAMES) -> ReiserFS:
    """The sample with its root directory's item `change`d in place (its body, in a bytearray)."""
    image = bytearray(rw.sample()[0])
    body, _count = rw.directory(NAMES)
    at = image.index(body)
    new = bytearray(rw.directory(names)[0])
    assert len(new) == len(body)
    change(new)
    image[at:at + len(body)] = new
    return ReiserFS(io.BytesIO(bytes(image)))


def test_a_damaged_entry_place_costs_only_that_name():
    """Two bytes of one entry hid every later name of the folder, and what is in them, with no note."""
    fs = _root(lambda body: struct.pack_into("<H", body, 16 * 2 + 12, 0xFFFF))         # a.txt's
    got = {e.path: e for e in fs.entries()}
    assert set(got) == {"/\\(empty)", "/docsa.txt", "/docsa.txt/big.bin", "/link"}
    assert fs.open(got["/\\(empty)"]).read() == rw.SMALL and "place of its name is damaged" in got["/\\(empty)"].note
    assert "holds that of 1 entry(ies) before it" in got["/docsa.txt"].note and got["/link"].note is None
    assert len(fs.problems) == 2
    # too far on instead: the others are not blamed for it
    fs = _root(lambda body: struct.pack_into("<H", body, 16 * 2 + 12, 81))
    assert "/link" in {e.path for e in fs.entries()} and len(fs.problems) == 2


def test_a_lost_name_is_taken_from_where_names_are_padded():
    body = bytearray(16 * 3) + b"three\0\0\0two\0\0\0\0\0one\0\0\0\0\0"
    for i, at in enumerate((64, 9999, 48)):
        struct.pack_into("<IIIHH", body, 16 * i, i, 7, i, at, 4)
    fs = ReiserFS(io.BytesIO(rw.sample()[0]))
    found = fs._entries_of(bytes(body), 3, "directory 1/2")
    assert [(name, child[1]) for name, child, _odd in found] == [(b"one", 0), (b"two", 1), (b"three", 2)]
    assert [bool(odd) for _name, _child, odd in found] == [False, True, False]


def test_an_entry_marked_not_visible_is_listed_and_flagged():
    fs = _root(lambda body: struct.pack_into("<H", body, 16 * 2 + 14, 0))
    got = {e.path: e for e in fs.entries()}
    assert "/a.txt" in got and "marked as not visible" in got["/a.txt"].note and len(fs.problems) == 1


def test_reiserfs_dot_and_repeated_names_are_listed_and_an_export_stays_in_its_folder(env, capsys):
    fs = _root(lambda body: None, [(b".", 1, 2), (b"..", 2, 4), (b"links", 2, 4), (b"docs", 2, 3), (b"docs", 2, 6)])
    got = [(e.path, bool(e.note)) for e in fs.entries()]
    assert got == [("/\\x2E\\x2E", True), ("/links", False), ("/docs", False), ("/docs", True), ("/docs/big.bin", False)]
    image, out = env / "dots.img", env / "a" / "out"
    image.write_bytes(fs.fh.getvalue())
    cli.main(["cp", "-r", str(image), "/", "-o", str(out)])
    written = [p for p in env.rglob("*") if p.is_file() and p.stat().st_size == len(rw.SMALL)]
    assert len(written) == 2 and all(p.is_relative_to(out) for p in written)
    capsys.readouterr()
    cli.main(["cat", str(image), "/\\x2E\\x2E"])
    assert capsys.readouterr().out.encode() == rw.SMALL
    cli.main(["stat", str(image), "/\\x2E\\x2E"])
    assert "which only a folder itself or its parent has" in capsys.readouterr().out


def test_a_reiserfs_folder_under_two_names_is_walked_once_at_its_own():
    fs = _root(lambda body: None, [(b".", 1, 2), (b"a.txt", 2, 4), (b"docs", 2, 3), (b"link", 2, 6), (b"..", 2, 3)])
    paths = [e.path for e in fs.entries()]
    assert "/docs/big.bin" in paths and "/\\x2E\\x2E/big.bin" not in paths
    assert any(p.startswith("/\\x2E\\x2E: the same folder as /docs") for p in fs.problems)


def test_an_item_outside_its_leafs_keys_is_used_only_where_nothing_else_is_of_its_object():
    """Linux finds an item by the keys of the nodes above. In a tree half written (tests/linuxvm, reiserfs:9: a volume
    taken while in use) an older copy of a file's items was in the next leaf too, and which of the two was given was
    their order in the tree."""
    names, count = rw.directory([(b".", 1, 2), (b"..", 0, 1), (b"a", 2, 4), (b"b", 2, 5)])

    def stat(objectid, size):
        return rw.key(2, objectid, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFREG | 0o644, size, 1_600_000_000), 0xFFFF
    root = [(rw.key(1, 2, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFDIR | 0o755, 0, 1_600_000_000), 0xFFFF),
            (rw.key(1, 2, 1, rw.DIRECTORY, v2=False), 0, names, count)]
    old = [stat(4, 3), (rw.key(2, 4, 1, rw.DIRECT), 1, b"old", 0xFFFF)]
    new = [stat(4, 5), (rw.key(2, 4, 1, rw.DIRECT), 1, b"newer", 0xFFFF)]
    last = [stat(5, 1), (rw.key(2, 5, 1, rw.DIRECT), 1, b"b", 0xFFFF), stat(6, 0)]
    nodes = {100: rw.internal(3, [rw.key(2, 9, 0, rw.STAT)], [101, 105]),
             101: rw.internal(2, [rw.key(2, 4, 0, rw.STAT), rw.key(2, 5, 0, rw.STAT)], [102, 103, 104]),
             102: rw.leaf(root + old), 103: rw.leaf(new),
             104: rw.leaf([(rw.key(2, 8, 0, rw.STAT), 1, bytes(44), 0xFFFF)]),
             105: rw.leaf(last)}                # below (2, 9): only the node above the last leaf's says so
    fs = ReiserFS(io.BytesIO(rw.image(nodes, 100, 4)))
    got = {e.path: fs.open(e).read() for e in fs.entries()}
    assert got == {"/a": b"newer", "/b": b"b", "/(object 2-8)": b"", "/(object 2-6)": b""}
    left, placed, said = sorted(fs.problems)
    assert "5 item(s) lie in leaves where" in said and "3 used" in said and "a part of the tree is damaged" in placed
    assert "it can be left from an earlier state of the volume; it was made in the folder /" in left


def test_an_internal_nodes_keys_of_both_forms():
    from cdexp.reiserfs import _node_key

    for kind in (rw.STAT, rw.INDIRECT, rw.DIRECT, rw.DIRECTORY):
        for v2 in (True, False):
            assert _node_key(b"head" + rw.key(2, 9, 4097, kind, v2), 4) == (2, 9, 4097, kind), (kind, v2)


@pytest.mark.parametrize("blocks", [(300, 301), (301, 300)])
def test_of_copies_in_free_space_the_newest_is_given(blocks):
    """The first found was, so an older state where its leaf lay lower."""
    data = bytearray(rw.sample()[0])
    for block, body, when in zip(blocks, (b"older one", b"newer"), (1_600_000_000, 1_600_009_999)):
        data[block * rw.BS:(block + 1) * rw.BS] = rw.leaf([
            (rw.key(1, 2, 1, rw.DIRECTORY, v2=False), 0, *rw.directory([(b"name" + body[:1], 2, 9)])),
            (rw.key(2, 9, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFREG | 0o644, len(body), when), 0xFFFF),
            (rw.key(2, 9, 1, rw.DIRECT), 1, body, 0xFFFF)])
    fs = ReiserFS(io.BytesIO(data))
    found, = fs.history()
    assert (found["name"], _content(fs, found), found["leaf"]) == ("namen", b"newer", blocks[1])


def _with_generation(stat: bytes, generation: int) -> bytes:
    return stat[:40] + struct.pack("<I", generation) + stat[44:]


def _free_space_rows(leaves, live_generation=7):
    """reiserfs-deleted's rows by name: `leaves` in free space, and a live folder /new with the key 2/7."""
    from types import SimpleNamespace

    from cdexp.analyses import linuxfs

    entry = rw.key(1, 2, 1, rw.DIRECTORY, v2=False)
    folder = rw.stat_v2(rw.S_IFDIR | 0o755, 48, 1_600_000_000)
    if live_generation is not None:
        folder = _with_generation(folder, live_generation)
    live = rw.leaf([(rw.key(1, 2, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFDIR | 0o755, 48, 1_600_000_000), 0xFFFF),
                    (entry, 0, *rw.directory([(b".", 1, 2), (b"..", 0, 1), (b"new", 2, 7)])),
                    (rw.key(2, 7, 0, rw.STAT) if live_generation is not None else rw.key(2, 7, 0, rw.STAT, v2=False),
                     1 if live_generation is not None else 0, folder if live_generation is not None else
                     struct.pack("<HHHHIIIIII", rw.S_IFDIR | 0o755, 2, 0, 0, 48, 1, 1, 1, 0, 0), 0xFFFF)])
    data = bytearray(rw.image({100: live}, 100, 2))
    for block, raw in leaves.items():
        data[block * rw.BS:(block + 1) * rw.BS] = raw
    fs = ReiserFS(io.BytesIO(data))
    assert "/new" in {e.path for e in fs.entries()}
    session = SimpleNamespace(volume=SimpleNamespace(fs_type="reiserfs", fs=fs, offset=0), disk=None)
    return {r["name"]: r for r in linuxfs.run_reiserfs_deleted(session, SimpleNamespace(no_hash=True), print).rows}


def _gone(objectid, dir_id=2):
    return rw.key(dir_id, objectid, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFREG | 0o644, 0, 1_600_000_100), 0xFFFF


def test_a_name_from_another_leaf_of_free_space_may_be_another_files():
    root = rw.key(1, 2, 1, rw.DIRECTORY, v2=False)
    rows = _free_space_rows({
        300: rw.leaf([(root, 0, *rw.directory([(b"together", 2, 9), (b"apart", 2, 10)])), _gone(9)]),
        301: rw.leaf([_gone(10)])})
    assert rows["together"]["name_note"] is None and rows["together"]["path"] == "/together"
    assert rows["apart"]["name_note"].startswith("the name may be an earlier or later file's with this key")


@pytest.mark.parametrize("then, now, path, note", [
    (7, 7, "/new/x", None),
    (6, 7, "(folder 2/7)/x", "its folder is deleted"),
    (None, 7, "/new/x", "the folder may be a later one"),            # its stat data is not in the leaf
    (6, None, "/new/x", "the folder may be a later one")])           # 3.5's stat data has no generation
def test_a_folder_is_told_from_a_later_one_with_its_key_by_its_generation(then, now, path, note):
    items = [(rw.key(2, 7, 1, rw.DIRECTORY, v2=False), 0, *rw.directory([(b"x", 7, 9)])), _gone(9, 7)]
    if then is not None:
        folder = _with_generation(rw.stat_v2(rw.S_IFDIR | 0o755, 48, 1_600_000_000), then)
        items.insert(0, (rw.key(2, 7, 0, rw.STAT), 1, folder, 0xFFFF))
    row = _free_space_rows({300: rw.leaf(items)}, now)["x"]
    assert row["path"] == path
    assert row["name_note"] is None if note is None else row["name_note"].startswith(note)


LINUX = "reiserfs-3.6.img.gz"               # its tree: node 8213 over the leaves 8211, 8212 and 8214 to 8223


def _without(node: int | None, how: str = "zeros"):
    """The volume Linux wrote with one node of its tree lost: what it lists, by path."""
    data = bytearray(gzip.decompress((FIXTURES / LINUX).read_bytes()))
    bad = range(0)
    if node is not None and how == "zeros":
        data[node * 4096:(node + 1) * 4096] = bytes(4096)
    elif node is not None:
        bad = range(node * 4096 + 512, node * 4096 + 1024)
    fs = ReiserFS(BadDisk(bytes(data), bad))
    return fs, {e.path: e for e in fs.entries()}


@pytest.mark.parametrize("how", ["zeros", "unreadable"])
def test_files_that_no_folder_names_are_listed_with_their_contents(how):
    """The leaf with the folders' entries lost: 307 of 309 files and folders were not listed, and nothing counted them.
    With a sector of it unreadable, the volume was not opened at all."""
    before, whole = _without(None)
    assert not before.unreadable and not any(e.note for e in whole.values()) and before.lost == []
    fs, got = _without(8212, how)
    docs = whole["/docs"].ref
    found = got[f"/(object {docs >> 32}-{docs & 0xFFFFFFFF})"]
    assert found.kind == "dir" and found.ref == docs and "it was made in the folder /" in found.note
    assert "in part" in fs.unreadable["/"] and "can be missing" in fs.unreadable["/"]
    same = {e.ref: e for e in got.values()}
    assert [path for path, e in whole.items() if e.ref not in same] == ["/.reiserfs_priv"]     # was in that leaf itself
    for e in whole.values():
        if e.kind == "file" and "given as zeros" not in str(same[e.ref].note):
            assert fs.open(same[e.ref]).read() == before.open(e).read()
    assert found.path + "/big.bin" in got                       # by its own name, in the folder that has none
    assert not any("\\x2E" in path for path in got)             # nor is the folder's own ".." listed as one in it


@pytest.mark.parametrize("how", ["zeros", "unreadable"])
def test_a_folder_whose_leaf_is_lost_in_part_says_so_and_only_it(how):
    fs, got = _without(8219, how)
    assert list(fs.unreadable) == ["/docs"] and "a part of the tree that can hold entries of it" in fs.unreadable["/docs"]
    nameless = [e for e in got.values() if e.path.startswith("/(object ")]
    assert len(nameless) == 126 and all("made in the folder /docs" in e.note for e in nameless)


@pytest.mark.parametrize("node", [8211, 8216, 8218])
def test_a_file_whose_contents_the_tree_lost_says_how_much(node):
    """It had its right size, and zeros for its contents, with no word."""
    before, whole = _without(None)
    fs, got = _without(node)
    wrong = [e for path, e in got.items() if e.kind == "file" and e.size == whole[path].size
             and fs.open(e).read() != before.open(whole[path]).read()]
    assert len(wrong) == 1 and f"of its {wrong[0].size} bytes: they are given as zeros" in wrong[0].note
    assert not fs.unreadable


def test_a_folder_one_item_of_whose_leaf_is_damaged_says_so():
    data = bytearray(gzip.decompress((FIXTURES / LINUX).read_bytes()))
    struct.pack_into("<H", data, 8219 * 4096 + 24 + 20, 0xFFF0)         # where its first item lies
    fs = ReiserFS(io.BytesIO(bytes(data)))
    fs.entries()
    assert any("item 0 lies outside its block" in p for p in fs.problems) and "in part" in fs.unreadable["/docs"]


def test_a_name_whose_object_is_lost_has_a_note():
    fs, got = _without(8214)
    lost = [e for e in got.values() if e.note]
    assert len(lost) > 30 and all("its stat data was not found" in e.note for e in lost) and set(got) == set(_without(None)[1])


def _small(items=()):
    """A volume whose root folder holds the file a, with more items in its one leaf."""
    names, count = rw.directory([(b".", 1, 2), (b"..", 0, 1), (b"a", 2, 4)])
    every = [(rw.key(1, 2, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFDIR | 0o755, 0, 1_600_000_000), 0xFFFF),
             (rw.key(1, 2, 1, rw.DIRECTORY, v2=False), 0, names, count),
             (rw.key(2, 4, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFREG | 0o644, 1, 1_600_000_000), 0xFFFF),
             (rw.key(2, 4, 1, rw.DIRECT), 1, b"a", 0xFFFF), *items]
    fs = ReiserFS(io.BytesIO(rw.image({100: rw.leaf(every)}, 100, 2)))
    return fs, {e.path: e for e in fs.entries()}


def test_a_file_deleted_while_open_and_folders_that_name_each_other():
    def folder(dir_id, objectid, name, child):
        body, count = rw.directory([(b".", dir_id, objectid), (b"..", *child), (name, *child)])
        return [(rw.key(dir_id, objectid, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFDIR | 0o755, 0, 1_600_000_000), 0xFFFF),
                (rw.key(dir_id, objectid, 1, rw.DIRECTORY, v2=False), 0, body, count)]

    fs, got = _small(items=[
        (rw.key(2, 7, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFREG | 0o644, 4, 1_600_000_000, nlink=0), 0xFFFF),
        (rw.key(2, 7, 1, rw.DIRECT), 1, b"open", 0xFFFF),
        (rw.key(2, 12, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFREG | 0o644, 9, 1_600_000_000), 0xFFFF),
        (rw.key(2, 12, 5, rw.DIRECT), 1, b"after", 0xFFFF),
        *folder(8, 9, b"x", (9, 8)), *folder(9, 8, b"y", (8, 9)), *folder(20, 21, b"inside", (2, 12)),
        (rw.key(2, 30, 1, rw.DIRECT), 1, b"no stat data", 0xFFFF),
        (rw.key(0xFFFFFFFF, 7, 1, rw.DIRECT), 1, b"note", 0xFFFF)])     # Linux's own note that 7 is to be freed
    gone = got["/(object 2-7)"]
    assert "deleted while a program had it open" in gone.note and fs.open(gone).read() == b"open"
    assert "deleted while" not in str(got["/a"].note)
    assert set(got) == {"/a", "/(object 2-7)", "/(object 8-9)", "/(object 8-9)/x", "/(object 8-9)/x/y", "/(object 20-21)",
                        "/(object 20-21)/inside"}               # the last one's file only there, though its key is before
    inside = got["/(object 20-21)/inside"]
    assert "holds nothing for 4 of its 9 bytes" in inside.note and fs.open(inside).read() == b"\0\0\0\0after"
    assert [p for p in fs.problems if "neither a name nor stat data" in p] == [
        "1 object(s) have contents in the tree, but neither a name nor stat data: not listed"]


def test_which_objects_a_lost_node_can_have_held():
    fs, _ = _small()
    fs.lost = [((2, 5, 0, 0), (2, 7, 1, 2)), ((2, 6, 0, 0), (2, 8, 0, 0)), ((3, 1, 9, 1), None)]
    is_lost = fs._is_lost()
    assert [obj for obj in [(1, 2), (2, 4), (2, 5), (2, 6), (2, 7), (2, 8), (3, 0), (3, 1), (3, 2), (9, 9)] if is_lost(obj)] == [
        (2, 5), (2, 6), (2, 7), (3, 1), (3, 2), (9, 9)]
    fs.lost = [((2, 5, 0, 0), (2, 9, 0, 0)), ((2, 6, 0, 0), (2, 7, 0, 0))]
    assert fs._is_lost()((2, 8))
    fs.lost = [(None, (1, 2, 1, 3))]
    assert fs._is_lost()((1, 2)) and not fs._is_lost()((1, 3))
    fs.lost = []
    assert not fs._is_lost()((1, 2))


def test_a_source_that_does_not_answer_is_raised_not_called_damage():
    from cdexp.blob import RemoteError

    data = gzip.decompress((FIXTURES / LINUX).read_bytes())
    fs = ReiserFS(BadDisk(data, range(8212 * 4096, 8213 * 4096), lambda at: RemoteError("no answer")))
    with pytest.raises(RemoteError):
        fs.entries()


@pytest.mark.parametrize("limit, value, folder", [("MAX_NODES", 3, "/docs"), ("MAX_ITEMS", 20, "/docs/deep")])
def test_a_tree_not_read_to_its_end_says_which_folders_can_lack_names(limit, value, folder, monkeypatch):
    from cdexp import reiserfs

    monkeypatch.setattr(reiserfs, limit, value)
    fs, _ = _without(None)
    assert any("the rest are not read" in p for p in fs.problems) and "in part" in fs.unreadable[folder]


def test_nameless_files_are_in_the_index_where_a_person_looks(env, tmp_path, capsys):
    """Their name held a slash, so they were indexed in a folder there is not, and `ls /` did not show them."""
    data = bytearray(gzip.decompress((FIXTURES / LINUX).read_bytes()))
    data[8212 * 4096:8213 * 4096] = bytes(4096)
    path = tmp_path / "damaged.img"
    path.write_bytes(bytes(data))
    docs = _without(None)[1]["/docs"].ref
    name = f"(object {docs >> 32}-{docs & 0xFFFFFFFF})"
    cli.main(["ls", str(path), "/"])
    assert name in capsys.readouterr().out
    cli.main(["ls", str(path), "/" + name])
    assert "many-0.txt" in capsys.readouterr().out.split()
    _, got = _without(8212)
    assert all(e.path.rpartition("/")[0] in {"", *got} for e in got.values())


def test_a_file_with_the_name_a_nameless_one_is_given_is_told_from_it():
    names, count = rw.directory([(b".", 1, 2), (b"..", 0, 1), (b"(object 2-7)", 2, 4)])
    stat = [(rw.key(2, n, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFREG | 0o644, 0, 1_600_000_000), 0xFFFF) for n in (4, 7)]
    fs = ReiserFS(io.BytesIO(rw.image({100: rw.leaf([
        (rw.key(1, 2, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFDIR | 0o755, 0, 1_600_000_000), 0xFFFF),
        (rw.key(1, 2, 1, rw.DIRECTORY, v2=False), 0, names, count), *stat])}, 100, 2)))
    named, nameless = fs.entries()
    assert named.path == nameless.path and named.ref != nameless.ref and not named.note
    assert "another entry of this folder has the same name" in nameless.note


def test_the_note_of_a_nameless_file_does_not_grow_with_its_folders_path():
    long = [b"n" * 200 for _ in range(6)]
    items, parent = [], (2, 4)
    names, count = rw.directory([(b".", 1, 2), (b"..", 0, 1), (long[0], 2, 10)])
    items = [(rw.key(1, 2, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFDIR | 0o755, 0, 1_600_000_000), 0xFFFF),
             (rw.key(1, 2, 1, rw.DIRECTORY, v2=False), 0, names, count)]
    above = 1, 2
    for n, name in enumerate(long):
        own = (above[1], 10 + n)
        inside = [(b".", *own), (b"..", *above)] + ([(name, own[1], 11 + n)] if n + 1 < len(long) else [])
        body, count = rw.directory(inside)
        items += [(rw.key(*own, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFDIR | 0o755, 0, 1_600_000_000), 0xFFFF),
                  (rw.key(*own, 1, rw.DIRECTORY, v2=False), 0, body, count)]
        above = own
    items.append((rw.key(above[1], 99, 0, rw.STAT), 1, rw.stat_v2(rw.S_IFREG | 0o644, 0, 1_600_000_000), 0xFFFF))
    fs = ReiserFS(io.BytesIO(rw.image({100: rw.leaf(items)}, 100, 2)))
    lost = next(e for e in fs.entries() if e.name.startswith("(object"))
    assert "made in the folder /nnn" in lost.note and "[...]" in lost.note and len(lost.note) < 700


def test_blocks_of_the_journal_and_free_ones_that_cannot_be_read_are_counted(monkeypatch):
    """Deleted files whose records lay there were missing with no word."""
    whole, _ = _busy()
    every = {f["object"] for f in whole.history()}
    assert not any("could not be read" in p for p in whole.problems)
    held = [where for _, _, where, _ in whole.journal_copies()]
    data = whole.fh.getvalue()
    bad = held[len(held) // 2]
    fs = ReiserFS(BadDisk(data, range(bad * 4096, bad * 4096 + 512)))
    assert {f["object"] for f in fs.history()} <= every
    list(fs.journal_copies())
    assert [p for p in fs.problems if "of the journal could not be read" in p] == [
        "1 block(s) of the journal could not be read: earlier states and deleted files that they hold are missing"]
    free = [block for block, _ in whole.free_leaves()]
    fs = ReiserFS(BadDisk(data, range(free[3] * 4096, free[3] * 4096 + 512)))
    assert [block for block, _ in fs.free_leaves()] == free[:3] + free[4:]
    assert any(p.startswith("1 free block(s) could not be read") for p in fs.problems)
    fs = ReiserFS(BadDisk(data, range(free[3] * 4096, free[3] * 4096 + 512)))
    monkeypatch.setattr("cdexp.reiserfs.MAX_FREE_SCAN", len(free))      # what was not read is said where the scan stops, too
    assert len(list(fs.free_leaves())) < len(free) - 1
    assert [p.split()[0] for p in fs.not_read] == ["more", "1"]


def test_a_block_number_past_the_volume_is_not_read_from_what_lies_after_it():
    data, _ = rw.sample(True)
    at = data.index(struct.pack("<I", 202), 100 * 4096)
    changed = bytearray(data) + b"\xEE" * 4096 * 4                      # the disk goes on after the volume
    struct.pack_into("<I", changed, at, 513)                            # the volume has blocks 0 to 511
    fs = ReiserFS(io.BytesIO(bytes(changed)))
    big = {e.path: e for e in fs.entries()}["/docs/big.bin"]
    assert "holds nothing for 4096 of its" in big.note and b"\xEE" not in fs.open(big).read()


def test_reiserfs_deleted_says_what_of_the_journal_was_not_read(env, tmp_path, capsys, monkeypatch):
    path = tmp_path / "r.img"
    path.write_bytes(_linux_image())
    fs = ReiserFS(io.BytesIO(_linux_image()))
    lost, block = next(where for _, _, where, _ in fs.journal_copies()), ReiserFS.block

    def damaged(self, number):
        if number == lost:
            raise ReiserError(f"block {number} cannot be read")
        return block(self, number)
    cli.main(["reiserfs-deleted", str(path)])
    assert "of the journal could not be read" not in "".join(capsys.readouterr())
    monkeypatch.setattr(ReiserFS, "block", damaged)
    for limit in (1000, 0):                                             # also where the live tree's notes fill the list
        monkeypatch.setattr("cdexp.bounded.Notes.__init__.__defaults__", (limit,))
        cli.main(["reiserfs-deleted", str(path)])
        assert "".join(capsys.readouterr()).count("1 block(s) of the journal could not be read") == 1


def test_a_deleted_files_block_number_past_the_volume_gives_no_bytes_and_no_hash():
    """What lies after the volume was given as the file's, and its hash with it."""
    data, _ = rw.sample(True)
    fs = ReiserFS(io.BytesIO(data + b"\xEE" * 4096 * 4))
    item = 1, 1, struct.pack("<4I", 200, 513, 0, 202), None             # a block, none of the volume's, a hole, a block
    assert fs._pieces((9, 9), 4 * 4096, [item]) == [
        (0, 4096, 200 * 4096, None), (2 * 4096, 4096, None, None), (3 * 4096, 4096, 202 * 4096, None)]


def test_bitmaps_that_cannot_be_read_are_one_note_however_many():
    """A crafted number of blocks gives a million bitmaps past the end: each had a note, compared with all before it."""
    fs, _ = _busy()
    fs.sb["block_count"] = 1 << 32
    assert sum(1 for _ in fs.free_leaves()) > 0
    groups = (1 << 32) // (4096 * 8)
    held = -(-len(fs.fh.getvalue()) // (4096 * 4096 * 8))
    assert fs.not_read == [f"{groups - held} bitmap block(s) could not be read: which of the blocks they tell of are free is "
                           "not known, and none was looked at"]
