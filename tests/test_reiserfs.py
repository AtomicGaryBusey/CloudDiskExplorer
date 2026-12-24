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
    assert [p.split(" has ")[1] for p in fs.problems] == [
        "more than 1 data items: 1 not used, so its contents there read as zeros"]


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
    for line in (fixtures / "reiserfs-3.6-files.txt").read_text().splitlines():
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
    import time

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
    began = time.perf_counter()
    assert fs.history() == [] and time.perf_counter() - began < 20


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
               for line in (FIXTURES / "reiserfs-busy-dropped.txt").read_text().splitlines()}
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
    last = [stat(5, 1), (rw.key(2, 5, 1, rw.DIRECT), 1, b"b", 0xFFFF)]
    nodes = {100: rw.internal(3, [rw.key(2, 9, 0, rw.STAT)], [101, 105]),
             101: rw.internal(2, [rw.key(2, 4, 0, rw.STAT), rw.key(2, 5, 0, rw.STAT)], [102, 103, 104]),
             102: rw.leaf(root + old), 103: rw.leaf(new),
             104: rw.leaf([(rw.key(2, 8, 0, rw.STAT), 1, bytes(44), 0xFFFF)]),
             105: rw.leaf(last)}                # below (2, 9): only the node above the last leaf's says so
    fs = ReiserFS(io.BytesIO(rw.image(nodes, 100, 4)))
    got = {e.path: fs.open(e).read() for e in fs.entries()}
    assert got == {"/a": b"newer", "/b": b"b"}
    said, = fs.problems
    assert said.startswith("4 item(s) lie in leaves where") and "2 used" in said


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
