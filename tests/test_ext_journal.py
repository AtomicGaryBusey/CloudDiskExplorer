"""Deleted ext inodes and the jbd2 journal (cdexp/extdeleted.py, cdexp/jbd2.py; cdexp ext-deleted and ext-journal).

A file deleted under a running kernel, with the journal still holding the transactions before it, cannot be made on
macOS (no ext4 driver, and debugfs writes no journal). So tests/fixtures/linux-ext4.img.gz (mke2fs 1.47.2, 1 KiB
blocks, an empty 1 MiB journal; see tests/test_linux.py) is changed here as ext4 would change it: an earlier
transaction logs /home/alice's inode-table block and directory block as they were, then the deletion sets the inode's
dtime, zeroes its links, size and extents, frees its blocks and inode, and drops its directory entry (the previous
entry's rec_len grows over it, so the name stays in the slack)."""

import argparse
import datetime
import gzip
import hashlib
import io
import json
import struct
import types
from pathlib import Path

import pytest

from cdexp import cli, extdeleted, jbd2, ops
from test_gui import env, server  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
MAGIC = 0xC03B3998
UUID = bytes(range(16))
COMMIT_SEC = 1_571_234_567
DTIME = 1_571_300_000


def _fs(data):
    from dissect.extfs import ExtFS

    return ExtFS(io.BytesIO(bytes(data)))


def _jmap(fs):
    """journal block -> file-system block, from the journal inode's runs."""
    out = []
    for start, count in fs.get_inode(8).dataruns():
        out.extend(range(start, start + count))
    return out


def _descriptor(seq, blocks, bs, v3=False, escape=()):
    out = struct.pack(">III", MAGIC, 1, seq)
    for i, block in enumerate(blocks):
        flags = (2 if i else 0) | (8 if i == len(blocks) - 1 else 0) | (1 if i in escape else 0)
        out += struct.pack(">IIII", block & 0xFFFFFFFF, flags, block >> 32, 0) if v3 else \
            struct.pack(">IHH", block, 0, flags)
        if not flags & 2:
            out += UUID
    return out.ljust(bs, b"\0")


def _commit(seq, bs, sec=COMMIT_SEC, nsec=250_000_000):
    out = bytearray(struct.pack(">III", MAGIC, 2, seq).ljust(bs, b"\0"))
    struct.pack_into(">QI", out, 0x30, sec, nsec)
    return bytes(out)


def _revoke(seq, blocks, bs):
    body = b"".join(struct.pack(">I", b) for b in blocks)
    return (struct.pack(">IIII", MAGIC, 5, seq, 16 + len(body)) + body).ljust(bs, b"\0")


def _put_journal(data, fs, blocks: dict, sequence=None, start=None, incompat=None):
    """Write journal blocks {journal block: bytes} and change the journal superblock's fields."""
    where = _jmap(fs)
    bs = fs.block_size
    for j, content in blocks.items():
        data[where[j] * bs:where[j] * bs + bs] = content
    sb = where[0] * bs
    if sequence is not None:
        struct.pack_into(">I", data, sb + 0x18, sequence)
    if start is not None:
        struct.pack_into(">I", data, sb + 0x1C, start)
    if incompat is not None:
        struct.pack_into(">I", data, sb + 0x28, incompat)


def _deleted_image(v3=False, journal=True, mode=None):
    """The fixture with /home/alice/notes.txt deleted, and (journal) a transaction holding its inode-table block and
    its directory block as they were before. Returns (bytes, facts)."""
    data = bytearray(gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes()))
    fs = _fs(data)
    bs, isz = fs.block_size, fs.sb.s_inode_size
    node = fs.get("/home/alice/notes.txt")
    number, content = node.inum, node.open().read()
    runs = node.dataruns()
    group = fs._read_group_desc(0)
    table = group.bg_inode_table_lo
    slot = table * bs + (number - 1) * isz
    table_block = slot // bs
    folder = fs.get("/home/alice").dataruns()[0][0]
    if mode is not None:                                            # (the journal's copy has it too)
        struct.pack_into("<H", data, slot, mode)
    # i_crtime (in the journal's copy too) before the journal's commits, as one clock writes both (the image was made in 2026, its commits are
    # COMMIT_SEC's): a name live in a copy committed before the file was made is an earlier file's
    if fs.sb.s_inode_size >= 0x98:
        struct.pack_into("<II", data, slot + 0x90, COMMIT_SEC - 3600, 0)
    old_table, old_dir = bytes(data[table_block * bs:(table_block + 1) * bs]), bytes(data[folder * bs:(folder + 1) * bs])
    # the deletion, as ext4 does it
    struct.pack_into("<I", data, slot + 0x04, 0)                    # i_size_lo
    struct.pack_into("<I", data, slot + 0x14, DTIME)                # i_dtime
    struct.pack_into("<H", data, slot + 0x1A, 0)                    # i_links_count
    data[slot + 0x28 + 2:slot + 0x28 + 4] = b"\0\0"                 # eh_entries = 0
    data[slot + 0x28 + 12:slot + 0x28 + 60] = bytes(48)             # the extents
    for start, count in runs:
        for b in range(start, start + count):
            bit = b - fs.sb.s_first_data_block
            data[group.bg_block_bitmap_lo * bs + bit // 8] &= ~(1 << bit % 8) & 0xFF
    bit = number - 1
    data[group.bg_inode_bitmap_lo * bs + bit // 8] &= ~(1 << bit % 8) & 0xFF
    at = prev = 0
    while at < bs:
        inode, rec_len, name_len = struct.unpack_from("<IHB", data, folder * bs + at)
        if inode == number:
            struct.pack_into("<H", data, folder * bs + prev + 4, at - prev + rec_len)
            break
        prev, at = at, at + rec_len
    if journal:
        _put_journal(data, fs, {1: _descriptor(5, [table_block, folder], bs, v3), 2: old_table, 3: old_dir,
                                4: _commit(5, bs)}, sequence=7, incompat=0x10 if v3 else None)
    return data, {"inode": number, "content": content, "runs": runs, "table_block": table_block, "dir": folder,
                  "bs": bs}


def _session(data):
    return types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ext", fs=_fs(data)))


def _run(data, kind, **opts):
    run = ops.run_ext_deleted if kind == "ext-deleted" else ops.run_ext_journal
    result = run(_session(data), types.SimpleNamespace(no_hash=False, **opts), lambda *_: None)
    rows = list(result.rows)
    return rows, result


# -- deleted inodes -------------------------------------------------------------------------------------------------

def test_scan_finds_the_deleted_inode_with_its_times():
    data, facts = _deleted_image(journal=False)
    fs = _fs(data)
    layout = extdeleted.Layout(fs)
    found = dict(extdeleted.scan(layout))
    assert list(found) == [facts["inode"]]
    inode = found[facts["inode"]]
    assert (inode["dtime"], inode["links"], inode["size"], inode["kind"]) == (DTIME, 0, 0, "file")
    assert inode["uid"] == 501 and inode["permissions"] == "-rwsr-x---"
    assert extdeleted.extents(inode) == []
    assert layout.inode_in_use(facts["inode"]) is False
    assert layout.block_in_use(facts["runs"][0][0]) is False
    assert inode["crtime"] is not None and inode["mtime"] % 1_000_000_000 == fs.get_inode(facts["inode"]).mtime_ns \
        % 1_000_000_000


def test_without_the_journal_the_data_is_lost_but_the_inode_is_listed():
    data, facts = _deleted_image(journal=False)
    rows, result = _run(data, "ext-deleted")
    row = rows[0]
    assert row["inode"] == facts["inode"] and row["extents_zeroed"] is True
    assert row["deleted"].startswith("2019-10-17T08:13:20") and row["journal_copies"] == 0
    assert row["recovery"].startswith("not recoverable") and row["data_runs"] is None
    assert result.summary["deleted"] == 1


def test_the_journal_gives_back_the_name_and_the_blocks():
    data, facts = _deleted_image()
    rows, result = _run(data, "ext-deleted")
    row = rows[0]
    assert row["journal_copies"] == 1 and row["earlier_size"] == len(facts["content"])
    assert "notes.txt [likely its name when deleted] (dir block" in row["names"] and "live" in row["names"]
    start, count = facts["runs"][0]
    assert row["earlier_extents"] == f"0:{start}+{count}"
    assert row["recovery"].startswith("recoverable")
    assert row["data_runs"] == f"{start * facts['bs']}+{len(facts['content'])}"
    assert row["sha256"] == hashlib.sha256(facts["content"]).hexdigest()
    assert row["earlier_from"].startswith("sequence 5, committed 2019-10-16T14:02:47.25")
    assert result.summary["with_journal_copy"] == 1


def test_reallocated_blocks_are_said_to_be_in_use(monkeypatch):
    data, facts = _deleted_image()
    fs = _fs(data)
    bit = facts["runs"][0][0] - fs.sb.s_first_data_block
    data[fs._read_group_desc(0).bg_block_bitmap_lo * facts["bs"] + bit // 8] |= 1 << bit % 8
    row = _run(data, "ext-deleted")[0][0]
    assert row["recovery"].startswith("reallocated") or row["recovery"].startswith("partly reallocated")
    assert row["sha256"] is None and row["data_runs"]       # another file's bytes get no hash; where they are, is said
    # whose the first block in use is now, by owner's extent table (the MCP server's round r1219: in use, but whose
    # not said); a deleted holder is not named, and none at all is said so
    from cdexp import owner

    asked = []
    monkeypatch.setattr(owner, "build", lambda volume, index, log: "table")
    holders = [{"path": "/var/log/old.log", "deleted": True, "kind": "file"},
               {"path": "/var/log/boot.log", "deleted": False, "kind": "file"}]
    monkeypatch.setattr(owner, "lookup", lambda volume, index, table, offset: (asked.append(offset),
                                                                              {"owners": holders})[1])
    session = _session(data)
    # an index with no folders (the slack-name pass reads none); the stand-in owner table reads nothing from it
    import sqlite3

    empty = sqlite3.connect(":memory:")
    empty.execute("CREATE TABLE entries (path, ref, kind, deleted, parent, name)")
    session.index = types.SimpleNamespace(db=empty)
    request_close = empty.close                               # closed when the test is done with it

    def run():
        return list(ops.run_ext_deleted(session, types.SimpleNamespace(no_hash=False), lambda *_: None).rows)[0]
    row = run()
    first = facts["runs"][0][0]
    assert row["recovery"].endswith(f"; block {first}, its first in use, is /var/log/boot.log's now (a live file)")
    assert asked == [first * facts["bs"]] and row["held_now_by"] == "/var/log/boot.log"
    holders[:] = [{"path": "/var/log/old.log", "deleted": True, "kind": "file"}]
    row = run()
    assert f"block {first}, its first in use, is no live file's the index has" in row["recovery"]
    assert row["held_now_by"] is None
    request_close()


def test_a_copy_of_another_file_in_the_slot_is_not_used():
    data, facts = _deleted_image()
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * facts["bs"] + (facts["inode"] - 1) * fs.sb.s_inode_size
    struct.pack_into("<I", data, slot + 0x64, 0xDEAD)     # a new generation: the slot was reused since
    row = _run(data, "ext-deleted")[0][0]
    assert row["journal_copies"] == 1 and row["earlier_size"] is None
    assert row["recovery"].startswith("not recoverable from the journal")


def test_inline_data_survives_in_the_inode():
    data, facts = _deleted_image(journal=False)
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * facts["bs"] + (facts["inode"] - 1) * fs.sb.s_inode_size
    flags = struct.unpack_from("<I", data, slot + 0x20)[0]
    struct.pack_into("<I", data, slot + 0x20, (flags & ~extdeleted.EXTENTS_FL) | extdeleted.INLINE_DATA_FL)
    struct.pack_into("<I", data, slot + 0x04, 11)
    data[slot + 0x28:slot + 0x28 + 60] = b"hello world".ljust(60, b"\0")
    row = _run(data, "ext-deleted")[0][0]
    assert row["inline_data"] == "hello world" and row["recovery"].startswith("inline data")
    assert row["link_target"] is None                                      # a file, not a symlink
    assert row["sha256"] == hashlib.sha256(b"hello world").hexdigest() and row["file_type"] == "text"
    # where those bytes are (the MCP server's round r1224: a sha256 and no data_runs)
    assert row["data_runs"] == f"{slot + 0x28}+11" and row["held_now_by"] is None


@pytest.mark.parametrize("on_volume", [True, False])
def test_inline_data_in_the_journals_copy_says_where_it_is(monkeypatch, on_volume):
    """The copy's bytes are in the journal's blocks: their place on the volume, or none for a journal elsewhere."""
    text = b"in the journal's copy of the inode, which the deletion cleared: " + b"0123456789"
    data, facts = _deleted_image()
    fs = _fs(data)
    isz, bs = fs.sb.s_inode_size, facts["bs"]
    at = _jmap(fs)[2] * bs + (fs._read_group_desc(0).bg_inode_table_lo * bs + (facts["inode"] - 1) * isz) % bs
    flags, = struct.unpack_from("<I", data, at + 0x20)
    struct.pack_into("<I", data, at + 0x20, (flags & ~extdeleted.EXTENTS_FL) | extdeleted.INLINE_DATA_FL)
    struct.pack_into("<I", data, at + 0x04, len(text))
    data[at + 0x28:at + 0x64] = text[:60]
    extra = at + 128 + struct.unpack_from("<H", data, at + 0x80)[0]
    struct.pack_into("<IBBHII", data, extra, extdeleted.XATTR_MAGIC, 4, 7, 40, 0, len(text) - 60)
    data[extra + 20:extra + 28] = b"data" + bytes(4)
    data[extra + 44:extra + 44 + len(text) - 60] = text[60:]
    if not on_volume:
        from cdexp.analyses import linuxfs
        monkeypatch.setattr(linuxfs, "_journal_places", lambda fs, journal: lambda block: None)
    row = _run(data, "ext-deleted")[0][0]
    assert row["recovery"].startswith("inline data: held in the journal's copy")
    assert row["sha256"] == hashlib.sha256(text).hexdigest()
    if not on_volume:
        assert row["data_runs"] is None
        return
    runs = [tuple(int(n) for n in r.split("+")) for r in row["data_runs"].split(";")]
    assert runs == [(at + 0x28, 60), (extra + 44, len(text) - 60)]
    assert b"".join(bytes(data[o:o + n]) for o, n in runs) == text


def test_a_deletion_past_2038_on_a_small_inode_does_not_give_its_clamped_time_as_the_files():
    """An inode of 128 bytes gets 2^31 - 1 as its mtime and ctime once the clock is past it, and i_dtime (unsigned) the
    second itself: they differ, and the clamped one was given as the file's own (tests/linuxvm, ext2:102)."""
    data, facts = _deleted_image(journal=False)
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * facts["bs"] + (facts["inode"] - 1) * fs.sb.s_inode_size
    struct.pack_into("<I", data, slot + 0x14, (1 << 31) + 80_000)           # i_dtime
    for field in (0x0C, 0x10):                                              # i_ctime, i_mtime
        struct.pack_into("<I", data, slot + field, (1 << 31) - 1)
    data[slot + 0x84:slot + 0x8C] = bytes(8)                                # and no more of either
    row = next(r for r in _run(data, "ext-deleted")[0] if r["inode"] == facts["inode"])
    assert row["modified"] is None and row["modified_from"].startswith("not known: the inode's is the deletion's")


def test_a_deleted_fast_symlink_names_its_target():
    """The cdexp MCP server's round 31: a fast symlink's target (in i_block, no blocks of its own) given as one."""
    data, facts = _deleted_image(journal=False)
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * facts["bs"] + (facts["inode"] - 1) * fs.sb.s_inode_size
    flags = struct.unpack_from("<I", data, slot + 0x20)[0]
    struct.pack_into("<I", data, slot + 0x20, flags & ~(extdeleted.EXTENTS_FL | extdeleted.INLINE_DATA_FL))
    struct.pack_into("<H", data, slot, 0o120777)                          # a symlink
    struct.pack_into("<I", data, slot + 0x04, 13)
    data[slot + 0x28:slot + 0x28 + 60] = b"../target.txt".ljust(60, b"\0")
    row = _run(data, "ext-deleted")[0][0]
    assert row["kind"] == "symlink" and row["link_target"] == "../target.txt"


def test_a_deleted_slow_symlink_names_its_target_from_its_block():
    """A symlink whose target took a block of its own: the block the journal gives back, where none is in use, is
    the target. One with nothing left says so, not "not a file or directory"."""
    data, facts = _deleted_image(mode=0o120777)
    rows, result = _run(data, "ext-deleted")
    row = rows[0]
    assert row["kind"] == "symlink" and row["recovery"].startswith("recoverable")
    assert any("as of the copy earlier_from names" in n for n in result.notes)      # a later change can be unseen
    assert row["link_target"] == extdeleted.name_text(facts["content"])           # control characters escaped
    # another file's bytes there since: the target is followed by zeros in its block, so this is none
    at, length = map(int, row["data_runs"].split("+"))
    other = bytearray(data)
    other[at + length] = 0x41
    row = _run(other, "ext-deleted")[0][0]
    assert row["link_target"] is None and "no target left: its block does not hold a path and zeros after it" in row["recovery"]
    alone, _ = _deleted_image(journal=False, mode=0o120777)
    row = _run(alone, "ext-deleted")[0][0]
    assert row["link_target"] is None and row["recovery"].startswith("no target left")


def _two_deleted_with_their_blocks(second_deleted, second_from=0, blocks=3):
    """Two deleted inodes that still have their block maps, as ext2 left them before the ext4 driver wrote it: the first
    of `blocks` blocks, the second of as many from the first's `second_from`th on. (bytes, their numbers, the first block)."""
    data, facts = _deleted_image(journal=False)
    fs = _fs(data)
    layout, size, bs = extdeleted.Layout(fs), fs.sb.s_inode_size, facts["bs"]
    table = fs._read_group_desc(0).bg_inode_table_lo * bs
    # an inode number that was never used, and the group's table said to be used to its end
    other = next(n for n in range(12, fs.sb.s_inodes_per_group) if not any(data[table + (n - 1) * size:table + n * size]))
    struct.pack_into("<H", data, (fs.sb.s_first_data_block + 1) * bs + 0x1C, 0)         # bg_itable_unused
    free = next(b for b in range(1, layout.block_count) if all(layout.block_in_use(b + i) is False for i in range(8)))
    for i in range(8):
        data[(free + i) * bs:(free + i + 1) * bs] = bytes([65 + i]) * bs
    mine = data[table + (facts["inode"] - 1) * size:table + facts["inode"] * size]
    for number, start, gone in ((facts["inode"], free, DTIME), (other, free + second_from, second_deleted)):
        raw = bytearray(mine)
        flags, = struct.unpack_from("<I", raw, 0x20)
        struct.pack_into("<I", raw, 0x20, flags & ~(extdeleted.EXTENTS_FL | extdeleted.INLINE_DATA_FL))
        struct.pack_into("<I", raw, 0x04, blocks * bs)
        struct.pack_into("<I", raw, 0x14, gone)
        struct.pack_into("<15I", raw, 0x28, *[start + i for i in range(blocks)], *[0] * (15 - blocks))
        data[table + (number - 1) * size:table + number * size] = raw
    return data, facts["inode"], other, free


def test_blocks_that_two_deleted_inodes_name():
    """Each was called recoverable, with a hash, though one had the blocks after the other."""
    data, first, second, _ = _two_deleted_with_their_blocks(DTIME + 60, second_from=2)
    rows = {r["inode"]: r for r in _run(data, "ext-deleted")[0]}
    assert rows[first]["recovery"].startswith("overwritten: 1 of 3 blocks held other data since, though none is in use now "
                                              f"(inode {second}'s, which was deleted later, ")
    assert rows[first]["sha256"] is None and rows[first]["data_runs"]
    assert rows[second]["recovery"].startswith("recoverable: its inode still gives its blocks") and rows[second]["sha256"]
    assert "named by" not in rows[second]["recovery"]
    # side by side: nothing to say
    data, first, second, _ = _two_deleted_with_their_blocks(DTIME + 60, second_from=3)
    rows = _run(data, "ext-deleted")[0]
    assert len(rows) == 2 and all(r["recovery"].startswith("recoverable") and r["sha256"] for r in rows)


def test_no_hash_of_a_deleted_files_blocks_that_a_live_file_has(tmp_path, capsys):
    """The inode still names them; what is read there is the live file's data."""
    data, first, second, _ = _two_deleted_with_their_blocks(DTIME + 60, second_from=3)
    fs = _fs(data)
    path, node = "/etc/passwd", fs.get("/etc/passwd")
    slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (first - 1) * fs.sb.s_inode_size
    struct.pack_into("<15I", data, slot + 0x28, node.dataruns()[0][0], *[0] * 14)
    struct.pack_into("<I", data, slot + 0x04, 100)
    image = tmp_path / "ext.img"
    image.write_bytes(data)
    cli.main(["ext-deleted", "--format", "json", str(image)])
    row = next(r for r in map(json.loads, capsys.readouterr().out.splitlines()) if r["inode"] == first)
    assert row["held_now_by"] == path and row["recovery"].startswith("reallocated") and row["sha256"] is None


def _with_block_and_inode_in_use(data, number, dtime, blocks=3):
    """The inode's blocks and its number marked in use, its links 0 and its deletion time `dtime`."""
    fs = _fs(data)
    group, bs = fs._read_group_desc(0), fs.block_size
    slot = group.bg_inode_table_lo * bs + (number - 1) * fs.sb.s_inode_size
    for block in struct.unpack_from(f"<{blocks}I", data, slot + 0x28):
        bit = block - fs.sb.s_first_data_block
        data[group.bg_block_bitmap_lo * bs + bit // 8] |= 1 << bit % 8
    data[group.bg_inode_bitmap_lo * bs + (number - 1) // 8] |= 1 << (number - 1) % 8
    struct.pack_into("<I", data, slot + 0x14, dtime)
    struct.pack_into("<H", data, slot + 0x1A, 0)
    return data


def _by_cli(data, number, tmp_path, capsys):
    image = tmp_path / "ext.img"
    image.write_bytes(data)
    cli.main(["ext-deleted", "--format", "json", str(image)])
    return next(r for r in map(json.loads, capsys.readouterr().out.splitlines()) if r["inode"] == number)


def test_a_file_deleted_while_open_has_a_hash_where_no_live_file_has_its_blocks(tmp_path, capsys, monkeypatch):
    """The commit security review: that the inode is in use does not show whose its blocks are."""
    made, first, _, _ = _two_deleted_with_their_blocks(DTIME + 60, second_from=3)
    data = _with_block_and_inode_in_use(bytearray(made), first, 0)          # on the orphan list
    row = _by_cli(data, first, tmp_path, capsys)
    assert row["inode_in_use"] and row["recovery"].startswith("reallocated: all 3") and row["sha256"]
    # with no index, nothing shows that no live file has them
    row = next(r for r in _run(data, "ext-deleted")[0] if r["inode"] == first)
    assert row["sha256"] is None and "; not hashed: the file was deleted while open" in row["recovery"]
    # nor where the table lacks a file's location
    from cdexp import owner
    monkeypatch.setattr(owner, "not_covered", lambda index, path: 1)
    assert _by_cli(data, first, tmp_path, capsys)["sha256"] is None
    monkeypatch.undo()
    # one with a deletion time is on no such list: its number is in use again
    row = _by_cli(_with_block_and_inode_in_use(bytearray(made), first, DTIME), first, tmp_path, capsys)
    assert row["inode_in_use"] and row["sha256"] is None


@pytest.mark.parametrize("link", [False, True])
def test_a_file_deleted_while_open_has_no_hash_where_a_live_file_has_a_later_block(tmp_path, capsys, link):
    """Only the first block in use was looked up; and a long symlink's block had no owner."""
    data, first, _, _ = _two_deleted_with_their_blocks(DTIME + 60, second_from=3)
    fs = _fs(data)
    if link:
        node, folder = fs.get("/etc/passwd"), fs.get("/etc").dataruns()[0][0] * fs.block_size
        table = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size
        struct.pack_into("<H", data, table + (node.inum - 1) * fs.sb.s_inode_size, 0o120777)
        data[data.index(b"passwd", folder) - 1] = 7             # the kind in its directory entry
        assert _fs(data).get("/etc/passwd").size >= 60
    slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (first - 1) * fs.sb.s_inode_size
    held = fs.get("/etc/passwd").dataruns()[0][0]
    struct.pack_into("<I", data, slot + 0x28 + 8, held)                                         # its third block
    row = _by_cli(_with_block_and_inode_in_use(bytearray(data), first, 0), first, tmp_path, capsys)
    assert row["held_now_by"] is None and row["sha256"] is None
    struct.pack_into("<I", data, slot + 0x28, held)                                             # and its first
    row = _by_cli(_with_block_and_inode_in_use(data, first, 0), first, tmp_path, capsys)
    assert row["held_now_by"] == "/etc/passwd" and row["sha256"] is None


def test_a_file_deleted_while_open_has_no_hash_where_a_live_file_has_a_block_of_its_indirect_block(tmp_path, capsys):
    """The commit security review: only the blocks named in the inode itself were looked up."""
    for live in (False, True):
        data, first, _, free = _two_deleted_with_their_blocks(DTIME + 60, second_from=3)
        fs = _fs(data)
        bs = fs.block_size
        slot = fs._read_group_desc(0).bg_inode_table_lo * bs + (first - 1) * fs.sb.s_inode_size
        layout = extdeleted.Layout(fs)
        spare = [b for b in range(free + 8, layout.block_count) if layout.block_in_use(b) is False][:11]
        blocks = [*range(free, free + 3), *spare[:9]]
        last = fs.get("/etc/passwd").dataruns()[0][0] if live else spare[9]
        struct.pack_into("<15I", data, slot + 0x28, *blocks, spare[10], 0, 0)
        struct.pack_into("<I", data, slot + 0x04, 13 * bs)
        data[spare[10] * bs:(spare[10] + 1) * bs] = struct.pack("<I", last).ljust(bs, b"\0")
        row = _by_cli(_with_block_and_inode_in_use(data, first, 0, 12), first, tmp_path, capsys)
        assert row["held_now_by"] is None and row["data_runs"]
        assert bool(row["sha256"]) == (not live), row["recovery"]


def test_a_file_deleted_while_open_has_no_hash_where_a_live_file_has_its_indirect_block(tmp_path, capsys):
    data, first, _, free = _two_deleted_with_their_blocks(DTIME + 60, second_from=3)
    fs = _fs(data)
    bs, layout = fs.block_size, extdeleted.Layout(fs)
    slot = fs._read_group_desc(0).bg_inode_table_lo * bs + (first - 1) * fs.sb.s_inode_size
    spare = [b for b in range(free + 8, layout.block_count) if layout.block_in_use(b) is False][:10]
    live = fs.get("/etc/passwd").dataruns()[0][0]
    struct.pack_into("<15I", data, slot + 0x28, *range(free, free + 3), *spare[:9], live, 0, 0)
    struct.pack_into("<I", data, slot + 0x04, 13 * bs)
    data[live * bs:(live + 1) * bs] = struct.pack("<I", spare[9]).ljust(bs, b"\0")
    for blocks in (12, 0):          # and where none of the blocks that the list gives is in use
        row = _by_cli(_with_block_and_inode_in_use(bytearray(data), first, 0, blocks), first, tmp_path, capsys)
        assert row["data_runs"] and row["sha256"] is None
        assert "; not hashed: the file was deleted while open" in row["recovery"]


def test_a_file_deleted_while_open_has_no_hash_where_another_deleted_inode_names_its_indirect_block(tmp_path, capsys):
    """The commit security review: with all its blocks in use, what was said of the list did not count."""
    data, first, _, free = _two_deleted_with_their_blocks(DTIME + 60, second_from=3)
    fs = _fs(data)
    bs, layout = fs.block_size, extdeleted.Layout(fs)
    slot = fs._read_group_desc(0).bg_inode_table_lo * bs + (first - 1) * fs.sb.s_inode_size
    spare = [b for b in range(free + 8, layout.block_count) if layout.block_in_use(b) is False][:10]
    for where in (spare[9], free + 3):              # its own, and the second's first
        struct.pack_into("<15I", data, slot + 0x28, *range(free, free + 3), *spare[:9], where, 0, 0)
        struct.pack_into("<I", data, slot + 0x04, 13 * bs)
        data[where * bs:(where + 1) * bs] = struct.pack("<I", spare[0]).ljust(bs, b"\0")
        row = _by_cli(_with_block_and_inode_in_use(bytearray(data), first, 0, 13), first, tmp_path, capsys)
        assert row["data_runs"] and bool(row["sha256"]) is (where == spare[9]), row["recovery"]


def test_what_of_the_live_entries_the_owner_table_does_not_tell(tmp_path, monkeypatch):
    """A folder whose blocks cannot be read counts, and one the index could not list; a deleted file does not."""
    from cdexp import owner

    data, first, _, _ = _two_deleted_with_their_blocks(DTIME + 60, second_from=3)
    image = tmp_path / "ext.img"
    image.write_bytes(data)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    try:
        index, volume = session.index, session.volume
        assert owner.not_covered(index, owner.build(volume, index)) == 0
        real = volume.fs.get_inode

        def failing(inum, *args, **kwargs):
            if inum == etc:
                raise ValueError("damaged")
            return real(inum, *args, **kwargs)
        etc = index.db.execute("SELECT ref FROM entries WHERE path = '/etc'").fetchone()["ref"]
        monkeypatch.setattr(volume.fs, "get_inode", failing)
        owner.table_path(index).unlink()
        table = owner.build(volume, index)
        assert owner.not_covered(index, table) == 1
        index.db.execute("INSERT OR REPLACE INTO meta VALUES ('unreadable_dirs', '2')")
        assert owner.not_covered(index, table) == 3
        index.db.execute("INSERT OR REPLACE INTO meta VALUES ('unreadable_inodes', '1')")
        assert owner.not_covered(index, table) == 4
    finally:
        session.close()


def test_a_file_deleted_while_open_has_no_hash_where_another_deleted_inode_names_its_blocks(tmp_path, capsys):
    data, first, second, _ = _two_deleted_with_their_blocks(DTIME + 60, second_from=2)
    row = _by_cli(_with_block_and_inode_in_use(data, first, 0), first, tmp_path, capsys)
    assert f"; 1 of its blocks are named by another deleted inode too ({second})" in row["recovery"]
    assert row["sha256"] is None


def test_blocks_not_looked_at_give_no_hash(monkeypatch):
    from cdexp.analyses import linuxfs

    data, first, _, _ = _two_deleted_with_their_blocks(DTIME + 60, second_from=3)
    monkeypatch.setattr(linuxfs, "MAX_BITMAP_CHECKS", 2)
    row = next(r for r in _run(data, "ext-deleted")[0] if r["inode"] == first)
    assert row["recovery"].startswith("3 blocks: only the first 2 checked") and row["sha256"] is None


@pytest.mark.parametrize("gone, metadata", [(DTIME - 60, True), (DTIME + 60, False)])
def test_what_the_journal_shows_is_not_hidden_by_another_deleted_inode(gone, metadata):
    """The same review: an inode deleted earlier that names the file's block kept the journal's later use of it unsaid."""
    data, facts = _deleted_image()
    fs = _fs(data)
    size, bs, block = fs.sb.s_inode_size, facts["bs"], facts["runs"][0][0]
    table = fs._read_group_desc(0).bg_inode_table_lo * bs
    other = next(n for n in range(12, fs.sb.s_inodes_per_group) if not any(data[table + (n - 1) * size:table + n * size]))
    struct.pack_into("<H", data, (fs.sb.s_first_data_block + 1) * bs + 0x1C, 0)
    raw = bytearray(data[table + (facts["inode"] - 1) * size:table + facts["inode"] * size])
    flags, = struct.unpack_from("<I", raw, 0x20)
    struct.pack_into("<I", raw, 0x20, flags & ~(extdeleted.EXTENTS_FL | extdeleted.INLINE_DATA_FL))
    struct.pack_into("<II", raw, 0x04, bs, 0)
    struct.pack_into("<I", raw, 0x14, gone)
    struct.pack_into("<15I", raw, 0x28, block, *[0] * 14)
    data[table + (other - 1) * size:table + other * size] = raw
    where = _jmap(fs)
    old = [bytes(data[where[j] * bs:where[j] * bs + bs]) for j in range(2, 4)]
    folder = bytearray(old[1])                              # a later transaction logs the block as a folder's
    _put_journal(data, fs, {1: _descriptor(5, [facts["table_block"], facts["dir"]], bs, False), 2: old[0], 3: old[1],
                            4: _commit(5, bs), 5: _descriptor(6, [block], bs, False), 6: bytes(folder),
                            7: _commit(6, bs)}, sequence=8)
    said = next(r for r in _run(data, "ext-deleted")[0] if r["inode"] == facts["inode"])["recovery"]
    if metadata:
        assert said.startswith("free now, but used again later in the journal (as metadata: ")
    else:
        assert said.startswith("overwritten: 1 of 1 blocks") and f"inode {other}'s, which was deleted later" in said


def test_of_several_that_name_a_block_the_one_deleted_last_is_said():
    data, first, second, free = _two_deleted_with_their_blocks(DTIME + 60, second_from=1)
    fs = _fs(data)
    size = fs.sb.s_inode_size
    table = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size
    third = next(n for n in range(12, fs.sb.s_inodes_per_group) if not any(data[table + (n - 1) * size:table + n * size]))
    raw = bytearray(data[table + (second - 1) * size:table + second * size])
    struct.pack_into("<I", raw, 0x14, DTIME + 120)
    struct.pack_into("<15I", raw, 0x28, free + 1, *[0] * 14)
    data[table + (third - 1) * size:table + third * size] = raw
    rows = {r["inode"]: r["recovery"] for r in _run(data, "ext-deleted")[0]}
    assert "2 of 3 blocks" in rows[first] and f"inode {third}'s" in rows[first]
    assert "1 of 3 blocks" in rows[second] and f"inode {third}'s" in rows[second]
    assert rows[third].startswith("recoverable")


def test_too_many_ranges_to_compare_give_no_hash(monkeypatch):
    data, first, _, _ = _two_deleted_with_their_blocks(DTIME + 60, second_from=2)
    monkeypatch.setattr(ops, "MAX_TOTAL_BITMAP_CHECKS", 0)
    row = next(r for r in _run(data, "ext-deleted")[0] if r["inode"] == first)
    assert "; 3 of its blocks were not compared with those other deleted inodes name (too many)" in row["recovery"]
    assert row["sha256"] is None


def test_one_with_no_time_is_not_hidden_by_one_deleted_before():
    data, first, second, free = _two_deleted_with_their_blocks(DTIME - 60)
    fs = _fs(data)
    size = fs.sb.s_inode_size
    table = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size
    third = next(n for n in range(12, fs.sb.s_inodes_per_group) if not any(data[table + (n - 1) * size:table + n * size]))
    raw = bytearray(data[table + (second - 1) * size:table + second * size])
    struct.pack_into("<I", raw, 0x14, 0)                    # on no list, and with no time
    data[table + (third - 1) * size:table + third * size] = raw
    rows = {r["inode"]: r["recovery"] for r in _run(data, "ext-deleted")[0]}
    assert f"; 3 of its blocks are named by another deleted inode too ({third}), and nothing here tells" in rows[first]
    assert rows[first].startswith("not known to be the file's blocks: ")


def test_two_deleted_in_one_second_name_the_same_blocks():
    data, first, second, _ = _two_deleted_with_their_blocks(DTIME, second_from=1)
    found = {r["inode"]: r for r in _run(data, "ext-deleted")[0]}
    rows = {number: r["recovery"] for number, r in found.items()}
    for number, other in ((first, second), (second, first)):
        # neither is called recoverable, or gets a hash of what can be the other one's data (the MCP session's question, 2026-12-29)
        assert rows[number].startswith("not known to be the file's blocks: the journal gives them and none is in use now (")
        assert found[number]["sha256"] is None and found[number]["data_runs"]
        assert f"; 2 of its blocks are named by another deleted inode too ({other}), and nothing here tells which file " \
               "had them last" in rows[number]


def _second_with_a_list(second_deleted, list_at=None, last=None, write=False, change=None):
    """The first deleted file has 3 blocks. The second names 12 of its own, and one more, the first's third (or `last`),
    through a list of blocks at a free block (or `list_at`(layout, free))."""
    data, first, second, free = _two_deleted_with_their_blocks(second_deleted, second_from=3)
    fs = _fs(data)
    bs, layout = fs.block_size, extdeleted.Layout(fs)
    spare = [b for b in range(free + 8, layout.block_count) if layout.block_in_use(b) is False][:13]
    where = list_at(layout, free) if list_at else spare[12]
    slot = fs._read_group_desc(0).bg_inode_table_lo * bs + (second - 1) * fs.sb.s_inode_size
    struct.pack_into("<15I", data, slot + 0x28, *spare[:12], where, 0, 0)
    struct.pack_into("<I", data, slot + 0x04, 13 * bs)
    if write or not list_at:
        data[where * bs:(where + 1) * bs] = struct.pack("<I", last or free + 2).ljust(bs, b"\0")
    if change:
        change(data, fs, second, where)
    rows, result = _run(data, "ext-deleted")
    rows = {r["inode"]: r for r in rows}
    return rows[first], rows[second], result.notes, (first, second, where)


def test_a_block_that_another_deleted_file_names_through_a_list_of_blocks():
    """Only what an inode names itself was compared, so the first was called recoverable, with a hash of the second's."""
    one, two, notes, (_, second, _) = _second_with_a_list(DTIME + 60)
    assert one["recovery"].startswith("overwritten: 1 of 3 blocks held other data since, though none is in use now "
                                      f"(inode {second}'s, which was deleted later, ")
    assert "still names them through a list of blocks)" in one["recovery"] and one["sha256"] is None
    assert two["recovery"].startswith("recoverable: its inode still gives its blocks") and two["sha256"]
    assert not any("lists of blocks" in n for n in notes)
    # the second was deleted first: it had the block before
    one, two, *_ = _second_with_a_list(DTIME - 60)
    assert one["recovery"].startswith("recoverable") and one["sha256"]
    assert two["recovery"].startswith("overwritten: 1 of 13") and two["sha256"] is None


def test_a_list_of_blocks_of_a_deleted_file_with_no_size():
    """The commit security review: its size can have been cleared, and its list be there still."""
    def no_size(data, fs, second, _):
        struct.pack_into("<I", data, fs._read_group_desc(0).bg_inode_table_lo * fs.block_size
                         + (second - 1) * fs.sb.s_inode_size + 0x04, 0)
    one, *_ = _second_with_a_list(DTIME + 60, change=no_size)
    assert one["recovery"].startswith("overwritten: 1 of 3 blocks") and one["sha256"] is None


def test_a_list_of_blocks_that_is_another_files_by_now():
    """Its numbers can be anyone's: they are no word on the first file, and the second's own blocks are not known."""
    def in_use(layout, _):
        return next(b for b in range(1, layout.block_count) if layout.block_in_use(b))
    one, two, notes, (_, _, where) = _second_with_a_list(DTIME + 60, in_use)
    assert one["recovery"].startswith("recoverable") and one["sha256"]
    assert two["recovery"].startswith("not known to be the file's blocks: its list of blocks can be another file's by now "
                                      f"(block {where} of it is in use now); ") and two["sha256"] is None
    assert any(n.startswith("1 deleted inodes' lists of blocks were not followed to their end") for n in notes)
    # the same where what is there now would do for a list
    one, two, notes, _ = _second_with_a_list(
        DTIME + 60, lambda layout, _: layout.fs.get("/etc/passwd").dataruns()[0][0], write=True)
    assert one["sha256"] and two["sha256"] is None and any("lists of blocks were not followed" in n for n in notes)
    # free now, but a file deleted later had it for its data
    _, two, notes, (first, _, where) = _second_with_a_list(DTIME - 60, lambda _, free: free + 1, write=True)
    assert f"(block {where} of it is named by another deleted inode too ({first}))" in two["recovery"]
    assert two["sha256"] is None and any("lists of blocks were not followed" in n for n in notes)


@pytest.mark.parametrize("how", ["another file's data", "written again"])
def test_a_list_of_blocks_that_the_journal_shows_used_again(how):
    """The commit security review: only the bitmap and the deleted inodes were asked, and the file that had the block for
    its data has no list of its own any more."""
    def later(data, fs, second, where):
        bs, size = fs.block_size, fs.sb.s_inode_size
        table = fs._read_group_desc(0).bg_inode_table_lo * bs
        logged, copy = where, bytearray(b"dir!" * (bs // 4))
        if how != "written again":
            third = next(n for n in range(second + 1, fs.sb.s_inodes_per_group)
                         if not any(data[table + (n - 1) * size:table + n * size]))
            slot = table + (third - 1) * size
            logged = slot // bs
            copy = bytearray(data[logged * bs:(logged + 1) * bs])
            raw = bytearray(data[table + (second - 1) * size:table + second * size])
            struct.pack_into("<I", raw, 0x04, bs)
            struct.pack_into("<I", raw, 0x14, 0)
            struct.pack_into("<H", raw, 0x1A, 1)
            struct.pack_into("<15I", raw, 0x28, where, *[0] * 14)
            copy[slot % bs:slot % bs + size] = raw
        _put_journal(data, fs, {1: _descriptor(5, [logged], bs), 2: bytes(copy), 3: _commit(5, bs, DTIME + 3600)}, sequence=6)
    one, two, notes, (_, _, where) = _second_with_a_list(DTIME + 60, change=later)
    assert one["recovery"].startswith("recoverable") and one["sha256"]
    assert two["sha256"] is None and two["recovery"].startswith("not known to be the file's blocks: ")
    assert f"block {where} of it " + ("was written again" if how == "written again" else "held another file's data since") \
        in two["recovery"]
    assert any("lists of blocks were not followed" in n for n in notes)


@pytest.mark.parametrize("room", [None, 0])
def test_a_list_of_blocks_that_the_journals_bitmaps_show_given_again(room, monkeypatch):
    """Free in one copy of the block bitmap and in use in the next one. With no room for checks the bitmaps are not worked on (the
    commit security review: a crafted journal could have that done many times), and the row says that this was not compared."""
    def later(data, fs, second, where):
        bs = fs.block_size
        at = fs._read_group_desc(0).bg_block_bitmap_lo
        bit = where - fs.sb.s_first_data_block
        free = bytearray(data[at * bs:(at + 1) * bs])
        free[bit // 8] &= ~(1 << bit % 8)
        used = bytearray(free)
        used[bit // 8] |= 1 << bit % 8
        _put_journal(data, fs, {1: _descriptor(5, [at], bs), 2: bytes(free), 3: _commit(5, bs, DTIME + 3600),
                                4: _descriptor(6, [at], bs), 5: bytes(used), 6: _commit(6, bs, DTIME + 3601)}, sequence=7)
    made, whole = [], extdeleted.used_again
    monkeypatch.setattr(extdeleted, "used_again", lambda copies: made.append(1) or whole(copies))
    if room is not None:
        monkeypatch.setattr(ops, "MAX_TOTAL_BITMAP_CHECKS", room)
    _, two, _, (_, _, where) = _second_with_a_list(DTIME + 60, change=later)
    assert two["sha256"] is None and two["recovery"].startswith("not known to be the file's blocks: ")
    if room is None:
        assert f"block {where} of it was given to another file since, as the journal's block bitmaps show" in two["recovery"]
    else:
        assert f"block {where} of it was not compared with the journal (too many)" in two["recovery"] and not made


def test_a_block_that_was_another_deleted_files_list():
    one, two, *_ = _second_with_a_list(DTIME + 60, lambda _, free: free + 1)
    assert one["recovery"].startswith("overwritten: 1 of 3 blocks") and one["sha256"] is None


def test_a_list_with_a_number_outside_the_volume_is_no_list():
    one, _, notes, _ = _second_with_a_list(DTIME + 60, last=0xFFFFFFF0)
    assert one["sha256"] and any("lists of blocks were not followed" in n for n in notes)


@pytest.mark.parametrize("case", ["followed", "in use", "no header", "unread"])
def test_an_extent_trees_node_of_a_deleted_file(case, monkeypatch):
    """The commit security review: what was not followed was said of indirect blocks only."""
    data, first, second, free = _two_deleted_with_their_blocks(DTIME + 60, second_from=3)
    fs = _fs(data)
    bs, layout = fs.block_size, extdeleted.Layout(fs)
    node = fs.get("/etc/passwd").dataruns()[0][0] if case == "in use" else free + 6
    slot = fs._read_group_desc(0).bg_inode_table_lo * bs + (second - 1) * fs.sb.s_inode_size
    flags, = struct.unpack_from("<I", data, slot + 0x20)
    struct.pack_into("<I", data, slot + 0x20, flags | extdeleted.EXTENTS_FL)
    data[slot + 0x28:slot + 0x64] = (struct.pack("<HHHHI", 0xF30A, 1, 4, 1, 0) + struct.pack("<IIHH", 0, node, 0, 0)).ljust(60, b"\0")
    leaf = struct.pack("<HHHHI", 0xF30A, 1, 84, 0, 0) + struct.pack("<IHHI", 0, 3, 0, free)
    data[node * bs:(node + 1) * bs] = (b"" if case == "no header" else leaf).ljust(bs, b"\0")
    if case == "unread":
        monkeypatch.setattr(ops, "MAX_LIST_BYTES", 0)
    rows, result = _run(data, "ext-deleted")
    one = next(r for r in rows if r["inode"] == first)
    assert bool(one["sha256"]) is (case != "followed")
    assert any("lists of blocks were not followed" in n for n in result.notes) is (case != "followed")


@pytest.mark.parametrize("case", ["free", "first's data"])
def test_a_list_that_a_list_names(case):
    """The commit security review: only the lists that the inode names were looked up among other deleted files' blocks."""
    def nested(data, fs, second, where):
        bs = fs.block_size
        layout, slot = extdeleted.Layout(fs), fs._read_group_desc(0).bg_inode_table_lo * bs + (second - 1) * fs.sb.s_inode_size
        first_block = struct.unpack_from("<I", data, slot + 0x28 + 48)[0]
        free = next(b for b in range(1, layout.block_count) if all(layout.block_in_use(b + i) is False for i in range(8)))
        inner = free + 1 if case != "free" else next(
            b for b in range(first_block + 1, layout.block_count) if layout.block_in_use(b) is False)
        struct.pack_into("<III", data, slot + 0x28 + 48, 0, where, 0)
        struct.pack_into("<I", data, slot + 0x04, (12 + bs // 4 + 1) * bs)
        data[where * bs:(where + 1) * bs] = struct.pack("<I", inner).ljust(bs, b"\0")
        data[inner * bs:(inner + 1) * bs] = struct.pack("<I", free + 2).ljust(bs, b"\0")
    # the second was deleted first; where the first had the inner list's block after it, what is there is the first's data
    _, two, notes, _ = _second_with_a_list(DTIME - 60, change=nested)
    assert any("lists of blocks were not followed" in n for n in notes) is (case != "free")
    assert two["recovery"].startswith("not known to be") is (case != "free")


@pytest.mark.parametrize("first_number, size, listed", [(0x1F30A, 4, True), (0x1F30A, 84, False), (1 << 21, 0, False)])
def test_what_does_for_a_list_of_blocks(first_number, size, listed):
    """The commit security review: with an extent node's mark, the numbers were not looked at."""
    from types import SimpleNamespace

    from cdexp.analyses import linuxfs

    inode = {"kind": "file", "flags": 0, "size": 60000, "mode": 0o100644, "links": 0, "dtime": 5,
             "i_block": struct.pack("<15I", *[0] * 12, 77, 0, 0)}

    def places(data):
        layout = SimpleNamespace(block_count=1 << 20, block_size=1024, block_in_use=lambda b: False,
                                 inode_in_use=lambda n: False, read_block=lambda b: data.ljust(1024, b"\0"))
        return linuxfs._ext_listed_places(layout, {5: inode}, lambda i: 5, [], lambda *_: None)
    out, short = places(struct.pack("<II", first_number, size))
    assert ((first_number, first_number + 1, 5, 5, True) in out) is listed and short == (not listed)
    # a deleted file that names the list's block, at a time that is not known, may have had it last
    layout = SimpleNamespace(block_count=1 << 20, block_size=1024, block_in_use=lambda b: False, inode_in_use=lambda n: False,
                             read_block=lambda b: struct.pack("<I", 99).ljust(1024, b"\0"))
    for gone, followed in ((None, False), (6, False), (4, True)):
        out, _ = linuxfs._ext_listed_places(layout, {5: inode}, lambda i: 5, [(70, 80, 9, gone, False)], lambda *_: None)
        assert ((99, 100, 5, 5, True) in out) is followed
    out, short = places(struct.pack("<III", first_number, size, 0xFFFFFFF0))       # and a number outside the volume
    assert len(out) == 1 and short == 1


def test_lists_that_are_followed_in_part_are_said(monkeypatch):
    """The commit security review: past the most extents or blocks of one file, the rest was left out with nothing said."""
    from types import SimpleNamespace

    from cdexp.analyses import linuxfs

    apart = struct.pack("<256I", *range(100, 612, 2))
    layout = SimpleNamespace(block_count=1 << 20, block_size=1024, block_in_use=lambda b: False, inode_in_use=lambda n: False,
                             read_block=lambda b: apart)
    inode = {"kind": "file", "flags": 0, "size": 600000, "mode": 0o100644, "links": 0, "dtime": 5,
             "i_block": struct.pack("<15I", *[0] * 12, 77, 0, 0)}

    def short():
        return linuxfs._ext_listed_places(layout, {5: inode}, lambda i: 5, [], lambda *_: None)[1]
    assert short() == 0
    monkeypatch.setattr(extdeleted, "MAX_EXTENTS", 100)
    assert short() == 1
    monkeypatch.undo()
    monkeypatch.setattr(extdeleted, "MAX_MAPPED_BLOCKS", 100)
    assert short() == 1
    # used up at the very end of one list, with another to come
    monkeypatch.setattr(extdeleted, "MAX_MAPPED_BLOCKS", 256)
    assert short() == 0
    inode["i_block"] = struct.pack("<15I", *[0] * 12, 77, 78, 0)
    assert short() == 1
    monkeypatch.undo()
    # an extent of a tree's leaf that ends outside the volume
    tree = {**inode, "flags": extdeleted.EXTENTS_FL,
            "i_block": (struct.pack("<HHHHI", 0xF30A, 1, 4, 1, 0) + struct.pack("<IIHH", 0, 77, 0, 0)).ljust(60, b"\0")}
    apart = (struct.pack("<HHHHI", 0xF30A, 1, 84, 0, 0) + struct.pack("<IHHI", 0, 8, 0, (1 << 20) - 4)).ljust(1024, b"\0")
    assert linuxfs._ext_listed_places(layout, {5: tree}, lambda i: 5, [], lambda *_: None)[1] == 1


def test_lists_that_are_not_followed_are_bounded_too(monkeypatch):
    """The commit security review: only those that were read were counted, and their look-ups used up what the rows need."""
    from types import SimpleNamespace

    from cdexp.analyses import linuxfs

    inode = {"kind": "file", "flags": 0, "size": 60000, "mode": 0o100644, "links": 0, "dtime": 5}
    found = {n: {**inode, "i_block": struct.pack("<15I", *[0] * 12, 77, 0, 0)} for n in range(1, 500)}
    layout = SimpleNamespace(block_count=1 << 20, block_size=1024, block_in_use=lambda b: False, inode_in_use=lambda n: False)
    asked = []
    monkeypatch.setattr(ops, "MAX_LIST_BYTES", 6400)
    _, short = linuxfs._ext_listed_places(layout, found, lambda i: 5, [], lambda *a: asked.append(a) or "used again")
    assert len(asked) < 100 and short == len(found)
    monkeypatch.undo()
    seen = []
    real = linuxfs._ext_listed_places

    def spent(*args):           # a budget of its own: with it used up, the rows are looked at as before
        reused = args[-1]
        cells = {c: v.cell_contents for c, v in zip(reused.__code__.co_freevars, reused.__closure__)}
        budget = dict(zip(cells["list_reused"].__code__.co_freevars, cells["list_reused"].__closure__))["budget"].cell_contents
        budget["lists"] = 0
        seen.append(budget)
        return real(*args)
    monkeypatch.setattr(linuxfs, "_ext_listed_places", spent)
    one, *_ = _second_with_a_list(DTIME + 60)
    assert seen and one["sha256"] and one["recovery"].startswith("recoverable")


def test_the_last_file_to_name_a_lists_block_is_found_in_one_pass():
    """The commit security review: each inode's blocks were gone through anew, however many name the same."""
    from types import SimpleNamespace

    from cdexp.analyses import linuxfs

    count = 4000
    inode = {"kind": "file", "flags": 0, "size": 60000, "mode": 0o100644, "links": 0, "dtime": 5}
    found = {n: {**inode, "i_block": struct.pack("<15I", *[0] * 12, 10_000 + n, 0, 0)} for n in range(count)}
    layout = SimpleNamespace(block_count=1 << 20, block_size=1024, block_in_use=lambda b: True, inode_in_use=lambda n: False)
    comparisons = []

    class Block(int):
        def __le__(self, other):
            comparisons.append(1)
            return int(self) <= int(other)

        def __gt__(self, other):
            comparisons.append(1)
            assert len(comparisons) < 10 * count
            return int(self) > int(other)
    spans = [(Block(10_000), Block(10_000 + count), n, n + 1, False) for n in range(count)]
    out, short = linuxfs._ext_listed_places(layout, found, lambda i: 5, spans, lambda *_: None)
    assert len(out) == short == count and len(comparisons) < 10 * count


def test_the_lists_that_are_read_are_bounded(monkeypatch):
    monkeypatch.setattr(ops, "MAX_LIST_BYTES", 0)
    one, _, notes, _ = _second_with_a_list(DTIME + 60)
    assert one["sha256"] and any("lists of blocks were not followed" in n for n in notes)


def test_the_ranges_of_deleted_inodes_are_bounded(monkeypatch):
    data, *_ = _two_deleted_with_their_blocks(DTIME + 60)
    monkeypatch.setattr(ops, "MAX_BLOCK_CLAIMS", 1)
    rows, result = _run(data, "ext-deleted")
    assert any("more than 1 block ranges in deleted inodes" in n for n in result.notes)
    assert all(r["recovery"].startswith("recoverable") for r in rows)


def test_inline_data_continues_in_the_system_data_attribute():
    raw = bytearray(256)
    struct.pack_into("<HHI", raw, 0, 0o100644, 0, 70)
    struct.pack_into("<I", raw, 0x20, extdeleted.INLINE_DATA_FL)
    raw[0x28:0x64] = b"a" * 60
    struct.pack_into("<H", raw, 0x80, 32)
    xattr = 128 + 32
    struct.pack_into("<I", raw, xattr, extdeleted.XATTR_MAGIC)
    struct.pack_into("<BBHII", raw, xattr + 4, 4, 7, 40, 0, 10)
    raw[xattr + 20:xattr + 24] = b"data"
    raw[xattr + 4 + 40:xattr + 4 + 50] = b"b" * 10
    assert extdeleted.inline_data(extdeleted.decode_inode(bytes(raw), 256)) == b"a" * 60 + b"b" * 10


def test_times_use_the_extra_fields():
    raw = bytearray(256)
    struct.pack_into("<HHIiii", raw, 0, 0o100644, 0, 0, -1, 5, 6)
    struct.pack_into("<H", raw, 0x80, 32)
    struct.pack_into("<IIIII", raw, 0x84, 7 << 2, 1, (3 << 2) | 1, 9, 11 << 2)
    inode = extdeleted.decode_inode(bytes(raw), 256)
    assert inode["atime"] == (-1 + (1 << 32)) * 10**9 + 3
    assert inode["ctime"] == 5 * 10**9 + 7 and inode["mtime"] == (6 + (1 << 32)) * 10**9
    assert inode["crtime"] == 9 * 10**9 + 11
    small = extdeleted.decode_inode(bytes(raw[:128]), 128)
    assert small["crtime"] is None and small["ctime"] == 5 * 10**9


def test_an_extent_tree_with_an_index_level_is_followed():
    leaf = bytearray(1024)
    struct.pack_into("<HHHHI", leaf, 0, 0xF30A, 2, 84, 0, 0)
    struct.pack_into("<IHHI", leaf, 12, 0, 4, 0, 500)
    struct.pack_into("<IHHI", leaf, 24, 4, 32768 + 2, 0, 900)     # uninitialized
    i_block = bytearray(60)
    struct.pack_into("<HHHHI", i_block, 0, 0xF30A, 1, 4, 1, 0)
    struct.pack_into("<IIH", i_block, 12, 0, 77, 0)
    inode = {"mode": 0o100644, "size": 6144, "flags": extdeleted.EXTENTS_FL, "i_block": bytes(i_block), "extra": b""}
    assert extdeleted.extents(inode, lambda n: bytes(leaf) if n == 77 else b"") == [(0, 500, 4, False),
                                                                                     (4, 900, 2, True)]
    notes = []
    struct.pack_into("<IIH", i_block, 12, 0, 77, 0)
    loop = bytearray(i_block) + bytes(1024 - 60)                   # a node naming itself
    inode["i_block"] = bytes(i_block)
    assert extdeleted.extents(inode, lambda n: bytes(loop), notes) == []
    assert notes


def test_directory_slack_holds_the_deleted_name():
    data, facts = _deleted_image(journal=False)
    block = bytes(data[facts["dir"] * facts["bs"]:(facts["dir"] + 1) * facts["bs"]])
    entries = extdeleted.dir_entries(block, 1 << 20)
    assert [(e["name"], e["state"]) for e in entries][:2] == [(b".", "live"), (b"..", "live")]
    assert (b"notes.txt", "slack", facts["inode"]) in [(e["name"], e["state"], e["inode"]) for e in entries]
    assert extdeleted.dir_entries(bytes(1024), 100) is None
    assert extdeleted.dir_entries(b"\xff" * 1024, 100) is None


def test_other_file_systems_are_refused():
    with pytest.raises(SystemExit, match="ext2, ext3 and ext4"):
        ops.run_ext_deleted(types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs")), None, None)


# -- the journal ----------------------------------------------------------------------------------------------------

def test_journal_lists_the_transaction_and_its_blocks():
    data, facts = _deleted_image()
    rows, result = _run(data, "ext-journal")
    kinds = {r["block_type"]: r for r in rows}
    table = kinds["inode table"]
    assert table["sequence"] == 5 and table["state"] == "intact" and table["block"] == facts["table_block"]
    assert table["committed"].startswith("2019-10-16T14:02:47.250000000")
    change = next(c for c in table["changes"].split(" | ") if c.startswith(f"inode {facts['inode']}:"))
    assert "dtime - -> 2019-10-17T08:13:20" in change and "links 1 -> 0" in change
    assert f"size {len(facts['content'])} -> 0" in change and "-> none" in change
    folder = kinds["directory"]
    assert f"notes.txt -> {facts['inode']} (live then, gone now)" in folder["entries"]
    assert ". -> " in folder["entries"] and "(live, still)" in folder["entries"]
    # only the entries that differ from now, in a column of their own (the MCP server's round r1218: /etc's whole
    # block was one cell, and a search for "php" matched php5 in it)
    assert folder["entries_changed"] == f"notes.txt -> {facts['inode']} (live then, gone now)"
    assert result.summary["transactions"] == 1 and result.summary["intact"] == 1


def test_journal_csum_v3_tags_and_revoke_records():
    data, facts = _deleted_image(v3=True)
    fs = _fs(data)
    _put_journal(data, fs, {5: _revoke(6, [facts["dir"], 12345], facts["bs"]), 6: _commit(6, facts["bs"])})
    rows, result = _run(data, "ext-journal")
    assert {r["block_type"] for r in rows} >= {"inode table", "directory", "revoked"}
    assert sorted(r["block"] for r in rows if r["block_type"] == "revoked") == [facts["dir"], 12345]
    assert _run(data, "ext-deleted")[0][0]["recovery"].startswith("recoverable")


def test_a_transaction_without_commit_or_overwritten_is_not_intact():
    data, facts = _deleted_image()
    fs = _fs(data)
    _put_journal(data, fs, {3: _descriptor(9, [facts["dir"]], facts["bs"])})   # a later header over the data
    rows, _ = _run(data, "ext-journal")
    assert all(not r["state"].startswith("intact") for r in rows if r["sequence"] == 5)
    assert _run(data, "ext-deleted")[0][0]["recovery"].startswith("not recoverable from the journal")


def test_pending_transactions_and_sequence_wrap():
    data, facts = _deleted_image()
    fs = _fs(data)
    bs = facts["bs"]
    _put_journal(data, fs, {1: _descriptor(0xFFFFFFFF, [facts["dir"]], bs), 4: _commit(0xFFFFFFFF, bs),
                            10: _descriptor(0, [facts["table_block"]], bs), 12: _commit(0, bs)},
                 sequence=0xFFFFFFFE, start=1)
    rows, _ = _run(data, "ext-journal")
    order = [r["sequence"] for r in rows]
    assert order.index(0xFFFFFFFF) < order.index(0)
    assert all("replayed on the next mount" in r["state"] for r in rows)


def test_escaped_blocks_get_their_magic_back():
    data, facts = _deleted_image()
    fs = _fs(data)
    bs = facts["bs"]
    _put_journal(data, fs, {1: _descriptor(5, [facts["table_block"], facts["dir"]], bs, escape=(1,))})
    journal = jbd2.Journal(_fs(data).journal.fh)
    tx = journal.transactions()[0]
    assert tx.tags[1].flags & jbd2.FLAG_ESCAPE and journal.logged(tx.tags[1])[:4] == struct.pack(">I", MAGIC)


@pytest.mark.parametrize("damage", ["no-last-tag", "huge-block", "bad-revoke", "bad-superblock", "truncated",
                                    "commit-before", "wrapped-data", "all-headers", "huge-maxlen"])
def test_hostile_journals_do_not_raise(damage):
    data, facts = _deleted_image()
    fs = _fs(data)
    bs = facts["bs"]
    where = _jmap(fs)
    if damage == "no-last-tag":
        block = bytearray(struct.pack(">III", MAGIC, 1, 5) + b"\x00\x00\x00\x2a\x00\x00\x00\x02" * 200)
        _put_journal(data, fs, {1: bytes(block[:bs]).ljust(bs, b"\0")})
    elif damage == "huge-block":
        _put_journal(data, fs, {1: _descriptor(5, [0xFFFFFFFF, 1 << 40], bs, v3=True)}, incompat=0x12)
    elif damage == "bad-revoke":
        _put_journal(data, fs, {5: struct.pack(">IIII", MAGIC, 5, 5, 0xFFFFFFFF).ljust(bs, b"\xff")})
    elif damage == "bad-superblock":
        struct.pack_into(">I", data, where[0] * bs + 0xC, 3)
    elif damage == "truncated":     # the journal inode's size cut to three and a bit blocks
        slot = fs._read_group_desc(0).bg_inode_table_lo * bs + 7 * fs.sb.s_inode_size
        struct.pack_into("<I", data, slot + 0x04, 3 * bs + 100)
    elif damage == "commit-before":
        _put_journal(data, fs, {1: _commit(5, bs), 4: _descriptor(5, [facts["dir"]], bs)})
    elif damage == "wrapped-data":
        _put_journal(data, fs, {1023: _descriptor(5, [facts["dir"], facts["table_block"]], bs)})
    elif damage == "huge-maxlen":
        struct.pack_into(">I", data, where[0] * bs + 0x10, 0xFFFFFFFF)
    elif damage == "all-headers":
        _put_journal(data, fs, {j: _descriptor(5, [facts["dir"]] * 8, bs) for j in range(1, 1024)})
    for kind in ("ext-journal", "ext-deleted"):
        rows, result = _run(data, kind)
        assert result.notes


def test_orphan_list_link_is_not_a_time_and_names_are_merged_over_copies():
    data, facts = _deleted_image()
    fs = _fs(data)
    bs = facts["bs"]
    old_dir = bytes(data[_jmap(fs)[3] * bs:_jmap(fs)[3] * bs + bs])
    _put_journal(data, fs, {5: _descriptor(6, [facts["dir"]], bs), 6: old_dir, 7: _commit(6, bs, COMMIT_SEC + 60)})
    slot = fs._read_group_desc(0).bg_inode_table_lo * bs + (facts["inode"] - 1) * fs.sb.s_inode_size
    struct.pack_into("<I", data, slot + 0x14, 13)
    row = _run(data, "ext-deleted")[0][0]
    # on the orphan list: no deletion time, and the next orphan's inode in its own column, never text among times
    # (the MCP server's round r1217)
    assert row["deleted"] is None and row["orphan_next_inode"] == 13
    # its only name, first seen after the inode's file was made: its own (no deletion time to place a copy before)
    assert "notes.txt [likely its name when deleted] (dir block" in row["names"] and \
        "sequence 5 to 6 in 2 copies" in row["names"]
    # The cdexp MCP server's round 20: each name's times, the copies' first and last commits
    first, last = (ops._ext_time((COMMIT_SEC + d) * 10**9 + 250_000_000) for d in (0, 60))
    assert f"in 2 copies, committed {first} to {last})" in row["names"]


def test_cli_and_gui_kinds(env, tmp_path, capsys):
    data, facts = _deleted_image()
    image = tmp_path / "deleted.img"
    image.write_bytes(bytes(data))
    cli.main(["ext-deleted", "--format", "json", str(image)])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert rows[0]["inode"] == facts["inode"] and rows[0]["sha256"]
    cli.main(["ext-journal", str(image)])
    out = capsys.readouterr().out
    assert out.startswith("sequence,committed,state") and "inode table" in out
    from cdexp.gui import analysis, server

    assert analysis.KINDS["ext-deleted"][0] == ("ext",) and "ext-journal" in analysis.KINDS
    assert {"ext-deleted", "ext-journal"} <= set(server.FEATURES)



# -- bounds over the whole scan (security review) ------------------------------------------------------------------

def test_header_blocks_are_not_held_in_memory():
    data, _ = _deleted_image()
    journal = jbd2.Journal(_fs(data).journal.fh)
    headers = journal._headers()
    assert headers and all(not isinstance(v, (bytes, bytearray)) for h in headers.values() for v in h)
    assert [len(t.tags) for t in journal.transactions()] == [2]      # descriptors are read again when parsed


def test_hashing_and_bitmap_checks_have_a_budget_for_the_whole_scan(monkeypatch):
    data, facts = _deleted_image()
    monkeypatch.setattr(ops, "MAX_TOTAL_HASHED", 1)
    row = _run(data, "ext-deleted")[0][0]
    assert "not hashed or typed" in row["recovery"] and row["sha256"] is None
    monkeypatch.setattr(ops, "MAX_TOTAL_BITMAP_CHECKS", 0)
    row = _run(data, "ext-deleted")[0][0]
    assert "only the first 0 checked against the block bitmap" in row["recovery"]


def test_an_extent_tree_of_distinct_index_nodes_is_bounded():
    reads = []

    def read_block(number):                     # every index node points at 340 new ones, 5 levels deep
        reads.append(number)
        if len(reads) > 5000:
            raise AssertionError("the walk is not bounded")
        children = b"".join(struct.pack("<IIHH", i, len(reads) * 1000 + i + 1, 0, 0) for i in range(340))
        return struct.pack("<HHHHI", 0xF30A, 340, 340, 1, 0) + children
    notes = []
    extdeleted._extent_node(read_block(0), read_block, 0, [], notes, set())
    assert len(reads) <= extdeleted.MAX_EXTENT_NODES + 1 and len(notes) == 1


def test_names_are_in_journal_order_with_the_likely_one_marked():
    """The MCP server's round 15: an inode's names (several files can use one inode number over time) read as the
    file's own; the name live in the last copy committed before the deletion is marked, and given as likely_name."""
    data, facts = _deleted_image()
    row = _run(data, "ext-deleted")[0][0]
    assert row["likely_name"] == "notes.txt"
    assert "notes.txt [likely its name when deleted] (dir block" in row["names"]
    row = _run(_deleted_image(journal=False)[0], "ext-deleted")[0][0]
    assert row["likely_name"] is None


def test_parent_dir_names_the_folder_the_name_was_in(tmp_path):
    """The cdexp MCP server's round 17: a deleted file's folder. The journal's copy of the directory block names
    its directory (its "." entry); the live index gives that directory's path."""
    from cdexp.index import Index

    data, facts = _deleted_image()
    fs = _fs(data)
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 2, 0), ("/home", "/", "home", "dir", 0, fs.get("/home").inum, 0),
                ("/home/alice", "/home", "alice", "dir", 0, fs.get("/home/alice").inum, 0)])
    ix._finish({})
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ext", fs=fs), index=ix)
    row = list(ops.run_ext_deleted(session, types.SimpleNamespace(no_hash=True), lambda *_: None).rows)[0]
    assert (row["likely_name"], row["parent_dir"]) == ("notes.txt", "/home/alice")
    assert _run(_deleted_image(journal=False)[0], "ext-deleted")[0][0]["parent_dir"] is None


def test_directory_extents_are_kept_as_ranges_with_one_cap(tmp_path, monkeypatch):
    """The commit security review of f0b1ecb: every block of every live directory's runs went into a dict (200,000
    directories, 4,096 runs of 4,096 blocks each). Runs are kept as ranges, MAX_PARENT_RANGES in all."""
    from cdexp.index import Index

    data, facts = _deleted_image()
    fs = _fs(data)
    real = fs.get_inode
    monkeypatch.setattr(fs, "get_inode", lambda n, *a, **k: types.SimpleNamespace(
        dataruns=lambda: [(1, 10 ** 15), (None, 5)]) if 1000 <= n < 1005 else real(n, *a, **k))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 2, 0), ("/home", "/", "home", "dir", 0, fs.get("/home").inum, 0),
                ("/home/alice", "/home", "alice", "dir", 0, fs.get("/home/alice").inum, 0)]
               + [(f"/d{i}", "/", f"d{i}", "dir", 0, 1000 + i, 0) for i in range(5)])
    ix._finish({})
    monkeypatch.setattr(ops, "MAX_PARENT_RANGES", 3)
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ext", fs=fs), index=ix)
    result = ops.run_ext_deleted(session, types.SimpleNamespace(no_hash=True), lambda *_: None)
    row = list(result.rows)[0]
    assert row["parent_dir"] == "/home/alice"                  # the journal's "." names it
    assert any("more than 3 directory extents" in n for n in result.notes)


def _slack_only(commit_sec, second_name=None):
    """The deleted fixture whose journal holds only the directory block as it was after the deletion: the name is in
    its slack, never live in a copy (a file made and removed between two commits). With second_name, a later copy
    whose slack names the inode otherwise (the inode reused by another file)."""
    data, facts = _deleted_image(journal=False)
    fs, bs, folder = _fs(data), facts["bs"], facts["dir"]
    after = bytes(data[folder * bs:(folder + 1) * bs])
    blocks = {1: _descriptor(5, [folder], bs), 2: after, 3: _commit(5, bs, sec=commit_sec)}
    if second_name:
        renamed = after.replace(b"notes.txt", second_name, 1)
        blocks.update({4: _descriptor(6, [folder], bs), 5: renamed, 6: _commit(6, bs, sec=commit_sec + 1)})
    _put_journal(data, fs, blocks, sequence=7)
    return data


def test_the_only_name_heard_after_the_deletion_is_likely_its_name():
    """The cdexp MCP server's round 25: likely_name was empty for dpkg's .dpkg-tmp files and PHP's session files,
    made and removed between two commits, whose one name is only ever in a directory's slack (90 such rows on the
    OSDFCon webserver)."""
    row = _run(_slack_only(DTIME + 60), "ext-deleted")[0][0]
    assert row["likely_name"] == "notes.txt" and row["likely_from"].startswith("the only name heard")
    earlier = bytearray(_slack_only(DTIME - 60))                           # already deleted: an earlier file's,
    number = _deleted_image()[1]["inode"]                                  # this file made after that copy
    fs = _fs(earlier)
    struct.pack_into("<II", earlier, fs._read_group_desc(0).bg_inode_table_lo * fs.block_size
                     + (number - 1) * fs.sb.s_inode_size + 0x90, DTIME - 30, 0)
    before = _run(earlier, "ext-deleted")[0][0]
    assert before["likely_name"] is None and before["likely_from"].startswith("none: every name heard")  # older
    two = _run(_slack_only(DTIME + 60, second_name=b"notes.bak"), "ext-deleted")[0][0]     # names disagree: none
    assert two["likely_name"] is None and "notes.bak" in two["names"]
    # and says why, rather than leaving an empty likely_name beside two names (the MCP server's runs of 2026-11-04)
    assert two["likely_from"].startswith("none: no name was live") and "the 2 names heard differ" in \
        two["likely_from"] and two["likely_basis"] is None
    assert row["likely_basis"] == "only-name-after-deletion"
    live = _run(_deleted_image()[0], "ext-deleted")[0][0]
    assert live["likely_from"] == "live in the last directory copy before its deletion"
    assert live["likely_basis"] == "live-before-deletion"


def test_deleted_time_filters():
    """The cdexp MCP server's round 25: no time filters on ext-deleted."""
    data, _ = _deleted_image()
    rows, result = _run(data, "ext-deleted", after=datetime.datetime.fromtimestamp(DTIME, datetime.timezone.utc)
                        .isoformat())
    assert len(rows) == 1 and result.summary["outside_times"] == 0
    # why deleted has no fraction where the other times do (the MCP server's round r1221)
    assert any(n.startswith("times are UTC") and "deleted in whole seconds, as ext keeps a deletion time (i_dtime) to "
               "the second" in n for n in result.notes)
    rows, result = _run(data, "ext-deleted", after=datetime.datetime.fromtimestamp(DTIME + 1, datetime.timezone.utc)
                        .isoformat())
    assert rows == [] and result.summary["outside_times"] == 1
    assert any("left out" in n for n in result.notes)
    rows, _ = _run(data, "ext-deleted", before=datetime.datetime.fromtimestamp(DTIME, datetime.timezone.utc).isoformat())
    assert rows == []                                                       # --before is exclusive


def test_a_name_first_seen_after_the_file_was_made_is_its_own():
    """The cdexp MCP server's rounds 23 and 26: the webserver's ofs-lib.c and ofs-lib.so had no likely_name. Their
    inodes were reused by gcc's temporaries a minute later, so the inodes' times are those files', and every name
    heard is older than them: none is given, and likely_from says why. Where one name is first seen after the
    inode's file was made and the others before, that one is its own (9 more named on the webserver)."""
    number = _deleted_image()[1]["inode"]

    def with_crtime(seconds, nanoseconds=0):
        data = bytearray(_slack_only(DTIME + 60, second_name=b"notes.bak"))   # notes.txt at +60, notes.bak at +61
        fs = _fs(data)
        slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (number - 1) * fs.sb.s_inode_size
        struct.pack_into("<II", data, slot + 0x90, seconds, nanoseconds << 2)
        return _run(data, "ext-deleted")[0][0]

    own = with_crtime(DTIME + 60, 500_000_000)                     # made between the two copies
    assert own["likely_name"] == "notes.bak" and own["likely_from"].startswith("the only name first seen after")
    none = with_crtime(DTIME + 65)                                  # made after both: neither name is its own
    assert none["likely_name"] is None and none["likely_from"].startswith("none: every name heard")
    assert own["likely_basis"] == "only-name-after-creation" and none["likely_basis"] is None
    # no creation time (ext3, 128-byte inodes): nothing gave a reason before, and likely_name was empty beside two
    # names with likely_from null too (the cdexp MCP server's eval runs of 2026-11-04)
    unknown = with_crtime(0)
    assert unknown["likely_name"] is None and unknown["likely_from"].startswith("none: no name was live")
    assert "the 2 names heard differ" in unknown["likely_from"] and "no creation time" in unknown["likely_from"]


def test_journal_copies_and_names_past_their_cap_are_said(monkeypatch):
    """A deleted inode with more journal copies, or more logged names, than are kept is named in a note (limit
    cap-ext-copies-names); with the caps not reached there is no such note."""
    data, facts = _deleted_image()
    rows, result = _run(data, "ext-deleted")
    assert rows[0]["journal_copies"] == 1 and result.summary["inodes_cut_short"] == 0
    assert not [n for n in result.notes if "cut short" in n]
    monkeypatch.setattr(ops, "MAX_COPIES_PER_INODE", 0)
    rows, result = _run(data, "ext-deleted")
    assert rows[0]["journal_copies"] == 0
    assert f"1 inode(s) cut short ({facts['inode']}): more than 0 journal copies of the inode: the first 0 in the " \
        "journal's order were read" in result.notes and result.summary["inodes_cut_short"] == 1


def test_the_likely_name_is_always_among_the_names(monkeypatch):
    """names keeps the first MAX_NAMES_PER_INODE names heard; the likely one was left out when it came later, so
    likely_name disagreed with names (the cdexp MCP server's eval runs of 2026-11-04). Its file type is judged
    against the likely name, not the first heard."""
    number = _deleted_image()[1]["inode"]
    data = bytearray(_slack_only(DTIME + 60, second_name=b"notes.bak"))      # notes.txt heard first, then notes.bak
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (number - 1) * fs.sb.s_inode_size
    struct.pack_into("<II", data, slot + 0x90, DTIME + 60, 500_000_000 << 2)  # made between: notes.bak is its own
    monkeypatch.setattr(ops, "MAX_NAMES_PER_INODE", 1)
    rows, result = _run(data, "ext-deleted")
    row = rows[0]
    assert row["likely_name"] == "notes.bak" and "notes.bak [likely its name when deleted]" in row["names"]
    assert "notes.txt" in row["names"]                                         # the first, within the cap
    assert f"1 inode(s) cut short ({number}): more than 1 names heard: names lists 1 of them, and always the " \
        "likely one" in result.notes and result.summary["inodes_cut_short"] == 1  # limit cap-ext-copies-names
    assert [n["name"] for n in json.loads(row["names_json"]) if n["likely"]] == ["notes.bak"]


def test_names_with_separators_are_one_entry_in_the_json_lists():
    """The cdexp MCP server's review (2026-10-24): names, entries and changes are joined with " | ", and a name can hold
    " | " and parentheses, so it can pass for another entry. notes.txt renamed n | (x).t throughout the image (the same
    nine bytes): the joined text splits in two, the JSON lists hold one name."""
    data, facts = _deleted_image()
    data = bytes(data).replace(b"notes.txt", b"n | (x).t")
    rows, _ = _run(data, "ext-deleted")
    (row,) = [r for r in rows if r["inode"] == facts["inode"]]
    assert len(row["names"].split(" | ")) == 2                          # the ambiguity the joined text has
    (name,) = json.loads(row["names_json"])
    assert name["name"] == "n | (x).t" and name["likely"] is True and name["state"] == "live"
    assert name["sequences"] == [5] and isinstance(name["dir_block"], int)
    rows, _ = _run(data, "ext-journal")
    kinds = {r["block_type"]: r for r in rows}
    entries = json.loads(kinds["directory"]["entries_json"])
    assert {"name": "n | (x).t", "inode": facts["inode"], "state": "live then, gone now"} in entries
    assert [e["name"] for e in entries].count("n | (x).t") == 1
    assert len(kinds["directory"]["entries"].split(" | ")) == len(entries) + 1     # the joined text: one piece too many
    changes = json.loads(kinds["inode table"]["changes_json"])
    (mine,) = [c for c in changes if c["inode"] == facts["inode"]]
    assert any("links 1 -> 0" in c for c in mine["changes"])


def test_a_name_live_before_the_file_was_made_is_an_earlier_files():
    """The cdexp MCP server's eval round r1104, checked on the OSDFCon webserver (read from archive.org, 2026-11-04):
    inode 1177364's likely_name was 37292.c, live in copies until 11:23:45, though the inode's file was made at
    11:24:03 (sh-thd-2797907191's). A live name counts only from the file's making on; likely_seen gives when the
    winning name was seen."""
    live = _run(_deleted_image()[0], "ext-deleted")[0][0]
    assert live["likely_name"] == "notes.txt" and live["likely_seen"].startswith("2019-10-16T")
    data, facts = _deleted_image()
    data = bytearray(data)
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (facts["inode"] - 1) * fs.sb.s_inode_size
    struct.pack_into("<II", data, slot + 0x90, COMMIT_SEC + 10, 0)          # made after the copy naming it
    later = _run(data, "ext-deleted")[0][0]
    assert later["likely_name"] is None and later["likely_seen"] is None
    assert later["likely_from"].startswith("none: every name heard was in a copy committed before this inode's file")
    # the earlier file's name, by the same rule, its end being this file's making (the MCP server's round r1204: the
    # webserver's 1177372 and 1177379, gcc's temporaries over the exploit's ofs-lib.so)
    assert later["earlier_name"] == "notes.txt" and later["earlier_name_seen"].startswith("2019-10-16T")
    assert live["earlier_name"] is None and live["earlier_name_seen"] is None      # its own name: none earlier


def test_an_earlier_file_of_the_inode_number_is_a_row_of_its_own():
    """The cdexp MCP server's round 14: the journal's copies of other files that held a deleted inode's number were
    left out. Here the inode now holds a newer file (another generation, made after the copy), and the journal's copy
    is the earlier one: its own row, after the inode's, with its times, data and the name it had."""
    data, facts = _deleted_image()
    data = bytearray(data)
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (facts["inode"] - 1) * fs.sb.s_inode_size
    generation = struct.unpack_from("<I", data, slot + 0x64)[0]
    struct.pack_into("<I", data, slot + 0x64, generation + 1)
    struct.pack_into("<II", data, slot + 0x90, COMMIT_SEC + 10, 0)          # the newer file, made after the copy
    rows, result = _run(data, "ext-deleted")
    assert [r["earlier_file"] is None for r in rows] == [True, False]
    newer, earlier = rows
    assert newer["likely_name"] is None and newer["earlier_from"] is None    # the copy is not its data
    assert earlier["earlier_file"].startswith(f"an earlier file of inode {facts['inode']} (generation {generation})")
    # a field of its own on both rows, which tells the inode number's files apart (round r1225)
    assert (newer["generation"], earlier["generation"]) == (generation + 1, generation)
    assert earlier["likely_name"] == "notes.txt" and earlier["likely_basis"] == "live-while-held"
    assert earlier["created"].startswith("2019-10-16T") and earlier["size"] == len(facts["content"])
    assert earlier["recovery"].startswith("recoverable") and earlier["data_runs"]
    assert result.summary["earlier_files"] == 1 and any("1 earlier file(s)" in n for n in result.notes)


def test_names_left_in_the_live_directories_slack(tmp_path):
    """The cdexp MCP server's round 14: deleted names left in the slack of the directories on the volume now were not
    read, only the journal's copies. names_now lists them (paths). Such an entry keeps no time, so it may be an earlier
    file's of the same inode number: it gives likely_name only where the journal heard none and the slack holds one,
    with a basis of its own (the MCP server's round r1203: likely_name null where ls showed the name)."""
    from cdexp.index import Index

    data, facts = _deleted_image(journal=False)
    fs = _fs(data)
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 2, 0), ("/home", "/", "home", "dir", 0, fs.get("/home").inum, 0),
                ("/home/alice", "/home", "alice", "dir", 0, fs.get("/home/alice").inum, 0)])
    ix._finish({})
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ext", fs=fs), index=ix)
    result = ops.run_ext_deleted(session, types.SimpleNamespace(no_hash=True), lambda *_: None)
    row = next(r for r in list(result.rows) if r["inode"] == facts["inode"])
    assert json.loads(row["names_now"]) == ["/home/alice/notes.txt"]
    assert row["names_now_basis"] == "by the inode number only: a name can be an earlier file's with this number"
    assert (row["likely_name"], row["likely_basis"], row["parent_dir"]) == (
        "notes.txt", "only-name-in-slack-now", "/home/alice")
    assert "keeps no time" in row["likely_from"]
    assert result.summary["named_now"] == 1 and any("names_now" in n for n in result.notes)
    # --name: names searchable, any case; the scan's other rows left out and counted
    found = ops.run_ext_deleted(session, types.SimpleNamespace(no_hash=True, names=["NOTES.*"]), lambda *_: None)
    rows = list(found.rows)
    assert [r["inode"] for r in rows] == [facts["inode"]] and "skipped_by_name" in found.summary
    none = ops.run_ext_deleted(session, types.SimpleNamespace(no_hash=True, names=["other*"]), lambda *_: None)
    assert list(none.rows) == [] and any(n.startswith("--name: ") for n in none.notes)
    from cdexp.gui import analysis

    assert analysis.Analyses._options("ext-deleted", {"name": "notes*"}).names == ["notes*"]


def test_earlier_files_past_the_cap_are_counted(monkeypatch):
    """The commit security review of 8aeb570: the cap on earlier files per inode dropped them silently, and by crtime."""
    data, facts = _deleted_image()
    data = bytearray(data)
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (facts["inode"] - 1) * fs.sb.s_inode_size
    struct.pack_into("<I", data, slot + 0x64, struct.unpack_from("<I", data, slot + 0x64)[0] + 1)
    struct.pack_into("<II", data, slot + 0x90, COMMIT_SEC + 10, 0)
    monkeypatch.setattr(ops, "MAX_EARLIER_FILES", 0)
    rows, result = _run(data, "ext-deleted")
    assert len(rows) == 1 and result.summary["earlier_files_omitted"] == 1
    assert any(n.startswith("1 earlier file(s) not listed: more than 0") for n in result.notes)


def test_a_deleted_inode_by_its_number_and_a_folders_deleted_names(tmp_path):
    """The MCP server's round r1110, carried over: @1177370 (a deleted symlink) was a bare not_found, and ls /tmp
    listed none of the deleted names ext-deleted found there. @N now reads a deleted inode where it is, and a folder's
    listing adds the deleted names its own directory blocks still hold, each with its inode's fields while that inode
    is a deleted one; a free inode is refused with why."""
    from cdexp import cli
    from cdexp.gui.state import entry_json

    data, facts = _deleted_image(journal=False)
    fs = _fs(data)
    volume = types.SimpleNamespace(fs_type="ext", fs=fs)
    row = cli.carved_ext_entry(volume, facts["inode"])
    assert row["path"] == f"/(inode {facts['inode']})" and row["deleted"] == 1 and row["kind"] == "file"
    extra = json.loads(row["ntfs"])
    assert extra["uid"] == 501 and extra["dtime"] == DTIME and "deleted. A deleted inode keeps no name" in extra["carved"]
    assert cli.carved_ext_entry(types.SimpleNamespace(fs_type="ntfs"), 5) is None
    free = next(n for n in range(fs.sb.s_inodes_count, 11, -1) if extdeleted.Layout(fs).read_inode(n)["mode"] == 0)
    try:
        cli.carved_ext_entry(volume, free)
        raise AssertionError("a free inode was given")
    except ValueError as exc:
        assert "is free" in str(exc)
    folder = {"kind": "dir", "ref": fs.get("/home/alice").inum, "deleted": 0, "path": "/home/alice"}
    slack, note = cli.ext_slack_entries(volume, folder)
    assert [(r["path"], r["ref"], r["deleted"]) for r in slack] == [("/home/alice/notes.txt", facts["inode"], 1)]
    assert note is None and ("inode %d is deleted too: its fields are given as inode_fields, as the last file to "
                             "hold that number left them" % facts["inode"]) in json.loads(slack[0]["ntfs"])["carved"]
    # the inode's times and owner only as inode_fields, never as the name's own: they are the last holder's,
    # which may be a later file (the MCP server's round r1218: apparmor.config.NRku6G with ofs-lib.c's times);
    # its size too, on a volume whose deletion left it (10 of 100 such names were not the last holder's: tests/linuxvm)
    held = json.loads(slack[0]["ntfs"])["inode_fields"]
    assert slack[0]["mtime"] is None and held["modified"] is not None and held["uid"] == 501
    assert slack[0]["ref"] == facts["inode"] and slack[0]["size"] is None and "size" in held
    shown = entry_json(slack[0], "ext")
    assert shown["carved"].startswith("a deleted name left in this folder's own directory blocks")
    assert shown["ext_recovery"]["inode"] == facts["inode"] and shown["ext_recovery"]["uid"] is None
    # where its inode's earlier files are named (the MCP server's round r1220: an earlier file of a slack name's inode
    # surfaced only in ext-deleted, and ls did not point there)
    assert shown["ext_recovery"]["earlier_files"].startswith(f"ext-deleted lists inode {facts['inode']}: its last "
                                                              f"file's row, and a row for each earlier file")
    # its path's "not found" says what it is, with the inode to open it by (2026-11-19: the CLI's and the API's)
    said, inode = cli.slack_name(volume, folder, "notes.txt")
    assert inode == facts["inode"] and f"open it by its inode as @{facts['inode']}" in said
    assert cli.slack_name(volume, folder, "never-there.txt") is None
    # an index that has no entry for the inode: ref_entry reads it where it is
    from cdexp.index import Index

    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 2, 0)])
    ix._finish({})
    assert cli.ref_entry(volume, ix, facts["inode"])["path"] == f"/(inode {facts['inode']})"


def test_the_routes_give_deleted_names_deleted_inodes_and_owners(tmp_path, server):
    """The same over the API: the listing's last page adds the folder's deleted names (with ext_recovery), entry
    takes @N for a deleted inode, and owner=1 gives find's and the listing's rows their owner."""
    from test_gui import vol_url

    data, facts = _deleted_image(journal=False)
    image = tmp_path / "deleted.img"
    image.write_bytes(bytes(data))
    server.json("POST", "/api/disks", {"name": "x", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    job = server.json("POST", vol_url("x", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    listed = server.json("GET", vol_url("x", label, "ls", path="/home/alice", owner=1))
    gone = [e for e in listed if e["name"] == "notes.txt"]
    assert gone and gone[0]["deleted"] and gone[0]["ext_recovery"]["inode"] == facts["inode"]
    # its path is in no index: a 404 for it says so, and names the inode to open it by (the MCP server, 2026-11-19)
    refused = server.json("GET", vol_url("x", label, "entry", path="/home/alice/notes.txt"), expect=404)
    assert refused["slack_name"] is True and refused["inode"] == facts["inode"]
    assert f"open it by its inode as @{facts['inode']}" in refused["error"]
    assert gone[0]["owner"] is None or gone[0]["owner"].get("uid") is None      # the inode's, not the name's
    assert all(e.get("owner") for e in listed if not e["deleted"])
    assert all("owner" not in e for e in server.json("GET", vol_url("x", label, "ls", path="/home/alice")))
    entry = server.json("GET", vol_url("x", label, "entry", path=f"@{facts['inode']}"))
    assert entry["path"] == f"/(inode {facts['inode']})" and entry["carved"].startswith("not in the index: the inode")
    # a download of it, by a ticket: the ticket keeps the entry's path and ref, and redeeming them found nothing (the
    # MCP server's round r1204: reading @1177370 on the OSDFCon webserver gave not_found)
    ticket = server.json("POST", vol_url("x", label, "download-ticket"), {"path": f"@{facts['inode']}"},
                         expect=201)["ticket"]
    response, _ = server.request("GET", vol_url("x", label, "download", ticket=ticket), token=False)
    assert response.status == 200
    found = server.json("GET", vol_url("x", label, "find", pattern="*", owner=1))
    found = found["entries"] if isinstance(found, dict) else found
    assert found and all(e["owner"] is not None for e in found if e["path"].startswith("/home"))


def test_the_routes_give_no_owner_of_an_inode_of_zeros(tmp_path, server):
    """It read as a file of root's with no permissions (the MCP server's check of 4209abdd)."""
    from test_gui import vol_url

    data, _ = _deleted_image(journal=False)
    data = bytearray(data)
    fs = _fs(data)
    path = "/home/alice"
    node = fs.get(path)
    slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (node.inum - 1) * fs.sb.s_inode_size
    assert node.inum <= fs.sb.s_inodes_per_group and any(data[slot:slot + 128])
    data[slot:slot + fs.sb.s_inode_size] = bytes(fs.sb.s_inode_size)
    (tmp_path / "lost.img").write_bytes(data)
    server.json("POST", "/api/disks", {"name": "x", "url": str(tmp_path / "lost.img")}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    job = server.json("POST", vol_url("x", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    listed = {e["path"]: e["owner"] for e in server.json("GET", vol_url("x", label, "ls", path="/home", owner=1))}
    assert listed[path] is None and server.json("GET", vol_url("x", label, "entry", path=path))["owner"] is None
    assert server.json("GET", vol_url("x", label, "entry", path="/home"))["owner"]["file_type"] == "directory"


def test_a_slack_name_whose_inode_is_reused_reads_nothing_by_it_and_dot_names_are_skipped():
    """The commit security review of 26779b6: a deleted name whose inode another file holds now kept that inode as its
    ref, so its download or type would read the other file as this name's; and "." or ".." left in slack would be a
    path step. Such a name has no ref now, and the dot names are not listed."""
    from cdexp import cli

    data, facts = _deleted_image(journal=False)
    data = bytearray(data)
    fs = _fs(data)
    bs = fs.block_size
    folder_block = fs.get("/home/alice").dataruns()[0][0]
    layout = extdeleted.Layout(fs)
    gone = next(e for e in extdeleted.dir_entries(layout.read_block(folder_block), layout.inodes_count,
                                                  layout.filetype) if e["name"] == b"notes.txt")
    # the deleted entry's inode given to a live file again: links back, no dtime
    slot = fs._read_group_desc(0).bg_inode_table_lo * bs + (facts["inode"] - 1) * fs.sb.s_inode_size
    struct.pack_into("<H", data, slot + 0x1A, 1)
    struct.pack_into("<I", data, slot + 0x14, 0)
    bit = facts["inode"] - 1                                   # and marked in use in the inode bitmap, as reuse does
    bitmap_at = fs._read_group_desc(0).bg_inode_bitmap_lo * bs + bit // 8
    data[bitmap_at] |= 1 << bit % 8
    # and a ".." left in the slack right after the deleted entry
    at = folder_block * bs + gone["offset"] + 20
    struct.pack_into("<IHBB", data, at, 2, 12, 2, 2)
    data[at + 8:at + 10] = b".."
    fs = _fs(data)
    layout = extdeleted.Layout(fs)
    assert any(e["name"] == b".." and e["state"] == "slack" for e in extdeleted.dir_entries(
        layout.read_block(folder_block), layout.inodes_count, layout.filetype))      # it is there to be skipped
    volume = types.SimpleNamespace(fs_type="ext", fs=fs)
    folder = {"kind": "dir", "ref": fs.get("/home/alice").inum, "deleted": 0, "path": "/home/alice"}
    slack, _ = cli.ext_slack_entries(volume, folder)
    names = {r["name"]: r for r in slack}
    assert ".." not in names and "." not in names
    reused = names["notes.txt"]
    assert reused["ref"] is None and reused["size"] is None and "is not a deleted one now" in json.loads(reused["ntfs"])["carved"]
    assert json.loads(reused["ntfs"])["inode"] == facts["inode"]
    # its path's "not found" says the inode is not this name's now (it had pointed at xfs-deleted: the MCP server)
    said, inode = cli.slack_name(volume, folder, "notes.txt")
    assert inode == facts["inode"] and "xfs-deleted" not in said
    assert f"it is not opened as @{facts['inode']}, which would give the inode, not this name" in said
    # in use or free, from the inode bitmap, and why ext-deleted has no row for it (the MCP server's round r1219:
    # /tmp/ofs-lib.so and .update.php.swp, null times and ref, and no ext-deleted row, with no word why)
    carved = json.loads(reused["ntfs"])["carved"]
    assert f"inode {facts['inode']} is not a deleted one now: in use now" in carved
    assert "ext-deleted, which lists deleted inodes, has no row for this name" in carved and carved in \
        f"{cli.EXT_SLACK_NOTE}{said.split('this name: ', 1)[1]}"
    # cleared and free in the bitmap: said so
    data[bitmap_at] &= ~(1 << bit % 8) & 0xFF
    volume = types.SimpleNamespace(fs_type="ext", fs=_fs(data))
    slack, _ = cli.ext_slack_entries(volume, folder)
    carved = json.loads(next(r for r in slack if r["name"] == "notes.txt")["ntfs"])["carved"]
    assert f"inode {facts['inode']} is not a deleted one now: free, with no deletion time kept in it" in carved


def test_allocated_bytes_on_find_and_ls_rows(tmp_path, server, monkeypatch):
    """Asked by the MCP server (2026-11-11): a find row's size is the logical one, which for a sparse or compressed
    file is more than it takes on disk. allocated=1 adds the bytes its data runs take; a hole takes none; null where
    not known (contents in the file's own record, or no runs)."""
    from cdexp import files
    from test_gui import vol_url

    # its own context: monkeypatch.undo() here undid the server fixture's folders too, and the disk below was saved
    # in the examiner's real configuration (found 2026-12-03)
    with monkeypatch.context() as m:
        m.setattr(files, "open_entry", lambda volume, entry, *a, **k: (None, [(10, 2), (None, 100), (40, 1)], 4096))
        sparse = {"kind": "file", "size": 500_000}
        assert files.allocated_bytes(None, sparse) == 3 * 4096              # the hole of 100 units takes none
        assert files.allocated_bytes(None, {"kind": "file", "size": 0}) == 0
        assert files.allocated_bytes(None, {"kind": "dir", "size": 0}) is None
        m.setattr(files, "open_entry", lambda volume, entry, *a, **k: (None, [], 4096))
        assert files.allocated_bytes(None, sparse) is None                  # resident or inline: not known
    image = tmp_path / "plain.img"
    image.write_bytes(gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes()))
    server.json("POST", "/api/disks", {"name": "p", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/p")["volumes"][0]["label"]
    job = server.json("POST", vol_url("p", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    found = server.json("GET", vol_url("p", label, "find", pattern="notes.txt", allocated=1))
    found = found["entries"] if isinstance(found, dict) else found
    (notes,) = [e for e in found if e["path"] == "/home/alice/notes.txt"]
    assert notes["allocated"] is not None and notes["allocated"] >= notes["size"] and notes["allocated"] % 1024 == 0
    plain = server.json("GET", vol_url("p", label, "find", pattern="notes.txt"))
    plain = plain["entries"] if isinstance(plain, dict) else plain
    assert all("allocated" not in e for e in plain)
    listed = server.json("GET", vol_url("p", label, "ls", path="/home/alice", allocated=1))
    assert any(e.get("allocated") for e in listed)


def test_a_renamed_files_old_name_and_the_file_systems_own_inodes():
    """The adversarial review of 2026-11-12: after `mv notes.txt renamed.txt` in place, the old name left in the
    block's slack was said to be another file's inode; it is the same file, live in the folder under its new name.
    And @7 or @8 (the resize inode, the journal) was shown as a deleted or orphaned file."""
    from cdexp import cli

    data = bytearray(gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes()))
    fs = _fs(data)
    bs = fs.block_size
    number = fs.get("/home/alice/notes.txt").inum
    folder_block = fs.get("/home/alice").dataruns()[0][0]
    at = 0
    while True:                                         # the entry of notes.txt, the last of its block
        inode, rec_len, name_len = struct.unpack_from("<IHB", data, folder_block * bs + at)
        if inode == number:
            break
        at += rec_len
    base = folder_block * bs + at
    # as ext4 leaves a rename in place: the old entry cut to its own length, a new one after it taking the rest
    struct.pack_into("<H", data, base + 4, 20)
    struct.pack_into("<IHBB", data, base + 20, number, rec_len - 20, 11, 1)
    data[base + 28:base + 39] = b"renamed.txt"
    # then the old entry dropped from the chain, as a later change to the block does: the one before takes its room
    prev = 0
    while True:
        _, plen, _ = struct.unpack_from("<IHB", data, folder_block * bs + prev)
        if prev + plen == at:
            break
        prev += plen
    struct.pack_into("<H", data, folder_block * bs + prev + 4, plen + 20)
    fs = _fs(data)
    assert fs.get("/home/alice/renamed.txt").inum == number
    volume = types.SimpleNamespace(fs_type="ext", fs=fs)
    folder = {"kind": "dir", "ref": fs.get("/home/alice").inum, "deleted": 0, "path": "/home/alice"}
    slack, _ = cli.ext_slack_entries(volume, folder)
    (old,) = [r for r in slack if r["name"] == "notes.txt"]
    said = json.loads(old["ntfs"])["carved"]
    assert old["ref"] is None and f"inode {number} is live in this folder as renamed.txt" in said
    assert "do not say which" in said               # renamed, or deleted and the number given again: not claimed
    for reserved in (7, 8):
        with pytest.raises(ValueError, match="reserved inodes"):
            cli.carved_ext_entry(volume, reserved)


def test_ls_pages_a_folders_slack_names_by_offset_and_limit(tmp_path, monkeypatch):
    """The MCP server, 2026-11-12: every slack name was added to any page past the indexed entries, whatever its
    offset and limit, so a client paging by offset plus the entries returned saw them again. They take the offsets
    after the indexed entries."""
    import threading

    from cdexp import cli
    from cdexp.gui.server import make_server
    from test_gui import Client, vol_url

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    image = tmp_path / "ext.img"
    image.write_bytes(gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes()))
    inode = {"kind": "file", "size": 0, "crtime": None, "mtime": None, "ctime": None, "atime": None, "uid": 0,
             "gid": 0, "mode_octal": "100644", "links": 0, "dtime": None}
    made = [cli._ext_row(None, inode, f"/gone{n}", f"gone{n}", {"carved": "a name"}) for n in range(5)]
    monkeypatch.setattr(cli, "ext_slack_entries",
                        lambda volume, folder: (list(made), None) if folder["path"] == "/" else ([], None))
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        server = Client(app.port, app.token)
        server.json("POST", "/api/disks", {"name": "e", "url": str(image)}, expect=201)
        label = server.json("GET", "/api/disks/e")["volumes"][0]["label"]
        job = server.json("POST", vol_url("e", label, "index"), {}, expect=202)["job"]
        assert server.wait_job(job["id"])["status"] == "done"
        whole = server.json("GET", vol_url("e", label, "ls", path="/"))
        indexed = len(whole) - 5
        assert indexed > 0 and [row["name"] for row in whole[indexed:]] == [f"gone{n}" for n in range(5)]
        assert len(server.json("GET", vol_url("e", label, "ls", path="/", deleted=0))) <= indexed    # none when not asked
        for limit in (1, 2, indexed, indexed + 2, 3):
            paged, offset = [], 0
            while True:
                response, raw = server.request("GET", vol_url("e", label, "ls", path="/", offset=offset, limit=limit))
                page = json.loads(raw)
                assert response.status == 200 and len(page) <= limit
                if response.headers.get("X-Cdexp-Truncated") != "1" or offset + len(page) > indexed:
                    # every page that reaches past the indexed entries says the counts (asked by the MCP server)
                    assert (response.headers["X-Cdexp-Indexed"], response.headers["X-Cdexp-Slack-Names"],
                            response.headers["X-Cdexp-Slack-State"]) == (str(indexed), "5", "read")
                paged += page
                offset += len(page)
                if response.headers.get("X-Cdexp-Truncated") != "1":
                    break
                assert page, "more was said after an empty page"
            assert [row["path"] for row in paged] == [row["path"] for row in whole], limit
        # at and past the indexed count: only the slack names from there, and nothing past them
        assert [r["name"] for r in server.json("GET", vol_url("e", label, "ls", path="/", offset=indexed + 3))] == \
            ["gone3", "gone4"]
        assert server.json("GET", vol_url("e", label, "ls", path="/", offset=indexed + 5)) == []
        assert server.json("GET", vol_url("e", label, "ls", path="/", offset=indexed + 50)) == []
        assert {"ls-slack-paged", "ls-slack-counts"} <= set(server.json("GET", "/api/info")["features"])
        response, _ = server.request("GET", vol_url("e", label, "ls", path="/", deleted=0))
        assert "X-Cdexp-Slack-Names" not in response.headers        # not asked for: not read, no counts
        for note, state in ((cli.EXT_SLACK_UNREAD + ": a block past the end", "not-read"),
                            ("more deleted names than 4096, or directory blocks than 4096: the rest are not listed",
                             "capped")):
            monkeypatch.setattr(cli, "ext_slack_entries", lambda volume, folder, note=note: ([], note))
            response, _ = server.request("GET", vol_url("e", label, "ls", path="/"))
            assert (response.headers["X-Cdexp-Slack-State"], response.headers["X-Cdexp-Slack-Names"]) == (state, "0")
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()


def test_deleted_names_that_share_an_inode_number_say_so():
    """The MCP server's round r1112: two deleted names of /tmp shown with one inode's size and times, as if each
    were that file. The fields are the last holder's: each row says how many names give the number."""
    from cdexp import cli

    data, facts = _deleted_image(journal=False)
    data = bytearray(data)
    fs = _fs(data)
    bs = fs.block_size
    folder_block = fs.get("/home/alice").dataruns()[0][0]
    layout = extdeleted.Layout(fs)
    gone = next(e for e in extdeleted.dir_entries(layout.read_block(folder_block), layout.inodes_count,
                                                  layout.filetype) if e["name"] == b"notes.txt")
    at = folder_block * bs + gone["offset"] + 20        # a second name left in the slack, for the same inode
    struct.pack_into("<IHBB", data, at, facts["inode"], 16, 5, 1)
    data[at + 8:at + 13] = b"other"
    fs = _fs(data)
    volume = types.SimpleNamespace(fs_type="ext", fs=fs)
    folder = {"kind": "dir", "ref": fs.get("/home/alice").inum, "deleted": 0, "path": "/home/alice"}
    slack, _ = cli.ext_slack_entries(volume, folder)
    extras = {r["name"]: json.loads(r["ntfs"]) for r in slack}
    assert {"notes.txt", "other"} <= set(extras)
    for name in ("notes.txt", "other"):
        assert extras[name]["inode"] == facts["inode"] and extras[name]["inode_names"] == 2
        assert f"2 deleted names of this folder give inode {facts['inode']}" in extras[name]["carved"]
    alone = [e for n, e in extras.items() if n not in ("notes.txt", "other")]
    assert all(e["inode_names"] == 1 and "deleted names of this folder give" not in e["carved"] for e in alone)
    # the MCP server's round r1204: the rows still read as each name's own times; the inode's fields are kept as
    # inode_fields, and the rows' own size and times are left empty
    rows = {r["name"]: r for r in slack}
    for name in ("notes.txt", "other"):
        assert rows[name]["mtime"] is None and rows[name]["btime"] is None and rows[name]["size"] is None
        assert extras[name]["inode_fields"]["modified"].startswith("20") and "given as inode_fields" in \
            extras[name]["carved"]
    assert all("inode_fields" not in e for e in alone)
    assert all(rows[n]["mtime"] is not None for n in rows if n not in ("notes.txt", "other"))
    # the MCP server's round r1212: the owner, mode and deletion time are the last holder's too, so withheld alike
    for name in ("notes.txt", "other"):
        assert extras[name]["uid"] is None and extras[name]["mode"] is None and extras[name]["dtime"] is None
        assert extras[name]["inode_fields"]["uid"] is not None and extras[name]["inode_fields"]["mode"] is not None
        # its deletion time as a time beside the raw seconds (the MCP server's round r1218)
        fields = extras[name]["inode_fields"]
        assert fields["deleted"] is None if not fields["dtime"] else fields["deleted"].startswith("20")
    from cdexp.gui.state import entry_json

    shown = entry_json(rows["other"], "ext", None, False)
    assert shown["ext_recovery"]["inode_fields"]["modified"].startswith("20")       # the API gives them too
    # the MCP server's round r1214: each name was given the inode as its ref, so opening sh-thd-... read the inode's
    # last holder (/tmp/37292.c on the web server); now none of the names sharing it has it as its own ref
    for name in ("notes.txt", "other"):
        assert rows[name]["ref"] is None and extras[name]["inode"] == facts["inode"]
        assert f"read the inode as @{facts['inode']}" in extras[name]["carved"]
    assert all(rows[n]["ref"] is not None for n in rows if n not in ("notes.txt", "other"))


def test_a_deleted_inode_whose_size_was_cleared_has_no_size_not_zero():
    """The MCP server's round r1112: ext3 and ext4 clear a deleted inode's size with its block map, and "size 0"
    read as an empty file. The size is not known, and the row says so."""
    from cdexp import cli

    data, facts = _deleted_image(journal=False)
    data = bytearray(data)
    fs = _fs(data)
    bs = fs.block_size
    slot = fs._read_group_desc(0).bg_inode_table_lo * bs + (facts["inode"] - 1) * fs.sb.s_inode_size
    struct.pack_into("<I", data, slot + 0x04, 0)            # i_size_lo
    struct.pack_into("<I", data, slot + 0x6C, 0)            # i_size_high
    data[slot + 0x28:slot + 0x28 + 60] = bytes(60)          # i_block: no extents, no block map
    fs = _fs(data)
    volume = types.SimpleNamespace(fs_type="ext", fs=fs)
    folder = {"kind": "dir", "ref": fs.get("/home/alice").inum, "deleted": 0, "path": "/home/alice"}
    slack, _ = cli.ext_slack_entries(volume, folder)
    row = next(r for r in slack if r["name"] == "notes.txt")
    extra = json.loads(row["ntfs"])
    assert row["size"] is None and extra["size_cleared"] is True and row["ref"] == facts["inode"]
    assert "its size is not known: the inode's is 0, cleared with its blocks" in extra["carved"]
    assert extra["inode_fields"]["size"] is None                    # nor 0 among the inode's own fields
    # and ext-deleted, with no journal copy to give the size: none, said in recovery (it showed 0)
    (found,) = [r for r in _run(bytes(data), "ext-deleted")[0] if r["inode"] == facts["inode"]]
    assert found["size"] is None and "its size is not known: the inode's is 0" in found["recovery"]
    # with the journal's copy of the inode, the size is the copy's
    (kept,) = [r for r in _run(_deleted_image()[0], "ext-deleted")[0] if r["inode"] == facts["inode"]]
    assert "size is not known" not in (kept["recovery"] or "")


def test_a_deleted_name_has_nothing_of_its_inode_as_its_own():
    """The entry does not say which file of the inode's it named: the size (kept where the deletion did not clear it) and
    a symlink's target were given as the name's (tests/linuxvm: 10 of 100 such names were not the last file's)."""
    from cdexp import cli
    from cdexp.gui.state import entry_json

    data, facts = _deleted_image(journal=False)
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (facts["inode"] - 1) * fs.sb.s_inode_size
    folder = {"kind": "dir", "ref": fs.get("/home/alice").inum, "deleted": 0, "path": "/home/alice"}

    layout = extdeleted.Layout(fs)
    block = fs.get("/home/alice").dataruns()[0][0]
    gone = next(e for e in extdeleted.dir_entries(layout.read_block(block), layout.inodes_count, layout.filetype)
                if e["name"] == b"notes.txt")

    def listed(mode, size, target=b"", kind=1):
        now = bytearray(data)
        now[block * fs.block_size + gone["offset"] + 7] = kind              # the type the entry gives
        struct.pack_into("<H", now, slot, mode)
        struct.pack_into("<I", now, slot + 4, size)
        now[slot + 0x28:slot + 0x64] = target.ljust(60, b"\0")
        now[slot + 0x20:slot + 0x24] = bytes(4)                             # no extents flag: the target in place of them
        rows, _ = cli.ext_slack_entries(types.SimpleNamespace(fs_type="ext", fs=_fs(now)), folder)
        return next(r for r in rows if r["name"] == "notes.txt")
    row = listed(0o100644, 1234)
    assert row["size"] is None and json.loads(row["ntfs"])["inode_fields"]["size"] == 1234
    row = listed(0o120777, 13, b"../target.txt", kind=7)
    assert json.loads(row["ntfs"])["inode_fields"]["link"] == "../target.txt" and row["link"] is None
    assert entry_json(row, "ext")["ext_recovery"]["inode_fields"]["link"] == "../target.txt"
    # by its number the inode is itself, and has them
    assert row["ref"] == facts["inode"]


def _namesake_image(reused=False):
    """_deleted_image's volume with a live /home/alice/notes.txt again, another file's (a hard link to /etc/passwd)
    in an entry after the deleted one, which stays in the slack of "..": the deleted name and a live file share the
    path. `reused`: the deleted name's inode is given to a live file too, so its row has no ref."""
    data, facts = _deleted_image(journal=False)
    data = bytearray(data)
    fs = _fs(data)
    bs, folder = fs.block_size, facts["dir"]
    passwd = fs.get("/etc/passwd").inum
    at = 0
    while True:                                              # ".." holds the deleted entry in its slack
        inode, rec_len, name_len = struct.unpack_from("<IHB", data, folder * bs + at)
        if data[folder * bs + at + 8:folder * bs + at + 8 + name_len] == b"..":
            break
        at += rec_len
    new = at + 12 + 20                                       # after ".." (12) and the deleted notes.txt (8 + 9, padded)
    struct.pack_into("<H", data, folder * bs + at + 4, new - at)
    struct.pack_into("<IHBB", data, folder * bs + new, passwd, bs - new, 9, 1)
    data[folder * bs + new + 8:folder * bs + new + 17] = b"notes.txt"
    if reused:
        slot = fs._read_group_desc(0).bg_inode_table_lo * bs + (facts["inode"] - 1) * fs.sb.s_inode_size
        struct.pack_into("<H", data, slot + 0x1A, 1)
        struct.pack_into("<I", data, slot + 0x14, 0)
    return data, {**facts, "live": passwd, "live_content": fs.get("/etc/passwd").open().read()}


@pytest.mark.parametrize("reused", [False, True])
def test_a_deleted_name_that_a_live_file_shares_says_so_and_its_path_reads_nothing(tmp_path, server, reused):
    """The adversarial review of 2026-11-12, reproduced 2026-11-20: an ext deleted name from a folder's blocks with no
    ref, whose path is a live file's too, was downloaded by the GUI by its path alone, giving the live file's bytes as
    the deleted name's. The row names the live namesake, and a request saying its row was a deleted one (download,
    ticket, entry, export) never gets the live file."""
    from cdexp import cli
    from test_gui import vol_url

    data, facts = _namesake_image(reused)
    fs = _fs(data)
    assert fs.get("/home/alice/notes.txt").inum == facts["live"]            # the path is the live file's
    volume = types.SimpleNamespace(fs_type="ext", fs=fs)
    folder = {"kind": "dir", "ref": fs.get("/home/alice").inum, "deleted": 0, "path": "/home/alice"}
    slack, _ = cli.ext_slack_entries(volume, folder)
    (row,) = [r for r in slack if r["name"] == "notes.txt"]
    extra = json.loads(row["ntfs"])
    assert (row["ref"] is None) is reused and extra["inode"] == facts["inode"]
    assert extra["live_namesake"] == facts["live"]
    assert f"a live file of this folder has this name too (inode {facts['live']})" in extra["carved"]
    image = tmp_path / "namesake.img"
    image.write_bytes(bytes(data))
    server.json("POST", "/api/disks", {"name": "n", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/n")["volumes"][0]["label"]
    job = server.json("POST", vol_url("n", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    listed = server.json("GET", vol_url("n", label, "ls", path="/home/alice"))
    gone = [e for e in listed if e["name"] == "notes.txt" and e["deleted"]]
    assert gone and gone[0]["ext_recovery"]["live_namesake"] == facts["live"]
    assert "slack-live-namesake" in server.json("GET", "/api/info")["features"]
    if not reused:
        return              # with a ref, the GUI asks by it: the deleted inode, not the path
    # the path alone is the live file's, as it should be
    plain = server.json("POST", vol_url("n", label, "download-ticket"), {"path": "/home/alice/notes.txt", "ref": None},
                        expect=201)
    assert plain["ticket"]
    # the deleted row's requests: none gives the live file
    refused = server.json("POST", vol_url("n", label, "download-ticket"),
                          {"path": "/home/alice/notes.txt", "ref": None, "deleted": True}, expect=404)
    assert refused["slack_name"] is True and refused["inode"] == facts["inode"]
    response, raw = server.request("GET", vol_url("n", label, "download", path="/home/alice/notes.txt", deleted=1))
    assert response.status == 404 and facts["live_content"] not in raw
    server.json("GET", vol_url("n", label, "entry", path="/home/alice/notes.txt", deleted=1), expect=404)
    assert server.json("GET", vol_url("n", label, "entry", path="/home/alice/notes.txt"))["ref"] == facts["live"]
    server.json("POST", vol_url("n", label, "export"),
                {"paths": [{"path": "/home/alice/notes.txt", "ref": None, "deleted": True}],
                 "output": str(tmp_path / "out")}, expect=404)
    # a ticket keeps its entry's deleted flag: one granted for a deleted entry with no ref, found again by its path
    # when redeemed, never gives the live file there (the commit security review of b28f61c)
    import time as _time

    server.app._tickets["planted"] = (_time.monotonic() + 60, "n", label, "/home/alice/notes.txt", None, "", "", True)
    response, raw = server.request("GET", vol_url("n", label, "download", ticket="planted"), token=False)
    assert response.status == 404 and facts["live_content"] not in raw
    ticket = server.json("POST", vol_url("n", label, "download-ticket"), {"path": "/home/alice/notes.txt"},
                         expect=201)["ticket"]
    response, raw = server.request("GET", vol_url("n", label, "download", ticket=ticket), token=False)
    assert response.status == 200 and raw == facts["live_content"]       # a live grant is unchanged


def test_diff_root_gives_the_bytes_the_files_take_on_disk(tmp_path, server):
    """Asked by the MCP server (2026-11-12, after diff-root-bytes): the bytes a hashed diff reads are what the files
    take on disk, not their logical sizes. allocated=1 sums each live file's runs under the root, for at most
    allocated_limit files, and says whether that is all of them."""
    from test_gui import vol_url

    image = tmp_path / "plain.img"
    image.write_bytes(gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes()))
    server.json("POST", "/api/disks", {"name": "r", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/r")["volumes"][0]["label"]
    job = server.json("POST", vol_url("r", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    found = server.json("GET", vol_url("r", label, "find", pattern="*", allocated=1, deleted=0))
    found = found["entries"] if isinstance(found, dict) else found
    under = [e for e in found if e["kind"] == "file" and e["path"].startswith("/etc/")]
    assert len(under) == 2 and all(e["allocated"] for e in under)
    plain = server.json("GET", vol_url("r", label, "diff-root", root="/etc"))
    assert "allocated" not in plain                                         # read only when asked for
    sized = server.json("GET", vol_url("r", label, "diff-root", root="/etc", allocated=1))
    assert sized["allocated"] == {"bytes": sum(e["allocated"] for e in under), "files_read": 2, "files_unknown": 0,
                                  "complete": True, "limit": 10000}
    assert sized["allocated"]["bytes"] > sized["bytes"]                     # whole blocks, not 120 bytes of text
    cut = server.json("GET", vol_url("r", label, "diff-root", root="/etc", allocated=1, allocated_limit=1))
    assert cut["allocated"]["files_read"] == 1 and cut["allocated"]["complete"] is False
    server.json("GET", vol_url("r", label, "diff-root", allocated=1, allocated_limit=0), expect=400)
    assert "diff-root-allocated" in server.json("GET", "/api/info")["features"]


def test_the_earlier_files_name_live_or_the_latest_deleted_entry():
    """The MCP server's round r1204 (the OSDFCon webserver: inodes 1177372 and 1177379, gcc's temporaries made a
    second after the exploit's ofs-lib.c and ofs-lib.so were deleted): the earlier file's name, live before this
    file was made, or else the deleted entry first seen latest; a tie names none."""
    from cdexp import ops

    def heard(name, state, second):
        return types.SimpleNamespace(commit_ns=second * 10 ** 9), 1, {"name": name, "state": state}
    made = 100 * 10 ** 9
    assert ops._earlier_name([heard(b"old", "live", 10), heard(b"newer", "live", 50), heard(b"after", "live", 120)],
                             made) == (b"newer", 50 * 10 ** 9, "live-before-reuse")
    slack = [heard(b"landscape.tmp", "slack", 20), heard(b"ofs-lib.so", "slack", 90), heard(b"ofs-lib.so", "slack", 95),
             heard(b"landscape.tmp", "slack", 96)]
    assert ops._earlier_name(slack, made) == (b"ofs-lib.so", 90 * 10 ** 9, "latest-deleted-entry-before-reuse")
    assert ops._earlier_name([heard(b"a", "slack", 90), heard(b"b", "slack", 90)], made) == (None, None, None)
    assert ops._earlier_name([heard(b"later", "slack", 150)], made) == (None, None, None)


def test_a_deleted_name_whose_inode_now_holds_another_type_is_not_given_its_fields():
    """The MCP server's round r1212: /tmp/resolvconf.config.LHjPM6, a regular file by its directory entry, was shown
    with a directory's times, owner and mode, its inode reused by a directory made later. A slack name whose entry's
    file type differs from its inode's is not given that inode's fields, nor read through it."""
    from cdexp import cli

    data, facts = _deleted_image(journal=False)
    data = bytearray(data)
    fs = _fs(data)
    bs = fs.block_size
    folder_block = fs.get("/home/alice").dataruns()[0][0]
    layout = extdeleted.Layout(fs)
    gone = next(e for e in extdeleted.dir_entries(layout.read_block(folder_block), layout.inodes_count,
                                                  layout.filetype) if e["name"] == b"notes.txt")
    data[folder_block * bs + gone["offset"] + 7] = 2       # its own entry typed as a directory: one name, the inode a file
    fs = _fs(data)
    volume = types.SimpleNamespace(fs_type="ext", fs=fs)
    folder = {"kind": "dir", "ref": fs.get("/home/alice").inum, "deleted": 0, "path": "/home/alice"}
    slack, _ = cli.ext_slack_entries(volume, folder)
    rows = {r["name"]: r for r in slack}
    extra = json.loads(rows["notes.txt"]["ntfs"])
    assert extra["inode_names"] == 1                       # alone: the shared-inode rule does not apply
    assert rows["notes.txt"]["kind"] == "dir" and rows["notes.txt"]["ref"] is None
    assert rows["notes.txt"]["mtime"] is None and rows["notes.txt"]["size"] is None and extra["uid"] is None
    assert extra["inode_fields"]["kind"] == "file" and extra["inode_fields"]["modified"].startswith("20")
    assert "names a directory, but inode" in extra["carved"] and "now holds a file" in extra["carved"]


def test_earlier_files_are_counted_and_can_be_left_out_and_a_folder_excluded():
    """The MCP server's round r1212 (the webserver: 15,835 rows, PostgreSQL's pg_stat_tmp churn and up to 16 rows of
    one inode's history): each inode's row counts its earlier files; --no-earlier-files leaves those rows out, said;
    --exclude GLOB leaves out an inode whose folder or likely path matches, any case, said and counted."""
    data, facts = _deleted_image()
    data = bytearray(data)
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (facts["inode"] - 1) * fs.sb.s_inode_size
    generation = struct.unpack_from("<I", data, slot + 0x64)[0]
    struct.pack_into("<I", data, slot + 0x64, generation + 1)
    struct.pack_into("<II", data, slot + 0x90, COMMIT_SEC + 10, 0)          # a newer file: the journal's is earlier
    rows, result = _run(data, "ext-deleted")
    assert len(rows) == 2 and rows[0]["earlier_files_count"] == 1
    # the inodes with most earlier files named, and the options to narrow them said (the MCP server's round r1219:
    # one inode 16 times among 15,835 rows, and --no-earlier-files not found)
    most = next(n for n in result.notes if n.startswith("most earlier files: "))
    assert f"inode {facts['inode']} (1" in most and "--no-earlier-files (API no_earlier_files) gives one row" in most
    # the earlier file's row gives the folder whose block named it, as the inode's own row does (the MCP server's
    # round r1218: 37292.c's earlier-file row had parent_dir null on the web server)
    earlier = rows[1]
    assert earlier["likely_name"] == "notes.txt" and earlier["parent_dir"] == rows[0]["parent_dir"] is not None
    # the newer file's own name is not in the journal, so no path is known to be deleted twice (deleted_again)
    assert rows[0]["likely_name"] is None and result.summary["deleted_again_paths"] == 0
    rows, result = _run(data, "ext-deleted", no_earlier_files=True)
    assert result.summary["deleted_again"] == [] and result.summary["deleted_again_paths"] == 0
    assert len(rows) == 1 and rows[0]["earlier_files_count"] == 1
    assert any("1 earlier file(s) left out by --no-earlier-files" in n for n in result.notes)
    assert not any(n.startswith("most earlier files: ") for n in result.notes)       # asked already: not said


def test_only_a_whole_path_is_deleted_again(monkeypatch):
    """One name in two folders, or with no folder known, is not one path; both lists are capped, the counts are not."""
    from cdexp.analyses import linuxfs

    def row(folder, name, n):
        return {"parent_dir": folder, "likely_name": name, "deleted": f"2019-10-05T11:00:{n:02}Z", "created": None,
                "inode": n, "uid": 0, "data_runs": None}

    def run(rows, no_earlier=False):
        result = types.SimpleNamespace(summary={}, notes=[])
        assert list(linuxfs._deleted_again(iter(rows), result, no_earlier)) == rows       # the rows as they were
        return result
    result = run([row("/a", "x", 1), row("/b", "x", 2), row(None, "y", 3), row(None, "y", 4), row("/a", ".", 5),
                  row("/a", ".", 6), row("/a", None, 7), row("/a", None, 8),
                  row("(deleted directory, inode 17)", "z", 9), row("(deleted directory, inode 17)", "z", 10)])
    assert result.summary == {"deleted_again_paths": 0, "deleted_again": []} and not result.notes
    many = [row("/", "p", n) for n in range(30)] + [row("/etc", f"f{n:03}", k) for n in range(250) for k in (1, 2)]
    result = run(many, no_earlier=True)
    first = result.summary["deleted_again"][0]
    assert (first["path"], first["files"], [f["inode"] for f in first["listed"]]) == ("/p", 30, list(range(10, 30)))
    assert result.summary["deleted_again_paths"] == 251 and len(result.summary["deleted_again"]) == 200
    assert "the first 200" in result.notes[0] and "there may be more" in result.notes[0]
    # one path's files are counted and not all held, whatever order they come in; long paths have a limit of their own
    # (the commit security review of bf2b83fb)
    import tracemalloc
    tracemalloc.start()
    result = types.SimpleNamespace(summary={}, notes=[])
    files = (row("/", "p", (n * 7919) % 60_000) | {"deleted": f"{(n * 7919) % 60_000:09}", "uid": n} for n in range(60_000))
    for _ in linuxfs._deleted_again(files, result, False):
        pass
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    (one,) = result.summary["deleted_again"]
    assert (one["files"], [f["inode"] for f in one["listed"]]) == (60_000, list(range(59_980, 60_000)))
    assert len(one["uids"]) == 20 and peak < 1_000_000
    monkeypatch.setattr(ops, "MAX_DELETED_PATH_CHARS", 10)
    result = run([row("/a", "x" * 7, 1), row("/b", "x", 2), row("/a", "x" * 7, 3)])
    assert result.summary["deleted_again_paths"] == 1 and result.notes[1].startswith("1 row(s) past the first 1 paths")
    monkeypatch.undo()
    monkeypatch.setattr(ops, "MAX_DELETED_PATHS", 1)
    result = run([row("/a", "x", 1), row("/b", "x", 2), row("/a", "x", 3)])
    assert result.summary["deleted_again_paths"] == 1 and result.notes[1].startswith("1 row(s) past the first 1 paths")


def test_exclude_leaves_out_an_inode_by_its_folder_or_likely_path(tmp_path):
    """--exclude GLOB (the MCP server's round r1212: exclude a parent folder, as pg_stat_tmp): matched against the
    inode's folder and likely path, any case; the rest stay."""
    from cdexp.index import Index

    data, facts = _deleted_image(journal=False)
    fs = _fs(data)
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 2, 0), ("/home", "/", "home", "dir", 0, fs.get("/home").inum, 0),
                ("/home/alice", "/home", "alice", "dir", 0, fs.get("/home/alice").inum, 0)])
    ix._finish({})
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ext", fs=fs), index=ix)

    def run(**kw):
        result = ops.run_ext_deleted(session, types.SimpleNamespace(no_hash=True, **kw), lambda *_: None)
        return [r["inode"] for r in result.rows], result
    every, _ = run()
    assert facts["inode"] in every
    for glob in ("/HOME/ALICE", "/home/alice/*.TXT"):          # its folder, and its likely path, any case
        rows, result = run(exclude=[glob])
        assert facts["inode"] not in rows and result.summary["excluded"] >= 1
        assert any("left out by --exclude" in n for n in result.notes)
    rows, result = run(exclude=["/var/lib/postgresql/*"])
    assert rows == every and result.summary["excluded"] == 0


def test_an_earlier_files_orphan_link_is_not_a_deletion_time():
    """The engineering review's D-717 (2026-12-15): an inode on the orphan list keeps the next orphan's number in
    i_dtime; the last file's row knew it, the earlier files' did not, so a journal copy on the list gave a deletion a
    few seconds after 1970 and lost its name (no commit falls before such a time)."""
    data, facts = _deleted_image()
    data = bytearray(data)
    fs = _fs(data)
    slot = fs._read_group_desc(0).bg_inode_table_lo * fs.block_size + (facts["inode"] - 1) * fs.sb.s_inode_size
    crtime = bytes(data[slot + 0x90:slot + 0x98])               # unchanged by the deletion: finds the journal's copy
    found, at = [], bytes(data).find(crtime)
    while at >= 0:
        if at - 0x90 != slot:
            found.append(at - 0x90)
        at = bytes(data).find(crtime, at + 1)
    copies = found
    assert copies, "no journal copy of the inode"
    copy_at = copies[0]
    struct.pack_into("<I", data, copy_at + 0x14, 7)                                 # i_dtime: orphan link to inode 7
    struct.pack_into("<H", data, copy_at + 0x1A, 0)                                 # no links
    generation = struct.unpack_from("<I", data, slot + 0x64)[0]
    struct.pack_into("<I", data, slot + 0x64, generation + 1)
    struct.pack_into("<II", data, slot + 0x90, COMMIT_SEC + 10, 0)
    rows, _ = _run(data, "ext-deleted")
    earlier = next(r for r in rows if r["earlier_file"])
    assert earlier["deleted"] is None or not earlier["deleted"].startswith("1970")
    assert earlier["likely_name"] == "notes.txt"


def test_a_block_map_with_holes_places_each_block_at_its_logical_position():
    """The engineering review's D-516 (2026-12-15): a zero pointer in an ext2/3 block map is a hole; it was skipped,
    so the blocks after it were placed too early. Here a single indirect block of 256 pointers (1 KiB blocks) is a
    hole, and the double indirect's first block maps logical 12 + 256 + 0; and a hole inside an indirect block."""
    import struct

    from cdexp import extdeleted

    blocks = {41: struct.pack("<256I", 42, *[0] * 255), 42: struct.pack("<256I", 0, 70, *[0] * 254)}
    inode = {"mode": 0o100644, "flags": 0, "size": 1 << 20,
             "i_block": struct.pack("<15I", 20, 0, 22, *[0] * 9, 0, 41, 0)}
    found = extdeleted.extents(inode, lambda n: blocks.get(n, bytes(1024)), [])
    assert found == [(0, 20, 1, False), (2, 22, 1, False), (12 + 256 + 1, 70, 1, False)], found


def test_uid_keeps_only_inodes_of_those_owners():
    """The MCP server's round r1217 (the webserver: 17 generations of PostgreSQL's stats inodes buried the rest; "would
    help: a filter on uid"): --uid N keeps only inodes whose owner is N, said and counted; others' are left out."""
    data, facts = _deleted_image(journal=False)
    rows, _ = _run(data, "ext-deleted")
    (row,) = [r for r in rows if r["inode"] == facts["inode"]]
    owner = row["uid"]
    rows, result = _run(data, "ext-deleted", uids=[owner])
    assert facts["inode"] in [r["inode"] for r in rows] and result.summary["other_owner"] == 0
    rows, result = _run(data, "ext-deleted", uids=[owner + 1, owner + 2])
    assert facts["inode"] not in [r["inode"] for r in rows] and result.summary["other_owner"] >= 1
    assert any(n.startswith(f"--uid {owner + 1}, {owner + 2}: ") and "left out" in n for n in result.notes)


def test_the_api_takes_uid_as_one_or_a_list_and_refuses_others():
    from cdexp.gui import analysis
    import pytest

    for good, want in ((33, [33]), ([0, 33], [0, 33]), (None, None)):
        assert analysis._ext_deleted_uids(good) == want
    for bad in (True, "33", [-1], [2 ** 32], [1.5], {"a": 1}, list(range(1001))):
        with pytest.raises(analysis.ApiError):
            analysis._ext_deleted_uids(bad)


def test_an_inodes_dtime_is_read_as_a_time_or_an_orphan_link():
    """The MCP server's round r1218 (Linux r2 item 3): inode_fields gave i_dtime as raw epoch seconds beside ISO times.
    It is given as a time too, or, on an unlinked inode with a value below 1990, as the next orphan's inode."""
    from cdexp import cli

    assert cli._dtime_fields(1_570_268_515, 0)["deleted"].startswith("2019-10-05T09:41:55")
    assert cli._dtime_fields(13, 0) == {"deleted": None, "orphan_next_inode": 13}
    assert cli._dtime_fields(13, 1)["deleted"].startswith("1970-01-01")      # linked: a time, however early
    assert cli._dtime_fields(0, 0) == {"deleted": None} and cli._dtime_fields(None, 0) == {"deleted": None}


def _copy(order, generation=7, crtime=100, mode=0o100644, links=1, dtime=None, intact=True):
    return (types.SimpleNamespace(order=order, intact=intact),
            {"generation": generation, "crtime": crtime, "mode": mode, "links": links, "dtime": dtime})


def _files(copies, now, count=1000):
    files, own = extdeleted.files_of_number(copies, now, count)
    return [[tx.order for tx, _ in group] for group in files], own


def test_the_journals_copies_are_split_into_the_files_they_are_of():
    """The journal holds many copies of one inode, and a number is used again: another generation, creation time or
    type is another file, and so is a live copy after a deleted one, whatever generation 0 says."""
    now = _copy(0, links=0, dtime=5000)[1]
    # one file, three copies of it (a deleted one among them), and a damaged and a never-used one left out
    copies = [_copy(2), _copy(1), _copy(3, links=0, dtime=5000), _copy(4, intact=False), _copy(5, mode=0)]
    assert _files(copies, now) == ([[1, 2, 3]], 0)
    for other in ({"generation": 8}, {"crtime": 99}, {"mode": 0o040755}):
        assert _files([_copy(1, **other), _copy(2)], now) == ([[1], [2]], 1), other
        # none of this file's: it is its own, with no copy, never joined to the other
        assert _files([_copy(1, **other)], now) == ([[1], []], 1), other
    # generation 0 on ext3: no creation time either, so only the deletion between them tells the two apart
    plain = {"generation": 0, "crtime": None}
    now = _copy(0, links=0, dtime=9000, **plain)[1]
    assert _files([_copy(1, **plain), _copy(2, links=0, dtime=5000, **plain), _copy(3, **plain)], now) == \
        ([[1, 2], [3]], 1)
    # the orphan list's link in i_dtime is not a deletion, nor is no links with no time (O_TMPFILE, linked later)
    for pending in (999, None):
        assert _files([_copy(1, links=0, dtime=pending, **plain), _copy(2, **plain)], now) == ([[1, 2]], 0), pending
    # a journal not yet replayed can hold a newer file of the number than the volume does: now is its own file's
    newer = _copy(3, generation=8)
    assert _files([_copy(1), newer], _copy(0, links=0, dtime=5000)[1]) == ([[1], [3]], 0)


def test_the_key_says_when_the_generation_cannot_name_the_file():
    assert extdeleted.file_keys(12, [5, 6], True) == [("12-5", None), ("12-6", None)]
    (one, first), (two, _), (three, third) = extdeleted.file_keys(12, [5, 5, 6], True)
    assert (one, two, three, third) == ("12-5-1", "12-5-2", "12-6", None) and "2 different files" in first
    (key, note), = extdeleted.file_keys(12, [0], True)
    assert key == "12-0-1" and "does not tell" in note
    assert "no creation time" in extdeleted.file_keys(12, [0], False)[0][1]


def test_generation_0_copies_of_another_file_are_not_merged():
    """Both inodes at generation 0, the journal's copy made at another time: another file, whose blocks are not the
    deleted one's (they were taken for them: same generation and type)."""
    data, facts = _deleted_image()
    fs = _fs(data)
    size = fs.sb.s_inode_size
    table = fs._read_group_desc(0).bg_inode_table_lo * facts["bs"]
    slot = table + (facts["inode"] - 1) * size
    struct.pack_into("<I", data, slot + 0x64, 0)
    logged = _jmap(fs)[2] * facts["bs"] + (slot - facts["table_block"] * facts["bs"])
    struct.pack_into("<I", data, logged + 0x64, 0)
    rows, result = _run(data, "ext-deleted")
    # the same file: one row, its copy counted as its own, and the key says generation 0 cannot name it
    assert len(rows) == 1 and rows[0]["file_copies"] == 1 and rows[0]["file_key"] == f"{facts['inode']}-0-1"
    assert "generation 0" in rows[0]["file_key_note"] and rows[0]["earlier_size"] == len(facts["content"])
    struct.pack_into("<I", data, logged + 0x90, COMMIT_SEC - 7200)
    rows, result = _run(data, "ext-deleted")
    main, other = rows
    assert main["earlier_size"] is None and main["recovery"].startswith("not recoverable from the journal")
    assert (main["file_copies"], main["journal_copies"], other["file_copies"]) == (0, 1, 1)
    assert [main["file_key"], other["file_key"]] == [f"{facts['inode']}-0-2", f"{facts['inode']}-0-1"]
    assert result.summary["rows"] == result.summary["files"] == 2 and result.summary["inode_numbers"] == 1
    assert result.summary["with_journal_copy"] == 0
    changes = [json.loads(r["changes_json"]) for r in _run(data, "ext-journal")[0] if r["changes_json"]]
    assert [c["generation"] for c in changes[0] if c["inode"] == facts["inode"]] == [0]


def test_what_is_not_known_of_blocks_free_now():
    """The journal's copy of a file may be older than its end (a change in one transaction with the deletion leaves no
    copy); an inode that still has its blocks (debugfs rm leaves them) is the file's last state."""
    data, facts = _deleted_image()
    rows, result = _run(data, "ext-deleted")
    said = "does not show that the deleted file was unknown"
    assert rows[0]["recovery"] == ("recoverable: the journal gives its blocks and none is in use now (they may still have been "
                                   "overwritten while free, and the file may have been changed after this copy)")
    assert sum(said in n for n in result.notes) == 1
    fs, bs = _fs(data), facts["bs"]
    slot = facts["table_block"] * bs + (facts["inode"] - 1) * fs.sb.s_inode_size % bs
    old = _jmap(fs)[2] * bs + slot % bs
    data[slot + 4:slot + 8] = data[old + 4:old + 8]                     # i_size_lo
    data[slot + 0x28:slot + 0x28 + 60] = data[old + 0x28:old + 0x28 + 60]
    rows, _ = _run(data, "ext-deleted")
    assert rows[0]["sha256"] and rows[0]["recovery"] == \
        "recoverable: its inode still gives its blocks and none is in use now (they may still have been overwritten while free)"
    data, _ = _deleted_image(journal=False)
    assert not any(said in n for n in _run(data, "ext-deleted")[1].notes)
