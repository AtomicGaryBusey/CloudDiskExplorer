"""The Linux file system readers against Linux: each tests/fixtures/kernel-NAME.img.xz was made and then read by a real
kernel (6.8, in a VM: tests/linuxvm/recipes.py says step by step), and kernel-NAME.json.xz is what it saw: every
name, time, link target, size and SHA-256. The same comparison as tests/linuxvm runs on random file systems."""

import hashlib
import io
import json
import lzma
import re
import struct
import sys
from pathlib import Path

import pytest

FREED = " (a freed entry: perhaps an earlier file with this number)"
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def differences(tmp_path, monkeypatch):
    """compared(NAME) -> [(class, path, detail)] of everything cdexp says otherwise than Linux."""
    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "log", cli.log)            # compare.open_session puts its own there: undone with this
    monkeypatch.syspath_prepend(str(FIXTURES.parent / "linuxvm"))
    import compare

    def compared(name):
        seen = json.loads(lzma.decompress((FIXTURES / f"kernel-{name}.json.xz").read_bytes()))
        data = lzma.decompress((FIXTURES / f"kernel-{name}.img.xz").read_bytes())
        assert hashlib.sha256(data).hexdigest() == seen["sha256"]
        image = tmp_path / f"{name}.img"
        image.write_bytes(data)
        return compare.compare(seen, str(image))["differences"]
    yield compared
    for module in ("compare", "filesystems"):
        sys.modules.pop(module, None)


@pytest.fixture
def analysis(tmp_path, monkeypatch):
    """run(NAME, analysis) -> (its rows, the image's bytes)."""
    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")

    def run(name, kind):
        data = lzma.decompress((FIXTURES / f"kernel-{name}.img.xz").read_bytes())
        image, out = tmp_path / f"{name}.img", tmp_path / "out.json"
        image.write_bytes(data)
        cli.main([kind, str(image), "--format", "json", "-o", str(out)])
        return [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()], data
    return run


def ext_folder(block, **options):
    from cdexp.extfix import dir_entries

    damage = []
    return list(dir_entries(block, options.pop("inodes", 100), options.pop("named", True), damage)), damage


def entry(inode, length, name, kind=1):
    return struct.pack("<IHBB", inode, length, len(name), kind) + name.ljust(length - 8, b"\0")


def of(found, *words):
    return [d for d in found if any(d[0].endswith(w) for w in words)]


def test_ext_times_before_1970_and_past_2038(differences):
    """Seconds were read as unsigned: 2^32 s too late before 1970 and in the later epochs."""
    assert of(differences("ext4"), "mtime", "atime", "ctime", "btime") == []


@pytest.mark.parametrize("name", ["ext4", "ext3", "xfs", "xfs-v4", "btrfs", "btrfs-holes", "f2fs", "erofs"])
def test_the_layers_of_an_overlay(differences, name):
    """Linux, asked for the upper layer itself, gives zeros for what is metadata only: that is all it is not agreed on."""
    found = [d for d in differences(f"overlay-{name}") if d[0] != "NOTE no atime"]      # (EROFS keeps none)
    assert {path for _, path, _ in found} == {f"/upper/{n}" for n in ("mode.txt", "owner.txt", "renamed.txt", "small.txt", "hole.bin")} \
        | {"/hand/user", "/hand/nested"} | ({"/hand/reserved"} if name == "erofs" else set())       # (EROFS reserves no block)
    assert all(kind == "LOUD contents not read" and "metadata only" in str(detail) for kind, _, detail in found)


@pytest.mark.parametrize("name", ["xfs-v4", "xfs-v5"])
def test_xfs_times_before_1970_and_no_birth_time_in_version_4(differences, name):
    """Seconds were read as unsigned, and a version 4 inode's data fork as a birth time."""
    assert of(differences(name), "mtime", "atime", "ctime", "btime", "btime only in cdexp") == []


@pytest.mark.parametrize("name", ["ext4", "xfs-v4", "xfs-v5", "f2fs", "reiserfs", "erofs"])
def test_link_target_not_utf_8_is_written_as_names_are(differences, name):
    """A name's byte E9 is shown as \\xe9; a link's target had \\uDCE9, so it did not match the name it leads to."""
    assert of(differences(name), "link target") == []


def test_ext4_inline_file_is_read_whole(differences):
    """Only the 60 bytes in i_block were read: a file of 61 to about 150 bytes came out short."""
    assert of(differences("ext4"), "contents not read", "contents") == []


@pytest.mark.parametrize("name", ["ext4", "ext4-last-inode"])
def test_ext_folders_are_listed_whole(differences, name):
    """Left out: the entry in a folder's last 12 bytes, the volume's last inode, and what an inline folder holds."""
    assert of(differences(name), "listed", "not in Linux") == []


def test_a_damaged_ext_folder_entry_costs_its_block_and_is_said():
    good = entry(12, 12, b"a") + entry(100, 12, b"last")
    assert ext_folder(good) == ([(12, b"a", 1), (100, b"last", 1)], [])
    assert ext_folder(good, inodes=99)[0] == [(12, b"a", 1)] and ext_folder(good, inodes=99)[1]
    for bad in (struct.pack("<IHBB", 5, 0, 1, 1) + b"x\0\0\0", struct.pack("<IHBB", 5, 13, 1, 1) + b"x" * 12,
                struct.pack("<IHBB", 5, 400, 1, 1) + b"x\0\0\0", struct.pack("<IHBB", 5, 12, 200, 1) + b"x\0\0\0", b"\0" * 5):
        found, damage = ext_folder(good + bad)
        assert len(found) == 2 and len(damage) == 1, bad
    assert ext_folder(entry(0, 1024, b"")) == ([], [])


def test_an_ext_folder_with_a_wiped_block_is_said_to_be_read_in_part(tmp_path, monkeypatch):
    """At an entry of length 0 the rest of the folder was dropped with no word."""
    from cdexp import cli

    data = bytearray(lzma.decompress((FIXTURES / "kernel-ext4.img.xz").read_bytes()))
    at = -1
    while (at := data.find(b"abcdefgh", at + 1)) > 0:       # /full's first name, there and in the journal
        data[at - 8:at] = struct.pack("<IHBB", 13, 0, 8, 1)
    image = tmp_path / "wiped.img"
    image.write_bytes(data)
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "log", cli.log)            # compare.open_session puts its own there: undone with this
    monkeypatch.syspath_prepend(str(FIXTURES.parent / "linuxvm"))
    import compare

    session, logged = compare.open_session(str(image))
    try:
        assert any("/full" in line and "in part" in line and "length 0" in line for line in logged), logged
        assert "/full" in json.loads(session.index.meta()["unreadable_paths"])
    finally:
        session.close()
        sys.modules.pop("compare", None)


def test_xfs_deleted_checks_what_the_inode_kept_against_the_log(analysis):
    """Freeing an inode leaves the list of extents last written in place. "second" had the inode number of "spare" and
    never got its own list written there: the row gave the blocks of "spare" as its data, free. The blocks of "old" held
    "fill" for a while and are free again: it was called free too."""
    rows, data = analysis("xfs-deleted", "xfs-deleted")
    by_name = {name: r for r in rows for name in (r.get("names") or "").split(" | ") if r.get("extents")}
    second = by_name["/d/second"]
    at = int(second["extents"].split("@")[1])
    assert second["extents"].startswith("0+5@") and data[at:at + 14] == b"second second "
    assert second["blocks_state"].startswith("free now (") and "the log's last list" in second["note"]
    # "spare" was a name of "second" too, by the number they had one after the other: the log says whose it was
    assert second["names"] == "/d/second" and "/d/spare" not in by_name
    spare, = [r for r in rows if r["names"] == "/d/spare"]
    assert spare["inode"] == second["inode"] and "another file that had this inode number" in spare["note"]
    logged, _ = analysis("xfs-deleted", "xfs-log")
    assert {r["generation"] for r in logged if r["names"] == "/d/second" and r["mode"] != "0"} == {second["generation"]}
    old = by_name["/d/old"]
    at = int(old["extents"].split("@")[1])
    assert b"old old" not in data[at:at + 9000]
    assert old["blocks_state"].startswith("used again later in the log (inode ") and "another use of them" in old["note"]
    assert old["blocks_sha256"] is None
    first = [r for r in rows if r.get("extents") and r is not second and r is not old]
    assert len(first) == 1 and first[0]["blocks_state"].startswith("free now (") and first[0]["note"] is None


def test_xfs_deleted_says_when_the_log_cannot_be_read(analysis, monkeypatch):
    from cdexp import ops

    def refuse(*_):
        raise SystemExit("this XFS volume's log is on another device")
    monkeypatch.setattr(ops, "run_xfs_log", refuse)
    rows, _ = analysis("xfs-deleted", "xfs-deleted")
    listed = [r for r in rows if r.get("extents")]
    assert len(listed) == 3 and all("may be older than the file's end" in r["note"] for r in listed)
    # nothing says whose the names left in the folder were
    assert any(f"/d/spare{FREED}" in (r["names"] or "") for r in listed) and all(
        n.endswith(FREED) for r in listed for n in (r["names"] or FREED).split(" | "))


def test_xfs_deleted_names_shared_by_two_files_of_one_number(analysis, monkeypatch):
    """The log's names are taken with their folders: the same name elsewhere is not the entry's. One that both files of
    an inode number had is this file's, and not listed as the other's too."""
    from cdexp import ops

    real = ops.run_xfs_log
    rows, _ = analysis("xfs-deleted", "xfs-deleted")
    second = next(r for r in rows if r["names"] == "/d/second")

    def names_with(change):
        def run(session, opts, log):
            result = real(session, opts, log)
            if getattr(opts, "names_of", None):
                change(opts.names_of[second["inode"]])
            return result
        monkeypatch.setattr(ops, "run_xfs_log", run)
        rows, _ = analysis("xfs-deleted", "xfs-deleted")
        return [r["names"] for r in rows if r["inode"] == second["inode"]]

    def both(names):
        _, _, *folder = names[second["generation"]][0]
        for generation in names:
            names[generation] = [(b"second", "/d/second", *folder), (b"spare", "/d/spare", *folder)]
    assert names_with(both) == ["/d/second | /d/spare"] or names_with(both) == ["/d/spare | /d/second"]

    def in_another_folder(names):
        names.clear()
        names[second["generation"]] = [(b"second", "/e/second", 999, 1)]
    said, = names_with(in_another_folder)
    assert set(said.split(" | ")) == {"/e/second", "/d/second" + FREED, "/d/spare" + FREED}

    def folder_not_known(names):
        names.clear()
        names[second["generation"]] = [(b"second", "(directory not known)/second", None, None)]
    said, = names_with(folder_not_known)
    assert set(said.split(" | ")) == {"/d/second", "/d/spare" + FREED}


def test_xfs_deleted_of_a_volume_whose_log_was_not_replayed(analysis, monkeypatch):
    """A volume copied or cut off while mounted: its free inode was an earlier file's, and the log had a later one."""
    from cdexp import ops

    real = ops.run_xfs_log
    rows, _ = analysis("xfs-deleted", "xfs-deleted")
    assert not any("not replayed" in (r["note"] or "") for r in rows)
    first = next(r for r in rows if r["names"] == "/d/first")

    def with_a_later_file(*args):
        result = real(*args)
        copy = next(r for r in real(*args).rows if r["item"] == "inode" and r["mode"] != "0")
        for state in ("committed; in the active log: replayed on the next mount",):
            result.rows = [*result.rows, {**copy, "inode": first["inode"], "generation": first["generation"] + 1,
                                          "state": state}]
        return result
    monkeypatch.setattr(ops, "run_xfs_log", with_a_later_file)
    rows, _ = analysis("xfs-deleted", "xfs-deleted")
    assert [r["names"] for r in rows if "the log, not replayed yet, has a later file" in (r["note"] or "")] == ["/d/first"]


def test_xfs_extents_text_read_back():
    from types import SimpleNamespace

    from cdexp.xfsdeleted import parse_extents

    geo = SimpleNamespace(block_size=1024, agblocks=1000, agblklog=10)
    assert parse_extents("0+5@1024; 7+1@1026048 unwritten", geo) == [(0, 1, 5, False), (7, 1024 | 2, 1, True)]
    for text in ("(a B+tree of extents: not read)", "", "0+5", "x+1@0"):
        with pytest.raises(ValueError):
            parse_extents(text, geo)


def test_btrfs_times_before_1970(differences):
    """The seconds were read as unsigned: 2^64 s too late."""
    assert [d for d in of(differences("btrfs"), "mtime", "atime", "ctime", "btime") if d[1].startswith("/times")] == []


def test_btrfs_file_made_longer_after_inline_data(differences):
    """Its 4,096 inline bytes were all that was read of 12,288: Linux reads zeros after them."""
    assert of(differences("btrfs"), "contents not read", "contents") == []


def test_btrfs_snapshot_does_not_hold_the_subvolumes_nested_in_its_source(differences):
    """/snap is a snapshot of /outer, which holds the subvolume "nested": Linux shows an empty folder at /snap/nested.
    The subvolume was listed there and not at /outer/nested."""
    found = differences("btrfs")
    assert of(found, "listed", "not in Linux", "makes up", "owner", "mode") == []


def test_ext_deleted_gives_the_files_own_modification_time(analysis):
    """Linux sets mtime as it frees a deleted file's blocks: `modified` was the deletion's (2026), not the file's."""
    rows, _ = analysis("ext4-deleted", "ext-deleted")
    gone = {r["likely_name"]: r for r in rows if (r.get("likely_name") or "").startswith("gone")}
    assert {n: r["modified"][:19] for n, r in gone.items()} == {
        f"gone{n}.txt": f"2017-07-14T02:40:0{n}" for n in range(4)}
    assert all("the deletion set the inode's own" in r["modified_from"] and r["changed"].startswith("2026-")
               for r in gone.values())


def test_ext_deleted_modification_time_not_known_without_the_journal(analysis, monkeypatch):
    from cdexp import jbd2

    monkeypatch.setattr(jbd2, "logged_blocks", lambda *_: iter(()))
    rows, _ = analysis("ext4-deleted", "ext-deleted")
    files = [r for r in rows if r.get("kind") == "file"]
    assert len(files) == 4 and all(r["modified"] is None and r["modified_from"].startswith("not known")
                                   for r in files)


def test_ext_names_without_the_filetype_feature():
    """The byte after a name's length is its file type, or without that feature whatever the block held before (Linux
    writes and reads no more than the length's low byte). It was read as the length's high byte: names came out with
    what follows them, or the folder was not listed."""
    from cdexp.extdeleted import dir_entries

    block = entry(12, 12, b"a", kind=0x6E) + entry(13, 1012, b"bcd", kind=0x78)
    assert ext_folder(block, named=False) == ([(12, b"a", 0), (13, b"bcd", 0)], [])
    found = dir_entries(block, 100, False)
    assert [(e["inode"], e["name"], e["state"], e["type"]) for e in found] == [
        (12, b"a", "live", None), (13, b"bcd", "live", None)]
    gone = entry(12, 1024, b"a", kind=0x6E)[:12] + entry(13, 1012, b"bcd", kind=0x78)      # one in the slack
    assert [(e["name"], e["state"]) for e in dir_entries(gone, 100, False)] == [(b"a", "live"), (b"bcd", "slack")]


@pytest.mark.parametrize("volume", ["ext4-reused", "ext4-reused-128"])
def test_ext_deleted_folder_is_not_named_dot(analysis, volume):
    """The folder's own block (".") was logged after the block that names it: its likely name was "." in itself."""
    rows, _ = analysis(volume, "ext-deleted")
    assert {(r["parent_dir"], r["likely_name"]) for r in rows if r.get("kind") == "directory"} == {
        ("/", "one"), ("/", "two"), ("/kept", "folder")}
    assert not any('"name":".' in (r.get("names_json") or "") for r in rows)


@pytest.mark.parametrize("volume", ["ext4-reused", "ext4-reused-128"])
def test_ext_deleted_links_target_is_not_the_cleared_inode(analysis, volume):
    """Linux clears a deleted link's target in its inode and leaves the size: it was given as ten zero bytes, with
    their SHA-256, though the journal still has the target."""
    rows, _ = analysis(volume, "ext-deleted")
    link = next(r for r in rows if r.get("likely_name") == "link")
    assert link["link_target"] == "the/target" and "the journal's copy" in link["recovery"]


def test_ext_deleted_links_target_with_a_zero_byte():
    from cdexp import extdeleted

    inode = {"mode": 0o120777, "size": 9, "flags": 0, "i_block": b"half\0\0\0\0\0" + bytes(51), "extra": b""}
    assert extdeleted.inline_data(inode) is None and extdeleted.extents(inode) == []


@pytest.mark.parametrize("volume", ["ext4-reused", "ext4-reused-128"])
def test_ext_deleted_does_not_name_a_file_after_an_earlier_one(analysis, volume):
    """/kept/never-logged.txt took the inode of /kept/old-name.txt and was made and deleted in one commit: without a
    creation time (128-byte inodes) the row said it was old-name.txt. The inode's generation tells them apart."""
    rows, _ = analysis(volume, "ext-deleted")
    last, earlier = [r for r in rows if r.get("inode") == 17]
    assert last["likely_name"] is None and last["likely_from"].startswith("none: ")
    assert earlier["likely_name"] == "old-name.txt" and earlier["earlier_file"]
    names = {(r["inode"], r["likely_name"]) for r in rows if r.get("inode") in (13, 14, 16)}
    assert names == {(13, "one"), (13, "two"), (14, "in-one.txt"), (14, "in-two.txt"), (16, "lost.bin"),
                     (16, "taker.bin")}


@pytest.mark.parametrize("volume", ["ext4-reused", "ext4-reused-128"])
def test_ext_deleted_folder_of_a_name_is_the_one_it_was_in_then(analysis, volume):
    """/two took the inode and the block of /one: /one/in-one.txt was given as /two/in-one.txt."""
    rows, _ = analysis(volume, "ext-deleted")
    assert {r["likely_name"]: r["parent_dir"] for r in rows if (r.get("likely_name") or "").startswith("in-")} == {
        "in-one.txt": "/one", "in-two.txt": "/two"}


@pytest.mark.parametrize("volume", ["ext4-reused", "ext4-reused-128"])
def test_ext_deleted_blocks_that_held_another_file_since(analysis, volume):
    """Every block was free again, so all were called recoverable: /kept/long-link gave the text of taker.bin, a later
    file that is deleted too, as its target. The journal shows who had the blocks since."""
    rows, _ = analysis(volume, "ext-deleted")
    link = next(r for r in rows if r.get("likely_name") == "long-link")
    assert link["recovery"].startswith("overwritten: 1 of 1 blocks held other data since") and not link["link_target"]
    kept = next(r for r in rows if r.get("likely_name") == "in-two.txt")
    assert kept["recovery"].startswith("recoverable")


@pytest.mark.parametrize("volume", ["ext4-reused", "ext4-reused-128"])
def test_ext_deleted_older_state_of_a_file(differences, analysis, volume):
    """/kept/grows.bin was given as it was before its list of blocks grew out of the inode: 7,168 bytes, of 15,360."""
    rows, _ = analysis(volume, "ext-deleted")
    grown = next(r for r in rows if r.get("likely_name") == "grows.bin")
    assert grown["earlier_size"] == 15_360 or grown["recovery"].startswith("an older state of the file: ")
    assert [d for d in differences(volume) if d[0].startswith("SILENT")] == []


def test_ext4_bigalloc(differences, analysis):
    """A volume whose clusters are larger than its blocks was not opened at all. Its block bitmap has a bit a cluster."""
    assert differences("ext4-bigalloc") == []
    rows, _ = analysis("ext4-bigalloc", "ext-deleted")
    gone = next(r for r in rows if r.get("likely_name") == "f3")
    assert gone["recovery"].startswith("recoverable")


def test_ext4_bigalloc_free_blocks(tmp_path):
    """Free by the bitmap: none of the blocks a file has, and as many as the superblock counts."""
    from cdexp import extdeleted, extfix, freesearch
    from dissect.extfs import ExtFS

    extfix.patch()
    data = lzma.decompress((FIXTURES / "kernel-ext4-bigalloc.img.xz").read_bytes())
    fs = ExtFS(io.BytesIO(data))
    layout = extdeleted.Layout(fs)
    free = {b for start, count in freesearch.ext_free_runs(layout, []) for b in range(start, start + count)}
    assert len(free) == struct.unpack_from("<I", data, 1024 + 12)[0]
    for name in ("d/f5", "sparse"):
        for start, count in fs.get(name).dataruns():
            assert start is None or not free & set(range(start, start + count))
            assert start is None or layout.block_in_use(start)


@pytest.mark.parametrize("volume", ["ext4-reused", "ext4-reused-128"])
def test_ext_deleted_earlier_files_data_by_the_copy_from_before_its_deletion(analysis, volume):
    """An earlier file's row was read from the journal's last copy of its inode, which the deletion had cleared: no
    size and no blocks, though the copy before it has both."""
    rows, data = analysis(volume, "ext-deleted")
    old = next(r for r in rows if r.get("likely_name") == "in-one.txt")
    assert old["earlier_file"] and old["size"] == 3000 and old["data_runs"] and old["deleted"]
    lost = next(r for r in rows if r.get("likely_name") == "lost.bin")
    at, length = map(int, lost["data_runs"].split("+"))
    assert lost["size"] == length == 40_000
    # /kept/taker.bin filled the volume after it: its blocks were taken, or its data is there
    assert lost["recovery"].startswith("overwritten: 40 of 40 blocks") or (
        lost["recovery"].startswith("recoverable") and data[at:at + length] == (b"lost " * 8000))


def test_ext_deleted_data_that_only_the_journal_has(analysis):
    """/journaled.txt (chattr +j) was deleted before its data left the journal: what its blocks held before, a part of
    taker.bin, was given as its data. taker.bin's own blocks were folders', whose copies in the journal are not its data."""
    rows, data = analysis("ext4-journaled", "ext-deleted")
    texts = {}
    for name in ("journaled.txt", "taker.bin"):
        row = next(r for r in rows if r.get("likely_name") == name)
        runs = [tuple(map(int, run.split("+"))) for run in row["data_runs"].split(";")]
        texts[name] = b"".join(data[at:at + length] for at, length in runs)
        assert hashlib.sha256(texts[name]).hexdigest() == row["sha256"] and row["recovery"].startswith("recoverable")
        assert ("5 of its blocks are read from the journal" in row["recovery"]) == (name == "journaled.txt")
    assert texts["journaled.txt"] == (b"journaled " * 500)
    piece = (b"taker " * 2731)[:1 << 14]                # the recipe writes this again and again
    assert texts["taker.bin"] == (piece * 200)[:len(texts["taker.bin"])]


def test_ext_deleted_discarded_blocks_are_said(tmp_path, analysis, monkeypatch):
    """A deleted file whose blocks hold only zeros was "recoverable", with the SHA-256 of zeros."""
    rows, data = analysis("ext4-deleted", "ext-deleted")
    row = next(r for r in rows if r.get("likely_name") == "gone2.txt")
    at, length = map(int, row["data_runs"].split("+"))
    trimmed = lzma.compress(data[:at] + bytes(length) + data[at + length:])
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "kernel-trimmed.img.xz").write_bytes(trimmed)
    monkeypatch.setitem(globals(), "FIXTURES", tmp_path / "fixtures")
    rows, _ = analysis("trimmed", "ext-deleted")
    said = {r["likely_name"]: r["recovery"][:10] for r in rows if (r.get("likely_name") or "").startswith("gone")}
    assert said == {"gone0.txt": "recoverabl", "gone1.txt": "recoverabl", "gone2.txt": "only zeros", "gone3.txt": "recoverabl"}


def test_btrfs_compressed_extent_shorter_than_its_sectors():
    """5,000 bytes compressed in two sectors, the file then made longer: Linux reads zeros up to the sectors' end (seen
    in the VM: btrfs seeds 112 and 121). Reading stopped there, or gave the next extent's data 3,192 bytes too early."""
    import zlib

    import cdexp.btrfs  # noqa: F401 - installs the decoder
    from dissect.btrfs.stream import Extent, ExtentStream

    packed = zlib.compress(b"short" * 1000).ljust(4096, b"\0")
    disk = io.BytesIO(packed + b"after" * 819 + b"!")
    stream = ExtentStream(disk, [Extent(1, 0, 0, 4096, 0, 8192), Extent(0, 0, 4096, 4096, 0, 4096)], 12_288, 4096)
    assert stream.read() == b"short" * 1000 + bytes(3192) + b"after" * 819 + b"!"
    stream = ExtentStream(disk, [Extent(1, 0, 0, 4096, 4096, 4096)], 4096, 4096)       # its second sector alone
    assert stream.read() == (b"short" * 1000)[4096:] + bytes(3192)


def test_btrfs_compressed_extent_cut_short_is_refused():
    import zlib

    import cdexp.btrfs  # noqa: F401 - installs the decoder
    from dissect.btrfs.stream import decode_extent

    whole = zlib.compress(b"".join(hashlib.sha256(bytes([n])).digest() for n in range(40)))
    assert len(decode_extent(whole + bytes(9), 1, 0, 4096)) == 128 * 1024
    with pytest.raises(ValueError, match="cut short"):
        decode_extent(whole[:-9], 1, 0, 4096)
    segment = bytes([17 + 20]) + b"y" * 20 + b"\x11\0\0"         # LZO1X: 20 bytes as they are, then the end
    data = struct.pack("<II", 8 + len(segment), len(segment)) + segment
    assert decode_extent(data.ljust(4096, b"\0"), 2, 0, 4096).rstrip(b"\0") == b"y" * 20
    with pytest.raises(ValueError, match="cut short"):
        decode_extent(struct.pack("<I", 3000) + data[4:].ljust(4092, b"\0"), 2, 0, 4096)


def test_btrfs_entry_of_a_subvolume_that_is_gone(differences):
    """/keeps, a snapshot, still names a subvolume deleted since: Linux shows an empty folder there. The whole of
    /keeps was not listed for it."""
    assert [d for d in differences("btrfs") if d[1].startswith("/keeps")] == []


def test_btrfs_subvolume_that_does_not_open_is_said(monkeypatch):
    """/outer/nested is there by the root tree but its root cannot be read (damage): said, with the folder's others."""
    from dissect.btrfs.btrfs import Btrfs

    from cdexp.btrfs import BtrfsFS

    image = lzma.decompress((FIXTURES / "kernel-btrfs.img.xz").read_bytes())
    fs = BtrfsFS(io.BytesIO(image))
    nested = {path: oid for oid, path in ((o, fs.subvolume_path(o)) for o, _, _ in fs.subvolume_items())}["/outer/nested"]
    real = Btrfs.open_subvolume

    def broken(self, objectid, parent=None):
        if objectid == nested:
            raise KeyError("no such root")
        return real(self, objectid, parent)

    monkeypatch.setattr(Btrfs, "open_subvolume", broken)
    fs = BtrfsFS(io.BytesIO(image))
    paths = {e.path for e in fs.entries()}
    assert {"/outer/o.txt", "/outer/nested", "/snap/nested", "/keeps/gone"} <= paths
    assert "/outer/nested" in fs.unreadable and not {"/outer", "/snap/nested", "/keeps/gone"} & set(fs.unreadable)


@pytest.mark.parametrize("blocks, clusters", [(0, 1), (0, 20), (0, 21), (0, 0xFFFFFFFF), (2, 1), (50, 60)])
def test_ext4_bigalloc_sizes_that_do_not_agree_are_refused(blocks, clusters):
    """The clusters of a group are its blocks divided by the ratio of the two sizes, or Linux does not mount it."""
    from cdexp import extfix
    from dissect.extfs import ExtFS

    extfix.patch()
    data = bytearray(lzma.decompress((FIXTURES / "kernel-ext4-bigalloc.img.xz").read_bytes()))
    ExtFS(io.BytesIO(data))
    struct.pack_into("<II", data, 1024 + 0x18, blocks, clusters)
    with pytest.raises(NotImplementedError):
        ExtFS(io.BytesIO(data))


def test_xfs_inode_that_cannot_be_read_does_not_lose_the_volume(tmp_path, monkeypatch):
    """After a crash an XFS folder can name an inode whose first write is still in the log. Linux (norecovery) lists
    the others; no index was made at all."""
    from types import SimpleNamespace

    from cdexp import cli

    said = []
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "log", said.append)
    image = tmp_path / "x.img"

    def listed(data):
        image.write_bytes(data)
        index = cli.Session(SimpleNamespace(disk=str(image), volume="0", rebuild=True)).index
        return {row[0]: row[1:] for row in index.db.execute("SELECT path, kind, ref, size, mtime FROM entries")}

    data = bytearray(lzma.decompress((FIXTURES / "kernel-xfs-v5.img.xz").read_bytes()))
    whole = listed(data)
    path, number = next((p, r[1]) for p, r in sorted(whole.items()) if r[0] == "file")
    at = next(i for i in range(0, len(data), 512) if data[i:i + 2] == b"IN" and
              int.from_bytes(data[i + 152:i + 160], "big") == number)
    data[at:at + 2] = b"\0\0"
    found = listed(data)
    assert set(found) == set(whole) and found[path] == ("file", number, None, None)
    assert any("the inodes of 1 entries could not be read" in line and path in line for line in said)


def test_xfs_deleted_name_in_a_merged_free_region_keeps_its_inode(analysis):
    """The mark (FFFF) and length of a free region merged since into the one before it were read as the high half of
    the inode number: "second" was a name of inode 18446474933878920260."""
    rows, _ = analysis("xfs-grown", "xfs-deleted")
    second = [r for r in rows if "/d/second" in (r.get("names") or "").split(" | ")]
    assert len(second) == 1 and second[0]["extents"] and second[0]["inode"] < 1 << 32


def test_xfs_deleted_file_longer_than_its_extents_is_said(analysis):
    """/d/grown had 5,000 bytes, then 50,000: the row gave the extents of the first with nothing said."""
    rows, _ = analysis("xfs-grown", "xfs-deleted")
    said = {r["names"]: r["note"] or "" for r in rows}
    assert "gives 50000 bytes, more than these extents reach" in said["/d/grown"]
    assert not any("more than these extents reach" in note for name, note in said.items() if name != "/d/grown")


def line(name, size):
    """What recipes.py's text() writes."""
    said = f"{name} ".encode()
    return (said * (size // len(said) + 1))[:size]


def test_reiserfs_deleted_says_whose_blocks_were_written_again_by_a_file_deleted_too(analysis):
    """"b" was written in the blocks of "a2" and deleted: "a2" was given with the bytes of "b" and nothing said."""
    rows, data = analysis("reiserfs-reused", "reiserfs-deleted")
    rows = {r["name"]: r for r in rows}
    assert rows["b"]["sha256"] == hashlib.sha256(b"B" * 53_248).hexdigest() and rows["b"]["reused_by"] is None
    assert rows["a2"]["sha256"] is None and rows["a2"]["live_overlap"] is False         # those bytes are "b"'s
    at, length = map(int, rows["a2"]["data_runs"].split("+"))
    assert data[at:at + length] == b"B" * 40_960
    assert rows["a2"]["reused_by"] == f"object {rows['b']['object']} (b), deleted too"


ZEROS = ("only zeros: its blocks were discarded (TRIM), never written, zero-filled when used again, or the file held "
         "zeros; ")


def test_deleted_f2fs_files_whose_blocks_were_discarded_are_said_to_read_as_zeros(analysis):
    """Linux discards a deleted file's blocks where F2FS is mounted with it on, as here: the SHA-256 of zeros came with nothing said."""
    rows = {r["path"]: r for r in analysis("f2fs-discarded", "f2fs-deleted")[0]}
    assert rows["/lines"]["sha256"] == hashlib.sha256(bytes(60_000)).hexdigest()
    assert rows["/lines"]["data"].startswith(ZEROS + "60000 of 60000 bytes named")
    assert rows["/tiny"]["sha256"] == hashlib.sha256(b"tiny").hexdigest()
    assert rows["/tiny"]["data"] == "inline: held in the inode copy"


def test_a_deleted_compressed_f2fs_file_is_not_called_inline_and_one_that_no_longer_decompresses_is_said(
        analysis, tmp_path, capsys):
    from cdexp import cli
    from cdexp.f2fs import BLOCK, F2fsFS, _Cluster

    rows, data = analysis("f2fs-discarded", "f2fs-deleted")
    row = next(r for r in rows if r["path"] == "/packed/lines")
    text = b"".join(b"line %07d\n" % n for n in range(200_000 // 13 + 1))[:200_000]
    assert row["sha256"] == hashlib.sha256(text).hexdigest() and row["live_overlap"] is False
    assert row["data"] == ("200000 of 200000 bytes named by the inode copy and the nodes still its own (196608 in "
                           "compressed clusters, whose blocks data_runs leave out)")
    fs = F2fsFS(io.BytesIO(data))
    item = next(i for i in fs.history() if i["nid"] == row["node_id"])
    cluster = [p[3] for p in fs.history_pieces(item)[0] if isinstance(p[3], _Cluster)][3]
    trimmed = bytearray(data)
    for block in cluster.blocks:
        trimmed[block * BLOCK:(block + 1) * BLOCK] = bytes(BLOCK)
    (tmp_path / "trimmed.img").write_bytes(trimmed)
    capsys.readouterr()
    cli.main(["f2fs-deleted", str(tmp_path / "trimmed.img"), "--format", "json"])
    rows = {r["path"]: r for r in map(json.loads, capsys.readouterr().out.splitlines())}
    assert len(rows) == 3 and rows["/packed/lines"]["sha256"] is None
    assert "; not read: inode 5, the cluster at byte 49152: its blocks hold only zeros" in rows["/packed/lines"]["data"]


def test_a_deleted_reiserfs_file_whose_blocks_are_zeros_is_said_to(analysis, tmp_path, capsys):
    from cdexp import cli

    rows, data = analysis("reiserfs-reused", "reiserfs-deleted")
    at, length = map(int, next(r for r in rows if r["name"] == "b")["data_runs"].split("+"))
    trimmed = tmp_path / "trimmed.img"
    trimmed.write_bytes(data[:at] + bytes(length) + data[at + length:])
    capsys.readouterr()
    cli.main(["reiserfs-deleted", str(trimmed), "--format", "json"])
    rows = {r["name"]: r for r in map(json.loads, capsys.readouterr().out.splitlines())}
    assert rows["b"]["sha256"] == hashlib.sha256(bytes(length)).hexdigest()
    assert rows["b"]["data"] == ZEROS + f"{length} of {length} bytes named by the logged items"
    assert rows["a2"]["sha256"] is None and not rows["a2"]["data"].startswith("only zeros")     # another file's


def test_a_deleted_reiserfs_files_holes_are_not_called_unknown(analysis):
    """Its items name the holes too: "the rest: no logged item names it" was said of them."""
    row, = analysis("reiserfs-holes", "reiserfs-deleted")[0]
    assert row["data"] == "8192 of 86016 bytes named by the logged items (77824 bytes in holes)"
    assert row["sha256"] == hashlib.sha256(b"first" + bytes(81_915) + b"last" * 1024).hexdigest()


def test_reiserfs_blocks_only_a_logged_node_had_since_keep_their_hash():
    """As in ext-deleted: a node the journal shows may never have been written in place; the tree's own are."""
    from types import SimpleNamespace

    import cdexp.ops  # noqa: F401 - first: linuxfs and ops import each other
    from cdexp.analyses.linuxfs import _reiserfs_reused

    def found(objectid, *blocks):
        return {"object": (2, objectid), "name": f"f{objectid}", "blocks": blocks}
    items = [found(3, (100, 4, 7)), found(4, (200, 4, 7)), found(5, (300, 4, 7)), found(6, (302, 1, 9)),
             found(7, (400, 4, 7))]
    fs = SimpleNamespace(node_copies=[(8, 101), (8, 203), (8, 301), (6, 401)], tree_nodes=[203])
    tree = "the file system's own tree"
    assert _reiserfs_reused(fs, items) == ([(tree, False), (tree, True), ("object 2/6 (f6), deleted too", True),
                                            (None, False), (None, False)], True)


def test_f2fs_deleted_says_whose_blocks_were_written_again(analysis):
    """49 files written round a small volume's log, each deleted: 39 were given with the bytes of a later one."""
    rows = analysis("f2fs-reused", "f2fs-deleted")[0]
    sizes = {"o": 1 << 20, "n": 1 << 20, "l": 300_000}
    whole = {r["name"]: r["sha256"] == hashlib.sha256(line(r["name"], sizes[r["name"][0]])).hexdigest() for r in rows}
    assert len(rows) == 49 and sum(whole.values()) == 10
    assert whole == {r["name"]: r["reused_by"] is None for r in rows}
    assert whole == {r["name"]: r["sha256"] is not None for r in rows}       # no hash of the later one's bytes
    said = {r["name"]: r["reused_by"] for r in rows}
    nodes = {r["name"]: r["node_id"] for r in rows}
    assert said["old2"] == said["new2"] == f"node {nodes['new38']} (new38, deleted too)"


def f2fs(name):
    from cdexp.f2fs import F2fsFS

    data = bytearray(lzma.decompress((FIXTURES / f"kernel-{name}.img.xz").read_bytes()))
    return data, F2fsFS(io.BytesIO(data))


def test_f2fs_block_owners_from_the_summaries_and_the_checkpoint():
    data, fs = f2fs("f2fs-reused")
    found = {f["name"]: f for f in fs.history()}
    last = found["last"]
    held = struct.unpack_from("<74I", last["inode"]["raw"], last["inode"]["first"])
    assert [fs.block_owner(b) for b in held] == [(last["nid"], i) for i in range(74)]
    assert fs.block_owner(last["block"]) == "node"
    assert fs.block_owner(0) is None and fs.block_owner(fs.sb["block_count"] + 5) is None
    # a summary of zeros, or one past the volume's end, says nothing
    segment = (struct.unpack_from("<I", found["old7"]["inode"]["raw"], found["old7"]["inode"]["first"])[0]
               - fs.sb["main_blkaddr"]) // 512
    at = (fs.sb["ssa_blkaddr"] + segment) * 4096
    data[at:at + 4096] = bytes(4096)
    _, blank = f2fs("f2fs-reused")
    blank.fh = io.BytesIO(data)
    assert blank.block_owner(fs.sb["main_blkaddr"] + segment * 512) is None
    blank.sb = {**blank.sb, "ssa_blkaddr": fs.sb["block_count"]}
    blank._summaries.clear()
    assert blank.block_owner(fs.sb["main_blkaddr"] + segment * 512) is None


def test_f2fs_files_that_had_one_inode_number_after_the_other_are_told_apart():
    """The summaries know node numbers only: blocks that two found files of one number both name are the later one's."""
    _, fs = f2fs("f2fs-reused")
    first = next(f for f in fs.history() if f["name"] == "last")
    second = {**first, "name": "later", "cp_version": first["cp_version"] + 1,
              "inode": {**first["inode"], "generation": first["inode"]["generation"] + 1}}
    key = (first["nid"], first["inode"]["generation"])
    assert fs.later_with_its_number([first, second]) == {key: second}
    assert fs.later_with_its_number([first]) == {}


def test_a_reiserfs_journal_copy_counts_as_a_node_only_when_it_is_one():
    from cdexp.reiserfs import ReiserFS

    fs = ReiserFS(io.BytesIO(lzma.decompress((FIXTURES / "kernel-reiserfs-reused.img.xz").read_bytes())))
    fs.history()
    root = fs.block(fs.sb["root_block"])
    assert fs._is_node(root) and fs.node_copies and fs.tree_nodes
    assert not fs._is_node(b"A" * 4096) and not fs._is_node(bytes(4096))
    assert not fs._is_node(struct.pack("<3H", 2, 3, 0) + bytes(4090))       # children of block 0
    assert not fs._is_node(struct.pack("<3H", 1, 100, 0) + b"\xff" * 4090)  # items outside it


def test_a_large_compressed_f2fs_file_is_read_as_linux_reads_it(differences):
    """A compressed file's nodes keep whole clusters of addresses (1016 of 1018, by fours): past the inode's own every
    cluster was put together from its neighbours' blocks too, and the wrong bytes were given with no warning."""
    assert of(differences("f2fs-compressed"), "contents", "contents not read") == []


def test_f2fs_addresses_of_a_compressed_file_by_cluster_size():
    """Those of an indirect node are node numbers, all 1018 of them used; an inode of fewer than a cluster has none."""
    _, fs = f2fs("f2fs-compressed")
    entry = next(e for e in fs.entries() if e.name == "big.txt")
    raw = bytearray(fs.node(entry.ref))
    here = {}
    for log_cluster in (2, 4, 8, 1, 9, 255):        # the last three: not a cluster F2FS has
        struct.pack_into("<B", raw, 360 + 33, log_cluster)
        ino = fs.parse_inode(entry.ref, bytes(raw))
        here[log_cluster] = ino["addrs"], ino["addrs_per_block"]
        assert ino["inline_size"] == fs.inode(entry.ref)["inline_size"]
    whole = here[1][0]
    assert here == {2: (whole // 4 * 4, 1016), 4: (whole // 16 * 16, 1008), 8: (whole // 256 * 256, 768),
                    1: (whole, 1018), 9: (whole, 1018), 255: (whole, 1018)}
    struct.pack_into("<B", raw, 360 + 33, 2)
    nodes = []
    fs._node_addresses = lambda nid, depth, count, owner, seen, per_block: nodes.append((depth, count, per_block)) or []
    ino = fs.parse_inode(entry.ref, bytes(raw))
    list(fs._addresses(ino, ino["addrs"] + 2 * 1016 + 2 * 1016 * 1018 + 8))
    assert nodes == [(0, 1016, 1016)] * 2 + [(1, 1016 * 1018, 1016)] * 2 + [(2, 8, 1016)]


def test_f2fs_deleted_gives_a_files_last_state(analysis):
    """Eight files each written eight times and deleted. The footer's checkpoint version has the checkpoint's CRC in its
    high 32 bits: compared whole, any of the eight states came first (the fourth, 24,000 bytes of 48,000)."""
    rows = {r["name"]: r for r in analysis("f2fs-copies", "f2fs-deleted")[0]}
    assert sorted(rows) == list("abcdefgh")
    assert {n: (r["size"], r["sha256"]) for n, r in rows.items()} == {
        n: (48_000, hashlib.sha256(line(f"{n}8", 48_000)).hexdigest()) for n in "abcdefgh"}


def test_f2fs_copies_of_one_checkpoint_version_go_by_the_logs_order():
    from cdexp.f2fs import F2fsFS

    last = F2fsFS._last_written
    assert last({3: 1600, 9: 4700}, 5, {(5, 3): 9}) == 4700
    assert last({3: 1600, 9: 4700}, 5, {(5, 9): 3}) == 1600                 # the log went on to a lower segment
    assert last({3: 1600, 9: 4700}, 5, {(5, 9): 6, (5, 6): 3}) == 1600      # through another
    assert last({3: 1600, 9: 4700}, 5, {(4, 9): 3}) == 4700                 # another version's way says nothing
    assert last({3: 1600, 9: 4700}, 5, {(5, 9): 3, (5, 3): 9}) in (1600, 4700)      # a loop ends
    assert last({1: 600, 2: 1100, 3: 1600}, 5, {(5, n): n + 1 for n in range(4, 9999)} | {(5, 3): 1, (5, 1): 2}) == 1100


def test_f2fs_two_copies_of_one_version_in_one_segment():
    """The later of them is the higher: here the last copy of "a" is given the version of the one before it."""
    data, fs = f2fs("f2fs-copies")
    found = next(f for f in fs.history() if f["name"] == "a")
    older = [at for at in range(fs.sb["main_blkaddr"] * 4096, len(data), 4096)
             if struct.unpack_from("<II", data, at + 4072) == (found["nid"],) * 2 and at != found["block"] * 4096]
    for at in older:
        data[at + 4084:at + 4092] = data[found["block"] * 4096 + 4084:found["block"] * 4096 + 4092]
    again = next(f for f in fs.history() if f["name"] == "a")
    assert len(older) >= 2 and again["block"] == max(found["block"], *(at // 4096 for at in older))


def test_f2fs_times_before_1970_and_in_its_first_second(differences):
    """Seconds were read as unsigned (a time before 1970 came out in the year 584 billion), and 0 seconds with some
    nanoseconds as no time."""
    assert of(differences("f2fs"), "mtime", "atime", "ctime", "btime", "no mtime", "no atime") == []


def test_f2fs_with_a_large_nat_bitmap_opens(differences):
    """mkfs.f2fs -i: the checkpoint's checksum is before the bitmap and covers it too. Such a volume was not opened."""
    assert differences("f2fs-large-nat") == []


def test_f2fs_checkpoint_checksum_covers_the_bytes_after_it():
    from cdexp.f2fs import _checkpoint_sound

    _, fs = f2fs("f2fs-large-nat")
    raw = bytearray(fs.block(fs.cp["start"]))
    at, = struct.unpack_from("<I", raw, 164)
    assert at == 192 and _checkpoint_sound(raw)
    for byte in (0, 100, 193, 300, 4095):
        assert not _checkpoint_sound(raw[:byte] + bytes([raw[byte] ^ 1]) + raw[byte + 1:]), byte
    for bad in (0, 191, 4093, 0xFFFFFFFF):
        struct.pack_into("<I", raw, 164, bad)
        assert not _checkpoint_sound(raw)


def test_f2fs_files_synced_after_the_checkpoint_are_said_and_not_called_deleted(differences, analysis):
    """Linux puts them in place when it mounts the volume. Nothing said so, and f2fs-deleted called a new one deleted."""
    assert differences("f2fs-synced") == []
    _, fs = f2fs("f2fs-synced")
    assert sorted(name for name, _ in fs.synced_after.values()) == ["after", "changed"]
    said, = [p for p in fs.problems if "synced after the last checkpoint" in p]
    assert "2 file(s)" in said and "after" in said and "changed" in said
    rows = {r["name"]: r for r in analysis("f2fs-synced", "f2fs-deleted")[0]}
    assert {n: r["state"] for n, r in rows.items()} == dict.fromkeys(
        ("after", "changed"), "not deleted: synced after the last checkpoint")
    assert rows["after"]["sha256"] == hashlib.sha256(line("after", 5000)).hexdigest()
    assert rows["changed"]["sha256"] == hashlib.sha256(b"two and more").hexdigest()


def test_f2fs_log_after_the_checkpoint_is_followed_only_while_it_is_the_checkpoints():
    """From block to block, each of the checkpoint's version and CRC, and no block twice."""
    from cdexp.f2fs import F2fsFS

    data, fs = f2fs("f2fs-synced")
    after = next(f for f in fs.history() if f["name"] == "after")["block"] * 4096
    for at, form, value in ((after + 4084, "<I", 99), (after + 4088, "<I", 99), (after + 4080, "<I", 0)):
        changed = bytearray(data)       # another version, another CRC, no fsync
        struct.pack_into(form, changed, at, value)
        names = [name for name, _ in F2fsFS(io.BytesIO(changed)).synced_after.values()]
        assert "after" not in names, at
    for onward in (after // 4096, 0, 0xFFFFFFFF):           # itself, a block of no log, one outside the volume
        changed = bytearray(data)
        struct.pack_into("<I", changed, after + 4092, onward)
        assert "after" in [name for name, _ in F2fsFS(io.BytesIO(changed)).synced_after.values()]


def test_reiserfs_deleted_does_not_mix_a_files_items_of_different_times(analysis):
    """40 small files whose items the tree split and joined again as others came and went: for three of them a part of an
    older split was laid over the newest item, and more bytes were said to be named than the file has."""
    rows = {r["name"]: r for r in analysis("reiserfs-moved", "reiserfs-deleted")[0]}
    size = {f"{n:02}": 1000 + 90 * n for n in range(40)}
    assert {n: (r["size"], r["sha256"]) for n, r in rows.items()} == {
        n: (z, hashlib.sha256(line(f"small{int(n)}", z)).hexdigest()) for n, z in size.items()}
    assert {n: r["data"] for n, r in rows.items()} == {
        n: f"{z} of {z} bytes named by the logged items" for n, z in size.items()}


def test_reiserfs_newer_items_come_first_and_older_ones_fill_what_they_leave():
    import random

    from cdexp.reiserfs import TYPE_DIRECT, TYPE_INDIRECT, ReiserFS, _first_of

    assert _first_of([]) == [] and _first_of([(5, 5), (-3, 4), (9, 2)]) == []
    assert _first_of([(10, 20), (0, 30), (25, 40)]) == [(1, 0, 10), (0, 10, 20), (1, 20, 30), (2, 30, 40)]
    chance = random.Random(3)
    for _ in range(200):
        spans = [(lo := chance.randrange(40), lo + chance.randrange(1, 20)) for _ in range(chance.randrange(1, 9))]
        want = {at: min(n for n, (lo, hi) in enumerate(spans) if lo <= at < hi) for at in range(60)
                if any(lo <= at < hi for lo, hi in spans)}
        got = _first_of(spans)
        assert {at: n for n, lo, hi in got for at in range(lo, hi)} == want
        assert sum(hi - lo for _, lo, hi in got) == len(want) and got == sorted(got, key=lambda p: p[1])
    fs = object.__new__(ReiserFS)
    fs.block_size, fs.sb = 4096, {"block_count": 100}
    newer = (4097, TYPE_DIRECT, b"tail" * 25, None)
    older = (1, TYPE_INDIRECT, struct.pack("<3I", 7, 8, 0), None)
    assert fs._pieces((2, 9), 12_000, [newer, older]) == [
        (0, 4096, 7 * 4096, None), (4096, 100, None, b"tail" * 25), (4196, 3996, 8 * 4096 + 100, None),
        (8192, 3808, None, None)]
    assert fs._pieces((2, 9), 4, [newer, older]) == [(0, 4, 7 * 4096, None)]
    assert fs._pieces((2, 9), 9000, [(0, TYPE_DIRECT, b"x", None), (1 << 60, TYPE_DIRECT, b"x", None),
                                     (1, TYPE_INDIRECT, b"\1\2", None)]) == []


def reiserfs(name):
    from cdexp.reiserfs import ReiserFS

    data = bytearray(lzma.decompress((FIXTURES / f"kernel-{name}.img.xz").read_bytes()))
    return data, ReiserFS(io.BytesIO(data))


def test_reiserfs_files_only_in_a_journal_to_replay_are_said_and_not_called_deleted(differences, analysis):
    """Taken while mounted. Nothing said that Linux shows other files, and reiserfs-deleted called the new ones deleted."""
    assert differences("reiserfs-cut") == []            # as Linux shows it with no replay
    _, fs = reiserfs("reiserfs-cut")
    assert {"/before", "/gone"} == {e.path for e in fs.entries() if "reiserfs_priv" not in e.path}
    said, = [p for p in fs.problems if "not in place yet" in p]
    assert f"{len(fs.pending)} block(s)" in said
    rows = {r["name"]: r for r in analysis("reiserfs-cut", "reiserfs-deleted")[0]}
    assert {rows[n]["found_in"] for n in ("after", "small")} == {"journal, not replayed yet: not deleted"}
    assert rows["after"]["sha256"] == hashlib.sha256(line("after", 5000)).hexdigest()


@pytest.mark.parametrize("name", ["reiserfs", "reiserfs-moved", "reiserfs-reused"])
def test_a_reiserfs_unmounted_has_nothing_to_replay(name):
    _, fs = reiserfs(name)
    fs.entries()
    assert fs.pending == {} and fs.problems == []


def test_reiserfs_journal_is_followed_only_while_its_transactions_go_on():
    data, fs = reiserfs("reiserfs-cut")
    fs.entries()
    whole = len(fs.pending)
    header = (fs.sb["journal_block"] + fs.sb["journal_size"]) * 4096
    last, offset, mount = struct.unpack_from("<3I", data, header)
    first = (fs.sb["journal_block"] + offset) * 4096
    length, = struct.unpack_from("<I", data, first + 4)
    assert whole and last and struct.unpack_from("<I", data, first)[0] == last + 1

    def pending(*changes):
        from cdexp.reiserfs import ReiserFS

        changed = bytearray(data)
        for at, value in changes:
            struct.pack_into("<I", changed, at, value)
        other = ReiserFS(io.BytesIO(changed))
        other.entries()
        other.history()
        return len(other.pending)
    for what in ((first, last + 9), (first + 4, 0), (first + 4, 0xFFFFFFFF), (first + 8, mount + 1),
                 (first + 4096 * (length + 1), 7), (header, last + 1), (header + 8, mount + 1)):
        assert pending(what) == 0, what
    assert pending((first + 12, 0xFFFFFFFF)) <= whole           # a block outside the volume
    assert pending((header, 0), (header + 4, 0), (header + 8, 0)) >= 0


def test_erofs_times_before_1970(differences):
    """Seconds were read as unsigned: a time before 1970 came out in the year 584 billion."""
    assert of(differences("erofs"), "mtime", "ctime", "btime", "no mtime") == []


@pytest.mark.parametrize("name", ["erofs-512-deflate", "erofs-1k-lz4", "erofs-2k-lz4"])
def test_erofs_compressed_files_on_blocks_below_4_kib(differences, name):
    """Logical clusters are counted in blocks, not in 4 KiB: every such file was refused."""
    assert of(differences(name), "contents", "contents not read", "size") == []


def test_erofs_damaged_cluster_sizes_are_refused_or_read_never_more():
    """The map header's cluster bits changed: another size, or an error of this reader's."""
    from cdexp.erofs import COMPRESSED_FULL, ErofsError, ErofsFS

    data = bytearray(lzma.decompress((FIXTURES / "kernel-erofs-1k-lz4.img.xz").read_bytes()))
    fs = ErofsFS(io.BytesIO(data))
    entry = next(e for e in fs.entries() if e.name == "a")
    ino = fs.inode(entry.ref)
    assert ino["layout"] == COMPRESSED_FULL
    header = -(-ino["tail_at"] // 8) * 8
    assert fs.read_all(ino) == b"".join(b"line %07d\n" % n for n in range(180_000 // 13 + 1))[:180_000]
    for bits in range(1, 8):
        data[header + 7] = data[header + 7] & 0xF8 | bits
        try:
            got = fs.read_all(ino)
        except ErofsError:
            continue
        assert len(got) == 180_000


def test_jffs2_folder_times(differences):
    """A name made or removed writes no inode node: the folder's times are in the entry."""
    assert of(differences("jffs2"), "mtime", "ctime", "atime", "contents", "not opened") == []


def test_reiserfs_deleted_gives_no_file_a_later_folder_with_the_key_of_its_own(analysis):
    """/new was given the key of the deleted /old: /old's files were listed in it."""
    rows = {r["name"]: r for r in analysis("reiserfs-numbers", "reiserfs-deleted")[0]}
    assert len(rows) == 8 and len({rows[f"a{n}"]["parent_object"] for n in range(4)}) == 1
    for n in range(4):
        gone, kept = rows[f"a{n}"], rows[f"k{n}"]
        assert gone["path"] == f"(folder {gone['parent_object']})/a{n}"
        assert gone["name_note"] == "its folder is deleted: the live folder with that key is a later one"
        assert (kept["path"], kept["name_note"]) == (f"/kept/k{n}", None)


def test_xfs_log_does_not_say_a_blocks_data_is_the_files(analysis):
    """/first's blocks were free, and held /second's data: the row said "free" and gave the hash with no warning. The
    log has nothing of /second's data. /victim's were an attribute's for a while: that it has."""
    rows, data = analysis("xfs-log", "xfs-log")
    copies = {r["names"]: r for r in rows if r["item"] == "inode" and r["extents"]}
    first, victim = copies["/first"], copies["/victim"]
    at = int(first["extents"].split("@")[1])
    assert data[at:at + 7] == b"second " and first["sha256"] == hashlib.sha256(data[at:at + 9000]).hexdigest()
    assert first["blocks_state"] == "free now (they may still have been overwritten while free, " \
        "and the file may have been changed after this copy)"
    at = int(victim["extents"].split("@")[1])               # and the blocks say so themselves
    assert data[at + 8:at + 10] == b"\x3b\xee"              # xfs_attr3_leafblock
    assert re.fullmatch(r"free now[^;]*; by their own headers, 9 of 9 blocks are extended attributes of inode \d+ "
                        r"\(the first\): used again since, or the file's own data made to look so", victim["blocks_state"])
    assert victim["sha256"] == hashlib.sha256(data[at:at + victim["size"]]).hexdigest()
    deleted, _ = analysis("xfs-log", "xfs-deleted")         # and xfs-deleted says it as xfs-log does
    same = next(r for r in deleted if r["inode"] == victim["inode"])
    assert same["blocks_state"] == victim["blocks_state"] and same["blocks_sha256"] and same["note"]


def test_ext_deleted_blocks_used_as_metadata_since(analysis):
    """/victim's blocks held other files' attributes for a while: called "overwritten", as if by another file."""
    rows, data = analysis("ext4-metadata", "ext-deleted")
    victim = next(r for r in rows if r.get("likely_name") == "victim")
    assert victim["recovery"].startswith("free now, but used again later in the journal (as metadata: ")
    start, length = map(int, victim["data_runs"].split("+"))
    assert victim["sha256"] == hashlib.sha256(data[start:start + length]).hexdigest()
    for name in ("ext4-reused", "ext4-reused-128"):         # blocks another file had since: no hash
        rows, _ = analysis(name, "ext-deleted")
        taken = [r for r in rows if (r.get("recovery") or "").startswith("overwritten: ")]
        assert taken and not any(r["sha256"] for r in taken) and any(r["data_runs"] for r in taken)


def test_xfs_log_entry_in_a_joined_free_region_names_no_later_file(analysis):
    """Three files deleted from /d, the one in the middle last: its entry still looks live. /later1 has its number."""
    rows, _ = analysis("xfs-log", "xfs-log")
    names = {r["inode"]: r["names"] for r in rows if r["item"] == "inode" and "/later" in (r["names"] or "")}
    assert sorted(names.values()) == ["/later0", "/later1", "/later2"]
    entries = [r["entries"] for r in rows if r["item"] == "directory block" and r["entries"]]
    assert f"a longer name 13 -> {next(i for i, n in names.items() if n == '/later1')} (freed)" in entries[-1]


def test_xfs_log_names_from_before_the_inodes_first_copy(analysis, monkeypatch):
    """The same log with its older part gone, as when it has gone round: whose the old entries were is not known."""
    from cdexp import xfslog as L

    rows, _ = analysis("xfs-log", "xfs-log")
    later = {r["names"]: r["lsn"] for r in reversed(rows) if (r["names"] or "").startswith("/later")}
    cut = min(int(lsn.split(":")[1]) for lsn in later.values())
    real, keep = L.events, {}

    def without(kinds):
        def events(xlog, recs, notes):
            for event in real(xlog, recs, notes):
                trans = event[1]
                if event[0] in ("start", "end") or trans.lsn & 0xFFFFFFFF >= cut or \
                        L.item_type(event[2], L.byte_order(trans)) not in kinds:
                    yield event
        return events

    def names():
        rows, _ = analysis("xfs-log", "xfs-log")
        return {n: r["names"] for r in rows if r["item"] == "inode" and r["mode"] != "0"
                for n in ("/later0", "/later1", "/a longer name 20", "/first") if n in (r["names"] or "").replace("/d", "")}

    monkeypatch.setattr(L, "events", without({L.LI_BUF, L.LI_INODE}))       # only the freed entries are left
    found = names()
    assert found["/later0"] == "/later0 | /d/a longer name 12" + FREED
    assert found["/later1"] == "/later1 | /d/a longer name 13" + FREED

    # the live entries too, and each folder's old copies, but not the files': a file made by then keeps its name
    real_item = L.inode_item
    monkeypatch.setattr(L, "events", real)
    folder = next(r["inode"] for r in rows if r["item"] == "directory block")
    numbers = {r["inode"]: r["names"] for r in rows if r["item"] == "inode" and r["names"] in later}
    seen = set()

    def late(regions, order, geo):
        copy = real_item(regions, order, geo)
        if copy and copy["inode"] != folder and copy["size"] == 0 and copy["mode"] == 0o100644 \
                and "attribute_extents" not in copy or copy and copy["inode"] in numbers and not copy["mode"]:
            seen.add(copy["inode"])
            return None
        return copy
    monkeypatch.setattr(L, "inode_item", late)
    found = names()
    assert set(numbers) <= seen
    assert found["/later0"] == "/later0 | /d/a longer name 12" + FREED
    assert found["/a longer name 20"] == "/d/a longer name 20"

    # only the freeing of the number's last file is left of its inode: "a longer name 15" was the first one's
    gone = next(r["inode"] for r in rows if r["names"] == "/d/a longer name 15" and r["mode"] != "0")
    last = [r["generation"] for r in rows if r["inode"] == gone and r["mode"] == "0"][-1]

    def freed(regions, order, geo):
        copy = real_item(regions, order, geo)
        return None if copy and copy["inode"] == gone and (copy["mode"] or copy["generation"] != last) else copy
    monkeypatch.setattr(L, "inode_item", freed)
    left, _ = analysis("xfs-log", "xfs-log")
    said = {r["names"] for r in left if r["item"] == "inode" and r["inode"] == gone}
    assert said and all("/d/a longer name 15" + FREED in n for n in said)


@pytest.mark.parametrize("name", ["xfs-folders", "xfs-folders-v4"])
def test_xfs_paths_are_the_folders_at_the_time(analysis, name):
    """A folder that was renamed gave its files its first name by the alphabet, or its name now: "/aend/moved" and
    "/gone1/x" never were, or were no longer, the files' paths (54 files of 240 random volumes)."""
    rows, _ = analysis(name, "xfs-log")
    said = {r["inode"]: r["names"] for r in rows if r["item"] == "inode"}
    assert sorted(n for n in said.values() if n) == [
        "/aend | /new | /zold", "/aend/in", "/aend/in/deep", "/aend/late", "/aend/stays", "/gone1 | /gone2", "/gone2/x",
        "/moved | /zold/moved", "/other"]
    zold = next(i for i, n in said.items() if n == "/aend | /new | /zold")
    listed = [r["directory"] for r in rows if r["inode"] == zold and r["directory"]]
    assert list(dict.fromkeys(listed)) == ["/zold", "/new", "/aend"]            # each copy with the path of its time
    rows, _ = analysis(name, "xfs-deleted")
    assert {r["names"] for r in rows} == {"/aend/in/deep", "/aend/late", "/aend/stays", "/gone2/x",
                                          "/moved | /zold/moved"}


@pytest.mark.parametrize("name", ["xfs-folders", "xfs-folders-v4"])
def test_xfs_log_folder_it_does_not_place_is_said(analysis, monkeypatch, name):
    """The root's older copies gone from the log: "zold" is first in it with "other", or only with its new name."""
    from cdexp import xfslog as L

    rows, _ = analysis(name, "xfs-log")
    root = next(r["inode"] for r in rows if r["directory"] == "/")
    zold = next(r["inode"] for r in rows if r["names"] == "/aend | /new | /zold")
    real = L.inode_item

    def moved_with(first):
        """The names of "moved", with the root's copies in the log only from the one that has an entry `first`."""
        monkeypatch.setattr(L, "inode_item", lambda regions, order, geo: None if (copy := real(regions, order, geo)) and
                            copy["inode"] == root and first not in {e["name"] for e in copy.get("entries", ())} and
                            not any(e["name"] == b"aend" for e in copy.get("entries", ())) else copy)
        rows, _ = analysis(name, "xfs-log")
        return next(r["names"] for r in rows if "moved" in (r["names"] or ""))
    # "other" was made while the folder was "zold", and the folder's inode was not changed with it: it was "zold" before
    assert moved_with(b"other") == "/moved | /zold/moved"
    # the first entry left is of its rename: what it was called before is not in the log
    assert moved_with(b"new") == f"(directory inode {zold}, now /aend: where it was then is not known)/moved | /moved"


def test_xfs_log_version_4_file_with_only_its_deletion_logged(analysis, monkeypatch):
    """A version 4 inode keeps no creation time, so nothing says that an older entry was that file's: it is marked."""
    from cdexp import xfslog as L

    rows, _ = analysis("xfs-folders-v4", "xfs-log")
    late = next(r["inode"] for r in rows if r["names"] == "/aend/late")
    assert all(r["created"] is None for r in rows)
    real = L.inode_item
    monkeypatch.setattr(L, "inode_item", lambda regions, order, geo: None if (copy := real(regions, order, geo)) and
                        copy["inode"] == late and copy["mode"] else copy)
    rows, _ = analysis("xfs-folders-v4", "xfs-log")
    only, = [r for r in rows if r["inode"] == late]
    assert only["mode"] == "0" and only["names"] == "/new/late" + FREED
    rows, _ = analysis("xfs-folders-v4", "xfs-deleted")
    assert next(r["names"] for r in rows if r["inode"] == late) is None


def _xfs_two_names(rows):
    """{a deleted file of the volume: its row}: by the inode numbers that the six files and the seventh had."""
    return {name: next(r for r in rows if r["inode"] == inode and r["extents"])
            for name, inode in (("new", 67), ("old1", 68), ("old2", 69), ("old3", 70), ("old4", 71), ("old5", 72))}


def test_xfs_deleted_files_that_name_the_same_blocks(analysis):
    """"new" took the inode of old0 and the blocks of old0, old1 and a part of old2, and was deleted too; the log has none
    of it. Every sector says whose it is (tests/fixtures/make-xfs-named-by-two.py)."""
    rows, data = analysis("xfs-named-by-two", "xfs-deleted")
    files = _xfs_two_names(rows)

    def held(row):
        first, count, at = (int(n) for n in re.fullmatch(r"(\d+)\+(\d+)@(\d+)", row["extents"]).groups())
        assert first == 0
        return data[at:at + count * 1024]
    for name, row in files.items():
        whole = b"".join((b"%s:%06d;" % (name.encode(), n)).ljust(512, b".") for n in range(len(held(row)) // 512))
        if name in ("old1", "old2"):
            assert held(row) != whole and row["blocks_sha256"] is None and row["file_type"] is None
            assert row["blocks_state"] == ("not known to be the file's blocks: they are free now, and inode 67, a file deleted "
                                           f"{files['new']['deleted']}, names some of them too")
        else:
            assert held(row) == whole and row["blocks_sha256"] == hashlib.sha256(whole).hexdigest()
            assert row["blocks_state"].startswith("free now (")


def test_xfs_deleted_files_of_one_time_or_of_none(analysis, monkeypatch):
    """Which of the two had the blocks last is not known then: neither has a hash."""
    from cdexp import xfsdeleted

    scan = xfsdeleted.scan
    for time, said in ((10**18, "a file deleted 2001-09-09T01:46:40"), (None, "a file deleted at a time not known, names")):
        monkeypatch.setattr(xfsdeleted, "scan", lambda *a: ((n, {**i, "changed": time}) for n, i in scan(*a)))
        files = _xfs_two_names(analysis("xfs-named-by-two", "xfs-deleted")[0])
        assert [n for n, r in files.items() if r["blocks_sha256"] is None] == ["new", "old1", "old2"]
        assert all(said in files[n]["blocks_state"] for n in ("new", "old1", "old2"))
    # only the seventh's is not known: it can have been the last
    monkeypatch.setattr(xfsdeleted, "scan", lambda *a: ((n, {**i, "changed": None} if n == 67 else i) for n, i in scan(*a)))
    files = _xfs_two_names(analysis("xfs-named-by-two", "xfs-deleted")[0])
    assert [n for n, r in files.items() if r["blocks_sha256"] is None] == ["new", "old1", "old2"]


def test_xfs_deleted_with_no_room_to_compare(analysis, monkeypatch):
    import cdexp.ops  # noqa: F401 - first: linuxfs and ops import each other
    from cdexp.analyses import linuxfs

    monkeypatch.setattr(linuxfs._XfsLogClaims, "BUDGET", 0)
    files = _xfs_two_names(analysis("xfs-named-by-two", "xfs-deleted")[0])
    assert all(r["blocks_sha256"] is None and r["file_type"] is None and r["blocks_state"] ==
               "not known to be the file's blocks: they are free now, and were not compared with those that other deleted files name "
               "(too many)" for r in files.values())


def test_reiserfs_blocks_that_were_not_compared(monkeypatch):
    from types import SimpleNamespace

    import cdexp.ops  # noqa: F401 - first: linuxfs and ops import each other
    from cdexp.analyses import linuxfs

    items = [{"object": (2, 3), "name": "a", "blocks": [(100, 4, 7)]}, {"object": (2, 4), "name": "b", "blocks": []}]
    fs = SimpleNamespace(node_copies=[], tree_nodes=[])
    assert linuxfs._reiserfs_reused(fs, items) == ([(None, False), (None, False)], True)
    monkeypatch.setattr(linuxfs._BlockClaims, "BUDGET", 0)
    said = "not known: too many blocks to compare with those of the others"
    assert linuxfs._reiserfs_reused(fs, items) == ([(said, True), (None, False)], False)      # b has no blocks to compare

    # the room ends after a node that only the journal shows was found to have had a block: the rest is not known all the same
    items = [{"object": (2, 3), "name": "a", "blocks": [(100, 4, 7), (200, 4, 7)]}]
    fs = SimpleNamespace(node_copies=[(8, 101)], tree_nodes=[])
    monkeypatch.setattr(linuxfs._BlockClaims, "BUDGET", 1 << 25)
    assert linuxfs._reiserfs_reused(fs, items) == ([("the file system's own tree", False)], True)
    monkeypatch.setattr(linuxfs._BlockClaims, "BUDGET", 3)
    assert linuxfs._reiserfs_reused(fs, items) == ([(f"{said}; known: the file system's own tree", True)], False)
