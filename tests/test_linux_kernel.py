"""The Linux file system readers against Linux: each tests/fixtures/kernel-NAME.img.xz was made and then read by a real
kernel (6.8, in a VM: tests/linuxvm/recipes.py says step by step), and kernel-NAME.json.xz is what it saw: every
name, time, link target, size and SHA-256. The same comparison as tests/linuxvm runs on random file systems."""

import hashlib
import io
import json
import lzma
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
        return [json.loads(line) for line in out.read_text().splitlines()], data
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


@pytest.mark.parametrize("name", ["xfs-v4", "xfs-v5"])
def test_xfs_times_before_1970_and_no_birth_time_in_version_4(differences, name):
    """Seconds were read as unsigned, and a version 4 inode's data fork as a birth time."""
    assert of(differences(name), "mtime", "atime", "ctime", "btime", "btime only in cdexp") == []


@pytest.mark.parametrize("name", ["ext4", "xfs-v4", "xfs-v5"])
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
    """A deleted file whose blocks were trimmed was "recoverable", with the SHA-256 of zeros."""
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


def test_xfs_log_does_not_say_a_blocks_data_is_the_files(analysis):
    """/first's blocks were free, and held /second's data: the row said "free" and gave the hash with no warning. The
    log has nothing of /second's data. /victim's were an attribute's for a while: that it has."""
    rows, data = analysis("xfs-log", "xfs-log")
    copies = {r["names"]: r for r in rows if r["item"] == "inode" and r["extents"]}
    first, victim = copies["/first"], copies["/victim"]
    at = int(first["extents"].split("@")[1])
    assert data[at:at + 7] == b"second " and first["sha256"] == hashlib.sha256(data[at:at + 9000]).hexdigest()
    assert first["blocks_state"] == "free now (they may still have been overwritten while free)"
    at = int(victim["extents"].split("@")[1])               # the hash is of what is there, with the words beside it
    assert victim["blocks_state"].startswith("free now, but used again later in the log (as metadata: ")
    assert victim["sha256"] == hashlib.sha256(data[at:at + 9000]).hexdigest()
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
