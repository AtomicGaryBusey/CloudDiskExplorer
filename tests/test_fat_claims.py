"""Deleted FAT entries that name a cluster something else has: a live directory (moved there by a rename, or a new one
in a removed directory's cluster), or another deleted file (one was written over the other). Found by comparing cdexp
with macOS's own listing of random FAT volumes (2026-12-23).
The volumes are written here byte by byte, so what each cluster holds is known."""

import json
import random
import struct
import tracemalloc

import pytest

from cdexp import cli, fatdeleted, files
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume
from cdexp.index import build_index
import fixturecopy
from test_gui import env  # noqa: F401 (fixture)

CLUSTER = 2048
DIRECTORY = 0x10
MADE = (0x5D97 << 16) | 0x6000                          # 2026-12-23 12:00:00, as FAT stores it


def _entry(name: bytes, cluster: int, size: int = 0, attributes: int = 0x20, made: int = MADE, tenths: int = 0) -> bytes:
    return struct.pack("<11sBBBHHHHHHHI", name, attributes, 0, tenths, made & 0xFFFF, made >> 16, made >> 16, 0,
                       made & 0xFFFF, made >> 16, cluster, size)


def _folder(cluster: int, parent: int, *entries: bytes) -> bytes:
    return b"".join([_entry(b".          ", cluster, 0, DIRECTORY), _entry(b"..         ", parent, 0, DIRECTORY), *entries])


def _image(path, root: list[bytes], clusters: dict[int, bytes], chains: list[tuple[int, int]]):
    """A FAT12 volume of 2048-byte clusters: the root's entries, what clusters hold, and the live contiguous chains
    (first, count); every other cluster is free."""
    sectors, fat_sectors, root_entries = 4096, 3, 64
    fat = [0] * 1100
    fat[0], fat[1] = 0xFF8, 0xFFF
    for first, count in chains:
        for c in range(first, first + count):
            fat[c] = c + 1 if c + 1 < first + count else 0xFFF
    packed = bytearray()
    for a, b in zip(fat[::2], fat[1::2]):
        packed += bytes([a & 0xFF, a >> 8 | (b & 0xF) << 4, b >> 4])
    fat_bytes = bytes(packed[:fat_sectors * 512]).ljust(fat_sectors * 512, b"\0")
    boot = bytearray(512)
    boot[:62] = struct.pack("<3s8sHBHBHHBHHHIIBBBI11s8s", b"\xeb\x3c\x90", b"MSDOS5.0", 512, CLUSTER // 512, 1, 2,
                            root_entries, sectors, 0xF8, fat_sectors, 32, 64, 0, 0, 0x80, 0, 0x29, 0x1234, b"NO NAME    ",
                            b"FAT12   ")
    boot[510:] = b"\x55\xaa"
    data = bytearray(sectors * 512)
    head = bytes(boot) + fat_bytes * 2 + b"".join(root).ljust(root_entries * 32, b"\0")
    data[:len(head)] = head
    for cluster, held in clusters.items():
        at = len(head) + (cluster - 2) * CLUSTER
        data[at:at + len(held)] = held
    path.write_bytes(data)
    return path


def _index(image, tmp_path):
    said = []
    disk = LocalDisk(str(image))
    volume = get_volume(disk, "0")
    index = build_index(volume, disk, tmp_path / "index.sqlite", log=said.append)
    rows = {(r["path"], r["deleted"]): dict(r) for r in index.db.execute("SELECT * FROM entries")}
    index.db.close()
    return disk, volume, rows, said


def test_a_live_directory_is_listed_after_a_deleted_entry_of_its_cluster(tmp_path):
    # /OLD (deleted) is where /NEW/MOVED came from; the walk meets the deleted entry first. What the live directory
    # held had been left out, with only "1 directory loops skipped" to say so.
    image = _image(tmp_path / "moved.img",
                   [_entry(b"NEW        ", 2, 0, DIRECTORY), _entry(b"\xe5LD        ", 3, 0, DIRECTORY)],
                   {2: _folder(2, 0, _entry(b"MOVED      ", 3, 0, DIRECTORY)),
                    3: _folder(3, 2, _entry(b"KEPT    TXT", 4, 5)), 4: b"kept\n"}, [(2, 1), (3, 1), (4, 1)])
    disk, volume, rows, said = _index(image, tmp_path)
    try:
        assert ("/?LD", 1) in rows
        kept = rows["/NEW/MOVED/KEPT.TXT", 0]
        assert b"".join(files.stream(volume, disk, kept)) == b"kept\n"
        assert not any("loop" in line for line in said)
    finally:
        disk.close()


def test_a_directory_that_holds_itself_is_still_a_loop(tmp_path):
    image = _image(tmp_path / "loop.img", [_entry(b"\xe5         ", 2, 0, DIRECTORY), _entry(b"A          ", 2, 0, DIRECTORY)],
                   {2: _folder(2, 0, _entry(b"AGAIN      ", 2, 0, DIRECTORY))}, [(2, 1)])
    disk, _, rows, said = _index(image, tmp_path)
    disk.close()
    assert ("/A/AGAIN", 0) in rows and ("/A/AGAIN/AGAIN", 0) not in rows
    assert any("1 directory loops skipped" in line for line in said)


def test_a_deleted_folder_two_deleted_entries_name_is_gone_through_once(tmp_path):
    image = _image(tmp_path / "twice.img", [_entry(b"\xe5LD        ", 3, 0, DIRECTORY), _entry(b"\xe5EW        ", 3, 0, DIRECTORY)],
                   {3: _folder(3, 0, _entry(b"\xe5EPT    TXT", 4, 5)), 4: b"kept\n"}, [])
    disk, _, rows, _ = _index(image, tmp_path)
    disk.close()
    assert ("/?LD", 1) in rows and ("/?EW", 1) in rows
    assert len([p for p, _ in rows if p.endswith("EPT.TXT")]) == 1


def _written_over(tmp_path):
    """FIRST (3 clusters) deleted, then SECOND written over its middle one and deleted; ALONE beside them; BEFORE and
    AFTER, one file's old name and new one, both deleted."""
    second = MADE + 0x20
    return _image(tmp_path / "over.img",
                  [_entry(b"\xe5IRST   TXT", 10, 6000), _entry(b"\xe5ECOND  TXT", 11, 700, made=second),
                   _entry(b"\xe5LONE   TXT", 13, 100), _entry(b"\xe5EFORE  TXT", 20, 50, tenths=7),
                   _entry(b"\xe5FTER   TXT", 20, 90, tenths=7), _entry(b"\xe5NDER   TXT", 30, 4096),
                   _entry(b"\xe5OLDER     ", 31, 0, DIRECTORY),
                   _entry(b"\xe5ALF    TXT", 40, 4096), _entry(b"\xe5INY    TXT", 40, 10, made=second),
                   _entry(b"LIVE    TXT", 41, 10)],
                  {10: b"1" * 6000, 11: b"2" * 700, 13: b"a" * 100, 20: b"b" * 90, 30: b"u" * 2048, 31: _folder(31, 0), 40: b"t" * 10},
                  [(41, 1)])


def test_deleted_files_that_claim_the_same_clusters_are_marked(tmp_path):
    disk, volume, rows, said = _index(_written_over(tmp_path), tmp_path)
    try:
        def shared(path):
            row = rows[path, 1]
            state = json.loads(row["ntfs"])["fat_deleted"]
            assert state["contents"] == fatdeleted.READABLE and b"".join(files.stream(volume, disk, row))   # still read
            return state.get("shared_with"), files.deleted_clusters(volume, row)
        assert shared("/?IRST.TXT") == ("/?ECOND.TXT", "unknown")
        assert shared("/?ECOND.TXT") == ("/?IRST.TXT", "unknown")
        assert shared("/?NDER.TXT") == ("/?OLDER", "unknown")           # a deleted folder's "." is in its second cluster
        assert shared("/?INY.TXT") == ("/?ALF.TXT", "unknown")          # not read itself (a live file has its second)
        assert shared("/?LONE.TXT") == (None, (1, 0))
        # one file under two names, or two whose times are the same (a copy can keep them; anyone can write them): said
        assert shared("/?EFORE.TXT") == ("/?FTER.TXT", "unknown") and shared("/?FTER.TXT") == ("/?EFORE.TXT", "unknown")
        same = {p for (p, _), row in rows.items() if '"shared_same_time": true' in (row["ntfs"] or "")}
        assert same == {"/?EFORE.TXT", "/?FTER.TXT"}
        assert any(line.startswith("note: 6 deleted files name clusters that other deleted entries name too") for line in said)
    finally:
        disk.close()


def test_stat_and_cat_say_which_entry_claims_them_too(env, tmp_path, capsysbinary):  # noqa: F811
    image = str(_written_over(tmp_path))
    cli.main(["stat", image, "/?IRST.TXT"])
    out = capsysbinary.readouterr().out.decode()
    assert "clusters also claimed by" in out and "/?ECOND.TXT (deleted too: one was written over the other" in out
    cli.main(["stat", image, "/?EFORE.TXT"])
    out = capsysbinary.readouterr().out.decode()
    assert "/?FTER.TXT (deleted too, with the same first cluster and time created: an earlier name of this file" in out
    cli.main(["cat", image, "/?IRST.TXT"])
    assert "still hold its own bytes is not known" in capsysbinary.readouterr().err.decode()
    cli.main(["cat", image, "/?LONE.TXT"])
    assert "own bytes" not in capsysbinary.readouterr().err.decode()


@pytest.mark.parametrize("seed", range(5))
def test_the_claims_found_shared_are_those_that_overlap(seed):
    r = random.Random(seed)
    for _ in range(200):
        claims = fatdeleted.Claims()
        clusters = r.choice((3, 30))        # few: many with the same run, or the same start
        rows = [(ref, r.randrange(clusters), r.randrange(1, r.choice((3, 9))), r.randrange(3), r.random() < .8)
                for ref in range(r.randrange(12))]
        for ref, first, count, made, mark in rows + rows[::2]:                   # the walk may meet an entry twice
            claims.add(first, count, ref, made, mark)
        told = list(claims.shared())
        found = {ref: (name, same) for ref, name, same in told}
        assert len(told) == len(found)                                          # each is marked once
        for ref, first, count, made, mark in rows:
            over = {q: (f, m) == (first, made) for q, f, c, m, _ in rows if q != ref and f < first + count and first < f + c}
            assert (ref in found) == (mark and bool(over))
            if ref in found:
                name, same = found[ref]
                assert over[name] == same and (not same or all(over.values()))  # one surely another's is named first


def test_many_entries_of_one_cluster_are_gone_through_once():
    """100,000 entries of one cluster, each met three times: one mark each, by a pass over them, not each against each."""
    claims = fatdeleted.Claims()
    for ref in list(range(100_000)) * 3:
        claims.add(5, 1, ref, 1)
    assert sum(1 for _ in claims.shared()) == len(claims.rows) == 100_000


def test_the_claims_of_a_large_volume_are_small():
    claims = fatdeleted.Claims()
    tracemalloc.start()
    try:
        for ref in range(50_000):
            claims.add(ref // 2, 1, ref, ref)
        kept = tracemalloc.get_traced_memory()[0]
        told = sum(1 for _ in claims.shared())
        most = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert told == 50_000 and kept < 100 * told and most < 140 * told


def test_past_the_number_compared_it_is_not_known(env, tmp_path, monkeypatch, capsysbinary):  # noqa: F811
    """Not "free, so still its own": nothing was compared to say so."""
    monkeypatch.setattr(fatdeleted, "MAX_CLAIMS", 3)
    image = _written_over(tmp_path)
    disk, volume, rows, said = _index(image, tmp_path)
    try:
        states = {path: json.loads(row["ntfs"])["fat_deleted"] for (path, deleted), row in rows.items() if deleted}
        assert states["/?IRST.TXT"]["shared_with"] == "/?ECOND.TXT"             # what was compared is still said
        assert states["/?EFORE.TXT"].get("shared_with") is None
        for path, state in states.items():
            assert state.get("shared_unchecked", False) is (state["contents"] == fatdeleted.READABLE)
            assert state["contents"] != fatdeleted.READABLE or files.deleted_clusters(volume, rows[path, 1]) == "unknown"
        assert any(line.startswith("warning: there are more than 3 deleted entries to compare") for line in said)
    finally:
        disk.close()
    cli.main(["stat", str(image), "/?EFORE.TXT"])
    assert "not known: the volume has more deleted entries" in capsysbinary.readouterr().out.decode()


def test_an_entry_of_an_unknown_geometry_claims_nothing():
    """Its cluster number means nothing on this volume (fatdeleted.UNPLACED)."""
    claims = fatdeleted.Claims()
    entry = fatdeleted.Deleted.__new__(fatdeleted.Deleted)
    entry.placed, entry.cluster = False, 5
    entry.claim(claims, fatdeleted.READABLE)
    assert not claims.rows


def test_exfat_entries_are_marked_too(tmp_path):
    image = tmp_path / "exfat.img"
    fixturecopy.gunzip("exfat-deleted-dirs.img.gz", image)
    disk, volume, rows, _ = _index(image, tmp_path)
    disk.close()
    first, second = rows["/gone dir/a gone file.txt", 1], rows["/gone dir/inner/deep.txt", 1]
    assert not any("shared_with" in (r["ntfs"] or "") for r in rows.values())
    data = bytearray(image.read_bytes())
    at, other = (r["ref"] + volume.place + 32 + 20 for r in (second, first))     # each stream extension's first cluster
    data[at:at + 4] = data[other:other + 4]
    image.write_bytes(data)
    (tmp_path / "index.sqlite").unlink()
    disk, volume, rows, _ = _index(image, tmp_path)
    try:
        for row, name in ((first, "/gone dir/inner/deep.txt"), (second, "/gone dir/a gone file.txt")):
            row = rows[row["path"], 1]
            assert json.loads(row["ntfs"])["exfat_deleted"]["shared_with"] == name
            assert files.deleted_clusters(volume, row) == "unknown"
    finally:
        disk.close()
