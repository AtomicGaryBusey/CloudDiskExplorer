"""Deleted files and folders on FAT (requirements fat-1 to fat-5; cli.md "Deleted FAT entries", "ls", "stat",
"cat", "read", "fat-orphans").

Ground truth: tests/fixtures/make-fat-deleted-windows.ps1 and make-fat-orphan-windows.ps1, the Windows 11
scripts that made fat-deleted-windows.tar.xz: what each file held, and what Windows deleted.
"""

import hashlib
import json
import re
import struct

import pytest

LONG = b"deleted contents " * 1000
# name -> contents, of the six names Windows deleted on each volume (Gone dir's two files inside it)
DELETED = {"/A long deleted name.txt": LONG, "/SHORT.TXT": b"short", "/lower.txt": b"lower",
           "/Gone dir/inner file.txt": b"inside", "/Gone dir/B.TXT": b"x"}


def long_listing(cdexp, disk, path):
    r = cdexp("ls", "-l", disk, path)
    assert r.returncode == 0, r
    out = []
    for ln in r.out.splitlines():
        parts = ln.split(None, 4)
        if len(parts) == 5:
            out.append((parts[0], parts[4]))
    return out


@pytest.mark.parametrize("kind", ["FAT", "FAT32"])
def test_windows_deletions_are_listed_and_read(cdexp, fat_windows, kind):
    """fat-1: "the six deleted names, the lost first character shown as ?, and their contents". cli.md "Deleted
    FAT entries": a long name is rebuilt from its deleted long-name entries; an 8.3-only name keeps a `?` for its
    lost first character; the entries inside a deleted directory are listed as deleted, with their first
    characters. `ls -l` marks a deleted entry with `x`."""
    disk = fat_windows / f"windel-{kind}.vhd"
    root = long_listing(cdexp, disk, "/")
    deleted_root = {name for flags, name in root if "x" in flags}
    assert {"Gone dir", "A long deleted name.txt", "?HORT.TXT"} <= deleted_root, root
    assert any(n.lower() == "?ower.txt" for n in deleted_root), root
    assert ("-", "keep.txt") in root
    gone = long_listing(cdexp, disk, "/Gone dir")
    assert {name for flags, name in gone if "x" in flags} >= {"inner file.txt", "B.TXT"}, gone
    six = {"Gone dir", "A long deleted name.txt", "?HORT.TXT", "?ower.txt", "inner file.txt", "B.TXT"}
    seen = {n if not n.lower() == "?ower.txt" else "?ower.txt" for n in deleted_root | {n for f, n in gone if "x" in f}}
    expected = six | ({"?iller.bin"} if kind == "FAT32" else set())
    assert seen == expected, seen
    for path, data in {"/A long deleted name.txt": LONG, "/?HORT.TXT": b"short",
                       "/Gone dir/inner file.txt": b"inside", "/Gone dir/B.TXT": b"x"}.items():
        r = cdexp("cat", disk, path)
        assert r.returncode == 0 and r.stdout == data, (path, r)
    lw = [n for n in deleted_root if n.lower() == "?ower.txt"][0]
    r = cdexp("cat", disk, "/" + lw)
    assert r.returncode == 0 and r.stdout == b"lower", r
    assert cdexp("cat", disk, "/keep.txt").stdout == b"keep me"


def test_the_volume_before_deletion_reads_as_written(cdexp, fat_windows):
    """The FAT32 image as it was before the deletions (the script's `-before` copy): every file live, with the
    contents the script wrote; filler.bin 40 MB of zeros (SetLength)."""
    disk = fat_windows / "windel-FAT32-before.vhd"
    for path, data in {**DELETED, "/keep.txt": b"keep me"}.items():
        r = cdexp("cat", disk, path)
        assert r.returncode == 0 and r.stdout == data, (path, r)
    s = cdexp("stat", disk, "/filler.bin")
    assert re.search(r"^size\s+41943040$", s.out, re.M), s.out
    root = long_listing(cdexp, disk, "/")
    assert not any("x" in flags for flags, _ in root), root


def test_fat32_cleared_high_cluster_bits_are_inferred(cdexp, fat_windows):
    """fat-2: "the contents read from the one non-blank candidate, and stat says 'inferred'". cli.md: Windows
    clears the high 16 bits of a deleted FAT32 file's first cluster; the 40 MB filler makes the long-named file
    start beyond cluster 65535 (make-fat-deleted-windows.ps1)."""
    disk = fat_windows / "windel-FAT32.vhd"
    r = cdexp("cat", disk, "/A long deleted name.txt")
    assert r.returncode == 0 and r.stdout == LONG, r
    s = cdexp("stat", disk, "/A long deleted name.txt")
    assert s.returncode == 0, s
    assert "inferred" in s.out
    assert re.search(r"^size\s+17000$", s.out, re.M)
    assert re.search(r"^deleted\s+True$", s.out, re.M)


def test_restored_first_character_of_the_short_name(cdexp, fat_windows):
    """fat-4, first half: "a matching checksum gives the name and first character". cli.md: the long name is
    taken when its checksum matches the 8.3 entry with the first character the long name gives (Windows makes
    the 8.3 name from the long one: "A long deleted name.txt" gives ALONGD~1.TXT); then the 8.3 name's lost
    first character is restored too."""
    s = cdexp("stat", fat_windows / "windel-FAT.vhd", "/A long deleted name.txt")
    assert s.returncode == 0, s
    assert "ALONGD~1.TXT" in s.out
    assert "another" not in s.out.lower()


def edit_long_name_first_char(src_bytes: bytes) -> bytes:
    """Change the first character of the deleted long name's first long-name entry from 'A' to 'Z'. A
    long-name entry is 32 bytes: its order byte (0xE5 once deleted), then five UTF-16 characters."""
    data = bytearray(src_bytes)
    pat = b"\xe5" + "A long".encode("utf-16-le")[:10]
    hits = [m.start() for m in re.finditer(re.escape(pat), data)]
    assert len(hits) == 1, hits
    assert hits[0] % 32 == 0
    data[hits[0] + 1] = ord("Z")
    return bytes(data)


def test_a_long_name_that_needs_another_first_character_is_flagged(cdexp, fat_windows, tmp_path):
    """fat-4, second half: "another entry's name is flagged". cli.md: a long name that matches only with another
    first character is shown but flagged as possibly another entry's. The deleted long name's first character
    is changed here from A to Z, so its checksum matches the 8.3 entry only with 'A'."""
    disk = tmp_path / "edited.vhd"
    disk.write_bytes(edit_long_name_first_char((fat_windows / "windel-FAT.vhd").read_bytes()))
    root = long_listing(cdexp, disk, "/")
    assert ("-x", "Z long deleted name.txt") in [(f, n) for f, n in root], root
    s = cdexp("stat", disk, "/Z long deleted name.txt")
    assert s.returncode == 0, s
    assert "another" in s.out.lower(), s.out


def fat16_layout(img: bytes):
    """Partition offset (MBR entry 0) and the BPB fields of a FAT16 volume."""
    part = struct.unpack_from("<I", img, 446 + 8)[0] * 512
    bps, spc, reserved, nfats, root_entries, total16, fatsz = struct.unpack_from("<HBHBHHxH", img, part + 11)
    total = total16 or struct.unpack_from("<I", img, part + 32)[0]
    root_secs = (root_entries * 32 + bps - 1) // bps
    data_secs = total - reserved - nfats * fatsz - root_secs
    clusters = data_secs // spc
    return {"part": part, "bps": bps, "fat": part + reserved * bps, "fatsz": fatsz * bps, "clusters": clusters,
            "nfats": nfats}


def free_count(img: bytes, lay) -> int:
    fat = img[lay["fat"]:lay["fat"] + lay["fatsz"]]
    return sum(1 for c in range(2, lay["clusters"] + 2) if struct.unpack_from("<H", fat, c * 2)[0] == 0)


def orphan_rows(cdexp, disk, *extra):
    r = cdexp("fat-orphans", "--format", "json", *extra, disk)
    assert r.returncode == 0, r
    return r, [json.loads(ln) for ln in r.out.splitlines() if ln.strip()]


def test_orphaned_directory_is_recovered(cdexp, fat_windows):
    """fat-3: "fat-orphans lists the orphan's files with their hashes; the bytes match the cluster read raw".
    make-fat-orphan-windows.ps1: "Parent folder\\Child folder\\secret notes.txt" held `child secret`. cli.md: a
    readable file's row has its `sha256` and `data_runs` (OFFSET+LENGTH, for `read`); each entry is a file the
    other commands take by its byte offset (`cat DISK @ENTRY_OFFSET`)."""
    disk = fat_windows / "winorph.vhd"
    r, rows = orphan_rows(cdexp, disk)
    secret = [row for row in rows if row.get("name") == "secret notes.txt"]
    assert len(secret) == 1, rows
    row = secret[0]
    assert row["sha256"] == hashlib.sha256(b"child secret").hexdigest()
    assert row["size"] == len(b"child secret")
    raw = b""
    for run in row["data_runs"].split(","):
        off, length = (int(x) for x in run.strip().split("+"))
        rd = cdexp("read", "-v", "0", disk, off, length)
        assert rd.returncode == 0, rd
        raw += rd.stdout
    assert raw == b"child secret"
    cat = cdexp("cat", disk, f"@{row['entry_offset']}")
    assert cat.returncode == 0 and cat.stdout == b"child secret", cat
    assert "orphan@" in row["path"] or "orphan@" in str(row.get("directory"))


def test_the_search_is_counted(cdexp, fat_windows):
    """fat-5 (first half) and cli.md "fat-orphans": the notes say how much was searched ("searched N clusters
    ...: the N the first FAT marks free"), so no rows means none were found. N is counted here from the FAT."""
    disk = fat_windows / "winorph.vhd"
    img = disk.read_bytes()
    lay = fat16_layout(img)
    n = free_count(img, lay)
    r, _ = orphan_rows(cdexp, disk, "--no-hash")
    assert f"searched {n} clusters" in r.err, r.err


def test_an_overwritten_fat_is_named_and_searched(cdexp, fat_windows, tmp_path):
    """fat-5: "the overwritten table is named and the search counted". cli.md "fat-orphans": FAT entries holding
    values no FAT writes (not free, a cluster number, the bad mark or an end mark) were overwritten by other
    data: the clusters they cover are searched too, and a note gives their count and range. Here 100 entries of
    the first FAT (clusters 20000 to 20099) are set to a value above the volume's highest cluster number and
    below the reserved range; the second FAT is left as it was."""
    src = (fat_windows / "winorph.vhd").read_bytes()
    lay = fat16_layout(src)
    assert lay["clusters"] > 20200
    impossible = lay["clusters"] + 2 + 10
    assert impossible < 0xFFF0
    img = bytearray(src)
    for c in range(20000, 20100):
        struct.pack_into("<H", img, lay["fat"] + 2 * c, impossible)
    disk = tmp_path / "overwritten.vhd"
    disk.write_bytes(bytes(img))
    n_free = free_count(bytes(img), lay)
    r, rows = orphan_rows(cdexp, disk, "--no-hash")
    err = r.err
    assert f"searched {n_free + 100} clusters" in err, err
    lines = [ln for ln in err.splitlines() if re.search(r"\b100\b", ln) and "FAT" in ln]
    assert lines, err
    assert any("20000" in ln and "20099" in ln for ln in lines), lines
    assert any(row.get("name") == "secret notes.txt" for row in rows)
