"""`cdexp check-volume` on exFAT (exfatcheck.py). Clean on volumes three writers made: Linux's mkfs.exfat
(exfat.img, exfat-deleted-dirs.img), macOS's newfs_exfat (exfat-macos.img, make-exfat-macos.sh) and Windows 11's
Format-Volume (exfat-windows.vhd, make-exfat-windows.ps1), with a fragmented file in a FAT chain; then each kind of
damage, planted in a copy of exfat.img, is found."""

import json
import struct
from pathlib import Path

import pytest

from cdexp import cli, exfat, exfatcheck
from cdexp.disk import volumes
from test_gui import env, server  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"


def _unpack(tmp_path, name):
    path = tmp_path / name[:-3]
    fixturecopy.unpack(FIXTURES / name, path)
    return path


def _check(path):
    disk = cli.open_any(str(path))
    volume = next(v for v in volumes(disk) if v.fs_type == "exfat")
    try:
        return exfatcheck.check(volume.fh)
    finally:
        disk.close()


@pytest.mark.parametrize("name, notes", [
    ("exfat.img.gz", ["percent"]),             # mkfs.exfat leaves PercentInUse 0
    ("exfat-deleted-dirs.img.gz", []),
    ("exfat-macos.img.gz", []),
    ("exfat-windows.vhd.gz", []),
])
def test_clean_on_three_writers_volumes(tmp_path, name, notes):
    findings, coverage = _check(_unpack(tmp_path, name))
    assert [f["check"] for f in findings] == notes
    assert all(f["severity"] == "note" for f in findings)
    assert coverage["clusters in use that nothing reaches"] == 0 and coverage["entry sets walked"] > 0


def test_the_windows_volume_has_a_fat_chain_checked(tmp_path):
    """The fragmented file is in a FAT chain (NoFatChain clear), so the chain walk is what passed it."""
    path = _unpack(tmp_path, "exfat-windows.vhd.gz")
    disk = cli.open_any(str(path))
    fs = exfat.ExFAT(next(v for v in volumes(disk) if v.fs_type == "exfat").fh)
    docs = next(e for e in fs.directory() if e.name == "docs")
    frag = next(e for e in fs.directory(docs) if e.name == "frag-a.bin")
    assert not frag.contiguous and len(fs.clusters(frag)) == 128
    disk.close()


# -- damage planted in a copy of exfat.img ---------------------------------------------------------------------

@pytest.fixture
def image(tmp_path):
    path = _unpack(tmp_path, "exfat.img.gz")
    with open(path, "rb") as fh:
        yield path, exfat.ExFAT(fh)


def _patch(path, offset, raw):
    with open(path, "r+b") as fh:
        fh.seek(offset)
        fh.write(raw)


def _a_file(fs, contiguous=None):
    todo = [None]
    while todo:
        for e in fs.directory(todo.pop()):
            if e.deleted:
                continue
            if e.is_dir:
                todo.append(e)
            elif e.size and (contiguous is None or e.contiguous == contiguous):
                return e
    raise AssertionError("no such file in the fixture")


def _fix_set_checksum(path, offset):
    with open(path, "rb") as fh:
        fh.seek(offset)
        primary = fh.read(32)
        rest = fh.read(32 * primary[1])
    raw = bytearray(primary + rest)
    struct.pack_into("<H", raw, 2, exfatcheck.set_checksum(bytes(raw)))
    _patch(path, offset, bytes(raw[:4]))


def test_a_changed_boot_sector_fails_its_checksum_and_differs_from_its_backup(image):
    path, _ = image
    _patch(path, 100, b"\x12\x34\x56\x78")                          # the volume serial number
    checks = [(f["check"], f["detail"][:40]) for f in _check(path)[0]]
    assert ("boot", "the main boot region's checksum sector (") in checks
    assert any(c == "boot" and d.startswith("the backup boot region differs") for c, d in checks)


def test_dirty_and_media_failure_are_notes_and_not_in_the_checksum(image):
    path, _ = image
    _patch(path, 106, b"\x06\x00")                                  # VolumeDirty and MediaFailure
    findings, _ = _check(path)
    assert [(f["check"], f["severity"]) for f in findings if f["check"] != "percent"] == \
        [("dirty", "note"), ("dirty", "note")]


def test_an_entry_set_that_fails_its_checksum_or_name_hash(image):
    path, fs = image
    entry = _a_file(fs)
    _patch(path, entry.offset + 64 + 2, b"Q")                       # the name's first letter
    details = [f["detail"] for f in _check(path)[0] if f["check"] == "entry-set"]
    assert any("SetChecksum" in d for d in details)
    _fix_set_checksum(path, entry.offset)
    details = [f["detail"] for f in _check(path)[0] if f["check"] == "entry-set"]
    assert details == ["its NameHash does not match its name up-cased with the volume's table"]


def test_a_file_whose_clusters_the_bitmap_marks_free_and_lost_clusters(image):
    path, fs = image
    entry = _a_file(fs)
    first, _ = fs._bitmap_at
    bitmap_at = fs.cluster_offset(first)
    index = entry.first_cluster - 2
    with open(path, "rb") as fh:
        fh.seek(bitmap_at + index // 8)
        byte = fh.read(1)[0]
    _patch(path, bitmap_at + index // 8, bytes([byte & ~(1 << (index % 8)) & 0xFF]))
    free = next(c for c in range(fs.cluster_count + 1, 2, -1) if fs.is_free(c))
    fs._bitmap = None
    index = free - 2
    with open(path, "rb") as fh:
        fh.seek(bitmap_at + index // 8)
        byte = fh.read(1)[0]
    _patch(path, bitmap_at + index // 8, bytes([byte | (1 << (index % 8))]))
    findings, coverage = _check(path)
    bitmap = [f for f in findings if f["check"] == "bitmap"]
    assert len(bitmap) == 1 and bitmap[0]["path"].endswith(entry.name) and "marked free" in bitmap[0]["detail"]
    assert coverage["clusters in use that nothing reaches"] == 1
    assert any(f["check"] == "lost" and f"clusters {free}-{free}" in f["detail"] for f in findings)


def _files(fs):
    out, todo = [], [None]
    while todo:
        for e in fs.directory(todo.pop()):
            if e.deleted:
                continue
            if e.is_dir:
                todo.append(e)
            elif e.size:
                out.append(e)
    return out


def test_cross_linked_files(image):
    path, fs = image
    a, b = _files(fs)[:2]
    _patch(path, b.offset + 32 + 20, struct.pack("<I", a.first_cluster))   # b's FirstCluster: a's
    _fix_set_checksum(path, b.offset)
    findings, coverage = _check(path)
    assert any(f["check"] == "cross-link" for f in findings) and coverage["cross-linked clusters"] >= 1


def test_a_fat_chain_that_loops_or_runs_into_a_free_cluster(tmp_path):
    path = _unpack(tmp_path, "exfat-windows.vhd.gz")
    disk = cli.open_any(str(path))
    volume = next(v for v in volumes(disk) if v.fs_type == "exfat")
    fs = exfat.ExFAT(volume.fh)
    docs = next(e for e in fs.directory() if e.name == "docs")
    frag = next(e for e in fs.directory(docs) if e.name == "frag-a.bin")
    chain = fs.clusters(frag)
    base = volume.offset
    disk.close()
    _patch(path, base + fs.fat + 4 * chain[10], struct.pack("<I", chain[3]))      # loops back
    findings, _ = _check(path)
    assert any(f["check"] == "chain" and f"loops back to cluster {chain[3]}" in f["detail"]
               and f["path"].endswith("frag-a.bin") for f in findings)
    _patch(path, base + fs.fat + 4 * chain[10], struct.pack("<I", 0))             # runs into a free entry
    findings, _ = _check(path)
    assert any(f["check"] == "chain" and "runs into a free cluster" in f["detail"] for f in findings)


def test_check_volume_on_exfat_from_the_command_line_and_the_gui(env, tmp_path, capsys, server):  # noqa: F811
    path = _unpack(tmp_path, "exfat-windows.vhd.gz")
    cli.main(["check-volume", str(path), "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == [] and report["coverage"]["type"] == "exFAT 1.0"
    assert "check-volume-exfat" in server.json("GET", "/api/info")["features"]


def test_not_exfat_is_refused():
    import io

    with pytest.raises(exfatcheck.ExfatCheckError):
        exfatcheck.check(io.BytesIO(bytes(4096)))


def test_checksums_follow_the_specification():
    """The boot checksum leaves out VolumeFlags and PercentInUse; the set checksum its own two bytes."""
    region = bytearray(range(256)) * 22
    base = exfatcheck.boot_checksum(bytes(region))
    for at in (106, 107, 112):
        changed = bytearray(region)
        changed[at] ^= 0xFF
        assert exfatcheck.boot_checksum(bytes(changed)) == base
    changed = bytearray(region)
    changed[105] ^= 0xFF
    assert exfatcheck.boot_checksum(bytes(changed)) != base
    raw = bytearray(96)
    raw[2:4] = b"\xff\xff"
    assert exfatcheck.set_checksum(bytes(raw)) == exfatcheck.set_checksum(bytes(96))


class _Counting:
    """A file that counts the bytes read through it."""

    def __init__(self, fh):
        self.fh, self.read_bytes = fh, 0

    def seek(self, *args):
        return self.fh.seek(*args)

    def tell(self):
        return self.fh.tell()

    def read(self, n=-1):
        data = self.fh.read(n)
        self.read_bytes += len(data)
        return data


def test_a_bitmap_that_claims_far_more_than_its_clusters_is_read_only_as_far_as_they_need(image):
    """The commit security review: the bitmap's DataLength was not capped, so one far past what the cluster count needs,
    with a FAT chain through the heap, was read whole into memory. Only the clusters the count needs are read, and
    the length is a finding."""
    path, fs = image
    first, length = fs._bitmap_at
    root = fs.cluster_offset(fs.root_cluster)
    with open(path, "rb") as fh:
        fh.seek(root)
        raw = fh.read(fs.cluster_size)
    at = next(i for i in range(0, len(raw), 32) if raw[i] == 0x81)
    _patch(path, root + at + 24, struct.pack("<Q", 1 << 40))           # DataLength: a terabyte
    free = [c for c in range(2, fs.cluster_count + 2) if fs.is_free(c)][:2000]
    chain = [first] + free
    for here, there in zip(chain, chain[1:]):                          # the FAT runs on through free clusters
        _patch(path, fs.fat + 4 * here, struct.pack("<I", there))
    _patch(path, fs.fat + 4 * chain[-1], struct.pack("<I", 0xFFFFFFFF))
    with open(path, "rb") as fh:
        counting = _Counting(fh)
        findings, _ = exfatcheck.check(counting)
    assert any(f["check"] == "bitmap" and "only those are read" in f["detail"] for f in findings)
    assert counting.read_bytes < 2 << 20          # the volume's metadata and directories, not 2000 clusters more


def test_directories_read_in_one_walk_are_capped(image, monkeypatch):
    """The commit security review: each directory was capped, their total was not."""
    path, _ = image
    monkeypatch.setattr(exfatcheck, "MAX_DIRECTORY_BYTES", 4096)
    findings, coverage = _check(path)
    assert any("of directories: the rest not walked" in f["detail"] for f in findings)
    assert "clusters in use that nothing reaches" not in coverage
