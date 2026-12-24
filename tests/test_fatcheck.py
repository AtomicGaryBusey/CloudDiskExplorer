"""`cdexp check-volume` on FAT (fatcheck.py): the FAT copies, the boot sector backup, FSInfo, dirty flags, cluster
chains and lost chains, reported and never repaired.

The volumes are Windows 11's own (fat-deleted-windows.tar.xz, see test_fatdeleted.py): Windows made them and deleted
files on them, so they check clean, and FSInfo's free count, which Windows wrote, is the one counted here. Copies are
then damaged as chkdsk would find them: each change made in both FATs unless the test is of the copies differing.
"""

import io
import json
import shutil
import struct
import tarfile
from pathlib import Path

import pytest

from cdexp import cli, fatcheck
from cdexp.disk import volumes

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    folder = tmp_path_factory.mktemp("fatcheck")
    with tarfile.open(FIXTURES / "fat-deleted-windows.tar.xz") as tar:
        tar.extractall(folder, filter="data")
    return folder


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


class Window(io.RawIOBase):
    def __init__(self, fh, base):
        self.fh, self.base, self.pos = fh, base, 0

    def seek(self, offset, whence=0):
        self.pos = offset if whence == 0 else self.pos + offset
        return self.pos

    def read(self, n=-1):
        self.fh.seek(self.base + self.pos)
        data = self.fh.read(n)
        self.pos += len(data)
        return data


def _offset(image: Path) -> int:
    disk = cli.open_any(str(image))
    try:
        return next(v.offset for v in volumes(disk) if v.fs_type == "fat")
    finally:
        disk.close()


def _damaged(images, tmp_path, name: str) -> tuple[Path, int, fatcheck.Fat]:
    copy = tmp_path / name
    shutil.copyfile(images / name, copy)
    base = _offset(copy)
    fh = open(copy, "r+b")
    return copy, base, fatcheck.Fat(Window(fh, base))


def _set(fat: fatcheck.Fat, base: int, cluster: int, value: int, copies=None):
    width = fat.bits // 8
    for number in copies if copies is not None else range(fat.fats):
        at = base + (fat.reserved + number * fat.fat_sectors) * fat.sector + cluster * width
        fat.fh.fh.seek(at)
        fat.fh.fh.write(struct.pack("<I" if width == 4 else "<H", value))


def _chain_of(fat, path_name: str) -> list[int]:
    """A root file's chain, from its directory entry."""
    table = fat.table(0)[0]
    if fat.bits == 32:
        root = b"".join(fat.read(fat.offset(c), fat.cluster)[0] for c in fatcheck._chain(fat, table, fat.root_cluster,
                                                                                         fat.end)[0])
    else:
        root = fat.read((fat.reserved + fat.fats * fat.fat_sectors) * fat.sector, fat.root_entries * 32)[0]
    for name, _attributes, first, _size in _entries(fat, root):
        if name == path_name:
            return fatcheck._chain(fat, table, first, fat.end)[0]
    raise AssertionError(path_name)


def _entries(fat, root):
    findings = []
    # fatcheck's own directory reader is inside check(); read the root the same way here, 8.3 names only
    for at in range(0, len(root) - 31, 32):
        slot = root[at:at + 32]
        if slot[0] in (0, 0xE5) or slot[11] & 0x3F == 0x0F or slot[11] & 0x08:
            continue
        name = slot[:8].decode("cp437").rstrip() + ("." + slot[8:11].decode("cp437").rstrip()
                                                    if slot[8:11].strip() else "")
        hi, = struct.unpack_from("<H", slot, 20)
        lo, size = struct.unpack_from("<HI", slot, 26)
        findings.append((name, slot[11], (hi << 16 if fat.bits == 32 else 0) | lo, size))
    return findings


def _check(path: Path) -> tuple[list[dict], dict]:
    with open(path, "rb") as fh:
        return fatcheck.check(Window(fh, _offset(path)))


@pytest.mark.parametrize("name", ["windel-FAT32-before.vhd", "windel-FAT32.vhd", "windel-FAT.vhd", "winorph.vhd"])
def test_windows_own_volumes_are_clean(images, name):
    findings, coverage = _check(images / name)
    assert findings == [] and coverage["clusters in use that no file reaches"] == 0
    if "FSInfo free count" in coverage:                       # Windows' own count agrees with the FAT's
        assert coverage["FSInfo free count"] == coverage["free clusters"]


def test_the_command_and_its_coverage(env, images, capsys):
    cli.main(["check-volume", str(images / "windel-FAT32-before.vhd"), "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == [] and report["coverage"]["type"] == "FAT32"
    assert report["coverage"]["backup boot sector"] == "sector 6, compared"
    with pytest.raises(SystemExit, match="none of the NTFS and ReFS options"):
        cli.main(["check-volume", str(images / "windel-FAT32-before.vhd"), "--ram-slack"])


def test_a_cut_chain_loses_the_file_s_end_and_leaves_a_lost_chain(images, tmp_path):
    copy, base, fat = _damaged(images, tmp_path, "windel-FAT32-before.vhd")
    chain = _chain_of(fat, "FILLER.BIN")
    _set(fat, base, chain[9], 0x0FFFFFFF)                    # the chain now ends at its tenth cluster
    fat.fh.fh.close()
    findings, coverage = _check(copy)
    short = [f for f in findings if f["check"] == "chain"]
    assert len(short) == 1 and short[0]["path"] == "/filler.bin" and "its end is lost" in short[0]["detail"]
    lost = [f for f in findings if f["check"] == "lost"]
    assert len(lost) == 1 and f"{len(chain) - 10} cluster(s) in 1 chain(s)" in lost[0]["detail"]
    assert f"cluster {chain[10]} (volume byte" in lost[0]["detail"]
    assert coverage["clusters in use that no file reaches"] == len(chain) - 10


def test_cross_linked_chains(images, tmp_path):
    copy, base, fat = _damaged(images, tmp_path, "windel-FAT32-before.vhd")
    keep, filler = _chain_of(fat, "KEEP.TXT"), _chain_of(fat, "FILLER.BIN")
    _set(fat, base, keep[-1], filler[5])                     # keep.txt's chain runs on into the filler's
    fat.fh.fh.close()
    findings, _ = _check(copy)
    (cross,) = [f for f in findings if f["check"] == "cross-link"]
    assert cross["path"] == "/filler.bin" and f"{len(filler) - 5} cluster(s) of its chain are in /keep.txt's" in \
        cross["detail"]
    assert any(f["check"] == "chain" and f["path"] == "/keep.txt" and "more than its size" in f["detail"]
               for f in findings)


def test_a_lost_cluster_names_its_first_bytes(images, tmp_path):
    copy, base, fat = _damaged(images, tmp_path, "windel-FAT.vhd")
    table = fat.table(0)[0]
    free = next(c for c in range(fat.end - 100, 2, -1) if table[c] == 0)
    _set(fat, base, free, 0xFFFF)
    fat.fh.fh.seek(base + fat.offset(free))
    fat.fh.fh.write(b"LOST AND FOUND ")
    fat.fh.fh.close()
    findings, _ = _check(copy)
    (lost,) = [f for f in findings if f["check"] == "lost"]
    assert f"cluster {free} (volume byte" in lost["detail"] and "'LOST AND FOUND ." in lost["detail"]


def test_fat_copies_and_the_boot_sector_backup(images, tmp_path):
    copy, base, fat = _damaged(images, tmp_path, "windel-FAT32-before.vhd")
    table = fat.table(0)[0]
    free = next(c for c in range(fat.end - 1, 2, -1) if table[c] == 0)
    _set(fat, base, free, 0x0FFFFFFF, copies=[1])           # FAT 2 only
    fat.fh.fh.seek(base + 6 * fat.sector + 3)
    fat.fh.fh.write(b"CHANGED!")                            # the backup boot sector's OEM name
    fat.fh.fh.close()
    findings, _ = _check(copy)
    (copies,) = [f for f in findings if f["check"] == "fat-copies"]
    assert copies["severity"] == "inconsistent" and f"for 1 cluster(s) ({free})" in copies["detail"]
    (boot,) = [f for f in findings if f["check"] == "boot"]
    assert "jump and OEM name" in boot["detail"]
    assert not [f for f in findings if f["check"] == "lost"]   # FAT 1 is the one the chains are read from


def test_a_chain_that_loops_and_garbage(images, tmp_path):
    import random

    copy, base, fat = _damaged(images, tmp_path, "windel-FAT32-before.vhd")
    chain = _chain_of(fat, "FILLER.BIN")
    _set(fat, base, chain[20], chain[3])
    fat.fh.fh.close()
    findings, _ = _check(copy)
    assert any(f["check"] == "chain" and "loops back to cluster" in f["detail"] for f in findings)
    image = io.BytesIO(copy.read_bytes())     # one copy, damaged in place (a fresh one per round held 1.9 GB)
    rng = random.Random(9)
    start = _offset(copy)
    for _ in range(40):
        with image.getbuffer() as raw:
            for _ in range(200):
                raw[start + rng.randrange(0, 2 << 20)] = rng.randrange(256)
        try:
            fatcheck.check(Window(image, start))
        except fatcheck.FatCheckError:
            pass


def test_entries_sharing_one_long_chain_cost_one_walk(images, tmp_path, monkeypatch):
    """The commit security review (2026-10-23): 500 root entries pointing at one chain of 30,000 clusters made the walk
    follow 15 million. The clusters followed are now budgeted at about four times the volume's."""
    copy, base, fat = _damaged(images, tmp_path, "windel-FAT.vhd")
    table = fat.table(0)[0]
    run = [c for c in range(2, fat.end) if table[c] == 0][:30000]
    for a, b in zip(run, run[1:]):
        _set(fat, base, a, b)
    _set(fat, base, run[-1], 0xFFFF)
    root_at = base + (fat.reserved + fat.fats * fat.fat_sectors) * fat.sector
    for i in range(500):
        entry = f"F{i:07d}BIN".encode() + bytes([0x20]) + bytes(14) + struct.pack("<HI", run[0], 30000 * fat.cluster)
        fat.fh.fh.seek(root_at + i * 32)
        fat.fh.fh.write(entry)
    fat.fh.fh.close()
    followed = []
    real = fatcheck._chain

    def counting(*args):
        chain, problem = real(*args)
        followed.append(len(chain))
        return chain, problem
    monkeypatch.setattr(fatcheck, "_chain", counting)
    findings, _ = _check(copy)
    assert sum(followed) <= 4 * fat.end + 1024 + 30000
    assert any("rest of the walk stopped" in f["detail"] for f in findings)


def test_a_huge_declared_fat_is_not_read_whole(images):
    """The commit security review (2026-10-23): the FAT was read at the size the BPB declares. Now only the bytes the
    volume's clusters need are read, and a FAT size that puts the data area past the volume's end is refused."""
    raw = bytearray((images / "windel-FAT32-before.vhd").read_bytes())
    start = _offset(images / "windel-FAT32-before.vhd")
    image = bytes(raw)
    reads = []

    class Spy(Window):
        def read(self, n=-1):
            reads.append(n)
            return super().read(n)
    fat = fatcheck.Fat(Spy(io.BytesIO(image), start))
    fat.table(0)[0]
    assert max(reads) <= -(-(-(-fat.end * 32 // 8)) // fat.sector) * fat.sector
    bigger = bytearray(raw)
    struct.pack_into("<I", bigger, start + 36, 0x7FFFFFFF)         # BPB_FATSz32
    with pytest.raises(fatcheck.FatCheckError, match="past the volume's end"):
        fatcheck.Fat(Window(io.BytesIO(bytes(bigger)), start))


def test_a_lost_directory_is_named_with_its_files(images, tmp_path):
    """TODO's lost directories in allocated clusters (chkdsk's FOUND.000): "Gone dir"'s entries in the root marked deleted
    while its clusters stay in use, as a crash mid-delete or a damaged directory leaves them. check-volume names the
    directory by its cluster, lists its files, and does not list their chains again as lost ones."""
    copy, base, fat = _damaged(images, tmp_path, "windel-FAT32-before.vhd")
    table = fat.table(0)[0]
    root_chain = fatcheck._chain(fat, table, fat.root_cluster, fat.end)[0]
    root = b"".join(fat.read(fat.offset(c), fat.cluster)[0] for c in root_chain)
    gone = None
    for at in range(0, len(root), 32):
        slot = root[at:at + 32]
        if slot[0] not in (0, 0xE5) and slot[11] & 0x3F == 0x0F:       # its long name's entries
            continue
        if slot[0] not in (0, 0xE5) and slot[11] & 0x10 and slot[:4] == b"GONE":
            gone = (at, (struct.unpack_from("<H", slot, 20)[0] << 16) | struct.unpack_from("<H", slot, 26)[0])
    assert gone is not None
    at = gone[0]
    while True:                                   # the 8.3 entry and the long-name entries before it: deleted
        cluster, inside = root_chain[at // fat.cluster], at % fat.cluster
        fat.fh.fh.seek(base + fat.offset(cluster) + inside)
        fat.fh.fh.write(b"\xe5")
        at -= 32
        if at < 0 or root[at + 11] & 0x3F != 0x0F:
            break
    fat.fh.fh.close()
    findings, coverage = _check(copy)
    (lost_dir,) = [f for f in findings if f["check"] == "lost-directory"]
    assert f"at cluster {gone[1]}" in lost_dir["detail"] and 'its ".." names cluster 0, the root' in lost_dir["detail"]
    assert "B.TXT (1 bytes)" in lost_dir["detail"] and "inner file.txt (6 bytes)" in lost_dir["detail"]
    assert coverage["lost directories"] == 1
    assert not [f for f in findings if f["check"] == "lost"]           # its files are named under it, not again
    assert coverage["clusters in use that no file reaches"] == 0


def test_with_mirroring_off_the_chains_are_read_from_the_active_fat(images, tmp_path):
    """The engineering review's D-512 (2026-12-15): with FAT32 mirroring off (BPB_ExtFlags bit 7) the active FAT is
    the one bits 0-3 name, and Windows keeps only it current; the check read every chain from FAT 1. A cluster in use
    in the active FAT 2 only is found (a lost chain), and the copies' note names FAT 2 as the one compared with."""
    copy, base, fat = _damaged(images, tmp_path, "windel-FAT32-before.vhd")
    table = fat.table(0)[0]
    free = next(c for c in range(fat.end - 1, 2, -1) if table[c] == 0)
    _set(fat, base, free, 0x0FFFFFFF, copies=[1])           # in use in FAT 2 only
    fat.fh.fh.seek(base + 40)
    fat.fh.fh.write(struct.pack("<H", 0x81))                # mirroring off, FAT 2 active
    fat.fh.fh.close()
    findings, coverage = _check(copy)
    assert coverage["active FAT"] == 2
    (copies,) = [f for f in findings if f["check"] == "fat-copies"]
    assert copies["severity"] == "note" and "FAT 1 differs from FAT 2" in copies["detail"]
    assert any(f["check"] == "lost" and str(free) in f["detail"] for f in findings), findings


def test_the_fat32_root_is_capped_as_other_directories_are(images, monkeypatch):
    """D-512 too: the FAT32 root was read whole, bounded only by the cluster count; every other directory is capped
    at MAX_DIRECTORY. The root is now, and says so (here with the cap below one cluster)."""
    with open(images / "windel-FAT32-before.vhd", "rb") as fh:
        cluster = fatcheck.Fat(Window(fh, _offset(images / "windel-FAT32-before.vhd"))).cluster
    monkeypatch.setattr(fatcheck, "MAX_DIRECTORY", cluster // 2)
    findings, _ = _check(images / "windel-FAT32-before.vhd")
    assert any(f["path"] == "/" and "more than the" in f["detail"] for f in findings), findings
