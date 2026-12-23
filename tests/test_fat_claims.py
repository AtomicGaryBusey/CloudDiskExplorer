"""Deleted FAT entries that name a cluster something else has: a live directory (moved there by a rename, or a new one
in a removed directory's cluster). Found by comparing cdexp with macOS's own listing of random FAT volumes (2026-12-23).
The volumes are written here byte by byte, so what each cluster holds is known."""

import struct

from cdexp import files
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume
from cdexp.index import build_index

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
