"""Zero the free clusters of an NTFS volume inside a disk image, in place.

Used for tests/fixtures/timecheck.vhd.gz, history.vhd.gz and dedup-*.vhd.xz: Windows' `create vdisk type=fixed`
doesn't zero the new file, so the free space of the test volume held stale data from the host disk, and neither
does Volume Shadow Copy when it preallocates its storage. Zeroing every cluster that $Bitmap marks free, the gap
before the partition (on a GPT disk, after the GPT and its partition entries), and the shadow storage that no
shadow copy uses keeps the fixtures small and free of unrelated data; NTFS structures, files and shadow copies
read the same.

    python3 tests/fixtures/zero-free-clusters.py IMAGE PARTITION_OFFSET
"""

import struct
import sys

from dissect.ntfs import NTFS


class _Window:
    """A file-like view of `fh` starting at `base` (the partition)."""

    def __init__(self, fh, base: int):
        self.fh, self.base, self.pos = fh, base, 0

    def seek(self, offset: int, whence: int = 0) -> int:
        self.pos = offset if whence == 0 else self.pos + offset
        return self.pos

    def tell(self) -> int:
        return self.pos

    def read(self, n: int = -1) -> bytes:
        self.fh.seek(self.base + self.pos)
        data = self.fh.read(n)
        self.pos += len(data)
        return data


VSS_IDENTIFIER = bytes.fromhex("6b87083876c1484eb7ae04046e6cc752")
VSS_BLOCK = 16384


def zero_unused_shadow_storage(fh, partition: int, fs) -> int:
    """Zero the 16 KiB blocks of the shadow-copy storage files that hold neither VSS metadata (which
    starts with the VSS identifier) nor a block a shadow copy references. Windows preallocates this
    storage without zeroing it, so its unused part is leftover host data."""
    from dissect.volume import vss

    import cdexp.vssfix

    cdexp.vssfix.patch()
    try:
        stores = vss.VSS(_Window(fh, partition)).catalog.stores
    except Exception:
        return 0
    used = {d.store_offset for store in stores for d in store.block_list.map.map.values()
            if getattr(d, "store_offset", None)}
    root = fs.mft.get("/System Volume Information")
    zeroed = 0
    for entry in root.index("$I30").entries():
        if entry.is_end:
            continue
        record = entry.dereference()
        if "{3808876b-c176-4e48-b7ae-04046e6cc752}" not in record.filename:
            continue
        for lcn, count in record.dataruns():
            if lcn is None:
                continue
            start, end = lcn * fs.cluster_size, (lcn + count) * fs.cluster_size
            for offset in range(start, end, VSS_BLOCK):
                fh.seek(partition + offset)
                head = fh.read(16)
                if offset in used or head == VSS_IDENTIFIER:
                    continue
                fh.seek(partition + offset)
                fh.write(b"\0" * min(VSS_BLOCK, end - offset))
                zeroed += 1
    return zeroed


def main(path: str, partition: int) -> None:
    with open(path, "r+b") as fh:
        end = fh.seek(0, 2) - 512  # keep the VHD footer
        fs = NTFS(_Window(fh, partition))
        bitmap = fs.mft.get("$Bitmap").open().read()
        cluster = fs.cluster_size
        zeroed = 0
        for number in range(len(bitmap) * 8):
            offset = partition + number * cluster
            if offset + cluster > end:
                break
            if not (bitmap[number // 8] >> (number % 8)) & 1:
                fh.seek(offset)
                fh.write(b"\0" * cluster)
                zeroed += 1
        gap = 512  # between the MBR and the partition; on a GPT disk, after the header and its partition entries
        fh.seek(512)
        header = fh.read(92)
        if header[:8] == b"EFI PART":
            entries_lba, count, size = struct.unpack_from("<QII", header, 0x48)
            gap = max(gap, entries_lba * 512 + count * size)
        if gap < partition:
            fh.seek(gap)
            fh.write(b"\0" * (partition - gap))
        shadow = zero_unused_shadow_storage(fh, partition, fs)
    print(f"zeroed {zeroed} free clusters and {shadow} unused shadow-storage blocks")


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
