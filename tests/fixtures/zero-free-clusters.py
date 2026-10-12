"""Zero the free clusters of an NTFS volume inside a disk image, in place.

Used for tests/fixtures/timecheck.vhd.gz: Windows' `create vdisk type=fixed` doesn't zero the new
file, so the free space of the test volume held stale data from the host disk. Zeroing every cluster
that $Bitmap marks free (and the gap before the partition) keeps the fixture small and free of
unrelated data; NTFS structures and files are untouched.

    python3 tests/fixtures/zero-free-clusters.py IMAGE PARTITION_OFFSET
"""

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
        fh.seek(512)
        fh.write(b"\0" * (partition - 512))  # between the MBR and the partition
    print(f"zeroed {zeroed} free clusters")


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
