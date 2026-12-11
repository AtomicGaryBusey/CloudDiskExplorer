"""RAID-Z: a block's columns across the disks of a RAID-Z vdev, as OpenZFS lays them out (research backlog Z-4).

A block at vdev offset OFF (a DVA's offset) of PSIZE bytes is first padded to whole sectors of 2^ashift. With D disks
and P parity columns, its S sectors make rows of D - P data sectors: Q = S // (D - P) full rows and R left over. The
first P columns are parity (P: the XOR of the data columns; Q and R: Reed-Solomon, not used here), then the data
columns, starting on disk (OFF >> ashift) % D and wrapping to the next row's offset past the last disk. Columns before
BC = R + P (when R) hold Q + 1 sectors, the rest Q; when Q is 0 only BC columns exist. On RAID-Z1, a block whose offset
has bit 20 set swaps its parity column with its first data column (vdev_raidz_map_alloc's rotation, which spreads
parity over the disks). The block's bytes are its data columns in order.

Each column is read on its disk VDEV_DATA_START past the start. One disk not given is rebuilt from P (the XOR of the
others, enough for any one missing column); two or more are refused here, as Q is not computed.

Source: the layout as OpenZFS's vdev_raidz.c describes it (vdev_raidz_map_alloc); no code taken.
"""

from __future__ import annotations

from .blkptr import BlockError, MAX_BLOCK, VDEV_DATA_START


def raidz_map(offset: int, size: int, ashift: int, dcols: int, nparity: int) -> list[tuple[int, int, int]]:
    """(disk, offset on that disk past its first 4 MiB, bytes) of each column of a block, parity first."""
    if not 1 <= nparity < dcols or not 9 <= ashift <= 17:
        raise BlockError(f"a RAID-Z of {dcols} disks with {nparity} parity and 2^{ashift}-byte sectors")
    unit = 1 << ashift
    b = offset >> ashift
    s = -(-size // unit)
    q, r = divmod(s, dcols - nparity)
    bc = r + nparity if r else 0
    acols = dcols if q else bc
    first = b % dcols
    row = (b // dcols) << ashift
    out = []
    for c in range(acols):
        col, at = first + c, row
        if col >= dcols:
            col, at = col - dcols, at + unit
        out.append((col, at, (q + 1 if c < bc else q) << ashift))
    if nparity == 1 and offset & (1 << 20) and len(out) > 1:
        (d0, o0, n0), (d1, o1, n1) = out[0], out[1]
        out[0], out[1] = (d1, o1, n0), (d0, o0, n1)
    return out


class RaidzVdev:
    """read_at(offset, length) over a RAID-Z vdev's disks, as blkptr.read calls it: `offset` is VDEV_DATA_START plus a
    DVA's offset, `length` the block's physical size. `disks` is each child's read_at, in the vdev's order, or None for
    one not given."""

    def __init__(self, disks: list, ashift: int, nparity: int, problems: list | None = None):
        self.disks, self.ashift, self.nparity = disks, ashift, nparity
        self.problems = problems if problems is not None else []
        missing = sum(1 for d in disks if d is None)
        if missing > 1:
            raise BlockError(f"{missing} of the RAID-Z's {len(disks)} disks not given: one can be rebuilt here")

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < VDEV_DATA_START or not 0 < length <= MAX_BLOCK:
            raise BlockError(f"a RAID-Z read of {length} bytes at {offset}")
        columns = raidz_map(offset - VDEV_DATA_START, length, self.ashift, len(self.disks), self.nparity)
        data = []
        lost = None
        for i, (disk, at, n) in enumerate(columns):
            if i < self.nparity and i != 0:
                continue                        # Q and R: not needed while P is
            if self.disks[disk] is None:
                if i >= self.nparity:
                    lost = i
                data.append(None)
                continue
            got = self.disks[disk](VDEV_DATA_START + at, n)
            data.append(got.ljust(n, b"\0") if len(got) < n else got)
        if lost is not None:
            parity = data[0]
            if parity is None:
                raise BlockError("a RAID-Z block's parity and a data column are both on disks not given")
            rebuilt = bytearray(parity)
            for i in range(self.nparity, len(columns)):
                if i != lost and data[i - self.nparity + 1] is not None:
                    for k, byte in enumerate(data[i - self.nparity + 1]):
                        rebuilt[k] ^= byte
            data[lost - self.nparity + 1] = bytes(rebuilt[:columns[lost][2]])
        return b"".join(data[1:])[:length]
