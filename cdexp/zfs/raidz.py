"""RAID-Z: a block's columns across the disks of a RAID-Z vdev, as OpenZFS lays them out (research backlog Z-4).

A block at vdev offset OFF (a DVA's offset) of PSIZE bytes is first padded to whole sectors of 2^ashift. With D disks
and P parity columns, its S sectors make rows of D - P data sectors: Q = S // (D - P) full rows and R left over. The
first P columns are parity (P: the XOR of the data columns; Q and R: Reed-Solomon, not used here), then the data
columns, starting on disk (OFF >> ashift) % D and wrapping to the next row's offset past the last disk. Columns before
BC = R + P (when R) hold Q + 1 sectors, the rest Q; when Q is 0 only BC columns exist. On RAID-Z1, a block whose offset
has bit 20 set swaps its parity column with its first data column (vdev_raidz_map_alloc's rotation, which spreads
parity over the disks). The block's bytes are its data columns in order.

Each column is read on its disk VDEV_DATA_START past the start. Disks not given are rebuilt from parity: one missing
data column from P (the XOR of the data columns), or from Q when P's own disk is the other one missing; two missing
data columns from P and Q together. Q is OpenZFS's Reed-Solomon column over GF(2^8) (polynomial 0x11d): Horner's rule
down the data columns, Q = Q * 2 XOR D_i, a shorter column counting as zeros, so Q = sum of D_i * 2^(n-1-i). RAID-Z3's
R is not computed: three disks missing are refused.

Source: the layout as OpenZFS's vdev_raidz.c describes it (vdev_raidz_map_alloc); no code taken.
"""

from __future__ import annotations

from .blkptr import BlockError, MAX_BLOCK, VDEV_DATA_START

_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul_table(factor: int) -> bytes:
    """A byte-translation table multiplying every byte by `factor` in GF(2^8)."""
    if factor == 0:
        return bytes(256)
    lf = _LOG[factor]
    return bytes([0] + [_EXP[_LOG[b] + lf] for b in range(1, 256)])


def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def _pow2(e: int) -> int:
    return _EXP[e % 255]


def _inv(x: int) -> int:
    return _EXP[255 - _LOG[x]]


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
        can = min(nparity, 2)
        if missing > can:
            raise BlockError(f"{missing} of the RAID-Z's {len(disks)} disks not given: {can} can be rebuilt here")

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < VDEV_DATA_START or not 0 < length <= MAX_BLOCK:
            raise BlockError(f"a RAID-Z read of {length} bytes at {offset}")
        columns = raidz_map(offset - VDEV_DATA_START, length, self.ashift, len(self.disks), self.nparity)
        width = columns[0][2]                       # the parity columns are the longest
        got: list = []
        for i, (disk, at, n) in enumerate(columns):
            if self.disks[disk] is None or (i >= 2 and i < self.nparity):     # R: not used
                got.append(None)
                continue
            raw = self.disks[disk](VDEV_DATA_START + at, n)
            got.append(raw.ljust(n, b"\0") if len(raw) < n else raw)
        first = self.nparity
        ndata = len(columns) - first
        lost = [i for i in range(first, len(columns)) if got[i] is None]
        if lost:
            self._rebuild(got, columns, lost, first, ndata, width)
        return b"".join(got[first:])[:length]

    def _rebuild(self, got: list, columns: list, lost: list, first: int, ndata: int, width: int) -> None:
        """Fill the lost data columns from P and, where needed, Q (each data column zero-padded to the parity's
        width; data column j is weighted 2^(ndata-1-j) in Q)."""
        p = got[0]
        q = got[1] if self.nparity >= 2 else None
        pad = [None if c is None else c.ljust(width, b"\0") for c in got]
        known = [j for j in range(ndata) if got[first + j] is not None]
        if len(lost) == 1 and p is not None:
            acc = p
            for j in known:
                acc = _xor(acc, pad[first + j])
            x = lost[0]
            got[x] = acc[:columns[x][2]]
            return
        if q is None:
            raise BlockError("a RAID-Z block's lost columns need parity on disks not given")
        qq = q.ljust(width, b"\0")
        for j in known:
            qq = _xor(qq, pad[first + j].translate(_mul_table(_pow2(ndata - 1 - j))))
        if len(lost) == 1:                          # P's own disk missing too: Q alone gives the column
            x = lost[0]
            gx = _pow2(ndata - 1 - (x - first))
            got[x] = qq.translate(_mul_table(_inv(gx)))[:columns[x][2]]
            return
        if p is None or len(lost) != 2:
            raise BlockError(f"{len(lost)} RAID-Z data columns lost: not rebuilt here")
        pp = p
        for j in known:
            pp = _xor(pp, pad[first + j])
        x, y = lost
        gx, gy = _pow2(ndata - 1 - (x - first)), _pow2(ndata - 1 - (y - first))
        # pp = Dx ^ Dy, qq = gx*Dx ^ gy*Dy  ->  Dx = (qq ^ gy*pp) / (gx ^ gy)
        dx = _xor(qq, pp.translate(_mul_table(gy))).translate(_mul_table(_inv(gx ^ gy)))
        got[x] = dx[:columns[x][2]]
        got[y] = _xor(pp, dx)[:columns[y][2]]
