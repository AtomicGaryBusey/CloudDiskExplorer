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
data columns from P and Q together, three from P, Q and R. Q and R are OpenZFS's Reed-Solomon columns over GF(2^8)
(polynomial 0x11d): Horner's rule down the data columns, Q = Q * 2 XOR D_i and R = R * 4 XOR D_i, a shorter column
counting as zeros, so parity k is sum of D_i * (2^k)^(n-1-i). Lost columns are solved together from the parity
columns that are there: a small system over GF(2^8), inverted once per block (_rebuild).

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
        if missing > nparity:
            raise BlockError(f"{missing} of the RAID-Z's {len(disks)} disks not given: {nparity} can be rebuilt")

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < VDEV_DATA_START or not 0 < length <= MAX_BLOCK:
            raise BlockError(f"a RAID-Z read of {length} bytes at {offset}")
        columns = raidz_map(offset - VDEV_DATA_START, length, self.ashift, len(self.disks), self.nparity)
        width = columns[0][2]                       # the parity columns are the longest
        got: list = []
        for i, (disk, at, n) in enumerate(columns):
            if self.disks[disk] is None:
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
        """Fill the lost data columns from the parity columns that are there (P, Q, R: parity k weights data column
        j by (2^k)^(ndata-1-j); each data column zero-padded to the parity's width). For each parity used, its
        syndrome is the parity XOR the known columns' weighted sum; the lost columns are the solution of
        syndrome_k = sum over lost x of weight(k, x) * D_x, the k x k matrix inverted over GF(2^8)."""
        parities = [k for k in range(self.nparity) if got[k] is not None][:len(lost)]
        if len(parities) < len(lost):
            raise BlockError(f"{len(lost)} RAID-Z data columns lost and {len(parities)} parity column(s) there: "
                             f"not rebuilt")
        pad = [None if c is None else c.ljust(width, b"\0") for c in got]
        known = [j for j in range(ndata) if got[first + j] is not None]

        def weight(k: int, j: int) -> int:
            return _pow2(k * (ndata - 1 - j))           # (2^k)^(ndata-1-j)

        syndromes = []
        for k in parities:
            acc = pad[k]
            for j in known:
                w = weight(k, j)
                acc = _xor(acc, pad[first + j] if w == 1 else pad[first + j].translate(_mul_table(w)))
            syndromes.append(acc)
        xs = [x - first for x in lost]
        inverse = _invert([[weight(k, x) for x in xs] for k in parities])
        for row, x in zip(inverse, lost):
            acc = bytes(width)
            for coefficient, syndrome in zip(row, syndromes):
                if coefficient:
                    acc = _xor(acc, syndrome.translate(_mul_table(coefficient)))
            got[x] = acc[:columns[x][2]]


def _gmul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _invert(matrix: list) -> list:
    """The inverse of a small square matrix over GF(2^8), by Gauss-Jordan elimination; BlockError if singular."""
    n = len(matrix)
    m = [list(row) + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(matrix)]
    for col in range(n):
        pivot = next((r for r in range(col, n) if m[r][col]), None)
        if pivot is None:
            raise BlockError("a RAID-Z rebuild's equations have no single solution")
        m[col], m[pivot] = m[pivot], m[col]
        scale = _inv(m[col][col])
        m[col] = [_gmul(v, scale) for v in m[col]]
        for r in range(n):
            if r != col and m[r][col]:
                factor = m[r][col]
                m[r] = [v ^ _gmul(factor, w) for v, w in zip(m[r], m[col])]
    return [row[n:] for row in m]
