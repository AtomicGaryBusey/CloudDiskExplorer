"""Clusters a FAT or exFAT volume has in use that no live entry of its folders names, for the index.

A folder ends at its first zeros. Where its last sector was overwritten with zeros the names there are missing, and the
folder looks as one that ends there: about one sound folder in 16 does. What tells them apart is outside the folder: what
the missing names had is still in use. So the clusters are compared where a folder ends so, and only there
(`check-volume` does it always, and says which clusters they are).
"""
from __future__ import annotations

import sys
from array import array

from .damaged import Ends

MOST = 1 << 24              # clusters of a volume that are compared: a byte is kept of each
PIECE = 1 << 20
BYTES = [bytes(byte >> bit & 1 for bit in range(8)) for byte in range(256)]


class Named:
    """What the live entries of a volume name. Kept as numbers alone, as a volume can hold millions of files."""

    def __init__(self, clusters: int):
        self.end = max(0, clusters) + 2         # (a crafted boot sector's data area can end before it begins)
        self.few = clusters <= MOST
        self.ends = Ends()
        self.runs = array("Q")                  # first cluster << 32 | how many follow each other
        self.chains = array("Q")                # exFAT's that are followed in its FAT, in the same form

    def names(self, first: int, count: int = 1, chain: bool = False) -> None:
        if self.few and 2 <= first < self.end and count > 0:
            (self.chains if chain else self.runs).append(first << 32 | min(count, self.end - first if not chain else self.end))

    def flags(self) -> bytearray:
        """A byte for each cluster number: whether `runs` have it. Each is set once, however many entries claim it."""
        out, done = bytearray(self.end), 0
        for run in sorted(self.runs):
            first, end = run >> 32, (run >> 32) + (run & 0xFFFFFFFF)
            first = max(first, done)
            if first < end:
                out[first:end] = b"\1" * (end - first)
                done = end
        return out

    @property
    def asked(self) -> bool:
        return self.few and bool(self.ends.folders)

    def not_compared(self) -> str | None:
        if not self.few and self.ends.folders:
            return (f"whether clusters are in use that nothing listed names was not looked at, as the volume has more than {MOST:,}: "
                    f"`check-volume` does")
        return None


def said(count: int, what: str, ends: Ends, also: str = "") -> str:
    return (f"{count:,} {what} are in use, and nothing that is listed names them, so names can be missing: {ends.said(also)}. "
            f"`check-volume` says which clusters")


def exfat(fs, named: Named) -> str | None:
    """What is to be said of an exFAT volume's clusters, or None."""
    if not named.asked or not fs.has_bitmap():
        return None
    in_use = bytearray(2) + b"".join(BYTES[byte] for byte in fs.allocation_bitmap())
    in_use = in_use[:named.end].ljust(named.end, b"\0")
    for start, end in fs.bitmap_not_read():         # what cannot be read of it is not said to be in use
        start, end = min(2 + start * 8, named.end), min(2 + end * 8, named.end)
        in_use[start:end] = bytes(end - start)
    in_use, flags = int.from_bytes(in_use, "little"), named.flags()

    def left() -> int:
        return (in_use ^ in_use & int.from_bytes(flags, "little")).bit_count()
    broken, budget = 0, 2 * named.end
    if left():
        for first, count in [(fs.root_cluster, 0), *fs.own_clusters, *((c >> 32, c & 0xFFFFFFFF) for c in named.chains)]:
            if budget <= 0:
                return (f"whether clusters are in use that nothing listed names is not known, as entries share clusters, more than the "
                        f"volume has: {named.ends.said()}")
            found, breaks = fs.chain_of(first, min(count or named.end, budget))
            budget -= max(1, len(found))
            for cluster in found:
                flags[cluster] = 1
            broken += breaks or len(found) < count
    count = left()
    if not count:
        return None
    return said(count, "cluster(s)", named.ends, ", and each empty one") + (
        f". Some can be of the {broken} listed entries whose cluster chain breaks" if broken else "")


def fat(fs, named: Named) -> str | None:
    """What is to be said of a FAT volume's clusters, or None: the chains whose first cluster no entry names."""
    if not named.asked:
        return None
    table = fs.fat
    end = min(named.end, table.entry_count)
    values = _entries(table, end)
    pointed = named.flags()
    # an entry of the first FAT that leads nowhere is read from the second (fatfix), so what either leads to has a name
    second = getattr(table, "cdexp_second", None) if table.cdexp_from_second else None
    for entries in (values, *([_entries(second, end)] if second is not None else [])):
        for value in entries:
            if 2 <= value < end:
                pointed[value] = 1
    count = sum(1 for cluster in range(2, end) if values[cluster] and not pointed[cluster] and table.usable(values[cluster]))
    return said(count, "chain(s) of clusters", named.ends) if count else None


def _entries(table, end: int):
    """The first `end` entries of a FAT."""
    if table.bits_per_entry == 12:
        return [table.get(cluster) for cluster in range(end)]
    kind, width = ("H", 2) if table.bits_per_entry == 16 else ("I", 4)
    out = array(kind)
    table.fh.seek(0)
    while len(out) < end:
        piece = table.fh.read(min(PIECE, (end - len(out)) * width))
        piece = piece[:len(piece) // width * width]
        if not piece:
            raise OSError(f"the FAT ends after {len(out)} entries")
        out.frombytes(piece)
    if sys.byteorder == "big":
        out.byteswap()
    return array("I", (value & 0x0FFFFFFF for value in out)) if width == 4 else out
