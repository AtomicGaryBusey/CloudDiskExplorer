"""Fixes for dissect.fat: a cluster chain that loops is followed forever, lower-case short names show in capitals,
and a FAT32 volume with mirroring turned off is read from its first FAT, not the one kept current.

`FAT.chain` follows FAT entries until an end-of-chain, bad or free value. A chain whose entries
form a loop (FAT[c] = c, or a longer cycle) never reaches one, and `DirectoryEntry.dataruns`
puts the chain into a list, so listing that directory or reading that file grows memory until the
process dies. One changed FAT entry (crafted or plain corruption) is enough.

`patch()` replaces `FAT.chain` with the same walk plus Brent's cycle detection (constant memory,
one comparison per cluster) and a cap at the FAT's entry count, the most clusters a valid chain can
have. A loop raises `FatChainError` (a dissect.fat `Error`), which the directory walker counts as
an unreadable directory and `cat`/`cp` report as an error.

A name such as `agent.log` that fits 8.3 and is all lower case gets no long-name entries: Windows stores it as
`AGENT   LOG` and records the case in two bits of the entry's reserved byte (DIR_NTRes): 0x08, the name is lower
case, and 0x10, the extension is. Windows and Linux (`CASE_LOWER_BASE` and `CASE_LOWER_EXT` in the kernel's
include/uapi/linux/msdos_fs.h) show it as `agent.log`; dissect.fat ignores the bits and gives `AGENT.LOG`
(dissect.fat#44). Only A-Z are lowered, as Windows lowers them; Linux lowers through its code page's table, so for
other letters the two can differ, and Windows is followed.
`patch()` applies them to the name of an entry without a long name. `short_name` stays as stored.
"""

from __future__ import annotations

import errno

from dissect.util.stream import RangeStream

from . import damaged, seeking
from .damaged import Budget, around, exact
from .exfat import MAX_FAILED
from .unread import SECTOR, damage

_patched = False

CASE_LOWER_BASE, CASE_LOWER_EXT = 0x08, 0x10


def _lower(text: str) -> str:
    """Lower case A-Z only, as Windows does (`Fat8dot3ToString` in Microsoft's fastfat source, which skips a
    double-byte character's two bytes): every other character keeps the case it is stored in. Until 2026-10-24 this
    lowered every letter, so 'Ä' (cp437 0x8E) showed as 'ä', a name Windows does not show."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in text)


def cased_short_name(short_name: str, nt_res: int) -> str:
    """The 8.3 name as Windows shows it, given DIR_NTRes."""
    base, dot, ext = short_name.partition(".")
    if nt_res & CASE_LOWER_BASE:
        base = _lower(base)
    if nt_res & CASE_LOWER_EXT:
        ext = _lower(ext)
    return base + dot + ext


class FatTable:
    """A FAT, read from the second where a sector of the first cannot be read: `used` gets ("byte", where) of each."""

    def __init__(self, first, second, used: set):
        self.first, self.second, self.used, self.pos, self.size = first, second, used, 0, first.size
        self.bad: set[int] = set()      # sectors known not to be readable, of the first and of both: entries are read
        self.lost: set[int] = set()     # one by one, and a failing disk takes seconds to say so
        self.budget = Budget(damaged.MAX_FAILED)

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = 0) -> int:
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def read(self, n: int = -1) -> bytes:
        at = self.pos
        n = max(0, self.size - at) if n is None or n < 0 else n
        if self.bad and at // SECTOR in self.bad and (at + n - 1) // SECTOR == at // SECTOR:
            data = self._other(at, at + n)
        else:
            try:
                self.first.seek(at)
                data = self.first.read(n)
            except OSError as exc:
                if damage(exc) is None:
                    raise
                data = self._around(at, n)
        self.pos = at + len(data)
        return data

    def _around(self, at: int, n: int) -> bytes:
        data, bad = around(self.first, at, n, self.budget)
        out = bytearray(data)
        for start, end in bad:
            self.bad.update(range(start // SECTOR, (end - 1) // SECTOR + 1))
            out[start - at:end - at] = self._other(start, end)
        return bytes(out)

    def _other(self, start: int, end: int) -> bytes:
        """The second FAT's bytes. A place that neither has is asked for once."""
        sectors = range(start // SECTOR, (end - 1) // SECTOR + 1)
        if self.second is None or not self.lost.isdisjoint(sectors):
            raise OSError(errno.EIO, f"the FAT cannot be read at byte {start} of it")
        try:
            data = exact(self.second, start, end - start)
        except OSError as exc:
            if damage(exc) is not None and len(sectors) == 1:
                self.lost.update(sectors)
            raise
        self.used.add(("byte", start))
        return data


def from_second(fat, cluster: int) -> bool:
    """Whether the entry of `cluster`, once read, was the second FAT's: the first's leads nowhere, or lies in a sector
    of it that cannot be read."""
    if cluster in getattr(fat, "cdexp_from_second", ()):
        return True
    bad = getattr(fat.fh, "bad", None)
    if not bad:
        return False
    at = cluster * fat.bits_per_entry // 8
    return at // SECTOR in bad or (at + (3 if fat.bits_per_entry == 32 else 1)) // SECTOR in bad


def folder_runs(fs, cluster: int) -> tuple[list[tuple[int, int]], str | None]:
    """((cluster - 2, count) of a folder's clusters, why there may be more): a chain that breaks gives the clusters
    before the break and the one whose entry is broken, which is still the folder's."""
    from dissect.fat.exceptions import Error

    clusters, why = [], None
    try:
        for at in fs.fat.chain(cluster):
            clusters.append(at)
    except (Error, OSError, ValueError) as exc:
        if isinstance(exc, OSError) and damage(exc) is None:
            raise
        last = cluster
        if clusters:
            last = fs.fat.link(clusters[-1])
        if not 2 <= last < fs.data_stream.size // fs.cluster_size + 2 or last in clusters[-1:]:
            if not clusters:
                raise
        elif last not in set(clusters):
            clusters.append(last)
        why = f"its cluster chain breaks after {len(clusters)} cluster(s) ({exc or type(exc).__name__})"
    runs: list[list[int]] = []
    for at in clusters:
        if runs and runs[-1][0] + runs[-1][1] == at - 2:
            runs[-1][1] += 1
        else:
            runs.append([at - 2, 1])
    return [(start, count) for start, count in runs], why


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.fat import exceptions, fat

    class FatChainError(exceptions.Error):
        pass

    def usable(self, value: int) -> bool:
        """Whether a FAT entry leads to a cluster or ends a chain."""
        bits = self.bits_per_entry
        return (fat.DATA_CLUSTER_MIN <= value <= fat.mask(fat.DATA_CLUSTER_MAX, bits) and value < self.entry_count
                or fat.mask(fat.END_OF_CLUSTER_MIN, bits) <= value <= fat.mask(fat.END_OF_CLUSTER_MAX, bits)
                or bits == 12 and value == fat.FAT12_EOC)

    def link(self, cluster: int) -> int:
        """The entry of a cluster that is in use: the second FAT's where this one's leads nowhere (free, bad, or no
        cluster's number), as a chain has no such entry. Which were taken from there is counted."""
        value = self.get(cluster)
        second = getattr(self, "cdexp_second", None)
        if second is None or usable(self, value):
            return value
        try:
            other = second.get(cluster)
        except OSError as exc:
            if damage(exc) is None:
                raise
            return value
        if not usable(self, other):
            return value
        self.cdexp_from_second.add(cluster)
        return other

    fat.FAT.link, fat.FAT.usable = link, usable

    def chain(self, cluster: int):
        bits = self.bits_per_entry
        data_max = fat.mask(fat.DATA_CLUSTER_MAX, bits)
        eoc_min = fat.mask(fat.END_OF_CLUSTER_MIN, bits)
        eoc_max = fat.mask(fat.END_OF_CLUSTER_MAX, bits)
        bad = fat.mask(fat.BAD_CLUSTER, bits)
        start = cluster
        tortoise, power, lam, steps = cluster, 1, 0, 0
        while True:
            value = self.link(cluster)
            if fat.DATA_CLUSTER_MIN <= value <= data_max:
                yield cluster
            if bits == 12 and value == fat.FAT12_EOC:
                yield cluster
                break
            if eoc_min <= value <= eoc_max:
                yield cluster
                break
            if value == bad:
                raise exceptions.BadClusterError(cluster)
            if value == fat.FREE_CLUSTER:
                raise exceptions.FreeClusterError(cluster)
            cluster = value
            steps += 1
            if cluster == tortoise or steps > self.entry_count:
                raise FatChainError(f"FAT cluster chain from cluster {start} loops (at cluster {cluster})")
            lam += 1
            if lam == power:  # Brent: move the tortoise to the hare at each power of two
                tortoise, power, lam = cluster, power * 2, 0

    fat.FAT.chain = chain

    # FAT32 with mirroring turned off (BPB_ExtFlags bit 7) keeps only the FAT its bits 0-3 name current; dissect.fat
    # reads the first ("Only parse the first FAT for now"), whose chains and free clusters can then be stale. The
    # FAT read is the active one (asked of volume metadata by the MCP server, 2026-11-19; read from 2026-12-03).
    original_fs_init = fat.FATFS.__init__

    def fs_init(self, fh, *args, **kwargs):
        original_fs_init(self, fh, *args, **kwargs)
        self.cdexp_active_fat = 0
        if self.type != fat.Fattype.FAT32:
            return
        flags = int(getattr(self.bpb_ext, "BPB_ExtFlags", 0))
        active = flags & 0x0F
        if flags & 0x80 and 0 < active < (self.bpb.BPB_NumFATs or 1):
            start = (self.bpb.BPB_RsvdSecCnt + active * self.fat_size) * self.sector_size
            self.fat = fat.FAT(RangeStream(fh, start, self.fat_size * self.sector_size), self.type)
            self.cdexp_active_fat = active

    fat.FATFS.__init__ = fs_init

    original_whole = fat.FATFS.__init__

    def fs_init_whole(self, fh, *args, **kwargs):
        original_whole(self, fh, *args, **kwargs)
        start = self.bpb.BPB_RsvdSecCnt * self.sector_size
        size = self.fat_size * self.sector_size
        mirrored = not (self.type == fat.Fattype.FAT32 and int(getattr(self.bpb_ext, "BPB_ExtFlags", 0)) & 0x80)
        second = None
        if mirrored and self.bpb.BPB_NumFATs >= 2:
            second = RangeStream(fh, start + size, size)
            self.fat.cdexp_second = fat.FAT(FatTable(second, None, set()), self.type)
        self.fat.cdexp_from_second = set()          # clusters whose entry was taken from the second FAT
        self.cdexp_failing = Budget(MAX_FAILED)     # of its folders
        self.fat.fh = FatTable(self.fat.fh, second, self.fat.cdexp_from_second)

    fat.FATFS.__init__ = fs_init_whole

    original_init = fat.DirectoryEntry.__init__

    def init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        if not self.ldirents and self.dirent is not None and self.dirent.DIR_NTRes & (CASE_LOWER_BASE | CASE_LOWER_EXT):
            self.name = cased_short_name(self.short_name, self.dirent.DIR_NTRes)

    fat.DirectoryEntry.__init__ = init
    fat.FatChainError = FatChainError
    _patched = True
