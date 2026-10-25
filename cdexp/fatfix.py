"""Fixes for dissect.fat: a cluster chain that loops is followed forever, and lower-case short names show in capitals.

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


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.fat import exceptions, fat

    class FatChainError(exceptions.Error):
        pass

    def chain(self, cluster: int):
        bits = self.bits_per_entry
        data_max = fat.mask(fat.DATA_CLUSTER_MAX, bits)
        eoc_min = fat.mask(fat.END_OF_CLUSTER_MIN, bits)
        eoc_max = fat.mask(fat.END_OF_CLUSTER_MAX, bits)
        bad = fat.mask(fat.BAD_CLUSTER, bits)
        start = cluster
        tortoise, power, lam, steps = cluster, 1, 0, 0
        while True:
            value = self.get(cluster)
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

    original_init = fat.DirectoryEntry.__init__

    def init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        if not self.ldirents and self.dirent is not None and self.dirent.DIR_NTRes & (CASE_LOWER_BASE | CASE_LOWER_EXT):
            self.name = cased_short_name(self.short_name, self.dirent.DIR_NTRes)

    fat.DirectoryEntry.__init__ = init
    fat.FatChainError = FatChainError
    _patched = True
