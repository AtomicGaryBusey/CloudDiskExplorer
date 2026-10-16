"""Hardening for dissect.fat: a cluster chain that loops is followed forever.

`FAT.chain` follows FAT entries until an end-of-chain, bad or free value. A chain whose entries
form a loop (FAT[c] = c, or a longer cycle) never reaches one, and `DirectoryEntry.dataruns`
puts the chain into a list, so listing that directory or reading that file grows memory until the
process dies. One changed FAT entry (crafted or plain corruption) is enough.

`patch()` replaces `FAT.chain` with the same walk plus Brent's cycle detection (constant memory,
one comparison per cluster) and a cap at the FAT's entry count, the most clusters a valid chain can
have. A loop raises `FatChainError` (a dissect.fat `Error`), which the directory walker counts as
an unreadable directory and `cat`/`cp` report as an error.
"""

from __future__ import annotations

_patched = False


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
    fat.FatChainError = FatChainError
    _patched = True
