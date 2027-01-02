r"""check-volume on FAT12, FAT16 and FAT32: what chkdsk looks at, reported and never repaired.

Written from Microsoft's FAT specification (FAT: General Overview of On-Disk Format, 1.03), reading the boot sector,
the FATs and the directories from the volume's bytes here rather than through the parser the volume is browsed with,
so a fault in one is not hidden by the other. One step is shared: where a folder's entries go on after an end mark that is
damage (fatdeleted.past_ends), or what `ls` lists would be said here to be lost.

- the FAT copies: each FAT should be the same as the first, unless FAT32's mirroring is turned off (BPB_ExtFlags);
- FAT32's backup boot sector (BPB_BkBootSec, sector 6) against the boot sector;
- FSInfo's free cluster count against the FAT's (Windows does not always keep it current: a note);
- the volume's dirty flags in FAT[1]: not unmounted cleanly, and disk errors seen (FAT16 and FAT32);
- each live file's and directory's cluster chain: from its first cluster to an end-of-chain mark, through clusters
  in the data area that are in use; a chain that loops, runs into a free or bad cluster or out of the data area, is
  shorter than the file's size needs (its end is lost) or longer (clusters past its size), and clusters two chains
  share (cross-linked);
- lost directories: a lost chain that starts with a directory's "." entry, walked like the root, its entries named (and
  its files' chains checked and claimed under it), as chkdsk recovers them into FOUND.000\DIR0000;
- lost chains: clusters the FAT marks in use that no file or directory reaches, as chkdsk gathers into FOUND.000;
  each chain's first cluster, length and first bytes are listed, to be read with `cat`'s raw route or exported.

A place that cannot be read costs what lies in it, not the check: it is said ("unread"), and the rest is checked. The
entries of a FAT that cannot be read are taken from another FAT that is kept the same, as the reader takes them. Where
a folder's entries or the way on along a chain are not known, a cluster that nothing reaches may belong to what was
not read, so it is given as a note and not called lost.
"""

from __future__ import annotations

import struct
from array import array

from .damaged import MAX_FAILED, Budget, Ends, Gaps, pieces
from .exfat import gaps_said
from .fatdeleted import NO_ENTRY, past_ends
from .mftmirror import boot_sector

MAX_CLUSTERS = 1 << 26          # clusters checked at most (FAT32 allows 2^28; arrays of 4 bytes each)
MAX_ENTRIES = 2_000_000         # directory entries walked
MAX_DIRECTORY = 2 << 20         # bytes: 65536 entries of 32, FAT's own limit for one directory
MAX_LISTED = 50                 # findings of one kind listed one by one; the rest counted
DIRECTORY = 0x10
UNREAD = 0xFFFFFFFF             # in a table: an entry that could not be read (a real one has 28 bits at most)


class FatCheckError(Exception):
    pass


class Fat:
    def __init__(self, fh):
        self.fh, self.budget = fh, Budget(MAX_FAILED)
        boot = boot_sector(fh)
        if len(boot) < 512 or boot[510:512] != b"\x55\xaa":
            raise FatCheckError("no boot sector signature (55 AA)")
        self.boot = boot
        (self.sector, self.per_cluster, self.reserved, self.fats, self.root_entries, total16, _media, fat16,
         ) = struct.unpack_from("<HBHBHHBH", boot, 11)
        total32, = struct.unpack_from("<I", boot, 32)
        if self.sector not in (512, 1024, 2048, 4096) or self.per_cluster not in (1, 2, 4, 8, 16, 32, 64, 128) \
                or not self.reserved or not 1 <= self.fats <= 4:
            raise FatCheckError("the boot sector's BPB is not a FAT one")
        self.fat_sectors = fat16 or struct.unpack_from("<I", boot, 36)[0]
        self.total = total16 or total32
        root_sectors = (self.root_entries * 32 + self.sector - 1) // self.sector
        self.first_data = self.reserved + self.fats * self.fat_sectors + root_sectors
        if not self.fat_sectors or self.first_data >= self.total:
            raise FatCheckError("the BPB's FAT size puts the data area at or past the volume's end")
        self.clusters = (self.total - self.first_data) // self.per_cluster
        self.bits = 12 if self.clusters < 4085 else 16 if self.clusters < 65525 else 32
        self.cluster = self.sector * self.per_cluster
        if self.bits == 32:
            self.ext_flags, = struct.unpack_from("<H", boot, 40)
            self.root_cluster, self.fsinfo, self.backup = struct.unpack_from("<IHH", boot, 44)
        else:
            self.ext_flags, self.root_cluster, self.fsinfo, self.backup = 0, 0, 0, 0
        if self.clusters + 2 > MAX_CLUSTERS:
            raise FatCheckError(f"{self.clusters} clusters: more than the {MAX_CLUSTERS} checked")
        self.end = self.clusters + 2            # one past the highest data cluster
        self.eoc = {12: 0xFF8, 16: 0xFFF8, 32: 0x0FFFFFF8}[self.bits]
        self.bad = {12: 0xFF7, 16: 0xFFF7, 32: 0x0FFFFFF7}[self.bits]

    def read(self, offset: int, length: int) -> tuple[bytes, Gaps]:
        """The bytes, and which of them could not be read."""
        return pieces(self.fh, [offset], length, self.budget)

    def clusters_of(self, chain: list[int]) -> tuple[bytes, Gaps]:
        return pieces(self.fh, [self.offset(c) for c in chain], self.cluster, self.budget)

    def table(self, number: int) -> tuple[array, Gaps]:
        """FAT `number`'s entries for clusters 0 .. end-1, UNREAD for one that could not be read, and the bytes of the
        FAT that could not."""
        raw, gaps = self._table_bytes(number)
        out = self._entries(raw)
        for start, end in gaps.parts:
            if self.bits == 12:                 # an entry is one byte and a half: cluster c's begins in byte c * 3 // 2
                low, high = -(-2 * max(0, start - 1) // 3), -(-2 * end // 3)
            else:
                low, high = start * 8 // self.bits, -(-end * 8 // self.bits)
            for c in range(low, min(high, self.end)):
                out[c] = UNREAD
        return out, gaps

    def _table_bytes(self, number: int) -> tuple[bytes, Gaps]:
        # Only the bytes the clusters need, whatever FAT size the BPB declares (it comes from the image)
        need = -(-self.end * self.bits // 8)
        return self.read((self.reserved + number * self.fat_sectors) * self.sector,
                         min(self.fat_sectors * self.sector, -(-need // self.sector) * self.sector))

    def _entries(self, raw: bytes) -> array:
        if self.bits == 12:
            out = array("I", bytes(4 * self.end))
            for c in range(min(self.end, len(raw) * 2 // 3)):
                at = c * 3 // 2
                pair = raw[at] | (raw[at + 1] << 8) if at + 1 < len(raw) else 0
                out[c] = pair >> 4 if c & 1 else pair & 0xFFF
            return out
        width = self.bits // 8
        count = min(self.end, len(raw) // width)
        out = array("I" if width == 4 else "H", raw[:count * width])
        if out.itemsize != width:
            out = array("I", struct.unpack(f"<{count}{'I' if width == 4 else 'H'}", raw[:count * width]))
        elif struct.pack("=H", 1) != struct.pack("<H", 1):
            out.byteswap()
        if width == 4:
            for i in range(count):
                out[i] &= 0x0FFFFFFF
        result = array("I", out) if width == 2 else out
        if count < self.end:
            result.extend(array("I", bytes(4 * (self.end - count))))
        return result

    def offset(self, cluster: int) -> int:
        return (self.first_data + (cluster - 2) * self.per_cluster) * self.sector


def _chain(fat: Fat, table: array, first: int, limit: int) -> tuple[list[int], str | None]:
    """The clusters from `first` to the end mark, and what is wrong with the chain, if anything."""
    chain, seen, cluster = [], set(), first
    while True:
        if not 2 <= cluster < fat.end:
            return chain, f"points outside the data area (cluster {cluster})" if chain else \
                f"its first cluster {cluster} is outside the data area"
        if cluster in seen:
            return chain, f"loops back to cluster {cluster}"
        seen.add(cluster)
        chain.append(cluster)
        if len(chain) > limit:
            return chain, f"more than {limit} clusters"
        value = table[cluster]
        if value == UNREAD:
            return chain, f"cannot be followed past cluster {cluster}, whose FAT entry cannot be read"
        if value >= fat.eoc:
            return chain, None
        if value == fat.bad:
            return chain, f"runs into a cluster marked bad (after cluster {cluster})"
        if value == 0:
            return chain, f"runs into a free cluster (cluster {cluster} points to 0)"
        if value == 1:
            return chain, f"cluster {cluster} holds the reserved value 1"
        cluster = value


def check(fh, log=lambda message: None, encoding: str = "cp437") -> tuple[list[dict], dict]:
    """(findings, coverage) for a FAT volume read through `fh`. Findings: {check, severity, detail} and, for a file,
    path; severity "inconsistent" for what chkdsk would repair, "note" for what is common without tampering."""
    fat = Fat(fh)
    findings: list[dict] = []
    coverage: dict = {"type": f"FAT{fat.bits}", "clusters": fat.clusters, "cluster size": fat.cluster}

    def finding(kind, severity, detail, path=None):
        findings.append({"check": kind, "severity": severity, "detail": detail, "path": path})

    def said_unread(what: str, at: int, gaps: Gaps, then: str, path=None) -> None:
        finding("unread", "inconsistent", f"{gaps.size} bytes of {what}, from volume byte {at + gaps.parts[0][0]}, "
                                          f"cannot be read: {then}", path)

    if getattr(fh, "cdexp_boot", None) is not None:
        finding("boot", "inconsistent", fh.cdexp_note)
    # FAT copies
    # The FAT the chains are read from: with FAT32 mirroring off, the active one (BPB_ExtFlags bits 0-3), as the
    # reader takes it (fatfix.py), not FAT 1, which may be stale (the engineering review's D-512)
    mirrored = not (fat.bits == 32 and fat.ext_flags & 0x80)
    active = 0 if mirrored or (fat.ext_flags & 0x0F) >= fat.fats else fat.ext_flags & 0x0F
    first, first_gaps = fat.table(active)
    others = []
    if active:
        coverage["active FAT"] = active + 1
    for number in range(fat.fats):
        if number == active:
            continue
        other, gaps = fat.table(number)
        if gaps:
            said_unread(f"FAT {number + 1}", (fat.reserved + number * fat.fat_sectors) * fat.sector, gaps,
                        "its entries there are not compared")
        if mirrored:
            others.append((gaps.size, number, other))
        differ = [c for c in range(2, fat.end) if first[c] != other[c] and UNREAD not in (first[c], other[c])]
        if differ:
            shown = ", ".join(str(c) for c in differ[:10]) + (" ..." if len(differ) > 10 else "")
            finding("fat-copies", "inconsistent" if mirrored else "note",
                    f"FAT {number + 1} differs from FAT {active + 1} for {len(differ)} cluster(s) ({shown})"
                    + ("" if mirrored else ": mirroring is turned off (BPB_ExtFlags), so only the active FAT is "
                                           "kept current"))
    coverage["FATs compared"] = fat.fats
    if first_gaps:
        used = []                               # the FATs the entries were taken from instead
        for _, number, other in sorted(others, key=lambda one: one[:2]):     # one read whole first
            found = [c for c in range(fat.end) if first[c] == UNREAD != other[c]]
            for c in found:
                first[c] = other[c]
            if found:
                used.append(f"FAT {number + 1}")
        left = sum(1 for c in range(2, fat.end) if first[c] == UNREAD)
        said_unread(f"FAT {active + 1}", (fat.reserved + active * fat.fat_sectors) * fat.sector, first_gaps,
                    " and ".join(([f"entries there are taken from {' and '.join(used)}"] if used else [])
                                 + ([f"the entries of {left} cluster(s) are not known"] if left or not used else [])))
    unknown = sum(1 for c in range(2, fat.end) if first[c] == UNREAD) if first_gaps else 0
    if unknown:
        coverage["clusters whose FAT entry cannot be read"] = unknown
    # Boot sector backup (FAT32)
    if fat.bits == 32 and fat.backup and fat.backup < fat.reserved:
        backup, gaps = fat.read(fat.backup * fat.sector, 512)
        if gaps:
            said_unread(f"the backup boot sector (sector {fat.backup})", fat.backup * fat.sector, gaps,
                        "it is not compared")
        elif backup != fat.boot[:512]:
            regions = [name for name, (a, b) in {"jump and OEM name": (0, 11), "BPB": (11, 90),
                                                 "boot code": (90, 510), "signature": (510, 512)}.items()
                       if backup[a:b] != fat.boot[a:b]]
            finding("boot", "inconsistent", f"the backup boot sector (sector {fat.backup}) differs from the boot "
                                            f"sector in: {', '.join(regions)}. One was changed after formatting")
        coverage["backup boot sector"] = f"sector {fat.backup}, {'cannot be read' if gaps else 'compared'}"
    # Dirty flags
    flags = first[1]                            # UNREAD has every bit set: nothing is said of them
    if fat.bits == 32 and not flags & 0x08000000 or fat.bits == 16 and not flags & 0x8000:
        finding("dirty", "note", "the volume was not unmounted cleanly (FAT[1]'s clean shutdown bit is clear): "
                                 "it was in use, or removed without ejecting")
    if fat.bits == 32 and not flags & 0x04000000 or fat.bits == 16 and not flags & 0x4000:
        finding("dirty", "note", "FAT[1]'s hard-error bit is clear: the system met disk errors on this volume")
    # Free count
    free = sum(1 for c in range(2, fat.end) if first[c] == 0)
    bad = sum(1 for c in range(2, fat.end) if first[c] == fat.bad)
    coverage["free clusters"] = f"{free}, and {unknown} not known" if unknown else free
    if bad:
        coverage["bad clusters"] = bad
        finding("bad", "note", f"{bad} cluster(s) marked bad in the FAT")
    if fat.bits == 32 and fat.fsinfo and fat.fsinfo < fat.reserved:
        info, gaps = fat.read(fat.fsinfo * fat.sector, 512)
        if gaps:
            said_unread(f"the FSInfo sector (sector {fat.fsinfo})", fat.fsinfo * fat.sector, gaps, "it is not checked")
        elif info[:4] == b"RRaA" and info[484:488] == b"rrAa":
            said, = struct.unpack_from("<I", info, 488)
            if said != 0xFFFFFFFF and not free <= said <= free + unknown:
                finding("fsinfo", "note", f"FSInfo says {said} free clusters; the FAT has "
                                          f"{coverage['free clusters']} (Windows does not always keep FSInfo current)")
            coverage["FSInfo free count"] = "unknown" if said == 0xFFFFFFFF else said
        else:
            finding("fsinfo", "inconsistent", f"the FSInfo sector (sector {fat.fsinfo}) has no FSInfo signatures")
    # Chains: walk the directory tree from the root
    owner = array("I", bytes(4 * fat.end))     # index + 1 into `owners` of the chain holding each cluster
    owners: list[str] = []
    cross = lost_tail = 0
    listed: dict[str, int] = {}

    def listed_ok(kind: str) -> bool:
        listed[kind] = listed.get(kind, 0) + 1
        return listed[kind] <= MAX_LISTED

    def claim(path: str, chain: list[int]) -> None:
        """Mark a chain's clusters as its own; clusters another chain holds already are cross-linked, said once
        for each pair of chains."""
        nonlocal cross
        owners.append(path)
        me = len(owners)
        shared: dict[int, list[int]] = {}
        for c in chain:
            if owner[c] and owner[c] != me:
                shared.setdefault(owner[c], []).append(c)
            else:
                owner[c] = me
        for other, clusters in shared.items():
            cross += len(clusters)
            if listed_ok("cross"):
                finding("cross-link", "inconsistent", f"{len(clusters)} cluster(s) of its chain are in "
                                                      f"{owners[other - 1]}'s chain too, from cluster {clusters[0]}",
                        path)

    entries = 0
    limit = fat.end
    # Clusters followed in all chains together: about four times the volume's, so entries crafted to share one long
    # chain cannot make the walk cost entries x chain length. A directory is walked once, however often reached.
    budget = [4 * fat.end + 1024]
    walked_dirs: set[int] = set()
    stopped = []
    lacking = {"folders": 0, "chains": 0}       # what was not read of the tree: a cluster may belong there

    def follow(first_cluster: int):
        if budget[0] <= 0:
            if not stopped:
                stopped.append(True)
                finding("chain", "note", "more chain clusters than the volume holds were followed (entries share "
                                         "chains): the rest of the walk stopped, so lost chains are not counted")
            return None, None
        chain, problem = _chain(fat, first, first_cluster, min(limit, budget[0]))
        budget[0] -= len(chain)
        return chain, problem

    ends = Ends()

    def whole(path: str, data: bytes, gaps: Gaps) -> bytes:
        """A folder's bytes, going on where an end mark is damage and entries follow it, as the reader does."""
        data = bytearray(memoryview(data)[:len(data) // 32 * 32])
        for start, end in gaps.parts:                       # what was not read is no end mark
            start, end = start // 32, min(-(-end // 32), len(data) // 32)
            data[start * 32:end * 32] = NO_ENTRY * (end - start)
        zeros, _, at = past_ends(data)
        if zeros and listed_ok("folder"):
            finding("folder", "inconsistent", gaps_said(zeros), path)
        ends.met(path, data, at)
        return bytes(data)

    def contents(path: str, chain: list[int]) -> tuple[bytes, Gaps]:
        """A folder's bytes, saying what of them cannot be read."""
        data, gaps = fat.clusters_of(chain)
        if gaps:
            lacking["folders"] += 1
            if listed_ok("unread"):
                first_bad = gaps.parts[0][0]
                finding("unread", "inconsistent", f"{gaps.size} bytes of the folder, from volume byte "
                                                  f"{fat.offset(chain[first_bad // fat.cluster]) + first_bad % fat.cluster}"
                                                  f", cannot be read: the names there are not known, and what they "
                                                  f"name is not checked", path)
        return whole(path, data, gaps), gaps

    def directory(data: bytes, gaps: Gaps):
        """(name, attributes, first cluster, size) of each live entry in a directory's bytes."""
        long_parts: list[str] = []
        for at in range(0, len(data) - 31, 32):
            slot = data[at:at + 32]
            if gaps and gaps.over(at, at + 32):
                long_parts = []
                continue
            if slot[0] == 0:
                return
            if slot[0] == 0xE5:
                long_parts = []
                continue
            attributes = slot[11]
            if attributes & 0x3F == 0x0F:
                long_parts.insert(0, (slot[1:11] + slot[14:26] + slot[28:32]).decode("utf-16-le", "replace"))
                continue
            name11 = slot[:11]
            if attributes & 0x08 or name11[:1] == b"." and name11[1:2] in (b" ", b"."):
                long_parts = []
                continue
            long = "".join(long_parts).split("\0", 1)[0]
            long_parts = []
            base = name11[:8].decode(encoding, "replace").rstrip()
            ext = name11[8:].decode(encoding, "replace").rstrip()
            case = slot[12]                     # Windows' lower-case flags for an 8.3 name with no long one
            base, ext = (base.lower() if case & 0x08 else base), (ext.lower() if case & 0x10 else ext)
            short = base + ("." + ext if ext else "")
            hi, = struct.unpack_from("<H", slot, 20) if fat.bits == 32 else (0,)
            lo, size = struct.unpack_from("<HI", slot, 26)
            yield long or short.replace("\x05", "\xe5"), attributes, (hi << 16) | lo, size

    def walk(path: str, data: bytes, gaps: Gaps, depth: int):
        nonlocal entries, lost_tail
        for name, attributes, first_cluster, size in directory(data, gaps):
            entries += 1
            if entries > MAX_ENTRIES:
                return
            child = f"{path.rstrip('/')}/{name}"
            is_dir = bool(attributes & DIRECTORY)
            if first_cluster == 0:
                if size and not is_dir and listed_ok("empty"):
                    finding("chain", "inconsistent", f"{size} bytes with no first cluster", child)
                continue
            chain, problem = follow(first_cluster)
            if chain is None:
                return
            claim(child, chain)
            need = -(-size // fat.cluster) if not is_dir else None
            cut = bool(problem) and first[chain[-1]] == UNREAD if chain else False
            if cut and need is not None and len(chain) >= need:
                problem = None                  # all its size needs is there: only whether it ends there is not known
            elif cut:
                lacking["chains"] += 1
            if problem and listed_ok("chain"):
                finding("chain", "inconsistent", f"its cluster chain {problem}, after {len(chain)} cluster(s)",
                        child)
            elif need is not None and len(chain) < need and listed_ok("short"):
                lost_tail += 1
                finding("chain", "inconsistent", f"{len(chain)} cluster(s) in its chain, but its size, {size} bytes, "
                                                 f"needs {need}: its end is lost", child)
            elif need is not None and len(chain) > need and listed_ok("long"):
                finding("chain", "inconsistent", f"{len(chain)} cluster(s) in its chain, {len(chain) - need} more "
                                                 f"than its size, {size} bytes, needs", child)
            if is_dir and (cut or not problem) and depth < 64 and first_cluster not in walked_dirs:
                walked_dirs.add(first_cluster)
                if len(chain) * fat.cluster > MAX_DIRECTORY:
                    finding("chain", "inconsistent", f"a directory of {len(chain)} clusters, more than FAT's "
                                                     f"{MAX_DIRECTORY} bytes for one: not walked", child)
                    continue
                walk(child, *contents(child, chain), depth + 1)

    if fat.bits == 32:
        chain, problem = _chain(fat, first, fat.root_cluster, limit)
        claim("/", chain)
        if problem:
            finding("chain", "inconsistent", f"the root directory's chain {problem}", "/")
            if chain and first[chain[-1]] == UNREAD:
                lacking["chains"] += 1
        if len(chain) * fat.cluster > MAX_DIRECTORY:
            # capped as every other directory is: read whole, a crafted root's chain was bounded only by the
            # cluster count (the engineering review's D-512). Its first MAX_DIRECTORY bytes are walked
            finding("chain", "inconsistent", f"the root directory's chain is {len(chain) * fat.cluster} bytes, more "
                                             f"than the {MAX_DIRECTORY} bytes FAT allows one: its first "
                                             f"{MAX_DIRECTORY} walked", "/")
        root = contents("/", chain[:MAX_DIRECTORY // fat.cluster or 1])
    else:
        where = (fat.reserved + fat.fats * fat.fat_sectors) * fat.sector
        root = fat.read(where, fat.root_entries * 32)
        if root[1]:
            lacking["folders"] += 1
            said_unread("the root directory", where, root[1], "the names there are not known, and what they name is "
                                                              "not checked", "/")
        root = whole("/", *root), root[1]
    log("check-volume: walking the directory tree")
    walk("/", *root, 0)
    if fat.budget.spent:
        finding("unread", "note", fat.budget.note())
    coverage["entries walked"] = entries
    if cross:
        coverage["cross-linked clusters"] = cross
    if stopped:
        return findings, coverage
    if entries > MAX_ENTRIES:
        finding("chain", "note", f"more than {MAX_ENTRIES} directory entries: the rest not walked, so lost chains "
                                 f"are not counted")
        return findings, coverage
    for kind, count in listed.items():
        if count > MAX_LISTED:
            findings.append({"check": {"cross": "cross-link", "unread": "unread", "folder": "folder"}.get(kind, "chain"), "severity": "note",
                             "detail": f"{count - MAX_LISTED} more like the above not listed", "path": None})
    # Lost chains: in use, reached by nothing. A chain's head is a lost cluster no other lost cluster points to.
    def lost_heads():
        lost = [c for c in range(2, fat.end) if first[c] and first[c] not in (fat.bad, UNREAD) and not owner[c]]
        pointed = {first[c] for c in lost if 2 <= first[c] < fat.end}
        return lost, [c for c in lost if c not in pointed]
    lost, heads = lost_heads()
    if lost and ends.folders:
        finding("folder", "note", ends.said())
    why = " and ".join([f"{lacking['folders']} folder(s) could not be read whole"] * bool(lacking["folders"])
                       + [f"{lacking['chains']} chain(s) could not be followed to their end"] * bool(lacking["chains"]))
    # Lost directories first (a chain that starts with a directory's "." entry, as chkdsk turns into FOUND.000\DIR0000):
    # walked like the root, so their files are named under them and not listed again as chains of their own
    found_dirs = 0
    for head in heads:
        if found_dirs >= MAX_LISTED or owner[head]:
            continue
        dot, gaps = fat.read(fat.offset(head), 32)
        if gaps or dot[:11] != b".          " or not dot[11] & DIRECTORY or head in walked_dirs:
            continue
        chain, problem = follow(head)
        if chain is None:
            break
        found_dirs += 1
        where = f"({'directory' if why else 'lost directory'} at cluster {head})"
        claim(where, chain)
        walked_dirs.add(head)
        data, gaps = contents(where, chain) if len(chain) * fat.cluster <= MAX_DIRECTORY else (b"", Gaps([]))
        names = [name + ("/" if attributes & DIRECTORY else f" ({size} bytes)")
                 for name, attributes, _first, size in directory(data, gaps)]
        parent = struct.unpack_from("<H", data, 32 + 26)[0] | (
            struct.unpack_from("<H", data, 32 + 20)[0] << 16 if fat.bits == 32 else 0) if len(data) >= 64 else None
        finding("lost-directory", "note" if why else "inconsistent",
                f"a directory no other {'that was read ' if why else ''}reaches, at cluster {head} "
                f"(volume byte {fat.offset(head)}; its \"..\" names "
                f"cluster {parent}, {'the root' if parent == 0 else 'its old parent'}): {len(names)} entr"
                f"{'y' if len(names) == 1 else 'ies'}" + (": " + ", ".join(names[:20]) if names else "")
                + (f" and {len(names) - 20} more" if len(names) > 20 else "")
                + (f"; its chain {problem}" if problem else "")
                + (f". Its folder may be among what was not read: {why}" if why else ""), where)
        walk(where, data, gaps, 1)
    if found_dirs:
        coverage["lost directories"] = found_dirs
        lost, heads = lost_heads()
    if stopped:
        return findings, coverage
    coverage["clusters in use that no file reaches"] = f"not known: {why}" if why else len(lost)
    if lost:
        shown = []
        for head in heads[:MAX_LISTED]:
            chain, problem = _chain(fat, first, head, limit)
            start, gaps = fat.read(fat.offset(head), 16)
            text = "".join(chr(b) if 32 <= b < 127 else "." for b in start)
            shown.append(f"cluster {head} (volume byte {fat.offset(head)}): {len(chain)} cluster(s)"
                         + (f", {problem}" if problem else "")
                         + (", which cannot be read" if gaps else f", starting {text!r}"))
        finding("lost", "note" if why else "inconsistent",
                f"{len(lost)} cluster(s) in {len(heads) or 'looping'} chain(s) are in use but no file or directory "
                + (f"that was read reaches them. They are not said to be lost, as {why}: " if why else
                   "reaches them (what chkdsk gathers into FOUND.000): ") + "; ".join(shown)
                + (f"; and {len(heads) - MAX_LISTED} more chains" if len(heads) > MAX_LISTED else "")
                + (f". The FAT entries of {unknown} cluster(s) cannot be read: a chain here may be the rest of one of "
                   f"those" if unknown else ""))
    return findings, coverage
