"""check-volume on exFAT: what chkdsk looks at, reported and never repaired.

Written from Microsoft's exFAT file system specification (learn.microsoft.com, "exFAT file system specification"),
reading the boot region, the FAT, the allocation bitmap and the directories from the volume's bytes here rather than
through the parser the volume is browsed with (exfat.py), so a fault in one is not hidden by the other.

- the boot region: the main boot checksum (sector 11) over sectors 0 to 10, the backup boot region's the same, and the
  two regions against each other; VolumeFlags and PercentInUse are left out, as the checksum leaves them out;
- VolumeFlags: VolumeDirty (not unmounted cleanly) and MediaFailure (the writer met read or write errors), notes;
- PercentInUse against the allocation bitmap's count (writers keep it lazily: a note);
- the up-case table's TableChecksum, and the allocation bitmap's size against the cluster count;
- each live directory entry set: its SetChecksum, its stream extension and file name entries (NameLength, the
  NameHash against the name up-cased with the volume's own table), ValidDataLength not past DataLength;
- each live file's and directory's clusters: a contiguous run for NoFatChain (whose FAT entries the specification
  leaves undefined, so they are never judged), the FAT chain otherwise, which may not loop, run into a free (0) or
  bad (FFFFFFF7) entry or out of the heap, and must hold the clusters DataLength needs (more is noted);
- clusters two files share (cross-linked), clusters a file uses that the bitmap marks free, and clusters the bitmap
  marks in use that no file, directory, bitmap or up-case table reaches (lost, as chkdsk recovers them);
- with two FATs (TexFAT), the second against the first.

The FAT entries of clusters no chain reaches are not judged either: exFAT's allocation bitmap, not the FAT, says which
clusters are free, and writers leave old values there.

A place that cannot be read costs what lies in it, not the check: it is said ("unread"), and the rest is checked. Where
a folder's entries or the way on along a chain are not known, a cluster in use that nothing reaches may belong to what
was not read, so it is given as a note and not called lost. A folder is read on after a sector of zeros that entries
follow, as the listing does (exfat.past_zeros).
"""

from __future__ import annotations

import struct
from array import array

from .damaged import MAX_FAILED, Budget, Ends, Gaps, around, pieces
from .exfat import PASSED_OVER, gaps_said, past_zeros
from .mftmirror import boot_sector

MAX_CLUSTERS = 1 << 26          # clusters checked at most (4 bytes each in the owner and FAT arrays)
MAX_ENTRIES = 2_000_000         # directory entry sets walked
MAX_DIRECTORY = 256 << 20       # the specification's largest directory
MAX_DIRECTORY_BYTES = 1 << 30   # directory bytes read in one walk, all directories together
MAX_LISTED = 50                 # findings of one kind listed one by one; the rest counted
EOC, BAD = 0xFFFFFFFF, 0xFFFFFFF7
DIRECTORY = 0x10


class ExfatCheckError(Exception):
    pass


def boot_checksum(region: bytes) -> int:
    """The boot checksum over sectors 0-10 (exFAT spec 3.4), leaving out VolumeFlags and PercentInUse."""
    checksum = 0
    for i, byte in enumerate(region):
        if i in (106, 107, 112):
            continue
        checksum = ((0x80000000 if checksum & 1 else 0) + (checksum >> 1) + byte) & 0xFFFFFFFF
    return checksum


def table_checksum(data: bytes) -> int:
    """The up-case table's TableChecksum (exFAT spec 7.2.2)."""
    checksum = 0
    for byte in data:
        checksum = ((0x80000000 if checksum & 1 else 0) + (checksum >> 1) + byte) & 0xFFFFFFFF
    return checksum


def set_checksum(data: bytes) -> int:
    """A directory entry set's SetChecksum (exFAT spec 6.3.3), over the set but its own two bytes."""
    checksum = 0
    for i, byte in enumerate(data):
        if i in (2, 3):
            continue
        checksum = ((0x8000 if checksum & 1 else 0) + (checksum >> 1) + byte) & 0xFFFF
    return checksum


def name_hash(name_units: list[int], upcase: list[int]) -> int:
    """NameHash (exFAT spec 7.6.4): over the name up-cased with the volume's table, each unit little-endian."""
    checksum = 0
    for unit in name_units:
        unit = upcase[unit] if unit < len(upcase) else unit
        for byte in (unit & 0xFF, unit >> 8):
            checksum = ((0x8000 if checksum & 1 else 0) + (checksum >> 1) + byte) & 0xFFFF
    return checksum


def decode_upcase(data: bytes) -> list[int]:
    """The up-case table as a mapping of the first 65536 units: compressed runs (0xFFFF, count) map to themselves."""
    out: list[int] = []
    units = struct.unpack(f"<{len(data) // 2}H", data[:len(data) // 2 * 2])
    i = 0
    while i < len(units) and len(out) < 0x10000:
        if units[i] == 0xFFFF and i + 1 < len(units):
            start = len(out)
            out.extend(range(start, min(0x10000, start + units[i + 1])))
            i += 2
        else:
            out.append(units[i])
            i += 1
    out.extend(range(len(out), 0x10000))
    return out


class Volume:
    def __init__(self, fh):
        self.fh, self.budget = fh, Budget(MAX_FAILED)
        boot = boot_sector(fh)
        if len(boot) < 512 or boot[3:11] != b"EXFAT   " or boot[510:512] != b"\x55\xaa":
            raise ExfatCheckError("no exFAT boot sector")
        self.boot = boot
        (self.fat_offset, self.fat_length, self.heap_offset, self.clusters, self.root_cluster, self.serial,
         self.revision, self.flags) = struct.unpack_from("<IIIIIIHH", boot, 80)
        self.sector_shift, self.cluster_shift, self.fats, _drive, self.percent = struct.unpack_from("<BBBBB", boot, 108)
        if not 9 <= self.sector_shift <= 12 or self.sector_shift + self.cluster_shift > 25 or self.fats not in (1, 2):
            raise ExfatCheckError("the boot sector's sector or cluster size, or its number of FATs, is not exFAT's")
        self.sector = 1 << self.sector_shift
        self.cluster = 1 << (self.sector_shift + self.cluster_shift)
        if self.clusters + 2 > MAX_CLUSTERS:
            raise ExfatCheckError(f"{self.clusters} clusters: more than the {MAX_CLUSTERS} checked")
        if self.fat_length * self.sector < (self.clusters + 2) * 4:
            raise ExfatCheckError(f"the FAT ({self.fat_length} sectors) is too small for {self.clusters} clusters")
        self.end = self.clusters + 2

    def read(self, offset: int, length: int) -> tuple[bytes, Gaps]:
        """The bytes, and which of them could not be read."""
        return pieces(self.fh, [offset], length, self.budget)

    def table(self, number: int) -> tuple[array, Gaps]:
        """FAT `number`'s entries, and which of its bytes could not be read."""
        raw, gaps = self.read((self.fat_offset + number * self.fat_length) * self.sector, self.end * 4)
        raw += bytes(self.end * 4 - len(raw))
        out = array("I", raw)
        if out.itemsize != 4:
            out = array("L", raw)
        if struct.pack("=I", 1) != struct.pack("<I", 1):
            out.byteswap()
        return out, gaps

    def offset(self, cluster: int) -> int:
        return self.heap_offset * self.sector + (cluster - 2) * self.cluster

    def data(self, clusters: list[int]) -> tuple[bytes, Gaps]:
        return pieces(self.fh, [self.offset(c) for c in clusters], self.cluster, self.budget)


def check(fh, log=lambda message: None) -> tuple[list[dict], dict]:
    """(findings, coverage) for an exFAT volume read through `fh`. Findings: {check, severity, detail} and, for a
    file, path; severity "inconsistent" for what chkdsk would repair, "note" for what is common without tampering."""
    vol = Volume(fh)
    findings: list[dict] = []
    coverage: dict = {"type": f"exFAT {vol.revision >> 8}.{vol.revision & 0xFF}", "clusters": vol.clusters,
                      "cluster size": vol.cluster}
    listed: dict[str, int] = {}

    def finding(kind, severity, detail, path=None):
        if kind in ("chain", "entry-set", "bitmap", "cross-link", "unread", "folder"):
            listed[kind] = listed.get(kind, 0) + 1
            if listed[kind] > MAX_LISTED:
                return
        findings.append({"check": kind, "severity": severity, "detail": detail, "path": path})

    def said_unread(what: str, at: int, size: int, then: str, path=None) -> None:
        finding("unread", "inconsistent", f"{size} bytes of {what}, from volume byte {at}, cannot be read: {then}", path)

    def said_clusters(what: str, clusters: list[int], gaps: Gaps, then: str, path=None) -> None:
        at = gaps.parts[0][0]
        said_unread(what, vol.offset(clusters[at // vol.cluster]) + at % vol.cluster, gaps.size, then, path)

    lacking = {"folders": 0, "chains": 0}       # what was not read of the tree: a cluster may belong there

    # -- the boot region and its backup
    size = 12 * vol.sector
    if getattr(fh, "cdexp_boot", None) is not None:
        finding("boot", "inconsistent", fh.cdexp_note)
    (main, bad), (backup, bad_backup) = around(fh, 0, size), around(fh, size, size)
    for name, region, unread in (("main", main, bad), ("backup", backup, bad_backup)):
        if unread:
            finding("boot", "inconsistent", f"{sum(end - at for at, end in unread)} bytes of the {name} boot region, at "
                                            f"byte {unread[0][0]}, cannot be read: it is not checked")
            continue
        if len(region) < size:
            finding("boot", "inconsistent", f"the {name} boot region is cut short")
            continue
        want = boot_checksum(region[:11 * vol.sector])
        stored = set(struct.unpack_from(f"<{vol.sector // 4}I", region, 11 * vol.sector))
        if stored != {want}:
            finding("boot", "inconsistent", f"the {name} boot region's checksum sector (sector "
                                            f"{11 if name == 'main' else 23}) does not match sectors "
                                            f"{'0-10' if name == 'main' else '12-22'}: one was changed after "
                                            f"formatting, or is damaged")
    if len(backup) == size and not bad and not bad_backup:
        masked = [bytearray(r[:11 * vol.sector]) for r in (main, backup)]
        for region in masked:
            region[106:108] = b"\0\0"
            region[112] = 0
        if masked[0] != masked[1]:
            sectors = sorted({i // vol.sector for i in range(len(masked[0])) if masked[0][i] != masked[1][i]})
            finding("boot", "inconsistent", f"the backup boot region differs from the main one in sector(s) "
                                            f"{', '.join(map(str, sectors[:10]))} (VolumeFlags and PercentInUse "
                                            f"aside): one was changed after formatting")
    coverage["boot region"] = "main and backup checksums checked, compared"
    # -- VolumeFlags
    if vol.flags & 0x02:
        finding("dirty", "note", "VolumeDirty is set: the volume was not unmounted cleanly (in use, or removed "
                                 "without ejecting)")
    if vol.flags & 0x04:
        finding("dirty", "note", "MediaFailure is set: the writer met read or write errors on this volume")
    tables = [vol.table(number) for number in range(vol.fats)]
    for number, (_, gaps) in enumerate(tables):
        if gaps:
            said_unread("the FAT" if vol.fats == 1 else f"FAT {number + 1}",
                        (vol.fat_offset + number * vol.fat_length) * vol.sector + gaps.parts[0][0], gaps.size,
                        "a chain that goes through there is followed to it and no further")
    fat, fat_gaps = tables[1 if vol.fats == 2 and vol.flags & 0x01 else 0]      # ActiveFat
    if vol.fats == 2:
        (first, first_gaps), (second, second_gaps) = tables
        differ = sum(1 for c in range(2, vol.end) if first[c] != second[c]
                     and not first_gaps.over(4 * c, 4 * c + 4) and not second_gaps.over(4 * c, 4 * c + 4))
        coverage["FATs"] = "2 (TexFAT), compared"
        if differ:
            finding("fat-copies", "note", f"the two FATs differ for {differ} cluster(s): TexFAT keeps only the "
                                          f"active one (FAT {1 + (vol.flags & 1)}) current")

    # -- the root directory: the bitmap, the up-case table, the label
    owner = array("I", bytes(4 * vol.end))
    owners: list[str] = []
    cross = 0

    def claim(path: str, clusters) -> None:
        nonlocal cross
        owners.append(path)
        me = len(owners)
        shared: dict[int, list[int]] = {}
        for c in clusters:
            if owner[c] and owner[c] != me:
                shared.setdefault(owner[c], []).append(c)
            else:
                owner[c] = me
        for other, found in shared.items():
            cross += len(found)
            finding("cross-link", "inconsistent", f"{len(found)} of its cluster(s) belong to {owners[other - 1]} too, "
                                                  f"from cluster {found[0]}", path)

    budget = [4 * vol.end + 1024]

    def chain(first_cluster: int, count: int) -> tuple[list[int], str | None]:
        """The FAT chain from `first_cluster`, at most `count` + 1 clusters, and what is wrong with it."""
        out, seen, cluster = [], set(), first_cluster
        while True:
            if not 2 <= cluster < vol.end:
                return out, (f"points outside the cluster heap (cluster {cluster})" if out else
                             f"its first cluster {cluster} is outside the cluster heap")
            if cluster in seen:
                return out, f"loops back to cluster {cluster}"
            seen.add(cluster)
            out.append(cluster)
            budget[0] -= 1
            if len(out) > count or budget[0] <= 0:
                return out, None
            if fat_gaps and fat_gaps.over(4 * cluster, 4 * cluster + 4):
                if len(out) == count:           # all its length needs: only whether it ends there is not known
                    return out, None
                lacking["chains"] += 1
                return out, f"cannot be followed past cluster {cluster}, whose FAT entry cannot be read"
            value = fat[cluster]
            if value == EOC:
                return out, None
            if value == BAD:
                return out, f"runs into a cluster marked bad (after cluster {cluster})"
            if value < 2:
                return out, f"runs into a free cluster (cluster {cluster} points to {value})"
            cluster = value

    def clusters_of(path: str, first_cluster: int, length: int, contiguous: bool, is_dir: bool) -> list[int] | None:
        count = -(-length // vol.cluster)
        if contiguous:
            if first_cluster < 2 or first_cluster + count > vol.end:
                finding("chain", "inconsistent", f"its {count} contiguous cluster(s) from cluster {first_cluster} "
                                                 f"run outside the cluster heap", path)
                return None
            return list(range(first_cluster, first_cluster + count))
        found, problem = chain(first_cluster, count)
        if problem:
            finding("chain", "inconsistent", f"its FAT chain {problem}, after {len(found)} cluster(s)", path)
            return found
        if len(found) < count:
            finding("chain", "inconsistent", f"{len(found)} cluster(s) in its FAT chain, but its DataLength, {length} "
                                             f"bytes, needs {count}: its end is lost", path)
        elif len(found) > count:
            # the chain goes on past what DataLength needs: kept as its own (chkdsk truncates it)
            more, _ = chain(found[-1], vol.end) if not is_dir else (found, None)
            finding("chain", "inconsistent", f"its FAT chain goes on past the {count} cluster(s) its DataLength, "
                                             f"{length} bytes, needs", path)
            return found[:count] + more[1:]
        return found

    root_clusters, problem = chain(vol.root_cluster, MAX_DIRECTORY // vol.cluster)
    if problem:
        finding("chain", "inconsistent", f"the root directory's FAT chain {problem}", "/")
    claim("/", root_clusters)
    root, root_gaps = vol.data(root_clusters)
    if root_gaps:
        lacking["folders"] += 1
        said_clusters("the root directory", root_clusters, root_gaps, "the names there are not known, and what they name "
                                                                      "is not checked", "/")
    bitmap = None
    bitmap_gaps = Gaps([])
    upcase = None
    for at in range(0, len(root) - 31, 32):
        if root_gaps and root_gaps.over(at, at + 32):
            continue
        kind = root[at]
        if kind == 0x00:
            break
        if kind == 0x81 and bitmap is None:                    # allocation bitmap (the first: TexFAT has two)
            first_cluster, length = struct.unpack_from("<IQ", root, at + 20)
            need = -(-vol.clusters // 8)
            if length < need:
                finding("bitmap", "inconsistent", f"the allocation bitmap is {length} bytes; {vol.clusters} clusters "
                                                  f"need {need}")
            elif -(-length // vol.cluster) > -(-need // vol.cluster):
                finding("bitmap", "inconsistent", f"the allocation bitmap's DataLength is {length} bytes; "
                                                  f"{vol.clusters} clusters need {need}: only those are read")
            # only the clusters the bitmap needs are read (the commit security review: a DataLength far past them, with
            # a FAT chain through the whole heap, read the volume into memory)
            found = clusters_of("(allocation bitmap)", first_cluster, min(length, max(need, 1)), False, False)
            if found:
                claim("(allocation bitmap)", found)
                kept = found[:-(-need // vol.cluster)]
                bitmap, gaps = vol.data(kept)
                bitmap, bitmap_gaps = bitmap[:need], Gaps([(a, min(b, need)) for a, b in gaps.parts if a < need])
                if bitmap_gaps:
                    said_clusters("the allocation bitmap", kept, bitmap_gaps, "whether the clusters it stands for there "
                                                                              "are in use is not known")
        elif kind == 0x82 and upcase is None:                  # up-case table
            stored, = struct.unpack_from("<I", root, at + 4)
            first_cluster, length = struct.unpack_from("<IQ", root, at + 20)
            found = clusters_of("(up-case table)", first_cluster, length, False, False)
            if found and length <= 128 << 10:
                claim("(up-case table)", found)
                found = found[:-(-length // vol.cluster)]       # no more than its length needs, as for the bitmap
                raw, gaps = vol.data(found)
                raw = raw[:length]
                if gaps.over(0, length):
                    said_clusters("the up-case table", found, gaps, "names are not checked against their NameHash")
                elif table_checksum(raw) != stored:
                    finding("upcase", "inconsistent", "the up-case table fails its TableChecksum: names cannot be "
                                                      "checked against their NameHash")
                else:
                    upcase = decode_upcase(raw)
    if bitmap is None:
        finding("bitmap", "inconsistent", "no readable allocation bitmap in the root directory: which clusters are in "
                                          "use is not known")
    if upcase is None:
        coverage["name hashes"] = "not checked (no usable up-case table)"

    # -- the tree
    entries = 0
    walked: set[int] = set()
    read_bytes = [0]

    ends = Ends()

    def walk(path: str, data: bytes, gaps: Gaps, depth: int):
        nonlocal entries
        data = bytearray(memoryview(data)[:len(data) // 32 * 32])
        for start, end in gaps.parts:                       # what was not read is no end mark
            start, end = start // 32, min(-(-end // 32), len(data) // 32)
            data[start * 32:end * 32] = PASSED_OVER * (end - start)
        zeros, at = past_zeros(data)                        # it goes on where entries follow, as the reader does
        if zeros:
            finding("folder", "inconsistent", gaps_said(zeros), path)
        ends.met(path, data, at)
        at = 0
        while at + 32 <= len(data):
            if gaps and gaps.over(at, at + 32):
                at += 32
                continue
            kind = data[at]
            if kind == 0x00:
                return
            if kind != 0x85:
                at += 32
                continue
            entries += 1
            if entries > MAX_ENTRIES:
                return
            count = data[at + 1]
            raw = data[at:at + 32 * (count + 1)]
            where = f"{path.rstrip('/')}/(entry set at directory byte {at})"
            partly = bool(gaps) and gaps.over(at, at + len(raw))
            if partly and gaps.over(at + 32, at + 64):
                finding("entry-set", "inconsistent", "its stream extension entry cannot be read: its clusters are not "
                                                     "known", where)     # the folder is counted in `lacking` already
                at += 32
                continue
            if not 2 <= count <= 18 or len(raw) < 32 * (count + 1) or raw[32] != 0xC0:
                finding("entry-set", "inconsistent", f"a File entry with {count} secondary entries and no stream "
                                                     f"extension after it", where)
                at += 32
                continue
            stream = raw[32:64]
            flags, name_length, stored_hash = stream[1], stream[3], struct.unpack_from("<H", stream, 4)[0]
            valid, = struct.unpack_from("<Q", stream, 8)
            first_cluster, length = struct.unpack_from("<IQ", stream, 20)
            names = [raw[k:k + 32] for k in range(64, len(raw), 32)]
            units = [u for s in names if s[0] == 0xC1 for u in struct.unpack_from("<15H", s, 2)][:name_length]
            name = "".join(chr(u) if not 0xD800 <= u < 0xE000 else "�" for u in units) or "(no name)"
            if partly:
                name = f"(entry set at directory byte {at}, part of its name cannot be read)"
            child = f"{path.rstrip('/')}/{name}"
            is_dir = bool(struct.unpack_from("<H", raw, 4)[0] & DIRECTORY)
            if partly:
                pass                            # neither its checksum nor its name can be judged
            elif set_checksum(raw) != struct.unpack_from("<H", raw, 2)[0]:
                finding("entry-set", "inconsistent", "its directory entry set fails its SetChecksum", child)
            if partly:
                pass
            elif -(-name_length // 15) > len([s for s in names if s[0] == 0xC1]) or not name_length:
                finding("entry-set", "inconsistent", f"its NameLength ({name_length}) needs more File Name entries "
                                                     f"than the set holds", child)
            elif upcase is not None and name_hash(units, upcase) != stored_hash:
                finding("entry-set", "inconsistent", "its NameHash does not match its name up-cased with the "
                                                     "volume's table", child)
            if valid > length:
                finding("entry-set", "inconsistent", f"its ValidDataLength ({valid}) is past its DataLength "
                                                     f"({length})", child)
            at += 32 * (count + 1)
            if not flags & 0x01:                                # AllocationPossible clear: no clusters
                if first_cluster or length:
                    finding("entry-set", "inconsistent", f"AllocationPossible is clear but it names cluster "
                                                         f"{first_cluster} and {length} bytes", child)
                continue
            if not length:
                continue
            if is_dir and length > MAX_DIRECTORY:
                finding("chain", "inconsistent", f"a directory of {length} bytes, more than exFAT's 256 MiB: not "
                                                 f"walked", child)
                continue
            found = clusters_of(child, first_cluster, length, bool(flags & 0x02), is_dir)
            if not found:
                continue
            claim(child, found)
            found = found[:-(-length // vol.cluster)]
            if is_dir and depth < 64 and first_cluster not in walked:
                walked.add(first_cluster)
                read_bytes[0] += len(found) * vol.cluster
                if read_bytes[0] > MAX_DIRECTORY_BYTES:     # the commit security review: directories held level by
                    if read_bytes[0] - len(found) * vol.cluster <= MAX_DIRECTORY_BYTES:   # level had no total cap
                        finding("chain", "note", f"more than {MAX_DIRECTORY_BYTES >> 20} MiB of directories: the "
                                                 f"rest not walked, so the bitmap is not compared")
                    return
                inner, inner_gaps = vol.data(found)
                if inner_gaps.over(0, length):
                    lacking["folders"] += 1
                    said_clusters("the folder", found, inner_gaps, "the names there are not known, and what they name is "
                                                                   "not checked", child)
                inner = inner[:length]          # one copy kept while what is in it is walked
                walk(child, inner, inner_gaps, depth + 1)

    log("check-volume: walking the directory tree")
    walk("/", root, root_gaps, 0)
    if vol.budget.spent:
        finding("unread", "note", vol.budget.note())
    coverage["entry sets walked"] = entries
    if entries > MAX_ENTRIES:
        finding("chain", "note", f"more than {MAX_ENTRIES} entry sets: the rest not walked, so the bitmap is not "
                                 f"compared")
        return findings, coverage
    if budget[0] <= 0:
        finding("chain", "note", "more chain clusters than the volume holds were followed (entries share chains): "
                                 "the bitmap is not compared")
        return findings, coverage
    if read_bytes[0] > MAX_DIRECTORY_BYTES:
        return findings, coverage
    if cross:
        coverage["cross-linked clusters"] = cross

    # -- owners against the allocation bitmap
    def against_bitmap() -> None:
        def in_use(c: int) -> bool | None:
            """Whether the bitmap marks cluster `c`; None where it cannot be read."""
            i = c - 2
            if bitmap_gaps and bitmap_gaps.over(i // 8, i // 8 + 1):
                return None
            return bool(bitmap[i // 8] >> (i % 8) & 1) if i // 8 < len(bitmap) else False

        used = sum(bin(b).count("1") for b in bitmap[:vol.clusters // 8]) + sum(
            1 for c in range(2 + vol.clusters // 8 * 8, vol.end) if in_use(c))
        coverage["clusters in use (bitmap)"] = f"{used}, and up to {8 * bitmap_gaps.size} not known" if bitmap_gaps \
            else used
        if vol.percent != 0xFF and vol.clusters and not bitmap_gaps:
            percent = used * 100 // vol.clusters
            coverage["PercentInUse"] = vol.percent
            if abs(percent - vol.percent) > 1:
                finding("percent", "note", f"PercentInUse says {vol.percent}%; the allocation bitmap has {percent}% "
                                           f"({used} of {vol.clusters} clusters): writers do not always keep it current")
        marked_free: dict[int, list[int]] = {}
        lost = []
        for c in range(2, vol.end):
            if owner[c] and in_use(c) is False:
                marked_free.setdefault(owner[c], []).append(c)
            elif not owner[c] and in_use(c):
                lost.append(c)
        for who, found in marked_free.items():
            finding("bitmap", "inconsistent", f"{len(found)} of its cluster(s) are marked free in the allocation bitmap, "
                                              f"from cluster {found[0]} (a later write could take them)", owners[who - 1])
        why = " and ".join([f"{lacking['folders']} folder(s) could not be read whole"] * bool(lacking["folders"])
                           + [f"{lacking['chains']} chain(s) could not be followed to their end"]
                           * bool(lacking["chains"]))
        coverage["clusters in use that nothing reaches"] = f"not known: {why}" if why else len(lost)
        if lost and ends.folders:
            finding("folder", "note", ends.said(", and each empty one"))
        if lost:
            runs = []
            for c in lost:
                if runs and runs[-1][1] == c:
                    runs[-1][1] = c + 1
                else:
                    runs.append([c, c + 1])
            shown = []
            for start, stop in runs[:MAX_LISTED]:
                head, gaps = vol.read(vol.offset(start), 16)
                text = "".join(chr(b) if 32 <= b < 127 else "." for b in head)
                shown.append(f"clusters {start}-{stop - 1} (volume byte {vol.offset(start)}), "
                             + ("which cannot be read" if gaps else f"starting {text!r}"))
            findings.append({"check": "lost", "severity": "note" if why else "inconsistent", "path": None,
                             "detail": f"{len(lost)} cluster(s) in {len(runs)} run(s) are marked in use in the allocation "
                                       f"bitmap but no file, directory, bitmap or up-case table "
                                       + (f"that was read reaches them. They are not said to be lost, as {why}: "
                                          if why else "reaches them (what chkdsk recovers): ") + "; ".join(shown)
                                       + (f"; and {len(runs) - MAX_LISTED} more runs" if len(runs) > MAX_LISTED else "")})

    if bitmap is not None:
        against_bitmap()
    for kind, count in listed.items():
        if count > MAX_LISTED:
            findings.append({"check": kind, "severity": "note", "path": None,
                             "detail": f"{count - MAX_LISTED} more like the above not listed"})
    return findings, coverage
