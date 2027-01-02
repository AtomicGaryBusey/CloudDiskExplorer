"""Deleted FAT directory entries: what deleting a file leaves in its directory, and deleted directories still there.

Deleting a file on FAT overwrites the first byte of its 8.3 entry, and of each of its long-name entries, with 0xE5,
and frees its clusters in the FAT (Microsoft's FAT specification, 6.1 and 7). Everything else stays until the slots or
clusters are reused:

- the long name, in the long-name entries before the 8.3 entry: each keeps 13 of its UTF-16 characters and the
  checksum of the 8.3 name. Only their sequence numbers (the overwritten byte) are lost; they are stored last part
  first, so the name is rebuilt from the run of deleted long-name entries just before the 8.3 entry whose checksums
  agree. The checksum also restores the 8.3 name's lost first character when only one character gives it.
- the 8.3 name less its first character, the attributes, the times, the size and the first cluster. The FAT no longer
  links the clusters, so the contents can be read only on the assumption that they were contiguous, and only while
  those clusters are still free (a cluster in use again belongs to another file).
- on FAT32, Windows also clears the high 16 bits of the first cluster (seen on Windows 11: an entry at cluster 81927
  kept only 16391). On a volume of more than 65535 clusters the first cluster is then one of several, 65536 apart: a
  deleted directory's own "." entry still holds all 32 bits and settles it. A file's is inferred when exactly one
  candidate has its whole run free and a first cluster that is not blank (narrowed(); on a Windows 11 FAT32 VHDX
  the others were inside a live file's chain or never written); otherwise it is not read.
- a deleted directory's first cluster, which holds its own entries (deleted too: a directory is emptied before it is
  removed) behind "." and ".." entries naming that cluster and its parent's.

Each entry says how far to trust what was recovered (`recovery()`): where the name came from, whether the long name's
checksum matched, how the first cluster was found, and whether the contents can be read. Nothing here writes.
"""

from __future__ import annotations

import hashlib
import struct
from array import array
from datetime import datetime

from . import bounded
from .damaged import Budget, around
from .exfat import MAX_FAILED, gaps_said, not_looked_at
from .unread import damage

DELETED = 0xE5
ATTR_LONG_NAME = 0x0F
ATTR_VOLUME_ID, ATTR_DIRECTORY = 0x08, 0x10
MAX_DIRECTORY = 2 << 20      # bytes: 65536 entries of 32, FAT's own limit for one directory
MAX_CANDIDATES = 4096        # FAT32's 2^28 clusters, 65536 apart
MAX_READ_CANDIDATES = 64     # more candidates than this (over 4M clusters: 128 GiB of 32 KiB ones): not narrowed
NAME_FROM_LONG, NAME_FROM_SHORT = "long name", "8.3 name"
# Bytes an 8.3 name may begin with (FAT specification 6.1: upper-case letters, digits, these symbols, and 0x80 and up;
# 0xE5 is stored as 0x05)
VALID_FIRST = bytes(sorted(set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~") | set(range(0x80, 0x100))))

# What can be said of a deleted entry's contents (recovery()["contents"]).
READABLE = "contiguous and free"        # read as one run from the first cluster: an assumption, not the FAT chain
IN_USE = "clusters in use again"        # some of that run belongs to other files now: not read
AMBIGUOUS = "first cluster ambiguous"   # FAT32 with the high 16 bits cleared: several places it could start
OUTSIDE = "first cluster outside the data area"
EMPTY = "empty"
UNPLACED = "cannot be placed: its directory does not fit this volume's geometry"   # see foreign_dot
NOT_KNOWN = "not known: the FAT or the clusters it would be told by cannot be read"
MAX_GEOMETRIES = 8           # geometries that directories of another one agree on, given
MAX_UNPLACED = 4096          # directories of unknown geometry listed; more are counted, not listed


def short_checksum(name11: bytes) -> int:
    """The long-name entries' checksum of an 8.3 name (FAT specification 7.2)."""
    total = 0
    for byte in name11:
        total = (((total & 1) << 7) + (total >> 1) + byte) & 0xFF
    return total


def _long_piece(slot: bytes) -> str:
    raw = slot[1:11] + slot[14:26] + slot[28:32]
    return raw.decode("utf-16-le", "surrogatepass")


def _short_text(name11: bytes, nt_res: int, encoding: str = "cp437") -> str:
    from .fatfix import cased_short_name

    base = name11[:8].decode(encoding, "replace").rstrip(" ")
    ext = name11[8:11].decode(encoding, "replace").rstrip(" ")
    return cased_short_name(base + ("." + ext if ext else ""), nt_res)


def _known(ask, otherwise):
    """ask()'s answer, or `otherwise` where damage keeps it from being known: it must not cost the folder it is asked
    for. A source that does not answer is raised."""
    try:
        return ask()
    except OSError as exc:
        if damage(exc) is None:
            raise
        return otherwise


# -- folders -------------------------------------------------------------------------------------

SECTOR = 512
MAX_FOLDER = 64 << 20       # bytes of a live folder read: FAT's own limit is 2 MiB, a crafted one's is not
NO_ENTRY = b"\xe5" + b" " * 10 + bytes([ATTR_VOLUME_ID]) + bytes(20)     # a slot that readers of either kind pass over


def _broken(slot: bytes) -> bool:
    """Whether a slot that is in use holds what no writer puts in one."""
    if slot[0] in (0, DELETED):
        return False
    if slot[11] == ATTR_LONG_NAME:
        return not 1 <= slot[0] & 0x3F <= 20 or bool(slot[26] or slot[27])
    return bool(slot[11] & 0xC0) or any(b < 0x20 for b in slot[1:11]) or slot[0] < 0x20 and slot[0] != 0x05


def folder_bytes(stream, is_root: bool, budget: Budget | None = None) -> tuple[bytes, list[str]]:
    """(a live folder's bytes, what is damaged in them). A part that cannot be read holds slots readers pass over; so
    does a whole sector of zeros with entries after it, where the folder would end for a reader (and for Windows)."""
    size = min(stream.size, MAX_FOLDER)
    budget = Budget(MAX_FAILED) if budget is None else budget
    data, bad = around(stream, 0, size, budget)
    if budget.stopped is not None:
        data = data[:budget.stopped]
        bad = [(start, min(end, len(data))) for start, end in bad if start < len(data)]
    data, said = bytearray(data[:len(data) // 32 * 32]), []
    if stream.size > size:
        said.append(f"only its first {MAX_FOLDER >> 20} MiB are read")
    if budget.stopped is not None:
        said.append(not_looked_at(budget.stopped))
    for start, end in bad:
        data[start:end] = NO_ENTRY * ((end - start) // 32)
    if bad:
        said.append(f"{sum(end - start for start, end in bad)} bytes at byte {bad[0][0]} of it cannot be read"
                    + (f" (and {len(bad) - 1} more places)" if len(bad) > 1 else ""))
    if len(data) >= 64 and not is_root and not (bad and bad[0][0] == 0) and data[:11] != b".          ":
        said.append('it does not begin with the "." entry every folder has')
    gaps, broken, _ = past_ends(data)
    if gaps:
        said.append(gaps_said(gaps))
    if broken:
        said.append(f"{broken} of its 32-byte entries hold what no entry does: what was there is lost, and names listed "
                    f"from them are not to be trusted")
    return bytes(data), said


def past_ends(data: bytearray) -> tuple[list[tuple[int, int]], int, int | None]:
    """The places [(first byte, end)] of a folder's `data` that would end it though entries follow (_resumes), how many
    entries hold what none does, and where it does end (None: at the end of `data`). In `data` those places then hold
    slots that readers pass over."""
    at, broken, gaps = 0, 0, []
    while at < len(data):
        if not data[at]:
            after = _resumes(data, at, bool(broken))
            if not after:
                return gaps, broken, at
            gaps.append((at, after))
            data[at:after] = NO_ENTRY * ((after - at) // 32)
            at = after
            continue
        broken += _broken(data[at:at + 32])
        at += 32
    return gaps, broken, None


def _resumes(data: bytearray, end: int, broken: bool) -> int | None:
    """Where the entries go on after an end mark that is damage: a whole sector of zeros, or a mark among broken
    entries, with a sector after it that begins with an entry. A folder that ends has nothing, or what its clusters
    held before, after the mark in the same sector."""
    sector = end - end % SECTOR
    broken = broken or any(_broken(bytes(data[at:at + 32])) for at in range(end + 32, min(sector + SECTOR, len(data)), 32))
    if not broken and (end % SECTOR or any(data[sector:sector + SECTOR])):
        return None
    for at in range(sector + SECTOR, len(data) - 31, SECTOR):
        if data[at]:
            slot = bytes(data[at:at + 32])
            return at if _plausible(slot) and not _broken(slot) else None
    return None


def clusters_in_use(fs, root: int | None) -> int:
    """How many of the volume's first 65,536 clusters its FAT says are in use, the root folder's own left out. Bad ones
    are not in use."""
    end = min(65536, fs.data_stream.size // fs.cluster_size + 2)
    from .fatfix import folder_runs

    own = {start + 2 + n for start, count in _known(lambda: folder_runs(fs, root)[0], []) if root
           for n in range(min(count, end))} if root else set()
    return sum(1 for c in range(2, end) if c not in own and fs.fat.usable(_known(lambda c=c: fs.fat.get(c), 0)))


# -- clusters ------------------------------------------------------------------------------------

def data_clusters(fs) -> int:
    """One past the highest cluster number of the data area."""
    return fs.data_stream.size // fs.cluster_size + 2


def cluster_offset(fs, cluster: int) -> int | None:
    """Volume byte offset of a data cluster, or None outside the data area."""
    if not 2 <= cluster < data_clusters(fs):
        return None
    return fs.first_data_sector * fs.sector_size + (cluster - 2) * fs.cluster_size


def run_is_free(fs, start: int, count: int) -> bool:
    """Whether clusters start .. start+count-1 are all in the data area and free in the FAT kept current."""
    if count <= 0:
        return True
    if start < 2 or start + count > data_clusters(fs):
        return False
    bits = getattr(fs.fat, "bits_per_entry", 0)
    if bits in (16, 32):       # one read of that part of the FAT
        width = bits // 8
        fs.fat.fh.seek(start * width)       # the FAT kept current (fatfix): the first unless mirroring is off
        raw = fs.fat.fh.read(count * width)
        if len(raw) < count * width:
            return False
        if bits == 16:
            return not any(raw)
        return not any(value & 0x0FFFFFFF for value in struct.unpack(f"<{count}I", raw))
    try:
        return all(fs.fat.get(c) == 0 for c in range(start, start + count))
    except OSError:
        raise
    except Exception:
        return False


def cluster_is_free(fs, cluster: int) -> bool:
    return run_is_free(fs, cluster, 1)


def first_clusters(fs, hi: int, lo: int) -> list[int]:
    """Where a deleted entry's contents may start: its first cluster, or on FAT32 with the high 16 bits cleared, each
    cluster below the end of the data area with those low 16 bits."""
    if hi or getattr(fs.fat, "bits_per_entry", 0) < 28 or data_clusters(fs) <= 0x10000:
        return [(hi << 16) | lo]
    return [c for c in range(lo, data_clusters(fs), 0x10000) if c >= 2][:MAX_CANDIDATES]


def _dot_cluster(slot: bytes) -> int:
    return struct.unpack_from("<H", slot, 20)[0] << 16 | struct.unpack_from("<H", slot, 26)[0]


def foreign_dot(fs, head: bytes, cluster: int) -> int | None:
    """The cluster a directory-shaped `head` (the first 64 bytes of this volume's `cluster`) names in its "." entry when
    that is another cluster: a directory written under another geometry (an earlier format's cluster size or data
    start), or a copy of a directory's cluster written elsewhere. None when `head` is no such thing. Both "." and ".."
    must be directory entries of size 0, as every FAT writer makes them, so other data is not taken for one."""
    if len(head) < 64 or head[:11] != b".          " or head[32:43] != b"..         ":
        return None
    if any(head[at + 11] & 0xD8 != ATTR_DIRECTORY or head[at + 28:at + 32] != bytes(4) for at in (0, 32)):
        return None
    named = _dot_cluster(head)
    if named == cluster or (getattr(fs.fat, "bits_per_entry", 0) < 28 and named & 0xFFFF == cluster):
        return None
    return named


def geometries(places, volume_offset: int | None = None) -> list[tuple[int, int, int]]:
    """The geometries that directories of another one agree on, most of them first: (cluster size, the byte of this volume
    where the data area starts, how many directories). `places`: (the byte a directory lies at, the cluster its "." names).
    One directory fits a data start for each cluster size; two that name different clusters fit one geometry together, or
    none. A geometry is an inference: nothing is read by it."""
    agree: dict = {}
    for size in (512 << k for k in range(10)):              # 512 bytes to 256 KiB, all that FAT has
        for at, named in places:
            start = at - (named - 2) * size
            if named >= 2 and (volume_offset is None or volume_offset + start > 0):         # (else before the disk)
                agree.setdefault((size, start), set()).add(named)
    found = [(size, start, len(names)) for (size, start), names in agree.items() if len(names) > 1]
    return sorted(found, key=lambda g: (-g[2], g[0], g[1]))[:MAX_GEOMETRIES]


def fits(found: dict, at: int, named: int) -> bool:
    """Whether a directory at disk byte `at` whose "." names cluster `named` lies where the FAT file system `found` (one of
    diskcheck.survey's `file_systems`) has that cluster."""
    layout = found["layout"]
    return 2 <= named < layout["clusters"] + 2 and \
        at == found["offset"] + layout["data"] + (named - 2) * layout["cluster_size"]


def unplaced_at(fs, offset: int) -> bool:
    """Whether volume byte `offset` lies in a cluster, free in the FAT (or overwritten there), that begins a directory
    of another geometry: the cluster numbers in its entries say nothing about this volume."""
    start = fs.first_data_sector * fs.sector_size
    if offset < start:
        return False
    cluster = (offset - start) // fs.cluster_size + 2
    if cluster_offset(fs, cluster) is None:
        return False
    try:
        value = fs.fat.get(cluster)
    except Exception:
        return False
    if value != 0 and not _impossible(fs, value):
        return False
    fs.fh.seek(cluster_offset(fs, cluster))
    return foreign_dot(fs, fs.fh.read(64), cluster) is not None


def unplaced_entries(fs, cluster: int) -> list:
    """(entry, volume offset) of a directory of unknown geometry: the entries after "." and "..", up to the end mark or
    the first slot that is no entry, within this volume's cluster there (how large its own clusters were is not
    known). None of them is placed (Deleted with placed=False): no cluster number is followed."""
    start = cluster_offset(fs, cluster)
    fs.fh.seek(start)
    data = fs.fh.read(fs.cluster_size)
    end = 64
    while end + 32 <= len(data) and data[end] and _plausible(data[end:end + 32]):
        end += 32
    return list(scan(fs, data[64:end], lambda position: start + 64 + position, everything=True, placed=False))


def _dot_names(fs, cluster: int) -> bool:
    """Whether a free cluster begins with the "." entry of a directory at that cluster (all 32 bits of it)."""
    start = cluster_offset(fs, cluster)
    if start is None or not cluster_is_free(fs, cluster):
        return False
    fs.fh.seek(start)
    dot = fs.fh.read(64)
    if len(dot) < 64 or dot[:11] != b".          " or not dot[11] & ATTR_DIRECTORY or dot[32:34] != b"..":
        return False
    return (struct.unpack_from("<H", dot, 20)[0] << 16 | struct.unpack_from("<H", dot, 26)[0]) == cluster


# -- entries -------------------------------------------------------------------------------------

class Deleted:
    """One deleted entry, shaped like a dissect.fat DirectoryEntry for the index walk (index._walk)."""

    cdexp_deleted = True

    def __init__(self, fs, slot: bytes, name: dict, offset: int, placed: bool = True):
        from dissect.fat.fat import dostimestamp

        self.fs, self.offset, self.placed = fs, offset, placed
        self.attributes = slot[11]
        self.continued = None          # the cluster it was read in, when past its directory's first
        self.skipped = 0               # clusters of something else passed over to reach it
        encoding = getattr(fs, "encoding", "cp437")
        lead = name.get("first_byte") or (name["first_char"] or "?").encode(encoding, "replace")[:1]     # "?" when the first character is lost
        self.short_name = _short_text(lead + slot[1:11], slot[12], encoding)
        self.filename = self.name = name["long_name"] or self.short_name
        self._name = name
        hi, = struct.unpack_from("<H", slot, 20)
        lo, size = struct.unpack_from("<HI", slot, 26)
        self._size = size
        # Only an entry Windows marked deleted had its high 16 bits cleared; one inside a deleted directory, left as
        # it was, still has all 32.
        self.candidates = [(hi << 16) | lo] if slot[0] != DELETED else (first_clusters(fs, hi, lo) if hi or lo else [0])
        if not placed:      # of another geometry: its number is what it recorded, and nothing here is read by it
            self.candidates = [(hi << 16) | lo]
        self.cluster = self.candidates[0] if placed and len(self.candidates) == 1 else None
        self.cluster_from = "the entry" if self.cluster is not None else None
        if not placed:
            pass
        elif self.is_directory() and self.cluster is None:     # its "." entry has the high 16 bits too
            found = [c for c in self.candidates if _known(lambda: _dot_names(fs, c), False)]
            if len(found) == 1:
                self.cluster, self.cluster_from = found[0], "its own \".\" entry, which keeps all 32 bits"
        elif self.cluster is None and size:
            self.cluster, self.cluster_from = _known(lambda: narrowed(fs, self.candidates, size), (None, None))
        crt_tenth, crt_time, crt_date, acc_date = struct.unpack_from("<BHHH", slot, 13)
        wrt_time, wrt_date = struct.unpack_from("<HH", slot, 22)

        def stamp(value, tenth=0):
            try:
                return dostimestamp(value, tenth)
            except (ValueError, OverflowError):
                return None
        # When it was made, or last written where that is not kept: the same under each of a file's names (Claims)
        self.made = (crt_date, crt_time, crt_tenth) if crt_date else ("written", wrt_date, wrt_time, size)
        # As dissect.fat gives a live entry's (index._time reads these the same way).
        self.ctime = stamp((crt_date << 16) | crt_time, crt_tenth) if crt_date and crt_time else datetime(1980, 1, 1)
        self.atime = stamp(acc_date << 16) if acc_date else datetime(1980, 1, 1)
        self.mtime = stamp((wrt_date << 16) | wrt_time)

    @property
    def size(self) -> int:
        return 0 if self.is_directory() else self._size

    def is_directory(self) -> bool:
        return bool(self.attributes & ATTR_DIRECTORY)

    def is_volume_id(self) -> bool:
        return bool(self.attributes & ATTR_VOLUME_ID) and not self.is_directory()

    def contents(self) -> str:
        """What can be said of the contents (READABLE, IN_USE, AMBIGUOUS, OUTSIDE, EMPTY or UNPLACED)."""
        if not self.placed:
            return UNPLACED
        if self.is_directory():
            return "directory"
        if self.cluster is not None and len(self.candidates) > 1:     # inferred (narrowed) in __init__
            return READABLE
        return _known(lambda: contents_state(self.fs, self.candidates, self._size), NOT_KNOWN)

    def recovery(self) -> dict:
        """How far to trust this entry: kept beside the index row (its JSON column), shown by stat and the GUI."""
        found = {"name_from": NAME_FROM_LONG if self._name["long_name"] else NAME_FROM_SHORT,
                 "long_name": self._name["long_name_status"], "first_char": self._name["first_char_status"],
                 "cluster": self.cluster, "contents": self.contents()}
        if not self.placed:
            found["recorded_cluster"] = self.candidates[0]
        if self.continued:
            found["read_in"] = (f"cluster {self.continued}, read as its directory's next: the directory's chain was "
                                f"freed, so this is an assumption"
                                + (f" (past {self.skipped} cluster(s) of something else)" if self.skipped else
                                   " (contiguous)"))
        if len(self.candidates) > 1:
            found["cluster_candidates"] = self.candidates[:16]
            found["cluster_from"] = self.cluster_from or ("unknown: its high 16 bits are 0, as Windows leaves them "
                                                          "when it deletes on FAT32")
        return found

    def claim(self, claims: Claims, contents: str) -> None:
        """Add the clusters this entry says were its own, where they are free now: a file's run as it is read, the
        first cluster of one that is not read, or a folder's, where its "." entry still is."""
        _known(lambda: self._claim(claims, contents), None)

    def _claim(self, claims: Claims, contents: str) -> None:
        if not self.placed or self.cluster is None or not 2 <= self.cluster < data_clusters(self.fs):
            return          # (not placed: its cluster number means nothing on this volume)
        if self.is_directory():
            if _dot_names(self.fs, self.cluster):
                claims.add(self.cluster, 1, self.offset, ("folder",), mark=False)
        elif contents == READABLE:
            claims.add(self.cluster, -(-self._size // self.fs.cluster_size), self.offset, self.made)
        elif contents == IN_USE and cluster_is_free(self.fs, self.cluster):
            claims.add(self.cluster, 1, self.offset, self.made, mark=False)

    def extra(self) -> dict:
        return {"fat_short": self.short_name, "fat_deleted": self.recovery()}

    def children(self):
        """(entry, volume offset of its 8.3 entry) of a deleted directory, from its first cluster: only when that
        cluster is free and still begins with "." naming it (anything else there now belongs to something else)."""
        if not self.is_directory() or self.cluster is None or not _dot_names(self.fs, self.cluster):
            return
        yield from directory_entries(self.fs, self.cluster)


def _blank(fs, cluster: int) -> bool:
    """Whether a cluster holds only zeros: never written on a new or freshly made disk (a file rarely starts so)."""
    fs.fh.seek(cluster_offset(fs, cluster))
    return not any(fs.fh.read(fs.cluster_size))


def narrowed(fs, candidates: list[int], size: int) -> tuple[int | None, str | None]:
    """(first cluster, how it was chosen) of a file whose first cluster is one of several: the only candidate whose
    whole run is free in the FAT and whose first cluster is not blank, or (None, None) when not exactly one is. An
    inference: a file whose first cluster was zeros, beside a free run of another deleted file's bytes, would be
    placed wrong, so the choice is said and the other candidates stay listed."""
    if len(candidates) > MAX_READ_CANDIDATES:
        return None, None
    needed = -(-size // fs.cluster_size)
    in_use = blank = 0
    written = []
    for c in candidates:            # cheapest test first; stop at a second that fits
        if not cluster_is_free(fs, c):
            in_use += 1
        elif _blank(fs, c):
            blank += 1
        elif not run_is_free(fs, c, needed):
            in_use += 1
        else:
            written.append(c)
            if len(written) > 1:
                return None, None
    if len(written) != 1:
        return None, None
    return written[0], (f"inferred: the only one of {len(candidates)} candidates whose clusters are free and whose "
                        f"first cluster is not blank ({in_use} in use by other files, {blank} only zeros)")


def contents_state(fs, candidates: list[int], size: int) -> str:
    if size == 0:
        return EMPTY
    if len(candidates) > 1:
        return READABLE if narrowed(fs, candidates, size)[0] is not None else AMBIGUOUS
    if cluster_offset(fs, candidates[0]) is None:
        return OUTSIDE
    needed = -(-size // fs.cluster_size)
    return READABLE if run_is_free(fs, candidates[0], needed) else IN_USE


MAX_CLAIMS = 2_000_000       # deleted entries' runs compared with each other (about 200 MB; 64 MB of directories name as many)


class Claims:
    """The clusters deleted entries say were theirs, to tell which two entries claim. Deleting a file frees its
    clusters, the next file is written over them, and deleting that one frees them again: each then reads as
    "contiguous and free", and only one can be right (of random volumes written by macOS, most of the files read
    wrong with nothing to say so were such pairs, 2026-12-23). An entry is known by its own place on the volume (`ref`)
    and counts once, however often the walk meets it. Used for FAT and exFAT.

    Each claim is a few bytes, and at most MAX_CLAIMS are kept (`kept.dropped`: how many more there were). With each entry's path beside it,
    1.25 MiB of crafted directories took 472 MiB (the Daybreak review, 2026-12-25)."""

    # first cluster, one past the last, when made (a digest), ref, whether to mark it: big-endian, so they sort as numbers do
    ROW = struct.Struct(">QQ8sQ?")

    def __init__(self):
        self.kept = bounded.Capped(MAX_CLAIMS)
        self.rows: list[bytes] = self.kept.items

    def add(self, first: int, count: int, ref: int, made, mark: bool = True) -> None:
        self.kept.add(self.ROW.pack(first, first + count, hashlib.blake2b(repr(made).encode(), digest_size=8).digest(), ref, mark))

    def shared(self):
        """(ref, ref of another entry that claims one of its clusters, whether the two may be one file) of each entry
        to mark that has one. An entry with the same first cluster and time created may be this file under an earlier
        name (renamed or moved, then deleted), or a copy that kept its time: named only where there is no other."""
        self.rows.sort()
        last, kept = None, 0
        for row in self.rows:                   # each entry once, in the same list
            if row != last:
                self.rows[kept] = last = row
                kept += 1
        del self.rows[kept:]
        told = bytearray(len(self.rows))
        for who, maybe_same in ((lambda row: row[:8] + row[16:24], False), (lambda row: row[24:32], True)):
            for i, other in overlaps(self.rows, who):
                *_, ref, mark = self.ROW.unpack(self.rows[i])
                if mark and not told[i]:
                    told[i] = True
                    yield ref, self.ROW.unpack(self.rows[other])[3], maybe_same


def overlaps(rows: list[bytes], who):
    """(number of a row, number of one that overlaps it and is another's by `who`(row)) of each row that has one. The rows
    are sorted, and begin with their first cluster and the one past their last, 8 bytes each, big-endian. One pass each way."""
    after = array("q", bytes(8 * len(rows)))    # the next row of another: of those that start later, the first (-1: none)
    if rows:
        after[-1] = -1
    for i in range(len(rows) - 2, -1, -1):
        after[i] = i + 1 if who(rows[i + 1]) != who(rows[i]) else after[i + 1]
    furthest = second = None            # of those that start earlier: the one that ends last, and another's
    for i, row in enumerate(rows):
        first, end, me = row[:8], row[8:16], who(row)
        before = second if furthest is not None and who(rows[furthest]) == me else furthest
        other = before if before is not None and rows[before][8:16] > first else \
            after[i] if after[i] >= 0 and rows[after[i]][:8] < end else None
        if other is not None:
            yield i, other
        if furthest is None or end > rows[furthest][8:16]:
            if furthest is not None and who(rows[furthest]) != me:
                second = furthest
            furthest = i
        elif me != who(rows[furthest]) and (second is None or end > rows[second][8:16]):
            second = i


def scan(fs, data: bytes, offset_of, everything: bool = False, placed: bool = True):
    """(Deleted, volume offset of its 8.3 entry) for each deleted entry in a directory's bytes, in order. With
    `everything` (a deleted directory's cluster), entries not marked deleted are deleted too, as their directory is."""
    pieces: list[bytes] = []          # the long-name entries just before this slot
    for position in range(0, min(len(data), MAX_DIRECTORY) - 31, 32):
        slot = data[position:position + 32]
        first, attributes = slot[0], slot[11]
        if first == 0:
            break                     # the end of the directory: nothing after it was ever written
        if attributes == ATTR_LONG_NAME:
            if first == DELETED or everything:
                pieces.append(slot)
            else:
                pieces.clear()        # a live file's long name
            continue
        if (first != DELETED and not everything) or slot[:2] in (b". ", b"..") or \
                (attributes & ATTR_VOLUME_ID and not attributes & ATTR_DIRECTORY):
            pieces.clear()
            continue
        name = recover_name(slot, pieces, kept=first != DELETED, encoding=getattr(fs, "encoding", "cp437"))
        pieces.clear()
        entry = Deleted(fs, slot, name, offset_of(position), placed)
        yield entry, entry.offset


def _first(name11: bytes, encoding: str) -> str:
    """The first character of an 8.3 name, which can be two bytes."""
    text = name11[:8].decode(encoding, "replace")
    return text[:4] if text.startswith("\\x") else text[:1]


def recover_name(slot: bytes, pieces: list, kept: bool, encoding: str = "cp437") -> dict:
    """The long name and the 8.3 name's first character, from the long-name entries before `slot`, with how each was
    found: {"long_name", "long_name_status", "first_char", "first_char_status"}. `kept`: the 8.3 entry still has its
    first character (an entry inside a deleted directory)."""
    if kept:
        name11 = (b"\xe5" if slot[0] == 0x05 else slot[:1]) + slot[1:11]   # 0x05 stands for a real 0xE5
        first = _first(name11, encoding)
        candidates, first_status = {first: name11[:1]}, "kept"
        # over the 11 bytes as stored, 0x05 kept, as Windows and Linux compute it: the 0xE5 it stands for is only
        # how the name is shown (the engineering review's D-505: a long name of such a file was refused)
        checksum = short_checksum(bytes(slot[:11]))
    else:
        candidates, first_status, checksum = {}, "lost", None
    # Walk back from the 8.3 entry: the nearest piece is the name's first 13 characters. A run ends where the
    # checksum changes (another file's pieces).
    run: list[bytes] = []
    for piece in reversed(pieces):
        if run and piece[13] != run[0][13]:
            break
        run.append(piece)
    result = {"long_name": None, "long_name_status": "none", "first_char": first if kept else None, "first_byte": name11[:1] if kept else None,
              "first_char_status": first_status}
    if not run:
        return result
    if not kept:
        candidates = {_first(bytes([c]) + slot[1:11], encoding): bytes([c]) for c in VALID_FIRST
                      if short_checksum(bytes([c]) + slot[1:11]) == run[0][13]}
        checksum = run[0][13] if candidates else None
    if checksum is None or run[0][13] != checksum:
        result["long_name_status"] = "present, but its checksum does not match the 8.3 entry: not used"
        return result
    text = "".join(_long_piece(piece) for piece in run)
    name, terminated = text.split("\x00", 1)[0].rstrip("\uffff"), "\x00" in text   # a full last piece has none
    if not name or "/" in name or any(ord(c) < 0x20 for c in name):
        result["long_name_status"] = "present, but not a valid name: not used"
        return result
    result["long_name"] = name
    result["long_name_status"] = ("checksum matched" if terminated else
                                  "checksum matched; no terminator, so pieces before the first found may be missing")
    if not kept:
        # Windows makes the 8.3 name from the long one (its "basis name"): leading spaces and periods dropped, upper
        # case, and +,;=[] as _. Its first character giving the checksum ties the long name to this entry; another
        # character giving it (one of the 180 bytes an 8.3 name may begin with often will) does not.
        basis = name.lstrip(" .")[:1].upper().translate(str.maketrans("+,;=[]", "______"))
        guess = basis.encode(encoding, "replace").decode(encoding) if basis else ""
        if guess in candidates:
            result["first_byte"] = candidates[guess]
            result["first_char"], result["first_char_status"] = guess, "from the long name, checked by its checksum"
        else:
            result["long_name_status"] = (f"checksum matched only with a first character the long name does not give "
                                          f"({len(candidates)} would): it may be another entry's long name")
            result["first_char_status"] = "lost (the long name does not give one the checksum allows)"
    return result


# -- orphaned directories ------------------------------------------------------------------------

SCAN_BATCH = 4096       # free clusters checked per batch (one prefetch, one progress line, one chance to cancel)
FAT_PIECE = 4 << 20     # bytes of the FAT read at a time


def _entries(fs, copy: int | None = None):
    """(cluster, value) of each data cluster's entry in a FAT copy (0: the first; None: the one kept current, which is
    the first unless FAT32 mirroring is off, fatfix), the value masked to its width."""
    if copy is None:
        copy = getattr(fs, "cdexp_active_fat", 0)
    bits = getattr(fs.fat, "bits_per_entry", 0)
    end = data_clusters(fs)
    if bits not in (16, 32):
        if copy:
            return
        for c in range(2, end):
            yield c, fs.fat.get(c)
        return
    width = bits // 8
    start = (fs.bpb.BPB_RsvdSecCnt + copy * fs.fat_size) * fs.sector_size
    per_piece = FAT_PIECE // width
    mask = 0xFFFF if width == 2 else 0x0FFFFFFF
    for first in range(0, end, per_piece):
        count = min(per_piece, end - first)
        fs.fh.seek(start + first * width)
        raw = fs.fh.read(count * width)
        values = struct.unpack(f"<{len(raw) // width}{'H' if width == 2 else 'I'}", raw[:len(raw) // width * width])
        for i, value in enumerate(values):
            if first + i >= 2:
                yield first + i, value & mask


def _impossible(fs, value: int) -> bool:
    """A FAT entry value no FAT writes: not free, not a cluster of the data area, not the bad mark or an end mark
    (1, the reserved values, numbers past the last cluster). Such entries were overwritten by other data."""
    bits = getattr(fs.fat, "bits_per_entry", 0)
    bad = {12: 0xFF7, 16: 0xFFF7}.get(bits, 0x0FFFFFF7)
    return value != 0 and not 2 <= value < data_clusters(fs) and value < bad


def free_clusters(fs, impossible: bool = False):
    """Each free cluster number of the data area, from the FAT kept current, in order; with `impossible`, also those whose
    entry holds a value no FAT writes (overwritten: nothing says they are in use)."""
    for c, value in _entries(fs):
        if value == 0 or (impossible and _impossible(fs, value)):
            yield c


def census(fs) -> dict:
    """What the FAT kept current says of the data area (the first, unless FAT32 mirroring is off): free entries,
    entries holding impossible values (how many, the first and last such cluster), and in how many entries another
    copy (the second, or the first when the second is current) differs from it (FAT16/32)."""
    found = {"free": 0, "impossible": 0, "impossible_first": None, "impossible_last": None, "copies_differ": None}
    two = (fs.bpb.BPB_NumFATs or 1) >= 2 and getattr(fs.fat, "bits_per_entry", 0) in (16, 32)
    second = _entries(fs, 0 if getattr(fs, "cdexp_active_fat", 0) else 1) if two else None
    if two:
        found["copies_differ"] = 0
    for c, value in _entries(fs):
        if value == 0:
            found["free"] += 1
        elif _impossible(fs, value):
            found["impossible"] += 1
            found["impossible_first"] = found["impossible_first"] or c
            found["impossible_last"] = c
        if second is not None:    # the two copies are read a piece at a time each, side by side
            other = next(second, None)
            if other is None or other[1] != value:
                found["copies_differ"] += 1
    return found


def fsinfo_free(fs) -> int | None:
    """FAT32: the free cluster count FSInfo keeps; None when it has none (unknown, or no FSInfo sector)."""
    if getattr(fs.fat, "bits_per_entry", 0) < 28:
        return None
    sector = getattr(fs.bpb_ext, "BPB_FSInfo", 0)
    if not sector or sector == 0xFFFF:
        return None
    fs.fh.seek(sector * fs.sector_size)
    info = fs.fh.read(512)
    if len(info) < 512 or info[:4] != b"RRaA" or info[484:488] != b"rrAa":
        return None
    free, = struct.unpack_from("<I", info, 488)
    return None if free == 0xFFFFFFFF else free


MAX_CONTINUATION = MAX_DIRECTORY        # bytes of a deleted directory read past its first cluster


def _plausible(slot: bytes) -> bool:
    """Whether 32 bytes could be a directory entry: a deleted, long-name or 8.3 one with sane attributes."""
    first, attributes = slot[0], slot[11]
    if attributes == ATTR_LONG_NAME:
        return first == DELETED or 1 <= first & 0x3F <= 20
    if attributes & 0xC0:
        return False
    return (first in (DELETED, 0x05) or first in VALID_FIRST) and all(b >= 0x20 for b in slot[1:11])


MAX_GAP = 8          # clusters of something else skipped between a deleted directory's clusters
CONTINUATION_BUDGET = 1 << 16   # clusters looked at past first clusters, per volume: crafted orphans cannot multiply it


def _directory_like(fs, at: int) -> tuple[bool, bool]:
    """(whether free cluster `at` looks like the middle of a directory, whether it ends one): its slots are directory
    entries up to an end mark, and it does not begin a directory of its own."""
    size = fs.cluster_size
    if not cluster_is_free(fs, at):
        return False, False
    fs.fh.seek(cluster_offset(fs, at))
    data = fs.fh.read(size)
    if len(data) < size or data[:2] == b". ":
        return False, False
    used = []
    for i in range(0, size, 32):
        if data[i] == 0:
            break
        used.append(data[i:i + 32])
    if not used or sum(map(_plausible, used)) < 0.9 * len(used):
        return False, False
    return True, len(used) * 32 < size


def continuation(fs, cluster: int, first: bytes):
    """(cluster, clusters skipped before it) of each cluster after a deleted directory's first one that seems to
    continue it, while the one before is full of entries (no end mark). Its FAT chain was freed, so the next free
    cluster that looks like a directory's middle (directory_like) is taken, past at most MAX_GAP clusters of
    something else: Windows writes a file's data between a growing directory's clusters (winorph-long.vhd: 6, then
    8 to 12, with a file's data in 7). An assumption, said so where its entries are given."""
    size, at = fs.cluster_size, cluster
    if len(first) < size or any(first[i] == 0 for i in range(0, size, 32)):
        return
    if not hasattr(fs, "cdexp_continuation_left"):
        fs.cdexp_continuation_left = CONTINUATION_BUDGET
    while (at - cluster + 1) * size < MAX_CONTINUATION:
        for gap in range(MAX_GAP + 1):
            if fs.cdexp_continuation_left <= 0:
                return
            fs.cdexp_continuation_left -= 1
            like, ends = _directory_like(fs, at + 1 + gap)
            if like:
                break
        else:
            return
        at += 1 + gap
        yield at, gap
        if ends:
            return


def directory_entries(fs, cluster: int):
    """(entry, volume offset) of a deleted directory's entries, from its first cluster and the clusters that seem to
    continue it (continuation): an entry past the first cluster has `continued`, the cluster it was read in."""
    size = fs.cluster_size
    start = cluster_offset(fs, cluster)
    fs.fh.seek(start)
    data = fs.fh.read(size)
    clusters, skipped = [cluster], {}
    for more, gap in continuation(fs, cluster, data):
        clusters.append(more)
        skipped[more] = gap
        fs.fh.seek(cluster_offset(fs, more))
        data += fs.fh.read(size)

    def offset_of(position):
        return cluster_offset(fs, clusters[position // size]) + position % size
    for entry, offset in scan(fs, data, offset_of, everything=True):
        if not cluster_offset(fs, cluster) <= offset < cluster_offset(fs, cluster) + size:
            entry.continued = next(c for c in clusters if cluster_offset(fs, c) <= offset < cluster_offset(fs, c) + size)
            entry.skipped = sum(skipped.get(c, 0) for c in clusters if c <= entry.continued)
        yield entry, offset


def orphan_scan(fs, volume_offset: int | None, prefetch, log, stats: dict | None = None):
    """(cluster, ".." cluster, entries) of every free cluster that begins with a directory's "." entry naming it:
    the first cluster of a deleted directory. `entries` are (Deleted, offset) as `scan` gives them. `prefetch`
    (absolute byte ranges) runs before each batch when the volume has a disk offset. `stats` gets "free" (free
    clusters), "checked" (those read) and "unplaced" (a Capped of (cluster, the cluster its "." names, the one its ".."
    names) for directories of another geometry: foreign_dot) as the scan goes."""
    pending: list[int] = []
    checked = found = 0
    counts = census(fs)        # one pass over the FAT first, for a progress fraction and the summary
    total = counts["free"] + counts["impossible"]
    stats = stats if stats is not None else {}
    stats.update(counts, checked=0, unplaced=bounded.Capped(MAX_UNPLACED))

    def batch():
        nonlocal checked, found
        if prefetch is not None and volume_offset is not None:
            prefetch([(volume_offset + cluster_offset(fs, c), 64) for c in pending])
        for c in pending:
            start = cluster_offset(fs, c)
            fs.fh.seek(start)
            head = fs.fh.read(64)
            if len(head) < 64 or head[:11] != b".          " or not head[11] & ATTR_DIRECTORY or \
                    head[32:43] != b"..         ":
                continue
            parent = _dot_cluster(head[32:64])
            named = _dot_cluster(head)
            # FAT12 and FAT16 keep other things in bytes 20-21 (OS/2's extended attributes): their low word names it
            if named != c and not (getattr(fs.fat, "bits_per_entry", 0) < 28 and named & 0xFFFF == c):
                if foreign_dot(fs, head, c) is not None:
                    stats["unplaced"].add((c, named, parent))
                continue
            found += 1
            entries = list(directory_entries(fs, c))
            stats["continued"] = stats.get("continued", 0) + any(e.continued for e, _ in entries)
            yield c, parent, entries
        checked += len(pending)
        stats["checked"] = checked
        log(f"checked {checked} of {total} free clusters (phase 1 of 2), {found} directories found")
        pending.clear()

    for c in free_clusters(fs, impossible=True):
        pending.append(c)
        if len(pending) >= SCAN_BATCH:
            yield from batch()
    if pending:
        yield from batch()


# -- an entry at a given offset -----------------------------------------------------------------

CARVED_PIECES = 20          # long-name slots looked for before an 8.3 entry (a 255-character name takes 20)


def entry_at(fs, offset: int) -> Deleted:
    """The 8.3 directory entry at volume byte `offset`, wherever it is (an orphaned directory's file, which
    fat-orphans names by its entry_offset, or one carved from free space), with its long name from the long-name
    slots before it in the same cluster (or the FAT12/16 root directory), as the index reads a deleted one. Raises
    ValueError when no 8.3 entry can be there."""
    root_start = (fs.bpb.BPB_RsvdSecCnt + fs.fat_size * fs.bpb.BPB_NumFATs) * fs.sector_size
    data_start = fs.first_data_sector * fs.sector_size
    end = data_start + (data_clusters(fs) - 2) * fs.cluster_size
    if offset % 32 or not root_start <= offset < end - 31:
        raise ValueError(f"byte {offset} is not a directory entry's place: entries are 32 bytes at multiples of 32 "
                         f"in the root directory or the data area (bytes {root_start} to {end})")
    fs.fh.seek(offset)
    slot = fs.fh.read(32)
    if len(slot) < 32:
        raise ValueError(f"byte {offset} is past the volume's end")
    if slot == bytes(32):
        raise ValueError(f"the 32 bytes at {offset} are all zero: no directory entry")
    if slot[11] == ATTR_LONG_NAME:
        raise ValueError(f"the entry at {offset} is a long-name slot: its 8.3 entry follows it (a multiple of 32 "
                         f"bytes later)")
    if slot[11] & ATTR_VOLUME_ID and not slot[11] & ATTR_DIRECTORY:
        raise ValueError(f"the entry at {offset} is the volume label")
    if slot[:2] in (b". ", b".."):
        raise ValueError(f"the entry at {offset} is a directory's own \".\" or \"..\" entry")
    floor = max(root_start, offset - CARVED_PIECES * 32) if offset < data_start else \
        max(offset - CARVED_PIECES * 32, offset - (offset - data_start) % fs.cluster_size)
    fs.fh.seek(floor)
    before = fs.fh.read(offset - floor)
    pieces: list[bytes] = []
    for at in range(len(before) - 32, -1, -32):
        piece = before[at:at + 32]
        if piece[11] != ATTR_LONG_NAME:
            break
        pieces.insert(0, piece)
    name = recover_name(slot, pieces, kept=slot[0] != DELETED, encoding=getattr(fs, "encoding", "cp437"))
    return Deleted(fs, slot, name, offset, not unplaced_at(fs, offset))
