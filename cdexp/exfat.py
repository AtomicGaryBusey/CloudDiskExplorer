"""exFAT reader: directory entries, deleted entry sets, FAT chains and valid data length.

dissect.fat's ExFAT class parses the whole directory tree, recursively, when the volume is opened.
It skips deleted entries, does not protect against directory loops, and ignores the valid data
length. cdexp needs a lazy, hostile-input-safe reader that the index walker drives, so this module
reads the on-disk format directly (Microsoft's exFAT specification). Everything is little-endian.

Entries are identified by the byte offset of their File directory entry in the volume. The index
stores that offset as the entry's `ref`, so `@N` works and a deleted entry can be reopened exactly.
"""

from __future__ import annotations

import dataclasses
import io
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from . import seeking
from .damaged import Budget, around
from .names import decode_utf16
from .unread import damage as damaged_place

ENTRY = 32
FILE, FILE_DELETED = 0x85, 0x05
STREAM, NAME = 0x40, 0x41  # in-use bit (0x80) cleared
END_OF_CHAIN = 0xFFFFFFF8
MAX_DIRECTORY = 256 << 20  # exFAT spec: a directory is at most 256 MiB
ATTR_DIRECTORY = 0x10


SECTOR = 512
MAX_FAILED = 1 << 14        # reads that may fail of a volume's folders, and as many of its allocation bitmap
PASSED_OVER = b"\x01" + bytes(31)       # an entry readers pass over: of an unused type, not in use
KNOWN = {0x81, 0x82, 0x83, 0x85, 0xA0, 0xA1, 0xA2}     # primary entries in use: the specification's, TexFAT's, Windows CE's


def _broken(sector: bytes) -> bool:
    """Whether a folder's sector holds an entry in use of a type there is none of."""
    return any(sector[i] & 0xC0 == 0x80 and sector[i] not in KNOWN for i in range(0, len(sector), ENTRY))


def _names_file(deleted: bool, secondaries: list[bytes]) -> bool:
    """Whether the secondary entries of a set are a file's: a stream extension, then at least one part of a name."""
    if secondaries[0][0] & 0x7F != STREAM or not deleted and secondaries[0][0] != 0xC0:
        return False
    kinds = [s[0] for s in secondaries[1:] if s[0] & 0x7F == NAME]
    return bool(kinds) and (deleted or all(kind == 0xC1 for kind in kinds))


def not_looked_at(at: int) -> str:
    """What is said of a folder that the reads allowed to fail (damaged.Budget) did not reach the end of."""
    return f"from byte {at} on it was not looked at: too many reads of this volume's folders failed"


def past_zeros(data: bytearray) -> tuple[list[tuple[int, int]], int | None]:
    """The places [(first byte, end)] of a folder's `data` that would end it and have entries after them, and where it does
    end (None: at the end of `data`). In `data` they then hold entries that readers pass over."""
    at, gaps = 0, []
    while at < len(data):
        if data[at]:
            at += ENTRY
            continue
        start = at - at % SECTOR
        after = start + SECTOR
        while after < len(data) and not any(data[after:after + SECTOR]):
            after += SECTOR
        if any(data[start:start + SECTOR]) and not _broken(data[start:start + SECTOR]) or after >= len(data):
            return gaps, at
        gaps.append((at, after))
        data[at:after] = PASSED_OVER * ((after - at) // ENTRY)
        at = after
    return gaps, None


def gaps_said(gaps: list[tuple[int, int]]) -> str:
    """What is said of a folder's places [(first byte, end)] that would end it, with entries after them."""
    more = f" (and {len(gaps) - 1} more places)" if len(gaps) > 1 else ""
    return (f"bytes {gaps[0][0]} to {gaps[0][1]} of it{more} are zeros or hold an end mark, and entries follow: what is "
            f"after them is listed, though Windows stops there")


class ExfatError(ValueError):
    pass


@dataclass
class Entry:
    name: str
    offset: int                 # byte offset of the File entry in the volume (the index `ref`)
    attributes: int
    deleted: bool
    size: int                   # DataLength
    valid: int                  # ValidDataLength: bytes past it read as zeros
    first_cluster: int
    contiguous: bool            # NoFatChain: clusters are consecutive, the FAT is not used
    allocated: bool             # AllocationPossible: 0 means no clusters at all
    btime: int | None
    mtime: int | None
    atime: int | None
    # Minutes east of UTC that the writer recorded with each time (created, modified, accessed); None: not recorded
    offsets: tuple = (None, None, None)

    @property
    def is_dir(self) -> bool:
        return bool(self.attributes & ATTR_DIRECTORY)


def utc_offset_minutes(utc_offset: int) -> int | None:
    """An exFAT UtcOffset field as minutes east of UTC, or None when OffsetValid (the high bit) is clear."""
    if not utc_offset & 0x80:
        return None
    quarters = utc_offset & 0x7F
    return 15 * (quarters - 128 if quarters >= 64 else quarters)


def _timestamp(value: int, centiseconds: int, utc_offset: int) -> int | None:
    """An exFAT timestamp as ns since 1970 (UTC when the entry records its offset)."""
    if not value:
        return None
    date, time_ = value >> 16, value & 0xFFFF
    try:
        moment = datetime(1980 + (date >> 9), (date >> 5) & 15, date & 31,
                          time_ >> 11, (time_ >> 5) & 63, (time_ & 31) * 2, tzinfo=timezone.utc)
    except ValueError:
        return None
    moment += timedelta(milliseconds=10 * min(centiseconds, 199))
    if utc_offset & 0x80:  # OffsetValid: the time is local time at this offset (15-minute units)
        quarters = utc_offset & 0x7F
        if quarters >= 64:
            quarters -= 128
        moment -= timedelta(minutes=15 * quarters)
    return int(moment.timestamp()) * 1_000_000_000 + moment.microsecond * 1000


def set_checksum(primary: bytes, secondaries: list[bytes]) -> int:
    """EntrySetChecksum (exFAT spec 6.3.3): over every byte of the set except the checksum field."""
    checksum = 0
    for byte in b"".join((primary[:2], primary[4:], *secondaries)):     # all but the checksum itself
        checksum = ((checksum << 15 | checksum >> 1) + byte) & 0xFFFF
    return checksum


class ExFAT:
    def __init__(self, fh):
        self.fh = fh
        fh.seek(0)
        boot = fh.read(512)
        if len(boot) < 512 or boot[3:11] != b"EXFAT   " or boot[510:512] != b"\x55\xaa":
            raise ExfatError("not an exFAT boot sector")
        (self.fat_offset, self.fat_length, heap_offset, self.cluster_count,
         self.root_cluster) = struct.unpack_from("<IIIII", boot, 80)
        sector_shift, cluster_shift = boot[108], boot[109]
        if not 9 <= sector_shift <= 12 or sector_shift + cluster_shift > 25:
            raise ExfatError("invalid exFAT sector or cluster size")
        self.sector_size = 1 << sector_shift
        self.cluster_size = 1 << (sector_shift + cluster_shift)
        self.heap = heap_offset * self.sector_size
        self.fat = self.fat_offset * self.sector_size
        if not 2 <= self.root_cluster < self.cluster_count + 2:
            raise ExfatError("exFAT root directory cluster out of range")
        self.label = ""
        self.own_clusters: list[tuple[int, int]] = []       # (first cluster, count) of its bitmaps and up-case table
        self.ends_in_zeros: int | None = None               # where the entries parsed last end, if at one of zeros
        self.listed_end: tuple[bytes, int | None] = b"", None       # the folder listed last, and where it ends so
        self._bitmap_at: tuple[int, int] | None = None   # (first cluster, bytes) of the allocation bitmap
        self._bitmap: bytes | None = None
        self._failing, self._bitmap_failing = Budget(MAX_FAILED), Budget(MAX_FAILED)
        self._bitmap_unread: list[tuple[int, int]] = []     # byte ranges of it that cannot be read
        self.cdexp_not_opened: list[str] = []               # what disk.detect_into says of a volume opened in part
        damage: list[str] = []
        root = self._folder_bytes(None, damage)[1]
        if damage:
            self.cdexp_not_opened.append(f"all of its root folder: {'; '.join(damage)}")
        entries = self._raw_entries(root, 0)[1]
        if not damage and not any(kind == 0x81 for kind, _ in entries):     # every exFAT volume's root holds one
            self.cdexp_not_opened.append("all of its root folder: it reads as zeros (it was overwritten or wiped), so "
                                         "nothing names the volume's files" if root and not any(root) else
                                         "all of its root folder: it does not name the allocation bitmap, as every "
                                         "volume's does, so entries of it are lost")
        for entry_type, data in entries:
            if entry_type == 0x83:  # volume label
                self.label = data[2 : 2 + 2 * min(data[1], 11)].decode("utf-16-le", "replace")
            elif entry_type == 0x81 and self._bitmap_at is None:   # the (first) allocation bitmap
                self._bitmap_at = (struct.unpack_from("<I", data, 20)[0], struct.unpack_from("<Q", data, 24)[0])
            if entry_type in (0x81, 0x82):
                first, length = struct.unpack_from("<IQ", data, 20)
                self.own_clusters.append((first, min(-(-length // self.cluster_size), self.cluster_count)))

    # -- clusters -----------------------------------------------------------------------------

    def cluster_offset(self, cluster: int) -> int:
        if not 2 <= cluster < self.cluster_count + 2:
            raise ExfatError(f"cluster {cluster} is outside the cluster heap")
        return self.heap + (cluster - 2) * self.cluster_size

    def _chain(self, first: int, limit: int | None = None) -> list[int]:
        """Follow the FAT from `first`. Stops at the end marker; a loop or a bad link is an error."""
        limit = min(limit or self.cluster_count, self.cluster_count)
        chain, seen = [], set()
        cluster = first
        while cluster < END_OF_CHAIN:
            if cluster in seen or not 2 <= cluster < self.cluster_count + 2:
                raise ExfatError(f"corrupt FAT chain at cluster {cluster}")
            seen.add(cluster)
            chain.append(cluster)
            if len(chain) >= limit:
                break
            cluster = self._link(cluster)
        return chain

    def _link(self, cluster: int) -> int:
        self.fh.seek(self.fat + 4 * cluster)
        try:
            raw = self.fh.read(4)
        except OSError as exc:
            if damaged_place(exc) is None:
                raise
            raise ExfatError(f"the FAT cannot be read at cluster {cluster}: {exc}") from exc
        if len(raw) < 4:
            raise ExfatError("FAT is truncated")
        return struct.unpack("<I", raw)[0]

    def _folder_clusters(self, entry: Entry | None) -> tuple[list[int], str | None]:
        """(a live folder's clusters, why there may be more): a chain that breaks gives those before the break."""
        first, contiguous = (self.root_cluster, False) if entry is None else (entry.first_cluster, entry.contiguous)
        if entry is not None and (contiguous or not entry.allocated or not entry.size):
            return self.clusters(entry), None
        most = MAX_DIRECTORY // self.cluster_size
        count = most if entry is None else min(most, -(-entry.size // self.cluster_size))
        chain, seen, cluster, why = [], set(), first, None
        while cluster < END_OF_CHAIN and len(chain) < min(count, self.cluster_count):
            if cluster in seen or not 2 <= cluster < self.cluster_count + 2:
                why = f"corrupt FAT chain at cluster {cluster}"
                break
            seen.add(cluster)
            chain.append(cluster)
            if len(chain) == count:
                break
            try:
                cluster = self._link(cluster)
            except ExfatError as exc:
                why = str(exc)
                break
        if not chain:
            raise ExfatError(why or "it has no clusters")
        if why is None and entry is not None and len(chain) < count:
            why = "FAT chain is shorter than the folder"
        return chain, why and f"it is read for its first {len(chain)} cluster(s) only: {why}"

    def _folder_bytes(self, entry: Entry | None, damage: list[str]) -> tuple[list[int], bytes]:
        """(clusters, bytes) of a live folder (the root if None); `damage` gets what is wrong in them. A part that
        cannot be read holds entries of a type readers pass over, and so does a whole sector of zeros with entries
        after it, where the folder would end."""
        clusters, why = self._folder_clusters(entry)
        if why:
            damage.append(why)
        data, bad = bytearray(), []
        for cluster in clusters:
            at = self.cluster_offset(cluster)
            piece, lost = around(self.fh, at, self.cluster_size, self._failing)
            bad += [(start - at + len(data), end - at + len(data)) for start, end in lost]
            data += piece
            if self._failing.stopped is not None:
                del data[len(data) - len(piece) + self._failing.stopped - at:]
                bad = [(start, min(end, len(data))) for start, end in bad if start < len(data)]
                damage.append(not_looked_at(len(data)))
                break
        for start, end in bad:
            data[start:end] = PASSED_OVER * ((end - start) // ENTRY)
        if bad:
            damage.append(f"{sum(end - start for start, end in bad)} bytes at byte {bad[0][0]} of it cannot be read"
                          + (f" (and {len(bad) - 1} more places)" if len(bad) > 1 else ""))
        gaps, _ = past_zeros(data)
        if gaps:
            damage.append(gaps_said(gaps))
        return clusters, bytes(data)

    def has_bitmap(self) -> bool:
        """Whether the volume has an allocation bitmap cdexp could read (is_free answers False without one)."""
        self.is_free(2)
        return bool(self._bitmap)

    def allocation_bitmap(self) -> bytes:
        self.is_free(2)
        return self._bitmap or b""

    def bitmap_not_read(self) -> list[tuple[int, int]]:
        """The byte ranges of the allocation bitmap that cannot be read."""
        return list(self._bitmap_unread)

    def chain_of(self, first: int, most: int) -> tuple[list[int], bool]:
        """(the clusters of a chain, up to `most`, whether it breaks)."""
        chain, seen, cluster = [], set(), first
        while len(chain) < most and cluster < END_OF_CHAIN:
            if cluster in seen or not 2 <= cluster < self.cluster_count + 2:
                return chain, True
            seen.add(cluster)
            chain.append(cluster)
            try:
                cluster = self._link(cluster)
            except ExfatError:
                return chain, True
        return chain, False

    def is_free(self, cluster: int) -> bool:
        """Whether the allocation bitmap marks a cluster free (False when there is no readable bitmap)."""
        if self._bitmap is None:
            if self._bitmap_at is None:
                return False
            first, length = self._bitmap_at
            needed = (self.cluster_count + 7) // 8
            if not needed <= length <= needed + self.cluster_size:
                return False
            try:
                clusters = self._chain(first, -(-length // self.cluster_size))
            except ExfatError:
                clusters = []
            data = bytearray()
            for at in clusters:             # what cannot be read of it is not said to be free (not_known)
                piece, bad = around(self.fh, self.cluster_offset(at), self.cluster_size, self._bitmap_failing)
                for start, end in bad:
                    start, end = (n - self.cluster_offset(at) for n in (start, end))
                    piece = piece[:start] + b"\xff" * (end - start) + piece[end:]
                    self._bitmap_unread.append((len(data) + start, len(data) + end))
                data += piece
                if self._bitmap_failing.stopped is not None:        # the rest is not looked at, and so not known
                    self._bitmap_unread.append((len(data), needed))
                    data = data.ljust(needed, b"\xff")
                    break
            self._bitmap = bytes(data[:needed])
        index = cluster - 2
        return 0 <= index < len(self._bitmap) * 8 and not self._bitmap[index // 8] >> (index % 8) & 1

    @property
    def bitmap_given_up(self) -> bool:
        return self._bitmap_failing.spent

    def not_known(self, cluster: int) -> bool:
        """Whether the allocation bitmap's part for a cluster cannot be read."""
        self.is_free(cluster)
        return any(start <= (cluster - 2) // 8 < end for start, end in self._bitmap_unread)

    def deleted_clusters(self, entry: Entry) -> list[int]:
        """The clusters a deleted entry had, as far as they are still free: its contiguous run, or the FAT chain,
        which deleting leaves alone (only the allocation bitmap is cleared), up to the first cluster in use again."""
        if not entry.allocated or not entry.size:
            return []
        count = min(-(-entry.size // self.cluster_size), MAX_DIRECTORY // self.cluster_size if entry.is_dir
                    else self.cluster_count)
        if entry.contiguous:
            candidates = range(entry.first_cluster, entry.first_cluster + count)
        else:
            candidates, cluster, seen = [], entry.first_cluster, set()
            while len(candidates) < count and 2 <= cluster < self.cluster_count + 2 and cluster not in seen:
                seen.add(cluster)
                candidates.append(cluster)
                try:
                    cluster = self._link(cluster)
                except ExfatError:
                    break
        free = []
        for cluster in candidates:
            if not 2 <= cluster < self.cluster_count + 2 or not self.is_free(cluster):
                break
            free.append(cluster)
        return free

    def clusters(self, entry: Entry) -> list[int]:
        if not entry.allocated or not entry.size:
            return []
        count = -(-entry.size // self.cluster_size)
        if entry.contiguous:
            if entry.first_cluster < 2 or entry.first_cluster + count > self.cluster_count + 2:
                raise ExfatError("file extends beyond the cluster heap")
            if entry.deleted:
                self._still_free(entry, range(entry.first_cluster, entry.first_cluster + count))
            return list(range(entry.first_cluster, entry.first_cluster + count))
        if entry.deleted:
            # Deleting a file leaves its FAT entries alone but frees the clusters, so a chain read
            # now may belong to newer files. Only contiguous deleted files can be recovered.
            raise ExfatError("deleted fragmented file: its cluster chain is no longer reliable")
        chain = self._chain(entry.first_cluster, count)
        if len(chain) < count:
            raise ExfatError("FAT chain is shorter than the file")
        return chain

    def _still_free(self, entry: Entry, clusters) -> None:
        """A deleted file is read from its old clusters only while none of them belongs to another file."""
        if not self.has_bitmap():
            # no bitmap to tell by (a damaged volume), or one that cannot be read: read as before, the clusters may
            # have been reused; index._exfat_deleted_state says so. An unreadable one had said "in use again"
            return
        for cluster in clusters:
            if not self.is_free(cluster):
                raise ExfatError(f"deleted file: cluster {cluster} is in use again (a live file's now: another, or "
                                 f"this one moved, which a move's new entry and its old deleted one both name), "
                                 f"so its old contents cannot be read from there")

    def runs(self, entry: Entry) -> list[tuple[int, int]]:
        """(volume byte offset, length) of the file's clusters, merged where consecutive."""
        if entry.contiguous and entry.allocated and entry.size:
            count = -(-entry.size // self.cluster_size)
            if entry.first_cluster < 2 or entry.first_cluster + count > self.cluster_count + 2:
                raise ExfatError("file extends beyond the cluster heap")
            if entry.deleted:
                self._still_free(entry, range(entry.first_cluster, entry.first_cluster + count))
            return [(self.cluster_offset(entry.first_cluster), count * self.cluster_size)]
        runs: list[list[int]] = []
        for cluster in self.clusters(entry):
            offset = self.cluster_offset(cluster)
            if runs and runs[-1][0] + runs[-1][1] == offset:
                runs[-1][1] += self.cluster_size
            else:
                runs.append([offset, self.cluster_size])
        return [(o, n) for o, n in runs]

    def _read_clusters(self, clusters: list[int]) -> bytes:
        out = bytearray()
        for cluster in clusters:
            self.fh.seek(self.cluster_offset(cluster))
            out += self.fh.read(self.cluster_size)
        return bytes(out)

    # -- directories --------------------------------------------------------------------------

    def _raw_entries(self, data: bytes, base: int):
        """Split a directory's bytes into entry sets: ([(offset, primary, secondaries)], [other])."""
        sets, other = [], []
        i = self._broken = 0
        self.ends_in_zeros = None
        while i + ENTRY <= len(data):
            entry_type = data[i]
            if entry_type == 0x00:  # end of directory
                self.ends_in_zeros = i
                break
            if entry_type in (FILE, FILE_DELETED):
                count = data[i + 1]
                secondaries = [data[i + ENTRY * k : i + ENTRY * (k + 1)] for k in range(1, count + 1)]
                # Every secondary must be a secondary of this set: in use (0xC0-0xFF) for a live set,
                # deleted (0x40-0x7F) for a deleted one. Otherwise a damaged or hostile count would
                # swallow the entry sets that follow.
                wanted = 0xC0 if entry_type == FILE else 0x40
                if 2 <= count <= 18 and all(len(s) == ENTRY and s[0] & 0xC0 == wanted for s in secondaries) \
                        and _names_file(entry_type == FILE_DELETED, secondaries):
                    sets.append((base + i, data[i : i + ENTRY], secondaries))
                    i += ENTRY * (count + 1)
                    continue
                self._broken += entry_type == FILE
            elif entry_type & 0x80 and entry_type not in (0xC0, 0xC1):
                other.append((entry_type, data[i : i + ENTRY]))
                self._broken += entry_type not in KNOWN
            elif entry_type & 0x80:
                self._broken += 1           # a part of an entry set whose File entry is not there
            i += ENTRY
        return sets, other

    def _parse_set(self, offset: int, primary: bytes, secondaries: list[bytes]) -> Entry | None:
        deleted = primary[0] == FILE_DELETED
        if not _names_file(deleted, secondaries):
            return None
        stream = secondaries[0]
        name_length = stream[3]
        names = [s for s in secondaries[1:] if s[0] & 0x7F == NAME]
        # The length counts UTF-16 units, so cut before decoding: an emoji is two units but one character.
        name = decode_utf16(b"".join(s[2:32] for s in names)[:2 * name_length])
        attributes, = struct.unpack_from("<H", primary, 4)
        created, modified, accessed = struct.unpack_from("<III", primary, 8)
        flags = stream[1]
        valid, = struct.unpack_from("<Q", stream, 8)
        first_cluster, = struct.unpack_from("<I", stream, 20)
        size, = struct.unpack_from("<Q", stream, 24)
        return Entry(
            name=name, offset=offset, attributes=attributes, deleted=deleted, size=size,
            valid=min(valid, size), first_cluster=first_cluster, contiguous=bool(flags & 2),
            allocated=bool(flags & 1),
            btime=_timestamp(created, primary[20], primary[22]),
            mtime=_timestamp(modified, primary[21], primary[23]),
            atime=_timestamp(accessed, 0, primary[24]),
            offsets=tuple(utc_offset_minutes(primary[i]) if value else None
                          for i, value in ((22, created), (23, modified), (24, accessed))),
        )

    def directory(self, entry: Entry | None = None, damage: list[str] | None = None) -> list[Entry]:
        """Entries of a directory (the root if `entry` is None), deleted ones included. A deleted directory is read
        from the clusters it had while they are still free (deleted_clusters), and all it holds is deleted too.
        `damage` gets what is wrong in a live one: what lies in a damaged place is lost, and the rest is listed.
        `listed_end` is then its bytes, and where its entries end in them."""
        damage = [] if damage is None else damage
        data = None
        if entry is None:
            clusters, data = self._folder_bytes(None, damage)
        else:
            if entry.size > MAX_DIRECTORY:
                raise ExfatError(f"directory {entry.name!r} claims {entry.size} bytes (the maximum is 256 MiB)")
            if entry.deleted:
                clusters = self.deleted_clusters(entry)
                if entry.allocated and entry.size and not clusters:
                    raise ExfatError(f"deleted directory {entry.name!r}: its first cluster {entry.first_cluster} is "
                                     f"in use again, so what it held cannot be read from there")
            else:
                clusters, data = self._folder_bytes(entry, damage)
        data = self._read_clusters(clusters) if data is None else data
        result = []
        # An entry set can cross a cluster boundary, so parse the joined bytes and map each set's
        # position back to the volume offset of its cluster.
        sets, _ = self._raw_entries(data, 0)
        self.listed_end = data, self.ends_in_zeros
        wrong = sum(primary[0] == FILE and set_checksum(primary, rest) != struct.unpack_from("<H", primary, 2)[0]
                    for _, primary, rest in sets)
        if self._broken and (entry is None or not entry.deleted):
            damage.append(f"{self._broken} of its 32-byte entries belong to no whole entry set: what was there is lost")
        if wrong and (entry is None or not entry.deleted):
            damage.append(f"{wrong} of its entry sets fail their checksum: what they say is not to be trusted")
        for position, primary, secondaries in sets:
            cluster = clusters[position // self.cluster_size]
            offset = self.cluster_offset(cluster) + position % self.cluster_size
            parsed = self._parse_set(offset, primary, secondaries)
            if parsed is not None and parsed.name:
                result.append(dataclasses.replace(parsed, deleted=True) if entry is not None and entry.deleted
                              else parsed)
        return result

    def entry_at(self, offset: int) -> Entry:
        """Re-read the entry set whose File entry is at volume byte `offset` (an index `ref`)."""
        if offset < self.heap or (offset - self.heap) % ENTRY:
            raise ExfatError(f"no exFAT directory entry at offset {offset}")
        self.fh.seek(offset)
        primary = self.fh.read(ENTRY)
        if len(primary) < ENTRY or primary[0] not in (FILE, FILE_DELETED):
            raise ExfatError(f"no exFAT directory entry at offset {offset}")
        count = primary[1]
        if not 2 <= count <= 18:
            raise ExfatError(f"corrupt exFAT entry set at offset {offset}")
        if (offset - self.heap) % self.cluster_size + ENTRY * (count + 1) > self.cluster_size:
            # The set continues in the directory's next cluster, which need not be adjacent; the
            # caller finds it again through its directory instead.
            raise ExfatError(f"exFAT entry set at offset {offset} crosses a cluster boundary")
        rest = self.fh.read(ENTRY * count)
        secondaries = [rest[ENTRY * k : ENTRY * (k + 1)] for k in range(count)]
        parsed = self._parse_set(offset, primary, secondaries) if len(rest) == ENTRY * count else None
        if parsed is not None and not parsed.deleted and \
                set_checksum(primary, secondaries) != struct.unpack_from("<H", primary, 2)[0]:
            parsed = None  # not the entry set the index recorded (or damaged since)
        if parsed is None:
            raise ExfatError(f"corrupt exFAT entry set at offset {offset}")
        return parsed

    def open(self, entry: Entry) -> "ExfatStream":
        return ExfatStream(self, entry)


class ExfatStream(io.RawIOBase):
    """A file's contents: its clusters up to DataLength, zeros past ValidDataLength (as Windows)."""

    def __init__(self, fs: ExFAT, entry: Entry, raw: bool = False):
        super().__init__()
        self.fs, self.entry = fs, entry
        self.size = entry.size
        self.valid = entry.size if raw else entry.valid
        self.run_list = fs.runs(entry)
        self._pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        self._pos = seeking.position(self._pos, self.size, offset, whence)
        return self._pos

    def read(self, n=-1):
        end = self.size if n is None or n < 0 else min(self.size, self._pos + n)
        out = bytearray()
        while self._pos < end:
            if self._pos >= self.valid:
                out += bytes(end - self._pos)
                self._pos = end
                break
            stop = min(end, self.valid)
            position = 0
            for offset, length in self.run_list:
                if position + length > self._pos:
                    take = min(stop - self._pos, position + length - self._pos)
                    self.fs.fh.seek(offset + self._pos - position)
                    data = self.fs.fh.read(take)
                    if not data:
                        raise ExfatError("short read from the cluster heap")
                    out += data
                    self._pos += len(data)
                    break
                position += length
            else:
                raise ExfatError("file data runs end before its size")
        return bytes(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)
