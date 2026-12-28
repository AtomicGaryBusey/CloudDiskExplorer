"""UDF (ECMA-167 / OSTA UDF 1.02-2.60), read-only, Cloud Disk Explorer's own reader.

UDF is the file system of DVDs, Blu-ray discs, Windows install media and packet-written discs. Many images
carry only UDF, with no ISO 9660 tree (Blu-ray, rewritable media), which pycdlib cannot open, so this reader
does not depend on ISO 9660 at all. Written from ECMA-167 3rd edition and the OSTA UDF 2.60 specification.

Covered: the anchor at sector 256 (block sizes 512-4096), or its copies at the volume's end, the volume descriptor
sequence, or the reserve one (partition and
logical volume descriptors, type 1 and metadata partition maps), the file set descriptor, File Entries and
Extended File Entries, short/long/extended/embedded allocation descriptors with continuation extents,
recorded, unrecorded and sparse extents (the last two read as zeros), File Identifier Descriptors with
8-bit and 16-bit names, deleted identifiers (listed as deleted), virtual partitions (write-once
CD-R/DVD-R/BD-R media: a Virtual Allocation Table, UDF 1.50 and 2.00+, maps virtual blocks to recorded
ones), sparable partitions (rewritable CD-RW/DVD-RW: a sparing table maps each packet the drive moved
to its replacement in the spare area, UDF 2.2.12), and named streams (UDF 2.00+: an Extended File Entry's
stream directory lists them, as Windows writes alternate data streams), the root directory's included, and
Macintosh resource forks kept as a "*UDF Mac ResourceFork" extended attribute in a file's extended attribute
file (as macOS's hdiutil writes them, UDF 1.50 to 2.50), listed as a stream named "rsrc". Not read: the file
set's system stream directory, and Finder information.
"""

from __future__ import annotations

import binascii
import bisect
import io
import struct
import sys
from array import array
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from . import bounded
from .names import entry_name, escape_lone_surrogates
from .unread import damage

TAG_AVDP, TAG_PD, TAG_LVD, TAG_TD, TAG_LVID = 2, 5, 6, 8, 9
TAG_FSD, TAG_FID, TAG_AED, TAG_FE, TAG_SBD, TAG_EFE = 256, 257, 258, 261, 264, 266
DESCRIPTOR_NAMES = {1: "the primary volume descriptor", 2: "the anchor volume descriptor pointer",
                    3: "a volume descriptor pointer", 4: "the implementation use volume descriptor",
                    5: "the partition descriptor", 6: "the logical volume descriptor",
                    7: "the unallocated space descriptor", 8: "a terminating descriptor",
                    9: "a logical volume integrity descriptor", 256: "a file set descriptor",
                    257: "file identifier descriptors (a directory's entries)", 258: "an allocation extent descriptor",
                    264: "a space bitmap descriptor"}
FILE_DIR, FILE_FILE, FILE_SYMLINK, FILE_EA, FILE_STREAM_DIR = 4, 5, 12, 8, 13
EA_IMPLEMENTATION = 2048     # an implementation use extended attribute (ECMA-167 4/14.10.8)
RESOURCE_FORK = "rsrc"       # the name a Macintosh resource fork is listed under, as macOS's ..namedfork/rsrc
MAX_ATTRIBUTES = 4096        # extended attributes looked at in one extended attribute file
CHAR_HIDDEN, CHAR_DIR, CHAR_DELETED, CHAR_PARENT = 1, 2, 4, 8
MAX_DEPTH = 256
MAX_DIRECTORY = 256 << 20  # recorded bytes of one directory's data; real directories are far smaller
MAX_SYMLINK = 1 << 20      # bytes of a symbolic link's path components read for its target
FID_MAX = 38 + 0xFFFF + 0xFF  # the largest File Identifier Descriptor (implementation use + name)
MAX_STREAMS = 4096            # named streams listed per stream directory (Windows' files have a few)
MAX_VOLUME_STREAMS = 1 << 20  # named streams listed over the volume: bounds the index when files share a directory
SPARING_FREE = 0xFFFFFFF0     # sparing table entries from here on are free (0xFFFFFFFF) or defective packets
SYSTEM_AREA = 32768           # the first 16 sectors of 2 KiB: not used by UDF (ECMA-167 2/8.3.1)
NEARBY_SECTORS = 16           # how far `owner` looks each way for a descriptor beside an unowned sector
MAX_INTEGRITY = 1024          # logical volume integrity descriptors followed to the last one
MAX_ENTRIES = 4_000_000       # entries listed: a file has a block of its own for its file entry, so a disc of 100 GB
                              # whose files average 25 KB
MAX_SEARCH = 256 << 20        # bytes looked at for the next identifier after damaged ones, over the volume
MAX_BITMAP = 64 << 20         # a space bitmap larger than this is not read (a partition of 512 Gi blocks)


class UdfError(Exception):
    pass


@dataclass
class Stream:
    """A named stream (UDF 2.00+): its own file entry, listed in the stream directory of the file it belongs to."""
    name: str
    size: int
    runs: list = field(default_factory=list)
    embedded: bytes | None = None
    deleted: bool = False                      # its identifier is marked deleted: listed, not readable
    fe_offset: int | None = None               # byte offset of its own file entry
    unread: str | None = None                  # why its contents cannot be read (its file entry is damaged)


@dataclass
class Entry:
    path: str
    name: str
    kind: str
    size: int
    runs: list = field(default_factory=list)  # (byte offset in the volume or None for zeros, length)
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None              # FID file characteristics
    deleted: bool = False
    ref: int = 0
    embedded: bytes | None = None
    streams: list[Stream] = field(default_factory=list)
    fe_offset: int | None = None              # byte offset of its (Extended) File Entry, one block
    unique_id: int | None = None              # its File Entry's unique ID (ref is only its place in the listing)
    dir_runs: list = field(default_factory=list)   # a directory's data (its file identifiers), as `runs`
    structures: list = field(default_factory=list)  # (what, byte offset, length): its stream directory and extended
                                                    # attribute file, where they were read
    note: str | None = None                   # a deleted name listed alone: why, and where its times may be; what is
                                              # damaged or odd in a live one
    unread: str | None = None                 # why its contents cannot be read (its file entry is damaged)


def _ns(dt):
    """Exact, as optical.py's: through a float, a time with microseconds was up to 128 ns off."""
    since = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (since.days * 86400 + since.seconds) * 1_000_000_000 + since.microseconds * 1000


def _timestamp(raw: bytes) -> int | None:
    """ECMA-167 1/7.3: type and timezone, year, month, day, hour, minute, second, cs, 100us, us."""
    try:
        type_tz, year, month, day, hour, minute, second, cs, hus, us = struct.unpack("<HhBBBBBBBB", raw[:12])
        if not year or not month or not day:
            return None
        tz = type_tz & 0x0FFF
        tz = tz - 4096 if tz & 0x800 else tz
        zone = timezone.utc if tz == -2047 or (type_tz >> 12) != 1 else timezone(timedelta(minutes=tz))
        micro = min(cs * 10000 + hus * 100 + us, 999999)
        return _ns(datetime(year, month, day, hour, minute, second, micro, tzinfo=zone))
    except (ValueError, struct.error, OverflowError):
        return None


def _dstring_name(raw: bytes) -> str:
    """An OSTA compressed Unicode name: compression ID 8/254 (one byte per character) or 16/255 (UTF-16BE)."""
    if not raw:
        return ""
    cid, body = raw[0], raw[1:]
    if cid in (16, 255):
        return escape_lone_surrogates(body[: len(body) // 2 * 2].decode("utf-16-be", "surrogatepass"))
    return body.decode("latin-1")


MAX_PROBLEMS = 50


def _slice_runs(runs, start: int, length: int) -> list:
    """The (offset or None, length) runs of `length` bytes from byte `start` of the data `runs` describe."""
    out, position = [], 0
    for offset, size in runs:
        if length <= 0:
            break
        if position + size > start:
            skip = max(0, start - position)
            take = min(size - skip, length)
            out.append((None if offset is None else offset + skip, take))
            length -= take
            start += take
        position += size
    return out


def _note(problems: list, text: str) -> None:
    """Keep the first problems found in a walk (index.py logs them), and a note that there were more."""
    if len(problems) < MAX_PROBLEMS:
        problems.append(bounded.short(text))
    elif len(problems) == MAX_PROBLEMS:
        problems.append("more problems not listed")


def _fe_times(fe: bytes) -> dict:
    """A (Extended) File Entry's times: access, modification, attribute change; and creation in an Extended one."""
    if _tag(fe) == TAG_EFE:
        return dict(atime=_timestamp(fe[80:92]), mtime=_timestamp(fe[92:104]), btime=_timestamp(fe[104:116]),
                    ctime=_timestamp(fe[116:128]))
    return dict(atime=_timestamp(fe[72:84]), mtime=_timestamp(fe[84:96]), ctime=_timestamp(fe[96:108]))


def _unique_id(fe: bytes) -> int:
    """A file entry's Unique ID (ECMA-167 4/14.9.20; 4/14.17.22 in an extended file entry)."""
    return struct.unpack_from("<Q", fe, 200 if _tag(fe) == TAG_EFE else 160)[0]


def _tag(raw: bytes) -> int | None:
    """The descriptor tag identifier, if the tag's checksum holds."""
    if len(raw) < 16:
        return None
    if (sum(raw[:4]) + sum(raw[5:16])) & 0xFF != raw[4]:
        return None
    return struct.unpack_from("<H", raw, 0)[0]


class Search:
    """How much more may be looked at to find the next identifier after a damaged one, over a volume (MAX_SEARCH)."""

    def __init__(self, room: int | None = None):
        self.room = MAX_SEARCH if room is None else room

    def next(self, data: bytes, start: int, stop: int) -> int | None:
        """Where the next whole identifier in data[start:stop] starts, on a 4-byte boundary as each does."""
        at = data.find(b"\x01\x01", start, stop + 1)       # its tag: 257, little-endian
        while 0 <= at < stop and self.room > 0:
            self.room -= 16
            if at % 4 == 0 and _tag(data[at:at + 16]) == TAG_FID:
                found = _measured(data, at)
                if found is not None:
                    self.room -= found[0] - at
                    if found[1] is not False or _follows(data, found[0]):
                        return at
            at = data.find(b"\x01\x01", at + 1, stop + 1)
        return None


def _measured(data: bytes, at: int, use: int | None = None) -> tuple[int, bool | None, bytes] | None:
    """(where the identifier at `at` ends, whether its CRC holds, its name) by the lengths it gives, or with `use`
    bytes of implementation use whatever it says; the CRC is None when it has none. None: it does not fit."""
    if at + 38 > len(data):
        return None
    use = struct.unpack_from("<H", data, at + 36)[0] if use is None else use
    name_at = at + 38 + use
    if name_at + data[at + 19] > len(data):
        return None
    end = at + ((38 + use + data[at + 19] + 3) & ~3)
    crc, covered = struct.unpack_from("<HH", data, at + 8)
    holds = None if not covered else (16 + covered <= end - at
                                      and binascii.crc_hqx(data[at + 16:at + 16 + covered], 0) == crc)
    return end, holds, data[name_at:name_at + data[at + 19]]


def _follows(data: bytes, end: int) -> bool:
    """Whether another identifier, or the end of the directory, is where one ends."""
    return end >= len(data) or _tag(data[end:end + 16]) == TAG_FID


def identifiers(data: bytes, search: Search, lost: list | None = None):
    """(position, characteristics, ICB, unique ID, name's bytes, what is doubtful of it or None) of each file identifier
    descriptor of a directory's data. One damaged identifier costs only itself: it is given when its CRC or the
    identifier after it says that its lengths are right, and the listing goes on at the next one either way. (It ended
    at the first bad tag, so one byte changed in a directory hid every name after it, unsaid.) `lost` collects the
    (position, length) of what holds no identifier."""
    at = 0
    while at + 38 <= len(data):
        found, doubt = _measured(data, at), None
        if _tag(data[at:at + 16]) == TAG_FID:
            if found is None or found[1] is False:
                # some byte of it was changed, its lengths perhaps: they must not step over the names after it
                plain = _measured(data, at, 0)
                if (found is None or not _follows(data, found[0])) and plain is not None and _follows(data, plain[0]):
                    found = plain
                if found is not None:
                    doubt = "a byte of its identifier was changed (its CRC does not hold)"
                    inside = search.next(data, at + 4, found[0])
                    found = (found[0] if inside is None else inside, *found[1:])
        elif found is not None:
            if found[2][:1] in (b"\x08", b"\x10", b"\xfe", b"\xff") and (found[1] or _follows(data, found[0])):
                doubt = "its identifier's tag is damaged"
            else:
                found = None
        if found is None:
            following = search.next(data, at + 4, len(data))
            end = len(data) if following is None else following
            if lost is not None:
                lost.append((at, end - at))
            at = end
            continue
        yield (at, data[at + 18], struct.unpack_from("<IIH", data, at + 20), struct.unpack_from("<I", data, at + 32)[0],
               found[2], doubt)
        at = found[0]


WRITE_ONCE = 2          # a partition's access type (ECMA-167 3/10.5.7)


class UdfFS:
    def __init__(self, fh, also_trees: list[str] | None = None):
        self.fh = fh
        self.tree = "udf"
        self.trees = ["udf", *[t for t in (also_trees or []) if t != "udf"]]
        self.problems: list[str] = []            # shown when the volume is indexed (at most MAX_PROBLEMS)
        self.block, self.anchor_at = self._find_anchor()
        self._read_volume_descriptors()
        self._entries: list[Entry] | None = None
        self.root_entry: Entry | None = None     # the root directory, with its named streams (set by entries())
        # Stream directories read, by byte offset: (the first path that names it, its streams). Windows gives each
        # file its own; one named by several files is parsed once, its list shared, and the sharing reported.
        self._stream_dirs: dict[int, tuple[str, list[Stream]]] = {}
        self._failed_stream_dirs: dict[int, str] = {}   # ones that could not be read: the reason, so none is read twice
        self._streams_listed = 0
        self._shared_stream_dirs = 0
        # Where a stream directory or extended attribute file read is, by its file entry's byte offset; each is given
        # to the first entry that names it only (_structures), so entries sharing a large one cannot multiply it
        self._places: dict[int, list[tuple[str, int, int]]] = {}
        self._placed: set[int] = set()
        self.unreadable: dict[str, str] = {}     # folders whose names were not read, or not all of them: why
        fh.seek(0, io.SEEK_END)
        self._end = fh.tell()
        self._search = Search()
        self._blocks = bounded.Blocks()          # the directories' blocks (a disc gives each to one directory)
        self._paths = bounded.Paths()
        self._passed = 0                         # bytes of the directory being read that were not read again
        self._room = MAX_ENTRIES
        self._left_out = 0                       # names past MAX_ENTRIES

    # -- low level ------------------------------------------------------------------------------

    def _read(self, offset: int, length: int) -> bytes:
        self.fh.seek(offset)
        data = self.fh.read(length)
        if len(data) < length:
            raise UdfError(f"short read at {offset}: {len(data)} of {length} bytes")
        return data

    def _sector(self, number: int, count: int = 1) -> bytes:
        return self._read(number * self.block, count * self.block)

    def _find_anchor(self) -> tuple[int, int]:
        """(block size, the anchor's sector): sector 256, or where that is damaged one of the copies in the last sector and
        256 before it (ECMA-167 3/8.4.2.1), if the volume begins as UDF's do: an earlier use can have left one there."""
        for block in (2048, 512, 4096, 1024):
            try:
                self.fh.seek(256 * block)
                raw = self.fh.read(16)
            except OSError:
                continue
            if _tag(raw) == TAG_AVDP and struct.unpack_from("<I", raw, 12)[0] == 256:
                return block, 256
        end = self.fh.seek(0, io.SEEK_END)
        for block in (2048, 512, 4096, 1024):
            self.block = block
            for sector in (end // block - 257, end // block - 1):
                if sector <= 256 or not self._begins_as_udf():
                    continue
                raw = self._if_sound(sector, 1)
                if _tag(raw) == TAG_AVDP and struct.unpack_from("<I", raw, 12)[0] == sector:
                    _note(self.problems, f"the anchor at sector 256 is damaged or not there: the volume was read by its copy at sector {sector}")
                    return block, sector
        raise UdfError("no UDF anchor volume descriptor pointer at sector 256")

    def _begins_as_udf(self) -> bool:
        """Whether the volume recognition sequence at byte 32768 names UDF (ECMA-167 2/8.3, 3/9.1)."""
        size = max(2048, self.block)
        end = min(SYSTEM_AREA + 64 * size, 256 * self.block)
        try:
            self.fh.seek(SYSTEM_AREA)
            whole = self.fh.read(end - SYSTEM_AREA)         # in one read, not one for each descriptor
        except OSError as exc:
            if damage(exc) is None:
                raise
            whole = None
        for at in range(SYSTEM_AREA, end, size):
            try:
                raw = self._read(at, 7) if whole is None else whole[at - SYSTEM_AREA:][:7]
            except (UdfError, OSError) as exc:
                if isinstance(exc, OSError) and damage(exc) is None:
                    raise
                continue                    # one damaged descriptor hides none after it
            if raw[1:6] in (b"NSR02", b"NSR03"):
                return True
        return False

    def _if_sound(self, number: int, count: int) -> bytes:
        """Sectors, or b"" where they lie past the image or cannot be read for damage."""
        try:
            return self._sector(number, count)
        except UdfError:
            return b""
        except OSError as exc:
            if damage(exc) is None:
                raise
            return b""

    def _sequence(self, location: int, length: int) -> tuple[bytes | None, list[bytes]]:
        """(the logical volume descriptor, the partition descriptors) of a volume descriptor sequence."""
        lvd, partitions = None, []
        for i in range(min(length // self.block, 256)):
            raw = self._if_sound(location + i, 1)
            tag = _tag(raw)
            if tag == TAG_PD:
                partitions.append(raw)
            elif tag == TAG_LVD:
                lvd = raw
            elif tag == TAG_TD:
                break
        return lvd, partitions

    def _read_volume_descriptors(self) -> None:
        avdp = self._sector(self.anchor_at)
        length, location = struct.unpack_from("<II", avdp, 16)
        partitions: dict[int, int] = {}
        self.partition_lengths: dict[int, int] = {}
        self.size = 0           # where its partitions end, in bytes; a write-once disc's can go on where nothing was written
        # The Partition Header Descriptor (4/14.3) of a partition of +NSR02/+NSR03 contents: its unallocated space
        # bitmap, (length, partition block)
        self._bitmap_at: dict[int, tuple[int, int]] = {}
        self._bitmaps: dict[int, bytes | str] = {}
        reserve_length, reserve_location = struct.unpack_from("<II", avdp, 24)
        # Byte ranges of the volume structures outside the partitions, named (what space_at says of them)
        self.layout: list[tuple[int, int, str]] = [
            (self.anchor_at * self.block, self.block, "the anchor volume descriptor pointer"),
            (location * self.block, length, "the volume descriptor sequence"),
            (reserve_location * self.block, reserve_length, "the reserve volume descriptor sequence")]
        self.sequence_at = (location, length)
        lvd, found = self._sequence(location, length)
        if lvd is None or not found:
            lvd, found = self._sequence(reserve_location, reserve_length)
            if lvd is None or not found:
                raise UdfError("no logical volume or partition descriptor")
            self.sequence_at = (reserve_location, reserve_length)
            _note(self.problems, "the volume descriptor sequence is damaged: the volume was read by the reserve sequence")
        for raw in found:
            number, = struct.unpack_from("<H", raw, 22)
            start, = struct.unpack_from("<I", raw, 188)
            partitions[number] = start
            self.partition_lengths[number], = struct.unpack_from("<I", raw, 192)
            if struct.unpack_from("<I", raw, 184)[0] != WRITE_ONCE:
                self.size = max(self.size, (start + self.partition_lengths[number]) * self.block)
            bitmap = struct.unpack_from("<II", raw, 56 + 8)
            if raw[25:31] in (b"+NSR02", b"+NSR03") and bitmap[0] & 0x3FFFFFFF:
                self._bitmap_at[number] = (bitmap[0] & 0x3FFFFFFF, bitmap[1])
        self.partition_starts = partitions
        self.label = _dstring_name(lvd[84:84 + lvd[84 + 127]] if lvd[84 + 127] else b"").strip()
        integrity = struct.unpack_from("<II", lvd, 432)
        self.layout.append((integrity[1] * self.block, integrity[0], "the logical volume integrity sequence"))
        self._integrity_at = (integrity[1], integrity[0])
        block_size, = struct.unpack_from("<I", lvd, 212)
        if block_size != self.block:
            raise UdfError(f"logical block size {block_size} differs from the sector size {self.block}")
        fsd_len, fsd_lbn, fsd_part = struct.unpack_from("<IIH", lvd, 248)
        map_count, = struct.unpack_from("<I", lvd, 268)
        maps, pos, sparable = [], 440, []
        for _ in range(map_count):
            kind, size = lvd[pos], lvd[pos + 1]
            if kind == 1:
                maps.append(("type1", struct.unpack_from("<H", lvd, pos + 4)[0]))
            elif kind == 2:
                ident = lvd[pos + 5:pos + 28].rstrip(b"\x00")
                number, = struct.unpack_from("<H", lvd, pos + 38)
                if ident.startswith(b"*UDF Metadata Partition"):
                    location, mirror, bitmap = struct.unpack_from("<III", lvd, pos + 40)
                    maps.append(("metadata", number, location, mirror))
                    for lbn, what in ((mirror, "the metadata mirror file's file entry"),
                                      (bitmap, "the metadata bitmap file's file entry")):
                        if lbn != 0xFFFFFFFF and number in partitions:
                            self.layout.append(((partitions[number] + lbn) * self.block, self.block, what))
                elif ident.startswith(b"*UDF Virtual Partition"):
                    maps.append(("virtual", number))
                elif ident.startswith(b"*UDF Sparable Partition"):
                    maps.append(("type1", number))   # blocks as in a type 1 map, through the sparing table
                    sparable.append((number, lvd[pos:pos + size]))
                else:
                    raise UdfError(f"{ident.decode('ascii', 'replace')} partitions are not supported yet")
            else:
                raise UdfError(f"unknown partition map type {kind}")
            pos += size
        self.maps = maps
        self._sparing: dict[int, tuple[int, dict[int, int], list[int]]] = {}
        for number, raw in sparable:
            self._sparing[number] = self._read_sparing_table(raw)
        self._vat: array | None = None
        if any(m[0] == "virtual" for m in maps):
            self._vat = self._read_vat(next(m[1] for m in maps if m[0] == "virtual"))
        self._metadata_runs = {}
        for i, m in enumerate(maps):
            if m[0] == "metadata":
                fe = self._if_sound(self._physical(m[1], m[2]) // self.block, 1)
                if _tag(fe) not in (TAG_FE, TAG_EFE):
                    fe = b"" if m[3] == 0xFFFFFFFF else self._if_sound(self._physical(m[1], m[3]) // self.block, 1)
                    if _tag(fe) not in (TAG_FE, TAG_EFE):
                        raise UdfError("the metadata partition's file entry is unreadable")
                    _note(self.problems, "the metadata file's file entry is damaged: the volume was read by its mirror's")
                self.layout.append((self._physical(m[1], m[2]), self.block, "the metadata file's file entry"))
                self._metadata_runs[i] = self._runs(fe, partref=None, physical_partition=m[1])
        fsd = self._read(self._address(fsd_part, fsd_lbn), self.block)
        if _tag(fsd) != TAG_FSD:
            raise UdfError("no file set descriptor")
        self.layout.append((self._address(fsd_part, fsd_lbn), max(fsd_len & 0x3FFFFFFF, self.block),
                            "the file set descriptor"))
        self.layout.append(self._recognition_sequence())
        system = struct.unpack_from("<IIH", fsd, 464)    # the file set's system stream directory (UDF 2.00+)
        if system[0] & 0x3FFFFFFF:
            try:
                sfe, sref = self._file_entry(system)
                self.layout += [(self._address(system[2], system[1]), self.block,
                                 "the file set's system stream directory"),
                                *((o, n, "the file set's system stream directory") for o, n in self._data(sfe, sref)[0]
                                  if o is not None)]
            except UdfError:
                pass
        self.root = struct.unpack_from("<IIH", fsd, 400)

    def _recognition_sequence(self) -> tuple[int, int, str]:
        """The volume recognition sequence (ECMA-167 2/8.3): descriptors of 2 KiB (or a block, when larger) from
        byte 32768, BEA01 ... NSR02/NSR03 ... TEA01, after any ISO 9660 descriptors (CD001)."""
        size, at = max(2048, self.block), SYSTEM_AREA
        while at < 256 * self.block:
            raw = self._read(at, 7)
            if raw[1:6] not in (b"BEA01", b"NSR02", b"NSR03", b"TEA01", b"CD001", b"BOOT2", b"CDW02"):
                break
            at += size
        return SYSTEM_AREA, at - SYSTEM_AREA, "the volume recognition sequence"

    def _read_sparing_table(self, raw: bytes) -> tuple[int, dict[int, int], list[int]]:
        """(packet length, {first block of a moved packet: its first sector in the spare area}, the moved packets
        sorted) of a sparable partition map (UDF 2.2.9). The map names up to four copies of the sparing table
        (2.2.12): tag identifier 0, "*UDF Sparing Table", then (original location, mapped location) entries in
        order of original location. The valid copy with the highest sequence number is used."""
        if len(raw) < 48:
            raise UdfError("sparable partition map too short")
        packet, count = struct.unpack_from("<HB", raw, 40)
        size, = struct.unpack_from("<I", raw, 44)
        if not packet or packet & (packet - 1) or not 1 <= count <= 4 or len(raw) < 48 + 4 * count:
            raise UdfError(f"sparable partition map: packets of {packet} blocks, {count} sparing tables")
        if not 56 <= size <= 56 + 8 * 0xFFFF:
            raise UdfError(f"sparing table of {size} bytes")
        best = None
        for location in struct.unpack_from(f"<{count}I", raw, 48):
            self.layout.append((location * self.block, size, "a sparing table"))
            try:
                table = self._read(location * self.block, (size + self.block - 1) // self.block * self.block)
            except (UdfError, OSError):
                continue
            if _tag(table) != 0 or not table[17:40].startswith(b"*UDF Sparing Table"):
                continue
            length, = struct.unpack_from("<H", table, 10)
            # The descriptor CRC: CRC-ITU-T from zero (ECMA-167 7.2.6), which is crc_hqx.
            crc, = struct.unpack_from("<H", table, 8)
            if 16 + length > len(table) or binascii.crc_hqx(table[16:16 + length], 0) != crc:
                continue
            entries, = struct.unpack_from("<H", table, 48)
            sequence, = struct.unpack_from("<I", table, 52)
            if 56 + 8 * entries > len(table):
                continue
            if best is None or sequence > best[0]:
                best = (sequence, table, entries)
        if best is None:
            raise UdfError("sparable partition: no valid sparing table")
        _, table, entries = best
        moved = {}
        for i in range(entries):
            original, mapped = struct.unpack_from("<II", table, 56 + 8 * i)
            if original >= SPARING_FREE:
                continue
            if original % packet or original in moved:
                raise UdfError(f"sparing table: entry for block {original}, not one packet of {packet} blocks")
            moved[original] = mapped
        return packet, moved, sorted(moved)

    def _read_vat(self, partition_number: int) -> array:
        """The Virtual Allocation Table: the file entry recorded last on the medium (UDF 2.2.11).

        Searched backwards from the end of the image. UDF 2.00+: file type 248, its data a header then
        32-bit entries; UDF 1.50: file type 0, entries then a "*UDF Virtual Alloc Tbl" identifier."""
        last = self._last_written_sector()
        start = self.partition_starts.get(partition_number)
        if start is None:
            raise UdfError(f"no partition {partition_number} for the virtual partition")
        for sector in range(last, max(start, last - 2048), -1):
            raw = self._read(sector * self.block, self.block)
            if _tag(raw) not in (TAG_FE, TAG_EFE):
                continue
            file_type = raw[27]
            runs, embedded = self._data_physical(raw, partition_number)
            # 32 bits per virtual block, plus a header of at most 64 KiB: a table larger than that for
            # every block of the image cannot be real, and its declared length is read in full below.
            declared = len(embedded) if embedded is not None else sum(length for _, length in runs)
            limit = 4 * self._image_blocks() + 0x10000
            if declared > limit:
                raise UdfError(f"virtual allocation table of {declared} bytes is larger than the image allows "
                               f"({limit} bytes: 4 per block)")
            data = self._read_runs(runs, embedded)
            if file_type == 248 and len(data) >= 152:
                header, = struct.unpack_from("<H", data, 0)
                body = data[header:]
            elif file_type == 0 and b"*UDF Virtual Alloc Tbl" in data[-36:]:
                body = data[:-36]
            else:
                continue
            self.vat_sector = sector
            table = array("I", body[: len(body) // 4 * 4])
            if sys.byteorder == "big":
                table.byteswap()
            return table
        raise UdfError("virtual partition: no Virtual Allocation Table found near the end of the image")

    def _image_blocks(self) -> int:
        self.fh.seek(0, io.SEEK_END)
        return self.fh.tell() // self.block

    def _last_written_sector(self, limit: int = 256 << 20) -> int:
        """The last sector holding data: an image of a burned disc may be padded with zeros after it (an
        image of the whole blank medium), and the VAT is the last thing recorded. Reads backwards in 1 MiB
        steps, at most `limit` bytes of zeros."""
        self.fh.seek(0, io.SEEK_END)
        end = self.fh.tell() // self.block * self.block
        position, step = end, 1 << 20
        while position > 0 and end - position < limit:
            start = max(0, position - step)
            chunk = self._read(start, position - start)
            stripped = chunk.rstrip(b"\x00")
            if stripped:
                return (start + len(stripped) - 1) // self.block
            position = start
        return end // self.block - 1

    def _data_physical(self, fe: bytes, partition_number: int):
        if struct.unpack_from("<H", fe, 34)[0] & 7 == 3:
            return self._data(fe, 0)
        return self._runs(fe, partref=None, physical_partition=partition_number), None

    def _physical(self, partition_number: int, lbn: int) -> int:
        if partition_number not in self.partition_starts:
            raise UdfError(f"no partition {partition_number}")
        sparing = self._sparing.get(partition_number)
        if sparing:
            packet = lbn - lbn % sparing[0]
            if packet in sparing[1]:   # the packet was moved: its blocks are at the mapped sector, in order
                return (sparing[1][packet] + lbn - packet) * self.block
        return (self.partition_starts[partition_number] + lbn) * self.block

    def _physical_runs(self, partition_number: int, lbn: int, length: int) -> list[tuple[int, int]]:
        """(byte offset, length) runs of `length` bytes from block `lbn` of a partition: one run, unless the
        extent crosses packets a sparing table moved."""
        sparing = self._sparing.get(partition_number)
        if not sparing or not sparing[2]:
            return [(self._physical(partition_number, lbn), length)]
        packet, _, moved = sparing
        runs, at = [], lbn
        i = bisect.bisect_left(moved, lbn - lbn % packet)
        while length > 0:
            if i < len(moved) and moved[i] <= at:   # inside a moved packet: to its end
                take = min(length, (moved[i] + packet - at) * self.block)
                i += 1
            else:                                   # in place: up to the next moved packet
                take = length if i == len(moved) else min(length, (moved[i] - at) * self.block)
            runs.append((self._physical(partition_number, at), take))
            length -= take
            at += take // self.block
        return runs

    def _address(self, partref: int, lbn: int) -> int:
        """Byte offset in the volume of logical block `lbn` of partition map `partref`."""
        if partref >= len(self.maps):
            raise UdfError(f"no partition map {partref}")
        m = self.maps[partref]
        if m[0] == "type1":
            return self._physical(m[1], lbn)
        if m[0] == "virtual":
            if lbn >= len(self._vat) or self._vat[lbn] == 0xFFFFFFFF:
                raise UdfError(f"virtual block {lbn} is not in the allocation table")
            return self._physical(m[1], self._vat[lbn])
        offset = lbn * self.block  # a metadata partition block: an offset into the metadata file
        position = 0
        for start, length in self._metadata_runs[partref]:
            if position <= offset < position + length:
                if start is None:
                    raise UdfError("metadata block in an unrecorded extent")
                return start + offset - position
            position += length
        raise UdfError(f"metadata block {lbn} is outside the metadata file")

    # -- what space is ------------------------------------------------------------------------------

    def _bitmap(self, number: int) -> bytes | str:
        """Partition `number`'s unallocated space bitmap (4/14.12: a bit per block, set when free), or why not."""
        if number not in self._bitmaps:
            length, lbn = self._bitmap_at.get(number, (0, 0))
            if not length:
                self._bitmaps[number] = "no space bitmap"
            elif length > MAX_BITMAP + 24:
                self._bitmaps[number] = f"its space bitmap of {length} bytes is not read"
            else:
                try:
                    raw = self._read_runs(self._physical_runs(number, lbn, length), None)
                    count, size = struct.unpack_from("<II", raw, 16)
                    if _tag(raw) != TAG_SBD or 24 + size > len(raw) or count > 8 * size:
                        raise UdfError("not a space bitmap descriptor")
                    self._bitmaps[number] = raw[24:24 + size]
                    self.layout.append((self._physical(number, lbn), length, "a partition's space bitmap"))
                except (UdfError, OSError, struct.error) as exc:
                    self._bitmaps[number] = f"its space bitmap is unreadable ({exc})"
        return self._bitmaps[number]

    def _closed(self) -> bool:
        """Whether the volume was closed as it was last written (3/10.10: the last integrity descriptor's type is 1).
        One left open, by a disc pulled out, can have a space bitmap older than its files."""
        at, length = self._integrity_at
        kind = None
        for _ in range(MAX_INTEGRITY):
            if length < self.block:
                break
            raw = self._sector(at)
            if _tag(raw) != TAG_LVID:
                break
            kind, following, sector = struct.unpack_from("<III", raw, 28)
            at, length = (sector, following & 0x3FFFFFFF) if following & 0x3FFFFFFF else (at + 1, length - self.block)
        else:
            return False                        # more of them than are followed: the last is not known
        return kind == 1

    def in_use_again(self, entry: Entry) -> tuple[int, int] | str | None:
        """files.deleted_clusters for a deleted file: (its blocks, how many the space bitmap has in use now), None
        for contents in its file entry, or "unknown": no bitmap to tell by (a write-once disc keeps none), a volume
        not closed, or a packet of it moved by a sparing table."""
        from .files import MAX_CLUSTERS_CHECKED

        if entry.embedded is not None:
            return None
        runs = [(offset // self.block, -(-length // self.block)) for offset, length in entry.runs or ()
                if offset is not None and length]
        total = sum(count for _first, count in runs)
        if not 0 < total <= MAX_CLUSTERS_CHECKED or not self._closed():
            return "unknown"
        used = 0
        for sector, count in runs:
            for number, first in self.partition_starts.items():
                block = sector - first
                if 0 <= block and block + count <= self.partition_lengths.get(number, 0):
                    break
            else:
                return "unknown"
            bitmap, sparing = self._bitmap(number), self._sparing.get(number)
            if isinstance(bitmap, str) or block + count > len(bitmap) * 8:
                return "unknown"
            if sparing and any(to < sector + count and sector < to + sparing[0] for to in sparing[1].values()):
                return "unknown"                # read from where a packet was moved: its bit is at its old place
            bits = int.from_bytes(bitmap[block // 8:(block + count - 1) // 8 + 1], "little") >> block % 8
            used += count - (bits & (1 << count) - 1).bit_count()       # a set bit is a free block
        return total, used

    def space_at(self, offset: int) -> str:
        """What volume byte `offset` is, when no entry's file entry or data covers it: a volume structure, or a
        partition block free or in use by the partition's space bitmap."""
        for number in sorted(self.partition_starts):
            self._bitmap(number)    # its descriptor's place is part of the layout once read
        if offset < SYSTEM_AREA:
            return "the system area (the first 32 KiB: not used by UDF)"
        for start, length, what in self.layout:
            if start <= offset < start + length:
                if "sequence" in what:          # which descriptor of it (the cdexp MCP server's round 32)
                    named = self._descriptor_at(offset)
                    if named:
                        return f"{what}: {named}"
                return what
        if getattr(self, "vat_sector", None) == offset // self.block:
            return "the Virtual Allocation Table's file entry"
        for number, first in sorted(self.partition_starts.items()):
            block = offset // self.block - first
            if not 0 <= block < self.partition_lengths.get(number, 0):
                continue
            where = f"block {block} of partition {number}"
            sparing = self._sparing.get(number)
            packet = block - block % sparing[0] if sparing else None
            if sparing and packet in sparing[1]:
                return (f"{where}: a packet the sparing table moved to sector {sparing[1][packet]}, where its data is "
                        f"read from")
            for i, m in enumerate(self.maps):
                if m[0] == "metadata" and m[1] == number and any(
                        o is not None and o <= offset < o + n for o, n in self._metadata_runs.get(i, ())):
                    return (f"{where}, in the metadata file (UDF 2.50's file entries and directories): no current "
                            f"entry's file entry or directory, so free there or a stream directory")
            if self._vat is not None and any(m[0] == "virtual" and m[1] == number for m in self.maps):
                named = self._descriptor_at(offset)
                if named:                       # an earlier session's structure, named by its tag
                    return f"{where}: {named}, no current entry's (an earlier session's; see udf-history)"
                return (f"{where}: a write-once partition keeps no space bitmap; recorded but no current entry's, so "
                        f"an earlier version of a file or directory (see udf-history), or not yet written"
                        + self._nearby(offset))
            bitmap = self._bitmap(number)
            if isinstance(bitmap, str):
                return f"{where}, in use by no indexed entry ({bitmap}: free or file system metadata)"
            if block // 8 >= len(bitmap):
                return f"{where}, past the end of its space bitmap"
            if bitmap[block // 8] >> (block % 8) & 1:
                return f"{where}, free (the space bitmap)"
            named = self._descriptor_at(offset)
            if named:
                return f"{where}, in use by no indexed entry (the space bitmap): {named}"
            return (f"{where}, in use by no indexed entry (the space bitmap): a stream directory, an extended "
                    f"attribute file, or a file entry or data no directory names" + self._nearby(offset))
        if offset < min(self.partition_starts.values()) * self.block:
            return "before the partition: space no volume structure uses"
        return "after the partition: a spare area, or space no volume structure uses"

    def _nearby(self, offset: int, reach: int = NEARBY_SECTORS) -> str:
        """The nearest descriptor before and after the block holding `offset`, within `reach` sectors each way, as a
        clause ("; nearest descriptors: ... 3 sectors before; ... 1 sector after"), or "" (the evaluation round:
        what an unowned sector sat between was read by hand)."""
        number = offset // self.block
        found = []
        for step, word in ((-1, "before"), (1, "after")):
            for distance in range(1, reach + 1):
                other = number + step * distance
                if other < 0:
                    break
                named = self._descriptor_at(other * self.block)
                if named:
                    found.append(f"{named} {distance} sector{'s' if distance > 1 else ''} {word}")
                    break
        return f"; nearest descriptors: {'; '.join(found)}" if found else f"; no descriptor within {reach} sectors"

    def _descriptor_at(self, offset: int) -> str | None:
        """The descriptor in the block holding `offset`, by its tag (its checksum and CRC holding), or None."""
        from .udfhistory import descriptor_ok

        number = offset // self.block
        try:
            self.fh.seek(number * self.block)
            raw = self.fh.read(self.block)
        except OSError:
            return None
        tag = _tag(raw)
        if tag is None or not descriptor_ok(raw):
            return None
        name = DESCRIPTOR_NAMES.get(tag)
        if tag in (TAG_FE, TAG_EFE) and len(raw) > 27:
            kind = raw[27]                      # the ICB tag's file type
            name = {248: "a Virtual Allocation Table's file entry", 249: "a real-time file's file entry",
                    250: "a metadata file's file entry", 4: "a directory's file entry",
                    5: "a file's file entry"}.get(kind, f"a file entry (file type {kind})")
        return f"{name} (tag {tag}, sector {number})" if name else None

    # -- file entries -----------------------------------------------------------------------------

    def _runs(self, fe: bytes, partref: int | None, physical_partition: int | None = None):
        """(byte offset or None, length) runs of a (Extended) File Entry's data. Linux writes what a file gains in its
        last block without making its last extent longer, and reads the whole block: what the extents lack of the size
        is read from there too, not given as zeros."""
        efe = _tag(fe) == TAG_EFE
        info_len, = struct.unpack_from("<Q", fe, 56)
        ea_len, ad_len = struct.unpack_from("<II", fe, 208 if efe else 168)
        start = (216 if efe else 176) + ea_len
        kind = struct.unpack_from("<H", fe, 34)[0] & 7
        ads = fe[start:start + ad_len]

        def place(lbn, ref):
            if physical_partition is not None:
                return self._physical(physical_partition, lbn)
            return self._address(ref, lbn)

        def place_runs(lbn, ref, length):
            if physical_partition is not None:
                return self._physical_runs(physical_partition, lbn, length)
            if ref < len(self.maps) and self.maps[ref][0] == "type1":
                return self._physical_runs(self.maps[ref][1], lbn, length)
            return [(self._address(ref, lbn), length)]

        runs, remaining, guard = [], info_len, 0
        while True:
            next_extent = None
            step = {0: 8, 1: 16, 2: 20}.get(kind)
            if step is None:
                raise UdfError(f"allocation descriptor type {kind}")
            for pos in range(0, len(ads) - step + 1, step):
                if kind == 0:
                    raw_len, lbn = struct.unpack_from("<II", ads, pos)
                    ref = partref
                elif kind == 1:
                    raw_len, lbn, ref = struct.unpack_from("<IIH", ads, pos)
                else:
                    raw_len, _recorded, _info, lbn, ref = struct.unpack_from("<IIIIH", ads, pos)
                length, extent_type = raw_len & 0x3FFFFFFF, raw_len >> 30
                if length == 0:
                    break
                if extent_type == 3:  # the next extent of allocation descriptors
                    next_extent = (lbn, ref)
                    break
                take = min(length, remaining)
                if take > 0:
                    runs.extend(place_runs(lbn, ref, take) if extent_type == 0 else [(None, take)])
                    remaining -= take
            if next_extent is None or remaining <= 0:
                break
            guard += 1
            if guard > 4096:
                raise UdfError("too many allocation extents")
            aed = self._read(place(*next_extent), self.block)
            if _tag(aed) != TAG_AED:
                raise UdfError("broken allocation extent chain")
            length, = struct.unpack_from("<I", aed, 20)
            ads = aed[24:24 + length]
        self._past = 0                      # how much of it lies past its extents, in the block that the last ends in
        if remaining > 0 and runs and runs[-1][0] is not None:
            at, length = runs[-1]
            self._past = min(remaining, -length % self.block)
            runs[-1] = at, length + self._past
            remaining -= self._past
        if remaining > 0:
            runs.append((None, remaining))  # beyond the recorded extents: zeros
        return runs

    def _file_entry(self, icb) -> tuple[bytes, int]:
        length, lbn, ref = icb
        fe = self._read(self._address(ref, lbn), self.block)
        if _tag(fe) not in (TAG_FE, TAG_EFE):
            raise UdfError(f"no file entry at block {lbn} of partition map {ref}")
        return fe, ref

    def _data(self, fe: bytes, ref: int) -> tuple[list, bytes | None]:
        if struct.unpack_from("<H", fe, 34)[0] & 7 == 3:  # embedded in the file entry
            efe = _tag(fe) == TAG_EFE
            info_len, = struct.unpack_from("<Q", fe, 56)
            ea_len, ad_len = struct.unpack_from("<II", fe, 208 if efe else 168)
            start = (216 if efe else 176) + ea_len
            return [], fe[start:start + min(ad_len, info_len)]
        return self._runs(fe, ref), None

    # -- the tree -----------------------------------------------------------------------------------

    def describe(self) -> str:
        others = ", ".join({"rockridge": "Rock Ridge", "joliet": "Joliet", "iso9660": "ISO 9660"}[t]
                           for t in self.trees if t != "udf")
        return "UDF tree" + (f" (also: {others})" if others else "") + (f", label {self.label!r}" if self.label else "")

    def entries(self) -> list[Entry]:
        if self._entries is None:
            out: list[Entry] = []
            fe, ref = self._file_entry(self.root)
            # The root directory itself, which is not one of the entries: its named streams (Windows writes them
            # in its stream directory, as for any directory).
            # with the times its own file entry holds, as any folder's (the MCP server's round r1217: stat / gave
            # all nulls on a UDF disc)
            self.root_entry = Entry("/", "", "dir", 0, streams=self._tried(self._streams, fe, "/", False),
                                    dir_runs=self._data(fe, ref)[0], **_fe_times(fe))
            self.root_entry.fe_offset = self._address(self.root[2], self.root[1])
            self.root_entry.structures = self._structures(fe)
            self._walk(fe, ref, "/", out, {self._address(self.root[2], self.root[1]): "/"}, 0)
            if self._shared_stream_dirs > 5:
                _note(self.problems, f"{self._shared_stream_dirs} entries name a stream directory another names too")
            # what was left out, after the notes that may have filled their list (_note)
            self.problems += self._blocks.notes() + self._paths.notes()
            if self._left_out:
                self.problems.append(f"more than {MAX_ENTRIES} entries: at least {self._left_out} more are not listed")
            if self._search.room <= 0:
                self.problems.append(f"over {MAX_SEARCH} bytes searched for the identifiers after damaged ones: the "
                                     f"rest of those folders' data was not searched")
            for i, e in enumerate(out):
                e.ref = i + 1
            self._entries = out
        return self._entries

    def _read_runs(self, runs, embedded) -> bytes:
        if embedded is not None:
            return embedded
        return b"".join(self._read(start, length) if start is not None else bytes(length) for start, length in runs)

    def _read_recorded(self, runs, embedded, limit: int | None, what: str) -> bytes:
        """The data of a directory or link, bounded: recorded bytes up to the first unrecorded extent (zeros
        hold no descriptors, so only enough of them to end a descriptor that started before), and an error
        past `limit` recorded bytes, or (limit None) silently at MAX_SYMLINK."""
        if embedded is not None:
            return embedded
        parts, total = [], 0
        for start, length in runs:
            if start is None:
                parts.append(bytes(min(length, FID_MAX)))
                break
            if limit is None:
                length = min(length, MAX_SYMLINK - total)
            elif total + length > limit:
                raise UdfError(f"{what} is larger than {limit} bytes")
            parts.append(self._read(start, length))
            total += length
            if limit is None and total >= MAX_SYMLINK:
                break
        return b"".join(parts)

    def _directory_data(self, runs, embedded, path: str, what: str) -> list[tuple[int, bytes, int]]:
        """A directory's data as (position in it, bytes, how many of them are recorded): one piece, or one for each
        part between what cannot be read (an extent not recorded, or past the end of the image; a block other
        directories name over and over). The names in each part are listed; the caller says what is missing."""
        if embedded is not None:
            return [(0, embedded, len(embedded))]
        out, parts, first, at, total = [], [], 0, 0, 0

        def cut(zeros: int = 0) -> None:
            nonlocal parts
            if parts:
                data = b"".join(parts)
                out.append((first, data + bytes(zeros), len(data)))
            parts = []

        for start, length in runs:
            if start is None:
                cut(min(length, FID_MAX))    # zeros to the end of an identifier that started before them
                at += length
                continue
            if total + length > MAX_DIRECTORY:
                raise UdfError(f"{what} is larger than {MAX_DIRECTORY} bytes")
            total += length
            here, whole = 0, length             # blocks past the end of the image are not there to go through
            length = max(0, min(length, self._end - start))
            while here < length:                # the blocks up to the next that is not read
                end = here
                while end < length and self._blocks.take((start + end) // self.block, path):
                    end += self.block
                if self._blocks.spent:
                    raise UdfError(f"{what} is made of blocks named over a million times: not gone through")
                end = min(end, length)
                if end > here:
                    try:
                        data = self._read(start + here, end - here)
                    except UdfError:
                        cut()
                    else:
                        if not parts:
                            first = at + here
                        parts.append(data)
                if end < length:                # named by other folders over and over: not read again here
                    cut()
                    self._passed += min(self.block, length - end)
                    end += self.block
                here = end
            if length < whole:
                cut()
            at += whole
        cut()
        return out

    def _identified(self, runs, embedded, path: str, what: str):
        """(position, characteristics, ICB, unique ID, name's bytes, doubt) of each identifier of a directory, and a
        note of how much of its data holds none."""
        size = len(embedded) if embedded is not None else sum(length for _, length in runs)
        missing, first, self._passed = size, None, 0
        parts = self._directory_data(runs, embedded, path, what)
        passed = self._passed                       # before a directory in this one is read
        for base, data, recorded in parts:
            lost: list = []
            for at, *rest in identifiers(data, self._search, lost):
                if at >= recorded:
                    break
                yield base + at, *rest
            missing -= recorded
            for at, length in lost:
                if at < recorded:
                    missing += min(length, recorded - at)
                    first = base + at if first is None else first
        if passed:
            self.unreadable.setdefault(path, f"{passed} of the {size} bytes of {what} are blocks that other folders "
                                             f"name over and over: not read again here")
        missing -= passed
        if missing > 0:
            where = f", from byte {first} of it on" if first is not None else ""
            said = (f"{missing} of the {size} bytes of {what} hold no identifier that can be read{where}: names there "
                    f"are lost, and those before and after are listed")
            _note(self.problems, said)
            self.unreadable.setdefault(path, said)

    def _tried(self, read, fe: bytes, path: str, deleted: bool) -> list[Stream]:
        """An entry's streams by `read` (_streams or _resource_fork), or none, with a note, where they are damaged:
        they cost the entry its streams, not the volume its listing."""
        try:
            return read(fe, path, deleted)
        except UdfError as exc:
            kind = "resource fork" if read == self._resource_fork else "named streams"
            _note(self.problems, f"{path}: its {kind} not read ({exc})")
            return []

    def _walk(self, fe: bytes, ref: int, path: str, out: list, seen: dict, depth: int) -> None:
        runs, embedded = self._data(fe, ref)
        named: set[str] = set()                     # the folder's live names
        for at, characteristics, icb, fid_unique, name_raw, doubt in self._identified(runs, embedded, path,
                                                                                      f"directory {path}"):
            doubts = [doubt] if doubt else []
            if characteristics & CHAR_PARENT:
                if not name_raw and not at:
                    continue                        # the folder's own parent, the first identifier of each
                doubts.append("its identifier is marked as the folder's parent, which is the first and has no name")
            name, odd = entry_name(_dstring_name(name_raw))    # '/' in a name must not make a path
            if odd:
                doubts.append(odd)
            deleted = bool(characteristics & CHAR_DELETED)
            if not deleted:
                if name in named:
                    doubts.append("another entry of this folder has the same name")
                named.add(name)
            child = f"/{name}" if path == "/" else f"{path}/{name}"
            if self._room <= 0:
                self._left_out += 1
                continue
            if not self._paths.take(child):
                continue
            self._room -= 1
            if doubts:
                _note(self.problems, f"{child}: {'; '.join(doubts)}")
            try:
                if deleted and not icb[0] & 0x3FFFFFFF:
                    # Windows zeroes a deleted identifier's address: (0, 0, 0) is partition block 0, another entry
                    # (the root directory's on a Windows disc), whose times and contents are not this file's.
                    raise UdfError("deleted, its address cleared")
                child_fe, child_ref = self._file_entry(icb)
                if deleted and _unique_id(child_fe) & 0xFFFFFFFF != fid_unique:
                    raise UdfError("deleted, its file entry reused by another file")
            except UdfError as exc:
                entry = Entry(child, name, "dir" if characteristics & CHAR_DIR else "file", 0,
                              attributes=characteristics, deleted=deleted)
                out.append(entry)
                if deleted:  # its file entry is gone or reused: list the name alone, saying where more may be
                    # (the MCP server's round r1217: on DL rm#3, a folder renamed then deleted was listed under both
                    # names with no times and nothing to link them; the disc's earlier directory versions have both)
                    entry.note = "; ".join([
                        f"{exc}: listed by name alone, its times and contents not here; udf-history "
                        f"reads the disc's earlier directory versions for its times, when it was "
                        f"removed (removed), its other names (a renamed folder's, so a folder "
                        f"renamed then deleted is listed here once per name) and its contents", *doubts])
                    continue
                entry.unread = f"its file entry is not readable ({exc})"
                entry.note = "; ".join([f"{entry.unread}: listed by name alone, its size, times and contents are not "
                                        f"known", *doubts])
                _note(self.problems, f"{child}: {entry.unread}: listed by name alone")
                if entry.kind == "dir":
                    self.unreadable[child] = entry.unread
                continue
            file_type = child_fe[27]
            info_len, = struct.unpack_from("<Q", child_fe, 56)
            times = _fe_times(child_fe)
            fe_offset = self._address(icb[2], icb[1])
            if file_type == FILE_DIR or characteristics & CHAR_DIR:
                out.append(Entry(child, name, "dir", 0, attributes=characteristics, deleted=deleted,
                                 fe_offset=fe_offset, unique_id=_unique_id(child_fe), note="; ".join(doubts) or None,
                                 **times))
                out[-1].streams = self._all_streams(child_fe, child, deleted)
                out[-1].structures = self._structures(child_fe)
                try:
                    out[-1].dir_runs = self._data(child_fe, child_ref)[0]
                except UdfError:
                    pass
                # The resolved byte offset, not (block, partition map): several maps (or VAT entries) can
                # name the same block, which would otherwise walk one directory again at every depth.
                if deleted:
                    continue
                if fe_offset in seen:
                    _note(self.problems, f"{child}: the same folder as {seen[fe_offset]}: its names are listed there "
                                         f"only")
                elif depth >= MAX_DEPTH:
                    # not marked as seen: another entry may name it at a place that is listed
                    self.unreadable[child] = f"folders nested deeper than {MAX_DEPTH}: its names are not listed"
                    _note(self.problems, f"{child}: {self.unreadable[child]}")
                else:
                    seen[fe_offset] = child
                    try:
                        self._walk(child_fe, child_ref, child, out, seen, depth + 1)
                    except UdfError as exc:
                        self.unreadable[child] = str(exc)
                        _note(self.problems, f"{child}: its names are not listed ({exc})")
                continue
            entry = Entry(child, name, "symlink" if file_type == FILE_SYMLINK else "file", info_len,
                          attributes=characteristics, deleted=deleted, fe_offset=fe_offset,
                          unique_id=_unique_id(child_fe), **times)
            entry.streams = self._all_streams(child_fe, child, deleted)
            entry.structures = self._structures(child_fe)
            try:
                entry.runs, entry.embedded = self._data(child_fe, child_ref)
                if entry.embedded is None and self._past:
                    doubts.append(f"the lengths of its extents add up to {self._past:,} bytes less than its size, as Linux "
                                  f"leaves them when a file grows inside its last block: read from there, as Linux does")
                if file_type == FILE_SYMLINK:
                    entry.link = self._symlink(self._read_recorded(entry.runs, entry.embedded, None, "link"))
            except UdfError as exc:
                if not deleted:
                    entry.unread = f"its contents are not readable ({exc})"
                    doubts.append(entry.unread)
                    _note(self.problems, f"{child}: {entry.unread}")
            entry.note = "; ".join(doubts) or None
            out.append(entry)

    def _streams(self, fe: bytes, path: str, deleted: bool) -> list[Stream]:
        """The named streams of a file or directory: the stream directory its Extended File Entry names (ECMA-167
        4/14.17, UDF 3.3.5), a directory of file identifiers, each naming a stream's own file entry. A stream whose
        identifier is marked deleted (Windows leaves one when a stream is removed, its entry address zeroed) is
        listed as deleted. A deleted file's streams are read as far as they still can be."""
        if _tag(fe) != TAG_EFE:
            return []
        icb = struct.unpack_from("<IIH", fe, 152)
        if not icb[0] & 0x3FFFFFFF:
            return []
        try:
            key = self._address(icb[2], icb[1])
            if key in self._stream_dirs:
                first, streams = self._stream_dirs[key]
                self._shared_stream_dirs += 1
                if self._shared_stream_dirs <= 5:
                    _note(self.problems, f"{path} names the stream directory of {first}; both list its streams")
                return self._listed(streams, path)
            if key in self._failed_stream_dirs:
                raise UdfError(self._failed_stream_dirs[key])
            try:
                sfe, sref = self._file_entry(icb)
                if sfe[27] != FILE_STREAM_DIR:
                    raise UdfError(f"{path}: the stream directory's file entry has file type {sfe[27]}, not 13")
                runs, embedded = self._data(sfe, sref)
                # the whole list before any stream is opened: one that cannot be read claims no place (below)
                identified = list(self._identified(runs, embedded, path, f"stream directory of {path}"))
                self._places[key] = [("(stream directory)", key, self.block),
                                     *(("(stream directory)", o, n) for o, n in runs if o is not None)]
            except UdfError as exc:
                self._failed_stream_dirs[key] = str(exc)
                raise
        except UdfError:
            if deleted:
                return []
            raise
        out: list[Stream] = []
        named: set[str] = set()
        for at, characteristics, sicb, _unique, name_raw, doubt in identified:
            if characteristics & CHAR_PARENT and not name_raw and not at:
                continue
            name = escape_lone_surrogates(_dstring_name(name_raw)) or "\\(empty)"
            if len(out) == MAX_STREAMS:
                _note(self.problems, f"{path}: more than {MAX_STREAMS} named streams; the rest are not listed")
                break
            gone = bool(characteristics & CHAR_DELETED)
            if characteristics & CHAR_PARENT:
                doubt = "its identifier is marked as the directory's parent"
            if doubt:
                _note(self.problems, f"{path}, stream {name}: {doubt}")
            if not gone:
                if name in named:
                    _note(self.problems, f"{path}: two streams are named {name}: only the first is read by that name")
                named.add(name)
            try:
                stream_fe, stream_ref = self._file_entry(sicb)
                stream_runs, stream_embedded = self._data(stream_fe, stream_ref)
            except UdfError as exc:
                if gone or deleted:
                    out.append(Stream(name, 0, deleted=True))
                    continue
                out.append(Stream(name, 0, unread=f"its file entry is not readable ({exc})"))
                _note(self.problems, f"{path}, stream {name}: {out[-1].unread}: listed by name alone")
                continue
            size, = struct.unpack_from("<Q", stream_fe, 56)
            out.append(Stream(name, size, stream_runs, stream_embedded, deleted=gone,
                              fe_offset=self._address(sicb[2], sicb[1])))
        self._stream_dirs[key] = (path, out)   # only once read: a damaged one claims nothing
        return self._listed(out, path)

    def _all_streams(self, fe: bytes, path: str, deleted: bool) -> list[Stream]:
        """Named streams and a resource fork. The named streams' list is returned as is when there is no fork: one
        shared by several files (see _streams) stays shared."""
        streams = self._tried(self._streams, fe, path, deleted)
        fork = self._tried(self._resource_fork, fe, path, deleted)
        return streams + fork if fork else streams

    def _resource_fork(self, fe: bytes, path: str, deleted: bool) -> list[Stream]:
        """A Macintosh resource fork kept as an extended attribute, as macOS's hdiutil writes one (UDF 1.50 to 2.50,
        in plain File Entries): the entry's extended attribute ICB names an extended attribute file (file type 8),
        whose extended attribute header descriptor (tag 262) is followed by implementation use attributes; the one
        identified "*UDF Mac ResourceFork" holds a 2-byte header checksum, then the fork, as many bytes as its
        implementation use length says. Read in place, from the file's runs."""
        icb = struct.unpack_from("<IIH", fe, 136 if _tag(fe) == TAG_EFE else 112)
        if not icb[0] & 0x3FFFFFFF:
            return []
        try:
            xfe, xref = self._file_entry(icb)
            if xfe[27] != FILE_EA:
                raise UdfError(f"{path}: the extended attribute file's entry has file type {xfe[27]}, not 8")
            runs, embedded = self._data(xfe, xref)
            from .optical import RunStream

            size, = struct.unpack_from("<Q", xfe, 56)
            stream = io.BytesIO(embedded) if embedded is not None else RunStream(self.fh, runs, size)
            key = self._address(icb[2], icb[1])
            self._places[key] = [("(extended attribute file)", key, self.block),
                                 *(("(extended attribute file)", o, n) for o, n in runs if o is not None)]

            def read(offset: int, length: int) -> bytes:
                stream.seek(offset)
                data = stream.read(length)
                if len(data) != length:
                    raise UdfError(f"{path}: the extended attribute file ends at {offset + len(data)}")
                return data

            header = read(0, 24)
            if _tag(header) != 262:
                raise UdfError(f"{path}: no extended attribute header descriptor in its extended attribute file")
            implementation, application = struct.unpack_from("<II", header, 16)
            end = min(application, size)
            at = 24 if implementation < 24 else implementation
            for _ in range(MAX_ATTRIBUTES):
                if at + 48 > end:
                    break
                attribute = read(at, 48)
                kind, = struct.unpack_from("<I", attribute)
                length, used = struct.unpack_from("<II", attribute, 8)
                if length < 48 or at + length > end:
                    break
                if kind == EA_IMPLEMENTATION and attribute[17:40].rstrip(b"\x00") == b"*UDF Mac ResourceFork":
                    if 50 + used > length:
                        raise UdfError(f"{path}: resource fork of {used} bytes in an attribute of {length}")
                    start = at + 50   # after the attribute's 48 bytes and the header checksum
                    if embedded is not None:
                        fork = Stream(RESOURCE_FORK, used, embedded=embedded[start:start + used])
                    else:
                        fork = Stream(RESOURCE_FORK, used, runs=_slice_runs(runs, start, used))
                    return self._listed([fork], path)
                at += length
        except UdfError:
            if deleted:
                return []
            raise
        return []

    def _structures(self, fe: bytes) -> list[tuple[str, int, int]]:
        """Where the stream directory and extended attribute file of the entry `fe` are, as far as they were read;
        one another entry named first is left to that entry."""
        out = []
        for at in ((152, 136) if _tag(fe) == TAG_EFE else (112,)):
            icb = struct.unpack_from("<IIH", fe, at)
            if icb[0] & 0x3FFFFFFF:
                try:
                    key = self._address(icb[2], icb[1])
                except UdfError:
                    continue
                if key in self._places and key not in self._placed:
                    self._placed.add(key)
                    out += self._places[key]
        return out

    def _listed(self, streams: list[Stream], path: str) -> list[Stream]:
        """`streams` (shared, never copied), unless listing them would pass MAX_VOLUME_STREAMS for the volume."""
        if self._streams_listed + len(streams) > MAX_VOLUME_STREAMS:
            _note(self.problems, f"{path}: its named streams are not listed (over {MAX_VOLUME_STREAMS} on the volume)")
            return []
        self._streams_listed += len(streams)
        return streams

    def open_stream(self, entry: Entry, name: str):
        """A named stream of `entry`, read like a file's data."""
        found = next((s for s in entry.streams if s.name == name and not s.deleted), None)
        if found is None:
            raise UdfError(f"no stream named {name!r}")
        if found.unread:
            raise UdfError(f"stream {name}: {found.unread}")
        if found.embedded is not None:
            return io.BytesIO(found.embedded[:found.size])
        from .optical import RunStream

        return RunStream(self.fh, found.runs, found.size)

    @staticmethod
    def _symlink(data: bytes) -> str:
        """A UDF symbolic link: path components (ECMA-167 4/14.16)."""
        parts, absolute, pos = [], False, 0
        while pos + 4 <= len(data):
            kind, length = data[pos], data[pos + 1]
            ident = data[pos + 4:pos + 4 + length]
            if kind in (1, 2):      # the root (1), or the root of this volume (2)
                absolute, parts = True, []
            elif kind == 3:
                parts.append("..")
            elif kind == 4:
                parts.append(".")
            elif kind == 5:
                parts.append(_dstring_name(ident))
            pos += 4 + length
        return ("/" if absolute else "") + "/".join(parts)

    def entry(self, ref: int) -> Entry:
        entries = self.entries()
        if not 1 <= ref <= len(entries):
            raise UdfError(f"no entry {ref}")
        return entries[ref - 1]

    def open(self, entry: Entry):
        if entry.unread:                            # never as an empty file: its contents are not known
            raise UdfError(f"{entry.path}: {entry.unread}")
        if entry.embedded is not None:
            return io.BytesIO(entry.embedded[: entry.size])
        from .optical import RunStream

        return RunStream(self.fh, entry.runs, entry.size)
