"""UDF (ECMA-167 / OSTA UDF 1.02-2.60), read-only, Cloud Disk Explorer's own reader.

UDF is the file system of DVDs, Blu-ray discs, Windows install media and packet-written discs. Many images
carry only UDF, with no ISO 9660 tree (Blu-ray, rewritable media), which pycdlib cannot open, so this reader
does not depend on ISO 9660 at all. Written from ECMA-167 3rd edition and the OSTA UDF 2.60 specification.

Covered: the anchor at sector 256 (block sizes 512-4096), the volume descriptor sequence (partition and
logical volume descriptors, type 1 and metadata partition maps), the file set descriptor, File Entries and
Extended File Entries, short/long/extended/embedded allocation descriptors with continuation extents,
recorded, unrecorded and sparse extents (the last two read as zeros), File Identifier Descriptors with
8-bit and 16-bit names, deleted identifiers (listed as deleted), and virtual partitions (write-once
CD-R/DVD-R/BD-R media: a Virtual Allocation Table, UDF 1.50 and 2.00+, maps virtual blocks to recorded
ones). Not yet: sparable partitions (rewritable DVD-RW/CD-RW in restricted-overwrite mode) and named
streams; such images raise UdfError.
"""

from __future__ import annotations

import io
import struct
import sys
from array import array
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .names import escape_component, escape_lone_surrogates

TAG_AVDP, TAG_PD, TAG_LVD, TAG_TD = 2, 5, 6, 8
TAG_FSD, TAG_FID, TAG_AED, TAG_FE, TAG_EFE = 256, 257, 258, 261, 266
FILE_DIR, FILE_FILE, FILE_SYMLINK = 4, 5, 12
CHAR_HIDDEN, CHAR_DIR, CHAR_DELETED, CHAR_PARENT = 1, 2, 4, 8
MAX_DEPTH = 256
MAX_DIRECTORY = 256 << 20  # recorded bytes of one directory's data; real directories are far smaller
MAX_SYMLINK = 1 << 20      # bytes of a symbolic link's path components read for its target
FID_MAX = 38 + 0xFFFF + 0xFF  # the largest File Identifier Descriptor (implementation use + name)


class UdfError(Exception):
    pass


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


def _ns(dt):
    return None if dt is None else int(dt.timestamp() * 1_000_000_000)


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


def _tag(raw: bytes) -> int | None:
    """The descriptor tag identifier, if the tag's checksum holds."""
    if len(raw) < 16:
        return None
    if (sum(raw[:4]) + sum(raw[5:16])) & 0xFF != raw[4]:
        return None
    return struct.unpack_from("<H", raw, 0)[0]


class UdfFS:
    def __init__(self, fh, also_trees: list[str] | None = None):
        self.fh = fh
        self.tree = "udf"
        self.trees = ["udf", *[t for t in (also_trees or []) if t != "udf"]]
        self.block = self._find_anchor()
        self._read_volume_descriptors()
        self._entries: list[Entry] | None = None

    # -- low level ------------------------------------------------------------------------------

    def _read(self, offset: int, length: int) -> bytes:
        self.fh.seek(offset)
        data = self.fh.read(length)
        if len(data) < length:
            raise UdfError(f"short read at {offset}: {len(data)} of {length} bytes")
        return data

    def _sector(self, number: int, count: int = 1) -> bytes:
        return self._read(number * self.block, count * self.block)

    def _find_anchor(self) -> int:
        for block in (2048, 512, 4096, 1024):
            try:
                self.fh.seek(256 * block)
                raw = self.fh.read(16)
            except OSError:
                continue
            if _tag(raw) == TAG_AVDP and struct.unpack_from("<I", raw, 12)[0] == 256:
                return block
        raise UdfError("no UDF anchor volume descriptor pointer at sector 256")

    def _read_volume_descriptors(self) -> None:
        avdp = self._sector(256)
        length, location = struct.unpack_from("<II", avdp, 16)
        partitions: dict[int, int] = {}
        lvd = None
        for i in range(min(length // self.block, 256)):
            raw = self._sector(location + i)
            tag = _tag(raw)
            if tag == TAG_PD:
                number, = struct.unpack_from("<H", raw, 22)
                start, = struct.unpack_from("<I", raw, 188)
                partitions[number] = start
            elif tag == TAG_LVD:
                lvd = raw
            elif tag == TAG_TD:
                break
        if lvd is None or not partitions:
            raise UdfError("no logical volume or partition descriptor")
        self.partition_starts = partitions
        self.label = _dstring_name(lvd[84:84 + lvd[84 + 127]] if lvd[84 + 127] else b"").strip()
        block_size, = struct.unpack_from("<I", lvd, 212)
        if block_size != self.block:
            raise UdfError(f"logical block size {block_size} differs from the sector size {self.block}")
        fsd_len, fsd_lbn, fsd_part = struct.unpack_from("<IIH", lvd, 248)
        map_count, = struct.unpack_from("<I", lvd, 268)
        maps, pos = [], 440
        for _ in range(map_count):
            kind, size = lvd[pos], lvd[pos + 1]
            if kind == 1:
                maps.append(("type1", struct.unpack_from("<H", lvd, pos + 4)[0]))
            elif kind == 2:
                ident = lvd[pos + 5:pos + 28].rstrip(b"\x00")
                number, = struct.unpack_from("<H", lvd, pos + 38)
                if ident.startswith(b"*UDF Metadata Partition"):
                    location, = struct.unpack_from("<I", lvd, pos + 40)
                    maps.append(("metadata", number, location))
                elif ident.startswith(b"*UDF Virtual Partition"):
                    maps.append(("virtual", number))
                else:
                    raise UdfError(f"{ident.decode('ascii', 'replace')} partitions are not supported yet")
            else:
                raise UdfError(f"unknown partition map type {kind}")
            pos += size
        self.maps = maps
        self._vat: array | None = None
        if any(m[0] == "virtual" for m in maps):
            self._vat = self._read_vat(next(m[1] for m in maps if m[0] == "virtual"))
        self._metadata_runs = {}
        for i, m in enumerate(maps):
            if m[0] == "metadata":
                fe = self._read(self._physical(m[1], m[2]), self.block)
                if _tag(fe) not in (TAG_FE, TAG_EFE):
                    raise UdfError("the metadata partition's file entry is unreadable")
                self._metadata_runs[i] = self._runs(fe, partref=None, physical_partition=m[1])
        fsd = self._read(self._address(fsd_part, fsd_lbn), self.block)
        if _tag(fsd) != TAG_FSD:
            raise UdfError("no file set descriptor")
        self.root = struct.unpack_from("<IIH", fsd, 400)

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
        return (self.partition_starts[partition_number] + lbn) * self.block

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

    # -- file entries -----------------------------------------------------------------------------

    def _runs(self, fe: bytes, partref: int | None, physical_partition: int | None = None):
        """(byte offset or None, length) runs of a (Extended) File Entry's data."""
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
                    runs.append((place(lbn, ref) if extent_type == 0 else None, take))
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
            self._walk(fe, ref, "/", out, {self._address(self.root[2], self.root[1])}, 0)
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

    def _walk(self, fe: bytes, ref: int, path: str, out: list, seen: set, depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        runs, embedded = self._data(fe, ref)
        data = self._read_recorded(runs, embedded, MAX_DIRECTORY, f"directory {path}")
        pos = 0
        while pos + 38 <= len(data):
            if _tag(data[pos:pos + 16]) != TAG_FID:
                break
            characteristics, l_fi = data[pos + 18], data[pos + 19]
            icb = struct.unpack_from("<IIH", data, pos + 20)
            l_iu, = struct.unpack_from("<H", data, pos + 36)
            name_raw = data[pos + 38 + l_iu:pos + 38 + l_iu + l_fi]
            pos += (38 + l_iu + l_fi + 3) & ~3
            if characteristics & CHAR_PARENT:
                continue
            name = escape_component(_dstring_name(name_raw))  # '/' in a name must not make a path
            deleted = bool(characteristics & CHAR_DELETED)
            child = f"/{name}" if path == "/" else f"{path}/{name}"
            try:
                child_fe, child_ref = self._file_entry(icb)
            except UdfError:
                if deleted:  # its file entry is gone or reused: list the name alone
                    out.append(Entry(child, name, "dir" if characteristics & CHAR_DIR else "file", 0,
                                     attributes=characteristics, deleted=True))
                    continue
                raise
            efe = _tag(child_fe) == TAG_EFE
            file_type = child_fe[27]
            info_len, = struct.unpack_from("<Q", child_fe, 56)
            times = (dict(atime=_timestamp(child_fe[80:92]), mtime=_timestamp(child_fe[92:104]),
                          btime=_timestamp(child_fe[104:116]), ctime=_timestamp(child_fe[116:128])) if efe else
                     dict(atime=_timestamp(child_fe[72:84]), mtime=_timestamp(child_fe[84:96]),
                          ctime=_timestamp(child_fe[96:108])))
            if file_type == FILE_DIR or characteristics & CHAR_DIR:
                out.append(Entry(child, name, "dir", 0, attributes=characteristics, deleted=deleted, **times))
                # The resolved byte offset, not (block, partition map): several maps (or VAT entries) can
                # name the same block, which would otherwise walk one directory again at every depth.
                key = self._address(icb[2], icb[1])
                if not deleted and key not in seen:
                    seen.add(key)
                    self._walk(child_fe, child_ref, child, out, seen, depth + 1)
                continue
            entry = Entry(child, name, "symlink" if file_type == FILE_SYMLINK else "file", info_len,
                          attributes=characteristics, deleted=deleted, **times)
            try:
                entry.runs, entry.embedded = self._data(child_fe, child_ref)
            except UdfError:
                if not deleted:
                    raise
            if file_type == FILE_SYMLINK:
                entry.link = self._symlink(self._read_recorded(entry.runs, entry.embedded, None, "link"))
            out.append(entry)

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
        if entry.embedded is not None:
            return io.BytesIO(entry.embedded[: entry.size])
        from .optical import RunStream

        return RunStream(self.fh, entry.runs, entry.size)
