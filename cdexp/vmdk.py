"""VMware VMDK sparse extents: the disk inside a monolithicSparse or streamOptimized .vmdk, as a seekable file object.

Written from VMware's "Virtual Disk Format 5.0" specification. A sparse extent starts with a 512-byte header ("KDMV")
and stores the disk in grains (usually 64 KiB) found through a grain directory and grain tables of 32-bit sector
numbers. A grain table entry of 0 is a grain never written (zeros); 1 is a grain written as zeros.

- monolithicSparse (and each extent of twoGbMaxExtentSparse): grains stored as they are.
- streamOptimized (OVA/OVF exports): each grain deflate-compressed behind a 12-byte marker (its first sector and the
  compressed size); the header at the start may say the grain directory is at the end (GD_AT_END), and the real
  header is then the footer, 1024 bytes before the end of the file.

Disks made of a descriptor file and separate extent files (monolithicFlat, twoGbMaxExtent*) and snapshot (delta)
disks, whose unwritten grains are their parent's, are not read: a delta disk is refused, never read as zeros.
"""

from __future__ import annotations

import errno
import io
import re
import struct
import threading
import zlib
from array import array
from collections import OrderedDict

from .blob import RemoteError

SECTOR = 512
MAGIC = b"KDMV"
GD_AT_END = 0xFFFFFFFFFFFFFFFF
FLAG_COMPRESSED = 1 << 16
FLAG_MARKERS = 1 << 17
COMPRESSION_DEFLATE = 1
MAX_GRAIN = 1 << 24                  # 16 MiB: far above any grain VMware makes (64 KiB)
MAX_DESCRIPTOR = 1 << 20
MAX_GD_ENTRIES = 1 << 24
GRAIN_CACHE = 64
MAX_DESCRIPTOR_LINE = 4096
TABLE_CACHE_BYTES = 64 << 20         # grain tables kept in memory, most recently used last


class VmdkError(Exception):
    pass


class VmdkReadError(VmdkError, OSError):
    pass


def is_sparse(fh) -> bool:
    try:
        fh.seek(0)
        return fh.read(4) == MAGIC
    except RemoteError:
        raise                 # the source did not answer: not a "no" (an E01 was opened as a raw disk)
    except OSError:
        return False


def _header(raw: bytes) -> dict:
    if len(raw) < 79 or raw[:4] != MAGIC:
        raise VmdkError("no VMDK sparse extent header (KDMV)")
    (version, flags, capacity, grain, desc_off, desc_size, gtes, rgd, gd, overhead, unclean, _eol,
     compression) = struct.unpack_from("<IIQQQQIQQQB4sH", raw, 4)
    return {"version": version, "flags": flags, "capacity": capacity, "grain": grain, "desc_off": desc_off,
            "desc_size": desc_size, "gtes": gtes, "rgd": rgd, "gd": gd, "overhead": overhead,
            "unclean": bool(unclean), "compression": compression}


class VmdkDisk(io.RawIOBase):
    """The virtual disk inside a sparse VMDK extent (monolithicSparse or streamOptimized)."""

    def __init__(self, fh, source: str = ""):
        self.fh = fh
        self.source = source
        self.lock = threading.Lock()
        fh.seek(0, io.SEEK_END)
        self.file_size = fh.tell()
        header = _header(self._read(0, SECTOR))
        if header["gd"] == GD_AT_END:
            if self.file_size < 3 * SECTOR:
                raise VmdkError("a streamOptimized VMDK too short for its footer")
            footer = _header(self._read(self.file_size - 2 * SECTOR, SECTOR))   # the footer is the real header
            if footer["gd"] == GD_AT_END:
                raise VmdkError("the footer also puts the grain directory at the end")
            header = footer
        if header["version"] not in (1, 2, 3):
            raise VmdkError(f"sparse extent version {header['version']}: not 1, 2 or 3")
        self.header = header
        self.grain = header["grain"] * SECTOR
        self.gtes = header["gtes"]
        self.size = header["capacity"] * SECTOR
        if not header["grain"] or header["grain"] & (header["grain"] - 1) or self.grain > MAX_GRAIN:
            raise VmdkError(f"grain size {header['grain']} sectors: not a power of two up to {MAX_GRAIN >> 20} MiB")
        if not 1 <= self.gtes <= 1 << 16:
            raise VmdkError(f"{self.gtes} entries in a grain table: impossible")
        self.compressed = bool(header["flags"] & FLAG_COMPRESSED)
        if self.compressed and header["compression"] != COMPRESSION_DEFLATE:
            raise VmdkError(f"grain compression {header['compression']}: only deflate (1) is defined")
        grains = -(-header["capacity"] // header["grain"])
        tables = -(-grains // self.gtes)
        if not 0 < tables <= MAX_GD_ENTRIES:
            raise VmdkError(f"a disk of {self.size} bytes needs {tables} grain tables: impossible")
        self.grains = grains
        self.descriptor = self._descriptor(header)
        self._check_not_delta()
        self.gd = self._directory(header["gd"], tables)
        self._tables: OrderedDict[int, array] = OrderedDict()   # by file sector: aliased entries share one copy
        self._table_limit = max(1, TABLE_CACHE_BYTES // (self.gtes * 4))
        self._decoded: OrderedDict[int, bytes] = OrderedDict()
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None   # written ranges, as a remote page blob has them: not worked out from grain tables yet

    def _read(self, offset: int, length: int) -> bytes:
        with self.lock:
            self.fh.seek(offset)
            data = self.fh.read(length)
        if len(data) < length:
            raise VmdkReadError(f"short read at byte {offset} of the VMDK")
        return data

    def _descriptor(self, header) -> dict:
        """The embedded descriptor's settings (createType, CID, parentCID, ...), or {} if there is none."""
        if not header["desc_off"] or not header["desc_size"]:
            return {}
        length = min(header["desc_size"] * SECTOR, MAX_DESCRIPTOR)
        if header["desc_off"] * SECTOR + length > self.file_size:
            return {}
        text = self._read(header["desc_off"] * SECTOR, length).split(b"\0", 1)[0].decode("utf-8", "replace")
        settings = {}
        for line in text.splitlines():
            if len(line) > MAX_DESCRIPTOR_LINE:   # no real setting is this long; never scan one (crafted input)
                continue
            key, equals, value = line.partition("=")
            key = key.strip()
            if equals and re.fullmatch(r"[A-Za-z0-9_.]+", key):
                settings[key] = value.strip().strip('"')
        return settings

    def _check_not_delta(self) -> None:
        parent = self.descriptor.get("parentCID", "ffffffff").lower()
        if parent != "ffffffff":
            hint = self.descriptor.get("parentFileNameHint", "")
            raise VmdkError(f"a VMware snapshot (delta) disk: its unwritten grains are its parent's"
                            f"{f' ({hint[:200]})' if hint else ''}, and parent chains are not read yet")

    def _directory(self, sector: int, tables: int) -> array:
        if sector * SECTOR + tables * 4 > self.file_size:
            raise VmdkError(f"the grain directory ({tables} entries at sector {sector}) runs past the end of the file")
        gd = array("I", self._read(sector * SECTOR, tables * 4))
        if gd.itemsize != 4:
            raise VmdkError("no 32-bit array type")
        if struct.pack("=I", 1) != struct.pack("<I", 1):
            gd.byteswap()
        return gd

    def _table(self, index: int) -> array | None:
        sector = self.gd[index]
        if sector == 0:
            return None
        table = self._tables.get(sector)
        if table is not None:
            self._tables.move_to_end(sector)
            return table
        if sector * SECTOR + self.gtes * 4 > self.file_size:
            raise VmdkReadError(f"grain table {index} (sector {sector}) runs past the end of the file")
        table = array("I", self._read(sector * SECTOR, self.gtes * 4))
        if struct.pack("=I", 1) != struct.pack("<I", 1):
            table.byteswap()
        self._tables[sector] = table
        while len(self._tables) > self._table_limit:
            self._tables.popitem(last=False)
        return table

    def grain_sector(self, number: int) -> int:
        """The grain's first sector in the file; 0: never written; 1: written as zeros."""
        table = self._table(number // self.gtes)
        return 0 if table is None else table[number % self.gtes]

    def _grain(self, number: int) -> bytes:
        """A compressed grain, decompressed (streamOptimized)."""
        data = self._decoded.get(number)
        if data is not None:
            self._decoded.move_to_end(number)
            return data
        sector = self.grain_sector(number)
        marker = self._read(sector * SECTOR, 12)
        lba, size = struct.unpack("<QI", marker)
        if lba != number * (self.grain // SECTOR):
            raise VmdkReadError(f"grain {number}: its marker names sector {lba}, not {number * (self.grain // SECTOR)}")
        if size > self.grain + 1024 or sector * SECTOR + 12 + size > self.file_size:
            raise VmdkReadError(f"grain {number}: a compressed size of {size} bytes is impossible")
        inflater = zlib.decompressobj()
        try:
            data = inflater.decompress(self._read(sector * SECTOR + 12, size), self.grain)
        except zlib.error as exc:
            raise VmdkReadError(f"grain {number} cannot be decompressed: {exc}") from None
        if len(data) < self.grain:
            if number != self.grains - 1:
                raise VmdkReadError(f"grain {number} decompresses to {len(data)} bytes, not {self.grain}")
            data = data.ljust(self.grain, b"\0")   # the last grain may be shorter than a whole grain
        self._decoded[number] = data
        while len(self._decoded) > GRAIN_CACHE:
            self._decoded.popitem(last=False)
        return data

    def grain_runs(self, offset: int, length: int):
        """(virtual offset, length, file offset or None for zeros) covering [offset, offset+length); for a compressed
        extent the file offset is ("grain", number)."""
        end = min(offset + length, self.size)
        while offset < end:
            number = offset // self.grain
            inside = offset - number * self.grain
            n = min(end - offset, self.grain - inside)
            sector = self.grain_sector(number)
            if sector in (0, 1):
                yield offset, n, None
            elif self.compressed:
                yield offset, n, ("grain", number, inside)
            else:
                if sector * SECTOR + inside + n > self.file_size:
                    raise VmdkReadError(f"grain {number} (sector {sector}) runs past the end of the file")
                yield offset, n, sector * SECTOR + inside
            offset += n

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        if pos < 0:
            raise OSError(errno.EINVAL, f"negative seek position {pos}")
        self.pos = pos
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        for voff, n, where in self.grain_runs(self.pos, want):
            at = voff - self.pos
            if where is None:
                buffer[at:at + n] = bytes(n)
            elif isinstance(where, tuple):
                _, number, inside = where
                buffer[at:at + n] = self._grain(number)[inside:inside + n]
            else:
                buffer[at:at + n] = self._read(where, n)
            done = at + n
        self.pos += done
        return done

    def prefetch_ranges(self, ranges, progress=None) -> int:
        if not hasattr(self.fh, "prefetch_ranges"):
            return 0
        own = []
        for offset, length in ranges:
            for _voff, n, where in self.grain_runs(offset, length):
                if isinstance(where, int):
                    own.append((where, n))
                elif isinstance(where, tuple):    # a compressed grain: its marker and at most a grain of data
                    sector = self.grain_sector(where[1])
                    own.append((sector * SECTOR, min(self.grain + 12, self.file_size - sector * SECTOR)))
        return self.fh.prefetch_ranges(own, progress) if own else 0

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        kind = self.descriptor.get("createType") or ("streamOptimized" if self.compressed else "sparse")
        notes = []
        if self.compressed:
            notes.append("deflate-compressed grains")
        if self.header["unclean"]:
            notes.append("not closed cleanly (uncleanShutdown set)")
        return (f"VMDK, {kind}, {self.size / 2**30:.2f} GiB, {self.grain >> 10} KiB grains"
                + (f"; {', '.join(notes)}" if notes else ""))

    def close(self):
        try:
            self.fh.close()
        finally:
            super().close()
