"""VMware VMDK sparse extents: the disk inside a monolithicSparse or streamOptimized .vmdk, as a seekable file object.

Written from VMware's "Virtual Disk Format 5.0" specification. A sparse extent starts with a 512-byte header ("KDMV")
and stores the disk in grains (usually 64 KiB) found through a grain directory and grain tables of 32-bit sector
numbers. A grain table entry of 0 is a grain never written (zeros); 1 is a grain written as zeros.

- monolithicSparse (and each extent of twoGbMaxExtentSparse): grains stored as they are.
- streamOptimized (OVA/OVF exports): each grain deflate-compressed behind a 12-byte marker (its first sector and the
  compressed size); the header at the start may say the grain directory is at the end (GD_AT_END), and the real
  header is then the footer, 1024 bytes before the end of the file.

A disk can also be a descriptor file ("# Disk DescriptorFile") naming separate extent files beside it, in order:
FLAT (raw bytes from a sector offset in the file), SPARSE (a sparse extent as above) or ZERO (no file). A snapshot
(delta) disk names its parent (parentFileNameHint, and parentCID, which must be the parent's CID): a grain it never
wrote (table entry 0) is the parent's, one written as zeros (1) is zeros. The parent is found as a differencing
VHD's is (beside the child, or in a folder given with parents:), and checked, never assumed: a delta disk whose
parent is missing or not the one it names is refused, never read as zeros. VMFS extents (ESXi's -flat files are
FLAT; its -delta and -sesparse snapshot formats are not), and RDM disks are not read.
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


EXTENT_LINE = re.compile(r'(RW|RDONLY|NOACCESS)\s+(\d{1,16})\s+([A-Z]+)(?:\s+"([^"]{1,1024})"(?:\s+(\d{1,16}))?)?\s*')
MAX_EXTENTS = 4096
MAX_EXTENT_FILES = 2048             # distinct files: a 4 TB twoGbMaxExtent disk has 2048


def parse_descriptor(text: str) -> tuple[dict, list[tuple[int, str, str | None, int]]]:
    """A descriptor's settings (CID, parentCID, createType, parentFileNameHint, ...) and its extents, each (sectors,
    type, file name or None, sector offset in that file)."""
    settings, extents = {}, []
    for line in text.splitlines():
        if len(line) > MAX_DESCRIPTOR_LINE:
            continue
        line = line.strip()
        m = EXTENT_LINE.fullmatch(line)
        if m:
            if len(extents) >= MAX_EXTENTS:
                raise VmdkError(f"more than {MAX_EXTENTS} extents")
            extents.append((int(m[2]), m[3], m[4], int(m[5] or 0)))
            continue
        key, equals, value = line.partition("=")
        key = key.strip()
        if equals and re.fullmatch(r"[A-Za-z0-9_.]+", key):
            settings[key] = value.strip().strip('"')
    return settings, extents


def _cid(settings: dict) -> str:
    return settings.get("CID", "").lower()


def _check_parent(settings: dict, parent) -> None:
    """A delta disk's parent must be the one it names: its CID is the child's parentCID."""
    wanted, theirs = settings.get("parentCID", "ffffffff").lower(), getattr(parent, "cid", "")
    if theirs != wanted:
        raise VmdkError(f"the parent's CID {theirs or 'none'} is not the {wanted} this snapshot names: not its parent "
                        f"(or the parent was changed after the snapshot was taken)")


def _find_parent(settings: dict, source: str, opener, search=()):
    from .blob import scrub
    from .vhd import clip, parent_search

    hint = settings.get("parentFileNameHint", "")
    if opener is None:
        raise VmdkError("a VMware snapshot (delta) disk: its parent is needed")
    errors = []
    for candidate in parent_search(source, hint, [hint], search):
        try:
            return opener(candidate)
        except Exception as exc:  # noqa: BLE001 (any reason a candidate fails is reported)
            errors.append(f"{clip(scrub(candidate), 200)}: {clip(scrub(str(exc)), 500)}")
    raise VmdkError(f"a VMware snapshot (delta) disk whose parent could not be opened ({'; '.join(errors) or 'no '
                    f'name for it'}); it names {clip(hint, 200)!r}; give a folder to look in as parents:DIR#CHILD")


class VmdkDisk(io.RawIOBase):
    """The virtual disk inside a sparse VMDK extent (monolithicSparse or streamOptimized). A snapshot's unwritten
    grains come from `parent` (opened with `opener` when not given), or, for an extent of a composite disk, from
    `below(offset, length)`."""

    def __init__(self, fh, source: str = "", opener=None, parent=None, search=(), below=None,
                 table_bytes: int = TABLE_CACHE_BYTES):
        self.fh = fh
        self.source = source
        self.parent, self.below = parent, below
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
        self.cid = _cid(self.descriptor)
        if self.descriptor.get("parentCID", "ffffffff").lower() != "ffffffff" and below is None:
            opened = self.parent is None
            if opened:
                self.parent = _find_parent(self.descriptor, source, opener, search)
            try:
                _check_parent(self.descriptor, self.parent)
                if self.parent.size < self.size:
                    raise VmdkError("the parent is smaller than the snapshot")
            except VmdkError:
                if opened:
                    self.parent.close()
                raise
            self.below = self._from_parent
        self.gd = self._directory(header["gd"], tables)
        self._tables: OrderedDict[int, array] = OrderedDict()   # by file sector: aliased entries share one copy
        self._table_limit = max(1, table_bytes // (self.gtes * 4))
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

    def _from_parent(self, offset: int, length: int) -> bytes:
        with self.lock:
            self.parent.seek(offset)
            data = self.parent.read(length)
        return data.ljust(length, b"\0")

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
        if not inflater.eof:   # the zlib truncation audit (2026-10-24): its stream must end, its Adler-32 checked
            if inflater.unconsumed_tail:
                raise VmdkReadError(f"grain {number} decompresses to more than a grain ({self.grain} bytes)")
            raise VmdkReadError(f"grain {number} is cut short: its compressed stream does not end")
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
            if sector == 0 and self.below is not None:
                yield offset, n, "below"                # never written here: the parent's
            elif sector in (0, 1):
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
            elif where == "below":
                buffer[at:at + n] = self.below(voff, n)
            elif isinstance(where, tuple):
                _, number, inside = where
                buffer[at:at + n] = self._grain(number)[inside:inside + n]
            else:
                buffer[at:at + n] = self._read(where, n)
            done = at + n
        self.pos += done
        return done

    def data_ranges(self, offset: int, length: int, below=None) -> list[tuple[int, int]]:
        """What of [offset, offset + length) may hold data (sparse.data_ranges), from the grain tables: grains stored
        here, and what lies below where a snapshot leaves a grain to it (`below(offset, length)`, a composite's for
        its extents; else the parent's). A grain never written with nothing below, or written as zeros, reads as
        zeros. Tables that cannot be read give the whole piece (the read then says why)."""
        from .sparse import data_ranges, in_file, joined

        out: list[tuple[int, int]] = []
        try:
            for voff, n, where in self.grain_runs(offset, length):
                if where == "below":
                    found = below(voff, n) if below is not None else (
                        data_ranges(self.parent, voff, n) if self.parent is not None else [(voff, n)])
                    for run in found:
                        joined(out, *run)
                elif isinstance(where, int):
                    in_file(out, self.fh, voff, n, where)
                elif where is not None:
                    joined(out, voff, n)
        except (VmdkError, OSError, struct.error):
            return [(offset, length)]
        if offset + length > self.size:
            joined(out, max(offset, self.size), offset + length - max(offset, self.size))
        return out

    def allocated_ranges(self) -> list[tuple[int, int]] | None:
        """The virtual ranges this extent (or, for a snapshot, its parent) holds grains for; not grains written as
        zeros. None when what lies below cannot tell."""
        from .seeking import intersect_ranges, merge_ranges, parent_ranges

        own, below = [], []
        for number in range(self.grains):
            start = number * self.grain
            sector = self.grain_sector(number)
            span = (start, min(start + self.grain, self.size))
            if sector > 1:
                own.append(span)
            elif sector == 0:
                below.append(span)
        if self.below is None:
            return merge_ranges(own)
        if self.parent is None:
            return None                         # an extent of a composite: the composite unites its parent
        inherited = parent_ranges(self.parent, self.size)
        if inherited is None:
            return None
        clipped = intersect_ranges(merge_ranges(inherited), merge_ranges(below))     # linear (security review)
        return merge_ranges(own, clipped)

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
        if self.parent is not None:
            notes.append(f"a snapshot of {self.descriptor.get('parentFileNameHint', 'its parent')[:200]!r} "
                         f"({self.parent.describe()})")
        if self.compressed:
            notes.append("deflate-compressed grains")
        if self.header["unclean"]:
            notes.append("not closed cleanly (uncleanShutdown set)")
        return (f"VMDK, {kind}, {self.size / 2**30:.2f} GiB, {self.grain >> 10} KiB grains"
                + (f"; {', '.join(notes)}" if notes else ""))

    def close(self):
        try:
            self.fh.close()
            if self.parent is not None:
                self.parent.close()
        finally:
            super().close()


class VmdkComposite(io.RawIOBase):
    """A disk a descriptor file assembles from extent files beside it (monolithicFlat, twoGbMaxExtent*, and their
    snapshots). `open_file(name)` opens an extent named in the descriptor (by file name only, beside the descriptor);
    `opener` opens a snapshot's parent disk."""

    def __init__(self, text: str, source: str, open_file, opener=None, parent=None, search=()):
        self.source = source
        self.settings, extents = parse_descriptor(text)
        if not extents:
            raise VmdkError("a descriptor that names no extents")
        self.cid = _cid(self.settings)
        self.parent = None
        self.files = []
        if self.settings.get("parentCID", "ffffffff").lower() != "ffffffff":
            self.parent = parent if parent is not None else _find_parent(self.settings, source, opener, search)
            try:
                _check_parent(self.settings, self.parent)
            except VmdkError:
                if parent is None:
                    self.parent.close()
                raise
        self.extents: list[tuple[int, int, str, object, int]] = []    # (start, length, type, file or disk, offset)
        opened: dict[str, object] = {}              # each distinct extent file once, however often it is named
        sparse = sum(1 for _, kind, _, _ in extents if kind == "SPARSE")
        table_bytes = max(1 << 20, TABLE_CACHE_BYTES // max(1, sparse))   # one budget shared by the extents

        def open_once(name: str):
            if name not in opened:
                if len(opened) >= MAX_EXTENT_FILES:
                    raise VmdkError(f"more than {MAX_EXTENT_FILES} extent files")
                opened[name] = open_file(name)
                self.files.append(opened[name])
            return opened[name]

        start = 0
        try:
            for sectors, kind, name, offset in extents:
                length = sectors * SECTOR
                if kind == "ZERO":
                    self.extents.append((start, length, kind, None, 0))
                elif kind in ("FLAT", "VMFS"):
                    fh = open_once(name or "")
                    self.extents.append((start, length, "FLAT", fh, offset * SECTOR))
                elif kind == "SPARSE":
                    fh = open_once(name or "")
                    below = self._below(start) if self.parent is not None else None
                    disk = VmdkDisk(fh, name or "", below=below, table_bytes=table_bytes)
                    if disk.size < length:
                        raise VmdkError(f"the sparse extent {name!r} holds {disk.size} bytes, not {length}")
                    self.extents.append((start, length, kind, disk, 0))
                else:
                    raise VmdkError(f"{kind} extents ({name!r}) are not read")
                start += length
        except Exception:
            self.close()
            raise
        self.size = start
        if self.parent is not None and self.parent.size < self.size:
            raise VmdkError("the parent is smaller than the snapshot")
        self.lock = threading.Lock()
        self.pos = 0
        self.cache_path = None
        self.allocated = None

    def _below(self, start: int):
        def read(offset: int, length: int) -> bytes:
            self.parent.seek(start + offset)
            return self.parent.read(length).ljust(length, b"\0")
        return read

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
        while done < want:
            here = self.pos + done
            for start, length, kind, target, offset in self.extents:
                if start <= here < start + length:
                    break
            else:
                break
            n = min(want - done, start + length - here)
            if kind == "ZERO":
                data = bytes(n)
            elif kind == "FLAT":
                with self.lock:
                    target.seek(offset + here - start)
                    data = target.read(n)
                if len(data) < n:
                    raise VmdkReadError(f"the flat extent ends before byte {offset + here - start + n}")
            else:
                target.seek(here - start)
                data = target.read(n)
            buffer[done:done + n] = data
            done += n
        self.pos += done
        return done

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) may hold data (sparse.data_ranges), extent by extent: a ZERO extent
        none, a flat one what its file stores, a sparse one its grains (and the parent's where it leaves them)."""
        from .sparse import data_ranges, in_file, joined

        out: list[tuple[int, int]] = []
        end = offset + length
        for start, size, kind, target, at in self.extents:
            first, last = max(offset, start), min(end, start + size)
            if first >= last:
                continue
            if kind == "FLAT":
                found = [(a - at + start, n) for a, n in data_ranges(target, at + first - start, last - first)]
            elif kind == "SPARSE":
                below = None
                if self.parent is not None:
                    def below(o, n, start=start):
                        return [(a - start, m) for a, m in data_ranges(self.parent, start + o, n)]
                found = [(a + start, n) for a, n in target.data_ranges(first - start, last - first, below)]
            else:
                found = []
            for run in found:
                joined(out, *run)
        if end > self.size:
            joined(out, max(offset, self.size), end - max(offset, self.size))
        return out

    def allocated_ranges(self) -> list[tuple[int, int]] | None:
        """Written ranges: flat extents whole, sparse extents' grains, with the parent's where a snapshot leaves
        grains to it; None when a part cannot tell."""
        from .seeking import intersect_ranges, merge_ranges, parent_ranges

        own, below = [], []
        for start, length, kind, target, _ in self.extents:
            if kind == "FLAT":
                own.append((start, start + length))
            elif kind == "SPARSE":
                found = target.allocated_ranges() if target.below is None else None
                if target.below is None:
                    own.extend((start + a, start + b) for a, b in found or [])
                else:
                    for number in range(target.grains):
                        sector = target.grain_sector(number)
                        span = (start + number * target.grain, start + min((number + 1) * target.grain, length))
                        (own if sector > 1 else below if sector == 0 else []).append(span)
        inherited = parent_ranges(self.parent, self.size) if self.parent is not None else []
        if inherited is None:
            return None
        clipped = intersect_ranges(merge_ranges(inherited), merge_ranges(below))     # linear (security review)
        return merge_ranges(own, clipped)

    @property
    def stats(self):
        return getattr(self.files[0], "stats", None) if self.files else None

    def describe(self) -> str:
        kinds = sorted({k for _, _, k, _, _ in self.extents})
        text = (f"VMDK, {self.settings.get('createType', 'descriptor')}, {self.size / 2**30:.2f} GiB, "
                f"{len(self.extents)} extent(s) ({', '.join(kinds)})")
        if self.parent is not None:
            text += (f"; a snapshot of {self.settings.get('parentFileNameHint', 'its parent')[:200]!r} "
                     f"({self.parent.describe()})")
        return text

    def close(self):
        # also from IOBase.__del__ after an __init__ that failed before the files were opened (a warning in the
        # full suite of 2026-11-20): nothing to close then
        for fh in getattr(self, "files", ()):
            try:
                fh.close()
            except Exception:
                pass
        if getattr(self, "parent", None) is not None:
            try:
                self.parent.close()
            except Exception:
                pass
        super().close()
