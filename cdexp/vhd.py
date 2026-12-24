"""Dynamic and differencing VHDs (Virtual Hard Disk v1): the disk inside, read on demand. Written from Microsoft's
"Virtual Hard Disk Image Format Specification" (version 1.0, 2006), published under the Microsoft Open
Specification Promise. A fixed VHD is the raw disk plus a 512-byte footer and needs none of this.

All fields are big-endian. The 512-byte footer ("conectix") is at the end of the file, with a copy at offset 0
for dynamic and differencing disks; its disk type is 2 fixed, 3 dynamic, 4 differencing, and its data offset
points at the 1 KiB dynamic header ("cxsparse"). That header gives the block size (2 MiB by default) and the block
allocation table: one 32-bit sector number per block, 0xFFFFFFFF for a block not in the file. An allocated block
is a sector bitmap (one bit per 512-byte sector, most significant bit first, padded to a whole sector) followed
by the data. In a dynamic disk an unallocated block reads as zeros; in a differencing disk the parent has it, and
for an allocated block the bitmap says, per sector, whether this file (1) or the parent (0) has it.

A differencing disk's header names its parent: the parent's unique ID and locators (W2ru: a relative Windows
path, W2ku: an absolute one, UTF-16LE). The parent is found from the relative path (a local file, or a sibling
of a URL) or given explicitly as `chain:CHILD+PARENT[+...]`; its footer's unique ID must match.
"""

from __future__ import annotations

import errno
import io
import os
import struct
import sys
import threading
import uuid
from array import array
from posixpath import dirname, join, normpath
from urllib.parse import urlsplit, urlunsplit

from .blob import RemoteError
from .unread import answered

FOOTER = 512
SECTOR = 512
FIXED, DYNAMIC, DIFFERENCING = 2, 3, 4
UNALLOCATED = 0xFFFFFFFF


class VhdError(Exception):
    pass


class VhdReadError(VhdError, OSError):
    """A read past the end of the VHD file: an OSError too, so file system walkers treat it as one bad block."""


LOCATOR_MAX = 32768   # characters of a locator path kept (Windows paths stop at 32,767)


def clip(text: str, limit: int = 300) -> str:
    """Evidence text (a locator path, a nested error) cut short for a message."""
    return text if len(text) <= limit else text[:limit] + f"... ({len(text) - limit} more characters)"


def relative_candidate(source: str, rel: str) -> str | None:
    """The parent path a locator's relative path names beside `source` (a local file or a URL, keeping its query),
    or None when it is not relative (an absolute or drive path) or the source has no folder to resolve it in."""
    rel = rel.replace("\\", "/")
    if not rel or rel.startswith("/") or (len(rel) > 1 and rel[1] == ":"):
        return None
    if source.startswith(("http://", "https://")):
        parts = urlsplit(source)
        return urlunsplit(parts._replace(path=normpath(join(dirname(parts.path), rel))))
    if "://" in source:    # gcp://, ebs://: no folder of sibling files
        return None
    return os.path.normpath(os.path.join(os.path.dirname(source), rel))    # a Windows path's folder too


def file_name(path: str) -> str | None:
    """The last part of a locator path, Windows or POSIX: a plain file name, or None (".", "..", a drive, empty)."""
    name = path.replace("\\", "/").rstrip("/").rpartition("/")[2]
    return name if name and name not in (".", "..") and ":" not in name and "\0" not in name else None


def in_folder(folder: str, name: str) -> str:
    """The file `name` in `folder`: a local folder, or a URL's folder (its query kept, as for a blob's SAS)."""
    if folder.startswith(("http://", "https://")):
        parts = urlsplit(folder)
        return urlunsplit(parts._replace(path=parts.path.rstrip("/") + "/" + name))
    return os.path.join(folder, name)


def parent_search(source: str, relative: str | None, paths, folders=()) -> list[str]:
    """Where a differencing disk's parent may be, in order: where its relative locator points (beside `source`),
    then the file name of each locator path beside `source`, then that name in each of `folders` (parents:). Only
    file names are taken from absolute paths, never the paths: they name the machine the disk came from."""
    out = []
    if relative and source:
        out.append(relative_candidate(source, relative))
    names = [n for n in (file_name(p) for p in paths if p) if n]
    for name in dict.fromkeys(names):
        if source:
            out.append(relative_candidate(source, name))   # None for ebs:// and gcp://, which have no folder
        out.extend(in_folder(folder, name) for folder in folders)
    return [c for c in dict.fromkeys(out) if c]


def _checksum_ok(raw: bytes, at: int) -> bool:
    stored, = struct.unpack_from(">I", raw, at)
    total = sum(raw) - sum(raw[at:at + 4])
    return (~total) & 0xFFFFFFFF == stored


def _start_copy(fh, size: int) -> bytes | None:
    """The copy of the footer a dynamic or differencing VHD keeps at its start, when everything around it agrees: its
    checksum, its reserved bytes all zero (so the sector is no boot sector and holds no partition table), and the
    dynamic header it leads to, with a checksum of its own and a block table inside the file. A raw disk whose first
    sector merely looks like a footer is not opened as something else on that sector's word."""
    fh.seek(0)
    copy = fh.read(FOOTER)
    if len(copy) < FOOTER or copy[:8] != b"conectix" or not _checksum_ok(copy, 64) or any(copy[85:]):
        return None
    at, kind = struct.unpack_from(">Q", copy, 16)[0], struct.unpack_from(">I", copy, 60)[0]
    if kind not in (DYNAMIC, DIFFERENCING) or not FOOTER <= at <= size - 1024:
        return None
    fh.seek(at)
    header = fh.read(1024)
    if len(header) < 1024 or header[:8] != b"cxsparse" or not _checksum_ok(header, 36):
        return None
    table, entries = struct.unpack_from(">Q", header, 16)[0], struct.unpack_from(">I", header, 28)[0]
    return copy if entries and FOOTER <= table and table + 4 * entries <= size else None


@answered()
def sparse_type(fh) -> int | None:
    """DYNAMIC or DIFFERENCING if the file ends in a VHD footer of that type, or has lost its end (a file cut short)
    and starts with the copy such a VHD keeps there (_start_copy); else None."""
    try:
        fh.seek(0, io.SEEK_END)
        size = fh.tell()
        if size < 3 * FOOTER:
            return None
        fh.seek(size - FOOTER)
        footer = fh.read(FOOTER)
        if footer[:8] != b"conectix":
            footer = _start_copy(fh, size)
            if footer is None:
                return None
    except RemoteError:
        raise                 # the source did not answer: not a "no" (an E01 was opened as a raw disk)
    except OSError:
        return None
    kind, = struct.unpack_from(">I", footer, 60)
    if kind not in (DYNAMIC, DIFFERENCING):
        return None
    from .archive.tail import foreign_trailer

    return kind if foreign_trailer(fh) is None else None        # not a disk whose last file is a VHD


class VhdDisk(io.RawIOBase):
    """The virtual disk inside a dynamic or differencing VHD, as a seekable file object."""

    def __init__(self, fh, source: str = "", opener=None, parent=None, search=()):
        self.fh = fh
        self.source = source
        self.search = tuple(search)   # folders to look for the parent in too (parents:)
        self.parent = None
        self.footer_problem = ""
        self.lock = threading.Lock()
        fh.seek(0, io.SEEK_END)
        self.file_size = fh.tell()
        footer = self._read(self.file_size - FOOTER, FOOTER)
        self.footer_at_end = footer[:8] == b"conectix"
        if not self.footer_at_end or not _checksum_ok(footer, 64):
            copy = _start_copy(fh, self.file_size)  # the copy at the start, if the end was damaged or cut off
            if copy is None and not self.footer_at_end:
                raise VhdError("no VHD footer (conectix)")
            if copy is not None:
                footer = copy
                self.footer_problem = ("; the end of the file holds no footer (cut short, or damaged)"
                                       if not self.footer_at_end else "; the footer at the end fails its checksum") + \
                    ": opened as a VHD by the copy at byte 0, and a block past the end is an error; raw:PATH opens " \
                    "the file's own bytes instead"
        self.footer_checksum_ok = _checksum_ok(footer, 64)
        header_offset, = struct.unpack_from(">Q", footer, 16)
        self.size, = struct.unpack_from(">Q", footer, 48)
        self.disk_type, = struct.unpack_from(">I", footer, 60)
        self.unique_id = str(uuid.UUID(bytes=footer[68:84]))
        self.creator = footer[28:32].decode("latin-1").strip("\0 ")
        if self.disk_type not in (DYNAMIC, DIFFERENCING):
            raise VhdError(f"disk type {self.disk_type}: not a dynamic or differencing VHD")
        header = self._read(header_offset, 1024)
        if header[:8] != b"cxsparse":
            raise VhdError("no dynamic disk header (cxsparse)")
        self.header_checksum_ok = _checksum_ok(header, 36)
        table_offset, = struct.unpack_from(">Q", header, 16)
        entries, self.block_size = struct.unpack_from(">II", header, 28)
        if not self.block_size or self.block_size % SECTOR or self.block_size & (self.block_size - 1):
            raise VhdError(f"block size {self.block_size}: not a power of two of whole sectors")
        if entries * self.block_size < self.size:
            raise VhdError("the block table is smaller than the disk")
        if table_offset + entries * 4 > self.file_size:
            raise VhdError(f"the block table ({entries} entries at byte {table_offset}) runs past the end of the file")
        self.bat = array("I", self._read(table_offset, entries * 4))   # an array: 4 bytes an entry, not a tuple of ints
        if sys.byteorder == "little":
            self.bat.byteswap()
        self.bitmap_size = -(-(self.block_size // SECTOR // 8) // SECTOR) * SECTOR
        self.parent_id = str(uuid.UUID(bytes=header[40:56]))
        self.parent_name = header[64:576].decode("utf-16-be", "replace").split("\0")[0]
        self.locators = {}
        for i in range(8):
            code, _space, length, _r, offset = struct.unpack_from(">4sIIIQ", header, 576 + 24 * i)
            if code.strip(b"\0") and length and offset + length <= self.file_size:
                text = self._read(offset, length)
                encoding = "utf-16-le" if code in (b"W2ru", b"W2ku") else "utf-8"
                self.locators[code.decode("latin-1")] = text.decode(encoding, "replace").split("\0")[0][:LOCATOR_MAX]
        self.parent = parent
        if self.disk_type == DIFFERENCING and parent is None:
            if opener is None:
                raise VhdError("a differencing VHD: its parent is needed (give it as chain:CHILD+PARENT)")
            if self.footer_problem:     # never another file opened on the word of the start of this one
                raise VhdError("a differencing VHD by the footer's copy at byte 0 alone, its end cut off or damaged: its "
                               "parent is not looked for from that; give it as chain:CHILD+PARENT, or open the file's "
                               "own bytes as raw:PATH")
            self.parent = self._open_parent(opener)
        if self.parent is not None:
            theirs = getattr(self.parent, "unique_id", None)
            if theirs != self.parent_id:
                raise VhdError(f"the parent's unique ID {theirs} is not the {self.parent_id} this child names: "
                               "not its parent (or the parent was replaced)")
            if self.parent.size < self.size:
                raise VhdError("the parent is smaller than the child")
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None
        self._bitmaps: dict[int, bytes] = {}

    def _read(self, offset: int, length: int) -> bytes:
        with self.lock:
            self.fh.seek(offset)
            data = self.fh.read(length)
        if len(data) < length:
            raise VhdReadError(f"short read at byte {offset} of the VHD")
        return data

    def parent_candidates(self) -> list[str]:
        return parent_search(self.source, self.locators.get("W2ru"),
                             [*self.locators.values(), self.parent_name], self.search)

    def _open_parent(self, opener):
        errors = []
        for candidate in self.parent_candidates():
            try:
                return opener(candidate)
            except Exception as exc:  # noqa: BLE001 (any reason a candidate fails is reported)
                errors.append(f"{clip(candidate)}: {clip(str(exc), 2000)}")
        names = ", ".join(f"{k}={clip(v)}" for k, v in self.locators.items()) or clip(self.parent_name) or "no path"
        raise VhdError("a differencing VHD whose parent could not be opened (" + ("; ".join(errors) or
                       "no relative path") + f"); it names {names}; give a folder to look in as parents:DIR#CHILD, "
                       "or the parent itself as chain:CHILD+PARENT")

    def _bitmap(self, block: int, sector_offset: int) -> bytes:
        bitmap = self._bitmaps.get(block)
        if bitmap is None:
            bitmap = self._read(sector_offset * SECTOR, self.bitmap_size)
            self._bitmaps[block] = bitmap
        return bitmap

    def block_runs(self, offset: int, length: int):
        """(virtual offset, length, file offset, None for zeros, or "parent") covering [offset, offset+length)."""
        end = min(offset + length, self.size)
        while offset < end:
            block = offset // self.block_size
            inside = offset - block * self.block_size
            n = min(end - offset, self.block_size - inside)
            entry = self.bat[block] if block < len(self.bat) else UNALLOCATED
            if entry == UNALLOCATED:
                yield offset, n, "parent" if self.parent is not None else None
            else:
                data = entry * SECTOR + self.bitmap_size
                if self.parent is None:
                    yield offset, n, data + inside
                else:
                    bitmap = self._bitmap(block, entry)
                    pos = 0
                    while pos < n:                         # runs of sectors with the same owner
                        s = (inside + pos) // SECTOR
                        here = bitmap[s // 8] >> (7 - s % 8) & 1
                        m = min(n - pos, (s + 1) * SECTOR - (inside + pos))
                        while pos + m < n:
                            t = (inside + pos + m) // SECTOR
                            if (bitmap[t // 8] >> (7 - t % 8) & 1) != here:
                                break
                            m = min(n - pos, m + SECTOR)
                        yield offset + pos, m, (data + inside + pos) if here else "parent"
                        pos += m
            offset += n

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) may hold data (sparse.data_ranges): the blocks stored in this file, and
        what a differencing disk's parent holds for the rest. A block never written reads as zeros."""
        from .sparse import data_ranges, in_file, joined

        out: list[tuple[int, int]] = []
        for voff, n, where in self.block_runs(offset, length):
            if where == "parent":
                for run in data_ranges(self.parent, voff, n):
                    joined(out, *run)
            elif where is not None:
                in_file(out, self.fh, voff, n, where)   # joined as they come: a partly present block's runs stay few
        if offset + length > self.size:                 # past the disk's end: a read there comes up short, and says so
            joined(out, max(offset, self.size), offset + length - max(offset, self.size))
        return out

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        if pos < 0:     # as a real file does: block -1 would be the BAT's last entry
            raise OSError(errno.EINVAL, f"negative seek position {pos}")
        self.pos = pos
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        for voff, n, where in self.block_runs(self.pos, want):
            at = voff - self.pos
            if where is None:
                buffer[at:at + n] = bytes(n)
            elif where == "parent":
                self.parent.seek(voff)
                data = self.parent.read(n)
                buffer[at:at + len(data)] = data
                if len(data) < n:
                    buffer[at + len(data):at + n] = bytes(n - len(data))
            else:
                buffer[at:at + n] = self._read(where, n)
            done = at + n
        self.pos += done
        return done

    def prefetch_ranges(self, ranges, progress=None) -> int:
        own, parent = [], []
        for offset, length in ranges:
            for voff, n, where in self.block_runs(offset, length):
                if where == "parent":
                    parent.append((voff, n))
                elif where is not None:
                    own.append((where, n))
        fetched = self.fh.prefetch_ranges(own, progress) if own and hasattr(self.fh, "prefetch_ranges") else 0
        if parent and self.parent is not None and hasattr(self.parent, "prefetch_ranges"):
            fetched += self.parent.prefetch_ranges(parent, progress)
        return fetched

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def kind(self) -> str:
        return "differencing" if self.disk_type == DIFFERENCING else "dynamic"

    def describe(self) -> str:
        depth, parent = 0, self.parent
        while parent is not None:
            depth += 1
            parent = getattr(parent, "parent", None)
        bad = [n for n, ok in (("footer", self.footer_checksum_ok), ("header", self.header_checksum_ok)) if not ok]
        return (f"VHD, {self.kind()}, {self.size / 2**30:.2f} GiB, {self.block_size >> 10} KiB blocks"
                + (f", {depth} parent{'s' if depth > 1 else ''}" if depth else "")
                + (f"; {' and '.join(bad)} checksum wrong" if bad else "") + self.footer_problem)

    def close(self):
        try:
            self.fh.close()
            if self.parent is not None:
                self.parent.close()
        finally:
            super().close()
