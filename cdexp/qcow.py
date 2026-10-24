"""QEMU disk images (qcow2, versions 2 and 3): the disk inside, as a seekable file object.

Written from QEMU's published description of the format (docs/interop/qcow2.txt in QEMU's source) and checked
against qemu-img on images it and qemu-io made. The header (big-endian, "QFI\\xfb") gives the cluster size, the
virtual size and the L1 table; each L1 entry points to an L2 table, whose entries locate each cluster: a host offset
(bits 9-55), the "reads as zeros" flag (bit 0, version 3), or for a compressed cluster (bit 62) an offset and a
sector count packed together, its bytes raw deflate (zlib) or zstd (compression type 1, version 3). A cluster with
no offset and no zero flag is unallocated: it reads from the backing file the header names (another qcow2, or a raw
file when its format extension says raw), or as zeros when there is none. Internal snapshots are listed; the
current state is what is read.

The backing file is found as a differencing VHD's parent is (beside the image, or in a folder given with parents:),
a raw one by its file name only, never a path the image names, and must be there: an image whose backing file is missing is refused, never read as zeros. Zstandard-compressed
clusters are read as one frame each (zstdframe.py). Not read: encrypted images (AES or LUKS), external data files and
extended L2 entries (subclusters); each is refused by name.
"""

from __future__ import annotations

import errno
import io
import struct
import threading
import zlib
from collections import OrderedDict

MAGIC = b"QFI\xfb"
L1_MASK = 0x00FFFFFFFFFFFE00
COMPRESSED = 1 << 62
ZERO_FLAG = 1
INCOMPAT_DIRTY, INCOMPAT_CORRUPT, INCOMPAT_DATA_FILE, INCOMPAT_COMPRESSION, INCOMPAT_EXTENDED_L2 = 1, 2, 4, 8, 16
EXT_END, EXT_BACKING_FORMAT, EXT_FEATURES, EXT_DATA_FILE, EXT_CRYPTO = 0, 0xE2792ACA, 0x6803F857, 0x44415441, 0x0537BE77
MAX_L1 = 1 << 24
MAX_SIZE = 1 << 56
MAX_BACKING_NAME = 1023
MAX_SNAPSHOTS = 65536
TABLE_CACHE = 256
CLUSTER_CACHE = 64


class QcowError(Exception):
    pass


class QcowReadError(QcowError, OSError):
    pass


def is_qcow(fh) -> bool:
    try:
        fh.seek(0)
        return fh.read(4) == MAGIC
    except OSError:
        return False


class QcowDisk(io.RawIOBase):
    """The disk inside a qcow2 image. A backing file is opened with `opener` (another image) or `open_raw` (a raw
    file), unless given as `parent`."""

    def __init__(self, fh, source: str = "", opener=None, open_raw=None, parent=None, search=()):
        self.fh, self.source = fh, source
        self.lock = threading.Lock()
        fh.seek(0, io.SEEK_END)
        self.file_size = fh.tell()
        head = self._read(0, 104)
        (magic, version, backing_at, backing_size, cluster_bits, size, crypt, l1_size, l1_at, _rc_at, _rc_clusters,
         snapshots, snapshots_at) = struct.unpack_from(">4sIQIIQIIQQIIQ", head, 0)
        if magic != MAGIC:
            raise QcowError("not a qcow image")
        if version not in (2, 3):
            raise QcowError(f"qcow version {version}: only 2 and 3 are read (version 1 is the old qcow format)")
        if not 9 <= cluster_bits <= 21:
            raise QcowError(f"clusters of 2 ** {cluster_bits} bytes: qcow2's are 512 bytes to 2 MiB")
        if crypt:
            raise QcowError(f"an encrypted qcow2 image ({'AES' if crypt == 1 else 'LUKS'}): not read")
        if size > MAX_SIZE:
            raise QcowError(f"a virtual size of {size} bytes is past what this reads")
        self.version, self.cluster_bits, self.cluster = version, cluster_bits, 1 << cluster_bits
        self.size, self.compression = size, 0
        incompatible, header_length = 0, 72
        if version == 3:
            incompatible, = struct.unpack_from(">Q", head, 72)
            header_length, = struct.unpack_from(">I", head, 100)
            if header_length > 104:
                self.compression = self._read(104, 1)[0]
            if incompatible & INCOMPAT_EXTENDED_L2:
                raise QcowError("extended L2 entries (subclusters): not read")
            if incompatible & INCOMPAT_DATA_FILE:
                raise QcowError("its data is in an external data file: not read")
            if incompatible & INCOMPAT_CORRUPT:
                raise QcowError("QEMU marked this image corrupt: not read")
            if incompatible & ~(INCOMPAT_DIRTY | INCOMPAT_COMPRESSION):
                raise QcowError(f"incompatible features {incompatible:#x} this does not know")
        self.dirty = bool(incompatible & INCOMPAT_DIRTY)
        self.backing_format = None
        self._extensions(header_length, backing_at)
        # L1 table
        entries = -(-size // (self.cluster * (self.cluster // 8))) if size else 0
        if l1_size < entries or l1_size > MAX_L1 or l1_at + 8 * l1_size > self.file_size:
            raise QcowError(f"an L1 table of {l1_size} entries at {l1_at}: not one for a disk of {size} bytes")
        self.l1 = struct.unpack(f">{l1_size}Q", self._read(l1_at, 8 * l1_size)) if l1_size else ()
        self._tables: OrderedDict[int, tuple] = OrderedDict()
        self._clusters: OrderedDict[int, bytes] = OrderedDict()
        self.snapshots = self._snapshot_names(snapshots, snapshots_at)
        # the backing file
        self.backing = None
        self.parent = None
        if backing_at and backing_size:
            if backing_size > MAX_BACKING_NAME or backing_at + backing_size > self.file_size:
                raise QcowError("the backing file's name runs past the image")
            self.backing = self._read(backing_at, backing_size).decode("utf-8", "replace")
            self.parent = parent if parent is not None else self._open_backing(opener, open_raw, search)
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None

    def _read(self, offset: int, length: int) -> bytes:
        with self.lock:
            self.fh.seek(offset)
            data = self.fh.read(length)
        if len(data) < length:
            raise QcowReadError(f"short read at byte {offset} of the qcow2 image")
        return data

    def _extensions(self, at: int, end_hint: int) -> None:
        limit = min(self.file_size, self.cluster, end_hint or self.cluster)
        for _ in range(64):
            if at + 8 > limit:
                return
            kind, length = struct.unpack(">II", self._read(at, 8))
            if kind == EXT_END:
                return
            if at + 8 + length > self.file_size:
                raise QcowError("a header extension runs past the image")
            if kind == EXT_BACKING_FORMAT and length <= 64:
                self.backing_format = self._read(at + 8, length).decode("ascii", "replace")
            elif kind == EXT_CRYPTO:
                raise QcowError("an encrypted qcow2 image (LUKS): not read")
            elif kind == EXT_DATA_FILE:
                raise QcowError("its data is in an external data file: not read")
            at += 8 + -(-length // 8) * 8

    def _snapshot_names(self, count: int, at: int) -> list[str]:
        names = []
        for _ in range(min(count, MAX_SNAPSHOTS)):
            if at + 40 > self.file_size:
                break
            _l1, _l1_size, id_size, name_size, seconds, _ns, _clock, _state, extra = struct.unpack(
                ">QIHHIIQII", self._read(at, 40))
            start = at + 40 + extra
            if start + id_size + name_size > self.file_size:
                break
            name = self._read(start + id_size, name_size).decode("utf-8", "replace")
            names.append(name)
            at = start + id_size + name_size
            at = -(-at // 8) * 8
        return names

    def _open_backing(self, opener, open_raw, search):
        from .blob import scrub
        from .parts import sibling
        from .vhd import clip, file_name, in_folder, parent_search

        raw = (self.backing_format or "").lower() == "raw"
        if opener is None:                      # the caller does not follow parents: nor a raw backing file
            raise QcowError(f"its backing file {clip(self.backing, 200)!r} is needed")
        use = open_raw if raw else opener
        if use is None:
            raise QcowError(f"its backing file {clip(self.backing, 200)!r} is needed")
        if raw:
            # A raw file is any file: only its name is taken, beside the image or in a parents: folder, never a path
            # from the evidence (which could name any file on this computer and show it as the disk's data)
            name = file_name(self.backing)
            candidates = ([sibling(self.source, name)] if name and self.source else []) + \
                [in_folder(folder, name) for folder in search if name]
        else:
            candidates = parent_search(self.source, self.backing, [self.backing], search)
        errors = []
        for candidate in candidates:
            try:
                disk = use(candidate)
            except Exception as exc:  # noqa: BLE001 (any reason a candidate fails is reported)
                errors.append(f"{clip(scrub(candidate), 200)}: {clip(scrub(str(exc)), 500)}")
                continue
            if getattr(disk, "size", None) is None:
                disk.seek(0, io.SEEK_END)
                disk.size = disk.tell()
            return disk
        raise QcowError(f"its backing file could not be opened ({'; '.join(errors) or 'no name for it'}); it names "
                        f"{clip(self.backing, 200)!r}: unwritten clusters are its, so the image is not read without it; "
                        f"give a folder to look in as parents:DIR#IMAGE")

    # -- clusters ----------------------------------------------------------------------------------------------

    def _l2(self, offset: int) -> tuple:
        table = self._tables.get(offset)
        if table is not None:
            self._tables.move_to_end(offset)
            return table
        if offset + self.cluster > self.file_size:
            raise QcowReadError(f"an L2 table at {offset} runs past the image")
        table = struct.unpack(f">{self.cluster // 8}Q", self._read(offset, self.cluster))
        self._tables[offset] = table
        while len(self._tables) > TABLE_CACHE:
            self._tables.popitem(last=False)
        return table

    def entry(self, number: int) -> int:
        """Cluster `number`'s L2 entry (0 when its L2 table is not allocated)."""
        per = self.cluster // 8
        i1, i2 = divmod(number, per)
        if i1 >= len(self.l1):
            return 0
        l2 = self.l1[i1] & L1_MASK
        return self._l2(l2)[i2] if l2 else 0

    def _compressed(self, number: int, entry: int) -> bytes:
        data = self._clusters.get(number)
        if data is not None:
            self._clusters.move_to_end(number)
            return data
        if self.compression not in (0, 1):
            raise QcowReadError(f"compression type {self.compression}: not read (qcow2 has 0, deflate, and 1, zstd)")
        bits = 62 - (self.cluster_bits - 8)
        offset = entry & ((1 << bits) - 1)
        sectors = ((entry >> bits) & ((1 << (self.cluster_bits - 8)) - 1)) + 1
        length = min(sectors * 512 - (offset & 511), self.file_size - offset)
        if length <= 0:
            raise QcowReadError(f"compressed cluster {number} lies past the image")
        if self.compression == 1:          # one Zstandard frame, then padding to the sector
            from . import zstdframe

            try:
                data = zstdframe.decompress(self._read(offset, length), self.cluster)
            except zstdframe.ZstdUnavailable as exc:
                raise QcowReadError(f"compressed cluster {number}: {exc}") from None
            except ValueError as exc:
                raise QcowReadError(f"compressed cluster {number} does not decompress: {exc}") from None
        else:
            engine = zlib.decompressobj(-15)
            try:
                data = engine.decompress(self._read(offset, length), self.cluster)
            except zlib.error as exc:
                raise QcowReadError(f"compressed cluster {number} does not decompress: {exc}") from None
        if len(data) < self.cluster:
            raise QcowReadError(f"compressed cluster {number} gives {len(data)} bytes, not {self.cluster}")
        self._clusters[number] = data
        while len(self._clusters) > CLUSTER_CACHE:
            self._clusters.popitem(last=False)
        return data

    def runs(self, offset: int, length: int):
        """(virtual offset, length, what): an int (an image byte offset), "zero", "below" (the backing file), or
        ("compressed", cluster, entry, offset inside)."""
        end = min(offset + length, self.size)
        while offset < end:
            number, inside = divmod(offset, self.cluster)
            n = min(end - offset, self.cluster - inside)
            entry = self.entry(number)
            if entry & COMPRESSED:
                yield offset, n, ("compressed", number, entry, inside)
            elif entry & ZERO_FLAG and self.version == 3:
                yield offset, n, "zero"
            elif entry & L1_MASK:
                at = (entry & L1_MASK) + inside
                if at + n > self.file_size:
                    raise QcowReadError(f"cluster {number} lies past the end of the image")
                yield offset, n, at
            else:
                yield offset, n, "below" if self.parent is not None else "zero"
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
        for voff, n, what in self.runs(self.pos, want):
            at = voff - self.pos
            if what == "zero":
                buffer[at:at + n] = bytes(n)
            elif what == "below":
                with self.lock:
                    self.parent.seek(voff)
                    data = self.parent.read(n)
                buffer[at:at + n] = data.ljust(n, b"\0")
            elif isinstance(what, tuple):
                _, number, entry, inside = what
                buffer[at:at + n] = self._compressed(number, entry)[inside:inside + n]
            else:
                buffer[at:at + n] = self._read(what, n)
            done = at + n
        self.pos += done
        return done

    def allocated_ranges(self) -> list[tuple[int, int]] | None:
        """The virtual ranges this image or its backing files hold data for (stored or compressed clusters; not
        zero clusters), from the L1 and L2 tables; None when a backing file cannot tell (a raw one)."""
        from .seeking import merge_ranges, parent_ranges

        per, own, below = self.cluster // 8, [], []
        for i1, entry1 in enumerate(self.l1):
            l2 = entry1 & L1_MASK
            first = i1 * per
            if not l2:
                below.append((first * self.cluster, (first + per) * self.cluster))
                continue
            for i2, entry in enumerate(self._l2(l2)):
                start = (first + i2) * self.cluster
                if start >= self.size:
                    break
                if entry & COMPRESSED or (entry & L1_MASK and not (entry & ZERO_FLAG and self.version == 3)):
                    own.append((start, min(start + self.cluster, self.size)))
                elif not (entry & ZERO_FLAG and self.version == 3):
                    below.append((start, min(start + self.cluster, self.size)))
        inherited = parent_ranges(self.parent, self.size)
        if inherited is None:
            return None
        # the parent's ranges count only where this image leaves clusters to it
        clipped = [(max(a, c), min(b, d)) for a, b in inherited for c, d in merge_ranges(below)
                   if max(a, c) < min(b, d)] if inherited else []
        return merge_ranges(own, clipped)

    def prefetch_ranges(self, ranges, progress=None) -> int:
        if not hasattr(self.fh, "prefetch_ranges"):
            return 0
        own = [(what, n) for offset, length in ranges for _, n, what in self.runs(offset, length)
               if isinstance(what, int)]
        return self.fh.prefetch_ranges(own, progress) if own else 0

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        notes = [f"{self.cluster >> 10} KiB clusters"]
        if self.snapshots:
            shown = ", ".join(repr(n[:60]) for n in self.snapshots[:8])
            notes.append(f"{len(self.snapshots)} internal snapshot(s) ({shown}{', ...' if len(self.snapshots) > 8 else ''}"
                         f"): the current state is read")
        if self.dirty:
            notes.append("marked dirty (not closed cleanly)")
        if self.compression:
            notes.append("zstd compression: its compressed clusters are Zstandard frames")
        if self.parent is not None:
            notes.append(f"backing file {self.backing[:200]!r}"
                         + (f" ({self.parent.describe()})" if hasattr(self.parent, "describe") else ""))
        return f"qcow2 version {self.version}, {self.size / 2**30:.2f} GiB; " + "; ".join(notes)

    def close(self):
        try:
            self.fh.close()
            if self.parent is not None:
                self.parent.close()
        finally:
            super().close()
