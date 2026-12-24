"""VirtualBox disk images (VDI 1.1, dynamic and fixed): the disk inside, as a seekable file object.

Written from the layout VirtualBox documents in its VDI header (VBox/vd-ifs and the VDICore definitions in its
open-source tree, used as a description only) and checked against qemu-img on images it made. After 64 bytes of
text, the header has the signature 0xBEDA107F, the version (1.1), the image type (1 dynamic, 2 fixed, 3 undo, 4
differencing), the offsets of the block map and of the data, the disk size and the block size (1 MiB), and the
image's UUIDs: its own (0x188), its last modification's (0x198), and for a differencing image its parent's (0x1A8)
and the parent's modification UUID when the child was made (0x1B8). Each 32-bit block map entry gives the block's
number in the data area, or 0xFFFFFFFF (never written: zeros, or in a differencing image the parent's) or 0xFFFFFFFE
(written as zeros).

A differencing image (a snapshot) names its parent only by UUID, so the parent is found by it: given as
chain:CHILD+PARENT, or among the .vdi files beside the child, in the folder above a Snapshots folder (VirtualBox's
layout: the base disk in the VM's folder, snapshots in Snapshots/{UUID}.vdi) and in folders given with parents:. A
parent whose UUID is not the one named, or that was modified after the snapshot was taken (its modification UUID
differs), is refused, never read in its place. Checked against VirtualBox 7.2.22's own flattening of a base, child
and grandchild it made (tests/fixtures/make-vdi-chain.ps1).
"""

from __future__ import annotations

import errno
import io
from array import array
import struct
import threading
import uuid

from .unread import answered

SIGNATURE = 0xBEDA107F
FREE, ZERO = 0xFFFFFFFF, 0xFFFFFFFE
TYPES = {1: "dynamic", 2: "fixed", 3: "undo", 4: "differencing"}
MAX_BLOCK = 1 << 30
MAX_BLOCKS = 1 << 28
MAX_PARENT_CANDIDATES = 512     # .vdi files whose headers are read looking for a parent by UUID
NIL = "00000000-0000-0000-0000-000000000000"


class VdiError(Exception):
    pass


class VdiReadError(VdiError, OSError):
    pass


@answered()
def is_vdi(fh) -> bool:
    try:
        fh.seek(0x40)
        raw = fh.read(4)
    except OSError:
        return False
    return len(raw) == 4 and struct.unpack("<I", raw)[0] == SIGNATURE


def header_uuids(fh) -> tuple[str, str] | None:
    """(UUID, modification UUID) of a VDI image, or None if it is not one."""
    try:
        fh.seek(0)
        head = fh.read(0x1C8)
    except OSError:
        return None
    if len(head) < 0x1C8 or struct.unpack_from("<I", head, 0x40)[0] != SIGNATURE:
        return None
    return str(uuid.UUID(bytes_le=head[0x188:0x198])), str(uuid.UUID(bytes_le=head[0x198:0x1A8]))


def parent_candidates(source: str, wanted: str, folders=()) -> list[tuple[str, str]]:
    """(path, modification UUID) of the local .vdi files whose own UUID is `wanted`: beside `source`, in the folder
    above a Snapshots folder, and in `folders` (parents:); at most MAX_PARENT_CANDIDATES headers read."""
    import os

    places = []
    if source and "://" not in source and not source.startswith(("inner:", "chain:", "parts:")):
        here = os.path.dirname(os.path.abspath(source))
        places.append(here)
        if os.path.basename(here).lower() == "snapshots":
            places.append(os.path.dirname(here))
    places += [f for f in folders if f and "://" not in f]
    found, read = [], 0
    for folder in dict.fromkeys(places):
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in names:
            path = os.path.join(folder, name)
            if not name.lower().endswith(".vdi") or os.path.abspath(path) == os.path.abspath(source or ""):
                continue
            if read >= MAX_PARENT_CANDIDATES:
                return found
            read += 1
            try:
                if not os.path.isfile(path):
                    continue
                with open(path, "rb") as fh:
                    ids = header_uuids(fh)
            except OSError:
                continue
            if ids and ids[0] == wanted:
                found.append((path, ids[1]))
    return found


class VdiDisk(io.RawIOBase):
    def __init__(self, fh, source: str = "", opener=None, parent=None, search=()):
        self.fh, self.source = fh, source
        self.parent = None
        self.lock = threading.Lock()
        fh.seek(0, io.SEEK_END)
        self.file_size = fh.tell()
        head = self._read(0, 0x1C8)
        signature, version = struct.unpack_from("<II", head, 0x40)
        if signature != SIGNATURE:
            raise VdiError("not a VDI image")
        if version >> 16 != 1:
            raise VdiError(f"VDI version {version >> 16}.{version & 0xFFFF}: only 1.x is read")
        kind, = struct.unpack_from("<I", head, 0x4C)
        if kind not in (1, 2, 4):
            raise VdiError(f"a VirtualBox {TYPES.get(kind, f'type {kind}')} image: not read")
        map_at, data_at = struct.unpack_from("<II", head, 0x154)
        size, block, extra, blocks, allocated = struct.unpack_from("<QIIII", head, 0x170)
        if not 512 <= block <= MAX_BLOCK or block & (block - 1):
            raise VdiError(f"blocks of {block} bytes: not a power of two VirtualBox uses")
        if blocks > MAX_BLOCKS or blocks * block < size or blocks > -(-size // block):
            raise VdiError(f"{blocks} blocks of {block} bytes for a disk of {size} bytes: not the number it needs")
        if map_at % 512 or data_at % 512:       # whole sectors in every image; QEMU refuses these too
            raise VdiError(f"the block map at byte {map_at} and the data at byte {data_at}: not both at a whole sector, "
                           f"so the header is damaged")
        if map_at + 4 * blocks > self.file_size:
            raise VdiError("the block map runs past the image")
        self.kind, self.size, self.block, self.extra, self.data_at = TYPES[kind], size, block, extra, data_at
        self.allocated_blocks = allocated
        self.uuid = str(uuid.UUID(bytes_le=head[0x188:0x198]))
        self.modified_uuid = str(uuid.UUID(bytes_le=head[0x198:0x1A8]))
        self.parent_uuid = str(uuid.UUID(bytes_le=head[0x1A8:0x1B8]))
        self.parent_modified_uuid = str(uuid.UUID(bytes_le=head[0x1B8:0x1C8]))
        self.map = array("I", self._read(map_at, 4 * blocks)) if blocks else array("I")   # 4 bytes an entry
        if self.map.itemsize != 4:
            raise VdiError("no 32-bit array type")
        if struct.pack("=I", 1) != struct.pack("<I", 1):
            self.map.byteswap()
        self.description = head[0x54:0x154].split(b"\0", 1)[0].decode("utf-8", "replace")
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None
        if kind == 4:
            self.parent = self._parent(parent, opener, search)

    def _parent(self, given, opener, search):
        """The parent this snapshot names, checked: its UUID, and its modification UUID when the child was made."""
        wanted = self.parent_uuid
        if wanted == NIL:
            raise VdiError("a differencing image that names no parent")
        errors = []
        if given is not None:
            candidates = [given]
        else:
            if opener is None:
                raise VdiError(f"a VirtualBox snapshot (differencing image): its parent {wanted} is needed; give it as "
                               f"chain:CHILD+PARENT")
            found = parent_candidates(self.source, wanted, search)
            # One file is opened, and so searched for its own parent in turn: the first whose header has both the
            # UUID and the modification UUID this snapshot recorded, else the first with the UUID (refused below,
            # saying why). Trying each copy would search again under each, multiplying at every level of the chain
            # (automated security review).
            exact = [path for path, modified in found if modified == self.parent_modified_uuid]
            candidates = exact[:1] or [path for path, _ in found[:1]]
            if not candidates:
                raise VdiError(f"a VirtualBox snapshot (differencing image) whose parent {wanted} was not found: no "
                               f".vdi with that UUID beside it (or above its Snapshots folder); give a folder to look "
                               f"in as parents:DIR#CHILD, or the parent as chain:CHILD+PARENT")
        for candidate in candidates:
            parent = candidate
            try:
                if not isinstance(candidate, io.IOBase) and not hasattr(candidate, "read"):
                    parent = opener(candidate)
            except Exception as exc:
                errors.append(f"{candidate}: {exc}")
                continue
            theirs = getattr(parent, "uuid", None)
            problem = None
            if theirs != wanted:
                problem = f"its UUID is {theirs or 'not a VDI UUID'}, not the parent {wanted} this snapshot names"
            elif getattr(parent, "modified_uuid", None) != self.parent_modified_uuid:
                problem = (f"it was modified after this snapshot was taken (modification UUID "
                           f"{getattr(parent, 'modified_uuid', None)}, the snapshot recorded "
                           f"{self.parent_modified_uuid}): reading through it would mix two states")
            elif parent.size < self.size:
                problem = "it is smaller than the snapshot"
            if problem is None:
                return parent
            errors.append(f"{candidate}: {problem}" if isinstance(candidate, str) else problem)
            if parent is not given:
                parent.close()
        raise VdiError("the parent is not the one this snapshot names: " + "; ".join(errors))
    def _read(self, offset: int, length: int) -> bytes:
        with self.lock:
            self.fh.seek(offset)
            data = self.fh.read(length)
        if len(data) < length:
            raise VdiReadError(f"short read at byte {offset} of the VDI image")
        return data

    def runs(self, offset: int, length: int):
        """(virtual offset, length, image byte offset or None for zeros)."""
        end = min(offset + length, self.size)
        while offset < end:
            number, inside = divmod(offset, self.block)
            n = min(end - offset, self.block - inside)
            entry = self.map[number] if number < len(self.map) else FREE
            if entry == FREE and self.parent is not None:
                yield offset, n, "parent"                # never written here: the parent's
            elif entry in (FREE, ZERO):
                yield offset, n, None
            else:
                at = self.data_at + entry * (self.block + self.extra) + self.extra + inside
                if at + n > self.file_size:
                    raise VdiReadError(f"block {number} (stored as block {entry}) lies past the end of the image")
                yield offset, n, at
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
        for voff, n, at in self.runs(self.pos, want):
            i = voff - self.pos
            buffer[i:i + n] = bytes(n) if at is None else self._from_parent(voff, n) if at == "parent" \
                else self._read(at, n)
            done = i + n
        self.pos += done
        return done

    def _from_parent(self, offset: int, length: int) -> bytes:
        with self.lock:
            self.parent.seek(offset)
            data = self.parent.read(length)
        if len(data) < length:
            raise VdiReadError(f"short read at byte {offset} of the parent image")
        return data

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) may hold data (sparse.data_ranges), from the block map: blocks stored
        here, and what a snapshot's parent holds where it leaves a block to it. A free or zero block reads as zeros.
        A map that cannot be followed gives the whole piece (the read then says why)."""
        from .sparse import data_ranges, in_file, joined

        out: list[tuple[int, int]] = []
        try:
            for voff, n, where in self.runs(offset, length):
                if where == "parent":
                    for run in data_ranges(self.parent, voff, n):
                        joined(out, *run)
                elif where is not None:
                    in_file(out, self.fh, voff, n, where)
        except (VdiError, OSError):
            return [(offset, length)]
        if offset + length > self.size:                 # past the disk's end: a read there comes up short, and says so
            joined(out, max(offset, self.size), offset + length - max(offset, self.size))
        return out

    def allocated_ranges(self) -> list[tuple[int, int]] | None:
        """The virtual ranges the image (or, for a snapshot, its parent) stores blocks for (not free or zero
        blocks); None when the parent cannot tell."""
        from .seeking import intersect_ranges, merge_ranges, parent_ranges

        spans = [(i * self.block, min((i + 1) * self.block, self.size)) for i in range(len(self.map))
                 if i * self.block < self.size]
        own = merge_ranges([span for span, entry in zip(spans, self.map) if entry not in (FREE, ZERO)])
        if self.parent is None:
            return own
        inherited = parent_ranges(self.parent, self.size)
        if inherited is None:
            return None
        below = merge_ranges([span for span, entry in zip(spans, self.map) if entry == FREE])
        return merge_ranges(own, intersect_ranges(merge_ranges(inherited), below))

    def prefetch_ranges(self, ranges, progress=None) -> int:
        runs = [(offset, n, at) for start, length in ranges for offset, n, at in self.runs(start, length)]
        done = 0
        own = [(at, n) for _, n, at in runs if isinstance(at, int)]
        if own and hasattr(self.fh, "prefetch_ranges"):
            done += self.fh.prefetch_ranges(own, progress)
        below = [(offset, n) for offset, n, at in runs if at == "parent"]
        if below and hasattr(self.parent, "prefetch_ranges"):
            done += self.parent.prefetch_ranges(below, progress) or 0
        return done

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        text = (f"VirtualBox VDI, {self.kind}, {self.size / 2**30:.2f} GiB, {self.block >> 20 or self.block} "
                f"{'MiB' if self.block >= 1 << 20 else 'byte'} blocks, UUID {self.uuid}")
        if self.parent is not None:
            text += f"; snapshot of {self.parent_uuid}, below it: {self.parent.describe()}"
        return text + (f"; description {self.description[:100]!r}" if self.description else "")

    def close(self):
        # also from IOBase.__del__ after an __init__ that failed before fh or parent was set (a warning in the full
        # suite of 2026-11-20)
        try:
            if getattr(self, "fh", None) is not None:
                self.fh.close()
            closing = getattr(getattr(self, "parent", None), "close", None)
            if closing is not None:
                closing()
        finally:
            super().close()
