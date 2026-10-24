"""VirtualBox disk images (VDI 1.1, dynamic and fixed): the disk inside, as a seekable file object.

Written from the layout VirtualBox documents in its VDI header (VBox/vd-ifs and the VDICore definitions in its
open-source tree, used as a description only) and checked against qemu-img on images it made. After 64 bytes of
text, the header has the signature 0xBEDA107F, the version (1.1), the image type (1 dynamic, 2 fixed, 3 undo, 4
differencing), the offsets of the block map and of the data, the disk size and the block size (1 MiB), and the
image's UUIDs. Each 32-bit block map entry gives the block's number in the data area, or 0xFFFFFFFF (never written:
zeros) or 0xFFFFFFFE (written as zeros). A differencing image names its parent only by UUID, kept in VirtualBox's
media registry, so it is refused by name rather than read without its parent.
"""

from __future__ import annotations

import errno
import io
from array import array
import struct
import threading
import uuid

SIGNATURE = 0xBEDA107F
FREE, ZERO = 0xFFFFFFFF, 0xFFFFFFFE
TYPES = {1: "dynamic", 2: "fixed", 3: "undo", 4: "differencing"}
MAX_BLOCK = 1 << 30
MAX_BLOCKS = 1 << 28


class VdiError(Exception):
    pass


class VdiReadError(VdiError, OSError):
    pass


def is_vdi(fh) -> bool:
    try:
        fh.seek(0x40)
        raw = fh.read(4)
    except OSError:
        return False
    return len(raw) == 4 and struct.unpack("<I", raw)[0] == SIGNATURE


class VdiDisk(io.RawIOBase):
    def __init__(self, fh, source: str = ""):
        self.fh, self.source = fh, source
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
        if kind not in (1, 2):
            raise VdiError(f"a VirtualBox {TYPES.get(kind, f'type {kind}')} image: its parent is named only by UUID "
                           f"in VirtualBox's media registry, so it is not read")
        map_at, data_at = struct.unpack_from("<II", head, 0x154)
        size, block, extra, blocks, allocated = struct.unpack_from("<QIIII", head, 0x170)
        if not 512 <= block <= MAX_BLOCK or block & (block - 1):
            raise VdiError(f"blocks of {block} bytes: not a power of two VirtualBox uses")
        if blocks > MAX_BLOCKS or blocks * block < size or blocks > -(-size // block):
            raise VdiError(f"{blocks} blocks of {block} bytes for a disk of {size} bytes: not the number it needs")
        if map_at + 4 * blocks > self.file_size:
            raise VdiError("the block map runs past the image")
        self.kind, self.size, self.block, self.extra, self.data_at = TYPES[kind], size, block, extra, data_at
        self.allocated_blocks = allocated
        self.uuid = str(uuid.UUID(bytes_le=head[0x188:0x198]))
        self.map = array("I", self._read(map_at, 4 * blocks)) if blocks else array("I")   # 4 bytes an entry
        if self.map.itemsize != 4:
            raise VdiError("no 32-bit array type")
        if struct.pack("=I", 1) != struct.pack("<I", 1):
            self.map.byteswap()
        self.description = head[0x54:0x154].split(b"\0", 1)[0].decode("utf-8", "replace")
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None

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
            if entry in (FREE, ZERO):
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
            buffer[i:i + n] = bytes(n) if at is None else self._read(at, n)
            done = i + n
        self.pos += done
        return done

    def allocated_ranges(self) -> list[tuple[int, int]]:
        """The virtual ranges the image stores blocks for (not free or zero blocks)."""
        from .seeking import merge_ranges

        return merge_ranges([(i * self.block, min((i + 1) * self.block, self.size)) for i, entry in enumerate(self.map)
                             if entry not in (FREE, ZERO) and i * self.block < self.size])

    def prefetch_ranges(self, ranges, progress=None) -> int:
        if not hasattr(self.fh, "prefetch_ranges"):
            return 0
        own = [(at, n) for offset, length in ranges for _, n, at in self.runs(offset, length) if at is not None]
        return self.fh.prefetch_ranges(own, progress) if own else 0

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        text = (f"VirtualBox VDI, {self.kind}, {self.size / 2**30:.2f} GiB, {self.block >> 20 or self.block} "
                f"{'MiB' if self.block >= 1 << 20 else 'byte'} blocks, UUID {self.uuid}")
        return text + (f"; description {self.description[:100]!r}" if self.description else "")

    def close(self):
        try:
            self.fh.close()
        finally:
            super().close()
