"""Apple's sparse disk images: a sparse image (.sparseimage) and a sparse bundle (.sparsebundle), as a disk.

Both keep the disk in bands (1 MiB and 8 MiB by default) and store only the bands written; the rest reads as zeros.

- A sparse image is one file of "sprs" headers of 4 KiB, each followed by the bands it lists, entry j of a header
  naming (counted from 1; 0 for none) the band in the slot j bands after that header's end. The first header has
  at 4 the version (3), at 8 the sectors per band, at 0x10 the disk's size in 512-byte sectors (also at 0x1C, 64
  bits), at 0x14 where the next header is (64 bits; 0 for none), and 1,008 entries from 0x40. A continuation
  header has its number at 4 (0 for the second header, 1 for the third), 1 at 8, the next header's place at 0x0C,
  and 1,010 entries from 0x38. libmodi's notes describe the
  first; the continuation headers were found on images hdiutil made (macOS 27) with 4 KiB bands
  (`-imagekey sparse-band-size=8`), two and three headers, and checked against hdiutil's own conversion.
- A sparse bundle is a folder: Info.plist (`band-size`, `size`, the bundle type) and bands/, one file per band named
  by its number in hexadecimal; a band file that is missing, or shorter than a band, reads as zeros past its end. It
  is opened from the folder or from its Info.plist (a URL works too: the bands are its siblings under bands/).
  An encrypted bundle (its token file holds the key material) is refused.

Each was checked against `hdiutil convert -format UDTO`, the whole disk byte for byte (tests/test_dmg.py).
"""

from __future__ import annotations

import errno
import io
import os
import plistlib
import struct
import threading
from collections import OrderedDict

SECTOR = 512
HEADER = 4096
FIRST, CONTINUATION = (0x40, 0x14), (0x38, 0x0C)   # (where the entries start, where the next header's place is)
MAX_HEADERS = 1 << 16            # a header per 1,008 bands: a 64 TiB image of 1 MiB bands has 66,000
MAX_BAND = 1 << 30               # a band's size; hdiutil's default is 1 MiB (sparse image), 8 MiB (bundle)
MAX_SIZE = 1 << 50               # a disk's size (1 PiB): bounds what the band numbers may name


class SparseError(Exception):
    pass


def is_sparse_image(fh) -> bool:
    try:
        fh.seek(0)
        return fh.read(4) == b"sprs"
    except OSError:
        return False


class _BandDisk(io.RawIOBase):
    """A disk of bands, each stored or not: subclasses give `_band(n)`, the stored bytes of band n (b"" for none)."""

    def __init__(self, size: int, band: int):
        self.size, self.band = size, band
        self.pos = 0
        self.allocated = None
        self.cache_path = None
        self._lock = threading.Lock()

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
        return pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        with self._lock:
            while done < want:
                n, inside = divmod(self.pos, self.band)
                take = min(want - done, self.band - inside)
                data = self._read_band(n, inside, take)
                buffer[done:done + take] = data + bytes(take - len(data))
                done += take
                self.pos += take
        return done

    def _read_band(self, n: int, inside: int, length: int) -> bytes:
        raise NotImplementedError


class SparseImageDisk(_BandDisk):
    """The disk inside a .sparseimage."""

    def __init__(self, fh):
        self.fh = fh
        fh.seek(0, io.SEEK_END)
        end = fh.tell()
        fh.seek(0)
        head = fh.read(HEADER)
        if len(head) < HEADER or head[:4] != b"sprs":
            raise SparseError("no sparse image header (sprs)")
        version, per_band = struct.unpack_from(">II", head, 4)
        if version != 3:
            raise SparseError(f"sparse image version {version}: only version 3 (as hdiutil writes) is read")
        sectors, = struct.unpack_from(">I", head, 0x10)
        sectors = struct.unpack_from(">Q", head, 0x1C)[0] or sectors
        band = per_band * SECTOR
        if not 0 < band <= MAX_BAND or not 0 < sectors * SECTOR <= MAX_SIZE:
            raise SparseError(f"sparse image of {sectors} sectors in bands of {per_band} sectors")
        super().__init__(sectors * SECTOR, band)
        bands = -(-self.size // band)
        self.slots: dict[int, int] = {}   # band number (from 0) -> where its data starts in the file
        offset, seen, layout = 0, set(), FIRST
        for index in range(MAX_HEADERS):
            if offset in seen or offset + HEADER > end:
                raise SparseError(f"sparse image header at {offset}: past the end of the file or seen before")
            seen.add(offset)
            fh.seek(offset)
            head = fh.read(HEADER)
            continuation = struct.unpack_from(">I", head, 4)[0]
            if head[:4] != b"sprs" or (layout is CONTINUATION and continuation != index - 1):
                raise SparseError(f"no sparse image header at {offset}, or not continuation header {index - 1}")
            entries, at_next = layout
            for j, number in enumerate(struct.unpack_from(f">{(HEADER - entries) // 4}I", head, entries)):
                if not number:
                    continue
                if number > bands or number - 1 in self.slots:
                    raise SparseError(f"sparse image: band {number} of {bands}, or named twice")
                self.slots[number - 1] = offset + HEADER + j * band
            following, = struct.unpack_from(">Q", head, at_next)
            if not following:
                break
            offset, layout = following, CONTINUATION
        else:
            raise SparseError(f"more than {MAX_HEADERS} sparse image headers")

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        return (f"Apple sparse image, {self.size / (1 << 30):.2f} GiB, {self.band >> 10} KiB bands, "
                f"{len(self.slots)} stored")

    def _read_band(self, n: int, inside: int, length: int) -> bytes:
        start = self.slots.get(n)
        if start is None:
            return b""
        self.fh.seek(start + inside)
        return self.fh.read(length)   # the last slot may end early: zeros past it, as hdiutil reads it

    def prefetch_ranges(self, ranges, progress=None) -> int:
        prefetch = getattr(self.fh, "prefetch_ranges", None)
        if prefetch is None:
            return 0
        wanted = []
        for offset, length in ranges:
            end = min(offset + length, self.size)
            while offset < end:
                n, inside = divmod(offset, self.band)
                take = min(end - offset, self.band - inside)
                if n in self.slots:
                    wanted.append((self.slots[n] + inside, take))
                offset += take
        return prefetch(wanted, progress) if wanted else 0

    def close(self):
        try:
            self.fh.close()
        finally:
            super().close()


class SparseBundleDisk(_BandDisk):
    """The disk inside a .sparsebundle, from its Info.plist (a path or URL; a local bundle folder works too).
    `open_band(source)` opens a band (a path or URL) as a file object, or returns None when it does not exist."""

    def __init__(self, info: str, open_band, max_open: int = 16):
        from .parts import sibling

        from .blob import Stats

        if os.path.isdir(info):
            info = os.path.join(info, "Info.plist")
        self.info = info
        self.stats = Stats()   # shared by every file of the bundle it opens, so requests add up

        def opened(path: str):
            fh = open_band(path)
            if fh is not None and hasattr(fh, "stats"):
                fh.stats = self.stats
            return fh

        fh = opened(info)
        if fh is None:
            raise SparseError(f"no Info.plist at {info}")
        try:
            fh.seek(0)
            raw = fh.read(1 << 20)
        finally:
            fh.close()
        try:
            plist = plistlib.loads(raw)
        except Exception as exc:
            raise SparseError(f"unreadable Info.plist: {exc}") from None
        if plist.get("diskimage-bundle-type") != "com.apple.diskimage.sparsebundle":
            raise SparseError(f"not a sparse bundle (bundle type {plist.get('diskimage-bundle-type')!r})")
        band, size = plist.get("band-size"), plist.get("size")
        if not isinstance(band, int) or not isinstance(size, int) or not 0 < band <= MAX_BAND \
                or not 0 < size <= MAX_SIZE or band % SECTOR or size % SECTOR:
            raise SparseError(f"sparse bundle of {size} bytes in bands of {band}")
        token = opened(sibling(info, "token"))
        if token is not None:
            try:
                token.seek(0)
                encrypted = bool(token.read(8))
            finally:
                token.close()
            if encrypted:
                raise SparseError("an encrypted sparse bundle (its token file holds the key material): not "
                                  "supported yet")
        super().__init__(size, band)
        self._open_band = opened
        self._band_path = lambda n: sibling(info, f"bands/{n:x}")
        self._open: OrderedDict[int, object] = OrderedDict()   # band number -> file object, or None if missing
        self._max_open = max_open
        self.missing = 0

    def describe(self) -> str:
        return f"Apple sparse bundle, {self.size / (1 << 30):.2f} GiB, {self.band >> 20} MiB bands"

    def _handle(self, n: int):
        if n in self._open:
            self._open.move_to_end(n)
            return self._open[n]
        fh = self._open_band(self._band_path(n))
        if fh is None:
            self.missing += 1
        self._open[n] = fh
        while len(self._open) > self._max_open:
            _, old = self._open.popitem(last=False)
            if old is not None:
                old.close()
        return fh

    def _read_band(self, n: int, inside: int, length: int) -> bytes:
        fh = self._handle(n)
        if fh is None:
            return b""
        fh.seek(inside)
        return fh.read(length)

    def close(self):
        opened = getattr(self, "_open", {})   # not there when the bundle was refused while being opened
        for fh in opened.values():
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
        opened.clear()
        super().close()


def is_sparse_bundle(source: str) -> bool:
    """A local .sparsebundle folder, or a path or URL to a sparse bundle's Info.plist."""
    if os.path.isdir(source):
        return os.path.isfile(os.path.join(source, "Info.plist")) and os.path.isdir(os.path.join(source, "bands"))
    path = source.split("?", 1)[0]
    return path.endswith("/Info.plist") and ".sparsebundle/" in path


def local_band_opener(path: str):
    """Open a local band (or Info.plist, token), None when it does not exist."""
    try:
        return open(path, "rb")
    except FileNotFoundError:
        return None
