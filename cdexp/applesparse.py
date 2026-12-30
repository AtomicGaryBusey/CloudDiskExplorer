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
  An encrypted bundle's token file holds the encryption header, and each band file is encrypted on its own, its
  blocks numbered from 0 (cdexp/applecrypt.py); a band never written still reads as zeros.

Each was checked against the image as macOS attaches it, the whole disk byte for byte (tests/test_dmg.py); not
against `hdiutil convert -format UDTO`, which writes stale bytes in places (docs/findings/hdiutil-convert-ignored-chunks.md).
"""

from __future__ import annotations

import errno
import functools
import hashlib
import io
import os
import struct
import stat
import threading
from array import array
from bisect import bisect_left
from collections import OrderedDict

from . import macprivacy, plists
from .blob import RemoteError, local_version, not_mapped, note_source
from .unread import answered

SECTOR = 512
HEADER = 4096
FIRST, CONTINUATION = (0x40, 0x14), (0x38, 0x0C)   # (where the entries start, where the next header's place is)
MAX_HEADERS = 1 << 16
MAX_IDENTITY_BANDS = 4_000_000   # band files taken into a bundle's cache identity (an 8 MiB-band 30 TiB bundle)            # a header per 1,008 bands: a 64 TiB image of 1 MiB bands has 66,000
MAX_BAND = 1 << 30               # a band's size; hdiutil's default is 1 MiB (sparse image), 8 MiB (bundle)
MAX_SIZE = 1 << 50               # a disk's size (1 PiB): bounds what the band numbers may name


class SparseError(Exception):
    pass


@answered()
def is_sparse_image(fh) -> bool:
    try:
        fh.seek(0)
        return fh.read(4) == b"sprs"
    except RemoteError:
        raise                 # the source did not answer: not a "no" (an E01 was opened as a raw disk)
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

    def _stored(self, n: int) -> bool:
        """Whether band n is stored (may hold data); True where a subclass cannot say."""
        return True

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) may hold data (sparse.data_ranges): the bands stored. A band never
        written reads as zeros."""
        from .sparse import joined

        out: list[tuple[int, int]] = []
        end = min(offset + length, self.size)
        position = max(0, offset)
        with self._lock:
            while position < end:
                n, inside = divmod(position, self.band)
                take = min(end - position, self.band - inside)
                if self._stored(n):
                    joined(out, position, take)
                position += take
        if offset + length > self.size:         # past the disk's end: a read there comes up short, and says so
            joined(out, max(offset, self.size), offset + length - max(offset, self.size))
        return out

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Nothing fetched ahead (a sparse bundle's bands are separate files); every disk has this, callers rely
        on it (an HFS+ volume's file reads did not have it before 2026-10-18)."""
        return not_mapped()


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
        # Band number (from 0) -> where its data starts, as two arrays sorted by band: no more entries than the file
        # has room for slots, each starting inside it, so a crafted table costs no more than the file's own size.
        room = end // band + 1
        found: dict[int, int] = {}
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
                start = offset + HEADER + j * band
                if number > bands or number - 1 in found:
                    raise SparseError(f"sparse image: band {number} of {bands}, or named twice")
                if start >= end or len(found) >= room:
                    raise SparseError(f"sparse image: band {number} stored at {start}, past the end of the file "
                                      f"({end} bytes), or more bands than it has room for")
                found[number - 1] = start
            following, = struct.unpack_from(">Q", head, at_next)
            if not following:
                break
            offset, layout = following, CONTINUATION
        else:
            raise SparseError(f"more than {MAX_HEADERS} sparse image headers")
        self._bands = array("q", sorted(found))
        self._starts = array("q", (found[n] for n in self._bands))

    def _slot(self, n: int) -> int | None:
        i = bisect_left(self._bands, n)
        return self._starts[i] if i < len(self._bands) and self._bands[i] == n else None

    @property
    def stored(self) -> int:
        return len(self._bands)

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        return (f"Apple sparse image, {self.size / (1 << 30):.2f} GiB, {self.band >> 10} KiB bands, "
                f"{self.stored} stored")

    def _stored(self, n: int) -> bool:
        return self._slot(n) is not None

    def _read_band(self, n: int, inside: int, length: int) -> bytes:
        start = self._slot(n)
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
                start = self._slot(n)
                if start is not None:
                    wanted.append((start + inside, take))
                offset += take
        return prefetch(wanted, progress) if wanted else 0

    def close(self):
        try:
            self.fh.close()
        finally:
            super().close()


def _bands(info: str) -> tuple[str | None, bool]:
    """(a digest of every band file's name, size and modification time in a local bundle, one stat each, None for a URL,
    which gives no listing; whether it is of all of them)."""
    folder = os.path.join(os.path.dirname(info), "bands")
    if info.startswith(("http://", "https://")) or not os.path.isdir(folder):
        return None, False
    digest, count, whole = hashlib.sha256(), 0, True
    try:
        listed = os.scandir(folder)
    except PermissionError as exc:
        raise macprivacy.explained(exc) from exc
    with listed as entries:
        for entry in sorted(entries, key=lambda e: e.name):
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                whole = False
                continue
            digest.update(f"{entry.name}|{st.st_size}|{st.st_mtime_ns}\n".encode("utf-8", "surrogateescape"))
            count += 1
            if count > MAX_IDENTITY_BANDS:
                return f"bands:{count}:{digest.hexdigest()[:32]}", False
    return f"bands:{count}:{digest.hexdigest()[:32]}", whole


def _bands_version(info: str) -> str | None:
    said, whole = _bands(info)
    return said if whole else None


class SparseBundleDisk(_BandDisk):
    """The disk inside a .sparsebundle, from its Info.plist (a path or URL; a local bundle folder works too).
    `open_band(source)` opens a band (a path or URL) as a file object, or returns None when it does not exist.
    `password` decrypts an encrypted bundle; without it one is refused with applecrypt.ImageLocked."""

    def __init__(self, info: str, open_band, max_open: int = 16, password: str | None = None,
                 private_key: bytes | None = None):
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
            plist = plists.loads(raw)
        except Exception as exc:
            raise SparseError(f"unreadable Info.plist: {exc}") from None
        if plist.get("diskimage-bundle-type") != "com.apple.diskimage.sparsebundle":
            raise SparseError(f"not a sparse bundle (bundle type {plist.get('diskimage-bundle-type')!r})")
        band, size = plist.get("band-size"), plist.get("size")
        if not isinstance(band, int) or not isinstance(size, int) or not 0 < band <= MAX_BAND \
                or not 0 < size <= MAX_SIZE or band % SECTOR or size % SECTOR:
            raise SparseError(f"sparse bundle of {size} bytes in bands of {band}")
        from . import applecrypt

        self._cipher = None
        token = opened(sibling(info, "token"))
        if token is not None:
            try:
                header = applecrypt.read_header(token)
            finally:
                token.close()
            if header and not applecrypt.is_encrypted(header):
                raise SparseError("a sparse bundle whose token file is not an encryption header (encrcdsa)")
            if header:
                if password is None and private_key is None:
                    raise applecrypt.ImageLocked(f"an encrypted sparse bundle ({applecrypt.describe_header(header)}): "
                                                 f"unlock it with `cdexp unlock DISK -v image`", header)
                try:
                    self._cipher = applecrypt.AppleCipher(header, password, private_key)
                except applecrypt.AppleCryptError as exc:
                    raise SparseError(f"encrypted sparse bundle: {exc}") from None
                if band % self._cipher.block:
                    raise SparseError(f"an encrypted sparse bundle of {band}-byte bands in "
                                      f"{self._cipher.block}-byte blocks")
        super().__init__(size, band)
        self._open_band = opened
        self._band_path = lambda n: sibling(info, f"bands/{n:x}")
        self._open: OrderedDict[int, object] = OrderedDict()   # band number -> file object, or None if missing
        self._max_open = max_open
        self.missing = 0
        # the bands are opened as they are read, so they are not noted as they are opened: all of them here
        note_source(functools.cache(functools.partial(_bands_version, info)))

    def band_identity(self) -> str | None:
        """For a local bundle: a digest of every band file's name, size and modification time (one stat each, no
        file opened), so an index built on the bundle is not reused once a band is written, added or removed: a band
        rewritten in place changes neither the bundle folder's size nor its time. None for a URL (no listing)."""
        return _bands(self.info)[0]

    def describe(self) -> str:
        encrypted = f", encrypted (AES-{self._cipher.bits})" if self._cipher else ""
        return f"Apple sparse bundle, {self.size / (1 << 30):.2f} GiB, {self.band >> 20} MiB bands{encrypted}"

    def _stored(self, n: int) -> bool:
        if n in self._open:
            return self._open[n] is not None
        fh = self._open_band(self._band_path(n))
        if fh is None:
            # Not remembered: a read of this band must still find it missing itself and count it (`missing`, which
            # the disk's description reports). Remembering it here kept that count at zero (a review, 2026-12-03).
            return False
        self._open[n] = fh                      # a band file that is there: kept open with the others
        while len(self._open) > self._max_open:
            _, old = self._open.popitem(last=False)
            if old is not None:
                old.close()
        return True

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
        if self._cipher is None:
            fh.seek(inside)
            return fh.read(length)
        block = self._cipher.block   # whole blocks, numbered from the band's start (each band is encrypted alone)
        start = inside // block * block
        fh.seek(start)
        data = fh.read(-(-(inside + length) // block) * block - start)
        plain = self._cipher.decrypt(start // block, data[:len(data) // block * block])
        return plain[inside - start:inside - start + length]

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
    if "://" not in path:
        path = path.replace(os.sep, "/")        # a Windows path's separators
    return path.endswith("/Info.plist") and ".sparsebundle/" in path


def local_band_opener(bundle: str):
    """An opener for a local bundle's files (Info.plist, token, bands/N), None for one that does not exist. Each must
    be a regular file inside the bundle folder: a bundle is evidence, and a symbolic link in it (bands/0 -> a file of
    the examiner's) or a FIFO (a read that never returns) is refused, not followed."""
    root = os.path.realpath(bundle if os.path.isdir(bundle) else os.path.dirname(bundle))

    def opener(path: str):
        if not os.path.realpath(path).startswith(root + os.sep):
            raise SparseError(f"{path} is outside the sparse bundle (a symbolic link in it?)")
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            return None
        except PermissionError as exc:
            raise macprivacy.explained(exc) from exc
        except OSError as exc:
            raise SparseError(f"{path}: not opened ({exc.strerror}; a symbolic link?)") from None
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise SparseError(f"{path} is not a regular file")
        if os.path.basename(os.path.dirname(path)) != "bands":      # (which SparseBundleDisk notes all together)
            note_source(local_version(path, os.fstat(fd)))
        return os.fdopen(fd, "rb")
    return opener
