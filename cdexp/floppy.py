"""Floppy disk container formats, read as the plain sector image inside them; and DOS 1.x floppies.

- ImageDisk (`.imd`, Dave Dunfield's format, documented with it): an ASCII header and comment ended by 0x1A,
  then one record per track (mode, cylinder, head, sector count, sector size or a size table, the sector
  numbering map and optional cylinder and head maps), then each sector's data record: unavailable, normal, or
  "compressed" (one byte repeated), each also with deleted-data and data-error variants.
- Teledisk (`.td0`, Sydex): a 12-byte header ("TD", or "td" when the rest of the file is compressed with
  "advanced compression": LZSS with adaptive Huffman coding, Okumura and Yoshizaki's LZHUF), an optional comment
  block, then tracks of sectors, each sector's data raw, as a repeated 2-byte pattern, or run-length coded.
  Teledisk 1.x (version byte below 20) compresses with LZW instead ("old advanced" compression, as libdsk calls
  it): the body after the header is one little-endian bit stream of blocks, each a 16-bit field (a quarter of
  the block's bit count, three times its number of codes) and that many 12-bit codes; the table starts afresh
  in each block (0-255 literal bytes, entries from 256, none added for the block's first code, frozen once code
  4095 exists); no clear or end codes; the data ends with the input. Described by Dan Gordon's retrocompressor
  (MIT; its lzw module and td0.rs), checked here against a Teledisk 1.05 image and the uncompressed image of the
  same disk made by the same program.

Sectors are laid out as a raw dump has them: tracks in cylinder then head order, sectors by their sector number.
Sectors the image does not hold (unreadable on the original disk, or left out by Teledisk as DOS called them free)
read as zeros. A file on them says so (neverread.py), and so does one on sectors recorded with a data error, whose bytes are
there but may be wrong (files.data_errors_said). `describe()` counts both, and those marked deleted.

DOS 1.x floppies (160 KB and 320 KB; also the 180 KB and 360 KB sizes) have no BIOS parameter block, so FAT
readers refuse them. Their geometry follows from the size and the media byte that starts the FAT; `bpbless_fat`
presents the volume with that parameter block filled in.
"""

from __future__ import annotations

import io
import struct

from . import neverread, seeking
from .unread import answered


class FloppyError(Exception):
    pass


MAX_IMAGE = 64 << 20   # sectors and decompressed data a floppy container may hold (real ones: under 3 MiB)


def _visible(text: str) -> str:
    """Text from the image shown safely: control characters (terminal escapes) as \\xNN."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)


class FloppyDisk(io.RawIOBase):
    """The sectors of a floppy container, as one raw image in memory (floppies are at most a few MiB)."""

    def __init__(self, image: bytes, what: str, fh=None, lost=(), errors=()):
        """`lost`: the (offset, length) of each part of it that the container does not hold. `errors`: of each it holds as
        read with a data error (the sector's checksum was wrong)."""
        self.image, self.size, self.what, self.pos = image, len(image), what, 0
        self.fh = fh
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None
        self.cdexp_never_read = neverread.Record(lost, self.size)
        self.cdexp_data_errors = neverread.Record(errors, self.size)

    def unread_sectors(self, offset: int, length: int) -> list[tuple[int, int]]:
        """The (first sector, count) ranges in [offset, offset + length) that hold what the container lacks, by 512 bytes
        (cdexp_never_read has them exactly: a floppy's own sectors can be smaller)."""
        return [(at // 512, (at + n - 1) // 512 - at // 512 + 1)
                for at, n in self.cdexp_never_read.within(offset, length)]

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        return self.what

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        data = self.image[self.pos:self.pos + len(buffer)]
        buffer[:len(data)] = data
        neverread.note(self, self.pos, len(data))
        self.pos += len(data)
        return len(data)

    def prefetch_ranges(self, ranges, progress=None) -> int:
        return 0   # all in memory already

    def close(self):
        if self.fh is not None:
            try:
                self.fh.close()
            except Exception:
                pass
        super().close()


class _Tracks:
    """Sectors gathered per (cylinder, head), laid out as a raw dump."""

    def __init__(self):
        self.tracks: dict[tuple[int, int], dict[int, bytes | None]] = {}
        self.sizes: dict[tuple[int, int], int] = {}
        self.laid_out = 0      # bytes image() will build: every sector of a track is padded to its largest
        self.lost: list[tuple[int, int]] = []       # (offset, length) in image() of each it had no data for
        self.wrong: list[tuple[int, int]] = []      # and of each read with a data error
        self.marked: set[tuple[int, int, int]] = set()      # (cylinder, head, sector) of those
        self.missing = self.deleted = self.errors = self.duplicates = 0

    def add(self, cylinder: int, head: int, sector: int, size: int, data: bytes | None, deleted=False, error=False):
        self.total = getattr(self, "total", 0) + size
        if self.total > MAX_IMAGE:
            raise FloppyError(f"the image declares more than {MAX_IMAGE >> 20} MiB of sectors: not a floppy")
        track = self.tracks.setdefault((cylinder, head), {})
        if sector in track:
            self.duplicates += 1
            if track[sector] is not None or data is None:
                return
        before = len(track) * self.sizes.get((cylinder, head), 0)
        track[sector] = data
        if error and data is not None:
            self.marked.add((cylinder, head, sector))
        self.sizes[(cylinder, head)] = max(self.sizes.get((cylinder, head), 0), size)
        self.laid_out += len(track) * self.sizes[(cylinder, head)] - before
        if self.laid_out > MAX_IMAGE:
            raise FloppyError(f"the image lays out more than {MAX_IMAGE >> 20} MiB of sectors: not a floppy")
        self.deleted += bool(deleted)
        self.errors += bool(error)

    def image(self) -> bytes:
        out = bytearray()
        for key in sorted(self.tracks):
            size = self.sizes[key]
            for sector in sorted(self.tracks[key]):
                data = self.tracks[key][sector]
                if data is None:
                    self.missing += 1
                    self.lost.append((len(out), size))
                    data = b""
                elif (*key, sector) in self.marked:
                    self.wrong.append((len(out), size))
                out += data[:size].ljust(size, b"\0")
        return bytes(out)

    def geometry(self) -> str:
        cylinders = len({c for c, _ in self.tracks})
        heads = len({h for _, h in self.tracks})
        counts = sorted({len(s) for s in self.tracks.values()})
        sizes = sorted(set(self.sizes.values()))
        spt = "/".join(str(c) for c in counts)
        return f"{cylinders} cylinders, {heads} head{'s' if heads > 1 else ''}, {spt} sectors of " \
               f"{'/'.join(str(s) for s in sizes)} bytes"

    def notes(self) -> str:
        parts = []
        if self.missing:
            parts.append(f"{self.missing} sector(s) not in the image, read as zeros")
        if self.deleted:
            parts.append(f"{self.deleted} marked deleted")
        if self.errors:
            parts.append(f"{self.errors} recorded with data errors")
        if self.duplicates:
            parts.append(f"{self.duplicates} duplicate sector(s)")
        return "; ".join(parts)


# -- ImageDisk -------------------------------------------------------------------------------------------------

def is_imd(head: bytes) -> bool:
    return head.startswith(b"IMD ") and b"\x1a" in head[:4096]


def read_imd(data: bytes, lost: list | None = None, errors: list | None = None) -> tuple[bytes, str]:
    """(its sectors, what it is); what of them it does not hold is added to `lost`, and what was read with a data error to
    `errors`, as by the other readers here."""
    end = data.find(b"\x1a")
    if not data.startswith(b"IMD ") or end < 0:
        raise FloppyError("not an ImageDisk image")
    header = data[:end].decode("latin-1", "replace")
    first, _, comment = header.partition("\r\n")
    tracks = _Tracks()
    pos = end + 1
    while pos < len(data):
        if pos + 5 > len(data):
            raise FloppyError(f"ImageDisk track record cut short at offset {pos}")
        mode, cylinder, head, count, size_code = data[pos:pos + 5]
        pos += 5
        numbers = data[pos:pos + count]
        pos += count
        cylinders = heads = None
        if head & 0x80:
            cylinders = data[pos:pos + count]
            pos += count
        if head & 0x40:
            heads = data[pos:pos + count]
            pos += count
        if size_code == 0xFF:
            sizes = list(struct.unpack_from(f"<{count}H", data, pos))
            pos += 2 * count
        elif size_code <= 6:
            sizes = [128 << size_code] * count
        else:
            raise FloppyError(f"ImageDisk sector size code {size_code} at offset {pos}")
        for i in range(count):
            if pos >= len(data):
                raise FloppyError("ImageDisk sector records cut short")
            kind = data[pos]
            pos += 1
            size = sizes[i]
            if kind == 0:
                content = None
            elif kind in (1, 3, 5, 7):
                content = data[pos:pos + size]
                pos += size
            elif kind in (2, 4, 6, 8):
                content = bytes([data[pos]]) * size
                pos += 1
            else:
                raise FloppyError(f"ImageDisk sector record type {kind} at offset {pos - 1}")
            # the maps give the cylinder and head written in the sector's ID field; the track is where it is read
            tracks.add(cylinder, head & 0x0F, numbers[i], size, content,
                       deleted=kind in (3, 4, 7, 8), error=kind in (5, 6, 7, 8))
        del mode, cylinders, heads
    image = tracks.image()
    if lost is not None:
        lost += tracks.lost
    if errors is not None:
        errors += tracks.wrong
    what = f"ImageDisk image ({_visible(first.strip())}; {tracks.geometry()}"
    notes = tracks.notes()
    comment = comment.strip()
    what += (f"; {notes}" if notes else "") + (f"; comment '{_visible(comment[:120])}'" if comment else "") + ")"
    return image, what


# -- Teledisk ---------------------------------------------------------------------------------------------------

def _td_crc(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0xA097) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def is_td0(head: bytes) -> bool:
    return len(head) >= 12 and head[:2] in (b"TD", b"td") and _td_crc(head[:10]) == struct.unpack_from("<H", head, 10)[0]


def _expand(method: int, block: bytes, size: int) -> bytes:
    if method == 0:
        return block[:size]
    if method == 1:   # a 2-byte pattern, repeated
        count, = struct.unpack_from("<H", block, 0)
        return (block[2:4] * count)[:size]
    if method == 2:   # runs: (0, n, n literal bytes) or (k, n, a 2^k-byte pattern repeated n times)
        out, i = bytearray(), 0
        while len(out) < size and i + 1 < len(block):
            kind, n = block[i], block[i + 1]
            i += 2
            if kind == 0:
                out += block[i:i + n]
                i += n
            else:
                length = 1 << kind
                out += block[i:i + length] * n
                i += length
        return bytes(out[:size])
    raise FloppyError(f"Teledisk sector encoding {method}")


def read_td0(data: bytes, lost: list | None = None, errors: list | None = None) -> tuple[bytes, str]:
    if not is_td0(data[:12]):
        raise FloppyError("not a Teledisk image (or its header fails its CRC)")
    signature, version, stepping, sides = data[:2], data[4], data[7], data[9]
    body = data[12:]
    if signature == b"td":
        body = lzw1x_decode(body) if version < 20 else lzhuf_decode(body)
    pos = 0
    comment = ""
    if stepping & 0x80:
        length, = struct.unpack_from("<H", body, 2)
        comment = body[10:10 + length].replace(b"\0", b"\n").decode("latin-1", "replace").strip()
        pos = 10 + length
    tracks = _Tracks()
    while pos < len(body):
        count = body[pos]
        if count == 0xFF:
            break
        cylinder, head = body[pos + 1], body[pos + 2]
        pos += 4
        for _ in range(count):
            if pos + 6 > len(body):
                raise FloppyError("Teledisk sector header cut short")
            _, _, sector, size_code, flags, _ = body[pos:pos + 6]
            pos += 6
            size = 128 << size_code if size_code < 8 else 0
            content = None
            if not flags & 0x30 and size_code < 8:
                length, = struct.unpack_from("<H", body, pos)
                method = body[pos + 2]
                content = _expand(method, body[pos + 3:pos + 2 + length], size)
                pos += 2 + length
            tracks.add(cylinder, head & 0x0F, sector, size, content, deleted=bool(flags & 0x04),
                       error=bool(flags & 0x02))
    image = tracks.image()
    if lost is not None:
        lost += tracks.lost
    if errors is not None:
        errors += tracks.wrong
    what = (f"Teledisk image (format {version // 10}.{version % 10}"   # Teledisk 1.05 writes 1.1, 2.15 writes 2.1
            + (", advanced compression" if signature == b"td" else "") + f"; {tracks.geometry()}")
    notes = tracks.notes()
    what += (f"; {notes}" if notes else "") + (f"; comment '{_visible(comment[:120])}'" if comment else "") + ")"
    del sides
    return image, what


# -- LZHUF (Teledisk 2.x advanced compression) -----------------------------------------------------------------

N, F, THRESHOLD = 4096, 60, 2
N_CHAR = 256 - THRESHOLD + F          # 314 symbols: 256 bytes and match lengths 3..60
T = N_CHAR * 2 - 1                    # tree size
R = T - 1                             # root
MAX_FREQ = 0x8000
P_LEN = bytes([3] + [4] * 3 + [5] * 8 + [6] * 12 + [7] * 24 + [8] * 16)
P_CODE = bytes([0x00, 0x20, 0x30, 0x40, 0x50, 0x58, 0x60, 0x68, 0x70, 0x78, 0x80, 0x88, 0x90, 0x94, 0x98, 0x9C,
                0xA0, 0xA4, 0xA8, 0xAC, 0xB0, 0xB4, 0xB8, 0xBC, 0xC0, 0xC2, 0xC4, 0xC6, 0xC8, 0xCA, 0xCC, 0xCE,
                0xD0, 0xD2, 0xD4, 0xD6, 0xD8, 0xDA, 0xDC, 0xDE, 0xE0, 0xE2, 0xE4, 0xE6, 0xE8, 0xEA, 0xEC, 0xEE,
                0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF])
D_CODE = bytearray(256)
D_LEN = bytearray(256)
for _i in range(64):   # the decoder's tables: which upper-position code a byte starts with, and its length
    _bits = P_LEN[_i]
    _span = 1 << (8 - _bits) if _bits < 8 else 1
    for _b in range(P_CODE[_i], P_CODE[_i] + _span):
        D_CODE[_b], D_LEN[_b] = _i, _bits


class HuffModel:
    """LZHUF's adaptive Huffman tree (shared by the decoder and, in the tests, an encoder)."""

    def __init__(self):
        self.freq = [0] * (T + 1)
        self.prnt = [0] * (T + N_CHAR)
        self.son = [0] * T
        for i in range(N_CHAR):
            self.freq[i] = 1
            self.son[i] = i + T
            self.prnt[i + T] = i
        i, j = 0, N_CHAR
        while j <= R:
            self.freq[j] = self.freq[i] + self.freq[i + 1]
            self.son[j] = i
            self.prnt[i] = self.prnt[i + 1] = j
            i += 2
            j += 1
        self.freq[T] = 0xFFFF
        self.prnt[R] = 0

    def _reconstruct(self) -> None:
        freq, son, prnt = self.freq, self.son, self.prnt
        j = 0
        for i in range(T):   # collect the leaves, halving their counts
            if son[i] >= T:
                freq[j] = (freq[i] + 1) // 2
                son[j] = son[i]
                j += 1
        i, j = 0, N_CHAR
        while j < T:   # rebuild the inner nodes, keeping the list sorted by count
            f = freq[i] + freq[i + 1]
            k = j - 1
            while f < freq[k]:
                k -= 1
            k += 1
            freq[k + 1:j + 1] = freq[k:j]
            freq[k] = f
            son[k + 1:j + 1] = son[k:j]
            son[k] = i
            i += 2
            j += 1
        for i in range(T):
            k = son[i]
            prnt[k] = i
            if k < T:
                prnt[k + 1] = i

    def update(self, c: int) -> None:
        freq, son, prnt = self.freq, self.son, self.prnt
        if freq[R] == MAX_FREQ:
            self._reconstruct()
        c = prnt[c + T]
        while True:
            freq[c] += 1
            k = freq[c]
            l = c + 1
            if k > freq[l]:   # out of order: swap with the last node of a lower count
                l += 1
                while k > freq[l]:
                    l += 1
                l -= 1
                freq[c] = freq[l]
                freq[l] = k
                i = son[c]
                prnt[i] = l
                if i < T:
                    prnt[i + 1] = l
                j = son[l]
                son[l] = i
                prnt[j] = c
                if j < T:
                    prnt[j + 1] = c
                son[c] = j
                c = l
            c = prnt[c]
            if c == 0:
                return


def lzw1x_decode(data: bytes) -> bytes:
    """Teledisk 1.x "old advanced" compression (see the module docstring): blocks of 12-bit LZW codes."""
    bits_total = len(data) * 8
    padded = data + bytes(4)
    pos = 0
    out = bytearray()

    def take(n: int) -> int:   # n <= 16: from the 3 bytes that hold them (never the whole input as one number)
        nonlocal pos
        i = pos >> 3
        v = (padded[i] | padded[i + 1] << 8 | padded[i + 2] << 16) >> (pos & 7)
        pos += n
        return v & ((1 << n) - 1)

    while bits_total - pos >= 16:
        size = take(16)
        if size == 0:
            break
        if size % 3 or size // 3 > 4096:
            raise FloppyError("Teledisk 1.x compressed data: a bad block size")
        codes = size // 3
        if bits_total - pos < codes * 12:
            raise FloppyError("Teledisk 1.x compressed data cut short")
        table: list[bytes] = [bytes([i]) for i in range(256)]
        previous = None
        for _ in range(codes):
            code = take(12)
            if code < len(table):
                current = table[code]
            elif code == len(table) and previous is not None:
                current = previous + previous[:1]
            else:
                raise FloppyError("Teledisk 1.x compressed data: a code not yet defined")
            if previous is not None and len(table) < 4096:
                table.append(previous + current[:1])
            out += current
            previous = current
            if len(out) > MAX_IMAGE:
                raise FloppyError(f"old advanced compression expands past {MAX_IMAGE >> 20} MiB: not a floppy")
    return bytes(out)


def lzhuf_decode(data: bytes) -> bytes:
    """Decompress LZHUF data to the end of the input (Teledisk does not record the decompressed size)."""
    model = HuffModel()
    son = model.son
    text = bytearray(b" " * N)
    r = N - F
    out = bytearray()
    total_bits = len(data) * 8
    state = [0, 0, 0]   # bit buffer, bits in it, next input byte

    def bits(n: int) -> int:
        buf, count, at = state
        while count < n:   # past the end of the input: zeros, as LZHUF's reader gives
            buf = (buf << 8) | (data[at] if at < len(data) else 0)
            at += 1
            count += 8
        count -= n
        state[0], state[1], state[2] = buf & ((1 << count) - 1), count, at
        return buf >> count

    def used() -> int:
        return state[2] * 8 - state[1]

    while used() < total_bits:
        c = son[R]
        while c < T:
            c = son[c + bits(1)]
        c -= T
        model.update(c)
        if used() > total_bits:
            break
        if c < 256:
            if len(out) > MAX_IMAGE:
                raise FloppyError(f"advanced compression expands past {MAX_IMAGE >> 20} MiB: not a floppy")
            out.append(c)
            text[r] = c
            r = (r + 1) & (N - 1)
        else:
            i = bits(8)
            high = D_CODE[i] << 6
            for _ in range(D_LEN[i] - 2):
                i = (i << 1) | bits(1)
            position = high | (i & 0x3F)
            start = (r - position - 1) & (N - 1)
            if len(out) > MAX_IMAGE:
                raise FloppyError(f"advanced compression expands past {MAX_IMAGE >> 20} MiB: not a floppy")
            for k in range(c - 255 + THRESHOLD):
                b = text[(start + k) & (N - 1)]
                out.append(b)
                text[r] = b
                r = (r + 1) & (N - 1)
    return bytes(out)


# -- opening ---------------------------------------------------------------------------------------------------

MAX_FILE = 64 << 20   # far beyond any floppy container (an 2.88 MB disk, a 1.2 MB 8-inch one)


@answered()
def open_container(disk):
    """The sector image inside an ImageDisk or Teledisk file, or None if `disk` is neither."""
    try:
        disk.seek(0)
        head = disk.read(4096)
    except Exception:
        return None
    kind = "imd" if is_imd(head) else "td0" if is_td0(head[:12]) else "msa" if is_msa(head) else None
    if kind is None:
        return None
    if disk.size > MAX_FILE:
        raise FloppyError(f"a {kind} file of {disk.size} bytes is too large to be a floppy image")
    disk.seek(0)
    data = disk.read(disk.size)
    lost: list[tuple[int, int]] = []
    errors: list[tuple[int, int]] = []
    image, what = {"imd": read_imd, "td0": read_td0, "msa": read_msa}[kind](data, lost, errors)
    return FloppyDisk(image, what, disk, lost, errors)


# -- Magic Shadow Archiver (.msa, Atari ST) ---------------------------------------------------------------------
#
# A 10-byte big-endian header (0x0E0F, sectors per track, sides - 1, first and last track), then each track of each
# side: a 16-bit length and the track's bytes, stored as they are when the length is a whole track, otherwise
# run-length coded (0xE5, the byte, a 16-bit count; any other byte stands for itself). Checked against Hatari's hmsa.

def is_msa(head: bytes) -> bool:
    if len(head) < 10 or head[:2] != b"\x0e\x0f":
        return False
    spt, sides, first, last = struct.unpack_from(">HHHH", head, 2)
    return 1 <= spt <= 21 and sides in (0, 1) and first <= last <= 85


def read_msa(data: bytes, lost: list | None = None, errors: list | None = None) -> tuple[bytes, str]:
    del errors          # the format has no place for them
    if not is_msa(data[:10]):   # its own check too: the sizes below come from this header
        raise FloppyError("not an MSA image (or its header names an impossible geometry)")
    spt, sides, first, last = struct.unpack_from(">HHHH", data, 2)
    if (last + 1) * (sides + 1) * spt * 512 > MAX_IMAGE:
        raise FloppyError(f"the MSA header declares more than {MAX_IMAGE >> 20} MiB: not a floppy")
    sides += 1
    track_size = spt * 512
    out = bytearray(first * sides * track_size)   # tracks before the first are not in the file: zeros
    if lost is not None and out:
        lost.append((0, len(out)))
    pos = 10
    packed_tracks = 0
    for _track in range(first, last + 1):
        for _side in range(sides):
            if pos + 2 > len(data):
                raise FloppyError("MSA file cut short")
            length, = struct.unpack_from(">H", data, pos)
            pos += 2
            chunk = data[pos:pos + length]
            pos += length
            if len(chunk) < length:
                raise FloppyError("MSA file cut short")
            if length == track_size:
                out += chunk
                continue
            packed_tracks += 1
            track = bytearray()
            i = 0
            while i < len(chunk) and len(track) < track_size:
                if chunk[i] == 0xE5:
                    if i + 4 > len(chunk):
                        raise FloppyError("MSA run cut short")
                    value, count = chunk[i + 1], struct.unpack_from(">H", chunk, i + 2)[0]
                    track += bytes([value]) * min(count, track_size - len(track))
                    i += 4
                else:
                    track.append(chunk[i])
                    i += 1
            if len(track) != track_size:
                raise FloppyError("an MSA track does not decode to a whole track")
            out += track
    what = (f"MSA image (Magic Shadow Archiver, Atari ST; {last - first + 1} tracks from {first}, {sides} side(s), "
            f"{spt} sectors of 512 bytes; {packed_tracks} tracks run-length coded)")
    return bytes(out), what


# -- DOS 1.x floppies (no BIOS parameter block) -----------------------------------------------------------------

# size -> media byte: (sectors per cluster, reserved, FATs, root entries, total sectors, media, sectors per FAT,
# sectors per track, heads)
DOS1 = {163840: (0xFE, (1, 1, 2, 64, 320, 0xFE, 1, 8, 1)),
        184320: (0xFC, (1, 1, 2, 64, 360, 0xFC, 2, 9, 1)),
        327680: (0xFF, (2, 1, 2, 112, 640, 0xFF, 1, 8, 2)),
        368640: (0xFD, (2, 1, 2, 112, 720, 0xFD, 2, 9, 2))}


class _PatchedBoot(io.RawIOBase):
    """A volume whose first sector shows a filled-in BIOS parameter block."""

    def __init__(self, fh, sector0: bytes):
        self.fh, self.sector0, self.pos = fh, sector0, 0
        fh.seek(0, io.SEEK_END)
        self.size = fh.tell()

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        self.fh.seek(self.pos)
        data = bytearray(self.fh.read(len(buffer)))
        if self.pos < 512:
            n = min(len(data), 512 - self.pos)
            data[:n] = self.sector0[self.pos:self.pos + n]
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


def bpbless_fat(fh):
    """A DOS 1.x FAT12 floppy (no BIOS parameter block) as a stream with one filled in, or None."""
    fh.seek(0, io.SEEK_END)
    size = fh.tell()
    if size not in DOS1:
        return None
    media, (spc, reserved, fats, roots, total, _, spf, spt, heads) = DOS1[size]
    fh.seek(0)
    boot = bytearray(fh.read(512))
    fh.seek(512)
    fat = fh.read(3)
    if len(boot) < 512 or fat != bytes([media, 0xFF, 0xFF]):
        return None
    if struct.unpack_from("<H", boot, 11)[0] in (512, 1024, 2048, 4096) and boot[13]:
        return None   # it has a parameter block: not ours to fill in
    struct.pack_into("<HBHBHHBHHH", boot, 11, 512, spc, reserved, fats, roots, total, media, spf, spt, heads)
    if boot[0] not in (0xEB, 0xE9):
        boot[0:3] = b"\xeb\x3c\x90"
    boot[510:512] = b"\x55\xaa"
    return _PatchedBoot(fh, bytes(boot))


def atari_fat(fh):
    """An Atari ST disk (`.st`, or the sectors of an `.msa`): FAT12 with a standard BIOS parameter block, but a 68000
    boot sector (a BRA instruction, no 0x55AA), which FAT readers refuse. Returns (a stream whose first sector has an
    x86 jump and 0x55AA, a note) or None. The note says whether the boot sector is executable: its big-endian words
    sum to 0x1234 (where Atari boot-sector programs, and boot-sector viruses, lived)."""
    fh.seek(0, io.SEEK_END)
    size = fh.tell()
    fh.seek(0)
    boot = bytearray(fh.read(512))
    if len(boot) < 512 or boot[510:512] == b"\x55\xaa" or boot[0] in (0xEB, 0xE9):
        return None
    sector, spc, reserved, fats, roots, total, media, spf, spt, heads = struct.unpack_from("<HBHBHHBHHH", boot, 11)
    if sector != 512 or spc not in (1, 2, 4, 8) or not 1 <= reserved <= 4 or fats not in (1, 2) \
            or not 16 <= roots <= 512 or media < 0xF0 or not 1 <= spf <= 12 or not 1 <= heads <= 2 \
            or not 8 <= spt <= 21 or total * 512 > size or total * 512 < size - 512 * spt * heads * 4:
        return None
    fh.seek(reserved * 512)
    if fh.read(3)[1:3] != b"\xff\xff":
        return None
    executable = sum(struct.unpack(">256H", bytes(boot))) & 0xFFFF == 0x1234
    serial = boot[8:11].hex()
    boot[0:3] = b"\xeb\x3c\x90"
    boot[510:512] = b"\x55\xaa"
    note = (f"Atari ST disk (68000 boot sector, serial {serial}; "
            + ("its boot sector is executable: checksum 0x1234" if executable else "boot sector not executable") + ")")
    return _PatchedBoot(fh, bytes(boot)), note
