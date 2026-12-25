"""AFF (the Advanced Forensic Format, AFF1 to AFF3, as afflib and aimage write it): the disk inside one .aff file.

Written for this project from Simson Garfinkel's published description of the format ("AFF: A New Format for
Storing Hard Drive Images", Communications of the ACM 49(2), 2006, and afflib's documentation of its segments), and
checked against Digital Corpora's AFF images by comparing every byte with the E01 copies beside them.

The file starts with "AFF10\\r\\n\\0", then a chain of segments: "AFF\\0", the name's length, the data's length and a
32-bit argument (all big-endian), the name, the data, then "ATT\\0" and the segment's whole length. The disk is in
`pageN` segments (`segN` in the earliest files), each `pagesize` bytes (the argument of the `pagesize` or `segsize`
segment) but the last; `imagesize` is a 64-bit quadword (two big-endian halves, low first). A page's argument says
how it is stored: bit 0 set, compressed; bits 4 to 7 the method (0 zlib, 2 LZMA, 3 all zeros: the data is the page's
length). Other segments describe the acquisition: the device's model and serial, the command, the date, and the
image's MD5, SHA-1 and SHA-256. A segment named `NAME/aes256` is encrypted (afflib's AES-256 encryption) and
`NAME/sha256` a signature: an encrypted file is refused by name. AFD (a folder of .aff files), AFM (metadata beside
a raw image) and AFF4 (a different, zip-based format) are not read.
"""

from __future__ import annotations

import io
import lzma
import struct
import threading
import zlib
from collections import OrderedDict

from . import neverread, seeking
from .unread import answered

MAGIC = b"AFF10\r\n\0"
SEGMENT, TAIL = b"AFF\0", b"ATT\0"
MAX_NAME = 1024
MAX_SEGMENTS = 4_000_000
MAX_PAGE = 1 << 30
MIN_PAGE = 512
MAX_IMAGE = 1 << 50                     # 1 PiB: a declared image size past this is refused
MAX_METADATA = 1 << 20
CACHE_BYTES = 256 << 20
COMPRESSED, ALGORITHM, ALG_ZLIB, ALG_LZMA, ALG_ZERO = 0x1, 0xF0, 0x00, 0x20, 0x30
TEXT = ("device_model", "device_sn", "device_manufacturer", "acquisition_commandline", "acquisition_date",
        "creator", "afflib_version", "case_num", "image_gid")


class AffError(Exception):
    pass


class AffReadError(AffError, OSError):
    pass


@answered()
def is_aff(fh) -> bool:
    try:
        fh.seek(0)
        return fh.read(8) == MAGIC
    except OSError:
        return False


def _quad(data: bytes) -> int | None:
    if len(data) != 8:
        return None
    low, high = struct.unpack(">II", data)
    return high << 32 | low


class AffDisk(io.RawIOBase):
    """The disk inside an AFF file, as a seekable file object; `fh` is the open file (local or remote)."""

    def __init__(self, fh, name: str = "", more=()):
        """`more`: the other files of an AFD folder, (file, name) in order: their pages and segments join the
        first's, as one image."""
        self.fh, self.name = fh, name
        self.files = [fh] + [f for f, _ in more]
        pages: dict[int, tuple[int, int, int, int]] = {}
        meta: dict[str, bytes] = {}
        args: dict[str, int] = {}
        encrypted = count = 0
        for index, (fh, name) in enumerate([(fh, name)] + list(more)):
            count, encrypted = self._scan(index, fh, name, pages, meta, args, count, encrypted)
        if encrypted:
            raise AffError(f"an encrypted AFF ({encrypted} segments with afflib's AES-256 encryption): not read")
        self._finish(pages, meta, args, count, len(self.files))

    def _scan(self, index: int, fh, name: str, pages: dict, meta: dict, args: dict, count: int, encrypted: int):
        fh.seek(0, io.SEEK_END)
        total = fh.tell()
        fh.seek(0)
        if fh.read(8) != MAGIC:
            raise AffError(f"{name or 'the file'} is not an AFF file (AFF10 header)")
        at = 8
        while at + 16 <= total:
            fh.seek(at)
            head = fh.read(16)
            if len(head) < 16:
                break
            if head[:4] != SEGMENT:
                raise AffError(f"no segment at byte {at} (found {head[:4]!r}): the file is damaged or cut short")
            name_length, data_length, arg = struct.unpack_from(">III", head, 4)
            end = at + 16 + name_length + data_length + 8
            if name_length > MAX_NAME or end > total:
                raise AffError(f"the segment at byte {at} runs past the file ({name_length}-byte name, "
                               f"{data_length} bytes of data)")
            count += 1
            if count > MAX_SEGMENTS:
                raise AffError(f"more than {MAX_SEGMENTS} segments")
            segment = fh.read(name_length).decode("latin-1")
            data_at = at + 16 + name_length
            if segment.endswith("/aes256"):
                encrypted += 1
            elif "/" in segment:
                pass                                        # a signature (NAME/sha256), not read
            elif segment.startswith(("page", "seg")) and segment[4 if segment[0] == "p" else 3:].isdigit():
                number = segment[4 if segment[0] == "p" else 3:]
                if len(number) <= 15:           # page numbers past 10 ** 15 lie beyond MAX_IMAGE: not read
                    pages[int(number)] = (index, data_at, data_length, arg)
            else:
                args.setdefault(segment, arg)
                if data_length <= MAX_METADATA and segment in TEXT + ("imagesize", "md5", "sha1", "sha256",
                                                                     "badsectors", "devicesectors") \
                        and segment not in meta:
                    fh.seek(data_at)
                    meta[segment] = fh.read(data_length)
            at = end
        return count, encrypted

    def _finish(self, pages: dict, meta: dict, args: dict, count: int, file_count: int) -> None:
        page_size = args.get("pagesize", args.get("segsize"))
        if not page_size or not MIN_PAGE <= page_size <= MAX_PAGE:
            raise AffError(f"no usable page size ({page_size!r}; AFF pages are {MIN_PAGE} bytes to 1 GiB)")
        pages = {n: p for n, p in pages.items() if n * page_size < MAX_IMAGE}
        size = _quad(meta.get("imagesize", b""))
        if size is None:                        # no imagesize: the pages present, the last one as it is
            size = max(pages) * page_size + self._stored_length(pages[max(pages)], page_size) if pages else 0
        if size > MAX_IMAGE:
            raise AffError(f"an image size of {size} bytes is past what this reads ({MAX_IMAGE})")
        self.page_size, self.size, self.pages = page_size, size, pages
        # Pages the size calls for that the file does not hold: (first, count) ranges, from the stored pages
        self.missing: list[tuple[int, int]] = []
        expected, total = 0, -(-size // page_size)
        for n in sorted(pages):
            if n >= total:
                break
            if n > expected:
                self.missing.append((expected, n - expected))
            expected = n + 1
        if expected < total:
            self.missing.append((expected, total - expected))
        self.missing_pages = sum(count for _, count in self.missing)
        self.sector_size = args.get("sectorsize") or 512
        text = {k: meta[k].decode("utf-8", "replace").strip().strip('"') for k in TEXT if k in meta and k != "image_gid"}
        self.aff_evidence = {"segments": count, "pages": len(pages), "files": file_count, **text,
                         "md5": meta["md5"].hex() if len(meta.get("md5", b"")) == 16 else None,
                         "sha1": meta["sha1"].hex() if len(meta.get("sha1", b"")) == 20 else None,
                         "sha256": meta["sha256"].hex() if len(meta.get("sha256", b"")) == 32 else None,
                         "bad_sectors": _quad(meta.get("badsectors", b""))}
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._cached = 0
        self._lock, self._io_lock = threading.Lock(), threading.Lock()
        self.pos = 0
        self.cache_path = getattr(self.fh, "cache_path", None)
        self.allocated = None

    def _stored_length(self, page, page_size: int) -> int:
        index, data_at, length, arg = page
        if arg & COMPRESSED and arg & ALGORITHM == ALG_ZERO and length == 4:
            self.files[index].seek(data_at)
            return struct.unpack(">I", self.files[index].read(4))[0]
        if not arg & COMPRESSED:
            return length
        return page_size

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        e = self.aff_evidence
        parts = [f"AFF image ({e['pages']} pages of {self.page_size >> 20} MiB"
                 + (f", in an AFD folder of {e['files']} files" if e.get("files", 1) > 1 else "")]
        for key, label in (("device_model", "device"), ("device_sn", "serial"), ("acquisition_date", "acquired"),
                           ("acquisition_commandline", "command")):
            if e.get(key):
                parts.append(f"{label} {e[key]!r}" + (self._date_basis() if key == "acquisition_date" else ""))
        if self.missing_pages:
            parts.append(f"{self.missing_pages} page(s) not in the file: read as zeros")
        if e.get("bad_sectors"):
            parts.append(f"{e['bad_sectors']} bad sector(s) at acquisition")
        return "; ".join(parts) + ")"

    def _date_basis(self) -> str:
        """What acquisition_date's clock is: FTK Imager writes the acquiring computer's local time there (checked on
        4.2.2.0 and 8.3.0.27 at UTC-7: their reports 20:17:29 and 21:38:41, the segments the same; their E01s hold
        UTC); no zone is recorded."""
        creator = str(self.aff_evidence.get("creator") or "")
        if creator.startswith("ADI"):
            return (" (the acquiring computer's local time, no zone recorded: FTK Imager writes AFF times so, checked "
                    "on 4.2.2.0 and 8.3.0.27" + ("" if creator in ("ADI4.2.2.0", "ADI8.3.0.27")
                                                 else f"; {creator} not checked") + ")")
        return " (no zone recorded)"

    def page(self, n: int) -> bytes:
        """Page `n`'s bytes, decompressed; a page not in the file is zeros."""
        with self._lock:
            data = self._cache.get(n)
            if data is not None:
                self._cache.move_to_end(n)
                neverread.again(self, n)
                return data
        want = min(self.page_size, self.size - n * self.page_size)
        found = self.pages.get(n)
        where = f"page {n}"
        if found is None:
            data = bytes(want)
        else:
            index, data_at, length, arg = found
            if length > self.page_size + (1 << 20):
                raise AffReadError(f"{where}: {length} stored bytes for a {self.page_size}-byte page")
            with self._io_lock, neverread.making(self, n):
                self.files[index].seek(data_at)
                raw = self.files[index].read(length)
            if len(raw) < length:
                raise AffReadError(f"{where} is cut short")
            if not arg & COMPRESSED:
                data = raw
            elif arg & ALGORITHM == ALG_ZERO:
                data = bytes(want)
            elif arg & ALGORITHM == ALG_ZLIB:
                engine = zlib.decompressobj()
                try:
                    data = engine.decompress(raw, self.page_size)
                except zlib.error as exc:
                    raise AffReadError(f"{where} does not decompress: {exc}") from None
                if not engine.eof:   # the zlib truncation audit (2026-10-24): the stream ends, its Adler-32 checked
                    raise AffReadError(f"{where} is cut short: its compressed stream does not end")
            elif arg & ALGORITHM == ALG_LZMA:
                try:      # the stream's header sets the decoder's dictionary: held to the page size, and a margin
                    engine = lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=self.page_size + (64 << 20))
                    data = engine.decompress(raw, self.page_size)
                except lzma.LZMAError as exc:
                    raise AffReadError(f"{where} does not decompress (LZMA): {exc}") from None
                if not engine.eof:
                    raise AffReadError(f"{where} is cut short: its LZMA stream does not end")
            else:
                raise AffReadError(f"{where}: compression method {arg & ALGORITHM:#x} is not one AFF defines")
            if len(data) < want:
                raise AffReadError(f"{where} holds {len(data)} bytes, not {want}")
        data = data[:want]
        with self._lock:
            if n not in self._cache:
                self._cache[n] = data
                self._cached += len(data)
                while self._cached > CACHE_BYTES and len(self._cache) > 1:
                    _, old = self._cache.popitem(last=False)
                    self._cached -= len(old)
        return data

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Fetch the stored pages behind disk ranges in one batch."""
        wanted = set()
        for offset, length in ranges:
            first = max(0, offset) // self.page_size
            last = min(self.size - 1, offset + max(length, 1) - 1) // self.page_size
            wanted.update(range(first, last + 1))
        total = 0
        for index, fh in enumerate(self.files):
            raw = [(self.pages[n][1], self.pages[n][2]) for n in sorted(wanted)
                   if n in self.pages and self.pages[n][0] == index]
            if raw and hasattr(fh, "prefetch_ranges"):
                total += fh.prefetch_ranges(raw, progress) or 0
        return total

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
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        while done < want:
            n, inside = divmod(self.pos + done, self.page_size)
            data = self.page(n)
            step = min(want - done, len(data) - inside)
            if step <= 0:
                break
            buffer[done:done + step] = data[inside:inside + step]
            done += step
        neverread.note(self, self.pos, done)
        self.pos += done
        return done

    def unread_sectors(self, offset: int, length: int) -> list[tuple[int, int]]:
        """(first sector, count) ranges in [offset, offset + length) of pages the file does not hold."""
        out = []
        per = max(1, self.page_size // self.sector_size)
        for first, count in self.missing:
            lo, hi = first * self.page_size, (first + count) * self.page_size
            if lo < offset + length and hi > offset:
                out.append((first * per, count * per))
        return out

    def close(self):
        for fh in self.files:
            try:
                fh.close()
            except Exception:
                pass
        super().close()
