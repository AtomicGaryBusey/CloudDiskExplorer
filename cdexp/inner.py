"""A file inside another source, read as a disk: "inner:SOURCE#[VOLUME:]PATH".

SOURCE is anything cdexp opens (a saved name, URL, image path, or another prefixed source); VOLUME picks one of
its volumes ("auto" when left out: the largest with a file system); PATH is the file. The file is found through
the volume's index, as `cat` finds it, and read the same way, so it can sit in an archive (a VHD inside a zip in
a blob) or in any file system cdexp reads (a zip, a VHDX or an ISO on an NTFS volume). What it holds is then
opened like any image: a VHD, VHDX or DMG container is unwrapped, and an archive is browsed as volume 0.

Reads go to the file's own bytes where they lie unchanged in the outer source (a stored archive member, an
unfragmented or fragmented file of a file system): those are fetched in large batches. A compressed member is
decompressed on the way, which makes random reads slow (stream.Decompressed restarts from its nearest saved
state, up to 16 MiB back, for a zlib stream; from the member's start for others).
"""

from __future__ import annotations

import hashlib
import io

from . import seeking
from .unread import unanswered

# Disk images and containers by their own signatures, for a file whose name does not say what it is (a renamed archive
# or image: the GUI offers Open inside by name, and by these from the viewer's first bytes). (offset, bytes, what).
IMAGE_SIGNATURES = [
    (0, b"EVF\x09\x0d\x0a\xff\x00", "EWF image (E01)"),
    (0, b"EVF2\x0d\x0a\x81\x00", "EWF2 image (Ex01)"),
    (0, b"LVF\x09\x0d\x0a\xff\x00", "EWF logical evidence (L01)"),
    (0, b"vhdxfile", "VHDX image"),
    (0, b"conectix", "VHD image"),
    (0, b"KDMV", "VMDK image"),
    (0, b"# Disk DescriptorFile", "VMDK descriptor"),
    (0, b"QFI\xfb", "QCOW image"),
    (0x40, b"\x7f\x10\xda\xbe", "VDI image"),
    (512, b"EFI PART", "disk image (GPT)"),
    (0x8001, b"CD001", "ISO 9660 image"),
]
ARCHIVE_TYPES = ("ZIP archive", "7-Zip archive", "RAR archive", "gzip data", "bzip2 data", "xz data", "Zstandard data",
                 "Cabinet archive", "tar archive")


def openable_as(head: bytes) -> str | None:
    """What a file's first bytes say it is, where that is something cdexp opens inside (an archive or a disk image),
    or None. Formats known only from their end (a fixed VHD's footer, a DMG's koly block) are not seen here; a ZIP
    package (Office, JAR, APK) counts, as it is browsed as a ZIP."""
    from . import filetype

    for offset, magic, what in IMAGE_SIGNATURES:
        if head[offset:offset + len(magic)] == magic:
            return what
    found = filetype.identify(lambda offset, length: head[offset:offset + length], len(head))
    if found and (found["type"] in ARCHIVE_TYPES or "zip" in found["extensions"]
                  or found["type"].startswith(("Office Open XML", "OpenDocument", "Java archive", "Android"))):
        return found["type"]
    if len(head) >= 512 and head[510:512] == b"\x55\xaa" and any(head[446 + 16 * n + 4] for n in range(4)) \
            and all(head[446 + 16 * n] in (0, 0x80) for n in range(4)):
        return "disk image (MBR)"          # a partition table: each entry's boot flag 0 or 0x80, one typed
    return None


def split_outer(source: str) -> tuple[str, str]:
    """(outer source, "[VOLUME:]PATH") of an inner: source, at the last "#" that a path follows ("/..." or
    "VOLUME:/..."): a file inside may have "#" in its name (NIST's cfreds_2015_data_leakage_rm#2.dd). Any source that
    split at its last "#" before splits the same way. With no such "#", at the last one (for the error to name)."""
    body = source[len("inner:"):]
    at = len(body)
    while True:
        at = body.rfind("#", 0, at)
        if at < 0:
            outer, _, selector = body.rpartition("#")
            return outer, selector
        rest = body[at + 1:]
        colon = rest.find(":/")
        if rest.startswith("/") or (colon > 0 and "/" not in rest[:colon] and "#" not in rest[:colon]):
            return body[:at], rest


def split(source: str) -> tuple[str, str, str]:
    """(outer source, volume label, path) of an inner: source."""
    outer, selector = split_outer(source)
    sep = "#" if "#" in source[len("inner:"):] else ""
    if not sep or not outer or not selector:
        raise ValueError("inner:SOURCE#[VOLUME:]PATH, for example inner:evidence.zip#/disk.vhd")
    label, path = "auto", selector
    if not selector.startswith("/"):
        at = selector.find(":/")
        if at <= 0:
            raise ValueError(f"inner: the path {selector!r} must start with / (or VOLUME:/)")
        label, path = selector[:at], selector[at + 1:]
    return outer, label, path


class Folder:
    """The files beside one inside a source, for parts.discover: those of its folder in the volume's index that are not
    deleted (what a deleted one's place holds can be another file's by now)."""

    def __init__(self, session):
        self.session = session
        self.folder, self.rows = None, {}

    def _key(self, name: str) -> str:
        return name.casefold() if self.session.case_insensitive else name

    def row(self, path: str):
        """The entry at `path`, whose folder is listed once: a set can claim thousands of parts."""
        folder, _, name = path.rpartition("/")
        if folder != self.folder:
            self.folder, self.rows = folder, {}
            for row in self.session.index.children(folder, include_deleted=False):
                if row["kind"] == "file":
                    self.rows.setdefault(self._key(row["name"]), row)
        return self.rows.get(self._key(name))

    def remote(self, source: str) -> bool:
        return False

    def name(self, source: str) -> str:
        return source.rpartition("/")[2]        # by "/" only: a "\\" is part of a name here, on Windows too

    def sibling(self, source: str, name: str) -> str:
        return f"{source.rpartition('/')[0]}/{name}"

    def exists(self, source: str) -> bool:
        return self.row(source) is not None

    def head(self, source: str, n: int) -> bytes:
        from . import files

        row = self.row(source)
        if row is None:
            return b""
        try:
            fh, _, _ = files.open_entry(self.session.volume, row)
            return fh.read(min(n, row["size"] or 0))
        except (files.ContentsUnavailable, OSError, EOFError, ValueError) as exc:
            if unanswered(exc) is not None:
                raise
            return b""

    def names(self, source: str) -> set[str]:
        self.row(source)
        return {row["name"] for row in self.rows.values()}


class InnerDisk(io.RawIOBase):
    """One file of an opened volume, as a seekable disk object with the methods cdexp's readers expect."""

    def __init__(self, fh, size: int, parent, volume, runs, unit: int, selector: str, what: str, close=None):
        self.fh, self.size, self.parent, self.volume = fh, size, parent, volume
        self.runs, self.unit = runs, unit
        self.what = what
        self.pos = 0
        self._close = close
        self.name = selector.rsplit("/", 1)[-1]
        base = getattr(parent, "cache_path", None)
        self.cache_path = None
        if base is not None:
            self.cache_path = base / f"inner-{hashlib.sha256(selector.encode()).hexdigest()[:16]}"
            self.cache_path.mkdir(parents=True, exist_ok=True)
        self.allocated = None

    @property
    def stats(self):
        return getattr(self.parent, "stats", None)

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
        want = min(len(buffer), max(0, self.size - self.pos))
        if want <= 0:
            return 0
        self.fh.seek(self.pos)
        data = self.fh.read(want)
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Map ranges of this file to the outer source's bytes and fetch those (when the file is stored there)."""
        if not self.runs or not getattr(self.volume, "is_contiguous", False):
            from .blob import not_mapped

            return not_mapped()
        from .files import _disk_ranges

        mapped = []
        for start, length in ranges:
            mapped.extend(_disk_ranges(self.volume, self.runs, self.unit, start, start + length))
        if not mapped:
            return 0
        return self.parent.prefetch_ranges(mapped, progress=progress)

    def close(self):
        if self._close is not None:
            self._close()
            self._close = None
        super().close()
