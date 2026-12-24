"""SquashFS (the read-only compressed Linux file system: live CDs and installers, appliances, container base
layers, and every Ubuntu snap under ``/var/lib/snapd/snaps``), read through ``dissect.squashfs``: its files and
folders, their modification time, owner and mode, and their contents (gzip, LZO, LZ4, XZ and Zstandard compression).
gzip and XZ use Python's built-in ``zlib`` and ``lzma``, LZO and LZ4 dissect.util's decoders (checked with
mksquashfs 4.7.5's images, 2026-12-03). For Zstandard dissect.squashfs wants Python 3.14's ``compression.zstd`` or
``backports.zstd``; where neither is there, cdexp gives it its own Zstandard decoder (``zstdframe``: 3.14's module or
the ``zstandard`` package, each block decoded no further than the block size). Without any, a Zstandard volume is
reported as recognised-but-not-read.

SquashFS is read-only, so there is nothing to recover: no deleted entries, no slack. cdexp adapts dissect.squashfs
to the small reader interface that ``index._build_optical`` and ``files.open_entry`` share with the other
read-only file systems (optical, UDF, HFS+/APFS, the archives, EROFS, F2FS and ReiserFS): ``entries()`` lists the
tree once, ``entry(ref)`` finds one by its reference and ``open(entry)`` returns a file-like object for its bytes.
``ref`` is the inode number, which SquashFS makes unique per inode; the walked inodes are kept so a later read opens
the same one (``SquashFS.get`` takes a packed block/offset, not an inode number, so it cannot look one up).
"""

from __future__ import annotations

import datetime
import io
import lzma
import struct
import zlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from dissect.squashfs import SquashFS
from dissect.squashfs.c_squashfs import c_squashfs
from dissect.squashfs.exceptions import Error as _DissectSquashError

from .names import escape_component
from . import account, lzodata, zstdframe
from .unread import answered, reason, unanswered

ZSTD_COMPRESSION = 6


class _Zstd:
    """dissect.squashfs's decompressor interface over cdexp's Zstandard decoder: no block decodes past `expected`."""

    def decompress(self, data: bytes, expected: int) -> bytes:
        return zstdframe.decompress(data, expected)


class _Lzo:
    """The same over cdexp's LZO wrapper (lzodata): damaged data is an error of that file. dissect.squashfs takes
    dissect.util's Python decoder, which gave wrong bytes for some damaged blocks the native one refuses."""

    def decompress(self, data: bytes, expected: int) -> bytes:
        return lzodata.decompress(data, expected)


def _with_zstd(initialize):
    def initialize_or_zstd(id: int, options):
        if id == c_squashfs.LZO_COMPRESSION:
            return _Lzo()
        try:
            return initialize(id, options)
        except ValueError:          # "Compression ID 6 requested but module ... is not available"
            if id != ZSTD_COMPRESSION:
                raise
            return _Zstd()
    initialize_or_zstd.cdexp = True
    return initialize_or_zstd


def _install_zstd() -> None:
    """dissect.squashfs looks its decompressor up through `compression.initialize` as each image opens: a fallback
    for the one it cannot serve on Python 3.13 (found 2026-12-03: every Zstandard SquashFS image was not read), and
    cdexp's own for LZO."""
    from dissect.squashfs import compression

    if not getattr(compression.initialize, "cdexp", False):
        compression.initialize = _with_zstd(compression.initialize)


_install_zstd()

if TYPE_CHECKING:
    from typing import BinaryIO

    from dissect.squashfs.squashfs import INode

MAGIC = b"hsqs"
METADATA = c_squashfs.SQUASHFS_METADATA_SIZE      # 8 KiB: what a metadata block holds, whatever the data block size
MAX_ENTRIES = 10_000_000
MAX_DEPTH = 256               # directories deeper than this are listed but not descended (a safety cap)
MAX_LINK = 4096               # a symlink target longer than this (a crafted image) is not read into memory


class _SquashFS(SquashFS):
    """dissect.squashfs decompresses a metadata block to no more than the image's data block size. With blocks of 4 KiB
    (mksquashfs -b 4096) that is half of it: LZ4 refused the volume, and cdexp's Zstandard decoder gave the first half."""

    def _read_block(self, block: int, length: int | None = None) -> tuple[int, bytes]:
        if length is not None:
            return super()._read_block(block, length)
        self.fh.seek(block)
        header, = struct.unpack("<H", self.fh.read(2))
        size = header & ~c_squashfs.SQUASHFS_COMPRESSED_BIT
        data = self.fh.read(size)
        if not header & c_squashfs.SQUASHFS_COMPRESSED_BIT:
            data = self._compression.decompress(data, METADATA)
        return block + 2 + size, data


def _loc(inode: INode) -> int:
    """An inode's physical location (metadata block, then offset), as dissect.squashfs's own ``get`` packs it: a
    stable identity the image cannot forge a collision for, used as the reader-assigned reference."""
    return (inode.block << 16) | inode.offset


def _has_loc(inode) -> bool:
    return isinstance(getattr(inode, "block", None), int) and isinstance(getattr(inode, "offset", None), int)

# A damaged image may fail inside dissect.squashfs in ways beyond its own Error (including a decompressor's error, as
# directory metadata and file data are compressed); a partial failure lists what it can rather than crashing.
# TypeError, AttributeError: an inode of a type it does not know, or not its directory entry's. NotImplementedError: dissect.squashfs raises it for an unsupported compression id or a pre-4.0 big-endian image.
_READ_ERRORS = (_DissectSquashError, NotImplementedError, OSError, ValueError, struct.error, EOFError, IndexError,
                KeyError, TypeError, AttributeError, zlib.error, lzma.LZMAError, zstdframe.ZstdUnavailable)


class SquashfsError(Exception):
    pass


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # the inode number
    runs: list = field(default_factory=list)   # no volume byte runs: data is compressed in blocks
    btime: int | None = None
    mtime: int | None = None      # nanoseconds since the epoch
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None  # the POSIX mode
    uid: int | None = None
    gid: int | None = None


def is_squashfs(fh: BinaryIO) -> bool:
    """True if the volume starts with the SquashFS magic (little-endian ``hsqs``)."""
    try:
        fh.seek(0)
        return fh.read(4) == MAGIC
    except (OSError, ValueError):
        return False


def _ns(when) -> int | None:
    """dissect.squashfs gives a UTC ``datetime``; store nanoseconds since the epoch, as the other readers do."""
    if isinstance(when, datetime.datetime):
        return int(when.timestamp() * 1_000_000_000)
    if isinstance(when, (int, float)):
        return int(when) * 1_000_000_000
    return None


class SquashFsFS:
    tells_no_answer = True      # `unreadable` has an unread.NoAnswer for a folder the source did not answer for

    def __init__(self, fh: BinaryIO):
        self.problems: list[str] = []
        self.unreadable: dict[str, str] = {}
        try:
            fh.seek(0)   # dissect.squashfs reads the superblock from the current position; is_squashfs left it at 4
            self.fs = _SquashFS(fh)
            root = self.fs.get("/")
            # reading the root inode's fields forces its (compressed) metadata, which can fail on a damaged image
            self.root_entry = Entry("/", "", "dir", 0, _loc(root), mtime=_ns(root.mtime),
                                    attributes=root.mode, uid=root.uid, gid=root.gid)
        except _READ_ERRORS as exc:
            raise SquashfsError(str(exc)) from exc
        self._root_inode = root
        self._by_ref: dict[int, Entry] = {self.root_entry.ref: self.root_entry}
        self._inodes: dict[int, INode] = {self.root_entry.ref: root}
        self._entries: list[Entry] | None = None
        self._gap: OSError | None = None        # why the walk is short: the disk's source did not answer

    def describe(self) -> str:
        return "SquashFS file system"

    @staticmethod
    def _kind(inode: INode) -> str:
        if inode.is_dir():
            return "dir"
        if inode.is_symlink():
            return "symlink"
        if inode.is_file():
            return "file"
        return "other"

    def _link(self, inode: INode, path: str) -> str | None:
        """A symlink's target, read only if within MAX_LINK (so a crafted huge target is not read into memory)."""
        if (inode.size or 0) > MAX_LINK:
            self.problems.append(f"{path}: symlink target is {inode.size} bytes (over {MAX_LINK}); not read")
            return None
        return inode.link

    def _entry_of(self, child: INode, path: str, text: str) -> Entry:
        kind = self._kind(child)
        # ref is the inode's physical location (metadata block, offset): the reader assigns it, the image cannot make two
        # different inodes collide, and the same location always reads the same bytes, so a shared ref (a hard link) is
        # not a misattribution. inode_number is a label the image chooses.
        return Entry(path, text, kind, 0 if kind == "dir" else (child.size or 0), _loc(child), mtime=_ns(child.mtime),
                     link=self._link(child, path) if kind == "symlink" else None, attributes=child.mode, uid=child.uid,
                     gid=child.gid)

    def _short(self, path: str, exc: BaseException) -> None:
        """A directory not listed, or in part."""
        if path not in self.unreadable:
            self.unreadable[path] = reason(exc, f"{type(exc).__name__}: {exc}"[:500] if unanswered(exc) else None)
            self.problems.append(f"{path}: not listed ({exc})")
        self._gap = self._gap or unanswered(exc)

    def entries(self) -> list[Entry]:
        from .index import retry_remote

        if self._entries is not None:
            return self._entries
        out: list[Entry] = []
        # Directory locations already walked, so a crafted or damaged image whose directory points back at an
        # ancestor (or itself) is listed once, not descended into forever.
        walked: set[int] = {self.root_entry.ref}
        stack: list[tuple[str, INode, int]] = [("", self._root_inode, 0)]
        count = 0
        while stack:
            parent_path, node, depth = stack.pop()
            try:                # a directory the disk's source does not give whole, after more tries, is not listed
                children = retry_remote(answered()(lambda: list(node.iterdir())))
            except (OSError, *_READ_ERRORS) as exc:
                self._short(parent_path or "/", exc)
                continue
            for child in children:
                name = child.name
                if name in (".", ".."):
                    continue
                text = escape_component(name)
                path = f"{parent_path}/{text}"
                try:
                    entry = retry_remote(answered()(lambda: self._entry_of(child, path, text)))
                except (OSError, *_READ_ERRORS) as exc:
                    if unanswered(exc):             # not an entry of another kind: one that is missing
                        self._short(parent_path or "/", exc)
                        continue
                    self.problems.append(f"{path}: not read ({exc})")
                    entry = Entry(path, text, "other", 0, _loc(child) if _has_loc(child) else len(out))
                kind = entry.kind
                out.append(entry)
                self._by_ref.setdefault(entry.ref, entry)     # first wins: a shared location is the same inode
                self._inodes.setdefault(entry.ref, child)
                count += 1
                if count > MAX_ENTRIES:
                    self.problems.append(f"more than {MAX_ENTRIES} entries: the rest are not listed")
                    self._entries = out
                    return out
                if kind == "dir":
                    if entry.ref in walked:
                        self.problems.append(f"{path}: a directory already walked at this location; "
                                             f"listed but not descended (a cycle in the image)")
                    elif depth >= MAX_DEPTH:
                        self.problems.append(f"{path}: directories nested deeper than {MAX_DEPTH}; not descended")
                    else:
                        walked.add(entry.ref)
                        stack.append((path, child, depth + 1))
        self._entries = out
        return out

    def _ask_again(self) -> None:
        """What is not in the tree may be in what the source did not give of it: its error, and a new walk next time."""
        gap, self._gap = self._gap, None
        if gap is not None:
            self._entries = None
            self.unreadable.clear()
            raise gap

    @account.made_again()       # what the walk did not get elsewhere on the volume is no loss to an entry that is found
    def entry(self, ref: int) -> Entry:
        if self._entries is None:
            self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            self._ask_again()
            raise SquashfsError(f"no inode {ref} in the SquashFS tree")
        return found

    def open(self, entry: Entry):
        if entry.kind == "dir":
            return io.BytesIO(b"")
        if entry.kind == "symlink":
            return io.BytesIO((entry.link or "").encode("utf-8", "surrogateescape"))
        if self._entries is None:
            self.entries()
        inode = self._inodes.get(entry.ref)
        if inode is None:
            self._ask_again()
            raise SquashfsError(f"no inode {entry.ref} in the SquashFS tree")
        try:
            with answered():
                return _Reader(inode.open())
        except _READ_ERRORS as exc:
            if unanswered(exc):
                raise
            raise SquashfsError(str(exc)) from exc


class _Reader(io.RawIOBase):
    """Wraps dissect.squashfs's file stream so a decompression error on damaged data surfaces as SquashfsError (the
    reader family's contract) rather than a raw zlib or lzma error, and callers see ContentsUnavailable."""

    def __init__(self, inner):
        self._inner = inner

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._inner.tell()

    @answered()
    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        try:
            return self._inner.seek(offset, whence)
        except _READ_ERRORS as exc:
            raise SquashfsError(str(exc)) from exc

    @answered()
    def read(self, size: int = -1) -> bytes:
        try:
            return self._inner.read(size)
        except _READ_ERRORS as exc:
            raise SquashfsError(str(exc)) from exc

    @answered()
    def readinto(self, buffer) -> int:
        try:
            data = self._inner.read(len(buffer))
        except _READ_ERRORS as exc:
            raise SquashfsError(str(exc)) from exc
        buffer[: len(data)] = data
        return len(data)
