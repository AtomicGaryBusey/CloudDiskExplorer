"""Btrfs (the copy-on-write Linux file system: the default root on Fedora, openSUSE/SUSE and a growing share of
Linux cloud VMs), read through ``dissect.btrfs``: the files and folders of its default subvolume, their times
(including the birth time Btrfs keeps), owner, mode and contents, with zlib, LZO and (where dissect.btrfs's backend
is present) Zstandard extent compression decoded by dissect.btrfs.

Scope, v1: the **default subvolume** (FS_TREE) only. dissect.btrfs's ``subvolumes`` yields just that tree, so other
subvolumes and snapshots — which hold prior states and deleted data, and are forensically valuable — are not yet
enumerated as their own volumes; that needs walking the Btrfs ROOT_TREE and is a follow-up (see TODO.md). Deleted
files are not recovered either (a copy-on-write filesystem leaves old trees behind; a separate effort).

cdexp adapts dissect.btrfs to the reader interface ``index._build_optical`` and ``files.open_entry`` share with the
other read-only walks (``entries()``, ``entry(ref)``, ``open(entry)``). ``ref`` is a reference the reader assigns as
it walks (not the Btrfs inode number, which the image chooses and could repeat), so it cannot collide and a read
never returns another inode's bytes; the walked inodes are kept for the read.
"""

from __future__ import annotations

import bisect
import contextvars
import hashlib
import io
import lzma
import struct
import weakref
import zlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from dissect.btrfs import Btrfs
from dissect.btrfs.exceptions import Error as _DissectBtrfsError
from dissect.util.stream import AlignedStream

from . import seeking
from .names import escape_component
from .neverread import proving
from .bounded import Table
from .unread import unanswered

if TYPE_CHECKING:
    from typing import BinaryIO

    from dissect.btrfs.btrfs import INode

SB_OFFSET = 0x10000
MAGIC = b"_BHRfS_M"           # at offset 0x40 of the superblock (0x10040 on the volume)
MAX_ENTRIES = 10_000_000
MAX_DEPTH = 256
MAX_RUNS = 1_000_000          # runs of one file given for its place on the volume; past it, none
MAX_SUBVOLUME_PATH = 4096    # characters of a subvolume's path from the top level (volinfo); longer is refused
MAX_SUBVOLUMES = 100_000      # subvolumes looked for beyond those a folder leads to
MAX_LINK = 4096               # a symlink target longer than this (a crafted image) is not read into memory

# A compressed extent holds at most 128 KiB of a file (BTRFS_MAX_UNCOMPRESSED, fs/btrfs/compression.h), an inline one
# less. dissect.btrfs decodes zlib and Zstandard extents with no bound (a crafted extent of a few MiB could make
# gigabytes), and Zstandard only with Python 3.14's compression.zstd or backports.zstd: on 3.13 a Zstandard-compressed
# file was not read at all. cdexp decodes both itself, no further than that bound, Zstandard through zstdframe (3.14's
# module, else the zstandard package cdexp already uses), and LZO's segments one by one, stopping once they pass it
# (dissect bounds each segment, not their sum: an extent of many segments made as many times a segment's worth).
MAX_EXTENT_BYTES = 128 * 1024


def _decode_extent(original, whole=False):
    """`whole`: for an extent with sectors of its own. One can decode to fewer bytes than its sectors hold, where the
    file ended inside the last: Linux reads zeros after them. dissect.btrfs gave the next extent's data there."""
    def decode(buf: bytes, compression: int, encryption: int, sector_size: int) -> bytes:
        from dissect.btrfs.c_btrfs import c_btrfs

        if encryption:          # said before anything is decoded
            raise NotImplementedError("Btrfs extent encryption is not supported")
        if compression not in (c_btrfs.BTRFS_COMPRESS_ZLIB, c_btrfs.BTRFS_COMPRESS_ZSTD,
                               c_btrfs.BTRFS_COMPRESS_LZO):
            return original(buf, compression, encryption, sector_size)
        if compression == c_btrfs.BTRFS_COMPRESS_LZO:
            out = _lzo_extent(buf, sector_size)
        elif compression == c_btrfs.BTRFS_COMPRESS_ZLIB:
            engine = zlib.decompressobj()
            out = engine.decompress(buf, MAX_EXTENT_BYTES + 1)
            if whole and len(out) <= MAX_EXTENT_BYTES and not engine.eof:
                raise ValueError(f"a compressed extent cut short: its zlib data ends after {len(out)} bytes")
        else:
            from . import zstdframe

            out = zstdframe.decompress(buf, MAX_EXTENT_BYTES + 1)
        if len(out) > MAX_EXTENT_BYTES:
            raise ValueError(f"a compressed extent decodes to more than {MAX_EXTENT_BYTES} bytes, more than Btrfs "
                             f"stores in one: a damaged or crafted extent")
        return out.ljust(MAX_EXTENT_BYTES, b"\0") if whole else out

    decode.cdexp = True
    return decode


def _lzo_extent(buf: bytes, sector_size: int) -> bytes:
    """An LZO extent as the kernel writes it (fs/btrfs/lzo.c, and dissect.btrfs's reading of it): a 4-byte total,
    then segments of a 4-byte length and their data, none crossing a sector's last 4 bytes; decoded segment by
    segment, no further than MAX_EXTENT_BYTES in all."""
    from dissect.btrfs.stream import _lzo_worst_compress

    from . import lzodata

    if not 512 <= sector_size <= 65536:
        raise ValueError(f"a sector of {sector_size} bytes")
    data = io.BytesIO(buf)
    total = int.from_bytes(data.read(4), "little")      # the compressed size, these 4 bytes in it
    limit = _lzo_worst_compress(sector_size)
    out = bytearray()
    while True:
        length = int.from_bytes(data.read(4), "little")
        if length == 0:
            if data.tell() < total:
                raise ValueError(f"a compressed extent cut short: its LZO data ends after {len(out)} bytes")
            break
        # The kernel compresses one sector into each segment, never longer than LZO's worst case for it. Refused
        # before decoding: dissect.util's native decoder does not stop at its buffer length (a 300-byte segment
        # asked for 100 bytes gave 4,096), so a long crafted segment could decode to far more.
        if length > limit:
            raise ValueError(f"an LZO segment of {length} bytes, longer than one sector compresses to ({limit})")
        piece = lzodata.decompress(data.read(length), limit)
        if len(piece) > sector_size:
            raise ValueError(f"an LZO segment decodes to {len(piece)} bytes, more than a sector ({sector_size})")
        out += piece
        if len(out) > MAX_EXTENT_BYTES:
            break                           # said by the caller
        left = sector_size - (data.tell() % sector_size)
        if left < 4:
            data.seek(left, io.SEEK_CUR)
    return bytes(out)


def _install_decoder() -> None:
    from dissect.btrfs import btrfs as _btrfs_module, stream as _stream_module

    for module in (_stream_module, _btrfs_module):
        if not getattr(module.decode_extent, "cdexp", False):
            module.decode_extent = _decode_extent(module.decode_extent, whole=module is _stream_module)


_install_decoder()


# dissect.btrfs walks a tree by what its nodes say, with no check: a node of 0 items made its binary search go round
# for ever (one zeroed sector: a root item gone, so the tree's root was address 0, which it reads as zeros), and so
# could a node that points to itself or to one above it, or a chunk none of whose devices is here. Linux refuses such
# nodes (fs/btrfs/disk-io.c, tree-checker.c); what is checked here is what makes every walk end.
MAX_LEVEL = 7                       # BTRFS_MAX_LEVEL - 1: the highest level a tree's root can have


# Each tree block has a checksum of its own, and on one device mostly a second copy (the DUP profile). dissect.btrfs reads
# the first and checks nothing, so a damaged one was listed as it was. Linux checks the checksum, the block's address, the
# file system's ID and the generation the block above gives, and reads the other copy where one is wrong
# (btrfs_validate_extent_buffer, verify_parent_transid).
MAX_BLOCKS_KEPT = 1 << 16           # damaged tree blocks told apart, for their number
MAX_BLOCKS_SHOWN = 3
MAX_SECTORS_KEPT = 1 << 14          # damaged sectors of one file told apart, for their number
FILES_KEPT = 32                     # files read last whose damaged sectors are kept; of others, only the words
FILES_SAID = 100_000                # and those of so many
MAX_COMPRESSED = 128 * 1024         # BTRFS_MAX_COMPRESSED: of an extent, on the disk
CSUM_TREE = 7                       # BTRFS_CSUM_TREE_OBJECTID
CSUM_OBJECT, CSUM_KEY = (1 << 64) - 10, 128     # BTRFS_EXTENT_CSUM_OBJECTID, BTRFS_EXTENT_CSUM_KEY
SECTOR_SIZES = (2048, 4096, 8192, 16384, 32768, 65536)      # that Linux takes
CSUM_SIZES = {0: 4, 1: 8, 2: 32, 3: 32}
NOT_CHECKED = ("Btrfs keeps no checksums of this file's contents (it was written with nodatacow or nodatasum, as journals and "
               "virtual machines' disks often are), so damage or a change in them does not show")
NODATASUM = 1                       # BTRFS_INODE_NODATASUM: the file was written without checksums (chattr +C)
METADATA_UUID = 1 << 10             # BTRFS_FEATURE_INCOMPAT_METADATA_UUID: btrfstune -m gave the volume another ID
_XXH = (0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9, 0x85EBCA77C2B2AE63, 0x27D4EB2F165667C5)
# the tree blocks with no sound copy a piece of work was led through: a set, where someone wants to know
_led_through: contextvars.ContextVar = contextvars.ContextVar("cdexp_btrfs_led_through", default=None)
# called with the size of each tree block before it is read from the disk (not for one the tree still keeps)
_before_read: contextvars.ContextVar = contextvars.ContextVar("cdexp_btrfs_before_read", default=None)


def _xxhash64(data: bytes) -> int:
    """XXH64, seed 0, of 32 bytes or more in whole 8-byte words, as a tree block and a superblock are."""
    mask = (1 << 64) - 1
    p1, p2, p3, p4, p5 = _XXH
    words = struct.unpack(f"<{len(data) // 8}Q", data)
    lanes = [(p1 + p2) & mask, p2, 0, -p1 & mask]
    whole = len(words) // 4 * 4
    for n in range(4):
        v = lanes[n]
        for word in words[n:whole:4]:
            v = (v + word * p2) & mask
            v = ((v << 31 | v >> 33) & mask) * p1 & mask
        lanes[n] = v
    h = sum((v << r | v >> 64 - r) & mask for v, r in zip(lanes, (1, 7, 12, 18))) & mask
    for v in lanes:
        k = v * p2 & mask
        h = ((h ^ ((k << 31 | k >> 33) & mask) * p1 & mask) * p1 + p4) & mask
    h = (h + len(data)) & mask
    for word in words[whole:]:
        k = word * p2 & mask
        h ^= ((k << 31 | k >> 33) & mask) * p1 & mask
        h = (((h << 27 | h >> 37) & mask) * p1 + p4) & mask
    h = (h ^ h >> 33) * p2 & mask
    h = (h ^ h >> 29) * p3 & mask
    return h ^ h >> 32


def _checksum(kind: int, data: bytes) -> bytes | None:
    """A block's checksum as Btrfs stores it (its superblock's csum_type), or None for a type not known here."""
    if kind == 0:
        from dissect.util.hash import crc32c

        return struct.pack("<I", crc32c.crc32c(data))
    if kind == 1:
        return struct.pack("<Q", _xxhash64(data))
    if kind == 2:
        return hashlib.sha256(data).digest()
    if kind == 3:
        return hashlib.blake2b(data, digest_size=32).digest()
    return None


class _Blocks:
    """The damage met in a volume's tree blocks: those read from another copy, and those with no sound copy."""

    def __init__(self, sb):
        self.kind, self.size = sb.csum_type, sb.nodesize
        # the ID its blocks have: the superblock's own field for it holds zeros unless the flag is set
        self.id = bytes(sb.metadata_uuid if sb.incompat_flags & METADATA_UUID else sb.fsid)
        self.mended = Table(MAX_BLOCKS_KEPT)    # logical address: what is wrong with the first copy
        self.unsound = Table(MAX_BLOCKS_KEPT)   # ... with every copy

    def wrong(self, raw: bytes, address: int, generation: int | None) -> str | None:
        """What is wrong with a copy of the block at a logical address, or None."""
        if len(raw) != self.size:
            return f"{len(raw)} of its {self.size} bytes could be read"
        want = _checksum(self.kind, raw[32:])
        if want is not None and raw[:len(want)] != want:
            return "only zeros" if not any(raw) else "its checksum is wrong"
        there, = struct.unpack_from("<Q", raw, 48)
        if there != address:
            return f"its header gives its address as {there:#x}"
        if raw[32:48] != self.id:
            return "its header has another file system's ID"
        made, = struct.unpack_from("<Q", raw, 80)
        if generation is not None and made != generation:
            return f"it is of generation {made}, not {generation}"
        return None

    def headed(self, raw: bytes, address: int) -> bool:
        return len(raw) == self.size and struct.unpack_from("<Q", raw, 48)[0] == address and raw[32:48] == self.id

    @staticmethod
    def note(where: Table, address: int, why: str):
        where.put(address, where.get(address, why))

    @staticmethod
    def _some(where: dict) -> str:
        shown = [f"{address:#x}: {why}" for address, why in list(where.items())[:MAX_BLOCKS_SHOWN]]
        return "; ".join(shown + ([f"and {len(where) - len(shown)} more"] if len(where) > len(shown) else []))

    def said(self) -> list[str]:
        """In words, for the volume's notes and the index's problems."""
        out = []
        for where, what in ((self.mended, "damaged in the first copy and read from another, which is sound"),
                            (self.unsound, "damaged in every copy there is: what was read through them can be wrong, and "
                                           "entries can be missing")):
            if where:
                least = "at least " if where.full else ""
                out.append(f"tree blocks {what}: {least}{len(where)} (logical address {self._some(where)})")
        return out


class _Sectors:
    """The damage met in one file's contents, by the logical address of the sector."""

    def __init__(self):
        self.mended = Table(MAX_SECTORS_KEPT)       # read from another copy
        self.unsound = Table(MAX_SECTORS_KEPT)      # wrong in every copy there is
        self.unchecked = Table(MAX_SECTORS_KEPT)    # no checksum found, though the file should have them
        self.readers = weakref.WeakSet()            # that are open: what they find is still to come

    def said(self) -> str:
        out = []
        for where, one, several in (            # (the MCP server matches these words: tell it before a change)
                (self.unsound, *(f"{verb} checksum in every copy there is: the bytes there are damaged or were changed "
                                 "outside the file system" for verb in ("fails its", "fail their"))),
                (self.mended, "is damaged in the first copy and was read from another, which is sound",
                 "are damaged in the first copy and were read from another, which is sound"),
                (self.unchecked, "has no checksum that could be read, so it was not checked",
                 "have no checksum that could be read, so they were not checked")):
            if where:
                shown = ", ".join(hex(address) for address in list(where)[:MAX_BLOCKS_SHOWN])
                more = f" and {len(where) - MAX_BLOCKS_SHOWN} more" if len(where) > MAX_BLOCKS_SHOWN else ""
                out.append(f"{'at least ' if where.full else ''}{len(where)} of the sectors read of this file "
                           f"{one if len(where) == 1 else several} "
                           f"(logical address {shown}{more})")
        return "; ".join(out)


class _CheckedData:
    """The volume's logical addresses as a file's extents are read from them (ExtentStream seeks and reads, no more),
    each whole sector held against the checksum tree. Linux does the same (btrfs_data_csum_ok) and gives an I/O error
    where no copy is right; here the first copy's bytes are given and `sectors` says so."""

    def __init__(self, btrfs, sectors: _Sectors):
        self.btrfs, self.sectors, self.pos = btrfs, sectors, 0
        self.kind, self.sector = btrfs.sb.csum_type, btrfs.sector_size
        self.size = CSUM_SIZES[self.kind]
        self.item = (0, b"")            # the checksums read last: the address of the first, and they

    def seek(self, offset: int) -> int:
        self.pos = seeking.position(self.pos, None, offset)
        return self.pos

    def read(self, length: int) -> bytes:
        start = self.pos - self.pos % self.sector
        skip, count = self.pos - start, -(-(self.pos + length) // self.sector) - start // self.sector
        data = self._checked(start, count * self.sector)[skip:skip + length]
        self.pos += len(data)
        return data

    def _checked(self, start: int, length: int) -> bytes:
        with proving() as proof:
            data, proof.right = self._held_against(start, length)
        return data

    def _held_against(self, start: int, length: int) -> tuple[bytes, bool]:
        """The bytes, and whether each of their sectors was right by its checksum, in the copy it is given from."""
        fh = self.btrfs._logical_fh
        try:
            fh.seek(start)
            data = fh.read(length)
        except OSError as exc:          # a bad sector; a source that does not answer says nothing of the file
            if unanswered(exc) is not None or not any(self._others(at) for at in (start, start + length - self.sector)):
                raise
            pieces = []
            for at in range(start, start + length, self.sector):
                pieces.append(self._mended(at, exc))
                if len(pieces[-1]) < self.sector:       # the end of what there is, however long the extent says it is
                    break
            data = b"".join(pieces)
        out, right = None, not len(data) % self.sector
        for at, want in self._wanted(start, len(data) - len(data) % self.sector):
            place = at - start
            raw = data[place:place + self.sector]
            if want is None:
                right = False
                self.sectors.unchecked.put(at, True)
                self.sectors.mended.pop(at, None)       # (read from another copy, and not known to be sound)
            elif _checksum(self.kind, raw) != want:
                sound = next((copy for copy in self._copies(at) if _checksum(self.kind, copy) == want), None)
                (self.sectors.unsound if sound is None else self.sectors.mended).put(at, True)
                if sound is None:
                    right = False
                    self.sectors.mended.pop(at, None)
                if sound is not None:
                    out = out or bytearray(data)
                    out[place:place + self.sector] = sound
        return (data if out is None else bytes(out)), right

    def _mended(self, at: int, failed: OSError) -> bytes:
        """A sector by itself, after a read that met a bad one: from another copy where the first does not give it."""
        fh = self.btrfs._logical_fh
        try:
            fh.seek(at)
            return fh.read(self.sector)
        except OSError as exc:
            if unanswered(exc) is not None:
                raise
        copy = next(self._copies(at), None)
        if copy is None:
            raise failed
        self.sectors.mended.put(at, True)
        return copy

    def _others(self, at: int) -> list:
        chunks = self.btrfs._logical_fh
        k = bisect.bisect_right(chunks._chunk_offsets, at) - 1
        return [] if k < 0 or at >= chunks.chunks[k].offset + chunks.chunks[k].length else _other_places(chunks.chunks[k], at)

    def _copies(self, at: int):
        for fh, place in self._others(at):
            try:
                fh.seek(place)
                raw = fh.read(self.sector)
            except OSError as exc:
                if unanswered(exc) is not None:
                    raise
                continue
            if len(raw) == self.sector:
                yield raw

    def _wanted(self, start: int, length: int):
        """(address, its checksum or None) of each sector of a range; from the log where that was replayed."""
        logged = getattr(self.btrfs, "cdexp_log_sums", None)
        for at, checksum in self._in_tree(start, length):
            yield at, logged.get(at, checksum) if logged else checksum

    def _in_tree(self, start: int, length: int):
        at, end = start, start + length
        items = None
        while at < end:
            first, sums = self.item
            n = (at - first) // self.sector
            if first <= at and (n + 1) * self.size <= len(sums):
                yield at, sums[n * self.size:(n + 1) * self.size]
                at += self.sector
                continue
            if items is None:
                items = self._items(at)
            found = next(items, None)
            stop = end if found is None else min(end, max(at, found[0]))
            while at < stop:                    # between two items, or past the last: no checksum
                yield at, None
                at += self.sector
            if found is not None:
                self.item = found

    def _items(self, start: int):
        """The checksum tree's items from the one that holds an address, or the first after it: (address, checksums)."""
        try:
            cursor = self.btrfs._open_tree(CSUM_TREE).cursor()
            if not cursor.search_before(CSUM_OBJECT, CSUM_KEY, start):
                return
            blocks = _blocks(self.btrfs)
            while True:
                item, data = cursor.get()
                key = _key(item.key)
                if key[:2] > (CSUM_OBJECT, CSUM_KEY):
                    return
                # (a checksum from a block that is damaged in every copy says nothing of the file)
                if key[:2] == (CSUM_OBJECT, CSUM_KEY) and cursor._address not in blocks.unsound:
                    yield key[2], bytes(data)
                try:
                    cursor.next()
                except ValueError:              # the end of the tree
                    return
        except _READ_ERRORS as exc:
            _damage(exc)                        # what is under it stays unchecked, and is said


def _allowed_copies(chunk) -> int:
    """How many copies a chunk's profile has. One that names more is crafted (Linux refuses it), and a read of each for
    every block and sector would be work without end."""
    from dissect.btrfs.c_btrfs import BTRFS_BLOCK_GROUP_PROFILE_MASK, BTRFS_RAID_ATTRIBUTES

    return BTRFS_RAID_ATTRIBUTES[chunk.type & BTRFS_BLOCK_GROUP_PROFILE_MASK][0]


def _other_places(chunk, address: int) -> list:
    """(device, place) of each copy of what is at a logical address but the one dissect.btrfs reads."""
    from dissect.btrfs.c_btrfs import BTRFS_BLOCK_GROUP_RAID1_MASK, c_btrfs

    if not chunk.type & (c_btrfs.BTRFS_BLOCK_GROUP.DUP | BTRFS_BLOCK_GROUP_RAID1_MASK):
        return []
    here = [s for s in chunk.stripes if s.fh is not None]
    return [(s.fh, s.offset + address - chunk.offset) for s in here[1:_allowed_copies(chunk)]]


def _blocks(btrfs) -> _Blocks | None:
    """The volume's _Blocks; None for one without a superblock (tests' trees)."""
    if getattr(btrfs, "cdexp_blocks", None) is None and getattr(btrfs, "sb", None) is not None:
        btrfs.cdexp_blocks = _Blocks(btrfs.sb)
    return getattr(btrfs, "cdexp_blocks", None)


class _TreeDamage(_DissectBtrfsError):
    """A tree that cannot be walked further. Never a ValueError: dissect.btrfs takes one for the end of the tree."""


def _key(key) -> tuple[int, int, int]:
    return key.objectid, key.type, key.offset


def _tree_classes():
    from dissect.btrfs.c_btrfs import c_btrfs
    from dissect.btrfs.stream import ChunkStream
    from dissect.btrfs.tree import BTree, Cursor

    header_size = len(c_btrfs.btrfs_header)
    sizes = {False: len(c_btrfs.btrfs_item), True: len(c_btrfs.btrfs_key_ptr)}

    class CheckedCursor(Cursor):
        """dissect.btrfs's cursor, each step of which goes down one level or on to a greater key, or is an error: so
        no node is met twice at one place of the tree, and the walk ends."""

        def reset(self) -> None:
            self._floor = None          # the key the walk last went on from
            self._address = None
            self._addresses = []
            self._at_root = True
            super().reset()

        def _damage(self, address, what) -> _TreeDamage:
            which = "root" if self._at_root else "node"
            return _TreeDamage(f"damaged Btrfs tree: its {which} at logical address {address:#x}: {what}")

        def push(self, address: int, initial_index: int = 0) -> None:
            above = None if self._node is None else (self._header.level, _key(self._read_key(self._index)))
            self._at_root = above is None
            chunks = self.btree.btrfs._logical_fh
            self.btree.expected = self.btree.root_generation() if above is None else self._read_item(self._index).generation
            k = bisect.bisect_right(chunks._chunk_offsets, address) - 1
            node_size = self.btree.btrfs.node_size
            if k < 0 or address + node_size > chunks.chunks[k].offset + chunks.chunks[k].length:
                raise self._damage(address, "no chunk of the volume holds that address")
            try:
                super().push(address, initial_index)
            except ValueError as exc:
                raise self._damage(address, str(exc)) from exc
            except EOFError as exc:
                raise self._damage(address, "the volume ends before it") from exc
            self._addresses.append(self._address)
            self._address = address
            header, items = self._header, self._header.nritems
            blocks, led = _blocks(self.btree.btrfs), _led_through.get()
            if led is not None and blocks is not None and address in blocks.unsound:
                led.add(address)
            if len(self._node) != node_size:
                raise self._damage(address, f"{len(self._node)} of its {node_size} bytes could be read")
            if header.bytenr != address:
                raise self._damage(address, f"its header gives its address as {header.bytenr:#x}")
            if above is None and header.level > MAX_LEVEL or above is not None and header.level != above[0] - 1:
                raise self._damage(address, f"its level is {header.level}, " + (
                    f"more than {MAX_LEVEL}" if above is None else f"under a node of level {above[0]}"))
            if items > (node_size - header_size) // sizes[header.level > 0]:
                raise self._damage(address, f"its header counts {items} items, more than it has room for")
            if not items and (above is not None or header.level):       # only a whole tree can be empty
                raise self._damage(address, "it holds no items")
            if above is not None and _key(self._read_key(0)) < above[1]:
                raise self._damage(address, "its first key is less than the one that leads to it")

        def pop(self) -> None:
            super().pop()
            self._address = self._addresses.pop()

        def next_node(self) -> None:
            if not self._header.nritems:
                raise ValueError("Reached end")
            address, before = self._address, _key(self._read_key(self._index))
            if self._floor is not None and before <= self._floor:
                raise self._damage(address, f"its keys are out of order at item {self._index}")
            self._floor = before
            super().next_node()                     # ValueError: the end of the tree
            if _key(self._read_key(self._index)) <= before:
                raise self._damage(self._address, f"its keys are out of order at item {self._index}")

        def search(self, objectid=None, type=None, offset=None) -> bool:
            if not self._header.nritems:
                self._index = None
                return False
            return super().search(objectid, type, offset)

        def search_before(self, *key) -> bool:
            """Go to the last item whose key is not past this one, or to the first there is; False in an empty tree."""
            self.reset()
            while self._header.nritems:
                low, high = 0, self._header.nritems - 1
                while low < high:
                    middle = (low + high + 1) // 2
                    if _key(self._read_key(middle)) <= key:
                        low = middle
                    else:
                        high = middle - 1
                self._index = low
                if not self._header.level:
                    return True
                self.push(self._read_item(low).blockptr)
            self._index = None
            return False

        def walk(self, objectid=None, type=None, offset=None):
            self.reset()
            if self._header.nritems:
                yield from super().walk(objectid, type, offset)

    class CheckedTree(BTree):
        expected = None             # the generation the block read next must have

        def cursor(self):
            return CheckedCursor(self)

        def root_generation(self) -> int | None:
            sb = getattr(self.btrfs, "sb", None)
            if self.root_item is not None or sb is None:
                return getattr(self.root_item, "generation", None)
            return sb.chunk_root_generation if self.root_offset == sb.chunk_root else sb.generation

        def _read_node(self, address: int):
            blocks = _blocks(self.btrfs)
            if blocks is None:
                return super()._read_node(address)
            before = _before_read.get()
            if before is not None:
                before(blocks.size)
            with proving() as proof:
                node, proof.right = self._sound_node(blocks, address)
            return node, c_btrfs.btrfs_header(node)

        def _sound_node(self, blocks, address: int) -> tuple:
            """A tree block, from another copy where the first is damaged, and whether its checksum says that it is right."""
            first = failed = None
            try:
                first = bytes(self.btrfs._read_node(address))
                why = blocks.wrong(first, address, self.expected)
            except OSError as exc:              # a bad sector; a source that does not answer says nothing of the block
                if unanswered(exc) is not None:
                    raise
                failed, why = exc, f"not readable ({exc})"
            node, headed = first, first is not None and blocks.headed(first, address)
            if why is not None:
                for fh, place in self._other_copies(address):
                    try:
                        fh.seek(place)
                        raw = fh.read(blocks.size)
                    except OSError as exc:
                        if unanswered(exc) is not None:
                            raise
                        continue
                    if blocks.wrong(raw, address, self.expected) is None:
                        blocks.note(blocks.mended, address, why)
                        node, why = raw, None
                        break
                    if not headed and blocks.headed(raw, address):      # damaged too, but it is that block
                        node, headed = raw, True
                else:
                    blocks.note(blocks.unsound, address, why)
                    if node is None:
                        raise failed
            return memoryview(node), why is None and blocks.kind in CSUM_SIZES

        def _other_copies(self, address: int):
            """(device, place) of each copy of a tree block but the one dissect.btrfs reads."""
            chunks = self.btrfs._logical_fh
            return _other_places(chunks.chunks[bisect.bisect_right(chunks._chunk_offsets, address) - 1], address)

    class CheckedChunks(ChunkStream):
        def add(self, offset: int, chunk) -> None:
            # dissect.btrfs lets a RAID1 chunk miss a device without counting its stripes; its read then looks for
            # one that is here, for ever when none is
            if all(self.btrfs.devices.get(stripe.devid) is None for stripe in chunk.stripe):
                raise _DissectBtrfsError(f"damaged Btrfs chunk at logical address {offset:#x}: none of its "
                                         f"{chunk.num_stripes} stripes is on a device that is here")
            super().add(offset, chunk)

    return CheckedTree, CheckedChunks


def _install_trees() -> None:
    from dissect.btrfs import btrfs as _btrfs_module

    if not getattr(_btrfs_module.BTree, "cdexp", False):
        _btrfs_module.BTree, _btrfs_module.ChunkStream = _tree_classes()
        _btrfs_module.BTree.cdexp = True


_install_trees()

# A damaged image can fail inside dissect.btrfs beyond its own Error, including a decompressor's error (extents and
# some metadata are compressed) and NotImplementedError for a feature it does not support; a partial failure lists
# what it can rather than crashing.
# ZstdUnavailable (no Zstandard decoder on this Python) and ZeroDivisionError (a chunk of 0 stripes) were not among
# them, so either came out raw (the engineering review's D-516)
from .zstdframe import ZstdUnavailable as _ZstdUnavailable  # noqa: E402

_READ_ERRORS = (_DissectBtrfsError, NotImplementedError, OSError, ValueError, struct.error, EOFError, IndexError,
                KeyError, zlib.error, lzma.LZMAError, _ZstdUnavailable, ZeroDivisionError)


def _damage(exc: Exception) -> str:
    """What to say of a read that failed, for whoever goes on without it. A source that did not answer is raised
    instead: it says nothing of the volume, and what is listed without it would pass for all there is."""
    gone = unanswered(exc)
    if gone is not None:
        raise gone
    return str(exc)


def _walk_key(node) -> tuple:
    """A directory as the walk knows it: its subvolume's object ID and its inode number."""
    return getattr(getattr(node, "subvolume", None), "objectid", None), getattr(node, "inum", None)


def _open_inode(fs, inode):
    """dissect.btrfs's stream, but for a file whose first extent is inline and does not reach its end: dissect gives
    the inline bytes alone, though the file was made longer after them. Linux reads zeros there, or the extents that
    follow."""
    from dissect.btrfs.c_btrfs import c_btrfs
    from dissect.btrfs.stream import Extent, ExtentStream

    stream = inode.open()
    size = inode.size or 0
    if isinstance(stream, ExtentStream):
        return _sized(stream)
    if not size:
        return stream
    head = stream.read(MAX_EXTENT_BYTES)
    if len(head) >= size:
        stream.seek(0)
        return stream
    extents, at = [], 0
    header = len(c_btrfs.btrfs_file_extent_item_inline)
    for item, data in inode.subvolume.tree.cursor().iter(inode.inum, c_btrfs.BTRFS_EXTENT_DATA_KEY, 0,
                                                         ignore_offset=True):
        if c_btrfs.btrfs_file_extent_item_inline(data).type != c_btrfs.BTRFS_FILE_EXTENT_REG:
            if item.key.offset == 0:        # what it holds, by its own count: less is damage, and stays short
                ram = c_btrfs.btrfs_file_extent_item_inline(data).ram_bytes
                if len(head) < min(ram, size) or len(data) <= header:
                    stream.seek(0)
                    return stream
            continue                        # preallocated and not written: zeros
        extent = c_btrfs.btrfs_file_extent_item_reg(data)
        if item.key.offset < at:
            raise ValueError(f"file extents that overlap at {item.key.offset}")
        if item.key.offset > at:
            extents.append(Extent(0, 0, 0, 0, 0, item.key.offset - at))
        extents.append(Extent(extent.compression, extent.encryption, extent.disk_bytenr, extent.disk_num_bytes,
                              extent.offset, extent.num_bytes))
        at = item.key.offset + extent.num_bytes
    if at < size:
        extents.append(Extent(0, 0, 0, 0, 0, size - at))
    return _InlineHead(head, _sized(ExtentStream(fs._logical_fh, extents, size, fs.sector_size)), size)


def _sized(stream):
    """The stream, where no extent that is read whole before it is decoded is longer than Btrfs allows: a made-up length
    had all of the volume read into memory. (The room for a sector is the largest there is, not what the superblock says.)"""
    for extent in stream.extents:
        if (extent.compression or extent.encryption) and extent.disk_length > MAX_COMPRESSED + SECTOR_SIZES[-1]:
            raise ValueError(f"an extent of {extent.disk_length} compressed bytes, more than Btrfs allows ({MAX_COMPRESSED})")
    return stream


class _InlineHead(AlignedStream):
    """A file's inline bytes, then what its other extents hold."""

    def __init__(self, head: bytes, rest, size: int):
        self._head, self._rest = head, rest
        super().__init__(size)

    def _read(self, offset: int, length: int) -> bytes:
        self._rest.seek(offset)
        data = self._rest.read(length)
        head = self._head[offset:offset + length]
        return head + data[len(head):]


class BtrfsError(Exception):
    pass


@dataclass
class _NoSubvolume:
    """What a folder's entry leads to when its subvolume does not open."""
    oid: int
    why: str


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # a reference the reader assigns while walking (see the module docstring)
    runs: list = field(default_factory=list)
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None  # the POSIX mode
    uid: int | None = None
    gid: int | None = None
    deleted: bool = False         # in a subvolume deleted and not yet cleaned up


def is_btrfs(fh: BinaryIO) -> bool:
    """True if the Btrfs magic is at offset 0x40 of the superblock (0x10040 on the volume)."""
    try:
        fh.seek(SB_OFFSET + 0x40)
        return fh.read(len(MAGIC)) == MAGIC
    except (OSError, ValueError) as exc:
        _damage(exc)
        return False


def _time(node, name: str) -> int | None:
    """dissect.btrfs's exact `<name>_ns`; its datetime goes through a float (dissect.util's from_unix_ns),
    which drops the nanoseconds and can lose a microsecond: 2024-05-06T07:08:09.123456789 came out .123457024."""
    value = getattr(node, f"{name}_ns")
    # the seconds are signed on disk (__le64 of a time64_t), and dissect reads them as unsigned: 1969 was 2^64 s late
    return value - (1 << 64) * 1_000_000_000 if value >= (1 << 63) * 1_000_000_000 else value


class BtrfsFS:
    tells_no_answer = True      # `unreadable` has an unread.NoAnswer for a folder the source did not answer for

    def __init__(self, fh: BinaryIO):
        self.problems: list[str] = []
        self.unreadable: dict[str, str] = {}
        try:
            fh.seek(0)
            self._fh = fh
            self.fs = Btrfs(fh)
            self.run_unit = self.fs.sector_size     # files.open_entry: runs in sectors from the volume's start
            self.root_again()
        except _READ_ERRORS as exc:
            raise BtrfsError(_damage(exc)) from exc
        self._check_superblock()
        self._entries: list[Entry] | None = None
        self._sectors: dict[int, _Sectors] = {}     # of the files read last, for what is said beside them
        self._said = Table(FILES_SAID)              # of earlier ones, what there was to say

    def root_again(self) -> None:
        """Take the root folder from the trees (again, once a log was laid over them: btrfsreplay.py)."""
        root = self._root_inode = self.fs.root
        self.root_entry = Entry("/", "", "dir", 0, 0, btime=_time(root, "otime"), mtime=_time(root, "mtime"),
                                ctime=_time(root, "ctime"), atime=_time(root, "atime"), attributes=root.mode,
                                uid=root.uid, gid=root.gid)
        self._by_ref: dict[int, Entry] = {0: self.root_entry}
        self._inodes: dict[int, INode] = {0: root}

    def _check_superblock(self):
        kind = self.fs.sb.csum_type
        if self.fs.sector_size not in SECTOR_SIZES:
            self.problems.append(f"the superblock gives a sector size of {self.fs.sector_size}, which Btrfs does not have: "
                                 "the files' contents were not checked")
        try:
            self._fh.seek(SB_OFFSET)
            raw = self._fh.read(4096)
        except OSError as exc:
            _damage(exc)
            return
        want = _checksum(kind, raw[32:])
        if want is None:
            self.problems.append(f"checksum type {kind} is not known here: the volume's tree blocks "
                                 "and the files' contents were not checked")
        elif raw[:len(want)] != want:
            self.problems.append("the superblock's checksum is wrong: something in it was changed or is damaged")

    def tree_damage(self) -> list[str]:
        """What is damaged in the tree blocks read so far, in words."""
        blocks = _blocks(self.fs)
        return blocks.said() if blocks is not None else []

    def damage_said(self, ref: int) -> str:
        """What to say beside a file's contents where a tree block with no sound copy led to them, and where sectors
        read of them so far fail their checksum, or \"\"."""
        sectors = self._sectors.get(ref)
        found = sectors.said() if sectors is not None else ""
        if not found:
            found = self._said.get(ref, "")
        if not found and sectors is None and self._said.full:
            found = (f"sectors of more than {self._said.limit} files fail their checksum: whether this file has any is no "
                     "longer known; read it again")
        return "; ".join(filter(None, (self._led_by_damage(ref), found)))

    def not_checked_said(self, ref: int) -> str:
        """That a file's contents have no checksums to be held against, where it was written so (nodatacow, nodatasum), or
        "". Not for one whose bytes lie in the tree itself, whose blocks have theirs, nor for one with none on the disk."""
        from dissect.btrfs.stream import ExtentStream

        self.entries()
        inode = self._inodes.get(ref)
        if inode is None or not inode.inode.flags & NODATASUM:
            return ""
        try:
            stream = _open_inode(self.fs, inode)
        except _READ_ERRORS as exc:
            _damage(exc)
            return ""               # its contents are refused, which says more
        held = stream._rest if isinstance(stream, _InlineHead) else stream
        return NOT_CHECKED if isinstance(held, ExtentStream) and any(e.disk_offset for e in held.extents) else ""

    def has_second_copy(self, ref: int) -> bool:
        """Whether a file's contents lie in more than one copy, each held against a checksum as it is read."""
        from dissect.btrfs.stream import ExtentStream

        inode = self._inodes.get(ref)
        if inode is None or inode.inode.flags & NODATASUM:
            return False
        try:
            stream = _open_inode(self.fs, inode)
        except _READ_ERRORS as exc:
            _damage(exc)
            return False
        held = stream._rest if isinstance(stream, _InlineHead) else stream
        chunks = self.fs._logical_fh
        return isinstance(held, ExtentStream) and any(
            e.disk_offset and (k := bisect.bisect_right(chunks._chunk_offsets, e.disk_offset)) and
            _other_places(chunks.chunks[k - 1], e.disk_offset) for e in held.extents)

    def _led_by_damage(self, ref: int) -> str:
        from dissect.btrfs.c_btrfs import c_btrfs

        blocks = _blocks(self.fs)
        self.entries()
        inode = self._inodes.get(ref)
        if blocks is None or inode is None or not blocks.unsound:
            return ""
        led: set[int] = set()
        token = _led_through.set(led)
        try:
            tree = inode.subvolume.tree
            tree.find(inode.inum, c_btrfs.BTRFS_INODE_ITEM_KEY)
            for _ in tree.cursor().iter(inode.inum, c_btrfs.BTRFS_EXTENT_DATA_KEY, 0, ignore_offset=True):
                pass
        except _READ_ERRORS as exc:
            _damage(exc)                # what it was led through before is said
        finally:
            _led_through.reset(token)
        return led and (f"{len(led)} of the tree blocks that say what this file holds and where are damaged in every copy "
                        f"(logical address {', '.join(hex(a) for a in sorted(led)[:MAX_BLOCKS_SHOWN])}): its size and "
                        "contents can be wrong") or ""

    def attribute_items(self, ref: int, before_read=None):
        """The raw items that hold an entry's extended attributes, and then, where tree blocks with no sound copy led to
        them, what to say of it (a str). `before_read(size)` is called before each tree block that is read for them."""
        from dissect.btrfs.c_btrfs import c_btrfs

        self.entry(ref)
        inode = self._inodes.get(ref)
        if inode is None or getattr(inode, "subvolume", None) is None:
            return
        led: set[int] = set()
        token, counted = _led_through.set(led), _before_read.set(before_read)
        try:
            for _, data in inode.subvolume.tree.cursor().iter(inode.inum, c_btrfs.BTRFS_XATTR_ITEM_KEY, 0,
                                                              ignore_offset=True):
                yield bytes(data)
        except KeyError:
            pass                        # no such item
        finally:
            _led_through.reset(token)
            _before_read.reset(counted)
        if led:
            yield (f"{len(led)} of the tree blocks that lead to them are damaged in every copy: what is given can be wrong, "
                   "and more can be missing")

    def describe(self) -> str:
        items = self.subvolume_items()
        others = [oid for oid, _, _ in items if oid != self.fs.default_subvolume.objectid]
        said = f"; {len(others)} other subvolume{'s' if len(others) != 1 else ''}" if others else ""
        readonly = sum(1 for _, ro, _ in items if ro)
        deleted = sum(1 for _, _, gone in items if gone)
        said += f", {readonly} read-only" if readonly else ""
        said += f", {deleted} deleted and not yet cleaned up" if deleted else ""
        return f"Btrfs file system (default subvolume {self.fs.default_subvolume.objectid}{said})"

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
        return _open_inode(self.fs, inode).read(MAX_LINK).decode(errors="surrogateescape")

    def subvolume_items(self) -> list[tuple[int, bool, bool]]:
        """Every subvolume the root tree holds a root item for: (object ID, read-only, deleted), the top level (5)
        first. Deleted means deleted and not yet cleaned up, and only when the structure agrees: the root item's refs
        are 0 and the root tree holds the orphan item the kernel adds for it on deletion (refs alone is a field an
        image can set, and a deleted entry may be passed over by a copy or a hash). At most MAX_SUBVOLUMES."""
        from dissect.btrfs.c_btrfs import c_btrfs

        found: dict[int, tuple[bool, int]] = {}
        if getattr(self.fs, "_root_tree", None) is None:
            return []
        try:
            for item, data in self.fs._root_tree.cursor().walk(type=c_btrfs.BTRFS_ROOT_ITEM_KEY):
                oid = item.key.objectid
                if oid != 5 and not 256 <= oid < (1 << 64) - 256:
                    continue                        # the trees of the file system's own metadata
                if oid not in found:
                    root_item = c_btrfs.btrfs_root_item(bytes(data))
                    found[oid] = (bool(root_item.flags & 1), root_item.refs)   # BTRFS_ROOT_SUBVOL_RDONLY
                if len(found) >= MAX_SUBVOLUMES:
                    self.problems.append(f"more than {MAX_SUBVOLUMES} subvolumes: the rest are not listed")
                    break
            orphans = {item.key.offset for item, _ in self.fs._root_tree.cursor().walk(
                objectid=(1 << 64) - 5, type=c_btrfs.BTRFS_ORPHAN_ITEM_KEY)} if any(
                refs == 0 for _, refs in found.values()) else set()
        except _READ_ERRORS as exc:
            self.problems.append(f"the subvolumes not reached from a folder were not looked for ({_damage(exc)})")
            orphans = set()
        out = []
        for oid, (readonly, refs) in sorted(found.items()):
            if refs == 0 and oid not in orphans:
                self.problems.append(f"subvolume {oid}: its root item has no references but the root tree has no "
                                     f"orphan item for it; listed as live")
            out.append((oid, readonly, refs == 0 and oid in orphans))
        return out

    def subvolume_path(self, oid: int) -> str:
        """A subvolume's path from the top level, from its back-references (ROOT_BACKREF: its parent subvolume and
        name) and, within each parent, the folders above it (INODE_REF), each name escaped as the listing escapes
        it. dissect.btrfs's Subvolume.path follows both with no bound, so a crafted cycle never ended: here each
        walk keeps what it has seen and stops at MAX_DEPTH, raising BtrfsError."""
        from dissect.btrfs.c_btrfs import c_btrfs

        def name(raw) -> str:
            return escape_component(bytes(raw).decode("utf-8", errors="surrogateescape"))

        path: list[str] = []
        seen: set[int] = set()
        steps = 0               # one budget for the whole path, both walks together (the commit security review of
                                # 6b7a3d29: a cap per walk let one path take MAX_DEPTH x MAX_DEPTH lookups)
        start = oid
        while oid != 5:
            steps += 1
            if oid in seen or steps > MAX_DEPTH:
                raise BtrfsError(f"subvolume {start}: its back-references do not reach the top level within "
                                 f"{MAX_DEPTH} steps (a cycle, or nested too deep)")
            seen.add(oid)
            try:
                item, data = self.fs._root_tree.find(objectid=oid, type=c_btrfs.BTRFS_ROOT_BACKREF_KEY)
                root_ref = c_btrfs.btrfs_root_ref(bytes(data))
                parent, folders = item.key.offset, []
                tree, inum, inside = self.fs.open_subvolume(parent).tree, root_ref.dirid, set()
                while inum != 256:              # BTRFS_FIRST_FREE_OBJECTID: the parent subvolume's root folder
                    steps += 1
                    if inum in inside or steps > MAX_DEPTH:
                        raise BtrfsError(f"subvolume {start}: the folders above it do not reach its parent's root "
                                         f"within {MAX_DEPTH} steps")
                    inside.add(inum)
                    ref_item, ref_data = tree.find(inum, c_btrfs.BTRFS_INODE_REF_KEY)
                    folders.append(name(c_btrfs.btrfs_inode_ref(bytes(ref_data)).name))
                    inum = ref_item.key.offset
            except _READ_ERRORS as exc:
                raise BtrfsError(f"subvolume {oid}: its back-reference was not read ({_damage(exc)})") from exc
            path = [*reversed(folders), name(root_ref.name), *path]
            if sum(len(part) + 1 for part in path) > MAX_SUBVOLUME_PATH:
                raise BtrfsError(f"subvolume {start}: its path is longer than {MAX_SUBVOLUME_PATH} characters")
            oid = parent
        return "/" + "/".join(path)

    def entries(self) -> list[Entry]:
        """Every entry: the default subvolume's tree, the subvolumes its folders lead to, and then each subvolume no
        folder leads to (the top level when another subvolume is the default, as openSUSE's snapper sets it; a
        snapshot whose folder was removed; one deleted and not yet cleaned up), under `/(subvolume ID)` or
        `/(deleted subvolume ID)`, whose entries are marked deleted."""
        if self._entries is None:
            from .account import building
            from .index import retry_remote

            said = len(self.problems)

            def again():
                del self.problems[said:]            # of a walk its source cut short
                self.unreadable.clear()
                out = self._list()
                self.problems += self.tree_damage()
                return out

            # an index build asks again itself (index._entries_of)
            self._entries = again() if building() else retry_remote(again)
        return self._entries

    def _list(self) -> list[Entry]:
        out: list[Entry] = []
        # directories entered, so a cycle is not re-followed: by subvolume and inode number, since each subvolume
        # numbers its own inodes (its root is 256 in every one), and a subvolume is entered from a folder of another
        walked: set[tuple] = {_walk_key(self._root_inode)}
        root_subvolume = _walk_key(self._root_inode)[0]
        self.subvolume_paths: dict[int, str] = {root_subvolume: "/"}
        self._ref = 0
        items = self.subvolume_items()
        self.readonly: set[int] = {oid for oid, readonly, _ in items if readonly}
        self.deleted_subvolumes: set[int] = {oid for oid, _, deleted in items if deleted}
        if not self._walk([("", self._root_inode, 0, root_subvolume in self.deleted_subvolumes)], out, walked):
            return out
        taken = {e.path for e in out if e.path.count("/") == 1}
        for oid, readonly, deleted in items:
            if oid in self.subvolume_paths:
                continue
            name = f"({'deleted ' if deleted else ''}subvolume {oid})"
            if f"/{name}" in taken:                 # a real folder of that name (it can be planted): never merged
                wanted, n = name, 2
                while f"/{name}" in taken:
                    name, n = f"{wanted} #{n}", n + 1
                self.problems.append(f"/{wanted}: a folder of the volume has that name; subvolume {oid} is listed at "
                                     f"/{name}")
            path = f"/{name}"
            try:
                node = self.fs.open_subvolume(oid).root
                self._ref += 1
                entry = Entry(path, name, "dir", 0, self._ref, btime=_time(node, "otime"), mtime=_time(node, "mtime"),
                              ctime=_time(node, "ctime"), atime=_time(node, "atime"), attributes=node.mode,
                              uid=node.uid, gid=node.gid, deleted=deleted)
            except _READ_ERRORS as exc:
                self.unreadable[path] = _damage(exc)
                self.problems.append(f"{path}: not listed ({exc})")
                continue
            out.append(entry)
            taken.add(path)
            self._by_ref[entry.ref] = entry
            self._inodes[entry.ref] = node
            self.subvolume_paths[oid] = path
            walked.add(_walk_key(node))
            if not self._walk([(path, node, 1, deleted)], out, walked):
                break
        return out

    def _walk(self, stack: list, out: list[Entry], walked: set[tuple]) -> bool:
        """List the trees under `stack`'s folders (path, inode, depth, in a deleted subvolume) into `out`. Whether
        an entry is deleted is its own subvolume's state, never inherited from the subvolume a folder of which leads
        to it. False once MAX_ENTRIES is passed."""
        led: set[int] = set()           # the tree blocks with no sound copy the folder in hand was read through
        token = _led_through.set(led)
        try:
            return self._walk_led(stack, out, walked, led)
        finally:
            _led_through.reset(token)

    def _led(self, path: str, led: set[int]):
        """Say of a folder that it was read through such blocks."""
        if led:
            self.unreadable.setdefault(path or "/", f"in part: read through {len(led)} tree block"
                                       f"{'s' if len(led) > 1 else ''} damaged in every copy (logical address "
                                       f"{', '.join(hex(a) for a in sorted(led)[:MAX_BLOCKS_SHOWN])}), so what is listed "
                                       "can be wrong")
            led.clear()

    def _walk_led(self, stack: list, out: list[Entry], walked: set[tuple], led: set[int]) -> bool:
        parent_path = ""
        while stack:
            self._led(parent_path, led)
            parent_path, node, depth, deleted = stack.pop()
            children: list = []
            try:
                children.extend(self._children(node))
            except _READ_ERRORS as exc:         # those before the damage are listed
                self.unreadable[parent_path or "/"] = _damage(exc)
                self.problems.append(f"{parent_path or '/'}: not listed{' whole' if children else ''} ({exc})")
            for name, child in children:
                if name in (".", ".."):
                    continue
                if isinstance(child, _NoSubvolume):
                    # Linux shows an empty folder for a subvolume that is gone (a snapshot keeps the entries of those
                    # nested in its source). One that should be there and does not open is said.
                    text = escape_component(name)
                    path = f"{parent_path}/{text}"
                    if self._holds(node, name, child.oid):
                        self.unreadable[path] = child.why
                        self.problems.append(f"{path}: subvolume {child.oid} not listed ({child.why})")
                    self._ref += 1
                    out.append(entry := Entry(path, text, "dir", 0, self._ref, deleted=deleted))
                    self._by_ref[self._ref] = entry
                    if self._ref > MAX_ENTRIES:
                        self.problems.append(f"more than {MAX_ENTRIES} entries: the rest are not listed")
                        return False
                    continue
                text = escape_component(name)
                path = f"{parent_path}/{text}"
                kind = self._kind(child)
                own = _walk_key(child)[0]
                deleted_here = deleted if own == _walk_key(node)[0] else own in self.deleted_subvolumes
                self._ref += 1
                ref = self._ref
                if own != _walk_key(node)[0] and not self._holds(node, name, own):
                    # its times and owner are the subvolume's, not this empty folder's: Linux makes those up
                    out.append(entry := Entry(path, text, "dir", 0, ref, deleted=deleted))
                    self._by_ref[ref] = entry
                    self._inodes[ref] = child
                    continue
                try:
                    entry = Entry(path, text, kind, 0 if kind == "dir" else (child.size or 0), ref,
                                  btime=_time(child, "otime"), mtime=_time(child, "mtime"),
                                  ctime=_time(child, "ctime"), atime=_time(child, "atime"),
                                  link=self._link(child, path) if kind == "symlink" else None,
                                  attributes=child.mode, uid=child.uid, gid=child.gid, deleted=deleted_here)
                except _READ_ERRORS as exc:
                    self.problems.append(f"{path}: not read ({_damage(exc)})")
                    entry = Entry(path, text, "other", 0, ref, deleted=deleted_here)
                out.append(entry)
                self._by_ref[ref] = entry
                self._inodes[ref] = child
                if ref > MAX_ENTRIES:
                    self.problems.append(f"more than {MAX_ENTRIES} entries: the rest are not listed")
                    return False
                if kind == "dir":
                    inum = getattr(child, "inum", None)
                    key = _walk_key(child)
                    if key[0] != _walk_key(node)[0]:        # a subvolume's root, reached from a folder of another
                        if key[0] in self.subvolume_paths:
                            continue                # listed where the walk met it first (the default at /)
                        self.subvolume_paths[key[0]] = path
                    if key in walked:
                        self.problems.append(f"{path}: a directory (inode {inum}) already walked; listed but not "
                                             f"descended (a cycle in the image)")
                    elif depth >= MAX_DEPTH:
                        self.problems.append(f"{path}: directories nested deeper than {MAX_DEPTH}; not descended")
                    else:
                        walked.add(key)
                        stack.append((path, child, depth + 1, deleted_here))
        self._led(parent_path, led)
        return True

    def _children(self, node):
        """A folder's entries (name, inode), as INode.iterdir gives them, but for a subvolume that does not open: a
        _NoSubvolume, where dissect.btrfs raised and the folder's other entries were lost with it."""
        from dissect.btrfs.c_btrfs import c_btrfs

        subvolume = getattr(node, "subvolume", None)
        if subvolume is None or not node.is_dir():
            yield from node.iterdir()
            return
        for _, data in subvolume.tree.cursor().iter(node.inum, c_btrfs.BTRFS_DIR_INDEX_KEY, 2, ignore_offset=True):
            item = c_btrfs.btrfs_dir_item(data)
            name, oid = item.name.decode(errors="surrogateescape"), item.location.objectid
            if item.location.type == c_btrfs.BTRFS_INODE_ITEM_KEY:
                yield name, subvolume.inode(oid, item.type, node)
            elif item.location.type == c_btrfs.BTRFS_ROOT_ITEM_KEY:
                try:
                    child = self.fs.open_subvolume(oid, node).root
                except _READ_ERRORS as exc:
                    child = _NoSubvolume(oid, _damage(exc))
                yield name, child
            else:
                raise NotImplementedError(f"an entry of an unknown type ({item.location.type}): {name!r}")

    def _holds(self, node, name: str, oid: int) -> bool:
        """Whether subvolume `oid` is in the folder `node` under `name`, by the root tree's ROOT_REF, as Linux asks
        (fixup_tree_root_location). A snapshot copies the folder entries of the subvolumes nested in its source but
        not the subvolumes: Linux shows an empty folder there, and the subvolume only where it really is."""
        from dissect.btrfs.c_btrfs import c_btrfs

        if getattr(self.fs, "_root_tree", None) is None:
            return True
        try:
            _, data = self.fs._root_tree.find(_walk_key(node)[0], c_btrfs.BTRFS_ROOT_REF_KEY, oid)
            ref = c_btrfs.btrfs_root_ref(bytes(data))
        except KeyError:
            return False
        except _READ_ERRORS as exc:
            self.problems.append(f"subvolume {oid}: its place was not checked ({_damage(exc)})")
            return True
        return ref.dirid == node.inum and bytes(ref.name) == name.encode("utf-8", "surrogateescape")

    def entry(self, ref: int) -> Entry:
        if self._entries is None:
            self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise BtrfsError(f"no entry {ref} in the Btrfs tree")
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
            raise BtrfsError(f"no entry {entry.ref} in the Btrfs tree")
        try:
            stream = _open_inode(self.fs, inode)
        except _READ_ERRORS as exc:
            raise BtrfsError(_damage(exc)) from exc
        entry.runs = self._runs(stream)
        sectors = self._have_checked(stream, inode, entry.ref)
        reader = _Reader(stream, sectors)
        if sectors is not None:
            sectors.readers.add(reader)
        return reader

    def no_block(self, ref: int) -> bool:
        """Whether a file has no block on the disk by its own items: none written, none reserved, and nothing inline."""
        from dissect.btrfs.c_btrfs import c_btrfs

        inode = self._inodes.get(ref)
        if inode is None:
            return False
        try:
            for _, data in inode.subvolume.tree.cursor().iter(inode.inum, c_btrfs.BTRFS_EXTENT_DATA_KEY, 0, ignore_offset=True):
                item = bytes(data[:29])         # its type is at 20, and its place on the disk, 0 for a hole, at 21
                if len(item) < 29 or item[20] != c_btrfs.BTRFS_FILE_EXTENT_REG or any(item[21:29]):
                    return False
        except _READ_ERRORS:
            return False
        return True

    def _have_checked(self, stream, inode, ref: int) -> _Sectors | None:
        """Have a file's extents read through the checksum tree, unless it was written without checksums."""
        from dissect.btrfs.stream import ExtentStream

        held = stream._rest if isinstance(stream, _InlineHead) else stream
        if not isinstance(held, ExtentStream):
            return None
        sb = getattr(self.fs, "sb", None)
        if sb is None or sb.csum_type not in CSUM_SIZES or \
                self.fs.sector_size not in SECTOR_SIZES or inode.inode.flags & NODATASUM:
            return None
        sectors = self._sectors.pop(ref, None) or _Sectors()
        for old in [ref for ref, kept in self._sectors.items() if not len(kept.readers)]:
            if len(self._sectors) < FILES_KEPT:
                break
            if said := self._sectors.pop(old).said():
                self._said.put(old, said)
        self._sectors[ref] = sectors
        held._fh = _CheckedData(self.fs, sectors)
        return sectors

    def _runs(self, stream) -> list:
        """Where a file's data lies on this volume, as (byte offset or None for a hole, length) in its order, for
        files.open_entry (allocated, owner, nonzero-map --live: none on Btrfs before 2026-11-20). Each extent's logical
        range is mapped through the chunk tree as dissect.btrfs reads it (the stripe it reads from: the first copy of
        DUP and RAID1); a compressed or encrypted extent is its whole extent on disk, an uncompressed one the part the
        file refers to. [] when any piece cannot be placed on this volume (inline data, a chunk on another device or
        missing, a chunk not found): no runs rather than wrong ones."""
        from dissect.btrfs.stream import ExtentStream, _get_stripe_read_info

        if not isinstance(stream, ExtentStream):
            return []           # inline in the tree: no extent of its own
        chunks = getattr(self.fs, "_logical_fh", None)
        starts = getattr(chunks, "_chunk_offsets", None)
        if starts is None:
            return []
        out = []
        steps = 0               # pieces mapped, in all: the cap holds inside an extent too (the commit security review
                                # of efbfd4d: a crafted tiny stripe length split one extent into billions of pieces)
        try:
            for extent in stream.extents:
                if (extent.disk_offset, extent.disk_length) == (0, 0):
                    out.append((None, extent.length))
                    continue
                if extent.compression or extent.encryption:
                    logical, length = extent.disk_offset, extent.disk_length
                else:
                    logical, length = extent.disk_offset + extent.offset, extent.length
                while length > 0:
                    steps += 1
                    if steps > MAX_RUNS:
                        return []
                    k = bisect.bisect_right(starts, logical) - 1
                    if k < 0:
                        return []
                    chunk = chunks.chunks[k]
                    if not chunk.offset <= logical < chunk.offset + chunk.length or \
                            chunk.stripe_length < self.fs.sector_size:
                        return []       # no chunk here, or a stripe shorter than a sector (no real chunk has one)
                    stripe_num, stripe_idx, stripe_offset, remaining = _get_stripe_read_info(chunk,
                                                                                            logical - chunk.offset)
                    stripe = chunk.stripes[stripe_idx % chunk.num_stripes]
                    if stripe.fh is not getattr(self, "_fh", None):
                        return []       # another device's, or missing: not on this volume
                    take = min(length, remaining, chunk.offset + chunk.length - logical)
                    if take <= 0:
                        return []
                    place = stripe.offset + stripe_offset + stripe_num * chunk.stripe_length
                    if out and out[-1][0] is not None and out[-1][0] + out[-1][1] == place:
                        out[-1] = (out[-1][0], out[-1][1] + take)
                    else:
                        out.append((place, take))
                    logical += take
                    length -= take
        except (*_READ_ERRORS, AttributeError, TypeError):
            return []           # where the file is, not its contents: never a reason the read fails
        return out


class _Reader(io.RawIOBase):
    """Wraps dissect.btrfs's file stream so a decompression error on a damaged or unsupported-codec extent surfaces
    as BtrfsError (the reader family's contract), caught by callers as ContentsUnavailable, not a raw error."""

    def __init__(self, inner, sectors=None):
        self._inner = inner
        self._sectors = sectors

    def _failed(self, exc: Exception) -> BtrfsError:
        said = self._sectors.said() if self._sectors is not None else ""
        return BtrfsError("; ".join(filter(None, (_damage(exc), said))))

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._inner.tell()

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        try:
            return self._inner.seek(offset, whence)
        except _READ_ERRORS as exc:
            raise self._failed(exc) from exc

    def read(self, size: int = -1) -> bytes:
        try:
            return self._inner.read(size)
        except _READ_ERRORS as exc:
            raise self._failed(exc) from exc

    def readinto(self, buffer) -> int:
        try:
            data = self._inner.read(len(buffer))
        except _READ_ERRORS as exc:
            raise self._failed(exc) from exc
        buffer[: len(data)] = data
        return len(data)
