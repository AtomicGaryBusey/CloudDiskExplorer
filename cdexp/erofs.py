"""EROFS (the Enhanced Read-Only File System: Android 10 and later system partitions), read: its files and folders,
their times, owners and contents. Written for this project from the format's descriptions (Linux's
Documentation/filesystems/erofs.rst and the on-disk structures in fs/erofs/erofs_fs.h, GPL-2.0, as reference only:
no code is taken from them), and checked on images mkfs.erofs made that Linux itself read back.

The superblock is at 1 KiB. An inode's number (nid) is its place in 32-byte slots from meta_blkaddr; it is compact
(32 bytes: 32-bit size, no times of its own, the volume's build time stands for them) or extended (64 bytes: 64-bit
size, mtime, 32-bit owner). Its data is laid out one of five ways: flat (contiguous blocks from raw_blkaddr), flat
with the last block's bytes inline after the inode and its extended attributes, chunk-based (an array of chunk
addresses after the inode), or compressed (LZ4) with full or compact indexes after a map header. A compressed file
is cut into logical clusters (4 KiB and up); a head cluster starts an extent whose compressed bytes fill one physical
block (aligned to its end when the volume says "zero padding"); non-head clusters continue it. A folder's data is
blocks of 12-byte entries (nid, name offset, type), the names after them.

Also read, as mkfs.erofs 1.8 writes them (it uses big physical clusters by default): LZMA (MicroLZMA: the LZMA
properties byte inverted, then a raw LZMA1 stream) and DEFLATE (raw) extents; big physical clusters (a head's block
count in the first non-head lcluster after it, flagged CBLKCNT); a compressed tail inline in the inode
(ztailpacking: after the index pack of the lcluster holding the file's last byte); fragments (a file's tail, or all of
it, in the packed inode the superblock names); and interlaced uncompressed clusters (their first bytes at their
block's end). Zstandard frames are read (zstdframe.py). Not read: deduplicated extents' sharing (each is
read as its own), and extra devices: a file using one is listed with a note and its contents are not given.
The extended attributes are read in xattrs.py.
"""

from __future__ import annotations

import io
import stat as statmod
import struct
from dataclasses import dataclass, field

from . import bounded
from .names import entry_name
from .unread import EMPTY_INODE, NO_MODE

MAGIC = 0xE0F5E1E2
SB_AT = 1024
SUPER_END = SB_AT + 128             # nothing of a file is before this
SLOT = 32
FLAT_PLAIN, COMPRESSED_FULL, FLAT_INLINE, COMPRESSED_COMPACT, CHUNK_BASED = range(5)
NULL_ADDR = 0xFFFFFFFF
INCOMPAT_ZERO_PADDING, INCOMPAT_COMPR_CFGS, INCOMPAT_CHUNKED, INCOMPAT_DEVICES = 0x1, 0x2, 0x4, 0x8
INCOMPAT_ZTAILPACKING, INCOMPAT_FRAGMENTS, INCOMPAT_METABOX = 0x10, 0x20, 0x100
COMPAT_PLAIN_PREFIXES = 0x10        # the table of long prefixes is on the volume itself, not in the packed inode
ADVISE_COMPACTED_2B, ADVISE_BIG_PCLUSTER_1, ADVISE_BIG_PCLUSTER_2 = 0x1, 0x2, 0x4
ADVISE_INLINE_PCLUSTER, ADVISE_INTERLACED, ADVISE_FRAGMENT = 0x8, 0x10, 0x20
PLAIN, HEAD1, NONHEAD, HEAD2 = range(4)
CBLKCNT = 0x800                     # a non-head lcluster's delta[0] flag: the rest is its extent's block count
MAX_PCLUSTER = 1 << 20              # bytes of one physical cluster: EROFS's own limit (Z_EROFS_PCLUSTER_MAX_SIZE)
MAX_EXTENT = 64 << 20               # bytes one compressed extent gives, at most (and an LZMA dictionary's size)
MAX_ENTRIES = 10_000_000
MAX_FILE = 1 << 40
MAX_DIR = 1 << 30
MAX_FOLDERS = 1 << 30               # bytes of folders gone through on a volume, however they are stored: over 20 million
                                    # entries of 50 bytes, twice MAX_ENTRIES
MAX_LINK = 4096                     # bytes of a symbolic link's target (Linux's PATH_MAX)
MAX_CHUNKS = 8_000_000              # chunks of chunk-based files mapped for a listing, and of folders gone through: 32 GB
                                    # in chunks of one 4 KiB block (mkfs.erofs makes them larger, or joins them)
MAX_CLUSTERS = 8_000_000            # logical clusters of one compressed file, all held at once: 32 GB of blocks of 4 KiB
MAX_PREFIXES, MAX_PREFIX = 128, 256 # long prefixes that an attribute can name (7 bits), and bytes of one: its namespace and
                                    # up to 255 more, as in Linux


class ErofsError(Exception):
    pass


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # the inode's nid
    runs: list = field(default_factory=list)   # (byte offset in the volume, length): flat and chunked data only
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None  # the POSIX mode
    uid: int | None = None
    gid: int | None = None
    links: int | None = None
    note: str | None = None        # what is damaged or odd in it


def superblock(fh) -> dict | None:
    try:
        fh.seek(SB_AT)
        raw = fh.read(128)
    except (OSError, ValueError):
        return None
    if len(raw) < 128 or struct.unpack_from("<I", raw, 0)[0] != MAGIC:
        return None
    compat, bits, _ext, root = struct.unpack_from("<IBBH", raw, 8)
    inos, build, build_ns, blocks, meta, xattr = struct.unpack_from("<QqIIII", raw, 16)
    incompat, u1 = struct.unpack_from("<IH", raw, 80)
    prefixes, prefixes_at = struct.unpack_from("<BI", raw, 91)
    packed_nid, = struct.unpack_from("<Q", raw, 96)
    return {"block_bits": bits, "root": root, "inodes": inos, "build_ns": build * 1_000_000_000 + build_ns,
            "blocks": blocks, "meta": meta, "xattr": xattr, "uuid": raw[48:64].hex(),
            "label": raw[64:80].split(b"\0", 1)[0].decode("utf-8", "replace"), "incompat": incompat,
            "compat": compat, "algorithms": u1, "packed_nid": packed_nid, "prefixes": prefixes, "prefixes_at": 4 * prefixes_at}


def is_erofs(fh) -> bool:
    return superblock(fh) is not None


def lz4_block(src: bytes, size: int) -> bytes:
    """An LZ4 block decompressed up to `size` bytes (EROFS stops a cluster's stream where its extent ends)."""
    out = bytearray()
    i, n = 0, len(src)
    while i < n and len(out) < size:
        token = src[i]
        i += 1
        literal = token >> 4
        if literal == 15:
            while i < n:
                b = src[i]
                i += 1
                literal += b
                if b != 255:
                    break
        if i + literal > n:
            raise ErofsError("an LZ4 block's literals run past it")
        out += src[i:i + literal]
        i += literal
        if i >= n or len(out) >= size:
            break
        if i + 2 > n:
            raise ErofsError("an LZ4 block is cut short")
        offset = src[i] | src[i + 1] << 8
        i += 2
        match = token & 15
        if match == 15:
            while i < n:
                b = src[i]
                i += 1
                match += b
                if b != 255:
                    break
        match = min(match + 4, size - len(out))     # never past what was asked for
        if not 0 < offset <= len(out):
            raise ErofsError("an LZ4 match points before the start of its block")
        start = len(out) - offset
        if offset >= match:
            out += out[start:start + match]
        else:                               # an overlapping match repeats its last `offset` bytes
            for k in range(match):
                out.append(out[start + k])
    return bytes(out[:size])


class ErofsFS:
    def __init__(self, fh):
        self.fh = fh
        sb = superblock(fh)
        if sb is None:
            raise ErofsError("no EROFS superblock")
        if not 9 <= sb["block_bits"] <= 16:
            raise ErofsError(f"blocks of 2 ** {sb['block_bits']} bytes are not EROFS's")
        self.sb, self.block_size = sb, 1 << sb["block_bits"]
        self.run_unit = self.block_size          # files.open_entry: runs in whole blocks (they were rounded to 2 KiB)
        fh.seek(0, io.SEEK_END)
        self.volume_size = fh.tell()
        self.problems: list[str] = bounded.Notes()
        self.unreadable: dict[str, str] = {}
        self._blocks = bounded.Blocks()          # the folders' blocks: many inodes can name one
        # Many inodes can lie on one chunk table, each mapping all of it: what is left of MAX_CHUNKS, files apart from
        # folders, so that neither uses up the other's
        self._chunks = {"dir": MAX_CHUNKS, "file": MAX_CHUNKS}
        self._unmapped = 0
        self._folder_room = MAX_FOLDERS
        self._entries: list[Entry] | None = None
        self._by_ref: dict[int, Entry] = {}
        self.root_entry = Entry("/", "", "dir", 0, sb["root"])
        if sb["incompat"] & INCOMPAT_DEVICES:
            self.problems.append("the volume has extra devices, which this does not read: files with chunks there "
                                 "are not given")

    def describe(self) -> str:
        label = f", label {self.sb['label']!r}" if self.sb["label"] else ""
        return f"EROFS, {self.block_size}-byte blocks, {self.sb['blocks']} blocks, {self.sb['inodes']} inodes{label}"

    def _read(self, offset: int, length: int) -> bytes:
        if offset < 0 or offset + length > self.volume_size:
            raise ErofsError(f"{length} bytes at {offset} lie outside the volume")
        self.fh.seek(offset)
        data = self.fh.read(length)
        if len(data) < length:
            raise ErofsError(f"bytes at {offset} are cut short")
        return data

    # -- inodes --------------------------------------------------------------------------------------------------

    def inode(self, nid: int) -> dict:
        at = self.sb["meta"] * self.block_size + nid * SLOT
        raw = self._read(at, 64) if at + 64 <= self.volume_size else self._read(at, 32)
        form, xattr_count, mode = struct.unpack_from("<HHH", raw, 0)
        extended, layout = form & 1, (form >> 1) & 7
        if extended:
            if len(raw) < 64:
                raise ErofsError(f"inode {nid} is cut short")
            _, size, u, ino, uid, gid, mtime, mtime_ns, links = struct.unpack_from("<HQIIIIqII", raw, 6)
            isize, when = 64, mtime * 1_000_000_000 + mtime_ns
        else:
            links, size, _, u, ino, uid, gid = struct.unpack_from("<HIIIIHH", raw, 6)
            isize, when = 32, self.sb["build_ns"]
        if layout > CHUNK_BASED:
            raise ErofsError(f"inode {nid}: data layout {layout} is not one EROFS defines")
        xattr_size = 12 + 4 * (xattr_count - 1) if xattr_count else 0
        return {"nid": nid, "at": at, "mode": mode, "size": size, "layout": layout, "u": u, "uid": uid, "gid": gid,
                "links": links, "mtime": when, "tail_at": at + isize + xattr_size,
                "xattrs_at": at + isize, "xattrs_size": xattr_size}

    # -- data ------------------------------------------------------------------------------------------------------

    def _pieces(self, ino: dict) -> list[tuple[int, int, int | None, bytes | None]]:
        """(file offset, length, volume offset or None for a hole, inline bytes) for flat and chunk-based data."""
        bs, size, layout = self.block_size, ino["size"], ino["layout"]
        if size > MAX_FILE:
            raise ErofsError(f"inode {ino['nid']}: {size} bytes is more than this reads")
        if layout in (FLAT_PLAIN, FLAT_INLINE):
            blocks = -(-size // bs)
            flat = blocks - 1 if layout == FLAT_INLINE and blocks else blocks
            out = []
            if flat:
                out.append((0, min(flat * bs, size), ino["u"] * bs, None))
            if layout == FLAT_INLINE and blocks:
                tail = size - flat * bs
                out.append((flat * bs, tail, None, self._read(ino["tail_at"], tail)))
            return out
        if layout == CHUNK_BASED:
            chunk_format = ino["u"] & 0xFFFF
            chunk = bs << (chunk_format & 0x1F)
            indexed = bool(chunk_format & 0x20)
            unit = 8 if indexed else 4
            start = -(-ino["tail_at"] // unit) * unit
            count = -(-size // chunk)
            table = self._read(start, count * unit)
            out = []
            for i in range(count):
                address = struct.unpack_from("<I", table, i * unit + (4 if indexed else 0))[0]
                if indexed and struct.unpack_from("<H", table, i * unit + 2)[0]:
                    raise ErofsError(f"inode {ino['nid']}: chunk {i} is on an extra device")
                length = min(chunk, size - i * chunk)
                at = None if address == NULL_ADDR else address * bs
                if out and at is not None and out[-1][2] is not None and out[-1][2] + out[-1][1] == at:
                    out[-1] = (out[-1][0], out[-1][1] + length, out[-1][2], None)
                else:
                    out.append((i * chunk, length, at, None))
            return out
        raise ErofsError(f"inode {ino['nid']} is compressed")

    def no_block(self, nid: int) -> bool:
        """Whether nothing is recorded for a file's contents: a table of chunks, and none of them with an address. (In
        every other layout the contents are in blocks or beside the inode.)"""
        ino = self.inode(nid)
        return ino["layout"] == CHUNK_BASED and all(at is None for _, _, at, _ in self._pieces(ino))

    def _extents(self, ino: dict) -> list[tuple]:
        """(file offset, length, how, where, input bytes, algorithm) of each extent of a compressed file. how:
        "z" (compressed, `where` a volume offset), "plain" or "interlaced" (stored as is, or rotated within its block),
        or "fragment" (in the packed inode, `where` the offset there of the extent's first byte)."""
        bs, size, nid = self.block_size, ino["size"], ino["nid"]
        if size > MAX_FILE:
            raise ErofsError(f"inode {nid}: {size} bytes is more than this reads")
        header_at = -(-ino["tail_at"] // 8) * 8
        header = self._read(header_at, 8)
        whole, = struct.unpack_from("<Q", header, 0)
        if whole >> 63:                      # the whole file is a fragment of the packed inode
            return [(0, size, "fragment", whole ^ (1 << 63), size, None)] if size else []
        fragment_off, = struct.unpack_from("<I", header, 0)
        _, idata_size, advise, algorithms, cluster_bits = struct.unpack_from("<HHHBB", header, 0)
        if advise & ADVISE_FRAGMENT and not self.sb["incompat"] & INCOMPAT_FRAGMENTS or \
                advise & ADVISE_INLINE_PCLUSTER and not self.sb["incompat"] & INCOMPAT_ZTAILPACKING:
            raise ErofsError(f"inode {nid}: its map header asks for features the volume does not have "
                             f"(advise {advise:#x})")
        big = (bool(advise & ADVISE_BIG_PCLUSTER_1), bool(advise & ADVISE_BIG_PCLUSTER_2))
        lbits = self.sb["block_bits"] + (cluster_bits & 7)      # logical clusters of a block or more
        lsize = 1 << lbits
        total = -(-size // lsize)
        # The inode's count of compressed blocks is not held against its size: Linux reads by the index alone, and a count that is
        # wrong, or made so, would hide a file that can be read. What an extent can give, its decoder finds.
        # its size, its number of blocks and its flags are all what the image says: an index of zeros in a sparse image made
        # hundreds of millions of these from nothing
        if total > MAX_CLUSTERS:
            raise ErofsError(f"inode {nid}: a compressed file of {total} clusters, more than this reads ({MAX_CLUSTERS})")
        if ino["layout"] == COMPRESSED_COMPACT and big[0] != big[1]:     # Linux reads none of such a file either
            raise ErofsError(f"inode {nid}: its map header contradicts itself (advise {advise:#x})")
        if ino["layout"] == COMPRESSED_FULL:
            clusters = self._full(header_at, total)
        else:
            clusters = self._compact(header_at + 8, total, lbits, advise, any(big))
        heads = [i for i, c in enumerate(clusters) if c[0] != NONHEAD]
        if not heads or heads[0] != 0 or clusters[0][1] != 0:
            raise ErofsError(f"inode {nid}: its first extent does not start at 0")
        spans = []
        for j, lcn in enumerate(heads):
            start = lcn * lsize + clusters[lcn][1]
            end = min(heads[j + 1] * lsize + clusters[heads[j + 1]][1] if j + 1 < len(heads) else size, size)
            if end > start:
                spans.append((lcn, start, end))
        out = []
        for j, (lcn, start, end) in enumerate(spans):
            kind, ofs, pblk, _, pack_end = clusters[lcn]
            # The tail extent is the one holding the file's last byte, as Linux finds it: a head may sit at the very
            # end with nothing after it (mkfs.erofs 1.8 writes one), which is not the tail
            tail = j == len(spans) - 1
            if kind == PLAIN:
                how, alg = ("interlaced" if advise & ADVISE_INTERLACED else "plain"), None
            else:
                how, alg = "z", (algorithms & 0x0F) if kind == HEAD1 else algorithms >> 4
            if how == "z" and end - start > MAX_EXTENT:
                raise ErofsError(f"inode {nid}: a compressed extent of {end - start} bytes, more than this reads")
            if tail and advise & ADVISE_INLINE_PCLUSTER:
                if idata_size > bs:
                    raise ErofsError(f"inode {nid}: an inline tail of {idata_size} bytes, more than a block")
                # ztailpacking: the tail's compressed bytes follow the index pack (or entry) of the lcluster holding
                # the file's last byte, which Linux loads first, before looking back to the tail's head
                last = clusters[min((size - 1) >> lbits, len(clusters) - 1)]
                if how == "interlaced":      # bytes kept beside the index are as they are: only a block's are rotated
                    how = "plain"
                out.append((start, end - start, how, last[4], idata_size, alg))
            elif tail and advise & ADVISE_FRAGMENT:               # the tail is a fragment of the packed inode
                out.append((start, end - start, "fragment", fragment_off, end - start, None))
            else:
                # Its physical blocks: 1, or with big physical clusters the count the next lcluster carries
                blocks = 1
                uses_big = big[0] if kind == HEAD1 else big[1]
                if uses_big and (lcn + 1) * lsize < size and lcn + 1 < len(clusters):
                    nkind, _, _, cblk, _ = clusters[lcn + 1]
                    if nkind == NONHEAD:
                        if cblk is None:
                            raise ErofsError(f"inode {nid}: lcluster {lcn + 1} gives no block count for its extent")
                        blocks = cblk
                if not 1 <= blocks or blocks * bs > MAX_PCLUSTER:
                    raise ErofsError(f"inode {nid}: a physical cluster of {blocks} blocks (EROFS allows "
                                     f"{MAX_PCLUSTER} bytes)")
                out.append((start, end - start, how, pblk * bs, blocks * bs, alg))
        return out

    def index_never_written(self, nid: int) -> bool:
        """Whether a compressed file's map header and whole index are zeros, and so say nothing of where its contents are:
        mkfs.erofs 1.7.1 can leave one so with blocks of 512 bytes. What is read by it is the volume's first blocks. Zeros
        alone are not enough: a compact index of one or two clusters can truly say blocks 1 and 2. They are nobody's place
        where they lead into the superblock. Where they lead to one block twice they most often are not true, but can be: with
        dedupe, a file that repeats its first two blocks is these blocks again and again. So what is said of it is no more
        than that its contents need not be right."""
        ino = self.inode(nid)
        if ino["layout"] not in (COMPRESSED_FULL, COMPRESSED_COMPACT) or not ino["size"]:
            return False
        header_at = -(-ino["tail_at"] // 8) * 8
        if any(self._read(header_at, 8)):
            return False
        total = -(-ino["size"] // self.block_size)
        if total > MAX_CLUSTERS:                # as in _extents, which refuses it: in a hole, its zeros would have no end
            return False
        if ino["layout"] == COMPRESSED_FULL:
            at, left = header_at + 16, 8 * total
        else:                               # packs of two clusters in 8 bytes: a header of zeros has no other
            at = header_at + 8
            initial = min(((32 - at % 32) // 4) & 7, total)
            left = 8 * (-(-initial // 2) + -(-(total - initial) // 2))
        while left > 0:                     # most often the first piece has a byte that is not 0
            piece = self._read(at, min(left, 1 << 16))
            if any(piece):
                return False
            at, left = at + len(piece), left - len(piece)
        places = [where for _, _, _, where, _, _ in self._extents(ino)]
        return min(places) < SUPER_END or len(set(places)) < len(places)

    def leads_into_superblock(self, nid: int) -> bool:
        """Whether a part of a compressed file is, by its index, before the end of the superblock, where no file's contents
        are: in its own extents, or in those of the packed inode that its fragments need. mkfs.erofs 1.7.1 can leave the
        packed inode's index as zeros that go on as garbage, with blocks of 512 bytes and 1 KiB."""
        import bisect

        ino = self.inode(nid)
        if ino["layout"] not in (COMPRESSED_FULL, COMPRESSED_COMPACT):
            return False
        for _, length, how, where, _, _ in self._extents(ino):
            if how != "fragment":
                if where < SUPER_END:
                    return True
                continue
            self._packed()
            packed = self._packed_extents or []         # (none: it is stored flat, with no index)
            for start, _, _, at, _, _ in packed[max(0, bisect.bisect_right(packed, where, key=lambda e: e[0]) - 1):]:
                if start >= where + length:
                    break
                if at < SUPER_END:
                    return True
        return False

    def _full(self, header_at: int, total: int) -> list[tuple]:
        """Full (legacy) indexes: (type, offset in the lcluster, head's block, block count a non-head carries,
        the end of its index entry) of each lcluster."""
        start = header_at + 16
        raw = self._read(start, 8 * total)
        out = []
        for i in range(total):
            advise, ofs, value = struct.unpack_from("<HHI", raw, 8 * i)
            kind = advise & 3
            delta0 = value & 0xFFFF
            out.append((kind, ofs, value if kind != NONHEAD else None,
                        delta0 & ~CBLKCNT if kind == NONHEAD and delta0 & CBLKCNT else None, start + 8 * (i + 1)))
        return out

    def _compact(self, start: int, total: int, lbits: int, advise: int, big: bool) -> list[tuple]:
        """Compact indexes: packs of 2 lclusters in 8 bytes (4B) or 16 in 32 bytes (2B), each one's type and offset in
        bits, a base block in the pack's last 4 bytes. A head's block is the base plus the blocks of the physical
        clusters before it in the pack: one each, or with big physical clusters the count the first non-head after
        each head carries (flagged CBLKCNT), walking back as Linux does. The offset's field has room for CBLKCNT, so it is
        12 bits even where a logical cluster is smaller."""
        lbits = max(lbits, 12)
        initial = ((32 - start % 32) // 4) & 7
        if initial > total:
            initial = total
        two_byte = (total - initial) // 16 * 16 if advise & ADVISE_COMPACTED_2B else 0
        rest = total - initial - two_byte
        area = self._read(start, -(-initial // 2) * 8 + two_byte * 2 + -(-rest // 2) * 8)    # read once
        out: list = []
        at = 0
        for count, vcnt, shift in ((initial, 2, 2), (two_byte, 16, 1), (rest, 2, 2)):
            done = 0
            while done < count:
                pack_size = vcnt << shift
                pack = area[at:at + pack_size]
                base, = struct.unpack_from("<I", pack, pack_size - 4)
                bits = ((pack_size - 4) * 8) // vcnt
                value = int.from_bytes(pack, "little")
                words = []
                for i in range(vcnt):
                    word = (value >> (bits * i)) & ((1 << bits) - 1)
                    words.append(((word >> lbits) & 3, word & ((1 << lbits) - 1)))
                pack_end = start + at + pack_size
                for i, (kind, lo) in enumerate(words):
                    if done + i >= count:
                        break
                    if kind == NONHEAD:
                        out.append((kind, lo, None, lo & ~CBLKCNT if big and lo & CBLKCNT else None, pack_end))
                        continue
                    nblk, k = (0, i) if big else (1, i)
                    while k > 0:
                        k -= 1
                        t, v = words[k]
                        if not big:
                            if t == NONHEAD:
                                k -= v
                            if k >= 0:
                                nblk += 1
                            continue
                        if t == NONHEAD:
                            if v & CBLKCNT:
                                k -= 1
                                nblk += v & ~CBLKCNT
                                continue
                            if v <= 1:
                                raise ErofsError("a big physical cluster's non-head lcluster has delta 1 without a "
                                                 "block count")
                            k -= v - 2
                            continue
                        nblk += 1
                    out.append((kind, lo, base + nblk, None, pack_end))
                at += pack_size
                done += vcnt
        return out[:total]

    def _decompress(self, alg: int | None, raw: bytes, n: int, nid: int) -> bytes:
        """One extent's input decompressed to `n` bytes; the zero padding before compressed data stripped first."""
        if alg != 0 or self.sb["incompat"] & INCOMPAT_ZERO_PADDING:
            raw = raw.lstrip(b"\0")
        if alg == 0:
            return lz4_block(raw, n)
        if alg == 1:                         # MicroLZMA: the first byte is the LZMA properties byte inverted
            import lzma

            if not raw:
                raise ErofsError(f"inode {nid}: an empty LZMA extent")
            props = ~raw[0] & 0xFF
            if props >= 9 * 5 * 5:
                raise ErofsError(f"inode {nid}: LZMA properties {props:#x} are not valid")
            lc, rem = props % 9, props // 9
            dictionary = max(1 << 12, 1 << (max(n, 1) - 1).bit_length())
            try:
                decoder = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
                    {"id": lzma.FILTER_LZMA1, "dict_size": dictionary, "lc": lc, "lp": rem % 5, "pb": rem // 5}])
                return decoder.decompress(b"\0" + raw[1:], max_length=n)
            except lzma.LZMAError as exc:
                raise ErofsError(f"inode {nid}: an LZMA extent does not decode ({exc})") from None
        if alg == 2:                         # raw DEFLATE
            import zlib

            try:
                return zlib.decompressobj(-15).decompress(raw, n)
            except zlib.error as exc:
                raise ErofsError(f"inode {nid}: a DEFLATE extent does not decode ({exc})") from None
        if alg == 3:                         # a Zstandard frame
            from . import zstdframe

            try:
                return zstdframe.decompress(raw, n)          # never past the extent
            except zstdframe.ZstdUnavailable as exc:
                raise ErofsError(f"inode {nid}: {exc}") from None
            except ValueError as exc:
                raise ErofsError(f"inode {nid}: a Zstandard extent does not decode ({exc})") from None
        raise ErofsError(f"inode {nid}: compression algorithm {alg} is not read")

    def _packed(self) -> dict:
        """The packed inode, which holds fragments (superblock packed_nid)."""
        if getattr(self, "_packed_ino", None) is None:
            nid = self.sb.get("packed_nid")
            if not nid:
                raise ErofsError("a fragment, but the volume names no packed inode")
            ino = self.inode(nid)
            extents = self._extents(ino) if ino["layout"] in (COMPRESSED_FULL, COMPRESSED_COMPACT) else None
            # The packed inode holds fragments; one of its own would send a read of it back into itself
            if extents and any(e[2] == "fragment" for e in extents):
                raise ErofsError(f"the packed inode ({nid}) has a fragment of its own")
            if extents is None and ino["size"] > self.volume_size:
                raise ErofsError(f"the packed inode ({nid}) is {ino['size']} bytes, more than the volume")
            self._packed_ino, self._packed_extents, self._packed_cache = ino, extents, {}
        return self._packed_ino

    def _fragment(self, offset: int, length: int, nid: int) -> bytes:
        ino = self._packed()
        if offset < 0 or length < 0 or offset + length > ino["size"]:
            raise ErofsError(f"inode {nid}: its fragment ({length} bytes at {offset}) runs past the packed inode")
        if self._packed_extents is not None:
            return self.read_compressed(ino, self._packed_extents, offset, length, self._packed_cache)
        out = bytearray()                    # flat: only the pieces the fragment covers
        for start, n, at, inline in self._pieces(ino):
            lo, hi = max(offset, start), min(offset + length, start + n)
            if lo >= hi:
                continue
            if inline is not None:
                out += inline[lo - start:hi - start]
            elif at is not None:
                out += self._read(at + lo - start, hi - lo)
            else:
                out += bytes(hi - lo)
        return bytes(out)

    def long_prefixes(self) -> tuple[list[tuple[int, bytes]], str]:
        """The table of long prefixes of attribute names (`mkfs.erofs --xattr-prefix`): (the namespace's number, what follows
        its name), and why the rest is not there ("" when it is whole). Read once; an error of the source is raised."""
        if getattr(self, "_prefixes", None) is None:
            found, why, sb = [], "", self.sb
            try:
                if not sb["compat"] & COMPAT_PLAIN_PREFIXES and sb["incompat"] & INCOMPAT_METABOX:
                    raise ErofsError("it is in the volume's metabox, which cdexp does not read")
                packed = not sb["compat"] & COMPAT_PLAIN_PREFIXES and sb["incompat"] & INCOMPAT_FRAGMENTS and sb["packed_nid"]
                size, count = self._packed()["size"] if packed else self.volume_size, min(sb["prefixes"], MAX_PREFIXES)
                length = max(0, min(size - sb["prefixes_at"], count * (MAX_PREFIX + 4)))
                raw = self._fragment(sb["prefixes_at"], length, sb["packed_nid"]) if packed else self._read(sb["prefixes_at"], length)
                at = 0
                while len(found) < count:
                    held = int.from_bytes(raw[at:at + 2], "little")
                    if not 1 <= held <= MAX_PREFIX or at + 2 + held > len(raw):
                        raise ErofsError(f"its entry {len(found)} is damaged")
                    found.append((raw[at + 2], raw[at + 3:at + 2 + held]))
                    at = at + 2 + held + 3 & ~3
            except (ErofsError, struct.error) as exc:
                why = str(exc)
            self._prefixes = found, why
        return self._prefixes

    def read_compressed(self, ino: dict, extents, offset: int, length: int, cache: dict | None = None) -> bytes:
        import bisect

        bs, out = self.block_size, bytearray()
        end = min(offset + length, ino["size"])
        i = max(0, bisect.bisect_right([e[0] for e in extents], offset) - 1) if extents else 0
        for start, n, how, where, plen, alg in extents[i:]:
            if start >= end:
                break
            if start + n <= offset:
                continue
            lo, hi = max(offset, start), min(end, start + n)
            if how == "fragment":        # read only what is wanted of it
                out += self._fragment(where + lo - start, hi - lo, ino["nid"])
                continue
            data = cache.get(start) if cache is not None else None
            if data is None:
                raw = self._read(where, plen)
                if how == "z":
                    data = self._decompress(alg, raw, n, ino["nid"])
                elif how == "interlaced":    # rotated: the extent's first bytes are at the end of its block(s)
                    first = min(bs - start % bs, len(raw))       # (they need not reach that end)
                    data = raw[len(raw) - first:][:n] + raw[:max(0, n - first)]
                else:
                    data = raw[:n]
                if cache is not None:
                    cache.clear()
                    cache[start] = data
            if len(data) < n:
                raise ErofsError(f"inode {ino['nid']}: an extent at {start} gives {len(data)} bytes, not {n}")
            out += data[lo - start:hi - start]
        return bytes(out)

    def read_all(self, ino: dict, limit: int | None = None) -> bytes:
        want = ino["size"] if limit is None else min(ino["size"], limit)
        if ino["layout"] in (COMPRESSED_FULL, COMPRESSED_COMPACT):
            return self.read_compressed(ino, self._extents(ino), 0, want)
        if ino["layout"] == CHUNK_BASED:        # only the chunks wanted are mapped, whatever size the inode gives
            ino = {**ino, "size": want}
        out = bytearray(want)
        for start, n, at, inline in self._pieces(ino):
            if start >= want:
                break
            n = min(n, want - start)
            if inline is not None:
                out[start:start + n] = inline[:n]
            elif at is not None:
                out[start:start + n] = self._read(at, n)
        return bytes(out)

    # -- folders -----------------------------------------------------------------------------------------------

    def _charge(self, ino: dict, what: str) -> bool:
        """Whether the chunk table of an inode is still within MAX_CHUNKS for `what`, before it is read."""
        if ino["layout"] != CHUNK_BASED:
            return True
        count = -(-ino["size"] // (self.block_size << (ino["u"] & 0x1F)))
        if count > self._chunks[what]:
            return False
        self._chunks[what] -= count
        return True

    def children(self, ino: dict, path: str) -> list[tuple[bytes, int, str | None]]:
        """(name, inode, what is odd of it or None) of each entry of a folder. A block of it that cannot be read, or
        that holds no entries, costs only its own names, and is said."""
        bs, out, lost, why = self.block_size, [], 0, ""
        if ino["size"] > MAX_DIR:
            raise ErofsError(f"a folder of {ino['size']} bytes is more than this reads")
        if not self._charge(ino, "dir"):
            raise ErofsError(f"the volume's folders have more than {MAX_CHUNKS} chunks")
        if ino["layout"] in (COMPRESSED_FULL, COMPRESSED_COMPACT):
            if ino["size"] > self._folder_room:
                raise ErofsError(f"the volume's folders are more than {MAX_FOLDERS} bytes")
            self._folder_room -= ino["size"]
            pieces = [(0, ino["size"], None, self.read_all(ino))]
        else:
            pieces = self._pieces(ino)
        for start, length, at, inline in pieces:
            if at is None and inline is None:
                lost, why = lost + length, why or f"a hole at byte {start} of it"
                continue
            if inline is None:                      # blocks past the volume's end are not there to go through
                there = max(0, min(length, self.volume_size - at))
                if there < length:
                    lost += length - there
                    why = why or f"from byte {start + there} of it on, it lies outside the volume"
                    length = there
                if length > self._folder_room:      # the names already found are given
                    lost, why = lost + length, why or f"the volume's folders are more than {MAX_FOLDERS} bytes"
                    continue
                self._folder_room -= length
            for here in range(0, length, bs):
                if inline is None and not self._blocks.take(at + here, path):
                    if self._blocks.spent:
                        raise ErofsError("it is made of blocks named over a million times: not gone through")
                    continue
                size = min(bs, length - here)
                try:
                    out += self._block_entries(self._read(at + here, size) if inline is None else inline[here:here + size])
                except ErofsError as exc:
                    lost, why = lost + size, why or f"at byte {start + here} of it, {exc}"
        if lost:
            said = (f"{lost} of the {ino['size']} bytes of this folder were not read for names ({why}): any "
                    f"there are not listed, and the others are")
            self.unreadable.setdefault(path, said)
            self.problems.append(f"{path}: {said}")
        return out

    @staticmethod
    def _block_entries(block: bytes) -> list[tuple[bytes, int, str | None]]:
        """The entries of one folder block: 12 bytes each from its start, then their names in the same order; each says
        where its name starts, and the first one's place says how many there are. One damaged place costs only the names
        that meet there, which are given as they lie, together. (The folder was not listed at all.)"""
        most = len(block) // 12
        places = [struct.unpack_from("<H", block, 12 * i + 8)[0] for i in range(most)]
        stated = places[0] // 12 if most and places[0] % 12 == 0 and places[0] // 12 <= most else 0
        # How many the other places say there are: they rise, and each name lies after the last entry
        others = 1
        while others < most and places[others] < len(block) and places[others] > places[others - 1] * (others > 1) \
                and places[1] > 12 * (others + 1):
            others += 1
        if stated and others <= stated and 0 in bounded.in_order(places[:stated]):
            count, odd = stated, None
        elif others > 1:
            count, odd = others, "the place of the first name of its block is damaged: found by the others'"
        else:
            raise ErofsError(f"a folder block's first name is at {places[0] if most else 'no place'}")
        places = [12 * count, *places[1:count]]
        inside = [i for i in range(count) if places[0] <= places[i] < len(block)]
        kept = bounded.in_order([places[i] for i in inside])
        sound = sorted({0} | {inside[n] for n in kept})
        out = []
        for i, following in zip(sound, [*sound[1:], count]):
            name = block[places[i]:places[following] if following < count else len(block)].split(b"\0", 1)[0]
            lost = following - i - 1
            said = f"its name holds that of {lost} entry(ies) after it, whose place is damaged" if lost else None
            out.append((name, struct.unpack_from("<Q", block, 12 * i)[0],
                        "; ".join(filter(None, [odd if not i else None, said])) or None))
            out += [(b"", struct.unpack_from("<Q", block, 12 * n)[0], "the place of its name is damaged: its name is the "
                     "last part of that of an entry before it") for n in range(i + 1, following)]
        return out

    def entries(self) -> list[Entry]:
        if self._entries is not None:
            return self._entries
        out: list[Entry] = []
        root = self.sb["root"]
        try:
            info = self.inode(root)
        except ErofsError as exc:
            raise ErofsError(f"the root folder (nid {root}) not read: {exc}") from None
        self.root_entry.mtime, self.root_entry.attributes = info["mtime"], info["mode"]
        paths = bounded.Paths()
        self._list(out, paths, [("/", root, info, root)])
        for said in self._blocks.notes() + paths.notes():
            self.problems.always(said)
        if self._unmapped:
            self.problems.always(f"{self._unmapped} file(s) are listed without the place of their data: the volume's "
                                 f"files have more than {MAX_CHUNKS} chunks. Their contents are read when opened")
        self._entries = out
        return out

    def _list(self, out: list[Entry], paths: bounded.Paths, stack: list) -> None:
        walked: dict[int, str] = {}
        shared: dict = {}                    # what the names of one inode share: its runs and link, built once
        while stack:
            path, nid, folder, parent = stack.pop()
            if nid in walked:
                self.problems.append(f"{path}: the same folder as {walked[nid]}: its names are listed there only")
                continue
            walked[nid] = path
            try:
                found = self.children(folder, path)
            except ErofsError as exc:
                self.unreadable[path] = str(exc)
                self.problems.append(f"{path}: not read ({exc})")
                continue
            named: set[str] = set()
            for name, child, odd in found:
                if name == b"." and child == nid or name == b".." and child == parent:
                    continue
                if len(out) >= MAX_ENTRIES:
                    self.problems.always(f"more than {MAX_ENTRIES} entries: the rest not listed")
                    return
                text, dots = entry_name(name.decode("utf-8", "backslashreplace"))
                notes = [odd, dots if name or not odd else None]
                if text in named and name:
                    notes.append("another entry of this folder has the same name")
                named.add(text)
                child_path = f"/{text}" if path == "/" else f"{path}/{text}"
                if not paths.take(child_path):
                    continue
                note = "; ".join(filter(None, notes)) or None
                if note:
                    self.problems.append(f"{child_path}: {note}")
                try:
                    info = self.inode(child)
                except ErofsError as exc:
                    self.problems.append(f"{child_path}: its inode not read ({exc})")
                    out.append(Entry(child_path, text, "other", 0, child, note=note))
                    continue
                mode = info["mode"]
                if not mode:                    # whether it was a folder, with names in it, is not known either
                    nothing = NO_MODE if info["size"] else EMPTY_INODE
                    note = "; ".join(filter(None, [note, nothing]))
                    self.unreadable[child_path] = nothing
                    self.problems.append(f"{child_path}: {nothing}")
                kind = ("dir" if statmod.S_ISDIR(mode) else "file" if statmod.S_ISREG(mode) else "symlink"
                        if statmod.S_ISLNK(mode) else "other")
                entry = Entry(child_path, text, kind, 0 if kind == "dir" else info["size"], child,
                              mtime=info["mtime"], ctime=info["mtime"], attributes=mode, uid=info["uid"],
                              gid=info["gid"], links=info["links"], note=note)
                if kind in ("file", "symlink"):
                    if child not in shared:
                        runs, link = [], None
                        try:
                            if info["layout"] not in (COMPRESSED_FULL, COMPRESSED_COMPACT):
                                if self._charge(info, "file"):
                                    # the tail packed beside the inode (FLAT_INLINE) is the file's too, at its byte
                                    # offset in the metadata block it shares (from 2026-12-03: its bytes were in no run)
                                    runs = [(at, n) if inline is None else (info["tail_at"], n)
                                            for _, n, at, inline in self._pieces(info)
                                            if at is not None or inline is not None]
                                else:
                                    self._unmapped += 1
                            if kind == "symlink" and info["size"] > MAX_LINK and info["layout"] in (
                                    COMPRESSED_FULL, COMPRESSED_COMPACT):
                                raise ErofsError(f"a link of {info['size']} bytes, over the {MAX_LINK} one has at most: "
                                                 f"not read")          # its index would be read whole
                            if kind == "symlink":
                                link = self.read_all(info, MAX_LINK).decode("utf-8", "backslashreplace")
                        except ErofsError as exc:
                            self.problems.append(f"{child_path}: {exc}")
                        shared[child] = runs, link
                    entry.runs, entry.link = shared[child]
                out.append(entry)
                self._by_ref[entry.ref] = entry
                if kind == "dir":
                    # one named "." or "..", or with a damaged name, last: a folder is listed at its own place first
                    stack.insert(0 if note else len(stack), (child_path, child, info, nid))

    def entry(self, ref: int) -> Entry:
        self.entries()
        if ref == self.root_entry.ref:
            return self.root_entry
        found = self._by_ref.get(ref)
        if found is None:
            raise ErofsError(f"no inode {ref} in the tree")
        return found

    def open(self, entry: Entry):
        if entry.kind == "dir":
            return io.BytesIO(b"")
        ino = self.inode(entry.ref)
        return _Contents(self, ino)


class _Contents(io.RawIOBase):
    """A file's bytes, read as asked: flat and chunked data from their blocks, compressed data an extent at a time."""

    def __init__(self, fs: ErofsFS, ino: dict):
        self.fs, self.ino, self.size, self.pos = fs, ino, ino["size"], 0
        self.compressed = ino["layout"] in (COMPRESSED_FULL, COMPRESSED_COMPACT)
        self.extents = fs._extents(ino) if self.compressed else None
        self.cache: dict = {}                       # the last extent decompressed
        self.pieces = None if self.compressed else fs._pieces(ino)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        from . import seeking

        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), self.size - self.pos)
        if want <= 0:
            return 0
        if self.compressed:
            data = self.fs.read_compressed(self.ino, self.extents, self.pos, want, self.cache)
        else:
            out = bytearray(want)
            end = self.pos + want
            for start, n, at, inline in self.pieces:
                lo, hi = max(start, self.pos), min(start + n, end)
                if lo >= hi:
                    continue
                if inline is not None:
                    out[lo - self.pos:hi - self.pos] = inline[lo - start:hi - start]
                elif at is not None:
                    out[lo - self.pos:hi - self.pos] = self.fs._read(at + lo - start, hi - lo)
            data = bytes(out)
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)
