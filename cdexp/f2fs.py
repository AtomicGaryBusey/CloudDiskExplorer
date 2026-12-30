"""F2FS (the Flash-Friendly File System; Android's userdata on many phones), read: its files and folders, their times,
owners and contents. Written for this project from the format's descriptions (Linux's
Documentation/filesystems/f2fs.rst and the on-disk structures in include/linux/f2fs_fs.h, GPL-2, as reference only: no
code is taken from them).

The superblock is at 1 KiB (a second copy one block on). Everything is found from the checkpoint: two packs at
cp_blkaddr and one segment on, the valid one with the higher version used. Every file and folder is an inode in a
node block, found by its node ID (nid) through the node address table (NAT): two copies of each NAT block, the
checkpoint's NAT version bitmap saying which is current, and the newest entries kept in the checkpoint's own NAT
journal (in its first data summary block), which win over the table. An inode holds its first data block addresses
(923, fewer with extra attributes and inline extended attributes), then two direct nodes (1018 addresses each), two
indirect nodes and one double-indirect node; a compressed file's nodes keep whole clusters
of addresses only. A small file's data, and a small folder's entries, can be held in the inode itself (inline). A
folder's data blocks are dentry blocks: a bitmap of 214 slots, then 11-byte entries (hash, ino, name length, type),
then 8-byte name slots; a long name takes several slots.

A compressed file (F2FS_COMPR_FL, on a volume with the compression feature) is kept in clusters of 2^n blocks (n from
its extra attributes, with the algorithm and a checksum flag). A cluster that compressed starts with COMPRESS_ADDR in
the file's addresses, then the blocks holding it, then NEW_ADDR for the blocks it saved; those blocks start with a
24-byte header (the compressed length and a CRC, then the data), and decompress to the whole cluster. A cluster that
did not compress is stored as it is. LZO (and its run-length variant, LZO-RLE: Linux's lib/lzo bitstream version 1,
written here from Documentation/staging/lzo.rst), LZ4 and Zstandard (zstdframe.py) are read.

An fscrypt-encrypted folder's names (Android's file-based encryption) are shown as Linux shows them without the key:
the no-key name, base64url (no padding) of the dentry's hash, a zero minor hash and the encrypted name, or of the
name's first 149 bytes and a SHA-256 of the rest when it is longer (fs/crypto/fname.c's fscrypt_nokey_name, as
reference only); an encrypted symlink's target the same way, with no hash. Contents are not decrypted (no key is
asked for): they are listed as stored, with a note. Older copies of node blocks left in the log are read by f2fs-deleted.

What an fsync wrote after the last checkpoint is not in the tables: Linux finds it in the warm node log, from where the
checkpoint left it on, when it mounts the volume. It is not put in place here, but said, and f2fs-deleted lists it.
"""

from __future__ import annotations

import base64
import hashlib
import io
import stat as statmod
import struct
import zlib
from dataclasses import dataclass, field

from . import bounded
from .names import entry_name, escape_component
from .unread import EMPTY_INODE, IN_PART, NO_DOT, damage

MAGIC = 0xF2F52010
SB_AT = (0x400, 0x1400)
BLOCK = 4096
NAT_PER_BLOCK = BLOCK // 9                  # 455
ADDRS_PER_BLOCK = 1018                      # a direct node's addresses, an indirect node's nids
DEF_ADDRS_PER_INODE = 923
DEFAULT_INLINE_XATTR_ADDRS = 50
I_ADDR = 360                                # the inode's address array (or extra attributes, then addresses)
I_NID = 4052                                # its five node IDs
NULL_ADDR, NEW_ADDR, COMPRESS_ADDR = 0, 0xFFFFFFFF, 0xFFFFFFFE
DENTRY_KINDS = {1: "file", 2: "dir", 7: "symlink"}      # a dentry's file_type; the others are devices, pipes and sockets
COMPR_FL = 0x04                             # i_flags: the file is compressed
COMPRESS_HEADER = 24                        # a compressed cluster's clen, chksum and four reserved words
COMPRESS_CHKSUM = 0x1                       # i_compress_flag: each cluster's CRC is kept
ALGORITHMS = {0: "LZO", 1: "LZ4", 2: "Zstandard", 3: "LZO-RLE"}
MAX_LOG_CLUSTER = 8                         # Linux's MAX_COMPRESS_LOG_SIZE: 256 blocks, 1 MiB
INLINE_XATTR, INLINE_DATA, INLINE_DENTRY, DATA_EXIST, EXTRA_ATTR = 0x01, 0x02, 0x04, 0x08, 0x20
FEATURE_ENCRYPT, FEATURE_EXTRA_ATTR, FEATURE_FLEXIBLE_INLINE_XATTR = 0x1, 0x8, 0x40
FEATURE_CASEFOLD, FEATURE_COMPRESSION = 0x1000, 0x2000
CP_COMPACT_SUM, CP_CRC_RECOVERY, CP_LARGE_NAT_BITMAP = 0x4, 0x40, 0x400
FSYNC_NODE = 0x2                            # a node footer's flag: written by an fsync
SUM_SIZE, SUM_FOOTER, SUM_JOURNAL = 7, 5, 507      # a segment summary's entry, its footer and its journal
MAX_LOG_WAY = 1024                          # segments the log is followed through from one copy of an inode
SUM_KEPT = 64                               # segment summaries kept in memory
FADVISE_LOST_PINO = 0x02                    # the inode does not know which folder it is in
FADVISE_ENCRYPT = 0x04
I_DIR_LEVEL = 347                           # a folder's inode: what its hash table's levels begin at
DENTRY_SLOTS, SLOT_LEN, DENTRY_SIZE = 214, 8, 11
NOKEY_BYTES = 149                           # fscrypt_nokey_name: the encrypted name's bytes kept whole, up to this
MAX_NODES = 5_000_000
MAX_ENTRIES = 10_000_000
MAX_RUNS = 8_000_000                        # runs kept for a listing, near 1 GB of them: files in pieces of 32 KiB on 256 GB
MAX_FILE_BLOCKS = 1 << 32                   # 16 TiB of 4 KiB blocks (F2FS's own limit is near 4 TiB)


class F2fsError(Exception):
    pass


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # the inode's node ID
    runs: list = field(default_factory=list)   # (byte offset in the volume, length)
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


def _crc(data: bytes, before: int = MAGIC) -> int:
    """f2fs_crc32: CRC-32 (little-endian) seeded with the magic (or the CRC of what came `before`), without the final
    inversion."""
    return ~zlib.crc32(data, ~before & 0xFFFFFFFF) & 0xFFFFFFFF


def _checkpoint_sound(raw: bytes) -> bool:
    """Whether a checkpoint block's checksum holds. Where it is not the block's last four bytes (a large NAT bitmap
    follows it), it is of the bytes before and after itself."""
    at, = struct.unpack_from("<I", raw, 164)
    if not 192 <= at <= BLOCK - 4:
        return False
    return struct.unpack_from("<I", raw, at)[0] == _crc(raw[at + 4:], _crc(raw[:at]))


def superblock(fh) -> dict | None:
    """The first of the two superblocks whose numbers can be right; else the first that is there. The second where the first
    has only zeros in a sector and it has not, and they are the same in all others: few fields can be told to be wrong, and
    one without its feature bits had compressed files read as they are stored. `damaged`: where one is that was passed by.
    `differ`: the first byte in which two that can both be right are not the same, else None."""
    found = [_superblock_at(fh, at) for at in SB_AT]
    right = [sb for sb in found if sb is not None and not _odd(sb)]
    if not right:
        first = next((sb for sb in found if sb is not None), None)
        return first and {**first, "damaged": [], "differ": None}
    sb, differ = right[0], None
    if len(right) == 2:
        one, two = (each["raw"] for each in right)
        if one != two:
            differ = next(at for at in range(len(one)) if one[at] != two[at])
            others = [one[at:at + 512] for at in range(0, len(one), 512) if one[at:at + 512] != two[at:at + 512]]
            if not any(any(sector) for sector in others):
                sb = right[1]
    return {**sb, "damaged": [at for at in SB_AT if at < sb["offset"]], "differ": differ}


def _odd(sb: dict) -> str:
    if not 0 < sb["block_count"] or not 0 < sb["cp_blkaddr"] < sb["block_count"]:
        return "the superblock's checkpoint address is outside the volume"
    if sb["log_blocks_per_seg"] != 9:
        return f"log_blocks_per_seg {sb['log_blocks_per_seg']}: F2FS segments are 512 blocks (9)"
    if not all(sb["cp_blkaddr"] < sb[at] < sb["block_count"] for at in ("nat_blkaddr", "ssa_blkaddr", "main_blkaddr")):
        return "the superblock's addresses are outside the volume"
    return ""


def _superblock_at(fh, at: int) -> dict | None:
    try:
        fh.seek(at)
        raw = fh.read(3072)
    except OSError as exc:
        if damage(exc) is None:
            raise
        return None
    if len(raw) < 3072 or struct.unpack_from("<I", raw, 0)[0] != MAGIC:
        return None
    (log_sector, log_spb, log_block, log_bps, segs_per_sec, secs_per_zone, _cksum,
     block_count) = struct.unpack_from("<8I", raw, 8)[:7] + struct.unpack_from("<Q", raw, 36)
    if log_block != 12:
        return None                         # F2FS's blocks are 4 KiB
    (segment_count, seg_ckpt, seg_sit, seg_nat, seg_ssa, seg_main, segment0, cp, sit, nat, ssa, main, root,
     node, meta) = struct.unpack_from("<15I", raw, 48)
    name = raw[124:124 + 1024].decode("utf-16-le", "replace").split("\0", 1)[0]
    return {"offset": at, "raw": raw, "version": struct.unpack_from("<HH", raw, 4), "log_blocks_per_seg": log_bps,
            "block_count": block_count, "segment_count_nat": seg_nat, "cp_blkaddr": cp, "nat_blkaddr": nat,
            "main_blkaddr": main, "ssa_blkaddr": ssa, "segment_count_main": seg_main, "root_ino": root, "label": name, "uuid": raw[108:124].hex(),
            "cp_payload": struct.unpack_from("<I", raw, 1664)[0],
            "feature": struct.unpack_from("<I", raw, 2180)[0]}


def is_f2fs(fh) -> bool:
    return superblock(fh) is not None


def _test_bit(bitmap: bytes, nr: int) -> bool:
    """f2fs_test_bit: bits numbered from the high bit of each byte."""
    return nr >> 3 < len(bitmap) and bool(bitmap[nr >> 3] & (0x80 >> (nr & 7)))


def _ns(seconds: int, nsec: int = 0) -> int | None:
    """`seconds` are signed (before 1970: below 0) and `nsec` counts up from them; both 0 is no time."""
    return seconds * 1_000_000_000 + nsec if seconds or nsec else None


class F2fsFS:
    def __init__(self, fh):
        self.fh = fh
        sb = superblock(fh)
        if sb is None:
            raise F2fsError("no F2FS superblock")
        if _odd(sb):
            raise F2fsError(_odd(sb))
        self.sb = sb
        self.block_size = BLOCK
        self.run_unit = self.block_size          # files.open_entry: runs in whole blocks (they were rounded to 2 KiB)
        self.blocks_per_seg = 1 << sb["log_blocks_per_seg"]
        self.problems: list[str] = bounded.Notes()
        if sb["damaged"] and sb["differ"] is not None:
            self.problems.append(f"its first superblock, at byte {sb['damaged'][0]}, has only zeros from its byte {sb['differ']} on, "
                                 "to the end of a sector or more, where the second has not: it is damaged, or the second was "
                                 "changed. Read by the second (Linux reads by the first)")
        elif sb["damaged"]:
            self.problems.append(f"its first superblock, at byte {sb['damaged'][0]}, is damaged: read by the second, which "
                                 "is the same")
        elif sb["differ"] is not None:
            self.problems.append(f"its two superblocks are not the same (from byte {sb['differ']} of them on): one is damaged, "
                                 "was changed, or was not written yet. Read by the first, as Linux does")
        self._blocks = bounded.Blocks()              # the folders' blocks: many inodes can name one
        self.unreadable: dict[str, str] = {}
        self._blank: dict[int, int] = {}      # folders: how many of their blocks have no name in use
        # Of the folder that children gave last: its inode, and which of its blocks each entry is in
        self._folder: dict = {}
        self._block_of: list[int] = []
        self._entries: list[Entry] | None = None
        self._by_ref: dict[int, Entry] = {}
        self._nodes_read = 0
        self._places: list | None = None        # while a deleted file is mapped: (node ID, its addresses) of each node used
        self._summaries: dict[int, bytes] = {}
        self._checkpoint()
        self.root_entry = Entry("/", "", "dir", 0, sb["root_ino"])
        self.synced_after = self._synced_after()
        if self.synced_after:
            names = [name or f"inode {ino}" for ino, (name, _) in self.synced_after.items()]
            self.problems.append(
                f"{len(names)} file(s) were synced after the last checkpoint, in the log only: Linux puts them in place "
                f"when it mounts the volume. Listed here as the checkpoint has them, or not at all; f2fs-deleted gives "
                f"them from the log ({', '.join(names[:5])}{', ...' if len(names) > 5 else ''})")
        features = sb["feature"]
        for bit, what in ((FEATURE_ENCRYPT, "encryption (fscrypt: encrypted folders' names are shown as Linux "
                                            "shows them without the key; contents are listed as stored)"),
                          (FEATURE_COMPRESSION, "compression (compressed files are read decompressed)"),
                          (FEATURE_CASEFOLD, "case-folded names")):
            if features & bit:
                self.problems.append(f"the volume uses {what}")

    def describe(self) -> str:
        label = f", label {self.sb['label']!r}" if self.sb["label"] else ""
        major, minor = self.sb["version"]
        return (f"F2FS {major}.{minor}, {self.sb['block_count']} blocks of 4 KiB, checkpoint version "
                f"{self.cp['version']}{label}")

    def block(self, number: int) -> bytes:
        if not 0 <= number < self.sb["block_count"]:
            raise F2fsError(f"block {number} is outside the volume")
        self.fh.seek(number * BLOCK)
        data = self.fh.read(BLOCK)
        if len(data) < BLOCK:
            raise F2fsError(f"block {number} is cut short")
        return data

    # -- the checkpoint and the NAT ----------------------------------------------------------------------------

    def _pack(self, start: int) -> dict | None:
        try:
            raw = self.block(start)
        except F2fsError:
            return None
        if not _checkpoint_sound(raw):
            return None
        version, = struct.unpack_from("<Q", raw, 0)
        flags, total, start_sum = struct.unpack_from("<3I", raw, 132)
        sit_bytes, nat_bytes = struct.unpack_from("<2I", raw, 156)
        if not 2 <= total <= self.blocks_per_seg:
            return None
        try:
            last = self.block(start + total - 1)
        except F2fsError:
            return None
        if struct.unpack_from("<Q", last, 0)[0] != version:
            return None                         # a pack whose closing copy was not written
        if flags & CP_LARGE_NAT_BITMAP:
            nat_bitmap = raw[196:196 + nat_bytes]
        elif self.sb["cp_payload"]:
            nat_bitmap = raw[192:192 + nat_bytes]
        else:
            nat_bitmap = raw[192 + sit_bytes:192 + sit_bytes + nat_bytes]
        crc, = struct.unpack_from("<I", raw, struct.unpack_from("<I", raw, 164)[0])
        return {"start": start, "version": version, "crc": crc if flags & CP_CRC_RECOVERY else 0, "flags": flags, "start_sum": start_sum,
                "nat_bitmap": nat_bitmap}

    def _checkpoint(self):
        packs = [p for p in (self._pack(self.sb["cp_blkaddr"]), self._pack(self.sb["cp_blkaddr"] + self.blocks_per_seg))
                 if p is not None]
        if not packs:
            raise F2fsError("neither checkpoint pack is valid (checksum, or its closing copy)")
        self.cp = max(packs, key=lambda p: p["version"])
        # The NAT journal: the newest NAT entries, kept in the first data summary (a compact one when flagged)
        summary = self.block(self.cp["start"] + self.cp["start_sum"])
        at = 0 if self.cp["flags"] & CP_COMPACT_SUM else 512 * 7
        count, = struct.unpack_from("<H", summary, at)
        self.nat_journal: dict[int, int] = {}
        for i in range(min(count, (507 - 2) // 13)):
            nid, _version, _ino, address = struct.unpack_from("<IBII", summary, at + 2 + 13 * i)
            self.nat_journal[nid] = address
        # The current segments: where each is written up to, and the data ones' summaries, which the pack holds (the
        # summary area has a segment's from the last time it was full)
        raw = self.block(self.cp["start"])
        segments = struct.unpack_from("<3I", raw, 36) + struct.unpack_from("<3I", raw, 84)
        ends = struct.unpack_from("<3H", raw, 68) + struct.unpack_from("<3H", raw, 116)
        reused = [raw[176 + i] == 1 for i in (0, 1, 2, 8, 9, 10)]       # SSR: written in the holes of a full segment
        self.current_segments = {segment: self.blocks_per_seg if ssr else min(end, self.blocks_per_seg)
                                 for segment, end, ssr in zip(segments, ends, reused)}
        self.current_nodes = set(segments[:3])
        self.current_summaries: dict[int, bytes] = {}
        block, at = self.cp["start"] + self.cp["start_sum"], 2 * SUM_JOURNAL
        try:
            for i, segment in enumerate(segments[3:]):
                if not self.cp["flags"] & CP_COMPACT_SUM:
                    self.current_summaries[segment] = self.block(block + i)[:SUM_SIZE * self.blocks_per_seg]
                    continue
                out = bytearray()
                for _ in range(self.current_segments[segment]):
                    if at + SUM_SIZE > BLOCK - SUM_FOOTER:
                        block, at = block + 1, 0
                        summary = self.block(block)
                    out += summary[at:at + SUM_SIZE]
                    at += SUM_SIZE
                self.current_summaries[segment] = bytes(out)
        except F2fsError as exc:
            self.problems.append(f"the checkpoint's segment summaries not read ({exc})")

    def _synced_after(self) -> dict[int, tuple[str, int | None]]:
        """{inode number: (its name or "", its generation)} of the files an fsync wrote after the checkpoint: Linux
        follows the warm node log from where the checkpoint left it, block to block, and puts them in place when it
        mounts the volume."""
        start, = struct.unpack_from("<I", self.block(self.cp["start"]), 40)
        at = self.sb["main_blkaddr"] + start * self.blocks_per_seg + self.current_segments.get(start, 0)
        inodes: dict[int, tuple[str, int | None]] = {}
        synced: list[int] = []
        seen: set[int] = set()
        for _ in range(MAX_NODES):
            if at in seen:
                break
            seen.add(at)
            try:
                raw = self.block(at)
            except F2fsError:
                break
            nid, ino, flag, version, crc, at = struct.unpack_from("<6I", raw, BLOCK - 24)
            if version != self.cp["version"] & 0xFFFFFFFF or crc != (self.cp["crc"] or self.cp["version"] >> 32):
                break
            if nid == ino:
                length = min(struct.unpack_from("<I", raw, 88)[0], 255)
                inodes[ino] = (escape_component(raw[92:92 + length].decode("utf-8", "backslashreplace")),
                               struct.unpack_from("<I", raw, 68)[0])
            if flag & FSYNC_NODE:
                synced.append(ino)
        return {ino: inodes.get(ino, ("", None)) for ino in synced}

    def block_owner(self, number: int) -> tuple[int, int] | str | None:
        """What a main-area block was last written as, by its segment's summary: (node ID, index of the address in that
        node) of data, "node" for a node block, None where the summary does not say."""
        segment, index = divmod(number - self.sb["main_blkaddr"], self.blocks_per_seg)
        if not 0 <= segment < self.sb["segment_count_main"]:
            return None
        if index < self.current_segments.get(segment, 0):
            if segment in self.current_nodes:
                return "node"
            raw = self.current_summaries.get(segment, b"")
        else:
            if segment not in self._summaries:
                if len(self._summaries) >= SUM_KEPT:
                    del self._summaries[next(iter(self._summaries))]
                try:
                    self._summaries[segment] = self.block(self.sb["ssa_blkaddr"] + segment)
                except F2fsError:
                    self._summaries[segment] = b""
            raw = self._summaries[segment]
            if raw and raw[BLOCK - SUM_FOOTER] == 1:            # SUM_TYPE_NODE
                return "node"
        if len(raw) < SUM_SIZE * (index + 1):
            return None
        nid, _version, offset = struct.unpack_from("<IBH", raw, SUM_SIZE * index)
        return (nid, offset) if nid else None

    def node_address(self, nid: int) -> int:
        if nid in self.nat_journal:
            return self.nat_journal[nid]
        block_off, index = divmod(nid, NAT_PER_BLOCK)
        bps = self.blocks_per_seg
        if block_off >= self.sb["segment_count_nat"] // 2 * bps:
            raise F2fsError(f"node {nid} is beyond the NAT")
        address = (self.sb["nat_blkaddr"] + ((block_off >> self.sb["log_blocks_per_seg"]) << self.sb["log_blocks_per_seg"] << 1)
                   + (block_off & (bps - 1)))
        if _test_bit(self.cp["nat_bitmap"], block_off):
            address += bps
        return struct.unpack_from("<I", self.block(address), index * 9 + 5)[0]

    def node(self, nid: int, owner: int | None = None) -> bytes:
        """Node `nid`'s current block; with `owner`, only if its footer says it belongs to that inode."""
        self._nodes_read += 1
        if self._nodes_read > MAX_NODES:
            raise F2fsError(f"more than {MAX_NODES} node blocks read")
        address = self.node_address(nid)
        if address in (NULL_ADDR, NEW_ADDR):
            raise F2fsError(f"node {nid} has no block")
        raw = self.block(address)
        if struct.unpack_from("<I", raw, BLOCK - 24)[0] != nid:
            raise F2fsError(f"node {nid}'s block {address} holds node {struct.unpack_from('<I', raw, BLOCK - 24)[0]}")
        if owner is not None and struct.unpack_from("<I", raw, BLOCK - 20)[0] != owner:
            raise F2fsError(f"node {nid} belongs to inode {struct.unpack_from('<I', raw, BLOCK - 20)[0]} now")
        return raw

    # -- inodes --------------------------------------------------------------------------------------------------

    def inode(self, nid: int) -> dict:
        return self.parse_inode(nid, self.node(nid))

    def parse_inode(self, nid: int, raw: bytes) -> dict:
        (mode, advise, inline, uid, gid, links, size, _blocks, atime, ctime, mtime, atime_ns, ctime_ns,
         mtime_ns) = struct.unpack_from("<HBBIIIQQqqqIII", raw, 0)
        generation, = struct.unpack_from("<I", raw, 68)
        flags, parent, name_length = struct.unpack_from("<3I", raw, 80)
        extra = btime = compression = None
        extra_words = 0
        if inline & EXTRA_ATTR:
            extra, xattr_size = struct.unpack_from("<HH", raw, I_ADDR)
            extra_words = extra // 4
            if extra >= 24:
                seconds, nsec = struct.unpack_from("<qI", raw, I_ADDR + 12)
                btime = _ns(seconds, nsec)
            if extra >= 36 and flags & COMPR_FL and self.sb["feature"] & FEATURE_COMPRESSION:
                algorithm, log_cluster, compress_flag = struct.unpack_from("<BBH", raw, I_ADDR + 32)
                compression = {"algorithm": algorithm, "log_cluster": log_cluster,
                               "chksum": bool(compress_flag & COMPRESS_CHKSUM)}
        if inline & EXTRA_ATTR and self.sb["feature"] & FEATURE_FLEXIBLE_INLINE_XATTR:
            xattr_words = struct.unpack_from("<H", raw, I_ADDR + 2)[0]
        elif inline & (INLINE_XATTR | INLINE_DENTRY):
            xattr_words = DEFAULT_INLINE_XATTR_ADDRS
        else:
            xattr_words = 0
        addrs = DEF_ADDRS_PER_INODE - extra_words - xattr_words
        if not 0 < addrs <= DEF_ADDRS_PER_INODE:
            raise F2fsError(f"inode {nid}: {addrs} data addresses (extra attributes {extra}, inline xattrs "
                            f"{xattr_words} words)")
        inline_size, per_block = 4 * (addrs - 1), ADDRS_PER_BLOCK
        if compression is not None and 2 <= compression["log_cluster"] <= MAX_LOG_CLUSTER:
            # a node keeps whole clusters only: the addresses left over at its end are not used
            addrs -= addrs % (1 << compression["log_cluster"])
            per_block -= per_block % (1 << compression["log_cluster"])
        return {"nid": nid, "raw": raw, "mode": mode, "uid": uid, "gid": gid, "links": links, "size": size,
                "atime": _ns(atime, atime_ns), "ctime": _ns(ctime, ctime_ns), "mtime": _ns(mtime, mtime_ns),
                "btime": btime, "inline": inline, "flags": flags, "encrypted": bool(advise & FADVISE_ENCRYPT),
                "parent_known": not advise & FADVISE_LOST_PINO,
                "first": I_ADDR + 4 * extra_words, "addrs": addrs, "addrs_per_block": per_block,
                "generation": generation, "parent": parent,
                "name": raw[92:92 + min(name_length, 255)],
                "inline_size": inline_size, "compression": compression,
                "xattr_words": xattr_words if inline & INLINE_XATTR else 0}

    def _inline(self, ino: dict) -> bytes:
        start = ino["first"] + 4                # the first address slot is reserved
        return ino["raw"][start:start + ino["inline_size"]]

    def _addresses(self, ino: dict, count: int):
        """(block address, block count) for the first `count` blocks of the inode's data, in order: a count above 1
        only for a hole (address 0), so a missing node is one step however much of the file it would have held."""
        raw, per_block = ino["raw"], ino["addrs_per_block"]
        here = min(count, ino["addrs"])
        own = struct.unpack_from(f"<{here}I", raw, ino["first"])
        if self._places is not None:
            self._places.append((ino["nid"], own))
        yield from ((a, 1) for a in own)
        left = count - here
        nids = struct.unpack_from("<5I", raw, I_NID)
        seen: set[int] = set()      # each node once in a file's tree: so the work is the nodes there are, at most
        for i, depth in enumerate((0, 0, 1, 1, 2)):
            if left <= 0:
                return
            take = min(left, per_block * ADDRS_PER_BLOCK ** depth)
            yield from self._node_addresses(nids[i], depth, take, ino["nid"], seen, per_block)
            left -= take

    def _node_addresses(self, nid: int, depth: int, count: int, owner: int, seen: set, per_block: int):
        if nid == 0:
            yield 0, count
            return
        if nid in seen:
            self.problems.append(f"inode {owner}: node {nid} named twice in its tree (damaged): read as a hole")
            yield 0, count
            return
        seen.add(nid)
        try:
            raw = self.node(nid, owner)
        except F2fsError as exc:
            self.problems.append(f"inode {owner}: a node of its data not read ({exc})")
            yield 0, count
            return
        entries = struct.unpack_from(f"<{ADDRS_PER_BLOCK}I", raw, 0)
        if depth == 0:
            if self._places is not None:
                self._places.append((nid, entries[:count]))
            yield from ((a, 1) for a in entries[:count])
            return
        span = per_block * ADDRS_PER_BLOCK ** (depth - 1)
        for child in entries:
            if count <= 0:
                return
            take = min(count, span)
            yield from self._node_addresses(child, depth - 1, take, owner, seen, per_block)
            count -= take

    def _pieces(self, nid: int, size: int, ino: dict | None = None):
        """(file offset, length, volume offset or None for a hole, bytes for inline data) in file order, contiguous
        blocks and holes merged; a compressed cluster's piece has a _Cluster for its bytes, decompressed when read.
        `ino`: an inode already parsed (an older copy found in the log)."""
        ino = ino if ino is not None else self.inode(nid)
        if ino["inline"] & INLINE_DATA:
            return [(0, min(size, ino["inline_size"]), None, self._inline(ino)[:size])]
        blocks = -(-size // BLOCK)
        if blocks > MAX_FILE_BLOCKS:
            raise F2fsError(f"inode {nid}: {size} bytes is more than this reads")
        out: list[list] = []

        def add(block: int, count: int, at, data=None):
            start = block * BLOCK
            length = min(count * BLOCK, size - start)
            if length <= 0:
                return
            last = out[-1] if out else None
            if data is None and last and last[3] is None and ((at is None and last[2] is None) or (
                    at is not None and last[2] is not None and last[2] + last[1] == at)):
                last[1] += length
            else:
                out.append([start, length, at, data])

        def usable(address: int) -> int | None:
            ok = address not in (NULL_ADDR, NEW_ADDR, COMPRESS_ADDR) and address < self.sb["block_count"]
            return address * BLOCK if ok else None

        compression = ino.get("compression")
        if compression is None:
            block = 0
            found_compressed = False
            for address, count in self._addresses(ino, blocks):
                found_compressed |= address == COMPRESS_ADDR
                add(block, count, usable(address))
                block += count
            if found_compressed:
                self.problems.append(f"inode {nid}: COMPRESS_ADDR in a file not marked compressed: those clusters "
                                     f"read as holes")
            return [tuple(p) for p in out]
        if compression["log_cluster"] > MAX_LOG_CLUSTER or compression["log_cluster"] < 2:
            raise F2fsError(f"inode {nid}: clusters of 2^{compression['log_cluster']} blocks (F2FS has 4 to 256)")
        per = 1 << compression["log_cluster"]
        clusters = -(-blocks // per)
        pending: list[int] = []
        block = 0                   # the first block of the cluster pending

        def flush():
            nonlocal block
            if pending and pending[0] == COMPRESS_ADDR:
                held = [a for a in pending[1:] if usable(a) is not None]
                add(block, per, None, _Cluster(self, nid, block * BLOCK, held, per * BLOCK, compression))
            else:
                for i, address in enumerate(pending):
                    add(block + i, 1, usable(address))
            block += per
            pending.clear()

        for address, count in self._addresses(ino, clusters * per):
            while count:
                if not pending and address == NULL_ADDR and count >= per:
                    whole = count // per * per          # a missing node: whole clusters of hole at once
                    add(block, whole, None)
                    block += whole
                    count -= whole
                    continue
                pending.append(address)
                count -= 1
                if len(pending) == per:
                    flush()
        if pending:
            flush()
        return [tuple(p) for p in out]

    def _read(self, nid: int, size: int, limit: int | None = None) -> bytes:
        want = size if limit is None else min(size, limit)
        out = bytearray(want)
        for start, length, at, inline in self._pieces(nid, want):
            if start >= want:
                break
            length = min(length, want - start)
            if inline is not None:
                out[start:start + length] = inline[:length]
            elif at is not None:
                self.fh.seek(at)
                out[start:start + length] = self.fh.read(length).ljust(length, b"\0")
        return bytes(out)

    def no_block(self, nid: int) -> bool:
        """Whether a file has no block on the disk by its own inode: no address, a reserved one's included, no node of
        addresses, and nothing inline. A small file that was made longer and never written is marked inline with no data, and
        the place for it is all zeros: Linux's mark is not taken alone."""
        ino = self.inode(nid)
        if ino["inline"] & INLINE_DATA:
            return not (ino["inline"] & DATA_EXIST or any(self._inline(ino)))
        return not (any(struct.unpack_from("<5I", ino["raw"], I_NID))
                    or any(struct.unpack_from(f"<{ino['addrs']}I", ino["raw"], ino["first"])))

    def _runs(self, nid: int, size: int) -> list[tuple[int, int]]:
        runs: list[list[int]] = []
        for _, length, at, inline in self._pieces(nid, size):
            if isinstance(inline, _Cluster):        # the blocks holding a compressed cluster
                for held in inline.blocks:
                    if runs and runs[-1][0] + runs[-1][1] == held * BLOCK:
                        runs[-1][1] += BLOCK
                    else:
                        runs.append([held * BLOCK, BLOCK])
                continue
            if at is None or inline is not None:
                continue
            if runs and runs[-1][0] + runs[-1][1] == at:
                runs[-1][1] += length
            else:
                runs.append([at, length])
        return [(a, n) for a, n in runs]

    # -- folders -----------------------------------------------------------------------------------------------

    @staticmethod
    def _dentries(area: bytes, slots: int, bitmap_at: int, entries_at: int, names_at: int, empty: list | None = None):
        """(name, inode, type, dentry hash) of each entry in use. `empty` gets each place that is in use and has none."""
        i = 0
        broken = False                  # the last place was of a damaged name: its other places follow
        while i < slots:
            if not area[bitmap_at + (i >> 3)] & (1 << (i & 7)):     # the dentry bitmap is little-endian bits
                i, broken = i + 1, False
                continue
            hash_, ino, length, kind = struct.unpack_from("<IIHB", area, entries_at + DENTRY_SIZE * i)
            if length == 0 or i + -(-length // SLOT_LEN) > slots:
                # in use, and its name's length is not one a name there can have: listed without its name. The slots
                # after it that say so too are the rest of its name
                if not broken and not ino and not length:
                    if empty is not None:
                        empty.append(i)
                    i += 1
                    continue
                if not broken and ino:
                    yield b"", ino, kind, hash_
                i, broken = i + 1, True
                continue
            broken = False
            yield area[names_at + SLOT_LEN * i:names_at + SLOT_LEN * i + length], ino, kind, hash_
            i += -(-length // SLOT_LEN)

    def children(self, nid: int, path: str | None = None) -> list[tuple[bytes, int, int, int]]:
        """(name, inode, type, dentry hash) of each entry in a folder. With its `path`, for the listing: a block that
        other folders name over and over is read only so many times (bounded.Blocks)."""
        ino = self.inode(nid)
        out, self._folder, self._block_of = [], ino, []
        self._empty: list[int] = []
        if ino["inline"] & INLINE_DENTRY:
            area = self._inline(ino)
            slots = len(area) * 8 // ((DENTRY_SIZE + SLOT_LEN) * 8 + 1)
            bitmap = -(-slots // 8)
            reserved = len(area) - (bitmap + slots * (DENTRY_SIZE + SLOT_LEN))
            entries_at = bitmap + reserved
            out.extend(self._dentries(area, slots, 0, entries_at, entries_at + DENTRY_SIZE * slots, self._empty))
            return out
        for start, length, at, _ in self._pieces(nid, ino["size"]):
            for block_at in range(at, at + length, BLOCK) if at is not None else ():
                if path is not None and not self._blocks.take(block_at // BLOCK, path):
                    if self._blocks.spent:
                        raise F2fsError("it is made of blocks named over a million times: not gone through")
                    continue
                self.fh.seek(block_at)
                area = self.fh.read(BLOCK)
                if not any(area[:-(-DENTRY_SLOTS // 8)]):       # none in use, by its bitmap: Linux frees a block when its last name goes, and then names are left in it
                    self._blank[nid] = self._blank.get(nid, 0) + 1
                if len(area) == BLOCK:
                    out.extend(self._dentries(area, DENTRY_SLOTS, 0, 30, 30 + DENTRY_SIZE * DENTRY_SLOTS, self._empty))
                    self._block_of += [(start + block_at - at) // BLOCK] * (len(out) - len(self._block_of))
        return out

    @staticmethod
    def _misplaced(nid: int, info: dict | None, hash_: int, place: tuple[int, int] | None) -> str | None:
        """Why an entry of folder `nid` can be another folder's, whose block an address leads to by damage: its hash belongs
        in another block, or its inode says that it is in another folder (a file of several names, or one that does not
        know, says nothing). None where neither says so. `place`: hash_place of the block that it is in."""
        if place is not None and hash_ % place[0] != place[1]:
            return "by its name's hash it does not belong in this block of the folder"
        if info and info["parent_known"] and info["parent"] != nid and (info["links"] == 1 or statmod.S_ISDIR(info["mode"])):
            return f"its inode says that it is in another folder (inode {info['parent']})"
        return None

    def entries(self) -> list[Entry]:
        if self._entries is not None:
            return self._entries
        out: list[Entry] = []
        root = self.sb["root_ino"]
        try:
            info = self.inode(root)
        except F2fsError as exc:
            raise F2fsError(f"the root folder (inode {root}) not read: {exc}") from None
        self.root_entry.mtime, self.root_entry.ctime = info["mtime"], info["ctime"]
        self.root_entry.atime, self.root_entry.attributes = info["atime"], info["mode"]
        paths = bounded.Paths()
        self._list(out, paths, [("/", root, root)])
        for said in self._blocks.notes() + paths.notes():
            self.problems.always(said)
        self._entries = out
        return out

    def _list(self, out: list[Entry], paths: bounded.Paths, stack: list) -> None:
        walked: dict[int, str] = {}
        self._blank.clear()
        shared: dict = {}                    # what the names of one inode share: its runs and link, built once
        room, unmapped, encrypted = MAX_RUNS, 0, 0
        while stack:
            path, nid, above = stack.pop()
            if nid in walked:
                self.problems.append(f"{path}: the same folder as {walked[nid]}: its names are listed there only")
                continue
            walked[nid] = path
            try:
                found = self.children(nid, path)
            except F2fsError as exc:
                self.unreadable[path] = str(exc)
                self.problems.append(f"{path}: not read ({exc})")
                continue
            sealed, level = self._folder["encrypted"], self._folder["raw"][I_DIR_LEVEL]     # sealed: its names are encrypted
            broken = [] if any(name == b"." and child == nid for name, child, _, _ in found) else [NO_DOT]
            if nid in self._blank:
                broken.append(f"{self._blank[nid]} of its blocks hold nothing, or say that they do, which no folder's do: names are missing")
            if self._empty:
                broken.append(f"{len(self._empty)} of its places for names are in use and hold none, as where they were "
                              "overwritten: names are missing")
            if broken:
                self.unreadable[path] = IN_PART + "; ".join(broken)
                self.problems.append(f"{path}: {'; '.join(broken)}")
            named: set[str] = set()
            blocks = self._block_of                      # none where the folder is kept in its inode
            places = {number: hash_place(number, level) for number in set(blocks)}
            strange: dict[int, list[int]] = {number: [0, 0] for number in places}       # block: entries, and of those misplaced
            for index, (name, child, said_kind, hash_) in enumerate(found):
                if name == b"." and child == nid or name == b".." and child == above:
                    continue
                if sealed and name:
                    name = nokey_name(name, hash_).encode()
                if len(out) >= MAX_ENTRIES:
                    self.problems.always(f"more than {MAX_ENTRIES} entries: the rest not listed")
                    stack.clear()
                    break
                text, odd = entry_name(name.decode("utf-8", "backslashreplace"))
                if b"\0" in name and not sealed:
                    odd = "its name has zeros in it, which no name does: it was damaged or changed"
                notes = [odd] if name else ["its name's length is damaged: the name is not known"]
                if text in named and name:
                    notes.append("another entry of this folder has the same name")
                named.add(text)
                child_path = f"/{text}" if path == "/" else f"{path}/{text}"
                if not paths.take(child_path):
                    continue
                try:
                    info = self.inode(child)
                except F2fsError as exc:
                    self.problems.append(f"{child_path}: its inode not read ({exc})")
                    info = None
                lost = info is not None and not info["raw"][:I_ADDR].strip(b"\0")
                if lost:                        # its zeros are no size, owner or times, nor the folder it is in
                    info = None
                    notes.append(EMPTY_INODE)
                block = blocks[index] if blocks else None
                away = self._misplaced(nid, info, hash_, places.get(block)) if name not in (b".", b"..") else None
                if away:
                    notes.append(f"it can be another folder's: {away}")
                if block is not None:
                    strange[block][0] += 1
                    strange[block][1] += away is not None
                note = "; ".join(filter(None, notes)) or None
                if info and b"\0" in name and not sealed and info["name"].strip(b"\0"):
                    note += f"; its inode has the name {escape_component(info['name'].decode('utf-8', 'backslashreplace'))!r}"
                if note:
                    self.problems.append(f"{child_path}: {note}")
                mode = info["mode"] if info else None
                kind = ("dir" if statmod.S_ISDIR(mode) else "file" if statmod.S_ISREG(mode) else "symlink"
                        if statmod.S_ISLNK(mode) else "other") if mode is not None else "other"
                if lost:                        # what it is, by its name's entry
                    kind = DENTRY_KINDS.get(said_kind, "other")
                    if kind == "dir":
                        self.unreadable[child_path] = EMPTY_INODE       # its names are not known
                entry = Entry(child_path, text, kind, 0 if kind == "dir" or not info else info["size"], child, note=note)
                if lost:
                    entry.attributes = 0                                # (as files._lost_inode looks for it)
                if info:
                    encrypted += info["encrypted"]
                    entry.mtime, entry.ctime, entry.atime, entry.btime = (info["mtime"], info["ctime"],
                                                                          info["atime"], info["btime"])
                    entry.attributes, entry.uid, entry.gid, entry.links = (mode, info["uid"], info["gid"],
                                                                           info["links"])
                    if kind in ("file", "symlink"):
                        if child not in shared:
                            runs, link = [], None
                            try:
                                runs = self._runs(child, entry.size)
                                if len(runs) > room:
                                    runs, unmapped = [], unmapped + 1
                                room -= len(runs)
                                if kind == "symlink" and info["encrypted"]:
                                    # fscrypt_symlink_data: the encrypted target's length, then the target
                                    stored = self._read(child, entry.size, 4096)
                                    length = struct.unpack_from("<H", stored)[0] if len(stored) >= 2 else 0
                                    link = nokey_name(stored[2:2 + length], 0)
                                elif kind == "symlink":
                                    link = self._read(child, entry.size, 4096).decode("utf-8", "backslashreplace")
                            except F2fsError as exc:
                                self.problems.append(f"{child_path}: its data not mapped ({exc})")
                            shared[child] = runs, link
                        entry.runs, entry.link = shared[child]
                out.append(entry)
                self._by_ref[entry.ref] = entry
                if kind == "dir" and not lost:
                    # one named "." or "..", or with a damaged name, last: a folder is listed at its own place first
                    stack.insert(0 if note else len(stack), (child_path, child, nid))
            others = sum(1 for count, away in strange.values() if away * 2 > count)
            if others:
                said = (f"{others} of its blocks hold what seems to be another folder's names: they are listed here, and names "
                        "of its own can be missing")
                self.unreadable[path] = "; ".join(filter(None, [self.unreadable.get(path), said])) if path in \
                    self.unreadable else IN_PART + said
                self.problems.append(f"{path}: {said}")
        if unmapped:
            self.problems.always(f"{unmapped} file(s) are listed without the place of their data: the volume's files are "
                                 f"in more than {MAX_RUNS} pieces. Their contents are read when opened")
        if encrypted:
            self.problems.always(f"{encrypted} inode(s) are fscrypt-encrypted: names in encrypted folders and "
                                 f"symlink targets are shown as Linux shows them without the key (no-key names); "
                                 f"contents are listed as stored, encrypted")

    def entry(self, ref: int) -> Entry:
        self.entries()
        if ref == self.root_entry.ref:
            return self.root_entry
        found = self._by_ref.get(ref)
        if found is None:
            raise F2fsError(f"no inode {ref} in the tree")
        return found

    # -- the log: older copies of inodes --------------------------------------------------------------------------

    def node_segments(self) -> list[int]:
        """Main-area segments the segment summary area marks as holding nodes, and the checkpoint's current node
        segments (whose summaries may not be written there yet)."""
        found, count = set(), self.sb["segment_count_main"]
        for first in range(0, count, 256):
            self.fh.seek((self.sb["ssa_blkaddr"] + first) * BLOCK)
            area = self.fh.read(min(256, count - first) * BLOCK)
            for i in range(len(area) // BLOCK):
                if area[i * BLOCK + BLOCK - 5] == 1:          # the summary footer's entry type: SUM_TYPE_NODE
                    found.add(first + i)
        start = self.cp["start"]
        raw = self.block(start)
        found.update(n for n in struct.unpack_from("<3I", raw, 36) if n < count)
        return sorted(found)

    def history(self, log=lambda m: None, earlier: bool = False) -> list[dict]:
        """Inodes whose older copies are left in node segments: deleted files (the copy's node ID is free now, or
        another file's), and with `earlier`, earlier versions of live ones. One record per file (node ID and
        generation), from its newest copy: the one of the latest checkpoint version (the low 32 bits of the footer's: the
        high ones are the checkpoint's CRC), and of those the last written (_last_written)."""
        live = {e.ref: e for e in self.entries()}
        live[self.root_entry.ref] = self.root_entry
        segments = self.node_segments()
        log(f"reading {len(segments)} node segment(s) of {self.sb['segment_count_main']}")
        current: dict[int, tuple[int | None, int | None]] = {}
        best: dict[tuple[int, int], dict] = {}
        copies: dict[tuple[int, int], int] = {}
        alike: dict[tuple[int, int], dict[int, int]] = {}   # segment -> its last copy of the version in `best`
        onward: dict[tuple[int, int], int] = {}             # (checkpoint version, segment) -> the segment written next
        for n, segno in enumerate(segments):
            if n and n % 100 == 0:
                log(f"{n} of {len(segments)} node segments read")
            first = self.sb["main_blkaddr"] + segno * self.blocks_per_seg
            self.fh.seek(first * BLOCK)
            area = self.fh.read(self.blocks_per_seg * BLOCK)
            for i in range(len(area) // BLOCK):
                raw = area[i * BLOCK:(i + 1) * BLOCK]
                nid, ino, flag, cp_version, _crc, following = struct.unpack_from("<IIIIII", raw, BLOCK - 24)
                if nid:
                    after = (following - self.sb["main_blkaddr"]) // self.blocks_per_seg
                    if after != segno:
                        onward[cp_version, segno] = after
                if not nid or nid != ino or flag >> 3 or not statmod.S_IFMT(struct.unpack_from("<H", raw, 0)[0]):
                    continue                                    # not an inode's own node (offset 0)
                address = first + i
                if nid not in current:
                    try:
                        at = self.node_address(nid)
                    except F2fsError:
                        at = None
                    generation = None
                    if at not in (None, NULL_ADDR, NEW_ADDR) and at < self.sb["block_count"]:
                        here = self.block(at)
                        if struct.unpack_from("<I", here, BLOCK - 24)[0] == nid:
                            generation = struct.unpack_from("<I", here, 68)[0]
                    current[nid] = (at, generation)
                at, generation = current[nid]
                if at == address:
                    continue                                    # the live copy itself
                try:
                    ino_info = self.parse_inode(nid, raw)
                except F2fsError:
                    continue
                if at in (None, NULL_ADDR, NEW_ADDR):
                    state = "deleted: its node ID is free"
                elif generation is not None and generation != ino_info["generation"]:
                    state = "deleted: its node ID is another file's now"
                elif not earlier and self.synced_after.get(nid, ("", None))[1] != ino_info["generation"]:
                    continue
                else:
                    state = "earlier version of a live file"
                key = (nid, ino_info["generation"])
                copies[key] = copies.get(key, 0) + 1
                if key in best and cp_version == best[key]["cp_version"]:
                    before = best[key]["block"]
                    alike.setdefault(key, {(before - self.sb["main_blkaddr"]) // self.blocks_per_seg: before})[segno] = address
                elif key not in best or cp_version > best[key]["cp_version"]:
                    alike.pop(key, None)
                    best[key] = {"nid": nid, "state": state, "block": address, "cp_version": cp_version,
                                 "inode": ino_info}
        for key, held in alike.items():
            address = self._last_written(held, best[key]["cp_version"], onward)
            best[key].update(block=address, inode=self.parse_inode(key[0], self.block(address)))
        for (nid, generation), found in best.items():
            if self.synced_after.get(nid, ("", None))[1] == generation:
                found["state"] = "not deleted: synced after the last checkpoint"
        out = []
        for key, found in best.items():
            ino_info = found["inode"]
            found["copies"] = copies[key]
            if ino_info["encrypted"]:      # its own stored name is the encrypted one: the no-key name Linux showed
                found["name"] = nokey_name(ino_info["name"], dentry_hash(ino_info["name"]))
            else:
                found["name"] = escape_component(ino_info["name"].decode("utf-8", "surrogateescape")
                                                 .encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace"))
            parent = live.get(ino_info["parent"])
            found["parent_path"] = parent.path if parent is not None else None
            out.append(found)
        out.sort(key=lambda f: (f["parent_path"] or "~", f["name"], -f["cp_version"]))
        return out

    @staticmethod
    def _last_written(held: dict[int, int], version: int, onward: dict[tuple[int, int], int]) -> int:
        """Of one node's copies of one checkpoint version, {segment: its last one there}, the one written last: a segment
        is written upwards, and its last node names the block the log goes on in (`onward`). The copy no other is
        reached from; where the log's way is lost, the last in address order of those."""
        ends = set(held)
        for start in held:
            segment, seen = start, {start}
            while len(ends) > 1 and len(seen) <= MAX_LOG_WAY and (segment := onward.get((version, segment))) is not None \
                    and segment not in seen:
                seen.add(segment)
                if segment in ends:
                    ends.discard(start)
                    break
        return held[max(ends)]

    def history_pieces(self, found: dict) -> tuple[list, list[str]]:
        """A found copy's data: its inline bytes, or the blocks its own addresses name, with the nodes that still
        belong to it (a deleted file's nodes are usually freed: their part of the data is unknown). found["others"] is
        then what block_owner gives of the first of those blocks that was written again as something else, or None."""
        ino_info = found["inode"]
        kept, self.problems = self.problems, []
        self._places = []
        found["others"] = None
        try:
            size = ino_info["size"] if statmod.S_ISREG(ino_info["mode"]) or statmod.S_ISLNK(ino_info["mode"]) else 0
            return self._pieces(found["nid"], size, ino_info), self.problems
        except F2fsError as exc:            # a damaged copy (its size past what is read): its data is not mapped
            return [], self.problems + [str(exc)]
        finally:
            self.problems = kept
            places, self._places = self._places, None
            found["others"] = next((owner for nid, addresses in places for i, address in enumerate(addresses)
                                    if address not in (NULL_ADDR, NEW_ADDR, COMPRESS_ADDR)
                                    and (owner := self.block_owner(address)) not in (None, (nid, i))), None)

    def later_with_its_number(self, found: list[dict]) -> dict[tuple[int, int], dict]:
        """(node ID, generation) of each found file whose own blocks (those its inode names) a later found file with the
        same node ID names too -> that file: the segment summaries, which know node IDs only, cannot tell the two apart."""
        by_nid: dict[int, list[dict]] = {}
        for item in found:
            by_nid.setdefault(item["nid"], []).append(item)
        out = {}
        for items in by_nid.values():
            taken: dict[int, dict] = {}
            for item in sorted(items, key=lambda f: -(f["cp_version"] & 0xFFFFFFFF)) if len(items) > 1 else ():
                ino_info = item["inode"]
                if ino_info["inline"] & INLINE_DATA or not statmod.S_ISREG(ino_info["mode"]):
                    continue
                held = struct.unpack_from(f"<{ino_info['addrs']}I", ino_info["raw"], ino_info["first"])
                for address in held:
                    if address in (NULL_ADDR, NEW_ADDR, COMPRESS_ADDR):
                        continue
                    if taken.setdefault(address, item)["inode"]["generation"] != ino_info["generation"]:
                        out[item["nid"], ino_info["generation"]] = taken[address]
        return out

    def read_pieces(self, pieces, size: int, chunk: int = 1 << 20):
        """The bytes of `pieces` (from _pieces or history_pieces), holes as zeros, in chunks."""
        for start, length, at, inline in pieces:
            if start >= size:
                break
            length = min(length, size - start)
            if inline is not None:
                yield inline[:length]
                continue
            for here in range(0, length, chunk):
                n = min(chunk, length - here)
                if at is None:
                    yield bytes(n)
                else:
                    self.fh.seek(at + here)
                    yield self.fh.read(n).ljust(n, b"\0")

    def open(self, entry: Entry):
        if entry.kind == "dir":
            return io.BytesIO(b"")
        from .reiserfs import _Contents

        return _Contents(self, entry.ref, entry.size)


def hash_place(block: int, dir_level: int) -> tuple[int, int]:
    """(buckets, bucket) of a folder's block `block`: a name of hash H is in it only where H % buckets == bucket. A folder is a
    hash table of levels, each of twice the buckets of the one before, two blocks to a bucket (fs/f2fs/dir.c, reference only;
    checked against every folder of the Linux-written fixtures)."""
    level = 0
    while True:
        buckets, blocks = 1 << min(level + dir_level, 30), 2 if level < 31 else 4
        if block < buckets * blocks:
            return buckets, block // blocks
        block, level = block - buckets * blocks, level + 1


def dentry_hash(name: bytes) -> int:
    """F2FS's hash of a name, as its dentries keep it (fs/f2fs/hash.c, reference only: TEA over the name in 16-byte
    pieces). In an encrypted folder it is the encrypted name's, so a deleted inode's
    stored name gives the no-key name Linux would have shown. Checked against every dentry of the Linux-written fixtures
    (Linux 6.1 keeps the top bit, F2FS_HASH_COL_BIT, as computed)."""
    if name in (b".", b".."):
        return 0
    mask = 0xFFFFFFFF
    buf = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    at, left = 0, len(name)
    while True:
        piece = name[at:at + 16]
        pad = (left | left << 8) & mask
        pad |= (pad << 16) & mask
        words, val = [], pad
        for i, c in enumerate(piece):
            if i % 4 == 0:
                val = pad
            val = (c + (val << 8)) & mask
            if i % 4 == 3:
                words.append(val)
                val = pad
        if len(words) < 4:
            words.append(val)
        while len(words) < 4:
            words.append(pad)
        a, b, c_, d = words
        b0, b1, total = buf[0], buf[1], 0
        for _ in range(16):
            total = (total + 0x9E3779B9) & mask
            b0 = (b0 + ((((b1 << 4) + a) & mask) ^ ((b1 + total) & mask) ^ (((b1 >> 5) + b) & mask))) & mask
            b1 = (b1 + ((((b0 << 4) + c_) & mask) ^ ((b0 + total) & mask) ^ (((b0 >> 5) + d) & mask))) & mask
        buf[0], buf[1] = (buf[0] + b0) & mask, (buf[1] + b1) & mask
        if left <= 16:
            break
        at, left = at + 16, left - 16
    return buf[0]


def nokey_name(name: bytes, dirhash: int) -> str:
    """An encrypted name as Linux shows it without the key (fscrypt's no-key name)."""
    body = struct.pack("<II", dirhash, 0) + name[:NOKEY_BYTES]
    if len(name) > NOKEY_BYTES:
        body += hashlib.sha256(name[NOKEY_BYTES:]).digest()
    return base64.urlsafe_b64encode(body).rstrip(b"=").decode()


class _Cluster:
    """A compressed cluster's bytes, decompressed when sliced: read through _Contents and read_pieces as inline bytes
    are. Only the cluster read last is kept, one per volume, so a large file's clusters are not all held at once
    (the commit security review)."""

    def __init__(self, fs, nid: int, start: int, blocks: list[int], size: int, compression: dict):
        self.fs, self.nid, self.start, self.blocks, self.size = fs, nid, start, blocks, size
        self.compression = compression

    def __len__(self):
        return self.size

    def __getitem__(self, key):
        kept = getattr(self.fs, "_cluster_kept", None)
        if kept is None or kept[0] is not self:
            kept = (self, self._decompress())
            self.fs._cluster_kept = kept
        return kept[1][key]

    def _decompress(self) -> bytes:
        where = f"inode {self.nid}, the cluster at byte {self.start}"
        raw = bytearray()
        for address in self.blocks:
            self.fs.fh.seek(address * BLOCK)
            raw += self.fs.fh.read(BLOCK).ljust(BLOCK, b"\0")
        if len(raw) < COMPRESS_HEADER:
            raise F2fsError(f"{where}: no blocks hold it")
        if raw.count(0) == len(raw):
            raise F2fsError(f"{where}: its blocks hold only zeros, which is no "
                            f"compressed data")
        clen, chksum = struct.unpack_from("<II", raw, 0)
        if clen > len(raw) - COMPRESS_HEADER:
            raise F2fsError(f"{where}: {clen} compressed bytes, more than its {len(self.blocks)} block(s) hold")
        data = bytes(raw[COMPRESS_HEADER:COMPRESS_HEADER + clen])
        if self.compression["chksum"] and _crc(data) != chksum:
            # Linux reads such a cluster all the same, and marks the volume for fsck
            self.fs.problems.append(f"{where}: fails its checksum (read all the same, as Linux does)")
        algorithm = self.compression["algorithm"]
        try:
            if algorithm in (0, 3):
                out = lzo1x(data, self.size)
            elif algorithm == 1:
                from .erofs import ErofsError, lz4_block

                try:
                    out = lz4_block(data, self.size)
                except ErofsError as exc:
                    raise ValueError(str(exc)) from None
            elif algorithm == 2:
                from . import zstdframe

                try:
                    out = zstdframe.decompress(data, self.size)     # never past the cluster
                except zstdframe.ZstdUnavailable as exc:
                    raise F2fsError(f"{where}: {exc}") from None
            else:
                raise F2fsError(f"{where}: compression algorithm {algorithm} is not one F2FS has")
            if len(out) < self.size:            # Linux gives an I/O error (LZ4's end early was read as zeros here)
                raise ValueError(f"it gives {len(out)} bytes of the cluster's {self.size}")
        except (ValueError, IndexError) as exc:
            raise F2fsError(f"{where}: {ALGORITHMS.get(algorithm)} data not decompressed ({exc})") from None
        return out


def lzo1x(src: bytes, size: int) -> bytes:
    """LZO1X decompressed, at most `size` bytes; with Linux's bitstream version 1 (LZO-RLE: the stream starts 17,
    version), a run of zeros is the 16..31 instruction with distance 0xbfff and a fourth byte. Written from Linux's
    Documentation/staging/lzo.rst (no code taken). Raises ValueError (IndexError) on a damaged stream."""
    out = bytearray()
    n, i, version = len(src), 0, 0

    def extra() -> int:            # a length's extension: zero bytes (255 each), then a nonzero byte
        nonlocal i
        zeros = 0
        while src[i] == 0:
            zeros += 1
            i += 1
        i += 1
        return zeros * 255 + src[i - 1]

    def literals(count: int):
        nonlocal i
        if i + count > n or len(out) + count > size:
            raise ValueError("literals run past the stream or the cluster")
        out.extend(src[i:i + count])
        i += count

    def copy(distance: int, length: int):
        if distance > len(out) or len(out) + length > size:
            raise ValueError("a match reaches before the start or past the cluster")
        for _ in range(length):
            out.append(out[-distance])

    if n >= 5 and src[0] == 17:
        version, i = src[1], 2
    state = 0
    if i < n and src[i] > 17:
        count = src[i] - 17
        i += 1
        literals(count)
        state = 4 if count >= 4 else count
    while True:
        t = src[i]
        i += 1
        if t < 16:
            if state == 0:                       # a run of literals
                literals(3 + (t or 15 + extra()))
                state = 4
                continue
            h = src[i]
            i += 1
            if state < 4:                        # 2 bytes within 1 KiB
                copy((h << 2) + (t >> 2) + 1, 2)
            else:                                # 3 bytes 2 to 3 KiB back
                copy((h << 2) + (t >> 2) + 2049, 3)
            state = t & 3
        elif t < 32:
            word = src[i] | src[i + 1] << 8
            if version and (t & 0xF8) == 0x18 and (word & 0xFFFC) == 0xFFFC:     # LZO-RLE: a run of zeros
                run = ((t & 7) | src[i + 2] << 3) + 4
                i += 3
                if len(out) + run > size:
                    raise ValueError("a run of zeros past the cluster")
                out.extend(bytes(run))
                state = word & 3
            else:
                length = 2 + ((t & 7) or 7 + extra())
                word = src[i] | src[i + 1] << 8
                i += 2
                distance = 16384 + ((t & 8) << 11) + (word >> 2)
                if distance == 16384:
                    break                        # the end of the stream
                copy(distance, length)
                state = word & 3
        elif t < 64:
            length = 2 + ((t & 31) or 31 + extra())
            word = src[i] | src[i + 1] << 8
            i += 2
            copy((word >> 2) + 1, length)
            state = word & 3
        else:
            length = (3 + ((t >> 5) & 1)) if t < 128 else (5 + ((t >> 5) & 3))
            h = src[i]
            i += 1
            copy((h << 3) + ((t >> 2) & 7) + 1, length)
            state = t & 3
        if state:
            literals(state)
    return bytes(out)
