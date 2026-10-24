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
indirect nodes and one double-indirect node. A small file's data, and a small folder's entries, can be held in the
inode itself (inline). A folder's data blocks are dentry blocks: a bitmap of 214 slots, then 11-byte entries (hash,
ino, name length, type), then 8-byte name slots; a long name takes several slots.

Not read yet: older copies of node blocks left in the log (deleted and earlier versions of files), compressed files
(their clusters are named, not decompressed), and fscrypt-encrypted names and contents (Android's file-based
encryption): those are listed as they are stored, with a note.
"""

from __future__ import annotations

import io
import stat as statmod
import struct
import zlib
from dataclasses import dataclass, field

from .names import escape_component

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
INLINE_XATTR, INLINE_DATA, INLINE_DENTRY, EXTRA_ATTR = 0x01, 0x02, 0x04, 0x20
FEATURE_ENCRYPT, FEATURE_EXTRA_ATTR, FEATURE_FLEXIBLE_INLINE_XATTR = 0x1, 0x8, 0x40
FEATURE_CASEFOLD, FEATURE_COMPRESSION = 0x1000, 0x2000
CP_COMPACT_SUM, CP_LARGE_NAT_BITMAP = 0x4, 0x400
FADVISE_ENCRYPT = 0x04
DENTRY_SLOTS, SLOT_LEN, DENTRY_SIZE = 214, 8, 11
MAX_NODES = 5_000_000
MAX_ENTRIES = 10_000_000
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


def _crc(data: bytes) -> int:
    """f2fs_crc32: CRC-32 (little-endian) seeded with the magic, without the final inversion."""
    return ~zlib.crc32(data, ~MAGIC & 0xFFFFFFFF) & 0xFFFFFFFF


def superblock(fh) -> dict | None:
    for at in SB_AT:
        fh.seek(at)
        raw = fh.read(3072)
        if len(raw) < 3072 or struct.unpack_from("<I", raw, 0)[0] != MAGIC:
            continue
        (log_sector, log_spb, log_block, log_bps, segs_per_sec, secs_per_zone, _cksum,
         block_count) = struct.unpack_from("<8I", raw, 8)[:7] + struct.unpack_from("<Q", raw, 36)
        if log_block != 12:
            continue                            # F2FS's blocks are 4 KiB
        (segment_count, seg_ckpt, seg_sit, seg_nat, seg_ssa, seg_main, segment0, cp, sit, nat, ssa, main, root,
         node, meta) = struct.unpack_from("<15I", raw, 48)
        name = raw[124:124 + 1024].decode("utf-16-le", "replace").split("\0", 1)[0]
        return {"offset": at, "version": struct.unpack_from("<HH", raw, 4), "log_blocks_per_seg": log_bps,
                "block_count": block_count, "segment_count_nat": seg_nat, "cp_blkaddr": cp, "nat_blkaddr": nat,
                "main_blkaddr": main, "ssa_blkaddr": ssa, "segment_count_main": seg_main, "root_ino": root, "label": name, "uuid": raw[108:124].hex(),
                "cp_payload": struct.unpack_from("<I", raw, 1664)[0],
                "feature": struct.unpack_from("<I", raw, 2180)[0]}
    return None


def is_f2fs(fh) -> bool:
    return superblock(fh) is not None


def _test_bit(bitmap: bytes, nr: int) -> bool:
    """f2fs_test_bit: bits numbered from the high bit of each byte."""
    return nr >> 3 < len(bitmap) and bool(bitmap[nr >> 3] & (0x80 >> (nr & 7)))


def _ns(seconds: int, nsec: int = 0) -> int | None:
    return seconds * 1_000_000_000 + nsec if seconds else None


class F2fsFS:
    def __init__(self, fh):
        self.fh = fh
        sb = superblock(fh)
        if sb is None:
            raise F2fsError("no F2FS superblock")
        if not 0 < sb["block_count"] or not 0 < sb["cp_blkaddr"] < sb["block_count"]:
            raise F2fsError("the superblock's checkpoint address is outside the volume")
        if sb["log_blocks_per_seg"] != 9:
            raise F2fsError(f"log_blocks_per_seg {sb['log_blocks_per_seg']}: F2FS segments are 512 blocks (9)")
        self.sb = sb
        self.block_size = BLOCK
        self.blocks_per_seg = 1 << sb["log_blocks_per_seg"]
        self.problems: list[str] = []
        self.unreadable: dict[str, str] = {}
        self._entries: list[Entry] | None = None
        self._by_ref: dict[int, Entry] = {}
        self._nodes_read = 0
        self._checkpoint()
        self.root_entry = Entry("/", "", "dir", 0, sb["root_ino"])
        features = sb["feature"]
        for bit, what in ((FEATURE_ENCRYPT, "encryption (fscrypt: encrypted folders' names and files' contents are "
                                            "listed as stored)"),
                          (FEATURE_COMPRESSION, "compression (compressed files' clusters are not decompressed)"),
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
        cksum_at = struct.unpack_from("<I", raw, 164)[0]
        if not 192 <= cksum_at <= BLOCK - 4 or _crc(raw[:cksum_at]) != struct.unpack_from("<I", raw, cksum_at)[0]:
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
        return {"start": start, "version": version, "flags": flags, "start_sum": start_sum,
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
         mtime_ns) = struct.unpack_from("<HBBIIIQQQQQIII", raw, 0)
        generation, = struct.unpack_from("<I", raw, 68)
        flags, parent, name_length = struct.unpack_from("<3I", raw, 80)
        extra = btime = None
        extra_words = 0
        if inline & EXTRA_ATTR:
            extra, xattr_size = struct.unpack_from("<HH", raw, I_ADDR)
            extra_words = extra // 4
            if extra >= 24:
                seconds, nsec = struct.unpack_from("<QI", raw, I_ADDR + 12)
                btime = _ns(seconds, nsec)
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
        return {"nid": nid, "raw": raw, "mode": mode, "uid": uid, "gid": gid, "links": links, "size": size,
                "atime": _ns(atime, atime_ns), "ctime": _ns(ctime, ctime_ns), "mtime": _ns(mtime, mtime_ns),
                "btime": btime, "inline": inline, "flags": flags, "encrypted": bool(advise & FADVISE_ENCRYPT),
                "first": I_ADDR + 4 * extra_words, "addrs": addrs, "generation": generation, "parent": parent,
                "name": raw[92:92 + min(name_length, 255)],
                "inline_size": 4 * (addrs - 1)}

    def _inline(self, ino: dict) -> bytes:
        start = ino["first"] + 4                # the first address slot is reserved
        return ino["raw"][start:start + ino["inline_size"]]

    def _addresses(self, ino: dict, count: int):
        """(block address, block count) for the first `count` blocks of the inode's data, in order: a count above 1
        only for a hole (address 0), so a missing node is one step however much of the file it would have held."""
        raw = ino["raw"]
        here = min(count, ino["addrs"])
        yield from ((a, 1) for a in struct.unpack_from(f"<{here}I", raw, ino["first"]))
        left = count - here
        nids = struct.unpack_from("<5I", raw, I_NID)
        seen: set[int] = set()      # each node once in a file's tree: so the work is the nodes there are, at most
        for i, depth in enumerate((0, 0, 1, 1, 2)):
            if left <= 0:
                return
            take = min(left, ADDRS_PER_BLOCK ** (depth + 1))
            yield from self._node_addresses(nids[i], depth, take, ino["nid"], seen)
            left -= take

    def _node_addresses(self, nid: int, depth: int, count: int, owner: int, seen: set):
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
            yield from ((a, 1) for a in entries[:count])
            return
        span = ADDRS_PER_BLOCK ** depth
        for child in entries:
            if count <= 0:
                return
            take = min(count, span)
            yield from self._node_addresses(child, depth - 1, take, owner, seen)
            count -= take

    def _pieces(self, nid: int, size: int, ino: dict | None = None):
        """(file offset, length, volume offset or None for a hole, bytes for inline data) in file order, contiguous
        blocks and holes merged. `ino`: an inode already parsed (an older copy found in the log)."""
        ino = ino if ino is not None else self.inode(nid)
        if ino["inline"] & INLINE_DATA:
            return [(0, min(size, ino["inline_size"]), None, self._inline(ino)[:size])]
        blocks = -(-size // BLOCK)
        if blocks > MAX_FILE_BLOCKS:
            raise F2fsError(f"inode {nid}: {size} bytes is more than this reads")
        out: list[list] = []
        compressed = False
        block = 0
        for address, count in self._addresses(ino, blocks):
            compressed |= address == COMPRESS_ADDR
            usable = address not in (NULL_ADDR, NEW_ADDR, COMPRESS_ADDR) and address < self.sb["block_count"]
            at = address * BLOCK if usable else None
            start, length = block * BLOCK, min(count * BLOCK, size - block * BLOCK)
            last = out[-1] if out else None
            if last and ((at is None and last[2] is None) or (at is not None and last[2] is not None
                                                                and last[2] + last[1] == at)):
                last[1] += length
            else:
                out.append([start, length, at, None])
            block += count
        if compressed:
            self.problems.append(f"inode {nid}: compressed clusters, read as stored (not decompressed)")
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

    def _runs(self, nid: int, size: int) -> list[tuple[int, int]]:
        runs: list[list[int]] = []
        for _, length, at, inline in self._pieces(nid, size):
            if at is None or inline is not None:
                continue
            if runs and runs[-1][0] + runs[-1][1] == at:
                runs[-1][1] += length
            else:
                runs.append([at, length])
        return [(a, n) for a, n in runs]

    # -- folders -----------------------------------------------------------------------------------------------

    @staticmethod
    def _dentries(area: bytes, slots: int, bitmap_at: int, entries_at: int, names_at: int):
        i = 0
        while i < slots:
            if not area[bitmap_at + (i >> 3)] & (1 << (i & 7)):     # the dentry bitmap is little-endian bits
                i += 1
                continue
            _hash, ino, length, kind = struct.unpack_from("<IIHB", area, entries_at + DENTRY_SIZE * i)
            if length == 0 or i + -(-length // SLOT_LEN) > slots:
                i += 1
                continue
            yield area[names_at + SLOT_LEN * i:names_at + SLOT_LEN * i + length], ino, kind
            i += -(-length // SLOT_LEN)

    def children(self, nid: int) -> list[tuple[bytes, int, int]]:
        ino = self.inode(nid)
        out = []
        if ino["inline"] & INLINE_DENTRY:
            area = self._inline(ino)
            slots = len(area) * 8 // ((DENTRY_SIZE + SLOT_LEN) * 8 + 1)
            bitmap = -(-slots // 8)
            reserved = len(area) - (bitmap + slots * (DENTRY_SIZE + SLOT_LEN))
            entries_at = bitmap + reserved
            out.extend(self._dentries(area, slots, 0, entries_at, entries_at + DENTRY_SIZE * slots))
            return out
        for _, length, at, _ in self._pieces(nid, ino["size"]):
            for block_at in range(at, at + length, BLOCK) if at is not None else ():
                self.fh.seek(block_at)
                area = self.fh.read(BLOCK)
                if len(area) == BLOCK:
                    out.extend(self._dentries(area, DENTRY_SLOTS, 0, 30, 30 + DENTRY_SIZE * DENTRY_SLOTS))
        return out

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
        stack, walked = [("/", root)], {root}
        encrypted = 0
        while stack:
            path, nid = stack.pop()
            try:
                found = self.children(nid)
            except F2fsError as exc:
                self.unreadable[path] = str(exc)
                self.problems.append(f"{path}: not read ({exc})")
                continue
            for name, child, _kind in found:
                if name in (b".", b".."):
                    continue
                if len(out) >= MAX_ENTRIES:
                    self.problems.append(f"more than {MAX_ENTRIES} entries: the rest not listed")
                    self._entries = out
                    return out
                text = escape_component(name.decode("utf-8", "surrogateescape").encode("utf-8", "surrogateescape")
                                        .decode("utf-8", "backslashreplace"))
                child_path = f"/{text}" if path == "/" else f"{path}/{text}"
                try:
                    info = self.inode(child)
                except F2fsError as exc:
                    self.problems.append(f"{child_path}: its inode not read ({exc})")
                    info = None
                mode = info["mode"] if info else None
                kind = ("dir" if statmod.S_ISDIR(mode) else "file" if statmod.S_ISREG(mode) else "symlink"
                        if statmod.S_ISLNK(mode) else "other") if mode is not None else "other"
                entry = Entry(child_path, text, kind, 0 if kind == "dir" or not info else info["size"], child)
                if info:
                    encrypted += info["encrypted"]
                    entry.mtime, entry.ctime, entry.atime, entry.btime = (info["mtime"], info["ctime"],
                                                                          info["atime"], info["btime"])
                    entry.attributes, entry.uid, entry.gid, entry.links = (mode, info["uid"], info["gid"],
                                                                           info["links"])
                    try:
                        if kind in ("file", "symlink"):
                            entry.runs = self._runs(child, entry.size)
                        if kind == "symlink":
                            entry.link = self._read(child, entry.size, 4096).decode("utf-8", "replace")
                    except F2fsError as exc:
                        self.problems.append(f"{child_path}: its data not mapped ({exc})")
                out.append(entry)
                self._by_ref[entry.ref] = entry
                if kind == "dir" and child not in walked:
                    walked.add(child)
                    stack.append((child_path, child))
        if encrypted:
            self.problems.append(f"{encrypted} inode(s) are fscrypt-encrypted: their names and contents are listed "
                                 f"as stored, encrypted")
        self._entries = out
        return out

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
        generation), from its newest copy (the footer's checkpoint version)."""
        live = {e.ref: e for e in self.entries()}
        live[self.root_entry.ref] = self.root_entry
        segments = self.node_segments()
        log(f"reading {len(segments)} node segment(s) of {self.sb['segment_count_main']}")
        current: dict[int, tuple[int | None, int | None]] = {}
        best: dict[tuple[int, int], dict] = {}
        copies: dict[tuple[int, int], int] = {}
        for n, segno in enumerate(segments):
            if n and n % 100 == 0:
                log(f"{n} of {len(segments)} node segments read")
            first = self.sb["main_blkaddr"] + segno * self.blocks_per_seg
            self.fh.seek(first * BLOCK)
            area = self.fh.read(self.blocks_per_seg * BLOCK)
            for i in range(len(area) // BLOCK):
                raw = area[i * BLOCK:(i + 1) * BLOCK]
                nid, ino, flag, cp_version = struct.unpack_from("<IIIQ", raw, BLOCK - 24)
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
                elif not earlier:
                    continue
                else:
                    state = "earlier version of a live file"
                key = (nid, ino_info["generation"])
                copies[key] = copies.get(key, 0) + 1
                if key not in best or cp_version > best[key]["cp_version"]:
                    best[key] = {"nid": nid, "state": state, "block": address, "cp_version": cp_version,
                                 "inode": ino_info}
        out = []
        for key, found in best.items():
            ino_info = found["inode"]
            found["copies"] = copies[key]
            found["name"] = escape_component(ino_info["name"].decode("utf-8", "surrogateescape")
                                             .encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace"))
            parent = live.get(ino_info["parent"])
            found["parent_path"] = parent.path if parent is not None else None
            out.append(found)
        out.sort(key=lambda f: (f["parent_path"] or "~", f["name"], -f["cp_version"]))
        return out

    def history_pieces(self, found: dict) -> tuple[list, list[str]]:
        """A found copy's data: its inline bytes, or the blocks its own addresses name, with the nodes that still
        belong to it (a deleted file's nodes are usually freed: their part of the data is unknown)."""
        ino_info = found["inode"]
        kept, self.problems = self.problems, []
        try:
            size = ino_info["size"] if statmod.S_ISREG(ino_info["mode"]) or statmod.S_ISLNK(ino_info["mode"]) else 0
            return self._pieces(found["nid"], size, ino_info), self.problems
        except F2fsError as exc:            # a damaged copy (its size past what is read): its data is not mapped
            return [], self.problems + [str(exc)]
        finally:
            self.problems = kept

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
